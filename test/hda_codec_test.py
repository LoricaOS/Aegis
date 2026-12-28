#!/usr/bin/env python3
"""Boot the production HDA probe against synthetic HDMI and analog codecs."""

import sys

from c_source import ROOT, function, run_host_c


# Provide bus/verb responses at the driver boundaries. The graph walk,
# register programming, volume control and diagnostics all run unmodified.
driver = (ROOT / "kernel/drivers/hda.c").read_text()
for name in ("map_mmio", "hda_set_crst", "controller_up", "codec_cmd_locked"):
    driver = driver.replace(function(driver, name), "")

program = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "pcie.h"
#define ARCH_H
#define AEGIS_SMP_H
static uint64_t now;
static uint64_t arch_tsc_hz(void) { return 1000000; }
static uint64_t arch_get_cycles(void) { return now; }
static void arch_pause(void) { now++; }
static unsigned long arch_irq_save(void) { return 0; }
static void arch_irq_restore(unsigned long f) { (void)f; }
static void arch_enable_irq(void) {}
static void arch_disable_irq(void) {}
static void arch_wmb(void) {}
uint64_t arch_get_ticks(void);
static struct aegis_task_t *percpu_current(void) { return NULL; }
void tlb_poll_incoming(void) {}
static uint16_t controller_up(const pcie_device_t *d);
static uint32_t codec_cmd_locked(uint8_t node, uint32_t payload);
""" + driver + r"""

static const pcie_device_t devices[] = {
    { .vendor_id=0x1002, .device_id=0x1637, .class_code=4, .subclass=3, .fn=1 },
    { .vendor_id=0x1022, .device_id=0x15e3, .class_code=4, .subclass=3, .fn=6 }
};
enum scenario {
    BROKEN_ROUTE, POWER_TIMEOUT, COMMAND_TIMEOUT,
    STUCK_STREAM, STUCK_PIN, STUCK_EAPD, RENOIR,
    EMPTY_JACK, NO_DETECT, NO_WIRING, SENSE_TIMEOUT, BROKEN_JACK,
    PLUGGED, TRIGGERED
};
static enum scenario scenario;
static unsigned hdmi, hdmi_probes, allocations, injected;
static _Alignas(4) uint8_t regs[16384];
static uint8_t bdl[8192], ring[MAX_AUDIO_PAGES * 4096];
static uint8_t requested[256], powered[256];
static unsigned polls[256], stream, format, pin_ctl, eapd, amps[256];
static unsigned hp_ctl, triggers, senses, separate, live, jack, fail_enable, fail_gain;

void printk(const char *fmt, ...) { (void)fmt; }
int pcie_device_count(void) { return scenario >= RENOIR ? 2 : 1; }
const pcie_device_t *pcie_get_devices(void) { return devices + (scenario < RENOIR); }
uint64_t pmm_alloc_contig_low(uint64_t n) { assert(n <= 2); allocations++; return 4096; }
void *kva_map_phys_pages(uint64_t p, uint32_t n) { assert(p == 4096 && n <= 2); return bdl; }
void *kva_alloc_pages_low(uint64_t n) { assert(n <= MAX_AUDIO_PAGES); return ring; }
void kva_unmap_keep_frames(void *p, uint64_t n) { assert(p == regs && n == 4); }

static uint16_t controller_up(const pcie_device_t *d)
{
    hdmi = d == devices;
    hdmi_probes += hdmi;
    memset(requested, 0, sizeof(requested));
    memset(powered, 0, sizeof(powered));
    memset(polls, 0, sizeof(polls));
    memset(amps, 0, sizeof(amps));
    stream = format = hp_ctl = triggers = senses = 0;
    pin_ctl = scenario >= PLUGGED ? 0x40 : 0; /* enabled by firmware */
    eapd = 5;  /* BTL and channel swap must survive enabling the amplifier. */
    s_mmio = regs;
    s_sd_base = 0x100;
    return hdmi ? 1u : 4u;   /* analog codec is in slot 2 */
}

/* Wire encodings are independent of the driver's definitions. The analog
 * speaker n20 uses n12's second input, DAC n2. n4 is physically absent
 * and n5 has no output converter, despite a DAC being present on this AFG. */
static uint32_t codec_cmd_locked(uint8_t n, uint32_t v)
{
    assert(s_codec == (hdmi ? 0 : 2));
    if (v == 0xf0000) return hdmi ? 0x1002aa01 : 0x10ec0257;
    if (v == 0xf0004) return n == 0 ? 0x10001 : (hdmi ? 0x20002 : 0x20020);
    if (v == 0xf0005) return 1;
    if (v == 0x70500) {
        assert(n == 1 || powered[1]);
        requested[n] = 1;
        return 0;
    }
    if (v == 0xf0500) {
        if (!requested[n]) return 0x33;
        if (++polls[n] < 3) return 0x30;
        if (scenario == POWER_TIMEOUT && n == 1) { injected++; return 0x30; }
        powered[n] = 1;
        return 0;
    }
    if (v == 0xf0009) {
        if (hdmi) return n == 2 ? 0x201 : 0x400301;
        switch (n) {
        case 2: case 3: return 0x40d; /* powered DACs, own output amps */
        case 4: case 5: return 0x400101;
        case 6: return 0x100001;     /* ADC */
        case 12: return 0x200503;    /* powered mixer, inherited input amp */
        case 20: return 0x40050d;    /* powered pin, own mute switch */
        case 33: return scenario > RENOIR ? 0x400501 : 0xf00000;
        default: return 0xf00000;
        }
    }
    if (n == 33) { /* Headphone jack after the built-in speaker */
        if (v == 0xf000c)
            return scenario == NO_DETECT ? 0x18 : scenario == TRIGGERED ? 0x1e : 0x1c;
        if (v == 0xf1c00) return scenario == NO_WIRING ? 0x03211120 : 0x03211020;
        if (v == 0x70900) { assert(powered[n]); triggers++; return 0; }
        if (v == 0xf0900) {
            assert(powered[n] && triggers == (scenario == TRIGGERED ? senses + 1 : 0));
            senses++;
            if (live) return jack;
            if (scenario == SENSE_TIMEOUT) return UINT32_MAX;
            return scenario == EMPTY_JACK ? 0x7fffffff : 0x80000000;
        }
        if (v == 0xf0200 && scenario == BROKEN_JACK) return 6;
        if (v == 0xf0200 && separate) return 3;
        if (v == 0xf0700) return hp_ctl;
        if ((v >> 8) == 0x707) {
            assert(powered[n]);
            if (live && (v & 0x40)) {
                assert(!pin_ctl);
                if (fail_enable) return 0;  /* write ignored, readback disagrees */
            }
            hp_ctl = v & 255;
            return 0;
        }
    }
    if (v == 0xf000c) return n == 20 ? 0x10010 : 0x10;
    if (v == 0xf1c00) return hdmi ? 0x18560010 : (n == 4 ? 0x40100000 : 0x90170110);
    if (v == 0xf000e) return n == 12 ? 2 : 1;
    if (v == 0xf0200) {
        if (n == 12) return 0x0206;
        if (n == 20 && scenario == BROKEN_ROUTE) { injected++; return 6; }
        if (n == 20) return 12;
        return n == 5 ? 6 : 2;
    }
    if (v == 0xf0012) return n == 2 ? 0x80004630 : n == 3 ? 0x80002820 : 0x80000000;
    if (v == 0xf000d) { assert(n == 1); return 0x80000c05; }
    if (v == 0xf0600) { assert(n == 2 || n == 3); return stream; }
    if (v == 0xf0700) { assert(n == 5 || n == 20); return n == 20 ? pin_ctl : 0; }
    if (v == 0xf0c00) { assert(n == 20); return eapd; }
    if (n == 20 && v == 0x70700) { pin_ctl = 0; return 0; }
    assert(!hdmi && powered[1] && powered[n]);
    if ((v >> 16) == 3) {
        assert(n == 2 || n == 3 || n == 12 || n == 20);
        if (fail_gain && n == 3) return UINT32_MAX;
        amps[n] = v & 0xffff;
    } else if ((v >> 16) == 2 && (n == 2 || n == 3)) {
        assert(!live);
        format = v & 0xffff;
    } else if ((v >> 8) == 0x706 && (n == 2 || n == 3)) {
        assert(!live);
        if (scenario == STUCK_STREAM) injected++;
        else stream = v & 255;
    } else if ((v >> 8) == 0x707 && n == 20) {
        if (live && (v & 0x40)) assert(!hp_ctl);
        if (scenario == STUCK_PIN) injected++;
        else pin_ctl = v & 255;
    } else if ((v >> 8) == 0x70c && n == 20) {
        if (scenario == COMMAND_TIMEOUT) { injected++; return UINT32_MAX; }
        if (scenario == STUCK_EAPD) injected++;
        else eapd = v & 255;
    } else assert(!"unexpected codec command");
    return 0;
}

static void reboot_codec(void)
{
    s_route = s_standby = (hda_route_t){0};
    s_ready = s_jack = s_trigger = allocations = hdmi_probes = live = 0;
    s_percent = 100;
    hda_init();
}

static void hotplug(void)
{
    char dump[4096];
    assert(s_jack == 33 && s_standby.pin == 33 && !hp_ctl);
    assert(hda_set_volume(50) == 0 && amps[2] == 0xb018);
    live = 1;
    s_streaming = 1;
    s_wpos = 300000; s_ppos = 210000;
    w32(s_sd_base + SD_CTL, SDCTL_RUN);
    jack = 0x80000000;
    jack_update();
    jack = UINT32_MAX; jack_update();
    jack = 0x80000000; jack_update();
    assert(pin_ctl == 0x40 && !hp_ctl);  /* noisy probe */
    if (separate) {
        fail_gain = 1; jack_update();
        assert(pin_ctl == 0x40 && !hp_ctl);
        fail_gain = 0; jack_update();
    }
    fail_enable = 1; jack_update();
    assert(pin_ctl == 0x40 && !hp_ctl && s_route.pin == 20);
    fail_enable = 0;
    jack_update(); jack_update();
    assert(s_route.pin == 33 && hp_ctl == 0xc0 && !pin_ctl);
    assert(s_route.dac == (separate ? 3 : 2));
    assert(amps[s_route.dac] == (separate ? 0xb010 : 0xb018));
    assert(hda_dump(dump, sizeof dump) && strstr(dump, "headphones n33"));
    assert(hda_set_volume(0) == 0 && amps[s_route.dac] == 0xb080);
    jack = 0; jack_update();
    jack = 0x80000000; jack_update();     /* bounces during unplug */
    jack = 0; jack_update();
    assert(!pin_ctl && hp_ctl == 0xc0);
    jack_update();
    assert(s_route.pin == 20 && pin_ctl == 0x40 && !hp_ctl && amps[2] == 0xb080);
    assert(hda_dump(dump, sizeof dump) && strstr(dump, "speaker n20"));
    assert(s_streaming && s_wpos == 300000 && s_ppos == 210000);
    assert(m32(s_sd_base + SD_CTL) == SDCTL_RUN);
    s_streaming = 0;
}

int main(void)
{
    for (scenario = BROKEN_ROUTE; scenario < RENOIR; scenario++) {
        injected = 0;
        hda_init();
        assert(injected && !hda_present() && !allocations);
    }
    hda_init();
    assert(hdmi_probes && !hdmi && hda_present() && allocations == 1);
    assert(s_route.dac == 2 && s_route.pin == 20 && format == 0x11 && stream == 0x10);
    assert(pin_ctl == 0x40 && eapd == 7);
    assert(amps[2] == 0xb030 && amps[12] == 0x7105 && amps[20] == 0xb000);
    assert(hda_set_volume(50) == 0 && amps[2] == 0xb018 && amps[20] == 0xb000);
    char dump[4096];
    assert(s_codec_id == 0x10ec0257 && s_controller == &devices[1]);
    assert(hda_dump(dump, sizeof(dump)) > 0 && strstr(dump, "n20 PIN"));
    assert(strstr(dump, "id=0x10ec0257 pci=1022:15e3"));
    assert(strstr(dump, "speaker n20 <- DAC n2 pin=0x40 eapd=0x7 stream=0x10"));
    pin_ctl = 0; /* A post-boot route change must appear in the next report. */
    assert(hda_dump(dump, sizeof(dump)) > 0 && strstr(dump, "pin=0x0 "));
    for (scenario = EMPTY_JACK; scenario <= TRIGGERED; scenario++) {
        reboot_codec();
        assert(hdmi_probes == 1 && !hdmi && hda_present() && allocations == 1);
        assert(senses == (scenario != NO_DETECT && scenario != NO_WIRING));
        assert(s_route.dac == 2 && stream == 0x10 && format == 0x11);
        assert(s_jack == (scenario == EMPTY_JACK || scenario >= PLUGGED ? 33 : 0));
        if (scenario >= PLUGGED) {
            assert(s_route.pin == 33 && hp_ctl == 0xc0 && !pin_ctl);
            assert(hda_dump(dump, sizeof(dump)) > 0);
            assert(strstr(dump, "headphones n33 <- DAC n2 pin=0xc0"));
            live = 1; jack = 0;
            jack_update(); jack_update();
            assert(s_route.pin == 20 && pin_ctl == 0x40 && !hp_ctl);
        } else {
            assert(s_route.pin == 20 && !hp_ctl && pin_ctl == 0x40 && eapd == 7);
        }
    }
    scenario = EMPTY_JACK;
    for (separate = 0; separate <= 1; separate++) {
        reboot_codec();
        hotplug();
    }
    puts("HDA boot route, power, live jack switching, gain, debounce and fallback PASS");
}
"""

strip_unused = "-Wl,-dead_strip" if sys.platform == "darwin" else "-Wl,--gc-sections"
includes = ("arch/x86_64", "cap", "core", "drivers", "include", "mm", "sched", "signal")
print(run_host_c(program, "-O2", "-ffunction-sections",
                 "-fdata-sections", strip_unused,
                 *(f"-I{ROOT}/kernel/{d}" for d in includes)), end="")
