#!/usr/bin/env python3
"""Feed PS/2, USB boot and Hyper-V reports through the kernel mouse drivers."""

from c_source import ROOT, function, run_host_c

drivers = ROOT / "kernel/drivers"
ps2 = (ROOT / "kernel/arch/x86_64/ps2_mouse.c").read_text()
usb = (drivers / "usb_mouse.c").read_text()
hv = (drivers / "hv_mouse.c").read_text()
bus = (drivers / "vmbus.c").read_text()

program = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include "usb_mouse.h"
#include "vmbus.h"

static mouse_event_t event;
static int pending, failed;
static uint8_t tty_pointer_modifiers(void) { return 0; }
static void buf_push(const mouse_event_t *e)
{
    assert(!pending);
    event = *e;
    pending = 1;
}

static void expect(const char *device, int buttons, int dx, int dy, int scroll)
{
    assert(pending);
    if (event.buttons != buttons || event.dx != dx ||
        event.dy != dy || event.scroll != scroll) {
        fprintf(stderr, "%s gave (%d,%d,%d,%d), expected (%d,%d,%d,%d)\n",
                device, event.buttons, event.dx, event.dy, event.scroll,
                buttons, dx, dy, scroll);
        failed = 1;
    }
    pending = 0;
}
"""
for name in ("mouse_inject_scroll", "mouse_inject", "usb_mouse_process_report"):
    program += function(usb, name)
program += r"""
static uint8_t port_byte;
#define inb(port) port_byte
"""
program += ps2[ps2.index("static uint8_t s_packet["):ps2.index("static void\nmouse_set_sample_rate")]
program += function(ps2, "ps2_mouse_handler")
program += r"""
static void irq(uint8_t data)
{
    port_byte = data;
    ps2_mouse_handler();
}

#define arch_wmb() ((void)0)
#define printk(...) ((void)0)
#define hv_mouse_send(type, data, size) ((void)(data), assert(0))
static int fb_get_phys_info(uint64_t *phys, uint32_t *w, uint32_t *h, uint32_t *pitch)
{
    *phys = 0; *w = 1024; *h = 768; *pitch = 4096;
    return 1;
}
"""
program += function(bus, "ring_get") + function(bus, "vmbus_recv")
program += hv[hv.index("#define SYNTHHID_VERSION"):hv.index("static const vmbus_guid_t")]
program += hv[hv.index("static vmbus_channel_t *s_ch"):hv.index("static void\nhv_mouse_send")]
program += function(hv, "hv_mouse_report") + function(hv, "hv_mouse_poll")
program += r"""
static void hyperv(uint32_t len, uint16_t x, uint16_t y, uint8_t last)
{
    /* The VMBus payload always rounds up to eight-byte units, including
     * when the mouse sends only buttons and coordinates. */
    struct {
        vmbus_pkt_hdr_t packet;
        pipe_hdr_t pipe;
        synthhid_hdr_t hid;
        uint8_t data[8];
        uint8_t spare[24];
    } wire = {
        .packet = { .type = VMBUS_PKT_DATA_INBAND, .offset8 = 2, .len8 = 5 },
        .pipe = { PIPE_MESSAGE_DATA, sizeof(synthhid_hdr_t) + len },
        .hid = { SYNTH_HID_INPUT_REPORT, len },
        .data = { 5, x, x >> 8, y, y >> 8, last }
    };
    vmbus_ring_t ring = { .write_index = 48 };
    vmbus_channel_t ch = { .in_hdr = &ring, .in_data = (uint8_t *)&wire,
                           .data_len = sizeof wire };
    s_ch = &ch;
    s_ready = 1;
    hv_mouse_poll();
    assert(ring.read_index == ring.write_index);
}

int main(void)
{
    irq(0); /* Wait for the sync bit. */
    irq(0x1d); irq(253); irq(2);
    expect("PS/2", 5, -3, -2, 0);
    s_packet_len = 4; /* IntelliMouse ID 3 */
    for (int z = -128; z <= 127; z++) {
        irq(0x2a); irq(2); irq(253);
        assert(!pending);
        irq(z);
        expect("IntelliMouse", 2, 2, 3, -z);
    }

    uint8_t report[] = { 5, 253, 254, 1 };
    usb_mouse_process_report(report, 2);
    assert(!pending);
    usb_mouse_process_report(report, 3);
    expect("USB boot", 5, -3, -2, 0);
    report[0] |= 0xf8; /* device-specific bits and an extra byte */
    usb_mouse_process_report(report, sizeof report);
    expect("USB boot", 5, -3, -2, 0);

    hyperv(5, 0, 0, 0xff); /* no wheel, nonzero alignment padding */
    expect("Hyper-V", 5, 0, 0, 0);
    hyperv(6, 32767, 32767, 0xff);
    expect("Hyper-V", 5, 1023, 767, -1);
    hyperv(6, 0, 0, 1);
    expect("Hyper-V", 5, -1023, -767, 1);
    hyperv(4, 32767, 32767, 0); /* alignment cannot complete a short report */
    assert(!pending);
    hyperv(5, 16384, 16384, 0);
    expect("Hyper-V", 5, 512, 384, 0);
    return failed;
}
"""
run_host_c(program, "-I", drivers, "-fsanitize=undefined", "-fno-sanitize-recover=all")
print("PS/2, USB boot and Hyper-V mouse checks passed")
