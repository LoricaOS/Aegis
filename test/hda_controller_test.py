#!/usr/bin/env python3
"""Exercise HDA reset, late SDIN responses and Ryzen DMA setup with fake MMIO."""

from c_source import ROOT, function, run_host_c


driver = (ROOT / "kernel/drivers/hda.c").read_text()
program = driver[driver.index("#define HDA_GCAP"):driver.index("#define ICIS_ICB")]
program += r"""
#include <assert.h>
#include <stdio.h>
#include "pcie.h"

static volatile uint8_t *s_mmio;
static uint32_t s_sd_base;
static uint64_t now, low, high;
static uint32_t command, misc, gctl;
static uint16_t stale, gcap;
static unsigned freeze, blocked, maps, resets, warnings, snoop_writes;
static pcie_device_t dev;
#define printk(...) ((void)++warnings)

static uint64_t arch_tsc_hz(void) { return 2500000000ULL; }
static uint64_t arch_get_cycles(void) { return now * 2500; }
static void arch_pause(void) { now++; }

uint32_t pcie_read32(uint8_t b, uint8_t d, uint8_t f, uint16_t off)
{
    assert(b == 4 && d == 0 && f == 6);
    if (off == 4) return command;
    assert(dev.vendor_id == 0x1022 && dev.device_id == 0x15e3 && off == 0x40);
    return misc;
}

void pcie_write32(uint8_t b, uint8_t d, uint8_t f, uint16_t off, uint32_t value)
{
    assert(b == 4 && d == 0 && f == 6);
    if (off == 4) {
        assert(value == 0x407);  /* preserve command and leave W1C status alone */
        if (!blocked) command = value;
    } else {
        assert(off == 0x40 && value == 0x53fa3c88);
        snoop_writes++;
        misc = value;
    }
}

static volatile uint8_t *map_mmio(uint64_t addr, uint32_t pages)
{
    assert(addr == 0x110000000ULL && pages == 4);
    maps++;
    return (volatile uint8_t *)&gctl;
}

static void w16(uint32_t reg, uint16_t value)
{
    assert(reg == 0xe && gctl == 1);
    stale &= ~value;
}

static void w32(uint32_t reg, uint32_t value)
{
    assert(reg == 8 && value == resets);
    if (++resets == freeze) return;
    gctl = value;
    if (!value) low = now;
    else high = now;
}

static uint32_t m32(uint32_t reg) { assert(reg == 8); return gctl; }

static uint16_t m16(uint32_t reg)
{
    if (reg == 0) return gcap;
    assert(reg == 0xe && resets == 2 && gctl == 1);
    /* Late codec on SDIN 2. Bit 15 is reserved and bit 0 was stale. */
    return stale | 0x8000 | (high - low >= 100 && now - high >= 540 ? 4 : 0);
}
"""
for name in ("hda_delay_us", "hda_set_crst", "controller_up"):
    program += function(driver, name)
program += r"""
static void setup(void)
{
    dev = (pcie_device_t){ .vendor_id = 0x1022, .device_id = 0x15e3,
                          .bus = 4, .fn = 6, .bar = { 0x110000000ULL } };
    command = 0xe0010401;
    misc = 0x53fd3c88;
    gctl = stale = 1;
    gcap = 0x2301;
    now = low = high = 0;
    freeze = blocked = maps = resets = warnings = snoop_writes = 0;
}

int main(void)
{
    setup();
    assert(controller_up(&dev) == 4 && s_sd_base == 0xe0);
    assert(snoop_writes == 1 && misc == 0x53fa3c88 && !warnings);
    setup();
    dev.vendor_id = 0x1002;
    dev.device_id = 0x1637;
    assert(controller_up(&dev) == 4 && !snoop_writes);
    for (unsigned phase = 1; phase <= 2; ++phase) {
        setup();
        freeze = phase;
        assert(!controller_up(&dev) && resets == phase && warnings);
    }
    setup();
    gcap = 0x0301;  /* input streams only */
    assert(!controller_up(&dev));
    setup();
    blocked = 1;
    assert(!controller_up(&dev) && !maps);
    setup();
    dev.bar[0] = 0;
    assert(!controller_up(&dev) && !maps);
    puts("HDA reset timing, codec discovery, AMD snoop and failure paths PASS");
}
"""
print(run_host_c(program, "-I" + str(ROOT / "kernel/arch/x86_64")), end="")
