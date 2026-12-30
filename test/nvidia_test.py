#!/usr/bin/env python3
"""Run the GB205 probe and display sampler against simulated PCI and MMIO."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

from c_source import ROOT

ARCH = """
#pragma once
#include <stdint.h>
uint64_t arch_clock_mono_ns(void);
void arch_pause(void);
unsigned long arch_irq_save(void);
void arch_irq_restore(unsigned long);
"""

HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>

static uint32_t fake_read(volatile uint32_t *base, uint32_t off);
#define nv_rd fake_read
#include "nvidia/device.c"
#include "nvidia/display.c"

#define BAR0 0xc0000000ull
#define BAR1 0x240000000ull
#define BLANK_NS 5000000000ull
static uint32_t regs[0x700000 / 4];
static unsigned char mapped[sizeof(regs) / 4096];
static pcie_device_t card;
static int cards, virtio, frozen, stopped;
static uint16_t command;
static unsigned long irqs;
static uint64_t fb_addr, now, timer;
static uint64_t failed_map;
static uint32_t pixel_clock;
int fb_available;

int pcie_device_count(void) { return cards; }
const pcie_device_t *pcie_get_devices(void) { return &card; }
uint16_t pcie_read16(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off)
{
    assert(bus == card.bus && dev == card.dev && fn == card.fn && off == 4);
    return command;
}
void pcie_write32(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off, uint32_t val)
{
    assert(bus == card.bus && dev == card.dev && fn == card.fn && off == 4);
    assert(val == (command ^ 2u));  /* memory decode only, including rollback */
    command = val;
}
uint32_t pcie_read32(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off)
{
    assert(bus == card.bus && dev == card.dev && fn == card.fn && off == 0x2c);
    return 0x56781234;
}

void *kva_map_mmio(uint64_t pa, uint32_t pages)
{
    uint64_t off = pa - BAR0;
    assert((command & 2) && !(off % 4096) && off < sizeof(regs));
    assert(pages && pages <= (sizeof(regs) - off) / 4096);
    if (pa == failed_map)
        return NULL;
    memset(mapped + off / 4096, 1, pages);
    return regs + off / 4;
}

void kva_unmap_keep_frames(void *base, uint64_t pages)
{
    size_t off = ((uint32_t *)base - regs) * 4;
    assert(!(off % 4096) && off < sizeof(regs) && pages <= (sizeof(regs) - off) / 4096);
    memset(mapped + off / 4096, 0, pages);
}

int virtio_gpu_active(void) { return virtio; }
int fb_get_phys_info(uint64_t *addr, uint32_t *w, uint32_t *h, uint32_t *pitch)
{
    if (!fb_available) return 0;
    *addr = fb_addr;
    *w = 1920;
    *h = 1080;
    *pitch = 1920 * 4;
    return 1;
}
void printk(const char *fmt, ...) { (void)fmt; }
unsigned long arch_irq_save(void) { unsigned long old = irqs; irqs = 0; return old; }
void arch_irq_restore(unsigned long flags) { irqs = flags; }
void tlb_poll_incoming(void) { assert(0); }
uint64_t arch_clock_mono_ns(void) { return now += 2000; }
void arch_pause(void) { now += 2000; }

static uint32_t fake_read(volatile uint32_t *base, uint32_t off)
{
    uint32_t reg = (base - regs) * 4 + off;
    assert(!(reg % 4) && reg < sizeof(regs) && mapped[reg / 4096]);
    if (reg == 0x9410) return timer >> 32;
    if (reg == 0x9400) {
        uint32_t low = timer;
        if (!stopped) timer += 32;
        return low;
    }
    /* Y latches X. One 2 us step is exactly 297 or 594 pixels. */
    static uint64_t pixels;
    if ((reg & ~0x1800u) == 0x616330) {
        pixels = frozen ? 0 : (now - BLANK_NS) * pixel_clock / 1000000000;
        return (1121 + pixels / 2200) % 1125;
    }
    if ((reg & ~0x1800u) == 0x616334) return pixels % 2200;
    return regs[reg / 4];
}

/* Progressive 1920x1080. The last active scanline is 1120. */
static void set_mode(unsigned head)
{
    uint32_t *armed = &regs[(0x68a000 + 0x800 * head) / 4];
    armed[0x0c / 4] = pixel_clock;
    armed[0x64 / 4] = (1125u << 16) | 2200;
    armed[0x68 / 4] = (4u << 16) | 43;
    armed[0x6c / 4] = (40u << 16) | 191;
    armed[0x70 / 4] = (1120u << 16) | 2111;
}

static void reset(uint32_t hz)
{
    nv = (struct nv_device){0};
    memset(mapped, 0, sizeof(mapped));
    memset(regs, 0, sizeof(regs));
    card = (pcie_device_t){
        .vendor_id = 0x10de, .device_id = 0x2f04, .class_code = 3,
        .bus = 3, .dev = 2, .fn = 0, .bar = {BAR0, BAR1},
    };
    command = 1;
    cards = irqs = fb_available = 1;
    virtio = frozen = stopped = 0;
    fb_addr = BAR1 + 0x200000;
    failed_map = 0;
    regs[0] = 0x1b5000a1;
    timer = 0x123400000000ull;
    now = BLANK_NS;
    pixel_clock = hz * 2200 * 1125;
    set_mode(2);
}

static void no_adapter(void)
{
    struct nvidia_info s;
    nvidia_init();
    assert(!nvidia_read(&s) && command == 1 && !mapped[0] && !mapped[9]);
}

static void no_timing(int owns_fb)
{
    struct nvidia_info s;
    nvidia_init();
    assert(nvidia_read(&s) && s.timer_running && !s.timing);
    assert(s.framebuffer == owns_fb && !mapped[0x616] && !mapped[0x68a]);
}

static void check_mode(unsigned hz)
{
    struct nvidia_info s;
    reset(hz);
    nvidia_init();
    /* Cross line 1124 -> 0 between the two samples, 58 and 60 us after
     * blank at 60 Hz or 28 and 30 us at 120 Hz. Both finish mid-line. */
    now = BLANK_NS + (hz == 60 ? 56000 : 26000);
    assert(nvidia_read(&s) && irqs && command == 3 && !mapped[0]);
    assert(s.bus == 3 && s.dev == 2 && !s.fn && s.subsystem == 0x56781234);
    assert(s.boot0 == 0x1b5000a1 && s.timer_running && s.framebuffer && s.timing);
    assert(s.head == 2 && s.width == 1920 && s.height == 1080);
    assert(s.htotal == 2200 && s.vtotal == 1125 && s.vblank_start == 1121);
    assert(s.refresh_millihz == hz * 1000 && s.pixel_hz == pixel_clock);
    assert(s.scanline == 0 && s.vblank_ns == BLANK_NS);

    /* Roll over between low and high words of the second timestamp. */
    timer = 0x1234ffffffd0ull;
    irqs = 0;
    assert(nvidia_read(&s) && !irqs && s.timer_running && s.timer == 0x123500000010ull);
    stopped = 1;
    assert(nvidia_read(&s) && !s.timer_running && s.timing);
    stopped = 0;
    frozen = 1;
    assert(nvidia_read(&s) && s.timer_running && !s.timing);
    frozen = 0;
    assert(nvidia_read(&s) && s.timing && s.vblank_ns == BLANK_NS);
    regs[(0x68b000 + 0x0c) / 4] /= 2;
    assert(nvidia_read(&s) && !s.timing);
}

int main(void)
{
    reset(60); cards = 0; no_adapter();
    reset(60); card.vendor_id = 0x1234; no_adapter();
    reset(60); card.device_id = 0x2f05; no_adapter();
    reset(60); card.class_code = 4; no_adapter();
    reset(60); regs[0] = 0x1b4000a1; no_adapter();
    reset(60); failed_map = BAR0; no_adapter();
    reset(60); failed_map = BAR0 + 0x68a000; no_timing(1);
    reset(60); failed_map = BAR0 + 0x616000; no_timing(1);
    reset(60); fb_available = 0; no_timing(0);
    reset(60); virtio = 1; no_timing(0);
    reset(60); fb_addr = BAR1 - 4096; no_timing(0);
    reset(60); fb_addr = BAR1 + (256ull << 20) - 4096; no_timing(0);
    reset(60); frozen = 1; no_timing(1);
    reset(60); set_mode(0); no_timing(1);  /* ambiguous scanout */
    reset(60); regs[(0x68b000 + 0x70) / 4]--; no_timing(1);  /* wrong width */
    reset(60); regs[(0x68b000 + 0x08) / 4] = 1; no_timing(1);  /* interlaced */
    reset(60); regs[(0x68b000 + 0x08) / 4] = 0xbadf0000; no_timing(1);
    /* CA7D applies the 1000 / 1001 factor before rounding the refresh.
     * A missing PTIMER mapping must not disable the independent raster. */
    reset(60);
    failed_map = BAR0 + 0x9000;
    regs[(0x68b000 + 0x0c) / 4] |= 0x80000000;
    pixel_clock = 148351648;
    nvidia_init();
    struct nvidia_info s;
    assert(nvidia_read(&s) && s.timing && !s.timer_running);
    assert(s.pixel_hz == pixel_clock && s.refresh_millihz == 59940);
    check_mode(60);
    check_mode(120);
}
"""

with tempfile.TemporaryDirectory(prefix="aegis-nvidia-") as tmp:
    tmp = Path(tmp)
    (tmp / "arch.h").write_text(ARCH)
    (tmp / "test.c").write_text(HARNESS)
    command = shlex.split(os.environ.get("HOSTCC", "cc"))
    command += [
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-DCONFIG_PCI=1",
        "-DCONFIG_NVIDIA=1", "-fsanitize=undefined", "-fno-sanitize-recover=all",
        f"-I{tmp}", "-Ikernel/arch/x86_64", "-Ikernel/core", "-Ikernel/drivers",
        "-Ikernel/mm", str(tmp / "test.c"), "-o", str(tmp / "test"),
    ]
    subprocess.run(command, cwd=ROOT, check=True)
    subprocess.run([str(tmp / "test")], check=True, timeout=10)

print("NVIDIA GB205 probe, PTIMER rollover, scanout selection and vblank timing passed")
