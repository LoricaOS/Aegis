#!/usr/bin/env python3
"""Exercise x86 boot modules, ECAM, LAPIC fallback and timekeeping with simulated hardware."""

import os
from pathlib import Path
import re
import subprocess
import tempfile

from c_source import function, run_host_c

ROOT = Path(__file__).resolve().parents[1]
ARCH = ROOT / "kernel/arch/x86_64"

cfg = (ARCH / "fw_cfg.c").read_text()
cfg = re.sub('^#include ".*$', '', cfg, flags=re.M)
cfg, count = re.subn(r'__asm__ volatile \("rep insb"[^;]+;', 'stream(buf, n);', cfg)
assert count == 1
run_host_c(r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
static unsigned char dir[4 + 256 * 64], name[130];
static const unsigned char *cursor;
static unsigned applied;
static void outw(uint16_t port, uint16_t key) {
    assert(port == 0x510);
    if (key == 0) cursor = (const unsigned char *)"QEMU";
    else if (key == 0x19) cursor = dir;
    else { assert(key == 0x21); cursor = name; }
}
static void stream(void *buf, size_t n) {
    assert(n <= 64);
    memcpy(buf, cursor, n);
    cursor += n;
}
static void hostname_set(const char *host, uint32_t n) {
    assert(n == 4 && !strcmp(host, "demo"));
    ++applied;
}
void printk(const char *fmt, ...) { (void)fmt; }
""" + cfg + r"""
static void entry(unsigned i, const char *file, unsigned len) {
    unsigned char *e = dir + 4 + 64*i;
    e[3] = len;
    e[5] = 0x20 + i;
    strcpy((char *)e + 8, file);
}
int main(void) {
    assert(!fw_cfg_single_pci_root());
    fw_cfg_init();
    assert(!applied && !fw_cfg_single_pci_root());
    dir[3] = 2;
    entry(0, "etc/acpi/tables", 1);
    entry(1, "opt/aegis.hostname", 6);
    memcpy(name, "demo\r\n", 6);
    fw_cfg_init();
    assert(applied == 1 && fw_cfg_single_pci_root());
    /* A match must never end the scan before the extra root entry. */
    dir[3] = 3;
    entry(2, "etc/extra-pci-roots", 8);
    fw_cfg_init();
    assert(applied == 2 && !fw_cfg_single_pci_root());
    entry(2, "etc/other", 1);
    fw_cfg_init();
    assert(applied == 3 && fw_cfg_single_pci_root());
    dir[4 + 3*64 - 1] = 'x';
    fw_cfg_init();
    assert(!fw_cfg_single_pci_root());
    dir[4 + 3*64 - 1] = 0;
    dir[3] = 4; /* truncated */
    fw_cfg_init();
    assert(!fw_cfg_single_pci_root());
    dir[3] = 2;
    dir[7] = 0; /* empty ACPI blob */
    fw_cfg_init();
    assert(!fw_cfg_single_pci_root());
    dir[7] = 1;
    dir[2] = 1; /* above the directory cap */
    entry(1, "opt/aegis.hostname", sizeof(name));
    char prefix[3];
    assert(fw_cfg_read_file("opt/aegis.hostname", prefix, 3) == 3);
    assert(!memcmp(prefix, "dem", 3) && cursor == name + sizeof(name));
    assert(!fw_cfg_single_pci_root());
}
""")
print("x86 fw_cfg directory, hostname and extra PCI roots: ok")


pcie = (ARCH / "pcie.c").read_text()
pcie = pcie.replace(function(pcie, "cfg_inl"), """
static uint32_t cfg_inl(uint16_t port) { (void)port; return UINT32_MAX; }
""")
pcie = pcie.replace(function(pcie, "cfg_outl"), """
static void cfg_outl(uint16_t port, uint32_t val) { (void)port; (void)val; }
""")
acpi = (ARCH / "acpi.c").read_text()
lapic = (ARCH / "lapic.c").read_text()

code = r'''
#ifdef NDEBUG
#error "x86 platform host checks require assertions"
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "acpi.h"
#include "arch_vmm.h"
#include "printk.h"
#define ARCH_H
static int single_root;
int fw_cfg_single_pci_root(void) { return single_root; }

static struct __attribute__((packed)) {
    acpi_mcfg_t header;
    acpi_mcfg_alloc_t entry[5];
} mcfg = {
    .header.header = { .signature = {'M', 'C', 'F', 'G'}, .length = sizeof(mcfg) },
    .entry = {
        { .base_address = 0x80000000, .start_bus = 0x20, .end_bus = 0x29 },
        { .base_address = 0x90000000, .segment = 1, .start_bus = 0x2a, .end_bus = 0x2a },
        { .base_address = 0xa0000000, .start_bus = 0x35, .end_bus = 0x30 },
        { .base_address = 0xc0000000, .start_bus = 0xfe, .end_bus = 0xff },
        { .base_address = (1ULL << 52) - 0x100000, .start_bus = 1, .end_bus = 2 },
    },
};

uint64_t g_mcfg_bus_phys[ACPI_MCFG_BUS_COUNT];
int g_mcfg_found;

static uint8_t phys_read8(uint64_t off)
{
    assert(off < sizeof(mcfg));
    return ((const uint8_t *)&mcfg)[off];
}

static uint32_t phys_read32(uint64_t off)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; i++)
        value |= (uint32_t)phys_read8(off + i) << (i * 8);
    return value;
}

static uint64_t phys_read64(uint64_t off)
{
    return phys_read32(off) | (uint64_t)phys_read32(off + 4) << 32;
}

static uint32_t config[4][ACPI_MCFG_BUS_SIZE / sizeof(uint32_t)];
static unsigned mappings;

void *kva_map_mmio(uint64_t phys, uint32_t pages)
{
    static const uint64_t expected[] = {
        0x82000000, 0x82100000, 0x82200000, 0x82300000, 0x82400000,
        0x82500000, 0x82600000, 0x82700000, 0x82800000, 0x82900000,
        0xcfe00000, 0xcff00000,
    };
    assert(pages == 256);
    assert(mappings < sizeof(expected) / sizeof(*expected));
    assert(phys == expected[mappings++]);
    switch (phys) {
    case 0x82000000: return config[0];
    case 0x82900000: return config[1];
    case 0xcfe00000: return NULL;
    case 0xcff00000: return config[2];
    default: return config[3];  /* empty buses */
    }
}

void printk(const char *fmt, ...) { (void)fmt; }

uint8_t g_bsp_apic_id;
uint64_t g_ioapic_addr;
static unsigned scheduled, polled;
static uint8_t current_apic;
static int hyperv;
static uint8_t lapic_id(void) { return current_apic; }
static int hyperv_present(void) { return hyperv; }
static void sched_tick(void) { scheduled++; }
static void timer_bsp_tick(void) { polled++; }
'''
code += "\n".join((function(acpi, "parse_mcfg"), pcie, function(lapic, "lapic_timer_handler")))
code += r'''

/* Use the real boot parser without x86-only inline assembly on arm64 hosts. */
#define ARCH_H
#include "bootinfo.h"
typedef bootinfo_region_t aegis_mem_region_t;
typedef struct {
    uint64_t addr;
    uint32_t pitch, width, height;
    uint8_t bpp, type;
} arch_fb_info_t;
#define printk(...) ((void)0)
#include "arch_mm.c"
#undef printk

int main(void)
{
    /* 17-byte module tags include an empty name, padded to 8-byte alignment.
     * A fourth module must not displace the unaligned firmware image. */
    _Alignas(8) uint32_t info[] = {
        0, 0,
        3, 17, 0x100000, 0x140000, 0, 0,
        3, 17, 0x140000, 0x150000, 0, 0,
        3, 17, 0xffffe123, 0xffffffff, 0, 0,
        3, 17, 0x160000, 0x161000, 0, 0,
        0, 8,
    };
    info[0] = sizeof(info);
    uint64_t phys, size;
    assert(!arch_get_module3(&phys, &size));
    arch_mm_init(info);
    assert(arch_get_module(&phys, &size) && phys == 0x100000 && size == 0x40000);
    assert(arch_get_module2(&phys, &size) && phys == 0x140000 && size == 0x10000);
    assert(arch_get_module3(&phys, &size) && phys == 0xffffe123 && size == 0x1edc);
    const aegis_mem_region_t *reserved = arch_mm_get_reserved_regions();
    assert(arch_mm_reserved_region_count() >= 5);
    assert(reserved[4].base == 0xffffe000 && reserved[4].len == 0x2000);
    puts("MB2 complete");

    memset(config, 0xff, sizeof(config));
    config[0][0] = 0x20001000;
    config[1][0] = 0x20011001;
    config[2][(31u << 15) / 4] = 0x20021002;
    config[2][((31u << 15) | 0x0c) / 4] = 0x00800000;  /* multifunction */
    config[2][((31u << 15) | (7u << 12)) / 4] = 0x20031003;
    parse_mcfg(0);
    pcie_init();
    assert(mappings == 12);
    assert(pcie_device_count() == 4);
    const pcie_device_t *devices = pcie_get_devices();
    assert(devices[0].bus == 0x20 && devices[0].vendor_id == 0x1000);
    assert(devices[1].bus == 0x29 && devices[1].vendor_id == 0x1001);
    assert(devices[2].bus == 0xff && devices[2].vendor_id == 0x1002);
    assert(devices[3].bus == 0xff && devices[3].vendor_id == 0x1003);
    assert(pcie_read32(0, 0, 0, 0) == UINT32_MAX);
    assert(pcie_read32(0x2a, 0, 0, 0) == UINT32_MAX);
    assert(pcie_read32(0xfe, 0, 0, 0) == UINT32_MAX);
    assert(pcie_read32(0xff, 32, 0, 0) == UINT32_MAX);
    assert(pcie_read32(0xff, 31, 8, 0) == UINT32_MAX);
    pcie_write32(0xff, 31, 7, 0xffc, 0x12345678);
    assert(config[2][ACPI_MCFG_BUS_SIZE / 4 - 1] == 0x12345678);
    assert(pcie_read8(0xff, 31, 7, 0xfff) == 0x12);
    pcie_write32(0xff, 31, 7, 0x1000, 0);
    assert(pcie_read32(0xff, 31, 7, 0) == 0x20031003);
    /* The full physical scan above includes nonzero roots. Check the
     * forwarding proof separately with a multifunction root port whose
     * subordinate range includes nested bridges and a second root port. */
    memset(g_mcfg_bus_phys, 0, sizeof(g_mcfg_bus_phys));
    for (unsigned b = 0; b <= 255; ++b)
        g_mcfg_bus_phys[b] = 0x80000000u + (b << 20);
    s_ecam_bus[0] = (void *)config[0];
    s_device_count = 3;
    s_devices[0] = (pcie_device_t){.class_code=6, .vendor_id=0x8086, .device_id=0x29c0};
    s_devices[1] = (pcie_device_t){.class_code=6, .subclass=4, .dev=2, .fn=1};
    s_devices[2] = (pcie_device_t){.class_code=6, .subclass=4, .dev=3};
    uint32_t *port = config[0] + ((2u << 15) | (1u << 12)) / 4;
    uint32_t *other = config[0] + (3u << 15) / 4;
    port[3] = 0x00810000; port[6] = 0x00292000;
    other[3] = 0x00010000; other[6] = 0x00fffe00;
    uint8_t buses[256] = {0};
    assert(!root_bus_ranges(buses));   /* absent or extra root */
    single_root = 1;
    assert(root_bus_ranges(buses));
    for (unsigned b = 0; b < 256; ++b)
        assert(buses[b] == ((b >= 0x20 && b <= 0x29) || b >= 0xfe));
    other[6] = 0; assert(!root_bus_ranges(buses));
    other[6] = 0x00feff00; assert(!root_bus_ranges(buses));
    other[6] = 0x00fffe04; assert(!root_bus_ranges(buses));
    s_devices[2].subclass = 0; assert(!root_bus_ranges(buses));
    s_device_count = 1;
    g_mcfg_bus_phys[3] = 0; assert(!root_bus_ranges(buses));
    puts("ECAM complete");

    g_bsp_apic_id = 7;
    current_apic = 0;
    lapic_timer_handler();    /* an AP with hardware ID 0 must not poll */
    assert(scheduled == 1 && polled == 0);
    current_apic = 7;
    lapic_timer_handler();    /* the BSP polls when there is no I/O APIC */
    assert(scheduled == 2 && polled == 1);
    g_ioapic_addr = 0xfec00000;
    lapic_timer_handler();    /* with normal interrupt routing, the PIT polls */
    assert(scheduled == 3 && polled == 1);
    hyperv = 1;
    lapic_timer_handler();    /* Hyper-V uses LAPIC fallback even with an I/O APIC */
    assert(scheduled == 4 && polled == 2);
    puts("LAPIC complete");
}
'''

with tempfile.TemporaryDirectory(prefix="aegis-x86-platform-") as tmp:
    source = Path(tmp) / "test.c"
    binary = Path(tmp) / "test"
    source.write_text(code)
    subprocess.run([
        os.environ.get("HOSTCC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
        "-I", str(ARCH), "-I", str(ROOT / "kernel/core"), "-I", str(ROOT / "kernel/mm"),
        "-I", str(ROOT / "kernel/drivers"),
        str(source), "-o", str(binary),
    ], check=True, timeout=30)
    output = subprocess.check_output([binary], text=True, timeout=10)
    if output != "MB2 complete\nECAM complete\nLAPIC complete\n":
        raise AssertionError(f"unexpected x86 host output: {output!r}")
print("x86 ECAM ranges and LAPIC fallback identity (simulated firmware and MMIO): ok")

# Drive the real PIT/TSC conversion, replacing the CPU's two hardware reads.
pit = (ARCH / "pit.c").read_text()
clock = pit[pit.index("#define PIT_CHANNEL0"):pit.index("static volatile int s_shutdown")]
clock += "".join(function(pit, name) for name in (
    "arch_get_ticks", "arch_tsc_calibrate", "arch_tsc_hz", "arch_clock_mono_ns"))
clock = re.sub(r'uint32_t eax, ebx, ecx, edx;\s*__asm__ volatile\("cpuid".*?\);',
               'uint32_t edx = 0;', clock, flags=re.S)
code = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
static uint64_t counter;
static uint64_t arch_get_cycles(void) { return counter; }
static void printk(const char *fmt, ...) { (void)fmt; }
""" + clock + r"""
int main(void)
{
    s_ticks = 73;
    arch_tsc_calibrate(0);
    arch_tsc_calibrate(1000000001);
    arch_tsc_calibrate(UINT64_MAX / 100 + 30000000);
    assert(arch_tsc_hz() == 0 && arch_get_ticks() == 73);
    assert(arch_clock_mono_ns() == 730000000);

    const uint64_t rates[] = {100000000, 2400000000, 3000000000, 3000000100, 100000000000};
    const uint64_t days[] = {1, 30, 365, 730};
    for (unsigned i = 0; i < sizeof(rates) / sizeof(*rates); i++) {
        const uint64_t hz = rates[i], start = 9876543210ULL;
        counter = start;
        arch_tsc_calibrate(hz / 100);
        assert(arch_tsc_hz() == hz && arch_clock_mono_ns() == 730000000);
        for (unsigned j = 0; j < sizeof(days) / sizeof(*days); j++) {
            uint64_t boundary = start + days[j] * 86400 * hz + 37 * (hz / 100);
            for (counter = boundary - 1; counter <= boundary + 1; counter++) {
                /* Host-only wide arithmetic gives an independent reference. */
                uint64_t ns = 730000000 + (__uint128_t)(counter - start) * 1000000000 / hz;
                assert(arch_clock_mono_ns() == ns);
                assert(arch_get_ticks() == ns / 10000000 && pit_ticks() == arch_get_ticks());
            }
        }
    }
    puts("TSC complete");
}
"""
assert run_host_c(code, "-O2") == "TSC complete\n"
print("x86 TSC calibration, tick boundaries and long-uptime conversion: ok")

code = r"""
#include <assert.h>
#include <stdint.h>
#define LAPIC_TIMER_CCR 0x390u
static uint64_t sample_start, cycles, tsc;
static uint32_t s_lapic_timer_ticks, ticks, pit;
static int s_lapic_timer_calibrated, out, reads, pauses;
static void outb(int port, int value)
{
    assert(port == 0x43 && value == 0x80 && !(reads & 1));
}
static uint8_t inb(int port)
{
    if (port == 0x61) return out;
    assert(port == 0x42);
    return (65535u - pit) >> ((reads++ & 1) * 8);
}
static uint64_t arch_get_cycles(void) { return sample_start + cycles; }
static uint32_t lapic_read(unsigned reg)
{ assert(reg == LAPIC_TIMER_CCR); return UINT32_MAX - ticks; }
static void arch_tsc_calibrate(uint64_t val) { tsc = val; }
static void arch_pause(void) { ++pauses; ++pit; }
""" + function(lapic, "lapic_finish_sample") + r"""
int main(void)
{
    assert(!lapic_finish_sample() && !reads);
    sample_start = 42;
    pit = 23864;
    ticks = 1250000;
    cycles = 94000000;
    out = 0x21; /* expired even if the count subsequently wrapped */
    assert(!lapic_finish_sample() && !s_lapic_timer_calibrated);
    out = 0;    /* gate closed */
    assert(!lapic_finish_sample());
    out = 1;
    ticks = UINT32_MAX;
    assert(!lapic_finish_sample());
    ticks = 1250000;
    cycles = UINT64_MAX;
    assert(!lapic_finish_sample());
    cycles = 94000000;
    assert(!tsc && !s_lapic_timer_calibrated);
    assert(lapic_finish_sample() && !pauses && s_lapic_timer_calibrated);
    assert(tsc == 46999291 && s_lapic_timer_ticks == 624991);
    pit = 11930; ticks /= 2; cycles /= 2;
    assert(lapic_finish_sample() && pauses == 2);
    assert(tsc == 46999291 && s_lapic_timer_ticks == 624991);
}
"""
run_host_c(code, "-O2")
print("x86 concurrent PIT, TSC and LAPIC measurement and expiry fallback: ok")
