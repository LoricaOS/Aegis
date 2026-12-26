#!/usr/bin/env python3
"""Check real boot diagnostics through printk's serial and kernel log paths."""

from pathlib import Path
import tempfile

from c_source import ROOT, kernel_function, run_host_c


def diagnostic(path, prefix):
    """Exercise the driver's format and arguments without probing hardware."""
    source = (ROOT / path).read_text()
    start = source.index(prefix)
    return source[start:source.index(");", start) + 2]


arch = r'''
#pragma once
#include <stdio.h>
#define arch_irq_save() 0
#define arch_irq_restore(flags) ((void)(flags))
#define arch_pause() ((void)0)
#define arch_disable_irq() ((void)0)
#define arch_halt() ((void)0)
#define vga_available 0
#define vga_write_string(s) ((void)(s))
#define serial_write_string(s) fputs(s, stdout)
'''

program = r'''
#include "printk.c"
#include "vmbus.h"
int fb_available;
void fb_write_string(const char *s) { (void)s; }
void fb_putchar(char c) { (void)c; }
uint8_t lapic_id(void) { return 0; }
uint64_t pit_ticks(void) { return 0; }
static uint32_t avs_regs[0x200 / 4 + 1];
#define arch_dmap(phys) avs_regs
#include "pi5_thermal.c"
void rp1_fan_set(uint32_t duty) { (void)duty; }
''' + kernel_function("kernel/drivers/vmbus.c", "log_guid") + r'''
int main(void)
{
    /* Obtain an independent rendering of the address from the host. */
    struct { uint32_t magic, refcount; } table = {0xabcd, 23}, *t = &table;
    printf("%lx\n", (unsigned long)(uintptr_t)t);

    const vmbus_guid_t guid = {{0xd9,0x63,0x61,0xba,0xa1,0x04,0x29,0x4d,
                                0xb6,0x05,0x72,0xe2,0xff,0xb1,0xdc,0x7f}};
    log_guid("storvsc", &guid);
    int r0 = 0, r1 = -5;
    uint8_t s0[512] = {[510] = 0xa, [511] = 0}, s1[] = "EFI PART";
''' + diagnostic("kernel/arch/arm64/main.c", 'printk("[NATIVE] nvme0 LBA0') + r'''
    enum { ETH_PHY_ADDR = 1 };
    uint16_t id1 = 0x123, id2 = 0x4, bmsr = 0x24;
''' + diagnostic("kernel/arch/arm64/native/rp1.c", 'pr_dbg("[RP1] eth: PHY@') + r'''
    printk("%02x %04x %x %u %%\n", 0x1234u, 0u, 0xbu, 7u);
    /* Check the fields following the pointer against the actual object. */
    const char *who = "ref";
    enum { FD_TABLE_POISON = 1 };
''' + diagnostic("kernel/fs/fd_table.c", 'printk("[FDTABLE] FAIL:') + r'''
    avs_regs[AVS_RO_TEMP_STATUS / 4] = AVS_TEMP_VALID | 819; /* -450 mC */
    pi5_thermal_report();
    pi5_fan_governor();
    avs_regs[AVS_RO_TEMP_STATUS / 4] = AVS_TEMP_VALID | 736; /* 45200 mC */
    pi5_fan_governor();
    avs_regs[AVS_RO_TEMP_STATUS / 4] = AVS_TEMP_VALID | 821; /* -1550 mC */
    pi5_thermal_report();
    pi5_fan_governor();
    char log[512];
    fwrite(log, 1, klog_read(log, sizeof(log)), stdout);
}
'''

with tempfile.TemporaryDirectory() as tmp:
    (Path(tmp) / "arch.h").write_text(arch)
    kernel = ROOT / "kernel"
    output = run_host_c(program, "-DAEGIS_DEBUG", "-I", tmp, "-I", kernel / "core",
                        "-I", kernel / "drivers", "-I", kernel / "arch/x86_64",
                        "-I", kernel / "arch/arm64/native")

address, output = output.split("\n", 1)
expected = (
    "[VMBUS] storvsc ba6163d9-04a1-4d29-b605-72e2ffb1dc7f\n"
    "[NATIVE] nvme0 LBA0 read=0 sig=0a00 (want 55aa) | LBA1 read=-5 hdr=EFI PART (want EFI PART)\n"
    "[RP1] eth: PHY@1 id=0x01230004 BMSR=0x24 link=1 autoneg_done=1\n"
    "1234 0000 b 7 %\n"
    f"[FDTABLE] FAIL: ref on a corrupt table at 0x{address} (magic=0xabcd refcount=23)\n"
    "[TEMP] SoC -0.4 C\n"
    "[FAN] SoC -0.4 C -> step 0 duty 0%\n"
    "[FAN] SoC 45.2 C -> step 1 duty 40%\n"
    "[TEMP] SoC -1.5 C\n"
    "[FAN] SoC -1.5 C -> step 0 duty 0%\n"
)
assert output == expected * 2, output
print("printk serial and kernel log diagnostics: ok")
