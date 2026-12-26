#!/usr/bin/env python3
"""Exercise x86 AP startup commands on the host and check the SMP call site."""

from c_source import ROOT, kernel_function, run_host_c

arch = ROOT / "kernel/arch/x86_64"
program = r'''
#include <stdio.h>
#include "lapic.h"

static void lapic_startup_write(uint8_t dest, uint32_t command) {
    printf("write %02x %08x\n", (unsigned)dest, (unsigned)command);
}
static void lapic_startup_delay_us(uint32_t us) {
    printf("delay %u\n", (unsigned)us);
}
''' + kernel_function(arch / "lapic.c", "lapic_start_ap") + r'''
int main(void) {
    lapic_start_ap(0x07, 0x08);
    lapic_start_ap(0xa2, 0x93);
}
'''

trace = run_host_c(program, "-I", arch).splitlines()
expected = []
for dest, vector in (("07", "08"), ("a2", "93")):
    expected.extend([f"write {dest} 0000c500", "delay 10000",
                     f"write {dest} 00008500", f"write {dest} 000046{vector}",
                     "delay 300", f"write {dest} 000046{vector}"])
assert trace == expected, (trace, expected)

smp = kernel_function(arch / "smp.c", "smp_start_aps")
assert "started[MAX_CPUS]" not in smp
assert "lapic_start_ap(apic_id, 0x08)" in smp
poll = smp.split("while (!g_ap_online[i]", 1)[1].split("if (g_ap_online[i])", 1)[0]
assert "tlb_poll_incoming();" in poll

print("x86 INIT-SIPI-SIPI host trace and SMP call-site source checks: ok")
