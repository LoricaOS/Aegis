#!/usr/bin/env python3
"""Exercise x86 AP startup commands and idle wakeups on the host."""

from c_source import ROOT, enclosing_block, kernel_function, run_host_c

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

# Replay both ends of the real wakeup path. Logical CPU numbers deliberately
# differ from LAPIC IDs, including a BSP with a nonzero physical ID.
idt = (arch / "idt.c").read_text()
asm = (arch / "isr.asm").read_text()
assert "idt_gate_set(LAPIC_IDLE_WAKE_VECTOR, isr_stub_idle_wake);" in idt
assert "ISR_NOERR 0x31" in asm and "isr_stub_idle_wake:\n    dq isr_0x31" in asm
assert "g_ap_online[0] = 1;" in kernel_function(arch / "smp.c", "smp_percpu_init_bsp")
program = r'''
#include <assert.h>
#include <stddef.h>
#include "lapic.h"
#define MAX_CPUS 2
#define NO_IPI 0xffu
#define LAPIC_ICR_LOW 0x300
#define LAPIC_ICR_HIGH 0x310
#define ICR_DELIVERY_STATUS (1u << 12)
typedef struct { int is_idle; } aegis_task_t;
typedef struct {
    unsigned cpu_id, lapic_id;
    aegis_task_t *idle_task, *current_task;
} percpu_t;
static aegis_task_t idle[] = {{1},{1}}, busy;
static percpu_t g_percpu[] = {{0, 0, idle, idle}, {1, 0x43, idle+1, idle+1}};
static unsigned g_ap_online[] = {1,1}, g_bsp_apic_id = 0x23;
static int s_active = 1, ready = 1, g_ap_sched_enabled = 1;
static unsigned local, flags, icr_busy, reads, writes, dest, eois, yields;
static percpu_t *percpu_self(void) { return &g_percpu[local]; }
static int sched_is_ready(void) { return ready; }
static aegis_task_t *sched_current(void) { assert(ready); return percpu_self()->current_task; }
static unsigned long arch_irq_save(void) { unsigned old = flags; flags = 0; return old; }
static void arch_irq_restore(unsigned long old) { assert(!flags); flags = old; }
static unsigned lapic_read(unsigned reg) {
    assert(!flags && reg == 0x300 && !reads++);
    return icr_busy;
}
static void lapic_write(unsigned reg, unsigned value) {
    assert(!flags && reads == 1 && !icr_busy);
    if (!writes++) {
        assert(reg == 0x310 && value == (dest << 24));
    } else {
        assert(writes == 2 && reg == 0x300 && value == 0x31);
    }
}
void lapic_eoi(void) { assert(!flags && !eois++); }
static void sched_yield_to_next(void) { assert(!flags && eois == 1 && !yields++); }
'''
program += kernel_function(arch / "lapic.c", "arch_wake_idle_cpu")
program += "static void receive(void) " + enclosing_block(idt, "sched_yield_to_next();")
program += r'''
static void send(unsigned cpu, unsigned target) {
    dest = target;
    for (unsigned irq = 0; irq <= 1; irq++) {
        flags = irq << 9;
        reads = writes = 0;
        arch_wake_idle_cpu(cpu);
        assert(flags == (irq << 9) && writes == (target == NO_IPI ? 0u : 2u));
    }
}
static void deliver(unsigned expected) {
    flags = eois = yields = 0;
    receive();
    assert(!flags && eois == 1 && yields == expected);
}
int main(void) {
    send(1, 0x43); send(0, NO_IPI); send(MAX_CPUS, NO_IPI);
    local = 1;
    send(0, 0x23); send(1, NO_IPI);
    icr_busy = ICR_DELIVERY_STATUS;
    send(0, NO_IPI); assert(reads == 1); icr_busy = 0;
    g_bsp_apic_id = 0; send(0, 0);
    g_bsp_apic_id = 0xff; send(0, NO_IPI); g_bsp_apic_id = 0x23;
    s_active = 0; send(0, NO_IPI); s_active = 1;
    g_ap_sched_enabled = 0; send(0, NO_IPI); g_ap_sched_enabled = 1;
    g_ap_online[0] = 0; send(0, NO_IPI); g_ap_online[0] = 1;
    ready = 0; send(0, NO_IPI); deliver(0); ready = 1;
    g_percpu[0].current_task = &busy;
    send(0, NO_IPI);
    local = 0;
    deliver(0); /* A competing timer already took this CPU out of idle. */
    g_percpu[0].current_task = NULL; deliver(0);
    g_percpu[0].current_task = &idle[0]; deliver(1);
}
'''
run_host_c(program, "-I", arch, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all")
print("x86 idle IPI targeting, busy ICR, IRQ state and EOI before idle-only scheduling: ok")

# Exhaust sparse topologies including disabled slots, a high AP, and the BSP.
program = r'''
#include <assert.h>
#include "tlb.h"
#define MAX_CPUS 1024
static uint32_t g_smp_cpu_count, g_cpu_count;
static uint8_t g_ap_online[MAX_CPUS];
static uint64_t g_cpu_cr3[MAX_CPUS];
''' + kernel_function(arch / "tlb.c", "tlb_target_mask") + r'''
int main(void) {
    for (unsigned slots = 2; slots <= TLB_MAX_SHOOTDOWN_CPUS; ++slots) {
        g_smp_cpu_count = slots;
        uint64_t online = 0, match = 0;
        g_cpu_count = 0;
        for (unsigned i = 0; i < 64; ++i) {
            g_ap_online[i] = i < slots && (i % 3 == 0 || i == slots - 1);
            g_cpu_cr3[i] = i % 2 ? 4096 : 8192;
            if (g_ap_online[i]) {
                ++g_cpu_count;
                online |= 1ULL << i;
                if (g_cpu_cr3[i] == 4096) match |= 1ULL << i;
            }
        }
        for (unsigned i = 0; i < slots; ++i) {
            if (!g_ap_online[i]) continue;
            uint64_t other = ~(1ULL << i);
            assert(tlb_target_mask(i, TLB_TARGET_ALL) == (online & other));
            assert(tlb_target_mask(i, 4096) == (match & other));
            assert(tlb_target_mask(i, 8192) == (online & ~match & other));
            assert(!tlb_target_mask(i, 12288));
        }
        g_smp_cpu_count = 0;
        assert(tlb_target_mask(0, TLB_TARGET_ALL) == (online & ~1ULL));
        g_smp_cpu_count = MAX_CPUS;
        assert(tlb_target_mask(0, TLB_TARGET_ALL) == (online & ~1ULL));
    }
}
'''
run_host_c(program, "-I", arch)
print("Sparse TLB targets and full-width fallback: ok")
