#!/usr/bin/env python3
"""Exercise the real ticket wait and x86 polling path with a delayed request."""

from c_source import ROOT, kernel_function, run_host_c

program = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

/* Model privileged operations. The remote owner releases its ticket only
 * after the local CPU services its pending request with interrupts off. */
#define ARCH_H
static unsigned long flags;
static unsigned pauses, acks;
static volatile uint64_t s_pending;
static unsigned long arch_irq_save(void) {
    unsigned long saved = flags;
    flags &= ~0x200UL;
    return saved;
}
static void arch_irq_restore(unsigned long saved) { flags = saved; }
static void arch_pause(void) {
    assert(++pauses < 8);
    if (pauses == 3) s_pending = 1;
}
#include "spinlock.h"
static spinlock_t lock;
static void tlb_service_incoming(void) {
    assert(!(flags & 0x200) && s_pending && !acks);
    assert(lock.owner == UINT16_MAX && lock.next == 1);
    s_pending = 0;
    acks++;
    spin_unlock(&lock);
}
'''
program += kernel_function("kernel/arch/x86_64/tlb.c", "tlb_poll_incoming")
program += r'''
static void check(unsigned long initial, int save) {
    flags = initial;
    acks = pauses = 0;
    lock.owner = lock.next = UINT16_MAX;
    spin_lock(&lock);  /* remote owner takes the last ticket before wrap */
    assert(!pauses && !acks && lock.next == 0);
    if (save) {
        irqflags_t saved = spin_lock_irqsave(&lock);
        assert(saved == initial && !(flags & 0x200));
        spin_unlock_irqrestore(&lock, saved);
    } else {
        spin_lock(&lock);
        spin_unlock(&lock);
    }
    assert(acks == 1 && !s_pending && flags == initial);
    assert(lock.owner == 1 && lock.next == 1);
}
int main(void) {
    check(0x002, 1);
    check(0x202, 1);
    check(0x202, 0);
    puts("ok");
}
'''
assert run_host_c(program, "-O2", "-I", ROOT / "kernel/core",
                  "-I", ROOT / "kernel/arch/x86_64") == "ok\n"
print("Ticket lock shootdown progress, ticket wrap and IRQ state: PASS")
