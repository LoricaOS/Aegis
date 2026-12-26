#!/usr/bin/env python3
"""Check VMA lock waiters service pending TLB requests with IRQs disabled."""

from c_source import kernel_function, run_host_c

program = r'''
#include <assert.h>
#include <stdio.h>
typedef unsigned long irqflags_t;
typedef int spinlock_t;
struct aegis_process { spinlock_t op_lock; };
static struct aegis_process proc;
static struct aegis_process *vma_hdr(struct aegis_process *p) { return p; }
static irqflags_t flags;
static unsigned tries, polls, busy;

static irqflags_t arch_irq_save(void) {
    irqflags_t saved = flags;
    flags = 0;
    return saved;
}
static int spin_trylock(spinlock_t *lock) {
    assert(lock == &proc.op_lock && flags == 0 && !*lock);
    assert(tries == polls && tries <= busy);
    if (tries++ < busy) return 0;
    *lock = 1;
    return 1;
}
static void tlb_poll_incoming(void) {
    assert(flags == 0 && !proc.op_lock && tries == polls + 1);
    polls++;
}
static void arch_pause(void) {}
static void spin_unlock_irqrestore(spinlock_t *lock, irqflags_t saved) {
    assert(lock == &proc.op_lock && *lock == 1 && flags == 0);
    *lock = 0;
    flags = saved;
}
'''
for name in ("vma_op_lock", "vma_op_unlock"):
    program += kernel_function("kernel/mm/vma.c", name)
program += r'''
static void check(irqflags_t initial, unsigned retries) {
    busy = retries;
    tries = polls = 0;
    flags = initial;
    irqflags_t saved = vma_op_lock(&proc);
    assert(saved == initial && !flags && proc.op_lock);
    assert(tries == retries + 1 && polls == retries);
    vma_op_unlock(&proc, saved);
    assert(flags == initial && !proc.op_lock);
    printf("%lx %u\n", flags, polls);
}
int main(void) {
    check(0x202, 0);
    check(0, 1);
    check(0x202, 7);
}
'''

output = run_host_c(program)
assert output.splitlines() == ["202 0", "0 1", "202 7"], output
print("VMA lock retries, TLB polling and IRQ restoration: PASS")
