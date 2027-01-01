#!/usr/bin/env python3
"""Drive the futex pool through nested waits, cross-process wakes and reuse."""
import re

from c_source import ROOT, run_host_c

source = r'''
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include "kernel/limits.h"
#include "kernel/syscall/futex.h"

typedef int spinlock_t, irqflags_t;
#define SPINLOCK_INIT 0
static int spin_lock_irqsave(int *lock) { assert(!*lock); return *lock = 1; }
static void spin_unlock_irqrestore(int *lock, int f) { assert(*lock && f); *lock = 0; }
typedef struct { uint64_t sleep_deadline; int wakes; } aegis_task_t;
static struct { uint64_t pml4_phys; } process;
static aegis_task_t tasks[AEGIS_FUTEX_MAX_WAIT];
static unsigned depth;
static uint32_t a, b;
#define current_proc() (&process)
#define sched_current() (&tasks[depth])
#define user_ptr_valid(p,n) ((p) == (uintptr_t)&a || (p) == (uintptr_t)&b)
#define user_ptr_readable user_ptr_valid
#define copy_from_user(d,s,n) (memcpy(d,s,n), 0)
#define COPY_FROM_USER(d,p) memcpy((d),(void *)(p),sizeof(*(d)))
#define SYS_ERR(e) (-(uint64_t)(e))
typedef struct { aegis_task_t *task; } waitq_entry_t;
static int g_realtime_waitq;
static void waitq_add(int *q, waitq_entry_t *w) { (void)q; (void)w; assert(0); }
#define waitq_remove waitq_add
#define arch_clock_gettime(s,n) (*(s) = *(n) = 0)
#define arch_get_ticks() 1
#define arch_clock_mono_ns() 1
static int pending;
static int signal_check_pending(void) { return pending; }
static void sched_block(void);
static void sched_wake(aegis_task_t *t) { assert(!t->wakes++); }
'''
source += re.sub(r"(?m)^#include.*$", "", (ROOT / "kernel/syscall/futex.c").read_text())
source += r'''
#define A ((uintptr_t)&a)
#define B ((uintptr_t)&b)
static uint64_t wait_one(void) { return sys_futex(A, FUTEX_WAIT_BITSET, 0, 0, 0, 2); }
static void sched_block(void) {
    assert(!futex_lock && depth < FUTEX_MAX_WAIT && s_pool_end == depth + 1);
    uint64_t mm = process.pml4_phys;
    unsigned half = FUTEX_MAX_WAIT / 2;
    if (depth == half - 1) {
        assert(wait_one() == SYS_ERR(ENOMEM)); /* per-address-space ceiling */
        assert(futex_wake_addr(A, 1, mm) == 1 && tasks[0].wakes);
        assert(wait_one() == SYS_ERR(ENOMEM)); /* still charged until release */
        process.pml4_phys = 2;
    }
    if (++depth < FUTEX_MAX_WAIT) {
        assert(wait_one() == 0);
    } else {
        process.pml4_phys = 3;
        assert(wait_one() == SYS_ERR(ENOMEM)); /* global ceiling */
        assert(!futex_wake_addr(A, UINT32_MAX, 3));
        assert(!futex_wake_mask(A, UINT32_MAX, 2, 1));
        assert(futex_wake_addr(A, UINT32_MAX, 1) == (int)half - 1);
        assert(!tasks[half].wakes);
        process.pml4_phys = 2;
        assert(sys_futex(A, FUTEX_REQUEUE, 1, half, B, 0) == half);
        assert(tasks[half].wakes && !tasks[half + 1].wakes);
        assert(futex_wake_addr(B, UINT32_MAX, 2) == (int)half - 1);
        assert(!futex_wake_addr(A, UINT32_MAX, 2));
    }
    --depth;
    process.pml4_phys = mm;
    assert(s_pool_end == depth + 1 && tasks[depth].wakes == 1);
}

int main(void) {
    process.pml4_phys = 1;
    for (int pass = 0; pass < 3; ++pass) {
        memset(tasks, 0, sizeof(tasks));
        assert(!wait_one());
        assert(!s_pool_end && !depth && !futex_lock);
        pending = 1;
        assert(wait_one() == SYS_ERR(EINTR) && !s_pool_end);
        pending = 0;
        assert(!futex_wake_addr(A, 1, 1));
    }
    /* A hole below a high waiter must be reused and leave the high
     * waiter live until its owner completes. */
    s_pool_end = FUTEX_MAX_WAIT;
    futex_waiter_t *last = &s_pool[s_pool_end - 1];
    tasks[0].wakes = 0;
    *last = (futex_waiter_t){.task=tasks, .mm=1, .addr=A, .mask=2, .in_use=1};
    pending = 1;
    assert(wait_one() == SYS_ERR(EINTR));
    assert(s_pool_end == FUTEX_MAX_WAIT && futex_wake_addr(A, 1, 1) == 1);
    assert(last->woken && tasks[0].wakes == 1 && !futex_lock);
}
'''
run_host_c(source, "-O2")
print("futex wait, quota, wake, requeue and reuse checks passed")
