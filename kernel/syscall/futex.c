/* kernel/syscall/futex.c — futex WAIT/WAKE implementation */
#include "futex.h"
#include "sched.h"
#include "proc.h"      /* current_proc()->pml4_phys — the futex address-space key */
#include "syscall_util.h"
#include "uaccess.h"
#include "../mm/uaccess_user.h"
#include "arch.h"
#include "waitq.h"
#include "spinlock.h"
#include "signal.h"
#include "../limits.h"
#include "../include/aegis_errno.h"

/* Value single-sourced in limits.h (AEGIS_FUTEX_MAX_WAIT). */
#define FUTEX_MAX_WAIT AEGIS_FUTEX_MAX_WAIT

typedef struct {
    aegis_task_t *task;
    uint64_t      addr;
    uint64_t      mm;      /* address-space key (process pml4_phys): a futex VA is
                            * per-address-space, so two processes' private futexes
                            * at the SAME user VA (e.g. libc's fixed-VA malloc/stdio
                            * locks) are DIFFERENT futexes. Matching addr alone made
                            * one process's FUTEX_WAKE wake another's waiter, which
                            * re-blocked → the intended waiter hung. Threads of one
                            * process share pml4_phys, so they still match. */
    uint8_t       in_use;
    uint8_t       woken;   /* set by the waker; cleared ONLY by the owning waiter */
    uint32_t      mask;
} futex_waiter_t;

static futex_waiter_t s_pool[FUTEX_MAX_WAIT];
/* Exclusive upper bound on occupied slots, under futex_lock. Woken
 * waiters count until they release their own slot. */
static uint32_t s_pool_end;

static spinlock_t futex_lock = SPINLOCK_INIT;

/* With futex_lock held, visit each matching waiter once. Wake the first
 * wake_n, then move at most requeue_n more (musl condvar handoff). Only
 * the owner frees its slot: a woken task may not have run yet. */
static int futex_wake_locked(uint64_t addr, uint64_t mm, uint32_t wake_n,
                             uint64_t addr2, uint32_t requeue_n, uint32_t mask)
{
    int affected = 0;
    for (uint32_t i = 0; i < s_pool_end && (wake_n || requeue_n); i++) {
        futex_waiter_t *w = &s_pool[i];
        if (!w->in_use || w->woken || w->addr != addr || w->mm != mm ||
            !(w->mask & mask))
            continue;
        if (wake_n) {
            w->woken = 1;
            sched_wake(w->task);
            wake_n--;
        } else {
            w->addr = addr2;
            requeue_n--;
        }
        affected++;
    }
    return affected;
}

static int futex_wake_mask(uint64_t addr, uint32_t count, uint64_t mm, uint32_t mask)
{
    irqflags_t fl = spin_lock_irqsave(&futex_lock);
    int woken = futex_wake_locked(addr, mm, count, 0, 0, mask);
    spin_unlock_irqrestore(&futex_lock, fl);
    return woken;
}

int futex_wake_addr(uint64_t addr, uint32_t count, uint64_t mm)
{
    return futex_wake_mask(addr, count, mm, UINT32_MAX);
}

uint64_t sys_futex(uint64_t addr, uint64_t op, uint64_t val,
                   uint64_t timeout, uint64_t addr2, uint64_t val3)
{
    uint32_t cmd = (uint32_t)op & ~(uint32_t)FUTEX_PRIVATE_FLAG;
    int wall = cmd == (FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME);
    if (wall) cmd = FUTEX_WAIT_BITSET;
    int waiting = cmd == FUTEX_WAIT || cmd == FUTEX_WAIT_BITSET;
    int compare = waiting || cmd == FUTEX_CMP_REQUEUE;
    uint32_t mask = UINT32_MAX;
    if (cmd == FUTEX_WAIT_BITSET || cmd == FUTEX_WAKE_BITSET) {
        mask = (uint32_t)val3;
        if (!mask) return SYS_ERR(EINVAL);
    }
    if (compare ? !user_ptr_readable(addr, sizeof(uint32_t))
                : !user_ptr_valid(addr, sizeof(uint32_t)))
        return SYS_ERR(EFAULT);
    if (addr & 3)
        return SYS_ERR(EINVAL);

    uint64_t mm = current_proc()->pml4_phys;
    if (cmd == FUTEX_WAKE || cmd == FUTEX_WAKE_BITSET)
        return futex_wake_mask(addr, (uint32_t)val, mm, mask);

    if (cmd == FUTEX_REQUEUE || cmd == FUTEX_CMP_REQUEUE) {
        /* Argument four is the second signed count for these operations. */
        if ((int32_t)val < 0 || (int32_t)timeout < 0)
            return SYS_ERR(EINVAL);
        if (!user_ptr_valid(addr2, sizeof(uint32_t)) || (addr2 & 3))
            return SYS_ERR(EINVAL);
    } else if (!waiting) {
        return SYS_ERR(ENOSYS);
    }

    /* WAIT has a relative timeout. WAIT_BITSET uses an absolute deadline,
     * by default on the monotonic clock. Copy it before taking futex_lock. */
    uint64_t target = 0;
    if (waiting && timeout) {
        struct { int64_t sec, nsec; } ts;
        COPY_FROM_USER(&ts, timeout);
        if (ts.sec < 0 || (uint64_t)ts.nsec >= 1000000000ULL ||
            (uint64_t)ts.sec > (UINT64_MAX - ts.nsec) / 1000000000ULL)
            return SYS_ERR(EINVAL);
        target = ts.sec * 1000000000ULL + ts.nsec;
        if (cmd == FUTEX_WAIT) {
            uint64_t now = arch_clock_mono_ns();
            if (target > UINT64_MAX - now) return SYS_ERR(EINVAL);
            target += now;
        }
    }

    /* Compare and publish a waiter (or move the queue) under one lock.
     * A racing wake either precedes the comparison or sees the completed
     * operation. In particular, it cannot count a waiter bound for EAGAIN. */
    irqflags_t fl = spin_lock_irqsave(&futex_lock);
    if (compare) {
        uint32_t word;
        uint32_t expected = (uint32_t)(waiting ? val : val3);
        if (copy_from_user(&word, (const void *)(uintptr_t)addr, sizeof(word))) {
            spin_unlock_irqrestore(&futex_lock, fl);
            return SYS_ERR(EFAULT);
        }
        if (word != expected) {
            spin_unlock_irqrestore(&futex_lock, fl);
            return SYS_ERR(EAGAIN);
        }
    }

    if (!waiting) {
        int affected = futex_wake_locked(addr, mm, (uint32_t)val, addr2,
                                         (uint32_t)timeout, UINT32_MAX);
        spin_unlock_irqrestore(&futex_lock, fl);
        return (uint64_t)affected;
    }

    /* The pool is global. Charge each address space at most half of it,
     * including its woken threads that have yet to release their slots. */
    futex_waiter_t *w = (futex_waiter_t *)0;
    uint32_t mine = 0;
    for (uint32_t i = 0; i < s_pool_end; i++) {
        if (s_pool[i].in_use) {
            if (s_pool[i].mm == mm)
                mine++;
        } else if (!w) {
            w = &s_pool[i];
        }
    }
    if (mine >= FUTEX_MAX_WAIT / 2 || (!w && s_pool_end == FUTEX_MAX_WAIT)) {
        spin_unlock_irqrestore(&futex_lock, fl);
        return SYS_ERR(ENOMEM);
    }
    if (!w) w = &s_pool[s_pool_end++];
    w->in_use = 1;
    w->woken = 0;
    w->task = sched_current();
    w->addr = addr;
    w->mm = mm;
    w->mask = mask;

    /* sched_block consumes wakes between unlock and block. A spurious
     * wake leaves the slot registered, possibly at a requeued address. */
    aegis_task_t *cur = w->task;
    waitq_entry_t clock_waiter = { .task = cur };
    if (wall && timeout) waitq_add(&g_realtime_waitq, &clock_waiter);
    uint64_t result = SYS_ERR(EINTR);
    while (!w->woken && !signal_check_pending()) {
        if (timeout) {
            uint64_t now;
            if (wall) {
                uint64_t sec, nsec;
                arch_clock_gettime(&sec, &nsec);
                now = sec > (UINT64_MAX - nsec) / 1000000000ULL
                    ? UINT64_MAX : sec * 1000000000ULL + nsec;
            } else {
                now = arch_clock_mono_ns();
            }
            if (now >= target) {
                result = SYS_ERR(ETIMEDOUT);
                break;
            }
            uint64_t ticks = (target - now) / 10000000ULL; /* 100 Hz */
            cur->sleep_deadline = arch_get_ticks() + (ticks ? ticks : 1);
        }
        spin_unlock_irqrestore(&futex_lock, fl);
        sched_block();
        if (timeout) cur->sleep_deadline = 0;
        fl = spin_lock_irqsave(&futex_lock);
    }
    if (w->woken) result = 0;
    w->in_use = 0;
    w->woken = 0;
    w->task = (aegis_task_t *)0;
    while (s_pool_end && !s_pool[s_pool_end - 1].in_use)
        --s_pool_end;
    spin_unlock_irqrestore(&futex_lock, fl);
    if (wall && timeout) waitq_remove(&g_realtime_waitq, &clock_waiter);
    return result;
}
