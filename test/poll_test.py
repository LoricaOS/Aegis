#!/usr/bin/env python3
"""Exercise polling timeouts, mask handling and epoll descriptor publication."""

from c_source import ROOT, kernel_function, run_host_c


program = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#undef __unused /* Darwin macro conflicts with k_stat_t. */
#define AEGIS_SPINLOCK_H
#define SPINLOCK_INIT 0
typedef int spinlock_t, irqflags_t;
#include "kernel/fs/fd_table.h"
#include "kernel/sched/waitq.h"
#include "kernel/syscall/fd_waitq.h"
#define AEGIS_PROC_H
#define AEGIS_SCHED_H
typedef struct { fd_table_t *fd_table; } aegis_process_t;
#include "kernel/net/epoll.h"

static fd_table_t table = {.magic = FD_TABLE_MAGIC};
#define fd_table_assert_live(t, who) assert((t)->magic == FD_TABLE_MAGIC)
static aegis_process_t caller = {&table};
#define current_proc() (&caller)
static const vfs_ops_t s_epoll_ops = {0};
static spinlock_t epoll_lock;
static epoll_fd_t s_epoll[EPOLL_MAX_INSTANCES];
static int spin_lock_irqsave(int *lock) { assert(!*lock); *lock = 1; return 0; }
static void spin_unlock_irqrestore(int *lock, int flags) {
    assert(*lock && !flags);
    if (lock == &table.lock && table.fds[1].ops)
        assert(table.fds[1].flags == VFS_FD_CLOEXEC);
    *lock = 0;
}

static uint64_t mask, wrapper[2] = {0, 8}, ts[2];
static k_epoll_event_t event;
static const void *short_copy;
#define UACCESS_H
#define ARCH_H
#define USER_ADDR_MAX UINT64_C(0x00007fffffffffff)
#define copy_to_user(dst, src, n) ((void)(dst), (void)(src), (n))
int uaccess_range_accessible(uint64_t p, uint64_t n, uint32_t prot) {
    return !n || (p == (uintptr_t)&event && n == sizeof(event)) ||
           (prot != 2 && (p == (uintptr_t)wrapper || p == (uintptr_t)ts) && n == 16);
}
int uaccess_range_mapped(uint64_t p, uint64_t n) {
    return uaccess_range_accessible(p, n, 0);
}
static uint64_t copy_from_user(void *dst, const void *src, uint64_t n) {
    assert(uaccess_range_accessible((uintptr_t)src, n, 1));
    uint64_t residual = src == short_copy;
    memcpy(dst, src, n - residual);
    return residual;
}
#include "kernel/mm/uaccess_user.h"

/* Run the real wait loops with no fds. A timer wake advances the clock. */
static uint64_t ticks = 100, step = 1;
static uint64_t mono_ns, ns_step = 10000000;
static unsigned blocks;
static int interrupted;
static uint64_t arch_get_ticks(void) { return ticks; }
static uint64_t arch_clock_mono_ns(void) { return mono_ns; }
#include "kernel/syscall/poll_timeout.h"
static int signal_check_pending(void) { return interrupted; }
#define sched_current() NULL
waitq_t g_timer_waitq;
void waitq_add(waitq_t *q, waitq_entry_t *entry) {
    assert(!q->head);
    q->head = entry;
}
void waitq_remove(waitq_t *q, waitq_entry_t *entry) {
    assert(q->head == entry);
    q->head = NULL;
}
void waitq_wake_all(waitq_t *q) { (void)q; }
static void sched_block(void) {
    assert(++blocks < 10 && g_timer_waitq.head);
    ticks += step;
    mono_ns += ns_step;
}
int fd_waitq_pin(int fd, fd_pin_t *pin) { (void)fd; (void)pin; assert(0); return 0; }
void fd_waitq_unpin(fd_pin_t *pin) { (void)pin; assert(0); }
static uint32_t epoll_compute_readiness(uint32_t fd, aegis_process_t *proc) {
    (void)fd; (void)proc;
    assert(0); /* Empty watch list. */
    return 0;
}
uint64_t sys_poll(uint64_t, uint64_t, uint64_t);
'''
for name in ("fd_table_pin", "fd_table_unpin", "fd_table_install"):
    program += kernel_function("kernel/fs/fd_table.c", name)
for name in ("epoll_alloc", "epoll_free", "epoll_open_fd", "epoll_id_from_file",
             "epoll_get", "epoll_ctl_impl", "epoll_wait_impl"):
    program += kernel_function("kernel/net/epoll.c", name)
poll = (ROOT / "kernel/syscall/sys_poll.c").read_text()
program += "\n".join(line for line in poll.splitlines() if not line.startswith("#include"))

program += r'''
int main(void)
{
    const uintptr_t timeout = (uintptr_t)ts, arg = (uintptr_t)wrapper;
    assert(sys_ppoll(0, 0, timeout, 0, 0) == 0);
    assert(sys_ppoll(0, 0, timeout, 0, 8) == 0);
    assert(sys_pselect6(0, 0, 0, 0, timeout, 0) == 0);
    assert(sys_pselect6(0, 0, 0, 0, timeout, arg) == 0); /* musl NULL mask */
    assert(!blocks);
    wrapper[0] = (uintptr_t)&mask; /* Even an empty set requests a mask change. */
    assert(sys_ppoll(0, 0, timeout, wrapper[0], 8) == SYS_ERR(ENOSYS));
    assert(sys_pselect6(0, 0, 0, 0, timeout, arg) == SYS_ERR(ENOSYS));
    assert(sys_pselect6(0, 0, 0, 0, timeout, UINT64_MAX) == SYS_ERR(EFAULT));
    short_copy = wrapper;
    assert(sys_pselect6(0, 0, 0, 0, timeout, arg) == SYS_ERR(EFAULT));
    short_copy = ts;
    assert(sys_ppoll(0, 0, timeout, 0, 0) == SYS_ERR(EFAULT));
    short_copy = NULL;
    assert(!blocks);

    assert(sys_epoll_create1(0x80001) == SYS_ERR(EINVAL));
    assert(sys_epoll_create1(1ULL << 32) == SYS_ERR(EINVAL));
    assert(!s_epoll[0].in_use && !table.fds[0].ops);
    assert(sys_epoll_create1(0) == 0);
    assert(table.fds[0].ops == &s_epoll_ops && !table.fds[0].flags);
    assert(sys_epoll_create1(0x80000) == 1);
    assert(table.fds[1].ops == &s_epoll_ops && table.fds[1].flags == VFS_FD_CLOEXEC);
    for (unsigned i = 2; i < PROC_MAX_FDS; ++i) table.fds[i].ops = &s_epoll_ops;
    assert(sys_epoll_create1(0x80000) == SYS_ERR(EMFILE));
    assert(!s_epoll[2].in_use && !table.lock && !epoll_lock);

    const uintptr_t out = (uintptr_t)&event;
    assert(sys_epoll_pwait2(0, out, 1, timeout, 0) == 0 && !blocks);
    interrupted = 1;
    assert(sys_epoll_pwait2(0, out, 1, 0, 0) == SYS_ERR(EINTR) && !blocks);
    assert(sys_ppoll(0, 0, 0, 0, 0) == SYS_ERR(EINTR));
    assert(sys_select(0, 0, 0, 0, 0) == SYS_ERR(EINTR));
    assert(sys_pselect6(0, 0, 0, 0, 0, 0) == SYS_ERR(EINTR));
    assert(blocks == 3 && !g_timer_waitq.head);
    interrupted = 0;

    /* Check both sides of a 10 ms tick, including a single ns or us. */
    const struct { unsigned ns, us, ticks; } cases[] = {
        {1, 1, 1}, {10000000, 10000, 1}, {10000001, 10001, 2},
    };
    for (unsigned n = 0; n < sizeof cases / sizeof *cases; ++n) {
        blocks = 0;
        ts[1] = cases[n].ns;
        unsigned expected = cases[n].ticks;
        assert(sys_ppoll(0, 0, timeout, 0, 0) == 0 && blocks == expected);
        assert(sys_pselect6(0, 0, 0, 0, timeout, 0) == 0 && blocks == 2 * expected);
        assert(sys_epoll_pwait2(0, out, 1, timeout, 0) == 0 && blocks == 3 * expected);
        ts[1] = cases[n].us;
        assert(sys_select(0, 0, 0, 0, timeout) == 0 && blocks == 4 * expected);
    }
    /* A delayed timer interrupt catches up two ticks in only 8 ms of
     * elapsed time. Each 20 ms wait still needs three such wakeups. */
    step = 2;
    ns_step = 8000000;
    mono_ns = UINT64_MAX - 4000000;
    blocks = 0;
    ts[1] = 20000000;
    assert(sys_ppoll(0, 0, timeout, 0, 0) == 0 && blocks == 3);
    assert(sys_pselect6(0, 0, 0, 0, timeout, 0) == 0 && blocks == 6);
    assert(sys_epoll_pwait2(0, out, 1, timeout, 0) == 0 && blocks == 9);
    blocks = 0;
    ts[1] = 20000;
    assert(sys_select(0, 0, 0, 0, timeout) == 0 && blocks == 3);
    blocks = 0;
    ts[1] = 1000000000;
    assert(sys_ppoll(0, 0, timeout, 0, 0) == SYS_ERR(EINVAL));
    assert(sys_pselect6(0, 0, 0, 0, timeout, 0) == SYS_ERR(EINVAL));
    assert(sys_epoll_pwait2(0, out, 1, timeout, 0) == SYS_ERR(EINVAL));
    ts[1] = 1000000;
    assert(sys_select(0, 0, 0, 0, timeout) == SYS_ERR(EINVAL));
    ts[0] = 4000001;
    ts[1] = 0;
    ns_step = 4000001000000000ULL - 1;
    assert(sys_epoll_pwait2(0, out, 1, timeout, 0) == 0 && blocks == 2);
    blocks = 0;

    /* The seconds fit in ms but adding the fraction would wrap to zero.
     * Advance by one tick less than the largest finite wait per wake. */
    ts[0] = UINT64_MAX / 1000;
    ts[1] = 616000000;
    step = (UINT64_MAX - 1) / 10;
    assert(sys_ppoll(0, 0, timeout, 0, 0) == 0 && blocks == 2);
    assert(sys_pselect6(0, 0, 0, 0, timeout, 0) == 0 && blocks == 4);
    assert(sys_epoll_pwait2(0, out, 1, timeout, 0) == 0 && blocks == 6);
    ts[1] = 616000;
    assert(sys_select(0, 0, 0, 0, timeout) == 0 && blocks == 8);
    assert(!g_timer_waitq.head);
    return 0;
}
'''

run_host_c(program, "-I", ROOT, "-iquote", ROOT / "kernel/core",
           "-iquote", ROOT / "kernel/fs", "-iquote", ROOT / "kernel/proc",
           "-iquote", ROOT / "kernel/sched", "-iquote", ROOT / "kernel/arch/x86_64")
print("poll mask, timeout and epoll creation checks: ok")
