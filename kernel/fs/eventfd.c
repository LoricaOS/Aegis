#include "eventfd.h"
#include "vfs.h"
#include "sched.h"
#include "wait_event.h"
#include "proc.h"
#include "kva.h"
#include "uaccess.h"
#include "../include/aegis_errno.h"
#include <stdint.h>
#include <stddef.h>

/* Linux eventfd flag values (also the matching O_* bits). */
#define EFD_SEMAPHORE 0x00001U
#define EFD_NONBLOCK  0x00800U   /* == VFS_O_NONBLOCK */
#define EFD_CLOEXEC   0x80000U   /* == VFS_FD_CLOEXEC */

#define EFD_VALMAX 0xFFFFFFFFFFFFFFFEULL  /* counter ceiling (UINT64_MAX-1) */

static int           eventfd_read_fn(void *priv, void *buf, uint64_t off, uint64_t len);
static int           eventfd_write_fn(void *priv, const void *buf, uint64_t len);
static void          eventfd_close_fn(void *priv);
static void          eventfd_dup_fn(void *priv);
static int           eventfd_stat_fn(void *priv, k_stat_t *st);
static uint16_t      eventfd_poll_fn(void *priv);
static struct waitq *eventfd_read_get_waitq_fn(void *priv);

const vfs_ops_t g_eventfd_ops = {
    .read      = eventfd_read_fn,
    .write     = eventfd_write_fn,
    .close     = eventfd_close_fn,
    .readdir   = (void *)0,
    .dup       = eventfd_dup_fn,
    .stat      = eventfd_stat_fn,
    .poll      = eventfd_poll_fn,
    .get_waitq = eventfd_read_get_waitq_fn,
};

/*
 * read — drain the counter into the 8-byte buffer. buf is a KERNEL buffer
 * (sys_read's kbuf). Blocks while count==0 unless the fd is O_NONBLOCK
 * (per-task read_nonblock flag), in which case it returns -EAGAIN.
 *
 * The pin brackets the whole call, including the wait below. eventfd_t is
 * kva_alloc_pages(1)/kva_free_pages(1) like pipe_t, and the blocking park
 * links a stack entry into &e->read_waiters; a CLONE_FILES sibling closing
 * the last fd would otherwise drop refs to 0 and free the page under the
 * parked task — the waitq_remove on wake then writes through freed memory
 * (ring-0 UAF from baseline caps). The refcount is an atomic inc/dec, so the
 * lockless fast path is one fetch_add + one fetch_sub; the same pair
 * brackets pipe_read_fn and the sock_vfs_read pin.
 */
static int
eventfd_read_fn(void *priv, void *buf, uint64_t off, uint64_t len)
{
    eventfd_t *e = (eventfd_t *)priv;
    (void)off;
    if (len < 8)
        return -EINVAL;

    /* Pin: one extra reference held for the whole call (the pipe_read_fn /
     * sock_vfs_read pattern). eventfd_dup_fn is the refcount inc, so the pin
     * rides the existing .dup machinery instead of touching refs directly;
     * every exit below pairs with the matching eventfd_close_fn. */
    eventfd_dup_fn(priv);

    for (;;) {
        irqflags_t fl = spin_lock_irqsave(&e->lock);
        if (e->count == 0) {
            spin_unlock_irqrestore(&e->lock, fl);
            if (sched_current()->read_nonblock)
                return (eventfd_close_fn(priv), -EAGAIN);
            wait_event(&e->read_waiters, e->count > 0);
            /* Killed while parked: wait_event broke out without the condition
             * (see wait_event.h) — return so the kill is delivered instead of
             * spinning in kernel mode. The pin is still held, so e stays live. */
            if (signal_fatal_pending())
                return (eventfd_close_fn(priv), -EINTR);
            continue;
        }
        int was_full = e->count == EFD_VALMAX;
        uint64_t val;
        if (e->flags & EFD_SEMAPHORE) {
            val = 1;
            e->count -= 1;
        } else {
            val = e->count;
            e->count = 0;
        }
        spin_unlock_irqrestore(&e->lock, fl);

        __builtin_memcpy(buf, &val, 8);
        /* Every read frees space for writers. A full counter becoming writable
         * also wakes POLLOUT pollers on the shared readiness queue. */
        waitq_wake_all(&e->write_waiters);
        if (was_full)
            waitq_wake_all(&e->read_waiters);
        return (eventfd_close_fn(priv), 8);
    }
}

/*
 * write — add the 8-byte value to the counter. buf is a KERNEL staging buffer
 * (sys_write copies from user first). A write that would overflow the ceiling
 * returns -EAGAIN.
 *
 * ponytail: write-side blocking (the POSIX behavior when the counter is full
 * and the fd is blocking) is not implemented — sys_write passes no nonblock
 * flag, and the only consumer (libcurl wakeup) opens EFD_NONBLOCK and never
 * lets the counter approach the ceiling. Add a write_nonblock flag mirroring
 * read_nonblock if a blocking-mode writer ever needs it.
 */
static int
eventfd_write_fn(void *priv, const void *buf, uint64_t len)
{
    eventfd_t *e = (eventfd_t *)priv;
    if (len < 8)
        return -EINVAL;

    uint64_t val;
    __builtin_memcpy(&val, buf, 8);
    if (val == 0xFFFFFFFFFFFFFFFFULL)   /* -1 is reserved/invalid */
        return -EINVAL;

    irqflags_t fl = spin_lock_irqsave(&e->lock);
    if (val > EFD_VALMAX - e->count) {
        spin_unlock_irqrestore(&e->lock, fl);
        return -EAGAIN;
    }
    e->count += val;
    spin_unlock_irqrestore(&e->lock, fl);

    /* Deposited a signal — wake readers + POLLIN pollers. */
    waitq_wake_all(&e->read_waiters);
    return 8;
}

static uint16_t
eventfd_poll_fn(void *priv)
{
    eventfd_t *e = (eventfd_t *)priv;
    uint16_t events = 0;
    irqflags_t fl = spin_lock_irqsave(&e->lock);
    if (e->count > 0)
        events |= 0x0001;          /* POLLIN  */
    if (e->count < EFD_VALMAX)
        events |= 0x0004;          /* POLLOUT */
    spin_unlock_irqrestore(&e->lock, fl);
    return events;
}

static struct waitq *
eventfd_read_get_waitq_fn(void *priv)
{
    /* One queue is enough for poll registration: any state change (a write
     * makes it readable, a read makes it writable) wakes read_waiters. Writers
     * also wake read_waiters; readers wake write_waiters — AND a read that
     * drains a FULL counter also wakes read_waiters, because a POLLOUT poller
     * is registered on this same queue and a draining read is exactly the
     * transition that makes the fd writable (lost-wakeup: without that wake a
     * blocking epoll_wait(-1) POLLOUT waiter never wakes — epoll registers the
     * 100 Hz timer only when a deadline is set). */
    return &((eventfd_t *)priv)->read_waiters;
}

static void
eventfd_close_fn(void *priv)
{
    eventfd_t *e = (eventfd_t *)priv;
    if (refcount_dec_and_test(&e->refs))
        kva_free_pages(e, 1);
}

static void
eventfd_dup_fn(void *priv)
{
    /* Plain inc under the object lock: every caller (fd_table_copy, fork,
     * fd_table_pin, and the read pin above) holds a reference for the whole
     * inc, so the object cannot be at zero — no refcount_inc_not_zero needed. */
    eventfd_t *e = (eventfd_t *)priv;
    irqflags_t fl = spin_lock_irqsave(&e->lock);
    refcount_inc(&e->refs);
    spin_unlock_irqrestore(&e->lock, fl);
}

static int
eventfd_stat_fn(void *priv, k_stat_t *st)
{
    eventfd_t *e = (eventfd_t *)priv;
    __builtin_memset(st, 0, sizeof(*st));
    st->st_mode = S_IFIFO | 0600;
    st->st_ino  = 0;
    st->st_size = (int64_t)e->count;
    return 0;
}

/*
 * sys_eventfd2 — syscall 290. Creates an eventfd object and installs it in the
 * lowest free fd slot. EFD_NONBLOCK / EFD_CLOEXEC share their bit values with
 * VFS_O_NONBLOCK / VFS_FD_CLOEXEC, so the relevant flags map straight across.
 */
uint64_t
sys_eventfd2(uint64_t initval, uint64_t flags)
{
    aegis_process_t *proc = current_proc();

    /* The counter invariant is count <= EFD_VALMAX; the write path's overflow
     * check (`val > EFD_VALMAX - count`) wraps and passes if count is already
     * above it. eventfd2(UINT64_MAX, 0) seeded exactly that. (audit L7) */
    if (initval > EFD_VALMAX)
        return SYS_ERR(EINVAL);

    eventfd_t *e = kva_alloc_pages(1);
    if (!e)
        return SYS_ERR(ENOMEM);
    __builtin_memset(e, 0, sizeof(*e));
    e->count = initval;
    e->flags = (uint32_t)flags & EFD_SEMAPHORE;
    refcount_init(&e->refs, 1);

    vfs_file_t file = {
        .ops = &g_eventfd_ops,
        .priv = e,
        .offset = 0,
        .size = 0,
        /* VFS_O_RDWR is part of the slot, not part of the eventfd flags: the
         * object is read+write by construction, and without the ACCMODE bits
         * sys_write's `(flags & VFS_O_ACCMODE) == VFS_O_RDONLY` guard (RDONLY
         * is 0) rejected EVERY eventfd write with EBADF. Every other dual-mode
         * object (memfd, sockets, pty) installs VFS_O_RDWR the same way. */
        .flags = VFS_O_RDWR |
                 ((uint32_t)flags & (VFS_O_NONBLOCK | VFS_FD_CLOEXEC)),
        .kflags = 0,
    };
    irqflags_t fl = spin_lock_irqsave(&proc->fd_table->lock);
    for (int fd = 0; fd < PROC_MAX_FDS; fd++) {
        if (!proc->fd_table->fds[fd].ops) {
            proc->fd_table->fds[fd] = file;
            spin_unlock_irqrestore(&proc->fd_table->lock, fl);
            return (uint64_t)fd;
        }
    }
    spin_unlock_irqrestore(&proc->fd_table->lock, fl);
    eventfd_close_fn(e);
    return SYS_ERR(EMFILE);
}
