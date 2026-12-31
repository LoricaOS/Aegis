/* sys_poll.c — general I/O multiplexing syscalls: poll/ppoll, select/pselect6,
 * and epoll. Extracted verbatim from sys_socket.c because these are NOT
 * socket-specific — they operate over any fd through the generic VFS poll
 * interface, so a kernel built without CONFIG_NET still needs them. The socket
 * API proper (sys_socket.c) is gated on CONFIG_NET; this file never is. */
#include "sys_impl.h"
#include "syscall_util.h"
#include "sched.h"
#include "waitq.h"
#include "wait_event.h"
#include "fd_waitq.h"
#include "poll_timeout.h"
#include "proc.h"
#include "vfs.h"
#include "epoll.h"
#include "arch.h"
#include "signal.h"
#include "../include/aegis_errno.h"
#include <stdint.h>
#include <stddef.h>

#define NS_PER_MS 1000000ULL
#define US_PER_MS 1000ULL

/* LP64 timeval and timespec have the same layout. Round up at each
 * conversion so a positive interval survives even below one timer tick.
 * Reserve UINT64_MAX for NULL, including when just the fraction overflows. */
static int
poll_timeout_ms(uint64_t ptr, uint64_t units_per_ms, uint64_t *ms)
{
    if (!ptr) {
        *ms = UINT64_MAX;
        return 0;
    }
    struct { int64_t sec, fraction; } t;
    if (!copy_from_user_checked(&t, ptr)) return -EFAULT;
    if (t.sec < 0 || (uint64_t)t.fraction >= 1000 * units_per_ms) return -EINVAL;

    uint64_t extra = ((uint64_t)t.fraction + units_per_ms - 1) / units_per_ms;
    *ms = (uint64_t)t.sec > (UINT64_MAX - 1 - extra) / 1000
        ? UINT64_MAX - 1 : (uint64_t)t.sec * 1000 + extra;
    return 0;
}

/* ── sys_ppoll ─────────────────────────────────────────────────────────── */
/* aarch64 (and other generic-ABI arches) have NO poll(2) syscall — musl's
 * poll() wrapper issues ppoll(fds, nfds, timespec*, sigmask, sigsetsize).
 * Without this every poll() returned ENOSYS on arm64, so e.g. Lumen's event
 * loop never saw its listen socket become readable and never accepted GUI
 * clients (the dock/apps hung in connect()). Only unmasked waits can
 * delegate to sys_poll. Like epoll_pwait, reject atomic mask-and-wait. */
uint64_t
sys_ppoll(uint64_t fds_ptr, uint64_t nfds, uint64_t ts_ptr,
          uint64_t sigmask, uint64_t sigsetsize)
{
    if (sigmask) return SYS_ERR(ENOSYS);
    (void)sigsetsize;  /* immaterial with a NULL mask */
    uint64_t timeout_ms;
    SC_PROPAGATE(poll_timeout_ms(ts_ptr, NS_PER_MS, &timeout_ms));
    return sys_poll(fds_ptr, nfds, timeout_ms);
}

/* ── sys_poll ──────────────────────────────────────────────────────────── */

/* struct pollfd layout (Linux ABI) */
typedef struct {
    int      fd;
    uint16_t events;
    uint16_t revents;
} k_pollfd_t;

#define POLLIN   0x0001
#define POLLOUT  0x0004
#define POLLERR  0x0008
#define POLLHUP  0x0010
#define POLLNVAL 0x0020

static uint16_t
poll_fd(aegis_process_t *proc, int fd, uint16_t events)
{
    /* Negative entries disable a poll slot; they are not invalid open fds. */
    if (fd < 0) return 0;
    fd_table_pin_t pin;
    if (!fd_table_pin(proc->fd_table, fd, &pin))
        return POLLNVAL;

    const vfs_ops_t *ops = pin.file.ops;
    uint16_t revents;
    if (ops->poll)
        revents = ops->poll(pin.file.priv) & (events | POLLERR | POLLHUP);
    else
        revents = events & (POLLIN | POLLOUT);
    fd_table_unpin(&pin);
    return revents;
}

uint64_t
sys_poll(uint64_t fds_ptr, uint64_t nfds, uint64_t timeout_ms)
{
    if (nfds > 64) return SYS_ERR(EINVAL);
    if (!user_ptr_valid(fds_ptr, nfds * sizeof(k_pollfd_t))) return SYS_ERR(EFAULT);

    aegis_process_t *proc = current_proc();

    uint64_t start = poll_clock(timeout_ms);

    waitq_entry_t fd_entries[64];
    waitq_t      *fd_queues[64];
    fd_pin_t      fd_pins[64];      /* object refs held across the block */
    /* The timer entry is ALWAYS initialized and ALWAYS added to g_timer_waitq
     * before sched_block (see below), even on the infinite-timeout path. The
     * 100 Hz PIT wakes g_timer_waitq every tick, so the poller re-checks
     * readiness regularly instead of waiting solely on a socket waitq event —
     * which could otherwise miss a deliverable-data window and hang. Only the
     * deadline-EXPIRY return is gated on a finite deadline. */
    waitq_entry_t timer_entry;
    timer_entry.task     = sched_current();
    timer_entry.next     = (void *)0;
    timer_entry.prev     = (void *)0;
    timer_entry.on_queue = 0;

    /* Cache fd values once at entry — userspace mutating the pollfd
     * array mid-syscall would otherwise let us poll one fd and register
     * on a different one (TOCTOU). */
    int fds_cached[64];
    for (uint64_t i = 0; i < nfds; i++) {
        k_pollfd_t pfd;
        if (copy_from_user(
                &pfd,
                (const void *)(uintptr_t)(fds_ptr + i * sizeof(k_pollfd_t)),
                sizeof(k_pollfd_t)) != 0)
            return SYS_ERR(EFAULT);
        fds_cached[i] = pfd.fd;
    }

    for (;;) {
        /* Re-validate the user pollfd array each iteration: it was checked once
         * at entry, but this loop blocks (sched_block below) and then re-runs
         * copy_from_user / copy_to_user on it. A sibling thread (CLONE_VM) can
         * unmap it during the block. The copies are fault-contained, and every
         * residual is checked below because the mapping can also disappear
         * after this page-table walk. */
        if (!user_ptr_valid(fds_ptr, nfds * sizeof(k_pollfd_t)))
            return SYS_ERR(EFAULT);
        int ready = 0;
        uint64_t i;
        for (i = 0; i < nfds; i++) {
            k_pollfd_t pfd;
            if (copy_from_user(
                    &pfd,
                    (const void *)(uintptr_t)(fds_ptr + i * sizeof(k_pollfd_t)),
                    sizeof(k_pollfd_t)) != 0)
                return SYS_ERR(EFAULT);
            pfd.revents = 0;
            pfd.revents = poll_fd(proc, pfd.fd, pfd.events);
            if (pfd.revents) ready++;
            if (copy_to_user(
                    (void *)(uintptr_t)(fds_ptr + i * sizeof(k_pollfd_t)),
                    &pfd, sizeof(k_pollfd_t)) != 0)
                return SYS_ERR(EFAULT);
        }
        if (ready > 0 || timeout_ms == 0) return (uint64_t)ready;
        if (poll_expired(start, timeout_ms)) return 0;

        /* Register on every fd's waitq + g_timer_waitq (always, see below).
         * Then sched_block. fd values come from fds_cached
         * (snapshotted at entry) so a concurrent userspace mutation
         * cannot make us register on a different fd than we polled.
         * On wake, unregister from every queue (waitq_remove is
         * idempotent — only removes if still queued; the wake path
         * leaves entries for the woken task to detach itself). */
        /* Pin each object for as long as our stack-allocated entry is linked
         * into its queue — see fd_waitq.h. Without this a sibling thread
         * (CLONE_FILES) closing the fd frees the object under us and the
         * waitq_remove below writes into whatever now owns that memory. */
        for (i = 0; i < nfds; i++) {
            fd_waitq_pin(fds_cached[i], &fd_pins[i]);
            fd_queues[i]           = fd_pins[i].q;
            fd_entries[i].task     = sched_current();
            fd_entries[i].next     = (void *)0;
            fd_entries[i].prev     = (void *)0;
            fd_entries[i].on_queue = 0;
            if (fd_queues[i])
                waitq_add(fd_queues[i], &fd_entries[i]);
        }
        /* ALWAYS register on the timer waitq — even for an infinite timeout —
         * so the 100 Hz PIT re-wakes us to re-check readiness. */
        waitq_add(&g_timer_waitq, &timer_entry);

        sched_block();

        for (i = 0; i < nfds; i++) {
            if (fd_queues[i])
                waitq_remove(fd_queues[i], &fd_entries[i]);
            fd_waitq_unpin(&fd_pins[i]);   /* drop the ref AFTER unlinking */
        }
        waitq_remove(&g_timer_waitq, &timer_entry);

        /* Interruptible: after cleanup (so no waitq entry is leaked), abort on a
         * pending signal. This is the DNS/Ctrl-C hang fix — placed AFTER the
         * waitq_remove bracket so every queue we registered on is detached
         * before we return EINTR. */
        if (signal_check_pending())
            return SYS_ERR(EINTR);
    }
}

/* ── select / pselect6 ──────────────────────────────────────────────────── */
/* Implemented over the same fd → ops->poll + waitq machinery as sys_poll (the
 * jobserver in `make -j` waits on its token pipe via pselect). fd_set is a
 * 1024-bit bitmap; we gather the SET fds into a bounded pollfd array (≤64, the
 * same cap sys_poll uses) and run one block/wake loop. Security: every user
 * pointer is bounds-checked (fail closed with EFAULT), nfds is clamped to
 * [0, FD_SETSIZE], and >64 armed fds is rejected rather than overrunning the
 * on-stack arrays. */

#define K_FD_SETSIZE 1024
#define K_FD_WORDS   (K_FD_SETSIZE / 64)
typedef struct { uint64_t w[K_FD_WORDS]; } k_fd_set;

static int  fdset_isset(const k_fd_set *s, int fd) { return (int)((s->w[fd >> 6] >> (fd & 63)) & 1); }
static void fdset_set(k_fd_set *s, int fd)          { s->w[fd >> 6] |= (1ULL << (fd & 63)); }
static void fdset_zero(k_fd_set *s)                 { for (int i = 0; i < K_FD_WORDS; i++) s->w[i] = 0; }

/* Block/wake loop over a KERNEL-resident pollfd array (no user memory touched
 * in the loop, so no per-iteration re-validation as in sys_poll). Returns the
 * ready count (>=0) or -EINTR. */
static int64_t
do_poll_k(k_pollfd_t *pf, uint64_t nfds, uint64_t timeout_ms)
{
    aegis_process_t *proc = current_proc();
    uint64_t start = poll_clock(timeout_ms);
    waitq_entry_t fd_entries[64];
    waitq_t      *fd_queues[64];
    fd_pin_t      fd_pins[64];      /* object refs held across the block */
    waitq_entry_t timer_entry;
    timer_entry.task = sched_current(); timer_entry.next = (void *)0;
    timer_entry.prev = (void *)0;       timer_entry.on_queue = 0;

    for (;;) {
        int ready = 0;
        uint64_t i;
        for (i = 0; i < nfds; i++) {
            pf[i].revents = 0;
            pf[i].revents = poll_fd(proc, pf[i].fd, pf[i].events);
            if (pf[i].revents) ready++;
        }
        if (ready > 0 || timeout_ms == 0) return ready;
        if (poll_expired(start, timeout_ms)) return 0;

        /* Pinned for the duration — see fd_waitq.h and sys_poll above. */
        for (i = 0; i < nfds; i++) {
            fd_waitq_pin(pf[i].fd, &fd_pins[i]);
            fd_queues[i]           = fd_pins[i].q;
            fd_entries[i].task     = sched_current();
            fd_entries[i].next     = (void *)0;
            fd_entries[i].prev     = (void *)0;
            fd_entries[i].on_queue = 0;
            if (fd_queues[i]) waitq_add(fd_queues[i], &fd_entries[i]);
        }
        waitq_add(&g_timer_waitq, &timer_entry);
        sched_block();
        for (i = 0; i < nfds; i++) {
            if (fd_queues[i]) waitq_remove(fd_queues[i], &fd_entries[i]);
            fd_waitq_unpin(&fd_pins[i]);   /* drop the ref AFTER unlinking */
        }
        waitq_remove(&g_timer_waitq, &timer_entry);

        if (signal_check_pending()) return -EINTR;
    }
}

/* Shared core: fd_sets already resolved to a caller-provided timeout (ms). */
static uint64_t
do_select(uint64_t nfds, uint64_t rfds, uint64_t wfds, uint64_t efds,
          uint64_t timeout_ms)
{
    if ((int64_t)nfds < 0 || nfds > K_FD_SETSIZE) return SYS_ERR(EINVAL);
    uint64_t nbytes = (nfds + 7) / 8;

    k_fd_set R, W, E;
    fdset_zero(&R); fdset_zero(&W); fdset_zero(&E);
    if (rfds) { if (!user_ptr_valid(rfds, nbytes)) return SYS_ERR(EFAULT);
                if (copy_from_user(&R, (const void *)(uintptr_t)rfds, nbytes) != 0)
                    return SYS_ERR(EFAULT); }
    if (wfds) { if (!user_ptr_valid(wfds, nbytes)) return SYS_ERR(EFAULT);
                if (copy_from_user(&W, (const void *)(uintptr_t)wfds, nbytes) != 0)
                    return SYS_ERR(EFAULT); }
    if (efds) { if (!user_ptr_valid(efds, nbytes)) return SYS_ERR(EFAULT);
                if (copy_from_user(&E, (const void *)(uintptr_t)efds, nbytes) != 0)
                    return SYS_ERR(EFAULT); }

    k_pollfd_t pf[64];
    int m = 0;
    for (int fd = 0; fd < (int)nfds; fd++) {
        int wr = fdset_isset(&R, fd), ww = fdset_isset(&W, fd), we = fdset_isset(&E, fd);
        if (!(wr || ww || we)) continue;
        if (m >= 64) return SYS_ERR(EINVAL);
        pf[m].fd = fd;
        pf[m].events = (uint16_t)((wr ? POLLIN : 0) | (ww ? POLLOUT : 0));
        pf[m].revents = 0;
        m++;
    }

    int64_t rc = do_poll_k(pf, (uint64_t)m, timeout_ms);
    if (rc < 0) return SYS_ERR((int)(-rc));

    k_fd_set RO, WO, EO;
    fdset_zero(&RO); fdset_zero(&WO); fdset_zero(&EO);
    int count = 0;
    for (int j = 0; j < m; j++) {
        int fd = pf[j].fd; uint16_t re = pf[j].revents;
        if ((re & (POLLIN | POLLHUP | POLLERR)) && fdset_isset(&R, fd)) { fdset_set(&RO, fd); count++; }
        if ((re & (POLLOUT | POLLERR))         && fdset_isset(&W, fd)) { fdset_set(&WO, fd); count++; }
        if ((re & (POLLERR | POLLHUP))         && fdset_isset(&E, fd)) { fdset_set(&EO, fd); count++; }
    }
    if (rfds && copy_to_user((void *)(uintptr_t)rfds, &RO, nbytes) != 0)
        return SYS_ERR(EFAULT);
    if (wfds && copy_to_user((void *)(uintptr_t)wfds, &WO, nbytes) != 0)
        return SYS_ERR(EFAULT);
    if (efds && copy_to_user((void *)(uintptr_t)efds, &EO, nbytes) != 0)
        return SYS_ERR(EFAULT);
    return (uint64_t)count;
}

/* select(2): timeout is `struct timeval { long tv_sec, tv_usec; }` (NULL = wait
 * forever). The kernel does not update it to the remaining time (Linux does;
 * musl copies it, callers rarely rely on the residual). */
uint64_t
sys_select(uint64_t nfds, uint64_t rfds, uint64_t wfds,
           uint64_t efds, uint64_t timeout)
{
    uint64_t timeout_ms;
    SC_PROPAGATE(poll_timeout_ms(timeout, US_PER_MS, &timeout_ms));
    return do_select(nfds, rfds, wfds, efds, timeout_ms);
}

/* Linux pselect6 packs the mask pointer and its size into the sixth
 * argument. musl may supply this pair even when the mask itself is NULL. */
uint64_t
sys_pselect6(uint64_t nfds, uint64_t rfds, uint64_t wfds,
             uint64_t efds, uint64_t ts_ptr, uint64_t sigmask)
{
    if (sigmask) {
        struct { uint64_t mask, size; } arg;
        COPY_FROM_USER(&arg, sigmask);
        if (arg.mask) return SYS_ERR(ENOSYS);
    }
    uint64_t timeout_ms;
    SC_PROPAGATE(poll_timeout_ms(ts_ptr, NS_PER_MS, &timeout_ms));
    return do_select(nfds, rfds, wfds, efds, timeout_ms);
}

/* ── sys_epoll_create1 ──────────────────────────────────────────────────── */

uint64_t
sys_epoll_create1(uint64_t flags)
{
    /* EPOLL_CLOEXEC has the same value as O_CLOEXEC on both ABIs. */
    if (flags & ~(uint64_t)VFS_O_CLOEXEC) return SYS_ERR(EINVAL);
    int eid = epoll_alloc();
    if (eid < 0) return SYS_ERR(EMFILE);
    aegis_process_t *proc = current_proc();
    int fd = epoll_open_fd((uint32_t)eid, proc, (uint32_t)flags);
    if (fd < 0) { epoll_free((uint32_t)eid); return SYS_ERR(EMFILE); }
    return (uint64_t)fd;
}

/* ── sys_epoll_ctl ──────────────────────────────────────────────────────── */

uint64_t
sys_epoll_ctl(uint64_t epfd, uint64_t op, uint64_t fd, uint64_t event_ptr)
{
    aegis_process_t *proc = current_proc();
    fd_table_pin_t pin;
    if (!fd_table_pin(proc->fd_table, (int)epfd, &pin))
        return SYS_ERR(EBADF);
    uint32_t eid = epoll_id_from_file(&pin.file);
    if (eid == EPOLL_NONE) {
        fd_table_unpin(&pin);
        return SYS_ERR(EBADF);
    }

    k_epoll_event_t ev;
    __builtin_memset(&ev, 0, sizeof(ev));
    if (event_ptr && !copy_from_user_checked(&ev, event_ptr)) {
        fd_table_unpin(&pin);
        return SYS_ERR(EFAULT);
    }

    int r = epoll_ctl_impl(eid, (int)op, (int)fd, &ev);
    fd_table_unpin(&pin);
    return r < 0 ? (uint64_t)(int64_t)r : 0;
}

/* ── sys_epoll_wait ──────────────────────────────────────────────────────── */

uint64_t
sys_epoll_wait(uint64_t epfd, uint64_t events_ptr, uint64_t maxevents, uint64_t timeout_ms)
{
    aegis_process_t *proc = current_proc();
    fd_table_pin_t pin;
    if (!fd_table_pin(proc->fd_table, (int)epfd, &pin))
        return SYS_ERR(EBADF);
    uint32_t eid = epoll_id_from_file(&pin.file);
    if (eid == EPOLL_NONE) {
        fd_table_unpin(&pin);
        return SYS_ERR(EBADF);
    }
    /* maxevents is the capacity of the caller's OUTPUT buffer, not a bound on
     * how many fds an epoll set may watch. Linux requires only that it be
     * positive. Rejecting anything above EPOLL_MAX_WATCHES conflated the two,
     * and it killed every Go program at startup: the Go netpoller waits with a
     * 128-entry array, got EINVAL back, and turned that into the unrecoverable
     * "fatal error: runtime: netpoll failed" — a Go server would print that it
     * was listening and then die before serving a single request.
     *
     * Clamp instead of rejecting. epoll_wait_impl delivers at most one event
     * per live watch, so it can never fill more than EPOLL_MAX_WATCHES entries
     * however large the caller's buffer is; the excess is slack we never touch.
     * Clamping BEFORE the user_ptr_valid below also means we only require the
     * prefix we might actually write to be mapped, which is what Linux does —
     * and it keeps the size computation far from overflowing. */
    if ((int64_t)maxevents <= 0) {
        fd_table_unpin(&pin);
        return SYS_ERR(EINVAL);
    }
    if (maxevents > EPOLL_MAX_WATCHES) maxevents = EPOLL_MAX_WATCHES;
    if (!user_ptr_valid(events_ptr, (uint64_t)maxevents * sizeof(k_epoll_event_t))) {
        fd_table_unpin(&pin);
        return SYS_ERR(EFAULT);
    }

    int r = epoll_wait_impl(eid, events_ptr, (int)maxevents, timeout_ms);
    fd_table_unpin(&pin);
    return r < 0 ? (uint64_t)(int64_t)r : (uint64_t)r;
}

/* ── sys_epoll_pwait / sys_epoll_pwait2 ──────────────────────────────────
 *
 * epoll_wait with a signal mask applied for the duration of the wait.
 * Required by Go: its netpoller calls epoll_pwait2 (441) and falls back to
 * epoll_pwait (281). Aegis implemented only epoll_wait (232), so the netpoller
 * could not initialise and every network operation blocked forever — a Go
 * server would start, serve nothing, and accept nothing.
 *
 * The sigmask is REFUSED rather than ignored when non-NULL. Silently dropping
 * it would be an authority-shape lie of the same kind as the *at flags: the
 * caller believes those signals cannot interrupt the wait, and they would.
 * Go always passes NULL, so this costs it nothing, and a caller that genuinely
 * wants atomic mask-and-wait gets a clear ENOSYS instead of a wait that
 * quietly does not honour its mask.
 */
uint64_t
sys_epoll_pwait(uint64_t epfd, uint64_t events_ptr, uint64_t maxevents,
                uint64_t timeout_ms, uint64_t sigmask)
{
    if (sigmask != 0)
        return SYS_ERR(ENOSYS);   /* atomic mask-and-wait not implemented */
    return sys_epoll_wait(epfd, events_ptr, maxevents, timeout_ms);
}

uint64_t
sys_epoll_pwait2(uint64_t epfd, uint64_t events_ptr, uint64_t maxevents,
                 uint64_t ts_ptr, uint64_t sigmask)
{
    if (sigmask != 0)
        return SYS_ERR(ENOSYS);

    uint64_t timeout_ms;
    SC_PROPAGATE(poll_timeout_ms(ts_ptr, NS_PER_MS, &timeout_ms));
    return sys_epoll_wait(epfd, events_ptr, maxevents, timeout_ms);
}
