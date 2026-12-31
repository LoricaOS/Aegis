/* kernel/net/epoll.h — epoll implementation */
#ifndef EPOLL_H
#define EPOLL_H

#include "sched.h"
#include "waitq.h"
#include "vfs.h"
#include "proc.h"
#include "../lib/refcount.h"
#include <stddef.h>
#include <stdint.h>

/* Audit availability chain: 8 global instances with no per-process accounting
 * let one zero-cap process hold every slot (epoll_create1 -> EMFILE
 * system-wide). 64 raises the bar; each instance is ~1 KB BSS (watches[64]),
 * so 8 -> 64 is ~56 KB — negligible under the 8 MB ceiling. */
#define EPOLL_MAX_INSTANCES  64
#define EPOLL_MAX_WATCHES    64
#define EPOLL_NONE           0xFFFFFFFFU

/* Linux epoll event flags (values match the Linux ABI exactly). */
#define EPOLLIN       0x00000001U
#define EPOLLPRI      0x00000002U
#define EPOLLOUT      0x00000004U
#define EPOLLERR      0x00000008U
#define EPOLLHUP      0x00000010U
#define EPOLLRDHUP    0x00002000U
#define EPOLLONESHOT  0x40000000U   /* one-shot: disarm after first report */
#define EPOLLET       0x80000000U   /* edge-triggered */

/* Mask of behaviour flags (not readiness bits). Stripped when comparing
 * the requested interest set against computed readiness. */
#define EPOLL_BEHAVIOUR_FLAGS  (EPOLLET | EPOLLONESHOT)

/* Readiness conditions Linux reports unconditionally (the caller does NOT
 * need to request them in events). EPOLLERR/EPOLLHUP are always delivered;
 * EPOLLRDHUP only when explicitly requested. */
#define EPOLL_ALWAYS_REPORT  (EPOLLERR | EPOLLHUP)

/* EPOLL_CTL opcodes */
#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_DEL 2
#define EPOLL_CTL_MOD 3

/* Linux packs epoll_event on x86-64. AArch64 aligns the 64-bit user
 * cookie naturally. Name the gap so output always initialises those bytes. */
#ifdef __aarch64__
typedef struct {
    uint32_t events;
    uint32_t reserved;
    uint64_t data;
} k_epoll_event_t;
_Static_assert(sizeof(k_epoll_event_t) == 16 && offsetof(k_epoll_event_t, data) == 8,
               "AArch64 epoll_event ABI");
#else
typedef struct __attribute__((packed)) {
    uint32_t events;
    uint64_t data;
} k_epoll_event_t;
_Static_assert(sizeof(k_epoll_event_t) == 12 && offsetof(k_epoll_event_t, data) == 4,
               "x86-64 epoll_event ABI");
#endif

typedef struct {
    uint32_t fd;
    uint32_t events;        /* interest mask (incl. EPOLLET/EPOLLONESHOT) */
    uint64_t data;
    uint8_t  in_use;
    /* EPOLLONESHOT: once an event is delivered for this watch, it is
     * disarmed until EPOLL_CTL_MOD re-arms it (re-sets events). */
    uint8_t  oneshot_disabled;
} epoll_watch_t;

typedef struct {
    uint8_t        in_use;
    /* Reference count: one per fd pointing at this instance. dup/dup2/fcntl
     * F_DUPFD and fork (fd_table_copy) fire epoll_vfs_dup → refcount_inc;
     * epoll_vfs_close → refcount_dec_and_test and only frees on the last close.
     * Without this, dup-then-close / fork-then-close double-freed the instance
     * and handed a reused slot to the surviving fd (same UAF class as sock_t).
     * See docs/refcount-migration-spec.md §6. */
    refcount_t     refcount;
    epoll_watch_t  watches[EPOLL_MAX_WATCHES];
    uint8_t        nwatches;
    uint64_t       generation; /* watch-list mutations, guarded by epoll_lock */
    waitq_t        change_waiters;
} epoll_fd_t;

/* epoll_alloc: allocate an epoll instance. Returns epoll_id >= 0 or -1. */
int epoll_alloc(void);

/* epoll_get: return pointer to epoll_fd_t, or NULL if invalid. */
epoll_fd_t *epoll_get(uint32_t epoll_id);

/* epoll_free: release an epoll instance. */
void epoll_free(uint32_t epoll_id);

/* epoll_ctl_impl: add/del/mod a watch. */
int epoll_ctl_impl(uint32_t epoll_id, int op, int fd, k_epoll_event_t *ev);

/* epoll_notify: called from TCP/UDP when data or connection event occurs. */
void epoll_notify(uint32_t sock_id, uint32_t events);

/* Same timeout as poll: zero is nonblocking, UINT64_MAX waits indefinitely. */
int epoll_wait_impl(uint32_t epoll_id, uint64_t events_uptr,
                    int maxevents, uint64_t timeout_ms);

/* Publish the descriptor and its close-on-exec bit together. */
int epoll_open_fd(uint32_t epoll_id, aegis_process_t *proc, uint32_t flags);

/* Extract the epoll id from a descriptor already stabilised by fd_table_pin. */
uint32_t epoll_id_from_file(const vfs_file_t *file);

#endif /* EPOLL_H */
