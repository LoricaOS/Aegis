#!/usr/bin/env python3
"""Exercise pipe2 publication, pinning and stream I/O against the kernel pipe."""

from c_source import ROOT, kernel_function, run_host_c


program = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#undef __unused /* Darwin macro conflicts with k_stat_t. */
#define AEGIS_SPINLOCK_H
#define SPINLOCK_INIT 0
typedef int spinlock_t, irqflags_t;
static int spin_lock_irqsave(int *lock) { assert(!*lock); *lock = 1; return 0; }
static void spin_unlock_irqrestore(int *lock, int flags) {
    assert(*lock && !flags); *lock = 0;
}
#include "kernel/fs/fd_table.h"
#include "kernel/fs/fs_ops.h"
static const fs_ops_t root;
const fs_ops_t *g_rootfs = &root;
#define AEGIS_PROC_H
#define AEGIS_SCHED_H
#define AEGIS_WAIT_EVENT_H
#define AEGIS_SIGNAL_H
typedef struct aegis_task_t { int is_user, read_nonblock, write_nonblock; } aegis_task_t;
typedef struct {
    aegis_task_t task;
    fd_table_t *fd_table;
    int pid, admin_session;
} aegis_process_t;
static fd_table_t table = {.magic = FD_TABLE_MAGIC};
static aegis_process_t caller = {.fd_table = &table, .task.is_user = 1};
#define fd_table_assert_live(t, who) assert((t)->magic == FD_TABLE_MAGIC)
#define current_proc() (&caller)
#define sched_current() (&caller.task)
#define wait_event(q, cond) assert(0 && "unexpected blocking pipe operation")
#define signal_fatal_pending() 0
#define SIGPIPE 13
static int signals, denied;
#define cap_check(...) denied
static void signal_send_pid(int pid, int sig) {
    assert(pid == caller.pid && sig == SIGPIPE); ++signals;
}
#include "kernel/fs/pipe.c"
void waitq_wake_all(waitq_t *q) { assert(q && !table.lock); }
static pipe_t page;
static int live, allocations, oom;
void *kva_alloc_pages(uint64_t n) {
    assert(n == 1 && !live && !table.lock);
    if (oom) return NULL;
    live = 1; ++allocations;
    return &page;
}
void kva_free_pages(void *p, uint64_t n) {
    assert(live && p == &page && n == 1 && !table.lock && !page.lock);
    assert(!refcount_read(&page.read_refs) && !refcount_read(&page.write_refs));
    live = 0;
}

typedef struct { uint64_t iov_base, iov_len; } aegis_iovec_t;
static const vfs_ops_t other;
static int pair[2], steal = -1, copies;
static int pending_open;
static uint64_t residual;
#define user_ptr_valid(p, n) ((p) != 0)
#define user_ptr_writable(p, n) ((p) == (uintptr_t)pair && (n) == sizeof pair)
static uint64_t copy_to_user(void *dst, const void *src, uint64_t n) {
    assert(!table.lock && !page.lock);
    if (dst == pair) {
        const int *fds = src;
        assert(n == sizeof pair && !table.fds[fds[0]].ops && !table.fds[fds[1]].ops);
        ++copies;
        if (pending_open) {
            table.opening[fds[0]] = 1;
            pending_open = 0;
        }
        if (steal >= 0) { /* sibling open while the copy faults in a page */
            table.fds[fds[steal]].ops = &other;
            steal = -1;
        }
        assert(n >= residual);
        memcpy(dst, src, n - residual);
        return residual;
    }
    memcpy(dst, src, n);
    return 0;
}
static uint64_t copy_from_user(void *dst, const void *src, uint64_t n) {
    assert(!table.lock && !page.lock);
    memcpy(dst, src, n);
    return 0;
}
'''
for name in ("pin_slot", "fd_table_pin", "fd_table_unpin", "fd_table_advance_offset", "fd_table_set_offset"):
    program += kernel_function("kernel/fs/fd_table.c", name)
program += kernel_function("kernel/syscall/sys_file.c", "sys_pipe2")
for name in ("fd_content_write_allowed", "write_chunk", "write_user_chunk", "finish_write",
             "sys_write", "sys_writev", "read_user_chunk", "sys_read", "sys_readv",
             "sys_pread64", "sys_close"):
    program += kernel_function("kernel/syscall/sys_io.c", name)

program += r'''
int main(void)
{
    const uintptr_t out = (uintptr_t)pair;
    const uint32_t both = VFS_O_CLOEXEC | VFS_O_NONBLOCK;
    assert(sys_pipe2(out, VFS_O_WRONLY) == SYS_ERR(EINVAL));
    assert(sys_pipe2(out, both | 0x4000) == SYS_ERR(EINVAL));
    assert(sys_pipe2(out, both | (1ULL << 32)) == SYS_ERR(EINVAL));
    assert(sys_pipe2(0, 0) == SYS_ERR(EFAULT));
    assert(!allocations && !copies);
    oom = 1;
    assert(sys_pipe2(out, both) == SYS_ERR(ENOMEM) && !copies && !live);
    oom = 0;

    for (int i = 1; i < PROC_MAX_FDS; i++) table.fds[i].ops = &other;
    assert(sys_pipe2(out, 0) == SYS_ERR(EMFILE));
    assert(!live && !copies && !table.fds[0].ops);
    table.fds[1].ops = NULL;
    steal = 0;
    assert(sys_pipe2(out, both) == SYS_ERR(EMFILE));
    assert(!live && copies == 1 && table.fds[0].ops == &other && !table.fds[1].ops);
    memset(table.fds, 0, sizeof table.fds);
    for (residual = 1; residual <= sizeof pair; residual++) {
        steal = 1;
        assert(sys_pipe2(out, both) == SYS_ERR(EFAULT));
        assert(!live && !table.fds[0].ops && table.fds[1].ops == &other);
        table.fds[1].ops = NULL;
    }
    residual = 0;
    /* A sibling reserves the first candidate while the copy is in flight.
     * Its file is not visible yet. The pair must retry using other slots. */
    pending_open = 1;
    copies = 0;
    assert(sys_pipe2(out, both) == 0 && copies == 2);
    assert(pair[0] == 1 && pair[1] == 2 && !table.fds[0].ops && table.opening[0]);
    assert(sys_close(pair[0]) == 0 && sys_close(pair[1]) == 0 && !live);
    table.opening[0] = 0;
    const uint32_t modes[] = {0, VFS_O_CLOEXEC, VFS_O_NONBLOCK, both};
    for (unsigned i = 0; i < sizeof modes / sizeof *modes; i++) {
        copies = 0;
        steal = i % 2;
        assert(sys_pipe2(out, modes[i]) == 0 && copies == 2);
        assert(table.fds[i % 2].ops == &other && pair[0] == 1 - (int)(i % 2) && pair[1] == 2);
        assert(table.fds[pair[0]].flags == (modes[i] | VFS_O_RDONLY));
        assert(table.fds[pair[1]].flags == (modes[i] | VFS_O_WRONLY));
        assert(sys_close(pair[0]) == 0 && sys_close(pair[1]) == 0 && !live);
        table.fds[i % 2].ops = NULL;
    }

    assert(sys_pipe2(out, both) == 0);
    int r = pair[0], w = pair[1];
    static _Alignas(4096) char buf[4096] = "abc";
    const uintptr_t data = (uintptr_t)buf;
    aegis_iovec_t iov = {data, 1};
    denied = 1;
    assert(sys_read(r, data, 1) == SYS_ERR(ENOCAP));
    assert(sys_write(w, data, 1) == SYS_ERR(ENOCAP));
    denied = 0;
    assert(sys_read(r, data, 0) == 0);
    assert(sys_pread64(r, data, 1, 0) == SYS_ERR(ESPIPE));
    assert(sys_read(r, data, 1) == SYS_ERR(EAGAIN) && !caller.task.read_nonblock);
    assert(sys_readv(r, (uintptr_t)&iov, 1) == SYS_ERR(EAGAIN));
    assert(sys_write(w, data, PIPE_BUF_SIZE - 1) == PIPE_BUF_SIZE - 1);
    assert(sys_write(w, data, 2) == SYS_ERR(EAGAIN));
    assert(sys_writev(w, (uintptr_t)&iov, 1) == 1);
    assert(sys_write(w, data, 1) == SYS_ERR(EAGAIN) && !caller.task.write_nonblock);
    assert(sys_writev(w, (uintptr_t)&iov, 1) == SYS_ERR(EAGAIN) && !caller.task.write_nonblock);
    memset(buf, 0, sizeof buf);
    assert(sys_read(r, data, sizeof buf) == PIPE_BUF_SIZE);
    assert(!memcmp(buf, "abc", 3) && buf[PIPE_BUF_SIZE - 1] == 'a');
    assert(sys_write(w, data, sizeof buf) == PIPE_BUF_SIZE);
    assert(sys_close(w) == 0 && sys_read(r, data, sizeof buf) == PIPE_BUF_SIZE);
    assert(sys_read(r, data, 1) == 0 && sys_close(r) == 0 && !live);
    assert(sys_pipe2(out, both) == 0 && sys_close(pair[0]) == 0);
    assert(sys_write(pair[1], data, 1) == SYS_ERR(EPIPE) && signals == 1);
    assert(sys_close(pair[1]) == 0 && !live && !table.lock);
    return 0;
}
'''

run_host_c(program, "-I", ROOT, "-iquote", ROOT / "kernel/core",
           "-iquote", ROOT / "kernel/sched", "-iquote", ROOT / "kernel/proc",
           "-iquote", ROOT / "kernel/signal", "-iquote", ROOT / "kernel/mm")
print("pipe2 and nonblocking I/O checks: ok")
