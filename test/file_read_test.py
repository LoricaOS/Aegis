#!/usr/bin/env python3
"""Exercise large read and positioned read through the real syscall paths."""

from c_source import kernel_function, run_host_c


program = r"""
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#define ENOCAP 200
#define SYS_ERR(e) ((uint64_t)-(e))
enum { VFS_O_ACCMODE = 3, VFS_O_WRONLY = 1, VFS_O_NONBLOCK = 4,
       VFS_KF_AUTH_GATED = 1, CAP_KIND_VFS_READ = 1, CAP_KIND_AUTH = 2 };
static unsigned denied;
#define cap_check(table, size, kind, rights) (denied & (kind))
static struct { int read_nonblock; } task;
#define sched_current() (&task)
typedef struct { int fd_table; } aegis_process_t;
static aegis_process_t caller;
#define current_proc() (&caller)

static uint8_t batch[131072], user[sizeof(batch)+2];
static int oom, eof, short_read, fault, unmap, pins, calls, too_many, io_error;
static uint64_t held, last_size, last_off;
static const uint64_t dst = (uintptr_t)(user+1);
static int user_ptr_valid(uint64_t p, uint64_t n) {
    return p == dst && n <= sizeof(batch)*2 && !unmap;
}
static int copy_to_user(void *p, const void *src, uint64_t n) {
    assert(pins == 1 && (uintptr_t)p == dst && n <= sizeof(batch));
    assert(!!held == (src == batch));
    if (fault == 1) return 1;
    memcpy(p, src, n);
    return 0;
}
static void *kva_alloc_pages(unsigned n) {
    assert(pins == 1 && n > 1 && n <= 32 && !held);
    if (oom) return 0;
    held = n;
    memset(batch, 0xcd, sizeof(batch));
    return batch;
}
static void kva_free_pages(void *data, unsigned n) {
    assert(pins == 1 && data == batch && n == held);
    held = 0;
}
static int read_file(void *priv, void *buf, uint64_t off, uint64_t n) {
    assert(!priv && pins == 1 && n <= (held ? held * 4096 : 4096));
    calls++; last_size = n; last_off = off;
    if (too_many) return n+1;
    if (io_error) return -EIO;
    if (eof) return 0;
    if (short_read) n = 517;
    memset(buf, 0xab, n);
    if (fault == 2) unmap = 1;
    return n;
}
static const struct ops {
    int (*read)(void *, void *, uint64_t, uint64_t);
    int (*read_next)(void *, void *, uint64_t);
} disk = {.read=read_file}, stream = {.read=read_file}, g_pipe_read_ops = {.read=read_file};
static const struct fs { const struct ops *file_ops; } root = {&disk}, *g_rootfs = &root;
typedef struct { const struct ops *ops; void *priv; uint64_t offset; int flags, kflags; } vfs_file_t;
typedef struct { vfs_file_t file; } fd_table_pin_t;
static vfs_file_t file = {.ops=&disk, .offset=12};
static int fd_table_pin(int table, int fd, fd_table_pin_t *pin) {
    assert(!pins && !table && fd == 7);
    pin->file = file; pins++; return 1;
}
static void fd_table_unpin(fd_table_pin_t *pin) {
    assert(pin->file.ops && !held && pins == 1); pins--;
}
static void fd_table_advance_offset(int t, int fd, fd_table_pin_t *pin, uint64_t n) {
    assert(!t && fd == 7 && pin->file.offset == file.offset && n);
    file.offset += n;
}
"""
for name in ("read_user_chunk", "sys_read", "sys_pread64"):
    program += kernel_function("kernel/syscall/sys_io.c", name)

program += r"""
int main(void) {
    file.kflags = VFS_KF_AUTH_GATED;
    denied = CAP_KIND_VFS_READ;
    assert(sys_read(7,dst,8192) == SYS_ERR(ENOCAP));
    denied = CAP_KIND_AUTH;
    assert(sys_read(7,dst,8192) == SYS_ERR(EACCES));
    assert(sys_pread64(7,dst,8192,99) == SYS_ERR(EACCES));
    denied = 0;
    assert(sys_read(7,dst,UINT64_MAX) == SYS_ERR(EFAULT));
    assert(!calls && !pins && !held);
    assert(sys_read(7,dst,sizeof(batch)*2) == sizeof(batch));
    assert(last_size == sizeof(batch) && last_off == 12 && file.offset == 12+sizeof(batch));
    assert(!user[0] && !user[sizeof(user)-1]);
    for (unsigned i = 1; i <= sizeof(batch); ++i) assert(user[i] == 0xab);
    uint64_t saved = file.offset;
    short_read = 1;
    user[518] = 42;
    assert(sys_pread64(7,dst,65001,98) == 517 && user[518] == 42);
    assert(last_size == 65001 && last_off == 98 && file.offset == saved);
    short_read = 0;
    for (fault = 1; fault <= 2; ++fault) {
        assert(sys_read(7,dst,8192) == SYS_ERR(EFAULT));
        unmap = 0;
        assert(sys_pread64(7,dst,8192,7) == SYS_ERR(EFAULT));
        unmap = 0;
    }
    fault = 0;
    too_many = 1;
    assert(sys_read(7,dst,8192) == SYS_ERR(EIO));
    too_many = 0; io_error = 1;
    assert(sys_read(7,dst,8192) == SYS_ERR(EIO));
    io_error = 0; eof = 1;
    assert(!sys_read(7,dst,8192) && file.offset == saved);
    eof = 0; oom = 1;
    assert(sys_read(7,dst,8192) == 4096 && file.offset == saved+4096);
    oom = 0; file.ops = &stream;
    assert(sys_read(7,dst,8192) == 4096 && file.offset == saved+8192);
    assert(!pins && !held && !task.read_nonblock);
}
"""
run_host_c(program, "-O2", "-fsanitize=address,undefined", "-fno-sanitize-recover=all")
print("read and pread: authority, bounds, offsets, faults and low-memory fallback PASS")
