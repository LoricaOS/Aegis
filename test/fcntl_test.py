#!/usr/bin/env python3
"""Exercise fcntl and its descriptor pins against the kernel's file table."""

from c_source import ROOT, kernel_function, run_host_c


program = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "kernel/include/aegis_errno.h"
#undef __unused /* Darwin macro conflicts with k_stat_t. */
#define AEGIS_SPINLOCK_H
#define SPINLOCK_INIT 0
typedef int spinlock_t, irqflags_t;
#include "kernel/fs/fd_table.h"

/* Exercise both Linux flag layouts independently of the host headers. */
#undef __aarch64__
#if TEST_ARM64
#define __aarch64__ 1
enum { DIRECT = 0x10000, DIRECTORY = 0x4000 };
#else
enum { DIRECT = 0x4000, DIRECTORY = 0x10000 };
#endif

static int spin_lock_irqsave(int *lock) { assert(!*lock); *lock = 1; return 0; }
static void spin_unlock_irqrestore(int *lock, int flags) {
    assert(*lock && !flags); *lock = 0;
}
static fd_table_t table = {.magic = FD_TABLE_MAGIC};
static fd_table_t copy;
#define FD_TABLE_PAGES 1
static void *kva_alloc_pages(unsigned pages) {
    assert(!table.lock && pages == FD_TABLE_PAGES);
    return memset(&copy, 0xa5, sizeof copy);
}
#define fd_table_assert_live(t, who) assert((t)->magic == FD_TABLE_MAGIC)
typedef struct { fd_table_t *fd_table; } aegis_process_t;
static aegis_process_t caller = {&table};
#define current_proc() (&caller)

/* The fixture uses a regular file, never a socket. */
typedef struct { int nonblocking; } sock_t, unix_sock_t;
#define SOCK_NONE UINT32_MAX
#define UNIX_NONE UINT32_MAX
#define sock_id_from_file(f) SOCK_NONE
#define unix_sock_id_from_file(f) UNIX_NONE
#define sock_get(id) ((sock_t *)0)
#define unix_sock_get(id) ((unix_sock_t *)0)

static unsigned refs = 1;
static void hold(void *p) { assert(table.lock && p == &refs); ++refs; }
static void drop(void *p) { assert(!table.lock && p == &refs && refs); --refs; }
static const vfs_ops_t ops = {.dup = hold, .close = drop, .seekable = 1};
'''
for name in ("fd_table_alloc", "fd_table_copy", "fd_table_install",
             "pin_slot", "fd_table_pin", "fd_table_unpin", "fd_table_update_flags"):
    program += kernel_function("kernel/fs/fd_table.c", name)
for name in ("reserve_open", "finish_open", "fd_dup_lowest", "fd_dup_exact",
             "sys_fcntl", "sys_getrusage"):
    program += kernel_function("kernel/syscall/sys_file.c", name)

program += r'''
int main(void)
{
    const vfs_file_t file = {.ops = &ops, .priv = &refs, .flags = VFS_O_RDWR,
                             .kflags = VFS_KF_AUTH_GATED, .cap_rights = 1};
    table.fds[3] = file;
    /* musl LP64 struct flock. A query must not rewrite l_type to F_UNLCK. */
    struct { int16_t type, whence; int64_t start, len; int32_t pid; } lock = {1, 0, 8, 32, 0};
    unsigned char before[sizeof lock];
    memcpy(before, &lock, sizeof lock);
    const int commands[] = {5, 6, 7, 36, 37, 38};
    for (unsigned i = 0; i < sizeof commands / sizeof *commands; i++) {
        int cmd = commands[i];
        assert(sys_fcntl(3, cmd, (uintptr_t)&lock) == SYS_ERR(EOPNOTSUPP));
        assert(sys_fcntl(3, cmd, 0) == SYS_ERR(EOPNOTSUPP));
        assert(sys_fcntl(4, cmd, (uintptr_t)&lock) == SYS_ERR(EBADF));
        assert(sys_fcntl(PROC_MAX_FDS, cmd, 0) == SYS_ERR(EBADF));
        assert(sys_fcntl(0x100000003ULL, cmd, 0) == SYS_ERR(EBADF));
        assert(!memcmp(before, &lock, sizeof lock));
        assert(!memcmp(&table.fds[3], &file, sizeof file));
        assert(refs == 1 && !table.lock);
    }
    assert(sys_fcntl(3, 999, 0) == SYS_ERR(EINVAL));
    assert(sys_fcntl(3, 2, 1) == 0 && sys_fcntl(3, 1, 0) == 1);
    assert(sys_fcntl(3, 4, VFS_O_APPEND | VFS_O_NONBLOCK | VFS_O_WRONLY) == 0);
    const unsigned unsupported[] = { 0x2000, DIRECT, 0x40000 };
    for (unsigned i = 0; i < 3; i++) {
        assert(sys_fcntl(3, 4, unsupported[i]) == SYS_ERR(EOPNOTSUPP));
        assert(sys_fcntl(3, 3, 0) == (VFS_O_RDWR | VFS_O_APPEND | VFS_O_NONBLOCK));
    }
    /* F_SETFL ignores creation flags such as O_DIRECTORY. */
    assert(sys_fcntl(3, 4, DIRECTORY | VFS_O_NONBLOCK) == 0);
    assert(sys_fcntl(3, 3, 0) == (VFS_O_RDWR | VFS_O_NONBLOCK));
    assert(sys_fcntl(3, 4, 0) == 0 && sys_fcntl(3, 3, 0) == VFS_O_RDWR);
    assert(sys_fcntl(3, 1, 0) == 1);
    assert(sys_fcntl(3, 2, 0) == 0 && !memcmp(&table.fds[3], &file, sizeof file));
    assert(sys_fcntl(3, 1030, 3) == 4 && sys_fcntl(4, 1, 0) == 1);
    assert(refs == 2 && !table.lock);

    /* Two opens overlap. Other allocators may use neither number, and a
     * fork can only inherit descriptors already visible at the snapshot. */
    int a = reserve_open(&table), b = reserve_open(&table);
    assert(a == 0 && b == 1 && !table.lock);
    assert(sys_fcntl(a, 1, 0) == SYS_ERR(EBADF));
    assert(fd_dup_exact(&table, 3, a, 0, 0) == -EBUSY && refs == 2);
    assert(fd_dup_lowest(&table, 3, 0, 0) == 2 && refs == 3);
    static const vfs_ops_t other = {0};
    vfs_file_t opened = {.ops = &other};
    assert(fd_table_install(&table, &opened) == 5);
    table.fds[PROC_MAX_FDS - 1] = (vfs_file_t){
        .ops = &other, .priv = &table, .offset = 17, .size = 8192, .flags = VFS_FD_CLOEXEC,
        .kflags = VFS_KF_PROTECTED, .cap_root_inode = 98, .cap_rights = 19, .cap_root_gen = 88
    };
    assert(fd_table_copy(&table) == &copy && refs == 6);
    for (unsigned i = 0; i < PROC_MAX_FDS; ++i) {
        if (table.fds[i].ops)
            assert(!memcmp(&copy.fds[i], &table.fds[i], sizeof(vfs_file_t)));
        else
            assert(!copy.fds[i].ops && !copy.fds[i].kflags && !copy.fds[i].cap_rights);
    }
    assert(!copy.fds[a].ops && !copy.fds[b].ops && copy.fds[5].ops == &other);
    assert(fd_table_install(&copy, &opened) == a && fd_table_install(&copy, &opened) == b);
    assert(finish_open(&table, b, 0, &opened, VFS_O_CLOEXEC) == (uint64_t)b);
    assert(!table.opening[b] && table.fds[b].ops == &other && sys_fcntl(b, 1, 0) == 1);
    assert(finish_open(&table, a, -ENOENT, &opened, 0) == SYS_ERR(ENOENT));
    assert(!table.fds[a].ops && fd_table_install(&table, &opened) == a);

    unsigned char buf[144];
    memset(buf, 0xa5, sizeof buf);
    assert(sys_getrusage(0, (uintptr_t)buf) == SYS_ERR(ENOSYS));
    assert(sys_getrusage(0, 0) == SYS_ERR(ENOSYS));
    for (unsigned i = 0; i < sizeof buf; ++i) assert(buf[i] == 0xa5);
    return 0;
}
'''

for arm64 in (0, 1):
    run_host_c(program, f"-DTEST_ARM64={arm64}", "-I", ROOT, "-iquote", ROOT / "kernel/core")
print("fcntl and getrusage checks: ok")
