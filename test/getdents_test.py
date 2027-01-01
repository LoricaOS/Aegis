#!/usr/bin/env python3
"""Read a ramfs directory in small batches and resume at returned d_off values."""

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
#define UACCESS_H
#define AEGIS_UACCESS_USER_H
#define SYSCALL_UTIL_H
#include "kernel/syscall/sys_impl.h"
#include "kernel/fs/fd_table.h"
#include "kernel/fs/fs_ops.h"
static const fs_ops_t root;
const fs_ops_t *g_rootfs = &root;
static fd_table_t table = {.magic = FD_TABLE_MAGIC};
#define fd_table_assert_live(t, who) assert((t)->magic == FD_TABLE_MAGIC)

#define AEGIS_PROC_H
#define AEGIS_SCHED_H
typedef struct { int is_user; } aegis_task_t;
typedef struct { fd_table_t *fd_table; unsigned uid, gid; } aegis_process_t;
static aegis_task_t task = {1};
static aegis_process_t caller = {&table, 1000, 1000};
#define current_proc() (&caller)
#define sched_current() (&task)
#include "kernel/fs/ramfs.c"
static ramfs_dir_handle_t handle;
static int allocated;
void *kva_alloc_pages(uint64_t n) {
    assert(n == 1 && !allocated);
    allocated = 1;
    return &handle;
}
void kva_free_pages(void *p, uint64_t n) {
    assert(n == 1 && allocated && p == &handle);
    allocated = 0;
}

static ramfs_t fs;
static char buf[80];
#define user_ptr_valid(p, n) ((p) == (uintptr_t)buf && (n) <= sizeof buf)
static uint64_t copy_to_user(void *dst, const void *src, uint64_t n) {
    assert(!table.lock && !fs.lock);
    memcpy(dst, src, n);
    return 0;
}
'''
for name in ("pin_slot", "fd_table_pin", "fd_table_unpin", "fd_table_advance_offset", "fd_table_set_offset"):
    program += kernel_function("kernel/fs/fd_table.c", name)
program += kernel_function("kernel/syscall/sys_dir.c", "sys_getdents64")
program += kernel_function("kernel/syscall/sys_file.c", "sys_lseek")

program += r'''
static int64_t record(unsigned pos, unsigned len, int type, const char *name)
{
    const linux_dirent64_t *d = (const void *)(buf + pos);
    assert(d->d_reclen == len && d->d_type == type);
    assert(!strcmp(buf + pos + 19, name));
    return d->d_off;
}

int main(void)
{
    ramfs_init(&fs, 01777);
    assert(!ramfs_populate(&fs, "one", NULL, 0));
    assert(!ramfs_mkdir(&fs, "cache", 0755));
    assert(!ramfs_populate(&fs, "last", NULL, 0));
    assert(!ramfs_opendir(&fs, &table.fds[3]));
    const uintptr_t out = (uintptr_t)buf;

    /* One byte short of the second record. Only "one" fits. */
    assert(sys_getdents64(3, out, 55) == 24);
    int64_t resume = record(0, 24, 8, "one");
    assert(resume == 1);
    for (unsigned n = 0; n < 32; n++) {
        assert(sys_getdents64(3, out, n) == SYS_ERR(EINVAL));
        assert(table.fds[3].offset == 1);
    }
    assert(sys_getdents64(3, out, 32) == 32);
    assert(record(0, 32, 4, "cache") == 2);
    assert(sys_getdents64(3, out, 24) == 24);
    assert(record(0, 24, 8, "last") == 3);
    assert(sys_getdents64(3, out, 1) == 0);
    assert(sys_getdents64(3, out, sizeof buf) == 0);

    assert(sys_lseek(3, 0, 2) == SYS_ERR(ESPIPE));
    assert(sys_lseek(3, -1, 0) == SYS_ERR(EINVAL));
    assert(sys_lseek(3, 0, 1) == 3);
    assert(sys_lseek(3, resume, 0) == 1);
    assert(sys_getdents64(3, out, sizeof buf) == 56);
    assert(record(0, 32, 4, "cache") == 2);
    assert(record(32, 24, 8, "last") == 3);
    assert(sys_lseek(3, 0, 0) == 0);
    assert(sys_getdents64(3, out, sizeof buf) == 80);
    assert(record(0, 24, 8, "one") == 1);
    assert(record(24, 32, 4, "cache") == 2);
    assert(record(56, 24, 8, "last") == 3);
    table.fds[3].ops->close(table.fds[3].priv);
    assert(!allocated && !ramfs_busy(&fs));

    static const vfs_ops_t stream;
    table.fds[4].ops = &stream;
    assert(sys_lseek(4, 0, 0) == SYS_ERR(ESPIPE));
    return 0;
}
'''

run_host_c(program, "-I", ROOT, "-iquote", ROOT / "kernel/core",
           "-iquote", ROOT / "kernel/sched", "-iquote", ROOT / "kernel/proc",
           "-iquote", ROOT / "kernel/mm")
print("getdents64 short batches, retry and rewind: ok")
