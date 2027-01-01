#!/usr/bin/env python3
"""Run the kernel cwd syscalls with an ext2-style parent and virtual directories."""

from c_source import ROOT, kernel_function, run_host_c

program = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "kernel/include/aegis_errno.h"
#define ARCH_H
#define USER_ADDR_MAX UINT64_MAX
#include "kernel/syscall/syscall_util.h"

typedef struct { char cwd[256]; } aegis_process_t;
static aegis_process_t caller = {"/home/river"};
#define current_proc() (&caller)
static uintptr_t denied_page, fault_at;
static unsigned checks;
int uaccess_range_mapped(uint64_t p, uint64_t len) { return p && len; }
int uaccess_range_accessible(uint64_t p, uint64_t len, uint32_t prot) {
    assert(prot == 1 && len && len <= 4096 - (p & 4095));
    ++checks;
    if (p == denied_page) return 0;
    return uaccess_range_mapped(p, len);
}
static int copy_from_user(void *to, const void *from, size_t len) {
    assert(len == 1 && (uintptr_t)from != denied_page);
    if ((uintptr_t)from == fault_at) return 1;
    memcpy(to, from, len);
    return 0;
}
static int copy_to_user_checked_(uintptr_t to, const void *from, size_t len) {
    memcpy((void *)to, from, len);
    return 1;
}

#define S_IFMT 0170000
#define S_IFDIR 0040000
typedef struct { unsigned st_mode; } k_stat_t;
static char deep[257];
static int vfs_stat_path(const char *path, k_stat_t *st) {
    static const char *dirs[] = {
        "/", "/home", "/home/river", "/home/river/.cache", "/home/...", "/proc",
        "/dev", "/dev/pts", "/tmp", "/tmp/work",
        "/home/river/.."  /* ext2 can follow this even with the old syscall */
    };
    st->st_mode = S_IFDIR;
    for (unsigned i = 0; i < sizeof(dirs) / sizeof(*dirs); ++i)
        if (!strcmp(path, dirs[i])) return 0;
    if (deep[0] && !strcmp(path, deep)) return 0;
    if (!strcmp(path, "/home/river/file")) { st->st_mode = 0100000; return 0; }
    return -ENOENT;
}
'''
program += kernel_function("kernel/fs/vfs.c", "path_canonicalize")
program += kernel_function("kernel/mm/uaccess.h", "copy_string_chunk")
program += kernel_function("kernel/syscall/uaccess_check.c", "copy_user_string")
for name in ("copy_path_from_user", "sys_chdir", "sys_getcwd"):
    program += kernel_function("kernel/syscall/sys_file.c", name)
program += r'''
static void change(const char *arg, uint64_t result, const char *expected) {
    char actual[256];
    assert(sys_chdir((uintptr_t)arg) == result);
    assert(sys_getcwd((uintptr_t)actual, strlen(expected)) == SYS_ERR(ERANGE));
    assert(sys_getcwd((uintptr_t)actual, sizeof(actual)) == strlen(expected) + 1);
    assert(!strcmp(actual, expected));
}
int main(void) {
    static char pages[8192] __attribute__((aligned(4096)));
    uintptr_t edge = (uintptr_t)&pages[4096];
    char out[16];
    denied_page = edge;
    memset(pages, 'a', sizeof(pages));
    pages[4095] = 0;
    assert(copy_user_string(out, edge - 3, sizeof(out)) == 3 && !strcmp(out, "aa"));
    assert(checks == 1); /* Last readable byte was the terminator. */
    pages[4095] = 'x';
    assert(copy_user_string(out, edge - 3, sizeof(out)) == -EFAULT && checks == 3);
    denied_page = 0;
    pages[4097] = 0;
    assert(copy_user_string(out, edge - 3, sizeof(out)) == 5 && !strcmp(out, "aaxa"));
    fault_at = edge + 1;
    assert(copy_user_string(out, edge - 3, sizeof(out)) == -EFAULT);
    fault_at = 0;
    assert(copy_user_string(out, edge - 3, 4) == 0 && !strcmp(out, "aax"));
    assert(copy_user_string(out, UINT64_MAX, sizeof(out)) == -EFAULT);
    assert(copy_user_string(out, edge, 0) == -EINVAL);
    assert(copy_user_string(out, edge, 1) == 0 && !out[0]);

    change("..", 0, "/home");
    change("...", 0, "/home/...");
    change("../river/.cache", 0, "/home/river/.cache");
    change("./..//.", 0, "/home/river");
    change("missing/..", SYS_ERR(ENOENT), "/home/river");
    change("file/..", SYS_ERR(ENOTDIR), "/home/river");
    change("file", SYS_ERR(ENOTDIR), "/home/river");
    change("", SYS_ERR(ENOENT), "/home/river");
    change(NULL, SYS_ERR(EFAULT), "/home/river");
    change("/dev//./pts/", 0, "/dev/pts");
    change("../../proc", 0, "/proc");
    change("../tmp/work", 0, "/tmp/work");
    change("../../../..", 0, "/");
    for (int i = 0; i < 150; ++i) change("..", 0, "/");

    deep[0] = '/';
    memset(deep + 1, 'a', 254);
    change(deep, 0, deep);
    change("child", SYS_ERR(ENAMETOOLONG), deep);
    change("..", 0, "/");
    deep[255] = 'a';
    change(deep, SYS_ERR(ENAMETOOLONG), "/");
    return 0;
}
'''
run_host_c(program, "-I", ROOT, "-iquote", ROOT / "kernel/arch/x86_64")
print("chdir/getcwd parent navigation, virtual directories and errors: ok")
