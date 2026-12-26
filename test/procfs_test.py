#!/usr/bin/env python3
"""Check procfs text, record boundaries and byte counts with small buffers."""

import os
from pathlib import Path
import subprocess
import tempfile

from c_source import ROOT, function


procfs = (ROOT / "kernel/fs/procfs.c").read_text()
program = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#undef __unused
#include "kernel/mm/pmm.h"
#include "kernel/fs/mount.h"
#define AEGIS_SPINLOCK_H
typedef unsigned long irqflags_t;
#include "kernel/fs/fs_ops.h"
#include "kernel/mm/vma.h"

uint64_t pmm_total_pages(void) { return 1048576; }
uint64_t pmm_free_pages(void) { return 123; }
uint64_t arch_get_ticks(void) { return 1203; }

enum { TASK_RUNNING, TASK_BLOCKED, TASK_ZOMBIE, TASK_STOPPED };
typedef struct aegis_task {
    uint32_t state, is_user;
    struct aegis_task *next;
} aegis_task_t;
typedef struct aegis_process {
    aegis_task_t task;
    char exe_path[256];
    uint32_t pid, tgid, ppid, pgid, sid, uid, gid;
} aegis_process_t;
static aegis_process_t proc = {
    .task = { .state=TASK_BLOCKED, .is_user=1 }, .exe_path="/bin/vigil",
    .pid=42, .tgid=40, .ppid=17, .pgid=14, .sid=9, .uid=1001, .gid=1002
};

uint64_t vma_size_bytes(aegis_process_t *p)
{
    assert(p == &proc);
    return (1ULL << 32) + 4096;
}

uint32_t vma_snapshot(aegis_process_t *p, vma_entry_t *out, uint32_t capacity)
{
    static const vma_entry_t entries[] = {
        { .base=0xab000, .len=4096, .prot=5, .type=VMA_ELF_TEXT },
        { .base=0x100000, .len=4096, .prot=1, .type=VMA_FILE },
        { .base=0x101000, .len=4096, .prot=1, .type=VMA_FILE_COPY },
        { .base=0x102000, .len=4096, .prot=1, .type=VMA_SHARED_RO },
        { .base=0x103000, .len=4096, .prot=3, .type=VMA_SHARED },
        { .base=0x104000, .len=4096, .prot=0, .type=VMA_SHARED_ANON },
        { .base=0x105000, .len=4096, .prot=3, .type=VMA_SHARED_ANON },
        { .base=0x12345678000, .len=4096, .prot=3, .type=VMA_MMAP },
    };
    uint32_t count = sizeof(entries) / sizeof(entries[0]);
    assert(p == &proc && capacity >= count);
    memcpy(out, entries, sizeof(entries));
    return count;
}

static int statfs(uint64_t *total, uint64_t *free_kb)
{
    *total = 456;
    *free_kb = 10;
    return 0;
}
static const char *devname(void) { return "root"; }
const fs_ops_t *g_rootfs = &(fs_ops_t){ .name="ext2", .statfs=statfs, .devname=devname };

int mount_info(unsigned slot, mount_info_t *info)
{
    static const mount_info_t mounts[] = {
        { .source="tmp", .target="/mnt/tmp", .type="tmpfs" },
        { .source="sda", .target="/mnt/os", .type="ext4", .total_kb=42,
          .free_kb=1, .generation=UINT64_MAX, .writable=1 },
    };
    if (slot >= sizeof(mounts) / sizeof(mounts[0]))
        return 0;
    *info = mounts[slot];
    return 1;
}
'''
for name in """
    pfs_end pfs_finish pfs_bput pfs_bstr pfs_bnum pfs_bdec pfs_bhex pfs_line
    pfs_basename pfs_state pfs_threads_locked gen_stat gen_status
    gen_exe gen_cmdline gen_maps gen_meminfo gen_uptime pfs_dynamic_mounts
    gen_mounts gen_volumes
""".split():
    program += function(procfs, name)

program += r'''
static uint32_t maps(char *b, uint32_t n) { return gen_maps(b, n, &proc); }
static uint32_t exe(char *b, uint32_t n) { return gen_exe(b, n, &proc); }
static uint32_t cmdline(char *b, uint32_t n) { return gen_cmdline(b, n, &proc); }
static uint32_t task_stat(char *b, uint32_t n) { return gen_stat(b, n, &proc); }
static uint32_t status(char *b, uint32_t n) { return gen_status(b, n, &proc); }

enum format { TEXT, ROWS, ARGV };
static void check(uint32_t (*gen)(char *, uint32_t), const char *expected, enum format fmt)
{
    size_t len = strlen(expected);
    char storage[PAGE_SIZE + 2];
    char *buf = storage + 1;
    for (uint32_t cap = 0; cap <= PAGE_SIZE; cap++) {
        memset(storage, '#', sizeof(storage));
        size_t n = cap ? cap - 1 : 0;
        if (n > len)
            n = len;
        while (fmt == ROWS && n && expected[n - 1] != '\n')
            n--;
        assert(gen(buf, cap) == n + (fmt == ARGV && cap != 0));
        assert(memcmp(buf, expected, n) == 0);
        assert(!cap || buf[n] == '\0');
        assert(storage[0] == '#' && buf[cap] == '#');
    }
}

static void check_process(unsigned threads)
{
    /* Field numbers are one-based. In particular, 8 is tpgid, not tgid. */
    const unsigned long long fields[52] = {
        [4]=17, [5]=14, [6]=9, [20]=threads, [23]=4294971392ULL
    };
    char expected[256] = "42 (vigil) S";
    for (unsigned i = 4; i <= 51; i++) {
        size_t n = strlen(expected);
        snprintf(expected + n, sizeof(expected) - n, " %llu", fields[i]);
    }
    strcat(expected, "\n");
    check(task_stat, expected, TEXT);
    snprintf(expected, sizeof(expected),
             "Name:\tvigil\nState:\tS (sleeping)\nTgid:\t40\nPid:\t42\nPPid:\t17\n"
             "Uid:\t1001\nGid:\t1002\nVmSize:\t4194308 kB\nThreads:\t%u\n", threads);
    check(status, expected, TEXT);
}

int main(void)
{
    aegis_task_t kernel = { .next=&proc.task };
    aegis_process_t other = { .task={TASK_RUNNING, 1, &kernel}, .pid=50, .tgid=50 };
    aegis_process_t leader = { .task={TASK_STOPPED, 1, &other.task}, .pid=40, .tgid=40 };
    proc.task.next = &leader.task;
    check_process(2);
    leader.task.state = TASK_ZOMBIE;
    check_process(1);
    check(gen_meminfo, "MemTotal:       4194304 kB\nMemFree:        492 kB\n"
                       "MemAvailable:   492 kB\n", TEXT);
    check(gen_uptime, "12.03 12.03\n", TEXT);
    check(exe, "/bin/vigil\n", TEXT);
    check(cmdline, "/bin/vigil", ARGV);
    check(maps, "000ab000-000ac000 r-xp 00000000 00:00 0         /bin/vigil\n"
                "00100000-00101000 r--p 00000000 00:00 0\n"
                "00101000-00102000 r--p 00000000 00:00 0\n"
                "00102000-00103000 r--s 00000000 00:00 0\n"
                "00103000-00104000 rw-s 00000000 00:00 0\n"
                "00104000-00105000 ---s 00000000 00:00 0\n"
                "00105000-00106000 rw-s 00000000 00:00 0\n"
                "12345678000-12345679000 rw-p 00000000 00:00 0\n", ROWS);
    check(gen_mounts, "root / ext2 456 10\nramfs /tmp ramfs 0 0\nramfs /run ramfs 0 0\n"
                      "tmp /mnt/tmp tmpfs 0 0\nsda /mnt/os ext4 42 1\n", ROWS);
    check(gen_volumes, "sda /mnt/os ext4 18446744073709551615 rw 42 1\n", ROWS);
    return 0;
}
'''

with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "procfs"
    subprocess.run([os.getenv("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-I", ROOT, "-I", ROOT / "kernel/core", "-x", "c", "-", "-o", exe],
                   input=program, text=True, check=True)
    subprocess.run([exe], check=True, timeout=5)

print("procfs output checks: ok")
