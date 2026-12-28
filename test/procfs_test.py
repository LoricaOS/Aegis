#!/usr/bin/env python3
"""Check procfs text, record boundaries and byte counts with small buffers."""

import os
from pathlib import Path
import subprocess
import tempfile

from c_source import ROOT, function


procfs = (ROOT / "kernel/fs/procfs.c").read_text()
worker = (ROOT / "kernel/drivers/nvidia/gsp_worker.c").read_text()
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
#define CONFIG_NVIDIA 1
#include "kernel/drivers/nvidia/nvidia.h"
#include "kernel/drivers/fb.h"
#include "kernel/drivers/virtio_gpu.h"

static int adapter, virtual_screen;
static struct nvidia_info sample = {
    .boot0=0x1b5000a1, .subsystem=0x89f21043, .bus=1,
    .timer_running=1, .timer=1798300245568773312ull, .framebuffer=1, .timing=1,
    .width=2560, .height=1080, .scanline=83, .refresh_millihz=59978,
    .vblank_ns=9035919429ull,
};
int nvidia_read(struct nvidia_info *s) { *s = sample; return adapter; }
#ifdef CONFIG_NVIDIA_PERSISTENT
static struct nvidia_progress stats;
static unsigned stats_lock, reads;
static irqflags_t spin_lock_irqsave(unsigned *lock)
{
    assert(lock == &stats_lock && !*lock);
    *lock = 1;
    ++reads;
    return 1234;
}
static void spin_unlock_irqrestore(unsigned *lock, irqflags_t flags)
{
    assert(lock == &stats_lock && *lock && flags == 1234);
    *lock = 0;
}
''' + function(worker, "nvidia_progress_read") + r'''
#endif
int fb_get_phys_info(uint64_t *phys, uint32_t *w, uint32_t *h, uint32_t *pitch)
{
    *phys = 0x200000000ull;
    *w = sample.width; *h = sample.height; *pitch = 16384;
    return 1;
}
uint8_t *virtio_gpu_framebuffer(uint32_t *w, uint32_t *h, uint32_t *pitch)
{
    static uint8_t image;
    *w = 1280; *h = 800; *pitch = 5120;
    return virtual_screen ? &image : NULL;
}
void fb_stats_read(struct fb_stats *s)
{
    *s = (struct fb_stats){.frames=136, .full_frames=99, .device_cursor=virtual_screen};
}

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
    gen_mounts gen_volumes display_timing gen_nvidia gen_display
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
    /* Two snapshots of the RTX 5070 desktop. Optional timestamps must
     * disappear when the raster stalls or the virtual display takes over. */
#define COUNTERS "frames 136\nfull_frames 99\nbytes 0\npresent_ns 0\ncursor_moves 0\nerrors 0\n"
#define DIRECT "backend framebuffer\nwidth 2560\nheight 1080\ncursor software\n" COUNTERS
#define TIMING "refresh_millihz 59978\nvblank_ns 9035919429\n"
#define DEVICE "device GeForce RTX 5070 GB205\npci 10de:2f04 01:00.0\n" \
               "subsystem 1043:89f2\nboot0 1b5000a1\nptimer 1798300245568773312\n"
#define PRIMARY DEVICE "firmware_fb yes\nhead 0\nmode 2560x1080\nscanline 83\n" TIMING
#define SECONDARY DEVICE "firmware_fb no\ntiming unavailable\n"
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
#define COMPUTE(I,R,G) "compute_issued " #I "\ncompute_retired " #R "\n" \
                       "fp32_add_grids " #G "\nmatmul_grids " #G "\n"
#else
#define COMPUTE(I,R,G) ""
#endif
#ifdef CONFIG_NVIDIA_TENSOR_TEST
#define TENSORS(R,G) "tensor_rounds " #R "\ntiled_grids " #G "\n" \
                     "hmma_grids " #R "\nq4_grids " #G "\n"
#else
#define TENSORS(R,G) ""
#endif
    check(gen_nvidia, "device none\n", TEXT);
    check(gen_display, DIRECT, TEXT);
    adapter = 1;
#ifdef CONFIG_NVIDIA_PERSISTENT
    assert(!reads);
    check(gen_nvidia, PRIMARY "copy_engine offline\ncopy_issued 0\ncopy_retired 0\n"
          "copy_fences 0\ncopy_verified_bursts 0\n" COMPUTE(0,0,0) TENSORS(0,0), TEXT);
    assert(!stats_lock && reads == PAGE_SIZE + 1);
#else
    check(gen_nvidia, PRIMARY, TEXT);
#endif
    check(gen_display, DIRECT TIMING, TEXT);
    virtual_screen = 1;
    check(gen_display, "backend virtio-gpu\nwidth 1280\nheight 800\ncursor device\n" COUNTERS, TEXT);
    virtual_screen = sample.timing = 0;
    check(gen_display, DIRECT, TEXT);
    sample.framebuffer = 0;
#ifdef CONFIG_NVIDIA_PERSISTENT
    /* The copy channel belongs to the secondary adapter. Progress still
     * appears without scanout, including partial retirement and shutdown. */
    stats = (struct nvidia_progress){.running=1, .issued=1040, .retired=1037,
                                     .fences=5185, .bursts=129};
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    /* A pending batch must not contribute to either verified grid count. */
    stats.compute_issued = 536;
    stats.compute_retired = 528;
#endif
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    stats.tensor_rounds = 37;
#endif
    check(gen_nvidia, SECONDARY "copy_engine active\ncopy_issued 1040\ncopy_retired 1037\n"
          "copy_fences 5185\ncopy_verified_bursts 129\n" COMPUTE(536,528,264) TENSORS(37,74), TEXT);
    stats.failed = 1;
    check(gen_nvidia, SECONDARY "copy_engine failed\ncopy_issued 1040\ncopy_retired 1037\n"
          "copy_fences 5185\ncopy_verified_bursts 129\n" COMPUTE(536,528,264) TENSORS(37,74), TEXT);
    stats.running = 0;
    check(gen_nvidia, SECONDARY "copy_engine failed\ncopy_issued 1040\ncopy_retired 1037\n"
          "copy_fences 5185\ncopy_verified_bursts 129\n" COMPUTE(536,528,264) TENSORS(37,74), TEXT);
    stats = (struct nvidia_progress){.issued=4294967304ull, .retired=4294967304ull,
                                     .fences=21474836520ull, .bursts=536870913};
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    stats.compute_issued = stats.compute_retired = 8589934608ull;
#endif
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    stats.tensor_rounds = 4294967297ull;
#endif
    check(gen_nvidia, SECONDARY "copy_engine offline\ncopy_issued 4294967304\ncopy_retired 4294967304\n"
          "copy_fences 21474836520\ncopy_verified_bursts 536870913\n"
          COMPUTE(8589934608,8589934608,4294967304) TENSORS(4294967297,8589934594), TEXT);
    adapter = 0;
    check(gen_nvidia, "device none\n", TEXT);
    assert(!stats_lock && reads == 5 * (PAGE_SIZE + 1));
#else
    check(gen_nvidia, SECONDARY, TEXT);
#endif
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
    persistent = ["-DCONFIG_NVIDIA_PERSISTENT"]
    compute = [*persistent, "-DCONFIG_NVIDIA_COMPUTE_LIVE"]
    for flags in ([], persistent, compute, [*compute, "-DCONFIG_NVIDIA_TENSOR_TEST"]):
        subprocess.run([os.getenv("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                        *flags, "-I", ROOT, "-I", ROOT / "kernel/core", "-x", "c", "-", "-o", exe],
                       input=program, text=True, check=True)
        subprocess.run([exe], check=True, timeout=5)

print("procfs output checks: ok")
