#!/usr/bin/env python3
"""Run the PMM and sysinfo together against sparse physical memory maps."""

import os
from pathlib import Path
import subprocess
import tempfile

from c_source import ROOT, kernel_function


program = r'''
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "kernel/include/aegis_errno.h"
#include "kernel/mm/pmm.h"

typedef int spinlock_t, irqflags_t;
#define SPINLOCK_INIT 0
#define lockrank_register(...) ((void)0)
static int spin_lock_irqsave(int *lock) { assert(!*lock); *lock = 1; return 0; }
static void spin_unlock_irqrestore(int *lock, int flags) {
    assert(*lock && !flags); *lock = 0;
}
static void printk(const char *fmt, ...) { (void)fmt; }
#define panic_halt(msg) abort()
#define print_backtrace_from(...) ((void)0)
char _kernel_end[1];
#define ARCH_KERNEL_PHYS_BASE 0
#define ARCH_KERNEL_VIRT_BASE ((uintptr_t)_kernel_end)
#define arch_kern_phys_slide() 0

/* virt-style RAM base, partial end pages, holes and overlapping entries.
 * The optional high region puts byte counts beyond the 32-bit range. */
typedef struct { uint64_t base, len; } aegis_mem_region_t;
static const aegis_mem_region_t ram[] = {
    {0x40000001, 5 * PAGE_SIZE}, {0x40001000, 2 * PAGE_SIZE},
    {0x48000000, 4 * PAGE_SIZE},
    {0x100001000, 1ULL << 32}, {0x100002000, 2 * PAGE_SIZE},
};
static const aegis_mem_region_t reserved[] = {{0x40001000, PAGE_SIZE}};
static int high, fail_bitmap, allocations;
static uint32_t arch_mm_region_count(void) { return high ? 5 : 3; }
static const aegis_mem_region_t *arch_mm_get_regions(void) { return ram; }
static uint32_t arch_mm_reserved_region_count(void) { return 1; }
static const aegis_mem_region_t *arch_mm_get_reserved_regions(void) { return reserved; }
void *kva_alloc_pages(uint64_t n) {
    if (++allocations == 2 && fail_bitmap) return NULL;
    return calloc(n, PAGE_SIZE);
}
#include "kernel/mm/pmm.c"

static uint64_t ticks, result[15], residual;
static uint32_t tasks;
static uint64_t arch_get_ticks(void) { return ticks; }
static uint32_t proc_fork_count(void) { return tasks; }
static int user_ptr_writable(uint64_t p, uint64_t n) {
    return p == (uintptr_t)result && n == 112;
}
static uint64_t copy_to_user(void *dst, const void *src, uint64_t n) {
    assert(!pmm_lock && dst == result && n == 112);
    memcpy(dst, src, n - residual);
    return residual;
}
''' + kernel_function("kernel/syscall/sys_identity.c", "sys_sysinfo") + r'''
static void check(uint64_t total, uint64_t avail, uint64_t seconds) {
    /* Compare the running count against the actual bitmap after each change. */
    uint64_t clear = 0;
    for (uint64_t i = 0; i < s_scan_max_pages; ++i)
        clear += !(s_bitmap[i / 8] & (1u << (i % 8)));
    assert(clear == avail && pmm_free_pages() == clear);

    /* LP64 byte offsets. Check all padding and unused fields, plus a canary. */
    uint64_t expected[15] = {
        [0] = seconds, [4] = total * PAGE_SIZE, [5] = avail * PAGE_SIZE,
        [10] = tasks, [13] = 1, [14] = UINT64_MAX
    };
    memset(result, 0xff, sizeof(result));
    assert(sys_sysinfo((uintptr_t)result) == 0);
    assert(!memcmp(result, expected, sizeof(result)));
}

/* Compare the selected frame, bitmap and next-fit hint with a bitwise
 * scan. Exercise unaligned zone edges, wrapping, full runs and holes. */
static void check_scan(void) {
    uint8_t *saved = s_bitmap;
    uint8_t bitmap[43], expect[43];
    s_bitmap = bitmap;
    for (unsigned t = 0; t < 20000; ++t) {
        memset(bitmap, 0xff, sizeof(bitmap));
        for (unsigned k = 0; k < t % 13; ++k)
            bitmap[rand() % sizeof(bitmap)] = (uint8_t)rand();
        memcpy(expect, bitmap, sizeof(expect));
        unsigned start = 1 + rand() % 180;
        unsigned end = start + rand() % (sizeof(bitmap) * 8 - start + 1);
        unsigned first = start / 8, past = (end + 7) / 8;
        uint64_t hint = rand() % 50, want = hint;
        int hinted = t & 1;
        unsigned head = hinted && hint >= first && hint < past ? hint : first;
        uint64_t expected = 0;
        for (unsigned k = 0; k < (past - first) * 8; ++k) {
            unsigned pg = head * 8 + k;
            if (pg >= past * 8) pg -= (past - first) * 8;
            if (pg < start || pg >= end || (expect[pg / 8] & (1U << (pg % 8)))) continue;
            expect[pg / 8] |= 1U << (pg % 8);
            if (hinted) want = pg / 8;
            expected = pg * PAGE_SIZE;
            break;
        }
        s_free_pages = 99;
        assert(pmm_alloc_scan(start, end, hinted ? &hint : NULL) == expected);
        assert(hint == want && s_free_pages == 99u - !!expected);
        assert(!memcmp(bitmap, expect, sizeof(bitmap)));
    }
    s_bitmap = saved;
    s_free_pages = 0;
}

int main(int argc, char **argv) {
    (void)argv;
    check_scan();
    high = argc > 1;
    fail_bitmap = argc > 2;
    pmm_init();
    assert(pmm_total_pages() == 8 && pmm_free_pages() == 7);
    pmm_init_late();
    uint64_t total = 8 + (high && !fail_bitmap ? (1ULL << 32) / PAGE_SIZE : 0);
    tasks = 1;
    check(total, total - 1, 0);
    uint64_t page = pmm_alloc_page();
    assert(page);
    ticks = 200;
    tasks = 257;
    check(total, total - 2, 2);
    assert(pmm_ref_page(page) == 0);
    pmm_free_page(page);
    check(total, total - 2, 2);  /* one reference left */
    pmm_free_page(page);
    pmm_free_page(page);        /* already clear */
    ticks++;
    check(total, total - 1, 3);

    /* Batch boundaries, repeated references, MMIO and diagnostic mode
     * must have the same accounting as individual releases. */
    for (int debug = 0; debug < 2; ++debug) {
        pmm_set_debug(debug);
        pmm_set_acct(1);
        uint64_t frames[132];
        page = pmm_alloc_page();
        assert(page);
        for (int i = 0; i < 130; ++i) {
            assert(!pmm_ref_page(page));
            frames[i] = page;
        }
        frames[130] = s_scan_max_pages * PAGE_SIZE;
        frames[131] = page;
        uint64_t frees = s_acct_frees, unrefs = s_acct_unrefs, dbl = s_acct_dblfree;
        pmm_free_batch(frames, 0);
        pmm_free_batch(frames, 129);
        assert(pmm_page_refcount(page) == 2 && s_acct_unrefs == unrefs + 129);
        assert(s_acct_frees == frees && s_acct_dblfree == dbl);
        pmm_free_batch(frames + 129, 3);
        assert(s_acct_frees == frees + 1 && s_acct_unrefs == unrefs + 130);
        assert(s_acct_dblfree == dbl);
        pmm_free_batch(frames + 130, 2);
        assert(s_acct_dblfree == dbl + 1 && !pmm_lock);
        pmm_set_acct(0);
        check(total, total - 1, 3);
    }
    pmm_set_debug(0);

    uint64_t run = pmm_alloc_contig_low(3);
    assert(run && !pmm_alloc_contig_low(5));
    check(total, total - 4, 3);
    pmm_reserve_region(run, 3 * PAGE_SIZE);    /* already allocated */
    check(total, total - 4, 3);
    assert(pmm_unreserve_region(run, 3 * PAGE_SIZE) == 3);
    assert(pmm_unreserve_region(run, 3 * PAGE_SIZE) == 0);
    pmm_reserve_region(run + 1, PAGE_SIZE);    /* two partial pages */
    check(total, total - 3, 3);
    assert(pmm_unreserve_region(run, 2 * PAGE_SIZE) == 2);
    if (high && !fail_bitmap) {
        pmm_set_alloc_high_pref(1);
        page = pmm_alloc_page();
        assert(page >= (1ULL << 32));
        check(total, total - 2, 3);
        pmm_free_page(page);
    }
    check(total, total - 1, 3);
    assert(sys_sysinfo(0) == SYS_ERR(EFAULT));
    residual = 1;
    assert(sys_sysinfo((uintptr_t)result) == SYS_ERR(EFAULT));
    return 0;
}
'''

with tempfile.TemporaryDirectory() as tmp:
    # The harness above supplies these platform hooks.
    for header in ("arch.h", "printk.h", "spinlock.h", "fb.h", "stackshot.h"):
        (Path(tmp) / header).touch()
    exe = Path(tmp) / "sysinfo"
    subprocess.run([os.getenv("HOSTCC", "cc"), "-std=c11", "-O2", "-Wall", "-Wextra",
                    "-Werror", "-I", tmp, "-I", ROOT, "-x", "c", "-", "-o", exe],
                   input=program, text=True, check=True)
    for args in ([], ["high"], ["high", "fail-bitmap"]):
        subprocess.run([exe, *args], check=True, timeout=5)

print("PMM and sysinfo checks: ok")
