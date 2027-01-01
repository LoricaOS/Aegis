#!/usr/bin/env python3
"""Run the mmap fault implementation on poisoned physical pages and a bounded read device."""
import argparse
import re
from c_source import ROOT, kernel_function, run_host_c

memory = "kernel/syscall/sys_memory.c"
src = (ROOT / memory).read_text()
limits = re.findall(r"^#define MM_(?:FAULT|STREAM|BULK|ANON)_CLUSTER .+$", src, re.M)
limits += re.findall(r"^#define EXT2_READ_RUN_BYTES .+$", (ROOT / "kernel/fs/ext2_internal.h").read_text(), re.M)
buffers = re.findall(r"^static uint8_t [*]?s_filebuf.*;$", src, re.M)
program = "\n".join(limits) + r"""
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
enum {
    PAGE = 4096, NP = 96, LARGE = 8192, BASE = 0x100000, AEGIS_MAX_CPUS = 3,
    PROT_READ = 1, PROT_WRITE = 2, PROT_EXEC = 4, VMA_FILE = 2, VMA_MMAP = 1, VMA_STACK = 4,
    VMM_FLAG_PRESENT = 1, VMM_FLAG_WRITABLE = 2, VMM_FLAG_USER = 4, VMM_FLAG_NX = 8,
    EXT2_EGEN = -42
};
typedef struct { uint64_t pml4_phys; } aegis_process_t;
typedef struct {
    uint32_t prot, type, file_ino, file_gen;
    uint64_t base, len, file_off, file_size;
} vma_entry_t;
static aegis_process_t proc = {9};
static vma_entry_t v;
static struct cpu { unsigned cpu_id; } cpu;
static struct cpu *percpu_self(void) {return &cpu;}
static uint8_t pages[LARGE+1][PAGE], bounce[AEGIS_MAX_CPUS][32*PAGE];
static uint8_t bulk[MM_BULK_CLUSTER*PAGE], *direct_target;
typedef unsigned spinlock_t;
#define SPINLOCK_INIT 0
static spinlock_t s_bulk_lock;
static unsigned busy;
static int spin_trylock(spinlock_t *lk) {
    assert(!*lk);
    if (busy) return 0;
    *lk = 1;
    return 1;
}
static void spin_unlock(spinlock_t *lk) { assert(*lk); *lk = 0; }
static unsigned mapped[LARGE], allocations, max_pages, reads, zeroes, frees, last_len, available;
static int truncate_read;
static unsigned stale, error, fail_install, attempts, demand, overlap, bytes;
static uint64_t first_pos;

static int vma_find_copy(aegis_process_t *p, uint64_t va, vma_entry_t *out) {
    assert(p == &proc);
    *out = v;
    return va >= v.base && va < v.base + v.len;
}
static unsigned page(uint64_t table, uint64_t va) {
    assert(va >= v.base && va < v.base + v.len && va % PAGE == 0 && table == 9);
    return (va - v.base)/PAGE;
}
static int vmm_phys_of_user_raw(uint64_t table, uint64_t va) {
    return mapped[page(table, va)];
}
static uint64_t vmm_user_pte_conflict(uint64_t table, uint64_t start, uint64_t end) {
    for (; start < end; start += PAGE)
        if (vmm_phys_of_user_raw(table, start)) return start + PAGE;
    return 0;
}
static void *kva_alloc_pages(unsigned n) {
    if (n == MM_BULK_CLUSTER) {
        assert(s_bulk_lock);
        return cpu.cpu_id ? NULL : bulk;
    }
    assert(n == 16 || n == 32);
    return cpu.cpu_id == 2 || (cpu.cpu_id == 1 && n > 16) ? NULL : bounce[cpu.cpu_id];
}
static uint64_t pmm_free_pages(void) { return available; }
static uint64_t pmm_alloc_page(void) {
    if (allocations == max_pages) return 0;
    memset(pages[++allocations], 0xdd, PAGE);
    return allocations;
}
static void pmm_free_page(unsigned f) { assert(f && f <= allocations); frees++; }
static void *vmm_window_map(uint64_t f) {
    assert(f && f <= allocations && !direct_target);
    return direct_target = pages[f];
}
static void vmm_window_unmap(void) { assert(direct_target); direct_target = NULL; }
static void vmm_zero_page(unsigned f) { ++zeroes; memset(pages[f], 0, PAGE); }
static void vmm_write_phys_bytes(unsigned f, unsigned off, const void *src, unsigned n) {
    assert(off + n <= PAGE);
    memcpy(pages[f] + off, src, n);
}
static int vmm_try_map_user_page(uint64_t table, uint64_t va, unsigned frame, uint64_t mf) {
    unsigned i = page(table, va);
    assert(mf == (unsigned)(5 | (v.prot & PROT_WRITE) | ((v.prot & PROT_EXEC) ? 0 : 8)));
    if (!attempts) assert(i == demand);
    if (++attempts == fail_install) return -1;
    if (mapped[i]) { ++overlap; return 1; }
    mapped[i] = frame;
    return 0;
}
static int read_checked(unsigned ino, void *out, uint64_t pos, unsigned n, unsigned gen) {
    assert(ino == 7 && gen == 13 && pos >= v.file_off && pos+n <= v.file_size);
    assert(n <= EXT2_READ_RUN_BYTES);
    if (out == direct_target) assert(n <= PAGE && !s_bulk_lock);
    else if (out == bulk) assert(s_bulk_lock && n <= sizeof bulk);
    else {
        assert(n <= (cpu.cpu_id ? 16 : 32)*PAGE);
        assert(out == bounce[cpu.cpu_id] && !s_bulk_lock);
    }
    assert(n && pos+n <= v.file_off + v.len);
    if (!reads) first_pos = pos;
    if (++reads == stale) return EXT2_EGEN;
    if (reads == error) return -5;
    last_len = n;
    if (truncate_read >= 0 && reads == 1) {
        assert((unsigned)truncate_read <= n);
        n = truncate_read;
    }
    bytes += n;
    for (unsigned j=0; j<n; j++)
        ((uint8_t *)out)[j] = (pos+j)/PAGE + 1;
    return n;
}
static struct fs { int (*read_validated)(unsigned, void *, uint64_t, unsigned, unsigned); }
    fs = {read_checked}, *g_rootfs = &fs;
""" + "\n".join(buffers) + "\n" + kernel_function(memory, "mm_populate_fault_impl")
program += r"""
static void reset(void) {
    memset(mapped, 0, sizeof mapped);
    allocations = reads = zeroes = frees = last_len = stale = cpu.cpu_id = 0;
    error = fail_install = attempts = overlap = bytes = busy = 0;
    s_filebuf_bulk = NULL;
    max_pages = NP;
    available = 65536;
    v = (vma_entry_t){PROT_READ, VMA_FILE, 7, 13, BASE, NP*PAGE, 3*PAGE, (NP+3)*PAGE};
    truncate_read = -1;
}
static int fault(unsigned i) {
    attempts = 0;
    demand = i;
    int r = mm_populate_fault_impl(&proc, v.base+i*PAGE+97);
    assert(!direct_target && !s_bulk_lock);
    if (!r) assert(mapped[i]);
    return r;
}
static void check(unsigned i, unsigned copied) {
    assert(mapped[i]);
    for (unsigned j=0; j<PAGE; ++j)
        assert(pages[mapped[i]][j] == (j < copied ? (uint8_t)(v.file_off/PAGE+i+1) : 0));
}
static void large(void) {
    reset();
    /* Exercise both a page table boundary and an offset above 4 GiB. */
    v.base = 0x1ff000;
    v.len = LARGE*PAGE;
    v.file_off = 0x101003000UL;
    v.file_size = v.file_off+v.len;
    max_pages = LARGE;
}
static void windows(void) {
    for (unsigned j=0; j<32; j++) {
        large();
        max_pages = 1;
        assert(!fault(512+j) && allocations == 1 && reads == 1);
        check(512+j,PAGE);
        large();
        fail_install = 1;
        assert(fault(512+j) < 0 && allocations == 1 && frees == 1);
        large();
        fail_install = 2;
        assert(!fault(512+j) && allocations == 2 && frees == 1);
        check(512+j,PAGE);
        large();
        max_pages = 0;
        assert(fault(512+j) < 0 && !allocations && !reads);
        large();
        error = 1;
        assert(!fault(512+j) && reads == 2 && allocations == 1);
        check(512+j,PAGE);
        large();
        stale = 1;
        assert(fault(512+j) < 0 && reads == 1 && frees == 1);
        large();
        busy = 1;
        assert(!fault(512+j) && allocations <= 16 && !s_filebuf_bulk);
        check(512+j,PAGE);
        large();
        cpu.cpu_id = 2;
        v.file_size = v.file_off + (512+j)*PAGE + 97;
        assert(!fault(512+j) && allocations == 1 && last_len == 97);
        check(512+j,97);
        large();
        cpu.cpu_id = 2;
        stale = 1;
        assert(fault(512+j) < 0 && reads == 1 && frees == 1 && !attempts);
        large();
        cpu.cpu_id = 1;
        assert(!fault(512+j) && allocations <= 16);
        check(512+j,PAGE);
        large();
        available = 400;
        assert(!fault(512+j) && allocations == 1 && last_len == PAGE);
        check(512+j,PAGE);
        large();
        v.file_size -= j*PAGE+171;
        assert(!fault(LARGE-1-j));
        check(LARGE-1-j,PAGE-171);
        large();
        v.file_size -= 32*PAGE;
        assert(!fault(LARGE-32+j) && !reads && allocations == 1);
        check(LARGE-32+j,0);
        large();
        v.len -= 11*PAGE;
        assert(!fault(LARGE-12-j) && !fault(LARGE-12-j) && reads == 1);
        check(LARGE-12-j,PAGE);
        large();
        v.prot |= PROT_WRITE;
        assert(!fault(j) && allocations == 16 && first_pos == v.file_off+j*PAGE);
        large();
        v.prot = PROT_READ|PROT_EXEC;
        assert(!fault(j) && allocations == 16 && first_pos == v.file_off+j*PAGE);
        large();
        /* Simulate a resident copy, including a valid non-present PTE. */
        mapped[513] = LARGE;
        pages[LARGE][0] = 0x5a;
        assert(!fault(512+j) && !overlap && mapped[513] == LARGE && pages[LARGE][0] == 0x5a);
        if (j != 1) check(512+j,PAGE);
        if (j%16) {
            large();
            truncate_read = 255;
            assert(!fault(512+j) && reads == 2 && allocations == 1);
            check(512+j,PAGE);
            large();
            truncate_read = 255;
            stale = 2;
            assert(fault(512+j) < 0 && reads == 2 && frees == 1 && !attempts);

        }
    }
    for (unsigned j=0; j<MM_BULK_CLUSTER; j++) {
        large();
        assert(!fault(512) && !fault(528) && !fault(544));
        max_pages = allocations+1;
        unsigned base = 512 + MM_BULK_CLUSTER;
        assert(!fault(base+j) && last_len == MM_BULK_CLUSTER*PAGE && allocations == max_pages);
        check(base+j,PAGE);
        /* A sibling faults after partial installation. No reinstallation. */
        max_pages = LARGE;
        unsigned next = base + (j+1)%MM_BULK_CLUSTER;
        assert(!fault(next) && !overlap);
        check(next,PAGE);
    }
}
static void patterns(void) {
    /* Distinct occupied bands alone must not inflate regular strides. */
    for (unsigned step=32; step<=128; step+=16) {
        large();
        for (unsigned i=0; i<LARGE; i+=step) {
            assert(!fault(i));
            check(i,PAGE);
        }
        assert(allocations <= 16*((LARGE+step-1)/step) && !overlap);
    }
    /* Also vary the offset inside sparse intervals. One adjacent pair
     * is common and is insufficient evidence for streaming. */
    unsigned intervals[] = {32,33,47,48,63,64,65,96,127,128};
    for (unsigned k=0; k<sizeof intervals/sizeof intervals[0]; k++) {
        unsigned step = intervals[k];
        large();
        for (unsigned i=0; i<LARGE; i+=step) {
            unsigned j = i+(i/step*29)%step;
            if (j >= LARGE) break;
            if (!mapped[j]) assert(!fault(j));
            check(j,PAGE);
        }
        assert(allocations <= 16*((LARGE+step-1)/step) && !overlap);
        large();
        for (unsigned i=0; i<LARGE; i+=step) {
            assert(!fault(LARGE-1-i));
            check(LARGE-1-i,PAGE);
        }
        assert(allocations <= 16*((LARGE+step-1)/step) && !overlap);
    }
    for (int mode=0; mode<6; mode++) {
        large();
        int sparse = mode == 3 || mode == 4;
        unsigned count = sparse ? LARGE/128 : LARGE;
        for (unsigned i=0; i<count; ++i) {
            unsigned p = i;
            if (mode == 1) p = LARGE-1-i;
            if (mode == 2) p = i%512*16+i/512;
            if (mode == 3) p = i*128;
            if (mode == 4) p = i*128+(i*29)%128;
            if (mode == 5) p = i*499%LARGE;
            if (!mapped[p]) assert(!fault(p));
            check(p,PAGE);
        }
        assert(!overlap && !frees && bytes == allocations*PAGE);
        if (sparse) assert(allocations <= count*16 && reads <= count);
        else {
            assert(allocations == LARGE && reads <= LARGE/16);
            if (mode <= 2) assert(reads <= LARGE/32+1);
        }
    }
}
int main(void) {
    reset();
    assert(!fault(0) && last_len == 16*PAGE);
    assert(!fault(16) && last_len == 32*PAGE);
    assert(!fault(48) && last_len == 32*PAGE);
    assert(!fault(80) && last_len == 16*PAGE && !fault(90));
    assert(reads == 4 && allocations == NP && !zeroes);
    for (unsigned i=0; i<NP; ++i) check(i,PAGE);
    reset();
    assert(!fault(36) && last_len == 16*PAGE);
    v.len = 54*PAGE;
    assert(!fault(52) && last_len == 2*PAGE && !mapped[54]);
    reset();
    v.file_size = v.file_off + PAGE + 31;
    assert(!fault(0) && !mapped[2] && zeroes == 1);
    check(0,PAGE); check(1,31);
    assert(!fault(2) && reads == 1); check(2,0);
    reset();
    truncate_read = PAGE+3;
    assert(!fault(0) && !mapped[2]); check(0,PAGE); check(1,3);
    reset();
    v.type = VMA_MMAP;
    assert(!fault(1) && !reads && zeroes == 1); check(1,0);
    assert(!fault(0) && !fault(2) && !mapped[3]);  /* read-only */
    reset();
    v.type = VMA_MMAP;
    v.prot |= PROT_WRITE;
    assert(!fault(0) && !fault(1) && !fault(2) && allocations == 10);
    assert(!fault(10) && allocations == 18 && !mapped[18]);
    for (unsigned i = 0; i < 18; ++i) check(i,0);
    assert(!reads && zeroes == 18);
    assert(!fault(26) && !mapped[27]);            /* sparse */
    assert(!fault(92) && !fault(88) && !fault(89) && !fault(90));
    assert(mapped[91] && !mapped[93]);           /* stop at a mapped page */
    assert(!fault(80) && !fault(81));
    v.len = 84*PAGE;
    assert(!fault(82) && mapped[83] && !mapped[84]); /* mapping end */
    reset();
    v.type = VMA_MMAP;
    v.prot |= PROT_WRITE;
    available = 32;
    assert(!fault(0) && !fault(1) && !fault(2) && !mapped[3]);
    available = 65536;
    max_pages = allocations + 4;
    assert(!fault(8) && !fault(9) && !fault(10) && mapped[11] && !mapped[12]);
    assert(fault(12) < 0 && !reads);
    reset();
    v.type = VMA_MMAP;
    v.prot = PROT_WRITE | PROT_EXEC;
    assert(!fault(0) && !fault(1) && !fault(2) && !mapped[3]);
    reset();
    v.type = VMA_MMAP;
    v.prot = 0;
    assert(fault(0) < 0 && !allocations);
    reset();
    v.type = VMA_STACK;
    v.prot |= PROT_WRITE;
    max_pages = 1;
    assert(!fault(47) && !reads && zeroes == 1 && !mapped[46] && !mapped[48]);
    check(47,0);
    assert(fault(46) < 0 && !mapped[46] && !reads && zeroes == 1);
    reset();
    v.prot |= PROT_WRITE;
    assert(!fault(0) && !fault(16) && last_len == 16*PAGE);
    reset();
    cpu.cpu_id = 1;
    assert(!fault(0) && !fault(16) && last_len == 16*PAGE); check(31,PAGE);
    reset();
    cpu.cpu_id = 2;
    assert(fault(0) < 0 && !mapped[0] && frees == 1);
    reset();
    stale = 1;
    assert(fault(0) < 0 && !mapped[0] && frees == 1);
    reset();
    max_pages = 2;
    assert(!fault(0) && !mapped[2]); check(1,PAGE);
    windows();
    patterns();
    puts("PASS aligned windows, reverse, sparse, interleaved, partial OOM, generation retry");
    puts("PASS sequential and sparse faults, bounded readahead, tail zeroing, short reads and allocation failure");
}
"""
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--san", action="store_true", help="enable ASan and UBSan")
flags = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"] if parser.parse_args().san else []
print(run_host_c(program, "-O2", *flags), end="")
