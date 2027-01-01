#!/usr/bin/env python3
"""Run the mmap fault implementation on poisoned physical pages and a bounded read device."""
import re
from c_source import ROOT, kernel_function, run_host_c

memory = "kernel/syscall/sys_memory.c"
src = (ROOT / memory).read_text()
limits = re.findall(r"^#define MM_(?:FAULT|STREAM|ANON)_CLUSTER .+$", src, re.M)
limits += re.findall(r"^#define EXT2_READ_RUN_BYTES .+$", (ROOT / "kernel/fs/ext2_internal.h").read_text(), re.M)
buffers = re.findall(r"^static uint8_t [*]?s_filebuf.*;$", src, re.M)
program = "\n".join(limits) + r"""
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
enum {
    PAGE = 4096, NP = 96, BASE = 0x100000, AEGIS_MAX_CPUS = 3,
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
static uint8_t pages[NP+1][PAGE], bounce[AEGIS_MAX_CPUS][32*PAGE];
static unsigned mapped[NP], allocations, max_pages, reads, zeroes, frees, last_len, available;
static int truncate_read, stale;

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
static void *kva_alloc_pages(unsigned n) {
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
static void vmm_zero_page(unsigned f) { ++zeroes; memset(pages[f], 0, PAGE); }
static void vmm_write_phys_bytes(unsigned f, unsigned off, const void *src, unsigned n) {
    assert(off + n <= PAGE);
    memcpy(pages[f] + off, src, n);
}
static int vmm_try_map_user_page(uint64_t table, uint64_t va, unsigned frame, uint64_t mf) {
    unsigned i = page(table, va);
    assert(mf == (unsigned)(5 | (v.prot & PROT_WRITE) | ((v.prot & PROT_EXEC) ? 0 : 8)));
    if (mapped[i]) return 1;
    mapped[i] = frame;
    return 0;
}
static int read_checked(unsigned ino, void *out, uint64_t pos, unsigned n, unsigned gen) {
    assert(ino == 7 && gen == 13 && pos >= v.file_off && pos+n <= v.file_size);
    assert(n <= (cpu.cpu_id ? 16 : 32)*PAGE);
    assert(n <= EXT2_READ_RUN_BYTES && out == bounce[cpu.cpu_id]);
    if (stale) return EXT2_EGEN;
    reads++;
    last_len = n;
    if (truncate_read >= 0) n = truncate_read;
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
    max_pages = NP;
    available = 65536;
    v = (vma_entry_t){PROT_READ, VMA_FILE, 7, 13, BASE, NP*PAGE, 3*PAGE, (NP+3)*PAGE};
    truncate_read = -1;
}
static int fault(unsigned i) { return mm_populate_fault_impl(&proc, BASE+i*PAGE+97); }
static void check(unsigned i, unsigned copied) {
    assert(mapped[i]);
    for (unsigned j=0; j<PAGE; ++j)
        assert(pages[mapped[i]][j] == (j < copied ? i+4 : 0));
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
    puts("PASS sequential and sparse faults, bounded readahead, tail zeroing, short reads and allocation failure");
}
"""
print(run_host_c(program, "-O2"), end="")
