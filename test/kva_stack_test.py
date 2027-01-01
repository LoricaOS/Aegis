#!/usr/bin/env python3
"""Exercise the actual KVA allocator and coalescer with a small fake page table."""
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]


def body(path):
    return re.sub(r'(?m)^#include .*$', '', (root / path).read_text())


source = r'''
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include "kernel/lib/va_freelist.h"
#include "kernel/mm/kva.h"
#define ARCH_KVA_BASE 0x100000UL
#define VMM_FLAG_WRITABLE 2
#define VMM_FLAG_WC 8
#define VMM_FLAG_UCMINUS 16
#define SPINLOCK_INIT 0
#define lockrank_register(...) ((void)0)
#define printk(...) ((void)0)
typedef int spinlock_t, irqflags_t;
static int spin_lock_irqsave(int *lock) { assert(!*lock); *lock = 1; return 0; }
static void spin_unlock_irqrestore(int *lock, int flags) {
    assert(*lock && !flags); *lock = 0;
}
static uint64_t pt[64], frames[64];
static int fail_frame, fail_map, unflushed, lookups;
static uint64_t cache_flags;
static unsigned index_of(uint64_t va) {
    assert(!(va % 4096) && va >= ARCH_KVA_BASE && va < ARCH_KVA_BASE + sizeof(pt)/8*4096);
    return (va - ARCH_KVA_BASE) / 4096;
}
static uint64_t pmm_alloc_page(void) {
    if (fail_frame && !--fail_frame) return 0;
    for (int i = 1; i < 64; ++i)
        if (!frames[i]) { frames[i] = 1; return i*4096; }
    assert(0); return 0;
}
#define pmm_alloc_page_low pmm_alloc_page
static void pmm_free_page(uint64_t frame) {
    assert(frames[frame/4096]); frames[frame/4096] = 0;
}
static int vmm_try_map_page(uint64_t va, uint64_t frame, uint64_t flags) {
    unsigned i = index_of(va);
    assert(!unflushed && !pt[i] && flags == (VMM_FLAG_WRITABLE | cache_flags));
    if (fail_map && !--fail_map) return -1;
    pt[i] = frame; return 0;
}
static uint64_t vmm_phys_of(uint64_t va) {
    ++lookups;
    assert(pt[index_of(va)]); return pt[index_of(va)];
}
static uint64_t vmm_unmap_page_noshoot(uint64_t va) {
    uint64_t frame = pt[index_of(va)];
    assert(frame); pt[index_of(va)] = 0; ++unflushed;
    return frame;
}
static void tlb_shootdown_kernel(uint64_t va, uint64_t end) {
    assert(end-va == (uint64_t)unflushed*4096); unflushed = 0;
}
''' + body('kernel/lib/va_freelist.c') + body('kernel/mm/kva.c') + r'''
static void empty(unsigned pages) {
    assert(!unflushed && s_nfree == 1 && s_free[0].npages == pages);
    assert(s_free[0].va == ARCH_KVA_BASE/4096);
    for (int i = 0; i < 64; ++i) assert(!pt[i] && !frames[i]);
}
int main(void) {
    kva_init();
    assert(!kva_alloc_stack(0) && !kva_alloc_stack(UINT64_MAX));
    for (unsigned kind = 0; kind < 3; ++kind) {
        void *(*map)(uint64_t, uint32_t) = kind == 0 ? kva_map_phys_pages :
            kind == 1 ? kva_map_framebuffer : kva_map_mmio;
        cache_flags = kind == 0 ? 0 : kind == 1 ? VMM_FLAG_WC :
            VMM_FLAG_WC | VMM_FLAG_UCMINUS;
        assert(!map(4096, 0));
        fail_map = 3; assert(!map(4096, 5)); empty(5);
        void *mapping = map(4096, 5);
        for (int j = 0; j < 5; ++j) assert(pt[j] == (uint64_t)(j+1)*4096);
        kva_unmap_keep_frames(mapping, 5);
        empty(5);
    }
    cache_flags = 0;
    for (int i = 1; i <= 4; ++i) {
        fail_frame = i; assert(!kva_alloc_stack(4)); empty(5);
        fail_map = i; assert(!kva_alloc_stack(4)); empty(5);
    }
    for (int i = 0; i < 12000; ++i) {
        void *a = kva_alloc_stack(4), *b = kva_alloc_stack(4);
        assert((uintptr_t)a == ARCH_KVA_BASE+4096);
        assert((uintptr_t)b == ARCH_KVA_BASE+6*4096);
        assert(!pt[0] && !pt[5]);
        for (int j = 1; j <= 4; ++j) assert(pt[j] && pt[j+5]);
        kva_free_stack(a, 4);
        void *ordinary = kva_alloc_pages(5);
        assert((uintptr_t)ordinary == ARCH_KVA_BASE && pt[0] && !pt[5]);
        assert(kva_page_phys(ordinary) == pt[0]);
        kva_free_stack(b, 4);
        kva_free_pages(ordinary, 5);
        assert(lookups == i + 1);
        empty(10);
        assert(s_kva_next == ARCH_KVA_BASE+10*4096);
    }
}
'''

with tempfile.TemporaryDirectory() as tmp:
    file = Path(tmp) / 'guard.c'
    file.write_text(source)
    binary = file.with_suffix('')
    subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-I', root,
                    file, '-o', binary], check=True)
    subprocess.run([binary], check=True, timeout=10)
print('KVA: unmapped guards, failure rollback and 12000 reuse rounds PASS')
