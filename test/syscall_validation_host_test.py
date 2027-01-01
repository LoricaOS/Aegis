#!/usr/bin/env python3
"""Run production syscall functions with mocked user-copy faults and mappings."""
from c_source import kernel_function as function, run_host_c

common = r'''
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#define SYS_ERR(e) ((uint64_t)-(int64_t)(e))
#define EPERM 1
#define EAGAIN 11
#define ENOMEM 12
#define EFAULT 14
#define EINVAL 22
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define USER_ADDR_MAX 0x00007FFFFFFFFFFFUL
#define MM_MAX_RANGE_PAGES (1UL << 20)
#define MREMAP_MAYMOVE 1u
#define VMA_MMAP 5

typedef struct { uint64_t pml4_phys, mmap_base; } aegis_process_t;
typedef struct { uint64_t base, len; uint32_t type, prot; } vma_entry_t;
static aegis_process_t proc;
static aegis_process_t *current_proc(void) { return &proc; }

static int readable = 1, writable = 1, fault;
static int user_ptr_valid(uint64_t a, uint64_t n) { (void)a; (void)n; return readable || writable; }
static int user_ptr_readable(uint64_t a, uint64_t n) { (void)a; (void)n; return readable; }
static int user_ptr_writable(uint64_t a, uint64_t n) { (void)a; (void)n; return writable; }
static uint64_t copy_from_user(void *d, const void *s, uint64_t n) {
    if (fault) return n;
    memcpy(d, s, n); return 0;
}
static uint64_t copy_to_user(void *d, const void *s, uint64_t n) {
    if (fault) return n;
    memcpy(d, s, n); return 0;
}
static int random_fail;
static int random_get_bytes(void *d, size_t n) {
    memset(d, 0x5a, n);
    return random_fail ? -1 : 0;
}

static vma_entry_t mapping;
static int removed, updated;
static uint64_t walked;
static int vma_find_copy(aegis_process_t *p, uint64_t a, vma_entry_t *v) {
    (void)p; (void)a; *v = mapping; return 1;
}
static int vma_remove(aegis_process_t *p, uint64_t a, uint64_t n) {
    (void)p; removed++; mapping.len = a - mapping.base; (void)n; return 0;
}
static uint64_t vmm_user_pte_conflict(uint64_t pm, uint64_t a, uint64_t end) {
    (void)pm; (void)a; (void)end; walked++; return 0;
}
static unsigned vmm_unmap_user_batch(uint64_t pm, uint64_t va, unsigned n, uint64_t *frames) {
    (void)pm; (void)frames; assert(removed == 1 && va == mapping.base + mapping.len);
    walked += n; return 0;
}
static void pmm_free_batch(const uint64_t *p, unsigned n) { (void)p; assert(!n); }
static uint64_t vma_overlap_end(aegis_process_t *p, uint64_t a, uint64_t end) {
    (void)p; (void)a; (void)end; return 0;
}
static int vma_insert(aegis_process_t *p, uint64_t a, uint64_t n, uint32_t prot, int t) {
    (void)p; (void)a; (void)n; (void)prot; (void)t; return 0;
}
'''

main = r'''
int main(void) {
    const uint64_t base = 0x100000;
    mapping = (vma_entry_t){base, (MM_MAX_RANGE_PAGES + 2) * 4096UL, VMA_MMAP, 3};
    assert(sys_mremap_impl(base, mapping.len, 4096, 0, 0) == SYS_ERR(EINVAL));
    assert(!removed && !walked);
    assert(mapping.len == (MM_MAX_RANGE_PAGES + 2) * 4096UL);

    mapping = (vma_entry_t){base, 3 * 4096UL, VMA_MMAP, 3};
    assert(sys_mremap_impl(base, mapping.len, 4096, 0, 0) == base);
    assert(removed == 1 && walked == 2 && mapping.len == 4096);

    assert(sys_mprotect_impl(base, 4096, 8) == SYS_ERR(EINVAL));
    assert(sys_mprotect_impl(base, 4096, 9) == SYS_ERR(EINVAL));
    assert(sys_mprotect_impl(base, 0, 8) == SYS_ERR(EINVAL));
    assert(sys_mprotect_impl(base, 0, PROT_READ) == 0);

    uint8_t out[16] = {0};
    assert(sys_getrandom((uintptr_t)out, sizeof(out), 0) == sizeof(out));
    assert(out[0] == 0x5a);
    writable = 0;
    assert(sys_getrandom((uintptr_t)out, sizeof(out), 0) == SYS_ERR(EFAULT));
    writable = 1;
    fault = 1;
    assert(sys_getrandom((uintptr_t)out, sizeof(out), 0) == SYS_ERR(EFAULT));
    fault = 0;
    random_fail = 1;
    assert(sys_getrandom((uintptr_t)out, sizeof(out), 0) == SYS_ERR(EAGAIN));
    random_fail = 0;
    assert(sys_getrandom(0, 0, 0) == 0);
    puts("syscall validation host tests PASS");
    return 0;
}
'''

# mprotect only needs its initial validation for these cases.
memory = function("kernel/syscall/sys_memory.c", "sys_mprotect_impl")
marker = "    /* W^X: reject simultaneous write+execute."
assert marker in memory
mprotect = memory[:memory.index(marker)] + "    return 0;\n}\n"

source = common
source += function("kernel/syscall/sys_memory.c", "mapping_conflict")
source += function("kernel/syscall/sys_memory.c", "release_user_pages")
source += function("kernel/syscall/sys_memory.c", "sys_mremap_impl")
source += mprotect
source += function("kernel/syscall/sys_random.c", "sys_getrandom")
source += main
source = "#define GRND_NONBLOCK 0x0001u\n#define GRND_RANDOM 0x0002u\n" + source
print(run_host_c(source, "-Wno-unused-function", "-Wno-unused-variable"), end="")
