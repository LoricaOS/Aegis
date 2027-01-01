#!/usr/bin/env python3
"""Execute production C MM/waitq logic with mocked page tables and IRQ locks."""
from pathlib import Path
import re
import subprocess
import tempfile

from c_source import kernel_function as function

root = Path(__file__).resolve().parents[1]


def run_c(source):
    with tempfile.TemporaryDirectory(prefix="aegis-memory-test-") as tmp:
        path = Path(tmp) / "check.c"
        path.write_text(source)
        binary = Path(tmp) / "check"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Wno-unused-function", "-Wno-unused-variable", "-Wno-unused-but-set-variable", "-pthread", "-I", str(root), str(path), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True, timeout=10)

common = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "kernel/mm/vmm.h"
typedef int spinlock_t;
typedef int irqflags_t;
static int vmm_window_lock, vmm_lock;
static uint64_t pages[32][512];
static unsigned refs[32], maps, fail_map, flushes, expect_old_pin;
static uint64_t child_pte;
static unsigned lock_epoch, last_map_epoch;
static void spin_lock(int *l) { assert(!*l); *l = 1; ++lock_epoch; }
static void spin_unlock(int *l) { assert(*l); *l = 0; }
static int spin_lock_irqsave(int *l) { spin_lock(l); return 0; }
static void spin_unlock_irqrestore(int *l, int f) { (void)f; spin_unlock(l); }
void *vmm_window_map(uint64_t p) { assert(p / 4096 < 32); return pages[p / 4096]; }
void *vmm_window_map2(uint64_t p) { return vmm_window_map(p); }
void vmm_window_unmap(void) {}
void vmm_window_unmap2(void) {}
static uint64_t *pv(uint64_t p) { return vmm_window_map(p); }
static uint64_t *walk_to_pte(uint64_t p, uint64_t v) { (void)p; (void)v; return &pages[4][0]; }
static void *arch_dmap(uint64_t p) { return vmm_window_map(p); }
static void arch_vmm_invlpg(uint64_t v) { (void)v; }
static void tlb_flush_local(void) { flushes++; }
static void tlb_flush_all_cpus(void) { assert(!vmm_window_lock); flushes++; }
static void tlb_shootdown(uint64_t p, uint64_t a, uint64_t b) {
    (void)p; assert(!vmm_window_lock); assert(a % 4096 == 0 && b == a + 4096);
    /* The replaced frame stays pinned until every stale reader is flushed. */
    if (expect_old_pin) assert(refs[9] == 2 && refs[10] == 1);
    flushes++;
}
uint32_t pmm_page_refcount(uint64_t p) { return refs[p / 4096]; }
int pmm_ref_page(uint64_t p) {
    if (refs[p / 4096] == 1023) return -1;
    refs[p / 4096]++; return 0;
}
void pmm_free_page(uint64_t p) { assert(refs[p / 4096]); refs[p / 4096]--; }
uint64_t pmm_alloc_page(void) { assert(!refs[10]); refs[10] = 1; return 10 * 4096; }
static int map_page_in(uint64_t p, uint64_t v, uint64_t frame, uint64_t flags, int unused) {
    (void)p; (void)v; (void)unused;
    int owned = !(flags & VMM_FLAG_SHARED) || (flags & VMM_FLAG_SHARED_OWNED);
    if (owned && frame == 9 * 4096) assert(refs[9] >= 2);
    if (fail_map) return -1;
    maps++; child_pte = frame | arch_pte_from_flags(flags); return 0;
}
static int vmm_map_user_page_nolock(uint64_t p, uint64_t v, uint64_t f, uint64_t flags, uint64_t **pt) {
    /* The cache must belong to this 2 MiB span and the current lock
     * acquisition. Use disjoint destination tables for adjacent spans. */
    assert(vmm_window_lock && (v >> 21) < 2);
    uint64_t *dst = pages[(v >> 21) ? 15 : 12];
    if (*pt) assert(*pt == dst && lock_epoch == last_map_epoch);
    *pt = dst;
    last_map_epoch = lock_epoch;
    int rc = map_page_in(p, v, f, flags, 0);
    if (!rc) dst[(v >> 12) & 511] = child_pte;
    return rc;
}
#define VMM_PAGE_SIZE 4096UL
#define PTE_PS (1UL << 7)
static void reset(uint64_t flags, unsigned count) {
    memset(pages, 0, sizeof(pages)); memset(refs, 0, sizeof(refs));
    pages[1][0] = 2 * 4096 | 3; pages[2][0] = 3 * 4096 | 3;
    pages[3][0] = 4 * 4096 | 3;
    pages[4][0] = 9 * 4096 | arch_pte_from_flags(flags);
    refs[9] = count; maps = fail_map = flushes = 0; child_pte = 0;
}
'''
# Use the same range implementation for the single-page contract tests.
def user_pt(path, *names):
    return (function(path, 'finish_user_pt') + '#include "kernel/mm/user_pt.h"\n' +
            ''.join(function(path, name) for name in names))


main = r'''
static int vmm_set_user_prot(uint64_t p, uint64_t v, uint64_t f) {
    return vmm_set_user_prot_range(p, v, v + 4096, f);
}
int main(void) {
    const uint64_t ro = VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_NX;
    const uint64_t rw = ro | VMM_FLAG_WRITABLE;
    for (unsigned shared = 0; shared < 3; shared++) {
        uint64_t sh = shared == 1 ? VMM_FLAG_SHARED : shared == 2 ? VMM_FLAG_SHARED_OWNED : 0;
        for (unsigned saved = 0; saved < 2; saved++) {
            reset(ro | sh, 2);
            if (saved) assert(vmm_set_user_prot(4096, 0, 0) == 0);
            assert(vmm_set_user_prot(4096, 0, rw) == 0);
            uint64_t flags = decode(pages[4][0]);
            assert((flags & (VMM_FLAG_SHARED | VMM_FLAG_SHARED_OWNED)) == sh);
            assert(!!(flags & VMM_FLAG_WRITABLE) == !!sh);
            assert(!!(flags & VMM_FLAG_COW) == !sh);
        }
    }
    reset(ro | VMM_FLAG_COW, 2);
    assert(vmm_set_user_prot(4096, 0, ro) == 0);
    assert(!(decode(pages[4][0]) & VMM_FLAG_COW));
    assert(vmm_cow_fault_handle(4096, 0) == -1); /* read-only stays read-only */
    assert(vmm_set_user_prot(4096, 0, 0) == 0);
    assert(!(decode(pages[4][0]) & VMM_FLAG_COW));
    assert(vmm_cow_fault_handle(4096, 0) == -1);
    assert(vmm_set_user_prot(4096, 0, rw) == 0);
    assert(decode(pages[4][0]) & VMM_FLAG_COW);
    expect_old_pin = 1;
    assert(vmm_cow_fault_handle(4096, 17) == 0);
    expect_old_pin = 0;
    assert(ARCH_PTE_ADDR(pages[4][0]) == 10 * 4096 && refs[9] == 1 && refs[10] == 1);
#ifdef X86_TEST
    assert(flushes >= 1);
#endif
    reset(ro | VMM_FLAG_COW, 1);
    assert(vmm_set_user_prot(4096, 0, rw) == 0);
    assert((decode(pages[4][0]) & (VMM_FLAG_COW | VMM_FLAG_WRITABLE)) == VMM_FLAG_WRITABLE);
    for (unsigned mode = 0; mode < 4; mode++) {
        uint64_t flags = mode == 0 ? ro : mode == 1 ? rw : mode == 2 ? rw | VMM_FLAG_SHARED_OWNED : rw | VMM_FLAG_SHARED;
        reset(flags, 1);
        assert(vmm_cow_user_pages(4096, 5 * 4096) == 0);
        assert(maps == 1 && refs[9] == (mode == 3 ? 1 : 2));
        assert(!!(decode(child_pte) & VMM_FLAG_COW) == (mode == 1));
        reset(flags, 1); fail_map = 1;
        assert(vmm_cow_user_pages(4096, 5 * 4096) == -1);
        assert(!maps && refs[9] == 1);
        if (mode != 3) {
            reset(flags, 1023);
            assert(vmm_cow_user_pages(4096, 5 * 4096) == -1);
            assert(!maps && refs[9] == 1023);
        }
    }
#ifdef X86_TEST
    /* Cross the eager and COW fairness windows, then switch tables
     * with a sparse tail and saved non-present frame at the last slot. */
    for (int eager = 0; eager < 2; ++eager) {
        reset(rw | VMM_FLAG_SHARED_OWNED, 303);
        for (int i = 1; i < 300; ++i) pages[4][i] = pages[4][0];
        pages[4][511] = pages[4][0];
        pages[3][1] = 6 * 4096 | 3;
        pages[6][0] = pages[4][0];
        pages[6][511] = 9 * 4096 | VMM_FLAG_SHARED_OWNED;
        assert((eager ? vmm_copy_user_pages(4096, 5 * 4096)
                      : vmm_cow_user_pages(4096, 5 * 4096)) == 0);
        assert(maps == 303 && refs[9] == 606 && !vmm_window_lock);
        assert(!memcmp(pages[4], pages[12], sizeof(pages[4])));
        assert(!memcmp(pages[6], pages[15], sizeof(pages[6])));
    }
#endif
    /* PROT_NONE before fork still carries bytes and lifetime ownership. */
    for (int eager = 0; eager < 2; eager++) {
        reset(ro, 1); pages[9][0] = 0xabcdef;
        assert(vmm_set_user_prot(4096, 0, 0) == 0);
        assert((eager ? vmm_copy_user_pages(4096, 5 * 4096)
                      : vmm_cow_user_pages(4096, 5 * 4096)) == 0);
        assert(maps == 1 && !(decode(child_pte) & VMM_FLAG_PRESENT));
        assert(refs[9] == (eager ? 1 : 2));
        pages[4][0] = child_pte; /* switch mock leaf to the child's mapping */
        assert(vmm_set_user_prot(4096, 0, ro) == 0);
        assert(pages[ARCH_PTE_ADDR(pages[4][0]) / 4096][0] == 0xabcdef);
        reset(ro, 1); vmm_set_user_prot(4096, 0, 0); fail_map = 1;
        assert((eager ? vmm_copy_user_pages(4096, 5 * 4096)
                      : vmm_cow_user_pages(4096, 5 * 4096)) == -1);
        assert(!maps && refs[9] == 1 && refs[10] == 0);
    }
    return 0;
}
'''
for arch, path in (("x86_64", "kernel/mm/vmm.c"), ("arm64", "kernel/arch/arm64/vmm.c")):
    header = f'#include "kernel/arch/{arch}/arch_vmm.h"\n'
    header += '#define X86_TEST\n#define decode(x) (x)\n' if arch == 'x86_64' else '#define decode(x) arch_pte_to_flags(x)\n'
    bodies = user_pt(path, 'vmm_set_user_prot_range')
    bodies += '\n'.join(function(path, f) for f in ('vmm_copy_user_pages', 'vmm_cow_user_pages', 'vmm_cow_fault_handle'))
    # tlbi instructions cannot run on the host; the production call site remains.
    bodies = re.sub(r'__asm__ volatile\("dsb ishst.*?::: "memory"\);', 'tlb_flush_local();', bodies)
    run_c(header + common + bodies + main)

wait_source = r'''
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
typedef int irqflags_t;
typedef struct aegis_task_t { int state, wake_pending, on_cpu, woken; } aegis_task_t;
typedef struct waitq_entry { aegis_task_t *task; struct waitq_entry *next; } waitq_entry_t;
typedef struct { waitq_entry_t *head; int lock; } waitq_t;
static int sched_lock;
static waitq_t queue;
#define TASK_RUNNING 0
#define TASK_BLOCKED 1
#define TASK_ZOMBIE 2
#define SCHED_POLICY_FAIR 1
static int s_sched_policy = SCHED_POLICY_FAIR;
static void spin_lock(int *l) { assert(!*l); if (l == &queue.lock) assert(sched_lock); *l = 1; }
static void spin_unlock(int *l) { assert(*l); *l = 0; }
static int spin_lock_irqsave(int *l) { spin_lock(l); return 0; }
static void spin_unlock_irqrestore(int *l, int f) { (void)f; spin_unlock(l); }
static void run_list_insert_locked(aegis_task_t *t) { assert(sched_lock && queue.lock); t->woken++; }
'''
wait_source += function('kernel/sched/sched.c', 'sched_wake_locked')
wait_source += function('kernel/sched/waitq.c', 'waitq_wake_one')
wait_source += function('kernel/sched/waitq.c', 'waitq_wake_all')
wait_source += r'''
int main(void) {
    aegis_task_t tasks[130] = {0}; waitq_entry_t entries[130] = {0};
    waitq_wake_one(&queue); waitq_wake_all(&queue);
    for (int i = 0; i < 130; i++) {
        tasks[i].state = TASK_BLOCKED; tasks[i].on_cpu = -1;
        entries[i].task = &tasks[i]; entries[i].next = queue.head; queue.head = &entries[i];
    }
    tasks[20].state = TASK_ZOMBIE;
    waitq_wake_all(&queue);
    for (int i = 0; i < 130; i++) assert(tasks[i].woken == (i != 20));
    assert(tasks[20].state == TASK_ZOMBIE && !tasks[20].wake_pending);
    assert(!sched_lock && !queue.lock);
    return 0;
}
'''
run_c(wait_source)

process = (root / 'kernel/syscall/sys_process.c').read_text()
assert 'vmm_write_user_bytes(' not in process
clone = function('kernel/syscall/sys_process.c', 'sys_clone')
assert clone.index('user_rsp > USER_ADDR_MAX') < clone.index('return sys_fork(')
assert clone.index('copy_to_user(') < clone.index('sched_add(')
assert clone.index('child->vfork_parent = parent_task') < clone.index('sched_add(')

# Exercise the actual authorization prefixes; success returns before mapping.
memory = (root / 'kernel/syscall/sys_memory.c').read_text()
def before_mapping(name, statement):
    body = function('kernel/syscall/sys_memory.c', name)
    return body[:body.index(statement)] + 'return 123;\n}'


prefix = before_mapping('sys_mmap_impl', 'if (is_shared && file_backed && !(prot & PROT_WRITE))')
mprotect = before_mapping('sys_mprotect_impl', 'if (vma_update_prot(')
authority = r'''
#include <assert.h>
#include <stdint.h>
#undef __unused
#include "kernel/fs/vfs.h"
#include "kernel/mm/vmm.h"
#include "kernel/cap/cap.h"
#include "kernel/include/aegis_errno.h"
#define USER_ADDR_MAX 0x7fffffffffffUL
#define MM_MAX_RANGE_PAGES (1UL << 20)
#define VMA_SHARED 8
#define VMA_SHARED_RO 10
#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MAP_ANONYMOUS 32
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
typedef struct { int type; uint64_t base, len; } vma_entry_t;
typedef struct { cap_slot_t caps[CAP_TABLE_SIZE]; int admin_session; } aegis_process_t;
static aegis_process_t proc;
static unsigned allowed;
static uint32_t auth_rights;
static int mapped_type;
static aegis_process_t *current_proc(void) { return &proc; }
int cap_check(const cap_slot_t *c, uint32_t n, uint32_t kind, uint32_t rights) {
    (void)c; (void)n;
    if (kind == CAP_KIND_AUTH && (auth_rights & rights) != rights) return -1;
    return allowed & (1U << kind) ? 0 : -1;
}
static int vma_find_copy(aegis_process_t *p, uint64_t a, vma_entry_t *v) {
    (void)p; v->base = a; v->len = 4096; v->type = mapped_type; return 1;
}
'''
authority += prefix + mprotect + r'''
int main(void) {
    vfs_file_t fd = { .flags = VFS_O_RDWR };
    assert(sys_mmap_impl(0,4096,PROT_READ,MAP_PRIVATE,3,0,&fd) == SYS_ERR(ENOCAP));
    allowed = 1U << CAP_KIND_VFS_READ;
    assert(sys_mmap_impl(0,4096,PROT_WRITE,MAP_PRIVATE,3,0,&fd) == 123);
    assert(sys_mmap_impl(0,8192,PROT_READ,MAP_PRIVATE,3,UINT64_MAX-4095,&fd) == SYS_ERR(EINVAL));
    fd.flags = VFS_O_WRONLY;
    assert(sys_mmap_impl(0,4096,PROT_READ,MAP_PRIVATE,3,0,&fd) == SYS_ERR(EACCES));
    fd.flags = VFS_O_RDWR;
    assert(sys_mmap_impl(0,4096,PROT_WRITE,MAP_SHARED,3,0,&fd) == SYS_ERR(ENOCAP));
    allowed |= 1U << CAP_KIND_VFS_WRITE;
    assert(sys_mmap_impl(0,4096,PROT_WRITE,MAP_SHARED,3,0,&fd) == 123);
    fd.flags = VFS_O_RDONLY;
    assert(sys_mmap_impl(0,4096,PROT_WRITE,MAP_SHARED,3,0,&fd) == SYS_ERR(EACCES));
    fd.flags = VFS_O_RDWR; fd.kflags = VFS_KF_ACCOUNT_DB;
    assert(sys_mmap_impl(0,4096,PROT_WRITE,MAP_SHARED,3,0,&fd) == SYS_ERR(EACCES));
    proc.admin_session = 1;
    assert(sys_mmap_impl(0,4096,PROT_WRITE,MAP_SHARED,3,0,&fd) == 123);
    fd.kflags = VFS_KF_AUTH_GATED;
    fd.flags = VFS_O_RDONLY;
    /* An inherited credential fd is not AUTH authority, even in an elevated
     * session. Cover both read mappings and private writable copies. */
    for (int admin = 0; admin <= 1; admin++) {
        proc.admin_session = admin;
        allowed &= ~(1U << CAP_KIND_AUTH);
        assert(sys_mmap_impl(0,4096,PROT_READ,MAP_PRIVATE,3,0,&fd) == SYS_ERR(EACCES));
        assert(sys_mmap_impl(0,4096,PROT_WRITE,MAP_PRIVATE,3,0,&fd) == SYS_ERR(EACCES));
        assert(sys_mmap_impl(0,4096,PROT_READ,MAP_SHARED,3,0,&fd) == SYS_ERR(EACCES));
        allowed |= 1U << CAP_KIND_AUTH;
        auth_rights = CAP_RIGHTS_WRITE;
        assert(sys_mmap_impl(0,4096,PROT_READ,MAP_PRIVATE,3,0,&fd) == SYS_ERR(EACCES));
        assert(sys_mmap_impl(0,4096,PROT_WRITE,MAP_PRIVATE,3,0,&fd) == SYS_ERR(EACCES));
        assert(sys_mmap_impl(0,4096,PROT_READ,MAP_SHARED,3,0,&fd) == SYS_ERR(EACCES));
        auth_rights = CAP_RIGHTS_READ;
        assert(sys_mmap_impl(0,4096,PROT_READ,MAP_PRIVATE,3,0,&fd) == 123);
        assert(sys_mmap_impl(0,4096,PROT_WRITE,MAP_PRIVATE,3,0,&fd) == 123);
        assert(sys_mmap_impl(0,4096,PROT_READ,MAP_SHARED,3,0,&fd) == 123);
    }
    mapped_type = VMA_SHARED_RO;
    assert(sys_mprotect_impl(0,4096,PROT_WRITE) == SYS_ERR(EACCES));
    assert(sys_mprotect_impl(0,4096,PROT_READ) == 123);
    mapped_type = VMA_SHARED; allowed = 0;
    assert(sys_mprotect_impl(0,4096,PROT_WRITE) == SYS_ERR(ENOCAP));
    mapped_type = 5;
    assert(sys_mprotect_impl(0,4096,PROT_WRITE) == 123);
    return 0;
}
'''
run_c(authority)

# Compile the entire VMA implementation; race replacement/free with snapshots.
vma_header = re.sub(r'^#include.*$', '', (root / 'kernel/mm/vma.h').read_text(), flags=re.M)
vma_body = re.sub(r'^#include.*$', '', (root / 'kernel/mm/vma.c').read_text(), flags=re.M)
vma_test = r'''
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <pthread.h>
#include "kernel/lib/refcount.h"
#define AEGIS_PAGE_SIZE 4096
#define SPINLOCK_INIT 0
typedef int spinlock_t;
typedef int irqflags_t;
static void spin_lock(int *l) { while (__atomic_exchange_n(l, 1, __ATOMIC_ACQUIRE)) {} }
static void spin_unlock(int *l) { __atomic_store_n(l, 0, __ATOMIC_RELEASE); }
static int spin_trylock(int *l) { int old = 0; return __atomic_compare_exchange_n(l,&old,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED); }
static int spin_lock_irqsave(int *l) { spin_lock(l); return 0; }
static void spin_unlock_irqrestore(int *l, int f) { (void)f; spin_unlock(l); }
static int arch_irq_save(void) { return 0; }
static void arch_pause(void) {}
static void tlb_poll_incoming(void) {}
static void *kva_alloc_pages(unsigned n) { return malloc(n * 4096); }
static void kva_free_pages(void *p, unsigned n) { (void)n; free(p); }
'''
vma_test += vma_header
vma_test += 'struct aegis_process { vma_entry_t *vma_table; uint32_t vma_capacity; };\n'
vma_test += vma_body
vma_test += r'''
static struct aegis_process p;

static void range_edits(void) {
    assert(!vma_init(&p));
    const uint64_t page = 4096;
    assert(!vma_insert(&p, 3*page, 8*page, 1, VMA_FILE));
    vma_set_file_backing(&p, 3*page, 99, page, 57000, 42);
    assert(!vma_insert(&p, 16*page, page, 1, VMA_SHARED_RO));
    assert(!vma_insert(&p, page, page, 3, VMA_MMAP));
    vma_entry_t saved[3], *t = p.vma_table;
    assert(vma_snapshot(&p, saved, 3) == 3);
    p.vma_capacity = 3;
    assert(vma_remove(&p, 4*page, page) == -1);
    p.vma_capacity = 4;
    assert(vma_update_prot(&p, 4*page, page, 3) == -1);
    assert(vma_count_get(&p) == 3 && !__builtin_memcmp(t, saved, sizeof(saved)));
    p.vma_capacity = 5;
    assert(!vma_update_prot(&p, 4*page, 3*page, 3));
    assert(vma_count_get(&p) == 5 && t[2].prot == 3);
    assert(t[1].file_off == page && t[2].file_off == 2*page && t[3].file_off == 5*page);
    for (int i = 1; i < 4; ++i)
        assert(t[i].file_gen == 42 && t[i].file_ino == 99 && t[i].file_size == 57000);
    /* Cut across three file fragments, retaining both partial ends. */
    assert(!vma_remove(&p, 3*page + 1, 5*page));
    assert(vma_count_get(&p) == 4 && t[1].len == 1 && t[2].len == 3*page - 1);
    assert(t[2].file_off == 6*page + 1 && t[2].file_gen == 42);
    assert(!__builtin_memcmp(&t[3], saved + 2, sizeof(*t)));
    assert(!vma_remove(&p, 9*page, page));
    assert(t[3].base == 10*page && t[3].file_off == 8*page && t[3].file_gen == 42);
    assert(!vma_remove(&p, 3*page, 8*page));
    assert(vma_count_get(&p) == 2 && t[1].type == VMA_SHARED_RO);
    assert(!vma_insert(&p, 3*page, page, 3, VMA_MMAP));
    assert(!vma_insert(&p, 2*page, page, 0, VMA_MMAP));
    assert(!vma_update_prot(&p, 2*page, page, 3));
    assert(vma_count_get(&p) == 2 && t[0].len == 3*page && t[1].type == VMA_SHARED_RO);
    /* A repeated lookup must observe edits by a CLONE_VM sibling, even
     * when the same array slot is reused for a different mapping. */
    struct aegis_process sibling = {0};
    vma_share(&sibling, &p);
    vma_entry_t v;
    assert(vma_find_copy(&p, 16*page, &v) && v.type == VMA_SHARED_RO);
    assert(!vma_remove(&sibling, 16*page, page));
    assert(!vma_find_copy(&p, 16*page, &v));
    assert(!vma_insert(&sibling, 16*page, page, 3, VMA_MMAP));
    assert(vma_find_copy(&p, 16*page, &v) && v.type == VMA_MMAP && v.prot == 3);
    assert(!vma_update_prot(&sibling, 16*page, page, 0));
    assert(vma_find_copy(&p, 16*page, &v) && !v.prot);
    assert(!vma_insert(&sibling, 10*page, page, 1, VMA_MMAP));
    assert(vma_find_copy(&p, 16*page, &v) && !v.prot);
    vma_clear(&sibling);
    assert(!vma_find_copy(&p, 16*page, &v));
    vma_free(&sibling);
    vma_free(&p);
}

static void *writer(void *arg) {
    (void)arg;
    for (int i = 0; i < 1000; i++) {
        assert(vma_init(&p) == 0);
        assert(vma_insert(&p, 4096, 4096, 3, VMA_MMAP) == 0);
        assert(vma_insert(&p, 12288, 4096, 3, VMA_MMAP) == 0);
        assert(!vma_overlap_end(&p, 0, 4096));
        assert(!vma_overlap_end(&p, 8192, 12288));
        assert(!vma_overlap_end(&p, 16384, 1UL<<30));
        assert(vma_overlap_end(&p, 8191, 12288) == 8192);
        assert(vma_overlap_end(&p, 8192, 12289) == 16384);
        assert(vma_overlap_end(&p, 8192, 1UL<<30) == 16384);
        assert(vma_overlap_end(&p, 4096, 16384) == 16384);
        assert(vma_overlap_end(&p, 4096, 12288) == 8192);
        assert(vma_find(&p, 12288) && !vma_find(&p, 8192));
        vma_free(&p);
    }
    return NULL;
}
int main(void) {
    range_edits();
    pthread_t t; assert(!pthread_create(&t, NULL, writer, NULL));
    for (int i = 0; i < 10000; i++) {
        vma_entry_t entries[1];
        uint32_t n = vma_snapshot(&p, entries, 1); assert(n <= 1);
        if (n) assert(entries[0].base == 4096 && entries[0].len == 4096);
        assert(vma_count_get(&p) <= 2);
        uint64_t size = vma_size_bytes(&p); assert(size <= 8192 && size % 4096 == 0);
    }
    assert(!pthread_join(t, NULL));
    assert(vma_snapshot(&p, NULL, 0) == 0);
    return 0;
}
'''
run_c(vma_test)

# Run actual install helpers too: public kernel/user mappings must force PRESENT,
# while fork's internal mapper must preserve a saved PROT_NONE leaf descriptor.
mapper_common = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "kernel/mm/vmm.h"
#define VMM_PAGE_MASK (~0xfffUL)
#define printk(...) ((void)0)
typedef int spinlock_t;
typedef int irqflags_t;
static int vmm_window_lock, vmm_lock;
static uint64_t s_pml4_phys = 4096, s_ttbr1_phys = 4096;
static uint64_t tables[9][512];
static unsigned alloc_call, fail_alloc;
static void panic_halt(const char *why) { (void)why; abort(); }
static irqflags_t spin_lock_irqsave(int *lock) { assert(!*lock); *lock = 1; return 0; }
static void spin_unlock_irqrestore(int *lock, irqflags_t flags) { (void)flags; assert(*lock); *lock = 0; }
void *vmm_window_map(uint64_t phys) { assert(phys / 4096 < 9); return tables[phys / 4096]; }
void vmm_window_unmap(void) {}
static uint64_t *pv(uint64_t phys) { return vmm_window_map(phys); }
static uint64_t ensure_table_phys(uint64_t parent, uint64_t index, uint64_t flags) {
    (void)flags; assert(index < 512);
    if (++alloc_call == fail_alloc) return 0;
    return parent + 4096;
}
static uint64_t ensure_table(uint64_t parent, uint64_t index) { return ensure_table_phys(parent, index, 0); }
static void reset(void) {
    memset(tables, 0, sizeof(tables)); alloc_call = fail_alloc = 0;
    assert(!vmm_window_lock && !vmm_lock);
}
'''
mapper_main = r'''
int main(void) {
    const uint64_t pa = 0x9000, kernel_va = 0xffff800000000000UL;
    const uint64_t rw = VMM_FLAG_WRITABLE | VMM_FLAG_NX;
    reset();
    assert(vmm_try_map_page(kernel_va, pa, rw) == 0);
    assert(decode(tables[4][0]) & VMM_FLAG_PRESENT);
    assert(ARCH_PTE_ADDR(tables[4][0]) == pa);
    reset(); vmm_map_page(kernel_va, pa, rw);
    assert(decode(tables[4][0]) & VMM_FLAG_PRESENT);
    reset(); vmm_map_user_page(5 * 4096, 0, pa, rw | VMM_FLAG_USER);
    assert((decode(tables[8][0]) & (VMM_FLAG_PRESENT | VMM_FLAG_USER)) ==
           (VMM_FLAG_PRESENT | VMM_FLAG_USER));
    reset(); assert(vmm_try_map_user_page(5 * 4096, 0, pa, rw | VMM_FLAG_USER) == 0);
    assert(decode(tables[8][0]) & VMM_FLAG_PRESENT);
    assert(vmm_try_map_user_page(5 * 4096, 0, pa + 4096, rw | VMM_FLAG_USER) == 1);
    assert(ARCH_PTE_ADDR(tables[8][0]) == pa);
    reset();
    assert(vmm_try_install_user_pte(5 * 4096, 0, pa, VMM_FLAG_SHARED_OWNED) == 0);
    assert(!(decode(tables[8][0]) & VMM_FLAG_PRESENT));
    assert(decode(tables[8][0]) & VMM_FLAG_SHARED_OWNED);
    assert(vmm_try_map_user_page(5 * 4096, 0, pa + 4096, rw | VMM_FLAG_USER) == 1);
    assert(ARCH_PTE_ADDR(tables[8][0]) == pa);
    reset(); assert(fork_map(5 * 4096, 0, pa, 0) == 0);
    assert(tables[8][0] == pa); /* saved frame; no hardware or COW permission */
    reset(); assert(fork_map(5 * 4096, 0, pa, VMM_FLAG_SHARED_OWNED) == 0);
    assert(!(decode(tables[8][0]) & VMM_FLAG_PRESENT));
    assert(decode(tables[8][0]) & VMM_FLAG_SHARED_OWNED);
    for (unsigned level = 1; level <= 3; level++) {
        reset(); fail_alloc = level;
        assert(vmm_try_map_page(kernel_va, pa, rw) == -1 && tables[4][0] == 0);
        reset(); fail_alloc = level;
        assert(fork_map(5 * 4096, 0, pa, 0) == -1 && tables[8][0] == 0);
    }
    return 0;
}
'''
# The permanent x86 direct map allows all four levels to be read in place.
# Retire only the lower half, from the leaves up, including saved frames.
retire = r'''
#define PTE_PS (1UL << 7)
static unsigned released[16], flushes, dumps;
static uint64_t alloc_table(void) {
    assert(vmm_window_lock);
    return fail_alloc ? 0 : 5*4096;
}
static void pmm_free_page(uint64_t phys) {
    unsigned n = phys / 4096;
    assert(vmm_window_lock && n < 16 && phys == n*4096 && n != 0);
    assert(n != 1 && n != 7 && n != 8 && n != 10);
    if (n == 4) assert(released[9] && released[11]);
    if (n == 6) assert(released[12]);
    if (n == 3) assert(released[4] && released[6]);
    if (n == 2) assert(released[3]);
    if (n == 5) assert(released[2]);
    assert(!released[n]++);
    if (n < 9) memset(tables[n], 0xa5, sizeof(tables[n]));
}
static void pmm_free_batch(const uint64_t *frames, unsigned n) {
    assert(n && n <= 64);
    for (unsigned i = 0; i < n; ++i) pmm_free_page(frames[i]);
}
static void tlb_flush_cr3(uint64_t phys) {
    assert(!vmm_window_lock && phys == 5*4096 && released[5]);
    ++flushes;
}
static int pmm_acct_enabled(void) { return 1; }
static void pmm_acct_dump(const char *reason) {
    assert(!vmm_window_lock && flushes == 1 && !strcmp(reason, "teardown"));
    ++dumps;
}
'''
retire_main = r'''
int main(void) {
    reset();
    fail_alloc = 1;
    assert(!vmm_create_user_pml4() && !vmm_window_lock);
    fail_alloc = 0;
    for (unsigned i = 0; i < 512; ++i) tables[1][i] = (7*4096) | (i << 1) | 1;
    assert(vmm_create_user_pml4() == 5*4096 && !vmm_window_lock);
    for (unsigned i = 0; i < 512; ++i)
        assert(tables[5][i] == (i < 256 ? 0 : tables[1][i]));
    tables[5][255] = 2*4096 | 3;
    tables[2][511] = 3*4096 | 3;
    tables[2][12] = tables[3][12] = 8*4096 | 3 | PTE_PS;
    tables[3][0] = 4*4096 | 3;
    tables[3][511] = 6*4096 | 3;
    tables[4][0] = 9*4096; /* PROT_NONE */
    tables[4][1] = 10*4096 | VMM_FLAG_SHARED | 3;
    tables[4][511] = 11*4096 | VMM_FLAG_SHARED_OWNED;
    tables[6][511] = 12*4096 | VMM_FLAG_PRESENT | VMM_FLAG_COW;
    vmm_free_user_pml4(5*4096);
    assert(!vmm_window_lock && flushes == 1 && dumps == 1);
    return 0;
}
'''
x86_vmm = "kernel/mm/vmm.c"
run_c('#include "kernel/arch/x86_64/arch_vmm.h"\n' + mapper_common + retire +
      function(x86_vmm, 'vmm_create_user_pml4') + function('kernel/mm/user_pt.h', 'next_leaf') +
      function(x86_vmm, 'release_user_pt') + function(x86_vmm, 'vmm_free_user_pml4') +
      retire_main)

# A range can cross a 2 MiB table boundary, a hole and an executable
# mapping. Flushing one data page must never cover an executable transition.
protect_common = r'''
#define PTE_PS (1UL << 7)
static unsigned flushes, refs;
static uint64_t lo[32], hi[32];
static unsigned pmm_page_refcount(uint64_t p) {
    assert(vmm_lock || vmm_window_lock);
    assert(p == 9*4096 || p == 12*4096);
    ++refs;
    return p == 9*4096 ? 2 : 1;
}
static void tlb_shootdown(uint64_t root, uint64_t start, uint64_t end) {
    assert(!vmm_window_lock && root == 4096 && flushes < 32);
    lo[flushes] = start / 4096;
    hi[flushes++] = end / 4096;
}
static void arch_vmm_invlpg(uint64_t start) {
    assert(vmm_lock && flushes < 32);
    lo[flushes++] = start / 4096;
}
'''
protect_main = r'''
int main(void) {
    const uint64_t ro = VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_NX;
    const uint64_t rw = ro | VMM_FLAG_WRITABLE, rx = ro & ~VMM_FLAG_NX;
    reset();
    tables[1][0] = 2*4096 | 3;
    tables[2][0] = 3*4096 | 3;
    tables[3][0] = 4*4096 | 3;
    tables[3][1] = 6*4096 | 3;
    uint64_t *a = tables[4], *b = tables[6];
    a[509] = b[65] = 0xabc;
    a[510] = 9*4096; /* saved private frame, shared after fork */
    a[511] = 10*4096 | arch_pte_from_flags(VMM_FLAG_SHARED);
    b[0] = 11*4096 | arch_pte_from_flags(ro | VMM_FLAG_SHARED_OWNED);
    b[1] = 12*4096 | arch_pte_from_flags(rx);
    b[2] = b[63] = b[64] = 12*4096 | arch_pte_from_flags(ro);
    uint64_t start = 510*4096, end = (512+65)*4096;
    assert(vmm_set_user_prot_range(4096, start, end, rw) == 0);
    assert(decode(a[510]) == (9*4096 | ro | VMM_FLAG_COW));
    assert(decode(a[511]) == (10*4096 | rw | VMM_FLAG_SHARED));
    assert(decode(b[0]) == (11*4096 | rw | VMM_FLAG_SHARED_OWNED));
    assert(decode(b[1]) == (12*4096 | rw) && b[1] == b[2]);
    assert(b[2] == b[63] && b[2] == b[64] && !b[3] && refs == 5);
    assert(flushes == 4 && lo[0] == 510 && lo[1] == 512 && lo[2] == 513 && lo[3] == 514);
#ifdef X86_TEST
    assert(hi[0] == 512 && hi[1] == 513 && hi[2] == 514 && hi[3] == 577);
#endif
    flushes = 0;
    assert(vmm_set_user_prot_range(4096, start, end, 0) == 0);
    assert(a[510] == 9*4096 && b[1] == 12*4096);
    assert(decode(a[511]) == (10*4096 | VMM_FLAG_SHARED));
    assert(decode(b[0]) == (11*4096 | VMM_FLAG_SHARED_OWNED));
    assert(flushes == 3 && lo[0] == 510 && lo[1] == 512 && lo[2] == 576);
    flushes = 0;
    assert(vmm_set_user_prot_range(4096, start, end, rx) == 0);
    assert(flushes == 7 && refs == 5 && decode(a[510]) == (9*4096 | rx));
#ifdef X86_TEST
    for (unsigned i = 0; i < flushes; ++i) assert(hi[i] == lo[i] + 1);
#endif
    assert(vmm_set_user_prot_range(4096, 515*4096, 516*4096, ro) == -1);
    assert(vmm_set_user_prot_range(4096, 515*4096, 516*4096, 0) == 0);
    assert(vmm_set_user_prot_range(4096, 4UL<<20, 1UL<<30, 0) == -1);
    assert(a[509] == 0xabc && b[65] == 0xabc && flushes == 7);
    assert(!vmm_window_lock && !vmm_lock);
    return 0;
}
'''

# Unmapping must retire translations before releasing frames. Place the
# second leaf table in a nonadjacent physical page and leave holes in both.
unmap_common = r'''
#define PTE_PS (1UL << 7)
static unsigned pmm_page_refcount(uint64_t p) { (void)p; abort(); }
static const uint64_t first = 510UL * 4096;
static unsigned flushed, dropped[16];
static void check_flush(uint64_t start) {
    assert(start == first + flushed * 64UL * 4096);
    assert(!tables[4][510] && !tables[4][511] && !tables[6][0]);
    assert(!tables[6][2] && !tables[6][61]);
    if (!flushed) {
        assert(!dropped[9] && !dropped[11] && tables[6][62]);
    } else {
        assert(!tables[6][62] && !tables[6][63]);
        assert(dropped[9] == 1 && dropped[11] == 2 && !dropped[12]);
    }
    ++flushed;
}
static void arch_vmm_invlpg(uint64_t start) {
    assert(vmm_lock);
    check_flush(start);
}
static void tlb_shootdown(uint64_t root, uint64_t start, uint64_t end) {
    assert(!vmm_window_lock && root == 4096);
    assert(end == start + (flushed ? 2 : 64) * 4096);
    check_flush(start);
}
static void pmm_free_page(uint64_t p) {
    assert(!(p % 4096) && !vmm_window_lock && !vmm_lock);
    assert(p == 9*4096 || p == 11*4096 || p == 12*4096);
    assert(flushed == (p == 12*4096 ? 2 : 1));
    ++dropped[p / 4096];
}
static void pmm_free_batch(const uint64_t *frames, unsigned n) {
    assert(n <= 64);
    for (unsigned i = 0; i < n; ++i) pmm_free_page(frames[i]);
}
'''
unmap_main = r'''
int main(void) {
    reset();
    uint64_t rw = VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_WRITABLE;
    tables[1][0] = 2*4096 | 3;
    tables[2][0] = 3*4096 | 3;
    tables[3][0] = 4*4096 | 3;
    tables[3][1] = 6*4096 | 3;
    tables[4][509] = tables[6][64] = tables[5][0] = 0xabc;
    tables[4][510] = 9*4096 | arch_pte_from_flags(0);  /* PROT_NONE */
    tables[4][511] = 10*4096 | arch_pte_from_flags(rw | VMM_FLAG_SHARED);
    tables[6][0] = 11*4096 | arch_pte_from_flags(rw | VMM_FLAG_SHARED_OWNED);
    tables[6][2] = tables[6][0]; /* two references to one memfd page */
    tables[6][61] = 10*4096 | arch_pte_from_flags(VMM_FLAG_SHARED);
    tables[6][62] = 12*4096 | arch_pte_from_flags(VMM_FLAG_PRESENT | VMM_FLAG_COW);
    tables[6][63] = 10*4096 | arch_pte_from_flags(rw | VMM_FLAG_SHARED);
    assert(vmm_user_pte_conflict(4096, first, first + 4096) == first + 4096);
    assert(vmm_user_pte_conflict(4096, first + 4096, first + 8192) == first + 8192);
    assert(!vmm_user_pte_conflict(4096, first + 5*4096, first + 63*4096));
    assert(vmm_user_pte_conflict(4096, first + 5*4096, first + 64*4096) == first + 64*4096);
    release_user_pages(4096, first, first + 66*4096 - 1);
    assert(!vmm_user_pte_conflict(4096, first, first + 66*4096));
    assert(vmm_user_pte_conflict(4096, first, first + 67*4096) == first + 67*4096);
    assert(!vmm_user_pte_conflict(4096, 4UL<<20, 1UL<<30));
    assert(dropped[9] == 1 && dropped[11] == 2 && dropped[12] == 1);
    assert(!dropped[10] && flushed == 2);
    assert(tables[4][509] == 0xabc && tables[6][64] == 0xabc && tables[5][0] == 0xabc);
    /* Already absent leaves, a missing table, and an empty range. */
    release_user_pages(4096, first, first + 66*4096);
    release_user_pages(4096, 4UL<<20, 5UL<<20);
    release_user_pages(4096, first, first);
    assert(flushed == 2 && !vmm_window_lock && !vmm_lock);
    return 0;
}
'''
for arch, path in (("x86_64", "kernel/mm/vmm.c"), ("arm64", "kernel/arch/arm64/vmm.c")):
    mapper = 'vmm_map_user_page_nolock' if arch == 'x86_64' else 'map_page_in'
    header = f'#include "kernel/arch/{arch}/arch_vmm.h"\n'
    header += '#define decode(x) (x)\n#define fork_map(p,v,f,flags) vmm_map_user_page_nolock(p,v,f,flags,&(uint64_t *){0})\n' if arch == 'x86_64' else '#define decode(x) arch_pte_to_flags(x)\n#define fork_map(p,v,f,flags) map_page_in(p,v,f,flags,0)\n'
    names = (mapper, 'vmm_try_map_page', 'vmm_map_page', 'vmm_map_user_page',
             'vmm_try_install_user_pte', 'vmm_try_map_user_page')
    if arch == 'x86_64':
        names = ('ensure_user_pt', *names)
    bodies = '\n'.join(function(path, name) for name in names)
    if arch == 'arm64':
        bodies = re.sub(r'__asm__ volatile\([\s\S]*?\);', '(void)0;', bodies)
    run_c(header + mapper_common + bodies + mapper_main)
    protect = function(path, 'walk_to_pte') + user_pt(path, 'vmm_set_user_prot_range')
    if arch == 'x86_64':
        header += '#define X86_TEST\n'
    run_c(header + mapper_common + protect_common + protect + protect_main)
    unmap = function(path, 'walk_to_pte') + user_pt(path, 'vmm_unmap_user_batch', 'vmm_user_pte_conflict')
    unmap += function("kernel/syscall/sys_memory.c", "release_user_pages")
    run_c(header + mapper_common + unmap_common + unmap + unmap_main)

print('memory mapping/COW/refcount, mmap authority, VMA lifetime and waitq checks: PASS')
