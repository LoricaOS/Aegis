#ifndef AEGIS_VMM_H
#define AEGIS_VMM_H

#include <stdint.h>

/* Abstract page-mapping flags. Each architecture translates these to
 * hardware PTE bits via arch_pte_from_flags() in arch_vmm.h.
 * On x86-64 the values happen to match the hardware PTE bit positions;
 * ARM64 provides a real translation. Never OR these directly into a PTE
 * without calling arch_pte_from_flags() first. */
#define VMM_FLAG_PRESENT  (1UL << 0)
#define VMM_FLAG_WRITABLE (1UL << 1)
#define VMM_FLAG_USER     (1UL << 2)
/* Cache type bits — only valid after arch_pat_init() has run.
 *
 * With IA32_PAT[1]=WC (set by arch_pat_init):
 *   VMM_FLAG_WC      = PWT bit → PAT entry 1 → Write-Combining
 *   VMM_FLAG_UCMINUS = PCD bit → PAT entry 2 → UC- (weak uncacheable)
 *
 * NOTE: UC- (PA2) is NOT the same as strong-UC (PA3). The PCIe ECAM driver uses
 * PWT=1, PCD=1 (full PTE flags 0x1B = Present|Write|PWT|PCD) → PA3=UC (strong).
 * Use VMM_FLAG_UCMINUS only where MTRR override is acceptable.
 *
 * On x86-64 these map to PTE bits 3 (PWT) and 4 (PCD). Other architectures
 * translate via arch_pte_from_flags(). */
#define VMM_FLAG_WC       (1UL << 3)   /* Write-Combining  (PWT=1, PCD=0) → PA1 */
#define VMM_FLAG_UCMINUS  (1UL << 4)   /* UC-weak          (PWT=0, PCD=1) → PA2 */
/* A private mapping may be written after a COW fault. Fork clears WRITABLE
 * and sets COW in both mappings. The fault handler copies a shared frame
 * or restores write access in place for a sole owner. arch_pte_from_flags
 * must preserve this software bit (bit 9 on x86-64). */
#define VMM_FLAG_COW      (1UL << 9)
/* VMM_FLAG_SHARED — this user PTE maps a frame that the process does NOT own:
 * shared device/driver RAM (e.g. the virtio-gpu framebuffer backing published
 * by sys_fb_map — WB-cached system RAM owned by the GPU driver, mapped into
 * every GUI process at the same physical frames). Software PTE bit 10 (OS-
 * available on x86-64; arch_pte_from_flags forwards it as an identity).
 *
 * Such pages must be EXEMPT from the two page-table walks that assume every
 * present user leaf is a private, refcounted, owned frame:
 *   - fork (vmm_cow_user_pages): share the mapping as-is (same frame, still
 *     writable, NO write-protect, NO pmm_ref_page, NO COW) — a copy-on-write
 *     break would fork the compositor off the live scanout, and a ref would
 *     unbalance a frame the PMM doesn't track per-mapping.
 *   - teardown (vmm_free_user_pml4 / vmm_free_user_pages): do NOT pmm_free_page
 *     the frame — the GPU driver owns it; freeing it on process exit recycled
 *     the live framebuffer into a kernel stack (wild-write corruption, the
 *     graphical-NVMe #GP). The PTE is still cleared in the execve path. */
#define VMM_FLAG_SHARED   (1UL << 10)
/* VMM_FLAG_SHARED_OWNED — this user PTE maps a shared anonymous or memfd frame: a
 * PMM-REFCOUNTED frame that MULTIPLE processes map at the same physical page
 * (the compositor + a GUI client sharing a window buffer). Software PTE bit 11.
 *
 * Distinct from VMM_FLAG_SHARED (driver-owned, never ref'd/freed) because a
 * memfd frame IS tracked by the PMM refcount: it must be ref'd when a new
 * mapping appears and unref'd when one goes away, or the frame leaks / UAFs.
 * The two walks treat it as:
 *   - fork (vmm_cow_user_pages): share as-is (same frame, still writable, NO
 *     write-protect, NO COW) — like SHARED — BUT ALSO pmm_ref_page it, since the
 *     child now maps the refcounted frame. Without the COW-exempt inherit, the
 *     parent's next write to the shared window buffer would COW-break onto a
 *     PRIVATE copy the other mappers never see (a GUI client that fork()s after
 *     mapping its window — e.g. the installer's login-elevate — froze on-screen).
 *   - teardown / munmap: pmm_free_page as normal (drops the per-mapping ref).
 *     It carries bit 11, NOT bit 10, so the "never free VMM_FLAG_SHARED" guards
 *     correctly do NOT skip it. */
#define VMM_FLAG_SHARED_OWNED (1UL << 11)
#define VMM_FLAG_NX       (1UL << 63)

/* vmm_init — build the initial higher-half page tables and activate them.
 * Must be called after pmm_init(). Prints [VMM] OK on success. */
void vmm_init(void);

/* vmm_map_page — map a single 4KB page.
 * virt and phys must be 4KB-aligned. flags is a combination of VMM_FLAG_*. */
void vmm_map_page(uint64_t virt, uint64_t phys, uint64_t flags);

/* Fallible form used by recoverable kernel allocators. Returns 0 on success or
 * -1 when an intermediate page table cannot be allocated. Programmer errors
 * (misalignment and double mapping) remain fatal. */
int vmm_try_map_page(uint64_t virt, uint64_t phys, uint64_t flags);

/* vmm_unmap_page — unmap a single 4KB page and invalidate its TLB entry.
 * virt must be 4KB-aligned and must currently be mapped.
 * Valid for 4KB mappings only. Must not be called on addresses backed by
 * 2MB huge pages; doing so will panic the kernel. */
void vmm_unmap_page(uint64_t virt);

/* vmm_unmap_page_noshoot — return the physical frame removed by this walk.
 * Defers the cross-CPU TLB shootdown on x86. The caller MUST issue one
 * tlb_shootdown_kernel() over the whole range afterwards, or other CPUs keep
 * stale translations (the SMP recycled-KVA corruption bug). */
uint64_t vmm_unmap_page_noshoot(uint64_t virt);

/* Create an empty user address space. x86-64 copies kernel entries
 * [256..511] from the master PML4. Return its root physical address or 0
 * if allocation fails. */
uint64_t vmm_create_user_pml4(void);

/* Map a single 4KB page in pml4_phys (NOT the active kernel PML4).
 * All intermediate page-table entries (PML4e, PDPTe, PDe) created for
 * this mapping have VMM_FLAG_USER set — required because the x86-64 MMU
 * checks the USER bit at every level of the page-table walk.
 * A leaf PTE with USER set but any ancestor without USER causes a ring-3
 * #PF even if the leaf mapping is correct.
 * flags: VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_WRITABLE as needed. */
void vmm_map_user_page(uint64_t pml4_phys, uint64_t virt,
                       uint64_t phys, uint64_t flags);

/* vmm_try_map_user_page — map [virt]→[phys], but TOLERATE an already-present PTE
 * instead of panicking. Returns 0 if it installed the mapping, 1 if the PTE was
 * already present (a concurrent thread mapped it first — caller frees its frame),
 * -1 on OOM allocating a page table. The PTE check+set is under vmm_window_lock,
 * so this is the SMP-safe demand-fault map: two threads faulting the same lazy
 * page serialize on the window lock; one wins (0), the other loses (1). */
int vmm_try_map_user_page(uint64_t pml4_phys, uint64_t virt,
                          uint64_t phys, uint64_t flags);

/* As above but install exactly the supplied flags. Shared anonymous
 * PROT_NONE pages must own a frame without ever granting hardware access. */
int vmm_try_install_user_pte(uint64_t pml4_phys, uint64_t virt,
                             uint64_t phys, uint64_t flags);

/* Load pml4_phys into CR3. Flushes TLB. */
void vmm_switch_to(uint64_t pml4_phys);

/* Return the physical address of the master (kernel) PML4.
 * Used by the scheduler to restore the master PML4 after a user task runs. */
uint64_t vmm_get_master_pml4(void);

/* vmm_phys_of — return the physical address of the 4KB page mapped at virt.
 * Panics if any level is absent or the address uses a huge page on x86-64. */
uint64_t vmm_phys_of(uint64_t virt);

/* vmm_teardown_identity — clear pml4[0] (the [0..512GB) identity range)
 * and reload CR3 for a full TLB flush. Must be called after all kernel
 * objects have been allocated via kva (so no identity-map cast remains).
 * Prints [VMM] OK: identity map removed. */
void vmm_teardown_identity(void);

/* vmm_free_user_pml4 — walk PML4 entries 0–255 (user half) and free:
 *   - mapping references to owned frames (skip driver-owned frames)
 *   - all intermediate page-table pages (PT, PD, PDPT)
 *   - the PML4 page itself
 *
 * MUST NOT touch PML4 entries 256–511 (kernel half): those pages are shared
 * with the master PML4; freeing them corrupts every other process and the
 * kernel itself.
 *
 * Call only after the last user has switched away or for an unpublished
 * address space. Teardown invalidates stale translations after unlocking. */
void vmm_free_user_pml4(uint64_t pml4_phys);

/* vmm_phys_of_user — walk pml4_phys to find the physical address mapped at virt.
 * Returns physical address, or 0 if not mapped (PRESENT bit must be set).
 * Can walk an address space other than the current one. */
uint64_t vmm_phys_of_user(uint64_t pml4_phys, uint64_t virt);

/* vmm_user_range_mapped — 1 if every page of [addr, addr+len) has a present
 * leaf PTE in pml4_phys. The result is a snapshot. Another thread can
 * unmap pages before a copy, so use fault-tolerant uaccess for user data. */
int vmm_user_range_mapped(uint64_t pml4_phys, uint64_t addr, uint64_t len);

/* vmm_phys_of_user_raw — like vmm_phys_of_user but returns the physical address
 * for any non-zero leaf PTE regardless of PRESENT bit. Use for munmap to find
 * and free physical frames backing PROT_NONE pages (PRESENT cleared by mprotect). */
uint64_t vmm_phys_of_user_raw(uint64_t pml4_phys, uint64_t virt);

/* vmm_pte_of_user_raw — returns the full leaf PTE (flags incl.) for virt, or 0.
 * Lets callers test software bits (e.g. VMM_FLAG_SHARED) before freeing a frame. */
uint64_t vmm_pte_of_user_raw(uint64_t pml4_phys, uint64_t virt);

/* End of the first occupied page in a page-aligned, overflow-checked
 * [start, end), or zero. Include non-present PTEs and driver mappings. */
uint64_t vmm_user_pte_conflict(uint64_t pml4_phys, uint64_t start, uint64_t end);

/* vmm_unmap_user_page — clear the PTE for virt in pml4_phys and invlpg.
 * Does not free the physical page. Caller frees via pmm_free_page.
 * Silent no-op if the page is not mapped. */
void vmm_unmap_user_page(uint64_t pml4_phys, uint64_t virt);

/* Clear count consecutive user PTEs and synchronously invalidate stale
 * translations. Return the number of frame references to drop in frames[]
 * (capacity count). Includes PROT_NONE and shared-owned mappings, excludes
 * driver-owned frames. Caller holds the address space's VMA operation lock. */
unsigned vmm_unmap_user_batch(uint64_t pml4_phys, uint64_t first, unsigned count,
                              uint64_t frames[]);

/* Apply flags to all backed pages in page-aligned [start, end), skipping
 * holes. No allocation. flags=0 saves frames without PRESENT (PROT_NONE).
 * Returns 0 on success, -1 if no leaf qualified. Caller holds the VMA
 * operation lock and has already enforced the mapping's write ceiling. */
int vmm_set_user_prot_range(uint64_t root, uint64_t start, uint64_t end, uint64_t flags);

/* Return a kernel pointer through the permanent direct map. The caller
 * must keep the physical frame alive for the duration of the access. */
void *vmm_window_map(uint64_t phys);

/* Paired with vmm_window_map. Direct mappings need no teardown. */
void vmm_window_unmap(void);

/* vmm_zero_page — zero the physical page at phys.
 * Required for MAP_ANONYMOUS: musl's heap allocator depends on zeroed pages.
 * Uses the internal vmm_window_map/vmm_window_unmap pair. */
void vmm_zero_page(uint64_t phys);

/* vmm_write_phys_bytes — copy len bytes from src into physical page phys at
 * byte offset off (off+len <= 4096). Fills a frame before it is user-mapped. */
void vmm_write_phys_bytes(uint64_t phys, uint32_t off,
                          const void *src, uint32_t len);

/* vmm_copy_from_phys — copy len bytes from offset off within physical page phys
 * into dst, under vmm_window_lock (safe for callers outside vmm.c that cannot
 * take the static window lock). off+len must be <= 4096. */
void vmm_copy_from_phys(void *dst, uint64_t phys, uint32_t off, uint32_t len);

/* Eager fork (`nocow`) copies private frames and preserves shared mappings.
 * Both fork walks skip device MMIO and retain saved PROT_NONE mappings.
 * Both return 0 on success or -1 on failure. The caller frees a partially
 * built destination with vmm_free_user_pml4. */
int vmm_copy_user_pages(uint64_t src_pml4, uint64_t dst_pml4);

/* Default fork shares frames, write-protecting writable private mappings
 * in both address spaces. See VMM_FLAG_SHARED and VMM_FLAG_SHARED_OWNED
 * for refcount exceptions. On success the caller must flush stale writable
 * translations on all CPUs before publishing the child. */
int vmm_cow_user_pages(uint64_t src_pml4, uint64_t dst_pml4);

/* vmm_cow_fault_handle — resolve a COW page fault.
 * pml4_phys: the faulting process's top-level page table.
 * fault_va:  the faulting virtual address (CR2).
 *
 * Returns 0 if the fault was handled (retry the instruction), -1 if the
 * target page is not COW (deliver SIGSEGV), -2 on OOM (deliver SIGBUS).
 */
int vmm_cow_fault_handle(uint64_t pml4_phys, uint64_t fault_va);

/* Clear user leaf entries and release owned frame references for exec.
 * Retain the page-table structure and flush stale translations on all CPUs.
 * Use vmm_free_user_pml4 to destroy an entire address space. */
void vmm_free_user_pages(uint64_t pml4_phys);

/* vmm_write_user_bytes — copy len bytes from kernel src into user VA range
 * [va, va+len) in pml4_phys.  Handles writes that cross page boundaries.
 * Direct physical writes bypass user write permissions and COW. Use only
 * for pages the kernel is preparing, such as a new image's initial stack.
 * Returns 0 on success, -1 if a page is not mapped. */
int vmm_write_user_bytes(uint64_t pml4_phys, uint64_t va,
                         const void *src, uint64_t len);

/* vmm_write_user_u64 — write one uint64_t value to user VA in pml4_phys.
 * Returns 0 on success, -1 if the page is not mapped.
 * Convenience wrapper around vmm_write_user_bytes. */
int vmm_write_user_u64(uint64_t pml4_phys, uint64_t va, uint64_t val);

#endif /* AEGIS_VMM_H */
