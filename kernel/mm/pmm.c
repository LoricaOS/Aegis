#include "pmm.h"
#include "arch.h"     /* aegis_mem_region_t, arch_mm_region_count/get_regions */
#include "printk.h"
#include "spinlock.h"
#include "kva.h"      /* kva_alloc_pages — full bitmap in pmm_init_late */
#include "fb.h"
#include "stackshot.h" /* print_backtrace_from — double-free sentinel */
#include <stdint.h>
#include <stddef.h>

/* One bit per page, 0 = free. The static bitmap covers early allocations
 * until KVA can supply a bitmap for the entire physical address range. */
#ifdef CONFIG_PMM_BOOT_GB
#define PMM_BOOT_GB     ((uint64_t)CONFIG_PMM_BOOT_GB)
#else
#define PMM_BOOT_GB     4ULL
#endif
#define PMM_BOOT_PAGES  (PMM_BOOT_GB * 1024 * 1024 * 1024 / PAGE_SIZE)

/* The DMA-safe boundary: pages below this index have physical addresses
 * < 4 GB and may be handed to devices whose 64-bit addressing we don't want
 * to trust (see pmm_alloc_page_low / kva_alloc_pages_low). */
#define PMM_LOW_PAGES   (4ULL * 1024 * 1024 * 1024 / PAGE_SIZE)

static uint8_t pmm_boot_bitmap[PMM_BOOT_PAGES / 8];

/* The active bitmap and its page capacity. Start on the bootstrap bitmap. */
static uint8_t *s_bitmap       = pmm_boot_bitmap;
static uint64_t s_bitmap_pages = PMM_BOOT_PAGES;

/* --------------------------------------------------------------------------
 * Dense per-frame refcount (COW fork + memfd MAP_SHARED)
 *
 * A DENSE uint16_t array indexed directly by physical frame number (page index
 * = addr / PAGE_SIZE), sized to the machine's full usable-RAM extent. Lookup
 * and update are O(1) — a single array index — so the COW fork walk that calls
 * pmm_ref_page() for every present user page is O(n) and bounded, no matter how
 * many pages a process maps. It CANNOT saturate: there is exactly one slot per
 * frame, so there is no probe chain to fill and no "table full" condition, and
 * thus no userspace-reachable panic. (This replaced a fixed 65536-slot
 * open-addressed hash whose linear-probe insertion degraded to O(n^2) and
 * finally panic_halt'd once >65536 frames were simultaneously shared — an
 * unprivileged mmap(>256 MiB)+fork froze the whole kernel with IRQs off, then
 * would panic. Crash-Agent-B, secfix vpmm.)
 *
 * Cost: 2 bytes per 4 KB page = ~0.05% of RAM (1 MB per 2 GB, 16 MB at 32 GB) —
 * negligible at any scale. It is allocated from KVA in pmm_init_late (mirroring
 * the full allocation bitmap), NOT from BSS, so it scales with real RAM.
 *
 * Semantics — the stored value is the frame's FULL refcount, with 0 meaning
 * "implicit single owner" (identical to the old table's absent-page rule):
 *   0        → allocated-and-singly-owned, or unallocated (implicit count 1)
 *   >= 2     → COW/memfd shared by that many owners
 * The value is never left at 1: a share bumps 0→2, and a drop back to a single
 * owner resets it to 0. pmm_page_refcount() reports 0-as-1 to callers. This
 * keeps the fresh-allocation fast path write-free (a new frame's slot is
 * already 0 = implicit 1) exactly as before.
 *
 * Indexed by uint64 frame number, matching the allocation bitmap — refcounting
 * is EXACT for any physical page the bitmap can track, with no aliasing ceiling.
 * -------------------------------------------------------------------------- */
/* Dense refcount array: NULL until pmm_init_late() allocates it from KVA. All
 * COW/fork/memfd sharing happens after init, so early boot needs no array (the
 * accessors treat NULL / out-of-range as implicit refcount 1). Reached through
 * a pointer, like s_bitmap, so every code path uses the active array. */
static uint16_t *s_refcount;         /* dense per-frame count; 0 = implicit 1  */
static uint64_t  s_refcount_pages;   /* number of slots (= full RAM extent)    */

/* Pages the PMM actually manages: usable RAM within the bitmap's coverage.
 * MemTotal reports this (not raw physical), so RAM beyond the bitmap isn't
 * counted as bogus "used" in /proc/meminfo. */
static uint64_t s_managed_pages;
/* Count clear bits as the bitmap changes under pmm_lock. sysinfo and
 * /proc/meminfo must not scan all of RAM with interrupts disabled. */
static uint64_t s_free_pages;
/* Highest page index in usable RAM (+1) from the memory map — the FULL extent,
 * independent of the current bitmap. pmm_init_late() sizes the full bitmap to
 * this. */
static uint64_t s_ram_max_pages;
/* Highest page the current bitmap can serve (= min(s_ram_max_pages,
 * s_bitmap_pages)). Bounds every scan so a large bitmap doesn't slow a small
 * machine, and confines allocation to the bootstrap range until the full
 * bitmap is live. */
static uint64_t s_scan_max_pages;
/* Next-fit hint (byte index into the bitmap) so allocation doesn't rescan the
 * allocated low region from 0 every time — important once low RAM fills on a
 * big machine. */
static uint64_t s_alloc_hint_byte;

static spinlock_t pmm_lock = SPINLOCK_INIT;

/* _kernel_end is exported by the linker script after .bss.
 * The bitmap array itself is in .bss, so _kernel_end is after it. */
extern char _kernel_end[];

/* --------------------------------------------------------------------------
 * Dense refcount array — all accessors run under pmm_lock
 *
 * O(1) index into s_refcount[]. NULL/out-of-range is treated as the implicit
 * refcount 0 (== single owner): early boot (pre-array) and MMIO/beyond-RAM
 * frames both read as unshared, and a set on such a frame is a safe no-op
 * (those frames are never COW-shared).
 * -------------------------------------------------------------------------- */

/* Return the stored refcount for frame pg, or 0 (→ implicit 1) if absent. */
static uint16_t refcount_get(uint64_t pg)
{
    if (!s_refcount || pg >= s_refcount_pages)
        return 0;
    return s_refcount[pg];
}

/* Store count for frame pg (0 → implicit single owner, or >= 2 for shared). */
static void refcount_set(uint64_t pg, uint16_t count)
{
    if (!s_refcount || pg >= s_refcount_pages)
        return;
    s_refcount[pg] = count;
}

/* --------------------------------------------------------------------------
 * Internal helpers
 * -------------------------------------------------------------------------- */

/* sat_add — a + b, saturating at UINT64_MAX. Region arithmetic comes from
 * firmware, so no addition may wrap: a wrapped `base + len` silently turns a
 * huge region into a tiny one (or the reverse), and the page loop then either
 * covers nothing or runs for ~2^52 iterations. */
static uint64_t sat_add(uint64_t a, uint64_t b)
{
    return (a > UINT64_MAX - b) ? UINT64_MAX : a + b;
}

/* Both boot passes start their range fully reserved. Count a page only
 * on its first transition to usable, even if memory-map entries overlap. */
static unsigned pmm_mark_usable(uint8_t *bitmap, uint64_t page)
{
    uint8_t mask = (uint8_t)(1U << (page % 8));
    unsigned added = (bitmap[page / 8] & mask) != 0;
    bitmap[page / 8] &= (uint8_t)~mask;
    return added;
}

static void pmm_free_region(uint64_t base, uint64_t len)
{
    if (len == 0)
        return;

    /* Align base up to PAGE_SIZE, end down to a page boundary. Both use
     * sat_add, so neither can wrap for any input. */
    uint64_t last  = sat_add(base, len);                       /* exclusive end */
    uint64_t start = sat_add(base, PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
    if (start >= last)
        return;
    uint64_t end = last & ~(PAGE_SIZE - 1);

    for (uint64_t addr = start; addr < end; addr += PAGE_SIZE) {
        uint64_t idx = addr / PAGE_SIZE;
        /* Addresses ascend and the bitmap covers [0, s_bitmap_pages): once
         * past its end nothing above can be tracked, so stop. Without this a
         * firmware region far above the tracked range costs one iteration per
         * 4 KiB of it. */
        if (idx >= s_bitmap_pages)
            break;
        s_managed_pages += pmm_mark_usable(s_bitmap, idx);
    }
}

/* Return 1 if the page at addr is fully contained in a usable-RAM region.
 * Rounding mirrors pmm_free_region (region base rounded up, end rounded
 * down), so this answers exactly "did pmm_init's free pass cover this
 * page?" — pages outside usable RAM were never accounted by the PMM and
 * must never be marked free. */
static int pmm_page_in_usable_ram(uint64_t addr)
{
    uint32_t                  nregions = arch_mm_region_count();
    const aegis_mem_region_t *regions  = arch_mm_get_regions();

    for (uint32_t i = 0; i < nregions; i++) {
        uint64_t rstart = (regions[i].base + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
        uint64_t rend   = (regions[i].base + regions[i].len) & ~(PAGE_SIZE - 1);
        if (rstart < rend && addr >= rstart && addr + PAGE_SIZE <= rend)
            return 1;
    }
    return 0;
}

/* Caller holds pmm_lock. Bitmap growth only reserves newly tracked pages. */
static void pmm_reserve_locked(uint64_t base, uint64_t len, uint64_t first_page)
{
    if (len == 0)
        return;

    /* Align base down, end up — reserve conservatively. Saturated, so the
     * rounding-up cannot wrap to a small end and leave the region unreserved
     * (which would hand firmware-owned pages out as free). */
    uint64_t start = base / PAGE_SIZE;
    uint64_t end = sat_add(sat_add(base, len), PAGE_SIZE - 1) / PAGE_SIZE;
    if (start < first_page)
        start = first_page;
    for (uint64_t idx = start; idx < end && idx < s_bitmap_pages; idx++) {
        uint8_t bit = (uint8_t)(1U << (idx % 8));
        if (!(s_bitmap[idx / 8] & bit)) {
            s_bitmap[idx / 8] |= bit;
            s_free_pages--;
        }
    }
}

void pmm_reserve_region(uint64_t base, uint64_t len)
{
    irqflags_t fl = spin_lock_irqsave(&pmm_lock);
    pmm_reserve_locked(base, len, 0);
    spin_unlock_irqrestore(&pmm_lock, fl);
}

/* --------------------------------------------------------------------------
 * Public API
 * -------------------------------------------------------------------------- */

/* pmm_region_ok — can this firmware-provided [base, base+len) be expressed at
 * all? An EMPTY region (len 0) is legitimate — unused reserved-region slots
 * look exactly like that — so the only malformed shape is one whose end
 * wraps, which page arithmetic cannot carry. A range above the tracked bitmap
 * is merely untracked, which is fine because pmm_init_late() re-frees the full
 * extent. */
static int pmm_region_ok(uint64_t base, uint64_t len)
{
    return base <= UINT64_MAX - len;
}

void pmm_init(void)
{
    lockrank_register(&pmm_lock, LOCK_RANK_PMM);   /* debug lock-order check */
    /* The dense per-frame refcount array is allocated later (pmm_init_late,
     * once KVA is up) — it is RAM-sized, not BSS. Until then s_refcount is NULL
     * and every frame reads as the implicit refcount 1; no COW/fork/memfd
     * sharing occurs before init. */

    /* Step 1: start with everything reserved (safe default) */
    __builtin_memset(s_bitmap, 0xff, s_bitmap_pages / 8);

    /* Step 2: mark usable RAM as free */
    s_managed_pages = 0;
    uint32_t                  nregions = arch_mm_region_count();
    const aegis_mem_region_t *regions  = arch_mm_get_regions();

    uint64_t total_bytes  = 0;
    uint64_t ram_max_page = 0;     /* full extent — sizes the late bitmap */
    uint32_t bad_regions  = 0;     /* malformed firmware regions, dropped */
    uint64_t bad_base = 0, bad_len = 0;
    for (uint32_t i = 0; i < nregions; i++) {
        /* The map is firmware input and is not trusted: a region that wraps is
         * dropped and counted rather than fed to page arithmetic. */
        if (!pmm_region_ok(regions[i].base, regions[i].len)) {
            if (bad_regions++ == 0) {
                bad_base = regions[i].base;
                bad_len  = regions[i].len;
            }
            continue;
        }
        /* pmm_free_region only touches pages within the current (bootstrap)
         * bitmap; the rest of RAM is freed by pmm_init_late(). */
        pmm_free_region(regions[i].base, regions[i].len);
        total_bytes += regions[i].len;

        uint64_t end_pg = (regions[i].base + regions[i].len) / PAGE_SIZE;
        if (end_pg > ram_max_page) ram_max_page = end_pg;
    }

    s_ram_max_pages      = ram_max_page;
    /* This scan bound includes physical address holes. Only pages marked
     * usable above contribute to MemTotal and sysinfo. */
    s_scan_max_pages     = (ram_max_page < s_bitmap_pages)
                           ? ram_max_page : s_bitmap_pages;
    s_alloc_hint_byte    = 0;

    s_free_pages = s_managed_pages;

    /* Step 3: re-reserve arch platform ranges (first 1MB on x86) */
    uint32_t                  nreserved = arch_mm_reserved_region_count();
    const aegis_mem_region_t *reserved  = arch_mm_get_reserved_regions();

    for (uint32_t i = 0; i < nreserved; i++) {
        if (!pmm_region_ok(reserved[i].base, reserved[i].len)) {
            if (bad_regions++ == 0) {
                bad_base = reserved[i].base;
                bad_len  = reserved[i].len;
            }
            continue;
        }
        pmm_reserve_region(reserved[i].base, reserved[i].len);
    }

    /* Step 4: reserve the kernel image + bitmap (bitmap is in .bss,
     * inside this range).  The kernel image spans from PHYS_BASE+slide to
     * PHYS_BASE+slide + kernel_size, where kernel_size = _kernel_end_VA -
     * VIRT_BASE - PHYS_BASE.  slide is 0 on the multiboot2 path; under the
     * Limine protocol the image lands wherever the bootloader put it (and
     * that range is not usable RAM there, so this reserve is belt-and-
     * braces — but reserving the UNslid range would eat foreign RAM). */
    pmm_reserve_region(ARCH_KERNEL_PHYS_BASE + arch_kern_phys_slide(),
                       (uint64_t)(uintptr_t)_kernel_end - ARCH_KERNEL_VIRT_BASE
                       - ARCH_KERNEL_PHYS_BASE);

    /* A dropped region is a map we did not fully understand — say so, with the
     * first offender, rather than continuing as if the map were clean. */
    if (bad_regions)
        printk("[PMM] WARN: dropped %lu malformed region(s), first base=0x%lx len=0x%lx\n",
               (unsigned long)bad_regions, (unsigned long)bad_base,
               (unsigned long)bad_len);

    /* Self-check: the wrapped-region guard must actually reject a wrapped
     * region, and must not reject a good one. Cheap, and it fails loudly if
     * the validation is ever refactored into uselessness. */
    if (pmm_region_ok(UINT64_MAX - 0x1000, 0x2000) ||   /* must reject a wrap */
        !pmm_region_ok(0, 0x1000) ||                     /* must accept a real one */
        !pmm_region_ok(0x1000, 0))                       /* must accept an empty one */
        printk("[PMM] FAIL: memory-region validation is broken\n");

    /* Step 5: report. Bootstrap phase — the full bitmap (and final managed
     * total) is reported by pmm_init_late(). */
    printk("[PMM] OK: %luMB usable across %u regions\n",
           (unsigned long)(total_bytes / (1024 * 1024)), nregions);
}

/* Run once after kva_init(), before enabling high-memory allocations. */
void pmm_init_late(void)
{
    /* Every machine needs refcounts before fork or shared mappings. KVA
     * uses boot pages here. If the bitmap grows, it inherits those allocations. */
    if (!s_refcount && s_ram_max_pages > 0) {
        uint64_t slots    = s_ram_max_pages;
        uint64_t rc_bytes = slots * sizeof(uint16_t);
        uint64_t rc_need  = (rc_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
        uint16_t *rc = (uint16_t *)kva_alloc_pages(rc_need);
        if (!rc)
            panic_halt("[PMM] FAIL: per-frame refcount array alloc failed");
        __builtin_memset(rc, 0, rc_need * PAGE_SIZE);

        irqflags_t fl = spin_lock_irqsave(&pmm_lock);
        s_refcount       = rc;
        s_refcount_pages = slots;
        spin_unlock_irqrestore(&pmm_lock, fl);
    }

    if (s_ram_max_pages <= s_bitmap_pages)
        return;   /* bootstrap bitmap already covers all RAM */

    uint64_t full_pages = s_ram_max_pages;
    uint64_t full_bytes = (full_pages + 7) / 8;
    uint64_t need_pages = (full_bytes + PAGE_SIZE - 1) / PAGE_SIZE;

    /* KVA-backed, higher-half: backing frames come from low RAM (high RAM is
     * not yet available), and kva_alloc_pages marks them used in the bootstrap
     * bitmap — so the memcpy below carries that "used" state into the new
     * bitmap. No 8 MB-image limit applies here. */
    uint8_t *big = (uint8_t *)kva_alloc_pages(need_pages);
    if (!big) {
        printk("[PMM] WARN: late bitmap alloc failed; staying at %luGB\n",
               (unsigned long)PMM_BOOT_GB);
        return;
    }

    uint64_t boot_pages = s_bitmap_pages;
    uint64_t boot_bytes = boot_pages / 8;

    irqflags_t fl = spin_lock_irqsave(&pmm_lock);

    /* Preserve existing allocations. Start the new range reserved. */
    __builtin_memcpy(big, s_bitmap, boot_bytes);
    __builtin_memset(big + boot_bytes, 0xff, full_bytes - boot_bytes);

    /* Free usable RAM in the high range only (never re-touch the low
     * range — it already reflects live allocations). */
    uint32_t                  nregions = arch_mm_region_count();
    const aegis_mem_region_t *regions  = arch_mm_get_regions();
    uint64_t high_free = 0;
    for (uint32_t r = 0; r < nregions; r++) {
        uint64_t start = (regions[r].base + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
        uint64_t end   = (regions[r].base + regions[r].len) & ~(PAGE_SIZE - 1);
        uint64_t spg   = start / PAGE_SIZE;
        uint64_t epg   = end   / PAGE_SIZE;
        if (spg < s_bitmap_pages) spg = s_bitmap_pages;   /* high range only */
        if (epg > full_pages)     epg = full_pages;
        for (uint64_t pg = spg; pg < epg; pg++)
            high_free += pmm_mark_usable(big, pg);
    }

    /* Switch over. From here the allocator sees all of RAM. */
    s_bitmap         = big;
    s_bitmap_pages   = full_pages;
    s_scan_max_pages = full_pages;
    s_managed_pages += high_free;
    s_free_pages    += high_free;
    s_alloc_hint_byte = 0;

    /* Boot modules are listed as usable so their pages can be reclaimed
     * after consumption. The bootstrap bitmap never saw their high pages.
     * Apply the corresponding reservations before publishing the new map. */
    uint32_t nreserved = arch_mm_reserved_region_count();
    const aegis_mem_region_t *reserved = arch_mm_get_reserved_regions();
    for (uint32_t i = 0; i < nreserved; ++i)
        if (pmm_region_ok(reserved[i].base, reserved[i].len))
            pmm_reserve_locked(reserved[i].base, reserved[i].len, boot_pages);

    spin_unlock_irqrestore(&pmm_lock, fl);

    printk("[PMM] OK: full bitmap live, %luMB managed (%luMB above %luGB)\n",
           (unsigned long)(s_managed_pages / (1024 * 1024 / PAGE_SIZE)),
           (unsigned long)(high_free / (1024 * 1024 / PAGE_SIZE)),
           (unsigned long)PMM_BOOT_GB);
}

/* Prefer high (>=4GB) RAM for general allocations once set — keeps the low
 * (<4GB) pool free for device DMA. OFF during early boot so the first page
 * tables land below 1GB (they're reached through the identity map before the
 * higher-half window allocator exists). pmm_set_alloc_high_pref(1) flips it
 * after vmm_init/kva_init. No effect on a <=4GB machine (no high zone). */
static int s_high_pref;

void pmm_set_alloc_high_pref(int on)
{
    irqflags_t fl = spin_lock_irqsave(&pmm_lock);
    s_high_pref = on ? 1 : 0;
    spin_unlock_irqrestore(&pmm_lock, fl);
}

/* Double-free sentinel gate. OFF by default → no extra serial output, so the
 * exact-match boot oracle is unaffected. Set via the `pmm_debug` cmdline token.
 * Not under pmm_lock: a plain int written once at boot, read in pmm_free_page;
 * a torn read is impossible for an aligned int and the worst case of a stale
 * read is one missed/extra diagnostic line — never a correctness issue. */
static int s_pmm_debug;

void pmm_set_debug(int on)
{
    s_pmm_debug = on ? 1 : 0;
}

/* ── PMM ref/unref accounting (improve-mm T1) ──────────────────────────────
 * Opt-in diagnostic (cmdline `pmm_acct`, OFF by default → exact-match boot
 * oracle unaffected) built for the COW-fork teardown refcount hunt (improve-mm
 * T2 / the comparison doc's "teardown refcount under-count" finding). It keeps a
 * cumulative ledger of every refcount transition and prints a scoreboard at each
 * address-space teardown (vmm_free_user_pml4).
 *
 * Headline signal: `dblfree` — a free of a managed-RAM frame whose bitmap bit is
 * ALREADY clear, i.e. a frame freed one time too many. When the COW under-count
 * bug's extra pmm_free_page lands on an already-freed frame this counter rises;
 * the eager-copy fork path leaves it at zero. A test boots `pmm_acct`, runs a
 * fork->exec->reap loop, and asserts the teardown scoreboard reports dblfree=0.
 *
 * `cons` checks `refs - unrefs == shared_extra`, a cheap internal-consistency
 * invariant on the sparse refcount table (every pmm_ref_page bumps refs and a
 * table slot; every shared-page pmm_free_page bumps unrefs and drops a slot). A
 * MISMATCH means a refcount was mutated outside the pmm_ref_page/pmm_free_page
 * API, or the accounting branches drifted.
 *
 * Honest scope (ties back to the comparison): this CANNOT catch a silent
 * premature free that lands on a still-MAPPED frame without ever hitting an
 * already-clear bit — that needs the per-frame ownership ground truth Aegis
 * lacks today (Serenity's VMObject RefPtr array; see
 * docs/comparisons/serenity/01-memory.md and improve-mm T7). It catches the
 * double-free symptom, leaks (allocs vs frees drift), and table-accounting
 * corruption. Pair with `pmm_debug` (symbolized backtrace at the offending free)
 * to pinpoint a hit.
 *
 * All counters are mutated only under pmm_lock (every call site already holds
 * it), so plain uint64_t is race-free. */
static int      s_pmm_acct;
static uint64_t s_acct_allocs;   /* single-page pmm_alloc_scan successes        */
static uint64_t s_acct_refs;     /* pmm_ref_page increments                     */
static uint64_t s_acct_unrefs;   /* pmm_free_page shared-page decrements (>=2)  */
static uint64_t s_acct_frees;    /* pmm_free_page frees-to-zero                 */
static uint64_t s_acct_dblfree;  /* pmm_free_page of an already-free RAM frame  */

void pmm_set_acct(int on)
{
    s_pmm_acct = on ? 1 : 0;
}

int pmm_acct_enabled(void)
{
    return s_pmm_acct;
}

void pmm_acct_dump(const char *tag)
{
    /* Sum (count-1) over the dense refcount array = outstanding shared refs.
     * Take pmm_lock so the walk sees a consistent snapshot. This is an opt-in
     * diagnostic (OFF by default), so the O(managed-pages) sweep is acceptable
     * here — it runs only at teardown when `pmm_acct` is set. */
    irqflags_t fl = spin_lock_irqsave(&pmm_lock);
    uint64_t shared_extra = 0;
    for (uint64_t i = 0; i < s_refcount_pages; i++) {
        uint16_t c = s_refcount[i];
        if (c >= 2)
            shared_extra += (uint64_t)c - 1u;
    }
    uint64_t allocs = s_acct_allocs, frees = s_acct_frees;
    uint64_t refs   = s_acct_refs,   unrefs = s_acct_unrefs;
    uint64_t dbl    = s_acct_dblfree;
    spin_unlock_irqrestore(&pmm_lock, fl);

    const char *cons = (refs - unrefs == shared_extra) ? "OK" : "MISMATCH";
    printk("[PMMACCT] %s allocs=%lu frees=%lu refs=%lu unrefs=%lu "
           "dblfree=%lu shared_extra=%lu cons=%s\n",
           tag ? tag : "?", allocs, frees, refs, unrefs, dbl, shared_extra, cons);
}

/* Scan the bitmap for a free page with index in [start_pg, end_pg), next-fit
 * via *hint_byte if non-NULL. Marks it allocated. Returns the physical
 * address, or 0 if none. Caller holds pmm_lock. */
static uint64_t pmm_alloc_scan(uint64_t start_pg, uint64_t end_pg,
                               uint64_t *hint_byte)
{
    if (start_pg >= end_pg)
        return 0;
    uint64_t start_byte = start_pg / 8;
    uint64_t end_byte   = (end_pg + 7) / 8;
    uint64_t first = hint_byte ? *hint_byte : start_byte;
    if (first < start_byte || first >= end_byte)
        first = start_byte;

    /* Search from the hint to the end, then wrap exactly once. Skip
     * groups of 64 occupied frames, especially on first-fit DMA scans. */
    for (int pass = 0; pass < 2; ++pass) {
        uint64_t begin = pass ? start_byte : first;
        uint64_t limit = pass ? first : end_byte;
        for (uint64_t i = begin; i < limit; ++i) {
            unsigned avail = s_bitmap[i] ^ 0xffu;
            if (!avail) {
                if (limit - i >= 8) {
                    uint64_t word;
                    __builtin_memcpy(&word, s_bitmap + i, sizeof(word));
                    if (word == UINT64_MAX) i += 7;
                }
                continue;
            }
            if (i == start_byte)
                avail &= 0xffu << (start_pg & 7);
            if (!avail) continue;
            unsigned bit = __builtin_ctz(avail);
            uint64_t pg = i * 8 + bit;
            if (pg >= end_pg) continue;
            s_bitmap[i] |= (uint8_t)(1U << bit);
            s_free_pages--;
            /* Fresh allocation: implicit refcount 1 (not stored). */
            if (s_pmm_acct) s_acct_allocs++;   /* T1 accounting (pmm_lock held) */
            if (hint_byte)
                *hint_byte = i;
            return pg * PAGE_SIZE;
        }
    }
    return 0;
}

uint64_t pmm_alloc_page(void)
{
    irqflags_t fl = spin_lock_irqsave(&pmm_lock);
    uint64_t low_end = (PMM_LOW_PAGES < s_scan_max_pages)
                       ? PMM_LOW_PAGES : s_scan_max_pages;
    uint64_t phys = 0;

    if (s_high_pref && s_scan_max_pages > PMM_LOW_PAGES) {
        /* Prefer the high zone; fall back to low only under pressure. */
        phys = pmm_alloc_scan(PMM_LOW_PAGES, s_scan_max_pages, &s_alloc_hint_byte);
        if (phys == 0)
            phys = pmm_alloc_scan(0, low_end, NULL);
    } else {
        /* Boot / <=4GB machine: low-first across the managed range. The
         * hint keeps the scan cheap once low RAM fills. */
        phys = pmm_alloc_scan(0, s_scan_max_pages, &s_alloc_hint_byte);
    }

    spin_unlock_irqrestore(&pmm_lock, fl);
    if (phys == 0)
        printk("[PMM] WARN: out of physical memory\n");
    return phys;   /* OOM → 0 (always reserved, unambiguous sentinel) */
}

/* Allocate a page guaranteed below 4 GB — for device DMA buffers (NVMe,
 * virtio) whose physical address is programmed into hardware we don't want to
 * assume is 64-bit-DMA-capable. The low pool is preserved by high-pref
 * general allocation (above), so this stays available. Returns 0 if exhausted. */
uint64_t pmm_alloc_page_low(void)
{
    uint64_t lo = (PMM_LOW_PAGES < s_scan_max_pages)
                  ? PMM_LOW_PAGES : s_scan_max_pages;
    irqflags_t fl = spin_lock_irqsave(&pmm_lock);
    uint64_t phys = pmm_alloc_scan(0, lo, NULL /* no hint: scan from 0 */);
    spin_unlock_irqrestore(&pmm_lock, fl);
    if (phys == 0)
        printk("[PMM] WARN: out of low (<4GB) DMA memory\n");
    return phys;
}

/* Allocate n physically-contiguous pages below 4 GB. First-fit linear scan of
 * the low bitmap for a run of n free pages; marks them all allocated. Returns
 * the base physical address, or 0 if no run exists. Caller-facing contract in
 * pmm.h. */
uint64_t pmm_alloc_contig_low(uint64_t n)
{
    if (n == 0)
        return 0;
    uint64_t lo = (PMM_LOW_PAGES < s_scan_max_pages)
                  ? PMM_LOW_PAGES : s_scan_max_pages;
    irqflags_t fl = spin_lock_irqsave(&pmm_lock);

    uint64_t run = 0, run_start = 0, result = 0;
    for (uint64_t pg = 0; pg < lo; pg++) {
        int used = (s_bitmap[pg / 8] >> (pg % 8)) & 1;
        if (used) {
            run = 0;
            continue;
        }
        if (run == 0)
            run_start = pg;
        if (++run == n) {
            for (uint64_t p = run_start; p < run_start + n; p++)
                s_bitmap[p / 8] |= (uint8_t)(1U << (p % 8));
            s_free_pages -= n;
            result = run_start * PAGE_SIZE;
            break;
        }
    }

    spin_unlock_irqrestore(&pmm_lock, fl);
    if (result == 0)
        printk("[PMM] WARN: no %u contiguous low pages\n", (unsigned)n);
    return result;
}

/*
 * pmm_ref_page — increment refcount of an already-allocated page.
 *
 * Used by COW fork and memfd MAP_SHARED to share a page. Panics if the page
 * is not currently allocated. The per-frame refcount is uint16_t (max 65535),
 * fed by two paths with very different bounds:
 *   - COW fork adds one ref per sharing process, so at most ~AEGIS_MAX_PROCESSES
 *     (512) sharers — far below saturation.
 *   - memfd MAP_SHARED is unbounded: vma_can_merge coalesces adjacent same-prot
 *     VMA_SHARED entries, so ONE VMA can back an unbounded number of mmaps of
 *     the same page (~65k mmaps = 256 MB of VA from any CAP_KIND_IPC holder).
 * Saturation is therefore userspace-reachable and must be handled, not fatal:
 * the guard returns -1 and every caller rolls back. (It used to panic_halt —
 * the secfix M1 CVE-class DoS: a uint8_t counter overflowed at the 255th ref of
 * a fork-without-exec bomb, and a GUI app's memfd mmaps halted the machine.)
 */
int pmm_ref_page(uint64_t addr)
{
    if (addr & (PAGE_SIZE - 1))
        panic_halt("[PMM] FAIL: pmm_ref_page called with unaligned addr");
    uint64_t idx = addr / PAGE_SIZE;
    if (idx >= s_scan_max_pages)
        return 0;  /* MMIO / outside PMM-managed RAM — refcounting N/A */

    irqflags_t fl  = spin_lock_irqsave(&pmm_lock);
    uint8_t    bit = (uint8_t)(1U << (idx % 8));
    if (!(s_bitmap[idx / 8] & bit)) {
        spin_unlock_irqrestore(&pmm_lock, fl);
        panic_halt("[PMM] FAIL: pmm_ref_page on unallocated page");
    }
    uint16_t cur = refcount_get(idx);
    if (cur == 0) cur = 1;                      /* implicit single owner */
    if (cur == 0xFFFF) {
        /* Saturated. This used to panic_halt on the reasoning that the VMA
         * count bounds the sharer count — but vma_can_merge coalesces adjacent
         * same-prot VMA_SHARED entries, so ONE VMA can back an unbounded number
         * of mmaps of the same memfd page. ~65k mmap calls (256 MB of VA) from
         * any CAP_KIND_IPC holder — i.e. every GUI app — halted the machine.
         * Fail the caller instead; every caller has a rollback path. */
        spin_unlock_irqrestore(&pmm_lock, fl);
        return -1;
    }
    refcount_set(idx, (uint16_t)(cur + 1));     /* now >= 2 → stored */
    if (s_pmm_acct) s_acct_refs++;              /* T1 accounting (pmm_lock held) */
    spin_unlock_irqrestore(&pmm_lock, fl);
    return 0;
}

/*
 * pmm_page_refcount — read the current refcount of an allocated page.
 *
 * Returns the page's reference count: 1 for a normally-allocated page absent
 * from the sparse table (implicit single owner), or the stored count (>= 2)
 * for a shared page. Returns 0 for an address outside PMM-managed RAM (MMIO).
 *
 * Used by the COW write-fault handler to take a reuse-in-place fast path: a
 * COW page whose frame is already singly-owned (the other sharer execve'd or
 * exited, dropping its ref) needs no copy — just clear COW and set writable.
 */
uint16_t pmm_page_refcount(uint64_t addr)
{
    uint64_t idx = addr / PAGE_SIZE;
    if (idx >= s_scan_max_pages)
        return 0;                       /* MMIO / outside managed RAM */
    irqflags_t fl  = spin_lock_irqsave(&pmm_lock);
    uint16_t   cur = refcount_get(idx);
    spin_unlock_irqrestore(&pmm_lock, fl);
    return cur == 0 ? 1 : cur;          /* 0 slot → implicit single owner */
}

/* Drop exactly one reference to a managed frame under pmm_lock.
 * A clear bitmap bit is diagnostic only. Never print while locked. */
static int
release_frame_locked(uint64_t idx)
{
    uint8_t bit = (uint8_t)(1U << (idx % 8));
    if (!(s_bitmap[idx / 8] & bit)) {
        /* Not allocated — MMIO mapped into user space, or a double-free.
         * Silently skip (MMIO pages are legitimately freed at process exit).
         * MMIO physical addresses are already filtered out above (idx >=
         * s_scan_max_pages), so a managed-RAM page that is bitmap-clear here is
         * almost certainly a genuine double-free (or a free of a never-allocated
         * page) — a wrong-physical-frame producer once the frame is recycled. */
        if (s_pmm_acct) s_acct_dblfree++;      /* T1 accounting (pmm_lock held) */
        return -1;
    }
    /* Refcount: only the last owner actually frees the page. An allocated page
     * absent from the table has the implicit refcount 1, so this is the common
     * 1→free path; shared pages (count >= 2) just decrement, and drop out of
     * the table when they return to a single owner. */
    uint16_t cur = refcount_get(idx);
    if (cur <= 1) {
        /* Single (or implicit single) owner → free the page. */
        if (cur == 1)
            refcount_set(idx, 0);              /* shouldn't be stored, defensive */
        s_bitmap[idx / 8] &= (uint8_t)~bit;
        s_free_pages++;
        /* Only a final release creates a hole below the allocation hint.
         * Decrementing a shared reference leaves the page occupied. */
        if (idx / 8 < s_alloc_hint_byte)
            s_alloc_hint_byte = idx / 8;
        if (s_pmm_acct) s_acct_frees++;        /* T1 accounting (pmm_lock held) */
    } else {
        uint16_t nv = (uint16_t)(cur - 1);
        if (nv == 1)
            refcount_set(idx, 0);              /* back to implicit single owner */
        else
            refcount_set(idx, nv);
        if (s_pmm_acct) s_acct_unrefs++;       /* T1 accounting (pmm_lock held) */
    }
    return 0;
}

void pmm_free_page(uint64_t addr)
{
    if (addr & (PAGE_SIZE - 1)) {
        printk("[PMM] FAIL: pmm_free_page called with unaligned addr %lu\n",
               (unsigned long)addr);
        panic_halt("[PMM] FAIL: pmm_free_page called with unaligned addr");
    }
    uint64_t idx = addr / PAGE_SIZE;
    if (idx >= s_scan_max_pages) {
        /* Outside PMM-managed RAM (e.g. MMIO framebuffer physical addresses
         * mapped into user space by sys_fb_map). Never allocated by PMM. */
        return;
    }
    irqflags_t fl  = spin_lock_irqsave(&pmm_lock);
    int rc = release_frame_locked(idx);
    spin_unlock_irqrestore(&pmm_lock, fl);
    if (rc == 0) return;
    if (s_pmm_debug) {
        /* Diagnostic only (gated OFF by default → oracle-safe). Emit AFTER
         * releasing pmm_lock: printk + the frame-pointer walk must not run
         * under the leaf lock. __builtin_frame_address(0) gives this frame's
         * rbp; print_backtrace_from symbolizes the chain to the caller. */
        printk("[PMM] WARN: double-free / free of unallocated page phys=0x%lx\n",
               addr);
        print_backtrace_from((uint64_t)(uintptr_t)__builtin_frame_address(0), 12);
    }
}

/* Expected input is an array of aligned, detached frames. Repeated
 * addresses are separate references. Bound the time in this leaf lock,
 * and use the single-page diagnostic path when tracing is enabled. */
void
pmm_free_batch(const uint64_t frames[], unsigned count)
{
    unsigned i = 0;
    while (i < count) {
        if (count - i == 1 || s_pmm_debug) {
            pmm_free_page(frames[i++]);
            continue;
        }
        unsigned n = count - i > 64 ? 64 : count - i;
        irqflags_t fl = spin_lock_irqsave(&pmm_lock);
        for (unsigned j = 0; j < n; ++j) {
            uint64_t addr = frames[i++];
            if (addr & (PAGE_SIZE - 1)) {
                spin_unlock_irqrestore(&pmm_lock, fl);
                panic_halt("[PMM] FAIL: pmm_free_batch called with unaligned addr");
            }
            uint64_t idx = addr / PAGE_SIZE;
            if (idx < s_scan_max_pages)
                release_frame_locked(idx);
        }
        spin_unlock_irqrestore(&pmm_lock, fl);
    }
}

/*
 * pmm_unreserve_region — release a boot-time reserved physical range back
 * to the allocator (used after the multiboot2 module ramdisk copies).
 *
 * Only pages FULLY contained in [base, base+len) and within usable RAM are
 * freed. Reserved pages are bitmap-set but were never handed out by
 * pmm_alloc, so they are never in the refcount table and are never the target
 * of a live allocation — pmm_alloc only ever returns bitmap-CLEAR pages, so no
 * page inside a still-reserved range can be a live allocation. We therefore
 * clear the bitmap directly; the per-page refcount check the old byte-array
 * version did is redundant under that invariant (and a sparse table can't
 * distinguish a reserved page from an implicit-refcount-1 allocation anyway,
 * but the structural guarantee makes that distinction unnecessary here).
 *
 * Returns the number of pages released.
 */
uint64_t pmm_unreserve_region(uint64_t base, uint64_t len)
{
    if (len == 0 || base + len < base)   /* empty or wrapping range */
        return 0;

    uint64_t start = (base + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
    uint64_t end   = (base + len) & ~(PAGE_SIZE - 1);
    if (start >= end)
        return 0;

    uint64_t   freed = 0;
    irqflags_t fl    = spin_lock_irqsave(&pmm_lock);
    for (uint64_t addr = start; addr < end; addr += PAGE_SIZE) {
        uint64_t idx = addr / PAGE_SIZE;
        if (idx >= s_bitmap_pages)
            break;      /* beyond bitmap coverage — stop */
        if (!pmm_page_in_usable_ram(addr))
            continue;   /* hole/MMIO — PMM never accounted this as RAM */
        uint8_t bit = (uint8_t)(1U << (idx % 8));
        if (!(s_bitmap[idx / 8] & bit))
            continue;   /* already free — never double-free */
        if (refcount_get(idx) != 0)
            continue;   /* defensively skip anything that is COW/memfd shared */
        s_bitmap[idx / 8] &= (uint8_t)~bit;
        if (idx / 8 < s_alloc_hint_byte)
            s_alloc_hint_byte = idx / 8;
        freed++;
    }
    s_free_pages += freed;
    spin_unlock_irqrestore(&pmm_lock, fl);
    return freed;
}

uint64_t
pmm_total_pages(void)
{
    /* Pages the PMM manages (bitmap-tracked). NOT the raw physical total. */
    return s_managed_pages;
}

uint64_t
pmm_ram_max_page(void)
{
    /* Highest usable-RAM page + 1 (full physical extent, incl. >4GB), set at
     * pmm_init from the memmap. Sizes the physmap direct map in vmm_init. */
    return s_ram_max_pages;
}

uint64_t
pmm_free_pages(void)
{
    irqflags_t fl = spin_lock_irqsave(&pmm_lock);
    uint64_t free_count = s_free_pages;
    spin_unlock_irqrestore(&pmm_lock, fl);
    return free_count;
}
