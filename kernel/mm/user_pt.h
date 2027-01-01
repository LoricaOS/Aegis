#ifndef AEGIS_USER_PT_H
#define AEGIS_USER_PT_H

/* Private to the two VMM implementations. Both use 4 KiB pages, 512
 * entries per leaf table, and a permanent direct map. walk_to_pte() is
 * valid only under the architecture's page-table lock. finish_user_pt()
 * releases that lock and synchronously invalidates [low, high), if any,
 * in the order required by the architecture. */

/* Sparse mappings often leave whole cache lines of a page table empty.
 * Check the raw entries, never PRESENT alone (PROT_NONE owns a frame). */
static inline unsigned
next_leaf(const uint64_t *pt, unsigned i, unsigned count)
{
    while (i < count && !pt[i]) {
        if (i + 8 <= count && !(pt[i+1] | pt[i+2] | pt[i+3] | pt[i+4] |
                               pt[i+5] | pt[i+6] | pt[i+7]))
            i += 8;
        else
            ++i;
    }
    return i;
}

static inline uint64_t
user_pt_conflict(spinlock_t *lock, uint64_t root, uint64_t start, uint64_t end)
{
    while (start < end) {
        /* Bound lock hold time to one leaf table. Skip an absent table
         * as a unit even when reserving a multi-GiB sparse mapping. */
        uint64_t next = (start | 0x1fffffUL) + 1;
        if (next > end) next = end;
        irqflags_t fl = spin_lock_irqsave(lock);
        uint64_t *pte = walk_to_pte(root, start);
        if (pte) {
            for (uint64_t va = start; va < next; va += 4096UL) {
                if (*pte++) {
                    spin_unlock_irqrestore(lock, fl);
                    return va + 4096UL;
                }
            }
        }
        spin_unlock_irqrestore(lock, fl);
        start = next;
    }
    return 0;
}

static inline unsigned
user_pt_unmap(spinlock_t *lock, uint64_t root, uint64_t first,
              unsigned count, uint64_t frames[])
{
    uint64_t low = 0, high = 0;
    unsigned owned = 0;
    irqflags_t fl = spin_lock_irqsave(lock);
    while (count) {
        unsigned n = 512 - ((first >> 12) & 511);
        if (n > count) n = count;
        uint64_t *pte = walk_to_pte(root, first);
        if (pte) {
            for (unsigned i = next_leaf(pte, 0, n); i < n; i = next_leaf(pte, i + 1, n)) {
                uint64_t old = pte[i];
                pte[i] = 0;
                uint64_t va = first + i * 4096UL;
                if (!high) low = va;
                high = va + 4096UL;
                if (ARCH_PTE_ADDR(old) && !(arch_pte_to_flags(old) & VMM_FLAG_SHARED))
                    frames[owned++] = ARCH_PTE_ADDR(old);
            }
        }
        count -= n;
        first += n * 4096UL;
    }
    finish_user_pt(root, low, high, fl);
    return owned;
}

static inline int
user_pt_protect(spinlock_t *lock, uint64_t root, uint64_t start, uint64_t end,
                uint64_t flags)
{
    int mapped = 0;
    while (start < end) {
        uint64_t next = (start | 0x1fffffUL) + 1;
        if (next > end) next = end;
        irqflags_t fl = spin_lock_irqsave(lock);
        uint64_t *pte = walk_to_pte(root, start);
        if (!pte) {
            spin_unlock_irqrestore(lock, fl);
            start = next;
            continue;
        }
        /* Bound lock hold time and shootdown latency on populated ranges.
         * Preserve single-page synchronization for executable transitions. */
        if (next - start > 64 * 4096UL) next = start + 64 * 4096UL;
        uint64_t low = 0, high = 0;
        for (; start < next; start += 4096UL, ++pte) {
            uint64_t phys = ARCH_PTE_ADDR(*pte);
            if (!phys) {
                if (!flags) mapped = 1; /* existing PROT_NONE no-op */
                continue;
            }
            uint64_t old = arch_pte_to_flags(*pte);
            int exec = ((old & VMM_FLAG_PRESENT) && !(old & VMM_FLAG_NX)) ||
                       ((flags & VMM_FLAG_PRESENT) && !(flags & VMM_FLAG_NX));
            if (exec && high) break;
            uint64_t shared = old & (VMM_FLAG_SHARED | VMM_FLAG_SHARED_OWNED);
            uint64_t prot = (flags & ~VMM_FLAG_COW) | shared;
            /* COW grants write permission on fault. Revoke it with WRITE,
             * and derive it afresh for private frames on a write upgrade,
             * including read-only fork mappings and saved PROT_NONE PTEs. */
            if ((flags & VMM_FLAG_WRITABLE) && !shared &&
                pmm_page_refcount(phys) > 1)
                prot = (prot & ~VMM_FLAG_WRITABLE) | VMM_FLAG_COW;
            *pte = phys | arch_pte_from_flags(prot);
            mapped = 1;
            if (!high) low = start;
            high = start + 4096UL;
            if (exec) next = high;
        }
        finish_user_pt(root, low, high, fl);
    }
    return mapped ? 0 : -1;
}

#endif /* AEGIS_USER_PT_H */
