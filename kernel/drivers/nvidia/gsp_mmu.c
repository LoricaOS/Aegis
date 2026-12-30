/* The GB205 boot probe uses GH100 MMU v3 translation and the R570
 * device controls used by Nouveau's r535_mmu_vaspace_new/del. */
#include "gsp_mmu.h"
#include "gsp.h"
#include "arch.h"
#include "printk.h"
#include <stddef.h>

#define PT_ENTRIES 512u
#define WINDOW_PAGES (NV_GSP_MMU_WINDOW_BYTES / NV_GSP_PAGE)
#define LEAF_TABLES (WINDOW_PAGES / PT_ENTRIES)
#define LEAF_START (4u + NV_GSP_MMU_PD0_PAGES)
#define FIRST_PD1 ((NV_GSP_MMU_VA >> 29) & 511u)
#define PA_MAX (1ULL << 40)
_Static_assert((NV_GSP_MMU_VA & ((1u << 29) - 1)) == 0, "window starts at PD0 slot 0");
_Static_assert(FIRST_PD1 + NV_GSP_MMU_PD0_PAGES <= PT_ENTRIES, "window must fit one PD1");
_Static_assert(LEAF_TABLES <= 256 * NV_GSP_MMU_PD0_PAGES && WINDOW_PAGES % PT_ENTRIES == 0,
               "each PD0 has 256 dual entries");
_Static_assert(NV_GSP_MMU_BYTES == (LEAF_START + LEAF_TABLES) * NV_GSP_PAGE, "directory size");

/* GH100 dev_mmu.h. PCF 2 selects cached video-memory page tables without
 * ATS. The small-page PDE occupies the upper half of the dual PDE. */
#define PDE_VRAM       ((1u << 1) | (2u << 3))
#define PTE_GENERIC    (1u | (6u << 8))
#define PTE_VRAM       (PTE_GENERIC | (0x10u << 3))
#define PTE_COHERENT   (PTE_GENERIC | (2u << 1) | (0x11u << 3))

static int valid_directory(uint64_t pa)
{
    return pa && !(pa & (NV_GSP_PAGE - 1)) && pa <= PA_MAX - NV_GSP_MMU_BYTES;
}

int nv_gsp_mmu_build(volatile uint64_t *vram, uint64_t pt_pa,
                     const struct nv_gsp_map *maps, uint32_t count)
{
    if (!vram || ((uintptr_t)vram & 7) || !valid_directory(pt_pa) ||
        !maps || !count || count > WINDOW_PAGES)
        return 0;

    /* Check the entire plan before changing the BAR1 view. Neither the
     * directory nor an adjacent allocation should appear in this space. */
    for (uint32_t i = 0; i < count; i++) {
        const struct nv_gsp_map *m = &maps[i];
        if (!m->bytes || m->bytes > NV_GSP_MMU_WINDOW_BYTES || !m->pa || m->sysmem > 1 ||
            ((m->pa | m->va | m->bytes) & (NV_GSP_PAGE - 1)) ||
            m->pa > PA_MAX - m->bytes || m->va < NV_GSP_MMU_VA ||
            m->va > NV_GSP_MMU_VA + NV_GSP_MMU_WINDOW_BYTES - m->bytes ||
            (!m->sysmem && m->pa < pt_pa + NV_GSP_MMU_BYTES &&
             pt_pa < m->pa + m->bytes))
            return 0;
        for (uint32_t j = 0; j < i; j++) {
            const struct nv_gsp_map *n = &maps[j];
            if ((m->va < n->va + n->bytes && n->va < m->va + m->bytes) ||
                (m->sysmem == n->sysmem && m->pa < n->pa + n->bytes &&
                 n->pa < m->pa + m->bytes))
                return 0;
        }
    }

    for (unsigned i = 0; i < NV_GSP_MMU_BYTES / 8; i++)
        vram[i] = 0;
    /* Both the PD0 pages and the small-page tables are contiguous arrays.
     * A single mapping may span multiple 2 MiB leaves and 512 MiB roots. */
    volatile uint64_t *pd1 = vram + 3 * PT_ENTRIES;
    volatile uint64_t *pd0 = vram + 4 * PT_ENTRIES;
    volatile uint64_t *leaf = vram + LEAF_START * PT_ENTRIES;
    for (uint32_t i = 0; i < count; i++) {
        const struct nv_gsp_map *m = &maps[i];
        uint32_t index = (m->va - NV_GSP_MMU_VA) / NV_GSP_PAGE;
        uint32_t pages = m->bytes / NV_GSP_PAGE;
        uint64_t pte = m->pa | (m->sysmem ? PTE_COHERENT : PTE_VRAM);
        for (uint32_t j = 0; j < pages; j++)
            leaf[index + j] = pte + (uint64_t)j * NV_GSP_PAGE;
        uint32_t last = (index + pages - 1) / PT_ENTRIES;
        for (uint32_t j = index / PT_ENTRIES; j <= last; j++)
            pd0[2 * j + 1] = (pt_pa + (LEAF_START + j) * NV_GSP_PAGE) | PDE_VRAM;
        for (uint32_t j = index / PT_ENTRIES / 256; j <= last / 256; j++)
            pd1[FIRST_PD1 + j] = (pt_pa + (4 + j) * NV_GSP_PAGE) | PDE_VRAM;
    }

    /* PD4 through PD2 lead to a single PD1. Publish the root last. */
    static const uint8_t shifts[] = {56, 47, 38};
    for (int level = 2; level >= 0; level--) {
        uint32_t index = (NV_GSP_MMU_VA >> shifts[level]) & 511;
        vram[level * PT_ENTRIES + index] =
            (pt_pa + (level + 1) * NV_GSP_PAGE) | PDE_VRAM;
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    /* Drain posted PCI writes before the first GSP control. */
    return vram[0] == ((pt_pa + NV_GSP_PAGE) | PDE_VRAM);
}

/* R570 rpc_gsp_rm_control_v03_00 + ctrl0080dma.h. All fields not set
 * below are zero, including flags (VIDMEM), subdevice and PASID. */
#define GSP_RM_CONTROL 0x4cu
#define SET_DIRECTORY 0x00801813u
#define UNSET_DIRECTORY 0x00801814u
struct directory {
    uint32_t client, device, command, status, size, flags;
    union {
        struct {
            uint64_t address;
            uint32_t entries, flags, space, channel, subdevice, pasid;
        } set;
        struct { uint32_t space, subdevice; } unset;
    };
};
_Static_assert(offsetof(struct directory, set) == 24, "GSP RM control header");
_Static_assert(sizeof(struct directory) == 56, "R570 SET_PAGE_DIRECTORY");

static int directory_control(struct nv_gsp_boot *b, volatile uint32_t *regs,
                             uint32_t client, uint32_t device, uint32_t space,
                             uint64_t pt_pa)
{
    if (!b || !regs || !client || !device || !space || client == UINT32_MAX ||
        device == UINT32_MAX || space == UINT32_MAX || client == device ||
        client == space || device == space)
        return 0;
    struct directory c = {
        .client = client, .device = device,
        .command = pt_pa ? SET_DIRECTORY : UNSET_DIRECTORY,
        .size = pt_pa ? sizeof(c.set) : sizeof(c.unset),
    };
    if (pt_pa) {
        if (pt_pa + NV_GSP_MMU_BYTES > ((uint64_t)b->vram_mib << 20))
            return 0;
        c.set.address = pt_pa;
        c.set.entries = 2;
        c.set.space = space;
    } else {
        c.unset.space = space;
    }
    const uint32_t header = offsetof(struct directory, set);
    const uint32_t request = header + c.size, command = c.command;
    uint32_t bytes = 0;
    int ack = nv_gsp_call(b, regs, GSP_RM_CONTROL, &c, request, &bytes);
    int ok = ack && bytes == request && c.client == client && c.device == device &&
             c.command == command && c.size == request - header && !c.status && !c.flags &&
             (pt_pa ? c.set.space == space && c.set.address == pt_pa && c.set.entries == 2 :
                      c.unset.space == space);
    printk("[NV-GSP] MMU %s directory bytes=%u status=%08x %s\n",
           pt_pa ? "set" : "unset", bytes, ack && bytes >= header ? c.status : UINT32_MAX,
           ok ? "ok" : "failed");
    return ok;
}

int nv_gsp_mmu_set(struct nv_gsp_boot *b, volatile uint32_t *regs,
                   uint32_t client, uint32_t device, uint32_t space, uint64_t pt_pa)
{
    return valid_directory(pt_pa) && directory_control(b, regs, client, device, space, pt_pa);
}

int nv_gsp_mmu_unset(struct nv_gsp_boot *b, volatile uint32_t *regs,
                     uint32_t client, uint32_t device, uint32_t space)
{
    return directory_control(b, regs, client, device, space, 0);
}

/* NV_VIRTUAL_FUNCTION_PRIV_MMU_INVALIDATE, as in tu102_vmm_flush.
 * Target this VRAM root only. Exclusive access on the boot CPU. */
int nv_gsp_mmu_flush(volatile uint32_t *vm_page, uint64_t pt_pa)
{
    const uint32_t trigger = 1u << 31;
    if (!vm_page || !valid_directory(pt_pa) || (vm_page[0xb0 / 4] & trigger))
        return 0;
    vm_page[0xa0 / 4] = (uint32_t)(pt_pa >> 8);
    vm_page[0xa4 / 4] = 0;
    vm_page[0xb0 / 4] = trigger | 1u; /* all virtual addresses */
    uint64_t start = arch_clock_mono_ns();
    for (unsigned i = 0; i < 2000000; i++) {
        uint32_t status = vm_page[0xb0 / 4];
        if (!(status & trigger))
            return 1;
        if (status == UINT32_MAX || (status >> 16) == 0xbadf ||
            arch_clock_mono_ns() - start >= 2000000000ULL)
            break;
        arch_pause();
    }
    return 0;
}
