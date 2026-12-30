#ifndef AEGIS_NV_GSP_MMU_H
#define AEGIS_NV_GSP_MMU_H

#include <stdint.h>

struct nv_gsp_boot;

#define NV_GSP_MMU_VA           0x1000000000ULL
#ifdef CONFIG_NVIDIA_INFERENCE
#define NV_GSP_MMU_WINDOW_BYTES (6992ull << 20) /* decoder, packed and FP16 weights, compute and GR */
#elif defined(CONFIG_NVIDIA_COMPUTE_TEST)
#define NV_GSP_MMU_WINDOW_BYTES (512u << 20) /* include GR context buffers */
#else
#define NV_GSP_MMU_WINDOW_BYTES (32u << 20)
#endif
/* Four upper directory pages, one dual-entry PD0 per 512 MiB and a
 * 4 KiB small-page table per 2 MiB of the VA window. */
#define NV_GSP_MMU_PD0_PAGES    (1u + ((NV_GSP_MMU_WINDOW_BYTES - 1) >> 29))
#define NV_GSP_MMU_BYTES        ((4u + NV_GSP_MMU_PD0_PAGES + (NV_GSP_MMU_WINDOW_BYTES >> 21)) * 4096u)

struct nv_gsp_map {
    uint64_t va, pa, bytes;
    uint32_t sysmem; /* 1 for coherent guest RAM, 0 for a VRAM offset */
};

/* A fresh contiguous NV_GSP_MMU_BYTES BAR1 view at pt_pa and exclusively
 * reserved backing ranges. Maps may cross any leaf in the private window
 * at NV_GSP_MMU_VA. Unmapped pages are left invalid. */
int nv_gsp_mmu_build(volatile uint64_t *vram, uint64_t pt_pa,
                     const struct nv_gsp_map *maps, uint32_t count);

/* External FERMI_VASPACE_A only. Bind before creating a channel. Keep
 * directory pages pinned until all channels and the space are gone. */
int nv_gsp_mmu_set(struct nv_gsp_boot *b, volatile uint32_t *regs,
                   uint32_t client, uint32_t device, uint32_t space, uint64_t pt_pa);
/* vm_page maps one BAR0 page starting at 0xb83000. */
int nv_gsp_mmu_flush(volatile uint32_t *vm_page, uint64_t pt_pa);
int nv_gsp_mmu_unset(struct nv_gsp_boot *b, volatile uint32_t *regs,
                     uint32_t client, uint32_t device, uint32_t space);

#endif
