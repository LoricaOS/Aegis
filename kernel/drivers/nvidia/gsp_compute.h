#ifndef AEGIS_NV_GSP_COMPUTE_H
#define AEGIS_NV_GSP_COMPUTE_H

#include "gsp_channel.h"
#include "gsp_compute_rm.h"
#include "gsp_mmu.h"

/* Retain through channel teardown, including the GR pointer in channel. */
struct nv_gsp_compute {
    struct nv_gsp_gr gr;
    struct nv_gsp_channel channel;
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    volatile uint32_t *control, *mmio;
#endif
};

#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
#define NV_GSP_COMPUTE_MAPS (2 + NV_GSP_GR_MAPS)
int nv_gsp_compute_close(struct nv_gsp_boot *b, volatile uint32_t *regs,
                         struct nv_gsp_compute *test);
#else
#define NV_GSP_COMPUTE_MAPS (1 + NV_GSP_GR_MAPS)
#endif

/* Append the compute host window and GR mappings before publishing the root. */
int nv_gsp_compute_prepare(struct nv_gsp_boot *b, volatile uint32_t *regs,
                           struct nv_gsp_compute *test, const struct nv_gsp_channel *copy,
                           struct nv_gsp_map *maps);
int nv_gsp_compute_test(struct nv_gsp_boot *b, volatile uint32_t *regs,
                        struct nv_gsp_compute *test);

#endif
