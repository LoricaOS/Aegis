#ifndef AEGIS_NV_GSP_COMPUTE_RM_H
#define AEGIS_NV_GSP_COMPUTE_RM_H

#include <stdint.h>

struct nv_gsp_boot;
struct nv_gsp_channel;

/* The first channel creates RM's golden image. The work channel gets
 * private MAIN and PATCH buffers and reuses the global GR buffers. */
#define NV_GSP_GR_MAPS 11u
struct nv_gsp_gr_buffer {
    uint64_t pa, va;
    uint32_t size;
};
struct nv_gsp_gr {
    struct nv_gsp_gr_buffer golden[9], work[2];
    uint32_t subdevice;
};

/* Before building the directory, reserve zeroed, physically contiguous
 * VRAM and aligned GPU VA for each buffer. Keep all backing (including
 * after a partial failure) until the private client is torn down. */
int nv_gsp_gr_prepare(struct nv_gsp_boot *b, volatile uint32_t *regs,
                      uint32_t client, uint32_t subdevice, struct nv_gsp_gr *gr,
                      int (*alloc)(void *ctx, uint32_t bytes, uint32_t align,
                                   uint64_t *pa, uint64_t *va), void *ctx);

/* Called by channel setup after the table is live, before class allocation. */
int nv_gsp_gr_promote(struct nv_gsp_boot *b, volatile uint32_t *regs,
                      const struct nv_gsp_channel *c, uint32_t handle, int golden);

#endif
