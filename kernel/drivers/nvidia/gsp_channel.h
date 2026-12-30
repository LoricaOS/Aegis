#ifndef AEGIS_NV_GSP_CHANNEL_H
#define AEGIS_NV_GSP_CHANNEL_H

#include <stdint.h>

struct nv_gsp_boot;

/* One kernel-owned channel. The ring has 512 GPU-visible entries.
 * instance_pa and userd_pa are independent VRAM page offsets. methods_pa
 * is the guest physical address of the coherent fault-method buffer. */
struct nv_gsp_channel {
    uint64_t gpfifo_va, instance_pa, userd_pa, methods_pa;
    uint32_t client, device, vaspace;
    uint32_t engine, runlist, method_bytes;
    uint32_t token;
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
    /* Only GR needs extra space for golden setup. Reserve four adjacent
     * VRAM pages at instance_pa and two coherent method buffers. */
    const struct nv_gsp_gr *gr;
#endif
};

/* Initialize token to zero. Only a successful open publishes a token.
 * Keep all pages and mappings until channel teardown is confirmed, or
 * until the assigned device is reset if teardown fails. */
int nv_gsp_channel_open(struct nv_gsp_boot *b, volatile uint32_t *regs,
                        struct nv_gsp_channel *c);
int nv_gsp_channel_close(struct nv_gsp_boot *b, volatile uint32_t *regs,
                         struct nv_gsp_channel *c);

#endif
