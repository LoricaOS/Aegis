#ifndef AEGIS_NV_GSP_BUFFER_H
#define AEGIS_NV_GSP_BUFFER_H

#include <stdint.h>

struct nv_gsp_boot;

/* Register and release the boot workspace's last page on the private device. */
int nv_gsp_buffer_test(struct nv_gsp_boot *b, volatile uint32_t *regs,
                       uint32_t client, uint32_t device);

/* The caller holds a 64 KiB allocation in a usable firmware FB region. */
int nv_gsp_vram_test(struct nv_gsp_boot *b, volatile uint32_t *regs,
                     uint32_t client, uint32_t device, uint64_t physical);

#endif
