#ifndef AEGIS_NV_GSP_NATIVE_H
#define AEGIS_NV_GSP_NATIVE_H

#include "gsp.h"

/* Secondary adapter only, before starting the firmware or publishing DMA. */
int nv_gsp_native_probe(struct nv_gsp_boot *b, const pcie_device_t *gpu, uint16_t command);
int nv_gsp_native_copy(struct nv_gsp_boot *b, volatile uint32_t *regs,
                       uint32_t client, uint32_t device, uint32_t space);
#ifdef CONFIG_NVIDIA_PERSISTENT
int nv_gsp_native_active(void);
int nv_gsp_native_close(struct nv_gsp_boot *b, volatile uint32_t *regs);
void nv_gsp_unmap_module(void);
#endif

#endif
