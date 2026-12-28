#ifndef AEGIS_NV_GSP_RM_H
#define AEGIS_NV_GSP_RM_H

#include <stdint.h>

struct nv_gsp_boot;

/* The caller checks this private client against the firmware's internal handles. */
#define NV_GSP_TEST_CLIENT 0xc1e00004u
#define NV_GSP_TEST_SUBDEVICE 0xcf000002u

int nv_gsp_rm_test(struct nv_gsp_boot *b, volatile uint32_t *regs);
#ifdef CONFIG_NVIDIA_PERSISTENT
int nv_gsp_rm_close(struct nv_gsp_boot *b, volatile uint32_t *regs);
#endif

#endif
