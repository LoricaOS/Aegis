#ifndef AEGIS_NV_GSP_FIFO_H
#define AEGIS_NV_GSP_FIFO_H

#include <stdint.h>

struct nv_gsp_boot;

/* Single-threaded boot diagnostic. Success requires a complete table,
 * a fault-method buffer size and an asynchronous system-memory CE. */
int nv_gsp_fifo_test(struct nv_gsp_boot *b, volatile uint32_t *regs,
                     uint32_t client, uint32_t subdevice);

#endif
