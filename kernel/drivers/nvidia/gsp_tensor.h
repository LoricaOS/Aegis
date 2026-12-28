#ifndef AEGIS_NV_GSP_TENSOR_H
#define AEGIS_NV_GSP_TENSOR_H

#include "gsp_submit.h"

/* One exclusive pass using the resident copy and compute channels. The
 * caller lends the 48 KiB coherent stage and polls until verified (0)
 * or failed (-1). A positive result leaves a DMA or grid in flight. */
int nv_gsp_tensor_step(struct nv_ce_queue *ce, struct nv_heap *video,
                       struct nv_region stage, uint8_t *data);
uint64_t nv_gsp_tensor_rounds(void);
int nv_gsp_tensor_close(void);

#endif
