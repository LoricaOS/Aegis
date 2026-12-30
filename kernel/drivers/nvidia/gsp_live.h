#ifndef AEGIS_NV_GSP_LIVE_H
#define AEGIS_NV_GSP_LIVE_H

#include <stdint.h>

/* One verified burst of independent jobs. Bytes count VRAM-to-VRAM data. */
#define NV_GSP_LIVE_BATCHES 8u
#define NV_GSP_LIVE_FENCES  (NV_GSP_LIVE_BATCHES * 5u)
#define NV_GSP_LIVE_BYTES   (NV_GSP_LIVE_BATCHES * 160u * 7u)

/* One externally serialized channel. The owner retains all physical
 * mappings through channel teardown, including after a failed drain. */
int nv_gsp_live_open(uint64_t bar0, volatile uint32_t *userd, uint32_t token,
                     uint8_t *host, uint64_t host_va, uint64_t vram_va);
/* One nonblocking advance. 0 pending, 1 burst verified, -1 terminal error. */
int nv_gsp_live_step(void);
#ifdef CONFIG_NVIDIA_TENSOR_TEST
/* Borrow the copy stage only between fully retired copy and FP32 batches. */
int nv_gsp_live_tensor_step(void);
uint64_t nv_gsp_tensor_rounds(void);
#endif
int nv_gsp_live_close(void);
void nv_gsp_live_counts(uint64_t *issued, uint64_t *retired, uint64_t *fences,
                       uint64_t *verified_bursts);

#endif
