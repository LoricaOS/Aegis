#ifndef AEGIS_NVIDIA_FSP_BOOT_H
#define AEGIS_NVIDIA_FSP_BOOT_H

#include <stdint.h>

/* Single cold-boot COT v2 request on an exclusively owned GB205. The caller
 * must retain all DMA mappings even on timeout. A successful reply confirms
 * the FSP command only. The GSP startup event is a separate check. */
int gb205_fsp_start(uint64_t bar0, const uint32_t *request, uint32_t words);

#endif
