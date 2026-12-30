#ifndef AEGIS_NVIDIA_FSP_H
#define AEGIS_NVIDIA_FSP_H

#include <stdint.h>

struct nv_preflight {
    uint32_t vram_mib, fsp_version, fsp_status;
    uint32_t cmd_head, cmd_tail, msg_head, msg_tail;
};

/* Boot-time snapshot on the RTX 5070. Success means FSP reported boot
 * complete and RM channel zero was idle. GSP-RM may still be offline. */
int gb205_preflight(uint64_t bar0, struct nv_preflight *out);

#endif
