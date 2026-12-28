#ifndef AEGIS_NV_GSP_INFO_H
#define AEGIS_NV_GSP_INFO_H

#include <stdint.h>

#define NV_GSP_INFO_BYTES 1656u
#define NV_GSP_MAX_REGIONS 16u

struct nv_gsp_info {
    uint32_t client, device, subdevice;
    uint32_t count;
    struct {
        uint64_t base, size;
    } regions[NV_GSP_MAX_REGIONS];
};

/* R570.144 GET_GSP_STATIC_INFO payload, excluding both queue headers.
 * Returned ranges describe candidate physical FB memory. The caller still
 * needs to establish allocation ownership and GPU mappings before use.
 * Return 1 on success. A rejected response leaves out untouched. */
int nv_gsp_info(const uint8_t *payload, uint32_t bytes, uint32_t capacity_mib,
                struct nv_gsp_info *out);

/* Take the highest aligned contiguous span from one boot region. The size
 * must be a whole number of 64 KiB pages. Reservations remain live until
 * the private device goes away. Zero means failure and leaves the pool intact. */
uint64_t nv_gsp_reserve(struct nv_gsp_info *info, uint64_t bytes);
uint64_t nv_gsp_reserve_64k(struct nv_gsp_info *info);

#endif
