/* NVIDIA 570.144 gsp_static_config.h (GspStaticConfigInfo) and
 * ctrl2080fb.h (NV2080_CTRL_CMD_FB_GET_FB_REGION_INFO_PARAMS).
 * The x86 guest and GSP use little-endian fields. */
#include "gsp_info.h"
#include <stddef.h>

enum { FB_TABLE = 344, INTERNAL_HANDLES = 1600 };

struct fb_region {
    uint64_t base, limit, reserved;
    uint32_t performance;
    uint8_t compressed, iso, protected, deprecated[17];
};

struct fb_table {
    uint32_t count, pad;
    struct fb_region entry[NV_GSP_MAX_REGIONS];
};

_Static_assert(sizeof(struct fb_region) == 48, "R570 FB region stride");
_Static_assert(offsetof(struct fb_table, entry) == 8, "R570 FB region alignment");
_Static_assert(sizeof(struct fb_table) == 776, "R570 FB table size");

int nv_gsp_info(const uint8_t *payload, uint32_t bytes, uint32_t capacity_mib,
                struct nv_gsp_info *out)
{
    if (!payload || !out || bytes != NV_GSP_INFO_BYTES || !capacity_mib)
        return 0;
    uint32_t handles[3];
    __builtin_memcpy(handles, payload + INTERNAL_HANDLES, sizeof(handles));
    for (unsigned i = 0; i < 3; ++i)
        if (!handles[i] || handles[i] == UINT32_MAX)
            return 0;

    struct fb_table table;
    __builtin_memcpy(&table, payload + FB_TABLE, sizeof(table));
    if (!table.count || table.count > NV_GSP_MAX_REGIONS)
        return 0;
    const uint64_t capacity = (uint64_t)capacity_mib << 20;
    struct nv_gsp_info info = {
        .client = handles[0], .device = handles[1], .subdevice = handles[2],
    };
    for (unsigned i = 0; i < table.count; ++i) {
        const struct fb_region *r = &table.entry[i];
        /* The last address is inclusive. Validate every reported range,
         * including exclusions, before trusting a candidate in the table. */
        if (r->base > r->limit || r->limit >= capacity ||
            r->compressed > 1 || r->iso > 1 || r->protected > 1)
            return 0;
        for (unsigned j = 0; j < i; ++j) {
            const struct fb_region *prev = &table.entry[j];
            if (r->base <= prev->limit && prev->base <= r->limit)
                return 0;
        }
        /* Follow Nouveau's r535_gsp_get_static_info_fb, also used by R570.
         * A nonzero reservation has no specified position in the region. */
        if (r->reserved || r->protected || !r->compressed || !r->iso)
            continue;
        info.regions[info.count].base = r->base;
        info.regions[info.count].size = r->limit - r->base + 1;
        info.count++;
    }
    if (!info.count)
        return 0;
    *out = info;
    return 1;
}

uint64_t nv_gsp_reserve(struct nv_gsp_info *info, uint64_t bytes)
{
    const uint64_t page = 65536;
    if (!info || info->count > NV_GSP_MAX_REGIONS || !bytes || (bytes & (page - 1)))
        return 0;
    /* Start at the high end of the firmware-reported pool. Reserve the
     * trailing partial page too, without crossing a region boundary. */
    uint64_t best = 0;
    unsigned index = 0;
    for (unsigned i = 0; i < info->count; i++) {
        uint64_t base = info->regions[i].base, size = info->regions[i].size;
        if (size < bytes || base > UINT64_MAX - size)
            continue;
        uint64_t addr = (base + size - bytes) & ~(page - 1);
        if (addr >= base && addr > best) {
            best = addr;
            index = i;
        }
    }
    if (best)
        info->regions[index].size = best - info->regions[index].base;
    return best;
}

uint64_t nv_gsp_reserve_64k(struct nv_gsp_info *info)
{
    return nv_gsp_reserve(info, 65536);
}
