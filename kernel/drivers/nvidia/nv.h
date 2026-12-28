#ifndef AEGIS_NV_H
#define AEGIS_NV_H

#include "nvidia.h"

struct nv_device {
    struct nvidia_info info;
    uint64_t bar0;
    volatile uint32_t *timer, *armed, *raster;
};

#ifndef nv_rd
static inline uint32_t nv_rd(volatile uint32_t *base, uint32_t byteoff)
{
    return base[byteoff / sizeof(uint32_t)];
}
#endif

void gb205_display_init(struct nv_device *d, uint32_t width, uint32_t height);
int gb205_sample(struct nv_device *d, struct nvidia_info *out);
#endif
