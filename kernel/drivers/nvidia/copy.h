#ifndef AEGIS_NVIDIA_COPY_H
#define AEGIS_NVIDIA_COPY_H

#include "memory.h"

/* Pushbuffer for a channel with BLACKWELL_DMA_COPY_B bound on subchannel 4.
 * Keep all three allocations mapped until the fence has completed. */
struct nv_copy {
    uint32_t words[17];
};

/* Heaps can back pinned host memory or device-local VRAM. All must belong
 * to the submitting channel's GPU address space. Offsets are bytes. */
struct nv_region {
    const struct nv_heap *heap;
    struct nv_buffer buffer;
    uint32_t offset;
};

/* Encode a linear byte copy followed by a system flush and a nonzero token
 * at an aligned 40-bit fence address. Failure leaves out unchanged. */
int nv_copy_encode(struct nv_copy *out, struct nv_region dst, struct nv_region src,
                   uint32_t bytes, struct nv_region fence, uint32_t token);

/* Pitches are row strides in bytes. The source, destination and fence must
 * be disjoint, including padding between consecutive rows. */
int nv_copy_2d_encode(struct nv_copy *out, struct nv_region dst, uint32_t dst_pitch,
                      struct nv_region src, uint32_t src_pitch,
                      uint32_t width_bytes, uint32_t lines,
                      struct nv_region fence, uint32_t token);

#endif
