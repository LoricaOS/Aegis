/* NVIDIA open-gpu-doc/classes/dma-copy/clcab5.h. These are byte offsets
 * in the copy engine method table. Only the submitting channel sees them. */
#include "copy.h"

#define SET_SEMAPHORE_A     0x240u
#define LAUNCH_DMA          0x300u
#define OFFSET_IN_UPPER     0x400u

#define NON_PIPELINED       2u
#define FLUSH_SYSTEM        (1u << 2)
#define RELEASE_ONE_WORD    (1u << 3)
#define SRC_PITCH           (1u << 7)
#define DST_PITCH           (1u << 8)
#define MULTI_LINE          (1u << 9)

static uint32_t method(uint32_t offset, uint32_t count)
{
    /* Incrementing packet, subchannel 4, method index in dwords. */
    return (2u << 28) | (count << 16) | (4u << 13) | (offset >> 2);
}

static int overlaps(uint64_t a, uint64_t len_a, uint64_t b, uint64_t len_b)
{
    return a <= b ? b - a < len_a : a - b < len_b;
}

int nv_copy_encode(struct nv_copy *out, struct nv_region dst, struct nv_region src,
                   uint32_t bytes, struct nv_region fence, uint32_t token)
{
    return nv_copy_2d_encode(out, dst, bytes, src, bytes, bytes, 1, fence, token);
}

int nv_copy_2d_encode(struct nv_copy *out, struct nv_region dst, uint32_t dst_pitch,
                      struct nv_region src, uint32_t src_pitch,
                      uint32_t width_bytes, uint32_t lines,
                      struct nv_region fence, uint32_t token)
{
    if (!out || !token || !width_bytes || !lines ||
        src_pitch < width_bytes || dst_pitch < width_bytes)
        return 0;

    /* Include every gap between rows, ending at the last byte copied.
     * Widen before multiplying and check before narrowing to heap offsets. */
    uint64_t src_span = (uint64_t)src_pitch * (lines - 1) + width_bytes;
    uint64_t dst_span = (uint64_t)dst_pitch * (lines - 1) + width_bytes;
    uint64_t from, to, signal;
    if (src_span > UINT32_MAX || dst_span > UINT32_MAX ||
        !nv_range(src.heap, src.buffer, src.offset, (uint32_t)src_span, &from) ||
        !nv_range(dst.heap, dst.buffer, dst.offset, (uint32_t)dst_span, &to) ||
        !nv_range(fence.heap, fence.buffer, fence.offset, sizeof(token), &signal) ||
        signal >= (1ull << 40) || (signal & 3u) ||
        overlaps(from, src_span, to, dst_span) ||
        overlaps(from, src_span, signal, sizeof(token)) ||
        overlaps(to, dst_span, signal, sizeof(token)))
        return 0;

    *out = (struct nv_copy){ .words = {
        method(OFFSET_IN_UPPER, 8),
        (uint32_t)(from >> 32), (uint32_t)from,
        (uint32_t)(to >> 32), (uint32_t)to,
        src_pitch, dst_pitch, width_bytes, lines,
        method(LAUNCH_DMA, 1),
        NON_PIPELINED | SRC_PITCH | DST_PITCH | (lines > 1 ? MULTI_LINE : 0),
        method(SET_SEMAPHORE_A, 3),
        (uint32_t)(signal >> 32), (uint32_t)signal, token,
        method(LAUNCH_DMA, 1), FLUSH_SYSTEM | RELEASE_ONE_WORD,
    }};
    return 1;
}
