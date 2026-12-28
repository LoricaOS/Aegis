#ifndef AEGIS_NV_GSP_SUBMIT_H
#define AEGIS_NV_GSP_SUBMIT_H

#include "copy.h"

#define NV_CE_RING_BYTES 0x3000u /* GPFIFO, pushbuffers, coherent completion words */
#define NV_CE_ENTRIES    512u
#define NV_CE_SLOTS      8u
/* The decoder uses the two spans after video for compact and FP16
 * panels. Hybrid inference instead partitions them into two copy-engine
 * heaps, each individually addressable with 32-bit offsets. */
#ifdef CONFIG_NVIDIA_INFERENCE
/* The original CE ring and diagnostic buffers occupy one 64 KiB
 * extent. Nine additional coherent extents fit the largest resident
 * expert result, keeping a single fence for a full verification. */
#define NV_CE_BULK_BYTES      (9u * 65536u)
#define NV_GSP_VIDEO_BYTES    (2080u << 20)
#define NV_GSP_PACKED_BYTES   (1024ull << 20)
#define NV_GSP_EXPANDED_BYTES (3648ull << 20)
#else
#define NV_CE_BULK_BYTES 0u
#define NV_GSP_VIDEO_BYTES (30u << 20)
#define NV_GSP_PACKED_BYTES 0ull
#define NV_GSP_EXPANDED_BYTES 0ull
#endif
#define NV_CE_HOST_BYTES (65536u + NV_CE_BULK_BYTES)
#define NV_GSP_VRAM_BYTES (NV_GSP_VIDEO_BYTES + NV_GSP_PACKED_BYTES + NV_GSP_EXPANDED_BYTES)

struct nv_ce_queue {
    struct nv_region ring;
    const struct nv_heap *video;
#ifdef CONFIG_NVIDIA_INFERENCE
    struct nv_heap experts[2];
    struct nv_buffer expert_buffers[2];
#endif
    uint8_t *cpu;
    volatile uint32_t *put, *mmio;
    uint32_t token;
    uint64_t issued;
    uint64_t submissions, fences; /* retired batches and verified completion words */
    uint64_t started[NV_CE_SLOTS];
    uint8_t count[NV_CE_SLOTS];
};

struct nv_ce_blit {
    struct nv_region src, dst;
    uint32_t width, lines, src_pitch, dst_pitch;
};

/* A fresh scheduled CA6F channel with a CAB5 object. cpu aliases the
 * coherent ring allocation whose GPU address was supplied to CA6F.
 * The caller owns both mapped heaps and serializes the entire queue.
 * Wait for each batch before reusing any of its storage. On failure
 * retire the channel with its mappings intact, including after timeout. */
int nv_ce_open(struct nv_ce_queue *q, uint64_t bar0, volatile uint32_t *userd,
               uint32_t token, uint8_t *cpu, struct nv_region ring, const struct nv_heap *video);
/* Enqueue never waits for the GPU. Returns 1 with a queue-local ticket,
 * 0 when full (poll to reclaim slots), or -1 on invalid input or failure.
 * A ticket starts at 1 and belongs only to this opening of the channel.
 * The caller retains the buffers until the ticket completes. */
int nv_ce_enqueue(struct nv_ce_queue *q, const struct nv_ce_blit *blits, unsigned count,
                  uint64_t *ticket);
/* Retire in order through ticket. Returns 1 if complete, 0 while pending,
 * or -1 on invalid ticket or failure. Hardware failures clear q->token. */
int nv_ce_poll(struct nv_ce_queue *q, uint64_t ticket);
/* Synchronous convenience for the boot diagnostic. */
int nv_ce_submit(struct nv_ce_queue *q, const struct nv_ce_blit *blits, unsigned count);
void nv_ce_close(struct nv_ce_queue *q);

/* Boot diagnostic on a 64 KiB coherent mapping and 30 MiB VRAM. */
int nv_gsp_submit_test(uint64_t bar0, volatile uint32_t *userd, uint32_t token,
                       uint8_t *host, uint64_t host_va, uint64_t vram_va);

#endif
