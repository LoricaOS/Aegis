/* Offscreen GB205 diagnostics. No CPU mapping of either VRAM buffer.
 * Generate an independent reference for each byte of both DMA readbacks. */
#include "gsp_submit.h"
#include "arch.h"
#include "printk.h"

#define HOST_BYTES  65536u
#define BLOCK       16384u
#define GUARD       64u
#define CHUNK       (3 * BLOCK)
#define ROW         (2560u * 4)
#define PITCH       16384u
#define HEIGHT      1080u

_Static_assert(NV_CE_RING_BYTES + CHUNK <= HOST_BYTES, "staging extent");
_Static_assert((ROW + PITCH) * HEIGHT <= NV_GSP_VIDEO_BYTES, "frame allocations");
_Static_assert((ROW * HEIGHT) % CHUNK == 0 && (PITCH * HEIGHT) % CHUNK == 0,
               "both surfaces are whole staging chunks");

static uint8_t pattern(uint32_t seed, uint32_t i)
{
    uint32_t x = seed + 0x9e3779b9u * i;
    return (uint8_t)(x ^ (x >> 16) ^ (x >> 24));
}

static struct nv_ce_blit linear(struct nv_region src, struct nv_region dst, uint32_t bytes)
{
    return (struct nv_ce_blit){ src, dst, bytes, 1, bytes, bytes };
}

static int small_batch(struct nv_ce_queue *q, unsigned i, uint8_t *data,
                       struct nv_region stage, struct nv_region src, struct nv_region dst)
{
    static const uint32_t width[] = {4096, 8195, 320};
    uint32_t lines = i == 2 ? 31 : 1, pitch = i == 2 ? 512 : width[i];
    uint32_t seed = (uint32_t)arch_clock_mono_ns() ^ (0xce040000u + i * 16);
    uint8_t guard = (uint8_t)(0xa5 ^ i);
    /* The middle block first seeds the VRAM destination with guards.
     * It then receives the untouched VRAM source for verification. */
    for (uint32_t j = 0; j < BLOCK; j++)
        data[j] = pattern(seed, j);
    __builtin_memset(data + BLOCK, guard, BLOCK);
    __builtin_memset(data + 2 * BLOCK, 0xc3, BLOCK);
    struct nv_region back = stage, result = stage;
    back.offset = BLOCK;
    result.offset = 2 * BLOCK;
    /* Single-threaded boot test. Keep the five descriptors off the stack. */
    static struct nv_ce_blit batch[5];
    batch[0] = linear(stage, src, BLOCK);
    batch[1] = linear(back, dst, BLOCK);
    batch[3] = linear(dst, result, BLOCK);
    batch[4] = linear(src, back, BLOCK);
    src.offset = dst.offset = GUARD;
    batch[2] = (struct nv_ce_blit){ src, dst, width[i], lines, width[i], pitch };
    if (!nv_ce_submit(q, batch, 5))
        return 0;

    for (uint32_t j = 0; j < BLOCK; j++) {
        uint8_t original = pattern(seed, j), expect = guard;
        if (j >= GUARD) {
            uint32_t x = (j - GUARD) % pitch, y = (j - GUARD) / pitch;
            if (y < lines && x < width[i])
                expect = pattern(seed, GUARD + y * width[i] + x);
        }
        if (data[j] != original || data[BLOCK + j] != original || data[2 * BLOCK + j] != expect) {
            printk("[NV-GSP] native copy mismatch byte=%u input=%x source=%x dest=%x expected=%x/%x\n",
                   j, data[j], data[BLOCK + j], data[2 * BLOCK + j], original, expect);
            return 0;
        }
    }
    printk("[NV-GSP] native copy batch=%u bytes=%u fences=5 source=ok guards=ok\n",
           i + 1, width[i] * lines);
    return 1;
}

/* Match the observed Fishbowl desktop stride without touching scanout.
 * Stream the initial and final surfaces through 48 KiB of coherent RAM.
 * The copy between those surfaces is one pitched command entirely in VRAM. */
static int frame(struct nv_ce_queue *q, uint8_t *data, struct nv_region stage,
                 struct nv_region src, struct nv_region dst)
{
    uint32_t seed = (uint32_t)arch_clock_mono_ns() ^ 0x51deab15u;
    for (unsigned surface = 0; surface < 2; surface++) {
        struct nv_region r = surface ? dst : src;
        for (r.offset = 0; r.offset < r.buffer.size; r.offset += CHUNK) {
            if (surface)
                __builtin_memset(data, 0xa5, CHUNK);
            else
                for (uint32_t j = 0; j < CHUNK; j++)
                    data[j] = pattern(seed, r.offset + j);
            struct nv_ce_blit b = linear(stage, r, CHUNK);
            if (!nv_ce_submit(q, &b, 1))
                return 0;
        }
    }
    struct nv_ce_blit full = { src, dst, ROW, HEIGHT, ROW, PITCH };
    if (!nv_ce_submit(q, &full, 1))
        return 0;

    for (unsigned surface = 0; surface < 2; surface++) {
        struct nv_region r = surface ? dst : src;
        for (r.offset = 0; r.offset < r.buffer.size; r.offset += CHUNK) {
            __builtin_memset(data, 0xc3, CHUNK);
            struct nv_ce_blit b = linear(r, stage, CHUNK);
            if (!nv_ce_submit(q, &b, 1))
                return 0;
            for (uint32_t j = 0; j < CHUNK; j++) {
                uint32_t at = r.offset + j;
                uint8_t expected = pattern(seed, at);
                if (surface)
                    expected = at % PITCH < ROW ?
                        pattern(seed, (at / PITCH) * ROW + at % PITCH) : 0xa5;
                if (data[j] != expected) {
                    printk("[NV-GSP] native frame mismatch surface=%u byte=%u got=%x expected=%x\n",
                           surface, at, data[j], expected);
                    return 0;
                }
            }
        }
    }
    printk("[NV-GSP] native frame %ux%u pitch=%u bytes=%u source=ok padding=ok\n",
           ROW / 4, HEIGHT, PITCH, ROW * HEIGHT);
    return 1;
}

int nv_gsp_submit_test(uint64_t bar0, volatile uint32_t *userd, uint32_t token,
                       uint8_t *host, uint64_t host_va, uint64_t vram_va)
{
    static struct nv_heap system, video;
    struct nv_region ring = { .heap = &system }, stage = { .heap = &system };
    struct nv_region src = { .heap = &video }, dst = { .heap = &video };
    struct nv_ce_queue q = {0};
    if (host_va > (1ull << 40) - HOST_BYTES ||
        !nv_heap_init(&system, host_va, HOST_BYTES) ||
        !nv_heap_init(&video, vram_va, NV_GSP_VIDEO_BYTES) ||
        !nv_alloc(&system, NV_CE_RING_BYTES, 4096, &ring.buffer) ||
        !nv_alloc(&system, CHUNK, 4096, &stage.buffer) ||
        !nv_alloc(&video, ROW * HEIGHT, 4096, &src.buffer) ||
        !nv_alloc(&video, PITCH * HEIGHT, 4096, &dst.buffer) ||
        !nv_ce_open(&q, bar0, userd, token, host, ring, &video))
        return 0;
    uint8_t *data = host + (stage.buffer.va - host_va);
    int ok = 1;
    for (unsigned i = 0; ok && i < 3; i++)
        ok = small_batch(&q, i, data, stage, src, dst);
    if (ok)
        ok = frame(&q, data, stage, src, dst);
    unsigned long submitted = q.submissions, fences = q.fences;
    nv_ce_close(&q);
    if (!ok) {
        printk("[NV-GSP] native copy failed after %lu submissions\n", submitted);
        return 0;
    }
    if (!nv_free(&system, stage.buffer) || !nv_free(&system, ring.buffer) ||
        !nv_free(&video, dst.buffer) || !nv_free(&video, src.buffer))
        return 0;
    printk("[NV-GSP] native CAB5 PASS submissions=%lu fences=%lu wraps=%lu\n",
           submitted, fences, submitted / NV_CE_ENTRIES);
    return 1;
}
