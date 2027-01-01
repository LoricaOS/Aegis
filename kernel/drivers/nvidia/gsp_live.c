/* Exercise a resident CAB5 channel. Keep one independent set of buffers
 * per outstanding batch, then check all readbacks before reusing any. */
#include "gsp_live.h"
#include "gsp_submit.h"
#ifdef CONFIG_NVIDIA_INFERENCE
#include "gsp_projection.h"
#endif
#ifdef CONFIG_NVIDIA_TENSOR_TEST
#include "gsp_tensor.h"
#endif
#include "arch.h"
#include "printk.h"

#define BLOCK      2048u
#define STAGING    (3 * BLOCK)
#define SRC_GUARD  64u
#define DST_GUARD  128u
#define WIDTH      160u
#define ROWS       7u
#define PITCH      256u

_Static_assert(NV_CE_SLOTS == NV_GSP_LIVE_BATCHES, "fill every queue slot");
_Static_assert(NV_CE_RING_BYTES + NV_CE_SLOTS * STAGING + NV_CE_BULK_BYTES <= NV_CE_HOST_BYTES,
               "ring and disjoint stages fit in coherent mapping");
_Static_assert(SRC_GUARD + WIDTH * ROWS < BLOCK && DST_GUARD + PITCH * ROWS < BLOCK,
               "guard both ends of each surface");
_Static_assert(NV_CE_SLOTS * WIDTH * ROWS == NV_GSP_LIVE_BYTES, "payload count");

static struct {
    struct nv_ce_queue queue;
    struct nv_heap ram, video;
    struct nv_region ring, stage, src, dst;
#ifdef CONFIG_NVIDIA_INFERENCE
    struct nv_region bulk;
#endif
    struct nv_ce_blit jobs[5];
    uint8_t *data;
    uint64_t tail, verified;
    uint64_t issued, retired, fences; /* final snapshot after queue release */
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    uint64_t tensor_issued, tensor_retired, tensor_fences;
    int lending;
#endif
    int active, failed;
} live;

int nv_gsp_live_open(uint64_t bar0, volatile uint32_t *userd, uint32_t token,
                     uint8_t *host, uint64_t host_va, uint64_t vram_va)
{
    /* Compute can address expanded weights beyond the copy heap. Validate
     * the entire mapping here, before exposing either queue to callers. */
    if (live.active || live.failed || host_va > (1ull << 40) - NV_CE_HOST_BYTES ||
        vram_va > (1ull << 40) - NV_GSP_VRAM_BYTES ||
        (host_va < vram_va + NV_GSP_VRAM_BYTES && vram_va < host_va + NV_CE_HOST_BYTES))
        return 0;
    live.ring.heap = live.stage.heap = &live.ram;
    live.src.heap = live.dst.heap = &live.video;
#ifdef CONFIG_NVIDIA_INFERENCE
    live.bulk.heap = &live.ram;
#endif
    if (!nv_heap_init(&live.ram, host_va, NV_CE_HOST_BYTES) ||
        !nv_heap_init(&live.video, vram_va, NV_GSP_VIDEO_BYTES) ||
        !nv_alloc(&live.ram, NV_CE_RING_BYTES, 4096, &live.ring.buffer) ||
        !nv_alloc(&live.ram, NV_CE_SLOTS * STAGING, 4096, &live.stage.buffer) ||
#ifdef CONFIG_NVIDIA_INFERENCE
        !nv_alloc(&live.ram, NV_CE_BULK_BYTES, 4096, &live.bulk.buffer) ||
#endif
        !nv_alloc(&live.video, NV_CE_SLOTS * BLOCK, 4096, &live.src.buffer) ||
        !nv_alloc(&live.video, NV_CE_SLOTS * BLOCK, 4096, &live.dst.buffer) ||
        !nv_ce_open(&live.queue, bar0, userd, token, host, live.ring, &live.video))
        return 0;
    live.data = host + (live.stage.buffer.va - host_va);
    live.tail = live.verified = 0;
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    live.tensor_issued = live.tensor_retired = live.tensor_fences = 0;
    live.lending = 0;
#endif
    live.active = 1;
    return 1;
}

static uint8_t pattern(uint64_t seed, uint32_t i)
{
    /* Mix all four bytes of the upper ticket word into every pixel, so
     * repeating the low 32 bits never reproduces the previous image. */
    uint32_t high = (uint32_t)(seed >> 32);
    uint32_t x = (uint32_t)seed * 0x85ebca6bu + i * 0x9e3779b9u;
    return (uint8_t)(x ^ (x >> 11) ^ (x >> 24) ^ (high >> ((i & 3) * 8)));
}

static int enqueue(unsigned slot, uint64_t seed)
{
    struct nv_region in = live.stage, src = live.src, dst = live.dst;
    in.offset = slot * STAGING;
    src.offset = dst.offset = slot * BLOCK;
    struct nv_region back = in, result = in;
    back.offset += BLOCK;
    result.offset += 2 * BLOCK;
    uint8_t *data = live.data + in.offset;
    for (unsigned j = 0; j < BLOCK; j++)
        data[j] = pattern(seed, j);
    /* Change the guard on every use, so a missing destination upload
     * cannot pass using padding left over from a previous burst. */
    __builtin_memset(data + BLOCK, (uint8_t)(0xa5 ^ seed), BLOCK);
    __builtin_memset(data + 2 * BLOCK, 0xc3, BLOCK);

    /* Upload both surfaces before reusing the guard staging block for
     * source readback. These five operations are ordered within CAB5. */
    live.jobs[0] = (struct nv_ce_blit){ in, src, BLOCK, 1, BLOCK, BLOCK };
    live.jobs[1] = (struct nv_ce_blit){ back, dst, BLOCK, 1, BLOCK, BLOCK };
    live.jobs[3] = (struct nv_ce_blit){ dst, result, BLOCK, 1, BLOCK, BLOCK };
    live.jobs[4] = (struct nv_ce_blit){ src, back, BLOCK, 1, BLOCK, BLOCK };
    src.offset += SRC_GUARD;
    dst.offset += DST_GUARD;
    live.jobs[2] = (struct nv_ce_blit){ src, dst, WIDTH, ROWS, WIDTH, PITCH };
    return nv_ce_enqueue(&live.queue, live.jobs, 5, &live.tail) == 1;
}

static int verify(unsigned slot, uint64_t seed)
{
    const uint8_t *data = live.data + slot * STAGING;
    for (unsigned j = 0; j < BLOCK; j++) {
        uint8_t expected = (uint8_t)(0xa5 ^ seed);
        if (j >= DST_GUARD) {
            unsigned row = (j - DST_GUARD) / PITCH, x = (j - DST_GUARD) % PITCH;
            if (row < ROWS && x < WIDTH)
                expected = pattern(seed, SRC_GUARD + row * WIDTH + x);
        }
        uint8_t original = pattern(seed, j);
        if (data[j] != original || data[BLOCK + j] != original ||
            data[2 * BLOCK + j] != expected) {
            printk("[NV-GSP] live mismatch burst=%lu slot=%u byte=%u\n",
                   (unsigned long)live.verified, slot, j);
            return 0;
        }
    }
    return 1;
}

int nv_gsp_live_step(void)
{
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    if (live.lending)
        return -1;
#endif
    if (!live.active || live.failed)
        return -1;
    uint64_t seed = live.verified * NV_CE_SLOTS;
    if (!live.tail) {
        for (unsigned i = 0; i < NV_CE_SLOTS; i++) {
            if (!enqueue(i, seed + i)) {
                printk("[NV-GSP] live enqueue failed burst=%lu slot=%u\n",
                       (unsigned long)live.verified, i);
                live.failed = 1;
                return -1;
            }
        }
        return 0;
    }

    /* Poll the last ticket only. Its retirement verifies all prior fences. */
    int done = nv_ce_poll(&live.queue, live.tail);
    if (done <= 0) {
        if (done < 0)
            live.failed = 1;
        return done;
    }
    for (unsigned i = 0; i < NV_CE_SLOTS; i++) {
        if (!verify(i, seed + i)) {
            live.failed = 1;
            return -1;
        }
    }
    live.verified++;
    live.tail = 0;
    return 1;
}

#ifdef CONFIG_NVIDIA_TENSOR_TEST
int nv_gsp_live_tensor_step(void)
{
    if (!live.active || live.failed || live.tail)
        return -1;
    /* The idle CE's ring and stage are exclusively lent to the tensor
     * test. Keep those transfers out of the copy diagnostic counters. */
    uint64_t sent = live.queue.issued, done = live.queue.submissions, fences = live.queue.fences;
    int rc = nv_gsp_tensor_step(&live.queue, &live.video, live.stage, live.data);
    live.tensor_issued += live.queue.issued - sent;
    live.tensor_retired += live.queue.submissions - done;
    live.tensor_fences += live.queue.fences - fences;
    live.lending = rc > 0;
    if (rc < 0)
        live.failed = 1;
    return rc;
}
#endif

#ifdef CONFIG_NVIDIA_INFERENCE
int nv_gsp_live_project(struct nv_projection *job)
{
    if (!live.active || live.failed || live.lending || live.tail)
        return 0;
    /* Keep the diagnostic and full decoder transfer layouts stable.
     * Hybrid operands use the adjacent, independently bounded allocation. */
    const int hybrid = job->op == NV_DOT_GROUP || job->op == NV_EXPERT_CHAIN ||
                       job->op == NV_Q4_ATTENTION || job->op == NV_GDN_SEED ||
                       job->op == NV_GDN_ADVANCE || job->op == NV_GDN_DOWNLOAD ||
                       (job->op == NV_STORE && (job->expert_slot || job->format == NV_PROJECTION_BF16)) ||
                       ((job->op == NV_STORE || (job->op == NV_UPLOAD && job->packed_input)) &&
                        job->format == NV_PROJECTION_Q8 && job->n == nv_q8dot_rows(job->k));
    struct nv_region stage = hybrid ? live.bulk : live.stage;
    uint8_t *data = live.data + (stage.buffer.va - live.stage.buffer.va);
    if (!nv_gsp_project(&live.queue, &live.video, stage, data, job))
        live.failed = 1;
    return !live.failed;
}
#endif

int nv_gsp_live_close(void)
{
    if (!live.active)
        return 0;
    /* Shutdown alone may wait. Bound the drain even on a stopped clock.
     * Never start a new burst or recycle storage after an uncertain result. */
    for (unsigned i = 0; live.tail && !live.failed; i++) {
        if (nv_gsp_live_step())
            break;
        if (i == 999999) {
            printk("[NV-GSP] live drain timed out\n");
            live.failed = 1;
            break;
        }
        arch_pause();
    }
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    if (!nv_gsp_tensor_close())
        live.failed = 1;
#endif
#ifdef CONFIG_NVIDIA_INFERENCE
    if (!nv_gsp_project_close(&live.video, live.failed))
        live.failed = 1;
#endif
    live.issued = live.queue.issued;
    live.retired = live.queue.submissions;
    live.fences = live.queue.fences;
    nv_ce_close(&live.queue);
    live.active = 0;
    if (!live.failed && (!nv_free(&live.video, live.dst.buffer) ||
                         !nv_free(&live.video, live.src.buffer) ||
#ifdef CONFIG_NVIDIA_INFERENCE
                         !nv_free(&live.ram, live.bulk.buffer) ||
#endif
                         !nv_free(&live.ram, live.stage.buffer) ||
                         !nv_free(&live.ram, live.ring.buffer)))
        live.failed = 1;
    return !live.failed;
}

void nv_gsp_live_counts(uint64_t *issued, uint64_t *retired, uint64_t *fences,
                       uint64_t *verified_bursts)
{
    *issued = live.active ? live.queue.issued : live.issued;
    *retired = live.active ? live.queue.submissions : live.retired;
    *fences = live.active ? live.queue.fences : live.fences;
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    *issued -= live.tensor_issued;
    *retired -= live.tensor_retired;
    *fences -= live.tensor_fences;
#endif
    *verified_bursts = live.verified;
}
