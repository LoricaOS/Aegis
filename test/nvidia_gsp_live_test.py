#!/usr/bin/env python3
"""Run the persistent CAB5 workload against a delayed, byte-exact copy engine."""
from c_source import ROOT, run_host_c

HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#define ARCH_H
void arch_wmb(void);
uint64_t arch_clock_mono_ns(void);
void arch_pause(void);
#include "nvidia/gsp_submit.c"
#include "nvidia/gsp_live.c"

#ifdef CONFIG_NVIDIA_INFERENCE
#define CE_BYTES (640u << 10)
#else
#define CE_BYTES 65536u
#endif
static const uint64_t bar = 0x80000000, sys = 0x1000000000ull, dev = 0x1000000000ull + CE_BYTES;
static const uint32_t token = 0x400d0031;
static _Alignas(4096) uint8_t host[CE_BYTES], vram[32768];
static uint32_t userd[1024], mmio[1024];
static uint64_t now, posts, done, barriers;
static unsigned mapped, spins, drop, bad_put, tensor_posts;
static enum { NEVER, DRAIN, STUCK, EXPIRE } mode;

void printk(const char *fmt, ...) { (void)fmt; }

#ifdef CONFIG_NVIDIA_INFERENCE
int nv_gsp_project(struct nv_ce_queue *q, struct nv_heap *video, struct nv_region stage,
                   uint8_t *data, struct nv_projection *job)
{
    assert(q == &live.queue && video == &live.video && stage.heap == q->ring.heap);
    int small = job->op == NV_TOKEN || (job->op == NV_STORE &&
                !job->expert_slot && job->format == NV_PROJECTION_Q4);
    unsigned bytes = small ? 49152 : 576*1024;
    assert(stage.buffer.size == bytes && !stage.offset);
    uint64_t address;
    assert(nv_range(stage.heap, stage.buffer, 0, bytes, &address));
    assert(address >= sys + 0x3000 && address + bytes <= dev);
    assert(data == host + (address - sys));
    memset(data, 0x55, bytes);
    return 1;
}
int nv_gsp_project_close(struct nv_heap *video, int failed)
{
    assert(video == &live.video && failed == live.failed);
    assert(video->base == dev && video->end == dev + (3104ull << 20));
    return 1;
}
#endif

void *kva_map_mmio(uint64_t pa, uint32_t pages)
{
    assert(pa == bar + 0xbb0000 && pages == 1 && !mapped);
    mapped = 1;
    return mmio;
}

void kva_unmap_keep_frames(void *ptr, uint64_t n)
{
    assert(mapped && ptr == mmio && n == 1);
    mapped = 0;
}

uint64_t arch_clock_mono_ns(void) { return now; }

void arch_wmb(void)
{
    assert(mapped && userd[0x8c / 4] == (posts + barriers % 2) % 512);
    if (++barriers % 2 == 0) {
        assert(posts - done < 8);
        if (++posts == bad_put)
            userd[0x8c/4]--;
    }
}

static void counts(uint64_t issued, uint64_t retired, uint64_t verified)
{
    uint64_t a, b, c, d;
    nv_gsp_live_counts(&a, &b, &c, &d);
    assert(a == issued && b == retired && c == retired * 5 && d == verified);
}

static uint8_t *at(uint64_t va, uint32_t length)
{
    uint64_t base = va < dev ? sys : dev;
    size_t size = va < dev ? sizeof(host) : sizeof(vram);
    assert(va >= base && length <= size && va - base <= size - length);
    return (va < dev ? host : vram) + (va - base);
}

/* Consume only after all eight submissions return, using the ring and
 * pushbuffer in coherent memory, without consulting the driver's jobs.
 * A dropped operation still signals its fence. */
static void execute(unsigned n)
{
    assert(mapped && !((posts - tensor_posts) % 8) && posts >= done + n && mmio[0x90/4] == token);
    for (; n; n--, done++) {
        unsigned slot = done % 8;
        uint64_t entry;
        memcpy(&entry, host + (done % 512) * 8, 8);
        assert((entry >> 40) == ((done ? 85u : 87u) << 2 | 2u));
        uint64_t pb = entry & 0xffffffffffull;
        assert(pb == sys + 4096 + slot * 512);
        if (!done) {
            uint32_t bind[2];
            memcpy(bind, at(pb, 8), 8);
            assert(bind[0] == 0x20018000 && bind[1] == 0xcab5);
            pb += 8;
        }
        /* A tensor transfer between bursts shifts the ring, not staging. */
        unsigned batch = (done - tensor_posts) % 8;
        uint64_t in = sys + 0x3000 + 6144 * batch;
        uint64_t src = dev + 2048 * batch, dst = src + 16384;
        const uint64_t reads[] = {in, in + 2048, src + 64, dst, src};
        const uint64_t writes[] = {src, dst, dst + 128, in + 4096, in + 2048};
        for (unsigned j = 0; j < 5; j++) {
            uint32_t cmd[17];
            memcpy(cmd, at(pb + j * sizeof(cmd), sizeof(cmd)), sizeof(cmd));
            uint64_t from = (uint64_t)cmd[1] << 32 | cmd[2];
            uint64_t to = (uint64_t)cmd[3] << 32 | cmd[4];
            assert(from == reads[j] && to == writes[j]);
            assert(cmd[0] == 0x20088100 && cmd[9] == 0x200180c0);
            assert(cmd[5] == (j == 2 ? 160u : 2048u) && cmd[7] == cmd[5]);
            assert(cmd[6] == (j == 2 ? 256u : 2048u) && cmd[8] == (j == 2 ? 7u : 1u));
            assert(cmd[10] == (j == 2 ? 0x382 : 0x182));
            assert(cmd[11] == 0x20038090 && cmd[15] == 0x200180c0 && cmd[16] == 0x0c);
            if (done != 11 || j != drop) {
                for (unsigned y = 0; y < cmd[8]; y++)
                    memcpy(at(to + y * cmd[6], cmd[7]), at(from + y * cmd[5], cmd[7]), cmd[7]);
            }
            uint64_t fence = (uint64_t)cmd[12] << 32 | cmd[13];
            assert(fence == sys + 8192 + 64 * slot + j * 4);
            uint32_t old;
            memcpy(&old, at(fence, 4), 4);
            assert(!old && cmd[14] == 0xce040001u + (uint32_t)done * 16 + j);
            memcpy(at(fence, 4), &cmd[14], 4);
        }
    }
}

void arch_pause(void)
{
    /* Only close may spin, including when the clock stops. */
    assert(mode != NEVER && ++spins <= 1000000);
    if (mode == DRAIN) execute(1);
    if (mode == EXPIRE) now += 1000000000ull;
}

static int start(void)
{
    return nv_gsp_live_open(bar, userd, token, host, sys, dev);
}

static void fresh(void)
{
    assert(!mapped);
    memset(&live, 0, sizeof(live)); /* new guest after terminal faults */
    memset(userd, 0, sizeof(userd));
    memset(mmio, 0, sizeof(mmio));
    memset(host, 0x31, sizeof(host));
    memset(vram, 0x49, sizeof(vram));
    posts = done = barriers = bad_put = spins = tensor_posts = 0;
    now = 0;
    mode = NEVER;
    drop = 5;
    assert(!nv_gsp_live_close() && nv_gsp_live_step() == -1);
    assert(!nv_gsp_live_open(bar, userd, token, host, sys, sys));
    assert(!nv_gsp_live_open(bar, userd, token, host, (1ull << 40) - 4096, dev));
    assert(!nv_gsp_live_open(bar, userd, token, host, dev + NV_GSP_VRAM_BYTES - 4096, dev));
    assert(!nv_gsp_live_open(bar, userd, token, host, sys, (1ull << 40) - NV_GSP_VRAM_BYTES + 4096));
    assert(start() && mapped && !start());
    counts(0, 0, 0);
}

static void burst(uint64_t i)
{
    assert(nv_gsp_live_step() == 0 && posts == 8 * (i + 1));
    counts(posts, posts - 8, i);
    assert(nv_gsp_live_step() == 0);
    execute(6);
    assert(nv_gsp_live_step() == 0);
    counts(posts, posts - 2, i);
    execute(2);
    assert(nv_gsp_live_step() == 1);
    counts(posts, posts, i + 1);
    assert(userd[0x8c/4] == posts % 512 && barriers == 2 * posts);
}

/* Advance an idle queue to just before a 32-bit boundary. CPU and GPU
 * still have to execute normal batches on both sides, including the
 * ticket with a zero low word and the matching GPFIFO wrap to index 0. */
static void rollover(uint64_t boundary)
{
    uint8_t original[2048];
    fresh();
    burst(0);
    memcpy(original, vram, sizeof(original));
    live.verified = boundary - 1;
    live.queue.issued = live.queue.submissions = posts = done = live.verified * 8;
    live.queue.fences = posts * 5;
    barriers = 2 * posts;
    userd[0x8c/4] = posts % 512;
    burst(boundary - 1);
    burst(boundary);
    assert(memcmp(original, vram, sizeof(original)) != 0);
    assert(nv_gsp_live_close() && !mapped);
    counts(posts, posts, boundary + 1);
}

static void reject(uint64_t issued, uint64_t retired, uint64_t verified)
{
    assert(nv_gsp_live_step() == -1);
    counts(issued, retired, verified);
    assert(nv_gsp_live_step() == -1 && !nv_gsp_live_close() && !mapped);
    assert(!start());
    counts(issued, retired, verified);
}

#ifdef CONFIG_NVIDIA_TENSOR_TEST
/* A borrower using the real CAB5 queue. A two-fence ticket distinguishes
 * tensor traffic from the ordinary five-fence batches. */
static uint64_t loan;
static unsigned closes;
static struct nv_region scratch;
int nv_gsp_tensor_step(struct nv_ce_queue *q, struct nv_heap *video,
                       struct nv_region stage, uint8_t *data)
{
    assert(mapped && q->video == video && stage.heap == q->ring.heap);
    assert(!stage.offset && stage.buffer.va == sys + 0x3000 && stage.buffer.size == 49152);
    assert(data == host + 0x3000);
    if (!loan) {
        scratch.heap = video;
        assert(nv_alloc(video, 4096, 4096, &scratch.buffer));
        const struct nv_ce_blit copies[] = {
            {stage, scratch, 4096, 1, 4096, 4096},
            {scratch, stage, 4096, 1, 4096, 4096},
        };
        memset(data, 0xe7, 49152);
        return nv_ce_enqueue(q, copies, 2, &loan);
    }
    assert(data[0] == 0xe7 && data[49151] == 0xe7);
    int rc = nv_ce_poll(q, loan);
    if (rc == 1) loan = 0;
    return rc < 0 ? -1 : !rc;
}

int nv_gsp_tensor_close(void)
{
    assert(mapped);
    closes++;
    if (loan) return 0;
    if (scratch.heap) assert(nv_free(&live.video, scratch.buffer));
    scratch.heap = NULL;
    return 1;
}

static void tensor_loan(void)
{
    fresh();
    assert(nv_gsp_live_step() == 0 && nv_gsp_live_tensor_step() == -1 && !loan);
    execute(8);
    assert(nv_gsp_live_step() == 1);
    assert(nv_gsp_live_tensor_step() == 1 && posts == 9 && loan == 9);
    counts(8, 8, 1);
    assert(nv_gsp_live_step() == -1 && nv_gsp_live_tensor_step() == 1);
    uint32_t fences[] = {0xce040081u, 0xce040082u};
    memcpy(host + 8192, fences, sizeof(fences));
    done++;
    tensor_posts++;
    assert(nv_gsp_live_tensor_step() == 0 && !loan);
    counts(8, 8, 1);
    assert(nv_gsp_live_step() == 0 && posts == 17);
    execute(8);
    assert(nv_gsp_live_step() == 1);
    counts(16, 16, 2);
    unsigned before = closes;
    assert(nv_gsp_live_close() && !mapped && closes == before + 1);
    assert(!live.video.count && !live.ram.count && nv_gsp_live_tensor_step() == -1);
    counts(16, 16, 2);

    /* A fresh channel starts at zero. Closing with an unfinished loan
     * must preserve the backing allocations and reject a restart. */
    posts = done = barriers = tensor_posts = userd[0x8c/4] = 0;
    assert(start());
    counts(0, 0, 0);
    assert(nv_gsp_live_tensor_step() == 1 && loan == 1);
    assert(!nv_gsp_live_close() && !mapped && closes == before + 2);
    assert(live.video.count == 3 && live.ram.count == (NV_CE_BULK_BYTES ? 3 : 2) && !start());
    counts(0, 0, 0);
}
#endif

int main(void)
{
    fresh();
#ifdef CONFIG_NVIDIA_INFERENCE
    static struct nv_projection job;
    const enum nv_projection_op jobs[] = {NV_Q4_ATTENTION, NV_GDN_SEED, NV_GDN_ADVANCE,
        NV_GDN_DOWNLOAD, NV_DOT_GROUP, NV_EXPERT_CHAIN, NV_STORE, NV_TOKEN};
    for (unsigned i = 0; i < sizeof(jobs)/sizeof(jobs[0]); ++i) {
        job.op = jobs[i];
        job.expert_slot = job.op == NV_STORE;
        assert(nv_gsp_live_project(&job));
    }
    job.op = NV_STORE;
    job.format = NV_PROJECTION_Q8;
    for (unsigned u = 1; u <= 5; ++u) {
        job.n = 960 / u;
        job.k = u*2048;
        job.op = NV_STORE;
        job.packed_input = 0;
        assert(nv_gsp_live_project(&job));
        job.op = NV_UPLOAD;
        job.packed_input = 1;
        assert(nv_gsp_live_project(&job));
    }
    job.op = NV_STORE;
    job.packed_input = 0;
    job.format = NV_PROJECTION_Q4;
    assert(nv_gsp_live_project(&job));
    assert(host[0x2fff] == 0x31 && host[0x3000] == 0x55 &&
           host[sizeof(host)-4097] == 0x55 && host[sizeof(host)-4096] == 0x31);
#endif
    for (unsigned i = 0; i < 130; i++) burst(i);
    assert(nv_gsp_live_close() && !mapped && posts == 1040);
    counts(1040, 1040, 130);
    rollover(1ull << 29); /* 2^32 submissions */
    rollover(1ull << 32); /* 2^32 verified bursts */
    fresh();
    assert(nv_gsp_live_step() == 0);
    mode = DRAIN;
    assert(nv_gsp_live_close() && !mapped && spins == 8 && posts == 8);
    counts(8, 8, 1);

    /* Reuse the same VRAM after a complete burst, including its padding. */
    for (unsigned j = 0; j < 5; j++) {
        fresh();
        burst(0);
        drop = j;
        assert(nv_gsp_live_step() == 0);
        execute(8);
        reject(16, 16, 1);
    }
    /* Original, source, both guards, visible corners and inter-row padding. */
    const unsigned corrupt[] = {0, 2048, 4096, 4096+128, 4096+128+159,
        4096+128+160, 4096+128+6*256+159, 6143};
    for (unsigned j = 0; j < sizeof(corrupt)/sizeof(*corrupt); j++) {
        fresh();
        assert(nv_gsp_live_step() == 0);
        execute(8);
        host[0x3000 + j * 6144 + corrupt[j]] ^= 1;
        reject(8, 8, 0);
    }
    fresh();
    assert(nv_gsp_live_step() == 0);
    execute(8);
    host[8192 + 2 * 64] ^= 1;
    reject(8, 2, 0);
    fresh();
    bad_put = 5;
    reject(4, 0, 0);
    fresh();
    assert(nv_gsp_live_step() == 0);
    execute(3);
    mode = EXPIRE;
    assert(!nv_gsp_live_close() && !mapped && spins == 3);
    counts(8, 3, 0);
    fresh();
    assert(nv_gsp_live_step() == 0);
    mode = STUCK;
    assert(!nv_gsp_live_close() && !mapped && spins > 0 && !start());
    counts(8, 0, 0);
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    tensor_loan();
#endif
}
"""

kernel = ROOT / "kernel"
nv = kernel / "drivers/nvidia"
flags = ["-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
         f"-I{kernel / 'drivers'}", f"-I{kernel / 'mm'}", f"-I{kernel / 'core'}",
         f"-I{kernel / 'arch/x86_64'}", str(nv / "copy.c"), str(nv / "memory.c")]
run_host_c(HARNESS, *flags)
print("GB205 resident CAB5, 8 outstanding batches, 1040 submissions, 64-bit counts and drain passed")
run_host_c(HARNESS, *flags, "-DCONFIG_NVIDIA_TENSOR_TEST")
print("GB205 tensor stage loan, copy counter separation and shutdown passed")
run_host_c(HARNESS, *flags, "-DCONFIG_NVIDIA_TENSOR_TEST", "-DCONFIG_NVIDIA_INFERENCE")
print("GB205 3104 MiB copy heap and 7776 MiB compute mapping bounds passed")
