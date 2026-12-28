#!/usr/bin/env python3
"""Check native CE queue admission, publication and retirement without a GPU."""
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

static struct nv_ce_queue queue;
static struct nv_heap ram, vram, other;
static struct nv_region ring, src, dst;
static const uint64_t bar = 0x80000000, base = 0x1000000000ull;
static const uint32_t token = 0x40100031;
static _Alignas(4096) uint8_t cpu[65536];
static uint32_t userd[1024], mmio[1024];
static unsigned mapped, maps, barriers, count, asynchronous;
static uint64_t now;
static enum { OK, MAP_FAIL, DROP_PUT, TIMEOUT, BAD_FENCE } fault;

void printk(const char *fmt, ...) { (void)fmt; }

void *kva_map_mmio(uint64_t pa, uint32_t pages)
{
    assert(!mapped && pa == bar + 0xbb0000 && pages == 1);
    maps++;
    if (fault == MAP_FAIL) return NULL;
    mapped = 1;
    return mmio;
}

void kva_unmap_keep_frames(void *ptr, uint64_t pages)
{
    assert(mapped && ptr == mmio && pages == 1);
    mapped = 0;
}

void arch_wmb(void)
{
    assert(mapped);
    if (++barriers % 2 == 0 && fault == DROP_PUT)
        userd[0x8c / 4] = 0;
}

uint64_t arch_clock_mono_ns(void) { return now; }

/* Only emulate completion. The separate frame test executes the commands. */
static void complete(void)
{
    uint64_t i = queue.submissions;
    for (unsigned j = 0; j < count; ++j) {
        uint32_t value = 0xce040001u + 16 * (uint32_t)i + j;
        if (fault == BAD_FENCE && !j) value--;
        memcpy(cpu + 0x2000 + 64 * (i % 8) + j * 4, &value, 4);
    }
}

void arch_pause(void)
{
    assert(!asynchronous && mapped && mmio[0x90 / 4] == token);
    assert(userd[0x8c / 4] == queue.submissions + 1);
    now += 1000000000ull;
    assert(now <= 3000000000ull);
    if (fault != TIMEOUT) complete();
}

static struct nv_region alloc(struct nv_heap *h, uint32_t bytes)
{
    struct nv_region r = {.heap = h};
    assert(nv_alloc(h, bytes, 4096, &r.buffer));
    return r;
}

static void setup(void)
{
    assert(!mapped && !queue.mmio);
    assert(nv_heap_init(&ram, base, sizeof(cpu)));
    assert(nv_heap_init(&vram, base + sizeof(cpu), 65536));
    ring = alloc(&ram, 0x3000);
    src = alloc(&ram, 4096);
    dst = alloc(&vram, 4096);
    memset(cpu, 0xa5, sizeof(cpu));
    memset(userd, 0, sizeof(userd));
    memset(mmio, 0, sizeof(mmio));
    maps = barriers = now = 0;
    fault = OK;
}

static int start(void)
{
    return nv_ce_open(&queue, bar, userd, token, cpu, ring, &vram);
}

static void invalid_open(void)
{
    setup();
    struct nv_heap copied = vram;
    struct nv_region offset = ring;
    offset.offset = 4;
    assert(nv_heap_init(&other, (1ull << 40) - 4096, 16384));
    struct nv_region high = alloc(&other, 0x3000);
    assert(!nv_ce_open(NULL, bar, userd, token, cpu, ring, &vram));
    assert(!nv_ce_open(&queue, 0, userd, token, cpu, ring, &vram));
    assert(!nv_ce_open(&queue, bar + 1, userd, token, cpu, ring, &vram));
    assert(!nv_ce_open(&queue, UINT64_MAX - 4095, userd, token, cpu, ring, &vram));
    assert(!nv_ce_open(&queue, bar, NULL, token, cpu, ring, &vram));
    assert(!nv_ce_open(&queue, bar, userd, 0x100031, cpu, ring, &vram));
    assert(!nv_ce_open(&queue, bar, userd, UINT32_MAX, cpu, ring, &vram));
    assert(!nv_ce_open(&queue, bar, userd, token, NULL, ring, &vram));
    assert(!nv_ce_open(&queue, bar, userd, token, cpu + 1, ring, &vram));
    assert(!nv_ce_open(&queue, bar, userd, token, cpu, ring, NULL));
    assert(!nv_ce_open(&queue, bar, userd, token, cpu, ring, &copied));
    assert(!nv_ce_open(&queue, bar, userd, token, cpu, offset, &vram));
    assert(!nv_ce_open(&queue, bar, userd, token, cpu, src, &vram));
    assert(!nv_ce_open(&queue, bar, userd, token, cpu, high, &vram));
    assert(nv_heap_init(&other, ram.end - 4096, 8192));
    assert(!nv_ce_open(&queue, bar, userd, token, cpu, ring, &other));
    userd[0x8c / 4] = 1;
    assert(!start());
    userd[0x8c / 4] = 0;
    assert(!maps && !mapped && !queue.mmio);
    fault = MAP_FAIL;
    assert(!start() && maps == 1 && !mapped && !queue.mmio);
    nv_ce_close(NULL);
    nv_ce_close(&queue);
}

/* Scratch commands may be staged before a later job fails. No GPFIFO
 * descriptor, producer index or doorbell may be published for the batch. */
static void reject(const struct nv_ce_blit *jobs, unsigned n)
{
    uint8_t fifo[4096];
    uint64_t submitted = queue.submissions;
    memcpy(fifo, cpu, sizeof(fifo));
    assert(!nv_ce_submit(&queue, jobs, n));
    assert(!memcmp(fifo, cpu, sizeof(fifo)));
    assert(!barriers && !now && !userd[0x8c / 4] && !mmio[0x90 / 4]);
    assert(queue.submissions == submitted && !queue.fences && queue.token == token && mapped);
}

static void invalid_jobs(void)
{
    setup();
    struct nv_ce_blit good = {src, dst, 64, 2, 128, 256}, jobs[8];
    for (unsigned i = 0; i < 8; ++i) jobs[i] = good;
    assert(!nv_ce_submit(NULL, &good, 1) && !nv_ce_submit(&queue, &good, 1));
    assert(start() && !start() && maps == 1);
    reject(NULL, 1);
    reject(jobs, 0);
    reject(jobs, 8);
    /* Include an inactive fence slot so that rejection cannot rely on
     * incidental overlap with the signal word for this particular job. */
    const uint32_t offsets[] = {0, 0x1000, 0x2000, 0x2100};
    for (unsigned i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
        struct nv_region reserved = ring;
        reserved.offset = offsets[i];
        jobs[1] = good; jobs[1].src = reserved;
        reject(jobs, 2);
        jobs[1] = good; jobs[1].dst = reserved;
        reject(jobs, 2);
    }
    /* A live allocation in a different heap is not part of this queue,
     * even if its GPU address matches a legitimate allocation exactly. */
    assert(nv_heap_init(&other, src.buffer.va, 4096));
    struct nv_region alien = alloc(&other, 4096);
    jobs[1] = good; jobs[1].src = alien;
    reject(jobs, 2);
    jobs[1] = good; jobs[1].dst = alien; jobs[1].src = dst;
    reject(jobs, 2);
    jobs[1] = good; jobs[1].dst_pitch = 63;
    reject(jobs, 2);
    jobs[1] = good; jobs[1].src.offset = 4096 - 128 - 63;
    reject(jobs, 2);
    jobs[1] = good; jobs[1].dst = src;
    reject(jobs, 2);
    jobs[1] = good;
    assert(nv_free(&ram, src.buffer) && nv_free(&vram, dst.buffer));
    src = alloc(&ram, 4096);
    dst = alloc(&vram, 4096);
    assert(src.buffer.va == good.src.buffer.va && dst.buffer.va == good.dst.buffer.va);
    for (unsigned i = 0; i < 7; ++i)
        jobs[i] = (struct nv_ce_blit){src, dst, 64, 2, 128, 256};
    jobs[6].src = good.src;
    reject(jobs, 7);
    jobs[6].src = src; jobs[6].dst = good.dst;
    reject(jobs, 7);
    jobs[6].dst = dst;
    count = 7;
    assert(nv_ce_submit(&queue, jobs, count));
    assert(queue.submissions == 1 && queue.fences == 7 && barriers == 2);
    nv_ce_close(&queue);
    nv_ce_close(&queue);
    assert(!mapped && !nv_ce_submit(&queue, jobs, count));

    setup();
    assert(start());
    good = (struct nv_ce_blit){src, dst, 64, 2, 128, 256};
    assert(nv_free(&ram, ring.buffer));
    ring = alloc(&ram, 0x3000);
    assert(queue.ring.buffer.va == ring.buffer.va && queue.ring.buffer.id != ring.buffer.id);
    reject(&good, 1);
    nv_ce_close(&queue);
}

static void failed_submission(unsigned how)
{
    setup();
    assert(start());
    struct nv_ce_blit pair[] = {{src, dst, 64, 1, 64, 64}, {dst, src, 64, 1, 64, 64}};
    count = 2;
    assert(nv_ce_submit(&queue, pair, count));
    now = mmio[0x90 / 4] = 0;
    fault = how;
    assert(!nv_ce_submit(&queue, pair, count));
    assert(mapped && !queue.token && barriers == 4);
    assert(queue.submissions == 1 && queue.fences == 2);
    if (how == DROP_PUT) {
        assert(!now && !mmio[0x90 / 4]);
    } else {
        assert(userd[0x8c / 4] == 2 && mmio[0x90 / 4] == token);
        assert(now == (how == TIMEOUT ? 3000000000ull : 1000000000ull));
    }
    /* A late completion cannot release this channel for reuse. */
    fault = OK;
    complete();
    mmio[0x90 / 4] = 0;
    uint8_t snapshot[0x3000];
    memcpy(snapshot, cpu, sizeof(snapshot));
    assert(!nv_ce_submit(&queue, pair, count) && !start());
    assert(!memcmp(snapshot, cpu, sizeof(snapshot)));
    assert(barriers == 4 && !mmio[0x90 / 4] && maps == 1 && mapped);
    nv_ce_close(&queue);
    assert(!mapped && !queue.mmio);
}

/* The fake CE stays idle until the test explicitly releases a batch.
 * Vary its length so each slot has to remember its own tail semaphore. */
static unsigned length(uint64_t ticket)
{
    return 1 + (ticket - 1) % 7;
}

static void enqueue(uint64_t t)
{
    struct nv_ce_blit jobs[7];
    unsigned n = length(t);
    for (unsigned i = 0; i < n; ++i) {
        jobs[i] = (struct nv_ce_blit){src, dst, 64, 1, 64, 64};
        jobs[i].src.offset = (t % 8) * 512 + i * 64;
    }
    uint64_t retired = queue.submissions, done = queue.fences;
    unsigned writes = barriers;
    uint64_t ticket = 0;
    assert(!mmio[0x90 / 4]);
    assert(nv_ce_enqueue(&queue, jobs, n, &ticket) == 1 && ticket == t);
    assert(queue.issued == t && queue.submissions == retired && queue.fences == done);
    assert(barriers == writes + 2 && userd[0x8c / 4] == t % 512 && mmio[0x90 / 4] == token);
    mmio[0x90 / 4] = 0;
    for (unsigned i = 0; i < n; ++i) {
        uint32_t word;
        memcpy(&word, cpu + 0x2000 + ((t-1) % 8)*64 + i*4, 4);
        assert(!word);
    }
}

/* Fetch each descriptor only when the CE processes it. An overwrite
 * before retirement would corrupt the push address, data or fence. */
static void release_batch(uint64_t t)
{
    uint64_t fifo;
    memcpy(&fifo, cpu + ((t-1) % 512)*8, 8);
    unsigned slot = (t-1) % 8, n = length(t);
    uint64_t va = fifo & 0xffffffffffull;
    assert(va == base + 4096 + slot*512);
    assert(fifo >> 40 == ((n * 17 + (t == 1 ? 2 : 0)) * 4 + 2));
    const uint8_t *push = cpu + (va - base) + (t == 1 ? 8 : 0);
    for (unsigned j = 0; j < n; ++j) {
        uint32_t cmd[17];
        memcpy(cmd, push + j*sizeof(cmd), sizeof(cmd));
        uint64_t from = (uint64_t)cmd[1] << 32 | cmd[2];
        uint64_t fence = (uint64_t)cmd[12] << 32 | cmd[13];
        assert(from == src.buffer.va + (t % 8)*512 + j*64);
        assert(fence == base + 8192 + slot*64 + j*4);
        assert(cmd[14] && cmd[14] == 0xce040001u + (uint32_t)(t-1)*16u + j);
        memcpy(cpu + (fence - base), &cmd[14], 4);
    }
}

static void reject_enqueue(int result)
{
    struct nv_ce_blit job = {src, dst, 64, 1, 64, 64};
    uint8_t before[0x3000];
    memcpy(before, cpu, sizeof(before));
    uint32_t put = userd[0x8c / 4], bell = mmio[0x90 / 4];
    unsigned writes = barriers;
    uint64_t out = 0xdeadcafe, issued = queue.issued, retired = queue.submissions;
    assert(nv_ce_enqueue(&queue, &job, 1, &out) == result && out == 0xdeadcafe);
    assert(!memcmp(cpu, before, sizeof(before)));
    assert(bell == mmio[0x90 / 4] && put == userd[0x8c / 4]);
    assert(barriers == writes && queue.issued == issued && queue.submissions == retired);
}

static void asynchronous_ring(void)
{
    setup();
    assert(start());
    assert(nv_ce_poll(NULL, 1) == -1 && nv_ce_poll(&queue, 0) == -1);
    struct nv_ce_blit job = {src, dst, 64, 1, 64, 64};
    assert(nv_ce_enqueue(&queue, &job, 1, NULL) == -1 && !barriers);
    for (unsigned t = 1; t <= 8; ++t) enqueue(t);
    assert(nv_ce_poll(&queue, 9) == -1);
    reject_enqueue(0);
    for (unsigned t = 2; t <= 8; ++t) release_batch(t);
    assert(nv_ce_poll(&queue, 8) == 0 && !queue.submissions && !queue.fences);
    release_batch(1);
    reject_enqueue(0); /* completion by itself does not reclaim a slot */
    assert(nv_ce_poll(&queue, 1) == 1 && queue.submissions == 1 && queue.fences == 1);
    enqueue(9);
    assert(nv_ce_poll(&queue, 9) == 0 && queue.submissions == 8 && queue.fences == 29);
    unsigned done = 29;
    /* Two complete GPFIFO wraps with eight concurrent batches. */
    for (unsigned t = 9; t < 1033; t += 8) {
        while (queue.issued < t + 7) enqueue(queue.issued + 1);
        reject_enqueue(0);
        assert(nv_ce_poll(&queue, t + 7) == 0 && nv_ce_poll(&queue, 1) == 1);
        assert(queue.submissions == t - 1 && queue.fences == done);
        for (unsigned j = 0; j < 8; ++j) {
            release_batch(t + j);
            done += length(t + j);
        }
        assert(nv_ce_poll(&queue, t + 7) == 1 && nv_ce_poll(&queue, t + 7) == 1);
        assert(queue.submissions == t + 7 && queue.fences == done);
    }
    nv_ce_close(&queue);
    assert(nv_ce_poll(&queue, 1) == -1);
}

static void asynchronous_faults(void)
{
    for (unsigned bad = 0; bad < 3; ++bad) {
        setup();
        assert(start());
        for (unsigned t = 1; t <= 8; ++t) enqueue(t);
        for (unsigned t = 1; t <= 8; ++t) release_batch(t);
        /* A bad early, middle or tail fence invalidates an entire
         * submission, even if all later submissions completed. */
        cpu[0x2000 + 2*64 + bad*4] ^= 1;
        assert(nv_ce_poll(&queue, 8) == -1 && !queue.token);
        assert(queue.submissions == 2 && queue.fences == 3);
        release_batch(3);
        assert(nv_ce_poll(&queue, 8) == -1);
        reject_enqueue(-1);
        nv_ce_close(&queue);
    }
    setup();
    assert(start());
    enqueue(1);
    now = 1000000000ull;
    enqueue(2);
    now = 2000000000ull;
    enqueue(3);
    release_batch(1);
    release_batch(3);
    now = 3999999999ull;
    assert(nv_ce_poll(&queue, 3) == 0 && queue.submissions == 1 && queue.fences == 1);
    now++;
    assert(nv_ce_poll(&queue, 3) == -1 && !queue.token);
    release_batch(2);
    assert(nv_ce_poll(&queue, 2) == -1 && queue.submissions == 1);
    reject_enqueue(-1);
    nv_ce_close(&queue);
}

static void cross_boundary(uint64_t at)
{
    setup();
    assert(start());
    /* Position a drained queue four entries before a rollover. Pre-fill
     * all eight slots with the exact values that will be expected after
     * issue, as if they survived an earlier cycle of the 32-bit words. */
    queue.issued = queue.submissions = at - 4;
    queue.fences = (at - 4) * 4;
    userd[0x8c / 4] = queue.issued % 512;
    uint64_t done = queue.fences;
    for (uint64_t t = at - 3; t <= at + 4; ++t) {
        for (unsigned j = 0; j < length(t); ++j) {
            uint32_t stale = 0xce040001u + (uint32_t)(t-1)*16u + j;
            memcpy(cpu + 8192 + ((t-1) % 8)*64 + j*4, &stale, 4);
        }
        enqueue(t);
        done += length(t);
    }
    reject_enqueue(0);
    assert(nv_ce_poll(&queue, at + 4) == 0 && queue.submissions == at - 4);
    for (uint64_t t = at - 3; t <= at; ++t) release_batch(t);
    assert(nv_ce_poll(&queue, at + 1) == 0 && queue.submissions == at);
    assert(nv_ce_poll(&queue, at) == 1);
    for (uint64_t t = at + 1; t <= at + 4; ++t) release_batch(t);
    assert(nv_ce_poll(&queue, at + 4) == 1 && queue.submissions == at + 4);
    assert(queue.fences == done);

    /* A completion from the previous occupier of the newly reused slot
     * must still retire the channel as failed after either kind of wrap. */
    enqueue(at + 5);
    release_batch(at + 5);
    uint32_t wrong = 0xce040001u + (uint32_t)(at - 4)*16u;
    memcpy(cpu + 8192 + ((at + 4) % 8)*64, &wrong, 4);
    assert(nv_ce_poll(&queue, at + 5) == -1 && !queue.token);
    assert(queue.submissions == at + 4 && queue.fences == done);
    reject_enqueue(-1);
    nv_ce_close(&queue);
}

static void exhausted_counters(void)
{
    setup();
    assert(start());
    queue.issued = queue.submissions = queue.fences = UINT64_MAX - 1;
    userd[0x8c / 4] = queue.issued % 512;
    assert(length(UINT64_MAX) == 1);
    enqueue(UINT64_MAX);
    reject_enqueue(-1);
    release_batch(UINT64_MAX);
    assert(nv_ce_poll(&queue, UINT64_MAX) == 1);
    assert(queue.submissions == UINT64_MAX && queue.fences == UINT64_MAX);
    reject_enqueue(-1);
    nv_ce_close(&queue);

    /* The completion count can run out of room before the ticket count.
     * Two outstanding batches consume the exact remaining space. */
    setup();
    assert(start());
    uint64_t base_ticket = UINT64_MAX / 2;
    queue.issued = queue.submissions = base_ticket;
    queue.fences = UINT64_MAX - length(base_ticket + 1) - length(base_ticket + 2);
    userd[0x8c / 4] = queue.issued % 512;
    enqueue(base_ticket + 1);
    enqueue(base_ticket + 2);
    reject_enqueue(-1);
    release_batch(base_ticket + 1);
    release_batch(base_ticket + 2);
    assert(nv_ce_poll(&queue, base_ticket + 2) == 1 && queue.fences == UINT64_MAX);
    reject_enqueue(-1);
    nv_ce_close(&queue);
}

int main(void)
{
    invalid_open();
    invalid_jobs();
    failed_submission(DROP_PUT);
    failed_submission(TIMEOUT);
    failed_submission(BAD_FENCE);
    asynchronous = 1;
    asynchronous_ring();
    asynchronous_faults();
    cross_boundary(52412416); /* CAB5 fence payload wraps to 1 */
    cross_boundary(1ull << 28); /* repeated hardware generation */
    cross_boundary(1ull << 32); /* software tickets exceed 32 bits */
    exhausted_counters();
}
"""

kernel = ROOT / "kernel"
nv = kernel / "drivers/nvidia"
run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
           f"-I{kernel / 'drivers'}", f"-I{kernel / 'mm'}", f"-I{kernel / 'core'}",
           f"-I{kernel / 'arch/x86_64'}", str(nv / "copy.c"), str(nv / "memory.c"))
print("Native CE admission, eight outstanding batches, 64-bit tickets, fence wraps and faults passed")
