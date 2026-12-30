#!/usr/bin/env python3
"""Exercise GB205 context reservations, queue ordering and vector verification."""
from c_source import ROOT, run_host_c

HARNESS = r"""
#include <assert.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdint.h>
#define ARCH_H
void arch_wmb(void);
void arch_pause(void);
uint64_t arch_clock_mono_ns(void);
#include "nvidia/gsp_compute.c"
#include "nvidia/gsp_vector.h"

enum fault {
    OK, NO_INSTANCE, NO_CONTEXT, SMALL_BAR, BAD_INSTANCE, BAD_METHODS, BAD_GR,
    BAD_HOST, ZERO_HOST, HIGH_HOST, ZERO_SIZE, ZERO_ALIGN, BAD_ALIGN, ALIGN_PAST_END,
    SIZE_PAST_END, TOO_FEW, TOO_MANY, MAP_CONTEXT, BAD_CLEAR,
    MAP_CONTROL, MAP_DOORBELL, NO_OPEN, BAD_PUT, NO_WRITES, FENCE_ONLY,
    NO_FENCE, WRONG_FENCE, BAD_A, BAD_B, BAD_HEAD, BAD_TAIL, BAD_SUM, NO_CLOSE,
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    NO_MATH_OPEN, NO_MATH_CLOSE,
#endif
    SCENARIOS
};
static enum fault fault;
static struct nv_gsp_boot boot;
static struct nv_gsp_compute test;
static struct nv_gsp_map maps[NV_GSP_COMPUTE_MAPS];
static const struct nv_gsp_channel copy = {
    .client = 0xc1e00004, .device = 0xcf000001, .vaspace = 0xcf000003,
};
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
_Static_assert(NV_GSP_MATH_BYTES == 131072 && NV_GSP_COMPUTE_MAPS == 13, "live layout");
#ifdef CONFIG_NVIDIA_INFERENCE
#define BULK (576u << 10)
#else
#define BULK 0
#endif
static _Alignas(4096) uint8_t host[6 * 65536 + BULK];
static int math_opens, math_closes;
#else
_Static_assert(NV_GSP_COMPUTE_MAPS == 12, "boot layout");
#define BULK 0
static _Alignas(4096) uint8_t host[4 * 65536];
#endif
static _Alignas(4096) uint8_t fb[8 << 20];
static uint32_t reg, mmio[1024];
static const uint64_t instance = sizeof(fb) - 65536;
#ifdef CONFIG_NVIDIA_INFERENCE
static const uint64_t sys = 0x11a7000000ull, context = 0x11a9000000ull;
_Static_assert(NV_GSP_VIDEO_BYTES == 2080u << 20, "copy engine heap");
_Static_assert(NV_GSP_PACKED_BYTES == 1024ull << 20, "compact weights");
_Static_assert(NV_GSP_EXPANDED_BYTES == 3648ull << 20, "expanded weights");
#else
static const uint64_t sys = 0x1002000000ull, context = 0x1004000000ull;
_Static_assert(NV_GSP_VIDEO_BYTES == 30u << 20, "diagnostic video pool");
#endif
static const uint32_t token = 0x40004201;
static const unsigned counts[] = {1, 128, 2049};
static unsigned mappings, chunks, opens, closes, barriers, dispatched, spins;
static unsigned successes, timeouts, mismatches;
static int doorbell_mapped, control_mapped;
static uint64_t now;
static uint64_t *cleared;
static volatile uint32_t *put;

void printk(const char *fmt, ...)
{
    char line[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    assert(n > 0 && (size_t)n < sizeof(line));
    successes += !!strstr(line, "vector add launch=");
    timeouts += !!strstr(line, "vector timeout");
    mismatches += !!strstr(line, "vector mismatch");
}

void *kva_map_mmio(uint64_t addr, uint32_t pages)
{
    if (addr == boot.bar0 + 0xbb0000) {
        assert(pages == 1 && !doorbell_mapped);
        if (fault == MAP_DOORBELL) return NULL;
        doorbell_mapped = 1;
        mappings++;
        return mmio;
    }
    assert(addr >= boot.bar1 && addr + 4096ull * pages <= boot.bar1 + sizeof(fb));
    uint64_t offset = addr - boot.bar1;
    if (offset == instance) {
        assert(pages == 4 && !control_mapped);
        if (fault == MAP_CONTROL) return NULL;
        control_mapped = 1;
        put = (uint32_t *)(fb + offset + 4096 + 0x8c);
    } else {
        assert(!cleared && pages && pages <= 512 && offset + pages * 4096 <= instance);
        if (++chunks == 2 && fault == MAP_CONTEXT) return NULL;
        cleared = (uint64_t *)(fb + offset + pages * 4096) - 1;
    }
    mappings++;
    return fb + offset;
}

void kva_unmap_keep_frames(void *ptr, uint64_t pages)
{
    assert(mappings && pages);
    if (ptr == mmio) {
        assert(pages == 1 && doorbell_mapped);
        doorbell_mapped = 0;
    } else if (ptr == fb + instance) {
        assert(pages == 4 && control_mapped);
        control_mapped = 0;
    } else {
        assert(cleared == (uint64_t *)ptr + pages * 512 - 1);
        cleared = NULL;
    }
    mappings--;
}

/* Feed RM-sized requests to the real reservation callback and allocator.
 * The first spans two CPU mappings. The next needs a gap in virtual space. */
int nv_gsp_gr_prepare(struct nv_gsp_boot *b, volatile uint32_t *r, uint32_t client,
                      uint32_t subdev, struct nv_gsp_gr *gr,
                      int (*alloc)(void *, uint32_t, uint32_t, uint64_t *, uint64_t *), void *ctx)
{
    assert(b == &boot && r == &reg && gr == &test.gr);
    assert(client == copy.client && subdev == 0xcf000002);
    unsigned n = 11 + (fault == TOO_MANY) - (fault == TOO_FEW);
    uint64_t end = instance;
    for (unsigned i = 0; i < n; ++i) {
        uint32_t bytes = i ? 4096 : (2u << 20) + 1, align = i == 1 ? 4u << 20 : 16;
        if (fault == ZERO_SIZE) bytes = 0;
        if (fault == ZERO_ALIGN) align = 0;
        if (fault == BAD_ALIGN) align = 8193;
        if (fault == ALIGN_PAST_END) align = 1u << 30;
        if (fault == SIZE_PAST_END) bytes = UINT32_MAX;
        uint64_t pa, va;
        if (!alloc(ctx, bytes, align, &pa, &va)) return 0;
        assert(i < 11 && end - pa == (i ? 65536 : 0x210000));
        assert(va == context + (i ? 0x400000 + (i - 1) * 65536 : 0));
        assert(maps[i+1].va == va && maps[i+1].pa == pa);
        assert(!maps[i+1].sysmem && maps[i+1].bytes == end - pa);
        for (uint64_t j = pa; j < end; ++j) assert(!fb[j]);
        assert(fb[pa-1] == 0xa5 && fb[instance] == 0xa5);
        end = pa;
    }
    return 1;
}

int nv_gsp_channel_open(struct nv_gsp_boot *b, volatile uint32_t *r, struct nv_gsp_channel *ch)
{
    assert(b == &boot && r == &reg && ch == &test.channel && !opens++);
    assert(mappings == 2 && !*put && !ch->token);
    for (unsigned i = 0; i < 16384; ++i) assert(!fb[instance+i]);
    if (fault == NO_OPEN) return 0;
    ch->token = token;
    return 1;
}

int nv_gsp_channel_close(struct nv_gsp_boot *b, volatile uint32_t *r, struct nv_gsp_channel *ch)
{
    assert(b == &boot && r == &reg && ch == &test.channel && !closes++);
    assert(opens == 1 && mappings == 2 && ch->token == token);
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    assert(math_closes == (math_opens && fault != NO_MATH_OPEN));
#endif
    return fault != NO_CLOSE;
}

#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
int nv_gsp_math_open(uint8_t *cpu, uint64_t va, volatile uint64_t *ring,
                     volatile uint32_t *userd, volatile uint32_t *doorbell, uint32_t work_token)
{
    assert(!math_opens++ && !math_closes && !closes && mappings == 2);
    assert(successes == 3 && dispatched == 3 && *put == 3);
    assert(cpu == host + BULK + 0x40000 && va == maps[12].va);
    assert(ring == (volatile uint64_t *)(host + BULK + 0x20000));
    assert(userd + 0x8c / 4 == put && doorbell == mmio && work_token == token);
    for (unsigned i = 0; i < 3; ++i)
        assert((ring[i] & 0xffffffffffull) == sys + (i+1) * 4096);
    assert(!ring[3]);
    return fault != NO_MATH_OPEN;
}

int nv_gsp_math_close(void)
{
    assert(math_opens == 1 && !math_closes++ && !closes && mappings == 2);
    assert(test.control == (volatile uint32_t *)(fb + instance) && test.mmio == mmio);
    assert(test.channel.token == token && fault != NO_MATH_OPEN);
    return fault != NO_MATH_CLOSE;
}
#endif

void arch_wmb(void)
{
    if (cleared && fault == BAD_CLEAR) *cleared = 1;
    if (opens) {
        assert(*put == dispatched + barriers % 2 && !mmio[0x90/4]);
        if (++barriers == 2 && fault == BAD_PUT) *put = 0;
    }
}
uint64_t arch_clock_mono_ns(void) { return now; }

static uint64_t read64(const void *p)
{
    uint64_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

/* Simulate the fixed program only after the doorbell. Follow the actual
 * GPFIFO -> PCAS -> QMD -> constant-buffer addresses and semaphore. */
void arch_pause(void)
{
    assert(++spins <= 12);
    now += 500000000;
    if (!mmio[0x90/4]) return;
    assert(mmio[0x90/4] == token && dispatched < 3 && *put == dispatched + 1);
    assert(barriers == 2 * *put && !closes);
    mmio[0x90/4] = 0;
    unsigned i = dispatched++;
    uint8_t *ram = host + BULK + 0x20000;
    uint64_t entry = read64(ram + 8*i);
    assert((entry & 0xffffffffffull) == sys + (i+1) * 4096 && entry >> 42 == 12);
    uint32_t *push = (uint32_t *)(ram + (i+1)*4096);
    assert(push[1] == 0xcec0 && push[9] == (sys + (i+1)*4096 + 256) / 256);
    uint32_t *q = (uint32_t *)(ram + (((uint64_t)push[9] << 8) - sys));
    uint64_t code = (read64(q + 32) & ((1ull << 53) - 1)) << 4;
    uint64_t cbuf = (read64(q + 42) & ((1ull << 51) - 1)) << 6;
    assert(code == sys + 0x4000 && cbuf == sys + (i+1)*4096 + 1024);
    assert(!memcmp(ram + (code - sys), nv_vector_code, sizeof(nv_vector_code)));
    uint32_t *args = (uint32_t *)(ram + (cbuf - sys) + 0x380);
    uint32_t count = args[6];
    assert(count == counts[i] && q[39] == (count + 127) / 128);
    assert(read64(args) == sys + 0x6040 && read64(args+2) == sys + 0x9040);
    assert(read64(args+4) == sys + 0xc040 && read64(q+15) == sys + (i+1)*4096 + 2048);
    uint32_t *a = (uint32_t *)(ram + (read64(args) - sys));
    uint32_t *b = (uint32_t *)(ram + (read64(args+2) - sys));
    uint32_t *out = (uint32_t *)(ram + (read64(args+4) - sys));
    uint64_t *fence = (uint64_t *)(ram + (read64(q+15) - sys));
    assert(*fence == 0 && q[17] == 0xadda0001u + i);
    assert(a[0] == UINT32_MAX && b[0] == 1 && out[0] != 0);
    if (fault == NO_WRITES) return;
    if (fault != FENCE_ONLY)
        for (unsigned j = 0; j < count; ++j) out[j] = a[j] + b[j];
    if (fault == NO_FENCE) return;
    if (fault == BAD_A) a[0]++;
    if (fault == BAD_B) b[count-1]++;
    if (fault == BAD_HEAD) out[-1]++;
    if (fault == BAD_TAIL) out[count]++;
    if (fault == BAD_SUM && i == 2) out[count/2]++;
    *fence = read64(q+17) + (fault == WRONG_FENCE);
}

static void run(enum fault scenario, uint64_t host_pa)
{
    fault = scenario;
    assert(!mappings && !cleared);
    chunks = opens = closes = barriers = dispatched = spins = 0;
    successes = timeouts = mismatches = 0;
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    math_opens = math_closes = 0;
#endif
    boot = (struct nv_gsp_boot){
        .host = host, .host_pa = host_pa, .method_bytes = 16384, .gr_runlist = 78,
        .bar0 = 0x80000000, .bar1 = 0x200000000ull, .bar1_bytes = sizeof(fb),
        .info = {.count = 1, .regions = {{65536, sizeof(fb) - 65536}}},
    };
    if (fault == NO_INSTANCE) boot.info.count = 0;
    if (fault == NO_CONTEXT) boot.info.regions[0].size = 65536;
    if (fault == SMALL_BAR) boot.bar1_bytes = 4096;
    if (fault == BAD_INSTANCE) boot.bar1_bytes--;
    if (fault == BAD_METHODS) boot.method_bytes++;
    if (fault == BAD_GR) boot.gr_runlist = 128;
    if (fault == BAD_HOST) boot.host_pa++;
    if (fault == ZERO_HOST) boot.host_pa = 0;
    memset(&test, 0, sizeof(test));
    memset(maps, 0, sizeof(maps));
    memset(fb, 0xa5, sizeof(fb));
    memset(host, 0x5a, sizeof(host));
    int ready = nv_gsp_compute_prepare(&boot, &reg, &test, &copy, maps);
    assert(!mappings && !cleared && ready == (fault == OK || fault >= MAP_CONTROL));
    if (fault == HIGH_HOST)
        assert(!chunks && boot.info.regions[0].size == sizeof(fb) - 65536);
    if (!ready) return;
    assert(chunks == 12 && maps[0].va == sys && maps[0].pa == boot.host_pa + BULK + 0x20000);
    assert(maps[0].va >= NV_GSP_MMU_VA + BULK + 65536 + NV_GSP_VRAM_BYTES);
    assert(maps[0].sysmem && maps[0].bytes == 65536);
    struct nv_gsp_channel *ch = &test.channel;
    assert(ch->gpfifo_va == sys && ch->methods_pa == boot.host_pa + BULK + 0x30000);
    assert(ch->instance_pa == instance && ch->userd_pa == instance + 4096);
    assert(ch->client == copy.client && ch->device == copy.device && ch->vaspace == copy.vaspace);
    assert(ch->engine == 1 && ch->runlist == 78 && ch->gr == &test.gr && ch->method_bytes == 16384);
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    assert(maps[12].va == sys + 0x100000 && maps[12].pa == boot.host_pa + BULK + 0x40000);
    assert(maps[12].sysmem && maps[12].bytes == 131072);
    assert(!test.control && !test.mmio && !nv_gsp_compute_close(&boot, &reg, &test));
    int retained = fault == OK || fault == NO_CLOSE || fault == NO_MATH_CLOSE;
    assert(nv_gsp_compute_test(&boot, &reg, &test) == retained);
    assert(math_opens == (retained || fault == NO_MATH_OPEN) && !math_closes);
    if (retained) {
        assert(!closes && mappings == 2 && *put == 3);
        assert(test.control == (volatile uint32_t *)(fb + instance) && test.mmio == mmio);
        assert(nv_gsp_compute_close(&boot, &reg, &test) == (fault == OK));
    }
    assert(!test.control && !test.mmio && math_closes == retained);
    assert(!nv_gsp_compute_close(&boot, &reg, &test));
#else
    assert(nv_gsp_compute_test(&boot, &reg, &test) == (fault == OK));
#endif
    assert(!mappings && !mmio[0x90/4] && !control_mapped && !doorbell_mapped);
    for (unsigned i = 0; i < BULK + 0x20000; ++i) assert(host[i] == 0x5a);
    assert(opens == (fault != MAP_CONTROL && fault != MAP_DOORBELL));
    assert(closes == (opens && fault != NO_OPEN));
    assert(dispatched == (!closes || fault == BAD_PUT ? 0 :
                          fault == OK || fault >= BAD_SUM ? 3 : 1));
    assert(timeouts == (fault == NO_WRITES || fault == NO_FENCE || fault == WRONG_FENCE));
    assert(mismatches == (fault == FENCE_ONLY || (fault >= BAD_A && fault <= BAD_SUM)));
    assert(successes + mismatches + timeouts == dispatched);
}

int main(void)
{
    uint64_t last = (1ull << 40) - sizeof(host);
    for (enum fault scenario = OK; scenario < SCENARIOS; scenario++)
        run(scenario, scenario == HIGH_HOST ? last + 4096 : 0x1e5010000ull);
    run(OK, last);
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    /* The boot ring and method pages fit here, but the math window does not. */
    run(HIGH_HOST, (1ull << 40) - BULK - 4 * 65536);
#endif
}
"""

kernel = ROOT / "kernel"
nv = kernel / "drivers/nvidia"
live = ["-DCONFIG_NVIDIA_COMPUTE_LIVE=1"]
for flags in ([], live, [*live, "-DCONFIG_NVIDIA_TENSOR_TEST=1", "-DCONFIG_NVIDIA_INFERENCE=1"]):
    run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
               "-DCONFIG_NVIDIA_GSP_TEST=1", "-DCONFIG_NVIDIA_NATIVE_COPY_TEST=1",
               "-DCONFIG_NVIDIA_COMPUTE_TEST=1", *flags, f"-I{kernel / 'drivers'}", f"-I{kernel / 'mm'}",
               f"-I{kernel / 'core'}", f"-I{kernel / 'arch/x86_64'}",
               str(nv / "gsp_info.c"), str(nv / "gsp_launch.c"))
print("GB205 boot, live and inference compute mappings, vector checks, handoff and teardown passed")
