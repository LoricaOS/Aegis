#!/usr/bin/env python3
"""Exercise boot-only and persistent copy and compute lifetimes with simulated PCI and BARs."""
from c_source import ROOT, run_host_c

HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#define ARCH_H
void arch_pause(void);
#include "nvidia/gsp_native.c"

#define GPU_BASE 0x130000000ULL
#define VIDEO_BASE 0x4000000000ULL
#define VIDEO_SIZE 0x400000000ULL
#define VIDEO_DATA (INSTANCE - VIDEO_BYTES)
#define INSTANCE 0x2e7cf0000ULL
#define ROOT_PT 0x2e7d00000ULL
#define HOST_PA 0x88020000ULL
#ifdef CONFIG_NVIDIA_INFERENCE
#define CE_BYTES (640u << 10)
#else
#define CE_BYTES 65536u
#endif
#define CLIENT 0xc1e00004u
#define DEVICE 0xcf000001u
#define SPACE 0xcf000003u
#define TOKEN 0x400d002au
#ifdef CONFIG_NVIDIA_INFERENCE
#define VIDEO_BYTES (6752ull << 20)
#define COMPUTE_OFFSET (6768ull << 20)
#else
#define VIDEO_BYTES (30u << 20)
#define COMPUTE_OFFSET (32ull << 20)
#endif
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
#ifdef CONFIG_NVIDIA_INFERENCE
#define PT_PAGES 3514
#define PT_EXTENTS 220
#else
#define PT_PAGES 261
#define PT_EXTENTS 17
#endif
#define PREPARE "P"
#define OPEN "PBSFGO"
#else
#define PT_PAGES 21
#define PT_EXTENTS 2
#define PREPARE ""
#define OPEN "BSFO"
#endif
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
#define CLOSE_GR "K"
#else
#define CLOSE_GR ""
#endif
#define START OPEN "X"
static struct nv_gsp_boot boot;
static pcie_device_t pci;
static uint32_t cfg[8], original[8], writes;
static uint64_t size_mask;
static int refuse_disable, refuse_restore;
static uint32_t regs, fn_regs[1024], vm_regs[1024], control[2049];
static uint64_t table[PT_PAGES * 512];
static _Alignas(4096) uint8_t host[CE_BYTES + 65536];
static unsigned live, map_count, fail_map, pauses, sequence;
static char steps[16], fail_stage, fail_cleanup;
static uint32_t original_low;

void printk(const char *fmt, ...) { (void)fmt; }
void arch_pause(void) { assert(++pauses <= 100000); }

static void bdf(uint8_t bus, uint8_t dev, uint8_t fn)
{
    assert(bus == 1 && dev == 2 && fn == 0);
}
uint16_t pcie_read16(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off)
{
    bdf(bus, dev, fn);
    assert(off == 4);
    return cfg[1];
}
uint32_t pcie_read32(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off)
{
    bdf(bus, dev, fn);
    assert(off == 0x14 || off == 0x18);
    if (cfg[off/4] == UINT32_MAX) {
        assert(!(cfg[1] & 6) && cfg[5] == UINT32_MAX && cfg[6] == UINT32_MAX);
        return off == 0x18 ? size_mask >> 32 : (uint32_t)size_mask | 12;
    }
    return cfg[off/4];
}
void pcie_write32(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off, uint32_t value)
{
    bdf(bus, dev, fn);
    assert(++writes <= 6);
    if (off == 4) {
        assert(value == (original[1] & ~6u) || value == original[1]);
        if (value & 2) {
            assert(cfg[5] == original[5] && cfg[6] == original[6]);
            if (refuse_restore) return;
        } else if (refuse_disable) return;
    } else {
        assert(!(cfg[1] & 6) && (off == 0x14 || off == 0x18));
        assert(value == UINT32_MAX || value == original[off/4]);
    }
    cfg[off/4] = value;
}

/* Exact CPU mappings. An attempt to map any part of the VRAM
 * data extent, even after a submission error, fails this test. */
static const struct { uint64_t pa; unsigned pages; void *ptr; } mappings[] = {
    {GPU_BASE + 0xb80000, 1, fn_regs},
    {GPU_BASE + 0xb83000, 1, vm_regs},
    {VIDEO_BASE + ROOT_PT, PT_PAGES, table},
    {VIDEO_BASE + INSTANCE, 2, control},
};
void *kva_map_mmio(uint64_t pa, uint32_t pages)
{
    assert(++map_count <= 4);
    for (unsigned i = 0; i < 4; ++i) {
        if (mappings[i].pa != pa) continue;
        assert(mappings[i].pages == pages && !(live & (1u << i)));
        if (i + 1 == fail_map) return NULL;
        live |= 1u << i;
        return mappings[i].ptr;
    }
    assert(0);
    return NULL;
}
void kva_unmap_keep_frames(void *ptr, uint64_t pages)
{
    for (unsigned i = 0; i < 4; ++i) {
        if (mappings[i].ptr != ptr) continue;
        assert((live & (1u << i)) && mappings[i].pages == pages);
        if (ptr == fn_regs || ptr == control)
            assert(fn_regs[0xf60/4] == original_low);
        live &= ~(1u << i);
        return;
    }
    assert(0);
}
static int stage(char id)
{
    unsigned expected = 15;
#ifdef CONFIG_NVIDIA_PERSISTENT
    /* The function and USERD windows survive, the page table and TLB
     * setup windows must be gone before the resident queue is drained. */
    if (nv_gsp_native_active()) expected = 9;
#endif
    assert(live == expected && !fn_regs[0xf60/4]);
    assert(sequence + 1 < sizeof(steps));
    steps[sequence++] = id;
    return id != fail_stage && id != fail_cleanup;
}
static void ids(struct nv_gsp_boot *b, volatile uint32_t *r, uint32_t c, uint32_t d, uint32_t s)
{
    assert(b == &boot && r == &regs && c == CLIENT && d == DEVICE && s == SPACE);
}
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
/* The real preparation and launch calls are covered by the compute tests.
 * Here a distinct object, token and mappings model the GR lifetime. */
static struct nv_gsp_compute *prepared;
int nv_gsp_compute_prepare(struct nv_gsp_boot *b, volatile uint32_t *r,
                           struct nv_gsp_compute *test, const struct nv_gsp_channel *copy,
                           struct nv_gsp_map *maps)
{
    ids(b, r, copy->client, copy->device, copy->vaspace);
    assert(copy->engine == 13 && !copy->token);
    if (!stage('P')) return 0;
    prepared = test;
    test->channel = (struct nv_gsp_channel){.gr = &test->gr, .engine = 1};
    for (unsigned i = 0; i < NV_GSP_COMPUTE_MAPS; i++)
        maps[i].va = NV_GSP_MMU_VA + COMPUTE_OFFSET + 65536ull * i;
    return 1;
}
int nv_gsp_compute_test(struct nv_gsp_boot *b, volatile uint32_t *r, struct nv_gsp_compute *test)
{
    assert(b == &boot && r == &regs && test == prepared && test->channel.gr == &test->gr);
    if (!stage('G')) return 0;
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    test->channel.token = 0x40000010;
#endif
    return 1;
}
#endif
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
static void check_compute(void)
{
    assert(prepared && prepared->channel.gr == &prepared->gr);
    assert(prepared->channel.engine == 1 && prepared->channel.token == 0x40000010);
}
int nv_gsp_compute_close(struct nv_gsp_boot *b, volatile uint32_t *r, struct nv_gsp_compute *test)
{
    assert(b == &boot && r == &regs && test == prepared);
    check_compute();
    test->channel.token = 0;
    return stage('K');
}
#else
static void check_compute(void) {}
#endif
int nv_gsp_mmu_build(volatile uint64_t *pt, uint64_t pa,
                     const struct nv_gsp_map *m, uint32_t count)
{
    assert(pt == table && pa == ROOT_PT);
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    assert(count == 15);
#else
    assert(count == 14);
#endif
    for (unsigned i = 2; i < count; i++)
        assert(m[i].va == NV_GSP_MMU_VA + COMPUTE_OFFSET + 65536ull * (i - 2));
#else
    assert(count == 2);
#endif
    assert(m[0].va == 0x1000000000ULL && m[0].pa == HOST_PA && m[0].sysmem == 1);
    assert(m[1].va == 0x1000000000ULL + CE_BYTES && m[1].pa == VIDEO_DATA && !m[1].sysmem);
    assert(m[0].bytes == CE_BYTES && m[1].bytes == VIDEO_BYTES);
    for (int i = 0; i < 2048; ++i) assert(control[i] == 0);
    return stage('B');
}
int nv_gsp_mmu_set(struct nv_gsp_boot *b, volatile uint32_t *r,
                   uint32_t c, uint32_t d, uint32_t s, uint64_t pa)
{
    ids(b, r, c, d, s);
    assert(pa == ROOT_PT);
    return stage('S');
}
int nv_gsp_mmu_flush(volatile uint32_t *vm, uint64_t pa)
{
    assert(vm == vm_regs && pa == ROOT_PT);
    return stage('F');
}
int nv_gsp_channel_open(struct nv_gsp_boot *b, volatile uint32_t *r, struct nv_gsp_channel *ch)
{
    check_compute();
    ids(b, r, ch->client, ch->device, ch->vaspace);
    assert(ch->engine == 13 && ch->runlist == 13 && ch->gpfifo_va == 0x1000000000ULL);
    assert(ch->instance_pa == INSTANCE && ch->userd_pa == INSTANCE + 4096);
    assert(ch->methods_pa == HOST_PA + CE_BYTES && ch->method_bytes == 16384 && !ch->token);
    if (!stage('O')) return 0;
    ch->token = TOKEN;
    return 1;
}
#ifdef CONFIG_NVIDIA_PERSISTENT
int nv_gsp_live_close(void)
{
    check_compute();
    assert(nv_gsp_native_active() && control[1024 + 0x8c/4] == 16);
    return stage('D');
}
void nv_gsp_live_counts(uint64_t *issued, uint64_t *retired, uint64_t *fences, uint64_t *bursts)
{
    assert(nv_gsp_native_active() && !strcmp(steps, START "D"));
    *issued = 1040;
    *retired = fail_stage == 'D' ? 1036 : 1040;
    *fences = *retired * 5;
    *bursts = *retired / 8;
    stage('A');
}
int nv_gsp_live_open(uint64_t bar0, volatile uint32_t *userd, uint32_t token,
                     uint8_t *ptr, uint64_t va, uint64_t video)
#else
int nv_gsp_submit_test(uint64_t bar0, volatile uint32_t *userd, uint32_t token,
                       uint8_t *ptr, uint64_t va, uint64_t video)
#endif
{
    assert(bar0 == GPU_BASE && userd == control + 1024 && token == TOKEN);
    check_compute();
    assert(ptr == host && va == 0x1000000000ULL && video == 0x1000000000ULL + CE_BYTES);
    return stage('X');
}
int nv_gsp_channel_close(struct nv_gsp_boot *b, volatile uint32_t *r, struct nv_gsp_channel *ch)
{
    check_compute();
    ids(b, r, ch->client, ch->device, ch->vaspace);
    assert(ch->token == TOKEN);
    ch->token = 0;
    return stage('C');
}
int nv_gsp_mmu_unset(struct nv_gsp_boot *b, volatile uint32_t *r,
                     uint32_t c, uint32_t d, uint32_t s)
{
    ids(b, r, c, d, s);
    return stage('U');
}

static void reset(void)
{
    assert(!live);
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
    prepared = NULL;
#endif
    memset(&boot, 0, sizeof(boot));
    boot.vram_mib = 12227;
    boot.engine = 13; boot.runlist = 13; boot.method_bytes = 16384;
    boot.host = host; boot.host_pa = HOST_PA;
    boot.info.count = 1;
    boot.info.regions[0].base = VIDEO_DATA;
    boot.info.regions[0].size = VIDEO_BYTES + (PT_EXTENTS + 1) * 65536;
    pci = (pcie_device_t){.bus = 1, .dev = 2, .bar = {GPU_BASE, VIDEO_BASE}};
    cfg[1] = 0x146; cfg[5] = 12; cfg[6] = VIDEO_BASE >> 32;
    memcpy(original, cfg, sizeof(cfg));
    size_mask = -VIDEO_SIZE;
    refuse_disable = refuse_restore = 0;
    map_count = fail_map = writes = pauses = sequence = fail_stage = fail_cleanup = 0;
    memset(steps, 0, sizeof(steps));
    memset(control, 0xa5, sizeof(control));
    fn_regs[0xf60/4] = 0xedf90200;
}
static void probe(int expected)
{
    assert(nv_gsp_native_probe(&boot, &pci, original[1]) == expected);
    if (!refuse_restore) assert(!memcmp(cfg, original, sizeof(cfg)));
    if (expected) {
        assert(writes == 6 && boot.bar0 == GPU_BASE && boot.bar1 == VIDEO_BASE &&
               boot.bar1_bytes == VIDEO_SIZE);
    } else {
        assert(!boot.bar0 && !boot.bar1 && !boot.bar1_bytes);
    }
}
static void check(char fault, const char *order)
{
    fail_stage = fault;
    original_low = fn_regs[0xf60/4];
#ifdef CONFIG_NVIDIA_PERSISTENT
    assert(!nv_gsp_native_active() && !nv_gsp_native_close(&boot, &regs));
    struct nv_gsp_boot duplicate = boot;
#endif
    int ok = nv_gsp_native_copy(&boot, &regs, CLIENT, DEVICE, SPACE);
#ifdef CONFIG_NVIDIA_PERSISTENT
    assert(ok == !strncmp(order, START "D", sizeof(START)));
    assert(nv_gsp_native_active() == ok);
    if (ok) {
        assert(!strcmp(steps, START) && live == 9 && !fn_regs[0xf60/4]);
        check_compute();
        /* A second request gets a fresh pool, so the rejection cannot
         * be attributed to resource exhaustion from the first request. */
        struct nv_gsp_info pool = duplicate.info;
        control[1024 + 0x8c/4] = 16;
        assert(!nv_gsp_native_copy(&duplicate, &regs, CLIENT, DEVICE, SPACE));
        assert(!memcmp(&pool, &duplicate.info, sizeof(pool)) && map_count == 4);
        assert(nv_gsp_native_active() && live == 9);
        check_compute();
        assert(nv_gsp_native_close(&boot, &regs) == !fault);
    }
    assert(!nv_gsp_native_active() && !nv_gsp_native_close(&boot, &regs));
#else
    assert(ok == (!fault && !strcmp(order,"BSFOXCU")));
#endif
    assert(!strcmp(order, steps) && !live && control[2048] == 0xa5a5a5a5);
    assert(original_low == fn_regs[0xf60/4]);
    if (!map_count) assert(!*order);
    if (!*order) assert(control[0] == 0xa5a5a5a5);
}
int main(void)
{
#ifdef CONFIG_NVIDIA_PERSISTENT
    reset(); probe(1); check(0, START "DAC" CLOSE_GR "U"); assert(map_count == 4);
    reset(); probe(1); check('D', START "DAC" CLOSE_GR "U");
    reset(); probe(1); check('C', START "DAC" CLOSE_GR);
    reset(); probe(1); check('U', START "DAC" CLOSE_GR "U");
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
    reset(); probe(1); check('P', "P");
    reset(); probe(1); check('G', "PBSFG");
#endif
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    /* Never detach the directory after either close fails. Also cover
     * simultaneous open and cleanup failures before the worker starts. */
    reset(); probe(1); check('K', START "DACK");
    reset(); probe(1); fail_cleanup = 'K'; check('C', START "DACK");
    reset(); probe(1); fail_cleanup = 'K'; check('O', OPEN "K");
    reset(); probe(1); fail_cleanup = 'K'; check('X', START "CK");
    reset(); probe(1); fail_cleanup = 'C'; check('X', START "CK");
#endif
#else
    reset(); probe(1); check(0, "BSFOXCU"); assert(map_count == 4);
    reset(); probe(1); check('C', "BSFOXC");
    reset(); probe(1); check('U', "BSFOXCU");
#endif
    reset(); original[1] = cfg[1] = 0x142; probe(1);
    reset(); original[5] = cfg[5] = 4; probe(0); assert(!writes);
    reset(); pci.bar[1] += 1ull << 32; probe(0); assert(!writes);
    reset(); refuse_disable = 1; probe(0); assert(writes == 2);
    reset(); refuse_restore = 1; probe(0);
    reset(); size_mask = 0; probe(0);
    reset(); size_mask = -(1ull << 28); probe(0);
    reset(); size_mask = -(3ull << 33); probe(0);
    reset(); original[6] = cfg[6] += 1; pci.bar[1] += 1ull << 32; probe(0);
    for (unsigned i = 1; i <= 4; ++i) {
        reset(); probe(1); fail_map = i; check(0,"");
    }
    reset(); probe(1); fn_regs[0xf60/4] = 1; check(0,"");
    reset(); probe(1); fn_regs[0xf60/4] = 0xbadf4100; check(0,"");
    reset(); probe(1); boot.info.regions[0].size--; check(0,""); assert(!map_count);
    reset(); probe(1); boot.bar1_bytes = ROOT_PT; check(0,""); assert(!map_count);
    reset(); probe(1); boot.bar1_bytes = ROOT_PT + 65536; check(0,""); assert(!map_count);
    reset(); probe(1); boot.method_bytes = 65537; check(0,""); assert(!map_count);
    reset(); probe(1); boot.host_pa += 1; check(0,""); assert(!map_count);
    reset(); probe(1); boot.host_pa = (1ull << 40) - 65536; check(0,""); assert(!map_count);
    reset(); probe(1); check('B', PREPARE "B");
    reset(); probe(1); check('S', PREPARE "BS");
    reset(); probe(1); check('F', PREPARE "BSFU");
    reset(); probe(1); check('O', OPEN CLOSE_GR);
    reset(); probe(1); check('X', START "C" CLOSE_GR "U");
}
"""

kernel = ROOT / "kernel"
profiles = ["-DCONFIG_NVIDIA_PERSISTENT", "-DCONFIG_NVIDIA_COMPUTE_TEST", "-DCONFIG_NVIDIA_COMPUTE_LIVE",
            "-DCONFIG_NVIDIA_TENSOR_TEST", "-DCONFIG_NVIDIA_INFERENCE"]
for count in range(len(profiles) + 1):
    run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
               "-DCONFIG_NVIDIA_GSP_TEST", "-DCONFIG_NVIDIA_NATIVE_COPY_TEST", *profiles[:count],
               f"-I{kernel / 'drivers'}", f"-I{kernel / 'core'}", f"-I{kernel / 'mm'}",
               f"-I{kernel / 'arch/x86_64'}", str(kernel / "drivers/nvidia/gsp_info.c"))
print("GB205 BAR probe, map isolation, boot and persistent copy/compute lifetimes and drain passed")
