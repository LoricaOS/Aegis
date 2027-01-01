#!/usr/bin/env python3
"""Check the GB205 MMU v3 boot table, R570 controls and per-root invalidation."""
from c_source import ROOT, run_host_c


HARNESS = r"""
#include <stdint.h>
#include <assert.h>
#include <string.h>
#define ARCH_H
uint64_t arch_clock_mono_ns(void);
void arch_pause(void);
#include "nvidia/gsp_mmu.c"

#define ROOT_PA 0x2e7cf0000ULL
#define RAM_PA  0x1e5010000ULL
#define FB_PA   0x2ea000000ULL
#define BASE_VA 0x1000000000ULL

#ifdef CONFIG_NVIDIA_INFERENCE
enum { leaves = 4008, pd0_pages = 16 };
#elif defined(CONFIG_NVIDIA_COMPUTE_TEST)
enum { leaves = 256, pd0_pages = 1 };
#else
enum { leaves = 16, pd0_pages = 1 };
#endif
enum { pages = leaves * 512, leaf = (4 + pd0_pages) * 512, words = leaf + pages };
_Static_assert(NV_GSP_MMU_BYTES == words * 8 && NV_GSP_MMU_VA == BASE_VA, "directory");
_Static_assert(NV_GSP_MMU_WINDOW_BYTES == pages * 4096ull, "mapping window");
static uint64_t mem[words + 2], snapshot[words + 2];
static uint64_t *const pt = mem + 1;
static const struct nv_gsp_map plan[] = {
    {BASE_VA, RAM_PA, 65536, 1},
    {BASE_VA + 65536, FB_PA, 65536, 0},
};

static void tables(void)
{
    memset(mem, 0x5a, sizeof(mem));
    assert(nv_gsp_mmu_build(pt, ROOT_PA, plan, 2));
    assert(mem[0] == 0x5a5a5a5a5a5a5a5aULL && mem[words + 1] == mem[0]);
    /* Independent physical image for this window. PD1 entry 128 covers
     * 64 GiB. PD0 small tables use the second word in each 16-byte pair. */
    static uint64_t expected[words];
    expected[0] = 0x2e7cf1012ULL;
    expected[512] = 0x2e7cf2012ULL;
    expected[1024] = 0x2e7cf3012ULL;
    expected[1536 + 128] = 0x2e7cf4012ULL;
    const uint64_t leaf_pa = ROOT_PA + leaf * 8;
    expected[2048 + 1] = leaf_pa + 0x12;
    for (uint32_t i = 0; i < 16; i++) {
        expected[leaf + i] = RAM_PA + 4096 * i + 0x68d;
        expected[leaf + 16 + i] = FB_PA + 4096 * i + 0x681;
    }
    assert(!memcmp(pt, expected, sizeof(expected)));

    /* One range must populate every PTE through the final PD0 slot. */
    const struct nv_gsp_map full = {BASE_VA, RAM_PA, pages * 4096ull, 1};
    assert(nv_gsp_mmu_build(pt, ROOT_PA, &full, 1));
    for (unsigned i = 0; i < pd0_pages; ++i)
        expected[1536 + 128 + i] = 0x2e7cf4012ULL + 4096*i;
    for (unsigned i = 0; i < leaves; ++i)
        expected[2048 + 2*i + 1] = leaf_pa + 0x12 + 4096*i;
    for (unsigned i = 0; i < pages; ++i)
        expected[leaf + i] = RAM_PA + 4096ull*i + 0x68d;
    assert(!memcmp(pt, expected, sizeof(expected)));

#ifdef CONFIG_NVIDIA_INFERENCE
    /* The copy queue precedes a single VRAM allocation. The 4 GiB
     * boundary lies inside the FP16 weight mapping. */
    const uint64_t bytes = 7776ull << 20, host = 640 * 1024;
    struct nv_gsp_map device[] = {
        {BASE_VA, RAM_PA, host, 1},
        {BASE_VA + host, ROOT_PA - 65536 - bytes, bytes, 0},
        {BASE_VA + (7792ull << 20), RAM_PA + host + 65536, 65536, 1},
    };
    assert(nv_gsp_mmu_build(pt, ROOT_PA, device, 3));
    for (unsigned i = 0; i < host / 4096; ++i)
        assert(pt[leaf + i] == RAM_PA + 4096ull*i + 0x68d);
    for (unsigned i = 0; i < bytes / 4096; ++i)
        assert(pt[leaf + host / 4096 + i] == device[1].pa + 4096ull*i + 0x681);
    assert(!pt[leaf + (host + bytes) / 4096]);
    assert(pt[leaf + 7792 * 256] == RAM_PA + host + 65536 + 0x68d);

    /* A second mapping cannot alias the tail even above 4 GiB. */
    device[2].sysmem = 0;
    device[2].pa = device[1].pa + (4ull << 30);
    assert(!nv_gsp_mmu_build(pt, ROOT_PA, device, 3));
    device[1].pa = (1ull << 40) - bytes;
    assert(nv_gsp_mmu_build(pt, ROOT_PA, device, 2));
    assert(pt[leaf + (host + bytes) / 4096 - 1] == (1ull << 40) - 4096 + 0x681);
    device[1].pa += 4096;
    assert(!nv_gsp_mmu_build(pt, ROOT_PA, device, 2));
#endif

    /* Rebuild a sparse directory in the same memory. Cross the 2 MiB
     * and 4 MiB boundaries in one extent. Leave a hole in the first
     * and third leaves and entirely unmapped leaves before the last.
     * Identical numeric offsets in RAM and VRAM are independent. */
    struct nv_gsp_map edges[] = {
        {BASE_VA + (pages - 1) * 4096ull, FB_PA, 4096, 0},
        {BASE_VA + 511 * 4096, 0x200000000ULL, 514 * 4096, 0},
        {BASE_VA, FB_PA, 4096, 1}
    };
    assert(nv_gsp_mmu_build(pt, ROOT_PA, edges, 3));
    memset(expected + 1536, 0, (words - 1536) * 8);
    expected[1536 + 128] = 0x2e7cf4012ULL;
    expected[1536 + 128 + pd0_pages - 1] = 0x2e7cf4012ULL + 4096*(pd0_pages - 1);
    expected[2048 + 1] = leaf_pa + 0x12;
    expected[2048 + 3] = leaf_pa + 0x1012;
    expected[2048 + 5] = leaf_pa + 0x2012;
    expected[2048 + 2*leaves - 1] = leaf_pa + 0x12 + (leaves - 1) * 4096;
    expected[leaf] = FB_PA + 0x68d;
    expected[leaf + pages - 1] = FB_PA + 0x681;
    for (unsigned i = 0; i < 514; ++i)
        expected[leaf + 511 + i] = 0x200000681ULL + 4096*i;
    assert(!memcmp(pt, expected, sizeof(expected)));
    assert(mem[0] == 0x5a5a5a5a5a5a5a5aULL && mem[words + 1] == mem[0]);

    memcpy(snapshot, mem, sizeof(mem));
    struct nv_gsp_map bad[] = {
        {BASE_VA - 4096, FB_PA, 4096, 0},
        {BASE_VA + 4096, FB_PA, 4096, 0}, /* overlaps first VA */
        {BASE_VA + (pages - 1) * 4096ull, FB_PA, 8192, 0},
        {BASE_VA + pages * 4096ull, FB_PA, 4096, 0},
        {BASE_VA + 65536, FB_PA, UINT64_MAX - 4095, 0},
        {BASE_VA + 65536, FB_PA, (12ull << 30) + 4096, 0},
        {BASE_VA + 65536, FB_PA, 4096, 2},
        {BASE_VA + 65536, FB_PA, 4095, 0},
        {BASE_VA + 65536, FB_PA, 0, 0},
        {BASE_VA + 65536, FB_PA + 1, 4096, 0},
        {BASE_VA + 65536, RAM_PA + 4096, 4096, 1}, /* overlapping RAM */
        {BASE_VA + 65536, ROOT_PA - 4096, 8192, 0}, /* aliases directory */
        {BASE_VA + 65536, ROOT_PA + 20480, 4096, 0},
        {BASE_VA + 65536, ROOT_PA + (words - 512) * 8, 4096, 0}, /* aliases last leaf */
        {BASE_VA + 65536, (1ULL << 40) - 4096, 8192, 1},
        {BASE_VA + 65536, UINT64_MAX - 4095, 4096, 0},
        {UINT64_MAX - 4095, FB_PA, 4096, 0},
    };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
        struct nv_gsp_map maps[] = {plan[0], bad[i]};
        assert(!nv_gsp_mmu_build(pt, ROOT_PA, maps, 2));
    }
    assert(!nv_gsp_mmu_build(pt, 0, plan, 2));
    assert(!nv_gsp_mmu_build(pt, ROOT_PA + 1, plan, 2));
    assert(!nv_gsp_mmu_build(pt, (1ULL << 40) - (words - 512) * 8, plan, 2));
    assert(!nv_gsp_mmu_build(pt, ROOT_PA, plan, pages + 1));
    assert(!nv_gsp_mmu_build(pt, ROOT_PA, plan, 0));
    assert(!nv_gsp_mmu_build(pt, ROOT_PA, NULL, 2));
    assert(!nv_gsp_mmu_build(NULL, ROOT_PA, plan, 2));
    assert(!memcmp(mem, snapshot, sizeof(mem)));
}

static struct nv_gsp_boot boot = {.vram_mib = 12227};
static uint32_t regs, page[1024];
static unsigned rpc_count, count, behaviour;
static int fault;
static uint64_t ns;
void printk(const char *fmt, ...) { (void)fmt; }
int nv_gsp_call(struct nv_gsp_boot *b, volatile uint32_t *r, uint32_t op,
                void *payload, uint32_t size, uint32_t *reply)
{
    const uint32_t set[] = {0xc1e00004, 0xcf000001, 0x801813, 0, 32, 0,
                             0xe7cf0000, 2, 2, 0, 0xcf000003, 0, 0, 0};
    const uint32_t unset[] = {0xc1e00004, 0xcf000001, 0x801814, 0, 8, 0, 0xcf000003, 0};
    assert(b == &boot && r == &regs && op == 0x4c);
    if (rpc_count++ % 2 == 0) assert(size == sizeof(set) && !memcmp(set, payload, size));
    else assert(size == sizeof(unset) && !memcmp(unset, payload, size));
    *reply = size;
    if (fault == -1) return 0;
    if (fault == -2) *reply -= 4;
    if (fault >= 0) ((uint8_t *)payload)[fault * 4] ^= 1;
    return 1;
}

static void controls(void)
{
    const uint32_t c = 0xc1e00004, d = 0xcf000001, s = 0xcf000003;
    assert(!nv_gsp_mmu_set(&boot, &regs, c, d, s, 0));
    assert(!nv_gsp_mmu_set(&boot, &regs, c, d, s, (12227ULL << 20) - (words - 512) * 8));
    assert(!nv_gsp_mmu_set(&boot, &regs, c, d, d, ROOT_PA));
    assert(!nv_gsp_mmu_unset(&boot, &regs, c, d, 0));
    assert(!rpc_count);
    for (fault = -3; fault < 6; fault++) {
        assert(nv_gsp_mmu_set(&boot, &regs, c, d, s, ROOT_PA) == (fault == -3));
        assert(nv_gsp_mmu_unset(&boot, &regs, c, d, s) == (fault == -3));
    }
    assert(rpc_count == 18);
}

uint64_t arch_clock_mono_ns(void) { return ns; }
void arch_pause(void)
{
    assert(page[40] == 0x2e7cf00 && !page[41] && page[44] == 0x80000001);
    assert(++count <= 8);
    ns += 250000000;
    if (count == 3) {
        if (!behaviour) page[44] = 1;
        if (behaviour == 2) page[44] = 0xbadf4100;
    }
}
static void flush(void)
{
    page[44] = 0x80000000;
    assert(!nv_gsp_mmu_flush(page, ROOT_PA) && !page[40] && !count);
    for (behaviour = 0; behaviour < 3; ++behaviour) {
        ns = count = 0;
        memset(page, 0, sizeof(page));
        page[41] = UINT32_MAX;
        assert(nv_gsp_mmu_flush(page, ROOT_PA) == !behaviour);
        assert(count == (behaviour == 1 ? 8 : 3));
        for (unsigned i = 0; i < 1024; i++)
            if (i != 40 && i != 44) assert(!page[i]);
    }
}
int main(void) { tables(); controls(); flush(); }
"""
kernel = ROOT / "kernel"
compute = ["-DCONFIG_NVIDIA_COMPUTE_TEST=1"]
for profile in ([], compute, [*compute, "-DCONFIG_NVIDIA_INFERENCE=1"]):
    run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
               "-DCONFIG_NVIDIA_GSP_TEST=1", *profile, f"-I{kernel / 'drivers'}",
               f"-I{kernel / 'core'}", f"-I{kernel / 'arch/x86_64'}")
print("GB205 32/512/8016 MiB MMU v3 tables, aperture bounds, directory controls and TLB flush passed")
