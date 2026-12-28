/* GB205 guest-owned copy. CPU BAR1 access is restricted to
 * fresh page tables, GR contexts, channel instances and USERD. Only CE uses
 * the test data in VRAM. All allocations outlive the channel and VA space. */
#include "gsp_native.h"
#include "gsp_channel.h"
#include "gsp_mmu.h"
#include "gsp_submit.h"
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
#include "gsp_compute.h"
static struct nv_gsp_compute compute;
#endif
#ifdef CONFIG_NVIDIA_PERSISTENT
#include "gsp_live.h"
#endif
#include "kva.h"
#include "printk.h"
#include "arch.h"
#include <stddef.h>

#define BAR1_LOW       0x14u
#define BAR1_HIGH      0x18u
#define FUNCTION_PAGE  0xb80000u
#define FUNC_BAR1      (0xf60u / 4)
#define MMU_PAGE       0xb83000u
#define EXTENT         65536u
#define TABLE_BYTES    ((NV_GSP_MMU_BYTES + EXTENT - 1) & ~(EXTENT - 1))

_Static_assert(NV_GSP_VRAM_BYTES + NV_CE_HOST_BYTES <= NV_GSP_MMU_WINDOW_BYTES,
               "host and device memory must fit in the GPU VA window");

/* Size the 64-bit prefetchable aperture with memory decoding off. Do not
 * infer its length from the amount of installed RAM or the host PCI map. */
int nv_gsp_native_probe(struct nv_gsp_boot *b, const pcie_device_t *gpu, uint16_t command)
{
    if (!b || !gpu || !gpu->bar[0] || !gpu->bar[1] || !b->vram_mib ||
        command == UINT16_MAX || !(command & 2))
        return 0;
    uint8_t bus = gpu->bus, dev = gpu->dev, fn = gpu->fn;
    uint32_t lo = pcie_read32(bus, dev, fn, BAR1_LOW);
    uint32_t hi = pcie_read32(bus, dev, fn, BAR1_HIGH);
    if ((lo & 15) != 12 || (((uint64_t)hi << 32) | (lo & ~15u)) != gpu->bar[1])
        return 0;

    uint16_t disabled = command & ~6u;
    pcie_write32(bus, dev, fn, 4, disabled);
    uint64_t mask = 0;
    if (pcie_read16(bus, dev, fn, 4) == disabled) {
        pcie_write32(bus, dev, fn, BAR1_LOW, UINT32_MAX);
        pcie_write32(bus, dev, fn, BAR1_HIGH, UINT32_MAX);
        mask = pcie_read32(bus, dev, fn, BAR1_LOW) & ~15u;
        mask |= (uint64_t)pcie_read32(bus, dev, fn, BAR1_HIGH) << 32;
        pcie_write32(bus, dev, fn, BAR1_HIGH, hi);
        pcie_write32(bus, dev, fn, BAR1_LOW, lo);
    }
    pcie_write32(bus, dev, fn, 4, command);
    uint64_t size = ~mask + 1;
    printk("[NV-GSP] native BAR1 bytes=%lu\n", (unsigned long)size);
    if (pcie_read16(bus, dev, fn, 4) != command || pcie_read32(bus, dev, fn, BAR1_LOW) != lo ||
        pcie_read32(bus, dev, fn, BAR1_HIGH) != hi || (size & (size - 1)) ||
        size < ((uint64_t)b->vram_mib << 20) || (gpu->bar[1] & (size - 1)) ||
        gpu->bar[1] > UINT64_MAX - size || gpu->bar[0] > UINT64_MAX - 0x4000000)
        return 0;
    b->bar0 = gpu->bar[0];
    b->bar1 = gpu->bar[1];
    b->bar1_bytes = size;
    return 1;
}

/* R570 dev_vm.h FUNC_BAR1_BLOCK_LOW_ADDR. GB205 exposes this per-function
 * control. The older PBUS register is unavailable on the assigned card.
 * The two read-only low bits report pending and outstanding accesses. */
static int set_bar(volatile uint32_t *func, uint32_t low)
{
    func[FUNC_BAR1] = low;
    for (unsigned i = 0; i < 100000; i++) {
        if (func[FUNC_BAR1] == low)
            return 1;
        arch_pause();
    }
    return 0;
}

/* Keep the aperture in physical mode while USERD is in use. The table
 * and invalidation mappings are needed only when building the directory. */
static void release_controls(volatile uint32_t *func, volatile uint32_t *control)
{
    if (control) kva_unmap_keep_frames((void *)control, 2);
    if (func) kva_unmap_keep_frames((void *)func, 1);
}

#ifdef CONFIG_NVIDIA_PERSISTENT
static struct {
    struct nv_gsp_channel channel;
    volatile uint32_t *func, *control;
    uint32_t original;
} active;

int nv_gsp_native_active(void)
{
    return active.control != NULL;
}

int nv_gsp_native_close(struct nv_gsp_boot *b, volatile uint32_t *regs)
{
    if (!nv_gsp_native_active())
        return 0;
    struct nv_gsp_channel *ch = &active.channel;
    int ok = nv_gsp_live_close();
    uint64_t issued, retired, fences, bursts;
    nv_gsp_live_counts(&issued, &retired, &fences, &bursts);
    printk("[NV-GSP] live %s bursts=%lu issued=%lu retired=%lu fences=%lu bytes=%lu\n",
           ok ? "drained" : "incomplete", (unsigned long)bursts, (unsigned long)issued,
           (unsigned long)retired, (unsigned long)fences,
           (unsigned long)bursts * NV_GSP_LIVE_BYTES);
    /* Never detach the directory underneath a potentially running channel.
     * The enclosing RM client is still released after an error. */
    int closed = nv_gsp_channel_close(b, regs, ch);
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    if (!nv_gsp_compute_close(b, regs, &compute))
        closed = 0;
#endif
    if (!closed || !nv_gsp_mmu_unset(b, regs, ch->client, ch->device, ch->vaspace))
        ok = 0;
    if (!set_bar(active.func, active.original))
        ok = 0;
    release_controls(active.func, active.control);
    active.control = NULL;
    printk("[NV-GSP] native copy teardown %s\n", ok ? "verified" : "unconfirmed");
    return ok;
}
#endif

static int run(struct nv_gsp_boot *b, volatile uint32_t *regs,
               struct nv_gsp_channel *ch, uint64_t pt, uint64_t data,
               volatile uint64_t *table, volatile uint32_t *control, volatile uint32_t *vm)
{
    /* No mappings of instance memory, page tables, method storage or
     * firmware in the engine's VA space. The host page is coherent RAM. */
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
    struct nv_gsp_map maps[2 + NV_GSP_COMPUTE_MAPS] = {
#else
    const struct nv_gsp_map maps[2] = {
#endif
        { NV_GSP_MMU_VA, b->host_pa, NV_CE_HOST_BYTES, 1 },
        { NV_GSP_MMU_VA + NV_CE_HOST_BYTES, data, NV_GSP_VRAM_BYTES, 0 },
    };
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
    if (!nv_gsp_compute_prepare(b, regs, &compute, ch, maps + 2))
        return 0;
#endif
    volatile uint32_t *userd = control + NV_GSP_PAGE / 4;
    for (unsigned i = 0; i < 2 * NV_GSP_PAGE / 4; ++i)
        control[i] = 0;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (control[0] || userd[0x8c / 4] ||
        !nv_gsp_mmu_build(table, pt, maps, sizeof(maps) / sizeof(maps[0]))) {
        printk("[NV-GSP] native VRAM setup failed\n");
        return 0;
    }
    printk("[NV-GSP] native tables ready host=%lu video=%lu directory=%lu instance=%lu\n",
           (unsigned long)b->host_pa, (unsigned long)data, (unsigned long)pt,
           (unsigned long)ch->instance_pa);
    if (!nv_gsp_mmu_set(b, regs, ch->client, ch->device, ch->vaspace, pt))
        return 0;
    int copied = 0;
    if (!nv_gsp_mmu_flush(vm, pt)) {
        printk("[NV-GSP] native MMU invalidation failed status=%08x\n", vm[0xb0 / 4]);
    } else {
        /* A partial open may have left an object in firmware. The parent
         * client teardown is the recovery path for an uncertain channel. */
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
        if (!nv_gsp_compute_test(b, regs, &compute))
            return 0;
#endif
        if (!nv_gsp_channel_open(b, regs, ch)) {
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
            nv_gsp_compute_close(b, regs, &compute);
#endif
            return 0;
        }
#ifdef CONFIG_NVIDIA_PERSISTENT
        if (nv_gsp_live_open(b->bar0, userd, ch->token, b->host, maps[0].va, maps[1].va))
            return 1;
#else
        copied = nv_gsp_submit_test(b->bar0, userd, ch->token, b->host, maps[0].va, maps[1].va);
#endif
        /* Never detach a directory while its channel could be running. */
        int closed = nv_gsp_channel_close(b, regs, ch);
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
        if (!nv_gsp_compute_close(b, regs, &compute))
            closed = 0;
#endif
        if (!closed)
            return 0;
    }
    return nv_gsp_mmu_unset(b, regs, ch->client, ch->device, ch->vaspace) && copied;
}

int nv_gsp_native_copy(struct nv_gsp_boot *b, volatile uint32_t *regs,
                       uint32_t client, uint32_t device, uint32_t space)
{
#ifdef CONFIG_NVIDIA_PERSISTENT
    if (nv_gsp_native_active())
        return 0;
#endif
    if (!b || !regs || !b->bar0 || !b->bar1 || !b->host || !b->host_pa ||
        ((b->host_pa | (uintptr_t)b->host) & (NV_GSP_PAGE - 1)) ||
        b->host_pa > (1ULL << 40) - NV_CE_HOST_BYTES - EXTENT || !b->engine || !b->method_bytes ||
        b->method_bytes != 16384 || b->bar1_bytes < NV_GSP_VRAM_BYTES)
        return 0;
    uint64_t pt = nv_gsp_reserve(&b->info, TABLE_BYTES);
    uint64_t instance = nv_gsp_reserve_64k(&b->info);
    uint64_t data = nv_gsp_reserve(&b->info, NV_GSP_VRAM_BYTES);
    if (!pt || !instance || !data || pt > b->bar1_bytes - TABLE_BYTES ||
        instance > b->bar1_bytes - EXTENT || data > b->bar1_bytes - NV_GSP_VRAM_BYTES)
        return 0;
    struct nv_gsp_channel ch = {
        .client = client, .device = device, .vaspace = space,
        .gpfifo_va = NV_GSP_MMU_VA, .instance_pa = instance,
        .userd_pa = instance + NV_GSP_PAGE, .methods_pa = b->host_pa + NV_CE_HOST_BYTES,
        .method_bytes = b->method_bytes, .engine = b->engine, .runlist = b->runlist,
    };
    volatile uint32_t *func = kva_map_mmio(b->bar0 + FUNCTION_PAGE, 1);
    volatile uint32_t *vm = kva_map_mmio(b->bar0 + MMU_PAGE, 1);
    volatile uint64_t *table = kva_map_mmio(b->bar1 + pt, NV_GSP_MMU_BYTES / NV_GSP_PAGE);
    volatile uint32_t *control = kva_map_mmio(b->bar1 + instance, 2);
    int ok = 0, retain = 0;
    if (func && vm && table && control) {
        uint32_t low = func[FUNC_BAR1];
        printk("[NV-GSP] BAR1 function=%08x\n", low);
        if (low != UINT32_MAX && (low >> 16) != 0xbadf && !(low & 3)) {
            if (set_bar(func, 0))
                ok = run(b, regs, &ch, pt, data, table, control, vm);
            else
                printk("[NV-GSP] BAR1 physical mode unconfirmed %08x\n", func[FUNC_BAR1]);
#ifdef CONFIG_NVIDIA_PERSISTENT
            if (ok) {
                active.channel = ch;
                active.func = func;
                active.control = control;
                active.original = low;
                retain = 1;
            }
#endif
            if (!retain && !set_bar(func, low))
                ok = 0;
        }
    }
    if (table) kva_unmap_keep_frames((void *)table, NV_GSP_MMU_BYTES / NV_GSP_PAGE);
    if (vm) kva_unmap_keep_frames((void *)vm, 1);
    if (retain)
        return 1;
    release_controls(func, control);
    printk("[NV-GSP] native copy teardown %s\n", ok ? "verified" : "unconfirmed");
    return ok;
}
