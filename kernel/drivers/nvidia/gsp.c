/* The fourth Limine module is optional. Release it immediately unless the
 * isolated test has given its physical addresses to the device. */
#include "gsp.h"
#ifdef CONFIG_NVIDIA_PERSISTENT
#include "gsp_native.h"
#endif
#include "fsp.h"
#include "arch.h"
#include "kva.h"
#include "pmm.h"
#include "printk.h"
#include <stddef.h>

static int stage(const pcie_device_t *gpu, int framebuffer, void *data,
                 uint64_t pa, uint64_t bytes)
{
    struct nv_firmware fw;
    if (!nv_firmware_parse(data, bytes, &fw)) {
        printk("[NV-GSP] rejected firmware bundle\n");
        return 0;
    }
    printk("[NV-GSP] 570.144 FMC=%u loader=%u GSP=%u bytes\n",
           fw.fmc.size, fw.bootloader.size, fw.gsp.size);
    if (!gpu) {
        printk("[NV-GSP] no GB205, releasing module\n");
        return 0;
    }
    struct nv_preflight state;
    if (!gb205_preflight(gpu->bar[0], &state))
        return 0;
    uint32_t sub = pcie_read32(gpu->bus, gpu->dev, gpu->fn, 0x2c);
    uint8_t rev = pcie_read8(gpu->bus, gpu->dev, gpu->fn, 8);
    /* The scheduled firmware service keeps pointers into this object. */
    static struct nv_gsp_boot boot;
    if (!nv_gsp_prepare(&boot, gpu, sub, rev, data, pa, &fw)) {
        printk("[NV-GSP] invalid DMA layout\n");
        return 0;
    }
    printk("[NV-GSP] radix pages=%u queue slots=%u pending=%u\n",
           fw.gsp.size / NV_GSP_PAGE, NV_GSP_SLOTS, boot.commands->write);
#ifdef CONFIG_NVIDIA_GSP_TEST
    boot.vram_mib = state.vram_mib;
    if (!framebuffer && rev != 0xff && sub != UINT32_MAX)
        return nv_gsp_boot_test(gpu, &boot);
#else
    (void)framebuffer;
#endif
    printk("[NV-GSP] staging only, firmware display preserved\n");
    return 0;
}

#ifdef CONFIG_NVIDIA_PERSISTENT
static void *module_mapping;

void nv_gsp_unmap_module(void)
{
    if (module_mapping) {
        kva_unmap_keep_frames(module_mapping, NV_FIRMWARE_BYTES / PAGE_SIZE);
        module_mapping = NULL;
    }
}
#endif

void nv_gsp_init(const pcie_device_t *gpu, int framebuffer)
{
    uint64_t pa, bytes;
#ifdef CONFIG_NVIDIA_PERSISTENT
    if (module_mapping)
        return;
#endif
    arch_get_module4(&pa, &bytes);
    if (!pa || !bytes)
        return;
    void *data = bytes == NV_FIRMWARE_BYTES ? kva_map_phys_pages(pa, bytes / PAGE_SIZE) : NULL;
    if (data) {
        int pinned = stage(gpu, framebuffer, data, pa, bytes);
#ifdef CONFIG_NVIDIA_PERSISTENT
        if (pinned && nv_gsp_native_active())
            module_mapping = data;
        else
#endif
            kva_unmap_keep_frames(data, bytes / PAGE_SIZE);
        if (pinned) {
            printk("[NV-GSP] DMA pages pinned until VM teardown\n");
            return;
        }
    } else {
        printk("[NV-GSP] invalid module size or mapping failure\n");
    }
    uint64_t count = pmm_unreserve_region(pa, bytes);
    printk("[NV-GSP] released %lu module pages\n", (unsigned long)count);
}
