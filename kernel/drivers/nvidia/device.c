/* NVIDIA boot adapter. PCI discovery, chip identification and the GPU timer
 * are independent of which display engine is driving the monitor. */
#include "nv.h"
#ifdef CONFIG_NVIDIA_FIRMWARE
#include "gsp.h"
#endif
#include "fb.h"
#include "kva.h"
#include "pcie.h"
#include "printk.h"
#include "spinlock.h"
#include "virtio_gpu.h"
#include <stddef.h>

#define PCI_COMMAND_MEMORY 2u
#define GB205_CHIPSET      0x1b5u
#define PTIMER_BASE        0x9000u
#define PTIMER_TIME_0      0x400u
#define PTIMER_TIME_1      0x410u

static struct nv_device nv;
static spinlock_t sample_lock = SPINLOCK_INIT;

static int timer_read(volatile uint32_t *timer, uint64_t *value)
{
    /* The low word can wrap between PCIe reads. Never spin on a stopped
     * clock or a device returning an invalid register pattern. */
    for (int i = 0; i < 3; ++i) {
        uint32_t hi = nv_rd(timer, PTIMER_TIME_1);
        uint32_t lo = nv_rd(timer, PTIMER_TIME_0);
        if (hi == UINT32_MAX || (hi >> 16) == 0xbadf)
            return 0;
        if (hi == nv_rd(timer, PTIMER_TIME_1)) {
            *value = ((uint64_t)hi << 32) | lo;
            return 1;
        }
    }
    return 0;
}

int nvidia_read(struct nvidia_info *out)
{
    if (!nv.bar0)
        return 0;
    *out = nv.info;
    uint64_t first;
    /* A vertical read latches the horizontal position for its reader.
     * Serialize these short samples across concurrent procfs readers. */
    irqflags_t flags = spin_lock_irqsave(&sample_lock);
    out->timer_running = nv.timer && timer_read(nv.timer, &first) &&
                         timer_read(nv.timer, &out->timer) && out->timer > first;
    out->timing = nv.armed && gb205_sample(&nv, out);
    spin_unlock_irqrestore(&sample_lock, flags);
    return 1;
}

/* Restrict the firmware handoff to the first 256 MiB of BAR1. Its full
 * resizable aperture can be much larger. Never resize a live BAR or assume
 * any of the space beyond the supplied framebuffer is free for allocation. */
static int boot_display(const pcie_device_t *p, uint32_t *w, uint32_t *h)
{
    uint64_t phys;
    uint32_t pitch;
    const uint64_t span = 256ULL << 20;
    if (!p->bar[1] || virtio_gpu_active() ||
        !fb_get_phys_info(&phys, w, h, &pitch) || !*w || !*h ||
        (uint64_t)*w * 4 > pitch || phys < p->bar[1])
        return 0;
    uint64_t offset = phys - p->bar[1];
    if (offset >= span || (uint64_t)pitch * *h > span - offset)
        return 0;
    printk("[NVIDIA] GOP BAR1 offset=%lu pitch=%u\n", (unsigned long)offset, pitch);
    return 1;
}

static int attach(const pcie_device_t *p, int display, uint32_t w, uint32_t h)
{
    uint64_t base = p->bar[0];
    if (!base || (base & 4095) || base > UINT64_MAX - 0x690000)
        return 0;
    uint16_t cmd = pcie_read16(p->bus, p->dev, p->fn, 4);
    if (cmd == UINT16_MAX)
        return 0;
    /* Only enable memory decoding. Keep bus mastering as found and write
     * zeros to the write-one-to-clear status half of the DWORD. */
    if (!(cmd & PCI_COMMAND_MEMORY))
        pcie_write32(p->bus, p->dev, p->fn, 4, cmd | PCI_COMMAND_MEMORY);
    void *pmc = kva_map_mmio(base, 1);
    uint32_t id = pmc ? nv_rd(pmc, 0) : UINT32_MAX;
    if (pmc)
        kva_unmap_keep_frames(pmc, 1);
    if (((id >> 20) & 0x1ffu) != GB205_CHIPSET) {
        printk("[NVIDIA] 10de:2f04 unavailable or unexpected BOOT0=%08x\n", id);
        if (!(cmd & PCI_COMMAND_MEMORY))
            pcie_write32(p->bus, p->dev, p->fn, 4, cmd);
        return 0;
    }

    nv.bar0 = base;
    nv.info.boot0 = id;
    nv.info.subsystem = pcie_read32(p->bus, p->dev, p->fn, 0x2c);
    nv.info.bus = p->bus;
    nv.info.dev = p->dev;
    nv.info.fn = p->fn;
    nv.info.framebuffer = display;
    printk("[NVIDIA] %02x:%02x.%u RTX 5070 GB205 10de:2f04 BOOT0=%08x subsystem=%08x\n",
           (unsigned)p->bus, (unsigned)p->dev, (unsigned)p->fn, id, nv.info.subsystem);
    nv.timer = kva_map_mmio(base + PTIMER_BASE, 1);
    if (display)
        gb205_display_init(&nv, w, h);
    struct nvidia_info s;
    nvidia_read(&s);
    printk("[NVIDIA] PTIMER %s ticks=%lu firmware framebuffer=%s\n",
           s.timer_running ? "moving" : "unavailable", (unsigned long)s.timer,
           display ? "yes" : "no");
    if (s.timing)
        printk("[NVIDIA] head=%u %ux%u %u mHz line=%u vblank_ns=%lu\n",
               s.head, s.width, s.height, s.refresh_millihz, s.scanline,
               (unsigned long)s.vblank_ns);
    else if (display)
        printk("[NVIDIA] %ux%u no confirmed scan timing, using software clock\n", w, h);
    return 1;
}

void nvidia_init(void)
{
    const pcie_device_t *pci = pcie_get_devices();
    int count = pcie_device_count();
    const pcie_device_t *selected = NULL;
    for (int i = 0; i < count; ++i) {
        const pcie_device_t *p = &pci[i];
        if (p->vendor_id != 0x10de || p->device_id != 0x2f04 || p->class_code != 3)
            continue;
        uint32_t w, h;
        if (boot_display(p, &w, &h)) {
            if (attach(p, 1, w, h)) {
                selected = p;
                break;
            }
        } else if (!selected) {
            selected = p;
        }
    }
    if (selected && !nv.bar0)
        attach(selected, 0, 0, 0);
#ifdef CONFIG_NVIDIA_FIRMWARE
    /* Also consume and release the boot module on machines without a GPU. */
    nv_gsp_init(nv.bar0 ? selected : NULL, nv.info.framebuffer);
#endif
}
