/* pcie.c — PCIe ECAM enumeration (Phase 19)
 *
 * Config space layout (ECAM):
 *   base + ((bus << 20) | (dev << 15) | (fn << 12)) = 4KB config space
 *   Offset 0x00: vendor ID (16-bit)
 *   Offset 0x02: device ID (16-bit)
 *   Offset 0x08: class code [31:24], subclass [23:16], progif [15:8], rev [7:0]
 *   Offset 0x0E: header type (bit 7 = multi-function)
 *   Offset 0x10: BAR0 ... Offset 0x24: BAR5
 */
#include "pcie.h"
#include "arch.h"
#include "acpi.h"
#include "printk.h"
#include "kva.h"
#include <stdint.h>
#include <stddef.h>

/* Each populated slot maps one bus's ECAM MMIO in pcie_init(). */
static volatile uint8_t *s_ecam_bus[ACPI_MCFG_BUS_COUNT];

static pcie_device_t s_devices[PCIE_MAX_DEVICES];
static int           s_device_count = 0;

/* ── Legacy PCI configuration access (ports 0xCF8/0xCFC, "mechanism #1") ──
 * Fallback when the firmware exposes no MCFG/ECAM — e.g. QEMU's i440fx
 * machine (the Proxmox default). There ECAM is absent and the legacy I/O
 * ports are the only way to reach PCI config space.  When s_legacy is set,
 * the pcie_read and pcie_write32 accessors dispatch here instead of ECAM
 * MMIO, so enumeration and every driver's cap/BAR probing work unchanged. */
#define PCI_CFG_ADDR 0xCF8
#define PCI_CFG_DATA 0xCFC

static int s_legacy = 0;   /* 1 => port-based config access (no ECAM) */

static inline void cfg_outl(uint16_t port, uint32_t val)
{
    __asm__ volatile ("outl %0, %1" : : "a"(val), "Nd"(port));
}
static inline uint32_t cfg_inl(uint16_t port)
{
    uint32_t v;
    __asm__ volatile ("inl %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}

static uint32_t legacy_cfg_sel(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off)
{
    return 0x80000000u
         | ((uint32_t)bus << 16)
         | ((uint32_t)(dev & 0x1F) << 11)
         | ((uint32_t)(fn  & 0x07) << 8)
         | (uint32_t)(off & 0xFC);
}

static uint32_t legacy_read32(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off)
{
    cfg_outl(PCI_CFG_ADDR, legacy_cfg_sel(bus, dev, fn, off));
    return cfg_inl(PCI_CFG_DATA);
}

static void legacy_write32(uint8_t bus, uint8_t dev, uint8_t fn,
                           uint16_t off, uint32_t val)
{
    cfg_outl(PCI_CFG_ADDR, legacy_cfg_sel(bus, dev, fn, off));
    cfg_outl(PCI_CFG_DATA, val);
}

static volatile uint32_t *config_addr(uint8_t bus, uint8_t dev,
                                       uint8_t fn, uint16_t off)
{
    volatile uint8_t *base = s_ecam_bus[bus];
    if (!base || dev >= 32 || fn >= 8 || off >= 4096)
        return NULL;
    uint32_t offset = ((uint32_t)dev << 15) | ((uint32_t)fn << 12) |
                      (off & 0xFFC);
    return (volatile uint32_t *)(base + offset);
}

uint32_t pcie_read32(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off)
{
    if (s_legacy)
        return legacy_read32(bus, dev, fn, (uint16_t)(off & 0xFFC));
    volatile uint32_t *addr = config_addr(bus, dev, fn, off);
    return addr ? *addr : UINT32_MAX;
}

uint8_t pcie_read8(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off)
{
    uint32_t val = pcie_read32(bus, dev, fn, off);
    return (uint8_t)((val >> ((off & 3) * 8)) & 0xFF);
}

uint16_t pcie_read16(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off)
{
    uint32_t val = pcie_read32(bus, dev, fn, off);
    return (uint16_t)((val >> ((off & 2) * 8)) & 0xFFFF);
}

void pcie_write32(uint8_t bus, uint8_t dev, uint8_t fn,
                  uint16_t off, uint32_t val)
{
    if (s_legacy) {
        legacy_write32(bus, dev, fn, (uint16_t)(off & 0xFFC), val);
        return;
    }
    volatile uint32_t *addr = config_addr(bus, dev, fn, off);
    if (addr)
        *addr = val;
}

/* Decode one BAR. Advances *bar_idx past 64-bit pairs.
 * Returns the base address (MMIO); 0 for I/O BARs (not supported). */
static uint64_t decode_bar(uint8_t bus, uint8_t dev, uint8_t fn,
                            int *bar_idx)
{
    uint16_t off = (uint16_t)(0x10 + (*bar_idx) * 4);
    uint32_t lo  = pcie_read32(bus, dev, fn, off);

    if ((lo & 1) == 1) {
        /* I/O BAR — skip, not used */
        (*bar_idx)++;
        return 0;
    }

    uint8_t  type = (lo >> 1) & 0x3;
    uint64_t addr = lo & ~(uint64_t)0xF;

    if (type == 0x2) {
        /* 64-bit MMIO BAR: upper 32 bits in the next register */
        uint32_t hi = pcie_read32(bus, dev, fn, (uint16_t)(off + 4));
        addr |= ((uint64_t)hi << 32);
        (*bar_idx)++;   /* consume the extra register */
    }

    (*bar_idx)++;
    return addr;
}

static void enumerate_function(uint8_t bus, uint8_t dev, uint8_t fn)
{
    uint16_t vendor = pcie_read16(bus, dev, fn, 0x00);
    if (vendor == 0xFFFF)
        return;     /* slot not populated */

    if (s_device_count >= PCIE_MAX_DEVICES)
        return;

    pcie_device_t *d = &s_devices[s_device_count++];
    d->vendor_id  = vendor;
    d->device_id  = pcie_read16(bus, dev, fn, 0x02);
    {
        uint32_t cls  = pcie_read32(bus, dev, fn, 0x08);
        d->class_code = (uint8_t)((cls >> 24) & 0xFF);
        d->subclass   = (uint8_t)((cls >> 16) & 0xFF);
        d->progif     = (uint8_t)((cls >>  8) & 0xFF);
    }
    d->bus = bus;
    d->dev = dev;
    d->fn  = fn;

    {
        int i;
        for (i = 0; i < 6; ) {
            /* decode_bar advances *i (by 2 for a 64-bit BAR). Capture the slot
             * index BEFORE the call: `d->bar[i] = decode_bar(..., &i)` reads and
             * writes `i` with no sequence point (UB) — a 64-bit BAR at slot 5
             * could even advance i to 7 and write d->bar[6] (array is [6]) OOB. */
            int slot = i;
            d->bar[slot] = decode_bar(bus, dev, fn, &i);
        }
    }

    printk("[PCIE] found %x:%x class=%x at %x:%x.%x\n",
           (unsigned)d->vendor_id, (unsigned)d->device_id,
           (unsigned)d->class_code, (unsigned)bus, (unsigned)dev, (unsigned)fn);
}

/* On a known single-root fabric every downstream bus must be routed by
 * a bridge on bus zero. Include each entire [secondary, subordinate]
 * interval, preserving ascending BDF order even for nested bridges.
 * Keep exhaustive ECAM discovery for physical machines, extra roots,
 * disjoint windows, unconfigured bridges and unknown header types. */
static int root_bus_ranges(uint8_t *routed)
{
    if (!fw_cfg_single_pci_root() || !s_device_count ||
        s_device_count == PCIE_MAX_DEVICES) return 0;
    const pcie_device_t *root = &s_devices[0];
    if (root->bus || root->dev || root->fn || root->class_code != 6 ||
        root->subclass || root->vendor_id != 0x8086 ||
        root->device_id != 0x29c0) return 0;  /* Q35 host bridge */
    for (unsigned b = 1; b < ACPI_MCFG_BUS_COUNT; b++) {
        if (g_mcfg_bus_phys[b] && (!g_mcfg_bus_phys[b - 1] ||
            g_mcfg_bus_phys[b] != g_mcfg_bus_phys[b - 1] + ACPI_MCFG_BUS_SIZE))
            return 0;
    }
    for (int i = 1; i < s_device_count; i++) {
        const pcie_device_t *d = &s_devices[i];
        unsigned type = pcie_read8(0, d->dev, d->fn, 0x0e) & 0x7f;
        if (!type && (d->class_code != 6 || d->subclass == 1)) continue;
        if (type != 1 || d->class_code != 6 || d->subclass != 4) return 0;
        uint32_t buses = pcie_read32(0, d->dev, d->fn, 0x18);
        unsigned secondary = (buses >> 8) & 255;
        unsigned subordinate = (buses >> 16) & 255;
        if ((buses & 255) || !secondary || subordinate < secondary ||
            !g_mcfg_bus_phys[subordinate]) return 0;
        for (unsigned b = secondary; b <= subordinate; ++b)
            routed[b] = 1;
    }
    return 1;
}

void pcie_init(void)
{
    if (!g_mcfg_found) {
        /* No ECAM (e.g. QEMU i440fx / Proxmox default machine). Fall back to
         * legacy port-based config access and enumerate the same way, so the
         * virtio-net / NVMe drivers find their devices identically. */
        uint32_t bus;
        s_legacy = 1;
        if (pcie_read16(0, 0, 0, 0x00) == 0xFFFF) {
            /* No host bridge responds — genuinely no PCI. */
            s_legacy = 0;
            printk("[PCIE] OK: skipped (no ECAM, no legacy PCI)\n");
            return;
        }
        /* Bridge-recursive scan: start at bus 0 and only descend into buses
         * that actually exist (behind a PCI-to-PCI bridge). Brute-forcing all
         * 256 buses meant ~8192 config reads, each a port-I/O VM exit — ~87ms of
         * boot, over half the kernel's init time, almost all of it probing empty
         * buses. A work-queue of reachable buses (seen[] guards loops) visits
         * only populated ones: QEMU i440fx has just bus 0 → ~32 reads. */
        (void)bus;
        {
            uint8_t queue[256];
            uint8_t seen[256];
            uint32_t qhead = 0, qtail = 0;
            for (uint32_t z = 0; z < 256; z++) seen[z] = 0;
            queue[qtail++] = 0; seen[0] = 1;
            while (qhead < qtail) {
                uint8_t b = queue[qhead++];
                uint8_t dev;
                for (dev = 0; dev < 32; dev++) {
                    if (pcie_read16(b, dev, 0, 0x00) == 0xFFFF)
                        continue;   /* slot empty — skip all functions */
                    uint8_t nfn = (pcie_read8(b, dev, 0, 0x0E) & 0x80) ? 8 : 1;
                    uint8_t fn;
                    for (fn = 0; fn < nfn; fn++) {
                        if (pcie_read16(b, dev, fn, 0x00) == 0xFFFF)
                            continue;
                        enumerate_function(b, dev, fn);
                        /* PCI-to-PCI bridge (class 0x06 subclass 0x04, header
                         * type 0x01)? Queue its secondary bus for scanning. */
                        uint8_t cls = pcie_read8(b, dev, fn, 0x0B);
                        uint8_t sub = pcie_read8(b, dev, fn, 0x0A);
                        uint8_t hdr = pcie_read8(b, dev, fn, 0x0E) & 0x7F;
                        if (cls == 0x06 && sub == 0x04 && hdr == 0x01) {
                            uint8_t sec = pcie_read8(b, dev, fn, 0x19);
                            if (!seen[sec]) { seen[sec] = 1; queue[qtail++] = sec; }
                        }
                    }
                }
            }
        }
        printk("[PCIE] OK: legacy PCI enumeration complete, %u devices\n",
               (unsigned)s_device_count);
        return;
    }

    uint8_t routed[ACPI_MCFG_BUS_COUNT] = {0};
    int single_root = 0;
    for (unsigned bus = 0; bus < ACPI_MCFG_BUS_COUNT; bus++) {
        if (!g_mcfg_bus_phys[bus])
            continue;
        s_ecam_bus[bus] = kva_map_mmio(g_mcfg_bus_phys[bus],
                                       ACPI_MCFG_BUS_SIZE / 4096u);
        if (!s_ecam_bus[bus]) {
            printk("[PCIE] FAIL: out of memory mapping ECAM bus %u\n", bus);
            continue;
        }
        /* Keep config space mapped even for direct BDF callers. */
        if (single_root && !routed[bus]) continue;
        for (uint8_t dev = 0; dev < 32; dev++) {
            if (pcie_read16(bus, dev, 0, 0x00) == 0xFFFF)
                continue;   /* no device at dev:fn0 — skip all fns */
            enumerate_function(bus, dev, 0);

            if (pcie_read8(bus, dev, 0, 0x0E) & 0x80) {
                for (uint8_t fn = 1; fn < 8; fn++)
                    enumerate_function(bus, dev, fn);
            }
        }
        if (!bus) single_root = root_bus_ranges(routed);
    }

    printk("[PCIE] OK: enumeration complete, %u devices\n", (unsigned)s_device_count);
}

int pcie_device_count(void)
{
    return s_device_count;
}

const pcie_device_t *pcie_get_devices(void)
{
    return s_devices;
}

const pcie_device_t *pcie_find_device(uint8_t cls, uint8_t sub, uint8_t pi)
{
    int i;
    for (i = 0; i < s_device_count; i++) {
        const pcie_device_t *d = &s_devices[i];
        if ((cls == 0xFF || d->class_code == cls) &&
            (sub == 0xFF || d->subclass   == sub) &&
            (pi  == 0xFF || d->progif     == pi))
            return d;
    }
    return NULL;
}
