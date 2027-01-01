#!/usr/bin/env python3
"""Inject VirtIO initialization failures into production PCI and MMIO paths."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

ARCH_STUB = """
#pragma once
static inline void arch_pause(void) {}
static inline void arch_wmb(void) { __atomic_thread_fence(__ATOMIC_RELEASE); }
static inline unsigned long arch_irq_save(void) { return 0; }
static inline void arch_irq_restore(unsigned long flags) { (void)flags; }
"""

HARNESS = r"""
#include <assert.h>
#include <stddef.h>
#include <string.h>
#include "blkdev.h"
#include "kva.h"
#include "pmm.h"
#include "printk.h"
#include "virtio.h"
void tlb_poll_incoming(void) { assert(0 && "unexpected lock contention"); }

#define NEGOTIATED (VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK)
#define NEEDS_RESET 0x40u

static virtio_pci_common_cfg_t pci;
static uint32_t mmio[128];
#define REG(offset) mmio[(offset) / 4]
static uint8_t config[16];

static int use_mmio;
static unsigned alloc_calls, fail_alloc_at, registered, live;
static _Alignas(4096) uint8_t pages[32][4096];
static int allocated[32];

static uint32_t status(void)
{
    return use_mmio ? REG(VMMIO_STATUS) : pci.device_status;
}

static void setup(int transport)
{
    use_mmio = transport;
    memset(&pci, 0, sizeof(pci));
    pci.queue_size = 16;
    memset(mmio, 0, sizeof(mmio));
    REG(VMMIO_QUEUE_NUM_MAX) = 16;
    config[9] = 16; /* pmem region length is 4096 bytes */
    memset(allocated, 0, sizeof(allocated));
    alloc_calls = fail_alloc_at = registered = live = 0;
}

void *kva_alloc_pages_low(uint64_t n)
{
    assert(n == 1 && !(status() & VIRTIO_STATUS_DRIVER_OK));
    if (++alloc_calls == fail_alloc_at)
        return NULL;
    unsigned i = alloc_calls - 1;
    assert(i < sizeof(allocated) / sizeof(allocated[0]));
    allocated[i] = 1;
    live++;
    return pages[i];
}

void kva_free_pages(void *p, uint64_t n)
{
    assert(n == 1 && !(status() & VIRTIO_STATUS_DRIVER_OK));
    for (unsigned i = 0; i < alloc_calls; i++) {
        if (p == pages[i]) {
            assert(allocated[i]);
            allocated[i] = 0;
            live--;
            return;
        }
    }
    assert(0 && "free of an unallocated page");
}

uint64_t kva_page_phys(void *p) { return (uintptr_t)p; }
void *kva_map_mmio(uint64_t pa, uint32_t n) { (void)pa; (void)n; return NULL; }
void *kva_map_phys_pages(uint64_t pa, uint32_t n)
{
    assert(pa == 0 && n == 1 && !(status() & VIRTIO_STATUS_DRIVER_OK));
    return NULL;
}

int virtio_pci_find_nth(uint16_t modern, uint16_t legacy, int skip, virtio_dev_t *out)
{
    (void)modern; (void)legacy; (void)skip;
    if (use_mmio)
        return -1;
    *out = (virtio_dev_t){ .common = &pci, .devcfg = config };
    return 0;
}

int virtio_mmio_find_nth(uint16_t type, int skip, virtio_dev_t *out)
{
    (void)type; (void)skip;
    assert(use_mmio);
    *out = (virtio_dev_t){ .is_mmio = 1, .mmio = (uint8_t *)mmio, .devcfg = config };
    return 0;
}

void printk(const char *fmt, ...) { (void)fmt; }
void *kmemcpy(void *dst, const void *src, size_t n) { return memcpy(dst, src, n); }
int kmemcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }
uint64_t pmm_alloc_page(void) { assert(0); return 0; }
void pmm_free_page(uint64_t p) { (void)p; assert(0); }
int blkdev_register(blkdev_t *dev) { (void)dev; registered++; return 0; }
int blkdev_online(blkdev_t *dev) { return !dev->offline; }
void blkdev_disconnect(blkdev_t *dev) { dev->offline = 1; }

static void test_queue_failure(int transport, unsigned fail_at)
{
    setup(transport);
    virtio_dev_t dev;
    assert(virtio_find(0x1045, 0, &dev) == 0);
    virtio_reset(&dev);
    if (use_mmio)
        REG(VMMIO_STATUS) |= NEEDS_RESET;
    else
        pci.device_status |= NEEDS_RESET;
    assert(virtio_negotiate(&dev, 0) == 0);
    assert(status() == (NEGOTIATED | NEEDS_RESET));

    fail_alloc_at = fail_at;
    virtq_t queue = { .index = 42 };
    assert(virtio_setup_queue(&dev, 2, &queue) == -1);
    assert(live == 0 && alloc_calls == fail_at);
    assert(queue.index == 42 && !queue.desc && !queue.avail && !queue.used);
    assert(!pci.queue_enable && !pci.queue_desc && !pci.queue_driver && !pci.queue_device);
    assert(!REG(VMMIO_QUEUE_READY) && !REG(VMMIO_QUEUE_DESC_LOW));
    assert(!REG(VMMIO_QUEUE_DRIVER_LOW) && !REG(VMMIO_QUEUE_DEVICE_LOW));
    virtio_fail(&dev);
    assert(status() == (NEGOTIATED | NEEDS_RESET | VIRTIO_STATUS_FAILED));

    virtio_reset(&dev);
    assert(virtio_negotiate(&dev, 0) == 0);
    assert(virtio_setup_queue(&dev, 2, &queue) == 0);
    assert(live == 3 && queue.index == 2 && queue.nfree == 16);
    assert(use_mmio ? REG(VMMIO_QUEUE_READY) : pci.queue_enable);
    virtio_driver_ok(&dev);
    virtio_fail(&dev);
    assert(status() == (NEGOTIATED | VIRTIO_STATUS_DRIVER_OK | VIRTIO_STATUS_FAILED));
}

static void test_probe_failure(int transport, void (*init)(void),
                               unsigned fail_at, unsigned expected_live)
{
    setup(transport);
    fail_alloc_at = fail_at;
    init();
    assert(status() == (NEGOTIATED | VIRTIO_STATUS_FAILED));
    assert(live == expected_live && !registered);
}

int main(void)
{
    for (int transport = 0; transport <= 1; transport++) {
        for (unsigned fail_at = 1; fail_at <= 3; fail_at++)
            test_queue_failure(transport, fail_at);

        /* Ring pages from successful queue setups stay pinned. */
        test_probe_failure(transport, virtio_balloon_init, 7, 6);
        test_probe_failure(transport, virtio_console_init, 7, 6);
        test_probe_failure(transport, virtio_console_init, 8, 6);
        test_probe_failure(transport, virtio_pmem_init, 0, 3);
        for (unsigned fail_at = 10; fail_at <= 18; fail_at++)
            test_probe_failure(transport, virtio_scsi_init, fail_at, 9);
    }
}
"""

with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    (tmp / "arch.h").write_text(ARCH_STUB)
    (tmp / "test.c").write_text(HARNESS)
    command = shlex.split(os.environ.get("HOSTCC", "cc"))
    command += [
        "-std=c11", "-Wall", "-Wextra", "-Werror",
        "-fsanitize=undefined", "-fno-sanitize-recover=all",
        "-DCONFIG_PCI=1", "-DCONFIG_VIRTIO_MMIO=1", f"-I{tmp}",
    ]
    command += [f"-Ikernel/{d}" for d in ("arch/x86_64", "core", "drivers", "fs", "mm")]
    command += [f"kernel/drivers/virtio_{d}.c" for d in ("core", "balloon", "console", "pmem", "scsi")]
    command += ["kernel/drivers/virtqueue.c", str(tmp / "test.c")]
    subprocess.run([*command, "-o", str(tmp / "test")], cwd=ROOT, check=True)
    subprocess.run([str(tmp / "test")], check=True)

print("VirtIO PCI and MMIO allocation failures, status preservation and retry passed")
