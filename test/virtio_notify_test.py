#!/usr/bin/env python3
"""Exercise the production virtqueue notification stores against RAM."""
from pathlib import Path
import platform
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ARCH = "arm64" if platform.machine() in ("arm64", "aarch64") else "x86_64"
SOURCE = r'''
#include <assert.h>
#include "virtio.h"
#include "printk.h"

void printk(const char *fmt, ...) { (void)fmt; }

int main(void)
{
    _Alignas(uint32_t) uint16_t pci_regs[] = {0x1111, 0x2222, 0x3333, 0x4444};
    virtio_dev_t dev = {
        .notify_base = (volatile void *)pci_regs,
        .notify_off_mult = 2,
        .features = 1ull << (32 + VIRTIO_F_VERSION_1_BIT),
    };
    virtq_t queue = { .dev = &dev, .index = 0x1234, .notify_off = 1 };

    /* Queue notify offset 1 with a multiplier of 2 selects byte offset 2. */
    virtq_notify(&queue);
    assert(pci_regs[0] == 0x1111);
    assert(pci_regs[1] == 0x1234);
    assert(pci_regs[2] == 0x3333 && pci_regs[3] == 0x4444);

    /* A capability base aligned to 2 bytes can be shared by all queues. */
    dev.notify_base = (volatile void *)&pci_regs[1];
    dev.notify_off_mult = 0;
    queue.index = 0x5678;
    virtq_notify(&queue);
    assert(pci_regs[0] == 0x1111);
    assert(pci_regs[1] == 0x5678);
    assert(pci_regs[2] == 0x3333 && pci_regs[3] == 0x4444);

    /* VirtIO MMIO replaces the entire fixed 32-bit QueueNotify register. */
    uint32_t mmio_regs[VMMIO_QUEUE_NOTIFY / 4 + 2] = {0};
    unsigned reg = VMMIO_QUEUE_NOTIFY / 4;
    mmio_regs[reg - 1] = mmio_regs[reg] = mmio_regs[reg + 1] = 0xfeedface;
    dev.is_mmio = 1;
    dev.mmio = (volatile uint8_t *)mmio_regs;
    queue.index = 0x9abc;
    virtq_notify(&queue);
    assert(mmio_regs[reg - 1] == 0xfeedface);
    assert(mmio_regs[reg] == 0x00009abc);
    assert(mmio_regs[reg + 1] == 0xfeedface);
    assert(pci_regs[1] == 0x5678);
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="aegis-virtio-notify-") as tmp:
    source = Path(tmp) / "notify.c"
    binary = Path(tmp) / "notify"
    source.write_text(SOURCE)
    subprocess.run([
        "cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fno-strict-aliasing", "-DCONFIG_VIRTIO_MMIO",
        *[f"-I{ROOT / 'kernel' / directory}" for directory in (
            f"arch/{ARCH}", "core", "drivers")],
        str(ROOT / "kernel/drivers/virtqueue.c"), str(source), "-o", str(binary),
    ], check=True, timeout=30)
    subprocess.run([str(binary)], check=True, timeout=10)

print("VirtIO PCI notification offset and width, plus MMIO width: PASS")
