#!/usr/bin/env python3
"""Drive the production VMXNET3 init and poll paths through repeated RX bursts.

Host-only: PCI BARs and DMA pages are RAM, and no packets leave the process.
Run: python3 test/vmxnet3_rx_test.py
"""
from pathlib import Path
import os
import shlex
import subprocess
import tempfile

kernel = Path(__file__).resolve().parents[1] / "kernel"
driver = (kernel / "drivers/vmxnet3.c").read_text()
# Keep the real MMIO writes; only command readback needs device behaviour.
driver = driver.replace("r1(VD_CMD)", "command_reply(r1(VD_CMD))")
source = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#define ARCH_H
#define arch_irq_save() 0ul
#define arch_irq_restore(f) ((void)(f))
#define arch_pause() ((void)0)
#define arch_wmb() ((void)0)
void tlb_poll_incoming(void) { assert(0 && "unexpected lock contention"); }
void *kmemcpy(void *d, const void *s, size_t n) { return memcpy(d, s, n); }
void *kmemset(void *d, int v, size_t n) { return memset(d, v, n); }
static uint32_t link;
static uint32_t command_reply(uint32_t cmd) {
    if (cmd == 0xcafe0000u) return 0; /* ACTIVATE_DEV */
    assert(cmd == 0xf00d0002u);       /* GET_LINK */
    return link;
}
''' + driver + r'''
static const pcie_device_t card = {
    .vendor_id = 0x15ad, .device_id = 0x07b0, .bar = {0x1000, 0x2000}
};
static uint32_t pt[4096], vd[1024];
static netdev_t *nic;
static unsigned allocated, received;
/* Original budget: seven control/ring pages, 32 TX and 64 RX pages. */
_Alignas(4096) static uint8_t dma[7 + 32 + 64][4096];
int pcie_device_count(void) { return 1; }
const pcie_device_t *pcie_get_devices(void) { return &card; }
uint32_t pcie_read32(uint8_t b, uint8_t d, uint8_t f, uint16_t off) {
    assert(!b && !d && !f && off == 4); return 0;
}
void pcie_write32(uint8_t b, uint8_t d, uint8_t f, uint16_t off, uint32_t v) {
    assert(!b && !d && !f && off == 4 && (v & 6) == 6);
}
void *kva_map_mmio(uint64_t pa, uint32_t pages) {
    if (pa == card.bar[0]) { assert(pages <= 4); return pt; }
    assert(pa == card.bar[1] && pages == 1); return vd;
}
void *kva_alloc_pages_low(uint64_t n) {
    assert(n == 1 && allocated < sizeof(dma) / sizeof(*dma));
    return dma[allocated++];
}
uint64_t kva_page_phys(void *p) { return (uintptr_t)p; }
void printk(const char *fmt, ...) { (void)fmt; }
int netdev_register(netdev_t *dev) { nic = dev; return 0; }
void netdev_rx_deliver(netdev_t *dev, const void *frame, uint16_t len) {
    assert(dev == nic && len == 1514);
    for (unsigned i = 0; i < len; i++)
        assert(((const uint8_t *)frame)[i] == (uint8_t)received);
    received++;
}

int main(void) {
    vd[VD_VRRS / 4] = vd[VD_UVRS / 4] = 1;
    vmxnet3_init();
    assert(nic && nic->poll && nic->link_state);
    link = 1000u << 16; /* QEMU retains speed with the cable unplugged. */
    assert(nic->link_state(nic) == NET_LINK_DOWN);
    link |= 1;
    assert(nic->link_state(nic) == NET_LINK_UP);
    link = UINT32_MAX;
    assert(nic->link_state(nic) == NET_LINK_UNKNOWN);

    uintptr_t ds_pa = ((uint64_t)vd[VD_DSAH / 4] << 32) | vd[VD_DSAL / 4];
    vmxnet3_driver_shared_t *ds = (void *)ds_pa;
    vmxnet3_rx_queue_desc_t *rx = (void *)(uintptr_t)(ds->devRead.misc.queueDescPA + 256);
    vmxnet3_desc_t *heads = (void *)(uintptr_t)rx->conf.rxRingBasePA[0];
    vmxnet3_comp_t *comps = (void *)(uintptr_t)rx->conf.compRingBasePA;
    unsigned count = rx->conf.rxRingSize[0], slots = rx->conf.compRingSize;
    assert(count > 64 && slots == count + rx->conf.rxRingSize[1]);

    /* Fill a whole HEAD ring before each poll. HEAD and completion indices
     * wrap independently; a stale generation or aliased half-page loses data. */
    for (unsigned lap = 0; lap < 8; lap++) {
        unsigned start = received;
        for (unsigned i = 0; i < count; i++) {
            unsigned seq = start + i;
            assert(heads[i].word2 == (2048u | ((1u ^ (lap & 1u)) << 31)));
            memset((void *)(uintptr_t)heads[i].addr, (uint8_t)seq, 1514);
            comps[seq % slots] = (vmxnet3_comp_t){
                .w0 = i | (1u << 14) | (1u << 15), .w2 = 1514,
                .w3 = (1u ^ ((seq / slots) & 1u)) << 31
            };
        }
        nic->poll(nic);
        assert(received == start + 64 && r0(PT_RXPROD) == 64);
        nic->poll(nic);
        assert(received == start + count && r0(PT_RXPROD) == 0);
        nic->poll(nic);
        assert(received == start + count);
    }
}
'''

with tempfile.TemporaryDirectory(prefix="aegis-vmxnet3-") as tmp:
    binary = Path(tmp) / "check"
    compiler = shlex.split(os.environ.get("CC", "cc"))
    includes = [f"-I{kernel / d}" for d in ("arch/x86_64", "core", "mm", "net", "drivers")]
    subprocess.run([*compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-fno-strict-aliasing", *includes, "-x", "c", "-", "-o", binary],
                   input=source, text=True, check=True, timeout=30)
    subprocess.run([binary], check=True, timeout=10)
print("VMXNET3 RX bursts and carrier: ok")
