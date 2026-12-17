#!/usr/bin/env python3
"""Run VirtIO-net init, feature negotiation and carrier reads on fake PCI/MMIO registers."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1] / "kernel"


def source(path):
    return re.sub(r"(?m)^#include.*\n", "", (ROOT / path).read_text())


def function(src, name):
    match = re.search(r"(?m)^(?:static )?(?:inline )?\w+\s+" + name + r"\([^;]*?\)\n\{", src)
    assert match, name
    return src[match.start():src.index("\n}", match.end()) + 2] + "\n"


core = source("drivers/virtio_core.c")
net = source("drivers/virtio_net.c")
program = r"""
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#define CONFIG_VIRTIO_MMIO 1
typedef int spinlock_t;
typedef int pcie_device_t;
""" + source("net/netdev.h") + source("drivers/virtio.h") + source("drivers/virtio_net.h")
for name in ("mmio_rd", "mmio_wr", "virtio_reset", "virtio_negotiate",
             "virtio_negotiate_optional", "virtio_driver_ok"):
    program += function(core, name)

# Driver state and prototypes only; no real discovery, DMA, interrupts or TX.
program += net[:net.index("#if defined(__x86_64__)")]
program += r"""
static virtio_dev_t device;
static netdev_t *registered;
int virtio_find(uint16_t modern, uint16_t legacy, virtio_dev_t *out) {
    assert(modern==0x1041 && legacy==0x1000); *out=device; return 0;
}
int virtio_setup_queue(virtio_dev_t *d, uint16_t i, virtq_t *q) {
    (void)d; (void)i; q->size=1; return 0;
}
int virtio_alloc_dma_page(uint64_t *pa, uintptr_t *va) { *pa=*va=0; return 0; }
void virtq_publish_single(virtq_t *q, uint16_t id, uint64_t pa, uint32_t len, int write) {
    (void)q; (void)id; (void)pa; (void)len; (void)write;
}
void virtq_notify(virtq_t *q) { (void)q; }
static int virtio_net_setup_msix(virtio_net_priv_t *p) { (void)p; return -1; }
static int virtio_net_send(netdev_t *d, const void *p, uint16_t len) {
    (void)d; (void)p; (void)len; assert(0);
}
static void virtio_net_poll(netdev_t *d) { (void)d; assert(0); }
int netdev_register(netdev_t *d) { registered=d; return 0; }
#define printk(...) ((void)0)
static void net_config_from_cmdline(void) {}
"""
program += function(net, "virtio_net_link_state") + function(net, "virtio_net_init")
program += r"""
int main(void) {
    for (int mmio=0; mmio<=1; mmio++) {
        for (int status=0; status<=1; status++) {
            uint32_t regs[128]={0};
            virtio_pci_common_cfg_t common={0};
            uint16_t cfg[4]={0,0,0,1};
            uint32_t offered=(1u<<5) | (1u<<15) | (status ? (1u<<16) : 0);
            uint64_t expected=(1ULL<<32) | (1u<<5);
            common.device_feature=regs[VMMIO_DEVICE_FEATURES/4]=offered;
            device=(virtio_dev_t){.is_mmio=mmio, .devcfg=(uint8_t *)cfg,
                .mmio=mmio ? (uint8_t *)regs : NULL, .common=mmio ? NULL : &common};
            /* Other drivers' fixed masks must not acquire extra features. */
            virtio_reset(&device);
            assert(!virtio_negotiate(&device,1u<<5) && device.features==expected);
            registered=NULL;
            virtio_net_init();
            assert(registered && registered->link_state);
            virtio_net_priv_t *p=registered->priv;
            assert(p->dev.features==(expected | (status ? (1u<<16) : 0)));
            if (!status) {
                p->dev.devcfg=NULL; /* no status field: don't touch it */
                assert(registered->link_state(registered)==NET_LINK_UNKNOWN);
                continue;
            }
            assert(registered->link_state(registered)==NET_LINK_UP);
            cfg[3]=2; /* ANNOUNCE alone is not carrier */
            assert(registered->link_state(registered)==NET_LINK_DOWN);
            cfg[3]=3;
            assert(registered->link_state(registered)==NET_LINK_UP);
            cfg[3]=UINT16_MAX;
            assert(registered->link_state(registered)==NET_LINK_UNKNOWN);
        }
    }
    return 0;
}
"""
with tempfile.TemporaryDirectory(prefix="aegis-virtio-net-") as tmp:
    path = Path(tmp) / "check.c"
    path.write_text(program)
    binary = path.with_suffix("")
    subprocess.run([os.environ.get("HOSTCC", "cc"), "-std=c11", "-O2", "-Wall", "-Wextra",
                    "-Werror", "-Wno-unused-function", str(path), "-o", str(binary)],
                   check=True, timeout=30)
    subprocess.run([str(binary)], check=True, timeout=5)
print("VirtIO-net PCI + MMIO optional status, carrier changes and fallback: PASS")
