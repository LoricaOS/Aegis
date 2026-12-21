#!/usr/bin/env python3
"""Run the RP1 Ethernet probe against a simulated PHY and check PCIe delay gating."""

import os
from pathlib import Path
import subprocess
import tempfile

KERNEL = Path(__file__).resolve().parents[1] / "kernel"
NATIVE = KERNEL / "arch/arm64/native"
cc = [os.environ.get("HOSTCC", "cc"), "-std=c11", "-I", str(KERNEL / "arch/arm64"),
      "-I", str(KERNEL / "core"), "-I", str(KERNEL / "mm"), "-I", str(KERNEL / "net")]

for debug in (False, True):
    flags = ["-DAEGIS_DEBUG"] if debug else []
    pcie = subprocess.check_output(
        cc + flags + ["-E", "-P", str(NATIVE / "pcie_brcmstb.c")], text=True, timeout=20)
    assert ("busy_wait_us(2000000)" in pcie) == debug
    assert "busy_wait_us(100000)" in pcie  # PERST# settling time
print("Pi 5 PCIe diagnostic delay: ok")

# Keep the real MDIO transactions, DMA setup and filter programming. Replace
# the physical counter and barrier with host equivalents.
rp1 = (NATIVE / "rp1.c").read_text()
eth = rp1[rp1.index("/* RP1 clocks bank"):rp1.index("/* rp1_init —")]
eth = eth[:eth.index("/* rp1_delay_ms")] + eth[eth.index("/* gem_mdio_wait"):]
eth = eth.replace('__asm__ volatile("dsb sy" ::: "memory");', '')

code = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "kva.h"
#include "netdev.h"
#include "printk.h"

static unsigned elapsed, status_reads, ready_ms, starts, registered, pages;
static uint32_t man, sab, sat, ncr;
static int mailbox_error, stuck;
static uint8_t address[6] = { 2, 1, 2, 3, 4, 5 };
static uint16_t pending;
static void rp1_delay_ms(uint32_t ms) { elapsed += ms; }
static void rp1_w(uint32_t off, uint32_t value);
static uint32_t rp1_r(uint32_t off);
static int vc_get_mac(uint8_t *mac) {
    assert(elapsed >= ready_ms && !pages);
    if (mailbox_error) return -1;
    memcpy(mac, address, 6);
    return 0;
}
void printk(const char *fmt, ...) { (void)fmt; }
void *kva_alloc_pages_low_nc(uint64_t n) {
    static uint32_t pool[14 * 1024];
    assert(pages + n <= 14);
    pages += n;
    return &pool[(pages - n) * 1024];
}
uint64_t kva_page_phys(void *p) { return (uintptr_t)p; }
void netdev_rx_deliver(netdev_t *d, const void *p, uint16_t n) {
    (void)d; (void)p; (void)n;
}
''' + eth + r'''
static void rp1_w(uint32_t off, uint32_t value) {
    switch (off - RP1_ETH_BASE) {
    case GEM_MAN:
        man = value;
        if (((man >> 28) & 3) == 1) {
            assert(((man >> 18) & 31) == 0 && (man & 0xffff) == 0x1200);
            starts++;
        }
        break;
    case GEM_SA1B: sab = value; break;
    case GEM_SA1T: sat = value; break;
    case GEM_NCR:  ncr = value; break;
    }
}
static uint32_t rp1_r(uint32_t off) {
    if (off == RP1_ETH_BASE + GEM_NSR)
        return stuck ? 0 : 4;
    if (off != RP1_ETH_BASE + GEM_MAN || ((man >> 18) & 31) != 1)
        return 0;
    assert(starts == 1);
    if (++status_reads & 1) return 0;  /* first read clears latched link-down */
    return elapsed >= ready_ms ? 0x24 : pending;
}
int netdev_register(netdev_t *dev) {
    assert(!strcmp(dev->name, "eth0") && !memcmp(dev->mac, address, 6));
    assert(sab == 0x03020102 && sat == 0x0504 && (ncr & 0xc) == 0xc);
    registered++;
    return 0;
}
static void probe(unsigned link_ms, uint16_t initial, int expect_up) {
    elapsed = status_reads = starts = registered = pages = 0;
    man = sab = sat = ncr = 0;
    ready_ms = link_ms;
    pending = initial;
    rp1_eth_probe();
    assert(registered == (unsigned)expect_up);
    if (!expect_up) assert(!pages && !sab && !sat && !ncr);
}
int main(void) {
    probe(0, 0, 1);
    assert(elapsed < 100 && status_reads == 2);
    probe(600, 4, 1);                /* carrier alone is not negotiation */
    assert(elapsed >= 600 && elapsed < 700);
    probe(4000, 0x20, 1);            /* last sample in the original window */
    assert(elapsed == 4000);
    probe(4001, 0, 0);               /* no link before timeout */
    assert(elapsed == 4000);
    probe(4001, 0xffff, 0);          /* PHY absent */
    assert(elapsed < 100);
    stuck = 1;
    probe(0, 0, 0);                  /* MDIO timeout */
    stuck = 0;
    mailbox_error = 1;
    probe(0, 0, 0);                  /* even a stale valid address is unusable */
    mailbox_error = 0;
    address[0] = 1;
    probe(0, 0, 0);                  /* multicast */
    memset(address, 0, 6);
    probe(0, 0, 0);
    puts("RP1 Ethernet negotiation and MAC validation: ok");
}
'''

with tempfile.TemporaryDirectory(prefix="aegis-rp1-") as tmp:
    binary = Path(tmp) / "test"
    subprocess.run(cc + ["-Wall", "-Wextra", "-Werror", "-x", "c", "-", "-o", str(binary)],
                   input=code, text=True, check=True, timeout=20)
    subprocess.run([str(binary)], check=True, timeout=10)
