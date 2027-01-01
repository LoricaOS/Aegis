#!/usr/bin/env python3
"""Check native storage options, PCIe diagnostic delays and the RP1 Ethernet probe."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from c_source import function

KERNEL = Path(__file__).resolve().parents[1] / "kernel"
NATIVE = KERNEL / "arch/arm64/native"
cc = [os.environ.get("HOSTCC", "cc"), "-std=c11", "-I", str(KERNEL / "arch/arm64"),
      "-I", str(KERNEL / "core"), "-I", str(KERNEL / "mm"), "-I", str(KERNEL / "net")]

for debug in (False, True):
    flags = ["-DAEGIS_DEBUG"] if debug else []
    pcie = subprocess.check_output(
        cc + flags + ["-E", "-P", str(NATIVE / "pcie_brcmstb.c")], text=True, timeout=20)
    # The Pi 5 UART decodes only 0x200 bytes. Probing its PrimeCell ID at
    # +0xfe0 during PCIe setup can stall the bus even with logging disabled.
    setup = function(pcie, "pcie_brcmstb_init")
    if ("busy_wait_us(2000000)" in setup) != debug or "busy_wait_us(100000)" not in setup:
        raise AssertionError(f"unexpected PCIe delays with debug={debug}")
    if "arch_mm_get_uart_phys(" in setup or "0xfe0" in setup.lower():
        raise AssertionError("unexpected UART probe in PCIe setup")
print("Pi 5 PCIe delays and UART probe (preprocessed source): ok")

# Read the actual build switches, then preprocess the entry point with the
# host compiler. Keep this independent of the developer's Kconfig and cross CC.
with tempfile.TemporaryDirectory(prefix="aegis-pi5-") as tmp:
    config = Path(tmp) / "auto.conf"
    config.write_text("CONFIG_NVME=y\n")
    make = [shutil.which("gmake") or "make", "-s", "--no-print-directory",
            "-f", "Makefile.pi5native", "-f", "-", "boot-flags", f"CC={cc[0]}",
            f"BUILD={tmp}", f"AUTOCONF_MK={config}"]
    # Query the compiler and linker inputs, not the intermediate BOOT_CFLAGS.
    recipe = ("boot-flags:\n"
              "\t@echo $(filter -DAEGIS_BOOT% -DAEGIS_NATIVE% -I%,$(CFLAGS))\n"
              "\t@echo $(words $(filter %/drivers/nvme.o,$(ALL_OBJS)))\n")
    for option, pci, nvme, watchdog in [
        ("", False, False, False),
        ("NATIVE_STORAGE=1", True, True, False),
        ("NATIVE_WATCHDOG=1", False, False, True),
        ("NATIVE_TEST_STOP=5", False, False, True),
        ("NATIVE_TEST_STOP=6", True, False, True),
        ("NATIVE_TEST_STOP=7", True, True, True),
        ("NATIVE_TEST_STOP=8", True, True, True),
        ("NATIVE_TEST_STOP=8 NATIVE_STORAGE=0", False, False, True),
    ]:
        flags, objects = subprocess.check_output(
            [*make, *option.split()], input=recipe, cwd=KERNEL.parent,
            text=True, timeout=20).splitlines()
        if int(objects) != int(nvme):
            raise AssertionError(f"{option}: unexpected nvme.o count {objects}")
        source = subprocess.check_output(
            [cc[0], "-E", "-P", "-ffreestanding", "-U__x86_64__", "-D__aarch64__",
             "-DCONFIG_NVME", *flags.split(), "kernel/arch/arm64/main.c"],
            cwd=KERNEL.parent, text=True, timeout=20)
        main = function(source, "kernel_main_arm64")
        calls = tuple(main.count(call) for call in
                      ("pcie_brcmstb_init();", "nvme_init();", "native_arm_watchdog();"))
        if calls != (pci, nvme, watchdog):
            raise AssertionError(f"{option}: unexpected PCIe/NVMe/watchdog calls {calls}")
    for option, diagnostic in [
        ("NATIVE_STORAGE=2", "NATIVE_STORAGE must be 0 or 1"),
        ("NATIVE_TEST_STOP=7 NATIVE_STORAGE=0", "NATIVE_TEST_STOP=7 requires NATIVE_STORAGE=1"),
    ]:
        result = subprocess.run([*make, *option.split()], input=recipe, cwd=KERNEL.parent,
                                capture_output=True, text=True, timeout=20)
        if result.returncode == 0 or diagnostic not in result.stderr:
            raise AssertionError(f"{option}: expected {diagnostic!r}, got {result.stderr!r}")
print("Pi 5 storage and watchdog options (Make inputs and preprocessed source): ok")

# Keep the real MDIO transactions, DMA setup and filter programming. Replace
# the physical counter and barrier with host equivalents.
rp1 = (NATIVE / "rp1.c").read_text()
probe = function(rp1, "rp1_eth_probe")
eth = rp1[rp1.rindex("#define RP1_CLOCKS"):rp1.index(probe)] + probe
eth = eth.replace('__asm__ volatile("dsb sy" ::: "memory");', '')

code = r'''
#ifdef NDEBUG
#error "RP1 host checks require assertions"
#endif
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
    puts("RP1 host checks complete");
}
'''

with tempfile.TemporaryDirectory(prefix="aegis-rp1-") as tmp:
    binary = Path(tmp) / "test"
    subprocess.run(cc + ["-Wall", "-Wextra", "-Werror", "-x", "c", "-", "-o", str(binary)],
                   input=code, text=True, check=True, timeout=20)
    output = subprocess.check_output([binary], text=True, timeout=10)
    if output != "RP1 host checks complete\n":
        raise AssertionError(f"unexpected RP1 host output: {output!r}")
print("RP1 Ethernet negotiation and MAC validation (simulated registers): ok")
