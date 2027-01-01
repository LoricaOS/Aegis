#!/usr/bin/env python3
"""Exercise the virtio-blk driver with a backend accepting one data segment."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

from c_source import ROOT

ARCH = """
#pragma once
static inline unsigned long arch_irq_save(void) { return 0; }
static inline void arch_irq_restore(unsigned long f) { (void)f; }
static inline void arch_pause(void) {}
"""

TEST = r"""
#include <assert.h>
#include <string.h>
#include "virtio_blk.c"

enum { SECTORS = 600 };
static _Alignas(4096) uint8_t cfg[4096], header[4096], data[131072];
static uint8_t disk[SECTORS * 512], pattern[sizeof disk], copy[sizeof disk];
static unsigned limit, pages, unmapped, released, requests, failed, fault, used;
static blkdev_t *disk_dev;

void tlb_poll_incoming(void) {}
void printk(const char *fmt, ...) { (void)fmt; }
int blkdev_register(blkdev_t *dev) { disk_dev = dev; return 0; }
int virtio_find(uint16_t id, uint16_t old, virtio_dev_t *d)
{
    assert(id == 0x1042 && old == 0x1001);
    d->devcfg = cfg;
    uint64_t count = SECTORS;
    memcpy(cfg, &count, 8);
    memcpy(cfg+8, &limit, 4);
    return 0;
}
void virtio_reset(virtio_dev_t *d) { (void)d; }
void virtio_fail(virtio_dev_t *d) { (void)d; failed++; }
void virtio_driver_ok(virtio_dev_t *d) { (void)d; assert(!failed); }
int virtio_negotiate_optional(virtio_dev_t *d, uint32_t req, uint32_t opt)
{
    assert(req == (1u << 9) && opt == (1u << 1));
    d->features = req | (limit ? opt : 0);
    return 0;
}
int virtio_setup_queue(virtio_dev_t *d, uint16_t i, virtq_t *q)
{ (void)d; (void)q; assert(i == 0); return 0; }
uint64_t pmm_alloc_contig_low(uint64_t n)
{
    assert(n > 1 && n <= sizeof(data)/4096);
    return n <= pages ? 0x2000 : 0;
}
void *kva_map_phys_pages(uint64_t pa, uint32_t n)
{ assert(pa == 0x2000 && n <= pages); return unmapped ? NULL : data; }
void pmm_free_page(uint64_t pa)
{ assert(pa == 0x2000 + 4096 * released); released++; }
int virtio_alloc_dma_page(uint64_t *pa, uintptr_t *va)
{
    int hdr = pa == &s_hdr_pa;
    *pa = hdr ? 0x1000 : 0x2000;
    *va = (uintptr_t)(hdr ? header : data);
    return 0;
}
int virtq_publish_chain(virtq_t *q, const virtq_buf_t *s, int n, uint16_t *id)
{
    assert(q == &s_blk_vq);
    assert(s[0].phys == 0x1000 && !s[0].write && s[0].len == 16);
    assert(s[n-1].phys == 0x1010 && s[n-1].write && s[n-1].len == 1);
    assert(header[16] == 0xff);
    virtio_blk_req_hdr_t h;
    memcpy(&h, header, sizeof h);
    assert(!h.reserved);
    *id = 17;
    used = 1;
    requests++;
    if (h.type == VIRTIO_BLK_T_FLUSH) {
        assert(n == 2 && h.sector == 0);
    } else {
        assert(n == 3 && s[1].phys == 0x2000);
        unsigned size = s[1].len;
        assert(size && !(size%512) && size <= sizeof(data) && (!limit || size <= limit));
        assert(h.sector <= SECTORS - size/512);
        if (h.type == VIRTIO_BLK_T_IN) {
            assert(s[1].write);
            memcpy(data, disk + h.sector*512, size);
            used += size;
        } else {
            assert(h.type == VIRTIO_BLK_T_OUT && !s[1].write);
            memcpy(disk + h.sector*512, data, size);
        }
    }
    header[16] = fault == 1 ? 1 : 0;
    return 0;
}
void virtq_notify(virtq_t *q) { (void)q; }
int virtq_poll_used(virtq_t *q, uint16_t *id, uint32_t *len)
{
    (void)q;
    *id = fault == 2 ? 19 : 17;
    *len = used - (fault == 3);
    return 1;
}
void virtq_free_chain(virtq_t *q, uint16_t id) { (void)q; assert(id == 17); }

static void run(unsigned max, unsigned free_pages, unsigned expected, int no_map)
{
    limit = max;
    pages = free_pages;
    unmapped = no_map;
    disk_dev = NULL;
    failed = released = requests = fault = 0;
    virtio_blk_init();
    if (!expected) { assert(failed && !disk_dev); return; }
    assert(disk_dev && s_max_sectors == expected);
    if (no_map) assert(released == pages);
    assert(disk_dev->write(disk_dev, 2, SECTORS-2, pattern) == 0);
    unsigned chunks = (SECTORS-2+expected-1)/expected;
    assert(requests == chunks);
    assert(!disk_dev->flush(disk_dev));
    memset(copy, 0, sizeof copy);
    assert(!disk_dev->read(disk_dev, 2, SECTORS-2, copy));
    assert(requests == 2*chunks+1);
    assert(!memcmp(pattern, copy, (SECTORS-2)*512));
    assert(disk_dev->read(disk_dev, UINT64_MAX, 1, copy) < 0);
    assert(disk_dev->write(disk_dev, SECTORS-1, 2, copy) < 0);
    assert(!disk_dev->read(disk_dev, 0, 0, copy) && requests == 2*chunks+1);
    for (fault = 1; fault <= 3; fault++) {
        memset(copy, 0xff, 512);
        assert(disk_dev->read(disk_dev, 2, 1, copy) < 0);
        for (unsigned i = 0; i < 512; i++) assert(copy[i] == 0xff);
    }
}
int main(void)
{
    for (unsigned i = 0; i < sizeof pattern; i++) pattern[i] = i ^ (i >> 9);
    run(0, 32, 256, 0);
    run(0, 4, 32, 0);
    run(0, 0, 8, 0);
    run(0, 32, 8, 1);
    run(8705, 32, 17, 0);
    run(1537, 32, 3, 0);
    run(511, 32, 0, 0);
}
"""

with tempfile.TemporaryDirectory(prefix="aegis-virtio-blk-") as tmp:
    tmp = Path(tmp)
    (tmp / "arch.h").write_text(ARCH)
    (tmp / "test.c").write_text(TEST)
    cc = shlex.split(os.environ.get("HOSTCC", "cc"))
    subprocess.run(cc + [
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=undefined",
        "-fno-sanitize-recover=all", f"-I{tmp}", "-Ikernel/arch/x86_64", "-Ikernel/core",
        "-Ikernel/drivers", "-Ikernel/mm", "-Ikernel/fs", str(tmp / "test.c"),
        "-o", str(tmp / "test"),
    ], cwd=ROOT, check=True)
    subprocess.run([str(tmp / "test")], check=True, timeout=10)
print("virtio-blk transfers, device bounds, DMA fallback and short completions: PASS")
