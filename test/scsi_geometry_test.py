#!/usr/bin/env python3
"""Exercise the two SCSI adapters, registry and GPT on 4 MiB host-backed disks."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>

#define ARCH_H
#define AEGIS_SMP_H
static struct { int cpu_id; } host_cpu;
#define percpu_self() (&host_cpu)
static unsigned long arch_irq_save(void) { return 0; }
static void arch_irq_restore(unsigned long f) { (void)f; }
static void arch_wmb(void) { __atomic_thread_fence(__ATOMIC_RELEASE); }
static void arch_pause(void);
void tlb_poll_incoming(void) { assert(0 && "unexpected lock contention"); }

#include "blkdev.c"
#include "gpt.c"
#include "scsi.h"
#include "kva.h"
void printk(const char *fmt, ...) { (void)fmt; }

static _Alignas(4096) uint8_t pages[18][4096];
static unsigned allocated, commands;
static uint8_t disk[4 * 1024 * 1024];
static uint32_t bs, last;
static int short_reply, stall, wrong_id;

void *kva_alloc_pages_low(uint64_t n)
{
    assert(n == 1 && allocated < 18);
    return pages[allocated++];
}
uint64_t kva_page_phys(void *p) { return (uintptr_t)p; }
void kva_free_pages(void *p, uint64_t n) { (void)p; (void)n; assert(0); }
void *kva_map_mmio(uint64_t pa, uint32_t n)
{
    static uint32_t mmio[6 * 1024];
    (void)pa;
    assert(n == 6);
    return mmio;
}

/* Derive the expected transfer from the wire CDB, independently of the
 * request descriptors. Supplying a shorter bounce buffer must fail. */
static uint8_t *command(const uint8_t *cdb, uint32_t *bytes)
{
    commands++;
    if (cdb[0] == SCSI_TEST_UNIT_READY) {
        *bytes = 0;
        return NULL;
    }
    if (cdb[0] == SCSI_READ_CAPACITY10) {
        static uint8_t cap[8];
        for (int i = 0; i < 4; i++) {
            cap[3-i] = last >> (8*i);
            cap[7-i] = bs >> (8*i);
        }
        *bytes = sizeof(cap);
        return cap;
    }
    assert(cdb[0] == SCSI_READ10 || cdb[0] == SCSI_WRITE10);
    uint32_t lba = (uint32_t)cdb[2] << 24 | (uint32_t)cdb[3] << 16 |
                   (uint32_t)cdb[4] << 8 | cdb[5];
    uint32_t blocks = (uint32_t)cdb[7] << 8 | cdb[8];
    assert(blocks && (uint64_t)lba + blocks <= sizeof(disk) / bs);
    *bytes = blocks * bs;
    return disk + lba * bs;
}

#ifdef PVSCSI
#include "pvscsi.c"
#define INIT pvscsi_init
#define NAME "pvscsi0"
int pcie_device_count(void) { return 1; }
const pcie_device_t *pcie_get_devices(void)
{
    static pcie_device_t d = {.vendor_id = PVSCSI_VENDOR, .device_id = PVSCSI_DEVICE};
    return &d;
}
uint32_t pcie_read32(uint8_t b, uint8_t d, uint8_t f, uint16_t o)
{ (void)b; (void)d; (void)f; (void)o; return 0; }
void pcie_write32(uint8_t b, uint8_t d, uint8_t f, uint16_t o, uint32_t v)
{ (void)b; (void)d; (void)f; (void)o; (void)v; }

static void arch_pause(void)
{
    if (stall) return;
    assert(s_rs->reqProdIdx == s_rs->reqConsIdx + 1);
    pvscsi_req_desc_t *req = &s_reqRing[s_rs->reqConsIdx++ & REQ_MASK];
    uint32_t bytes;
    uint8_t *data = command(req->cdb, &bytes);
    assert(req->dataLen == bytes && bytes <= 4096);
    assert(req->cdbLen == (bytes ? 10 : 6));
    if (bytes) {
        assert(req->dataAddr == (uintptr_t)s_bounce);
        if (req->cdb[0] == SCSI_WRITE10) {
            assert(req->flags == PVSCSI_FLAG_CMD_DIR_TODEVICE);
            memcpy(data, s_bounce, bytes);
        } else {
            assert(req->flags == PVSCSI_FLAG_CMD_DIR_TOHOST);
            memcpy(s_bounce, data, bytes);
        }
    }
    /* QEMU omits the completion length. Also exercise explicit lengths. */
    s_cmpRing[s_rs->cmpProdIdx++ & CMP_MASK] = (pvscsi_cmp_desc_t){
        .context = req->context ^ wrong_id,
        .scsiStatus = bytes ? 0 : 2,  /* TEST UNIT READY: UNIT ATTENTION */
        .dataLen = bytes && short_reply ? bytes - 1 : (bs == 4096 ? 0 : bytes)
    };
}
#else
#include "virtio_core.c"
#include "virtqueue.c"
#include "virtio_scsi.c"
#define INIT virtio_scsi_init
#define NAME "scsi0"
int virtio_pci_find_nth(uint16_t modern, uint16_t legacy, int skip, virtio_dev_t *out)
{
    static virtio_pci_common_cfg_t pci = {.queue_size = 16};
    static uint16_t doorbell;
    (void)modern; (void)legacy; (void)skip;
    *out = (virtio_dev_t){.common = &pci, .notify_base = (void *)&doorbell};
    return 0;
}

static void arch_pause(void)
{
    if (stall) return;
    virtq_t *q = &s_reqq;
    unsigned slot = q->used->idx % q->size;
    unsigned head = q->avail->ring[slot];
    virtq_desc_t d = q->desc[head];
    assert(d.addr == s_req_pa && d.len == sizeof(*REQ) && d.flags == VIRTQ_DESC_F_NEXT);
    uint32_t bytes, pos = 0;
    uint8_t *data = command(REQ->cdb, &bytes);
    int write = REQ->cdb[0] == SCSI_WRITE10, response = 0;
    while (d.flags & VIRTQ_DESC_F_NEXT) {
        d = q->desc[d.next];
        if (d.addr == RESP_PA) {
            assert(!response && (d.flags & VIRTQ_DESC_F_WRITE) && d.len == sizeof(*RESP));
            response = 1;
            RESP->response = 0;
            RESP->status = bytes ? 0 : 2;
            RESP->residual = bytes && short_reply;
        } else {
            assert(response == !write && !!(d.flags & VIRTQ_DESC_F_WRITE) == !write);
            assert(d.len && d.len <= 4096 && pos + d.len <= bytes);
            if (write) memcpy(data + pos, (void *)(uintptr_t)d.addr, d.len);
            else memcpy((void *)(uintptr_t)d.addr, data + pos, d.len);
            pos += d.len;
        }
    }
    assert(response && pos == bytes);
    q->used->ring[slot] = (virtq_used_elem_t){head ^ wrong_id, sizeof(*RESP) + (write ? 0 : bytes)};
    q->used->idx++;
}
#endif

static void probe(uint32_t size, uint32_t last_lba)
{
    bs = size;
    last = last_lba;
    allocated = 0;
    INIT();
}

static void check_lost_completion(int boot, int timeout)
{
    if (!boot) probe(4096, 1023);
    stall = timeout;
    wrong_id = !timeout;
    uint8_t buf[4096];
    memset(buf, 0xb5, sizeof(buf));
    blkdev_t *d = blkdev_get(NAME);
    if (boot) {
        probe(4096, 1023);
        assert(!blkdev_count());
    } else {
        assert(d && d->read(d, 1, 1, buf) < 0);
        for (unsigned i = 0; i < sizeof(buf); i++) assert(buf[i] == 0xb5);
    }
    assert(!blkdev_online(&s_blk));
    /* No READ CAPACITY after a lost TEST UNIT READY. No recycling an
     * outstanding chain just because an unrelated completion arrived. */
#ifdef PVSCSI
    assert(s_rs->reqProdIdx == (boot ? 1u : 3u));
    assert(s_rs->cmpConsIdx == (boot ? 0u : 2u));
#else
    assert(s_reqq.avail->idx == (boot ? 1u : 3u));
    assert(s_reqq.nfree == s_reqq.size - (boot ? 2 : 3));
    if (boot) assert(REQ->cdb[0] == SCSI_TEST_UNIT_READY);
#endif
    if (boot) return;
    /* A late completion cannot put the disk back online. Both before and
     * after it arrives, fail before touching any DMA page or queue index. */
    static uint8_t saved[sizeof(pages)];
    for (int late = 0; late <= timeout; late++) {
        if (late) {
            stall = 0;
            arch_pause();
        }
        memcpy(saved, pages, sizeof(pages));
        assert(d->write(d, 2, 1, buf) < 0);
        assert(d->read(d, 3, 1, buf) < 0);
        assert(!memcmp(pages, saved, sizeof(pages)));
    }
}

static void check_partition(void)
{
    gpt_entry_t *e = (void *)(disk + 2 * bs);
    memcpy(e->type_guid, linux_data, 16);
    e->start_lba = 64;
    e->end_lba = 255;
    gpt_header_t h = {.header_size = sizeof(h),
        .my_lba = 1, .alternate_lba = last, .first_usable_lba = 64,
        .last_usable_lba = last - 64, .partition_entry_lba = 2,
        .num_partition_entries = 128, .partition_entry_size = sizeof(*e),
        .partition_array_crc32 = crc32_compute((void *)e, 128 * sizeof(*e))};
    memcpy(h.signature, "EFI PART", 8);
    h.header_crc32 = crc32_compute((void *)&h, sizeof(h));
    memcpy(disk + bs, &h, sizeof(h));
    assert(gpt_scan(NAME) == 1);
    blkdev_t *p = blkdev_get(NAME "d1");
    assert(p && p->block_size == 512 && p->block_count == 192 * (bs / 512));
    uint8_t buf[1024], *start = disk + 64 * bs;
    memset(start, 0x55, 8192);
    memset(buf, 0x42, sizeof(buf));
    assert(!p->write(p, 7, 2, buf) && !memcmp(start + 3584, buf, sizeof(buf)));
    assert(start[3583] == 0x55 && start[4608] == 0x55);
    memset(buf, 0, sizeof(buf));
    assert(!p->read(p, 7, 2, buf) && !memcmp(start + 3584, buf, sizeof(buf)));
}

int main(int argc, char **argv)
{
    if (argc == 3) {
        check_lost_completion(!strcmp(argv[1], "boot"), !strcmp(argv[2], "timeout"));
        return 0;
    }
    probe(0, 1023);
    probe(2048, 1023);
    probe(8192, 1023);
    probe(512, UINT32_MAX);
    short_reply = 1;
    probe(4096, 1023);
    assert(!blkdev_count());
    short_reply = 0;

    uint32_t size = argc == 1 ? 512 : 4096;
    probe(size, sizeof(disk) / size - 1);
    blkdev_t *d = blkdev_get(NAME);
    assert(d && d->block_size == size && d->block_count == sizeof(disk) / size);
    check_partition();

    /* More than eight pages forces both adapters to split a request. */
    uint8_t payload[9 * 4096], output[sizeof(payload) + 1];
    uint32_t n = 32768 / size + 1, len = n * size;
    for (unsigned i = 0; i < len; i++) payload[i] = i + i / 512;
    assert(!d->write(d, 300, n, payload) && !memcmp(disk + 300 * size, payload, len));
    memset(output, 0xa5, sizeof(output));
    assert(!d->read(d, 300, n, output) && !memcmp(payload, output, len));
    assert(output[len] == 0xa5 && !d->read(d, last, 1, output));
    unsigned before = commands;
    assert(!d->read(d, d->block_count, 0, NULL));
    assert(d->read(d, UINT64_MAX, 2, output) < 0);
    assert(d->write(d, last, 2, payload) < 0);
    assert(d->write(d, 0, UINT32_MAX, payload) < 0 && commands == before);
    short_reply = 1;
    memset(output, 0xa5, size);
    assert(d->read(d, 300, 1, output) < 0);
    for (unsigned i = 0; i < size; i++) assert(output[i] == 0xa5);
    assert(blkdev_online(d));
}
"""

with tempfile.TemporaryDirectory(prefix="aegis-scsi-") as tmp:
    source = Path(tmp) / "test.c"
    binary = Path(tmp) / "test"
    source.write_text(HARNESS)
    for driver in ("VIRTIO_SCSI", "PVSCSI"):
        command = shlex.split(os.environ.get("HOSTCC", "cc")) + [
            "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-strict-aliasing",
            "-fsanitize=undefined", "-fno-sanitize-recover=all", "-DCONFIG_PCI=1",
            f"-D{driver}", "-Ikernel/arch/x86_64", "-Ikernel/core", "-Ikernel/mm",
            "-Ikernel/fs", "-Ikernel/drivers", str(source), "-o", str(binary),
        ]
        subprocess.run(command, cwd=ROOT, check=True)
        for args in ([], ["4kn"], ["boot", "timeout"], ["boot", "wrong-id"],
                     ["io", "timeout"], ["io", "wrong-id"]):
            subprocess.run([str(binary), *args], check=True, timeout=10)

print("Virtio SCSI and PVSCSI geometry, GPT, bounds, short replies and lost completions passed")
