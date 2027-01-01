#!/usr/bin/env python3
"""Exercise the driver's real DMA sizing, PRP construction and request splitting."""
import argparse
import re

from c_source import ROOT, kernel_function, run_host_c

src = 'kernel/drivers/nvme.c'
pages = re.search(r'^#define NVME_BOUNCE_PAGES .+$', (ROOT / src).read_text(), re.M)[0]
program = pages + r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "kernel/drivers/nvme.h"
#include "kernel/fs/blkdev.h"

enum { PAGE = 4096, LIMIT = NVME_BOUNCE_PAGES * PAGE };
static _Alignas(PAGE) uint8_t pool[3][LIMIT + PAGE];
static uint8_t disk[2*LIMIT+PAGE], buffer[sizeof disk], *dma;
static uint64_t s_prplist_phys, s_iobuf_phys;
static uint64_t s_iobuf_page_phys[NVME_BOUNCE_PAGES], s_dma_offset;
static uint32_t s_max_xfer, s_mdts_max, budget, commands, shrink, failure, slot;
static void *s_iobuf;
static void *nvme_dma_alloc(uint32_t n) {
    unsigned data = n - (n > 2);
    assert(n && n <= NVME_BOUNCE_PAGES+1 && data*PAGE <= s_mdts_max);
    if (n > budget) return NULL;
    return dma = pool[slot];
}
static uint64_t kva_page_phys(void *p) {
    return 0x10000 + 2 * ((uintptr_t)p - (uintptr_t)pool); /* noncontiguous */
}

typedef unsigned irqflags_t;
static unsigned nvme_lock;
static irqflags_t spin_lock_irqsave(unsigned *lock) {
    assert(!*lock);
    if (shrink) { s_max_xfer = PAGE; shrink = 0; }
    *lock = 1;
    return 1;
}
static void spin_unlock_irqrestore(unsigned *lock, irqflags_t f) {
    assert(f && *lock); *lock = 0;
}
static nvme_sqe_t s_iosq[NVME_IO_QUEUE_DEPTH];
static uint16_t s_cid;
static uint32_t s_iosq_tail, db[2], sector;
static uint32_t *doorbell(unsigned q, unsigned head) { assert(q == 1); return &db[head]; }
static void arch_wmb(void) { assert(nvme_lock); }
#define printk(...) ((void)0)
static int complete(void) {
    assert(nvme_lock && db[0] == s_iosq_tail);
    nvme_sqe_t cmd = s_iosq[(s_iosq_tail+NVME_IO_QUEUE_DEPTH-1)%NVME_IO_QUEUE_DEPTH];
    unsigned bytes = (cmd.cdw12+1)*sector;
    unsigned off = cmd.cdw10*sector;
    assert(!cmd.cdw11 && bytes && bytes <= s_max_xfer && off+bytes <= sizeof disk);
    assert(cmd.prp1 == kva_page_phys(dma)+s_dma_offset);
    assert(cmd.prp2 == (bytes <= PAGE ? 0 : bytes <= 2*PAGE ?
                        kva_page_phys(dma+PAGE)+s_dma_offset : s_prplist_phys));
    if (bytes > 2*PAGE) {
        uint64_t *list = (uint64_t *)(dma+s_max_xfer);
        assert(cmd.prp2 == kva_page_phys(list) + s_dma_offset);
        for (unsigned i=1; i*PAGE<bytes; i++)
            assert(list[i-1] == kva_page_phys(dma+i*PAGE)+s_dma_offset);
    }
    if (failure) { failure = 0; return -1; }
    if ((cmd.cdw0 & 255) == NVME_IO_READ) memcpy(dma, disk+off, bytes);
    else { assert((cmd.cdw0 & 255) == NVME_IO_WRITE); memcpy(disk+off, dma, bytes); }
    commands++;
    return 0;
}
#define poll_cqe(...) complete()
'''
for name in ("iobuf_alloc", "iobuf_quarantine", "prp2_for", "nvme_io_validate", "nvme_read_one",
             "nvme_write_one", "nvme_blkdev_read", "nvme_blkdev_write"):
    program += kernel_function(src, name)
program += r'''
static void run(unsigned lba, unsigned mdts, unsigned room, unsigned expected) {
    sector = lba;
    s_mdts_max = mdts;
    budget = room;
    assert(!iobuf_alloc() && s_max_xfer == expected);
    struct blkdev d = {.block_size=lba, .block_count=sizeof disk/lba};
    unsigned count = sizeof disk/lba;
    for (unsigned i=0; i<sizeof disk; i++) buffer[i] = (uint8_t)(i*17+i/PAGE);
    commands = 0;
    assert(!nvme_blkdev_write(&d, 0, count, buffer) && !nvme_lock);
    assert(!memcmp(buffer, disk, sizeof disk));
    memset(buffer,0,sizeof buffer);
    assert(!nvme_blkdev_read(&d, 0, count, buffer) && !nvme_lock);
    assert(!memcmp(buffer, disk, sizeof disk));
    assert(commands == 2*((sizeof disk+expected-1)/expected));
    commands = 0;
    assert(nvme_read_one(&d,0,0,buffer)<0);
    assert(nvme_write_one(&d,0,expected/lba+1,buffer)<0);
    assert(nvme_read_one(&d,count-1,2,buffer)<0);
    assert(nvme_read_one(&d,UINT64_MAX,1,buffer)<0);
    assert(nvme_read_one(&d,0,UINT32_MAX,buffer)<0);
    if (expected > PAGE) {
        shrink = 1; /* size changed between splitting and acquiring the queue */
        assert(nvme_blkdev_read(&d,0,expected/lba,buffer)<0);
    }
    assert(!nvme_lock && !commands);
}
static void quarantine(void) {
    struct blkdev d = {.block_size=512, .block_count=sizeof disk/512};
    sector = 512;
    s_mdts_max = UINT32_MAX;
    budget = NVME_BOUNCE_PAGES+1;
    slot = 0;
    assert(!iobuf_alloc() && s_max_xfer == LIMIT);
    uint8_t old_list[PAGE];
    memcpy(old_list, dma+LIMIT, PAGE);
    uint64_t old_prp = s_prplist_phys;
    slot = 1;
    failure = 1;
    assert(nvme_read_one(&d,0,LIMIT/512,buffer)<0);
    assert(!nvme_lock && dma == pool[1] && s_prplist_phys != old_prp);
    assert(!memcmp(old_list, pool[0]+LIMIT, PAGE));
    failure = 1;
    budget = 0;
    assert(nvme_write_one(&d,0,LIMIT/512,buffer)<0);
    assert(!s_iobuf && !nvme_lock);
    commands = 0;
    assert(nvme_read_one(&d,0,1,buffer)<0 && !commands && !nvme_lock);
    slot = 2;
    budget = 1;
    assert(!nvme_read_one(&d,0,1,buffer) && commands == 1 && dma == pool[2]);
    assert(s_max_xfer == PAGE && !nvme_lock);
}
int main(void) {
    budget = 0;
    s_mdts_max = UINT32_MAX;
    assert(iobuf_alloc()<0);
    for (unsigned lba=512; lba<=4096; lba*=8) {
        s_dma_offset = (lba == 512) ? 0 : 0x1000000000ULL;
        for (unsigned n=1; n<=NVME_BOUNCE_PAGES; n*=2) {
            run(lba, n*PAGE, NVME_BOUNCE_PAGES+1, n*PAGE);
            run(lba, UINT32_MAX, n+(n>2), n*PAGE);
            if (n>2) run(lba, UINT32_MAX, n, n*PAGE/2);
        }
        quarantine();
    }
    puts("PASS NVMe PRP lists, transfer limits, DMA fallback and quarantine, 512 and 4096 byte sectors");
}
'''
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--san", action="store_true")
flags = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"] if parser.parse_args().san else []
print(run_host_c(program, "-O2", "-I", str(ROOT), *flags), end="")
