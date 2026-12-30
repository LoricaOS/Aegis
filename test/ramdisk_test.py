#!/usr/bin/env python3
"""Boot module copies through a single reusable mapping, including late failure."""
from c_source import ROOT, run_host_c


HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define ARCH_H
static void arch_dcache_civac_range(const void *addr, uint64_t len);
#include "drivers/ramdisk.c"

enum { PAGE = 4096, WINDOW = 16 << 20, TAIL = 3*512, OFFSET = 3793 };
#define BASE (0x120000000ULL + OFFSET)
static uint8_t image[2*WINDOW + TAIL];
static _Alignas(PAGE) uint8_t window[WINDOW+PAGE], disk[2*WINDOW+PAGE];
static uint64_t shipped, capacity, mapped, copied;
static unsigned active, maps, unmaps, allocs, frees;
static int fail_header, fail_alloc, fail_second, synced;
static blkdev_t *registered;

void printk(const char *fmt, ...) { (void)fmt; }

void *kva_map_phys_pages(uint64_t pa, uint32_t pages)
{
    assert(!active && !registered && !(pa % PAGE));
    assert(pages && pages <= WINDOW/PAGE + 1 && pa == BASE - OFFSET + copied);
    if (!allocs) {
        assert(!maps && pages == 2);
        if (fail_header) return NULL;
    } else if (fail_second && copied == WINDOW) {
        return NULL;
    }
    maps++;
    active = pages;
    mapped = pa;
    synced = 0;
    return window;
}

/* Simulate a noncoherent producer. Only synchronized ranges have the
 * correct data, and unmapping immediately overwrites the temporary VA. */
static void arch_dcache_civac_range(const void *addr, uint64_t len)
{
    assert(active && !synced && addr == window + OFFSET);
    assert(len && len <= WINDOW && OFFSET + len <= (uint64_t)active * PAGE);
    uint64_t off = mapped + OFFSET - BASE;
    assert(off + len <= shipped && off + len <= sizeof(image));
    if (allocs) {
        assert(off == copied);
        copied += len;
    } else {
        assert(!off && len == 1024 + 58);
    }
    memcpy(window + OFFSET, image + off, len);
    synced = 1;
}

void kva_unmap_keep_frames(void *base, uint64_t pages)
{
    assert(base == window && active == pages && synced);
    memset(window, 0x5e, pages * PAGE);
    active = 0;
    unmaps++;
}

void *kva_alloc_pages(uint64_t pages)
{
    assert(!active && !allocs && pages == (capacity + PAGE - 1)/PAGE);
    allocs++;
    if (fail_alloc) return NULL;
    /* Only the first window is reached in the >1 GiB failure fixture. */
    assert(fail_second || pages * PAGE <= sizeof(disk));
    memset(disk, 0xa5, fail_second ? WINDOW : pages * PAGE);
    return disk;
}

void kva_free_pages(void *base, uint64_t pages)
{
    assert(base == disk && pages == (capacity + PAGE - 1)/PAGE);
    assert(!active && !registered && !frees && copied == WINDOW);
    assert(!memcmp(disk, image, WINDOW));
    frees++;
}

int blkdev_register(blkdev_t *dev)
{
    assert(!registered && !active && !frees && copied == shipped);
    assert(!strcmp(dev->name, "ramdisk0") && dev->block_size == 512);
    assert(dev->block_count == capacity/512 && !dev->lba_offset);
    registered = dev;
    return 0;
}

enum scenario { MULTI, TRUNCATED, TINY, BAD_HEADER, NO_PAGES, PARTIAL };

static void check(enum scenario which)
{
    shipped = which == MULTI ? sizeof(image) : which == TINY ? 512 : 2*PAGE+37;
    if (which == PARTIAL) shipped = (1ULL << 30) + TAIL;
    capacity = shipped;
    fail_header = which == BAD_HEADER;
    fail_alloc = which == NO_PAGES;
    fail_second = which == PARTIAL;
    memset(image + 1024, 0, 58);
    if (which == TRUNCATED || which == TINY) {
        /* A tiny module ends before this apparent superblock. */
        image[1024+4] = 13;
        image[1024+24] = 2;
        image[1024+56] = 0x53;
        image[1024+57] = 0xef;
        if (which == TRUNCATED) capacity = 13*PAGE;
    }

    const uint8_t *bytes;
    uint64_t length;
    ramdisk_init(BASE, shipped);
    assert(!active && maps == unmaps);
    if (fail_header || fail_alloc || fail_second) {
        assert(!registered && ramdisk_get_blob(&bytes, &length) == -1);
        assert(allocs == (unsigned)!fail_header && frees == (unsigned)fail_second);
        if (fail_second) assert(copied == WINDOW && maps == 1);
        return;
    }
    assert(registered && allocs == 1 && !frees);
    assert(!ramdisk_get_blob(&bytes, &length) && bytes == disk && length == capacity);
    assert(!memcmp(bytes, image, shipped));
    for (uint64_t i = shipped; i < capacity; i++) assert(bytes[i] == 0);
    assert(bytes[shipped-1] == image[shipped-1]);
    uint8_t sector[512];
    assert(!registered->read(registered, capacity/512-1, 1, sector));
    assert(!memcmp(sector, bytes + capacity - 512, 512));
    if (which == MULTI) {
        assert(maps == 4);
        assert(!memcmp(sector, image + shipped - 512, 512));
    }
    assert(registered->read(registered, capacity/512, 1, sector) == -1);
}

int main(void)
{
    for (unsigned i = 0; i < sizeof(image); i++)
        image[i] = (uint8_t)(i*37 + (i >> 9) + (i >> 24));
    /* Each case starts with the driver's boot-time state. */
    for (unsigned i = MULTI; i <= PARTIAL; i++) {
        pid_t pid = fork();
        assert(pid >= 0);
        if (!pid) { check(i); _exit(0); }
        int status;
        assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
    }
}
"""

kernel = ROOT / "kernel"
run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
           *(f"-I{kernel / subdir}" for subdir in ("", "fs", "mm", "core", "arch/x86_64")))
print("RAM disk window copies, final sector, ext2 extension and failed remap cleanup passed")
