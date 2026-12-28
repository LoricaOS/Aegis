#!/usr/bin/env python3
"""Decode the CA6F queue and execute its CAB5 copies in separate test buffers."""
from c_source import ROOT, run_host_c

HARNESS = r"""
#include <assert.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define ARCH_H
void arch_wmb(void);
uint64_t arch_clock_mono_ns(void);
void arch_pause(void);
#include "nvidia/gsp_submit.c"
#include "nvidia/gsp_copy_test.c"

/* Expected command stream, independently of the driver's layout constants. */
enum {
    row_bytes = 2560 * 4, row_pitch = 16384, rows = 1080, chunk = 48 * 1024,
    src_size = row_bytes * rows, dst_size = row_pitch * rows,
    upload_src = 3, upload_dst = upload_src + src_size / chunk,
    frame_copy = upload_dst + dst_size / chunk,
    read_src = frame_copy + 1, read_dst = read_src + src_size / chunk,
    submissions = read_dst + dst_size / chunk
};
_Static_assert(submissions == 1174, "two full GPFIFO wraps and 150 more entries");

static const uint64_t bar = 0x80000000, sys = 0x1000000000ull, dev = 0x1000010000ull;
static const uint32_t token = 0x400d0031;
static _Alignas(4096) uint8_t host[65536], video_mem[src_size + dst_size];
static uint32_t userd[1024], mmio[1024];
static unsigned mapped, maps, barriers, kicks, passes, byte, skip, damaged, spins;
static uint64_t now;
static enum { GOOD, NO_MAP, NO_PUT, STUCK, TIMEOUT, SKIP, BAD_FENCE, BAD_INPUT,
              BAD_SOURCE, BAD_DEST, FAKE, STALE, BAD_READ } fault;

void printk(const char *fmt, ...)
{
    if (strstr(fmt, "native CAB5 PASS")) {
        assert(!mapped && kicks == submissions && barriers == 2 * submissions);
        char line[128];
        va_list args;
        va_start(args, fmt);
        vsnprintf(line, sizeof(line), fmt, args);
        va_end(args);
        assert(strstr(line, "submissions=1174 fences=1186 wraps=2\n"));
        passes++;
    }
}

void *kva_map_mmio(uint64_t pa, uint32_t pages)
{
    assert(pa == bar + 0xbb0000 && pages == 1 && !mapped && !maps++);
    if (fault == NO_MAP) return NULL;
    mapped = 1;
    return mmio;
}

void kva_unmap_keep_frames(void *ptr, uint64_t n)
{
    assert(mapped && ptr == mmio && n == 1);
    mapped = 0;
}

static uint32_t word(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

/* Check the producer publishes the descriptor before USERD, then USERD
 * before the BAR0 doorbell. This GPU never shares a CPU pointer to VRAM. */
void arch_wmb(void)
{
    unsigned i = barriers / 2;
    assert(mapped && i == kicks && i < submissions && !mmio[0x90 / 4]);
    assert(userd[0x8c / 4] == (i + barriers % 2) % 512);
    uint64_t entry;
    memcpy(&entry, host + 8 * (i % 512), 8);
    unsigned words = !i ? 87 : i < upload_src ? 85 : 17;
    assert((entry & 0xffffffffffull) == sys + 4096 + 512 * (i % 8));
    assert((entry >> 40) == (words << 2 | 2u));
    assert(!word(host + 8192 + 64 * (i % 8)));
    if (++barriers == 2 && fault == NO_PUT) userd[0x8c / 4] = 0;
}

uint64_t arch_clock_mono_ns(void) { return now; }

static uint8_t *translate(uint64_t va, uint32_t length)
{
    uint64_t base = va < dev ? sys : dev;
    size_t size = va < dev ? sizeof(host) : sizeof(video_mem);
    assert(va >= base && length <= size && va - base <= size - length);
    return (va < dev ? host : video_mem) + (va - base);
}

void arch_pause(void)
{
    assert(mapped && kicks < submissions && mmio[0x90 / 4] == token);
    assert(userd[0x8c / 4] == (kicks + 1) % 512 && barriers == 2 * (kicks + 1));
    if (fault == STUCK) {
        assert(++spins <= 1000000);
        return;
    }
    now += 100000000ull;
    if (fault == TIMEOUT) {
        assert(now <= 3000000000ull);
        return;
    }

    unsigned i = kicks++;
    mmio[0x90 / 4] = 0;
    const uint8_t *pb = host + 4096 + 512 * (i % 8);
    if (!i) {
        assert(word(pb) == 0x20018000 && word(pb + 4) == 0xcab5);
        pb += 8;
    }
    const uint64_t src[] = {sys + 0x3000, sys + 0x7000, dev + 64, dev + src_size, dev};
    const uint64_t dst[] = {dev, dev + src_size, dev + src_size + 64, sys + 0xb000, sys + 0x7000};
    const unsigned widths[] = {4096, 8195, 320};
    uint64_t fences = sys + 0x2000 + 64 * (i % 8);
    for (unsigned j = 0; j < (i < upload_src ? 5u : 1u); ++j) {
        uint32_t cmd[17];
        memcpy(cmd, pb + j * 68, sizeof(cmd));
        uint32_t width, stride, lines;
        uint64_t from = (uint64_t)cmd[1] << 32 | cmd[2], to = (uint64_t)cmd[3] << 32 | cmd[4];
        if (i < upload_src) {
            assert(from == src[j] && to == dst[j]);
            width = j == 2 ? widths[i] : 16384;
            lines = j == 2 && i == 2 ? 31 : 1;
            stride = lines > 1 ? 512 : width;
        } else if (i == frame_copy) {
            assert(from == dev && to == dev + src_size);
            width = row_bytes;
            stride = row_pitch;
            lines = rows;
        } else {
            const uint8_t *stage = host + 0x3000;
            width = stride = chunk;
            lines = 1;
            if (i < frame_copy) {
                assert(from == sys + 0x3000 && to == dev + (i - upload_src) * chunk);
                if (i < upload_dst) {
                    assert(memcmp(stage, stage + 1, chunk - 1));
                    if (i > upload_src) assert(memcmp(stage, translate(to - chunk, chunk), chunk));
                } else {
                    assert(*stage == 0xa5 && !memcmp(stage, stage + 1, chunk - 1));
                }
            } else {
                assert(from == dev + (i - read_src) * chunk && to == sys + 0x3000);
                assert(*stage == 0xc3 && !memcmp(stage, stage + 1, chunk - 1));
            }
        }
        assert(cmd[0] == 0x20088100 && cmd[9] == 0x200180c0 && cmd[11] == 0x20038090);
        assert(cmd[10] == (lines > 1 ? 0x382 : 0x182));
        assert(cmd[15] == 0x200180c0 && cmd[16] == 0x0c);
        assert(cmd[5] == width && cmd[6] == stride && cmd[7] == width && cmd[8] == lines);
        uint64_t fence = (uint64_t)cmd[12] << 32 | cmd[13];
        assert(fence == fences + j*4 && !word(translate(fence, 4)));
        assert(cmd[14] == 0xce040001u + 16*i + j);
        if (fault != FAKE && !(fault == SKIP && j == skip && i == damaged))
            for (unsigned y = 0; y < lines; ++y)
                memcpy(translate(to + y*cmd[6], width), translate(from + y*cmd[5], width), width);
        uint32_t completion = cmd[14];
        if (fault == STALE && i == damaged) completion -= 8 * 16;
        memcpy(translate(fence, 4), &completion, 4);
    }
    if (damaged != i) return;
    if (fault == BAD_FENCE) translate(fences, 20)[skip * 4] ^= 1;
    if (fault == BAD_INPUT) host[0x3000 + byte] ^= 1;
    if (fault == BAD_SOURCE) host[0x7000 + byte] ^= 1;
    if (fault == BAD_DEST) host[0xb000 + byte] ^= 1;
    if (fault == BAD_READ) host[0x3000 + byte] ^= 1;
}

static void reset(int how)
{
    fault = how;
    mapped = maps = barriers = kicks = passes = spins = 0;
    now = 0;
    memset(userd, 0, sizeof(userd));
    memset(mmio, 0, sizeof(mmio));
    memset(host, 0x21, sizeof(host));
    if (how == GOOD || damaged >= upload_src) {
        memset(video_mem, 0x6a, sizeof(video_mem));
    } else {
        memset(video_mem, 0x6a, 16384);
        memset(video_mem + src_size, 0x6a, 16384);
    }
}

static void run(int how)
{
    reset(how);
    assert(nv_gsp_submit_test(bar, userd, token, host, sys, dev) == (how == GOOD));
    assert(!mapped && maps == 1 && passes == (how == GOOD));
    if (how == GOOD) {
        uint8_t padding[row_pitch - row_bytes];
        memset(padding, 0xa5, sizeof(padding));
        for (unsigned y = 0; y < rows; y++) {
            const uint8_t *out = video_mem + src_size + y * row_pitch;
            assert(!memcmp(out, video_mem + y * row_bytes, row_bytes));
            assert(!memcmp(out + row_bytes, padding, sizeof(padding)));
        }
    } else if (how == STUCK || how == TIMEOUT || how == NO_PUT || how == NO_MAP) {
        assert(!kicks);
        if (how == STUCK) assert(spins);
        if (how == TIMEOUT) assert(now == 3000000000ull);
    } else if (how == SKIP && damaged >= upload_src && damaged <= frame_copy) {
        /* Lost uploads become visible on the corresponding readback. */
        unsigned detected = damaged == frame_copy ? read_dst : read_src + damaged - upload_src;
        assert(kicks == detected + 1);
    } else {
        assert(kicks == damaged + 1);
    }
    for (unsigned i = 0; i < 1024; i++) {
        if (i != 0x90 / 4) assert(!mmio[i]);
        if (i != 0x8c / 4) assert(!userd[i]);
    }
}

int main(void)
{
    reset(GOOD);
    assert(!nv_gsp_submit_test(0, userd, token, host, sys, dev));
    assert(!nv_gsp_submit_test(UINT64_MAX - 4095, userd, token, host, sys, dev));
    assert(!nv_gsp_submit_test(bar, userd, 0xd0031, host, sys, dev));
    assert(!nv_gsp_submit_test(bar, userd, UINT32_MAX, host, sys, dev));
    assert(!nv_gsp_submit_test(bar, userd, token, host, sys, sys + 4096));
    assert(!nv_gsp_submit_test(bar, userd, token, host, sys, dev + 1));
    assert(!nv_gsp_submit_test(bar, userd, token, host, (1ull << 40) - 4096, dev));
    assert(!nv_gsp_submit_test(bar, userd, token, host + 1, sys, dev));
    userd[0x8c / 4] = 1;
    assert(!nv_gsp_submit_test(bar, userd, token, host, sys, dev));
    assert(!maps && !barriers);
    run(GOOD);
    run(NO_MAP);
    run(NO_PUT);
    run(STUCK);
    run(TIMEOUT);
    run(FAKE);
    for (damaged = 0; damaged < 3; damaged++) {
        for (skip = 0; skip < 5; skip++) {
            run(SKIP);
            run(BAD_FENCE);
        }
        byte = 190;
        run(BAD_INPUT);
        run(BAD_SOURCE);
        run(BAD_DEST);
        byte = 63;
        run(BAD_DEST);
        byte = 16383;
        run(BAD_DEST);
        byte = 64 + (damaged == 2 ? 30*512 + 320 : (damaged ? 8195 : 4096));
        run(BAD_DEST);
        byte--;
        run(BAD_DEST);
    }
    /* A completion from the previous owner of this 64-byte slot is stale,
     * including when the 512-entry ring wraps at PUT=0. */
    damaged = 8;
    run(STALE);
    damaged = 511;
    run(STALE);
    damaged = 1024;
    run(STALE);

    skip = 0;
    const unsigned lost[] = {upload_src + 1, upload_dst, frame_copy, read_src, submissions - 1};
    for (unsigned i = 0; i < sizeof(lost) / sizeof(*lost); ++i) {
        damaged = lost[i];
        run(SKIP);
    }
    damaged = read_dst - 1;
    byte = chunk - 1;  /* Last byte of the source. */
    run(BAD_READ);
    damaged = submissions - 1;
    byte = chunk - row_pitch + row_bytes - 1;  /* Last byte of visible pixels. */
    run(BAD_READ);
    byte++;  /* First padding byte of the last line. */
    run(BAD_READ);
    byte = chunk - 1;
    run(BAD_READ);
}
"""

kernel = ROOT / "kernel"
nv = kernel / "drivers/nvidia"
run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
           f"-I{kernel / 'drivers'}", f"-I{kernel / 'mm'}", f"-I{kernel / 'core'}",
           f"-I{kernel / 'arch/x86_64'}", str(nv / "copy.c"), str(nv / "memory.c"))
print("GB205 CA6F ring wraps, 1174 submissions, 2560x1080 CAB5 copy, padding and fault checks passed")
