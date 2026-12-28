#!/usr/bin/env python3
"""Check CAB5 packet words and rejected requests against the live heap API."""

from c_source import ROOT, run_host_c


HARNESS = r"""
#include "nvidia/copy.h"
#include <assert.h>
#include <string.h>

static struct nv_region at(struct nv_region r, uint32_t offset)
{
    r.offset = offset;
    return r;
}

static void mixed_heaps(void)
{
    struct nv_heap host, vram;
    struct nv_region cpu = { .heap = &host }, gpu = { .heap = &vram };
    struct nv_copy cmd;
    assert(nv_heap_init(&host, (1ull << 40) - 4096, 8192));
    assert(nv_heap_init(&vram, 0x1234ffffe000ull, 8192));
    assert(nv_alloc(&host, 8192, 4096, &cpu.buffer));
    assert(nv_alloc(&vram, 8192, 4096, &gpu.buffer));

    /* Only the semaphore is constrained to the low 40 bits. Use the last
     * legal word as the fence, then reverse direction into host memory. */
    struct nv_region signal = at(cpu, 4092);
    assert(nv_copy_encode(&cmd, at(gpu, 32), at(cpu, 64), 1024, signal, 7));
    assert(cmd.words[1] == 0xff && cmd.words[2] == 0xfffff040);
    assert(cmd.words[3] == 0x1234 && cmd.words[4] == 0xffffe020);
    assert(cmd.words[12] == 0xff && cmd.words[13] == 0xfffffffc && cmd.words[14] == 7);
    assert(nv_copy_encode(&cmd, at(cpu, 4096), at(gpu, 32), 1024, signal, 8));
    assert(cmd.words[1] == 0x1234 && cmd.words[2] == 0xffffe020);
    assert(cmd.words[3] == 0x100 && cmd.words[4] == 0);
    assert(cmd.words[12] == 0xff && cmd.words[13] == 0xfffffffc && cmd.words[14] == 8);
    assert(nv_copy_encode(&cmd, at(gpu, 1024), gpu, 1024, signal, 9));

    struct nv_copy before = cmd;
    assert(!nv_copy_encode(&cmd, gpu, cpu, 1, at(cpu, 4096), 9));
    assert(!nv_copy_encode(&cmd, gpu, cpu, 1, at(cpu, 5), 9));
    assert(!nv_copy_encode(&cmd, gpu, cpu, 1, at(cpu, 8192), 9));
    assert(!nv_copy_encode(&cmd, gpu, cpu, 4093, signal, 9));
    assert(!nv_copy_encode(&cmd, cpu, gpu, 4093, signal, 9));
    struct nv_region wrong = { &vram, cpu.buffer, 0 };
    assert(!nv_copy_encode(&cmd, wrong, gpu, 1, signal, 9));
    assert(!nv_copy_encode(&cmd, gpu, wrong, 1, signal, 9));
    assert(!nv_copy_encode(&cmd, gpu, cpu, 1, at(wrong, 4), 9));
    /* Compare GPU addresses even if two heaps describe the same memory. */
    assert(nv_heap_init(&vram, cpu.buffer.va, 8192));
    assert(nv_alloc(&vram, 8192, 4096, &gpu.buffer));
    assert(!nv_copy_encode(&cmd, at(gpu, 3), cpu, 4, signal, 9));
    assert(!nv_copy_encode(&cmd, at(gpu, 4092), cpu, 4, signal, 9));
    assert(!memcmp(&cmd, &before, sizeof(cmd)));
}

static void pitched_copy(void)
{
    struct nv_heap h;
    struct nv_region src = { .heap = &h }, dst = src, fence = src;
    struct nv_copy cmd;
    /* 2560 pixels per row at four bytes each. No padding is allocated
     * after the last destination row, so the fence can immediately follow. */
    assert(nv_heap_init(&h, 0x3500000000ull, 2 << 20));
    assert(nv_alloc(&h, 64 * 10240, 4096, &src.buffer));
    assert(nv_alloc(&h, 63 * 16384 + 10240, 4096, &dst.buffer));
    assert(nv_alloc(&h, 4, 4, &fence.buffer));
    assert(nv_copy_2d_encode(&cmd, dst, 16384, src, 10240, 10240, 64, fence, 7));
    const uint32_t expected[] = {
        0x20088100, 0x35, 0, 0x35, 0xa0000, 10240, 16384, 10240, 64,
        0x200180c0, 0x382,
        0x20038090, 0x35, 0x19e800, 7,
        0x200180c0, 0x0c,
    };
    assert(!memcmp(cmd.words, expected, sizeof(expected)));
    assert(nv_copy_2d_encode(&cmd, src, 10240, dst, 16384, 10240, 64, fence, 8));
    assert(cmd.words[5] == 16384 && cmd.words[6] == 10240);
    struct nv_copy before = cmd;
    assert(!nv_copy_2d_encode(&cmd, dst, 16384, at(src, 1), 10240, 10240, 64, fence, 7));
    assert(!nv_copy_2d_encode(&cmd, at(dst, 1), 16384, src, 10240, 10240, 64, fence, 7));
    assert(!nv_copy_2d_encode(&cmd, dst, 16, src, 16, 0, 1, fence, 7));
    assert(!nv_copy_2d_encode(&cmd, dst, 16, src, 16, 16, 0, fence, 7));
    assert(!nv_copy_2d_encode(&cmd, dst, 0, src, 16, 16, 1, fence, 7));
    assert(!nv_copy_2d_encode(&cmd, dst, 16, src, 0, 16, 1, fence, 7));
    assert(!nv_copy_2d_encode(&cmd, dst, 15, src, 16, 16, 2, fence, 7));
    assert(!nv_copy_2d_encode(&cmd, dst, 16, src, 15, 16, 2, fence, 7));

    /* Each overflowing span would fit if narrowed to 32 bits too early. */
    assert(!nv_copy_2d_encode(&cmd, dst, 1u << 31, src, 16, 16, 3, fence, 7));
    assert(!nv_copy_2d_encode(&cmd, dst, 16, src, UINT32_MAX, 16, 2, fence, 7));
    /* A second row can collide with another slice or surround a fence. */
    assert(!nv_copy_2d_encode(&cmd, at(src, 512), 16, src, 512, 16, 2, fence, 7));
    assert(!nv_copy_2d_encode(&cmd, dst, 512, src, 16, 16, 2, at(dst, 256), 7));
    assert(!nv_copy_2d_encode(&cmd, dst, 16, src, 512, 16, 2, at(src, 512), 7));
    assert(nv_free(&h, src.buffer));
    assert(!nv_copy_2d_encode(&cmd, dst, 16384, src, 10240, 10240, 64, fence, 7));
    assert(!memcmp(&cmd, &before, sizeof(cmd)));
}

int main(void)
{
    mixed_heaps();
    pitched_copy();
    struct nv_heap h;
    struct nv_region src = { .heap = &h }, dst = src, fence = src;
    struct nv_region small = src, odd = src, replacement = src;
    struct nv_copy cmd;
    assert(nv_heap_init(&h, 0x34ffffe000ull, 0x8000));
    assert(nv_alloc(&h, 0x3000, 4096, &src.buffer));
    assert(nv_alloc(&h, 0x2000, 4096, &dst.buffer));
    assert(nv_alloc(&h, 4, 4, &fence.buffer));

    /* A 17-byte copy across a 4 GiB address boundary. Check every packet
     * against literal CAB5 headers, including high-before-low ordering. */
    assert(nv_copy_encode(&cmd, at(dst, 0x123), at(src, 0x1ff8), 17, fence, 0xfedcba98));
    const uint32_t expected[] = {
        0x20088100, 0x34, 0xfffffff8, 0x35, 0x1123, 17, 17, 17, 1,
        0x200180c0, 0x182,
        0x20038090, 0x35, 0x3000, 0xfedcba98,
        0x200180c0, 0x0c,
    };
    _Static_assert(sizeof(cmd) == sizeof(expected), "CAB5 packet size");
    assert(!memcmp(cmd.words, expected, sizeof(expected)));

    /* Addition of an offset must carry into the high word. */
    assert(nv_copy_encode(&cmd, at(dst, 0x1fff), at(src, 0x2fff), 1, fence, 1));
    assert(cmd.words[1] == 0x35 && cmd.words[2] == 0xfff);
    assert(cmd.words[3] == 0x35 && cmd.words[4] == 0x2fff);

    /* The fence and both slices can be adjacent within one allocation. */
    assert(nv_copy_encode(&cmd, at(src, 12), at(src, 4), 8, src, 2));
    struct nv_copy before = cmd;
    assert(!nv_copy_encode(&cmd, at(src, 11), at(src, 4), 8, src, 2));
    assert(!nv_copy_encode(&cmd, at(src, 4), at(src, 11), 8, src, 2));
    assert(!nv_copy_encode(&cmd, at(src, 4), at(src, 4), 1, fence, 2));
    assert(!nv_copy_encode(&cmd, dst, at(src, 3), 1, src, 2));
    assert(!nv_copy_encode(&cmd, at(dst, 3), src, 1, dst, 2));
    assert(nv_alloc(&h, 3, 4, &small.buffer));
    assert(nv_alloc(&h, 4, 1, &odd.buffer) && (odd.buffer.va & 3));
    assert(!nv_copy_encode(&cmd, dst, src, 1, small, 2));
    assert(!nv_copy_encode(&cmd, dst, src, 1, odd, 2));
    assert(!nv_copy_encode(&cmd, dst, src, 0, fence, 2));
    assert(!nv_copy_encode(&cmd, dst, src, 1, fence, 0));
    assert(!nv_copy_encode(&cmd, dst, src, UINT32_MAX, fence, 2));
    assert(!nv_copy_encode(&cmd, at(dst, UINT32_MAX), src, 2, fence, 2));
    assert(!nv_copy_encode(&cmd, dst, at(src, 0x2fff), 2, fence, 2));
    assert(!nv_copy_encode(&cmd, at(dst, 0x1fff), src, 2, fence, 2));
    assert(!nv_copy_encode(NULL, dst, src, 1, fence, 2));
    assert(!nv_copy_encode(&cmd, (struct nv_region){0}, src, 1, fence, 2));
    assert(nv_free(&h, src.buffer));
    assert(nv_alloc(&h, src.buffer.size, 4096, &replacement.buffer));
    assert(replacement.buffer.va == src.buffer.va);
    assert(!nv_copy_encode(&cmd, dst, src, 1, fence, 2));
    assert(!nv_copy_encode(&cmd, src, dst, 1, fence, 2));
    assert(nv_free(&h, fence.buffer));
    assert(!nv_copy_encode(&cmd, dst, replacement, 1, fence, 2));
    assert(!memcmp(&cmd, &before, sizeof(cmd)));
}
"""

drivers = ROOT / "kernel/drivers"
run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
           f"-I{drivers}", str(drivers / "nvidia/copy.c"), str(drivers / "nvidia/memory.c"))
print("NVIDIA CAB5 copy and fence encoding passed")
