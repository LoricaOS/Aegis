#!/usr/bin/env python3
"""Check the QEMU host validator against real CAB5 packets without a GPU."""
from c_source import ROOT, run_host_c
from nvidia_copy_qemu import FAILED, MAGIC, PACKETS, SIZES, state, validate, wait_for


class Guest:
    def poll(self):
        return None


# Only the single aligned state word can change in an acknowledgement.
box = bytearray(MAGIC.to_bytes(4, "little") + bytes(4) + b"mapping")
for wanted in (1, 3, 5, 7, 9):
    state(box).value = wanted
    wait_for(box, wanted, Guest())
    assert box == MAGIC.to_bytes(4, "little") + wanted.to_bytes(4, "little") + b"mapping"
for bad in (0, 4, FAILED):
    state(box).value = bad
    try:
        wait_for(box, 3, Guest())
    except RuntimeError:
        continue
    raise AssertionError(f"guest state {bad} unexpectedly accepted")


VIDEO, HOST = 0x1234FFFFE000, 0x10FFFFF000
HARNESS = r"""
#include "nvidia/copy.h"
#include <assert.h>
#include <stdio.h>

int main(void)
{
    struct nv_heap video, host;
    struct nv_region v = { .heap = &video }, h = { .heap = &host };
    assert(nv_heap_init(&video, VIDEO, 4 << 20) && nv_heap_init(&host, HOST, 4 << 20));
    assert(nv_alloc(&video, 4 << 20, 4096, &v.buffer));
    assert(nv_alloc(&host, 4 << 20, 4096, &h.buffer));
    const unsigned sizes[] = {4096, 65539, 1048576, 655360};
    for (unsigned i = 0; i < 4; ++i) {
        unsigned n = sizes[i], row = i == 3 ? 1048576 + 128 : (n + 131) & ~3u;
        unsigned step = (row + 4095) & ~4095u;
        struct nv_region src[] = {h, h, v, v, v}, dst[] = {v, v, v, h, h};
        src[1].offset = dst[1].offset = src[3].offset = dst[4].offset = step;
        src[2].offset = 64;
        dst[2].offset = step + 64;
        dst[3].offset = 2 * step;
        for (unsigned j = 0; j < 5; ++j) {
            struct nv_copy cmd;
            struct nv_region fence = {&host, h.buffer, 3 * step + 4 * j};
            uint32_t token = 0xa5010001u + 16 * i + j;
            if (i == 3 && j == 2)
                assert(nv_copy_2d_encode(&cmd, dst[j], 16384, src[j], 10240, 10240, 64, fence, token));
            else
                assert(nv_copy_encode(&cmd, dst[j], src[j], j == 2 ? n : row, fence, token));
            for (unsigned k = 0; k < sizeof(cmd); ++k)
                printf("%02x", ((unsigned char *)&cmd)[k]);
        }
    }
}
"""

drivers = ROOT / "kernel/drivers"
data = run_host_c(HARNESS, f"-DVIDEO={VIDEO}ull", f"-DHOST={HOST}ull", f"-I{drivers}",
                  str(drivers / "nvidia/copy.c"), str(drivers / "nvidia/memory.c"))
batches = list(PACKETS.iter_unpack(bytes.fromhex(data)))
assert len(batches) == len(SIZES) == 4
for i, words in enumerate(batches):
    row, step, tokens = validate(words, i, VIDEO, HOST)
    assert row == words[7] and VIDEO + step == (words[20] << 32 | words[21])
    assert tokens == words[14::17] and words[41] * words[42] == SIZES[i]
    for j in range(len(words)):
        altered = list(words)
        altered[j] ^= 1
        try:
            validate(tuple(altered), i, VIDEO, HOST)
        except ValueError:
            continue
        raise AssertionError(f"batch {i} accepted a changed word {j}")

print("NVIDIA host validated four CAB5 batches and rejected all 340 word mutations")
