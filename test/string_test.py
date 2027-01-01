#!/usr/bin/env python3
"""Compare the kernel memory primitives with libc on short and long overlaps."""
from c_source import ROOT, run_host_c

run_host_c(r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#undef memcpy
#undef memmove
#undef memset
#undef memcmp
#undef strlen
#define memcpy test_copy
#define memmove test_move
#define memset test_set
#define memcmp test_compare
#define strlen test_length
#include "kernel/lib/string.c"
#undef memcpy
#undef memmove
#undef memset
#undef memcmp
#undef strlen

static unsigned char a[8448], b[8448], initial[8448];
int main(void)
{
    for (size_t i = 0; i < sizeof(a); ++i)
        initial[i] = (unsigned char)(i*43 + i/17);
    for (size_t j = 0; j < 104; j++) {
        size_t n = j < 96 ? j : 8192 - (j-96);
        for (size_t offset = 0; offset < 8; ++offset) {
            for (int delta = -65; delta <= 65; ++delta) {
                size_t d = offset + 80, s = d + delta;
                memcpy(a, initial, sizeof(a));
                memcpy(b, initial, sizeof(a));
                assert(test_move(a+d, a+s, n) == a+d);
                memmove(b+d, b+s, n);
                assert(!memcmp(a, b, sizeof(a)));
            }
            assert(test_set(a+offset, 0x1c5, n) == a+offset);
            memset(b+offset, 0x1c5, n);
            assert(!memcmp(a, b, sizeof(a)));
            assert(test_copy(a+offset, initial+7-offset, n) == a+offset);
            memcpy(b+offset, initial+7-offset, n);
            assert(!memcmp(a, b, sizeof(a)));
        }
    }
    return 0;
}
""", "-I", ROOT, "-O2", "-ffreestanding", "-Wno-unknown-attributes",
           "-fsanitize=undefined", "-fno-sanitize-recover=all")
print("memory primitives: all offsets, short tails and overlapping moves PASS")
