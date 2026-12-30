#!/usr/bin/env python3
"""Exercise the GPU VA suballocator without accessing a GPU."""
from c_source import ROOT, run_host_c

HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "nvidia/memory.c"

#define BASE 0x123400001000ULL
#define TOP  (1ULL << 48)

static void limits(void)
{
    struct nv_heap h = {0};
    struct nv_buffer b = {0};
    uint64_t va;
    assert(!nv_alloc(&h, 4, 4, &b));
    assert(!nv_heap_init(NULL, BASE, 4096));
    assert(!nv_heap_init(&h, 0, 4096));
    assert(!nv_heap_init(&h, BASE, 0));
    assert(!nv_heap_init(&h, BASE + 1, 4096));
    assert(!nv_heap_init(&h, BASE, 4097));
    assert(!nv_heap_init(&h, TOP, 4096));
    assert(!nv_heap_init(&h, TOP - 4096, 8192));
    assert(!nv_heap_init(&h, UINT64_MAX - 4095, 8192));
    assert(nv_heap_init(&h, TOP - 4096, 4096));
    assert(!nv_alloc(NULL, 4, 4, &b));
    assert(!nv_alloc(&h, 4, 4, NULL));
    assert(!nv_alloc(&h, 0, 1, &b));
    assert(!nv_alloc(&h, 1, 0, &b));
    assert(!nv_alloc(&h, 7, 3, &b));
    assert(!nv_alloc(&h, 1, 8192, &b));
    assert(!nv_alloc(&h, UINT32_MAX, 1, &b));
    assert(nv_alloc(&h, 4096, 4096, &b));
    assert(b.va == TOP - 4096 && b.size == 4096);
    assert(!nv_alloc(&h, 1, 1, &b));
    assert(nv_range(&h, b, 4095, 1, &va) && va == TOP - 1);
    assert(!nv_range(&h, b, 4096, 1, &va));
    assert(!nv_range(&h, b, 4095, 2, &va));
    assert(!nv_range(&h, b, 1, UINT32_MAX, &va));
    assert(!nv_range(&h, b, UINT32_MAX, 2, &va));
    assert(!nv_range(&h, b, 0, 0, &va));
    assert(!nv_range(&h, b, 0, 1, NULL));
    assert(va == TOP - 1);
    assert(nv_free(&h, b));

    /* Alignment applies to GPU addresses, including above 4 GiB. */
    assert(nv_heap_init(&h, BASE, 0xfffff000u));
    assert(nv_alloc(&h, 0x80000000u, 0x80000000u, &b));
    assert(b.va == 0x123480000000ULL);
    assert(nv_range(&h, b, 0x7fffffffu, 1, &va) && va == 0x1234ffffffffULL);
    assert(nv_free(&h, b));
}

static void identities(void)
{
    struct nv_heap a, b;
    struct nv_buffer old, other, fresh;
    uint64_t va;
    assert(nv_heap_init(&a, BASE, 4096) && nv_heap_init(&b, BASE, 4096));
    assert(nv_alloc(&a, 37, 64, &old) && nv_alloc(&b, 37, 64, &other));
    assert(old.va == other.va && old.size == other.size);
    assert(!nv_range(&b, old, 0, 1, &va) && !nv_free(&b, old));
    assert(nv_free(&b, other));
    struct nv_heap copy = a;
    assert(!nv_range(&copy, old, 0, 1, &va) && !nv_free(&copy, old));
    struct nv_buffer changed = old;
    changed.size++;
    assert(!nv_range(&a, changed, 0, 1, &va) && !nv_free(&a, changed));
    changed = old;
    changed.va++;
    assert(!nv_range(&a, changed, 0, 1, &va) && !nv_free(&a, changed));
    assert(nv_free(&a, old) && !nv_free(&a, old));
    assert(nv_alloc(&a, 37, 64, &fresh) && fresh.va == old.va);
    assert(!nv_range(&a, old, 0, 1, &va) && !nv_free(&a, old));
    assert(nv_heap_init(&a, BASE, 4096));
    assert(nv_alloc(&a, 37, 64, &other) && other.va == fresh.va);
    assert(!nv_range(&a, fresh, 0, 1, &va) && !nv_free(&a, fresh));
    assert(nv_range(&a, other, 0, 37, &va) && va == BASE);
    assert(nv_free(&a, other));
}

static void metadata(void)
{
    struct nv_heap h;
    struct nv_buffer cells[NV_MAX_BUFFERS], extra;
    assert(nv_heap_init(&h, BASE, 4096));
    for (unsigned i = 0; i < NV_MAX_BUFFERS; ++i) {
        assert(nv_alloc(&h, 1, 1, &cells[i]));
        assert(cells[i].va == BASE + i);
    }
    assert(!nv_alloc(&h, 1, 1, &extra));
    assert(nv_free(&h, cells[1]));
    assert(nv_alloc(&h, 1, 1, &extra) && extra.va == BASE + 1);
    assert(nv_free(&h, extra));
    for (unsigned i = 0; i < NV_MAX_BUFFERS; ++i)
        if (i != 1)
            assert(nv_free(&h, cells[i]));
    assert(nv_alloc(&h, 4096, 1, &extra) && extra.va == BASE);
}

static void first_fit(void)
{
    struct nv_heap h;
    struct nv_buffer slots[32] = {0};
    unsigned char used[4096] = {0};
    uint32_t seed = 13;
    assert(nv_heap_init(&h, BASE, sizeof(used)));
    for (unsigned i = 0; i < 10000; ++i) {
        seed = seed * 1664525u + 1013904223u;
        struct nv_buffer *b = &slots[seed >> 27];
        if (b->size) {
            assert(nv_free(&h, *b));
            memset(used + (b->va - BASE), 0, b->size);
            b->size = 0;
            continue;
        }
        /* Determine the first fitting span directly from occupied bytes. */
        unsigned size = 1 + ((seed >> 7) & 511), align = 1u << (seed % 10);
        unsigned pos;
        for (pos = 0; pos + size <= sizeof(used); pos += align)
            if (!memchr(used + pos, 1, size))
                break;
        int ok = nv_alloc(&h, size, align, b);
        assert(ok == (pos + size <= sizeof(used)));
        if (ok) {
            assert(b->va == BASE + pos && b->size == size);
            memset(used + pos, 1, size);
        }
    }
}

int main(void)
{
    limits();
    identities();
    metadata();
    first_fit();
    /* Force ID exhaustion and verify the final ID cannot wrap. */
    struct nv_heap h;
    struct nv_buffer b;
    last_id = UINT64_MAX - 1;
    assert(nv_heap_init(&h, BASE, 4096));
    assert(nv_alloc(&h, 1, 1, &b) && b.id == UINT64_MAX);
    assert(!nv_alloc(&h, 1, 1, &b));
    assert(nv_free(&h, b));
    assert(!nv_alloc(&h, 1, 1, &b));
}
"""

run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
           f"-I{ROOT / 'kernel/drivers'}")
print("NVIDIA GPU VA alignment, first fit, reuse, handle lifetime and bounds passed")
