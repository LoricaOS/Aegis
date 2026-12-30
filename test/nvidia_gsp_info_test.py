#!/usr/bin/env python3
"""Exercise R570 static-info parsing using a byte-level reply fixture."""
from c_source import ROOT, run_host_c

HARNESS = r"""
#include "gsp_info.h"
#include <assert.h>
#include <string.h>

_Static_assert(NV_GSP_INFO_BYTES == 1656, "R570.144 static info");
static _Alignas(8) uint8_t storage[1657];
static uint8_t *const reply = storage + 1;  /* deliberately unaligned */
static const uint64_t gib = 1ULL << 30;

static void put(uint8_t *p, uint64_t v, unsigned bytes)
{
    for (unsigned i = 0; i < bytes; ++i)
        p[i] = (uint8_t)(v >> (8 * i));
}

static uint8_t *region(unsigned i, uint64_t base, uint64_t limit)
{
    uint8_t *r = reply + 352 + i * 48;
    put(r, base, 8);
    put(r + 8, limit, 8);
    put(r + 16, 0, 8);
    r[28] = r[29] = 1;
    r[30] = 0;
    return r;
}

static void fixture(unsigned count)
{
    /* Poison padding, deprecated blacklist and unused entries. */
    memset(reply, 0xcc, 1656);
    put(reply + 344, count, 4);
    put(reply + 1600, 0xc1e00004, 4);
    put(reply + 1604, 0x800001, 4);
    put(reply + 1608, 0x800002, 4);
    for (unsigned i = 0; i < count && i < 16; ++i)
        region(i, i * 4096, (i + 1) * 4096 - 1);
}

static void reject(const uint8_t *p, uint32_t bytes, uint32_t capacity)
{
    struct nv_gsp_info out, before;
    memset(&out, 0x5a, sizeof(out));
    memcpy(&before, &out, sizeof(out));
    assert(!nv_gsp_info(p, bytes, capacity, &out));
    assert(!memcmp(&before, &out, sizeof(out)));
}

static void reservations(void)
{
    struct nv_gsp_info pool, before;
    const uint32_t page = 65536, tables = 2 * page, data = 30u << 20;
    const uint64_t end = 12479234048ull;
    fixture(1);
    region(0, 0, end - 1);
    assert(nv_gsp_info(reply, 1656, 12227, &pool));
    assert(nv_gsp_reserve(&pool, tables) == end - tables);
    assert(nv_gsp_reserve_64k(&pool) == end - tables - page);
    assert(nv_gsp_reserve(&pool, data) == end - tables - page - data);
    assert(pool.regions[0].size == end - tables - page - data);
    assert(!nv_gsp_reserve(NULL, page));
    memcpy(&before, &pool, sizeof(pool));
    assert(!nv_gsp_reserve(&pool, 0) && !nv_gsp_reserve(&pool, page - 1));
    assert(!nv_gsp_reserve(&pool, page + 1) && !nv_gsp_reserve(&pool, UINT32_MAX));
    assert(!memcmp(&pool, &before, sizeof(pool)));

    /* The combined decoder and weight views exceed 4 GiB. A large
     * request must not shrink to its low word. */
    const uint64_t resident = 6752ull << 20;
    assert(!nv_gsp_reserve(&pool, (12ull << 30) + page));
    assert(!memcmp(&pool, &before, sizeof(pool)));
    assert(nv_gsp_reserve(&pool, resident) == end - tables - page - data - resident);
    assert(pool.regions[0].size == end - tables - page - data - resident);
    assert(!nv_gsp_reserve(&pool, resident));

    /* An unaligned candidate can be too short after rounding. Skip that
     * region, even when the sum of the two smaller ones would suffice. */
    fixture(3);
    region(0, gib, gib + data + 20);
    region(1, 3 * gib + 1, 3 * gib + data);
    region(2, 2 * gib, 2 * gib + data - 1);
    assert(nv_gsp_info(reply, 1656, 4096, &pool));
    assert(nv_gsp_reserve(&pool, data) == 2 * gib);
    assert(nv_gsp_reserve(&pool, data) == gib);
    assert(!pool.regions[0].size && !pool.regions[2].size);
    assert(!nv_gsp_reserve(&pool, data) && pool.regions[1].size == data);
    assert(nv_gsp_reserve(&pool, tables) == 3 * gib + data - tables);

    /* No crossing a boundary even where the two ranges are adjacent. */
    fixture(2);
    region(0, page, 2 * page - 1);
    region(1, 2 * page, 3 * page - 1);
    assert(nv_gsp_info(reply, 1656, 1, &pool));
    assert(!nv_gsp_reserve(&pool, tables));
    assert(nv_gsp_reserve_64k(&pool) == 2 * page);
    assert(nv_gsp_reserve_64k(&pool) == page);
    pool.regions[0].base = UINT64_MAX - page + 1;
    pool.regions[0].size = page;
    assert(!nv_gsp_reserve(&pool, page));
    pool.count = NV_GSP_MAX_REGIONS + 1;
    assert(!nv_gsp_reserve(&pool, page));
}

int main(void)
{
    reservations();
    struct nv_gsp_info out;
    fixture(6);
    region(0, 4 * gib, 12 * gib - 1);
    put(region(1, 0, 4095) + 16, 512, 8);
    region(2, 4096, 8191)[28] = 0;
    region(3, 8192, 12287)[29] = 0;
    region(4, 12288, 16383)[30] = 1;
    region(5, 16384, 4 * gib - 1);
    assert(nv_gsp_info(reply, 1656, 12288, &out));
    assert(out.client == 0xc1e00004 && out.device == 0x800001 && out.subdevice == 0x800002);
    assert(out.count == 2);
    assert(out.regions[0].base == 4 * gib && out.regions[0].size == 8 * gib);
    assert(out.regions[1].base == 16384 && out.regions[1].size == 4 * gib - 16384);
    assert(nv_gsp_reserve_64k(&out) == 12 * gib - 65536);
    assert(nv_gsp_reserve_64k(&out) == 12 * gib - 131072);
    assert(out.regions[0].size == 8 * gib - 131072);
    assert(out.regions[1].size == 4 * gib - 16384);
    fixture(3);
    region(0, 0, 65535);
    region(1, 65537, 196610);
    region(2, 262144, 327679);
    assert(nv_gsp_info(reply, 1656, 1, &out));
    assert(nv_gsp_reserve_64k(&out) == 262144 && !out.regions[2].size);
    assert(nv_gsp_reserve_64k(&out) == 131072 && out.regions[1].size == 65535);
    assert(!nv_gsp_reserve_64k(&out));
    fixture(1);
    region(0, 4 * gib, 12 * gib - 1);
    reject(reply, 1656, 12287);
    reject(reply, 1656, 0);
    reject(reply, 1655, 12288);
    reject(reply, 1657, 12288);
    reject(NULL, 1656, 12288);
    assert(!nv_gsp_info(reply, 1656, 12288, NULL));

    fixture(16);
    assert(nv_gsp_info(reply, 1656, 1, &out) && out.count == 16);
    for (unsigned i = 0; i < out.count; ++i)
        assert(out.regions[i].base == i * 4096 && out.regions[i].size == 4096);
    fixture(17);
    reject(reply, 1656, 1);
    fixture(0);
    reject(reply, 1656, 1);
    for (unsigned i = 0; i < 3; ++i) {
        fixture(1);
        put(reply + 1600 + 4 * i, 0, 4);
        reject(reply, 1656, 1);
        put(reply + 1600 + 4 * i, UINT32_MAX, 4);
        reject(reply, 1656, 1);
        fixture(2);
        reply[352 + 48 + 28 + i] = 2;
        reject(reply, 1656, 1);
    }
    fixture(1);
    reply[352 + 30] = 1;
    reject(reply, 1656, 1);  /* no eligible memory */
    fixture(3);
    region(2, 8192, 8191);
    reject(reply, 1656, 1);
    region(2, 8192, UINT64_MAX);
    reject(reply, 1656, 12288);
    region(2, 4095, 12287)[30] = 1;
    reject(reply, 1656, 1);  /* excluded region overlaps a candidate */
    region(2, 128, 255);
    reject(reply, 1656, 1);  /* nested, non-adjacent entries */
}
"""

nv = ROOT / "kernel/drivers/nvidia"
run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
           f"-I{nv}", str(nv / "gsp_info.c"))
print("NVIDIA R570 handles, FB filtering, bounds and contiguous VRAM reservations passed")
