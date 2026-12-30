#!/usr/bin/env python3
"""Exercise the read-only GB205 preflight with simulated BAR0 pages."""
from c_source import ROOT, run_host_c


HARNESS = r"""
#include <assert.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint32_t fake_read(volatile uint32_t *base, uint32_t off);
#define nv_rd fake_read
#include "nvidia/fsp.c"

#define BAR0 0x120000000ull
static const uint32_t pages[] = {0xad0000, 0x8f0000, 0x118000, 0x8f2000};
static const uint32_t regs[] = {0xad00bc, 0x8f0334, 0x1183a4, 0x8f2c00, 0x8f2c04, 0x8f2c80, 0x8f2c84};
static uint32_t mmio[4][1024], reads[7], values[7];
static int mapped, changed;
static unsigned maps, fail_map;
static char log_line[256];

void *kva_map_mmio(uint64_t pa, uint32_t n)
{
    assert(n == 1 && mapped == -1);
    for (int i = 0; i < 4; ++i) {
        if (pa != BAR0 + pages[i]) continue;
        if (++maps == fail_map) return NULL;
        mapped = i;
        return mmio[i];
    }
    assert(0);
}

void kva_unmap_keep_frames(void *p, uint64_t n)
{
    assert(n == 1 && mapped >= 0 && p == mmio[mapped]);
    mapped = -1;
}

static uint32_t fake_read(volatile uint32_t *base, uint32_t off)
{
    assert(mapped >= 0 && base == mmio[mapped] && off < 4096);
    for (int i = 0; i < 7; ++i) {
        if (pages[mapped] + off == regs[i])
            return ++reads[i] == 2 && changed == i ? values[i] ^ 4u : values[i];
    }
    assert(0);  /* Includes potentially auto-incrementing EMEM data reads. */
}

void printk(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    vsnprintf(log_line, sizeof(log_line), fmt, args);
    va_end(args);
}

static struct nv_preflight sample(uint64_t base, int expected)
{
    struct nv_preflight s;
    memset(&s, 0xff, sizeof(s));
    memset(reads, 0, sizeof(reads));
    maps = 0;
    log_line[0] = 0;
    assert(gb205_preflight(base, &s) == expected);
    assert(mapped == -1 && strstr(log_line, "FSP"));
    assert((strstr(log_line, "FSP ready") != NULL) == expected);
    static const uint32_t untouched[4][1024];
    assert(!memcmp(mmio, untouched, sizeof(mmio)));
    return s;
}

int main(void)
{
    mapped = changed = -1;
    values[0] = 0xff;
    values[1] = 0x12340a17;
    values[2] = 12288;
    struct nv_preflight s = sample(BAR0, 1);
    assert(s.fsp_status == 0xff && s.fsp_version == 0xa17 && s.vram_mib == 12288);
    assert(!s.cmd_head && !s.cmd_tail && !s.msg_head && !s.msg_tail);
    unsigned map_count = maps;
    for (fail_map = 1; fail_map <= map_count; ++fail_map) sample(BAR0, 0);
    fail_map = 0;
    sample(0, 0);
    sample(BAR0 + 1, 0);
    sample(UINT64_MAX - 4095, 0);
    assert(!maps);
    assert(!gb205_preflight(BAR0, NULL));

    values[0] = 0x1ff;  /* Low byte alone cannot prove boot completion. */
    s = sample(BAR0, 0);
    assert(s.fsp_status == 0x1ff && !s.fsp_version && !s.vram_mib && maps == 1);
    values[0] = 0xff;
    for (int i = 0; i < 3; ++i) {
        uint32_t good = values[i];
        values[i] = 0; sample(BAR0, 0);
        values[i] = 0xbadf00ff; sample(BAR0, 0);
        values[i] = UINT32_MAX; sample(BAR0, 0);
        values[i] = good;
    }
    values[2] = 12289; sample(BAR0, 0);
    values[2] = 12288;
    values[3] = values[4] = 0x3fc;
    values[5] = values[6] = 4;
    s = sample(BAR0, 1);
    assert(s.cmd_head == 0x3fc && s.cmd_tail == 0x3fc && s.msg_head == 4 && s.msg_tail == 4);
    changed = 0; sample(BAR0, 0);
    for (changed = 3; changed < 7; ++changed) sample(BAR0, 0);
    changed = -1;
    for (int i = 3; i < 7; i += 2) {
        values[i] = 0; sample(BAR0, 0);
        values[i] = values[i + 1] = 2; sample(BAR0, 0);
        values[i] = values[i + 1] = 0x400; sample(BAR0, 0);
        values[i] = values[i + 1] = 0xbadf0000; sample(BAR0, 0);
        values[i] = values[i + 1] = 0;
    }
}
"""

kernel = ROOT / "kernel"
run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
           f"-I{kernel / 'drivers'}", f"-I{kernel / 'mm'}", f"-I{kernel / 'core'}")
print("NVIDIA read-only FSP status, version, VRAM and queue checks passed")
