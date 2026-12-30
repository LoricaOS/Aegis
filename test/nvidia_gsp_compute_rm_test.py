#!/usr/bin/env python3
"""Check R570 GR wire layouts, channel lifetimes and abort ordering without a GPU."""
from c_source import ROOT, run_host_c

HARNESS = r"""
#include "gsp_channel.h"
#include "gsp_compute_rm.h"
#include "gsp.h"
#include <assert.h>
#include <string.h>

enum step {
    INFO, GOLDEN, INIT, DRAW, FREE_DRAW, DROP_GOLDEN, OPEN, BIND, PROMOTE,
    COMPUTE, START, TOKEN, STOP, FREE_COMPUTE, CLOSE, DONE
};
enum fault { STATUS, SHORT, WRONG_OBJECT, WRONG_SIZE, NO_REPLY };
static struct nv_gsp_boot boot = {.vram_mib = 12227};
static struct nv_gsp_channel ch;
static struct nv_gsp_gr gr;
static uint32_t regs, history;
static unsigned fail_step, error, count, bad_map;
static const uint32_t client = 0xc1e00004, device = 0xcf000001, subdevice = 0xcf000002;
static const uint32_t golden = 0xcf000022, work = 0xcf000020;
static uint32_t main_size;
static const uint32_t sizes[] = {
    0x63000, 0x10000, 0x4400, 0x22000, 0x420000, 0x20000, 0x800, 0x4000, 0x4000,
    0x63000, 0x10000
};
static uint64_t phys(unsigned i) { return 0x200000000ull + (i << 23); }
static uint64_t virt(unsigned i) { return 0x1000000000ull + (i << 23); }

void printk(const char *fmt, ...) { (void)fmt; }

static int reserve(void *ctx, uint32_t bytes, uint32_t align, uint64_t *pa, uint64_t *va)
{
    const uint32_t expected[] = {
        65536, 65536, 4096, 65536, 8388608, 65536, 4096, 16384, 16384, 65536, 65536
    };
    assert(ctx == &gr && count < 11);
    unsigned i = count++;
    assert(align == expected[i] && bytes == ((sizes[i] + 4095) & ~4095u));
    *pa = phys(i);
    *va = virt(i);
    if (i == 4) {
        if (bad_map == 1) return 0;
        if (bad_map == 2) *va += 0x200000;
        if (bad_map == 3) *pa = ((uint64_t)boot.vram_mib << 20) - 0x1000;
    }
    return 1;
}

static void context(uint32_t *w, int init)
{
    const unsigned ids[] = {0, 2, 3, 4, 5, 6, 9, 10, 11};
    w[6] = 1;
    w[9] = client;
    w[10] = init ? golden : work;
    w[16] = init ? 9 : 8;
    for (unsigned i = 0; i < w[16]; ++i) {
        uint32_t *e = w + 18 + 8*i;
        unsigned index = !init && i < 2 ? 9+i : i;
        const uint64_t va = virt(index), pa = phys(index);
        if (init && i == 7) e[7] = 1u << 24;
        else memcpy(e+2, &va, 8);
        if (i < 2 || (init && i >= 6)) {
            memcpy(e, &pa, 8);
            e[4] = sizes[index];
            e[6] = 4;
            e[7] |= 1u << 16;
        }
        e[7] |= ids[i];
    }
}

int nv_gsp_call(struct nv_gsp_boot *b, volatile uint32_t *r, uint32_t fn,
                void *payload, uint32_t bytes, uint32_t *out)
{
    assert(b == &boot && r == &regs && out && !ch.token);
    uint32_t w[422] = {client};
    uint32_t args[6];
    assert(bytes >= 16 && bytes <= sizeof(w));
    memcpy(args, payload, bytes < 24 ? 16 : 24);
    unsigned step;
    if (fn == 0x4c) {
        w[1] = work;
        w[2] = args[2];
        w[4] = bytes - 24;
        switch (args[2]) {
        case 0x20800a32:
            assert(bytes == 1688);
            w[1] = subdevice;
            step = INFO;
            break;
        case 0x2080012b:
            assert(bytes == 584 && count == 11);
            w[1] = subdevice;
            step = history & (1u << INIT) ? PROMOTE : INIT;
            context(w, step == INIT);
            break;
        case 0xa06f0104:
            assert(bytes == 28);
            w[6] = 1;
            step = BIND;
            break;
        case 0xa06f0103:
            assert(bytes == 26);
            w[6] = !(history & (1u << START));
            step = w[6] ? START : STOP;
            break;
        default:
            assert(args[2] == 0xc36f0108 && bytes == 28);
            w[6] = UINT32_MAX;
            step = TOKEN;
        }
    } else if (fn == 0x67 && bytes == 400) {
        int init = !(history & (1u << GOLDEN));
        step = init ? GOLDEN : OPEN;
        uint32_t inst = init ? 0xe7d02000 : 0xe7d00000;
        uint32_t expected[] = {
            client, device, init ? golden : work, 0xca6f, 0, 368,
            [10]=0, [11]=init ? 0 : 17, [12]=512, [13]=init ? 0x200120 : 0x202000,
            [15]=0xcf000003, [40]=1,
            [44]=inst, 2, 4096, 0, 2, 1,
            [50]=inst+4096, 2, 512, 0, 2, 1,
            [56]=inst, 2, 512, 0, 2, 1,
            [62]=init ? 0x34004000 : 0x34000000, 0x12, 16384, 0, 1, 0,
            [69]=init ? 0x15 : 0x14,
        };
        memcpy(w, expected, sizeof(expected));
    } else if (fn == 0x67) {
        assert(bytes == 32);
        step = args[1] == golden ? DRAW : COMPUTE;
        w[1] = step == DRAW ? golden : work;
        w[2] = w[1] + 1;
        w[3] = step == DRAW ? 0xce97 : 0xcec0;
    } else {
        assert(fn == 0xa && bytes == 16);
        if (args[2] == work+1 || args[2] == golden+1) {
            step = args[2] == work+1 ? FREE_COMPUTE : FREE_DRAW;
            w[1] = args[2] - 1;
        } else {
            assert(args[2] == golden || args[2] == work);
            step = args[2] == work ? CLOSE : DROP_GOLDEN;
            w[1] = device;
        }
        w[2] = args[2];
    }
    assert(!memcmp(payload, w, bytes));
    assert(history < (1u << step));
    history |= 1u << step;
    if (step == INFO) {
        const unsigned slots[] = {0, 16, 17, 13, 19, 20, 23, 24};
        for (unsigned i = 0; i < 8; ++i)
            w[6 + 2*slots[i]] = i ? sizes[i] : main_size;
        w[7 + 2*24] = 16384;
    }
    if (step == TOKEN) w[6] = 16;
    *out = bytes;
    if (step == fail_step) {
        switch (error) {
        case STATUS: w[fn == 0x67 ? 4 : 3] = 0x56; break;
        case SHORT: *out -= 2; break;
        case WRONG_OBJECT: w[1] ^= 1; break;
        case WRONG_SIZE: w[4] ^= 1; break;
        case NO_REPLY: return 0;
        }
    }
    memcpy(payload, w, bytes);
    return 1;
}

static void reset(void)
{
    ch = (struct nv_gsp_channel){
        .client=client, .device=device, .vaspace=0xcf000003,
        .engine=1, .runlist=3, .method_bytes=16384, .gr=&gr,
        .gpfifo_va=0x1100000000ull, .instance_pa=0x2e7d00000ull,
        .userd_pa=0x2e7d01000ull, .methods_pa=0x1234000000ull,
    };
    count = history = bad_map = 0;
    main_size = 0x22f01;
    fail_step = DONE;
}
static int prepare(void)
{
    return nv_gsp_gr_prepare(&boot, &regs, client, subdevice, &gr, reserve, &gr);
}
static int start(void) { return nv_gsp_channel_open(&boot, &regs, &ch); }
static int stop(void) { return nv_gsp_channel_close(&boot, &regs, &ch); }

int main(void)
{
    reset();
    assert(!start() && !history && prepare() && count == 11);
    assert(start() && ch.token == 0x40030010 && !start());
    assert(stop() && !ch.token && !stop() && history == 0x7fff);
    for (unsigned step = INFO; step < DONE; step++) {
        for (error = STATUS; error <= NO_REPLY; error++) {
            if (error == WRONG_SIZE && step != INFO && step != INIT && step != PROMOTE)
                continue;
            reset();
            fail_step = step;
            assert(prepare() == (step != INFO));
            assert(start() == (step >= STOP));
            assert(!stop() && !ch.token);
            /* Failed golden cleanup prohibits work. A failed schedule
             * still needs a stop. Always try to release the parent. */
            unsigned expected = (2u << step) - 1;
            if (step >= INIT && step <= FREE_DRAW) expected |= 1u << DROP_GOLDEN;
            if (step >= BIND && step <= COMPUTE) expected |= 1u << CLOSE;
            if (step >= START) expected = step == START ? 0x77ff : 0x7fff;
            assert(history == expected);
        }
    }
    for (unsigned i = 1; i <= 3; i++) {
        reset(); bad_map = i;
        assert(!prepare() && !start() && history == 1 && count == 5);
    }
    reset(); main_size = UINT32_MAX;
    assert(!prepare() && !count && !start() && history == 1);
    reset(); main_size = 0;
    assert(!prepare() && !count && !start() && history == 1);
    reset(); assert(prepare()); ch.gr = NULL;
    assert(!start() && history == 1);
    reset(); assert(prepare()); ch.methods_pa = (1ull << 40) - 16384;
    assert(!start() && history == 1);
    reset(); assert(prepare()); ch.instance_pa = ((uint64_t)boot.vram_mib << 20) - 8192;
    ch.userd_pa = ch.instance_pa + 4096;
    assert(!start() && history == 1);
}
"""

nv = ROOT / "kernel/drivers/nvidia"
run_host_c(HARNESS, "-O2", "-DCONFIG_NVIDIA_GSP_TEST", "-DCONFIG_NVIDIA_NATIVE_COPY_TEST",
           "-DCONFIG_NVIDIA_COMPUTE_TEST", "-fsanitize=undefined", "-fno-sanitize-recover=all",
           f"-I{nv}", f"-I{ROOT}/kernel/core", f"-I{ROOT}/kernel/arch/x86_64",
           str(nv / "gsp_channel.c"), str(nv / "gsp_compute_rm.c"))
print("GB205 GR buffer query, golden promotion, compute channel, token and cleanup passed")
