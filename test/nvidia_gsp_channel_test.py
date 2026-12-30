#!/usr/bin/env python3
"""Exercise the R570 CE-only channel lifetime against a byte-level RM fixture."""
from c_source import ROOT, run_host_c

HARNESS = r"""
#include "gsp_channel.h"
#include "gsp.h"
#include <assert.h>
#include <string.h>

static struct nv_gsp_boot boot = {.vram_mib = 12227};
static struct nv_gsp_channel channel;
static uint32_t regs;
static const uint32_t client = 0xc1e00004, device = 0xcf000001;
static const uint32_t chan = 0xcf000010, copy = 0xcf000011;
static uint32_t raw, history;
enum step { OPEN, BIND, CE, START, TOKEN, STOP, FREE_CE, CLOSE, OK };
enum fault { NO_ACK, SHORT, LONG, BAD_STATUS, BAD_CLIENT, BAD_OBJECT, BAD_CLASS, BAD_SIZE };
static unsigned fault_at, error, minimal;

void printk(const char *fmt, ...) { (void)fmt; }

int nv_gsp_call(struct nv_gsp_boot *b, volatile uint32_t *r, uint32_t function,
                void *payload, uint32_t bytes, uint32_t *out)
{
    assert(b == &boot && r == &regs && out && !channel.token);
    /* R570 offsets are specified independently of the driver's C structs.
     * High physical address words must survive in all four descriptors. */
    uint32_t word[100] = {0};
    unsigned step;
    if (function == 0x67 && bytes == 400) {
        uint32_t wanted[100] = {
            client, device, chan, 0xca6f, 0, 368,
            [10]=0, [11]=16, [12]=512, [13]=0x201000, [15]=0xcf000003,
            [40]=channel.engine,
            [44]=0xe7d00000, 2, 4096, 0, 2, 1,
            [50]=0xe7d01000, 2, 512, 0, 2, 1,
            [56]=0xe7d00000, 2, 512, 0, 2, 1,
            [62]=0x34000000, 0x12, 16384, 0, 1, 0,
            [69]=0x14
        };
        memcpy(word, wanted, sizeof(wanted));
        step = OPEN;
    } else if (function == 0x67) {
        uint32_t wanted[] = {client, chan, copy, 0xcab5, 0, 8, 0, 0, 1, channel.engine};
        assert(bytes == sizeof(wanted));
        memcpy(word, wanted, bytes);
        step = CE;
    } else if (function == 0x4c) {
        assert(bytes == 26 || bytes == 28);
        uint32_t cmd;
        memcpy(&cmd, (char *)payload + 8, 4);
        word[0] = client;
        word[1] = chan;
        word[2] = cmd;
        word[4] = bytes - 24;
        if (cmd == 0xa06f0104) {
            assert(bytes == 28);
            word[6] = channel.engine;
            step = BIND;
        } else if (cmd == 0xc36f0108) {
            assert(bytes == 28);
            word[6] = UINT32_MAX;
            step = TOKEN;
        } else {
            assert(bytes == 26 && cmd == 0xa06f0103);
            word[6] = !(history & (1u << START));
            step = word[6] ? START : STOP;
        }
    } else {
        assert(function == 0xa && bytes == 16);
        step = history & (1u << STOP) && !(history & (1u << FREE_CE)) ? FREE_CE : CLOSE;
        word[0] = client;
        word[1] = step == FREE_CE ? chan : device;
        word[2] = step == FREE_CE ? copy : chan;
    }
    assert(!memcmp(payload, word, bytes));
    assert(history < (1u << step)); /* In order, no duplicates. */
    history |= 1u << step;
    if (step == TOKEN) word[6] = raw;
    *out = minimal && function == 0x67 ? 32 : bytes;
    if (step == fault_at) {
        switch (error) {
        case NO_ACK: return 0;
        case SHORT: *out -= 2; break;
        case LONG: *out += 4; break;
        case BAD_STATUS: word[function == 0x67 ? 4 : 3] = 0x56; break;
        case BAD_CLIENT: word[0] ^= 1; break;
        case BAD_OBJECT: word[function == 0x4c ? 1 : 2] ^= 1; break;
        case BAD_CLASS: word[function == 0x67 ? 3 : function == 0x4c ? 2 : 1] ^= 1; break;
        case BAD_SIZE: word[4] ^= 1; break;
        }
    }
    memcpy(payload, word, bytes);
    return 1;
}

static void reset(void)
{
    channel = (struct nv_gsp_channel){
        .client=client, .device=device, .vaspace=0xcf000003,
        .engine=13, .runlist=13, .method_bytes=16384,
        .gpfifo_va=0x1000000000ull, .instance_pa=0x2e7d00000ull,
        .userd_pa=0x2e7d01000ull, .methods_pa=0x1234000000ull
    };
    history = minimal = 0;
    raw = 8;
    fault_at = OK;
}

static int start(void) { return nv_gsp_channel_open(&boot, &regs, &channel); }
static int stop(void) { return nv_gsp_channel_close(&boot, &regs, &channel); }

int main(void)
{
    reset();
    assert(!stop() && !history);
    assert(start() && history == 31 && channel.token == 0x400d0008);
    assert(!start() && history == 31 && channel.token == 0x400d0008);
    assert(stop() && !channel.token && history == 255 && !stop());
    reset();
    minimal = 1;
    raw = 0x407f0008;
    channel.engine = 0x3d;
    channel.runlist = 127;
    assert(start() && channel.token == raw && stop());
    for (unsigned step = OPEN; step < OK; step++) {
        for (error = NO_ACK; error <= BAD_SIZE; error++) {
            if (error == BAD_SIZE && (step == OPEN || step == CE || step >= FREE_CE))
                continue;
            reset();
            fault_at = step;
            assert(start() == (step >= STOP));
            if (step >= STOP) assert(!stop());
            assert(!channel.token && !stop());
            /* Only confirmed resources are released. A failed schedule
             * may already be active, so still send STOP before freeing. */
            const uint32_t expected[] = {1, 131, 135, 239, 255, 255, 255, 255};
            assert(history == expected[step]);
        }
    }
    reset(); raw = UINT32_MAX;
    assert(!start() && !channel.token && history == 255);
    reset(); raw = 0x400e0008;
    assert(!start() && !channel.token && history == 255);
#define REJECT(field, value) do { reset(); channel.field = (value); assert(!start() && !history); } while (0)
    REJECT(client, 1);
    REJECT(device, 0);
    REJECT(vaspace, device);
    REJECT(gpfifo_va, 1ull << 48);
    REJECT(instance_pa, 0x2e7d01000ull);
    REJECT(userd_pa, 12227ull << 20);
    REJECT(methods_pa, (1ull << 40) - 4096);
    REJECT(method_bytes, 0);
    REJECT(engine, 19);
    REJECT(runlist, 128);
    REJECT(methods_pa, 1);
    REJECT(userd_pa, 0);
}
"""

nv = ROOT / "kernel/drivers/nvidia"
run_host_c(HARNESS, "-O2", "-DCONFIG_NVIDIA_GSP_TEST", "-DCONFIG_NVIDIA_NATIVE_COPY_TEST",
           "-fsanitize=undefined", "-fno-sanitize-recover=all",
           f"-I{nv}", f"-I{ROOT}/kernel/core", f"-I{ROOT}/kernel/arch/x86_64",
           str(nv / "gsp_channel.c"))
print("GB205 channel descriptors, bind, copy object, scheduling, token and cleanup passed")
