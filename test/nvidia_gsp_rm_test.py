#!/usr/bin/env python3
"""Exercise the R570 private RM object cycle with a synchronous GSP stand-in."""
from c_source import ROOT, run_host_c


HARNESS = r"""
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "gsp.h"
#include "gsp_rm.h"
#include "gsp_fifo.h"
#include "gsp_buffer.h"
#include "printk.h"

static struct nv_gsp_boot boot;
static uint32_t reg;
static unsigned allocs, frees, fault_at, fifo, memory, vram;
static char logbuf[1024];
enum reply { ECHO, MINIMAL, NO_ACK, STATUS, SHORT, LONG, CLIENT, PARENT, OBJECT, CLASS };
static enum reply fault;

#ifdef CONFIG_NVIDIA_NATIVE_COPY_TEST
#include "gsp_native.h"
static unsigned copies;
int nv_gsp_native_copy(struct nv_gsp_boot *b, volatile uint32_t *regs,
                       uint32_t client, uint32_t dev, uint32_t space)
{
    assert(b == &boot && regs == &reg && client == 0xc1e00004 && dev == 0xcf000001);
    assert(space == 0xcf000003 && vram && fifo && !frees && !copies);
    copies++;
    return fault_at != 9;
}
#endif

#ifdef CONFIG_NVIDIA_PERSISTENT
static unsigned closing, closed;
int nv_gsp_native_close(struct nv_gsp_boot *b, volatile uint32_t *regs)
{
    /* The channel must be retired before its enclosing client is freed. */
    assert(b == &boot && regs == &reg && closing && !closed && !frees);
    assert(copies == 1 && allocs == 4 && fifo && memory && vram);
    closed++;
    return fault_at != 10;
}
#endif

int nv_gsp_fifo_test(struct nv_gsp_boot *b, volatile uint32_t *regs, uint32_t client, uint32_t sub)
{
    assert(b == &boot && regs == &reg && client == 0xc1e00004 && sub == 0xcf000002);
    assert(allocs == 4 && !frees && !fifo);
    fifo++;
    return fault_at != 5;
}

int nv_gsp_buffer_test(struct nv_gsp_boot *b, volatile uint32_t *regs, uint32_t client, uint32_t dev)
{
    assert(b == &boot && regs == &reg && client == 0xc1e00004 && dev == 0xcf000001);
    assert(allocs == 4 && !frees && !memory);
    memory++;
    return fault_at != 6;
}

int nv_gsp_vram_test(struct nv_gsp_boot *b, volatile uint32_t *regs,
                     uint32_t client, uint32_t dev, uint64_t physical)
{
    assert(b == &boot && regs == &reg && client == 0xc1e00004 && dev == 0xcf000001);
    assert(memory && !frees && !vram && physical == 12479234048ull - 65536);
    assert(b->info.regions[0].size == physical);
    vram++;
    return fault_at != 7;
}

void printk(const char *fmt, ...)
{
    size_t n = strlen(logbuf);
    va_list ap;
    va_start(ap, fmt);
    int size = vsnprintf(logbuf + n, sizeof(logbuf) - n, fmt, ap);
    va_end(ap);
    assert(size >= 0 && (size_t)size < sizeof(logbuf) - n);
}

int nv_gsp_call(struct nv_gsp_boot *b, volatile uint32_t *regs, uint32_t function,
                void *payload, uint32_t bytes, uint32_t *reply_bytes)
{
    const uint32_t c = 0xc1e00004;
    const uint32_t expected[5][38] = {
        {c, 0,          0xcf000000, 0,      0, 120},
        {c, c,          0xcf000001, 0x80,   0, 56, 0, 0, 0, c},
        {c, 0xcf000001, 0xcf000002, 0x2080, 0, 4},
#ifdef CONFIG_NVIDIA_NATIVE_COPY_TEST
        {c, 0xcf000001, 0xcf000003, 0x90f1, 0, 48, 0, 0, 0, 8},
#else
        {c, 0xcf000001, 0xcf000003, 0x90f1, 0, 48},
#endif
        {c, c, c, 0},
    };
    const uint32_t sizes[] = {152, 88, 36, 80, 16};
    assert(b == &boot && regs == &reg && reply_bytes && !frees);
    unsigned step;
    if (function == 0x67) {
        assert(allocs < 4);
        step = allocs++;
    } else {
        assert(function == 0x0a && allocs);
#ifdef CONFIG_NVIDIA_PERSISTENT
        /* A failed open needs immediate parent cleanup, without operating
         * on a channel that was never handed off to the worker. */
        if (copies && fault_at != 9)
            assert(closing && closed == 1);
        else
            assert(!closing && !closed);
#endif
        step = 4;
        frees++;
    }
    assert(bytes == sizes[step] && !memcmp(payload, expected[step], bytes));
    *reply_bytes = bytes;
    uint32_t response[38];
    memcpy(response, expected[step], bytes);
    switch (step == fault_at || fault == MINIMAL ? fault : ECHO) {
    case ECHO: break;
    case MINIMAL: *reply_bytes = step == 4 ? 0 : 32; break;
    case NO_ACK: *reply_bytes = 0; return 0;
    case STATUS: response[step == 4 ? 3 : 4] = 0x56; break;
    case SHORT: *reply_bytes = step == 4 ? 12 : 28; break;
    case LONG: *reply_bytes = bytes + 4; break;
    case CLIENT: case PARENT: case OBJECT: case CLASS: response[fault - CLIENT] ^= 1; break;
    }
    memcpy(payload, response, *reply_bytes < bytes ? *reply_bytes : bytes);
    return 1;
}

static void run(unsigned step, enum reply how)
{
    fault = how;
    fault_at = step;
    allocs = frees = fifo = memory = vram = 0;
    boot.info.count = 1;
    boot.info.regions[0].size = step == 8 ? 4096 : 12479234048ull;
    logbuf[0] = 0;
    int success = how == ECHO || how == MINIMAL;
#ifdef CONFIG_NVIDIA_NATIVE_COPY_TEST
    copies = 0;
#endif
#ifdef CONFIG_NVIDIA_PERSISTENT
    closing = closed = 0;
    /* Step 4 injects a bad FREE response, step 10 fails channel close.
     * Both happen only after a successful handoff to the worker. */
    int handed_off = success || step == 4 || step == 10;
    assert(nv_gsp_rm_test(&boot, &reg) == handed_off);
    assert(!closed && copies == (handed_off || step == 9));
    if (handed_off) {
        assert(!frees && !strstr(logbuf, "RM free") && !strstr(logbuf, "passed"));
        closing = 1;
        assert(nv_gsp_rm_close(&boot, &reg) == success);
        assert(closed == 1 && frees == 1);
    }
#else
    assert(nv_gsp_rm_test(&boot, &reg) == success);
#ifdef CONFIG_NVIDIA_NATIVE_COPY_TEST
    assert(copies == (success || step == 4 || step == 9));
#endif
#endif
    assert(allocs == (success || step >= 4 ? 4 : step + 1));
    assert(fifo == (success || step >= 3) && memory == fifo);
    assert(vram == (memory && step != 6 && step != 8));
    assert(frees == (success || step != 0));
    assert(!!strstr(logbuf, "passed") == success);
    if (how == STATUS) assert(strstr(logbuf, "status=00000056"));
    if (how == MINIMAL) assert(strstr(logbuf, "bytes=0 acknowledged"));
}

int main(void)
{
    assert(NV_GSP_TEST_CLIENT == 0xc1e00004);
    run(0, ECHO);
    run(0, MINIMAL);
    for (unsigned step = 0; step < 5; step++)
        for (enum reply how = NO_ACK; how <= (step == 4 ? OBJECT : CLASS); how++)
            run(step, how);
    run(5, NO_ACK);
    run(6, NO_ACK);
    run(7, NO_ACK);
    run(8, NO_ACK);
#ifdef CONFIG_NVIDIA_NATIVE_COPY_TEST
    run(9, NO_ACK);
#endif
#ifdef CONFIG_NVIDIA_PERSISTENT
    run(10, NO_ACK);
#endif
}
"""

nv = ROOT / "kernel/drivers/nvidia"
native = ["-DCONFIG_NVIDIA_NATIVE_COPY_TEST"]
for config in ([], native, [*native, "-DCONFIG_NVIDIA_PERSISTENT"]):
    run_host_c(HARNESS, "-O2", *config, "-DCONFIG_NVIDIA_GSP_TEST", "-fsanitize=undefined",
               "-fno-sanitize-recover=all", f"-I{nv}", f"-I{ROOT}/kernel/core",
               f"-I{ROOT}/kernel/arch/x86_64", str(nv / "gsp_rm.c"), str(nv / "gsp_info.c"))
print("GB205 GSP-RM private allocations, replies, deferred release and cleanup passed")
