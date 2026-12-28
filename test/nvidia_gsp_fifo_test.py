#!/usr/bin/env python3
"""Check R570 FIFO control requests and engine discovery using wire offsets."""
from c_source import ROOT, run_host_c


HARNESS = r"""
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "gsp.h"
#include "gsp_fifo.h"
#include "printk.h"

static struct nv_gsp_boot boot;
static uint32_t reg;
static const uint32_t client = 0xc1e00004, subdev = 0xcf000002;
static char logbuf[1024];
static unsigned calls, queries;
enum reply {
    SINGLE, PAGED, MAX_TABLE, NO_CE, NO_ACK, SHORT, LONG, CLIENT, OBJECT, CMD,
    STATUS, SIZE, FLAGS, BASE, EMPTY, COUNT, MORE, PARTIAL, ENDLESS, PBDMAS, INSTANCE,
    RUNLIST, RM_TYPE, DUPLICATE, METHOD_SHORT, METHOD_ZERO, METHOD_UNSUPPORTED,
    CAPS_SHORT, CAPS_UNSUPPORTED, WRONG_CE, GRCE, DECOMP, NO_SYSMEM, LATE_FAILURE,
    NO_GR, NONHOST_GR, BAD_GR, DUP_GR
};
static enum reply mode;

void printk(const char *fmt, ...)
{
    size_t n = strlen(logbuf);
    va_list ap;
    va_start(ap, fmt);
    int size = vsnprintf(logbuf + n, sizeof(logbuf) - n, fmt, ap);
    va_end(ap);
    assert(size >= 0 && (size_t)size < sizeof(logbuf) - n);
}

static int capabilities(void *payload, uint32_t bytes, uint32_t *reply_bytes)
{
    assert(strstr(logbuf, "CE3 runlist=0") && queries < 3);
    uint32_t wire[8] = {client, subdev, 0x20802a08, 0, 4, 0, 0, 0};
    if (!queries++) {
        assert(bytes == 28 && !memcmp(payload, wire, bytes));
        wire[6] = mode == METHOD_ZERO ? 0 : 0x5000;
        if (mode == METHOD_UNSUPPORTED) wire[3] = 0x56;
        if (mode == METHOD_SHORT) *reply_bytes = 24;
    } else {
        /* CE19 uses NV2080 0x3d even though its RM type is 0x1c. */
        wire[2] = 0x20802a07; /* CE_GET_PHYSICAL_CAPS directly on GSP */
        wire[4] = 8;
        wire[6] = queries == 2 ? 12 : 0x3d;
        assert(bytes == 32 && !memcmp(payload, wire, bytes));
        wire[7] = 0x0382 | 0x20; /* shared, block-linear, explicit SYSMEM */
        if (mode == GRCE || (mode == PAGED && queries == 2)) wire[7] |= 1;
        if (mode == DECOMP) wire[7] |= 0x800;
        if (mode == NO_SYSMEM) wire[7] = 0x0c; /* performance hints only */
        if (mode == WRONG_CE) wire[6]++;
        if (mode == CAPS_SHORT) *reply_bytes = 28;
        if (mode == CAPS_UNSUPPORTED || (mode == LATE_FAILURE && queries == 3))
            wire[3] = 0x56;
    }
    memcpy(payload, wire, bytes);
    return 1;
}

int nv_gsp_call(struct nv_gsp_boot *b, volatile uint32_t *regs, uint32_t fn,
                void *payload, uint32_t bytes, uint32_t *reply_bytes)
{
    assert(b == &boot && regs == &reg && fn == 0x4c && reply_bytes);
    *reply_bytes = bytes;
    if (bytes != 3236) return capabilities(payload, bytes, reply_bytes);
    assert(calls < 8 && !queries);
    uint32_t wire[809] = {client, subdev, 0x20801112, 0, 3212, 0, calls * 32};
    assert(!memcmp(payload, wire, bytes)); /* no previous page data */
    calls++;
    wire[7] = 4;  /* entries start at byte 36, stride 100 */
    uint32_t *a = wire + 9, *b2 = a + 25, *c = b2 + 25, *gr = c + 25;
    /* Neither the name nor an overlapping numeric type establishes CE. */
    a[2] = 9; a[3] = 55; a[12] = 1;
    memcpy(a + 21, "CE0", 4);
    b2[0] = 0x793ceb03; b2[2] = 12; b2[3] = 0; b2[12] = 1; b2[20] = 2;
    c[0] = 0x793ceb04; c[3] = UINT32_MAX; /* no host runlist */
    /* Include a nonhost GR0 on other pages. Runlist zero is valid. */
    gr[2] = 1;
    gr[3] = mode == PAGED ? 0 : 127;
    gr[12] = mode == PAGED ? calls == 2 : calls == 1;
    switch (mode) {
    case PAGED: case DUPLICATE: case LATE_FAILURE: case DUP_GR:
        if (mode == DUP_GR) gr[12] = 1;
        if (calls == 1) { wire[7] = 32; wire[8] = 1; }
        else if (mode != DUPLICATE) {
            b2[0] = 0x793ceb13; b2[2] = 0x1c; b2[3] = 127;
        }
        break;
    case MAX_TABLE: case ENDLESS:
        if (calls < 8) b2[0] = 0;
        wire[7] = 32; wire[8] = calls < 8 || mode == ENDLESS;
        break;
    case NO_CE: b2[0] = 0; break;
    case NO_ACK: return 0;
    case SHORT: *reply_bytes -= 4; break;
    case LONG: *reply_bytes += 4; break;
    case CLIENT: case OBJECT: case CMD: case STATUS: case SIZE: case FLAGS:
        wire[mode - CLIENT] ^= 1; break;
    case BASE: wire[6] = 32; break;
    case EMPTY: wire[7] = 0; break;
    case COUNT: wire[7] = 33; break;
    case MORE: wire[8] = 2; break;
    case PARTIAL: wire[8] = 1; break;
    case PBDMAS: a[20] = 3; break;
    case INSTANCE: b2[0] = 0x793ceb14; break;
    case RUNLIST: b2[3] = 128; break;
    case RM_TYPE: b2[2] = 13; break;
    case NO_GR: gr[2] = 2; memcpy(gr + 21, "GR0", 4); break;
    case NONHOST_GR: gr[12] = 0; break;
    case BAD_GR: gr[3] = 128; break;
    default: break;
    }
    memcpy(payload, wire, bytes);
    return 1;
}

static void run(enum reply how, unsigned pages, unsigned controls, int success)
{
    mode = how;
    calls = queries = 0;
    logbuf[0] = 0;
    assert(nv_gsp_fifo_test(&boot, &reg, client, subdev) == success);
    assert(calls == pages && queries == controls);
    assert(!!strstr(logbuf, "selected CE") == success);
    if (!success) assert(!boot.engine && !boot.runlist && !boot.method_bytes);
    if (!controls) assert(!strstr(logbuf, "[NV-GSP] CE"));
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
    if (success) assert(boot.gr_runlist == (mode == PAGED ? 0u : 127u));
#endif
}

int main(void)
{
    assert(!nv_gsp_fifo_test(NULL, &reg, client, subdev));
    assert(!nv_gsp_fifo_test(&boot, NULL, client, subdev));
    assert(!nv_gsp_fifo_test(&boot, &reg, 0, subdev));
    assert(!nv_gsp_fifo_test(&boot, &reg, client, UINT32_MAX));
    assert(!nv_gsp_fifo_test(&boot, &reg, client, client));
    assert(!calls);
    run(SINGLE, 1, 2, 1);
    assert(boot.runlist == 0 && boot.engine == 12 && boot.method_bytes == 20480);
    assert(strstr(logbuf, "entries=4 copy engines=1") && strstr(logbuf, "CE3 runlist=0"));
    assert(strstr(logbuf, "CE fault method buffer bytes=20480"));
    assert(strstr(logbuf, "CE3 NV2080=c caps=a2/03"));
    assert(strstr(logbuf, "selected CE3 runlist=0 for system memory"));
    run(PAGED, 2, 3, 1);
    assert(boot.runlist == 127 && boot.engine == 0x3d && boot.method_bytes == 20480);
    assert(strstr(logbuf, "entries=36 copy engines=2") && strstr(logbuf, "CE3 runlist=0"));
    assert(strstr(logbuf, "CE19 runlist=127") && !strstr(logbuf, "runlist=55"));
    assert(strstr(logbuf, "CE3 NV2080=c caps=a3/03"));
    assert(strstr(logbuf, "CE19 NV2080=3d caps=a2/03"));
    assert(strstr(logbuf, "selected CE19 runlist=127 for system memory"));
    run(MAX_TABLE, 8, 2, 1);
    assert(strstr(logbuf, "entries=256 copy engines=1"));
    run(NO_CE, 1, 0, 0);
    assert(strstr(logbuf, "copy engines=0") && !strstr(logbuf, "CE3 runlist="));
    for (enum reply how = NO_ACK; how <= DUPLICATE; ++how)
        run(how, how == ENDLESS ? 8 : how == DUPLICATE ? 2 : 1, 0, 0);
    for (enum reply how = METHOD_SHORT; how <= METHOD_UNSUPPORTED; ++how)
        run(how, 1, 1, 0);
    for (enum reply how = CAPS_SHORT; how <= NO_SYSMEM; ++how)
        run(how, 1, 2, 0);
    run(LATE_FAILURE, 2, 3, 0);
    assert(strstr(logbuf, "query=20802a07 arg=3d ack=1 bytes=32 status=00000056 failed"));
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
    for (enum reply how = NO_GR; how <= DUP_GR; ++how)
        run(how, how == DUP_GR ? 2 : 1, 0, 0);
#else
    /* GR0 must not become a requirement for the existing copy-only profile. */
    for (enum reply how = NO_GR; how <= BAD_GR; ++how)
        run(how, 1, 2, 1);
    run(DUP_GR, 2, 3, 1);
#endif
}
"""

nv = ROOT / "kernel/drivers/nvidia"
for profile in ([], ["-DCONFIG_NVIDIA_COMPUTE_TEST=1"]):
    run_host_c(HARNESS, "-O2", "-DCONFIG_NVIDIA_GSP_TEST", *profile, "-fsanitize=undefined",
               "-fno-sanitize-recover=all", f"-I{nv}", f"-I{ROOT}/kernel/core",
               f"-I{ROOT}/kernel/arch/x86_64", str(nv / "gsp_fifo.c"))
print("GB205 FIFO control, pagination, copy descriptors, GR0 runlist and CE selection passed")
