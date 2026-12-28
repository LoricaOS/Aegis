#!/usr/bin/env python3
"""Check R570 system and VRAM registration and release without a GPU."""
from c_source import ROOT, run_host_c


HARNESS = r"""
#include <assert.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "gsp.h"
#include "gsp_buffer.h"

static const uint32_t client = 0xc1e00004, device = 0xcf000001;
static struct nv_gsp_boot boot;
static uint32_t regs = 0xdeadbeef;
static uint64_t fb;
static char logbuf[512];
static unsigned calls, fault_at;
static int fault;
enum { NO_ACK = -4, EMPTY, SHORT, LONG };

void printk(const char *fmt, ...)
{
    size_t n = strlen(logbuf);
    va_list ap;
    va_start(ap, fmt);
    int len = vsnprintf(logbuf + n, sizeof(logbuf) - n, fmt, ap);
    va_end(ap);
    assert(len > 0 && n + len < sizeof(logbuf));
}

int nv_gsp_call(struct nv_gsp_boot *b, volatile uint32_t *r, uint32_t function,
                void *payload, uint32_t bytes, uint32_t *reply_bytes)
{
    /* Expected R570 wire words, including the high dword of the 64-bit PTE. */
    const uint32_t alloc[] = {
        0xc1e00004, 0xcf000001, 0xcf000004, 0x81, 0x40000010, 0, 6, 0,
        4096, 0, 1, 0, 0x10000, 0, (uint32_t)(boot.scratch_pa / 4096), 0,
    };
    /* R570's GSP path describes the entire contiguous 64 KiB with one PTE. */
    const uint32_t vram[] = {
        0xc1e00004, 0xcf000001, 0xcf000005, 0x82, 0x40000200, 0, 6, 0,
        65536, 0, 1, 0, 0x10000, 0, (uint32_t)(fb / 4096), 0,
    };
    const uint32_t release[] = {0xc1e00004, 0xcf000001, fb ? 0xcf000005 : 0xcf000004, 0};
    assert(b == &boot && r == &regs && reply_bytes && ++calls <= 2);
    if (calls == 1) {
        assert(function == 4 && bytes == 64);
        assert(!memcmp(payload, fb ? vram : alloc, bytes));
    } else {
        assert(function == 10 && bytes == sizeof(release));
        assert(!memcmp(payload, release, bytes));
    }
    *reply_bytes = bytes;
    if (calls == fault_at) {
        switch (fault) {
        case NO_ACK: return 0;
        case EMPTY: *reply_bytes = 0; break;
        case SHORT: *reply_bytes -= 4; break;
        case LONG: *reply_bytes += 4; break;
        default: ((uint8_t *)payload)[fault * 4] ^= 1; break;
        }
    }
    return 1;
}

static void check(uint64_t pa, uint64_t video, unsigned step, int error)
{
    boot.scratch_pa = pa;
    fb = video;
    calls = 0;
    logbuf[0] = 0;
    fault_at = step;
    fault = error;
    int header_only = step == 1 && error == EMPTY;
    int ok = fb ? nv_gsp_vram_test(&boot, &regs, client, device, fb)
                : nv_gsp_buffer_test(&boot, &regs, client, device);
    assert(ok == (!step || header_only));
    assert(calls == (step == 1 && !header_only ? 1u : 2u));
    assert(strstr(logbuf, fb ? "VRAM register memory=cf000005" : "system page register memory=cf000004"));
    if (calls == 2)
        assert(strstr(logbuf, fb ? "VRAM free memory=cf000005" : "system page free memory=cf000004"));
    assert(boot.scratch_pa == pa && regs == 0xdeadbeef);
}

int main(void)
{
    const uint64_t high = (1ull << 40) - 4096;
    const uint64_t invalid[] = {0, 1, high + 1, high + 4096, UINT64_MAX - 4095};
    for (unsigned i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        boot.scratch_pa = invalid[i];
        assert(!nv_gsp_buffer_test(&boot, &regs, client, device));
    }
    boot.scratch_pa = high;
    assert(!nv_gsp_buffer_test(NULL, &regs, client, device));
    assert(!nv_gsp_buffer_test(&boot, NULL, client, device));
    assert(!nv_gsp_buffer_test(&boot, &regs, client + 1, device));
    const uint64_t cap = 12ull << 30;
    assert(!nv_gsp_vram_test(&boot, &regs, client, device, 65536));
    boot.vram_mib = 12288;
    const uint64_t invalid_fb[] = {0, 4096, cap - 4096, cap, cap + 65536, UINT64_MAX - 65535};
    for (unsigned i = 0; i < sizeof(invalid_fb) / sizeof(invalid_fb[0]); i++)
        assert(!nv_gsp_vram_test(&boot, &regs, client, device, invalid_fb[i]));
    assert(!nv_gsp_vram_test(NULL, &regs, client, device, 65536));
    assert(!nv_gsp_vram_test(&boot, NULL, client, device, 65536));
    assert(!nv_gsp_vram_test(&boot, &regs, client + 1, device, 65536));
    const uint32_t bad_device[] = {0, UINT32_MAX, client, 0xcf000004, 0xcf000005};
    for (unsigned i = 0; i < sizeof(bad_device) / sizeof(bad_device[0]); i++) {
        assert(!nv_gsp_buffer_test(&boot, &regs, client, bad_device[i]));
        assert(!nv_gsp_vram_test(&boot, &regs, client, bad_device[i], 65536));
    }
    assert(!calls);
    check(4096, 0, 0, 0);
    check(high, 0, 0, 0);
    check(high, 65536, 0, 0);
    check(high, cap - 65536, 0, 0);
    for (int local = 0; local <= 1; local++)
        for (unsigned step = 1; step <= 2; step++)
            for (int error = NO_ACK; error < (step == 2 ? 4 : 16); error++)
                check(0x1234567000ull, local ? 0x234560000ull : 0, step, error);
    boot.vram_mib = UINT32_MAX;
    check(high, (1ull << 40) - 65536, 0, 0);
    calls = 0;
    assert(!nv_gsp_vram_test(&boot, &regs, client, device, 1ull << 40));
    assert(!calls);
}
"""

nv = ROOT / "kernel/drivers/nvidia"
run_host_c(HARNESS, "-O2", "-DCONFIG_NVIDIA_GSP_TEST", "-fsanitize=undefined",
           "-fno-sanitize-recover=all", f"-I{nv}", f"-I{ROOT}/kernel/core",
           f"-I{ROOT}/kernel/arch/x86_64", str(nv / "gsp_buffer.c"))
print("GB205 GSP 4 KiB system and 64 KiB VRAM registration and release passed")
