#!/usr/bin/env python3
"""Model the one-packet GB205 FSP protocol entirely in host memory."""
from c_source import ROOT, run_host_c


HARNESS = r"""
#include <assert.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ARCH_H
uint64_t arch_clock_mono_ns(void);
void arch_pause(void);
static uint32_t get_reg(volatile uint32_t *, uint32_t);
static void put_reg(volatile uint32_t *, uint32_t, uint32_t);
#define nv_rd get_reg
#define nv_wr put_reg
#include "nvidia/fsp_boot.c"

#define BASE 0x140000000ull
static uint32_t therm[1024], queue[1024], request[217], reply[5];
static struct {
    unsigned maps, live, fail_map, writes, sent, received, published, ack, pauses;
    uint32_t ctrl, status, tail, msg_head, msg_tail;
    int busy, changed, frozen, no_response, lose_status, stuck_write, stuck_read;
    char log[256];
} m;

void *kva_map_mmio(uint64_t addr, uint32_t n)
{
    assert(n == 1 && (addr == BASE + 0xad0000 || addr == BASE + 0x8f2000));
    if (++m.maps == m.fail_map) return NULL;
    unsigned bit = addr == BASE + 0xad0000 ? 1 : 2;
    assert(!(m.live & bit));
    m.live |= bit;
    return bit == 1 ? therm : queue;
}

void kva_unmap_keep_frames(void *p, uint64_t n)
{
    assert(n == 1 && (p == therm || p == queue));
    unsigned bit = p == therm ? 1 : 2;
    assert(m.live & bit);
    m.live &= ~bit;
}

void printk(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    size_t len = strlen(m.log);
    vsnprintf(m.log + len, sizeof(m.log) - len, fmt, args);
    va_end(args);
}

uint64_t arch_clock_mono_ns(void) { return m.frozen ? 0 : m.pauses * 1000000ull; }
void arch_pause(void) { assert(++m.pauses <= 1000000); }

static uint32_t get_reg(volatile uint32_t *p, uint32_t offset)
{
    assert(m.live == 3);
    if (p == therm) {
        assert(offset == 0xbc);
        return m.lose_status && m.published ? 0 : m.status;
    }
    assert(p == queue);
    switch (offset) {
    case 0xc00: return 0;
    case 0xc04: return m.busy || (m.changed && m.sent) ? 4 : 0;
    case 0xc80: return m.published ? m.msg_head : 0;
    case 0xc84: return m.published && m.pauses >= 2 && !m.no_response ? m.msg_tail : 0;
    case 0xac0: return m.ctrl;
    case 0xac4:
        assert(m.published && m.received < 5 && m.pauses >= 2 && !m.ack);
        assert((m.ctrl >> 24) == 2);
        if (!m.stuck_read) m.ctrl += 4;
        return reply[m.received++];
    default: assert(0);
    }
}

static void put_reg(volatile uint32_t *p, uint32_t offset, uint32_t val)
{
    assert(m.live == 3 && p == queue);
    m.writes++;
    switch (offset) {
    case 0xac0:
        assert(val == (m.published ? 0x02000000 : 0x01000000));
        m.ctrl = val;
        break;
    case 0xac4:
        assert(!m.published && !m.tail && m.sent < 217 && m.ctrl >> 24 == 1);
        assert(val == request[m.sent++]);
        if (!m.stuck_write) m.ctrl += 4;
        break;
    case 0xc04:
        assert(!m.published && !m.tail && m.sent == 217 && val == 864);
        m.tail = val;
        break;
    case 0xc00:
        assert(!m.published && m.tail == 864 && val == 0);
        m.published++;
        break;
    case 0xc84:
        assert(m.received == 5 && !m.ack && !val);
        m.ack++;
        break;
    case 0xc80:
        assert(m.ack == 1 && !val);
        m.ack++;
        break;
    default: assert(0);
    }
}

static void reset(void)
{
    memset(&m, 0, sizeof(m));
    m.status = 0xff;
    m.msg_tail = 16;
    memset(request, 0, sizeof(request));
    request[0] = 0xc0000000; request[1] = 0x1410de7e; request[2] = 0x035c0002;
    request[3] = 0x180000; request[8] = 0x1c00000; request[10] = 0x100000;
    for (unsigned i = 11; i < 215; ++i) request[i] = i * 1234567;
    request[216] = 1;
    reply[0] = 0xc0000000; reply[1] = 0x1510de7e;
    reply[2] = 7; reply[3] = 0x14; reply[4] = 0;
}

static void check(int success)
{
    assert(gb205_fsp_start(BASE, request, 217) == success);
    assert(!m.live && strstr(m.log, "FSP"));
}

int main(void)
{
    reset(); check(1);
    assert(m.sent == 217 && m.published == 1 && m.received == 5 && m.ack == 2);
    assert(m.pauses == 2 && strstr(m.log, "error=00000000"));
    reset();
    assert(!gb205_fsp_start(BASE, NULL, 217));
    assert(!gb205_fsp_start(BASE, request, 216));
    assert(!gb205_fsp_start(BASE, request, 218));
    assert(!gb205_fsp_start(BASE + 1, request, 217));
    assert(!gb205_fsp_start(UINT64_MAX - 4095, request, 217));
    assert(!m.maps);
    for (unsigned i = 0; i <= 10; ++i) {
        reset(); request[i] ^= i == 3 ? request[i] : 1u;
        if (i == 4 || i == 9) continue; /* high halves of 64-bit fields */
        check(0); assert(!m.maps);
    }
    reset(); request[216] = 0; check(0); assert(!m.maps);
    reset(); m.fail_map = 1; check(0); assert(!m.writes);
    reset(); m.fail_map = 2; check(0); assert(!m.writes);
    reset(); m.status = 0x1ff; check(0); assert(!m.writes);
    reset(); m.busy = 1; check(0); assert(!m.writes);
    reset(); m.changed = 1; check(0); assert(!m.published && !m.tail);
    reset(); m.stuck_write = 1; check(0); assert(!m.published && !m.tail);
    reset(); m.stuck_read = 1; check(0); assert(m.received == 5 && !m.ack);
    reset(); m.lose_status = 1; check(0); assert(!m.received);
    reset(); m.no_response = 1; check(0);
    assert(m.pauses == 1000 && !m.ack && strstr(m.log, "timeout"));
    reset(); m.no_response = m.frozen = 1; check(0);
    assert(m.pauses == 1000000 && !m.ack && strstr(m.log, "timeout"));
    uint32_t invalid[] = {1, 12, 20, 1024, 0xbadf0000, UINT32_MAX};
    for (unsigned i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        reset(); m.msg_tail = invalid[i]; check(0);
        assert(!m.received && !m.ack);
    }
    reset(); m.msg_head = 4; m.msg_tail = 20; check(0); assert(!m.received);
    reset(); reply[0] &= ~(1u << 30); check(0); assert(!m.ack);
    reset(); reply[1] ^= 0x100; check(0); assert(!m.ack);
    reset(); reply[1] = 0x1410de7e; check(0); assert(!m.ack);
    reset(); reply[3] = 0x15; check(0); assert(!m.ack);
    reset(); reply[4] = 0x1234; check(0);
    assert(m.ack == 2 && strstr(m.log, "error=00001234"));
}
"""

kernel = ROOT / "kernel"
run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
           f"-I{kernel / 'drivers'}", f"-I{kernel / 'mm'}", f"-I{kernel / 'core'}",
           f"-I{kernel / 'arch/x86_64'}")
print("NVIDIA GB205 FSP COT request, bounded waits and response validation passed")
