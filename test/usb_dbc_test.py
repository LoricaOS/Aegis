#!/usr/bin/env python3
"""Drive the native DbC implementation through its MMIO and DMA interface."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

from c_source import ROOT


HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "usb_debug.h"
#include "kva.h"

/* Physical addresses deliberately differ from host pointers. The fixture
 * walks the device-visible context and rings, never driver-private state. */
static _Alignas(4096) uint8_t pages[4][4096];
static unsigned used;
static int exhausted;
static uint32_t bars[5][256];
static const uint64_t base = 0x801000;
static const char start[] = "AEGIS-USB-DEBUG 1 START\n";

void *kva_alloc_pages_low(uint64_t n)
{
    assert(n == 1 && used < 4);
    if (exhausted) return NULL;
    memset(pages[used], 0xa5, 4096);
    return pages[used++];
}

uint64_t kva_page_phys(void *p)
{
    for (unsigned i = 0; i < used; i++)
        if (p == pages[i]) return base + i * 4096;
    assert(0);
    return 0;
}

static void *map(uint64_t phys, unsigned size)
{
    assert(phys >= base && phys < base + 4096 * used);
    assert((phys & 4095) + size <= 4096);
    return pages[(phys-base) / 4096] + (phys & 4095);
}

static uint64_t addr(const uint32_t *reg)
{
    return reg[0] | ((uint64_t)reg[1] << 32);
}

#ifndef PROTOCOL
static unsigned detached, tx_ok, tx_fail, rx_count;
void usb_debug_rx(const uint8_t *buf, unsigned len)
{
    assert(len == sizeof(start)-1 && !memcmp(buf, start, len));
    rx_count++;
}
void usb_debug_tx_done(int ok) { if (ok) tx_ok++; else tx_fail++; }
void usb_debug_detach(void) { detached++; }
#endif

static void check_descriptors(uint32_t *regs, unsigned i)
{
    assert(regs[8] == 0x80000000 && regs[2] == 1);
    assert(regs[14] == 0x12090000 && regs[15] == 0x01000001);
    uint32_t *erst = map(addr(regs+4), 16);
    assert(addr(erst) == addr(regs+6) && erst[2] >= 16 && !erst[3]);
    assert(!(addr(erst) & 63));
    uint32_t *ctx = map(addr(regs+12), 192);
    uint8_t *len = (void *)(ctx+8);
    uint8_t *lang = map(addr(ctx), len[0]);
    assert(len[0] == 4 && !memcmp(lang, "\x04\x03\x09\x04", 4));
    uint8_t *name = map(addr(ctx+4), len[2]);
    const char *product = "Aegis USB Debug";
    assert(len[2] == 2 + 2*strlen(product) && name[0] == len[2] && name[1] == 3);
    for (unsigned j = 0; product[j]; j++)
        assert(name[2*j+2] == product[j] && !name[2*j+3]);
    for (unsigned ep = 0; ep < 2; ep++) {
        uint32_t *endpoint = ctx+16+ep*16;
        assert(endpoint[1] == ((1024 << 16) | (i << 8) | ((ep ? 6 : 2) << 3)));
        assert((addr(endpoint+2) & 15) == 1);
        assert(endpoint[4] == 1024);
    }
}

static unsigned posted;
static void event(uint32_t *regs, uint64_t ptr, uint32_t status, uint32_t flags)
{
    uint32_t *erst = map(addr(regs+4), 16);
    unsigned index = posted % erst[2], cycle = 1 ^ ((posted / erst[2]) & 1);
    uint64_t pa = addr(erst) + index*16;
    assert(addr(regs+6) == pa);
    uint32_t *trb = map(pa, 16);
    assert((trb[3] & 1) != cycle);
    trb[0] = ptr;
    trb[1] = ptr >> 32;
    trb[2] = status;
    trb[3] = flags | cycle;
    posted++;
#ifndef PROTOCOL
    usb_dbc_poll();
    assert(addr(regs+6) == addr(erst) + (posted % erst[2])*16);
#endif
}

/* Consume Normal and Link TRBs following their physical pointers and cycle. */
static uint64_t next_td(uint32_t *regs, unsigned dir)
{
    static uint64_t head[2];
    static unsigned cycle[2] = { 1, 1 };
    uint32_t *ctx = map(addr(regs+12), 192);
    uint64_t first = addr(ctx+18+dir*16) & ~1ull;
    if (!head[dir]) head[dir] = first;
    uint32_t *td = map(head[dir], 16);
    if ((td[3] >> 10) == 6) {
        assert(addr(td) == first && (td[3] & 3) == (cycle[dir] | 2));
        head[dir] = addr(td);
        cycle[dir] ^= 1;
        td = map(head[dir], 16);
    }
    assert((td[3] >> 10) == 1 && (td[3] & 1) == cycle[dir] && (td[3] & 32));
    head[dir] += 16;
    return head[dir]-16;
}

#ifdef PROTOCOL
/* Use the production boot loop and protocol. Synthetic time advances by a
 * poll interval per pause. The peer writes commands via actual RX buffers. */
static uint64_t now;
static unsigned step, reads, idle, no_timer;
static uint32_t *port;
static uint8_t log_data[2049];
uint64_t arch_clock_mono_ns(void) { now += 1000; return now; }
uint64_t arch_tsc_hz(void) { return no_timer ? 0 : 1000000000; }
void printk(const char *fmt, ...) { (void)fmt; }
void fb_write_string(const char *msg) { (void)msg; }

int klog_read_since(uint64_t *cursor, uint8_t *buf, unsigned limit)
{
    assert(step == 5 && *cursor <= sizeof(log_data));
    if (!reads++) return -1; /* busy */
    if (!*cursor) { *cursor = 1; return -2; } /* first byte lost */
    unsigned n = sizeof(log_data) - *cursor;
    if (n > limit) n = limit;
    memcpy(buf, log_data+*cursor, n);
    *cursor += n;
    return n;
}

static void receive(const void *data, unsigned n)
{
    uint64_t pa = next_td(port, 0);
    uint32_t *td = map(pa, 16);
    assert(td[2] == n && !memcmp(map(addr(td), n), data, n));
    event(port, pa, 1u<<24, (2u<<16) | (32u<<10));
}

static void send_piece(const char *data, unsigned n)
{
    uint64_t pa = next_td(port, 1);
    uint32_t *td = map(pa, 16);
    memcpy(map(addr(td), n), data, n);
    event(port, pa, (13u<<24) | (1024-n), (3u<<16) | (32u<<10));
}

void arch_pause(void)
{
    now += 100000;
    if (idle || step == 5) return;
    switch (step++) {
    case 0: receive("AEGIS-USB-DEBUG 1 READY\n", 24); break;
    case 1: send_piece("xAEGIS-USB-DEBUG 1 START\n", sizeof(start)); break;
    case 2: assert(port[1] == 256); send_piece(start, 8); break;
    case 3: assert(port[1] == 256); send_piece(start+8, sizeof(start)-9); break;
    case 4: receive("AEGIS-USB-DEBUG 1 CONNECTED\n", 28); break;
    default: assert(0);
    }
}

static void protocol(uint32_t *regs, const char *mode)
{
    port = regs;
    regs[8] |= 1;
    idle = !strcmp(mode, "idle");
    no_timer = !strcmp(mode, "no-timer");
    usb_debug_boot();
    if (idle || no_timer) {
        if (idle) assert(now >= 10000000000ull && now < 10001000000ull);
        else assert(!now);
        assert(!usb_debug_listening() && !usb_dbc_count() && !reads);
        return;
    }
    /* The first read immediately after confirmation encountered a busy log. */
    assert(now < 10000000 && step == 5 && usb_dbc_attached() && reads == 1);
    for (unsigned i = 0; i < sizeof(log_data); i++) log_data[i] = i;
    usb_debug_service(); /* overrun marker */
    const char *lost = "\n[USBDBG] log overrun, resuming at oldest retained byte\n";
    receive(lost, strlen(lost));
    usb_debug_service();
    usb_debug_service(); /* no further read until transfer completion */
    assert(reads == 3);
    receive(log_data+1, 1023);
    usb_debug_service();
    receive(log_data+1024, 1023);
    usb_debug_service();
    uint64_t begin = now;
    usb_debug_drain(5); /* host stalled */
    assert(now-begin >= 5000000 && now-begin < 6000000 && reads == 5);
    receive(log_data+2047, 2);
    usb_debug_service();
    assert(reads == 6);
    port[8] &= ~1u;
    usb_debug_service();
    assert(!usb_debug_listening() && !usb_dbc_attached());
}
#endif

int main(int argc, char **argv)
{
    assert(argc == 2);
    uint32_t *b = bars[0];
    b[0] = 0x20;
    b[4] = 0x00100000;
    b[16] = 0x1002; /* Supported Protocol then end */
    assert(!usb_dbc_probe(b, sizeof(bars[0])));
    b[32] = 10;
    assert(!usb_dbc_probe(b, 47*4));  /* truncated register block */
    b[9] = 1u << 11;
    assert(!usb_dbc_probe(b, sizeof(bars[0])));   /* controller not ready */
    b[9] = 0;
    b[40] = 1u << 31;
    assert(!usb_dbc_probe(b, sizeof(bars[0])) && !b[34] && b[40] == (1u << 31));
    b[40] = 0;
    exhausted = 1;
    assert(!usb_dbc_probe(b, sizeof(bars[0])) && !b[40] && !b[34]);
    exhausted = 0;
    assert(!usb_dbc_count() && !used && !usb_dbc_attached());
    for (unsigned i = 0; i < 5; i++) {
        bars[i][0] = 0x20;
        bars[i][4] = 0x00100000;
        bars[i][16] = 0x1002;
        bars[i][32] = 10;
        bars[i][40] = i << 16;
        assert(usb_dbc_probe(bars[i], sizeof(bars[i])) == (i < 4));
        if (i < 4) check_descriptors(bars[i]+32, i);
    }
    assert(usb_dbc_count() == 4 && used == 4);
    uint32_t *regs = bars[3]+32;
#ifdef PROTOCOL
    protocol(regs, argv[1]);
#else
    regs[10] = 3 | (1u << 17);
    event(regs, 0, 1u<<24, 34u<<10);
    assert((regs[10] & 2) && !usb_dbc_attached());
    uint8_t data[1024];
    assert(!usb_dbc_tx(data, 1)); /* cable alone cannot transmit */
    if (!strcmp(argv[1],"timeout")) {
        usb_dbc_stop();
        usb_dbc_poll();
        for (unsigned i = 0; i < 4; i++) assert(!bars[i][40]);
        assert(!usb_dbc_count() && !usb_dbc_attached());
        return 0;
    }
    regs[8] |= 1;
    usb_dbc_poll();
    assert(usb_dbc_count() == 1 && usb_dbc_attached());
    assert(!usb_dbc_tx(data, 0) && !usb_dbc_tx(data, sizeof(data)));
    for (unsigned i = 0; i < 135; i++) {
        assert(regs[1] == 256); /* RX rearmed */
        uint64_t rx = next_td(regs, 1);
        uint32_t *read = map(rx,16);
        assert(read[2] == 1024 && (read[3] & 4));
        memcpy(map(addr(read), 1024), start, sizeof(start)-1);
        memset(data, i, 1023);
        assert(usb_dbc_tx(data, 1023) && regs[1] == 0);
        data[0]++;
        assert(!usb_dbc_tx(data, 1));
        uint64_t tx = next_td(regs, 0);
        uint32_t *write = map(tx,16);
        uint8_t *payload = map(addr(write), 1023);
        assert(write[2] == 1023 && payload[0] == i && payload[1022] == i);
        event(regs, tx, 1u<<24, (2u<<16) | (32u<<10));
        event(regs, rx, (13u<<24) | (1024-sizeof(start)+1), (3u<<16) | (32u<<10));
        usb_dbc_poll();
        assert(tx_ok == i+1 && rx_count == i+1 && !detached && !tx_fail);
    }
    assert(usb_dbc_tx(data, 1));
    if (!strcmp(argv[1], "disconnect")) regs[8] &= ~1u;
    else if (!strcmp(argv[1], "halt")) regs[8] |= 4;
    else if (!strcmp(argv[1], "wrong-td"))
        event(regs, next_td(regs, 0)+16, 1u<<24, (2u<<16) | (32u<<10));
    else if (!strcmp(argv[1], "residual"))
        event(regs, next_td(regs, 1), (13u<<24) | 1025, (3u<<16) | (32u<<10));
    else assert(0);
    usb_dbc_poll();
    usb_dbc_poll();
    assert(tx_ok == 135 && rx_count == 135 && tx_fail == 1 && detached == 1);
    assert(!usb_dbc_attached() && !usb_dbc_count() && !usb_dbc_tx(data, 1));
    usb_dbc_stop();
#endif
}
"""

with tempfile.TemporaryDirectory(prefix="aegis-usb-dbc-") as tmp:
    tmp = Path(tmp)
    (tmp / "test.c").write_text(HARNESS)
    (tmp / "arch.h").write_text(
        "#include <stdint.h>\nuint64_t arch_clock_mono_ns(void);\n"
        "uint64_t arch_tsc_hz(void);\nvoid arch_pause(void);\n"
        "static inline void arch_wmb(void) { __atomic_thread_fence(__ATOMIC_RELEASE); }\n"
    )
    command = shlex.split(os.environ.get("HOSTCC", "cc"))
    command += [
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-DCONFIG_USB_DEBUG=1",
        "-fsanitize=undefined", "-fno-sanitize-recover=all", f"-I{tmp}",
        "-Ikernel/drivers", "-Ikernel/mm", "-Ikernel/core", "kernel/drivers/usb_dbc.c",
        str(tmp / "test.c"), "-o", str(tmp / "test"),
    ]
    subprocess.run(command, cwd=ROOT, check=True)
    for case in ("timeout", "disconnect", "halt", "wrong-td", "residual"):
        subprocess.run([str(tmp / "test"), case], check=True, timeout=5)
    subprocess.run(command + ["-DPROTOCOL", "kernel/drivers/usb_debug.c"], cwd=ROOT, check=True)
    for case in ("connected", "idle", "no-timer"):
        subprocess.run([str(tmp / "test"), case], check=True, timeout=5)
print("USB DbC simulated controllers, DMA wrap, handshake, log replay, timeout and disconnect: PASS")
