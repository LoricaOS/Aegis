#!/usr/bin/env python3
"""Exercise GB205 boot, resident events and unload with simulated PCI/MMIO."""
from c_source import ROOT, run_host_c


HARNESS = r"""
#include <assert.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define ARCH_H
uint64_t arch_tsc_hz(void);
uint64_t arch_clock_mono_ns(void);
void arch_pause(void);
#include "nvidia/gsp_boot.c"

static _Alignas(4096) uint8_t tx[0x40000], rx[0x40000];
static uint32_t regs[2048], mailbox, cpu;
static struct nv_gsp_boot boot;
static pcie_device_t pci[3];
static uint16_t command;
static int cards, writes, mapped, started, checked, reject, skip_ack, bad_ack;
static int probed, rm_calls, unload_bytes;
#ifdef CONFIG_NVIDIA_PERSISTENT
static int closed, fail_open, fail_close, inject;
static struct nv_gsp_rpc *event(uint32_t function);
#endif
static enum {
    GOOD, SHORT, LONG, WRONG_FUNCTION, BAD_RESULT, BAD_RANGE, HANDLE_IN_USE,
    EARLY_REPLY, NO_REPLY, STALE_UNLOAD,
} info_reply;
static uint64_t now, init_at;
static char logbuf[2048];
static const uint8_t full_request[4016] = { [0]=0xab, [701]=0x23, [4015]=0xc5 };

int pcie_device_count(void) { return cards; }
const pcie_device_t *pcie_get_devices(void) { return pci; }
int fb_get_phys_info(uint64_t *addr, uint32_t *w, uint32_t *h, uint32_t *pitch)
{
    *addr = 0xe0000000; *w = 1024; *h = 768; *pitch = 4096;
    return 1;
}
uint16_t pcie_read16(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off)
{
    assert(bus == 1 && dev == 2 && !fn && off == 4);
    return command;
}
void pcie_write32(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off, uint32_t value)
{
    assert(mapped && value == (pcie_read16(bus, dev, fn, off) ^ 4u));
    command = value;
    ++writes;
}
void *kva_map_mmio(uint64_t pa, uint32_t pages)
{
    assert(!mapped && pa == 0x120110000ull && pages == 2);
    mapped = 1;
    return regs;
}
void kva_unmap_keep_frames(void *p, uint64_t pages)
{
    assert(mapped && p == regs && pages == 2);
    mapped = 0;
}
void printk(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    size_t n = strlen(logbuf);
    vsnprintf(logbuf + n, sizeof(logbuf) - n, fmt, ap);
    va_end(ap);
#ifdef CONFIG_NVIDIA_PERSISTENT
    if (inject && strstr(fmt, "RX +")) {
        inject = 0;
        event(0x101c)->length = 33;
    }
#endif
}
int gb205_fsp_start(uint64_t base, const uint32_t *request, uint32_t words)
{
    assert(mapped && (command & 6) == 6 && !started);
    assert(base == pci[2].bar[0] && request == boot.packet && words == 217);
    started = 1;
    return !reject;
}

int nv_gsp_rm_test(struct nv_gsp_boot *b, volatile uint32_t *mmio)
{
    assert(mapped && b == &boot && mmio == regs && probed && !rm_calls);
    assert(b->commands->write == 3 && b->status->read == 3 && !checked);
    ++rm_calls;
#ifdef CONFIG_NVIDIA_PERSISTENT
    if (fail_open) return 0;
#endif
    return 1;
}

#ifdef CONFIG_NVIDIA_PERSISTENT
int nv_gsp_native_probe(struct nv_gsp_boot *b, const pcie_device_t *gpu, uint16_t cmd)
{
    assert(b == &boot && gpu == pci + 2 && cmd == command);
    return 1;
}
int nv_gsp_rm_close(struct nv_gsp_boot *b, volatile uint32_t *mmio)
{
    assert(b == &boot && mmio == regs && mapped && !checked && (command & 4));
    assert(rm_calls == 1 && !fail_open && !closed && !nv_gsp_service());
    closed++;
    return !fail_close;
}
#endif

static struct nv_gsp_rpc *event(uint32_t function)
{
    unsigned slot = boot.status->write;
    assert(slot < 63);
    struct nv_gsp_rpc *r = (void *)(rx + (slot + 1) * 4096);
    *r = (struct nv_gsp_rpc){ .seq=slot, .pages=1, .version=3u<<24, .signature=0x43505256,
                             .length=32, .function=function };
    boot.status->write = (slot + 1) % 63;
    return r;
}

static void static_info(void)
{
    struct nv_gsp_rpc *r = event(info_reply == WRONG_FUNCTION ? 0x42 : 0x41);
    r->length = 32 + 1656;
    if (info_reply == SHORT) r->length -= 4;
    if (info_reply == LONG) r->length += 4;
    if (info_reply == BAD_RESULT) r->result = 1;
    /* One R570 FB region ending at the last byte reported by preflight. */
    uint8_t *data = (void *)(r + 1);
    uint64_t limit = (12227ull << 20) - 1;
    if (info_reply == BAD_RANGE) ++limit;
    memcpy(data + 344, &(uint32_t){1}, 4);
    memcpy(data + 352, &(uint64_t){0x100000}, 8);
    memcpy(data + 360, &limit, 8);
    data[380] = data[381] = 1;
    uint32_t handles[] = {0xc1000001, 0x80, 0x2080};
    if (info_reply == HANDLE_IN_USE) handles[2] = NV_GSP_TEST_CLIENT;
    memcpy(data + 1600, handles, sizeof(handles));
}

static void check_command(unsigned seq, unsigned function, const void *data, unsigned bytes)
{
    const uint8_t *slot = tx + (seq + 1) * 4096;
    const struct nv_gsp_rpc *r = (const void *)slot;
    assert(regs[0xc00 / 4] == 0 && boot.status->read == seq);
    regs[0xc00 / 4] = UINT32_MAX; /* Require a new doorbell for each command. */
    assert(r->function == function && r->seq == seq && r->pages == 1);
    assert(r->length == 32 + bytes && r->signature == 0x43505256 && r->result == UINT32_MAX);
    assert(!memcmp(r + 1, data, bytes));
    uint32_t sum = 0;
    for (unsigned i = 0; i < 80 + bytes; i += 4) {
        uint32_t word;
        memcpy(&word, slot + i, 4);
        sum ^= word;
    }
    assert(!sum);
}

uint64_t arch_tsc_hz(void) { return 2000000000ull; }
uint64_t arch_clock_mono_ns(void)
{
    /* Firmware can consume UNLOAD before the first poll. The old reply
     * must still be rejected even though the cursors now agree. */
    if (info_reply == STALE_UNLOAD && boot.commands->write == 4)
        boot.status->read = 4;
    return now;
}
void arch_pause(void)
{
    now += 100000000;
    assert(now <= 12000000000ull && mapped && (command & 4));
    if (now == init_at) event(0x1001);
    if (boot.commands->write == 2) return;
    if (boot.commands->write == 62) {
        check_command(61, 0x42, full_request, sizeof(full_request));
        boot.status->read = 62;
        struct nv_gsp_rpc *r = event(0x42);
        r->length += 4;
        memcpy(r + 1, "done", 4);
        return;
    }
    if (boot.commands->write == 3) {
        if (probed) return;
        check_command(2, 0x41, (uint8_t[1656]){0}, 1656);
        probed = 1;
        if (info_reply == NO_REPLY) return;
        if (info_reply != EARLY_REPLY) boot.status->read = 3;
        static_info();
        if (info_reply == STALE_UNLOAD) event(0x2f);
        return;
    }
    assert(probed && boot.commands->write == 4);
    if (checked) {
        /* The mailbox changes after ACK. The CPU halts one poll later. */
        if (!skip_ack && !bad_ack) {
            if (regs[0x040 / 4] == mailbox) regs[0x1388 / 4] = cpu;
            regs[0x040 / 4] = mailbox;
        }
        return;
    }
    check_command(3, 0x2f, (uint8_t[8]){0}, 8);
    checked = 1;
    boot.status->read = 4;
    if (!skip_ack) {
        struct nv_gsp_rpc *ack = event(0x2f);
        ack->result = bad_ack;
        ack->length += unload_bytes;
    }
}

static void reset(void)
{
    memset(tx, 0, sizeof(tx));
    memset(rx, 0, sizeof(rx));
    boot.commands = (void *)tx;
    boot.status = (void *)rx;
    boot.vram_mib = 12227;
    *boot.status = (struct nv_gsp_queue){ .size=0x40000, .msg_size=4096, .count=63,
        .flags=1, .rx_offset=32, .entry_offset=4096, .read=2 };
    boot.commands->write = 2;
    memset(regs, 0, sizeof(regs));
    regs[0xc00 / 4] = UINT32_MAX;
    mailbox = 0x80000000u;
    cpu = 0x10;
    pci[0] = (pcie_device_t){ .vendor_id=0x8086, .device_id=0x29c0 };
    pci[1] = (pcie_device_t){ .vendor_id=0x1234, .device_id=0x1111, .class_code=3,
                              .dev=1, .bar={0xe0000000} };
    pci[2] = (pcie_device_t){ .vendor_id=0x10de, .device_id=0x2f04, .class_code=3,
                              .bus=1, .dev=2, .bar={0x120000000ull, 0x400000000ull, 0, 0xf0000000} };
    cards = 3; command = 0x142;
    mapped = writes = started = checked = reject = skip_ack = bad_ack = 0;
    probed = rm_calls = unload_bytes = 0;
#ifdef CONFIG_NVIDIA_PERSISTENT
    assert(!nv_gsp_service());
    closed = fail_open = fail_close = inject = 0;
#endif
    info_reply = GOOD;
    now = init_at = 0;
    logbuf[0] = 0;
}

enum outcome { SKIPPED, INIT_FAILED, INFO_AND_UNLOAD_FAILED, UNLOAD_ONLY, RM_ONLY, RM_AND_UNLOAD };

static void check(enum outcome expected)
{
    int pinned = expected != SKIPPED;
    int done = pinned && expected != INIT_FAILED;
    int rm = expected == RM_ONLY || expected == RM_AND_UNLOAD;
    int ack = expected == UNLOAD_ONLY || expected == RM_AND_UNLOAD;
    uint16_t initial = command;
    assert(nv_gsp_boot_test(&pci[2], &boot) == pinned);
#ifdef CONFIG_NVIDIA_PERSISTENT
    assert(!!strstr(logbuf, "persistent firmware ready") == rm);
    if (rm) assert(mapped && (command & 4) && !closed && !checked);
    int confirmed = rm && ack && mailbox == 0x80000000u && cpu == 0x10;
    assert(nv_gsp_shutdown() == confirmed);
    assert(nv_gsp_shutdown() == confirmed);
    assert(!nv_gsp_service() && closed == rm);
#endif
    assert(!mapped && started == pinned && command == initial);
    assert(writes == (pinned && !(initial & 4) ? 2 : 0));
    assert(!!strstr(logbuf, "GSP_INIT_DONE") == done);
    assert(rm_calls == rm && !!strstr(logbuf, "RM cycle verified") == rm);
    if (done) assert(!!strstr(logbuf, "static info verified") == (rm || info_reply == HANDLE_IN_USE));
    assert(!!strstr(logbuf, "unload acknowledged") == ack);
    if (done && !ack) assert(strstr(logbuf, "unload unconfirmed"));
    if (ack) assert(checked && boot.commands->read == boot.status->write);
    else assert(!strstr(logbuf, "halt"));
    if (!done) assert(!checked && boot.commands->write == 2);
}

#ifdef CONFIG_NVIDIA_PERSISTENT
static void live(void)
{
    reset();
    event(0x1001);
    assert(nv_gsp_boot_test(&pci[2], &boot));
    assert(mapped && command == 0x146 && writes == 1 && !closed && !checked);
    assert(strstr(logbuf, "persistent firmware ready") && !strstr(logbuf, "RM cycle verified"));
    assert(nv_gsp_service() && now == 100000000);
    assert(boot.commands->read == 2 && boot.status->write == 2);
}

static void shutdown_check(void)
{
    assert(mapped && command == 0x146 && writes == 1 && !closed && !checked);
    assert(nv_gsp_shutdown() == !fail_close);
    assert(!mapped && command == 0x142 && writes == 2 && closed == 1 && checked);
    assert(!nv_gsp_service());
    assert(nv_gsp_shutdown() == !fail_close);
    assert(closed == 1 && writes == 2);
}

static void persistent_checks(void)
{
    assert(!nv_gsp_shutdown());
    live();
    assert(nv_gsp_boot_test(&pci[2], &boot) && writes == 1); /* no second DMA setup */
    for (unsigned i = 0; i < 1000; ++i)
        assert(nv_gsp_service());
    assert(now == 100000000 && !checked && boot.commands->write == 3);
    event(0x101c)->length = 33;
    inject = 1; /* arrive after the service snapshot, before advancing the reader */
    assert(nv_gsp_service() && !inject && boot.commands->read == 3 && boot.status->write == 4);
    assert(nv_gsp_service() && boot.commands->read == 4);
    struct nv_gsp_rpc *m = event(0x100c);
    m->length = 56;
    uint32_t *payload = (void *)(m + 1);
    payload[0] = 0xabc;
    payload[1] = 16;
    event(0x1020)->length = 1244;
    assert(nv_gsp_service() && boot.commands->read == 6);
    assert(strstr(logbuf, "LibOS engine=00000abc size=16") && strstr(logbuf, "journal type="));
    for (unsigned i = 0; i < 5; i++) {
        for (unsigned j = 0; j < 62; j++)
            event(0x101c)->length = 33;
        assert(nv_gsp_service() && boot.commands->read == boot.status->write);
    }
    boot.commands->read = boot.status->write = 62;
    m = event(0x1003);
    m->pages = 2;
    m->length = 5000;
    event(0x1002); /* continuation page, never an independent event */
    event(0x100f);
    assert(nv_gsp_service() && boot.commands->read == 2 && now == 100000000);
    assert(boot.commands->write == 3 && boot.status->read == 3);
    shutdown_check();

    reset(); fail_open = 1; event(0x1001);
    assert(nv_gsp_boot_test(&pci[2], &boot) && checked && !mapped && command == 0x142);
    assert(!nv_gsp_service() && !closed && !strstr(logbuf, "persistent firmware ready"));
    assert(strstr(logbuf, "unload acknowledged"));
    assert(!nv_gsp_shutdown() && !closed);

    live(); fail_close = 1;
    shutdown_check();
    assert(strstr(logbuf, "RM cycle unconfirmed") && strstr(logbuf, "unload acknowledged"));

    for (unsigned fault = 0; fault < 20; ++fault) {
        live();
        switch (fault) {
        case 0: event(0x41); break; /* no pending synchronous request */
        case 1: event(0x1001); break;
        case 2: event(0x1002); break;
        case 3: event(0x1004); break;
        case 4: event(0x1005); break;
        case 5: event(0x1006); break;
        case 6: event(0x100f)->signature = 0; break;
        case 7: event(0x100f)->result = 1; break;
        case 8: event(0x100f)->pages = 2; break;
        case 9: event(0x100f)->length = 4049; break;
        case 10: boot.status->count = 62; break;
        case 11: boot.status->write = 63; break;
        case 12: boot.status->read = 2; break;
        case 13: regs[0x1388 / 4] = 0x10; break;
        case 14: regs[0x1388 / 4] = 0xbadf0000; break;
        case 15: regs[0x1388 / 4] = UINT32_MAX; break;
        case 16: event(0x1020)->length = 80; break;
        case 17: event(0x100c)->length = 39; break;
        case 18: event(0x101c)->length = 32; break;
        case 19: event(0x1022); break; /* unsupported recovery request */
        }
        assert(!nv_gsp_service() && boot.commands->read == 2 && now == 100000000);
        assert(strstr(logbuf, "persistent firmware fault"));
        /* Removing the bad state cannot bring the queue back to life. */
        boot.status->count = 63;
        boot.status->read = 3;
        boot.status->write = 2;
        regs[0x1388 / 4] = 0;
        event(0x101c)->length = 33;
        assert(!nv_gsp_service() && boot.commands->read == 2);
        shutdown_check();
    }
}
#endif

int main(void)
{
#ifdef CONFIG_NVIDIA_PERSISTENT
    persistent_checks();
#endif
    /* Reject invalid submissions before changing either cursor or ringing the doorbell. */
    reset();
    uint8_t payload[4017] = {0};
    uint32_t reply = UINT32_MAX;
    assert(!nv_gsp_call(&boot, regs, 0x41, payload, sizeof(payload), &reply));
    assert(!nv_gsp_call(&boot, regs, 0x1001, payload, 1656, &reply));
    assert(!nv_gsp_call(&boot, regs, 0x41, NULL, 1656, &reply));
    assert(!nv_gsp_call(&boot, regs, 0x41, payload, 1656, NULL));
    assert(boot.commands->write == 2 && boot.commands->read == 0);
    /* The last usable slot fits exactly one 4016-byte input. A shorter
     * reply must replace only that prefix, without wrapping the producer. */
    mapped = 1;
    command |= 4;
    boot.commands->write = boot.status->read = 61;
    memcpy(payload, full_request, sizeof(full_request));
    assert(nv_gsp_call(&boot, regs, 0x42, payload, sizeof(full_request), &reply));
    assert(reply == 4 && !memcmp(payload, "done", 4));
    assert(!memcmp(payload + 4, full_request + 4, sizeof(full_request) - 4));
    assert(boot.commands->write == 62 && boot.commands->read == 1);
    assert(!nv_gsp_call(&boot, regs, 0x41, payload, 1656, &reply));
    assert(boot.commands->write == 62 && regs[0xc00 / 4] == UINT32_MAX);
    /* Reject an oversized reply in the transport before it reaches the parser. */
    reset(); mapped = 1; command |= 4; info_reply = LONG;
    memset(payload, 0, 1656);
    payload[1656] = 0x55;
    assert(!nv_gsp_call(&boot, regs, 0x41, payload, 1656, &reply));
    assert(probed && !memcmp(payload, (uint8_t[1656]){0}, 1656) && payload[1656] == 0x55);

    reset(); cards = 0; check(SKIPPED);
    reset(); command = UINT16_MAX; check(SKIPPED);
    reset(); pci[0].device_id = 0x1237; check(SKIPPED);
    reset(); pci[1].class_code = 2; check(SKIPPED);
    reset(); pci[1].bar[0] += 4096; check(SKIPPED);
    reset(); reject = 1; check(INIT_FAILED);
    reset(); event(0x1001); check(RM_AND_UNLOAD);
    assert(now == 400000000 && strstr(logbuf, "RISC-V halted CPUCTL=00000010"));
    /* A halted bit in a failed register read must never count as a halt. */
    const uint32_t invalid_cpu[] = {0, 0xbadf0010, UINT32_MAX};
    for (unsigned i = 0; i < sizeof(invalid_cpu) / sizeof(*invalid_cpu); ++i) {
        reset(); cpu = invalid_cpu[i]; event(0x1001); check(RM_AND_UNLOAD);
        assert(now == 4200000000ull && strstr(logbuf, "halt unconfirmed"));
        assert(!strstr(logbuf, "RISC-V halted"));
    }
    reset(); mailbox = 0; event(0x1001); check(RM_AND_UNLOAD);
    assert(now == 4200000000ull && strstr(logbuf, "halt unconfirmed"));
    /* A consumed command can be followed by a clean unload even if its
     * reply cannot be used. Never run RM on unverified static info. */
    const int invalid_info[] = {SHORT, LONG, WRONG_FUNCTION, BAD_RESULT, BAD_RANGE, HANDLE_IN_USE};
    for (unsigned i = 0; i < sizeof(invalid_info) / sizeof(*invalid_info); ++i) {
        reset(); info_reply = invalid_info[i]; event(0x1001); check(UNLOAD_ONLY);
        assert(now == 400000000); /* A rejected reply isn't a timeout. */
    }
    /* A queued notification can precede the reply. A queued reply itself
     * cannot acknowledge a command the firmware hasn't consumed. */
    reset(); event(0x1001); event(0x1010); check(RM_AND_UNLOAD);
    reset(); event(0x1001); static_info(); check(INFO_AND_UNLOAD_FAILED);
    assert(!probed && !checked && boot.status->read == 2 && !now);
    reset(); info_reply = STALE_UNLOAD; event(0x1001); check(RM_ONLY);
    assert(!checked && boot.status->read == 4 && now == 100000000);
    reset(); info_reply = EARLY_REPLY; event(0x1001); check(INFO_AND_UNLOAD_FAILED);
    assert(probed && !checked && boot.commands->write == 3);
    reset(); info_reply = NO_REPLY; event(0x1001); check(INFO_AND_UNLOAD_FAILED);
    assert(probed && !checked && boot.commands->write == 3 && now == 5000000000ull);
    reset(); command |= 4; event(0x1010); event(0x1001); check(RM_AND_UNLOAD);
    reset(); boot.commands->read = boot.status->write = 62;
    event(0x1001); check(RM_AND_UNLOAD); assert(boot.commands->read == 2);
    reset(); init_at = 6000000000ull; event(0x101c); check(RM_AND_UNLOAD);
    assert(now == init_at + 400000000);
    reset(); event(0x1010); check(INIT_FAILED); assert(now == 12000000000ull);
    reset(); event(0x1001); skip_ack = 1; check(RM_ONLY); assert(checked && now == 5100000000ull);
    reset(); event(0x1001); bad_ack = 1; check(RM_ONLY); assert(checked);
    reset(); event(0x1001); unload_bytes = 4; check(RM_ONLY); assert(checked);
    reset(); event(0x1001); unload_bytes = 8; check(RM_AND_UNLOAD);
    reset(); event(0x1001); boot.status->read = 1; check(INFO_AND_UNLOAD_FAILED); assert(!probed && !checked);
    reset(); boot.status->write = 63; check(INIT_FAILED);
    reset(); boot.commands->read = 63; check(INIT_FAILED);
    reset(); event(0x1001); boot.status->count = 64; check(INIT_FAILED);
    reset(); event(0x1001)->pages = 2; check(INIT_FAILED);
    reset(); event(0x1001)->length = 4049; check(INIT_FAILED);
    reset(); event(0x1001)->signature = 0; check(INIT_FAILED);
    reset(); event(0x1001)->result = 1; check(INIT_FAILED);
    const unsigned fatal[] = {0x1002, 0x1004, 0x1005, 0x1006};
    for (unsigned i = 0; i < sizeof(fatal) / sizeof(*fatal); ++i) {
        reset(); event(fatal[i]); event(0x1001); check(INIT_FAILED);
        assert(!boot.commands->read && !now);
    }
}
"""

kernel = ROOT / "kernel"
for profile in [(), ("-DCONFIG_NVIDIA_NATIVE_COPY_TEST=1", "-DCONFIG_NVIDIA_PERSISTENT=1")]:
    run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
               "-DCONFIG_NVIDIA_GSP_TEST=1", *profile, f"-I{kernel / 'drivers'}", f"-I{kernel / 'mm'}",
               f"-I{kernel / 'core'}", f"-I{kernel / 'arch/x86_64'}",
               str(kernel / "drivers/nvidia/gsp_layout.c"), str(kernel / "drivers/nvidia/gsp_info.c"))
print("NVIDIA GSP boot, static info, persistent events, queue errors, unload, halt and PCI restoration passed")
