#!/usr/bin/env python3
"""Drive the guest's CAB5 diagnostic using an in-process ivshmem helper."""
from c_source import ROOT, run_host_c


HARNESS = r"""
#include <assert.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ARCH_H
uint64_t arch_clock_mono_ns(void);
void arch_pause(void);
#include "nvidia/copy_test.c"

/* The external helper interprets byte offsets, independent of the C ABI. */
_Static_assert(offsetof(struct nv_mailbox, state) == 4, "state");
_Static_assert(offsetof(struct nv_mailbox, vram) == 8, "VRAM");
_Static_assert(offsetof(struct nv_mailbox, staging) == 16, "staging");
_Static_assert(offsetof(struct nv_mailbox, commands) == 24, "commands");
_Static_assert(sizeof(struct nv_copy) == 17 * sizeof(uint32_t), "command size");
_Static_assert(offsetof(struct nv_mailbox, fence_values) == 364, "fences");
_Static_assert(offsetof(struct nv_mailbox, reserved) == 384, "metadata end");
_Static_assert(offsetof(struct nv_mailbox, data) == 4096, "payload");

static struct nv_mailbox box;
static pcie_device_t bridge;
static int present, revision;
static unsigned mapped, prefix_maps, full_maps, passes, replies, bad_fence, stopped_spins;
static char failure[128];
static uint64_t elapsed;
static uint16_t pci_command;
static enum fault { GOOD, STALL, STOPPED, FENCE, BEFORE, AFTER, TAIL, PADDING, LAST_LINE, HOST_ERROR, CHANGED } fault;

int pcie_device_count(void) { return present; }
const pcie_device_t *pcie_get_devices(void) { return &bridge; }
uint8_t pcie_read8(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off)
{
    assert(bus == bridge.bus && dev == bridge.dev && fn == bridge.fn && off == 8);
    return revision;
}
uint16_t pcie_read16(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off)
{
    assert(bus == bridge.bus && dev == bridge.dev && fn == bridge.fn && off == 4);
    return pci_command;
}
void pcie_write32(uint8_t bus, uint8_t dev, uint8_t fn, uint16_t off, uint32_t val)
{
    assert(bus == bridge.bus && dev == bridge.dev && fn == bridge.fn && off == 4);
    assert(val == (pci_command ^ 2u));
    pci_command = val;
}
void *kva_map_mmio(uint64_t pa, uint32_t pages)
{
    assert(!mapped && pa == bridge.bar[2] && (pci_command & 2));
    if (pages == 1) {
        assert(++prefix_maps == 1);
    } else {
        assert(pages == 512 && prefix_maps == 1 && ++full_maps == 1);
        if (fault == CHANGED) box.magic = 0;
    }
    mapped = pages;
    return &box;
}
void kva_unmap_keep_frames(void *ptr, uint64_t pages)
{
    assert(ptr == &box && mapped == pages);
    mapped = 0;
}
void printk(const char *fmt, ...)
{
    if (strstr(fmt, "[NV-COPY] FAIL")) {
        assert(!failure[0]);
        va_list args;
        va_start(args, fmt);
        vsnprintf(failure, sizeof(failure), fmt, args);
        va_end(args);
    }
    if (strstr(fmt, "[NV-COPY] PASS")) {
        assert(replies == 4 && box.state == 9);
        passes++;
    }
}

static uint64_t address(const uint32_t *words)
{
    return ((uint64_t)words[0] << 32) | words[1];
}

/* Supply one response during a guest pause, without threads or real time. */
uint64_t arch_clock_mono_ns(void) { return elapsed; }
void arch_pause(void)
{
    unsigned i = replies;
    assert(mapped == 512 && i < 4 && __atomic_load_n(&box.state, __ATOMIC_ACQUIRE) == i * 2 + 1);
    if (fault == STOPPED) {
        assert(++stopped_spins <= 1000000);
        return;
    }
    elapsed += 100000000;
    assert(elapsed <= 5500000000ull);
    if (fault == STALL) return;

    static const unsigned sizes[] = {4096, 65539, 1048576, 655360};
    unsigned n = sizes[i], width = i == 3 ? 10240 : n, lines = i == 3 ? 64 : 1;
    unsigned pitch = i == 3 ? 16384 : n;
    unsigned row = (pitch * lines + 128 + 3) & ~3u, step = (row + 4095) & ~4095u;
    uint64_t h = box.staging, v = box.vram;
    const uint64_t src[] = {h, h + step, v + 64, v + step, v};
    const uint64_t dst[] = {v, v + step, v + step + 64, h + 2 * step, h + step};
    for (unsigned j = 0; j < 5; j++) {
        const uint32_t *p = box.commands[j].words;
        assert(address(p + 1) == src[j] && address(p + 3) == dst[j]);
        assert(p[5] == (j == 2 ? width : row) && p[6] == (j == 2 ? pitch : row));
        assert(p[7] == (j == 2 ? width : row) && p[8] == (j == 2 ? lines : 1));
        assert(p[10] == (i == 3 && j == 2 ? 0x382u : 0x182u)); /* multiline launch */
        assert(address(p + 12) == h + 3 * step + j * 4);
        assert(p[14] == 0xa5010001u + i * 16 + j);
        box.fence_values[j] = p[14];
    }
    for (unsigned j = 0; j < row / 4; j++)
        assert(box.data[j] == (0x871635abu ^ (0x9e3779b9u * (j + 1)) ^ (0x10001001u * i)));

    /* Copy packed source lines into the simulated destination, retaining
     * the guard fill in the 6144 bytes of padding after each visible line. */
    static uint8_t destination[1048576 + 128];
    uint8_t *bytes = (uint8_t *)box.data;
    assert(width * lines == n && row <= sizeof(destination));
    memset(destination, 0xa5, row);
    for (unsigned y = 0; y < lines; y++)
        memcpy(destination + 64 + y * pitch, bytes + 64 + y * width, width);
    memcpy(bytes, destination, row);
    if (i == 1) {
        if (fault == FENCE) box.fence_values[bad_fence] ^= 1;
        if (fault == BEFORE) bytes[63] ^= 1;
        if (fault == AFTER) bytes[64 + n] ^= 1;
        if (fault == TAIL) bytes[64 + n - 1] ^= 1;
    }
    if (i == 3) {
        if (fault == PADDING) bytes[64 + 27 * pitch + width + 137] ^= 1;
        if (fault == LAST_LINE) bytes[64 + 63 * pitch + width - 1] ^= 1;
    }
    replies++;
    unsigned reply = i == 1 && fault == HOST_ERROR ? UINT32_MAX : 2 * replies;
    __atomic_store_n(&box.state, reply, __ATOMIC_RELEASE);
}

static void reset(enum fault mode)
{
    fault = mode;
    present = revision = 1;
    pci_command = 0;
    bridge = (pcie_device_t){.vendor_id=0x1af4, .device_id=0x1110, .class_code=5,
                             .bus=2, .dev=3, .bar={[2]=0x100000000ull}};
    assert(!mapped);
    prefix_maps = full_maps = passes = replies = stopped_spins = 0;
    failure[0] = 0;
    elapsed = 0;
    memset(&box, 0, sizeof(box));
    box.magic = 0x32564e41;
    box.vram = 0x1234ffffe000ull;
    box.staging = 0x1000000000ull;
}

static void skipped(unsigned prefix, unsigned full)
{
    static struct nv_mailbox original;
    memcpy(&original, &box, sizeof(box));
    if (fault == CHANGED) original.magic = 0;
    nvidia_copy_test();
    assert(!passes && !failure[0] && !elapsed && !mapped && !pci_command);
    assert(!memcmp(&original, &box, sizeof(box)));
    assert(prefix_maps == prefix && full_maps == full);
}

static void run(enum fault mode, const char *reason)
{
    reset(mode);
    if (mode == GOOD) pci_command = 2;
    nvidia_copy_test();
    assert(!mapped && prefix_maps == 1 && full_maps == 1);
    if (mode == GOOD) {
        assert(pci_command == 2 && !failure[0] && passes == 1 && replies == 4 && box.state == 9);
        assert(!vram_heap.count && !staging_heap.count);
    } else {
        assert(!pci_command && !passes && box.state == UINT32_MAX && strstr(failure, reason));
        if (mode == STALL) assert(!replies && elapsed == 5000000000ull);
        else if (mode == STOPPED) assert(!replies && !elapsed && stopped_spins);
        else if (mode == PADDING || mode == LAST_LINE) assert(replies == 4);
        else assert(replies == 2);
    }
}

int main(void)
{
    reset(GOOD); present = 0; skipped(0, 0);
    reset(GOOD); revision = 0; skipped(0, 0);
    reset(GOOD); bridge.bar[2] += 4096; skipped(0, 0);
    reset(GOOD); box.magic = 0x43564e41; skipped(1, 0); /* previous wire format */
    reset(GOOD); box.state = 9; skipped(1, 0);
    reset(CHANGED); skipped(1, 1);
    run(STALL, "timeout");
    run(STOPPED, "clock stopped");
    for (bad_fence = 0; bad_fence < 5; bad_fence++) run(FENCE, "fence mismatch");
    run(BEFORE, "data or guard mismatch");
    run(AFTER, "data or guard mismatch");
    run(TAIL, "data or guard mismatch");
    run(PADDING, "data or guard mismatch");
    run(LAST_LINE, "data or guard mismatch");
    run(HOST_ERROR, "peer completion");
    run(GOOD, NULL);
}
"""

kernel = ROOT / "kernel"
nv = kernel / "drivers/nvidia"
run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
           "-DCONFIG_NVIDIA_COPY_TEST", f"-I{kernel}/arch/x86_64", f"-I{kernel}/drivers",
           f"-I{kernel}/core", f"-I{kernel}/mm", str(nv / "copy.c"), str(nv / "memory.c"))
print("NVIDIA copy guest handshake, timeouts, fences, odd-byte and pitched copies with padding passed")
