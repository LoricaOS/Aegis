/* Single-use developer boot test. The QEMU ivshmem peer owns the channel
 * and two GPU mappings. Only command words, fence values and test data
 * cross this mailbox. Neither GPU address is a CPU mapping. */
#include "nvidia.h"
#include "copy.h"
#include "arch.h"
#include "kva.h"
#include "pcie.h"
#include "printk.h"
#include <stddef.h>

#define MAILBOX_MAGIC 0x32564e41u
#define MAILBOX_BYTES (2u << 20)
#define HEAP_BYTES    (4u << 20)
#define COPY_WAIT_NS  5000000000ULL
#define RECT_BYTES    10240u
#define RECT_PITCH    16384u
#define RECT_ROWS     64u
#define RECT_CASE     3u

struct nv_mailbox {
    uint32_t magic, state;
    uint64_t vram, staging;
    struct nv_copy commands[5];
    uint32_t fence_values[5];
    uint8_t reserved[4096 - 384];
    uint32_t data[(MAILBOX_BYTES - 4096) / 4];
};

_Static_assert(offsetof(struct nv_mailbox, commands) == 24, "command offset");
_Static_assert(offsetof(struct nv_mailbox, fence_values) == 364, "fence offset");
_Static_assert(offsetof(struct nv_mailbox, data) == 4096, "payload offset");
_Static_assert(sizeof(struct nv_mailbox) == MAILBOX_BYTES, "mailbox extent");

static struct nv_heap vram_heap, staging_heap;

static int ready(const volatile struct nv_mailbox *box)
{
    return box && box->magic == MAILBOX_MAGIC &&
           __atomic_load_n(&box->state, __ATOMIC_ACQUIRE) == 0;
}

static uint32_t pattern(uint32_t i, uint32_t j)
{
    return 0x871635abu ^ (0x9e3779b9u * (j + 1)) ^ (0x10001001u * i);
}

static uint32_t expected_word(uint32_t i, uint32_t n, uint32_t j)
{
    const uint32_t guard = 0xa5a5a5a5u;
    if (j * 4 < 64)
        return guard;
    uint32_t offset = j * 4 - 64;
    if (i == RECT_CASE) {
        /* Reverse the destination stride to find the packed source word.
         * Check the right margin on every row, including the last one. */
        uint32_t y = offset / RECT_PITCH, x = offset % RECT_PITCH;
        if (y >= RECT_ROWS || x >= RECT_BYTES)
            return guard;
        return pattern(i, (64 + y * RECT_BYTES + x) / 4);
    }
    if (offset >= n)
        return guard;
    /* A partial little-endian word keeps the untouched guard bytes. */
    uint32_t left = n - offset;
    uint32_t mask = left >= 4 ? UINT32_MAX : (1u << (8 * left)) - 1;
    return (guard & ~mask) | (pattern(i, j) & mask);
}

static struct nv_region at(struct nv_region r, uint32_t offset)
{
    r.offset = offset;
    return r;
}

static int fail(volatile struct nv_mailbox *box, uint32_t bytes, const char *why)
{
    /* A submitted batch may still be active. Leave both heaps alone for
     * the peer to retire with its channel. Never issue a second request. */
    __atomic_store_n(&box->state, UINT32_MAX, __ATOMIC_RELEASE);
    printk("[NV-COPY] FAIL bytes=%u %s\n", bytes, why);
    return 0;
}

static int transaction(volatile struct nv_mailbox *box, uint32_t i, uint32_t n)
{
    const uint32_t span = i == RECT_CASE ? RECT_PITCH * RECT_ROWS : n;
    const uint32_t row = (span + 128 + 3) & ~3u;
    const uint32_t token = 0xa5010000u + 16 * i;
    struct nv_region v0 = { .heap = &vram_heap }, v1 = v0;
    struct nv_region h0 = { .heap = &staging_heap }, h1 = h0, h2 = h0, f = h0;
    if (!nv_alloc(&vram_heap, row, 4096, &v0.buffer) ||
        !nv_alloc(&vram_heap, row, 4096, &v1.buffer) ||
        !nv_alloc(&staging_heap, row, 4096, &h0.buffer) ||
        !nv_alloc(&staging_heap, row, 4096, &h1.buffer) ||
        !nv_alloc(&staging_heap, row, 4096, &h2.buffer) ||
        !nv_alloc(&staging_heap, 20, 4096, &f.buffer))
        return fail(box, n, "allocation");

    /* Upload source and guard fill, copy the interior on the GPU, then
     * return both destination and original source for verification. */
    struct nv_copy cmd[5];
    int interior = i == RECT_CASE
        ? nv_copy_2d_encode(&cmd[2], at(v1, 64), RECT_PITCH, at(v0, 64), RECT_BYTES,
                            RECT_BYTES, RECT_ROWS, at(f, 8), token + 3)
        : nv_copy_encode(&cmd[2], at(v1, 64), at(v0, 64), n, at(f, 8), token + 3);
    if (!interior || !nv_copy_encode(&cmd[0], v0, h0, row, f, token + 1) ||
        !nv_copy_encode(&cmd[1], v1, h1, row, at(f, 4), token + 2) ||
        !nv_copy_encode(&cmd[3], h2, v1, row, at(f, 12), token + 4) ||
        !nv_copy_encode(&cmd[4], h1, v0, row, at(f, 16), token + 5))
        return fail(box, n, "encoding");
    for (unsigned j = 0; j < 5; ++j)
        box->commands[j] = cmd[j];
    for (uint32_t j = 0; j < row / 4; ++j)
        box->data[j] = pattern(i, j);

    /* Guest requests are odd, peer completions are the following even
     * numbers. A different transition cannot complete this transaction. */
    uint32_t request = 2 * i + 1;
    uint64_t start = arch_clock_mono_ns(), last = start;
    unsigned stagnant = 0;
    __atomic_store_n(&box->state, request, __ATOMIC_RELEASE);
    for (;;) {
        uint32_t state = __atomic_load_n(&box->state, __ATOMIC_ACQUIRE);
        if (state == request + 1)
            break;
        if (state != request)
            return fail(box, n, "peer completion");
        uint64_t now = arch_clock_mono_ns();
        if (now - start >= COPY_WAIT_NS)
            return fail(box, n, "timeout");
        /* This runs during boot. A missing timer must not hang the guest. */
        if (now != last) {
            last = now;
            stagnant = 0;
        } else if (++stagnant == 1000000u) {
            return fail(box, n, "clock stopped");
        }
        arch_pause();
    }

    for (unsigned j = 0; j < 5; ++j)
        if (box->fence_values[j] != token + j + 1)
            return fail(box, n, "fence mismatch");
    for (uint32_t j = 0; j < row / 4; ++j)
        if (box->data[j] != expected_word(i, n, j))
            return fail(box, n, "data or guard mismatch");
    if (!nv_free(&vram_heap, v0.buffer) || !nv_free(&vram_heap, v1.buffer) ||
        !nv_free(&staging_heap, h0.buffer) || !nv_free(&staging_heap, h1.buffer) ||
        !nv_free(&staging_heap, h2.buffer) || !nv_free(&staging_heap, f.buffer))
        return fail(box, n, "release");
    return 1;
}

static int run_copy_test(volatile struct nv_mailbox *box)
{
    if (!ready(box))
        return 0;
    if (!nv_heap_init(&vram_heap, box->vram, HEAP_BYTES) ||
        !nv_heap_init(&staging_heap, box->staging, HEAP_BYTES) ||
        (vram_heap.base < staging_heap.end && staging_heap.base < vram_heap.end))
        return fail(box, 0, "invalid mappings");

    static const uint32_t sizes[] = {4096, 65539, 1048576, RECT_BYTES * RECT_ROWS};
    for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i)
        if (!transaction(box, i, sizes[i]))
            return 0;
    __atomic_store_n(&box->state, 9, __ATOMIC_RELEASE);
    printk("[NV-COPY] PASS bytes=4096,65539,1048576 rect=2560x64 pitch=10240->16384 fences=20 guards=ok\n");
    return 1;
}

void nvidia_copy_test(void)
{
    const pcie_device_t *devices = pcie_get_devices();
    int count = pcie_device_count();
    for (int i = 0; i < count; ++i) {
        const pcie_device_t *p = &devices[i];
        if (p->vendor_id != 0x1af4 || p->device_id != 0x1110 ||
            pcie_read8(p->bus, p->dev, p->fn, 8) != 1)
            continue;
        uint64_t base = p->bar[2];
        if (!base || (base & (MAILBOX_BYTES - 1)) || base > UINT64_MAX - MAILBOX_BYTES)
            continue;
        uint16_t command = pcie_read16(p->bus, p->dev, p->fn, 4);
        if (command == UINT16_MAX)
            continue;
        /* Enable only memory decoding. Leave the status half zero and
         * restore the original command on every exit. */
        if (!(command & 2))
            pcie_write32(p->bus, p->dev, p->fn, 4, command | 2u);
        void *prefix = kva_map_mmio(base, 1);
        int matched = ready(prefix);
        if (prefix)
            kva_unmap_keep_frames(prefix, 1);
        if (matched) {
            void *box = kva_map_mmio(base, MAILBOX_BYTES / 4096);
            if (box) {
                run_copy_test(box);
                kva_unmap_keep_frames(box, MAILBOX_BYTES / 4096);
            } else {
                printk("[NV-COPY] FAIL mapping mailbox\n");
            }
        }
        if (!(command & 2))
            pcie_write32(p->bus, p->dev, p->fn, 4, command);
        if (matched)
            return;
    }
}
