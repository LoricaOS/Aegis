/* GB205 copy queue. CA6F exposes GPPut but no GPGet. Each outstanding
 * batch owns a pushbuffer and a line of flushed CAB5 semaphores until
 * the CPU has verified all its transfers. Retire in submission order. */
#include "gsp_submit.h"
#include "arch.h"
#include "kva.h"
#include "printk.h"

/* NVIDIA clca6f.h, Blackwell dev_vm.h, tinygrad 0.15.0 PCI usermode. */
#define USERMODE_PAGE 0xbb0000u
#define DOORBELL      0x90u
#define GPPUT         0x8cu
#define PUSH          0x1000u
#define FENCES        0x2000u
#define FIRST_FENCE   0xce040001u
#define MAX_BLITS     7u
#define TIMEOUT_NS    3000000000ull

_Static_assert(NV_CE_ENTRIES * 8 == PUSH, "GPFIFO extent");
_Static_assert(NV_CE_SLOTS < NV_CE_ENTRIES, "never lap the GPFIFO consumer");
_Static_assert(PUSH + NV_CE_SLOTS * 512 <= FENCES, "push slots");
_Static_assert(8 + MAX_BLITS * sizeof(struct nv_copy) <= 512, "batch size");
_Static_assert(FENCES + NV_CE_SLOTS * 64 <= NV_CE_RING_BYTES, "fence slots");
_Static_assert((FIRST_FENCE & 15) == 1 && MAX_BLITS < 16, "nonzero semaphore values");

/* CAB5 releases a single 32-bit word. Its low nibble stays in 1..7
 * across wrap. The previous owner of a slot must retire before we
 * clear that slot and publish a new batch. Software tickets never wrap. */
static uint32_t first_fence(uint64_t index)
{
    return FIRST_FENCE + 16u * (uint32_t)index;
}

int nv_ce_open(struct nv_ce_queue *q, uint64_t bar0, volatile uint32_t *userd,
               uint32_t token, uint8_t *cpu, struct nv_region ring, const struct nv_heap *video)
{
    uint64_t va;
    if (!q || q->mmio || !bar0 || (bar0 & 4095) || bar0 > UINT64_MAX - USERMODE_PAGE - 4095 ||
        !cpu || !userd || ((uintptr_t)cpu & 4095) || ((uintptr_t)userd & 3) ||
        !(token & (1u << 30)) || token == UINT32_MAX || !video || video->owner != video ||
        ring.offset || !nv_range(ring.heap, ring.buffer, 0, NV_CE_RING_BYTES, &va) ||
        (va & 4095) || va > (1ull << 40) - NV_CE_RING_BYTES ||
        (ring.heap->base < video->end && video->base < ring.heap->end) || userd[GPPUT / 4])
        return 0;
    volatile uint32_t *mmio = kva_map_mmio(bar0 + USERMODE_PAGE, 1);
    if (!mmio)
        return 0;
    *q = (struct nv_ce_queue) {
        .ring = ring, .video = video, .cpu = cpu, .put = userd + GPPUT / 4,
        .mmio = mmio, .token = token,
    };
    return 1;
}

void nv_ce_close(struct nv_ce_queue *q)
{
    if (q && q->mmio) {
        kva_unmap_keep_frames((void *)q->mmio, 1);
        *q = (struct nv_ce_queue){0};
    }
}

static int data_buffer(const struct nv_ce_queue *q, const struct nv_region *r)
{
#ifdef CONFIG_NVIDIA_INFERENCE
    if (r->heap == &q->experts[0] || r->heap == &q->experts[1])
        return 1; /* nv_copy_2d_encode checks the allocation and range. */
#endif
    return r->heap == q->video ||
           (r->heap == q->ring.heap && r->buffer.id != q->ring.buffer.id);
}

int nv_ce_enqueue(struct nv_ce_queue *q, const struct nv_ce_blit *blits, unsigned count,
                  uint64_t *ticket)
{
    uint64_t va;
    if (!q || !q->token || !ticket || !blits || !count || count > MAX_BLITS ||
        q->issued == UINT64_MAX ||
        !nv_range(q->ring.heap, q->ring.buffer, 0, NV_CE_RING_BYTES, &va))
        return -1;
    if (q->issued - q->submissions >= NV_CE_SLOTS)
        return 0;
    /* Even an unpolled batch must have space in the retirement counter. */
    if (UINT64_MAX - q->fences < NV_CE_SLOTS * MAX_BLITS) {
        unsigned pending = count;
        for (uint64_t j = q->submissions; j < q->issued; j++)
            pending += q->count[j % NV_CE_SLOTS];
        if (pending > UINT64_MAX - q->fences)
            return -1;
    }

    uint64_t i = q->issued;
    uint32_t slot = i % NV_CE_SLOTS, first = first_fence(i);
    uint32_t off = FENCES + slot * 64, push_off = PUSH + slot * 512;
    volatile uint32_t *f = (void *)(q->cpu + off);
    uint32_t *push = (void *)(q->cpu + push_off);
    if (!i) {
        push[0] = 0x20018000; /* SET_OBJECT, one word on subchannel 4 */
        push[1] = 0xcab5;     /* BLACKWELL_DMA_COPY_B */
        push += 2;
    }
    struct nv_copy *cmd = (void *)push;
    struct nv_region fence = q->ring;
    for (unsigned j = 0; j < count; j++) {
        const struct nv_ce_blit *b = &blits[j];
        fence.offset = off + j * 4;
        if (!data_buffer(q, &b->src) || !data_buffer(q, &b->dst) ||
            !nv_copy_2d_encode(&cmd[j], b->dst, b->dst_pitch, b->src, b->src_pitch,
                               b->width, b->lines, fence, first + j))
            return -1;
        f[j] = 0;
    }

    /* CA6F GET[39:2], LEVEL_SUBROUTINE, LENGTH in dwords. Publish the
     * ring and data before USERD, then drain the VRAM write before MMIO. */
    uint64_t words = (i ? 0 : 2) + count * sizeof(*cmd) / 4;
    uint64_t entry = (va + push_off) | (1ull << 41) | (words << 42);
    uint32_t next = (i + 1) % NV_CE_ENTRIES;
    __builtin_memcpy(q->cpu + (i % NV_CE_ENTRIES) * 8, &entry, sizeof(entry));
    arch_wmb();
    *q->put = next;
    arch_wmb();
    if (*q->put != next) {
        printk("[NV-GSP] native copy USERD put readback failed\n");
        q->token = 0;
        return -1;
    }
    q->mmio[DOORBELL / 4] = q->token;
    q->count[slot] = count;
    q->started[slot] = arch_clock_mono_ns();
    *ticket = ++q->issued;
    return 1;
}

int nv_ce_poll(struct nv_ce_queue *q, uint64_t ticket)
{
    if (!q || !q->token || !ticket || ticket > q->issued)
        return -1;
    uint64_t va;
    if (!nv_range(q->ring.heap, q->ring.buffer, 0, NV_CE_RING_BYTES, &va)) {
        q->token = 0;
        return -1;
    }
    while (q->submissions < ticket) {
        uint64_t i = q->submissions;
        uint32_t slot = i % NV_CE_SLOTS;
        unsigned count = q->count[slot];
        volatile uint32_t *f = (void *)(q->cpu + FENCES + slot * 64);
        /* A ready later slot cannot release this slot. The last semaphore
         * flushes the preceding non-pipelined copies to coherent RAM. */
        if (!__atomic_load_n(&f[count - 1], __ATOMIC_ACQUIRE)) {
            if (arch_clock_mono_ns() - q->started[slot] < TIMEOUT_NS)
                return 0;
            printk("[NV-GSP] native copy timeout ticket=%lu\n", (unsigned long)(i + 1));
            q->token = 0;
            return -1;
        }
        for (unsigned j = 0; j < count; j++) {
            uint32_t value = __atomic_load_n(&f[j], __ATOMIC_ACQUIRE);
            uint32_t expected = first_fence(i) + j;
            if (value != expected) {
                printk("[NV-GSP] native copy ticket=%lu fence=%u got=%08x expected=%08x\n",
                       (unsigned long)(i + 1), j, value, expected);
                q->token = 0;
                return -1;
            }
        }
        q->submissions++;
        q->fences += count;
    }
    return 1;
}

int nv_ce_submit(struct nv_ce_queue *q, const struct nv_ce_blit *blits, unsigned count)
{
    uint64_t ticket;
    if (nv_ce_enqueue(q, blits, count, &ticket) != 1)
        return 0;
    uint64_t last = arch_clock_mono_ns();
    unsigned stalled = 0;
    int result;
    while (!(result = nv_ce_poll(q, ticket))) {
        uint64_t now = arch_clock_mono_ns();
        if (now != last) {
            stalled = 0;
            last = now;
        } else if (++stalled == 1000000) {
            q->token = 0;
            return 0;
        }
        arch_pause();
    }
    return result == 1;
}
