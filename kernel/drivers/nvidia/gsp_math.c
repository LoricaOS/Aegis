/* A single producer shares the CEC0 channel between independent FP32
 * programs. Publish eight grids with one doorbell. Never reuse their
 * storage until every grid in the group has completed and been checked. */
#include "gsp_math.h"
#include "gsp_launch.h"
#include "gsp_vector.h"
#include "arch.h"
#include "printk.h"
#include <stddef.h>

#define GPPUT       (0x8c / 4)
#define DOORBELL    (0x90 / 4)
#define ENTRIES     512u
#define BOOT_GRIDS  3u
#define SLOTS       8u
#define CHAIN       14u
#define WORDS       512u
#define GUARD       16u
#define SUMS        257u
#define WIDTH       16u
#define PRODUCTS    (17u * WIDTH)
#define TIMEOUT_NS  3000000000ull

struct grid {
    struct nv_gsp_launch_page page;
    uint32_t a[WORDS], b[WORDS], out[WORDS];
    uint8_t pad[2048];
};

struct workspace {
    uint8_t add[NV_GSP_PROGRAM_BYTES], multiply[NV_GSP_PROGRAM_BYTES];
    /* Diagnostics and decoder jobs exclusively own the same coherent arena.
     * Decoder data lives in VRAM, so only the launch pages are needed here. */
    union {
        struct grid slots[SLOTS];
        struct nv_gsp_launch_page pages[2][CHAIN];
    };
};

_Static_assert(sizeof(struct workspace) <= NV_GSP_MATH_BYTES, "compute workspace");
_Static_assert(sizeof(struct grid) % 4096 == 0, "QMD page stride");
_Static_assert(PRODUCTS + 2 * GUARD <= WORDS && SUMS + 2 * GUARD <= WORDS, "grid bounds");
_Static_assert(SLOTS < ENTRIES && SLOTS % 2 == 0, "paired grids cannot lap hardware");

static struct {
    struct workspace *host;
    uint64_t va;
    volatile uint64_t *ring;
    volatile uint32_t *put, *doorbell;
    uint32_t token, seed, sums, products;
    uint64_t issued, retired, sent, next, report;
    uint64_t gemms;
    uint32_t gemm_fence;
    unsigned chaining, packed, bank, staged, active;
    uint64_t batches, grids;
    int failed;
} queue;

static uint64_t producer(void)
{
    return BOOT_GRIDS + queue.issued + queue.gemms;
}

static int sample(uint32_t seed, unsigned i)
{
    uint32_t x = seed + i * 0x27d4eb2du;
    x = (x ^ (x >> 16)) * 0x7feb352du;
    return (int)(x >> 24) - 128;
}

/* The first two additions are halfway between adjacent FP32 values.
 * Round to even in opposite directions. The third cancels to +0. */
static const uint32_t rounding[3][3] = {
    {0x3f800000u, 0x33800000u, 0x3f800000u},
    {0x3f800001u, 0x33800000u, 0x3f800002u},
    {0xc0600000u, 0x40600000u, 0},
};

static uint32_t grid_seed(uint64_t ticket)
{
    return queue.seed ^ ((uint32_t)ticket * 0x9e3779b9u) ^ (uint32_t)(ticket >> 32);
}

static uint32_t signal(uint64_t ticket)
{
    /* The builder clears each semaphore after its previous retirement.
     * Keep zero distinct from a hardware release across 32-bit rollover. */
    return 0x80000000u | ((uint32_t)ticket & 0x7fffffffu);
}

static uint32_t input(uint32_t seed, unsigned i, int matmul, unsigned operand)
{
    if (!matmul && i < 3)
        return rounding[i][operand];
    return nv_gsp_binary32(sample(seed ^ (operand ? 0x85ebca6bu : 0), i), 4);
}

static uint32_t result(uint32_t seed, unsigned i, int matmul)
{
    uint32_t other = seed ^ 0x85ebca6bu;
    if (!matmul)
        return i < 3 ? rounding[i][2] : nv_gsp_binary32(sample(seed, i) + sample(other, i), 4);

    int sum = 0;
    for (unsigned k = 0; k < WIDTH; k++)
        sum += sample(seed, (i / WIDTH) * WIDTH + k) * sample(other, k * WIDTH + i % WIDTH);
    return nv_gsp_binary32(sum, 8);
}

static int prepare(unsigned slot, uint64_t ticket)
{
    struct grid *g = &queue.host->slots[slot];
    int matmul = slot & 1;
    uint32_t seed = grid_seed(ticket);
    for (unsigned i = 0; i < WORDS; i++) {
        g->a[i] = input(seed, i - GUARD, matmul, 0);
        g->b[i] = input(seed, i - GUARD, matmul, 1);
        g->out[i] = 0x7fc00000u | i; /* quiet NaN, impossible for these finite results */
    }

    uint64_t va = queue.va + offsetof(struct workspace, slots) + slot * sizeof(*g);
    uint64_t code = queue.va + (matmul ? offsetof(struct workspace, multiply) :
                                        offsetof(struct workspace, add));
    uint64_t entry;
    if (!nv_gsp_launch_program(matmul ? NV_GSP_MATMUL : NV_GSP_FADD, &g->page, va, code,
                               va + offsetof(struct grid, a) + GUARD * 4,
                               va + offsetof(struct grid, b) + GUARD * 4,
                               va + offsetof(struct grid, out) + GUARD * 4,
                               matmul ? PRODUCTS : SUMS, signal(ticket), &entry))
        return 0;
    queue.ring[(producer() + slot) % ENTRIES] = entry;
    return 1;
}

static int kick(unsigned count)
{
    uint32_t put = (producer() + count) % ENTRIES;
    arch_wmb();
    *queue.put = put;
    arch_wmb();
    if (*queue.put != put)
        return 0;
    *queue.doorbell = queue.token;
    queue.sent = arch_clock_mono_ns();
    return 1;
}

static int publish(void)
{
    if (producer() > UINT64_MAX - SLOTS)
        return 0;
    for (unsigned i = 0; i < SLOTS; i++)
        if (!prepare(i, queue.issued + i + 1))
            return 0;
    if (!kick(SLOTS))
        return 0;
    queue.issued += SLOTS;
    if (queue.issued == SLOTS)
        printk("[NV-GSP] math queued issued=8 retired=0 seed=%08x\n", queue.seed);
    return 1;
}

#ifdef CONFIG_NVIDIA_TENSOR_TEST
static uint32_t gemm_signal(uint64_t ticket)
{
    return 0x40000000u | ((uint32_t)ticket & 0x3fffffffu);
}

/* Within a submission the compute engine waits for prior work before
 * launching the next grid. The first grid follows a checked CPU fence.
 * Insert NVCEC0_WAIT_FOR_IDLE on the bound compute subchannel immediately
 * after SET_OBJECT, leaving the QMD and per-grid releases unchanged. */
static int order_grid(struct nv_gsp_launch_page *page, uint64_t *entry)
{
    unsigned words = *entry >> 42;
    if (words < 2 || words > sizeof(page->push)/4 - 2)
        return 0;
    for (unsigned i = words; i > 2; i--)
        page->push[i+1] = page->push[i-1];
    page->push[2] = 0x20002000u | (1u << 16) | (0x110u >> 2);
    page->push[3] = 0;

    /* QMD V05_00 bits 472-474 and 476. The first grid in this
     * submission already invalidated the instruction cache. Program
     * images are immutable and these kernels don't sample textures.
     * Keep shader data and constant invalidation on every dependency. */
    page->qmd[14] &= ~(0x17u << 24);
    *entry += 2ull << 42;
    return 1;
}

static int retire_chain(void)
{
    if (!queue.active)
        return 1;
    struct nv_gsp_launch_page *pages = queue.host->pages[queue.bank ^ 1];
    uint64_t last = queue.sent;
    unsigned stalled = 0;
    for (unsigned i = 0; i < queue.active; i++) {
        uint32_t want = gemm_signal(queue.gemms - queue.active + i);
        for (;;) {
            uint64_t got = __atomic_load_n(&pages[i].fence, __ATOMIC_ACQUIRE);
            if (got == want)
                break;
            uint64_t now = arch_clock_mono_ns();
            if (now != last) {
                last = now;
                stalled = 0;
            }
            if (got || now - queue.sent >= TIMEOUT_NS || ++stalled == 1000000) {
                printk("[NV-GSP] compute fence failure slot=%u expected=%08x got=%lx\n",
                       i, want, (unsigned long)got);
                queue.failed = 1;
                return 0;
            }
            arch_pause();
        }
    }
    queue.batches++;
    queue.grids += queue.active;
    queue.active = 0;
    return 1;
}

/* Fill one bank while the other runs. Publish only after every prior
 * semaphore has retired, even when the GPFIFO wraps between the banks. */
static int send_chain(void)
{
    if (!retire_chain())
        return 0;
    if (!queue.staged)
        return 1;
    if (!kick(queue.staged)) {
        queue.failed = 1;
        return 0;
    }
    queue.gemms += queue.staged;
    queue.active = queue.staged;
    queue.staged = 0;
    queue.bank ^= 1;
    return 1;
}

int nv_gsp_math_begin(int packed)
{
    if (!queue.host || queue.failed || queue.chaining || queue.gemm_fence ||
        queue.retired != queue.issued)
        return 0;
    if (packed < 0 || packed > 2)
        return 0;
    queue.packed = packed;
    queue.chaining = 1;
    return 1;
}

int nv_gsp_math_finish(void)
{
    if (!queue.chaining || queue.failed || !send_chain() || !retire_chain())
        return 0;
    queue.packed = 0;
    queue.chaining = 0;
    return 1;
}

static int gemm(enum nv_gsp_program program, uint64_t code, uint64_t a,
                uint64_t b, uint64_t out, uint32_t m, uint32_t n, uint32_t k,
                uint32_t pitch, uint32_t rows, uint64_t cache)
{
    if (!queue.host || queue.failed || queue.gemm_fence ||
        queue.retired != queue.issued || producer() >= UINT64_MAX - queue.staged)
        return 0;
    /* Each packed fragment spans 16 inputs. Reject a partial final
     * fragment before asking a producer to permute its output. */
    if (queue.packed && (program == NV_GSP_NORM || program == NV_GSP_SWIGLU) && (n & 15))
        return 0;
    uint32_t fence = gemm_signal(queue.gemms + queue.staged);
    uint64_t entry;
    unsigned bank = queue.chaining ? queue.bank : 0;
    struct nv_gsp_launch_page *page = &queue.host->pages[bank][queue.staged];
    uint64_t va = queue.va + offsetof(struct workspace, pages) +
                  (bank * CHAIN + queue.staged) * sizeof(*page);
    int ok;
    if (rows)
        ok = nv_gsp_launch_prompt(program, page, va, code, a, b, out, m, n, k, rows, cache, fence, &entry);
    else if (cache)
        ok = nv_gsp_launch_fused(page, va, code, a, b, out, n, cache, fence, &entry);
    else if (pitch)
        ok = nv_gsp_launch_batch(program, page, va, code, a, b, out, m, n, k, pitch, fence, &entry);
    else
        ok = nv_gsp_launch_gemm(program, page, va, code, a, b, out, m, n, k, fence, &entry);
    if (ok && queue.packed) {
        uint32_t *args = page->cbuf + NV_VECTOR_ARGS_OFFSET / 4;
        if (program == NV_GSP_NORM || program == NV_GSP_SWIGLU)
            args[9] = queue.packed;
        if (program == NV_GSP_COMBINE)
            args[10] = queue.packed;
    }
    if (!ok || (queue.staged && !order_grid(page, &entry))) {
        if (queue.chaining)
            queue.failed = 1;
        return 0;
    }
    queue.ring[(producer() + queue.staged) % ENTRIES] = entry;
    if (queue.chaining)
        return ++queue.staged < CHAIN || send_chain();
    if (!kick(1)) {
        queue.failed = 1;
        return 0;
    }
    queue.gemms++;
    queue.gemm_fence = fence;
    return 1;
}

int nv_gsp_math_gemm(enum nv_gsp_program program, uint64_t code, uint64_t a,
                     uint64_t b, uint64_t out, uint32_t m, uint32_t n, uint32_t k)
{
    return gemm(program, code, a, b, out, m, n, k, 0, 0, 0);
}

int nv_gsp_math_fused(uint64_t code, uint64_t a, uint64_t b, uint64_t out,
                      uint32_t n, uint64_t delta)
{
    return queue.chaining && !queue.packed && delta &&
           gemm(NV_GSP_NORM, code, a, b, out, 1, n, 1, 0, 0, delta);
}

int nv_gsp_math_batch(enum nv_gsp_program program, uint64_t code, uint64_t a, uint64_t b, uint64_t out,
                      uint32_t m, uint32_t n, uint32_t k, uint32_t pitch)
{
    return pitch && gemm(program, code, a, b, out, m, n, k, pitch, 0, 0);
}

int nv_gsp_math_prompt(enum nv_gsp_program program, uint64_t code, uint64_t a, uint64_t b, uint64_t out,
                       uint32_t m, uint32_t n, uint32_t k, uint32_t rows, uint64_t cache)
{
    return rows && gemm(program, code, a, b, out, m, n, k, 0, rows, cache);
}

int nv_gsp_math_gemm_poll(void)
{
    if (!queue.host || queue.failed || !queue.gemm_fence)
        return -1;
    uint64_t fence = __atomic_load_n(&queue.host->slots[0].page.fence, __ATOMIC_ACQUIRE);
    if (fence == queue.gemm_fence) {
        queue.gemm_fence = 0;
        return 1;
    }
    if (!fence && arch_clock_mono_ns() - queue.sent < TIMEOUT_NS)
        return 0;
    printk("[NV-GSP] GEMM fence failure expected=%08x got=%lx\n",
           queue.gemm_fence, (unsigned long)fence);
    queue.failed = 1;
    return -1;
}
#endif

static int verify(unsigned slot, uint64_t ticket, uint32_t *hash)
{
    const struct grid *g = &queue.host->slots[slot];
    int matmul = slot & 1;
    unsigned count = matmul ? PRODUCTS : SUMS;
    uint32_t seed = grid_seed(ticket);
    for (unsigned i = 0; i < WORDS; i++) {
        unsigned j = i - GUARD;
        uint32_t expected = j < count ? result(seed, j, matmul) : (0x7fc00000u | i);
        if (g->a[i] != input(seed, j, matmul, 0) || g->b[i] != input(seed, j, matmul, 1) ||
            g->out[i] != expected) {
            printk("[NV-GSP] math mismatch ticket=%lu word=%u out=%08x expected=%08x\n",
                   (unsigned long)ticket, i, g->out[i], expected);
            return 0;
        }
        if (j < count)
            *hash = (*hash ^ g->out[i]) * 16777619u;
    }
    return 1;
}

static int poll(uint64_t now)
{
    /* Check every completion. A later release alone cannot certify earlier
     * grids. If one is missing, leave all eight sets of buffers untouched. */
    for (unsigned i = 0; i < SLOTS; i++) {
        uint64_t ticket = queue.retired + i + 1;
        uint64_t fence = __atomic_load_n(&queue.host->slots[i].page.fence, __ATOMIC_ACQUIRE);
        if (fence != signal(ticket)) {
            if (!fence && now - queue.sent < TIMEOUT_NS)
                return 0;
            printk("[NV-GSP] math fence failure ticket=%lu fence=%lx\n",
                   (unsigned long)ticket, (unsigned long)fence);
            return -1;
        }
    }
    uint32_t hashes[] = {2166136261u, 2166136261u};
    for (unsigned i = 0; i < SLOTS; i++)
        if (!verify(i, queue.retired + i + 1, &hashes[i & 1]))
            return -1;
    queue.sums = hashes[0];
    queue.products = hashes[1];
    queue.retired = queue.issued;
    return 1;
}

int nv_gsp_math_open(uint8_t *host, uint64_t host_va, volatile uint64_t *ring,
                     volatile uint32_t *userd, volatile uint32_t *mmio, uint32_t token)
{
    if (queue.host || !host || !host_va || !ring || !userd || !mmio ||
        (((uintptr_t)host | (uintptr_t)ring | host_va) & 4095) ||
        (((uintptr_t)userd | (uintptr_t)mmio) & 3) ||
        host_va > (1ull << 40) - NV_GSP_MATH_BYTES ||
        !(token & (1u << 30)) || token == UINT32_MAX || userd[GPPUT] != BOOT_GRIDS)
        return 0;
    struct workspace *w = (struct workspace *)host;
    if (!nv_gsp_program_load(NV_GSP_FADD, w->add, sizeof(w->add)) ||
        !nv_gsp_program_load(NV_GSP_MATMUL, w->multiply, sizeof(w->multiply)))
        return 0;
    __builtin_memset(&queue, 0, sizeof(queue));
    queue.host = w;
    queue.va = host_va;
    queue.ring = ring;
    queue.put = userd + GPPUT;
    queue.doorbell = mmio + DOORBELL;
    queue.token = token;
    queue.seed = (uint32_t)arch_clock_mono_ns();
    return 1;
}

int nv_gsp_math_step(uint64_t now, uint64_t start)
{
    if (!queue.host || queue.failed || queue.gemm_fence || queue.chaining)
        return -1;
    if (now < queue.next)
        return 1;
    if (queue.retired == queue.issued) {
        if (publish())
            return 0;
        printk("[NV-GSP] math submission failed\n");
        queue.failed = 1;
        return -1;
    }

    int done = poll(now);
    if (done <= 0) {
        queue.failed = done < 0;
        return done;
    }
    if (queue.retired == SLOTS || queue.retired == ENTRIES ||
        queue.retired == 2 * ENTRIES || (queue.retired > 2 * ENTRIES && now >= queue.report)) {
        printk("[NV-GSP] math verified ms=%lu issued=%lu retired=%lu wraps=%lu fadd=%08x matmul=%08x\n",
               (unsigned long)((now - start) / 1000000), (unsigned long)queue.issued,
               (unsigned long)queue.retired, (unsigned long)(producer() / ENTRIES),
               queue.sums, queue.products);
        queue.report = now + 5000000000ull;
    }
    if (queue.retired < 2 * ENTRIES)
        return 0;
    queue.next = now + 1000000000ull;
    return 1;
}

void nv_gsp_math_counts(uint64_t *issued, uint64_t *retired)
{
    *issued = queue.issued;
    *retired = queue.retired;
}

int nv_gsp_math_close(void)
{
    if (!queue.host)
        return 0;
    if (queue.gemm_fence || queue.chaining)
        queue.failed = 1;
    /* Never enqueue from shutdown. Bound the final poll even if time stops. */
    for (unsigned i = 0; queue.retired != queue.issued && !queue.failed; i++) {
        int done = poll(arch_clock_mono_ns());
        if (done < 0 || (!done && i == 999999))
            queue.failed = 1;
        if (!done)
            arch_pause();
    }
    if (queue.batches)
        printk("[NV-GSP] compute batches=%lu grids=%lu waits=%lu\n",
               (unsigned long)queue.batches, (unsigned long)queue.grids,
               (unsigned long)(queue.grids - queue.batches));
    printk("[NV-GSP] math %s issued=%lu retired=%lu wraps=%lu fadd=%08x matmul=%08x\n",
           queue.failed ? "incomplete" : "drained", (unsigned long)queue.issued,
           (unsigned long)queue.retired, (unsigned long)(producer() / ENTRIES),
           queue.sums, queue.products);
    queue.host = NULL;
    queue.ring = NULL;
    queue.put = queue.doorbell = NULL;
    return !queue.failed;
}
