/* SM120 channel setup and initial three integer launches.
 * Its code, operands, launch records and fences live in coherent guest RAM.
 * The GPU sees the same private page directory throughout this test. */
#include "gsp_compute.h"
#include "gsp.h"
#include "gsp_rm.h"
#include "gsp_launch.h"
#include "gsp_submit.h"
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
#include "gsp_math.h"
#endif
#include "arch.h"
#include "kva.h"
#include "printk.h"
#include <stddef.h>

#define EXTENT       65536u
#define HOST_OFFSET  (NV_CE_HOST_BYTES + EXTENT)
#ifdef CONFIG_NVIDIA_INFERENCE
#define HOST_VA      (NV_GSP_MMU_VA + NV_GSP_VRAM_BYTES + (16ull << 20))
#else
#define HOST_VA      (NV_GSP_MMU_VA + (32ull << 20))
#endif
#define CONTEXT_VA   (HOST_VA + (32ull << 20))
#define VA_END       (NV_GSP_MMU_VA + NV_GSP_MMU_WINDOW_BYTES)
#define USERMODE     0xbb0000u
#define GPPUT        (0x8c / 4)
#define DOORBELL     (0x90 / 4)
#define GUARD        16u
#define WORDS        (3 * NV_GSP_PAGE / 4)
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
#define MATH_OFFSET  (HOST_OFFSET + 2 * EXTENT)
#define MATH_VA      (HOST_VA + (1ull << 20))
_Static_assert(HOST_VA + EXTENT <= MATH_VA && MATH_VA + NV_GSP_MATH_BYTES <= CONTEXT_VA,
               "coherent math workspace must fit before graphics contexts");
#endif
_Static_assert(NV_GSP_MMU_VA + NV_CE_HOST_BYTES + NV_GSP_VRAM_BYTES <= HOST_VA,
               "video heap must end before the compute ring");

struct compute_host {
    volatile uint64_t ring[512];
    struct nv_gsp_launch_page launch[3];
    uint8_t code[2 * NV_GSP_PAGE];
    uint32_t a[WORDS], b[WORDS], out[WORDS];
};

_Static_assert(sizeof(struct compute_host) <= EXTENT, "coherent compute area");
_Static_assert(2049 + 2 * GUARD <= WORDS, "vector bounds");

struct gr_space {
    struct nv_gsp_boot *boot;
    struct nv_gsp_map *maps;
    uint64_t next;
    unsigned count;
};

static int reserve_context(void *ctx, uint32_t bytes, uint32_t align, uint64_t *pa, uint64_t *va)
{
    struct gr_space *s = ctx;
    if (!bytes || !align || (align & (align - 1)) || s->count >= NV_GSP_GR_MAPS)
        return 0;
    uint64_t mask = (align < NV_GSP_PAGE ? NV_GSP_PAGE : align) - 1;
    uint64_t base = (s->next + mask) & ~mask;
    uint64_t len = ((uint64_t)bytes + EXTENT - 1) & ~(uint64_t)(EXTENT - 1);
    if (base + len > VA_END || len > s->boot->bar1_bytes)
        return 0;
    uint64_t phys = nv_gsp_reserve(&s->boot->info, len);
    if (!phys || phys > s->boot->bar1_bytes - len)
        return 0;

    /* BAR1 is in physical mode here. Keep the transient CPU view small
     * even for the large, shared attribute buffer. Drain writes before RM. */
    for (uint64_t off = 0; off < len;) {
        uint32_t chunk = len - off > (2u << 20) ? (2u << 20) : len - off;
        volatile uint64_t *p = kva_map_mmio(s->boot->bar1 + phys + off, chunk / NV_GSP_PAGE);
        if (!p)
            return 0;
        for (uint32_t i = 0; i < chunk / 8; i++)
            p[i] = 0;
        arch_wmb();
        uint64_t last = p[chunk / 8 - 1];
        kva_unmap_keep_frames((void *)p, chunk / NV_GSP_PAGE);
        if (last)
            return 0;
        off += chunk;
    }
    s->maps[s->count++] = (struct nv_gsp_map){base, phys, len, 0};
    s->next = base + len;
    *pa = phys;
    *va = base;
    return 1;
}

int nv_gsp_compute_prepare(struct nv_gsp_boot *b, volatile uint32_t *regs,
                           struct nv_gsp_compute *test, const struct nv_gsp_channel *copy,
                           struct nv_gsp_map *maps)
{
    if (b->gr_runlist > 0x7f || b->bar1_bytes < EXTENT || b->method_bytes != 16384 ||
        !b->host_pa || (b->host_pa & (NV_GSP_PAGE - 1)) ||
        b->host_pa > (1ull << 40) - HOST_OFFSET - 2 * EXTENT)
        return 0;
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    if (b->host_pa > (1ull << 40) - MATH_OFFSET - NV_GSP_MATH_BYTES)
        return 0;
    maps[NV_GSP_COMPUTE_MAPS - 1] = (struct nv_gsp_map){
        MATH_VA, b->host_pa + MATH_OFFSET, NV_GSP_MATH_BYTES, 1
    };
#endif
    uint64_t instance = nv_gsp_reserve_64k(&b->info);
    if (!instance || instance > b->bar1_bytes - EXTENT)
        return 0;
    test->channel = (struct nv_gsp_channel){
        .client = copy->client, .device = copy->device, .vaspace = copy->vaspace,
        .gpfifo_va = HOST_VA, .instance_pa = instance, .userd_pa = instance + NV_GSP_PAGE,
        .methods_pa = b->host_pa + HOST_OFFSET + EXTENT, .method_bytes = b->method_bytes,
        .engine = 1, .runlist = b->gr_runlist, .gr = &test->gr,
    };
    maps[0] = (struct nv_gsp_map){HOST_VA, b->host_pa + HOST_OFFSET, EXTENT, 1};
    struct gr_space space = {b, maps + 1, CONTEXT_VA, 0};
    if (!nv_gsp_gr_prepare(b, regs, copy->client, NV_GSP_TEST_SUBDEVICE, &test->gr,
                           reserve_context, &space) || space.count != NV_GSP_GR_MAPS) {
        printk("[NV-GSP] compute context setup failed buffers=%u\n", space.count);
        return 0;
    }
    return 1;
}

static uint32_t left(uint32_t seed, unsigned i)
{
    return i ? seed + i * 0x9e3779b9u : UINT32_MAX;
}

static uint32_t right(uint32_t seed, unsigned i)
{
    return i ? seed ^ (i * 0x85ebca6bu) : 1;
}

static int vector_add(struct compute_host *host, volatile uint32_t *userd,
                      volatile uint32_t *mmio, uint32_t token, unsigned index, unsigned count)
{
    struct nv_gsp_launch_page *page = &host->launch[index];
    uint32_t signal = 0xadda0001u + index;
    uint32_t seed = (uint32_t)arch_clock_mono_ns() ^ (signal * 0x27d4eb2du);
    for (unsigned i = 0; i < WORDS; i++) {
        host->a[i] = left(seed, i - GUARD);
        host->b[i] = right(seed, i - GUARD);
        host->out[i] = 0xbaadc0deu ^ i;
    }
    uint64_t entry;
    if (!nv_gsp_launch(page, HOST_VA + (index + 1) * NV_GSP_PAGE,
                       HOST_VA + offsetof(struct compute_host, code),
                       HOST_VA + offsetof(struct compute_host, a) + GUARD * 4,
                       HOST_VA + offsetof(struct compute_host, b) + GUARD * 4,
                       HOST_VA + offsetof(struct compute_host, out) + GUARD * 4,
                       count, signal, &entry))
        return 0;
    host->ring[index] = entry;
    arch_wmb();
    userd[GPPUT] = index + 1;
    arch_wmb();
    if (userd[GPPUT] != index + 1)
        return 0;
    mmio[DOORBELL] = token;
    uint64_t start = arch_clock_mono_ns();
    while (__atomic_load_n(&page->fence, __ATOMIC_ACQUIRE) != signal) {
        if (arch_clock_mono_ns() - start >= 3000000000ull) {
            printk("[NV-GSP] vector timeout launch=%u put=%u fence=%lx first=%08x\n",
                   index + 1, userd[GPPUT], (unsigned long)page->fence, host->out[GUARD]);
            return 0;
        }
        arch_pause();
    }

    uint32_t hash = 2166136261u;
    for (unsigned i = 0; i < WORDS; i++) {
        unsigned j = i - GUARD;
        uint32_t a = left(seed, j), b = right(seed, j);
        uint32_t expected = j < count ? a + b : (0xbaadc0deu ^ i);
        if (host->a[i] != a || host->b[i] != b || host->out[i] != expected) {
            printk("[NV-GSP] vector mismatch launch=%u word=%u a=%08x b=%08x out=%08x expected=%08x\n",
                   index + 1, i, host->a[i], host->b[i], host->out[i], expected);
            return 0;
        }
        if (j < count)
            hash = (hash ^ host->out[i]) * 16777619u;
    }
    printk("[NV-GSP] vector add launch=%u count=%u seed=%08x fence=%08x hash=%08x inputs=ok guards=ok\n",
           index + 1, count, seed, signal, hash);
    return 1;
}

int nv_gsp_compute_test(struct nv_gsp_boot *b, volatile uint32_t *regs,
                        struct nv_gsp_compute *test)
{
    struct nv_gsp_channel *ch = &test->channel;
    volatile uint32_t *control = kva_map_mmio(b->bar1 + ch->instance_pa, 4);
    volatile uint32_t *mmio = kva_map_mmio(b->bar0 + USERMODE, 1);
    int ok = 0;
    if (control && mmio) {
        volatile uint32_t *userd = control + NV_GSP_PAGE / 4;
        for (unsigned i = 0; i < 4 * NV_GSP_PAGE / 4; i++)
            control[i] = 0;
        arch_wmb();
        struct compute_host *host = (struct compute_host *)(b->host + HOST_OFFSET);
        __builtin_memset(host, 0, 2 * EXTENT);
        if (nv_gsp_program_load(NV_GSP_UADD, host->code, sizeof(host->code)) &&
            !userd[GPPUT] && !control[4 * NV_GSP_PAGE / 4 - 1] &&
            nv_gsp_channel_open(b, regs, ch)) {
            static const unsigned counts[] = {1, 128, 2049};
            ok = 1;
            for (unsigned i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
                if (!vector_add(host, userd, mmio, ch->token, i, counts[i])) {
                    ok = 0;
                    break;
                }
            }
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
            if (ok && nv_gsp_math_open(b->host + MATH_OFFSET, MATH_VA, host->ring,
                                       userd, mmio, ch->token)) {
                test->control = control;
                test->mmio = mmio;
                control = mmio = NULL;
            } else {
                nv_gsp_channel_close(b, regs, ch);
                ok = 0;
            }
#else
            if (!nv_gsp_channel_close(b, regs, ch))
                ok = 0;
#endif
        }
    }
    if (mmio) kva_unmap_keep_frames((void *)mmio, 1);
    if (control) kva_unmap_keep_frames((void *)control, 4);
    if (ok)
        printk("[NV-GSP] SM120 vector add PASS launches=3 elements=2178\n");
    else
        printk("[NV-GSP] SM120 vector add FAILED\n");
    return ok;
}

#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
int nv_gsp_compute_close(struct nv_gsp_boot *b, volatile uint32_t *regs,
                         struct nv_gsp_compute *test)
{
    if (!test->control)
        return 0;
    int ok = nv_gsp_math_close();
    if (!nv_gsp_channel_close(b, regs, &test->channel))
        ok = 0;
    kva_unmap_keep_frames((void *)test->mmio, 1);
    kva_unmap_keep_frames((void *)test->control, 4);
    test->control = test->mmio = NULL;
    return ok;
}
#endif
