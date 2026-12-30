/* GB205 GR context setup. R570 ctrl2080internal.h / ctrl2080gpu.h wire
 * layouts and Nouveau rm/r535/gr.c golden vs channel buffer ownership. */
#include "gsp_compute_rm.h"
#include "gsp_channel.h"
#include "gsp.h"
#include "gsp_rm.h"
#include "printk.h"
#include <stddef.h>

#define GSP_RM_CONTROL     0x4cu
#define KGR_BUFFER_INFO    0x20800a32u
#define GPU_PROMOTE_CTX    0x2080012bu

struct gr_info {
    uint32_t size, alignment;
};
struct promote_entry {
    uint64_t pa, va, size;
    uint32_t phys_attr;
    uint16_t id;
    uint8_t initialize, nonmapped;
};
struct gr_control {
    uint32_t client, object, cmd, status, size, flags;
    union {
        struct gr_info info[8][26];
        struct {
            uint32_t engine, client, chid, chan_client, channel, memory;
            uint64_t address, size;
            uint32_t count, pad;
            struct promote_entry entries[16];
        } promote;
    };
};
_Static_assert(offsetof(struct gr_control, info) == 24, "RM control header");
_Static_assert(sizeof(struct gr_control) == 1688, "R570 KGR buffer query");
_Static_assert(offsetof(struct gr_control, promote.entries) == 72, "promotion header");
_Static_assert(sizeof(struct promote_entry) == 32, "R570 context buffer");
_Static_assert(sizeof(((struct gr_control *)0)->promote) == 560, "R570 GPU_PROMOTE_CTX");

/* Boot serializes both controls. Keep the reply off the nested stack. */
static struct gr_control q;

static int control(struct nv_gsp_boot *b, volatile uint32_t *regs,
                   uint32_t client, uint32_t subdevice, uint32_t cmd)
{
    uint32_t size = cmd == KGR_BUFFER_INFO ? sizeof(q.info) : sizeof(q.promote);
    uint32_t bytes = 0, request = offsetof(struct gr_control, info) + size;
    q.client = client;
    q.object = subdevice;
    q.cmd = cmd;
    q.size = size;
    int ack = nv_gsp_call(b, regs, GSP_RM_CONTROL, &q, request, &bytes);
    if (!ack || bytes != request || q.client != client || q.object != subdevice ||
        q.cmd != cmd || q.status || q.size != size || q.flags) {
        printk("[NV-GSP] GR control=%08x ack=%d bytes=%u status=%08x failed\n",
               cmd, ack, bytes, ack && bytes >= 24 ? q.status : UINT32_MAX);
        return 0;
    }
    return 1;
}

/* The FIFO engine-property indices and PROMOTE_CTX buffer IDs are
 * different namespaces. Both privilege maps have the same dimensions. */
enum {
    MAIN = 0, PATCH = 2, BUNDLE = 3, PAGEPOOL = 4, ATTRIBUTE = 5, RTV = 6,
    FECS_EVENT = 9, PRIV_MAP = 10, UNRESTRICTED_MAP = 11,
};
static const struct { uint8_t index, id; } layout[] = {
    {0, MAIN}, {16, PATCH}, {17, BUNDLE}, {13, PAGEPOOL}, {19, ATTRIBUTE},
    {20, RTV}, {23, FECS_EVENT}, {24, PRIV_MAP}, {24, UNRESTRICTED_MAP},
};
#define BUFFER_COUNT (sizeof(layout) / sizeof(layout[0]))
_Static_assert(BUFFER_COUNT + 2 == NV_GSP_GR_MAPS, "GR mapping count");

int nv_gsp_gr_prepare(struct nv_gsp_boot *b, volatile uint32_t *regs,
                      uint32_t client, uint32_t subdevice, struct nv_gsp_gr *gr,
                      int (*alloc)(void *ctx, uint32_t bytes, uint32_t align,
                                   uint64_t *pa, uint64_t *va), void *ctx)
{
    if (!b || !regs || client != NV_GSP_TEST_CLIENT || !subdevice ||
        subdevice == UINT32_MAX || !gr || !alloc)
        return 0;
    __builtin_memset(gr, 0, sizeof(*gr));
    __builtin_memset(&q, 0, sizeof(q));
    if (!control(b, regs, client, subdevice, KGR_BUFFER_INFO))
        return 0;
    for (unsigned i = 0; i < NV_GSP_GR_MAPS; i++) {
        unsigned slot = i % BUFFER_COUNT;
        struct nv_gsp_gr_buffer *buf = i < BUFFER_COUNT ? &gr->golden[slot] : &gr->work[slot];
        unsigned id = layout[slot].id;
        struct gr_info info = q.info[0][layout[slot].index];
        uint32_t size = info.size;
        if (!size || size > (1u << 30) || (info.alignment & (info.alignment - 1))) {
            printk("[NV-GSP] GR invalid buffer id=%u size=%u align=%u\n", id, size, info.alignment);
            return 0;
        }
        if (id == MAIN) /* reserve a header page per subcontext */
            size = ((size + NV_GSP_PAGE - 1) & ~(NV_GSP_PAGE - 1)) + 64 * NV_GSP_PAGE;
        uint32_t align = size >= (2u << 20) ? 2u << 20 :
                         size >= (64u << 10) ? 64u << 10 : NV_GSP_PAGE;
        if (info.alignment > align)
            align = info.alignment;
        if (id == ATTRIBUTE)
            while (align < size)
                align <<= 1;
        uint32_t bytes = (size + NV_GSP_PAGE - 1) & ~(NV_GSP_PAGE - 1);
        if (!alloc(ctx, bytes, align, &buf->pa, &buf->va) ||
            !buf->pa || !buf->va || (buf->pa & (NV_GSP_PAGE - 1)) ||
            (buf->va & (align - 1)) || buf->va > (1ull << 48) - bytes ||
            buf->pa > (1ull << 40) - bytes ||
            buf->pa + bytes > ((uint64_t)b->vram_mib << 20)) {
            printk("[NV-GSP] GR reserve id=%u bytes=%u align=%u failed\n", id, bytes, align);
            return 0;
        }
        buf->size = size;
    }
    gr->subdevice = subdevice;
    printk("[NV-GSP] GR buffers ready main=%u patch=%u attribute=%u\n",
           gr->golden[0].size, gr->golden[1].size, gr->golden[4].size);
    return 1;
}

int nv_gsp_gr_promote(struct nv_gsp_boot *b, volatile uint32_t *regs,
                      const struct nv_gsp_channel *c, uint32_t handle, int golden)
{
    const struct nv_gsp_gr *gr = c->gr;
    __builtin_memset(&q, 0, sizeof(q));
    q.promote.engine = c->engine;
    q.promote.chan_client = c->client;
    q.promote.channel = handle;
    for (unsigned i = 0; i < BUFFER_COUNT; i++) {
        unsigned id = layout[i].id;
        int local = id == MAIN || id == PATCH;
        if (!golden && id == UNRESTRICTED_MAP)
            continue;
        const struct nv_gsp_gr_buffer *buf = !golden && local ? &gr->work[i] : &gr->golden[i];
        struct promote_entry *e = &q.promote.entries[q.promote.count++];
        e->id = id;
        /* RM writes the restricted map through its PA during golden
         * setup. Only the ordinary channel consumes that map by VA. */
        e->nonmapped = golden && id == PRIV_MAP;
        if (!e->nonmapped)
            e->va = buf->va;
        if (local || (golden && id >= FECS_EVENT)) {
            e->initialize = 1;
            e->pa = buf->pa;
            e->size = buf->size;
            e->phys_attr = 4; /* VIDMEM */
        }
    }
    int ok = control(b, regs, c->client, gr->subdevice, GPU_PROMOTE_CTX);
    printk("[NV-GSP] GR %s promotion %s\n", golden ? "golden" : "compute", ok ? "ok" : "failed");
    return ok;
}
