/* Private channels for the assigned GB205. R570 channel ABI in
 * alloc_channel.h, ctrla06f.h and ctrlc36f.h. The descriptor layout,
 * address spaces and binding order follow Nouveau rm/r570/fifo.c,
 * rm/r535/{fifo,ce}.c and rm/gb20x.c. */
#include "gsp_channel.h"
#include "gsp.h"
#include "gsp_rm.h"
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
#include "gsp_compute_rm.h"
#endif
#include "printk.h"
#include <stddef.h>

#define GSP_RM_ALLOC        0x67u
#define GSP_RM_CONTROL      0x4cu
#define GSP_FREE            0x0au
#define BLACKWELL_GPFIFO_B  0xca6fu
#define BLACKWELL_COPY_B    0xcab5u
/* Reserve adjacent RM handles for the channel and its one child. */
#define CE_CHANNEL          0xcf000010u
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
#define NV2080_GR           1u
#define GR_CHANNEL          0xcf000020u
#define GOLDEN_CHANNEL      0xcf000022u
#define BLACKWELL_B         0xce97u
#define BLACKWELL_COMPUTE_B 0xcec0u
#endif
#define CHANNEL_BIND        0xa06f0104u
#define CHANNEL_SCHEDULE    0xa06f0103u
#define GET_SUBMIT_TOKEN    0xc36f0108u
#define DOORBELL_ENABLE     (1u << 30)

struct mem_desc {
    uint64_t base, size;
    uint32_t space, cache;
};

struct channel_params {
    uint32_t error, buffer;
    uint64_t offset;
    uint32_t entries, flags, context_share, vaspace;
    uint32_t userd_handles[8];
    uint64_t userd_offsets[8];
    uint32_t engine, cid, subdevice, ecc;
    struct mem_desc instance, userd, ramfc, methods;
    uint32_t group, internal;
    uint8_t unused[120];
};
struct copy_params {
    uint32_t version, engine;
};
struct alloc {
    uint32_t client, parent, object, class_id, status, size, flags, reserved;
    union {
        struct channel_params channel;
        struct copy_params copy;
    };
};
_Static_assert(sizeof(struct channel_params) == 368, "R570 channel parameters");
_Static_assert(offsetof(struct channel_params, instance) == 144, "R570 descriptors");
_Static_assert(offsetof(struct channel_params, internal) == 244, "R570 internal flags");
_Static_assert(offsetof(struct alloc, channel) == 32, "R570 allocation header");

static uint32_t channel_handle(const struct nv_gsp_channel *c)
{
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
    if (c->engine == NV2080_GR)
        return GR_CHANNEL;
#else
    (void)c;
#endif
    return CE_CHANNEL;
}

static int allocate(struct nv_gsp_boot *b, volatile uint32_t *regs,
                    const struct nv_gsp_channel *c, uint32_t channel, uint32_t class_id)
{
    int fifo = class_id == BLACKWELL_GPFIFO_B;
    uint32_t parent = fifo ? c->device : channel;
    uint32_t object = fifo ? channel : channel + 1;
    struct alloc a = {
        .client = c->client, .parent = parent, .object = object, .class_id = class_id,
        .size = fifo ? sizeof(a.channel) : class_id == BLACKWELL_COPY_B ? sizeof(a.copy) : 0,
    };
    if (fifo) {
        /* R570 reserves channel zero. Each work channel gets slot zero
         * on a separate USERD page and runs with USER privilege. */
        unsigned page = channel == CE_CHANNEL ? 1 : 2;
        a.channel = (struct channel_params){
            .offset = c->gpfifo_va, .entries = 512, .vaspace = c->vaspace,
            .flags = (1u << 21) | (page << 12), .engine = c->engine,
            .internal = (1u << 2) | (1u << 4),
            .instance = {c->instance_pa, NV_GSP_PAGE, 2, 1},
            .userd = {c->userd_pa, 0x200, 2, 1},
            .ramfc = {c->instance_pa, 0x200, 2, 1},
            .methods = {c->methods_pa, c->method_bytes, 1, 0},
        };
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
        if (channel == GOLDEN_CHANNEL) {
            /* R570's reserved chid count is 1. This admin channel has
             * no work ring, is never scheduled and yields no token. */
            a.channel.flags = (1u << 21) | (1u << 8) | (1u << 5);
            a.channel.internal |= 1u;
            a.channel.offset = 0;
            a.channel.instance.base += 2 * NV_GSP_PAGE;
            a.channel.ramfc.base = a.channel.instance.base;
            a.channel.userd.base += 2 * NV_GSP_PAGE;
            a.channel.methods.base += c->method_bytes;
        }
#endif
    } else if (class_id == BLACKWELL_COPY_B) {
        a.copy = (struct copy_params){1, c->engine};
    }
    uint32_t bytes = 0, size = a.size;
    const uint32_t header = offsetof(struct alloc, channel);
    int ack = nv_gsp_call(b, regs, GSP_RM_ALLOC, &a, header + size, &bytes);
    int valid = ack && (bytes == header || bytes == header + size) &&
                a.client == c->client && a.parent == parent && a.object == object &&
                a.class_id == class_id && !a.status;
    printk("[NV-GSP] channel alloc class=%x bytes=%u status=%08x %s\n",
           class_id, bytes, ack && bytes >= header ? a.status : UINT32_MAX,
           valid ? "ok" : "failed");
    return valid;
}

static int control(struct nv_gsp_boot *b, volatile uint32_t *regs,
                   const struct nv_gsp_channel *c, uint32_t cmd, uint32_t arg, uint32_t *result)
{
    /* BIND takes a 32-bit engine type. SCHEDULE takes two one-byte
     * booleans, enable and skipSubmit. GET_SUBMIT_TOKEN is an output. */
    uint32_t size = cmd == CHANNEL_SCHEDULE ? 2 : 4;
    uint32_t handle = channel_handle(c);
    uint32_t q[] = {c->client, handle, cmd, 0, size, 0, arg};
    uint32_t bytes = 0;
    int ack = nv_gsp_call(b, regs, GSP_RM_CONTROL, q, 24 + size, &bytes);
    if (!ack || bytes != 24 + size || q[0] != c->client || q[1] != handle ||
        q[2] != cmd || q[3] || q[4] != size || q[5]) {
        printk("[NV-GSP] channel control=%08x arg=%x bytes=%u status=%08x failed\n",
               cmd, arg, bytes, ack && bytes >= 24 ? q[3] : UINT32_MAX);
        return 0;
    }
    if (result)
        *result = q[6];
    return 1;
}

static int release(struct nv_gsp_boot *b, volatile uint32_t *regs,
                   const struct nv_gsp_channel *c, uint32_t parent, uint32_t object)
{
    uint32_t f[] = {c->client, parent, object, 0};
    uint32_t bytes = 0;
    int ack = nv_gsp_call(b, regs, GSP_FREE, f, sizeof(f), &bytes);
    if (ack && bytes == sizeof(f) && f[0] == c->client && f[1] == parent &&
        f[2] == object && !f[3])
        return 1;
    printk("[NV-GSP] channel free=%08x bytes=%u status=%08x failed\n",
           object, bytes, ack && bytes == sizeof(f) ? f[3] : UINT32_MAX);
    return 0;
}

#ifdef CONFIG_NVIDIA_COMPUTE_TEST
static int build_golden(struct nv_gsp_boot *b, volatile uint32_t *regs,
                        const struct nv_gsp_channel *c)
{
    if (!c->gr || !c->gr->subdevice || c->userd_pa != c->instance_pa + NV_GSP_PAGE ||
        c->instance_pa + 4 * NV_GSP_PAGE > ((uint64_t)b->vram_mib << 20) ||
        c->methods_pa > (1ull << 40) - 2 * c->method_bytes)
        return 0;

    /* Nouveau r535_gr_oneinit: allocation of a 3D object on this
     * transient channel makes RM cache the initial graphics context. */
    if (!allocate(b, regs, c, GOLDEN_CHANNEL, BLACKWELL_GPFIFO_B))
        return 0;
    int ready = nv_gsp_gr_promote(b, regs, c, GOLDEN_CHANNEL, 1) &&
                allocate(b, regs, c, GOLDEN_CHANNEL, BLACKWELL_B) &&
                release(b, regs, c, GOLDEN_CHANNEL, GOLDEN_CHANNEL + 1);
    int closed = release(b, regs, c, c->device, GOLDEN_CHANNEL);
    return ready && closed;
}
#endif

static int teardown(struct nv_gsp_boot *b, volatile uint32_t *regs,
                    struct nv_gsp_channel *c, int attached)
{
    /* Never issue new work once shutdown begins. Attempt each release
     * even on an earlier error. The caller still owns the enclosing
     * private RM client and retains DMA backing through teardown. */
    c->token = 0;
    uint32_t handle = channel_handle(c);
    int stopped = !attached || control(b, regs, c, CHANNEL_SCHEDULE, 0, NULL);
    int freed = !attached || release(b, regs, c, handle, handle + 1);
    int closed = release(b, regs, c, c->device, handle);
    printk("[NV-GSP] channel teardown %s\n",
           stopped && freed && closed ? "verified" : "unconfirmed");
    return stopped && freed && closed;
}

int nv_gsp_channel_close(struct nv_gsp_boot *b, volatile uint32_t *regs,
                         struct nv_gsp_channel *c)
{
    if (!b || !regs || !c || !c->token || c->client != NV_GSP_TEST_CLIENT)
        return 0;
    return teardown(b, regs, c, 1);
}

int nv_gsp_channel_open(struct nv_gsp_boot *b, volatile uint32_t *regs,
                        struct nv_gsp_channel *c)
{
    if (!b || !regs || !c || c->token || c->client != NV_GSP_TEST_CLIENT ||
        !c->device || !c->vaspace || c->device == c->vaspace ||
        c->device == UINT32_MAX || c->vaspace == UINT32_MAX ||
        !c->gpfifo_va || !c->instance_pa || !c->userd_pa || !c->methods_pa ||
        (c->gpfifo_va | c->instance_pa | c->userd_pa | c->methods_pa) & (NV_GSP_PAGE - 1) ||
        c->gpfifo_va >= (1ull << 48) || c->instance_pa == c->userd_pa ||
        c->instance_pa >= ((uint64_t)b->vram_mib << 20) ||
        c->userd_pa >= ((uint64_t)b->vram_mib << 20) ||
        c->method_bytes != 16384 || c->methods_pa > (1ull << 40) - c->method_bytes ||
        c->runlist > 0x7f)
        return 0;

    uint32_t handle = channel_handle(c), class_id = BLACKWELL_COPY_B;
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
    if (handle == GR_CHANNEL) {
        if (!build_golden(b, regs, c))
            return 0;
        class_id = BLACKWELL_COMPUTE_B;
    } else
#endif
    if (!((c->engine >= 9 && c->engine < 19) || (c->engine >= 0x34 && c->engine < 0x3e)))
        return 0;

    if (!allocate(b, regs, c, handle, BLACKWELL_GPFIFO_B))
        return 0;
    int bound = control(b, regs, c, CHANNEL_BIND, c->engine, NULL);
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
    if (bound && handle == GR_CHANNEL)
        bound = nv_gsp_gr_promote(b, regs, c, handle, 0);
#endif
    int attached = bound && allocate(b, regs, c, handle, class_id);
    uint32_t raw = UINT32_MAX;
    if (attached && control(b, regs, c, CHANNEL_SCHEDULE, 1, NULL) &&
        control(b, regs, c, GET_SUBMIT_TOKEN, UINT32_MAX, &raw)) {
        /* GB20x adds the runlist and doorbell-enable bit to the channel
         * ID returned by the physical RM (gb202_chan_doorbell_handle). */
        uint32_t prefix = DOORBELL_ENABLE | (c->runlist << 16);
        if ((raw & 0xffff0000u) == 0 || (raw & 0xffff0000u) == prefix) {
            c->token = prefix | raw;
            printk("[NV-GSP] channel ready engine=%x raw=%08x token=%08x\n",
                   c->engine, raw, c->token);
            return 1;
        }
        printk("[NV-GSP] invalid channel token=%08x\n", raw);
    }
    teardown(b, regs, c, attached);
    return 0;
}
