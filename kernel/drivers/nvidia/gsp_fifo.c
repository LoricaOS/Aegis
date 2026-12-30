/* Read the private subdevice's R570 FIFO table without creating channels. */
#include "gsp_fifo.h"
#include "gsp.h"
#include "printk.h"
#include <stddef.h>

#define GSP_RM_CONTROL       0x4cu
#define FIFO_GET_DEVICE_INFO 0x20801112u
#define CE_GET_PHYSICAL_CAPS 0x20802a07u
#define CE_GET_METHOD_SIZE   0x20802a08u
#define CE_CAPS0_GRCE        0x01u
#define CE_CAPS0_SYSMEM      0x20u
#define CE_CAPS1_DECOMP      0x08u
#define FIFO_ENTRIES         32u
#define FIFO_MAX_DEVICES     256u
#define OBJCE                0x793cebu
#define CE_COUNT             20u
#define RM_COPY0             0x09u
#define NV2080_COPY0         0x09u
#define NV2080_COPY10        0x34u

/* NVIDIA 570.144 ctrl2080fifo.h and rpc_gsp_rm_control_v03_00. */
struct fifo_entry {
    uint32_t data[16], pbdma_ids[2], pbdma_fault_ids[2], num_pbdmas;
    char name[16];
};
struct fifo_table {
    uint32_t base, count;
    uint8_t more, pad[3];
    struct fifo_entry entries[FIFO_ENTRIES];
};
struct fifo_control {
    uint32_t client, object, cmd, status, params_size, flags;
    union {
        struct fifo_table table;
        struct { uint32_t engine; uint8_t bits[2], pad[2]; } caps;
        uint32_t method_size;
    };
};
_Static_assert(sizeof(struct fifo_entry) == 100, "FIFO device entry");
_Static_assert(offsetof(struct fifo_control, table) == 24, "RM control header");
_Static_assert(sizeof(struct fifo_control) == 3236, "FIFO device info control");
_Static_assert(sizeof(struct fifo_control) + sizeof(struct nv_gsp_rpc) <= NV_GSP_PAGE,
               "FIFO control must fit one queue slot");

/* The reply stays valid until the next query. Reuse one buffer off the
 * nested boot stack for this synchronous, single-threaded diagnostic. */
static struct fifo_control *query(struct nv_gsp_boot *b, volatile uint32_t *regs,
                                  uint32_t client, uint32_t subdevice,
                                  uint32_t cmd, uint32_t arg)
{
    static struct fifo_control c;
    __builtin_memset(&c, 0, sizeof(c));
    c.client = client;
    c.object = subdevice;
    c.cmd = cmd;
    uint32_t size;
    switch (cmd) {
    case FIFO_GET_DEVICE_INFO: size = sizeof(c.table); c.table.base = arg; break;
    case CE_GET_PHYSICAL_CAPS: size = sizeof(c.caps); c.caps.engine = arg; break;
    case CE_GET_METHOD_SIZE:   size = sizeof(c.method_size); break;
    default: return NULL;
    }
    c.params_size = size;
    uint32_t bytes = 0, request = offsetof(struct fifo_control, table) + size;
    int ack = nv_gsp_call(b, regs, GSP_RM_CONTROL, &c, request, &bytes);
    if (!ack || bytes != request || c.client != client || c.object != subdevice ||
        c.cmd != cmd || c.status || c.params_size != size || c.flags) {
        printk("[NV-GSP] FIFO query=%08x arg=%x ack=%d bytes=%u status=%08x failed\n",
               cmd, arg, ack, bytes, ack && bytes >= 24 ? c.status : UINT32_MAX);
        return NULL;
    }
    return &c;
}

static int select_copy(struct nv_gsp_boot *b, volatile uint32_t *regs, uint32_t client,
                       uint32_t subdevice, const uint8_t *runlist)
{
    const struct fifo_control *c = query(b, regs, client, subdevice, CE_GET_METHOD_SIZE, 0);
    if (!c)
        return 0;
    if (!c->method_size || c->method_size == UINT32_MAX) {
        printk("[NV-GSP] invalid CE fault method buffer size=%u\n", c->method_size);
        return 0;
    }
    uint32_t method_bytes = c->method_size;
    printk("[NV-GSP] CE fault method buffer bytes=%u\n", method_bytes);

    unsigned selected = CE_COUNT;
    for (unsigned id = 0; id < CE_COUNT; ++id) {
        if (runlist[id] == 0xff)
            continue;
        /* cl2080_notification.h splits COPY0..9 and COPY10..19. */
        uint32_t type = id < 10 ? NV2080_COPY0 + id : NV2080_COPY10 + id - 10;
        /* R570 kernel_ce.c kceGetDeviceCaps_IMPL uses the physical RM
         * control. GET_CAPS_V2 is a host API and GB205 rejects it. */
        c = query(b, regs, client, subdevice, CE_GET_PHYSICAL_CAPS, type);
        if (!c)
            return 0;
        if (c->caps.engine != type) {
            printk("[NV-GSP] CE%u capabilities returned wrong engine=%x\n", id, c->caps.engine);
            return 0;
        }
        uint32_t caps0 = c->caps.bits[0], caps1 = c->caps.bits[1];
        printk("[NV-GSP] CE%u NV2080=%x caps=%02x/%02x\n", id, type, caps0, caps1);
        /* ctrl2080ce.h: require explicit SYSMEM support. Blackwell host RM
         * adds READ/WRITE performance hints separately from physical caps. */
        if (selected == CE_COUNT && (caps0 & CE_CAPS0_SYSMEM) &&
            !(caps0 & CE_CAPS0_GRCE) && !(caps1 & CE_CAPS1_DECOMP))
            selected = id;
    }
    if (selected == CE_COUNT) {
        printk("[NV-GSP] no asynchronous system-memory CE confirmed\n");
        return 0;
    }
    b->method_bytes = method_bytes;
    b->engine = selected < 10 ? NV2080_COPY0 + selected : NV2080_COPY10 + selected - 10;
    b->runlist = runlist[selected];
    printk("[NV-GSP] selected CE%u runlist=%u for system memory\n",
           selected, (unsigned)runlist[selected]);
    return 1;
}

int nv_gsp_fifo_test(struct nv_gsp_boot *b, volatile uint32_t *regs,
                     uint32_t client, uint32_t subdevice)
{
    uint32_t total = 0, copies = 0;
    uint8_t runlist[CE_COUNT];
    __builtin_memset(runlist, 0xff, sizeof(runlist));
    if (!b || !regs || !client || !subdevice || client == UINT32_MAX ||
        subdevice == UINT32_MAX || client == subdevice)
        return 0;
    b->engine = b->runlist = b->method_bytes = 0;
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
    b->gr_runlist = UINT32_MAX;
#endif

    for (uint32_t base = 0; base < FIFO_MAX_DEVICES; base += FIFO_ENTRIES) {
        const struct fifo_control *c = query(b, regs, client, subdevice, FIFO_GET_DEVICE_INFO, base);
        if (!c)
            return 0;
        const struct fifo_table *t = &c->table;
        if (t->base != base || !t->count || t->count > FIFO_ENTRIES ||
            t->more > 1 || (t->more && t->count != FIFO_ENTRIES)) {
            printk("[NV-GSP] FIFO invalid page base=%u count=%u\n", t->base, t->count);
            return 0;
        }
        for (uint32_t i = 0; i < t->count; ++i) {
            const struct fifo_entry *entry = &t->entries[i];
            if (entry->num_pbdmas > 2)
                return 0;
            /* engine_info.h and g_eng_desc_nvoc.h: ENG_DESC[31:8] is the
             * NVOC class, [7:0] the instance. RM_ENGINE_TYPE (data[2])
             * and NV2080_ENGINE_TYPE have different numbering. Only
             * host-driven engines have a usable RUNLIST (data[3]). */
            uint32_t desc = entry->data[0];
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
            if (entry->data[2] == 1 && entry->data[12]) { /* RM_ENGINE_TYPE_GR0 */
                if (entry->data[3] > 0x7f || b->gr_runlist != UINT32_MAX)
                    return 0;
                b->gr_runlist = entry->data[3];
                continue;
            }
#endif
            if ((desc >> 8) != OBJCE || !entry->data[12])
                continue;
            uint32_t id = desc & 0xff, list = entry->data[3];
            /* GB20x dev_vm.h RUNLIST_ID occupies bits 22:16. */
            if (id >= CE_COUNT || list > 0x7f || runlist[id] != 0xff ||
                entry->data[2] != RM_COPY0 + id) {
                printk("[NV-GSP] invalid CE%u RM type=%x runlist=%u\n", id, entry->data[2], list);
                return 0;
            }
            runlist[id] = (uint8_t)list;
            copies++;
        }
        total += t->count;
        if (!t->more) {
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
            if (b->gr_runlist == UINT32_MAX) {
                printk("[NV-GSP] no host-driven GR0 runlist\n");
                return 0;
            }
            printk("[NV-GSP] GR0 runlist=%u\n", b->gr_runlist);
#endif
            printk("[NV-GSP] FIFO entries=%u copy engines=%u\n", total, copies);
            for (unsigned i = 0; i < CE_COUNT; ++i)
                if (runlist[i] != 0xff)
                    printk("[NV-GSP] CE%u runlist=%u\n", i, (unsigned)runlist[i]);
            if (!copies)
                return 0;
            return select_copy(b, regs, client, subdevice, runlist);
        }
    }
    return 0;
}
