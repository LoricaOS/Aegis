/* Read-only GB205 firmware preflight. BAR0 byte offsets from NVIDIA's
 * GB202 dev_therm and dev_fsp_pri, GA102 dev_gc6_island and GH100
 * dev_fsp_pri. Do not touch EMEM data ports, even reads can advance them. */
#include "fsp.h"
#include "nv.h"
#include "kva.h"
#include "printk.h"
#include <stddef.h>

#define FSP_BOOT_STATUS  0x00ad00bcu
#define FSP_BOOT_SUCCESS 0x000000ffu
#define FSP_VERSION      0x008f0334u
#define USABLE_FB_MIB    0x001183a4u
#define FSP_QUEUE_PAGE   0x008f2000u
#define CMD_HEAD         0xc00u
#define CMD_TAIL         0xc04u
#define MSG_HEAD         0xc80u
#define MSG_TAIL         0xc84u

static uint32_t read_reg(uint64_t bar0, uint32_t reg)
{
    volatile uint32_t *page = kva_map_mmio(bar0 + (reg & ~4095u), 1);
    if (!page)
        return UINT32_MAX;
    uint32_t value = nv_rd(page, reg & 4095u);
    kva_unmap_keep_frames((void *)page, 1);
    return value;
}

static const char *check_fsp(uint64_t bar0, struct nv_preflight *s)
{
    if (!bar0 || (bar0 & 4095u) || bar0 > UINT64_MAX - 0xad0fffu)
        return "invalid BAR0";
    s->fsp_status = read_reg(bar0, FSP_BOOT_STATUS);
    if (s->fsp_status != FSP_BOOT_SUCCESS)
        return "boot unconfirmed";

    uint32_t version = read_reg(bar0, FSP_VERSION);
    if (version == UINT32_MAX || (version >> 16) == 0xbadf || !(version & 0xfffu))
        return "version unavailable";
    s->fsp_version = version & 0xfffu;
    /* 10de:2f04 ships with 12 GiB. This is usable capacity, not free VRAM. */
    s->vram_mib = read_reg(bar0, USABLE_FB_MIB);
    if (!s->vram_mib || s->vram_mib > 12u * 1024)
        return "invalid FB size";

    volatile uint32_t *q = kva_map_mmio(bar0 + FSP_QUEUE_PAGE, 1);
    if (!q)
        return "queues unavailable";
    s->cmd_head = nv_rd(q, CMD_HEAD);
    s->cmd_tail = nv_rd(q, CMD_TAIL);
    s->msg_head = nv_rd(q, MSG_HEAD);
    s->msg_tail = nv_rd(q, MSG_TAIL);
    int stable = s->cmd_head == nv_rd(q, CMD_HEAD) && s->cmd_tail == nv_rd(q, CMD_TAIL) &&
                 s->msg_head == nv_rd(q, MSG_HEAD) && s->msg_tail == nv_rd(q, MSG_TAIL);
    kva_unmap_keep_frames((void *)q, 1);
    if (!stable)
        return "queues changing";
    /* RM channel 0 uses DWORD-aligned byte offsets into 1 KiB of EMEM.
     * An empty queue can have equal nonzero head and tail values. */
    if ((s->cmd_head | s->cmd_tail | s->msg_head | s->msg_tail) & ~0x3fcu)
        return "invalid queues";
    if (s->cmd_head != s->cmd_tail || s->msg_head != s->msg_tail)
        return "queues busy";
    s->fsp_status = read_reg(bar0, FSP_BOOT_STATUS);
    return s->fsp_status == FSP_BOOT_SUCCESS ? NULL : "boot changed";
}

int gb205_preflight(uint64_t bar0, struct nv_preflight *out)
{
    if (!out)
        return 0;
    *out = (struct nv_preflight){0};
    const char *why = check_fsp(bar0, out);
    printk("[NVIDIA] FSP %s status=%08x version=%u.%u VRAM=%u MiB cmd=%x/%x msg=%x/%x\n",
           why ? why : "ready", out->fsp_status, out->fsp_version >> 8,
           out->fsp_version & 0xffu, out->vram_mib, out->cmd_head, out->cmd_tail,
           out->msg_head, out->msg_tail);
    return !why;
}
