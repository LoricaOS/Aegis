/* GB205 FSP channel 0. NVIDIA dev_fsp_pri.h (GH100) and dev_therm.h
 * (GB202), following Nouveau nvkm/subdev/fsp/gh100.c for single-packet
 * NVDM boot and NVIDIA kern_fsp_gh100.c for EMEM offset readback. */
#include "fsp_boot.h"
#include "nv.h"
#include "arch.h"
#include "kva.h"
#include "printk.h"
#include <stddef.h>

#define THERM_PAGE      0xad0000u
#define BOOT_STATUS     0x0bcu
#define QUEUE_PAGE      0x8f2000u
#define EMEMC           0xac0u
#define EMEMD           0xac4u
#define EMEM_WRITE      (1u << 24)
#define EMEM_READ       (1u << 25)
#define CMD_HEAD        0xc00u
#define CMD_TAIL        0xc04u
#define MSG_HEAD        0xc80u
#define MSG_TAIL        0xc84u

#define MCTP_SINGLE     0xc0000000u
#define NVDM_COT        0x1410de7eu
#define NVDM_RESPONSE   0x1510de7eu
#define COT_WORDS       217u
#define REPLY_WORDS     5u
#define TIMEOUT_NS      1000000000ull
#define POLL_LIMIT      1000000u

#ifndef nv_wr
static inline void nv_wr(volatile uint32_t *base, uint32_t off, uint32_t value)
{
    base[off / sizeof(uint32_t)] = value;
}
#endif

static int cold_boot_packet(const uint32_t *p, uint32_t words)
{
    /* Two header words followed by 860 bytes of packed NVDM_PAYLOAD_COT.
     * A fresh boot has image and boot-args pointers, no resume buffer,
     * and 1 MiB of FRTS at a 2 MiB aligned offset from the end of VRAM. */
    return p && words == COT_WORDS && p[0] == MCTP_SINGLE && p[1] == NVDM_COT &&
           p[2] == (((COT_WORDS - 2) * 4) << 16 | 2u) && (p[3] || p[4]) &&
           !p[5] && !p[6] && !p[7] && (p[8] || p[9]) && !(p[8] & 0x1fffffu) &&
           p[10] == 0x100000u && (p[215] || p[216]);
}

static int idle(volatile uint32_t *q)
{
    uint32_t cmd = nv_rd(q, CMD_HEAD);
    uint32_t msg = nv_rd(q, MSG_HEAD);
    return !((cmd | msg) & ~0x3fcu) &&
           cmd == nv_rd(q, CMD_TAIL) && msg == nv_rd(q, MSG_TAIL);
}

static const char *receive(volatile uint32_t *q, volatile uint32_t *therm)
{
    uint64_t start = arch_clock_mono_ns();
    uint32_t reply[REPLY_WORDS];
    for (unsigned i = 0; i < POLL_LIMIT; ++i) {
        uint32_t head = nv_rd(q, MSG_HEAD);
        uint32_t tail = nv_rd(q, MSG_TAIL);
        if ((head | tail) & ~0x3fcu)
            return "invalid reply pointers";
        if (head == tail) {
            if (arch_clock_mono_ns() - start >= TIMEOUT_NS)
                break;
            arch_pause();
            continue;
        }

        /* RM packets begin at EMEM offset zero. The tail is inclusive. */
        if (head || tail != sizeof(reply) - 4 ||
            nv_rd(q, MSG_HEAD) != head || nv_rd(q, MSG_TAIL) != tail)
            return "invalid reply size";
        if (nv_rd(therm, BOOT_STATUS) != 0xffu)
            return "lost boot status";
        nv_wr(q, EMEMC, EMEM_READ);
        if (nv_rd(q, EMEMC) != EMEM_READ)
            return "reply setup";
        for (unsigned j = 0; j < REPLY_WORDS; ++j)
            reply[j] = nv_rd(q, EMEMD);
        if (nv_rd(q, EMEMC) != (EMEM_READ | sizeof(reply)))
            return "short reply";
        if ((reply[0] & MCTP_SINGLE) != MCTP_SINGLE || reply[0] == UINT32_MAX ||
            reply[1] != NVDM_RESPONSE || reply[3] != 0x14u)
            return "unexpected reply";

        /* A matching response has been consumed even if FSP rejected COT. */
        nv_wr(q, MSG_TAIL, head);
        nv_wr(q, MSG_HEAD, head);
        printk("[NVIDIA] FSP COT task=%u error=%08x\n", reply[2], reply[4]);
        return reply[4] ? "command rejected" : NULL;
    }
    return "reply timeout";
}

static const char *submit(volatile uint32_t *q, volatile uint32_t *therm,
                          const uint32_t *request)
{
    if (nv_rd(therm, BOOT_STATUS) != 0xffu || !idle(q))
        return "not ready or busy";
    nv_wr(q, EMEMC, EMEM_WRITE);
    if (nv_rd(q, EMEMC) != EMEM_WRITE)
        return "request setup";
    for (unsigned i = 0; i < COT_WORDS; ++i)
        nv_wr(q, EMEMD, request[i]);
    if (nv_rd(q, EMEMC) != (EMEM_WRITE | COT_WORDS * 4))
        return "short request";
    if (nv_rd(therm, BOOT_STATUS) != 0xffu || !idle(q))
        return "queue changed";

    /* Publish only after all request and DMA buffer stores are visible. */
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    nv_wr(q, CMD_TAIL, (COT_WORDS - 1) * 4);
    nv_wr(q, CMD_HEAD, 0);
    return receive(q, therm);
}

int gb205_fsp_start(uint64_t bar0, const uint32_t *request, uint32_t words)
{
    if (!bar0 || (bar0 & 4095u) || bar0 > UINT64_MAX - (THERM_PAGE + 4095u) ||
        !cold_boot_packet(request, words)) {
        printk("[NVIDIA] FSP invalid COT request or BAR0\n");
        return 0;
    }
    volatile uint32_t *therm = kva_map_mmio(bar0 + THERM_PAGE, 1);
    volatile uint32_t *q = therm ? kva_map_mmio(bar0 + QUEUE_PAGE, 1) : NULL;
    const char *why = q ? submit(q, therm, request) : "mapping failed";
    if (q)
        kva_unmap_keep_frames((void *)q, 1);
    if (therm)
        kva_unmap_keep_frames((void *)therm, 1);
    if (why)
        printk("[NVIDIA] FSP COT %s\n", why);
    return !why;
}
