/* Development-only GB205 firmware transport. Start once on a secondary
 * QEMU-assigned GPU. Keep all DMA pages reserved until the VM is gone. */
#include "gsp.h"
#include "gsp_info.h"
#include "gsp_rm.h"
#ifdef CONFIG_NVIDIA_NATIVE_COPY_TEST
#include "gsp_native.h"
#endif
#include "fsp_boot.h"
#include "nv.h"
#include "arch.h"
#include "kva.h"
#include "fb.h"
#include "printk.h"
#include <stddef.h>

#define GSP_BASE       0x110000u
#define GSP_MAILBOX0   0x040u
#define GSP_MAILBOX1   0x044u
#define GSP_QUEUE_HEAD 0xc00u
#define GSP_CPUCTL     0x1388u
#define CPU_HALTED     (1u << 4)
#define GSP_INIT_DONE  0x1001u
#define GSP_UNLOAD     0x2fu
#define GSP_GET_STATIC 0x41u

/* Restrict to the Q35 test machine with a separate active standard VGA.
 * Never take over an adapter used by the firmware console. */
static int test_machine(void)
{
    uint64_t phys;
    uint32_t w, h, pitch;
    if (!fb_get_phys_info(&phys, &w, &h, &pitch) || !phys || !w || !h || !pitch)
        return 0;
    int bridge = 0, vga = 0;
    const pcie_device_t *all = pcie_get_devices();
    for (int i = 0; i < pcie_device_count(); i++) {
        const pcie_device_t *d = &all[i];
        if (!d->bus && !d->dev && !d->fn && d->vendor_id == 0x8086 && d->device_id == 0x29c0)
            bridge = 1;
        if (d->vendor_id == 0x1234 && d->device_id == 0x1111 &&
            d->class_code == 3 && d->bar[0] == phys)
            vga = 1;
    }
    return bridge && vga;
}

/* R570 NV2080CtrlNocatJournalInsertRecord. Only the two fixed-width
 * identifiers are text. Do not dump the binary diagnostics. */
static void journal(const volatile uint32_t *p)
{
    const volatile uint8_t *data = (const volatile uint8_t *)p;
    char name[2][66];
    for (unsigned i = 0; i < 2; ++i) {
        const volatile uint8_t *id = data + (i ? 104 : 24);
        unsigned j = 0;
        for (; j < 65; ++j) {
            uint8_t c = id[j];
            if (!c) break;
            name[i][j] = (c >= 32 && c <= 126) ? c : '?';
        }
        name[i][j] = 0;
    }
    printk("[NV-GSP] journal type=%u source=%s engine=%s code=%08x%08x check=%x\n",
           (unsigned)data[16], name[0], name[1], p[25], p[24], p[5]);
}

struct reply {
    uint32_t wanted, bytes, stale;
    void *payload;
    uint32_t *size;
};

enum receive { RX_BAD, RX_EVENT, RX_REPLY, RX_REJECTED };

static int valid_queue(const volatile struct nv_gsp_queue *rx)
{
    return rx->size == NV_GSP_QUEUE && rx->count == NV_GSP_SLOTS &&
           rx->entry_offset == NV_GSP_PAGE && rx->msg_size == NV_GSP_PAGE &&
           rx->rx_offset == 32;
}

/* Process one record within the producer snapshot. Only the first page
 * holds fields decoded here. All journal and LibOS accesses fit in it,
 * including when a record spans the end of the receive ring. */
static enum receive receive_one(struct nv_gsp_boot *b, uint32_t *cursor, uint32_t write,
                                uint64_t start, struct reply *reply)
{
    struct nv_gsp_queue *rx = b->status, *tx = b->commands;
    uint32_t read = *cursor;
    const volatile struct nv_gsp_rpc *msg = (void *)((uint8_t *)rx + (read + 1) * NV_GSP_PAGE);
    uint32_t pages = msg->pages, len = msg->length, op = msg->function;
    uint32_t available = (write + NV_GSP_SLOTS - read) % NV_GSP_SLOTS;
    uint32_t result = msg->result;
    printk("[NV-GSP] RX +%u ms function=%x result=%08x bytes=%u pages=%u\n",
           (unsigned)((arch_clock_mono_ns() - start) / 1000000), op, result, len, pages);
    if (msg->signature != NV_GSP_VALID || !pages || pages > available ||
        len < 32 || len > pages * NV_GSP_PAGE - 48 ||
        op == 0x1002 || op == 0x1004 || op == 0x1005 || op == 0x1006)
        return RX_BAD;

    /* Between RM transactions there can be no synchronous reply or
     * second INIT_DONE. Only handle known informational notifications.
     * Recovery requests and unsupported events stop the worker. */
    const volatile uint32_t *p = (const volatile uint32_t *)(msg + 1);
    if (!reply) {
        if (result || (op != 0x1003 && op != 0x100c && op != 0x100f &&
                       op != 0x101c && op != 0x1020))
            return RX_BAD;
        if ((op == 0x100c && (len < 40 || p[1] > len - 40)) ||
            (op == 0x101c && len < 33) || (op == 0x1020 && len < 32 + 1208))
            return RX_BAD;
    }
    if (op == 0x1020 && len >= 32 + 1208)
        journal(p);
    if (op == 0x100c && len >= 40) {
        uint32_t n = p[1];
        printk("[NV-GSP] LibOS engine=%08x size=%u\n", p[0], n);
        if (n <= len - 40 && n >= 16)
            printk("[NV-GSP] LibOS %08x %08x %08x %08x\n", p[2], p[3], p[4], p[5]);
    }

    /* A reply may only satisfy the command just submitted. Copy
     * it before releasing its slot to the firmware. */
    enum receive ret = result || op < 0x1000 ? RX_BAD : RX_EVENT;
    if (reply && op == reply->wanted) {
        ret = result || reply->stale ? RX_REJECTED : RX_REPLY;
        if (ret == RX_REPLY && reply->size) {
            if (pages != 1 || len - 32 > reply->bytes || rx->read != tx->write)
                ret = RX_REJECTED;
            else {
                __builtin_memcpy(reply->payload, (const void *)p, len - 32);
                *reply->size = len - 32;
            }
        }
    }
    if (reply)
        reply->stale = reply->stale > pages ? reply->stale - pages : 0;
    *cursor = (read + pages) % NV_GSP_SLOTS;
    __atomic_store_n(&tx->read, *cursor, __ATOMIC_RELEASE);
    return ret;
}

static int wait_for(struct nv_gsp_boot *b, volatile uint32_t *regs, uint32_t wanted,
                    void *payload, uint32_t bytes, uint32_t *reply_bytes, uint32_t stale)
{
    struct nv_gsp_queue *rx = b->status, *tx = b->commands;
    struct reply reply = {wanted, bytes, stale, payload, reply_bytes};
    uint64_t start = arch_clock_mono_ns();
    uint64_t timeout = wanted == GSP_INIT_DONE ? 12000000000ULL : 5000000000ULL;
    for (unsigned tries = 0; tries < 1000000000u; ++tries) {
        uint32_t write = __atomic_load_n(&rx->write, __ATOMIC_ACQUIRE);
        uint32_t read = tx->read;
        if (write >= NV_GSP_SLOTS || read >= NV_GSP_SLOTS)
            break;
        if (write != read) {
            if (!valid_queue(rx))
                break;
            enum receive r = receive_one(b, &read, write, start, &reply);
            if (r == RX_BAD)
                break;
            if (r != RX_EVENT)
                return r == RX_REPLY;
        } else {
            arch_pause();
        }
        if (arch_clock_mono_ns() - start >= timeout)
            break;
    }
    printk("[NV-GSP] stopped waiting for %x queue=%u/%u consumed=%u mailbox=%08x/%08x\n",
           wanted, tx->read, rx->write, rx->read,
           nv_rd(regs, GSP_MAILBOX0), nv_rd(regs, GSP_MAILBOX1));
    printk("[NV-GSP] CPUCTL=%08x elapsed=%u ms\n", nv_rd(regs, GSP_CPUCTL),
           (unsigned)((arch_clock_mono_ns() - start) / 1000000));
    return 0;
}

/* The reply precedes shutdown. Keep DMA available through the final
 * mailbox write and the GSP RISC-V processor's actual halt. */
static int wait_halt(volatile uint32_t *regs)
{
    uint64_t start = arch_clock_mono_ns();
    uint32_t mailbox = 0, cpu = 0;
    for (unsigned i = 0; i < 4000000; ++i) {
        mailbox = nv_rd(regs, GSP_MAILBOX0);
        if (mailbox == 0x80000000u) {
            cpu = nv_rd(regs, GSP_CPUCTL);
            if ((cpu >> 16) != 0xbadf && cpu != UINT32_MAX && (cpu & CPU_HALTED)) {
                printk("[NV-GSP] shutdown complete, RISC-V halted CPUCTL=%08x\n", cpu);
                return 1;
            }
        }
        if (arch_clock_mono_ns() - start >= 4000000000ULL)
            break;
        arch_pause();
    }
    printk("[NV-GSP] halt unconfirmed mailbox=%08x CPUCTL=%08x\n", mailbox, cpu);
    return 0;
}

/* One pass through fresh slots, starting after SET_SYSTEM_INFO and
 * SET_REGISTRY. Never wrap the producer or reuse a timed-out slot. */
int nv_gsp_call(struct nv_gsp_boot *b, volatile uint32_t *regs, uint32_t function,
                void *payload, uint32_t bytes, uint32_t *reply_bytes)
{
    if (!b || !b->commands || !b->status || !regs || !reply_bytes || !payload ||
        function >= 0x1000 || bytes > NV_GSP_PAGE - sizeof(struct nv_gsp_rpc))
        return 0;
    uint32_t seq = b->commands->write;
    uint32_t read = b->commands->read, write = b->status->write;
    if (seq < 2 || seq >= NV_GSP_SLOTS - 1 || b->status->read != seq ||
        read >= NV_GSP_SLOTS || write >= NV_GSP_SLOTS)
        return 0;
    uint32_t stale = (write + NV_GSP_SLOTS - read) % NV_GSP_SLOTS;
    uint8_t *slot = (uint8_t *)b->commands + (seq + 1) * NV_GSP_PAGE;
    __builtin_memcpy(slot + sizeof(struct nv_gsp_rpc), payload, bytes);
    nv_gsp_record(slot, seq, function, bytes);
    __atomic_store_n(&b->commands->write, seq + 1, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    regs[GSP_QUEUE_HEAD / 4] = 0;
    return wait_for(b, regs, function, payload, bytes, reply_bytes, stale);
}

static int probe_memory(struct nv_gsp_boot *b, volatile uint32_t *regs)
{
    uint8_t data[NV_GSP_INFO_BYTES] = {0};
    uint32_t bytes = 0;
    struct nv_gsp_info *info = &b->info;
    if (!nv_gsp_call(b, regs, GSP_GET_STATIC, data, sizeof(data), &bytes) ||
        !nv_gsp_info(data, bytes, b->vram_mib, info)) {
        printk("[NV-GSP] static info unconfirmed bytes=%u\n", bytes);
        return 0;
    }
    printk("[NV-GSP] static info verified, %u candidate VRAM ranges\n", info->count);
    for (uint32_t i = 0; i < info->count; i++)
        printk("[NV-GSP] VRAM base=%lu size=%lu bytes\n",
               (unsigned long)info->regions[i].base, (unsigned long)info->regions[i].size);
    if (info->client == NV_GSP_TEST_CLIENT || info->device == NV_GSP_TEST_CLIENT ||
        info->subdevice == NV_GSP_TEST_CLIENT) {
        printk("[NV-GSP] private client handle unavailable\n");
        return 0;
    }
    int ready = nv_gsp_rm_test(b, regs);
#ifdef CONFIG_NVIDIA_PERSISTENT
    if (ready)
        return 1; /* The release half of the cycle runs at shutdown. */
#endif
    printk("[NV-GSP] RM cycle %s\n", ready ? "verified" : "unconfirmed");
    return ready;
}

static int unload(struct nv_gsp_boot *b, volatile uint32_t *regs)
{
    uint32_t reply, request[2] = {0};
    int ack = nv_gsp_call(b, regs, GSP_UNLOAD, request, sizeof(request), &reply) &&
              (!reply || reply == sizeof(request));
    printk("[NV-GSP] unload %s\n", ack ? "acknowledged" : "unconfirmed");
    return ack && wait_halt(regs);
}

static void release(const pcie_device_t *gpu, uint16_t command, volatile uint32_t *regs)
{
    if (!(command & 4))
        pcie_write32(gpu->bus, gpu->dev, gpu->fn, 4, command);
    kva_unmap_keep_frames((void *)regs, 2);
}

#ifdef CONFIG_NVIDIA_PERSISTENT
/* One assigned card. The caller keeps the boot structure and its DMA
 * mappings live and serializes all service and shutdown calls. */
static struct {
    struct nv_gsp_boot *boot;
    volatile uint32_t *regs;
    pcie_device_t gpu;
    uint16_t command;
    int fault, shutdown_ok;
} resident;

int nv_gsp_service(void)
{
    struct nv_gsp_boot *b = resident.boot;
    if (!b || resident.fault)
        return 0;
    struct nv_gsp_queue *rx = b->status, *tx = b->commands;
    uint32_t cpu = nv_rd(resident.regs, GSP_CPUCTL);
    uint32_t write = __atomic_load_n(&rx->write, __ATOMIC_ACQUIRE);
    uint32_t read = tx->read;
    if (cpu == UINT32_MAX || (cpu >> 16) == 0xbadf || (cpu & CPU_HALTED) ||
        write >= NV_GSP_SLOTS || read >= NV_GSP_SLOTS || !valid_queue(rx) ||
        tx->write < 2 || tx->write >= NV_GSP_SLOTS || rx->read != tx->write)
        goto fault;
    if (read == write)
        return 1;
    /* Ignore newer arrivals until the next poll. At most 62 pages
     * precede this snapshot, even under continuous firmware traffic. */
    uint64_t start = arch_clock_mono_ns();
    while (read != write) {
        if (receive_one(b, &read, write, start, NULL) != RX_EVENT)
            goto fault;
    }
    return 1;
fault:
    resident.fault = 1;
    printk("[NV-GSP] persistent firmware fault queue=%u/%u CPUCTL=%08x\n", read, write, cpu);
    return 0;
}

int nv_gsp_shutdown(void)
{
    struct nv_gsp_boot *b = resident.boot;
    if (!b)
        return resident.shutdown_ok;
    resident.boot = NULL;
    int closed = nv_gsp_rm_close(b, resident.regs);
    printk("[NV-GSP] RM cycle %s\n", closed ? "verified" : "unconfirmed");
    /* Always attempt to unload, including after a failed close. */
    int halted = unload(b, resident.regs);
    release(&resident.gpu, resident.command, resident.regs);
    resident.regs = NULL;
    resident.shutdown_ok = closed && halted;
    return resident.shutdown_ok;
}
#endif

int nv_gsp_boot_test(const pcie_device_t *gpu, struct nv_gsp_boot *b)
{
#ifdef CONFIG_NVIDIA_PERSISTENT
    if (resident.boot)
        return 1;
    resident.shutdown_ok = 0;
#endif
    if (!test_machine() || !gpu->bar[1] || !gpu->bar[3] || !arch_tsc_hz()) {
        printk("[NV-GSP] skipped, requires Q35 virtual display and secondary GPU\n");
        return 0;
    }
    uint16_t command = pcie_read16(gpu->bus, gpu->dev, gpu->fn, 4);
    if (command == UINT16_MAX || !(command & 2))
        return 0;
#ifdef CONFIG_NVIDIA_NATIVE_COPY_TEST
    if (!nv_gsp_native_probe(b, gpu, command)) {
        printk("[NV-GSP] native copy requires a full-size BAR1\n");
        return 0;
    }
#endif
    volatile uint32_t *regs = kva_map_mmio(gpu->bar[0] + GSP_BASE, 2);
    if (!regs)
        return 0;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    /* Enable DMA only while the isolated VM owns this device. The upper status
     * half of the config dword is write-one-to-clear. */
    if (!(command & 4))
        pcie_write32(gpu->bus, gpu->dev, gpu->fn, 4, command | 4u);
    int pinned = 0;
    if (pcie_read16(gpu->bus, gpu->dev, gpu->fn, 4) == (command | 4u)) {
        pinned = 1;
        printk("[NV-GSP] starting 570.144 on assigned GB205\n");
        if (gb205_fsp_start(gpu->bar[0], b->packet, NV_GSP_COT_WORDS) &&
            wait_for(b, regs, GSP_INIT_DONE, NULL, 0, NULL, 0)) {
            printk("[NV-GSP] GSP_INIT_DONE\n");
#ifdef CONFIG_NVIDIA_PERSISTENT
            if (probe_memory(b, regs)) {
                resident.boot = b;
                resident.gpu = *gpu;
                resident.regs = regs;
                resident.command = command;
                resident.fault = 0;
                printk("[NV-GSP] persistent firmware ready\n");
                return 1;
            }
#else
            probe_memory(b, regs);
#endif
            unload(b, regs);
        }
    }
    release(gpu, command, regs);
    return pinned;
}
