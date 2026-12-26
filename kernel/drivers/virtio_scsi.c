/* virtio_scsi.c — virtio 1.0 SCSI host, on the shared virtio core
 *
 * Registers the first SCSI disk (target 0, LUN 0) as a blkdev ("scsi0"). An
 * alternate storage path to virtio-blk: the guest issues SCSI CDBs over the
 * request virtqueue. Synchronous poll-in-call, PRDT-style scatter-gather over
 * bounce pages — same model as virtio_blk.c / ahci.c.
 *
 * Queues: 0 = controlq (TMFs, unused), 1 = eventq (async events, unused),
 * 2 = first request queue (we use this). All three are set up because the
 * device expects them; only the request queue carries traffic.
 *
 * References: VIRTIO v1.0 §5.6 SCSI Host Device; SCSI Primary/Block Commands.
 */
#include "virtio.h"
#include "blkdev.h"
#include "arch.h"
#include "kva.h"
#include "printk.h"
#include "scsi.h"
#include "spinlock.h"
#include "../limits.h"
#include <stdint.h>
#include <stddef.h>

#define VIRTIO_SCSI_MODERN  0x1048u
#define VIRTIO_SCSI_LEGACY  0x1004u

#define VIRTIO_SCSI_S_OK    0u      /* response byte */
#define SCSI_STATUS_GOOD    0u      /* status byte */
#define SCSI_REQUESTQ       2u      /* first request queue index */

#define SCSI_BOUNCE_PAGES   8u
#define SCSI_BOUNCE_BYTES   (SCSI_BOUNCE_PAGES * AEGIS_PAGE_SIZE)
#define SCSI_POLL_BUDGET    100000000u

typedef struct __attribute__((packed)) {
    uint8_t  lun[8];
    uint64_t id;
    uint8_t  task_attr;
    uint8_t  prio;
    uint8_t  crn;
    uint8_t  cdb[32];
} virtio_scsi_req_cmd_t;        /* 51 bytes */

typedef struct __attribute__((packed)) {
    uint32_t sense_len;
    uint32_t residual;
    uint16_t status_qualifier;
    uint8_t  status;
    uint8_t  response;
    uint8_t  sense[96];
} virtio_scsi_resp_cmd_t;       /* 108 bytes */

static virtio_dev_t s_dev;
static virtq_t      s_ctrlq, s_eventq, s_reqq;
static uintptr_t s_req_va;     /* req_cmd at +0, resp at +256 */
static uint64_t  s_req_pa;
static uint8_t  *s_bounce[SCSI_BOUNCE_PAGES];
static uint64_t  s_bounce_pa[SCSI_BOUNCE_PAGES];
static spinlock_t s_lock;
static blkdev_t  s_blk;

#define REQ ((virtio_scsi_req_cmd_t *)s_req_va)
#define RESP ((virtio_scsi_resp_cmd_t *)(s_req_va + 256))
#define RESP_PA (s_req_pa + 256)

static void
scsi_prepare(uint8_t opcode)
{
    __builtin_memset(REQ, 0, sizeof(*REQ));
    REQ->lun[0] = 1;       /* addressing method + bus 0 */
    REQ->lun[2] = 0x40;    /* LUN 0 (single-level) */
    REQ->cdb[0] = opcode;
}

/* Execute one SCSI command. Transfer nbytes via the bounce pages
 * (is_write picks direction). Returns 0 on GOOD status, -1 otherwise.
 * Caller holds s_lock. */
static int
scsi_exec(uint32_t nbytes, int is_write)
{
    if (nbytes > SCSI_BOUNCE_BYTES)
        return -1;

    __builtin_memset(RESP, 0, sizeof(*RESP));
    RESP->response = 0xff;

    /* Chain: req(OUT) [+ data-out] resp(IN) [+ data-in]. */
    virtq_buf_t segs[2 + SCSI_BOUNCE_PAGES];
    int n = 0;
    segs[n].phys = s_req_pa; segs[n].len = sizeof(virtio_scsi_req_cmd_t);
    segs[n].write = 0; n++;

    uint32_t remaining = nbytes, pg = 0;
    if (is_write) {
        while (remaining) {
            uint32_t seg = remaining < AEGIS_PAGE_SIZE ? remaining : AEGIS_PAGE_SIZE;
            segs[n].phys = s_bounce_pa[pg]; segs[n].len = seg; segs[n].write = 0;
            n++; remaining -= seg; pg++;
        }
    }
    segs[n].phys = RESP_PA; segs[n].len = sizeof(virtio_scsi_resp_cmd_t);
    segs[n].write = 1; n++;
    if (!is_write) {
        remaining = nbytes; pg = 0;
        while (remaining) {
            uint32_t seg = remaining < AEGIS_PAGE_SIZE ? remaining : AEGIS_PAGE_SIZE;
            segs[n].phys = s_bounce_pa[pg]; segs[n].len = seg; segs[n].write = 1;
            n++; remaining -= seg; pg++;
        }
    }

    uint16_t head;
    if (virtq_publish_chain(&s_reqq, segs, n, &head) < 0)
        return -1;
    virtq_notify(&s_reqq);

    uint16_t cid; uint32_t len; int done = 0;
    for (uint32_t b = 0; b < SCSI_POLL_BUDGET; b++) {
        if (virtq_poll_used(&s_reqq, &cid, &len)) {
            done = cid == head;
            break;
        }
        arch_pause();
    }
    if (!done) {
        /* With one outstanding command, only its head returns ownership
         * of the shared request, response and bounce pages. Keep them pinned. */
        blkdev_disconnect(&s_blk);
        return -1;
    }
    virtq_free_chain(&s_reqq, head);
    if (len < sizeof(*RESP) + (is_write ? 0 : nbytes) ||
        RESP->response != VIRTIO_SCSI_S_OK || RESP->status != SCSI_STATUS_GOOD ||
        RESP->residual)
        return -1;
    return 0;
}

static int
scsi_rw(uint64_t lba, uint32_t nsec, uint32_t nbytes, int is_write)
{
    scsi_prepare(is_write ? SCSI_WRITE10 : SCSI_READ10);
    REQ->cdb[2] = (uint8_t)(lba >> 24);
    REQ->cdb[3] = (uint8_t)(lba >> 16);
    REQ->cdb[4] = (uint8_t)(lba >> 8);
    REQ->cdb[5] = (uint8_t)(lba);
    REQ->cdb[7] = (uint8_t)(nsec >> 8);
    REQ->cdb[8] = (uint8_t)(nsec);
    return scsi_exec(nbytes, is_write);
}

static int
virtio_scsi_read(blkdev_t *dev, uint64_t lba, uint32_t count, void *buf)
{
    if (!scsi_in_range(dev, lba, count)) return -1;
    uint32_t max_blocks = SCSI_BOUNCE_BYTES / dev->block_size;
    uint8_t *out = buf;
    while (count > 0) {
        uint32_t chunk = count < max_blocks ? count : max_blocks;
        uint32_t nbytes = chunk * dev->block_size;
        irqflags_t fl = spin_lock_irqsave(&s_lock);
        int rc = blkdev_online(dev) ? scsi_rw(lba, chunk, nbytes, 0) : -1;
        if (rc == 0) {
            uint32_t off = 0, pg = 0;
            while (off < nbytes) {
                uint32_t seg = nbytes - off < AEGIS_PAGE_SIZE ? nbytes - off : AEGIS_PAGE_SIZE;
                __builtin_memcpy(out + off, s_bounce[pg], seg);
                off += seg; pg++;
            }
        }
        spin_unlock_irqrestore(&s_lock, fl);
        if (rc < 0) return -1;
        out += nbytes; lba += chunk; count -= chunk;
    }
    return 0;
}

static int
virtio_scsi_write(blkdev_t *dev, uint64_t lba, uint32_t count, const void *buf)
{
    if (!scsi_in_range(dev, lba, count)) return -1;
    uint32_t max_blocks = SCSI_BOUNCE_BYTES / dev->block_size;
    const uint8_t *in = buf;
    while (count > 0) {
        uint32_t chunk = count < max_blocks ? count : max_blocks;
        uint32_t nbytes = chunk * dev->block_size;
        irqflags_t fl = spin_lock_irqsave(&s_lock);
        if (!blkdev_online(dev)) {
            spin_unlock_irqrestore(&s_lock, fl);
            return -1;
        }
        uint32_t off = 0, pg = 0;
        while (off < nbytes) {
            uint32_t seg = nbytes - off < AEGIS_PAGE_SIZE ? nbytes - off : AEGIS_PAGE_SIZE;
            __builtin_memcpy(s_bounce[pg], in + off, seg);
            off += seg; pg++;
        }
        int rc = scsi_rw(lba, chunk, nbytes, 1);
        spin_unlock_irqrestore(&s_lock, fl);
        if (rc < 0) return -1;
        in += nbytes; lba += chunk; count -= chunk;
    }
    return 0;
}

void
virtio_scsi_init(void)
{
    if (virtio_find(VIRTIO_SCSI_MODERN, VIRTIO_SCSI_LEGACY, &s_dev) < 0)
        return;

    virtio_reset(&s_dev);
    if (virtio_negotiate(&s_dev, 0) < 0)
        return;
    /* controlq, eventq, and the first request queue must all be configured. */
    if (virtio_setup_queue(&s_dev, 0, &s_ctrlq) < 0 ||
        virtio_setup_queue(&s_dev, 1, &s_eventq) < 0 ||
        virtio_setup_queue(&s_dev, SCSI_REQUESTQ, &s_reqq) < 0 ||
        virtio_alloc_dma_page(&s_req_pa, &s_req_va) < 0)
        goto fail;

    uint32_t allocated;
    for (allocated = 0; allocated < SCSI_BOUNCE_PAGES; allocated++) {
        uintptr_t va;
        if (virtio_alloc_dma_page(&s_bounce_pa[allocated], &va) < 0)
            goto free_buffers;
        s_bounce[allocated] = (uint8_t *)va;
    }
    s_lock = (spinlock_t)SPINLOCK_INIT;
    virtio_driver_ok(&s_dev);

    /* TEST UNIT READY may report power-on UNIT ATTENTION, but it must complete. */
    irqflags_t fl = spin_lock_irqsave(&s_lock);
    scsi_prepare(SCSI_TEST_UNIT_READY);
    (void)scsi_exec(0, 0);
    if (!blkdev_online(&s_blk)) {
        spin_unlock_irqrestore(&s_lock, fl);
        goto fail;
    }

    /* READ CAPACITY(10): 8-byte reply = last LBA + block size (big-endian). */
    scsi_prepare(SCSI_READ_CAPACITY10);
    int rc = scsi_exec(8, 0);
    if (rc == 0)
        rc = scsi_capacity10(&s_blk, s_bounce[0]);
    spin_unlock_irqrestore(&s_lock, fl);
    if (rc < 0) {
        printk("[SCSI] failed or unsupported READ CAPACITY(10)\n");
        goto fail;
    }

    s_blk.name[0]='s'; s_blk.name[1]='c'; s_blk.name[2]='s';
    s_blk.name[3]='i'; s_blk.name[4]='0'; s_blk.name[5]='\0';
    s_blk.lba_offset  = 0;
    s_blk.read  = virtio_scsi_read;
    s_blk.write = virtio_scsi_write;
    s_blk.priv  = NULL;
    if (blkdev_register(&s_blk) < 0)
        goto fail;

    printk("[SCSI] OK: virtio-scsi scsi0 %u sectors (%u-byte blocks)\n",
           (uint32_t)s_blk.block_count, s_blk.block_size);
    return;

free_buffers:
    while (allocated > 0)
        kva_free_pages(s_bounce[--allocated], 1);
    kva_free_pages((void *)s_req_va, 1);
fail:
    virtio_fail(&s_dev);
}
