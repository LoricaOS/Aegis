/* virtio_blk.c — virtio 1.0 block device, on the shared virtio core
 *
 * Registers a blkdev_t ("vblk0") so ext2/GPT use it exactly like NVMe. Most
 * cloud images boot virtio-blk rather than NVMe, so this is the storage path for
 * QEMU/cloud VMs.
 *
 * Each I/O is a 3-part descriptor chain (§5.2.6):
 *   [ req header (16B, device-reads) | data | status (1B, device-writes) ]
 * Keep data in one contiguous DMA buffer. A single descriptor works even
 * with backends that only process the first scatter-gather segment.
 *
 * Completion model: synchronous poll-in-call (spin the used ring until THIS
 * request finishes), like NVMe's poll_cqe. No MSI-X, no background poll. The
 * request queue is serialised by vq->lock, so concurrent callers are safe.
 *
 * References: VIRTIO v1.0 §5.2 Block Device.
 */
#include "virtio.h"
#include "blkdev.h"
#include "pmm.h"
#include "kva.h"
#include "arch.h"
#include "printk.h"
#include "spinlock.h"
#include <stdint.h>
#include <stddef.h>

#define VIRTIO_BLK_MODERN  0x1042u
#define VIRTIO_BLK_LEGACY  0x1001u

/* Request types (§5.2.6). */
#define VIRTIO_BLK_T_IN    0u   /* read: device → memory */
#define VIRTIO_BLK_T_OUT   1u   /* write: memory → device */
#define VIRTIO_BLK_T_FLUSH 4u
#define VIRTIO_BLK_F_SIZE_MAX (1u << 1)
#define VIRTIO_BLK_F_FLUSH (1u << 9)

/* Status byte values. */
#define VIRTIO_BLK_S_OK    0u
#define VIRTIO_BLK_S_IOERR 1u

#define VBLK_SECTOR        512u
#define VBLK_BOUNCE_PAGES  32u /* one maximum ext2 read run */
#define VBLK_POLL_BUDGET   100000000u

typedef struct __attribute__((packed)) {
    uint32_t type;
    uint32_t reserved;
    uint64_t sector;
} virtio_blk_req_hdr_t;

static virtio_dev_t s_blk_dev;
static virtq_t      s_blk_vq;
static blkdev_t     s_blk;

/* Header + status share one DMA page: header at offset 0, status at offset 16. */
static uintptr_t s_hdr_va;
static uint64_t  s_hdr_pa;

static uintptr_t s_data_va;
static uint64_t  s_data_pa;
static uint32_t  s_max_sectors;

/* Prefer a whole run. Low-memory machines can fall back to a single page.
 * The bound applies to the descriptor, including a partial last page. */
static int vblk_alloc_data(uint32_t limit)
{
    uint32_t pages = (limit + PAGE_SIZE - 1) / PAGE_SIZE;
    while (pages > 1) {
        uint64_t pa = pmm_alloc_contig_low(pages);
        if (pa) {
            void *buf = kva_map_phys_pages(pa, pages);
            if (buf) {
                __builtin_memset(buf, 0, pages * PAGE_SIZE);
                s_data_pa = pa;
                s_data_va = (uintptr_t)buf;
                if (limit > pages * PAGE_SIZE) limit = pages * PAGE_SIZE;
                s_max_sectors = limit / VBLK_SECTOR;
                return 0;
            }
            for (uint32_t i = 0; i < pages; i++)
                pmm_free_page(pa + i * PAGE_SIZE);
            break;
        }
        pages /= 2;
    }
    s_max_sectors = (limit < PAGE_SIZE ? limit : PAGE_SIZE) / VBLK_SECTOR;
    return virtio_alloc_dma_page(&s_data_pa, &s_data_va);
}

/* Submit one request and wait. FLUSH has no data descriptor.
 * Returns 0 on success, -1 on error. Caller holds s_blk_vq.lock. */
static int
vblk_xfer_locked(uint64_t sector, uint32_t nsec, uint32_t type)
{
    if ((nsec == 0) != (type == VIRTIO_BLK_T_FLUSH) || nsec > s_max_sectors)
        return -1;
    uint32_t nbytes = nsec * VBLK_SECTOR;

    virtio_blk_req_hdr_t *hdr = (virtio_blk_req_hdr_t *)s_hdr_va;
    hdr->type     = type;
    hdr->reserved = 0;
    hdr->sector   = sector;

    volatile uint8_t *status = (volatile uint8_t *)(s_hdr_va + 16);
    *status = 0xFFu;   /* device overwrites with 0/1/2 */

    virtq_buf_t segs[3];
    int n = 0;
    segs[n].phys = s_hdr_pa;            segs[n].len = 16;  segs[n].write = 0; n++;

    if (nbytes) {
        segs[n].phys  = s_data_pa;
        segs[n].len   = nbytes;
        segs[n].write = type == VIRTIO_BLK_T_IN;
        n++;
    }
    segs[n].phys = s_hdr_pa + 16;       segs[n].len = 1;   segs[n].write = 1; n++;

    uint16_t head;
    if (virtq_publish_chain(&s_blk_vq, segs, n, &head) < 0)
        return -1;
    virtq_notify(&s_blk_vq);

    uint16_t cid = 0;
    uint32_t len = 0;
    int      done = 0;
    uint32_t budget;
    for (budget = 0; budget < VBLK_POLL_BUDGET; budget++) {
        if (virtq_poll_used(&s_blk_vq, &cid, &len)) {
            if (cid != head) return -1;
            virtq_free_chain(&s_blk_vq, cid);
            done = 1;
            break;
        }
        arch_pause();
    }
    if (!done) {
        printk("[BLK] WARN: virtio-blk request timed out (sector=%u)\n",
               (uint32_t)sector);
        return -1;
    }
    /* Never copy stale bytes on a short device completion. */
    if (*status != VIRTIO_BLK_S_OK ||
        len != (type == VIRTIO_BLK_T_IN ? nbytes + 1 : 1))
        return -1;
    return 0;
}

static int
virtio_blk_read(blkdev_t *dev, uint64_t lba, uint32_t count, void *buf)
{
    /* Range-check against the device (audit M9). This driver used to ignore
     * `dev` entirely and forward whatever LBA it was handed to the hardware —
     * NVMe has this check in nvme_io_validate, virtio-blk and AHCI did not.
     * Overflow-safe form: no lba+count that could wrap. */
    if (dev && dev->block_count &&
        (lba >= dev->block_count || count > dev->block_count - lba))
        return -1;
    if (count == 0)
        return 0;
    uint8_t *out = (uint8_t *)buf;

    while (count > 0) {
        uint32_t chunk = count < s_max_sectors ? count : s_max_sectors;

        irqflags_t fl = spin_lock_irqsave(&s_blk_vq.lock);
        int rc = vblk_xfer_locked(lba, chunk, VIRTIO_BLK_T_IN);
        if (rc == 0)
            __builtin_memcpy(out, (void *)s_data_va, chunk * VBLK_SECTOR);
        spin_unlock_irqrestore(&s_blk_vq.lock, fl);
        if (rc < 0)
            return -1;

        out   += chunk * VBLK_SECTOR;
        lba   += chunk;
        count -= chunk;
    }
    return 0;
}

static int
virtio_blk_write(blkdev_t *dev, uint64_t lba, uint32_t count, const void *buf)
{
    /* Range-check against the device (audit M9). This driver used to ignore
     * `dev` entirely and forward whatever LBA it was handed to the hardware —
     * NVMe has this check in nvme_io_validate, virtio-blk and AHCI did not.
     * Overflow-safe form: no lba+count that could wrap. */
    if (dev && dev->block_count &&
        (lba >= dev->block_count || count > dev->block_count - lba))
        return -1;
    if (count == 0)
        return 0;
    const uint8_t *in = (const uint8_t *)buf;

    while (count > 0) {
        uint32_t chunk = count < s_max_sectors ? count : s_max_sectors;

        irqflags_t fl = spin_lock_irqsave(&s_blk_vq.lock);
        __builtin_memcpy((void *)s_data_va, in, chunk * VBLK_SECTOR);
        int rc = vblk_xfer_locked(lba, chunk, VIRTIO_BLK_T_OUT);
        spin_unlock_irqrestore(&s_blk_vq.lock, fl);
        if (rc < 0)
            return -1;

        in    += chunk * VBLK_SECTOR;
        lba   += chunk;
        count -= chunk;
    }
    return 0;
}

static int virtio_blk_flush(blkdev_t *dev)
{
    (void)dev;
    irqflags_t fl = spin_lock_irqsave(&s_blk_vq.lock);
    int rc = vblk_xfer_locked(0, 0, VIRTIO_BLK_T_FLUSH);
    spin_unlock_irqrestore(&s_blk_vq.lock, fl);
    return rc;
}

void
virtio_blk_init(void)
{
    if (virtio_find(VIRTIO_BLK_MODERN, VIRTIO_BLK_LEGACY, &s_blk_dev) < 0)
        return;  /* silent: no virtio-blk present */

    virtio_reset(&s_blk_dev);
    if (virtio_negotiate_optional(&s_blk_dev, VIRTIO_BLK_F_FLUSH,
                                  VIRTIO_BLK_F_SIZE_MAX) < 0)
        return;
    if (virtio_setup_queue(&s_blk_dev, 0, &s_blk_vq) < 0) {
        virtio_fail(&s_blk_dev);
        return;
    }

    /* The PCI transport maps a single config page. Read only negotiated
     * fields that fit there, even with a nonzero capability offset. */
    uint32_t size_max = VBLK_BOUNCE_PAGES * PAGE_SIZE;
    int has_limit = (s_blk_dev.features & VIRTIO_BLK_F_SIZE_MAX) != 0;
    if (!s_blk_dev.devcfg ||
        ((uintptr_t)s_blk_dev.devcfg & (PAGE_SIZE - 1)) > PAGE_SIZE - (has_limit ? 12u : 8u)) {
        virtio_fail(&s_blk_dev);
        return;
    }
    if (has_limit) {
        uint32_t max = 0;
        for (unsigned i = 0; i < 4; i++)
            max |= (uint32_t)s_blk_dev.devcfg[8 + i] << (8 * i);
        if (max < size_max) size_max = max;
    }
    /* Capacity in 512-byte sectors: device-config le64 at offset 0 (§5.2.4). */
    uint64_t capacity = 0;
    int i;
    for (i = 0; i < 8; i++)
        capacity |= (uint64_t)s_blk_dev.devcfg[i] << (8 * i);

    if (size_max < VBLK_SECTOR ||
        virtio_alloc_dma_page(&s_hdr_pa, &s_hdr_va) < 0 ||
        vblk_alloc_data(size_max) < 0) {
        virtio_fail(&s_blk_dev);
        return;
    }

    virtio_driver_ok(&s_blk_dev);

    s_blk.name[0]='v'; s_blk.name[1]='b'; s_blk.name[2]='l';
    s_blk.name[3]='k'; s_blk.name[4]='0'; s_blk.name[5]='\0';
    s_blk.block_count = capacity;
    s_blk.block_size  = VBLK_SECTOR;
    s_blk.lba_offset  = 0;
    s_blk.read        = virtio_blk_read;
    s_blk.write       = virtio_blk_write;
    if (s_blk_dev.features & VIRTIO_BLK_F_FLUSH)
        s_blk.flush = virtio_blk_flush;
    s_blk.priv        = &s_blk_dev;
    blkdev_register(&s_blk);

    printk("[BLK] OK: virtio-blk vblk0 %u sectors\n", (uint32_t)capacity);
}
