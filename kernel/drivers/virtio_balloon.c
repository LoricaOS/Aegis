/* virtio_balloon.c — virtio 1.0 memory balloon, on the shared virtio core
 *
 * The host sets a target balloon size (config.num_pages); the guest "inflates"
 * by handing pages back (posting their PFNs on the inflate queue) so the host
 * can reclaim them, or "deflates" to take pages back. Enables memory overcommit
 * for cloud/VM hosts.
 *
 * The BSP's 100 Hz timer poll is the sole queue user. Each tick can retire
 * one batch and post the next, but never waits for the device.
 *
 * References: VIRTIO v1.0 §5.5 Memory Balloon Device.
 */
#include "virtio.h"
#include "pmm.h"
#include "printk.h"
#include <stddef.h>
#include <stdint.h>

#define VIRTIO_BALLOON_MODERN  0x1045u
#define VIRTIO_BALLOON_LEGACY  0x1002u

#define BALLOON_PFN_SHIFT      12u
#define BALLOON_BATCH          256u                 /* pages per request */
#define BALLOON_MAX_PAGES      16384u               /* cap: 64 MiB tracked */

static virtio_dev_t s_dev;
static virtq_t      s_inflateq, s_deflateq;
static int          s_active;

static uintptr_t s_pfn_va;       /* le32 PFN array buffer (one page) */
static uint64_t  s_pfn_pa;
static uint64_t  s_given[BALLOON_MAX_PAGES];   /* phys we've handed to the host */
static uint32_t  s_actual;       /* pages currently inflated */
static uint32_t  s_capped;       /* logged the cap-hit once */
/* Both queues share a single DMA buffer. Until the matching completion,
 * keep it and all pages in the batch pinned, even if the target changes. */
static virtq_t  *s_pending;
static uint16_t  s_head;
static uint32_t  s_count;

static inline uint32_t cfg_num_pages(void) { return *(volatile uint32_t *)(s_dev.devcfg + 0); }
static inline void     cfg_set_actual(uint32_t a) { *(volatile uint32_t *)(s_dev.devcfg + 4) = a; }

/* Failure means the device never saw the request. */
static int
balloon_submit(virtq_t *vq, uint32_t n)
{
    virtq_buf_t seg = { s_pfn_pa, n * 4u, 0 };   /* device reads the PFN list */
    if (virtq_publish_chain(vq, &seg, 1, &s_head) < 0)
        return -1;
    s_pending = vq;
    s_count = n;
    virtq_notify(vq);
    return 0;
}

void
virtio_balloon_poll(void)
{
    if (!s_active)
        return;

    if (s_pending) {
        uint16_t cid;
        uint32_t len;
        if (!virtq_poll_used(s_pending, &cid, &len) || cid != s_head)
            return;
        virtq_free_chain(s_pending, s_head);
        if (s_pending == &s_inflateq) {
            s_actual += s_count;
        } else {
            for (uint32_t i = 0; i < s_count; i++)
                pmm_free_page(s_given[--s_actual]);
        }
        cfg_set_actual(s_actual);
        s_pending = NULL;
    }

    uint32_t target = cfg_num_pages();
    if (target > BALLOON_MAX_PAGES) {
        if (!s_capped) {
            printk("[BALLOON] WARN: target %u pages exceeds cap %u\n",
                   target, (unsigned)BALLOON_MAX_PAGES);
            s_capped = 1;
        }
        target = BALLOON_MAX_PAGES;
    }

    if (target > s_actual) {
        /* Inflate one batch: allocate pages, hand their PFNs to the host. */
        uint32_t want = target - s_actual;
        if (want > BALLOON_BATCH) want = BALLOON_BATCH;
        volatile uint32_t *pfns = (volatile uint32_t *)s_pfn_va;
        uint32_t got = 0;
        for (uint32_t i = 0; i < want; i++) {
            uint64_t pa = pmm_alloc_page();
            if (pa == 0) break;
            s_given[s_actual + got] = pa;
            pfns[got] = (uint32_t)(pa >> BALLOON_PFN_SHIFT);
            got++;
        }
        if (got > 0 && balloon_submit(&s_inflateq, got) < 0) {
            /* Submit failed — return any pages we grabbed. */
            for (uint32_t i = 0; i < got; i++)
                pmm_free_page(s_given[s_actual + i]);
        }
    } else if (target < s_actual) {
        /* Deflate one batch: hand PFNs back and reclaim the pages. */
        uint32_t give = s_actual - target;
        if (give > BALLOON_BATCH) give = BALLOON_BATCH;
        volatile uint32_t *pfns = (volatile uint32_t *)s_pfn_va;
        for (uint32_t i = 0; i < give; i++)
            pfns[i] = (uint32_t)(s_given[s_actual - 1u - i] >> BALLOON_PFN_SHIFT);
        (void)balloon_submit(&s_deflateq, give);
    }
}

void
virtio_balloon_init(void)
{
    if (virtio_find(VIRTIO_BALLOON_MODERN, VIRTIO_BALLOON_LEGACY, &s_dev) < 0)
        return;

    virtio_reset(&s_dev);
    if (virtio_negotiate(&s_dev, 0) < 0)   /* no stats/free-page-hint features */
        return;
    if (virtio_setup_queue(&s_dev, 0, &s_inflateq) < 0 ||
        virtio_setup_queue(&s_dev, 1, &s_deflateq) < 0 ||
        virtio_alloc_dma_page(&s_pfn_pa, &s_pfn_va) < 0) {
        virtio_fail(&s_dev);
        return;
    }
    s_actual = 0;
    s_pending = NULL;
    virtio_driver_ok(&s_dev);
    s_active = 1;
    printk("[BALLOON] OK: virtio-balloon ready\n");
}
