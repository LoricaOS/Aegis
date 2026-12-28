/* virtio_gpu.c — virtio 1.0 GPU, 2D scanout, on the shared virtio core
 *
 * Brings up scanout 0 with a guest-backed BGRX framebuffer and runs the full 2D
 * pipeline. The framebuffer is virtually contiguous in KVA (easy to draw into)
 * and physically scattered <4GB pages bound to the host resource via
 * ATTACH_BACKING — virtio's native scatter-gather, so no contiguous allocator.
 *
 * Command model (§5.7): control commands use [request (OUT) | response (IN)].
 * Cursor moves use an independent queue and never transfer framebuffer data.
 * Boot is single-threaded. At runtime the compositor waits with IRQs enabled
 * and owns the control queue for the whole frame.
 *
 * This is the GPU/OpenCL program's foundation; 3D/virgl + compute build on it.
 *
 * References: VIRTIO v1.0 §5.7 GPU Device; Linux include/uapi/linux/virtio_gpu.h
 */
#include "virtio_gpu.h"
#include "virtio.h"
#include "fb.h"      /* FB_MAX_WIDTH / FB_MAX_HEIGHT — shared geometry bounds */
#include "arch.h"
#include "kva.h"
#include "printk.h"
#include "spinlock.h"
#include <stdint.h>
#include <stddef.h>

#define VIRTIO_GPU_MODERN  0x1050u

/* Control and cursor queue command + response types (§5.7.6). */
#define VIRTIO_GPU_CMD_GET_DISPLAY_INFO       0x0100u
#define VIRTIO_GPU_CMD_RESOURCE_CREATE_2D     0x0101u
#define VIRTIO_GPU_CMD_SET_SCANOUT            0x0103u
#define VIRTIO_GPU_CMD_RESOURCE_FLUSH         0x0104u
#define VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D    0x0105u
#define VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING 0x0106u
#define VIRTIO_GPU_CMD_UPDATE_CURSOR          0x0300u
#define VIRTIO_GPU_CMD_MOVE_CURSOR            0x0301u
#define VIRTIO_GPU_RESP_OK_NODATA             0x1100u
#define VIRTIO_GPU_RESP_OK_DISPLAY_INFO       0x1101u

#define VIRTIO_GPU_FLAG_FENCE                 1u
#define VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM      1u
#define VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM      2u
#define VIRTIO_GPU_MAX_SCANOUTS               16u
#define GPU_RESOURCE_ID                       1u
#define GPU_BACK_ID                           3u
#define GPU_CURSOR_ID                         2u
#define GPU_CURSOR_SIZE                       64u
#define GPU_CURSOR_PAGES  (GPU_CURSOR_SIZE * GPU_CURSOR_SIZE * 4u / 4096u)

/* Cap the backing at 1920×1080×4 = 2025 pages; covers 1080p. */
#define GPU_MAX_FB_PAGES   2160u
#define GPU_TIMEOUT_NS     100000000ull  /* 100 ms per command */
#define GPU_POLL_LIMIT     1000000u      /* backstop if the boot clock stalls */

typedef struct __attribute__((packed)) {
    uint32_t type;
    uint32_t flags;
    uint64_t fence_id;
    uint32_t ctx_id;
    uint32_t padding;
} virtio_gpu_ctrl_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t x, y, width, height;
} virtio_gpu_rect_t;

typedef struct __attribute__((packed)) {
    virtio_gpu_ctrl_hdr_t hdr;
    struct {
        virtio_gpu_rect_t r;
        uint32_t enabled;
        uint32_t flags;
    } pmodes[VIRTIO_GPU_MAX_SCANOUTS];
} virtio_gpu_resp_display_info_t;

typedef struct __attribute__((packed)) {
    virtio_gpu_ctrl_hdr_t hdr;
    uint32_t resource_id;
    uint32_t format;
    uint32_t width;
    uint32_t height;
} virtio_gpu_resource_create_2d_t;

typedef struct __attribute__((packed)) {
    uint64_t addr;
    uint32_t length;
    uint32_t padding;
} virtio_gpu_mem_entry_t;

typedef struct __attribute__((packed)) {
    virtio_gpu_ctrl_hdr_t hdr;
    uint32_t resource_id;
    uint32_t nr_entries;
} virtio_gpu_attach_backing_t;   /* followed by nr_entries mem entries */

typedef struct __attribute__((packed)) {
    virtio_gpu_ctrl_hdr_t hdr;
    virtio_gpu_rect_t r;
    uint32_t scanout_id;
    uint32_t resource_id;
} virtio_gpu_set_scanout_t;

typedef struct __attribute__((packed)) {
    virtio_gpu_ctrl_hdr_t hdr;
    virtio_gpu_rect_t r;
    uint64_t offset;
    uint32_t resource_id;
    uint32_t padding;
} virtio_gpu_transfer_to_host_2d_t;

typedef struct __attribute__((packed)) {
    virtio_gpu_ctrl_hdr_t hdr;
    virtio_gpu_rect_t r;
    uint32_t resource_id;
    uint32_t padding;
} virtio_gpu_resource_flush_t;

typedef struct __attribute__((packed)) {
    virtio_gpu_ctrl_hdr_t hdr;
    uint32_t scanout_id, x, y, pos_padding;
    uint32_t resource_id, hot_x, hot_y, padding;
} virtio_gpu_update_cursor_t;

static virtio_dev_t s_gpu;
static virtq_t      s_ctrlq;
static virtq_t      s_cursorq;
/* One outstanding chain per queue. VIRTQ_SIZE is never a descriptor id. */
static uint16_t     s_head[2] = { VIRTQ_SIZE, VIRTQ_SIZE };

static uintptr_t s_cmd_va;   /* request scratch (one page) */
static uint64_t  s_cmd_pa;
static uintptr_t s_resp_va;  /* response scratch (one page) */
static uint64_t  s_resp_pa;
static uintptr_t s_ent_va;   /* mem-entry array (multi-page) */

static uint8_t  *s_fb;       /* KVA-contiguous BGRX framebuffer */
static uint32_t  s_fb_w, s_fb_h, s_fb_pitch, s_fb_pages;
static int       s_active;
static int       s_scanout_pending;  /* protected by s_ctrlq.lock after boot */

/* Protected by s_cursorq.lock. The request page follows the image pages. */
static uint32_t (*s_cursor_pixels)[GPU_CURSOR_SIZE];
static virtio_gpu_update_cursor_t *s_cursor_cmd;
static virtq_buf_t s_cursor_buf;
static int       s_cursor_visible;
static uint64_t  s_cursor_fence;

/* A timeout does not revoke the device's access to the DMA pages. Reuse
 * them only after the device returns the exact chain we handed it. */
static int
gpu_reap(virtq_t *q)
{
    uint16_t head = s_head[q->index];
    if (head == VIRTQ_SIZE)
        return 1;
    uint16_t cid;
    uint32_t len;
    if (!virtq_poll_used(q, &cid, &len) || cid != head)
        return 0;
    virtq_free_chain(q, head);
    s_head[q->index] = VIRTQ_SIZE;
    if (q == &s_cursorq)
        s_cursor_visible = s_cursor_cmd->resource_id != 0;
    return 1;
}

/* The caller exclusively owns the queue and scratch pages from staging
 * through response consumption. */
static int
gpu_submit(virtq_t *q, const virtq_buf_t *segs, int nseg)
{
    if (virtq_publish_chain(q, segs, nseg, &s_head[q->index]) < 0)
        return 0;
    virtq_notify(q);

    uint64_t start = arch_clock_mono_ns();
    for (uint32_t i = 0; i < GPU_POLL_LIMIT; i++) {
        if (gpu_reap(q))
            return 1;
        if (arch_clock_mono_ns() - start >= GPU_TIMEOUT_NS)
            break;
        arch_pause();
    }
    printk("[GPU] WARN: queue %u timeout, waiting for late completion\n", q->index);
    return 0;
}

static uint32_t
gpu_exec(const virtq_buf_t *segs, int nseg)
{
    volatile virtio_gpu_ctrl_hdr_t *resp = (void *)s_resp_va;
    /* A short response must never inherit an old success or fence id. */
    __builtin_memset((void *)s_resp_va, 0, sizeof(*resp));
    return gpu_submit(&s_ctrlq, segs, nseg) ? resp->type : 0;
}

/* Simple [request | response] command: request already staged at s_cmd_va. */
static uint32_t
gpu_cmd(uint32_t req_len, uint32_t resp_len)
{
    virtq_buf_t segs[2];
    segs[0].phys = s_cmd_pa;  segs[0].len = req_len;  segs[0].write = 0;
    segs[1].phys = s_resp_pa; segs[1].len = resp_len; segs[1].write = 1;
    return gpu_exec(segs, 2);
}

static uint64_t gpu_present(const struct fb_rect *rects, unsigned count);

/* All resources share the scatter list under the control queue lock. */
static int
gpu_create_2d(uint32_t id, uint32_t format, uint32_t w, uint32_t h,
              void *pixels, uint32_t pages)
{
    virtio_gpu_resource_create_2d_t *c2 = (void *)s_cmd_va;
    __builtin_memset(c2, 0, sizeof(*c2));
    c2->hdr.type    = VIRTIO_GPU_CMD_RESOURCE_CREATE_2D;
    c2->resource_id = id;
    c2->format      = format;
    c2->width       = w;
    c2->height      = h;
    if (gpu_cmd(sizeof(*c2), sizeof(virtio_gpu_ctrl_hdr_t)) !=
        VIRTIO_GPU_RESP_OK_NODATA)
        return 0;

    virtio_gpu_mem_entry_t *ents = (void *)s_ent_va;
    for (uint32_t i = 0; i < pages; i++) {
        ents[i].addr    = kva_page_phys((uint8_t *)pixels + (uint64_t)i * 4096u);
        ents[i].length  = 4096u;
        ents[i].padding = 0;
    }

    /* ATTACH_BACKING: header (OUT), scattered entry pages (OUT), reply (IN). */
    virtio_gpu_attach_backing_t *ab = (void *)s_cmd_va;
    __builtin_memset(ab, 0, sizeof(*ab));
    ab->hdr.type    = VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING;
    ab->resource_id = id;
    ab->nr_entries  = pages;

    virtq_buf_t segs[2 + (GPU_MAX_FB_PAGES * sizeof(*ents) + 4095u) / 4096u];
    int n = 0;
    segs[n++] = (virtq_buf_t){ s_cmd_pa, sizeof(*ab), 0 };
    uint32_t remaining = pages * (uint32_t)sizeof(*ents);
    for (uintptr_t va = s_ent_va; remaining; va += 4096u) {
        uint32_t len = remaining < 4096u ? remaining : 4096u;
        segs[n++] = (virtq_buf_t){ kva_page_phys((void *)va), len, 0 };
        remaining -= len;
    }
    segs[n++] = (virtq_buf_t){ s_resp_pa, sizeof(virtio_gpu_ctrl_hdr_t), 1 };
    return gpu_exec(segs, n) == VIRTIO_GPU_RESP_OK_NODATA;
}

static int
gpu_cursor_upload(const struct fb_cursor_image *image)
{
    /* Called with both queues locked and cursorq idle. A late control
     * completion must return before touching the image or request pages. */
    if (!gpu_reap(&s_ctrlq))
        return 0;

    if (!s_cursor_pixels) {
        s_cursor_pixels = kva_alloc_pages_low(GPU_CURSOR_PAGES + 1u);
        if (!s_cursor_pixels)
            return 0;
        __builtin_memset(s_cursor_pixels, 0, GPU_CURSOR_PAGES * 4096u);
        if (!gpu_create_2d(GPU_CURSOR_ID, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
                           GPU_CURSOR_SIZE, GPU_CURSOR_SIZE,
                           s_cursor_pixels, GPU_CURSOR_PAGES))
            return 0;
        s_cursor_cmd = (void *)(s_cursor_pixels + GPU_CURSOR_SIZE);
        s_cursor_buf = (virtq_buf_t){ kva_page_phys(s_cursor_cmd), sizeof(*s_cursor_cmd), 0 };
    }
    /* A partially created resource may still be device-owned. Keep its
     * pages pinned and leave the compositor on its software cursor. */
    if (!s_cursor_cmd)
        return 0;

    /* Native ARGB is BGRA in memory. Only overwrite the 16x20 sprite,
     * leaving the rest of the 64x64 resource permanently transparent. */
    for (unsigned i = 0; i < sizeof(image->pixels) / sizeof(image->pixels[0]); i++)
        __builtin_memcpy(s_cursor_pixels[i], image->pixels[i], sizeof(image->pixels[i]));

    /* Fence the upload before referring to the resource on another queue. */
    virtio_gpu_transfer_to_host_2d_t *t = (void *)s_cmd_va;
    __builtin_memset(t, 0, sizeof(*t));
    t->hdr.type     = VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D;
    t->hdr.flags    = VIRTIO_GPU_FLAG_FENCE;
    t->hdr.fence_id = ++s_cursor_fence;
    t->resource_id  = GPU_CURSOR_ID;
    t->r.width      = GPU_CURSOR_SIZE;
    t->r.height     = GPU_CURSOR_SIZE;
    volatile virtio_gpu_ctrl_hdr_t *resp = (void *)s_resp_va;
    return gpu_cmd(sizeof(*t), sizeof(*resp)) == VIRTIO_GPU_RESP_OK_NODATA &&
           (resp->flags & VIRTIO_GPU_FLAG_FENCE) && resp->fence_id == s_cursor_fence;
}

int
virtio_gpu_cursor(uint32_t op, uint32_t x, uint32_t y,
                  const struct fb_cursor_image *image)
{
    if (!s_active || !s_cursorq.size || op > FB_CURSOR_UPDATE)
        return 0;
    if (op != FB_CURSOR_HIDE && (x >= s_fb_w || y >= s_fb_h))
        return 0;
    if (op == FB_CURSOR_UPDATE && (!image || image->hot_x >= 16 || image->hot_y >= 20))
        return 0;

    /* Like presentation, this runs in task context and can be preempted.
     * Only uploads need both locks, always cursorq then controlq. */
    irqflags_t flags = arch_irq_save();
    arch_enable_irq();
    spin_lock(&s_cursorq.lock);
    int ok = 0;
    if (!gpu_reap(&s_cursorq))
        goto out;
    if (op == FB_CURSOR_UPDATE) {
        spin_lock(&s_ctrlq.lock);
        int uploaded = gpu_cursor_upload(image);
        spin_unlock(&s_ctrlq.lock);
        if (!uploaded)
            goto out;
    } else if (!s_cursor_visible) {
        ok = op == FB_CURSOR_HIDE;
        goto out;
    }

    /* QEMU consumes one OUT descriptor and returns the chain with zero
     * bytes written. MOVE keeps the resource id for host visibility. */
    virtio_gpu_update_cursor_t *c = s_cursor_cmd;
    __builtin_memset(c, 0, sizeof(*c));
    c->hdr.type = op == FB_CURSOR_MOVE ? VIRTIO_GPU_CMD_MOVE_CURSOR
                                       : VIRTIO_GPU_CMD_UPDATE_CURSOR;
    if (op != FB_CURSOR_HIDE) {
        c->resource_id = GPU_CURSOR_ID;
        c->x = x;
        c->y = y;
    }
    if (op == FB_CURSOR_UPDATE) {
        c->hot_x = image->hot_x;
        c->hot_y = image->hot_y;
    }
    ok = gpu_submit(&s_cursorq, &s_cursor_buf, 1);
out:
    spin_unlock(&s_cursorq.lock);
    arch_irq_restore(flags);
    return ok;
}

static int
gpu_set_scanout(uint32_t id)
{
    virtio_gpu_set_scanout_t *ss = (virtio_gpu_set_scanout_t *)s_cmd_va;
    __builtin_memset(ss, 0, sizeof(*ss));
    ss->hdr.type     = VIRTIO_GPU_CMD_SET_SCANOUT;
    ss->r.width      = s_fb_w;
    ss->r.height     = s_fb_h;
    ss->scanout_id   = 0;
    ss->resource_id  = id;
    return gpu_cmd(sizeof(*ss), sizeof(virtio_gpu_ctrl_hdr_t)) ==
           VIRTIO_GPU_RESP_OK_NODATA;
}

void
virtio_gpu_init(int defer_scanout)
{
    if (virtio_find(VIRTIO_GPU_MODERN, 0, &s_gpu) < 0)
        return;  /* silent: no virtio-gpu present */

    virtio_reset(&s_gpu);
    if (virtio_negotiate(&s_gpu, 0) < 0)   /* no optional features needed */
        return;
    if (virtio_setup_queue(&s_gpu, 0, &s_ctrlq) < 0) {  /* controlq */
        virtio_fail(&s_gpu);
        return;
    }
    /* Queue setup leaves size zero on failure. Keep 2D scanout usable. */
    (void)virtio_setup_queue(&s_gpu, 1, &s_cursorq);
    virtio_driver_ok(&s_gpu);

    if (virtio_alloc_dma_page(&s_cmd_pa, &s_cmd_va) < 0 ||
        virtio_alloc_dma_page(&s_resp_pa, &s_resp_va) < 0)
        return;

    /* 1. GET_DISPLAY_INFO → scanout 0 geometry. */
    virtio_gpu_ctrl_hdr_t *h = (virtio_gpu_ctrl_hdr_t *)s_cmd_va;
    __builtin_memset(h, 0, sizeof(*h));
    h->type = VIRTIO_GPU_CMD_GET_DISPLAY_INFO;
    if (gpu_cmd(sizeof(*h), sizeof(virtio_gpu_resp_display_info_t)) !=
        VIRTIO_GPU_RESP_OK_DISPLAY_INFO)
        return;
    volatile virtio_gpu_resp_display_info_t *di =
        (volatile virtio_gpu_resp_display_info_t *)s_resp_va;
    uint32_t w   = di->pmodes[0].r.width;
    uint32_t hgt = di->pmodes[0].r.height;

    /* `w` and `hgt` are whatever the DEVICE answered GET_DISPLAY_INFO with, so
     * they are attacker-controlled under a hostile hypervisor. This used to be
     *
     *     uint32_t pages = (w * hgt * 4u + 4095u) / 4096u;
     *     if (pages > GPU_MAX_FB_PAGES) { w = 1024; hgt = 768; ... }
     *
     * — all of it uint32. A geometry whose w*hgt*4 wraps 32 bits yields a SMALL
     * page count, which passes the clamp; and because it passes, the clamp never
     * rewrites w/hgt. The huge declared geometry is then stored into
     * s_fb_w/s_fb_h/s_fb_pitch below while the allocation is the wrapped size,
     * and the test-pattern loop walks `hgt` rows of `s_fb_pitch` bytes over it.
     * Measured: w=0x100000, h=1025 allocates 4 MiB and writes 4.29 GiB.
     *
     * Fixed the way drivers/fb.c already does it for bootloader-supplied
     * geometry — bound each dimension against an explicit maximum FIRST, then
     * compute the extent in 64-bit so it cannot wrap. Sharing fb.h's limits
     * keeps the two paths from drifting. Any failure lands in ONE branch that
     * rewrites w, hgt and pages together, so they can no longer disagree.
     * (audit 2026-08-01 C-4 / A6-C1 / A3-I2.) */
    uint64_t fb_bytes = (uint64_t)w * (uint64_t)hgt * 4ull;
    uint64_t pages64  = (fb_bytes + 4095ull) / 4096ull;
    if (w == 0 || hgt == 0 ||
        w > FB_MAX_WIDTH || hgt > FB_MAX_HEIGHT ||
        pages64 > (uint64_t)GPU_MAX_FB_PAGES) {
        /* Implausible, degenerate, or larger than we can back — use the safe
         * default. Recompute from the SAME variables the caller will use. */
        w = 1024; hgt = 768;
        fb_bytes = (uint64_t)w * (uint64_t)hgt * 4ull;
        pages64  = (fb_bytes + 4095ull) / 4096ull;
    }
    uint32_t pages = (uint32_t)pages64;   /* <= GPU_MAX_FB_PAGES by construction */

    /* 2. Allocate the framebuffer and the scatter list for ATTACH_BACKING.
     * Even a one-page list has room for all four cursor backing entries. */
    s_fb = kva_alloc_pages_low(pages);
    if (!s_fb)
        return;
    __builtin_memset(s_fb, 0, (uint64_t)pages * 4096u);
    s_fb_w = w; s_fb_h = hgt; s_fb_pitch = w * 4u; s_fb_pages = pages;

    s_ent_va = (uintptr_t)kva_alloc_pages_low(
        (pages * sizeof(virtio_gpu_mem_entry_t) + 4095u) / 4096u);
    if (!s_ent_va)
        return;

    /* 3. Create the scanout resource and bind the scattered backing. */
    if (!gpu_create_2d(GPU_RESOURCE_ID, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
                       w, hgt, s_fb, pages))
        return;

    /* Keep the boot framebuffer (including any unlock prompt) visible.
     * The compositor can already map the backing and draw its first frame. */
    if (defer_scanout) {
        s_scanout_pending = 1;
        s_active = 1;
        printk("[GPU] OK: virtio-gpu %ux%u scanout deferred (%u pages backing)\n",
               w, hgt, pages);
        return;
    }

    /* 4. SET_SCANOUT — bind scanout 0 to the resource. */
    if (!gpu_set_scanout(GPU_RESOURCE_ID))
        return;

    /* 5. Test pattern: a diagonal RGB gradient (BGRX little-endian = 0xXXRRGGBB). */
    uint32_t x, y;
    for (y = 0; y < hgt; y++) {
        uint32_t *row = (uint32_t *)(s_fb + (uint64_t)y * s_fb_pitch);
        for (x = 0; x < w; x++) {
            uint8_t r = (uint8_t)(x * 255u / (w ? w : 1));
            uint8_t g = (uint8_t)(y * 255u / (hgt ? hgt : 1));
            uint8_t b = (uint8_t)((x + y) * 255u / ((w + hgt) ? (w + hgt) : 1));
            row[x] = ((uint32_t)r << 16) | ((uint32_t)g << 8) | b;
        }
    }
    /* Stay in the boot IRQ state until the scheduler is ready. */
    if (!gpu_present(NULL, 0))
        return;
    s_active = 1;

    printk("[GPU] OK: virtio-gpu %ux%u scanout 0 (%u pages backing)\n",
           w, hgt, pages);
}

/* Both host surfaces read from the same guest staging buffer. A partial
 * update belongs to the current front surface. Only a complete repaint may
 * replace it, so an old back surface can never resurrect stale pixels. */
static uint32_t s_front = GPU_RESOURCE_ID;
static int s_double_buffer; /* 0 untried, 1 available, -1 single surface */

static int
gpu_update(uint32_t id, const struct fb_rect *r)
{
    virtio_gpu_transfer_to_host_2d_t *t = (void *)s_cmd_va;
    __builtin_memset(t, 0, sizeof(*t));
    t->hdr.type = VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D;
    t->r = (virtio_gpu_rect_t){r->x, r->y, r->w, r->h};
    t->offset = (uint64_t)r->y * s_fb_pitch + r->x * 4u;
    t->resource_id = id;
    if (gpu_cmd(sizeof(*t), sizeof(virtio_gpu_ctrl_hdr_t)) != VIRTIO_GPU_RESP_OK_NODATA)
        return 0;

    if (s_scanout_pending || id != s_front) {
        if (!gpu_set_scanout(id)) {
            /* A late bind could still become visible. Explicitly rebind
             * the known surface on the next successful full transfer. */
            s_scanout_pending = 1;
            if (id != s_front) s_double_buffer = -1;
            return 0;
        }
        s_front = id;
        s_scanout_pending = 0;
    }

    virtio_gpu_resource_flush_t *f = (void *)s_cmd_va;
    __builtin_memset(f, 0, sizeof(*f));
    f->hdr.type = VIRTIO_GPU_CMD_RESOURCE_FLUSH;
    f->r = (virtio_gpu_rect_t){r->x, r->y, r->w, r->h};
    f->resource_id = id;
    return gpu_cmd(sizeof(*f), sizeof(virtio_gpu_ctrl_hdr_t)) == VIRTIO_GPU_RESP_OK_NODATA;
}

static uint64_t
gpu_present(const struct fb_rect *rects, unsigned count)
{
    if (!gpu_reap(&s_ctrlq))
        return 0;

    const struct fb_rect whole = {0, 0, s_fb_w, s_fb_h};
    uint32_t target = s_front;
    if (!rects || s_scanout_pending) {
        rects = &whole;
        count = 1;
    } else if (count == 1 && rects->w == s_fb_w && rects->h == s_fb_h) {
        /* Optional second resource. Never allocate in the boot handoff or
         * when using the legacy full-frame syscall. */
        if (!s_double_buffer) {
            s_double_buffer = gpu_create_2d(GPU_BACK_ID, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
                                            s_fb_w, s_fb_h, s_fb, s_fb_pages) ? 1 : -1;
            if (!gpu_reap(&s_ctrlq)) return 0;
        }
        if (s_double_buffer > 0)
            target = s_front == GPU_RESOURCE_ID ? GPU_BACK_ID : GPU_RESOURCE_ID;
    }

    uint64_t bytes = 0;
    for (unsigned i = 0; i < count; ++i) {
        if (!gpu_update(target, &rects[i])) {
            if (target != s_front) s_double_buffer = -1;
            return 0;
        }
        bytes += (uint64_t)rects[i].w * rects[i].h * 4;
    }
    return bytes;
}

uint64_t
virtio_gpu_present(const struct fb_rect *rects, unsigned count, int *full)
{
    if (!s_active)
        return 0;

    /* Task context, no locks held. A preempted queue owner must be able
     * to run even if a second presenter arrives on the same CPU. */
    irqflags_t flags = arch_irq_save();
    arch_enable_irq();
    spin_lock(&s_ctrlq.lock);
    /* Initial handoff or a retry after a failed bind promotes even a
     * sparse batch to one complete frame. Snapshot before clearing it. */
    if (full)
        *full = s_scanout_pending || !rects ||
                (count == 1 && rects->w == s_fb_w && rects->h == s_fb_h);
    uint64_t bytes = gpu_present(rects, count);
    spin_unlock(&s_ctrlq.lock);
    arch_irq_restore(flags);
    return bytes;
}

int
virtio_gpu_active(void)
{
    return s_active;
}

uint8_t *
virtio_gpu_framebuffer(uint32_t *w, uint32_t *h, uint32_t *pitch)
{
    if (!s_active)
        return NULL;
    if (w)     *w     = s_fb_w;
    if (h)     *h     = s_fb_h;
    if (pitch) *pitch = s_fb_pitch;
    return s_fb;
}
