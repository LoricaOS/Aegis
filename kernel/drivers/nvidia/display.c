/* GB205 firmware scanout. Read the armed core-channel mirror, leaving the
 * assembly state, interrupt enables and GSP-owned display engine alone.
 * Register layout follows NVIDIA clca7d.h and Nouveau's gb202_head_state()
 * and gv100_head_rgpos(). Offsets are bytes relative to BAR0. */
#include "nv.h"
#include "arch.h"
#include "kva.h"
#include <stddef.h>

#define HEAD_COUNT       4u
#define HEAD_STRIDE      0x800u
#define HEAD_PAGES       (HEAD_COUNT * HEAD_STRIDE / 4096u)
#define ARMED_BASE       0x68a000u
#define HEAD_CONTROL     0x008u
#define PIXEL_CLOCK_LO   0x00cu
#define RASTER_SIZE      0x064u
#define SYNC_END         0x068u
#define BLANK_END        0x06cu
#define BLANK_START      0x070u
#define PIXEL_CLOCK_HI   0x0c0u
#define RASTER_BASE      0x616000u
#define RASTER_Y         0x330u
#define RASTER_X         0x334u

/* A failed register read can look like a valid counter after masking. */
static int
invalid_read(uint32_t value)
{
    return value == UINT32_MAX || (value >> 16) == 0xbadf;
}

static int
read_mode(struct nv_device *d, struct nvidia_info *m)
{
    uint32_t off = m->head * HEAD_STRIDE;
    uint32_t size = nv_rd(d->armed, off + RASTER_SIZE);
    if (!size || invalid_read(size))
        return 0;
    /* Only progressive, non-stereo modes without YUV420 packing. */
    uint32_t control = nv_rd(d->armed, off + HEAD_CONTROL);
    if (invalid_read(control) || (control & 0xfu))
        return 0;

    uint32_t sync = nv_rd(d->armed, off + SYNC_END);
    uint32_t end = nv_rd(d->armed, off + BLANK_END);
    uint32_t start = nv_rd(d->armed, off + BLANK_START);
    if ((sync | end | start) & 0x80008000u)
        return 0;
    m->htotal = size & 0xffffu;
    m->vtotal = size >> 16;
    uint32_t ex = end & 0xffffu, ey = end >> 16;
    uint32_t sx = start & 0xffffu, sy = start >> 16;
    if ((sync & 0xffffu) > ex || (sync >> 16) > ey ||
        sx >= m->htotal || sy >= m->vtotal || sx <= ex || sy <= ey ||
        sx - ex != m->width || sy - ey != m->height)
        return 0;
    /* Both boundaries are encoded minus one. The raster wraps at vtotal. */
    m->vblank_start = (sy + 1) % m->vtotal;

    uint32_t lo = nv_rd(d->armed, off + PIXEL_CLOCK_LO);
    uint32_t hi = nv_rd(d->armed, off + PIXEL_CLOCK_HI);
    if (hi > 0xfu || invalid_read(lo))
        return 0;
    uint64_t hz = ((uint64_t)hi << 31) | (lo & 0x7fffffffu);
    if (lo & 0x80000000u)
        hz = (hz * 1000 + 500) / 1001;
    uint64_t pixels = (uint64_t)m->htotal * m->vtotal;
    uint64_t rate = (hz * 1000 + pixels / 2) / pixels;
    if (rate < 10000 || rate > 1000000)
        return 0;
    m->pixel_hz = hz;
    m->refresh_millihz = (uint32_t)rate;
    return 1;
}

/* Reading Y latches X. Require forward travel even when two consecutive
 * samples straddle the frame boundary. Never wait for a vblank interrupt. */
static int
moving_raster(struct nv_device *d, struct nvidia_info *m)
{
    uint32_t off = m->head * HEAD_STRIDE;
    uint64_t frame = (uint64_t)m->htotal * m->vtotal;
    uint64_t first = 0;
    for (unsigned i = 0; i < 8; i++) {
        uint64_t now = arch_clock_mono_ns();
        uint32_t y = nv_rd(d->raster, off + RASTER_Y);
        uint32_t x = nv_rd(d->raster, off + RASTER_X);
        if (invalid_read(y) || invalid_read(x))
            return 0;
        y &= 0xffffu;
        x &= 0xffffu;
        if (y >= m->vtotal || x >= m->htotal)
            return 0;
        uint64_t pos = (uint64_t)y * m->htotal + x;
        if (!i)
            first = pos;
        if (pos == first)
            continue;
        if ((pos + frame - first) % frame > frame / 2)
            return 0;

        /* Convert the distance from the previous blank to monotonic time.
         * Even a full 16-bit by 16-bit raster times 10^9 fits in uint64_t. */
        uint64_t blank = (uint64_t)m->vblank_start * m->htotal;
        uint64_t since = (pos + frame - blank) % frame;
        uint64_t ns = since * 1000000000ull / m->pixel_hz;
        m->scanline = y;
        m->vblank_ns = now > ns ? now - ns : 0;
        return 1;
    }
    return 0;
}

void
gb205_display_init(struct nv_device *d, uint32_t width, uint32_t height)
{
    if (!width || !height)
        return;
    d->armed = kva_map_mmio(d->bar0 + ARMED_BASE, HEAD_PAGES);
    if (!d->armed)
        return;
    d->raster = kva_map_mmio(d->bar0 + RASTER_BASE, HEAD_PAGES);
    if (!d->raster)
        goto fail;

    struct nvidia_info mode = d->info, selected;
    mode.width = width;
    mode.height = height;
    int found = 0;
    for (mode.head = 0; mode.head < HEAD_COUNT; mode.head++) {
        if (!read_mode(d, &mode) || !moving_raster(d, &mode))
            continue;
        if (found)
            goto fail;  /* GOP dimensions alone cannot distinguish clones. */
        selected = mode;
        found = 1;
    }
    if (found) {
        d->info = selected;
        return;
    }

fail:
    if (d->raster)
        kva_unmap_keep_frames((void *)d->raster, HEAD_PAGES);
    kva_unmap_keep_frames((void *)d->armed, HEAD_PAGES);
    d->armed = d->raster = NULL;
}

int
gb205_sample(struct nv_device *d, struct nvidia_info *out)
{
    struct nvidia_info mode = d->info;
    if (!d->armed || !d->raster || !read_mode(d, &mode) ||
        mode.htotal != d->info.htotal || mode.vtotal != d->info.vtotal ||
        mode.vblank_start != d->info.vblank_start ||
        mode.pixel_hz != d->info.pixel_hz ||
        !moving_raster(d, &mode) || !mode.vblank_ns)
        return 0;
    out->scanline = mode.scanline;
    out->vblank_ns = mode.vblank_ns;
    return 1;
}
