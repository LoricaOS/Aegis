/* Boot artwork shared by the splash, startup errors and emergency display.
 * Included by fb.c after framebuffer geometry. All coordinates are signed
 * until clipped. No FP, heap, locks, logging, or filesystem calls here. */
#ifndef AEGIS_HORIZON_H
#define AEGIS_HORIZON_H

struct hz_knot { uint8_t dx, r, g, b; };
struct hz_glyph {
    uint32_t offset;
    int8_t left, top;
    uint8_t width, height;
    uint16_t advance, reserved;
};
struct hz_font {
    struct hz_glyph glyphs[96];  /* 0x20 through 0x7e and middle dot */
    uint8_t masks[];
};
_Static_assert(sizeof(struct hz_glyph) == 12, "Horizon glyph layout");
extern const struct hz_knot hz_night[], hz_dawn[], hz_panic[], hz_init[];
#ifdef AEGIS_DEVELOPMENT
extern const struct hz_knot hz_dev[];
#endif
extern const uint8_t hz_mark[];
extern const struct hz_font hz_sans, hz_mono;

static uint32_t
sky_mix(uint32_t a, uint32_t b, unsigned t)
{
    unsigned u = 256 - t;
    return ((((a & 0xff00ff)*u + (b & 0xff00ff)*t) >> 8) & 0xff00ff) |
           ((((a & 0x00ff00)*u + (b & 0x00ff00)*t) >> 8) & 0x00ff00);
}

static uint32_t
hz_rgb(const struct hz_knot *k)
{
    return (uint32_t)k->r << 16 | (uint32_t)k->g << 8 | k->b;
}

/* Keep a round sun on wide monitors. Stretch the outer banks only.
 * Narrow screens crop the two sides equally. */
static int
hz_x(int x)
{
    int w = (int)s_fb_width, h = (int)s_fb_height;
    int extra = w - h * 8 / 5;
    int dx = x - 512;
    int edge = dx > 192 ? dx - 192 : dx < -192 ? dx + 192 : 0;
    return (w * 320 + dx * h + (extra > 0 ? edge * extra : 0) + 320) / 640;
}

static void
hz_landscape(uint32_t *dst, const struct hz_knot *row)
{
    unsigned source = 0;
    int cached = dst == s_shadow;
    for (unsigned y = 0; y < s_fb_height; y++, dst += s_pitch_px) {
        unsigned sy = y * 640 / s_fb_height;
        if (y && sy == source && cached) {
            __builtin_memcpy(dst, dst - s_pitch_px, s_fb_width * sizeof(*dst));
            continue;
        }
        while (source < sy) {
            while ((row++)->dx) {}
            source++;
        }
        int sx = 0, left = hz_x(0);
        uint32_t a = hz_rgb(row);
        for (const struct hz_knot *k = row; k->dx; k++) {
            sx += k->dx;
            int right = hz_x(sx);
            uint32_t b = hz_rgb(k + 1);
            int x = left < 0 ? 0 : left;
            int end = right > (int)s_fb_width ? (int)s_fb_width : right;
            if (end > x) {
                unsigned step = (1u << 24) / (unsigned)(right - left);
                unsigned phase = step * (unsigned)(x - left);
                for (; x < end; x++, phase += step)
                    dst[x] = sky_mix(a, b, phase >> 16);
            }
            left = right;
            a = b;
            if (right >= (int)s_fb_width)
                break;
        }
        for (int x = left; x >= 0 && x < (int)s_fb_width; x++)
            dst[x] = a;
    }
}

static int
hz_min(int a, int b)
{
    return a < b ? a : b;
}

static int
hz_max(int a, int b)
{
    return a > b ? a : b;
}

/* Filter the original coverage over each output pixel, in sixteenths
 * of a source pixel. Thin strokes should survive even a small display. */
static void
hz_mask(uint32_t *dst, int x, int y, int w, int h, uint32_t color,
        const uint8_t *mask, int mw, int mh)
{
    if (!w || !h || !mw || !mh)
        return;
    int x0 = hz_max(0, -x), x1 = hz_min(w, (int)s_fb_width - x);
    int y0 = hz_max(0, -y), y1 = hz_min(h, (int)s_fb_height - y);
    for (int j = y0; j < y1; j++) {
        uint32_t *line = dst + (y + j) * s_pitch_px;
        int t = j * mh * 16 / h, b = (j + 1) * mh * 16 / h;
        for (int i = x0; i < x1; i++) {
            int l = i * mw * 16 / w, r = (i + 1) * mw * 16 / w;
            unsigned sum = 0;
            for (int v = t >> 4; v * 16 < b; v++) {
                unsigned dy = hz_min((v + 1) * 16, b) - hz_max(v * 16, t);
                for (int u = l >> 4; u * 16 < r; u++) {
                    unsigned dx = hz_min((u + 1) * 16, r) - hz_max(u * 16, l);
                    unsigned index = v * mw + u;
                    unsigned a = mask[index / 2];
                    sum += (index & 1 ? a & 15 : a >> 4) * dx * dy;
                }
            }
            if (sum) {
                unsigned area = (b - t) * (r - l) * 15;
                unsigned alpha = ((uint64_t)sum * 256 + area / 2) / area;
                uint32_t *p = line + (x + i);
                *p = alpha == 256 ? color : sky_mix(*p, color, alpha);
            }
        }
    }
}

static void
hz_logo(uint32_t *dst, int x, int y, int width)
{
    hz_mask(dst, x, y, width, (width * 136 + 352) / 704, 0xfafbfc, hz_mark, 704, 136);
}

static void
hz_boot(uint32_t *dst, int risen)
{
    hz_landscape(dst, risen ? hz_dawn : hz_night);
    if (!risen) {
        int width = hz_min(s_fb_width * 417 / 1000, s_fb_height * 516 / 1000);
        int top = (int)s_fb_height * 328 / 1000 - width * 68 / 704;
        hz_logo(dst, ((int)s_fb_width - width) / 2, top, width);
    }
}

#endif
