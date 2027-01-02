/* Included by fb.c. Emergency output must work even if the faulting CPU
 * already holds the console lock or no more pages can be allocated. */
#include "pvpanic.h"
#if defined(CONFIG_USB_DEBUG) && !defined(CONFIG_USB_DEBUG_FTDI)
#include "usb_debug.h"
#endif

#ifndef AEGIS_VERSION
#define AEGIS_VERSION "unversioned"
#endif
#ifdef __x86_64__
#define HZ_ARCH "x86-64"
#else
#define HZ_ARCH "arm64"
#endif
#define HZ_DOT " \177 "
#define HZ_WHITE 0xfafcff
#define HZ_TEXT  0xe6ebf3
#define HZ_DIM   0xb9cadb

/* Coordinates relative to a 16:10 canvas. Cap the horizontal scale on
 * ultrawides and let the mountain banks extend into the extra space. */
static int
hz_size(int ten_thousandths)
{
    int base = hz_min(s_fb_width, (int)s_fb_height * 8 / 5);
    return (base * ten_thousandths + 5000) / 10000;
}

static int
hz_margin(void)
{
    return ((int)s_fb_width - hz_size(8580)) / 2;
}

/* Measure and draw with the same subpixel advances. Tracking is in
 * thousandths of an em. Each caller supplies a single bounded line. */
static int
hz_line(uint32_t *dst, const struct hz_font *font, int x, int baseline,
        int px, int tracking, uint32_t color, const char *s)
{
    int em = font == &hz_mono ? 36 : 64;
    int pen = 0;
    for (; *s; s++) {
        unsigned c = (unsigned char)*s;
        if (c < 32 || c > 127) c = '?';
        const struct hz_glyph *g = &font->glyphs[c - 32];
        if (dst && g->width && g->height) {
            int left = x + (pen + 512) / 1024 + g->left * px / em;
            int top = baseline - (-g->top * px + em / 2) / em;
            int w = (g->width * px + em / 2) / em;
            int h = (g->height * px + em / 2) / em;
            hz_mask(dst, left, top, w, h, color, font->masks + g->offset,
                    g->width, g->height);
        }
        pen += px * g->advance * 16 / em;
        if (s[1]) pen += px * tracking * 1024 / 1000;
    }
    return (pen + 512) / 1024;
}

static int
hz_width(const struct hz_font *font, int px, int tracking, const char *s)
{
    return hz_line(NULL, font, 0, 0, px, tracking, 0, s);
}

static void
hz_center(uint32_t *dst, int baseline, int px, int tracking, uint32_t color,
          const char *s)
{
    int limit = hz_size(9160);
    int width = hz_width(&hz_sans, px, tracking, s);
    if (width > limit) {
        px = px * limit / width;
        width = hz_width(&hz_sans, px, tracking, s);
    }
    hz_line(dst, &hz_sans, ((int)s_fb_width - width) / 2, baseline,
            px, tracking, color, s);
}

static void
hz_heading(uint32_t *dst, const char *version, const char *kind, uint32_t accent,
           const char *title, const char *first, const char *second, int dev)
{
    int margin = hz_margin();
    int top = (int)s_fb_height * 8 / 100;
    int meta = hz_max(10, hz_size(135));
    int right = (int)s_fb_width - margin;
    hz_logo(dst, margin, top, hz_size(1435));
    hz_line(dst, &hz_mono, right - hz_width(&hz_mono, meta, 0, version),
            top + hz_size(185), meta, 0, HZ_DIM, version);
    int y = (int)s_fb_height * (dev ? 185 : 200) / 1000;
    int body = hz_max(11, hz_size(174));
    hz_center(dst, y + hz_size(118), hz_max(10, hz_size(122)), 240, accent, kind);
    hz_center(dst, y + hz_size(704), hz_size(478), -39, HZ_WHITE, title);
    hz_center(dst, y + hz_size(1140), body, -12, HZ_TEXT, first);
    hz_center(dst, y + hz_size(1396), body, -12, HZ_TEXT, second);
}

struct hz_field {
    const char *label;
    const char *value;
};

static int
hz_field_width(const struct hz_field *field, int label, int value)
{
    return hz_max(hz_width(&hz_sans, label, 0, field->label),
                  hz_width(&hz_mono, value, -14, field->value));
}

static void
hz_rule(uint32_t *dst, int y)
{
    int margin = hz_margin();
    for (int i = margin; i < (int)s_fb_width - margin; i++) {
        uint32_t *p = dst + y * s_pitch_px + i;
        *p = sky_mix(*p, 0xdae6ff, 56);
    }
}

static void
hz_fields(uint32_t *dst, const struct hz_field *fields, int count, uint32_t dim)
{
    int x = hz_margin(), y = (int)s_fb_height * 825 / 1000;
    int available = (int)s_fb_width - 2 * x;
    int label = hz_max(10, hz_size(136));
    int value = hz_max(11, hz_size(155));
    int left;
    for (;;) {
        left = available;
        for (int i = 0; i < count; i++)
            left -= hz_field_width(&fields[i], label, value);
        if (left >= hz_size(150) * (count - 1) || value <= 8) break;
        value--;
        label = hz_min(label, value);
    }
    hz_rule(dst, y);
    for (int i = 0; i < count; i++) {
        const struct hz_field *f = &fields[i];
        hz_line(dst, &hz_sans, x, y + hz_size(312), label, 0, dim, f->label);
        hz_line(dst, &hz_mono, x, y + hz_size(544), value, -14, HZ_WHITE, f->value);
        x += hz_field_width(f, label, value) + left / (count - 1);
    }
}

/* Retain a legible literal log even at legacy modes too small for columns. */
static void
hz_small(uint32_t *dst, int row, const char *s)
{
    unsigned x = 0, y = row * 16;
    for (; s && *s && y < s_fb_height; s++) {
        if (x + 8 > s_fb_width || *s == '\n') {
            x = 0;
            y += 16;
            if (*s == '\n') continue;
        }
        unsigned c = (unsigned char)*s;
        if (c == 127) c = '.';
        for (unsigned j = 0; j < 16 && y + j < s_fb_height; j++)
            for (unsigned i = 0; i < 8 && x + i < s_fb_width; i++)
                if (lorica_pixel[c][j] & (0x80u >> i))
                    dst[(y+j)*s_pitch_px + x+i] = HZ_WHITE;
        x += 8;
    }
}

static int
hz_compact(void)
{
    return s_fb_width < 600 || s_fb_height < 360;
}

/* Always target the physical framebuffer if no shadow exists. Use the
 * preallocated shadow when available to avoid uncached reads for glyphs. */
static uint32_t *
hz_begin(const struct hz_knot *scene)
{
    uint32_t *dst = s_shadow ? s_shadow : (uint32_t *)s_fb_va;
    hz_landscape(dst, scene);
    return dst;
}

static void
hz_present(void)
{
    if (s_shadow)
        __builtin_memcpy((uint32_t *)s_fb_va, s_shadow, s_fb_pixels * sizeof(uint32_t));
    arch_wmb();
}

static int
hz_takeover(void)
{
    arch_disable_irq();
    __atomic_store_n(&s_panic_active, 1, __ATOMIC_RELEASE);
    pvpanic_signal_panic();
    return fb_available && s_fb_va;
}

static void __attribute__((noreturn))
hz_stop(void)
{
#if defined(CONFIG_USB_DEBUG) && !defined(CONFIG_USB_DEBUG_FTDI)
    usb_debug_drain(100);
#endif
    arch_disable_irq();
    for (;;) arch_halt();
}

static uint32_t *
hz_panic_title(void)
{
    uint32_t *dst = hz_begin(hz_panic);
    if (hz_compact())
        hz_small(dst, 0, "AEGIS - KERNEL PANIC");
    else
        hz_heading(dst, AEGIS_VERSION HZ_DOT HZ_ARCH, "KERNEL PANIC", 0xc3def5,
                   "The system has stopped.", "Aegis couldn't recover from an error.",
                   "Take a photo of this screen before restarting your computer.", 0);
    return dst;
}

void
panic_halt(const char *msg)
{
    if (hz_takeover()) {
        uint32_t *dst = hz_panic_title();
        if (!msg || !*msg) msg = "Kernel halted";
        if (hz_compact()) {
            hz_small(dst, 2, msg);
        } else {
            int y = (int)s_fb_height * 825 / 1000;
            int px = hz_max(10, hz_size(152));
            int width = hz_width(&hz_mono, px, 0, "0");
            int cols = hz_min(96, ((int)s_fb_width - 2 * hz_margin()) / width);
            hz_rule(dst, y);
            for (int i = 0; i < 4 && *msg; i++) {
                char line[97];
                int n = 0;
                while (*msg && *msg != '\n' && n < cols)
                    line[n++] = *msg++;
                if (*msg == '\n') msg++;
                line[n] = 0;
                y += px * 3 / 2;
                hz_line(dst, &hz_mono, hz_margin(), y, px, 0, HZ_WHITE, line);
            }
        }
        hz_present();
    }
    hz_stop();
}

#ifdef __x86_64__
static const char *
hz_hex(char buf[19], uint64_t value, unsigned minimum)
{
    char *p = buf + 18;
    *p = 0;
    do {
        *--p = "0123456789abcdef"[value & 15];
        value >>= 4;
    } while (value || p > buf + 18 - minimum);
    *--p = 'x';
    *--p = '0';
    return p;
}

static const char *
hz_exception(uint64_t vector, char other[19])
{
    switch (vector) {
    case 0:  return "#DE" HZ_DOT "Divide error";
    case 1:  return "#DB" HZ_DOT "Debug";
    case 2:  return "NMI";
    case 3:  return "#BP" HZ_DOT "Breakpoint";
    case 4:  return "#OF" HZ_DOT "Overflow";
    case 5:  return "#BR" HZ_DOT "Bounds";
    case 6:  return "#UD" HZ_DOT "Invalid opcode";
    case 7:  return "#NM" HZ_DOT "Device unavailable";
    case 8:  return "#DF" HZ_DOT "Double fault";
    case 10: return "#TS" HZ_DOT "Invalid TSS";
    case 11: return "#NP" HZ_DOT "Segment missing";
    case 12: return "#SS" HZ_DOT "Stack fault";
    case 13: return "#GP" HZ_DOT "General protection";
    case 14: return "#PF" HZ_DOT "Page fault";
    case 16: return "#MF" HZ_DOT "Floating point";
    case 17: return "#AC" HZ_DOT "Alignment";
    case 18: return "#MC" HZ_DOT "Machine check";
    case 19: return "#XM" HZ_DOT "SIMD";
    case 20: return "#VE" HZ_DOT "Virtualization";
    case 21: return "#CP" HZ_DOT "Control protection";
    default: return hz_hex(other, vector, 2);
    }
}

void
panic_bluescreen(uint64_t vector, uint64_t rip, uint64_t error_code, uint64_t cr2)
{
    if (hz_takeover()) {
        char other[19], pc[19], code[19], address[19];
        uint32_t *dst = hz_panic_title();
        struct hz_field fields[4] = {
            {"Exception", hz_exception(vector, other)},
            {"Instruction pointer", hz_hex(pc, rip, 16)},
        };
        int n = 2;
        if (vector == 14)
            fields[n++] = (struct hz_field){"Fault address", hz_hex(address, cr2, 16)};
        fields[n++] = (struct hz_field){"Error code", hz_hex(code, error_code, 4)};
        if (hz_compact()) {
            for (int i = 0; i < n; i++) {
                hz_small(dst, 2 + i * 2, fields[i].label);
                hz_small(dst, 3 + i * 2, fields[i].value);
            }
        } else {
            hz_fields(dst, fields, n, HZ_DIM);
        }
        hz_present();
    }
    hz_stop();
}
#endif

void
panic_init(enum init_failure why, const char *path, const char *message)
{
    if (hz_takeover()) {
        static const struct {
            const char *title, *first, *second;
        } copy[] = {
            [INIT_MISSING] = {
                "The startup program is missing.",
                "Check that you've selected the right startup disk.",
                "If you built this system image, make sure it includes the program below."},
            [INIT_ROOT] = {
                "The startup disk is unavailable.",
                "Aegis couldn't open the root filesystem.",
                "Check the startup disk or attach a system image and try again."},
            [INIT_READ] = {
                "A disk error stopped startup.",
                "Aegis couldn't finish reading the startup program.",
                "Check the startup disk and try again."},
            [INIT_MEMORY] = {
                "There isn't enough memory.",
                "Aegis ran out of memory while starting the system.",
                "If you're using a virtual machine, assign it more memory and try again."},
            [INIT_ACCESS] = {
                "The startup program can't run.",
                "Aegis couldn't open the program for execution.",
                "Check the file type and its execute permissions."},
            [INIT_FORMAT] = {
                "The startup program is invalid.",
                "Aegis couldn't load the executable on this disk.",
                "Check that the file is complete and built for this computer."},
            [INIT_LOADER] = {
                "The startup loader is unavailable.",
                "Aegis couldn't load the interpreter this program needs.",
                "Check that the system image includes the correct loader."},
            [INIT_OTHER] = {
                "Startup couldn't finish.",
                "Aegis couldn't open the startup program.",
                "Check the system image and the serial log."},
        };
        uint32_t *dst = hz_begin(hz_init);
        if ((unsigned)why >= sizeof(copy) / sizeof(copy[0])) why = INIT_OTHER;
        if (hz_compact()) {
            hz_small(dst, 0, "AEGIS - STARTUP ERROR");
            hz_small(dst, 2, copy[why].title);
            hz_small(dst, 5, path);
            hz_small(dst, 7, message);
        } else {
            const struct hz_field fields[] = {
                {"Expected program", path}, {"Kernel message", message}
            };
            hz_heading(dst, AEGIS_VERSION HZ_DOT HZ_ARCH, "STARTUP ERROR", 0xead0ad,
                       copy[why].title, copy[why].first, copy[why].second, 0);
            hz_fields(dst, fields, 2, 0xd5cec4);
        }
        hz_present();
    }
    hz_stop();
}

#ifdef AEGIS_DEVELOPMENT
static void
hz_key(uint32_t *dst, const char *key, const char *action, int right)
{
    int px = hz_size(149), label = hz_size(185);
    int w = hz_width(&hz_mono, px, 0, key) + px * 17 / 10;
    int h = px * 2, r = px * 45 / 100;
    int gap = hz_size(127), x = hz_margin();
    if (right)
        x = (int)s_fb_width - x - w - gap - hz_width(&hz_sans, label, -10, action);
    int y = (int)s_fb_height * 902 / 1000;
    for (int j = 0; j < h; j++) {
        int dy = hz_max(0, r - hz_min(j, h - 1 - j));
        for (int i = 0; i < w; i++) {
            int dx = hz_max(0, r - hz_min(i, w - 1 - i));
            int d = dx * dx + dy * dy;
            if (d > r * r) continue;
            int rim = d > (r - 1) * (r - 1);
            uint32_t *p = dst + (y - h/2 + j) * s_pitch_px + x + i;
            *p = sky_mix(*p, 0xe3edff, rim ? 105 : 26 - j * 20 / h);
        }
    }
    hz_line(dst, &hz_mono, x + px * 85 / 100, y + px * 34 / 100, px, 0, HZ_WHITE, key);
    hz_line(dst, &hz_sans, x + w + gap, y + label * 34 / 100, label, -10, HZ_WHITE, action);
}

int
fb_development_warning(int ready)
{
    irqflags_t flags = spin_lock_irqsave(&s_text_lock);
    int shown = fb_available && !s_fb_locked && !s_panic_active &&
                s_fb_width >= 320 && s_fb_height >= 200;
    if (shown) {
        uint32_t *dst = hz_begin(hz_dev);
        if (hz_compact()) {
            hz_small(dst, 0, "AEGIS - DEVELOPMENT MODE");
            hz_small(dst, 2, "One boot only. Diagnostics enabled.");
            hz_small(dst, 4, "Only continue if you requested this.");
            hz_small(dst, 9, "Esc   Restart normally");
            if (ready) hz_small(dst, 10, "Enter Continue once");
        } else {
            hz_heading(dst, AEGIS_VERSION HZ_DOT "Development build",
                       "ONE BOOT ONLY", 0xcde1fb, "Development Mode",
                       "Approved tools can inspect detailed kernel diagnostics.",
                       "Continue only if you requested this session.", 1);
            hz_key(dst, "Esc", "Restart normally", 0);
            if (ready) hz_key(dst, "Enter", "Continue once", 1);
        }
        hz_present();
    }
    spin_unlock_irqrestore(&s_text_lock, flags);
    return shown;
}
#endif

void
fb_boot_splash(void)
{
    fb_sunrise(0);
}

void
fb_boot_splash_end(void)
{
    /* The compositor paints over the last frame when ready. */
}
