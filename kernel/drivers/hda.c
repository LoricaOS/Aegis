/* hda.c — Intel High Definition Audio (HDA) controller + codec driver
 *
 * Walks HDA controllers and codecs in analog-first order, finds a connected
 * path from a physical pin to its DAC, configures the path (format,
 * stream, amp unmute, pin output enable, EAPD), and streams /dev/audio writes
 * via Buffer Descriptor List (BDL) DMA.
 *
 * Codec commands use the Immediate Command Interface (ICOI/ICII/ICIS) — simpler
 * than the CORB/RIRB rings and sufficient for QEMU + many controllers. (Some
 * real controllers prefer CORB/RIRB; that is the portability follow-up.)
 *
 * Portability notes for real hardware: the controller + stream/BDL path is
 * HDA-spec-standard. The codec path here unmutes amps + sets pin control + EAPD
 * (the usual silence culprits), but real codecs have complex topologies and
 * per-board EAPD/GPIO quirks that only bare metal exercises — see the marked
 * spots below.
 *
 * References: Intel High Definition Audio Specification 1.0a.
 */
#include "hda.h"
#include "pcie.h"
#include "arch.h"
#include "kva.h"
#include "vmm.h"
#include "pmm.h"
#include "printk.h"
#include "spinlock.h"
#include "waitq.h"
#include "wait_event.h"
#include "../include/aegis_errno.h"
#include <stdint.h>
#include <stddef.h>

/* ── Controller registers (BAR0 + offset) ─────────────────────────────────── */
#define HDA_GCAP     0x00u   /* u16: OSS[15:12] ISS[11:8] */
#define HDA_GCTL     0x08u   /* u32: CRST bit0 */
#define HDA_STATESTS 0x0Eu   /* u16: codec presence (SDIN bits) */
#define HDA_SDIN_MASK 0x7FFFu
#define HDA_INTCTL   0x20u
#define HDA_ICOI     0x60u   /* immediate command output */
#define HDA_ICII     0x64u   /* immediate response input */
#define HDA_ICIS     0x68u   /* u16: ICB bit0, IRV bit1 */
/* Stream descriptor n at 0x80 + n*0x20. */
#define SD_CTL       0x00u   /* u32 (low 24 bits): SRST bit0, RUN bit1, stream[23:20] */
#define SD_STS       0x03u   /* u8: BCIS bit2 (set when an IOC=1 entry completes) */
#define SD_STS_BCIS  0x04u
#define SD_CBL       0x08u   /* cyclic buffer length */
#define SD_LVI       0x0Cu   /* last valid index (u16) */
#define SD_FMT       0x12u   /* u16 format */
#define SD_BDPL      0x18u
#define SD_BDPU      0x1Cu

#define GCTL_CRST    (1u << 0)
#define ICIS_ICB     (1u << 0)
#define ICIS_IRV     (1u << 1)
#define SDCTL_SRST   (1u << 0)
#define SDCTL_RUN    (1u << 1)

/* ── Codec verbs ──────────────────────────────────────────────────────────── */
/* Verb IDs pre-shifted into the 20-bit verb+payload field: 12-bit verbs sit at
 * [19:8] (verb<<8, 8-bit payload), 4-bit verbs at [19:16] (verb<<16, 16-bit
 * payload). OR the payload in. */
#define VERB_GET_PARAM        (0xF00u << 8)   /* 12-bit; 8-bit param */
#define VERB_SET_CONV_FMT     (0x2u   << 16)  /* 4-bit;  16-bit format */
#define VERB_SET_CONV_STREAM  (0x706u << 8)
#define VERB_SET_PIN_CTL      (0x707u << 8)
#define VERB_SET_AMP          (0x3u   << 16)  /* 4-bit;  16-bit payload */
#define VERB_SET_EAPD         (0x70Cu << 8)
#define VERB_SET_POWER        (0x705u << 8)
#define VERB_GET_POWER        (0xF05u << 8)
#define VERB_GET_CONV_STREAM  (0xF06u << 8)
#define VERB_GET_PIN_CTL      (0xF07u << 8)
#define VERB_GET_PIN_SENSE    (0xF09u << 8)
#define VERB_SET_PIN_SENSE    (0x709u << 8)
#define VERB_GET_EAPD         (0xF0Cu << 8)
#define VERB_GET_CFG_DEFAULT  (0xF1Cu << 8)  /* pin default configuration */
#define VERB_GET_CONN_ENTRY   (0xF02u << 8)  /* connection-list entry at index */
#define VERB_SET_CONN_SELECT  (0x701u << 8)  /* select connection-list input */
/* GET_PARAM parameter ids. */
#define PARAM_SUBNODE_COUNT   0x04u
#define PARAM_FN_GROUP_TYPE   0x05u
#define PARAM_AUDIO_WIDGET_CAP 0x09u
#define PARAM_PIN_CAP         0x0Cu
#define PARAM_IN_AMP_CAP      0x0Du
#define PARAM_CONN_LIST_LEN   0x0Eu
#define PARAM_OUT_AMP_CAP     0x12u
/* Widget types (AUDIO_WIDGET_CAP >> 20 & 0xF). */
#define WIDGET_DAC            0x0u
#define WIDGET_MIXER          0x2u
#define WIDGET_SELECTOR       0x3u
#define WIDGET_PIN            0x4u
/* AUDIO_WIDGET_CAP bits. */
#define WCAP_IN_AMP           (1u << 1)
#define WCAP_OUT_AMP          (1u << 2)
#define WCAP_AMP_OVERRIDE     (1u << 3)
#define WCAP_CONN_LIST        (1u << 8)
#define WCAP_DIGITAL          (1u << 9)
#define WCAP_POWER            (1u << 10)
#define PIN_CAP_TRIGGER       (1u << 1)
#define PIN_CAP_PRESENCE      (1u << 2)
#define PIN_CAP_OUT           (1u << 4)
#define PIN_CAP_EAPD          (1u << 16)
#define PIN_SENSE_PRESENT     (1u << 31)
/* Config-default device type (cfg >> 20 & 0xF) and connectivity (cfg >> 30). */
#define CFG_DEV_LINE_OUT      0x0u
#define CFG_DEV_SPEAKER       0x1u
#define CFG_DEV_HP_OUT        0x2u
#define CFG_CONN_NONE         0x1u   /* connectivity field: no physical jack */
#define CFG_CONN_FIXED        0x2u
#define CFG_NO_PRESENCE       (1u << 8) /* board has no detect circuit */

#define SD_LPIB      0x04u   /* u32: link position in buffer (bytes played) */

/* A 256 KiB ring can lap the producer during a disk-heavy sign-in. Keep
 * 2.73 s of headroom at 48 kHz, falling back to 256 KiB under pressure.
 * Preserve the original start threshold for low-latency writers. */
#define MAX_AUDIO_PAGES   128u
#define HDA_PREBUFFER     (128u * 1024u)
#define STREAM_TAG        1u

typedef struct __attribute__((packed)) {
    uint64_t addr;
    uint32_t len;
    uint32_t ioc;     /* bit0 = interrupt-on-completion */
} hda_bdl_entry_t;

static volatile uint8_t *s_mmio;
static uint8_t  s_codec;
static uint8_t  s_afg;                 /* audio function group node */
static uint32_t s_sd_base;             /* first output stream descriptor offset */

/* ── Playback engine state ────────────────────────────────────────────────── */
static int       s_ready;              /* codec path + DMA buffers ready */
/* Probe the two paths once. Once running, the jack worker only switches
 * pin outputs and gain. Both converters listen to the same DMA stream.
 * Route changes and gain writes are serialized by s_cmd_lock. */
typedef struct {
    uint8_t pin, dac, control, volume_node, unity, can_mute;
    const char *output;
} hda_route_t;
static hda_route_t s_route, s_standby;
static uint8_t s_jack, s_trigger;
static int s_percent = 100;

static uint32_t  s_codec_id;
static const pcie_device_t *s_controller;
static spinlock_t s_cmd_lock;          /* one immediate command in flight */
static void hda_delay_us(uint32_t us);
static hda_bdl_entry_t *s_bdl;         /* BDL (kernel VA), phys-contiguous */
static uint64_t  s_bdl_pa;
static volatile uint8_t *s_buf;        /* PCM ring (contiguous VA, DMA-safe) */
static uint32_t  s_buf_bytes;          /* ring capacity */

/* Streaming ring (protected by s_lock). The DMA runs the BDL over the whole
 * ring continuously; LPIB is the read pointer. A /dev/audio write fills ahead
 * of it and blocks on s_space_wq when the unplayed data fills the ring, so a
 * track of any length streams through this small buffer. hda_poll() advances
 * the play position from LPIB, wakes blocked writers, and stops at end. */
static spinlock_t s_lock;
static waitq_t   s_space_wq;
static uint64_t  s_wpos;               /* bytes written since the last drain */
static uint64_t  s_ppos;               /* bytes played since the last drain */
static uint64_t  s_played_base;        /* bytes drained earlier in this session */
static uint32_t  s_last_lpib;          /* previous LPIB (wrap detection) */
static uint64_t  s_wrap_base;          /* bytes in complete DMA laps */
static uint32_t  s_silenced;           /* bytes cleared past s_wpos after close */
static int       s_streaming;          /* DMA running */
static int       s_closed = 1;         /* 1 = between write sessions */
static int       s_dead;               /* sink not draining (no working hw) */

static inline uint8_t  m8 (uint32_t o){ return *(volatile uint8_t  *)(s_mmio+o); }
static inline uint16_t m16(uint32_t o){ return *(volatile uint16_t *)(s_mmio+o); }
static inline uint32_t m32(uint32_t o){ return *(volatile uint32_t *)(s_mmio+o); }
static inline void w8 (uint32_t o,uint8_t v){ *(volatile uint8_t  *)(s_mmio+o)=v; }
static inline void w16(uint32_t o,uint16_t v){ *(volatile uint16_t *)(s_mmio+o)=v; }
static inline void w32(uint32_t o,uint32_t v){ *(volatile uint32_t *)(s_mmio+o)=v; }

static volatile uint8_t *
map_mmio(uint64_t pa, uint32_t n)
{
    return (volatile uint8_t *)kva_map_mmio(pa, n);
}

/* Map n contiguous physical pages at `pa` as write-back (cached) memory — for
 * the PCM DMA buffer (x86 DMA is cache-coherent, so WB is fine and fast). */
static volatile uint8_t *
map_dma(uint64_t pa, uint32_t n)
{
    return (volatile uint8_t *)kva_map_phys_pages(pa, n);
}

/* Both command and stream transitions run under an IRQ-saving lock. Bound
 * a stuck register in real time, independent of the CPU's PAUSE latency. */
static int
wait_bits(uint32_t reg, uint16_t mask, uint16_t wanted)
{
    for (unsigned i = 0; i < 200; ++i) {
        uint16_t v = m16(reg);
        if (v == UINT16_MAX) return 0;
        if ((v & mask) == wanted) return 1;
        hda_delay_us(10);
    }
    return 0;
}

/* Send one codec verb via the immediate command interface; return the 32-bit
 * response (0xFFFFFFFF on timeout). cmd = (codec<<28)|(node<<20)|verb_payload. */
static uint32_t
codec_cmd_locked(uint8_t node, uint32_t verb_payload)
{
    uint32_t cmd = ((uint32_t)s_codec << 28) | ((uint32_t)node << 20) | verb_payload;
    if (!wait_bits(HDA_ICIS, ICIS_ICB, 0))
        return UINT32_MAX;
    if (m16(HDA_ICIS) & ICIS_IRV)
        w16(HDA_ICIS, ICIS_IRV);      /* discard any previous late reply */
    w32(HDA_ICOI, cmd);
    w16(HDA_ICIS, ICIS_ICB);          /* set busy → send */
    if (!wait_bits(HDA_ICIS, ICIS_ICB | ICIS_IRV, ICIS_IRV))
        return UINT32_MAX;
    uint32_t resp = m32(HDA_ICII);
    w16(HDA_ICIS, ICIS_IRV);          /* clear result-valid */
    return resp;
}

/* A simultaneous /proc/hda read must not consume a volume change's reply. */
static uint32_t
codec_cmd(uint8_t node, uint32_t verb_payload)
{
    irqflags_t f = spin_lock_irqsave(&s_cmd_lock);
    uint32_t result = codec_cmd_locked(node, verb_payload);
    spin_unlock_irqrestore(&s_cmd_lock, f);
    return result;
}

static uint32_t get_param(uint8_t node, uint8_t p)
{ return codec_cmd(node, VERB_GET_PARAM | p); }

/* An audio function group can still be in D3 after link reset. Wait for
 * the actual state (bits 7:4), not just the requested state (bits 3:0).
 * This runs at probe time before the scheduler starts. */
static int
power_on(uint8_t node)
{
    if (codec_cmd(node, VERB_SET_POWER) == UINT32_MAX)
        return 0;
    for (unsigned tries = 0; tries < 1000; tries++) {
        uint32_t state = codec_cmd(node, VERB_GET_POWER);
        if (state == UINT32_MAX || (state & 0x100u))
            return 0;
        if (!(state & 0xf0u))
            return 1;
        hda_delay_us(100);
    }
    return 0;
}

/* Each amp has its own zero-dB step. A speaker pin often has only a
 * mute switch (zero steps), even if the DAC has dozens of volume steps. */
static int
enable_amp(hda_route_t *route, uint8_t node, uint32_t cap, int output, unsigned index)
{
    if (!(cap & (output ? WCAP_OUT_AMP : WCAP_IN_AMP)))
        return 1;
    uint8_t source = (cap & WCAP_AMP_OVERRIDE) ? node : s_afg;
    uint32_t amp = get_param(source, output ? PARAM_OUT_AMP_CAP : PARAM_IN_AMP_CAP);
    if (amp == UINT32_MAX)
        return 0;
    unsigned steps = (amp >> 8) & 0x7f, unity = amp & 0x7f;
    if (unity > steps) unity = steps;
    uint32_t channels = output ? 0xb000u : 0x7000u | (index << 8);
    if (codec_cmd(node, VERB_SET_AMP | channels | unity) == UINT32_MAX)
        return 0;
    if (output && (!route->volume_node || (!route->unity && unity))) {
        route->volume_node = node;
        route->unity = unity;
        route->can_mute = amp >> 31;
    }
    return 1;
}

/* Connection indices refer to the expanded list, including range entries.
 * Each response holds four short entries or two long ones. */
static int
conn_list(uint8_t node, uint8_t *out, int max)
{
    uint32_t cap = get_param(node, PARAM_AUDIO_WIDGET_CAP);
    if (cap == UINT32_MAX || !(cap & WCAP_CONN_LIST))
        return 0;
    uint32_t cl = get_param(node, PARAM_CONN_LIST_LEN);
    if (cl == UINT32_MAX)
        return 0;
    unsigned bits = (cl & 0x80) ? 16 : 8, range = 1u << (bits - 1);
    unsigned len = cl & 0x7f, packed = 0;
    int n = 0;
    for (unsigned i = 0; i < len && n < max; ++i) {
        if (i % (32 / bits) == 0) {
            packed = codec_cmd(node, VERB_GET_CONN_ENTRY | i);
            if (packed == UINT32_MAX) return 0;
        }
        unsigned id = packed & (range - 1);
        if (!id || id > UINT8_MAX) return 0;
        if (packed & range) {
            if (!n || id <= out[n-1]) return 0;
            for (unsigned k = out[n-1] + 1u; k < id && n < max; ++k)
                out[n++] = k;
        }
        if (n < max) out[n++] = id;
        packed >>= bits;
    }
    return n;
}

/* A pin is usable only if a real connection leads to a matching DAC.
 * A mixer uses input amp indices. A selector uses a connection index. */
static int
find_dac(hda_route_t *route, uint8_t node, unsigned depth, unsigned digital)
{
    uint32_t cap = get_param(node, PARAM_AUDIO_WIDGET_CAP);
    unsigned type = (cap >> 20) & 0xf;
    if (cap == UINT32_MAX || depth > 4 ||
        (type != WIDGET_DAC && type != WIDGET_MIXER && type != WIDGET_SELECTOR &&
         !(type == WIDGET_PIN && depth == 0)))
        return -1;
    if ((cap & WCAP_POWER) && !power_on(node))
        return -1;
    if (type == WIDGET_DAC)
        return (cap & WCAP_DIGITAL) == digital ? node : -1;

    uint8_t cl[16];
    int n = conn_list(node, cl, 16);
    for (int i = 0; i < n; i++) {
        int dac = find_dac(route, cl[i], depth + 1, digital);
        if (dac < 0)
            continue;
        if (type != WIDGET_MIXER && n > 1 &&
            codec_cmd(node, VERB_SET_CONN_SELECT | (unsigned)i) == UINT32_MAX)
            continue;
        if (!enable_amp(route, node, cap, 0, type == WIDGET_MIXER ? (unsigned)i : 0))
            continue;
        if (type != WIDGET_PIN && !enable_amp(route, node, cap, 1, 0))
            continue;
        return dac;
    }
    return -1;
}

/* PAUSE latency varies by CPU. Use the calibrated TSC even before timer
 * interrupts start. As for LAPIC startup, err long if calibration failed. */
static void
hda_delay_us(uint32_t us)
{
    uint64_t hz = arch_tsc_hz();
    uint64_t cycles = (hz ? (hz + 999999u) / 1000000u : 10000u) * us;
    uint64_t start = arch_get_cycles();
    while (arch_get_cycles() - start < cycles)
        arch_pause();
}

static int
hda_set_crst(uint32_t state)
{
    w32(HDA_GCTL, (m32(HDA_GCTL) & ~GCTL_CRST) | state);
    for (unsigned i = 0; i < 1000; i++) {
        uint32_t ctl = m32(HDA_GCTL);
        if (ctl == UINT32_MAX)
            return 0;
        if ((ctl & GCTL_CRST) == state)
            return 1;
        hda_delay_us(100);
    }
    printk("[HDA] reset timeout, requested CRST=%u\n", state);
    return 0;
}

/* Bring up an HDA controller: enable PCI memory + bus-master, map BAR0 into
 * s_mmio, reset it, set s_sd_base. Returns the codec-presence bitmap (STATESTS)
 * or 0 on failure / no codec. */
static uint16_t
controller_up(const pcie_device_t *d)
{
    s_mmio = NULL;
    if (!d->bar[0] || (d->bar[0] & 0xFFFu))
        return 0;
    const unsigned enable = (1u << 1) | (1u << 2);
    uint32_t cmd = pcie_read32(d->bus, d->dev, d->fn, 0x04);
    if (cmd == UINT32_MAX)
        return 0;
    /* The upper half is PCI status, with write-one-to-clear flags. */
    pcie_write32(d->bus, d->dev, d->fn, 0x04, (cmd & 0xFFFFu) | enable);
    cmd = pcie_read32(d->bus, d->dev, d->fn, 0x04);
    if (cmd == UINT32_MAX || (cmd & enable) != enable)
        return 0;

    if (d->vendor_id == 0x1022 && d->device_id == 0x15E3) {
        /* Ryzen's analog HDA uses the AMD southbridge snoop control at
         * PCI byte 0x42. Both PCM and BDL pages are write-back cached. */
        const uint32_t mask = 7u << 16, snoop = 2u << 16;
        uint32_t misc = pcie_read32(d->bus, d->dev, d->fn, 0x40);
        if (misc == UINT32_MAX)
            return 0;
        if ((misc & mask) != snoop) {
            pcie_write32(d->bus, d->dev, d->fn, 0x40, (misc & ~mask) | snoop);
            misc = pcie_read32(d->bus, d->dev, d->fn, 0x40);
            if ((misc & mask) != snoop)
                printk("[HDA] AMD DMA snoop setting did not latch\n");
        }
    }

    s_mmio = map_mmio(d->bar[0], 4);
    if (!s_mmio)
        return 0;

    if (m32(HDA_GCTL) & GCTL_CRST)
        w16(HDA_STATESTS, HDA_SDIN_MASK);   /* discard firmware's sticky events */
    if (!hda_set_crst(0))
        return 0;
    hda_delay_us(100);                /* codec PLL settle while reset is asserted */
    if (!hda_set_crst(GCTL_CRST))
        return 0;
    hda_delay_us(1000);               /* allow all 25 frames for SDIN discovery */

    uint16_t gcap = m16(HDA_GCAP);
    if (gcap == UINT16_MAX || !(gcap >> 12))
        return 0;                     /* no dedicated output stream */
    s_sd_base = 0x80u + ((gcap >> 8) & 0xFu) * 0x20u;
    uint16_t st = m16(HDA_STATESTS);
    return st == UINT16_MAX ? 0 : st & HDA_SDIN_MASK;
}

static int
configure_pin(hda_route_t *route, uint8_t pin, uint32_t cap, uint32_t pincap, unsigned device)
{
    hda_route_t next = { .pin = pin, .control = 0x40 };
    int dac = find_dac(&next, pin, 0, cap & WCAP_DIGITAL);
    if (dac < 0)
        return 0;
    uint32_t dac_cap = get_param(dac, PARAM_AUDIO_WIDGET_CAP);
    if (dac_cap == UINT32_MAX ||
        codec_cmd(dac, VERB_SET_CONV_FMT | 0x0011u) == UINT32_MAX ||
        codec_cmd(dac, VERB_SET_CONV_STREAM | (STREAM_TAG << 4)) == UINT32_MAX ||
        (codec_cmd(dac, VERB_GET_CONV_STREAM) & 0xffu) != (STREAM_TAG << 4) ||
        !enable_amp(&next, dac, dac_cap, 1, 0))
        return 0;

    if (device == CFG_DEV_HP_OUT && (pincap & (1u << 3)))
        next.control |= 0x80;               /* headphone drive */
    if (!enable_amp(&next, pin, cap, 1, 0))
        return 0;
    if (pincap & PIN_CAP_EAPD) {
        /* Enable the external speaker amplifier without changing BTL or
         * channel swap. A pin with no EAPD capability needs no such verb. */
        uint32_t old = codec_cmd(pin, VERB_GET_EAPD);
        if (old == UINT32_MAX ||
            codec_cmd(pin, VERB_SET_EAPD | (old & 7u) | 2u) == UINT32_MAX)
            return 0;
        uint32_t readback = codec_cmd(pin, VERB_GET_EAPD);
        if (readback == UINT32_MAX || !(readback & 2u))
            return 0;
    }
    /* Leave the alternate output disabled, even if firmware enabled it. */
    unsigned ctl = route == &s_standby ? 0 : next.control;
    if (codec_cmd(pin, VERB_SET_PIN_CTL | ctl) == UINT32_MAX)
        return 0;
    uint32_t readback = codec_cmd(pin, VERB_GET_PIN_CTL);
    if (readback == UINT32_MAX || (readback & 0x40u) != (ctl & 0x40u))
        return 0;
    next.dac = dac;
    next.output = (cap & WCAP_DIGITAL) ? "digital" :
                  device == CFG_DEV_SPEAKER ? "speaker" :
                  device == CFG_DEV_HP_OUT ? "headphones" : "line";
    *route = next;
    return 1;
}

/* A timed-out response has the presence bit set. Report unknown separately
 * so a bad read cannot route audio to either device. */
static int
jack_sense(uint8_t pin, int trigger)
{
    if (trigger && codec_cmd(pin, VERB_SET_PIN_SENSE) == UINT32_MAX)
        return -1;
    uint32_t sense = codec_cmd(pin, VERB_GET_PIN_SENSE);
    return sense == UINT32_MAX ? -1 : !!(sense & PIN_SENSE_PRESENT);
}

static int
analog_pin(hda_route_t *route, uint8_t pin, unsigned device)
{
    uint32_t cap = get_param(pin, PARAM_AUDIO_WIDGET_CAP);
    uint32_t pc = get_param(pin, PARAM_PIN_CAP);
    return cap != UINT32_MAX && pc != UINT32_MAX &&
           configure_pin(route, pin, cap, pc, device);
}

/* Renoir can enumerate the GPU's HDMI codec ahead of the analog controller.
 * Try plugged headphones and speakers first, other analog outputs next,
 * then digital. A speaker often precedes the jack in the widget list. */
static int
codec_find_out(int want)
{
    uint32_t sub = get_param(0, PARAM_SUBNODE_COUNT);
    unsigned first = (sub >> 16) & 0xff, end = first + (sub & 0xff);
    if (!first || end > 256) return 0;
    for (unsigned fg = first; fg < end; fg++) {
        if ((get_param(fg, PARAM_FN_GROUP_TYPE) & 0xff) != 1 || !power_on(fg))
            continue;
        s_afg = fg;
        uint32_t widgets = get_param(fg, PARAM_SUBNODE_COUNT);
        unsigned start = (widgets >> 16) & 0xff, limit = start + (widgets & 0xff);
        if (!start || limit > 256) continue;
        uint8_t speakers[256], jack = 0, trigger = 0;
        unsigned count = 0;
        for (unsigned w = start; w < limit; w++) {
            uint32_t cap = get_param(w, PARAM_AUDIO_WIDGET_CAP);
            if (((cap >> 20) & 0xf) != WIDGET_PIN)
                continue;
            uint32_t pc = get_param(w, PARAM_PIN_CAP);
            if (pc == UINT32_MAX || !(pc & PIN_CAP_OUT))
                continue;
            uint32_t cfg = codec_cmd(w, VERB_GET_CFG_DEFAULT);
            if (cfg == UINT32_MAX || (cfg >> 30) == CFG_CONN_NONE)
                continue;
            unsigned dev = (cfg >> 20) & 0xf;
            if (want == 2 && !(cap & WCAP_DIGITAL)) {
                if (dev == CFG_DEV_SPEAKER)
                    speakers[count++] = w;
                else if (dev == CFG_DEV_HP_OUT && !s_route.output &&
                         (pc & PIN_CAP_PRESENCE) && !(cfg & CFG_NO_PRESENCE) &&
                         (cfg >> 30) != CFG_CONN_FIXED &&
                         (!(cap & WCAP_POWER) || power_on(w))) {
                    int present = jack_sense(w, pc & PIN_CAP_TRIGGER);
                    if ((present > 0 && configure_pin(&s_route, w, cap, pc, dev)) ||
                        (present == 0 && !jack)) {
                        jack = w;
                        trigger = !!(pc & PIN_CAP_TRIGGER);
                    }
                }
                continue;
            }
            int rank = (cap & WCAP_DIGITAL) ? 0 :
                       (dev == CFG_DEV_LINE_OUT || dev == CFG_DEV_HP_OUT) ? 1 : -1;
            if (rank == want && configure_pin(&s_route, w, cap, pc, dev))
                return 1;
        }
        if (s_route.output) {
            /* A firmware-enabled speaker can share the headphone DAC. */
            for (unsigned i = 0; i < count; i++) {
                if (!s_jack && analog_pin(&s_standby, speakers[i], CFG_DEV_SPEAKER)) {
                    s_jack = jack;
                    s_trigger = trigger;
                    continue;
                }
                uint32_t ctl = codec_cmd(speakers[i], VERB_GET_PIN_CTL);
                if (ctl != UINT32_MAX && (ctl & 0x40u))
                    codec_cmd(speakers[i], VERB_SET_PIN_CTL | (ctl & 0x3fu));
            }
            return 1;
        }
        for (unsigned i = 0; i < count; i++) {
            if (analog_pin(&s_route, speakers[i], CFG_DEV_SPEAKER)) {
                if (jack && analog_pin(&s_standby, jack, CFG_DEV_HP_OUT)) {
                    s_jack = jack;
                    s_trigger = trigger;
                }
                return 1;
            }
        }
    }
    return 0;
}

void
hda_init(void)
{
    int ndev = pcie_device_count();
    const pcie_device_t *devs = pcie_get_devices();
    for (int want = 2; want >= 0 && !s_route.output; want--) {
        for (int i = 0; i < ndev && !s_route.output; i++) {
            const pcie_device_t *d = &devs[i];
            if (d->class_code != 0x04 || d->subclass != 0x03)
                continue;
            uint16_t st = controller_up(d);
            for (unsigned slot = 0; slot < 15; slot++) {
                if (!(st & (1u << slot))) continue;
                s_codec = slot;
                if (codec_find_out(want)) {
                    s_controller = d;
                    s_codec_id = get_param(0, 0);
                    break;
                }
            }
            if (!s_route.output && s_mmio) {
                kva_unmap_keep_frames((void *)s_mmio, 4);
                s_mmio = NULL;
            }
        }
    }
    if (!s_route.output)
        return;
    printk("[HDA] route: codec %u pin n%u (%s) <- DAC n%u\n",
           (unsigned)s_codec, (unsigned)s_route.pin, s_route.output, (unsigned)s_route.dac);

    /* ── Allocate the playback DMA buffers (filled later by /dev/audio) ──────
     * The PCM buffer is DMA-safe (<4GB) scattered pages with contiguous VA, so
     * each BDL entry maps one page. The BDL itself must be physically
     * contiguous (the controller reads it linearly) — 2 pages hold 512 entries
     * (2 MB of audio). */
    uint64_t bdl_pa = pmm_alloc_contig_low(2);
    if (!bdl_pa)
        return;
    s_bdl = (hda_bdl_entry_t *)map_dma(bdl_pa, 2);
    if (!s_bdl)
        return;
    s_bdl_pa = bdl_pa;

    uint32_t want = MAX_AUDIO_PAGES;
    void *buf = NULL;
    while (want >= 64u) {
        buf = kva_alloc_pages_low(want);
        if (buf) break;
        want /= 2u;
    }
    if (!buf)
        return;
    s_buf       = (volatile uint8_t *)buf;
    s_buf_bytes = want * 4096u;

    waitq_init(&s_space_wq);
    s_ready = 1;
    printk("[HDA] OK: codec %u DAC node %u pin node %u, /dev/audio %u KB ready\n",
           s_codec, (unsigned)s_route.dac, (unsigned)s_route.pin, s_buf_bytes / 1024u);
}

/* ── Playback engine ──────────────────────────────────────────────────────── */

int
hda_present(void)
{
    return s_ready;
}

static void
hda_stop(void)
{
    if (!s_ready) return;
    w32(s_sd_base + SD_CTL, m32(s_sd_base + SD_CTL) & ~SDCTL_RUN);
    s_streaming = 0;
}

/* Advance the play position from the hardware LPIB (link position in buffer),
 * carrying wraps so s_ppos is monotonic. Caller holds s_lock. */
static void
hda_update_ppos(void)
{
    if (!s_streaming) return;
    uint32_t lpib = m32(s_sd_base + SD_LPIB);
    if (lpib < s_last_lpib)
        s_wrap_base += s_buf_bytes;        /* LPIB wrapped past the ring end */
    s_last_lpib = lpib;
    uint64_t p = s_wrap_base + lpib;
    /* A tick may arrive after DMA passed the last submitted byte. */
    if (p > s_ppos) s_ppos = p < s_wpos ? p : s_wpos;
}

/* Once drained, stop the cyclic DMA even if the writer is only pausing.
 * A refill starts at descriptor zero, preserving the session clock. */
static int
hda_pause_if_drained_locked(void)
{
    if (!s_streaming || s_ppos != s_wpos)
        return 0;
    hda_stop();
    s_played_base += s_ppos;
    s_wpos = s_ppos = 0;
    return 1;
}

/* Free space the producer may write without overwriting unplayed audio.
 * Caller holds s_lock. */
static uint64_t
hda_free_locked(void)
{
    hda_update_ppos();
    uint64_t inflight = s_wpos - s_ppos;
    return inflight < s_buf_bytes ? s_buf_bytes - inflight : 0;
}

/* A failed sink must wake blocked writers so they can return an error. */
static int
hda_write_ready(void)
{
    irqflags_t f = spin_lock_irqsave(&s_lock);
    int ready = s_dead || hda_free_locked() > 0;
    spin_unlock_irqrestore(&s_lock, f);
    return ready;
}

/* Program the BDL over the WHOLE ring and run the stream continuously. LPIB is
 * the read pointer; the producer fills ahead of it. Caller holds s_lock. */
static int
hda_start_stream(void)
{
    uint32_t sd = s_sd_base;
    if (!wait_bits(sd + SD_CTL, SDCTL_RUN, 0))
        goto fail;
    w32(sd + SD_CTL, m32(sd + SD_CTL) | SDCTL_SRST);
    if (!wait_bits(sd + SD_CTL, SDCTL_SRST, SDCTL_SRST))
        goto fail;
    w32(sd + SD_CTL, m32(sd + SD_CTL) & ~SDCTL_SRST);
    if (!wait_bits(sd + SD_CTL, SDCTL_SRST, 0))
        goto fail;

    uint32_t pages = s_buf_bytes / 4096u;
    for (uint32_t i = 0; i < pages; i++) {
        s_bdl[i].addr = kva_page_phys((void *)(s_buf + i * 4096u));
        s_bdl[i].len  = 4096u;
        s_bdl[i].ioc  = 0u;
    }

    w32(sd + SD_BDPL, (uint32_t)s_bdl_pa);
    w32(sd + SD_BDPU, (uint32_t)(s_bdl_pa >> 32));
    w32(sd + SD_CBL, s_buf_bytes);         /* cyclic over the whole ring */
    w16(sd + SD_LVI, (uint16_t)(pages - 1u));
    w16(sd + SD_FMT, 0x0011);              /* 48k 16-bit stereo */
    uint32_t ctl = m32(sd + SD_CTL);
    ctl = (ctl & ~(0xFu << 20)) | (STREAM_TAG << 20);
    w32(sd + SD_CTL, ctl);
    w8(sd + SD_STS, SD_STS_BCIS);
    arch_wmb();

    s_last_lpib = 0;
    s_wrap_base = 0;
    s_ppos = 0;
    w32(sd + SD_CTL, m32(sd + SD_CTL) | SDCTL_RUN);
    if (!wait_bits(sd + SD_CTL, SDCTL_RUN, SDCTL_RUN))
        goto fail;
    s_streaming = 1;
    return 1;

fail:
    hda_stop();
    s_dead = 1;
    return 0;
}

/* Append PCM (48 kHz/16-bit/stereo) to the streaming ring. Blocks when the ring
 * is full until the DMA drains space (a track of any length streams through).
 * The first write of a session resets the ring and close() lets it drain.
 * On interruption or a stalled sink, return the buffered prefix, or an errno
 * if nothing was buffered. Called from sys_write with a kernel staging buffer. */
int
hda_audio_write(const void *buf, uint32_t len)
{
    if (len == 0)
        return 0;
    if (!s_ready)
        return -ENODEV;

    irqflags_t f = spin_lock_irqsave(&s_lock);
    if (s_closed) {                        /* first write of a new session */
        hda_stop();
        s_wpos = 0; s_ppos = 0; s_wrap_base = 0; s_last_lpib = 0;
        s_played_base = 0; s_closed = 0; s_dead = 0;
    }
    spin_unlock_irqrestore(&s_lock, f);

    const uint8_t *src = (const uint8_t *)buf;
    uint32_t done = 0;
    while (done < len) {
        f = spin_lock_irqsave(&s_lock);
        if (s_dead) {
            spin_unlock_irqrestore(&s_lock, f);
            return done ? (int)done : -EIO;
        }
        uint64_t free = hda_free_locked();
        if (free == 0) {
            spin_unlock_irqrestore(&s_lock, f);
            int rc;
            uint64_t deadline = arch_get_ticks() + 300;   /* 3 s anti-hang */
            wait_event_timeout(&s_space_wq, hda_write_ready(), deadline, rc);
            if (rc == BLOCK_EINTR)
                return done ? (int)done : -EINTR;
            if (rc == BLOCK_ETIMEDOUT) {
                f = spin_lock_irqsave(&s_lock);
                /* The DMA may have freed space after the wait timed out. */
                int stalled = !s_dead && hda_free_locked() == 0;
                if (stalled)
                    s_dead = 1;
                spin_unlock_irqrestore(&s_lock, f);
                if (stalled) {
                    waitq_wake_all(&s_space_wq);
                    return done ? (int)done : -EIO;
                }
            }
            continue;
        }
        int drained = hda_pause_if_drained_locked();
        uint32_t woff = (uint32_t)(s_wpos % s_buf_bytes);
        uint32_t cont = s_buf_bytes - woff;       /* contiguous to ring end */
        uint32_t n = len - done;
        if ((uint64_t)n > free) n = (uint32_t)free;
        if (n > cont) n = cont;
        __builtin_memcpy((void *)(s_buf + woff), src + done, n);
        s_wpos += n;
        done += n;
        if (!s_streaming && (s_wpos >= HDA_PREBUFFER || s_wpos >= s_buf_bytes / 2u) &&
            !hda_start_stream()) {
            spin_unlock_irqrestore(&s_lock, f);
            waitq_wake_all(&s_space_wq);
            return -EIO;
        }
        spin_unlock_irqrestore(&s_lock, f);
        if (drained)
            waitq_wake_all(&s_space_wq);  /* may have stopped before the tick */
    }
    return (int)len;
}

/* DMA may run past the last sample until the next tick. Pad with silence
 * only in free space: on a full ring the write offset is the next sample to
 * play. Polls finish the padding as DMA drains. Caller holds s_lock. */
static void
hda_silence_tail_locked(uint64_t free)
{
    uint32_t target = free < 8192u ? (uint32_t)free : 8192u;
    if (s_silenced >= target) return;
    uint32_t off = (uint32_t)((s_wpos + s_silenced) % s_buf_bytes);
    uint32_t n = target - s_silenced;
    uint32_t first = s_buf_bytes - off;
    if (first > n) first = n;
    __builtin_memset((void *)(s_buf + off), 0, first);
    if (n > first)
        __builtin_memset((void *)s_buf, 0, n - first);
    s_silenced = target;
}

/* Let DMA drain the buffered tail without blocking the exiting player.
 * hda_poll() stops it at the end. */
void
hda_audio_close(void)
{
    if (!s_ready) return;
    irqflags_t f = spin_lock_irqsave(&s_lock);
    if (!s_closed) {
        s_silenced = 0;
        if (s_wpos)
            hda_silence_tail_locked(hda_free_locked());
        if (!s_dead && !s_streaming && s_wpos >= 4)
            hda_start_stream();            /* short clip never hit the prebuffer */
        s_closed = 1;
    }
    spin_unlock_irqrestore(&s_lock, f);
}

/* Stop playback immediately and discard the buffered tail (Tunes' Stop button).
 * Unlike close (which drains), this halts the DMA now and resets the session. */
int
hda_audio_stop(void)
{
    if (!s_ready) return -ENODEV;
    irqflags_t f = spin_lock_irqsave(&s_lock);
    hda_stop();
    s_closed = 1;
    s_played_base = 0;
    s_wpos = s_ppos = 0;
    spin_unlock_irqrestore(&s_lock, f);
    waitq_wake_all(&s_space_wq);     /* free any writer blocked on the ring */
    return 0;
}

/* Milliseconds of audio actually played on the current stream (LPIB-derived,
 * so it tracks what the user is *hearing* — the A/V master clock, not what's
 * merely buffered). Resets to 0 at each new write session. 0 when idle or no
 * HDA. Format is fixed 48 kHz / 16-bit / stereo = 4 bytes/frame → 192 bytes/ms
 * (matches SD_FMT 0x0011 programmed in hda_start_stream). */
uint64_t
hda_play_position_ms(void)
{
    if (!s_ready) return 0;
    irqflags_t f = spin_lock_irqsave(&s_lock);
    hda_update_ppos();
    uint64_t bytes = s_played_base + s_ppos;
    spin_unlock_irqrestore(&s_lock, f);
    return bytes / 192u;
}

/* Timer tick: advance the play position, wake a blocked writer (space freed),
 * and stop the DMA once it has played everything the producer wrote. */
void
hda_poll(void)
{
    if (!s_ready || !s_streaming) return;
    irqflags_t f = spin_lock_irqsave(&s_lock);
    uint64_t free = hda_free_locked();
    hda_pause_if_drained_locked();
    if (s_closed && s_streaming)
        hda_silence_tail_locked(free);
    spin_unlock_irqrestore(&s_lock, f);
    waitq_wake_all(&s_space_wq);
}

/* Tiny buffer formatters (no libc) for hda_dump. */
static char *d_str(char *p, const char *s) { while (*s) *p++ = *s++; return p; }
static char *d_dec(char *p, uint32_t v)
{
    char t[10]; int i = 0;
    if (!v) { *p++ = '0'; return p; }
    while (v) { t[i++] = (char)('0' + v % 10); v /= 10; }
    while (i) *p++ = t[--i];
    return p;
}
static char *d_hex(char *p, uint32_t v)
{
    static const char hx[] = "0123456789abcdef";
    char t[8]; int i = 0;
    if (!v) { *p++ = '0'; return p; }
    while (v) { t[i++] = hx[v & 0xF]; v >>= 4; }
    while (i) *p++ = t[--i];
    return p;
}

/* Format the codec widget graph into buf (for /proc/hda). Re-issues codec
 * verbs each call. Returns the length written. */
int
hda_dump(char *buf, int bufsz)
{
    if (bufsz < 96) return 0;
    char *p = buf, *end = buf + bufsz - 96;   /* leave margin per line */
    if (!s_mmio || !s_ready) {
        p = d_str(p, "no HDA codec\n");
        *p = '\0';
        return (int)(p - buf);
    }
    p = d_str(p, "codec "); p = d_dec(p, s_codec);
    p = d_str(p, " afg ");  p = d_dec(p, s_afg);
    p = d_str(p, " id=0x"); p = d_hex(p, s_codec_id);
    p = d_str(p, " pci="); p = d_hex(p, s_controller->vendor_id);
    *p++ = ':'; p = d_hex(p, s_controller->device_id); *p++ = '\n';

    /* Keep the complete playback summary within 'head -n 3 /proc/hda'.
     * Read back the hardware so a lost route is visible after boot. */
    if (p < end) {
        irqflags_t flags = spin_lock_irqsave(&s_cmd_lock);
        hda_route_t route = s_route;
        uint32_t ctl = codec_cmd_locked(route.pin, VERB_GET_PIN_CTL);
        spin_unlock_irqrestore(&s_cmd_lock, flags);
        p = d_str(p, route.output);
        p = d_str(p, " n"); p = d_dec(p, route.pin);
        p = d_str(p, " <- DAC n"); p = d_dec(p, route.dac);
        p = d_str(p, " pin=0x"); p = d_hex(p, ctl);
        if (get_param(route.pin, PARAM_PIN_CAP) & PIN_CAP_EAPD) {
            p = d_str(p, " eapd=0x"); p = d_hex(p, codec_cmd(route.pin, VERB_GET_EAPD));
        }
        p = d_str(p, " stream=0x"); p = d_hex(p, codec_cmd(route.dac, VERB_GET_CONV_STREAM));
        *p++ = '\n';
    }
    if (p < end) {
        irqflags_t flags = spin_lock_irqsave(&s_lock);
        p = d_str(p, s_dead ? "stalled" : s_streaming ? "playing" : "idle");
        p = d_str(p, " played_ms="); p = d_dec(p, (s_played_base + s_ppos) / 192u);
        p = d_str(p, " lpib="); p = d_dec(p, m32(s_sd_base + SD_LPIB));
        p = d_str(p, " status=0x"); p = d_hex(p, m8(s_sd_base + SD_STS));
        spin_unlock_irqrestore(&s_lock, flags);
        *p++ = '\n';
    }

    uint32_t wsub = get_param(s_afg, PARAM_SUBNODE_COUNT);
    unsigned ws = (wsub >> 16) & 0xff, wc = wsub & 0xff;
    for (unsigned w = ws; w < ws + wc && w < 256 && p < end; w++) {
        uint32_t cap = get_param(w, PARAM_AUDIO_WIDGET_CAP);
        uint32_t type = (cap >> 20) & 0xFu;
        p = d_str(p, "n"); p = d_dec(p, w); p = d_str(p, " ");
        if (type == WIDGET_PIN) {
            uint32_t cfg = codec_cmd(w, VERB_GET_CFG_DEFAULT);
            p = d_str(p, "PIN cfg=0x"); p = d_hex(p, cfg);
            p = d_str(p, " dev=");  p = d_dec(p, (cfg >> 20) & 0xF);
            p = d_str(p, " conn="); p = d_dec(p, (cfg >> 30) & 0x3);
        } else {
            const char *tn = type == WIDGET_DAC      ? "DAC" :
                             type == WIDGET_MIXER    ? "MIX" :
                             type == WIDGET_SELECTOR ? "SEL" : "w";
            p = d_str(p, tn); p = d_str(p, " type="); p = d_dec(p, type);
        }
        p = d_str(p, " wcap=0x"); p = d_hex(p, cap); *p++ = '\n';

        uint8_t cl[16];
        int nc = conn_list(w, cl, 16);
        for (int i = 0; i < nc && p < end; i++) {
            p = d_str(p, "  <- n"); p = d_dec(p, cl[i]); *p++ = '\n';
        }
    }
    *p = '\0';
    return (int)(p - buf);
}

/* Attenuate once. Writing the DAC gain to a mute-only speaker pin leaves
 * some codecs silent, and applying the same attenuation twice compounds it. */
static int
gain_locked(const hda_route_t *route, int pct)
{
    if (!route->volume_node) return 0;
    unsigned gain = (route->unity * (unsigned)pct) / 100u;
    if (!pct && route->can_mute) gain = 0x80;
    return codec_cmd_locked(route->volume_node, VERB_SET_AMP | 0xb000u | gain) != UINT32_MAX;
}

int
hda_set_volume(int pct)
{
    if (!s_ready) return -ENODEV;
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    irqflags_t f = spin_lock_irqsave(&s_cmd_lock);
    int ok = gain_locked(&s_route, pct);
    if (ok) s_percent = pct;
    spin_unlock_irqrestore(&s_cmd_lock, f);
    return ok ? 0 : -EIO;
}

static int
pin_output_locked(uint8_t pin, uint8_t ctl)
{
    if (codec_cmd_locked(pin, VERB_SET_PIN_CTL | ctl) == UINT32_MAX)
        return 0;
    uint32_t actual = codec_cmd_locked(pin, VERB_GET_PIN_CTL);
    return actual != UINT32_MAX && (actual & 0x40u) == (ctl & 0x40u);
}

/* Single writer. Require two consecutive samples, including on unplug.
 * A timeout or bouncing contact must not turn speakers on. No stream
 * descriptor, DMA position or pending audio is touched during a switch. */
static void
jack_update(void)
{
    static int pending;
    int present = jack_sense(s_jack, s_trigger);
    if (present < 0 || present == (s_route.pin == s_jack)) {
        pending = 0;
        return;
    }
    if (!pending) {
        pending = 1;
        return;
    }
    pending = 0;
    irqflags_t f = spin_lock_irqsave(&s_cmd_lock);
    /* On codecs with separate amps, restore gain before enabling output. */
    if (s_route.volume_node != s_standby.volume_node &&
        (s_standby.volume_node ? !gain_locked(&s_standby, s_percent) : s_percent < 100))
        goto done;
    if (!pin_output_locked(s_route.pin, 0) ||
        !pin_output_locked(s_standby.pin, s_standby.control)) {
        /* Even an unanswered write may have reached the pin. */
        if (pin_output_locked(s_standby.pin, 0))
            pin_output_locked(s_route.pin, s_route.control);
        goto done;
    }
    hda_route_t old = s_route;
    s_route = s_standby;
    s_standby = old;
done:
    spin_unlock_irqrestore(&s_cmd_lock, f);
}

/* Codec verbs can time out. Keep them out of hda_poll's timer interrupt.
 * Only a system with a wired sense circuit and two usable routes needs
 * this task. The timed wait is independent of PCM writes and wakeups. */
static void
jack_worker(void)
{
    waitq_t timer = WAITQ_INIT;
    for (;;) {
        arch_disable_irq();
        uint64_t deadline = arch_get_ticks() + 10;  /* 100 ms */
        int rc;
        wait_event_timeout(&timer, 0, deadline, rc);
        arch_enable_irq();
        if (rc == BLOCK_ETIMEDOUT)
            jack_update();
    }
}

void
hda_start_jack_monitor(void)
{
    if (s_ready && s_jack && !sched_spawn(jack_worker))
        printk("[HDA] cannot start jack detection, keeping boot output\n");
}
