/* US keyboard layout shared by PS/2, Hyper-V, VirtIO and USB.
 * Use evdev key codes (matching set 1 for the main key block) and HID's
 * modifier bits, so releasing one side never clears the other. */
#ifndef AEGIS_KBD_LAYOUT_H
#define AEGIS_KBD_LAYOUT_H

#include "usb_hid.h"
#include "../tty/tty.h"
#ifdef AEGIS_DEVELOPMENT
#include "development.h"
#endif

typedef struct {
    uint8_t mods, switching, toggles;
#ifdef AEGIS_DEVELOPMENT
    struct development_keys boot;
#endif
} kbd_state_t;

enum {
    KBD_F1 = 59, KBD_F2 = 60, KBD_F3 = 61, KBD_F5 = 63, KBD_F6 = 64, KBD_F8 = 66,
    KBD_KPENTER = 96, KBD_RCTRL = 97, KBD_KPSLASH = 98,
    KBD_PRINT = 99, KBD_RALT = 100,
    KBD_HOME = 102, KBD_UP = 103, KBD_LEFT = 105, KBD_RIGHT = 106,
    KBD_END = 107, KBD_DOWN = 108,
    KBD_MUTE = 113, KBD_VOLDOWN = 114, KBD_VOLUP = 115,
    KBD_PLAYPAUSE = 164, KBD_DIM = 224, KBD_BRIGHTEN = 225,
};

static const char kbd_us_lower[] = {
    0,   '\033', '1', '2', '3', '4', '5', '6',  /* 0x00–0x07 */
    '7', '8', '9', '0', '-', '=',  127,  '\t', /* 0x08–0x0F */
    'q', 'w', 'e', 'r', 't', 'y', 'u', 'i',   /* 0x10–0x17 */
    'o', 'p', '[', ']', '\r',  0,  'a', 's',   /* 0x18–0x1F */
    'd', 'f', 'g', 'h', 'j', 'k', 'l', ';',   /* 0x20–0x27 */
    '\'', '`', 0,  '\\','z', 'x', 'c', 'v',   /* 0x28–0x2F */
    'b', 'n', 'm', ',', '.', '/',  0,   '*',   /* 0x30–0x37 */
    0,   ' '                                    /* 0x38–0x39 */
};

/* US QWERTY scancode set 1 — shifted */
static const char kbd_us_upper[] = {
    0,   '\033', '!', '@', '#', '$', '%', '^',
    '&', '*', '(', ')', '_', '+', 127,  '\t',
    'Q', 'W', 'E', 'R', 'T', 'Y', 'U', 'I',
    'O', 'P', '{', '}', '\r',  0,  'A', 'S',
    'D', 'F', 'G', 'H', 'J', 'K', 'L', ':',
    '"', '~',  0,  '|', 'Z', 'X', 'C', 'V',
    'B', 'N', 'M', '<', '>', '?',  0,   '*',
    0,   ' '
};

/* Private CSI > n t (Alt+Tab) and CSI > n m (media keys), requested
 * by the desktop via raw termios. Report the
 * last Alt release only after a switch on this keyboard. Plain terminals
 * and programs using the old input protocol keep their ESC + Tab. */
static inline void kbd_desktop(uint8_t action, uint8_t final, void (*emit)(uint8_t))
{
    emit('\033'); emit('['); emit('>'); emit(action); emit(final);
}

static inline unsigned kbd_pointer_keys(uint8_t mods)
{
    return (!!(mods & (HID_MOD_LCTRL | HID_MOD_RCTRL))) |
           (!!(mods & (HID_MOD_LSHIFT | HID_MOD_RSHIFT)) << 1);
}

static inline void
kbd_set_mods(kbd_state_t *state, uint8_t mods, void (*emit)(uint8_t))
{
    unsigned old = kbd_pointer_keys(state->mods);
    unsigned now = kbd_pointer_keys(mods);
    if (old != now) tty_pointer_keys(old, now);
    state->mods = mods;
    if (state->switching && !(mods & (HID_MOD_LALT | HID_MOD_RALT))) {
        state->switching = 0;
        if (tty_console_alttab()) kbd_desktop('0', 't', emit);
    }
}

static inline void
kbd_emit_key(kbd_state_t *state, uint16_t key, void (*emit)(uint8_t))
{
    uint8_t mods = state->mods;
    int shift = mods & (HID_MOD_LSHIFT | HID_MOD_RSHIFT);
    int ctrl = mods & (HID_MOD_LCTRL | HID_MOD_RCTRL);
    int alt = mods & (HID_MOD_LALT | HID_MOD_RALT);
    uint8_t c = 0;
    uint8_t suffix = 0;
    /* Some laptops send brightness changes only through firmware.
     * Alt plus the keyboard's function row works on all three transports. */
    if (alt && !ctrl && !shift) {
        switch (key) {
        case KBD_F1: key = KBD_MUTE; break;
        case KBD_F2: key = KBD_VOLDOWN; break;
        case KBD_F3: key = KBD_VOLUP; break;
        case KBD_F5: key = KBD_DIM; break;
        case KBD_F6: key = KBD_BRIGHTEN; break;
        case KBD_F8: key = KBD_PLAYPAUSE; break;
        }
    }
    uint8_t media = 0;
    switch (key) {
    case KBD_MUTE:      media = '0'; break;
    case KBD_VOLDOWN:   media = '1'; break;
    case KBD_VOLUP:     media = '2'; break;
    case KBD_DIM:       media = '3'; break;
    case KBD_BRIGHTEN:  media = '4'; break;
    case KBD_PLAYPAUSE: media = '5'; break;
    }
    if (media) {
        if (tty_console_alttab()) kbd_desktop(media, 'm', emit);
        return;
    }
    switch (key) {
    case KBD_UP:    suffix = 'A'; break;
    case KBD_DOWN:  suffix = 'B'; break;
    case KBD_RIGHT: suffix = 'C'; break;
    case KBD_LEFT:  suffix = 'D'; break;
    case KBD_HOME:  suffix = 'H'; break;
    case KBD_END:   suffix = 'F'; break;
    case KBD_PRINT: suffix = 'p'; break;  /* compositor screenshot */
    case KBD_KPENTER: c = '\r'; break;
    case KBD_KPSLASH: c = '/'; break;
    case 74: c = '-'; break;  /* keypad minus */
    case 78: c = '+'; break;  /* keypad plus */
    default:
        if (key >= sizeof(kbd_us_lower)) return;
        c = shift ? kbd_us_upper[key] : kbd_us_lower[key];
        break;
    }
    if (suffix) {
        emit('\033');
        emit('[');
        emit(suffix);
        return;
    }
    if (!c) return;

    if (c == '\t' && alt && !ctrl && tty_console_alttab()) {
        state->switching = 1;
        kbd_desktop(shift ? '2' : '1', 't', emit);
        return;
    }

    /* Preserve the console's Ctrl-D (EOT) and the compositor's ESC
     * prefixes for Ctrl+Shift and Alt shortcuts. */
    if (ctrl) {
        if (c == 'd' || c == 'D') { emit(0x04); return; }
        c &= 0x1f;
        if (shift) emit('\033');
    }
    if (alt) emit('\033');
    emit(c);
}

/* PS/2 and VirtIO send transitions. USB supplies a complete modifier mask. */
static inline void
kbd_key_event(kbd_state_t *state, uint16_t key, int down, void (*emit)(uint8_t))
{
#ifdef AEGIS_DEVELOPMENT
    if (development_key(&state->boot, key, down)) return;
#endif
    uint8_t bit;
    switch (key) {
    case 29:        bit = HID_MOD_LCTRL; break;
    case 42:        bit = HID_MOD_LSHIFT; break;
    case 54:        bit = HID_MOD_RSHIFT; break;
    case 56:        bit = HID_MOD_LALT; break;
    case KBD_RCTRL: bit = HID_MOD_RCTRL; break;
    case KBD_RALT:  bit = HID_MOD_RALT; break;
    default:
        /* Typematic repeats should adjust a level but never repeatedly
         * toggle mute or pause. Track physical keys across Alt release. */
        bit = key == KBD_MUTE ? 1 : key == KBD_PLAYPAUSE ? 2 :
              key == KBD_F1 ? 4 : key == KBD_F8 ? 8 : 0;
        if (bit) {
            if (!down) state->toggles &= ~bit;
            else if (state->toggles & bit) return;
            else state->toggles |= bit;
        }
        if (down) kbd_emit_key(state, key, emit);
        return;
    }
    kbd_set_mods(state, down ? state->mods | bit : state->mods & ~bit, emit);
}

#endif /* AEGIS_KBD_LAYOUT_H */
