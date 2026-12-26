/* US keyboard layout shared by PS/2, Hyper-V, VirtIO and USB.
 * Use evdev key codes (matching set 1 for the main key block) and HID's
 * modifier bits, so releasing one side never clears the other. */
#ifndef AEGIS_KBD_LAYOUT_H
#define AEGIS_KBD_LAYOUT_H

#include "usb_hid.h"

enum {
    KBD_KPENTER = 96, KBD_RCTRL = 97, KBD_KPSLASH = 98,
    KBD_PRINT = 99, KBD_RALT = 100,
    KBD_HOME = 102, KBD_UP = 103, KBD_LEFT = 105, KBD_RIGHT = 106,
    KBD_END = 107, KBD_DOWN = 108,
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

static inline void
kbd_emit_key(uint16_t key, uint8_t mods, void (*emit)(uint8_t))
{
    int shift = mods & (HID_MOD_LSHIFT | HID_MOD_RSHIFT);
    int ctrl = mods & (HID_MOD_LCTRL | HID_MOD_RCTRL);
    int alt = mods & (HID_MOD_LALT | HID_MOD_RALT);
    uint8_t c = 0;
    uint8_t suffix = 0;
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
kbd_key_event(uint8_t *mods, uint16_t key, int down, void (*emit)(uint8_t))
{
    uint8_t bit;
    switch (key) {
    case 29:        bit = HID_MOD_LCTRL; break;
    case 42:        bit = HID_MOD_LSHIFT; break;
    case 54:        bit = HID_MOD_RSHIFT; break;
    case 56:        bit = HID_MOD_LALT; break;
    case KBD_RCTRL: bit = HID_MOD_RCTRL; break;
    case KBD_RALT:  bit = HID_MOD_RALT; break;
    default:
        if (down) kbd_emit_key(key, *mods, emit);
        return;
    }
    if (down) *mods |= bit;
    else *mods &= (uint8_t)~bit;
}

#endif /* AEGIS_KBD_LAYOUT_H */
