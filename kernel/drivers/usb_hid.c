/* usb_hid.c — USB HID boot-protocol keyboard driver */
#include "usb_hid.h"
#include "kbd_layout.h"

/* Forward declaration — implemented in kbd.c (Phase 22 Task 4) */
void kbd_usb_inject(uint8_t ascii);

/* Previous report for detecting key press/release transitions */
static usb_hid_report_t s_prev_report;
static kbd_state_t s_keyboard;

/* USB boot keyboard usage IDs to the evdev codes used by the layout. */
static const uint8_t hid_keycode[] = {
    [0x04] = 30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, /* a–m */
    [0x11] = 49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44, /* n–z */
    [0x1e] = 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, /* 1–9, 0 */
    [0x28] = 28, 1, 14, 15, 57, /* Enter, Escape, Backspace, Tab, Space */
    [0x2d] = 12, 13, 26, 27, 43, /* - = [ ] backslash */
    [0x33] = 39, 40, 41, 51, 52, 53, /* ; ' ` , . / */
    [0x3a] = KBD_F1, KBD_F2, KBD_F3, [0x3e] = KBD_F5, KBD_F6, [0x41] = KBD_F8,
    [0x46] = KBD_PRINT,
    [0x4a] = KBD_HOME, [0x4d] = KBD_END,
    [0x4f] = KBD_RIGHT, KBD_LEFT, KBD_DOWN, KBD_UP,
    [0x54] = KBD_KPSLASH, 55, 74, 78, KBD_KPENTER, /* / * - + Enter */
    [0x7f] = KBD_MUTE, KBD_VOLUP, KBD_VOLDOWN,
};

void usb_hid_process_report(const uint8_t *data, uint32_t len)
{
    uint32_t i, j;
    if (len < sizeof(usb_hid_report_t)) return;
    const usb_hid_report_t *report = (const usb_hid_report_t *)data;
#ifdef AEGIS_DEVELOPMENT
    /* A HID boot report is a snapshot. Deliver key-up transitions as
     * well as key-down during confirmation. Rollover is not a release. */
    for (i = 0; i < 6; i++)
        if (report->keys[i] >= 1 && report->keys[i] <= 3) return;
    for (i = 0; i < 6; i++) {
        uint8_t key = s_prev_report.keys[i];
        if (!key || key >= sizeof(hid_keycode)) continue;
        for (j = 0; j < 6 && report->keys[j] != key; j++) {}
        if (j == 6)
            development_key(&s_keyboard.boot, hid_keycode[key], 0);
    }
#endif
    kbd_set_mods(&s_keyboard, report->modifier, kbd_usb_inject);

    /* Find newly pressed keys (in current report but not in previous) */
    for (i = 0; i < 6; i++) {
        uint8_t key = report->keys[i];
        if (key == 0) continue;

        /* Check if this key was already pressed in previous report */
        int already_pressed = 0;
        for (j = 0; j < 6; j++) {
            if (s_prev_report.keys[j] == key) {
                already_pressed = 1;
                break;
            }
        }
        if (already_pressed) continue;

        if (key < sizeof(hid_keycode) && hid_keycode[key]) {
#ifdef AEGIS_DEVELOPMENT
            if (development_key(&s_keyboard.boot, hid_keycode[key], 1))
                continue;
#endif
            kbd_emit_key(&s_keyboard, hid_keycode[key], kbd_usb_inject);
        }
    }

    /* Save current report */
    s_prev_report.modifier = report->modifier;
    s_prev_report.reserved = report->reserved;
    for (i = 0; i < 6; i++) s_prev_report.keys[i] = report->keys[i];
}
