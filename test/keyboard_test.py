#!/usr/bin/env python3
"""Compare console bytes across keyboards and check VirtIO pointer frames."""

from c_source import ROOT, function, run_host_c

ps2 = (ROOT / "kernel/arch/x86_64/kbd.c").read_text()
virtio = (ROOT / "kernel/drivers/virtio_input.c").read_text()
program = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "usb_hid.c"
#include "usb_mouse.h"

static uint8_t output[64];
static unsigned count;
static int failed;

static void buf_push(uint8_t c)
{
    assert(count < sizeof output);
    output[count++] = c;
}

void kbd_usb_inject(uint8_t c) { if (c) buf_push(c); }

static void expect(const char *device, const char *expected)
{
    if (count != strlen(expected) || memcmp(output, expected, count)) {
        fprintf(stderr, "%s produced", device);
        for (unsigned i = 0; i < count; i++) fprintf(stderr, " %02x", output[i]);
        fprintf(stderr, ", expected");
        while (*expected) fprintf(stderr, " %02x", *expected++);
        fprintf(stderr, "\n");
        failed = 1;
    }
    count = 0;
}
"""
program += function(ps2, "kbd_feed_scancode")
program += r"""
typedef int virtio_dev_t, virtq_t;
#define printk(...) ((void)0)
static mouse_event_t mouse;
static int mouse_pending;

void mouse_inject_scroll(uint8_t b, int16_t x, int16_t y, int16_t z)
{
    assert(!mouse_pending);
    mouse = (mouse_event_t){ b, x, y, z };
    mouse_pending = 1;
}

static void expect_mouse(uint8_t b, int16_t x, int16_t y, int16_t z)
{
    assert(mouse_pending && mouse.buttons == b && mouse.dx == x &&
           mouse.dy == y && mouse.scroll == z);
    mouse_pending = 0;
}
"""
program += virtio[virtio.index("#define VIRTIO_INPUT_MODERN"):virtio.index("void\nvirtio_input_poll")]
program += r"""
static virtq_t *ready;
static int virtq_poll_used(virtq_t *q, uint16_t *id, uint32_t *len)
{
    if (ready != q) return 0;
    ready = NULL;
    *id = 0;
    *len = sizeof(virtio_input_event_t);
    return 1;
}
#define virtq_publish_single(...) ((void)0)
#define virtq_notify(...) ((void)0)
"""
program += function(virtio, "virtio_input_poll")
program += r"""
static void input(int dev, uint16_t type, uint16_t code, uint32_t value)
{
    virtio_input_event_t e = { type, code, value };
    ready = &s_in[dev].eventq;
    s_in[dev].ev_va[0] = (uintptr_t)&e;
    virtio_input_poll();
    assert(!ready);
}

static void event(int dev, uint16_t key, uint32_t value)
{
    input(dev, EV_KEY, key, value);
}

static void report(uint8_t mods, uint8_t key)
{
    uint8_t data[8] = { mods, 0, key };
    usb_hid_process_report(data, sizeof data);
}

int main(void)
{
    /* Both Shifts down, release left, type A ! Backspace, release right,
     * type a Enter Escape Home End Up. Releasing a key emits no bytes. */
    const char expected[] = "A!\177a\r\033\033[H\033[F\033[A";
    const uint8_t scans[] = {
        0x2a, 0x36, 0xaa, 0x1e, 0x9e, 2, 0x82, 14, 0x8e, 0xb6,
        0x1e, 0x9e, 28, 0x9c, 1, 0x81, 0xe0, 0x47, 0xe0, 0xc7,
        0xe0, 0x4f, 0xe0, 0xcf, 0xe0, 0x48, 0xe0, 0xc8,
    };
    for (unsigned i = 0; i < sizeof scans; i++) kbd_feed_scancode(scans[i]);
    expect("PS/2", expected);

    report(HID_MOD_LSHIFT | HID_MOD_RSHIFT, 0);
    report(HID_MOD_RSHIFT, 4);
    report(HID_MOD_RSHIFT, 4);  /* unchanged report */
    report(HID_MOD_RSHIFT, 0x1e);
    report(HID_MOD_RSHIFT, 0x2a);
    const uint8_t usages[] = {4, 0x28, 0x29, 0x4a, 0x4d, 0x52, 0};
    for (unsigned i = 0; i < sizeof usages; i++) report(0, usages[i]);
    expect("USB", expected);

    s_nin = 2;
    s_in[0].active = s_in[1].active = 1;
    event(0, 42, 1); event(0, 54, 1); event(0, 42, 0);
    event(1, 30, 1); event(1, 30, 0);
    expect("second VirtIO keyboard", "a");
    const uint8_t keys[] = {30, 2, 14, 30, 28, 1, 102, 107, 103};
    for (unsigned i = 0; i < sizeof keys; i++) {
        if (i == 3) event(0, 54, 0);
        event(0, keys[i], 1);
        event(0, keys[i], 0);
    }
    expect("VirtIO", expected);

    /* Keep right Ctrl held through a left Ctrl release. Check Ctrl-D,
     * Ctrl+Shift+C, Ctrl+Alt+I, Alt+I, then an unmodified letter. */
    const char shortcuts[] = "\004\033\003\033\t\033ii";
    const uint8_t chord[] = {
        0x1d, 0xe0, 0x1d, 0x9d, 0x20, 0xa0,
        0x2a, 0x2e, 0xae, 0xaa,
        0xe0, 0x38, 0x17, 0x97, 0xe0, 0x9d,
        0x17, 0x97, 0xe0, 0xb8, 0x17, 0x97,
    };
    for (unsigned i = 0; i < sizeof chord; i++) kbd_feed_scancode(chord[i]);
    expect("PS/2 shortcuts", shortcuts);

    report(HID_MOD_LCTRL | HID_MOD_RCTRL, 0);
    report(HID_MOD_RCTRL, 7);
    report(HID_MOD_RCTRL | HID_MOD_LSHIFT, 6);
    report(HID_MOD_RCTRL | HID_MOD_RALT, 12);
    report(HID_MOD_RALT, 0); report(HID_MOD_RALT, 12);
    report(0, 0); report(0, 12);
    expect("USB shortcuts", shortcuts);

    event(0, 29, 1); event(0, 97, 1); event(0, 29, 0);
    event(0, 32, 1); event(0, 32, 0);
    event(0, 42, 1); event(0, 46, 1); event(0, 46, 0); event(0, 42, 0);
    event(0, 100, 1); event(0, 23, 1); event(0, 23, 0); event(0, 97, 0);
    event(0, 23, 1); event(0, 23, 0); event(0, 100, 0);
    event(0, 23, 1); event(0, 23, 0);
    expect("VirtIO shortcuts", shortcuts);

    /* PrintScreen's fake Shift must not consume a real Shift. Keypad
     * operators and Enter keep their meanings with Shift pressed. */
    const char keypad[] = "\033[pA/*-+\r";
    const uint8_t ext[] = {
        0x2a, 0xe0, 0x2a, 0xe0, 0x37, 0xe0, 0xb7, 0xe0, 0xaa,
        0x1e, 0xe0, 0x35, 0x37, 0x4a, 0x4e, 0xe0, 0x1c, 0xaa,
    };
    for (unsigned i = 0; i < sizeof ext; i++) kbd_feed_scancode(ext[i]);
    expect("PS/2 keypad", keypad);
    report(HID_MOD_LSHIFT, 0x46);
    report(HID_MOD_LSHIFT, 4);
    for (int i = 0x54; i <= 0x58; i++) report(HID_MOD_LSHIFT, i);
    expect("USB keypad", keypad);
    event(0, 42, 1);
    const uint8_t extended[] = {99, 30, 98, 55, 74, 78, 96};
    for (unsigned i = 0; i < sizeof extended; i++) event(0, extended[i], 1);
    event(0, 42, 0);
    expect("VirtIO keypad", keypad);

    event(0, 30, 1); event(0, 30, 2); event(0, 30, 0);
    event(0, 30, 3); event(0, 127, 1);
    expect("VirtIO repeat and unknown events", "aa");
    for (int key = 4; key <= 0x38; key++) report(0, key);
    expect("USB US layout", "abcdefghijklmnopqrstuvwxyz1234567890\r\033\177\t -=[]\\;'\x60,./");
    for (int key = 4; key <= 0x38; key++) report(HID_MOD_LSHIFT, key);
    expect("USB shifted US layout", "ABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*()\r\033\177\t _+{}|:\"~<>?");
    assert(!mouse_pending);

    /* One event per poll. Neither a keyboard's SYN_REPORT nor the mouse's
     * own SYN_MT_REPORT ends the partial pointer frame. */
    s_nin = 4;
    s_in[2].active = s_in[3].active = 1;
    input(2, EV_KEY, BTN_LEFT, 1);
    input(2, EV_REL, REL_X, 9);
    input(0, EV_SYN, 0, 0);
    assert(!mouse_pending);
    input(2, EV_SYN, 2, 0);
    assert(!mouse_pending);

    /* The second mouse completes its frame first. */
    input(3, EV_KEY, BTN_RIGHT, 1);
    input(3, EV_REL, REL_Y, -6);
    input(3, EV_SYN, 0, 0);
    expect_mouse(2, 0, -6, 0);
    input(2, EV_REL, REL_X, -2);
    input(2, EV_REL, REL_WHEEL, -1);
    input(2, EV_SYN, 0, 0);
    expect_mouse(1, 7, 0, -1);
    input(2, EV_SYN, 0, 0);
    assert(!mouse_pending);

    /* Levels persist across frames, deltas do not. */
    input(3, EV_REL, REL_X, 1);
    input(3, EV_SYN, 0, 0);
    expect_mouse(2, 1, 0, 0);
    input(2, EV_KEY, BTN_LEFT, 0);
    input(2, EV_SYN, 0, 0);
    expect_mouse(0, 0, 0, 0);
    expect("VirtIO pointer", "");
    return failed;
}
"""
run_host_c(program, "-I", ROOT / "kernel/drivers", "-I", ROOT / "kernel/core",
           "-fsanitize=undefined", "-fno-sanitize-recover=all")
print("PS/2, USB and VirtIO keyboard and VirtIO pointer checks passed")
