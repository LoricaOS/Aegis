/* Development boot log. USB never runs from inside printk or while the log
 * lock is held. A successful USB enumeration alone does not mean someone is
 * reading the log. Wait for a receiver to answer the versioned greeting. */
#include "usb_debug.h"
#include "arch.h"
#include "fb.h"
#include "printk.h"
#include "xhci.h"

#define MS 1000000ull
#define WAIT_NS (10000 * MS)

#ifdef CONFIG_USB_DEBUG_FTDI
#define link_tx xhci_debug_tx
#define link_attached xhci_debug_attached
#define PACKET 64
#else
#define link_tx usb_dbc_tx
#define link_attached usb_dbc_attached
#define PACKET 1023 /* short SuperSpeed transfer even with a full backlog */
#endif

static const uint8_t ready[] = "AEGIS-USB-DEBUG 1 READY\n";
static const uint8_t start[] = "AEGIS-USB-DEBUG 1 START\n";
static const uint8_t connected[] = "AEGIS-USB-DEBUG 1 CONNECTED\n";
static const uint8_t lost[] = "\n[USBDBG] log overrun, resuming at oldest retained byte\n";

enum phase { PENDING, WAITING, ACCEPTED, STREAMING, OFF };
static enum phase state;
static enum { IDLE, GREETING, CONFIRM, DATA } sending;
static unsigned matched;
static uint64_t next_hello, cursor, pending_cursor;

int
usb_debug_listening(void)
{
    return state != OFF;
}

void
usb_debug_detach(void)
{
    /* A disconnect during the handshake must not restart the timeout. */
    if (state == STREAMING) state = OFF;
    if (state == ACCEPTED) state = WAITING;
    next_hello = matched = 0;
    sending = IDLE;
}

void
usb_debug_rx(const uint8_t *data, unsigned len)
{
    /* This is the entire input vocabulary. Discard unrecognized lines,
     * including lines that merely end with the expected reply. */
    if (state != WAITING || !next_hello) return;
    for (unsigned i = 0; i < len; ++i) {
        if (matched < sizeof(start)-1 && data[i] == start[matched]) {
            if (++matched == sizeof(start)-1) {
                state = ACCEPTED;
                return;
            }
        } else {
            matched = data[i] == '\n' ? 0 : sizeof(start);
        }
    }
}

void
usb_debug_tx_done(int ok)
{
    if (state == OFF) return;
    if (!ok) {
        usb_debug_detach();
        return;
    }
    if (sending == CONFIRM && state == ACCEPTED) state = STREAMING;
    if (sending == DATA) cursor = pending_cursor;
    sending = IDLE;
}

/* Return true while there is more boot output worth draining. The driver
 * copies each packet and reports completion on a subsequent poll. */
static int
pump(void)
{
    if (state == OFF || state == PENDING) return 0;
#ifndef CONFIG_USB_DEBUG_FTDI
    usb_dbc_poll();
#endif
    if (!link_attached()) return 0;
    if (sending != IDLE) return 1;
    if (state == WAITING) {
        uint64_t now = arch_clock_mono_ns();
        if (now >= next_hello && link_tx(ready, sizeof(ready)-1)) {
            sending = GREETING;
            next_hello = now + 250 * MS;
        }
    } else if (state == ACCEPTED) {
        if (link_tx(connected, sizeof(connected)-1)) sending = CONFIRM;
    } else if (state == STREAMING) {
        uint8_t buf[PACKET];
        pending_cursor = cursor;
        int n = klog_read_since(&pending_cursor, buf, sizeof(buf));
        if (n == -1 || !n) return 0;
        int queued = n == -2 ? link_tx(lost, sizeof(lost)-1) : link_tx(buf, (unsigned)n);
        if (queued) sending = DATA;
    }
    return sending != IDLE;
}

#ifndef CONFIG_USB_DEBUG_FTDI
/* A panic can interrupt the poller, or occur while printk owns its lock.
 * Never wait for either. Only DbC has a dedicated ring suitable here. */
static unsigned busy;

void
usb_debug_drain(unsigned ms)
{
    if (__atomic_exchange_n(&busy, 1, __ATOMIC_ACQUIRE)) return;
    if (state == STREAMING) {
        uint64_t begin = arch_clock_mono_ns();
        while (pump() && arch_clock_mono_ns() - begin < ms * MS)
            arch_pause();
    }
    __atomic_store_n(&busy, 0, __ATOMIC_RELEASE);
}
#endif

void
usb_debug_service(void)
{
#ifndef CONFIG_USB_DEBUG_FTDI
    if (__atomic_exchange_n(&busy, 1, __ATOMIC_ACQUIRE)) return;
#endif
    pump();
#ifndef CONFIG_USB_DEBUG_FTDI
    __atomic_store_n(&busy, 0, __ATOMIC_RELEASE);
#endif
}

void
usb_debug_boot(void)
{
    /* Still on the BSP with interrupts masked. PIT ticks alone cannot
     * enforce a deadline here. Skip the wait without a calibrated clock. */
    if (!arch_tsc_hz()) {
        printk("[USBDBG] no calibrated timer, skipping wait\n");
        goto stop;
    }
#ifdef CONFIG_USB_DEBUG_FTDI
    printk("[USBDBG] FTDI null modem, 115200 8N1\n");
    fb_write_string("USB debug  FTDI\n");
#else
    unsigned controllers = usb_dbc_count();
    printk("[USBDBG] native DbC controllers armed: %u\n", controllers);
    fb_write_string(controllers ? "USB debug  SuperSpeed\n" : "USB debug  No usable DbC\n");
#endif
    printk("[USBDBG] waiting up to 10000 ms for receiver\n");
    uint64_t begin = arch_clock_mono_ns();
    unsigned last = 0;
    state = WAITING;
    for (;;) {
        uint64_t elapsed = arch_clock_mono_ns() - begin;
        if (elapsed >= WAIT_NS) break;
        unsigned seconds = 10 - (unsigned)(elapsed / (1000 * MS));
        if (seconds != last) {
            char countdown[] = "\rBooting in 10 s";
            countdown[12] = seconds == 10 ? '1' : ' ';
            countdown[13] = '0' + seconds % 10;
            fb_write_string(countdown);
            last = seconds;
        }
#ifdef CONFIG_USB_DEBUG_FTDI
        xhci_poll();
#else
        usb_debug_service();
#endif
        if (state == STREAMING) {
            printk("[USBDBG] receiver connected in %u ms\n",
                   (unsigned)((arch_clock_mono_ns() - begin) / MS));
            fb_write_string("\rReceiver connected\n");
            return;
        }
        /* Limit MMIO reads while waiting. No scheduler or timer IRQ yet. */
        uint64_t poll_start = arch_clock_mono_ns();
        while (arch_clock_mono_ns() - poll_start < 100000)
            arch_pause();
    }
    printk("[USBDBG] timeout after %u ms, continuing boot\n",
           (unsigned)((arch_clock_mono_ns() - begin) / MS));
    fb_write_string("\rNo receiver. Booting.\n");
stop:
    state = OFF;
#ifndef CONFIG_USB_DEBUG_FTDI
    usb_dbc_stop();
#endif
}
