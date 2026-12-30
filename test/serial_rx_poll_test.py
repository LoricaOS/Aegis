#!/usr/bin/env python3
"""Run x86 COM1 and ARM PL011 receive paths against simulated FIFOs."""

from c_source import ROOT, function, run_host_c


serial = (ROOT / "kernel/arch/x86_64/serial.c").read_text()
program = "\n".join(line for line in serial.splitlines() if line.startswith("#define "))
program += r'''
#include <assert.h>
#include <stdio.h>
#include <limits.h>

static const unsigned char burst[] = {'A', '\r', 0xff, 0x80};
static unsigned char idle_status;
static unsigned available, polls, reads, delivered;

static unsigned char inb(unsigned short port)
{
    if (port == 0x3fd) {
        polls++;
        assert(polls <= 256);
        return reads < available ? 0x21 : idle_status;
    }
    assert(port == 0x3f8 && reads < available);
    return burst[reads++ % sizeof burst];
}

static void kbd_inject(char c)
{
    assert(delivered < reads);
    assert((unsigned char)c == burst[delivered % sizeof burst]);
    delivered++;
}

static void sysrq_handle(unsigned char cmd)
{
    (void)cmd;
    assert(0 && "unexpected SysRq");
}
'''
program += function(serial, "serial_rx_handler")
program += r'''
static void check(unsigned char idle, unsigned count)
{
    idle_status = idle;
    available = count;
    polls = reads = delivered = 0;
    serial_rx_handler();
    assert(reads == delivered);
    printf("%02x %u %u\n", (unsigned)idle, polls, delivered);
}

int main(void)
{
    check(0xff, 0);         /* absent UART */
    check(0x60, 0);         /* TX empty, no RX data */
    check(0x60, sizeof burst);
    check(0x60, UINT_MAX);  /* continuously ready */
}
'''

output = run_host_c(program)
# Each row records idle status, status polls and actual bytes delivered.
assert output.splitlines() == ["ff 1 0", "60 1 0", "60 5 4", "60 256 256"], output

uart = (ROOT / "kernel/arch/arm64/uart_pl011.c").read_text()
procfs = (ROOT / "kernel/fs/procfs.c").read_text()
program = "\n".join(line for line in uart.splitlines() if line.startswith("#define "))
program += r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#undef __x86_64__  /* exercise the ARM64 procfs path on any host */
typedef unsigned irqflags_t;
static unsigned s_kbd_lock, available, reads;
static unsigned s_tail, s_head, s_rx_count, s_usb_count;
static unsigned g_console_waiters, wakes;
static void waitq_wake_all(unsigned *q) {
    assert(q == &g_console_waiters && !s_kbd_lock);
    wakes++;
}
static char s_ring[RX_RING];
static unsigned spin_lock_irqsave(unsigned *lock) {
    assert(!*lock); *lock = 1; return 0;
}
static void spin_unlock_irqrestore(unsigned *lock, unsigned flags) {
    assert(*lock && !flags); *lock = 0;
}
static uint32_t rd(unsigned reg) {
    assert(s_kbd_lock);
    if (reg == UART_FR) return reads == available ? FR_RXFE : 0;
    assert(reg == UART_DR && reads < available && reads < RX_RING);
    reads++;
    return 'a' + reads;
}
'''
for name in ("ring_push_locked", "drain_fifo_locked", "kbd_flush_input", "kbd_poll",
             "inject_byte", "kbd_inject", "kbd_usb_inject", "kbd_stats_get"):
    program += function(uart, name)
for name in ("pfs_end", "pfs_finish", "pfs_bstr", "pfs_bput", "pfs_bnum", "pfs_bdec",
             "gen_kbdstat"):
    program += function(procfs, name)
program += r'''
int main(void) {
    char c;
    s_ring[s_head++] = 'x';
    available = 2;
    kbd_flush_input(); /* Discard both buffered and hardware input. */
    assert(reads == 2 && s_rx_count == 2 && kbd_poll(&c) == 0);
    available++;
    assert(kbd_poll(&c) == 1 && c == 'd');
    kbd_usb_inject('K');
    kbd_usb_inject(0);
    assert(wakes == 1 && kbd_poll(&c) == 1 && c == 'K' && !kbd_poll(&c));
    uint32_t ps2, usb, serial;
    kbd_stats_get(&ps2, &usb, &serial);
    char stats[64];
    assert(gen_kbdstat(stats, sizeof stats) == strlen("ps2=0 usb=1 serial=3\n"));
    printf("%u %u %u\n%s", ps2, usb, serial, stats);
    reads = 0;
    available = UINT32_MAX; /* continuous RX cannot trap the flush */
    kbd_flush_input();
    assert(reads == RX_RING && s_tail == s_head && !s_kbd_lock);
}
'''
output = run_host_c(program)
assert output == "0 1 3\nps2=0 usb=1 serial=3\n", output
print("serial RX polling checks: ok")
