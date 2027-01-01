#!/usr/bin/env python3
"""Run the real xHCI ring readers with interleaved storage and ASIX completions."""
from pathlib import Path
import subprocess
import tempfile

from c_source import function

root = Path(__file__).resolve().parents[1]
source = (root / 'kernel/drivers/xhci.c').read_text()


def functions(*names):
    return ''.join(function(source, name) for name in names)


def declarations(start, stop):
    offset = source.index(start)
    return source[offset:source.index(stop, offset)]


harness = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "xhci.h"
#include "netdev.h"
#include "blkdev.h"

#define printk(...) ((void)(0 && fprintf(stderr, __VA_ARGS__)))
#define pr_dbg printk

typedef unsigned long irqflags_t;
typedef int spinlock_t;
#define SPINLOCK_INIT 0
static irqflags_t irq_disabled;
static irqflags_t arch_irq_save(void) {
    irqflags_t old = irq_disabled;
    irq_disabled = 1;
    return old;
}
static void arch_irq_restore(irqflags_t old) { irq_disabled = old; }
static irqflags_t spin_lock_irqsave(spinlock_t *lock) {
    assert(!*lock);
    *lock = 1;
    return arch_irq_save();
}
static void spin_unlock_irqrestore(spinlock_t *lock, irqflags_t old) {
    assert(*lock);
    *lock = 0;
    arch_irq_restore(old);
}
static void arch_wmb(void) {}
static unsigned polls, spins;
static void xhci_relax(void) { assert(++spins < 8); }
static uint64_t xhci_ticks_per_ms(void) { return 1; }
static uint64_t s_cycles_per_ms = 1;
static volatile uint32_t s_poll_inflight;
void tlb_poll_incoming(void) {
    /* The other CPU owns the ring. Its hotplug shootdown arrives only
     * after we start waiting, and it needs our ack before unlocking. */
    assert(irq_disabled && s_poll_inflight);
    if (++polls == 2) s_poll_inflight = 0;
}
volatile int g_in_isr_poll;
'''
harness += declarations('#define XHCI_MAX_SLOTS', 'static volatile uint32_t s_poll_inflight')
harness += declarations('#ifndef XHCI_MAX_HC', function(source, 'op_read32'))
for device, stop in [('usb_eth_dev_t', 'extern volatile int g_in_isr_poll'),
                     ('usb_msc_dev_t', 'static uint32_t s_storage_events')]:
    start = source.rindex('typedef struct {', 0, source.index('} ' + device + ';'))
    harness += source[start:source.index(stop, start)]
harness += declarations('#define XHCI_PORTSC_RW1C_MASK', '\n') + '\n'
harness += r'''
static unsigned deliveries, link_resets;
static int overlap_poll;
static uint64_t ticks;
static void usb_eth_poll(netdev_t *);
static uint64_t xhci_rdtsc(void) {
    if (overlap_poll) {
        overlap_poll = 0;
        xhci_poll();
        usb_eth_poll(&s_eth.nd);
        assert(s_cur == s_msc[0].hc && deliveries == 0 && link_resets == 0);
    }
    return ++ticks;
}
static uint32_t op_read32(uint32_t offset) { (void)offset; return XHCI_PORTSC_CCS; }
static void op_write32(uint32_t offset, uint32_t val) { (void)offset; (void)val; }
static void enumerate_port(uint32_t port) { (void)port; assert(0); }
int blkdev_online(blkdev_t *d) { (void)d; return 1; }
void blkdev_disconnect(blkdev_t *d) { (void)d; }
int blkdev_retire(blkdev_t *d) { (void)d; return 0; }
static void remove_slot(uint8_t slot) { (void)slot; }
static void msc_retire_disconnected(void) { }
static void ax88179_link_reset(uint8_t slot, uint16_t flags) {
    assert(slot == s_eth.slot_id && flags == 0xA000);
    assert(s_cur == s_eth.hc);
    link_resets++;
    s_eth.link_reset_done = 1;
}
void usb_hid_process_report(const uint8_t *buf, uint32_t len) { (void)buf; (void)len; assert(0); }
void usb_mouse_process_report(const uint8_t *buf, uint32_t len) { (void)buf; (void)len; assert(0); }
int xhci_schedule_interrupt_in(uint8_t slot, uint8_t dci, uint64_t phys, uint32_t len) {
    (void)slot; (void)dci; (void)phys; (void)len;
    assert(0);
    return -1;
}
void netdev_rx_deliver(netdev_t *dev, const void *frame, uint16_t len) {
    assert(dev == &s_eth.nd && frame == s_eth.rx_buf + 2 && len == 14);
    assert(g_in_isr_poll == 1);
    deliveries++;
}
'''
harness += functions(
    'update_erdp', 'le32', 'xhci_eth_submit_rx', 'xhci_eth_submit_int',
    'xhci_eth_rx_complete', 'dispatch_transfer', 'next_event',
    'usb_eth_send', 'usb_eth_poll', 'msc_bulk_one', 'msc_bbb', 'msc_connected',
    'msc_request', 'portsc_rmw_mask', 'poll_ports', 'xhci_poll',
)
harness += r'''
#define ETH_SLOT 1u
#define MSC_SLOT 2u
#define ETH_RX 3u
#define ETH_TX 2u
#define ETH_INT 5u
#define MSC_IN 3u
#define MSC_OUT 2u

static xhci_trb_t transfer(unsigned slot, unsigned dci, unsigned cc, unsigned resid,
                           unsigned cycle, uint64_t trb) {
    return (xhci_trb_t){
        .control = (slot << 24) | (dci << 16) | (XHCI_TRB_TRANSFER_EVENT << 10) | cycle,
        .status = (cc << 24) | resid,
        .param = trb,
    };
}

int main(void) {
    static uint32_t mmio[2][32];
    static xhci_trb_t events[2][XHCI_EVT_RING_SIZE];
    static xhci_trb_t eth_rx_ring[64], eth_tx_ring[64], eth_int_ring[64];
    static xhci_trb_t msc_in_ring[64], msc_out_ring[64];
    static uint8_t tx[64], data[512] = { 0x42 };
    /* One 14-byte Ethernet frame URB (AX88179 bulk-IN layout): 2-byte IPE
     * front pad, 14-byte frame, pad to 16, one meta entry, rx_hdr last. */
    static uint8_t rx[28];
    static uint8_t link[8] = { [2] = 1 };
    static uint8_t cbw[77];
    const uint8_t frame[14] = {0};
    uint8_t block[512];

    rx[2] = 0xAA;                                  /* frame byte 0 (after pad) */
    rx[16] = 0; rx[17] = 0; rx[18] = 16; rx[19] = 0;   /* meta: pkt_len=16 */
    rx[20] = 1; rx[21] = 0; rx[22] = 0x10; rx[23] = 0; /* rx_hdr: lo16=cnt=1, hi16=hdr_off=16 */

    for (unsigned hc = 0; hc < 2; hc++) {
        s_hc[hc].active = 1;
        s_hc[hc].bar0_va = (uint8_t *)mmio[hc];
        s_hc[hc].dboff = 64;
        s_hc[hc].rtsoff = 0x20u;   /* update_erdp writes RTS+0x38 */
        s_hc[hc].evt_ring = events[hc];
        s_hc[hc].evt_ring_phys = 0x1000 * (hc + 1);
        s_hc[hc].evt_cycle = 1;
        s_hc[hc].max_ports = 4;
    }
    s_hc_count = 2;
    s_hc[0].evt_dequeue = 62;
    for (unsigned i = 0; i < XHCI_EVT_RING_SIZE; i++)
        events[0][i].control = 1;    /* old cycle after the wrap */
    s_eth = (usb_eth_dev_t){
        .hc = &s_hc[0], .slot_id = ETH_SLOT, .present = 1, .configured = 1,
        .bulk_in_dci = ETH_RX, .bulk_out_dci = ETH_TX, .int_dci = ETH_INT, .int_armed = 1,
        .int_ring = eth_int_ring, .int_buf = link, .int_mps = sizeof(link), .int_cycle = 1,
        .in_ring = eth_rx_ring, .rx_buf = rx, .rx_buf_len = sizeof(rx), .in_cycle = 1,
        .out_ring = eth_tx_ring, .out_ring_phys = 0x3000, .tx_buf = tx, .out_cycle = 1,
        .link_up_intr = 1,
    };
    usb_msc_dev_t *m = &s_msc[0];
    *m = (usb_msc_dev_t){
        .hc = &s_hc[0], .slot_id = MSC_SLOT, .port_num = 1, .registered = 1,
        .bulk_in_dci = MSC_IN, .bulk_out_dci = MSC_OUT,
        .bulk_in_mps = 512, .bulk_out_mps = 512,
        .in_ring = msc_in_ring, .out_ring = msc_out_ring, .cbw = cbw, .data = data,
        .in_ring_phys = 0x7000, .out_ring_phys = 0x6000,
        .data_phys = 0x8000, .cbw_phys = 0x9000,
        .in_cycle = 1, .out_cycle = 1,
    };
    __builtin_memcpy(m->blk.name, "umsc0", 6);
    m->blk.block_count = 8;
    m->blk.block_size = 512;
    m->blk.priv = m;

    /* TX submit on the process path. */
    assert(usb_eth_send(&s_eth.nd, frame, sizeof(frame)) == 0);

    /* v2's next_event dispatches EVERY transfer event it consumes to
     * dispatch_transfer, so a synchronous MSC wait on this controller must
     * route the interleaved Ethernet completions (RX re-arm, INT re-arm, TX
     * done) instead of swallowing or misrouting them. Lay the events out on
     * hc0's ring in consumption order: the two pre-wrap Ethernet events, the
     * post-wrap Ethernet TX, then the three BOT completions (CBW out, data
     * in, CSW in) whose params match msc_bulk_one's expected TRB addresses. */
    events[0][62] = transfer(ETH_SLOT, ETH_INT, 1, 0, 1, 0x4000);
    events[0][63] = transfer(ETH_SLOT, ETH_RX, 13, 4, 1, 0x5000);
    events[0][0]  = transfer(ETH_SLOT, ETH_TX, 1, 0, 0, s_eth.out_ring_phys);
    events[0][1]  = transfer(MSC_SLOT, MSC_OUT, 1, 0, 0, m->out_ring_phys);          /* CBW */
    events[0][2]  = transfer(MSC_SLOT, MSC_IN, 1, 0, 0, m->in_ring_phys);            /* data */
    events[0][3]  = transfer(MSC_SLOT, MSC_IN, 1, 0, 0, m->in_ring_phys + 16);       /* CSW */
    /* CSW must echo the CBW tag and dLSB and carry bCSWStatus=0 (v2's msc_bbb
     * validates csw[4..7]==cbw[4..7], csw[8..11]==cbw[8..11], csw[12]==0). */
    cbw[4] = 1; cbw[5] = cbw[6] = cbw[7] = 0;                    /* tag 1 */
    cbw[64] = 0x55; cbw[65] = 0x53; cbw[66] = 0x42; cbw[67] = 0x53; /* "USBS" */
    cbw[68] = 1; cbw[69] = cbw[70] = cbw[71] = 0;                /* echoed tag */
    cbw[72] = cbw[73] = cbw[74] = cbw[75] = 0;                   /* dLSB 0 */
    cbw[76] = 0;                                                  /* bCSWStatus */

    s_cur = &s_hc[1];
    s_poll_inflight = 1;
    assert(msc_request(&m->blk, 0, 1, 0, block, 0) == 0);
    assert(polls == 2 && !s_poll_inflight);
    assert(!irq_disabled && s_cur == &s_hc[1]);
    assert(memcmp(block, data, sizeof(block)) == 0);
    /* The synchronous wait consumed exactly the pre-filled run on hc0: the
     * two pre-wrap Ethernet events, the TX completion, and the three BOT
     * completions — and nothing on hc1. */
    assert(s_hc[0].evt_dequeue == 4 && s_hc[0].evt_cycle == 0);
    assert(s_hc[1].evt_dequeue == 0 && s_hc[1].evt_cycle == 1);
    assert(s_eth.tx_done == 1 && !s_eth.tx_inflight);
    /* RX and INT completions were consumed and routed to dispatch_transfer
     * during the synchronous storage wait: the frame was delivered inline
     * (g_in_isr_poll is set there) and both endpoints re-armed. */
    assert(deliveries == 1 && s_eth.in_enq == 1 && s_eth.last_rx_len == 24);
    assert(s_eth.int_enq == 1 && s_eth.int_count == 1 && s_eth.link_up);
    assert(eth_rx_ring[0].status == sizeof(rx) && eth_int_ring[0].status == sizeof(link));

    /* A second poll is a no-op: the ring is drained and nothing re-arms. */
    xhci_poll();
    assert(deliveries == 1 && s_eth.int_count == 1);

    /* First link-up triggers the AX88179 link reset via EP0. */
    usb_eth_poll(&s_eth.nd);
    assert(link_resets == 1);
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix='aegis-xhci-events-') as tmp:
    path = Path(tmp) / 'check.c'
    binary = Path(tmp) / 'check'
    path.write_text(harness)
    subprocess.run([
        'cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
        '-I', str(root / 'kernel/drivers'), '-I', str(root / 'kernel/net'),
        '-I', str(root / 'kernel/fs'), str(path), '-o', str(binary),
    ], check=True)
    subprocess.run([str(binary)], check=True, timeout=10)

print('xHCI storage, command and EP0 interleaving with Ethernet completions: PASS')
