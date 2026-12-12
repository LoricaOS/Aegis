#!/usr/bin/env python3
"""Run the real xHCI ring readers with interleaved storage and ASIX completions."""
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / 'kernel/drivers/xhci.c').read_text()


def functions(*names):
    bodies = []
    for name in names:
        start = re.search(r'\n(?:static )?(?:inline )?\w+[ \n]' + name + r'\([^)]*\)\n\{', source)
        assert start, name
        end = source.index('\n}', start.end()) + 2
        bodies.append(source[start.start():end])
    return '\n'.join(bodies)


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
static void xhci_relax(void) {}
static uint64_t xhci_ticks_per_ms(void) { return 1; }
static uint64_t s_cycles_per_ms = 1;
static uint8_t s_last_cmd_cc, s_last_ctrl_cc;
volatile int g_in_isr_poll;
'''
harness += declarations('#define XHCI_MAX_SLOTS', '/* Extended capability IDs')
harness += declarations('#define XHCI_MAX_PORTS', '/* Input Context entry size')
harness += declarations('#define XHCI_OP_USBCMD_OFF', '/* ---')
harness += declarations('#ifndef XHCI_MAX_HC', '/* ---')
harness += declarations('typedef struct {\n    int      present;', '/* netdev RX-in-ISR')
harness += declarations('typedef struct {\n    int       present,', '/* One synchronous bulk')
harness += declarations('#define XHCI_PORTSC_RW1C_MASK', '/* Compute a "clean"')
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
        assert(s_cur == s_msc.hc && deliveries == 0 && link_resets == 0);
    }
    return ++ticks;
}
static uint32_t op_read32(uint32_t offset) { (void)offset; return 0; }
static void enumerate_port(uint32_t port) { (void)port; assert(0); }
static void issue_disable_slot(uint8_t slot) { (void)slot; assert(0); }
static void free_slot_pages(uint8_t slot) { (void)slot; assert(0); }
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
    'update_erdp', 'le32', 'xhci_eth_record_completion', 'xhci_pop_event',
    'poll_cmd_completion', 'issue_control_transfer', 'xhci_eth_submit_rx',
    'xhci_eth_submit_int', 'xhci_eth_rx_complete', 'xhci_eth_drain_completions',
    'usb_eth_send', 'usb_eth_poll', 'msc_bulk_one', 'msc_bbb', 'msc_rw',
    'portsc_rmw_mask', 'xhci_poll',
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
    static xhci_trb_t msc_in_ring[64], msc_out_ring[64], ctrl_ring[64];
    static uint8_t tx[64], control[64], data[512] = { 0x42 };
    static uint8_t rx[28] = { [18] = 16, [20] = 1, [22] = 16 };
    static uint8_t link[8] = { [2] = 1 };
    static uint8_t cbw[77] = { [64] = 0x55, [65] = 0x53, [66] = 0x42, [67] = 0x53 };
    const uint8_t frame[14] = {0};
    uint8_t block[512];

    for (unsigned hc = 0; hc < 2; hc++) {
        s_hc[hc].active = 1;
        s_hc[hc].bar0_va = (uint8_t *)mmio[hc];
        s_hc[hc].dboff = 64;
        s_hc[hc].evt_ring = events[hc];
        s_hc[hc].evt_ring_phys = 0x1000 * (hc + 1);
        s_hc[hc].evt_cycle = 1;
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
    s_msc = (usb_msc_dev_t){
        .hc = &s_hc[0], .slot_id = MSC_SLOT, .configured = 1, .block_size = 512,
        .bulk_in_dci = MSC_IN, .bulk_out_dci = MSC_OUT, .in_cycle = 1, .out_cycle = 1,
        .in_ring = msc_in_ring, .out_ring = msc_out_ring, .cbw = cbw, .data = data,
    };
    assert(usb_eth_send(&s_eth.nd, frame, sizeof(frame)) == 0);

    events[0][62] = transfer(ETH_SLOT, ETH_INT, 1, 0, 1, 0x4000);
    events[0][63] = transfer(ETH_SLOT, ETH_RX, 13, 4, 1, 0x5000);
    events[0][0] = transfer(ETH_SLOT, ETH_TX, 1, 0, 0, s_eth.out_ring_phys);
    events[0][1] = transfer(MSC_SLOT, MSC_OUT, 1, 0, 0, 0x6000);
    events[0][2] = transfer(MSC_SLOT, MSC_IN, 1, 0, 0, 0x7000);
    events[0][3] = transfer(MSC_SLOT, MSC_IN, 1, 0, 0, 0x7010);
    events[1][0] = transfer(ETH_SLOT, ETH_RX, 13, 4, 1, 0x8000);

    s_cur = &s_hc[1];
    overlap_poll = 1;
    assert(msc_rw(0, 1, 0, block) == 0);
    assert(!irq_disabled && !overlap_poll && s_cur == &s_hc[0]);
    assert(memcmp(block, data, sizeof(block)) == 0);
    assert(s_hc[0].evt_dequeue == 4 && s_hc[0].evt_cycle == 0);
    assert(s_hc[1].evt_dequeue == 0 && mmio[1][16 + MSC_SLOT] == 0);
    assert(mmio[0][0x38 / 4] == (0x1040 | 8));
    assert(s_eth.tx_done == 1 && !s_eth.tx_inflight);
    assert(deliveries == 0 && s_eth.in_enq == 0 && s_eth.int_enq == 0);

    xhci_poll();
    assert(deliveries == 1 && s_eth.in_enq == 1 && s_eth.last_rx_len == 24);
    assert(s_eth.int_enq == 1 && s_eth.int_count == 1 && s_eth.link_up);
    assert(eth_rx_ring[0].status == sizeof(rx) && eth_int_ring[0].status == sizeof(link));
    xhci_poll();
    assert(deliveries == 1 && s_eth.int_count == 1);

    usb_eth_poll(&s_eth.nd);
    assert(link_resets == 1);
    assert(usb_eth_send(&s_eth.nd, frame, sizeof(frame)) == 0);
    uint64_t late_tx = s_eth.tx_trb_phys;
    ticks = s_eth.tx_deadline;
    assert(usb_eth_send(&s_eth.nd, frame, sizeof(frame)) == 0);

    assert(xhci_try_claim());
    s_cur = &s_hc[0];
    events[0][4] = transfer(ETH_SLOT, ETH_TX, 1, 0, 0, late_tx);
    events[0][5] = transfer(ETH_SLOT, ETH_RX, 13, 4, 0, 0x5010);
    events[0][6] = (xhci_trb_t){
        .control = (XHCI_TRB_CMD_COMPLETION << 10) | (ETH_SLOT << 24),
        .status = 1u << 24,
    };
    assert(poll_cmd_completion() == ETH_SLOT && s_last_cmd_cc == 1);
    assert(s_eth.tx_done == 2 && s_eth.tx_inflight);
    events[0][7] = transfer(ETH_SLOT, ETH_TX, 1, 0, 0, s_eth.tx_trb_phys);
    events[0][8] = transfer(ETH_SLOT, ETH_INT, 1, 0, 0, 0x4010);
    events[0][9] = transfer(MSC_SLOT, 1, 1, 0, 0, 0x8010);
    events[0][10] = transfer(ETH_SLOT, 1, 13, 2, 0, 0x9000);
    s_hc[0].xfer_ring[ETH_SLOT] = ctrl_ring;
    s_hc[0].hid_buf[ETH_SLOT] = control;
    assert(issue_control_transfer(ETH_SLOT, 8ull << 48, 1) == 6);
    assert(s_last_ctrl_cc == 13 && s_hc[0].evt_dequeue == 11);
    assert(s_eth.tx_done == 3 && !s_eth.tx_inflight);
    xhci_release();

    xhci_poll();
    assert(deliveries == 2 && s_eth.in_enq == 2);
    assert(s_eth.int_enq == 2 && s_eth.int_count == 2);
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
