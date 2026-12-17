#!/usr/bin/env python3
"""Offline carrier sources not available on the standard QEMU test machine.

Use the driver's C callbacks with synthetic register reads, USB completions
and RNDIS indications. This is not hardware or firmware qualification.
"""
from pathlib import Path
import os
import re
import subprocess
import tempfile

kernel = Path(__file__).resolve().parents[1] / "kernel"


def function(src, name):
    match = re.search(r"(?m)^static (?:inline )?\w+\s+" + name + r"\([^;]*?\)\n\{", src)
    assert match, name
    return src[match.start():src.index("\n}", match.end()) + 2] + "\n"


def constants(src, *names):
    return "".join(re.search(r"(?m)^#define " + name + r"\s+.*$", src)[0] + "\n"
                   for name in names)


rp = (kernel / "arch/arm64/native/rp1.c").read_text()
rtl = (kernel / "drivers/rtl8169.c").read_text()
usb = (kernel / "drivers/xhci.c").read_text()
hv = (kernel / "drivers/netvsc.c").read_text()
program = r"""
#include "netdev.h"
#include <assert.h>
#include <stddef.h>
#include <string.h>
#define kmemcpy memcpy
""" + constants(rp, "RP1_ETH_BASE", "GEM_NSR", "GEM_MAN", "ETH_PHY_ADDR") + r"""
static unsigned idle, bmsr, commands;
static uint32_t rp1_r(uint32_t reg) {
    if (reg==0x100008) return idle;
    assert(reg==0x100034); return bmsr;
}
static void rp1_w(uint32_t reg, uint32_t command) {
    assert(reg==0x100034 && command==0x60860000); /* Clause 22 read, PHY 1, BMSR */
    commands++;
}
""" + function(rp, "gem_mdio_start_read") + function(rp, "gem_link_state")
program += rtl[rtl.index("enum {\n    REG_MAC0"):rtl.index("#define MISC_RXDV_GATED_EN")]
program += constants(rtl, "PHY_LINK_STS") + r"""
static uint8_t phy;
static uint8_t rd8(uint16_t reg) { assert(reg==0x6c); return phy; }
""" + function(rtl, "rtl8169_link_state")
program += r"""
enum { XHCI_MAX_SLOTS=4, XHCI_EP1_IN_DCI=3, USB_DEV_KBD=1, USB_DEV_MOUSE=2 };
static unsigned s_hid_slots[4], s_hid_slot_type[4], s_cur, rearmed;
static uint8_t *s_hid_buf[4];
#define usb_hid_process_report(...) ((void)0)
#define usb_mouse_process_report(...) ((void)0)
#define xhci_schedule_interrupt_in(...) ((void)0)
#define xhci_eth_rx_complete(n) ((void)(n))
#define xhci_eth_submit_rx() ((void)0)
#define xhci_eth_submit_int() (++rearmed)
static struct {
    unsigned present, hc, configured, slot_id, bulk_in_dci, bulk_out_dci, int_dci;
    unsigned rx_buf_len, tx_inflight, tx_done, int_mps, int_count, intdata1, intdata2;
    uint8_t *int_buf, carrier, link_up_intr, link_up;
} s_eth;
""" + function(usb, "le32") + function(usb, "dispatch_transfer") + function(usb, "usb_eth_link_state")
program += hv[hv.index("#define RNDIS_MSG_PACKET"):hv.index("/* transfer-pages descriptor")]
program += r"""
static uint8_t s_recv_buf[RECV_BUF_PAGES*4096], s_ctrl_buf[256], s_carrier;
static uint32_t s_wait_req, s_got_ctrl, s_ctrl_len, s_rndis_req=1;
static uint32_t response[] = {0x80000004,28,0,0,4,16,1};
static int rndis_control(void *msg, uint32_t size, uint32_t id, void *out, uint32_t cap) {
    uint32_t *req=msg;
    assert(size==28 && req[0]==4 && req[2]==id && req[3]==0x10114);
    assert(cap>=sizeof(response));
    response[2]=id;
    memcpy(out,response,sizeof(response));
    s_ctrl_len=sizeof(response);
    return 0;
}
static netdev_t s_nd;
void netdev_rx_deliver(netdev_t *dev, const void *frame, uint16_t len) {
    (void)dev; (void)frame; (void)len;
    assert(0 && "control message dispatched as data");
}
""" + function(hv, "netvsc_link_state") + function(hv, "netvsc_consume_rndis") + function(hv, "rndis_query")
program += r"""
int main(void) {
    netdev_t dev={.link=NET_LINK_DOWN};
    assert(gem_link_state(&dev)==NET_LINK_DOWN && !commands);
    idle=4; bmsr=0x782d;
    assert(gem_link_state(&dev)==NET_LINK_UP && commands==1);
    bmsr&=~4u;
    assert(gem_link_state(&dev)==NET_LINK_DOWN && commands==2);
    bmsr=0xffff;
    assert(gem_link_state(&dev)==NET_LINK_UNKNOWN);
    phy=0x10;
    assert(rtl8169_link_state(&dev)==NET_LINK_DOWN);
    phy|=2;
    assert(rtl8169_link_state(&dev)==NET_LINK_UP);
    phy=255;
    assert(rtl8169_link_state(&dev)==NET_LINK_UNKNOWN);

    uint8_t report[8]={0,0,1};
    s_eth.int_buf=report; s_eth.int_mps=16;
    s_eth.present=s_eth.configured=s_eth.slot_id=1; s_eth.int_dci=5;
    uint32_t ctrl=(1u<<24)|(5u<<16);
    assert(usb_eth_link_state(&dev)==NET_LINK_UNKNOWN);
    dispatch_transfer(ctrl,(13u<<24)|8);
    assert(usb_eth_link_state(&dev)==NET_LINK_UP);
    report[2]=0;
    dispatch_transfer(ctrl,(13u<<24)|9); /* incomplete notification */
    dispatch_transfer(ctrl,(4u<<24)|8);  /* transfer failed */
    assert(usb_eth_link_state(&dev)==NET_LINK_UP && s_eth.int_count==1);
    dispatch_transfer(ctrl,(13u<<24)|8);
    assert(usb_eth_link_state(&dev)==NET_LINK_DOWN && rearmed==4);

    uint32_t media=0;
    assert(!rndis_query(OID_GEN_MEDIA_CONNECT_STATUS,&media,4) && media==1);
    response[5]=18; /* only two bytes remain */
    assert(rndis_query(OID_GEN_MEDIA_CONNECT_STATUS,&media,4)<0);
    uint32_t notice[]={7,20,0x4001000b,0,0};
    memcpy(s_recv_buf,notice,sizeof(notice));
    netvsc_consume_rndis(0,16);
    assert(netvsc_link_state(&dev)==NET_LINK_UNKNOWN);
    netvsc_consume_rndis(0,20);
    assert(netvsc_link_state(&dev)==NET_LINK_UP);
    notice[2]=0x4001000c;
    memcpy(s_recv_buf,notice,sizeof(notice));
    netvsc_consume_rndis(0,20);
    assert(netvsc_link_state(&dev)==NET_LINK_DOWN && !s_got_ctrl);
}
"""

with tempfile.TemporaryDirectory() as tmp:
    binary = Path(tmp) / "carrier"
    subprocess.run([os.getenv("CC", "cc"), "-std=c11", "-O2", "-Wall", "-Wextra",
                    "-Werror", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                    "-I", kernel / "net", "-x", "c", "-", "-o", binary],
                   input=program, text=True, check=True, timeout=30)
    subprocess.run([binary], check=True, timeout=5)
print("Carrier sources: PASS (RP1 MDIO, RTL8169 PHY, AX88179 interrupt, Hyper-V RNDIS)")
