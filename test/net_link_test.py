#!/usr/bin/env python3
"""Exercise the actual registry, neighbor caches and netcfg status/control ABI.

Host-only: substitute a deterministic clock, NIC and radio. Build both the
x86 Wi-Fi and no-radio syscall branches independently of the host CPU.
"""
import os
from pathlib import Path
import re
import subprocess
import tempfile

from c_source import function

ROOT = Path(__file__).resolve().parents[1]


def source(path):
    return re.sub(r"(?m)^#include.*\n", "", (ROOT / path).read_text()) + "\n"


def program():
    net = "".join(source("kernel/net/" + name) for name in
                  ("net.h", "netdev.h", "ip.h", "eth.h", "ipv6.h"))
    registry = source("kernel/net/netdev.c")
    ip = source("kernel/net/ip.c")
    config = ip[ip.index("static spinlock_t ip_lock"):ip.index("static int ipp_octet")]
    ethernet = source("kernel/net/eth.c")
    ipv6 = source("kernel/net/ipv6.c").split("void\nipv6_selftest(")[0]
    syscall = source("kernel/syscall/sys_socket.c")
    start = syscall.rindex("typedef struct {", 0, syscall.index("} netcfg_info_t;"))
    handler = function(syscall, "sys_netcfg")
    netcfg = syscall[start:syscall.index(handler)] + handler.replace("#ifdef __x86_64__", "#if RADIO")
    return r"""
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <string.h>
#include <assert.h>
#define kmemcpy memcpy
#define kmemcmp memcmp
#define printk(...) ((void)0)
typedef unsigned spinlock_t, irqflags_t;
#define SPINLOCK_INIT 0
static irqflags_t spin_lock_irqsave(spinlock_t *l) { assert(!*l); *l=1; return 0; }
static void spin_unlock_irqrestore(spinlock_t *l, irqflags_t f) {
    assert(*l && !f); *l=0;
}
static uint64_t ticks;
static uint64_t arch_get_ticks(void) { return ticks; }
static void arch_wait_for_irq(void);
static int waits, enabled;
static void arch_enable_irq(void) { enabled++; }
""" + net + source("kernel/drivers/iwl_ax200.h") + r"""
#undef printk
static void printk(const char *format, ...) { (void)format; }
#define udp6_rx(...) ((void)0)
void ip_rx(netdev_t *dev, const void *frame, const void *payload, uint16_t len) {
    (void)dev; (void)frame; (void)payload; (void)len;
}
""" + config + registry + ethernet + ipv6 + r"""
enum { CAP_KIND_NET_ADMIN=1, CAP_KIND_NET_SOCKET=2, CAP_RIGHTS_READ=1,
       CAP_RIGHTS_WRITE=2, CAP_TABLE_SIZE=1, ENOCAP=200 };
typedef struct { unsigned caps, rights; } aegis_process_t;
static aegis_process_t caller;
static aegis_process_t *current_proc(void) { return &caller; }
static int cap_check(unsigned caps, int n, unsigned kind, unsigned rights) {
    assert(n==CAP_TABLE_SIZE);
    return caps!=kind || caller.rights!=rights;
}
#define SYS_ERR(n) ((uint64_t)-(int64_t)(n))
#define user_ptr_valid(p,n) ((p)!=0 && (n)>0)
#define user_ptr_writable user_ptr_valid
#define COPY_TO_USER(p,q) memcpy((void *)(uintptr_t)(p),q,sizeof(*(q)))
#define COPY_FROM_USER(p,q) memcpy(p,(void *)(uintptr_t)(q),sizeof(*(p)))
#define copy_to_user(p,q,n) (memcpy(p,q,n),0)
#define copy_from_user copy_to_user
static int radio, outcome, calls;
int iwl_wifi_present(void) { return radio; }
int iwl_wifi_list(wifi_net_pub_t *out, int max) { (void)out; (void)max; return 0; }
int iwl_wifi_connect(const char *ssid,const char *pass,uint8_t len) {
    (void)ssid; (void)pass; (void)len; return 0;
}
int iwl_wifi_rescan(void) { return outcome; }
int iwl_wifi_disconnect(uint8_t association) {
    assert(association==42); calls++; return outcome;
}
""" + netcfg + r"""
static int state, reads;
static int carrier(netdev_t *dev) {
    (void)dev; assert(netdev_lock); reads++; return state;
}
static int transmit(netdev_t *dev, const void *frame, uint16_t len) {
    (void)dev; (void)frame;
    assert(len>=14 && !arp_table_lock && !ip6_lock);
    return 0;
}
static void unexpected_poll(netdev_t *dev) {
    (void)dev;
    assert(0 && "waiting task must never drain the receive ring");
}
static void arch_wait_for_irq(void) {
    assert(!netdev_lock && !arp_table_lock && !ip6_lock);
    waits++;
    arp_clear();
    ndp_clear();
}
int main(void) {
    netdev_t primary = {.name="eth0", .mac={2,1,2,3,4,5}, .link_state=carrier};
    netdev_t fallback = {.name="eth0", .mac={2,1,2,3,4,6}};
    struct { netcfg_info_t status; uint32_t guard; } result = {.guard=0x12345678};
    uint64_t out = (uintptr_t)&result.status;
    netcfg_adapter_t row;
    uint64_t ptr=(uintptr_t)&row;
    assert(sys_netcfg(1,out,0,0)==SYS_ERR(ENOCAP));
    caller = (aegis_process_t){CAP_KIND_NET_SOCKET, CAP_RIGHTS_READ};
    assert(sys_netcfg(1,out,0,0)==SYS_ERR(ENODEV));
    assert(sys_netcfg(6,ptr,0,sizeof(row))==SYS_ERR(ENODEV));
    assert(!netdev_register(&primary) && !netdev_register(&fallback));
    assert(!netdev_register(&fallback) && !netdev_by_index(3));
    assert(netdev_get("eth0")==&primary && netdev_get("eth1")==&fallback);
    assert(sys_netcfg(1,0,0,0)==SYS_ERR(EFAULT));
    uint8_t link, gen;
    netdev_link_snapshot(&fallback,&link,&gen);
    assert(link==NET_LINK_UNKNOWN && gen==0);
    uint32_t addr=htonl(0xc0000202), mask=htonl(0xffffff00), gateway=htonl(0xc0000201);
    net_set_config(&primary,addr,mask,gateway,100);
    assert(!sys_netcfg(1,out,0,0));
    assert(!result.status.link && !result.status.generation);
    assert(!memcmp(result.status.mac,primary.mac,6) && result.status.ip==addr);
    assert(result.status.gateway==gateway && result.status.mask==mask);
    assert(result.guard==0x12345678);
    state=NET_LINK_UP;
    netdev_link_snapshot(&primary,&link,&gen);
    assert(link==NET_LINK_UP && gen==1);
    arp_insert_pending(&primary,gateway);
    arp_find(&primary,gateway)->resolved=1;
    arp_insert_pending(&primary,addr);
    arp_insert_pending(&fallback,gateway);
    s_ndp[0].valid=s_ndp[0].resolved=1;
    ticks=10; netdev_poll_all();
    assert(s_arp_table[0].valid && s_ndp[0].valid);
    int before = reads;
    state=NET_LINK_DOWN;
    ticks=15; netdev_poll_all();
    assert(reads==before);
    ticks=20; netdev_poll_all();
    assert(!s_arp_table[0].valid && !s_arp_table[1].valid && !s_ndp[0].valid);
    assert(arp_find(&fallback,gateway));
    state=NET_LINK_UP;
    ticks=30; netdev_poll_all();
    assert(!sys_netcfg(1,out,0,0));
    assert(result.status.link==NET_LINK_UP && result.status.generation==3);
    primary.link_generation=255;
    state=NET_LINK_DOWN;
    assert(!sys_netcfg(1,out,0,0));
    assert(result.status.link==NET_LINK_DOWN && !result.status.generation);
    assert(result.status.ip==addr); /* link reports do not apply policy */
    state=-1;
    netdev_link_snapshot(&primary,&link,&gen);
    assert(link==NET_LINK_UNKNOWN && gen==1);
    /* A link change while a task waits for a neighbor cancels the wait,
     * not the next LAN's resolution. No driver RX or send under table lock. */
    primary.poll=unexpected_poll;
    primary.send=transmit;
    mac_addr_t mac;
    ip6_addr_t target={.b={0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,1}};
    assert(arp_resolve(&primary,gateway,&mac)==-1 && waits==1 && enabled==1);
    assert(ndp_resolve(&primary,&target,&mac)==-1 && waits==2 && enabled==2);
    assert(!arp_find(&primary,gateway) && !ndp_find(&target));
    assert(sys_netcfg(6,ptr,2,1)==SYS_ERR(EINVAL));
    assert(sys_netcfg(6,ptr,3,sizeof(row))==SYS_ERR(ENODEV));
    assert(!sys_netcfg(6,ptr,2,sizeof(row)) && row.index==2 && !row.preferred);
    assert(sys_netcfg(7,ptr,0,sizeof(row))==SYS_ERR(ENOCAP));
    caller=(aegis_process_t){CAP_KIND_NET_ADMIN,CAP_RIGHTS_WRITE};
    assert(sys_netcfg(6,ptr,1,sizeof(row))==SYS_ERR(ENOCAP));
    assert(sys_netcfg(8,addr,0,0)==SYS_ERR(ENOCAP));
    row.info.ip=htonl(0xc0000281);
    row.info.mask=htonl(0xffffff80);
    row.info.gateway=htonl(0xc0000282);
    row.metric=200;
    row.info.mac[5]++;
    assert(sys_netcfg(7,ptr,0,sizeof(row))==SYS_ERR(ENODEV));
    row.info.mac[5]--;
    row.info.generation++;
    assert(sys_netcfg(7,ptr,0,sizeof(row))==SYS_ERR(EAGAIN));
    row.info.generation--;
    assert(!sys_netcfg(7,ptr,0,sizeof(row)));
    caller=(aegis_process_t){CAP_KIND_NET_SOCKET,CAP_RIGHTS_READ};
    assert(sys_netcfg(8,htonl(0xc00002fe),0,0)==2); /* /25 beats cheaper /24 */
    assert(sys_netcfg(8,htonl(0xcb007105),0,0)==1);
    /* No timer tick or other carrier read between a transition and op 6. */
    state=NET_LINK_UP;
    assert(!sys_netcfg(6,ptr,0,sizeof(row)) && row.index==1 && row.preferred);
    assert(row.info.link==NET_LINK_UP && row.info.ip==addr);
    gen=row.info.generation;
    state=NET_LINK_DOWN;
    assert(!sys_netcfg(6,ptr,0,sizeof(row)) && row.index==2 && row.preferred);
    assert(row.info.link==NET_LINK_UNKNOWN && row.info.ip==fallback.ip);
    assert(sys_netcfg(8,htonl(0xcb007105),0,0)==2);
    assert(!sys_netcfg(6,ptr,1,sizeof(row)) && row.index==1 && !row.preferred);
    assert(row.info.link==NET_LINK_DOWN && row.info.generation==gen+1);
    state=NET_LINK_UP;
    assert(!sys_netcfg(6,ptr,0,sizeof(row)) && row.index==1 && row.preferred);
    assert(row.info.link==NET_LINK_UP && row.info.generation==gen+2);
    assert(sys_netcfg(8,htonl(0xcb007105),0,0)==1);
    /* An indexed read must also reflect changes on the other adapter. */
    state=NET_LINK_DOWN;
    assert(!sys_netcfg(6,ptr,2,sizeof(row)) && row.index==2 && row.preferred);
    net_set_config(&fallback,row.info.ip,row.info.mask,0,100);
    assert(sys_netcfg(8,htonl(0xcb007105),0,0)==SYS_ERR(EHOSTUNREACH));
    radio=1;
#if RADIO
    outcome=-5;
    assert(sys_netcfg(4,0,0,0)==SYS_ERR(EBUSY));
    assert(sys_netcfg(5,0,0,0)==SYS_ERR(ENOCAP) && !calls);
    caller = (aegis_process_t){CAP_KIND_NET_ADMIN, CAP_RIGHTS_READ};
    assert(sys_netcfg(5,0,0,0)==SYS_ERR(ENOCAP) && !calls);
    caller.rights=CAP_RIGHTS_WRITE;
    radio=0;
    assert(sys_netcfg(5,0,0,0)==SYS_ERR(ENODEV) && !calls);
    radio=1;
    assert(sys_netcfg(5,298,0,0)==SYS_ERR(EINVAL) && !calls);
    outcome=-6;
    assert(sys_netcfg(5,42,0,0)==SYS_ERR(ENOTCONN));
    outcome=-5;
    assert(sys_netcfg(5,42,0,0)==SYS_ERR(EBUSY));
    outcome=-3;
    assert(sys_netcfg(5,42,0,0)==SYS_ERR(EIO));
    outcome=0;
    assert(!sys_netcfg(5,42,0,0) && calls==4);
    assert(primary.ip==addr); /* never clear an unrelated wired NIC */
#else
    assert(sys_netcfg(5,0,0,0)==SYS_ERR(EINVAL) && !calls);
#endif
    return 0;
}
"""


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "link.c"
        path.write_text(program())
        for radio in (0, 1):
            exe = path.with_suffix("")
            subprocess.run([os.getenv("CC", "cc"), "-std=c11", "-Wall", "-Wextra",
                            "-Werror", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                            f"-DRADIO={radio}", path, "-o", exe], check=True)
            subprocess.run([exe], check=True, timeout=5)
    print("Link status: PASS (legacy ABI, timer, flaps, per-device ARP, NDP, guarded writes, route selection and Wi-Fi authority)")
