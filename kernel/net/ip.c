/* kernel/net/ip.c — IPv4 send/receive, ICMP echo, net_init */
#include "ip.h"
#include "../lib/string.h"
#include "eth.h"
#include "udp.h"
#include "tcp.h"
#include "ipv6.h"
#include "printk.h"
#include "spinlock.h"
#include "arch.h"   /* arch_get_ticks() */

/* Local memory helpers (kernel has no libc). */


/* ---- Checksum implementation ------------------------------------------ */

uint32_t net_checksum(const void *data, uint32_t len)
{
    const uint16_t *p   = (const uint16_t *)data;
    uint32_t        sum = 0;
    while (len > 1) {
        sum += *p++;
        len -= 2;
    }
    if (len == 1)
        sum += *(const uint8_t *)p;
    return sum;
}

uint16_t net_checksum_finish(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

/* ---- IP configuration -------------------------------------------------- */

static spinlock_t ip_lock = SPINLOCK_INIT;

void net_set_config(netdev_t *dev, ip4_addr_t ip, ip4_addr_t mask, ip4_addr_t gw,
                    uint32_t metric)
{
    if (!dev) return;
    irqflags_t fl = spin_lock_irqsave(&ip_lock);
    int changed = dev->ip != ip || dev->mask != mask || dev->gateway != gw;
    dev->ip = ip;
    dev->mask = mask;
    dev->gateway = gw;
    dev->metric = metric;
    spin_unlock_irqrestore(&ip_lock, fl);
    if (changed) arp_clear_device(dev);

    /* Print human-readable form: derive prefix length from mask. */
    uint32_t m  = ntohl(mask);
    int      pl = 0;
    while (m & 0x80000000u) { pl++; m <<= 1; }

    uint32_t a = ntohl(ip);
    uint32_t g = ntohl(gw);
    printk("[NET] configured: %u.%u.%u.%u/%u gw %u.%u.%u.%u dev %s\n",
           (a>>24)&0xff, (a>>16)&0xff, (a>>8)&0xff, a&0xff, pl,
           (g>>24)&0xff, (g>>16)&0xff, (g>>8)&0xff, g&0xff, dev->name);
}

void net_get_config(netdev_t *dev, ip4_addr_t *ip, ip4_addr_t *mask,
                    ip4_addr_t *gw, uint32_t *metric)
{
    irqflags_t fl = spin_lock_irqsave(&ip_lock);
    if (ip) *ip = dev ? dev->ip : 0;
    if (mask) *mask = dev ? dev->mask : 0;
    if (gw) *gw = dev ? dev->gateway : 0;
    if (metric) *metric = dev ? dev->metric : 0;
    spin_unlock_irqrestore(&ip_lock, fl);
}

netdev_t *ip_route(ip4_addr_t dst, ip4_addr_t source, ip4_addr_t *selected_ip)
{
    netdev_t *devices[NETDEV_MAX];
    unsigned count = netdev_list(devices);
    return ip_route_from(devices, count, dst, source, selected_ip);
}

/* Local address > longest connected prefix > default gateway. Equal
 * prefixes use the lowest metric, then registration order. For status
 * (dst == 0) prefer an actual default, then a configured local network,
 * then a carrier without an address, then any registered adapter. */
netdev_t *ip_route_from(netdev_t *const *devices, unsigned count,
                        ip4_addr_t dst, ip4_addr_t source, ip4_addr_t *selected_ip)
{
    netdev_t *best = NULL;
    int loop = (ntohl(dst) >> 24) == 127;
    if (selected_ip) *selected_ip = loop ? dst : 0;
    if (loop) {
        if (source && source != dst && selected_ip) *selected_ip = 0;
        return !source || source == dst ? (count ? devices[0] : NULL) : NULL;
    }
    irqflags_t fl = spin_lock_irqsave(&ip_lock);
    enum { OFFLINE, UNASSIGNED, LOCAL_ONLY, DEFAULT_ROUTE, CONNECTED, SELF };
    int rank = -1;
    uint32_t longest = 0;
    for (unsigned i = 0; i < count; ++i) {
        netdev_t *dev = devices[i];
        if (source && source != dev->ip) continue;
        int down = netdev_down(dev);
        int score;
        if (dst && dst == dev->ip) score = SELF;
        else if (down || !dev->ip) {
            if (dst) continue;
            score = down ? OFFLINE : UNASSIGNED;
        } else if (!dst || dst == UINT32_MAX)
            score = dev->gateway ? DEFAULT_ROUTE : LOCAL_ONLY;
        else if (dev->mask && !((dst ^ dev->ip) & dev->mask))
            score = CONNECTED;
        else if (dev->gateway) score = DEFAULT_ROUTE;
        else continue;
        uint32_t prefix = score == CONNECTED ? ntohl(dev->mask) : 0;
        if (!best || score > rank || (score == rank && (prefix > longest ||
            (prefix == longest && dev->metric < best->metric)))) {
            best = dev;
            rank = score;
            longest = prefix;
        }
    }
    if (selected_ip && best) *selected_ip = best->ip;
    spin_unlock_irqrestore(&ip_lock, fl);
    return best;
}

/* ---- static config from the kernel cmdline ----------------------------- */
/* Token: ip=<A.B.C.D>/<prefix>,<A.B.C.D> (addr/prefixlen,gateway). The microVM
 * guest's minimal rootfs carries no DHCP client, so lsa passes a fixed address
 * on the cmdline (the host side — Firecracker + pasta — owns the subnet). No-op
 * if the token is absent or malformed. */
static int ipp_octet(const char **s, uint32_t *out)
{
    const char *p = *s;
    uint32_t v = 0; int n = 0;
    while (*p >= '0' && *p <= '9') {
        v = v * 10u + (uint32_t)(*p - '0');
        if (v > 255u) return -1;
        p++; n++;
    }
    if (n == 0) return -1;
    *s = p; *out = v; return 0;
}

static int ipp_quad(const char **s, uint32_t *out)   /* returns host-order */
{
    uint32_t a, b, c, d;
    if (ipp_octet(s, &a) || **s != '.') return -1;
    (*s)++;
    if (ipp_octet(s, &b) || **s != '.') return -1;
    (*s)++;
    if (ipp_octet(s, &c) || **s != '.') return -1;
    (*s)++;
    if (ipp_octet(s, &d)) return -1;
    *out = (a << 24) | (b << 16) | (c << 8) | d;
    return 0;
}

void net_config_from_cmdline(void)
{
    const char *cmd = arch_get_cmdline();
    if (!cmd) return;

    const char *p = 0;
    for (const char *q = cmd; *q; q++)
        if ((q == cmd || q[-1] == ' ') &&
            q[0] == 'i' && q[1] == 'p' && q[2] == '=') { p = q + 3; break; }
    if (!p) return;

    uint32_t ip, gw, prefix;
    if (ipp_quad(&p, &ip) || *p != '/') return;
    p++;
    if (ipp_octet(&p, &prefix) || prefix > 32u || *p != ',') return;
    p++;
    if (ipp_quad(&p, &gw)) return;

    uint32_t mask = prefix ? (uint32_t)(0xFFFFFFFFu << (32u - prefix)) : 0u;
    net_set_config(netdev_get("eth0"), htonl(ip), htonl(mask), htonl(gw), 100);
}

/* ---- IP send ----------------------------------------------------------- */

/* s_ip_id — IP identification counter. Shared, so it is bumped under ip_lock.
 * (The 1500-byte static assembly buffer that used to live here is gone: the
 * packet was built in it under ip_lock and then memcpy'd to a stack buffer
 * before the lock was dropped, so it was pure indirection — one static and one
 * copy. Build straight into the stack buffer instead.) */
static uint16_t s_ip_id;

/* ── Loopback queue ──────────────────────────────────────────────────────
 * Loopback packets are queued here and drained by ip_loopback_poll()
 * (called from PIT at 100Hz). Synchronous delivery would cause re-entry:
 *   ip_send(SYN) → ip_rx → tcp_rx → ip_send(SYN-ACK) → ip_rx → ...
 * clobbering static buffers. Deferred delivery breaks the recursion. */
#define LO_RING_SIZE 8
#define LO_PKT_MAX  1500
static uint8_t  s_lo_ring[LO_RING_SIZE][LO_PKT_MAX];
static uint16_t s_lo_len[LO_RING_SIZE];
static uint32_t s_lo_head;   /* next write slot */
static uint32_t s_lo_tail;   /* next read slot */
static netdev_t *s_lo_dev[LO_RING_SIZE];

/* Single-flight guard for the drain below. netdev_poll_all is serialised by
 * netdev_lock; loopback never was, and poll sources run on EVERY core (the
 * arm64 timer PPI is per-core). Two cores in the loop below raced the
 * non-atomic s_lo_tail++: the same slot got delivered twice, or tail moved
 * BACKWARDS and replayed up to 8 stale packets into ip_rx. */
static volatile uint32_t s_lo_draining;

void ip_loopback_poll(void)
{
    /* Claim the drain. A CPU that loses just returns — the winner is already
     * draining the ring, including anything queued since. This is a flag and
     * not ip_lock because ip_rx re-enters the stack (ip_rx -> tcp_rx ->
     * ip_send) and would deadlock on the non-recursive ip_lock. */
    if (__atomic_exchange_n(&s_lo_draining, 1u, __ATOMIC_ACQUIRE))
        return;

    /* Only this CPU touches s_lo_tail while the claim is held, so the
     * increment needs no atomic; the store is RELEASE-ordered so ip_send's
     * ring-full test (under ip_lock) sees the slot freed. Producers only ever
     * advance s_lo_head, so re-reading it each pass picks up new work.
     * The slot stays counted as occupied across ip_rx — tail advances only
     * after delivery — so a producer cannot overwrite what we are reading. */
    while (__atomic_load_n(&s_lo_tail, __ATOMIC_RELAXED) !=
           __atomic_load_n(&s_lo_head, __ATOMIC_ACQUIRE)) {
        uint32_t tail = __atomic_load_n(&s_lo_tail, __ATOMIC_RELAXED);
        uint32_t idx  = tail & (LO_RING_SIZE - 1);
        ip_rx(s_lo_dev[idx], (void *)0, s_lo_ring[idx], s_lo_len[idx]);
        __atomic_store_n(&s_lo_tail, tail + 1, __ATOMIC_RELEASE);
    }

    __atomic_store_n(&s_lo_draining, 0u, __ATOMIC_RELEASE);
}

int ip_send(netdev_t *dev, ip4_addr_t dst_ip, uint8_t proto,
            const void *payload, uint16_t len)
{
    return ip_send_from(dev, 0, dst_ip, proto, payload, len);
}

int ip_send_from(netdev_t *dev, ip4_addr_t source, ip4_addr_t dst_ip, uint8_t proto,
                 const void *payload, uint16_t len)
{
    if (len > 1480)  return -1; /* EMSGSIZE — no fragmentation in v1 */
    irqflags_t ip_fl = spin_lock_irqsave(&ip_lock);

    /* Loopback: if destination is ourselves or 127.0.0.0/8, queue the
     * packet for deferred delivery instead of sending it to the NIC.
     * Loopback works without a NIC (dev may be NULL). */
    int loop = (ntohl(dst_ip) >> 24) == 127;
    ip4_addr_t my_ip = dev ? dev->ip : 0;
    if (source && !loop && source != my_ip) {
        spin_unlock_irqrestore(&ip_lock, ip_fl);
        return -1; /* never move a live connection to another address */
    }
    if ((my_ip && dst_ip == my_ip) || loop) {
        uint32_t head = __atomic_load_n(&s_lo_head, __ATOMIC_RELAXED);
        if (head - __atomic_load_n(&s_lo_tail, __ATOMIC_ACQUIRE) >= LO_RING_SIZE) {
            spin_unlock_irqrestore(&ip_lock, ip_fl);
            return -1;  /* loopback queue full — drop */
        }
        uint32_t idx = head & (LO_RING_SIZE - 1);
        uint16_t total = (uint16_t)(sizeof(ip_hdr_t) + len);
        ip_hdr_t *hdr  = (ip_hdr_t *)s_lo_ring[idx];
        hdr->ver_ihl    = 0x45;
        hdr->dscp_ecn   = 0;
        hdr->total_len  = htons(total);
        hdr->id         = htons(s_ip_id++);
        hdr->flags_frag = 0;
        hdr->ttl        = 64;
        hdr->proto      = proto;
        hdr->checksum   = 0;
        hdr->src        = dst_ip;
        hdr->dst        = dst_ip;
        hdr->checksum   = net_checksum_finish(net_checksum(hdr, sizeof(ip_hdr_t)));
        kmemcpy(s_lo_ring[idx] + sizeof(ip_hdr_t), payload, len);
        s_lo_len[idx] = total;
        s_lo_dev[idx] = dev;
        __atomic_store_n(&s_lo_head, head + 1, __ATOMIC_RELEASE);
        spin_unlock_irqrestore(&ip_lock, ip_fl);
        return 0;
    }

    /* Non-loopback path requires a real NIC. */
    if (!dev || netdev_down(dev) || (!my_ip && dst_ip != UINT32_MAX)) {
        spin_unlock_irqrestore(&ip_lock, ip_fl);
        return -1;
    }

    /* Build the packet directly in the stack buffer, under ip_lock (s_ip_id
     * and the address config are shared). The lock must be dropped before
     * arp_resolve/eth_send, which take arp_lock: the order is arp_lock >
     * ip_lock, so holding ip_lock into them would invert it. */
    uint8_t   local_pkt[1500];
    ip_hdr_t *hdr   = (ip_hdr_t *)local_pkt;
    uint16_t  total = (uint16_t)(sizeof(ip_hdr_t) + len);

    hdr->ver_ihl    = 0x45;
    hdr->dscp_ecn   = 0;
    hdr->total_len  = htons(total);
    hdr->id         = htons(s_ip_id++);
    hdr->flags_frag = 0;
    hdr->ttl        = 64;
    hdr->proto      = proto;
    hdr->checksum   = 0;
    hdr->src        = my_ip;  /* may be 0.0.0.0 during DHCP bootstrap */
    hdr->dst        = dst_ip;
    hdr->checksum   = net_checksum_finish(net_checksum(hdr, sizeof(ip_hdr_t)));

    kmemcpy(local_pkt + sizeof(ip_hdr_t), payload, len);

    /* Snapshot the config we need after the unlock. */
    ip4_addr_t netmask = dev->mask;
    ip4_addr_t gateway = dev->gateway;
    spin_unlock_irqrestore(&ip_lock, ip_fl);

    /* Determine next-hop MAC (outside ip_lock). */
    mac_addr_t next_hop_mac;

    if (dst_ip == htonl(0xFFFFFFFFu)) {
        /* Limited broadcast — no ARP needed. */
        kmemset(&next_hop_mac, 0xff, sizeof(next_hop_mac));
    } else {
        /* Same subnet? */
        ip4_addr_t via;
        if (netmask && (dst_ip & netmask) == (my_ip & netmask))
            via = dst_ip;
        else
            via = gateway;

        if (!via || arp_resolve(dev, via, &next_hop_mac) != 0) return -1;
        ip_fl = spin_lock_irqsave(&ip_lock);
        int stale = my_ip != dev->ip || netmask != dev->mask || gateway != dev->gateway;
        spin_unlock_irqrestore(&ip_lock, ip_fl);
        if (stale || netdev_down(dev)) return -1;
    }

    return eth_send(dev, &next_hop_mac, ETHERTYPE_IP, local_pkt, total);
}

/* ---- ICMP -------------------------------------------------------------- */

/* ICMP echo replies are built on the caller's stack, not in a shared static:
 * icmp_rx runs from ip_rx on every core, so a shared buffer let two concurrent
 * pings assemble into each other. 1480 B == the IP payload ceiling. */
#define ICMP_REPLY_MAX 1480

static void icmp_rx(netdev_t *dev, ip4_addr_t src_ip, ip4_addr_t dst_ip,
                    const icmp_hdr_t *icmp, uint16_t len)
{
    if (icmp->type == 0) {
        /* Echo reply — silently drop (no self-test in net_init any more). */
        return;
    }

    if (icmp->type == 8) {
        /* Echo request — build reply: swap src/dst, type=0, recompute checksum.
         * Guard the source first: the reply is sent TO src_ip, so an attacker
         * who spoofs the source as a broadcast / multicast / 0.0.0.0 address
         * would make Aegis emit attacker-chosen traffic (a reflection /
         * amplification vector, e.g. smurf).  A legitimate echo request always
         * carries a real unicast source, so dropping these never affects real
         * ping.  src_ip is network byte order. */
        {
            uint32_t s = ntohl(src_ip);
            if (s == 0 || s == 0xFFFFFFFFu) return;  /* 0.0.0.0 / limited bcast */
            if ((s >> 28) == 0xE) return;            /* 224.0.0.0/4 multicast   */
        }
        /* And guard the DESTINATION, which the source check above does not
         * cover. Answering an echo sent to a broadcast or multicast address
         * makes this host a smurf REFLECTOR: one packet from the attacker,
         * addressed to the subnet broadcast with the victim as source, becomes
         * a reply from every machine that answers — here with a fully
         * attacker-chosen 1472-byte payload. Only reply to echoes addressed to
         * us specifically. (Unconfigured during DHCP bootstrap: reply to
         * nothing rather than to everything.) */
        {
            ip4_addr_t me;
            net_get_config(dev, &me, NULL, NULL, NULL);
            if (me == 0 || dst_ip != me)
                return;
        }
        uint8_t icmp_buf[ICMP_REPLY_MAX];
        if (len > (uint16_t)sizeof(icmp_buf)) return;
        /* Verify the checksum before acting on the packet — TCP and UDP both
         * do, ICMP did not, so a corrupted echo was answered as if valid. */
        if (net_checksum_finish(net_checksum(icmp, len)) != 0)
            return;
        kmemcpy(icmp_buf, icmp, len);
        icmp_hdr_t *reply = (icmp_hdr_t *)icmp_buf;
        reply->type     = 0;
        reply->checksum = 0;
        reply->checksum = net_checksum_finish(net_checksum(icmp_buf, len));
        ip_send(dev, src_ip, IP_PROTO_ICMP, icmp_buf, len);
    }
    /* All other ICMP types: drop silently. */
}

/* ---- IP receive -------------------------------------------------------- */

void ip_rx(netdev_t *dev, const void *frame,
           const void *ip_payload, uint16_t ip_payload_len)
{
    if (ip_payload_len < (uint16_t)sizeof(ip_hdr_t)) return;

    const ip_hdr_t *hdr = (const ip_hdr_t *)ip_payload;

    /* Validate version and header length. */
    if ((hdr->ver_ihl >> 4) != 4)   return;
    if ((hdr->ver_ihl & 0xf) != 5)  return; /* no IP options in v1 */

    /* Validate header checksum. */
    if (net_checksum_finish(net_checksum(hdr, sizeof(ip_hdr_t))) != 0) return;

    /* Drop IP fragments.  Aegis has no reassembly, so a fragment is processed
     * as if it were a whole datagram: a fragment whose first 20 bytes happen to
     * look like a valid TCP/UDP/ICMP header would be used to build a reflected
     * reply (and later fragments, which carry no L4 header, are garbage).  Drop
     * anything with the More-Fragments bit (0x2000) set or a nonzero fragment
     * offset (low 13 bits) — i.e. flags_frag & 0x3FFF != 0.  The Don't-Fragment
     * bit (0x4000) is left alone (a normal unfragmented packet may set it). */
    if (ntohs(hdr->flags_frag) & 0x3FFF) return;

    /* Snapshot address config once for source/destination classification. */
    ip4_addr_t my_ip, netmask;
    net_get_config(dev, &my_ip, &netmask, NULL, NULL);

    /* rpfilter (anti-spoof) — applies ONLY to wire-received packets. Loopback
     * is delivered via ip_loopback_poll with frame == NULL (and legitimately
     * carries 127/8 or our-own-IP src/dst), so it is exempt; a non-NULL frame
     * means a real NIC delivered it, where a 127/8 source or destination, or a
     * source spoofing our own IP, is always attacker-controlled. Without this a
     * LAN attacker could inject packets that local services trust as 127.0.0.1
     * peers, or that bypass src-based filtering. Recovered from the April audit
     * (57e713f), lost in refactoring. */
    if (frame != (const void *)0) {
        if ((ntohl(hdr->src) >> 24) == 127)        return;
        if ((ntohl(hdr->dst) >> 24) == 127)        return;
        if (my_ip != 0 && hdr->src == my_ip)       return;
    }

    /* Destination filtering. Broadcast delivery is needed for UDP/DHCP, but
     * TCP must never see it (listeners otherwise reflect SYN-ACKs, or RSTs
     * for closed ports). /31 and /32 have no directed broadcast address. */
    ip4_addr_t dst = hdr->dst;
    int broadcast = dst == htonl(0xFFFFFFFFu) ||
        (my_ip != 0 && netmask != 0 && ntohl(netmask) < 0xFFFFFFFEu &&
         dst == (my_ip | ~netmask));
    int accept = 0;
    if (dst == my_ip && my_ip != 0)                                  accept = 1;
    if ((ntohl(dst) >> 24) == 127)                                   accept = 1; /* loopback 127.0.0.0/8 */
    if (broadcast)                                                  accept = 1;
    if (!accept) return;
    if (hdr->proto == IP_PROTO_TCP && broadcast) return;

    uint16_t hdr_len    = (uint16_t)sizeof(ip_hdr_t);
    uint16_t ip_tot_len = ntohs(hdr->total_len);
    if (ip_tot_len < hdr_len) return;               /* underflow guard */
    uint16_t data_len   = (uint16_t)(ip_tot_len - hdr_len);
    if (data_len > ip_payload_len - hdr_len) return;

    const void *proto_data = (const uint8_t *)ip_payload + hdr_len;

    switch (hdr->proto) {
    case IP_PROTO_ICMP:
        if (data_len >= (uint16_t)sizeof(icmp_hdr_t))
            icmp_rx(dev, hdr->src, hdr->dst,
                    (const icmp_hdr_t *)proto_data, data_len);
        break;
    case IP_PROTO_TCP:
        if (data_len >= 20u)   /* minimum TCP header is 20 bytes */
            tcp_rx(dev, hdr->src, hdr->dst, proto_data, data_len);
        break;
    case IP_PROTO_UDP:
        udp_rx(dev, hdr->src, hdr->dst, proto_data, data_len);
        break;
    default:
        break;
    }
}

/* ---- net_init ---------------------------------------------------------- */

void net_init(void)
{
    netdev_t *dev = netdev_get("eth0");
    if (!dev) {
        /* No NIC registered (e.g. make test with -machine pc): silent return.
         * boot.txt must NOT contain any [NET] lines. */
        return;
    }
    eth_init();
    ipv6_init(dev);
    udp_init();
    tcp_init();
    ipv6_selftest(dev);
}
