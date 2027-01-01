/* kernel/net/tcp.c — TCP state machine (RFC 793), retransmit, TIME_WAIT */
#include "tcp.h"
#include "../lib/string.h"
#include "ip.h"
#include "socket.h"
#include "epoll.h"
#include "arch.h"   /* arch_get_ticks() */
#include "printk.h"
#include "spinlock.h"
#include "random.h" /* random_get_bytes() — unpredictable ISN */
#include "kva.h"    /* kva_alloc_pages — per-connection ring buffers */
#include "../include/aegis_errno.h"
#include <stddef.h>                 /* NULL */

/* tcp_isn — draw a 32-bit initial sequence number from the kernel CSPRNG.
 * Replaces the old (uint32_t)arch_get_ticks() seed, which was low-entropy
 * and externally predictable (RFC 6528 / blind-injection hardening). */
static int tcp_isn(uint32_t *isn)
{
    return random_get_bytes(isn, sizeof(*isn));
}

/* S2: RFC 793 serial number arithmetic for TCP sequence numbers.
 * 32-bit sequence numbers wrap; plain < / > gives wrong results near 2^31.
 * a < b iff the signed difference (a - b) is negative. */
static inline int seq_lt(uint32_t a, uint32_t b) { return (int32_t)(a - b) < 0; }
static inline int seq_le(uint32_t a, uint32_t b) { return (int32_t)(a - b) <= 0; }
static inline int seq_gt(uint32_t a, uint32_t b) { return (int32_t)(a - b) > 0; }
static inline int seq_ge(uint32_t a, uint32_t b) { return (int32_t)(a - b) >= 0; }

/* Local memory helpers. */


/* TCP header (20 bytes, no options). */
typedef struct __attribute__((packed)) {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t  data_off;
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent;
} tcp_hdr_t;

#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10

typedef struct __attribute__((packed)) {
    ip4_addr_t src;
    ip4_addr_t dst;
    uint8_t    zero;
    uint8_t    proto;
    uint16_t   tcp_len;
} tcp_pseudo_hdr_t;

static tcp_conn_t s_tcp[TCP_MAX_CONNS];
/* Under tcp_lock, [s_tcp_end, TCP_MAX_CONNS) is always CLOSED. Every
 * claim extends this upper bound. Only the timer trims a closed suffix.
 * Holes are valid, and allocation still searches the entire table. */
static uint32_t s_tcp_end;

/* SYN-flood guard: cap concurrent half-open (SYN_RCVD) connections so a flood
 * of unfinished handshakes can't exhaust the shared s_tcp[] table, which is
 * also used by every established connection and every outbound connect().
 * Leaves the majority of the table for completed/outbound use. */
#define TCP_SYN_BACKLOG_MAX 32

/* TCP_TX_BUF — one segment's worth of TX scratch (20B header + 1460B MSS).
 * Deliberately NOT a shared static any more: the three builders below run with
 * tcp_lock RELEASED (ip_send -> arp_resolve can block, and holding tcp_lock
 * across it deadlocks tcp_tick), so on SMP two senders interleaved in one
 * buffer and connection B's payload went out to connection A's peer. 1480 B is
 * ~9% of the 16 KB kernel stack, and these are the leaves of the TX path. */
#define TCP_TX_BUF 1480
/* RST template — used by tcp_rx to send RST|ACK for unknown ports.
 * File-static to avoid placing a 16KB tcp_conn_t on the ISR stack. */
static tcp_conn_t s_rst_conn;
static spinlock_t tcp_lock = SPINLOCK_INIT;

/* tcp_claim_slot: zero slot i for reuse while preserving its ring-buffer
 * pointers. rbuf/sbuf are attached LAZILY (tcp_attach_buffers) the first time a
 * slot goes active and then kept for the life of the table — so a raw memset
 * would NULL a reused slot's buffers and the next data op would dereference
 * NULL. A never-yet-used slot has NULL buffers here (preserved as NULL); its
 * completed passive handshake or outbound connect attaches them. Every claim
 * site (tcp_alloc, tcp_listen, tcp_connect) must go through this, never a bare
 * kmemset(&s_tcp[i], ...). */
static void tcp_claim_slot(uint32_t i)
{
    if (s_tcp_end <= i) s_tcp_end = i + 1;
    uint64_t generation = s_tcp[i].generation + 1;
    uint8_t *rb = s_tcp[i].rbuf;
    uint8_t *sb = s_tcp[i].sbuf;
    kmemset(&s_tcp[i], 0, sizeof(s_tcp[i]));
    s_tcp[i].generation = generation;
    s_tcp[i].rbuf = rb;
    s_tcp[i].sbuf = sb;
    /* NOT zero: 0 is a perfectly valid socket id (s_socks[0]), so a memset
     * leaves every freshly claimed slot looking like it belongs to socket 0 —
     * which would hand sock 0 ownership of every recycled connection under
     * tcp_conn_owned_locked. SOCK_NONE matches no socket. Callers that do have
     * an owner (tcp_listen, tcp_connect) overwrite this immediately. */
    s_tcp[i].sock_id     = SOCK_NONE;
    s_tcp[i].listener_id = SOCK_NONE;
}

void tcp_init(void)
{
    /* Zero the table.  Ring buffers are NOT allocated here — the old eager loop
     * allocated TCP_RBUF_SIZE+TCP_SBUF_SIZE (320 KB) for ALL TCP_MAX_CONNS slots
     * up front (~41 MB resident before a single packet moves, and a boot-time
     * panic on any machine too small to satisfy it, even with the network
     * unused).  Each slot's rbuf/sbuf are now attached on demand the first time
     * a passive handshake completes, or a local caller requests an outbound
     * connect. Rings are kept for reuse; half-open SYNs never grow this pool,
     * even after timeout. An idle/network-less system pays nothing. */
    kmemset(s_tcp, 0, sizeof(s_tcp));
    s_tcp_end = 0;
}

/* tcp_attach_buffers — attach this slot's rx/tx rings if not already present.
 * No-op for a reused slot; returns -ENOMEM without a partial allocation. */
static int tcp_attach_buffers(tcp_conn_t *c)
{
    if (c->rbuf)
        return 0;                                /* reused slot: keep buffers */
    uint8_t *rbuf = kva_alloc_pages(TCP_RBUF_SIZE / 4096);
    if (!rbuf)
        return -ENOMEM;
    uint8_t *sbuf = kva_alloc_pages(TCP_SBUF_SIZE / 4096);
    if (!sbuf) {
        kva_free_pages(rbuf, TCP_RBUF_SIZE / 4096);
        return -ENOMEM;
    }
    c->rbuf = rbuf;
    c->sbuf = sbuf;
    return 0;
}

/* tcp_adv_window — compute the (network-order) 16-bit window field to advertise.
 * The ring reserves one byte (max usable = TCP_RBUF_SIZE - 1) so an exactly-full
 * ring never aliases to empty under the free-running-counter mask
 * `used = (tail - head) & (SIZE - 1)`; the window is capped at SIZE-1-used so we
 * never advertise bytes the rx path would drop.  For a non-SYN segment the value
 * is right-shifted by rcv_wscale (RFC 7323 window scaling); a SYN's window field
 * is NEVER scaled (RFC 7323 §2.2), so is_syn passes the raw value.  Either way
 * the result is clamped to 0xFFFF. */
static uint16_t tcp_adv_window(const tcp_conn_t *conn, int is_syn)
{
    uint32_t used  = (conn->rbuf_tail - conn->rbuf_head) & (TCP_RBUF_SIZE - 1);
    uint32_t avail = (TCP_RBUF_SIZE - 1) - used;
    if (!is_syn) avail >>= conn->rcv_wscale;
    if (avail > 0xFFFFu) avail = 0xFFFFu;
    return htons((uint16_t)avail);
}

/* tcp_parse_wscale — scan a SYN segment's TCP options for the Window Scale
 * option (RFC 7323, kind 3, len 3).  `opts` points just past the fixed 20-byte
 * header; `optlen` = hdr_bytes - 20.  Returns 1 and writes *shift (clamped to
 * the RFC 7323 §2.3 max of 14) if found, else 0. */
static int tcp_parse_wscale(const uint8_t *opts, uint32_t optlen, uint8_t *shift)
{
    uint32_t i = 0;
    while (i < optlen) {
        uint8_t kind = opts[i];
        if (kind == 0) break;              /* End of option list */
        if (kind == 1) { i++; continue; }  /* NOP */
        if (i + 1 >= optlen) break;        /* truncated length byte */
        uint8_t olen = opts[i + 1];
        if (olen < 2 || i + olen > optlen) break;  /* malformed */
        if (kind == 3 && olen == 3) {
            uint8_t s = opts[i + 2];
            if (s > 14) s = 14;
            *shift = s;
            return 1;
        }
        i += olen;
    }
    return 0;
}

/* TCP send-side fallback MSS: the conservative IPv4 default (576-byte MTU →
 * 536-byte MSS, RFC 879/1122), used only when the peer's SYN carried no MSS
 * option.  Normally sends chunk to conn->snd_mss (peer MSS, ≤ TCP_ADVMSS;
 * txbuf is 1480 so a full 1460 segment fits). */
#define TCP_DEFAULT_MSS  536

/* tcp_snd_mss — the segment size to use for conn's outbound data. */
static inline uint16_t tcp_snd_mss(const tcp_conn_t *c)
{
    return c->snd_mss ? c->snd_mss : TCP_DEFAULT_MSS;
}

/* tcp_parse_mss — same option walk, for the MSS option (RFC 793, kind 2,
 * len 4).  Returns the peer's MSS clamped to TCP_ADVMSS (txbuf holds one
 * full-size segment), or TCP_DEFAULT_MSS if absent/malformed. */
static uint16_t tcp_parse_mss(const uint8_t *opts, uint32_t optlen)
{
    uint32_t i = 0;
    while (i < optlen) {
        uint8_t kind = opts[i];
        if (kind == 0) break;
        if (kind == 1) { i++; continue; }
        if (i + 1 >= optlen) break;
        uint8_t olen = opts[i + 1];
        if (olen < 2 || i + olen > optlen) break;
        if (kind == 2 && olen == 4) {
            uint16_t mss = (uint16_t)((opts[i + 2] << 8) | opts[i + 3]);
            if (mss > TCP_ADVMSS) mss = TCP_ADVMSS;
            if (mss < 64) break;   /* nonsense value → default */
            return mss;
        }
        i += olen;
    }
    return TCP_DEFAULT_MSS;
}

/* tcp_send_syn — emit a SYN or SYN-ACK carrying TCP options: an MSS option
 * (TCP_ADVMSS) always, plus a Window Scale option (conn->rcv_wscale) when this
 * connection is offering scaling (rcv_wscale != 0).  Option layout mirrors Linux
 * for a clean 4-byte-aligned header: 02 04 <mss hi> <mss lo> [01 03 03 <shift>]
 * → 4 or 8 option bytes, data offset 6 or 7 words.  The window field in a SYN is
 * never scaled (is_syn=1).  Used for connect()'s SYN, the listener's SYN-ACK,
 * and their retransmits — all other (non-SYN) segments go through
 * tcp_send_segment / tcp_send_at_seq. */
static int tcp_send_syn(netdev_t *dev, tcp_conn_t *conn, uint8_t flags)
{
    uint8_t opts[8];
    uint32_t olen = 0;
    opts[olen++] = 2;  opts[olen++] = 4;                  /* MSS, len 4 */
    opts[olen++] = (uint8_t)(TCP_ADVMSS >> 8);
    opts[olen++] = (uint8_t)(TCP_ADVMSS & 0xFF);
    if (conn->rcv_wscale != 0) {
        opts[olen++] = 1;                                 /* NOP (align) */
        opts[olen++] = 3;  opts[olen++] = 3;              /* WScale, len 3 */
        opts[olen++] = conn->rcv_wscale;
    }

    uint8_t  txbuf[TCP_TX_BUF];
    uint16_t tcp_len = (uint16_t)(sizeof(tcp_hdr_t) + olen);
    if (tcp_len > (uint16_t)sizeof(txbuf)) return -1;

    tcp_hdr_t *hdr = (tcp_hdr_t *)txbuf;
    hdr->src_port = htons(conn->local_port);
    hdr->dst_port = htons(conn->remote_port);
    /* SYN consumes one sequence number. Until it is ACKed, SND.UNA is the
     * ISN for every attempt (including SYN-ACK); SND.NXT is already one
     * ahead on a retry, even if ARP deferred the original transmission. */
    hdr->seq      = htonl(conn->snd_una);
    hdr->ack      = (flags & TCP_ACK) ? htonl(conn->rcv_nxt) : 0;
    hdr->data_off = (uint8_t)((tcp_len / 4) << 4);
    hdr->flags    = flags;
    hdr->window   = tcp_adv_window(conn, 1 /* is_syn */);
    hdr->checksum = 0;
    hdr->urgent   = 0;
    kmemcpy(txbuf + sizeof(tcp_hdr_t), opts, olen);

    tcp_pseudo_hdr_t ph;
    ph.src     = conn->local_ip;
    ph.dst     = conn->remote_ip;
    ph.zero    = 0;
    ph.proto   = IP_PROTO_TCP;
    ph.tcp_len = htons(tcp_len);
    uint32_t sum = 0;
    sum += net_checksum(&ph, sizeof(ph));
    sum += net_checksum(txbuf, tcp_len);
    hdr->checksum = net_checksum_finish(sum);

    return ip_send_from(dev, conn->local_ip, conn->remote_ip, IP_PROTO_TCP, txbuf, tcp_len);
}

int tcp_send_segment(netdev_t *dev, tcp_conn_t *conn,
                     uint8_t flags, const void *payload, uint16_t len)
{
    /* dev may be NULL for loopback — ip_send handles it */
    uint8_t  txbuf[TCP_TX_BUF];
    uint16_t tcp_len = (uint16_t)(sizeof(tcp_hdr_t) + len);
    if (tcp_len > (uint16_t)sizeof(txbuf)) return -1;

    tcp_hdr_t *hdr = (tcp_hdr_t *)txbuf;
    hdr->src_port = htons(conn->local_port);
    hdr->dst_port = htons(conn->remote_port);
    hdr->seq      = htonl(conn->snd_nxt);
    hdr->ack      = (flags & TCP_ACK) ? htonl(conn->rcv_nxt) : 0;
    hdr->data_off = (uint8_t)((sizeof(tcp_hdr_t) / 4) << 4);
    hdr->flags    = flags;
    hdr->window   = tcp_adv_window(conn, (flags & TCP_SYN) ? 1 : 0);
    hdr->checksum = 0;
    hdr->urgent   = 0;
    if (payload && len > 0)
        __builtin_memcpy(txbuf + sizeof(tcp_hdr_t), payload, len);

    tcp_pseudo_hdr_t ph;
    ph.src      = conn->local_ip;
    ph.dst      = conn->remote_ip;
    ph.zero     = 0;
    ph.proto    = IP_PROTO_TCP;
    ph.tcp_len  = htons(tcp_len);
    uint32_t sum = 0;
    sum += net_checksum(&ph, sizeof(ph));
    sum += net_checksum(txbuf, tcp_len);
    hdr->checksum = net_checksum_finish(sum);

    return ip_send_from(dev, conn->local_ip, conn->remote_ip, IP_PROTO_TCP, txbuf, tcp_len);
}

/* tcp_send_at_seq — like tcp_send_segment but stamps an explicit sequence
 * number instead of conn->snd_nxt.  Used for DATA (re)transmission, where the
 * segment must carry SND.UNA + offset, not SND.NXT.  tcp_send_segment is left
 * untouched for SYN/FIN/pure-ACK callers, which correctly use snd_nxt.
 * Identical header/checksum/window construction otherwise. */
static int tcp_send_at_seq(netdev_t *dev, tcp_conn_t *conn, uint8_t flags,
                           uint32_t seq, const void *payload, uint16_t len)
{
    uint8_t  txbuf[TCP_TX_BUF];
    uint16_t tcp_len = (uint16_t)(sizeof(tcp_hdr_t) + len);
    if (tcp_len > (uint16_t)sizeof(txbuf)) return -1;

    tcp_hdr_t *hdr = (tcp_hdr_t *)txbuf;
    hdr->src_port = htons(conn->local_port);
    hdr->dst_port = htons(conn->remote_port);
    hdr->seq      = htonl(seq);
    hdr->ack      = (flags & TCP_ACK) ? htonl(conn->rcv_nxt) : 0;
    hdr->data_off = (uint8_t)((sizeof(tcp_hdr_t) / 4) << 4);
    hdr->flags    = flags;
    hdr->window   = tcp_adv_window(conn, (flags & TCP_SYN) ? 1 : 0);
    hdr->checksum = 0;
    hdr->urgent   = 0;
    if (payload && len > 0)
        __builtin_memcpy(txbuf + sizeof(tcp_hdr_t), payload, len);

    tcp_pseudo_hdr_t ph;
    ph.src     = conn->local_ip;
    ph.dst     = conn->remote_ip;
    ph.zero    = 0;
    ph.proto   = IP_PROTO_TCP;
    ph.tcp_len = htons(tcp_len);
    uint32_t sum = 0;
    sum += net_checksum(&ph, sizeof(ph));
    sum += net_checksum(txbuf, tcp_len);
    hdr->checksum = net_checksum_finish(sum);

    return ip_send_from(dev, conn->local_ip, conn->remote_ip, IP_PROTO_TCP, txbuf, tcp_len);
}

/* tcp_unacked — bytes in sbuf awaiting ACK == SND.NXT - SND.UNA. */
static inline uint32_t tcp_unacked(const tcp_conn_t *c)
{
    return (c->sbuf_tail - c->sbuf_head) & (TCP_SBUF_SIZE - 1);
}

/* tcp_sbuf_space — free bytes in the retransmit buffer (reserve one byte so a
 * full ring never aliases to empty under the free-running-counter mask). */
static inline uint32_t tcp_sbuf_space(const tcp_conn_t *c)
{
    return (TCP_SBUF_SIZE - 1) - tcp_unacked(c);
}

/* tcp_retransmit_unacked — resend the oldest unacked segment (up to one MSS)
 * from sbuf at SND.UNA.  Called only from tcp_tick (PIT ISR context), which
 * holds tcp_lock.  That is safe ONLY because arp_resolve refuses to block when
 * g_in_isr_poll is set, so ip_send cannot park the CPU while the lock is held.
 * That flag used to be set only inside netdev_poll_all, and tcp_tick is a
 * sibling poll source rather than nested in it — so this claim was false for
 * this exact path until poll_sources_run began setting it for the whole tick
 * (audit C-2).  c points
 * into the static s_tcp[] table and is not freed on a single core. */
static void tcp_retransmit_unacked(netdev_t *dev, tcp_conn_t *c)
{
    uint32_t unacked = tcp_unacked(c);
    if (unacked == 0) return;
    uint16_t mss = tcp_snd_mss(c);
    uint32_t n = unacked < mss ? unacked : mss;
    uint8_t  seg[TCP_ADVMSS];
    /* Two-segment memcpy out of the power-of-two sbuf ring (was a byte loop). */
    uint32_t hoff  = c->sbuf_head & (TCP_SBUF_SIZE - 1);
    uint32_t first = TCP_SBUF_SIZE - hoff;
    if (first > n) first = n;
    __builtin_memcpy(seg, &c->sbuf[hoff], first);
    if (first < n)
        __builtin_memcpy(seg + first, &c->sbuf[0], n - first);
    tcp_send_at_seq(dev, c, TCP_PSH | TCP_ACK, c->snd_una, seg, (uint16_t)n);
}

static tcp_conn_t *tcp_find(ip4_addr_t remote_ip, uint16_t remote_port,
                             ip4_addr_t local_ip,  uint16_t local_port)
{
    for (uint32_t i = 0; i < s_tcp_end; i++) {
        tcp_conn_t *c = &s_tcp[i];
        if (c->state       != TCP_CLOSED  &&
            c->remote_ip   == remote_ip   &&
            c->remote_port == remote_port &&
            c->local_ip    == local_ip    &&
            c->local_port  == local_port)
            return c;
    }
    return NULL;
}

static tcp_conn_t *tcp_find_listener(ip4_addr_t local_ip, uint16_t local_port)
{
    for (uint32_t i = 0; i < s_tcp_end; i++) {
        tcp_conn_t *c = &s_tcp[i];
        if (c->state == TCP_LISTEN &&
            c->local_port == local_port &&
            (c->local_ip == 0 || c->local_ip == local_ip))
            return c;
    }
    return NULL;
}

static tcp_conn_t *tcp_alloc(void)
{
    int i;
    for (i = 0; i < TCP_MAX_CONNS; i++) {
        if (s_tcp[i].state == TCP_CLOSED) {
            tcp_claim_slot((uint32_t)i);
            return &s_tcp[i];
        }
    }
    return NULL;
}

/* No reassembly queue: accept only a whole in-order payload that fits.
 * Shared by ESTABLISHED and FIN_WAIT_1/2: closing our send side does not close
 * the peer's send side. FIN is at seq + len, and may only be consumed AFTER
 * this advances rcv_nxt (or if duplicate payload already ends at rcv_nxt). */
static uint16_t tcp_receive_payload(tcp_conn_t *conn, uint32_t seq,
                                    const uint8_t *payload, uint16_t len)
{
    if (!len || seq != conn->rcv_nxt) return 0;
    uint32_t used = (conn->rbuf_tail - conn->rbuf_head) & (TCP_RBUF_SIZE - 1);
    if (len > (TCP_RBUF_SIZE - 1) - used) return 0;
    uint32_t off = conn->rbuf_tail & (TCP_RBUF_SIZE - 1);
    uint32_t first = TCP_RBUF_SIZE - off;
    if (first > len) first = len;
    __builtin_memcpy(conn->rbuf + off, payload, first);
    if (first < len)
        __builtin_memcpy(conn->rbuf, payload + first, len - first);
    conn->rbuf_tail += len;
    conn->rcv_nxt += len;
    return len;
}

/* wake_poll_waiters — wake any sys_poll / sys_epoll_wait registered on
 * sock_id's embedded poll_waiters waitq. Safe to call with NONE / freed
 * sids; sock_get returns NULL.  Must be called OUTSIDE tcp_lock to
 * respect the sock_lock > tcp_lock ordering. */
static void wake_poll_waiters(uint32_t sock_id)
{
    sock_t *s = sock_get(sock_id);
    if (s) waitq_wake_all(&s->poll_waiters);
}

void tcp_rx(netdev_t *dev, ip4_addr_t src_ip, ip4_addr_t dst_ip,
            const void *tcp_data, uint16_t len)
{
    if (len < (uint16_t)sizeof(tcp_hdr_t)) return;
    irqflags_t fl = spin_lock_irqsave(&tcp_lock);
    const tcp_hdr_t *seg = (const tcp_hdr_t *)tcp_data;

    /* Deferred socket wake/notify — collected under tcp_lock, executed after
     * release.  Avoids tcp_lock → sock_lock ordering inversion.  Sized to
     * TCP_MAX_CONNS so a worst-case packet that touches every conn can
     * still queue every wake without dropping. */
    #define TCP_RX_WAKE_MAX TCP_MAX_CONNS
    uint32_t wake_ids[TCP_RX_WAKE_MAX];
    uint32_t wake_epoll_events[TCP_RX_WAKE_MAX];
    uint32_t wake_count = 0;
    /* Deferred sock state transition (SYN_SENT → CONNECTED). */
    uint32_t connect_sock_id = SOCK_NONE;
    /* Deferred sock state transition for a FAILED connect (SYN_SENT → CLOSED):
     * a RST-refused while connecting leaves the sock in SOCK_CONNECTING unless
     * we mark it SOCK_CLOSED, so getsockopt(SO_ERROR)/poll can detect the
     * failure.  Done in the post-unlock section (sock_lock > tcp_lock). */
    uint32_t connect_fail_sock_id = SOCK_NONE;
    tcp_pseudo_hdr_t ph;
    ph.src     = src_ip;
    ph.dst     = dst_ip;
    ph.zero    = 0;
    ph.proto   = IP_PROTO_TCP;
    ph.tcp_len = htons(len);
    uint32_t sum = 0;
    sum += net_checksum(&ph, sizeof(ph));
    sum += net_checksum(tcp_data, len);
    if (net_checksum_finish(sum) != 0) goto out;

    uint16_t remote_port = ntohs(seg->src_port);
    uint16_t local_port  = ntohs(seg->dst_port);
    uint8_t  hdr_bytes   = (uint8_t)((seg->data_off >> 4) * 4);
    if (hdr_bytes < sizeof(tcp_hdr_t) || hdr_bytes > len) goto out;
    uint16_t payload_len = (uint16_t)(len - hdr_bytes);
    const uint8_t *payload = (const uint8_t *)tcp_data + hdr_bytes;
    uint32_t seq = ntohl(seg->seq);
    uint32_t ack = ntohl(seg->ack);
    uint8_t  flags = seg->flags;

    tcp_conn_t *conn = tcp_find(src_ip, remote_port, dst_ip, local_port);
    if (conn && conn->dev != dev) goto out;

    if (!conn) {
        if (flags & TCP_SYN) {
            tcp_conn_t *listener = tcp_find_listener(dst_ip, local_port);
            if (!listener) {
                kmemset(&s_rst_conn, 0, sizeof(s_rst_conn));
                s_rst_conn.local_ip    = dst_ip;
                s_rst_conn.local_port  = local_port;
                s_rst_conn.remote_ip   = src_ip;
                s_rst_conn.remote_port = remote_port;
                s_rst_conn.snd_nxt     = 0;
                s_rst_conn.rcv_nxt     = seq + 1;
                tcp_send_segment(dev, &s_rst_conn, TCP_RST | TCP_ACK, NULL, 0);
                goto out;
            }
            /* Drop the SYN if this LISTENER already has too many half-open
             * connections pending (SYN-flood guard). Counting per-listener, not
             * globally: a global count let an off-box attacker starve every
             * service (incl. :22) with 32 half-opens to any one port. The peer's
             * SYN retransmit recovers once the backlog drains. tcp_lock is held
             * here, so the count is stable. */
            {
                uint32_t half_open = 0;
                for (uint32_t hi = 0; hi < s_tcp_end; hi++)
                    if (s_tcp[hi].state == TCP_SYN_RCVD &&
                        s_tcp[hi].listener_id == listener->sock_id) half_open++;
                if (half_open >= TCP_SYN_BACKLOG_MAX) goto out;
            }
            uint32_t isn;
            if (tcp_isn(&isn) != 0) goto out;
            conn = tcp_alloc();
            if (!conn) goto out;
            conn->state       = TCP_SYN_RCVD;
            conn->dev         = dev;
            conn->local_ip    = dst_ip;
            conn->local_port  = local_port;
            conn->remote_ip   = src_ip;
            conn->remote_port = remote_port;
            conn->rcv_nxt     = seq + 1;
            conn->snd_una     = isn;
            conn->snd_nxt     = isn + 1u;
            conn->snd_wnd     = ntohs(seg->window);   /* SYN window: unscaled */
            conn->listener_id = listener->sock_id;
            /* Not accepted yet: no socket owns this half-open conn. Leave it
             * SOCK_NONE (not the 0 that tcp_claim_slot zeroes it to) so the
             * `sock_id != SOCK_NONE` wake guards don't fire a spurious
             * sock_wake(0)/epoll_notify(0) on slot 0. accept() assigns the
             * real id via tcp_accept. */
            conn->sock_id     = SOCK_NONE;
            /* RFC 7323: enable window scaling on this connection only if the
             * incoming SYN carried a Window Scale option.  If so, record the
             * peer's shift (applied to its future windows) and arm our own
             * advertised shift so the SYN-ACK echoes a WScale option back.
             * Absent the option both shifts stay 0 (no scaling, <= 64 KiB). */
            {
                uint8_t psh = 0;
                const uint8_t *opts = (const uint8_t *)tcp_data + sizeof(tcp_hdr_t);
                uint32_t optlen = (uint32_t)hdr_bytes - sizeof(tcp_hdr_t);
                if (tcp_parse_wscale(opts, optlen, &psh)) {
                    conn->snd_wscale = psh;
                    conn->rcv_wscale = TCP_RCV_WSCALE;
                }
                conn->snd_mss = tcp_parse_mss(opts, optlen);
            }
            tcp_send_syn(dev, conn, TCP_SYN | TCP_ACK);
            conn->retransmit_at    = (uint32_t)arch_get_ticks() + TCP_RTO_INITIAL;
            conn->retransmit_count = 0;
        }
        goto out;
    }

    /* Apply the negotiated window scale to the peer's advertised window.  For a
     * SYN_SENT conn this runs BEFORE the SYN-ACK is parsed below, so snd_wscale
     * is still 0 — correct, because a SYN-ACK's own window field is unscaled.
     * From the first post-handshake segment onward snd_wscale is set and the
     * peer's windows are left-shifted into the real 32-bit value. */
    /* Only adopt the peer's advertised window from a segment carrying an ACK
     * whose number is inside our send window. This was adopted unconditionally
     * from ANY segment matching the 4-tuple, so one spoofed packet with
     * window=0 stalled the connection indefinitely — a blind off-path DoS
     * strictly cheaper than the RST the code below already defends against.
     * A SYN-ACK is covered: it carries an ACK of our SYN. */
    if (flags & TCP_ACK) {
        uint32_t a = ntohl(seg->ack);
        if (seq_ge(a, conn->snd_una) && seq_le(a, conn->snd_nxt))
            conn->snd_wnd = ((uint32_t)ntohs(seg->window)) << conn->snd_wscale;
    }

    switch (conn->state) {
    case TCP_SYN_RCVD:
        if (flags & TCP_RST) {
            /* RFC 793: a RST in SYN_RCVD aborts the half-open connection.
             * Validate the sequence number is the one we expect (== rcv_nxt,
             * the ack of the SYN-ACK we sent) so a blind off-path RST can't
             * tear down a connection it didn't help create.  Free the slot so
             * the connection table doesn't leak a half-open entry until the
             * SYN-ACK retransmit timeout. */
            if (seq == conn->rcv_nxt) {
                conn->state         = TCP_CLOSED;
                conn->retransmit_at = 0;
            }
            break;
        }
        if ((flags & TCP_ACK) && !(flags & TCP_SYN)) {
            if (ack == conn->snd_nxt && seq == conn->rcv_nxt) {
                tcp_conn_t *listener = tcp_find_listener(conn->local_ip,
                                                         conn->local_port);
                /* Do not allocate large rings for an unauthenticated SYN, a
                 * guessed final ACK, or a connection accept cannot deliver.
                 * Failed attachment rolls back both rings and reclaims the
                 * half-open slot without publishing an established conn. */
                if (!listener || listener->sock_id != conn->listener_id ||
                    (uint8_t)(listener->accept_tail - listener->accept_head) >= 8 ||
                    tcp_attach_buffers(conn) < 0) {
                    tcp_send_segment(dev, conn, TCP_RST | TCP_ACK, NULL, 0);
                    conn->state = TCP_CLOSED;
                    conn->retransmit_at = 0;
                } else {
                    conn->snd_una = ack;
                    conn->state = TCP_ESTABLISHED;
                    conn->retransmit_at = 0;
                    printk("[TCP] ESTABLISHED port=%u\n", (uint32_t)conn->local_port);
                    unsigned slot = listener->accept_tail++ & 7;
                    listener->accept_queue[slot] = (uint32_t)(conn - s_tcp);
                    listener->accept_generation[slot] = conn->generation;
                    if (wake_count < TCP_RX_WAKE_MAX) {
                        wake_ids[wake_count] = conn->listener_id;
                        wake_epoll_events[wake_count++] = EPOLLIN;
                    }
                    /* A final ACK can also carry the first data and FIN. */
                    goto established;
                }
            }
        }
        break;

    case TCP_SYN_SENT:
        if (flags & TCP_RST) {
            /* RFC 793 p.66 / RFC 5961: in SYN_SENT, a RST is only acceptable
             * if it carries an ACK that acknowledges our SYN (ack == snd_nxt,
             * i.e. ISN+1).  Otherwise a blind off-path RST could abort the
             * connect().  A legitimate "connection refused" RST|ACK from the
             * peer always sets ack = our ISN+1, so this still works. */
            if ((flags & TCP_ACK) && ack == conn->snd_nxt) {
                /* Connection refused — close and wake connect() caller */
                conn->state = TCP_CLOSED;
                conn->retransmit_at = 0;
                if (conn->sock_id != SOCK_NONE) {
                    /* Mark the owning sock CLOSED after the lock drops so the
                     * failed connect is observable (it would otherwise stay
                     * SOCK_CONNECTING forever). */
                    connect_fail_sock_id = conn->sock_id;
                    if (wake_count < TCP_RX_WAKE_MAX) {
                        wake_ids[wake_count] = conn->sock_id;
                        wake_epoll_events[wake_count] = EPOLLERR;
                        wake_count++;
                    }
                }
            }
            break;
        }
        if ((flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)) {
            if (ack == conn->snd_nxt) {
                conn->snd_una  = ack;
                conn->rcv_nxt  = seq + 1;
                conn->state    = TCP_ESTABLISHED;
                /* RFC 7323: we offered window scaling in our SYN (rcv_wscale was
                 * set in tcp_connect).  Scaling is enabled in BOTH directions
                 * only if the SYN-ACK also carries a WScale option: record the
                 * peer's shift and keep ours.  If the peer omitted it, disable
                 * scaling entirely (both shifts 0) so we never advertise a scaled
                 * window the peer won't unscale.  snd_wnd was already stored
                 * unscaled above (snd_wscale was still 0); only the shift used
                 * for FUTURE segments is recorded here — the SYN-ACK's own window
                 * field is never scaled (RFC 7323 §2.2), so we must NOT re-shift
                 * the value we just stored. */
                {
                    uint8_t psh = 0;
                    const uint8_t *opts = (const uint8_t *)tcp_data + sizeof(tcp_hdr_t);
                    uint32_t optlen = (uint32_t)hdr_bytes - sizeof(tcp_hdr_t);
                    if (tcp_parse_wscale(opts, optlen, &psh)) {
                        conn->snd_wscale = psh;
                    } else {
                        conn->rcv_wscale = 0;   /* peer can't scale → neither do we */
                        conn->snd_wscale = 0;
                    }
                    conn->snd_mss = tcp_parse_mss(opts, optlen);
                }
                tcp_send_segment(dev, conn, TCP_ACK, NULL, 0);
                conn->retransmit_at = 0;
                /* Defer connect() wake + state transition */
                if (conn->sock_id != SOCK_NONE) {
                    connect_sock_id = conn->sock_id;
                    if (wake_count < TCP_RX_WAKE_MAX) {
                        wake_ids[wake_count] = conn->sock_id;
                        wake_epoll_events[wake_count] = EPOLLOUT;
                        wake_count++;
                    }
                }
            }
        }
        break;

    case TCP_ESTABLISHED:
    established:
        if (flags & TCP_ACK) {
            /* RFC 793 §3.9 / RFC 5961 §5: a valid ACK acks data we actually
             * sent — SND.UNA < SEG.ACK <= SND.NXT. An ACK above SND.NXT
             * acknowledges bytes we never transmitted (a confused peer or a
             * blind off-path injection); per RFC 793 the segment is
             * unacceptable, so send a current ACK to resynchronise the sender
             * and drop the rest of it (no data/RST/FIN processing). An ACK at
             * or below SND.UNA is an old/duplicate cumulative ACK: ignore the
             * ack field but keep processing the segment (it may carry data or a
             * FIN). Only an in-range ACK advances SND.UNA. */
            if (seq_gt(ack, conn->snd_nxt)) {
                tcp_send_segment(dev, conn, TCP_ACK, NULL, 0);
                break;
            }
            if (seq_gt(ack, conn->snd_una)) {
                /* Free newly-acked bytes from the retransmit buffer and slide
                 * SND.UNA forward.  sbuf_head tracks SND.UNA, so advancing it
                 * by the same delta keeps tcp_unacked() == SND.NXT - SND.UNA.
                 * Cap the slide at the bytes actually buffered so a peer acking
                 * our FIN (which is +1 beyond the last data byte and is NOT in
                 * sbuf) can't over-advance sbuf_head past sbuf_tail. */
                uint32_t acked   = ack - conn->snd_una;
                uint32_t buffered = tcp_unacked(conn);
                uint32_t slide   = acked < buffered ? acked : buffered;
                conn->sbuf_head += slide;
                conn->snd_una    = ack;
                /* Re-arm or stop the retransmit timer based on whether any
                 * data remains unacked.  Without this, the timer kept firing
                 * on a fully-acked idle connection and escalated to a RST that
                 * tore down healthy long-lived connections after ~7 s. */
                if (tcp_unacked(conn) == 0) {
                    conn->retransmit_at    = 0;
                    conn->retransmit_count = 0;
                } else {
                    /* Forward progress: reset backoff and re-arm. */
                    conn->retransmit_at    = (uint32_t)arch_get_ticks()
                                             + TCP_RTO_INITIAL;
                    conn->retransmit_count = 0;
                }
                /* The ACK drained the send ring: wake a sender blocked on
                 * send-space (a write > TCP_SBUF_SIZE) and any POLLOUT poller. */
                if (slide > 0 && conn->sock_id != SOCK_NONE &&
                    wake_count < TCP_RX_WAKE_MAX) {
                    wake_ids[wake_count] = conn->sock_id;
                    wake_epoll_events[wake_count] = EPOLLOUT;
                    wake_count++;
                }
            }
        }
        if (payload_len > 0) {
            if (tcp_receive_payload(conn, seq, payload, payload_len) &&
                conn->sock_id != SOCK_NONE && wake_count < TCP_RX_WAKE_MAX) {
                wake_ids[wake_count] = conn->sock_id;
                wake_epoll_events[wake_count++] = EPOLLIN;
            }
            /* ACK every data segment. In-order data advances the cumulative ACK;
             * an out-of-order (gap) or already-received (retransmitted) segment
             * yields a duplicate ACK at rcv_nxt, which drives the sender's
             * fast-retransmit instead of forcing it to wait out an RTO. We keep
             * no reassembly queue, so out-of-order payload is dropped and later
             * retransmitted — the dup-ACK just makes that prompt. Previously the
             * ACK was nested under the in-order test, so a lost/reordered
             * segment was met with silence. */
            tcp_send_segment(dev, conn, TCP_ACK, NULL, 0);
        }
        if (flags & TCP_RST) {
            /* RFC 5961 §3.2: in ESTABLISHED only honor a RST whose sequence
             * number falls inside the current receive window; otherwise an
             * off-path attacker with the right 4-tuple could tear down the
             * connection with a blind RST.  recv_window is the same value we
             * advertise (free rbuf space, reserve-one-byte), so a legitimate
             * peer's RST (seq == rcv_nxt) is always in-window and still resets.
             * Out-of-window RSTs are dropped (minimal safe variant — no
             * challenge ACK). */
            uint32_t rused = (conn->rbuf_tail - conn->rbuf_head) & (TCP_RBUF_SIZE - 1);
            uint32_t recv_window = (TCP_RBUF_SIZE - 1) - rused;
            if (seq_ge(seq, conn->rcv_nxt) &&
                seq_lt(seq, conn->rcv_nxt + recv_window)) {
                conn->state = TCP_CLOSED;
                if (conn->sock_id != SOCK_NONE &&
                    wake_count < TCP_RX_WAKE_MAX) {
                    wake_ids[wake_count] = conn->sock_id;
                    wake_epoll_events[wake_count] = 0; /* wake only, no epoll */
                    wake_count++;
                }
            }
            break;
        }
        if (flags & TCP_FIN) {
            /* The FIN occupies the sequence right after this segment's
             * payload, so it is in-order iff seq + payload_len == rcv_nxt
             * (rcv_nxt has already advanced above if the data was accepted).
             *
             * There was NO sequence check here at all — while the RST path
             * directly above implements RFC 5961 in-window validation. One
             * spoofed FIN with any sequence number half-closed the connection
             * AND desynced rcv_nxt by one, so every subsequent legitimate
             * segment failed the in-order test and was silently dropped
             * forever. Strictly cheaper for an off-path attacker than the
             * blind RST that was already defended against. */
            if (seq + payload_len != conn->rcv_nxt) {
                tcp_send_segment(dev, conn, TCP_ACK, NULL, 0);  /* dup ACK */
                break;
            }
            conn->rcv_nxt++;
            conn->state = TCP_CLOSE_WAIT;
            tcp_send_segment(dev, conn, TCP_ACK, NULL, 0);
            /* Defer recv() EOF/hangup wake */
            if (conn->sock_id != SOCK_NONE &&
                wake_count < TCP_RX_WAKE_MAX) {
                wake_ids[wake_count] = conn->sock_id;
                wake_epoll_events[wake_count] = EPOLLHUP;
                wake_count++;
            }
        }
        break;

    case TCP_CLOSE_WAIT:
        /* Half-closed: the peer FIN'd its send side but we may still be
         * sending.  Process ACKs so our outstanding data is freed from sbuf and
         * the retransmit timer is released/re-armed — otherwise a connection
         * that sent data and then saw the peer's FIN would retransmit the
         * already-acked data forever and eventually RST.  A RST here aborts. */
        if (flags & TCP_RST) {
            uint32_t rused = (conn->rbuf_tail - conn->rbuf_head) & (TCP_RBUF_SIZE - 1);
            uint32_t recv_window = (TCP_RBUF_SIZE - 1) - rused;
            if (seq_ge(seq, conn->rcv_nxt) &&
                seq_lt(seq, conn->rcv_nxt + recv_window)) {
                conn->state            = TCP_CLOSED;
                conn->retransmit_at    = 0;
                conn->retransmit_count = 0;
                if (conn->sock_id != SOCK_NONE &&
                    wake_count < TCP_RX_WAKE_MAX) {
                    wake_ids[wake_count] = conn->sock_id;
                    wake_epoll_events[wake_count] = 0;
                    wake_count++;
                }
            }
            break;
        }
        if (flags & TCP_ACK) {
            if (seq_gt(ack, conn->snd_nxt)) {
                tcp_send_segment(dev, conn, TCP_ACK, NULL, 0);
                break;
            }
            if (seq_gt(ack, conn->snd_una)) {
                uint32_t acked    = ack - conn->snd_una;
                uint32_t buffered = tcp_unacked(conn);
                uint32_t slide    = acked < buffered ? acked : buffered;
                conn->sbuf_head  += slide;
                conn->snd_una     = ack;
                if (tcp_unacked(conn) == 0) {
                    conn->retransmit_at    = 0;
                    conn->retransmit_count = 0;
                } else {
                    conn->retransmit_at    = (uint32_t)arch_get_ticks()
                                             + TCP_RTO_INITIAL;
                    conn->retransmit_count = 0;
                }
            }
        }
        break;

    case TCP_FIN_WAIT_1:
    case TCP_FIN_WAIT_2:
        if ((flags & TCP_ACK) && seq_gt(ack, conn->snd_nxt)) {
            tcp_send_segment(dev, conn, TCP_ACK, NULL, 0);
            break;
        }
        if (conn->state == TCP_FIN_WAIT_1 && (flags & TCP_ACK)) {
            /* Free any acked data and slide SND.UNA forward.  snd_nxt here is
             * one past our FIN, so our FIN is fully acked only when
             * ack == snd_nxt.  A peer may ack our remaining data first
             * (ack == snd_nxt-1) and the FIN in a later segment — the previous
             * exact-match-only test got stuck retransmitting data in that case.
             * Cap the sbuf slide at buffered bytes so acking the FIN (which is
             * not in sbuf) can't over-advance sbuf_head. */
            if (seq_gt(ack, conn->snd_una) && !seq_gt(ack, conn->snd_nxt)) {
                uint32_t acked    = ack - conn->snd_una;
                uint32_t buffered = tcp_unacked(conn);
                uint32_t slide    = acked < buffered ? acked : buffered;
                conn->sbuf_head  += slide;
                conn->snd_una     = ack;
            }
            if (ack == conn->snd_nxt) {
                /* Our FIN is acknowledged.  Nothing remains to retransmit, so
                 * retransmit_at stays 0 — but the state must still be bounded:
                 * arm the FIN_WAIT_2 reclamation deadline (see tcp_tick). */
                conn->retransmit_at    = 0;
                conn->retransmit_count = 0;
                conn->state = TCP_FIN_WAIT_2;
                conn->finwait2_at = (uint32_t)arch_get_ticks() + TCP_FINWAIT2_TICKS;
            }
        }
        if (payload_len > 0) {
            if (tcp_receive_payload(conn, seq, payload, payload_len) &&
                conn->sock_id != SOCK_NONE && wake_count < TCP_RX_WAKE_MAX) {
                wake_ids[wake_count] = conn->sock_id;
                wake_epoll_events[wake_count++] = EPOLLIN;
            }
            tcp_send_segment(dev, conn, TCP_ACK, NULL, 0);
        }
        if (flags & TCP_FIN) {
            /* Same rule as ESTABLISHED: FIN follows the payload in sequence
             * space. Do not consume it over a gap or unbuffered payload. */
            if (seq + payload_len != conn->rcv_nxt) {
                tcp_send_segment(dev, conn, TCP_ACK, NULL, 0);
                break;
            }
            conn->rcv_nxt++;
            if (conn->state == TCP_FIN_WAIT_2) {
                conn->state = TCP_TIME_WAIT;
                conn->timewait_at = (uint32_t)arch_get_ticks() + TCP_TIMEWAIT_TICKS;
            } else {
                /* Simultaneous close: keep retransmitting our unacked FIN. */
                conn->state = TCP_CLOSING;
            }
            tcp_send_segment(dev, conn, TCP_ACK, NULL, 0);
            if (conn->sock_id != SOCK_NONE &&
                wake_count < TCP_RX_WAKE_MAX) {
                wake_ids[wake_count] = conn->sock_id;
                wake_epoll_events[wake_count] = EPOLLHUP;
                wake_count++;
            }
        }
        break;

    case TCP_CLOSING:
        /* RFC 793: CLOSING → TIME_WAIT only when our FIN is acknowledged
         * (ack == snd_nxt, one past the FIN).  A bare data/dup ACK that does
         * not cover our FIN must not advance the state, or we'd stop
         * retransmitting an unacked FIN. */
        if ((flags & TCP_ACK) && ack == conn->snd_nxt) {
            conn->state            = TCP_TIME_WAIT;
            conn->timewait_at      = (uint32_t)arch_get_ticks() + TCP_TIMEWAIT_TICKS;
            conn->retransmit_at    = 0;
            conn->retransmit_count = 0;
            /* Wake any sys_poll / sys_epoll_wait watcher (POLLHUP). */
            if (conn->sock_id != SOCK_NONE &&
                wake_count < TCP_RX_WAKE_MAX) {
                wake_ids[wake_count] = conn->sock_id;
                wake_epoll_events[wake_count] = EPOLLHUP;
                wake_count++;
            }
        }
        break;

    case TCP_LAST_ACK:
        /* RFC 793: LAST_ACK → CLOSED only when our FIN is acknowledged. */
        if ((flags & TCP_ACK) && ack == conn->snd_nxt) {
            conn->state            = TCP_CLOSED;
            conn->retransmit_at    = 0;
            conn->retransmit_count = 0;
            /* Wake any sys_poll / sys_epoll_wait watcher (POLLHUP). */
            if (conn->sock_id != SOCK_NONE &&
                wake_count < TCP_RX_WAKE_MAX) {
                wake_ids[wake_count] = conn->sock_id;
                wake_epoll_events[wake_count] = EPOLLHUP;
                wake_count++;
            }
        }
        break;

    case TCP_TIME_WAIT:
        /* RFC 793 §3.9: a retransmitted FIN must still be acknowledged.  Our
         * earlier ACK may have been lost; silently ignoring the repeat makes
         * the peer retransmit until it gives up (and report an error).
         * Duplicate data was already ACKed, and an RST here is ignored.  The
         * 2MSL deadline is deliberately NOT extended, so an attacker replaying
         * a FIN cannot pin the slot in TIME_WAIT. */
        if ((flags & TCP_FIN) && !(flags & TCP_RST))
            tcp_send_segment(dev, conn, TCP_ACK, NULL, 0);
        break;

    default:
        break;
    }
out:
    spin_unlock_irqrestore(&tcp_lock, fl);

    /* ── Deferred socket operations (outside tcp_lock) ───────────────────
     * sock_get/sock_wake acquire sock_lock.  Calling them under tcp_lock
     * would violate the lock ordering (sock_lock > tcp_lock). */

    /* SYN_SENT → CONNECTED: update sock state before waking. */
    if (connect_sock_id != SOCK_NONE) {
        sock_t *sk = sock_get(connect_sock_id);
        if (sk) sk->state = SOCK_CONNECTED;
    }

    /* SYN_SENT → CLOSED (connect refused by RST): mark the sock CLOSED so
     * getsockopt(SO_ERROR)/poll can observe the failure.  The guard
     * (state == SOCK_CONNECTING) avoids clobbering a sock that has since
     * been reused or closed for another purpose. */
    if (connect_fail_sock_id != SOCK_NONE) {
        sock_t *sk = sock_get(connect_fail_sock_id);
        if (sk && sk->state == SOCK_CONNECTING) sk->state = SOCK_CLOSED;
    }


    {
        uint32_t w;
        for (w = 0; w < wake_count; w++) {
            sock_wake(wake_ids[w]);
            if (wake_epoll_events[w] != 0)
                epoll_notify(wake_ids[w], wake_epoll_events[w]);
            /* Wake any sys_poll / sys_epoll_wait waiters registered on
             * this socket via its embedded poll_waiters waitq. Every
             * wake_ids entry above corresponds to a pollable state
             * change (rx data, accept ready, connect complete, RST,
             * FIN/CLOSE_WAIT, FIN_WAIT_2/CLOSING/LAST_ACK). */
            wake_poll_waiters(wake_ids[w]);
        }
    }
    #undef TCP_RX_WAKE_MAX
}

void tcp_tick(void)
{
    irqflags_t fl = spin_lock_irqsave(&tcp_lock);
    while (s_tcp_end && s_tcp[s_tcp_end - 1].state == TCP_CLOSED)
        --s_tcp_end;
    if (!s_tcp_end) {
        spin_unlock_irqrestore(&tcp_lock, fl);
        return;
    }
    uint32_t now = (uint32_t)arch_get_ticks();
    /* Deferred poll_waiters wakes — collected under tcp_lock, fired after
     * release to avoid the tcp_lock → sock_lock ordering inversion.
     * Sized to TCP_MAX_CONNS so a worst-case tick where every conn
     * expires TIME_WAIT in the same 10ms can still queue every wake. */
    #define TCP_TICK_WAKE_MAX TCP_MAX_CONNS
    uint32_t tick_wake_ids[TCP_TICK_WAKE_MAX];
    uint32_t tick_wake_count = 0;
    for (uint32_t i = 0; i < s_tcp_end; i++) {
        tcp_conn_t *c = &s_tcp[i];
        if (c->state == TCP_CLOSED) continue;

        if (c->state == TCP_TIME_WAIT) {
            if ((int32_t)(now - c->timewait_at) >= 0) {
                c->state = TCP_CLOSED;
                /* Wake any sys_poll / sys_epoll_wait watcher. */
                if (c->sock_id != SOCK_NONE &&
                    tick_wake_count < TCP_TICK_WAKE_MAX) {
                    tick_wake_ids[tick_wake_count++] = c->sock_id;
                }
            }
            continue;
        }

        if (c->state == TCP_FIN_WAIT_2) {
            /* Our FIN is acked; retransmit_at is deliberately 0 because there
             * is nothing to resend.  Without this deadline a peer that never
             * sends its own FIN pinned the slot — and its rbuf/sbuf ring pair
             * (TCP_RBUF_SIZE + TCP_SBUF_SIZE) — for the rest of the boot: 128
             * of those exhaust the whole connection table and the TCP buffer
             * pool.  It is remotely reachable with no credentials (connect to
             * any service that closes first, ACK its FIN, then stay silent),
             * and close() does not free it because tcp_conn_close is a no-op
             * outside ESTABLISHED/CLOSE_WAIT.  RFC 1122 §4.2.2.13 requires the
             * state to be time-bounded.  The deadline is not extended by
             * inbound traffic, so replaying a FIN cannot pin the slot. */
            if ((int32_t)(now - c->finwait2_at) >= 0) {
                c->state = TCP_CLOSED;
                /* Same wake as TIME_WAIT expiry: a blocked reader waits on
                 * poll_waiters and must re-run its peek to observe EOF. */
                if (c->sock_id != SOCK_NONE &&
                    tick_wake_count < TCP_TICK_WAKE_MAX) {
                    tick_wake_ids[tick_wake_count++] = c->sock_id;
                }
            }
            continue;
        }

        if (c->retransmit_at == 0) continue;
        if ((int32_t)(now - c->retransmit_at) < 0) continue;

        /* Zero-window persist: if we have unacked data but the peer has
         * advertised a zero window, our "retransmits" are really zero-window
         * probes (RFC 1122 §4.2.2.17).  These must NOT count toward the
         * connection-abort limit — a receiver that is merely slow to drain its
         * buffer must not have its connection torn down.  Keep probing
         * indefinitely with a capped interval and do not escalate to RST. */
        if (c->snd_wnd == 0 && tcp_unacked(c) > 0 &&
            (c->state == TCP_ESTABLISHED || c->state == TCP_CLOSE_WAIT)) {
            c->retransmit_at = now + TCP_RTO_MAX;
            tcp_retransmit_unacked(c->dev, c);   /* probe — elicits a window update */
            continue;
        }

        if (c->retransmit_count >= TCP_RETRANSMIT_MAX) {
            /* Maximum retransmits — RST best-effort and close.
             * Wake any blocked connect/send caller so it gets an error. */
            tcp_send_segment(c->dev, c, TCP_RST, NULL, 0);
            uint32_t timeout_sid = c->sock_id;
            c->state = TCP_CLOSED;
            if (timeout_sid != SOCK_NONE) {
                spin_unlock_irqrestore(&tcp_lock, fl);
                /* Mark the owning sock CLOSED so a connect() that timed out
                 * (unreachable host: retransmit limit hit with no reply) is
                 * observable via getsockopt(SO_ERROR)/poll instead of being
                 * stuck in SOCK_CONNECTING forever.  sock_get acquires
                 * sock_lock, so this is correctly done after dropping tcp_lock
                 * (sock_lock > tcp_lock).  The guard avoids clobbering a sock
                 * that has since been reused/closed. */
                {
                    sock_t *sk = sock_get(timeout_sid);
                    if (sk && sk->state == SOCK_CONNECTING)
                        sk->state = SOCK_CLOSED;
                }
                sock_wake(timeout_sid);
                /* Wake poll_waiters — connection died, plus any
                 * pending TIME_WAIT-expiry wakes queued earlier. */
                wake_poll_waiters(timeout_sid);
                {
                    uint32_t w;
                    for (w = 0; w < tick_wake_count; w++)
                        wake_poll_waiters(tick_wake_ids[w]);
                }
                return;  /* bail — we released the lock */
            }
            continue;
        }

        c->retransmit_count++;
        uint32_t rto = TCP_RTO_INITIAL << c->retransmit_count;
        if (rto > TCP_RTO_MAX) rto = TCP_RTO_MAX;
        c->retransmit_at = now + rto;

        /* Retransmit per state.  tcp_tick runs in the PIT ISR with interrupts
         * disabled; arp_resolve returns immediately (no blocking) because
         * poll_sources_run sets g_in_isr_poll for the whole tick, so tcp_send_*
         * is safe to call under tcp_lock here (unlike the syscall-context
         * senders).  See audit C-2: before that flag covered tcp_tick, an
         * unresolved ARP entry here re-enabled interrupts under tcp_lock and
         * deadlocked the machine.  Data retransmit reads from sbuf and
         * re-sends the oldest unacked MSS-worth at SND.UNA; SYN/FIN states
         * resend their control segment.  Previously only SYN/SYN-ACK were
         * retransmitted, so lost DATA was never resent (silent truncation) and
         * the climbing retransmit_count eventually RST'd a healthy connection. */
        if (c->state == TCP_SYN_RCVD)
            tcp_send_syn(c->dev, c, TCP_SYN | TCP_ACK);   /* re-carry MSS/WScale */
        else if (c->state == TCP_SYN_SENT)
            tcp_send_syn(c->dev, c, TCP_SYN);             /* re-carry MSS/WScale */
        else if (tcp_unacked(c) > 0)
            tcp_retransmit_unacked(c->dev, c);
        else if (c->state == TCP_FIN_WAIT_1 || c->state == TCP_LAST_ACK ||
                 c->state == TCP_CLOSING)
            /* Our FIN is unacked (it consumes one sequence number but lives in
             * no buffer).  Resend it. snd_nxt was already advanced past the
             * FIN, so stamp it at snd_nxt-1. */
            tcp_send_at_seq(c->dev, c, TCP_FIN | TCP_ACK, c->snd_nxt - 1,
                            NULL, 0);
    }
    spin_unlock_irqrestore(&tcp_lock, fl);

    /* Fire deferred poll_waiters wakes outside tcp_lock. */
    {
        uint32_t w;
        for (w = 0; w < tick_wake_count; w++)
            wake_poll_waiters(tick_wake_ids[w]);
    }
    #undef TCP_TICK_WAKE_MAX
}

/* ── Socket-layer helpers (Phase 26) ─────────────────────────────────────── */

/* tcp_listen: register a listening socket at port. */
/* tcp_pick_local_port — an ephemeral local port that forms a 4-tuple no live
 * connection already uses. Caller holds tcp_lock.
 *
 * This was `49152 + (arch_get_ticks() & 0x3FFF)` with no collision check: at
 * 100 Hz two connect()s in the same tick to the same destination produced
 * IDENTICAL 4-tuples, so the second hung and both then delivered into the
 * first connection's ring. It also made the source port trivially predictable
 * off-path, which is precisely what makes a blind FIN/RST injection practical
 * — so the cursor is seeded from the CSPRNG rather than from the clock.
 * (sys_socket.c has an ephem_port_next with a comment describing this exact
 * bug being fixed for UDP; TCP never got it.) */
#define TCP_EPHEM_BASE  49152u
#define TCP_EPHEM_COUNT 0x4000u
static uint16_t s_tcp_ephem;      /* seeded on first use */

static uint16_t
tcp_pick_local_port(ip4_addr_t dst_ip, uint16_t dst_port)
{
    if (s_tcp_ephem == 0) {
        uint16_t r = 0;
        if (random_get_bytes(&r, sizeof(r)) != 0)
            return 0;
        s_tcp_ephem = (uint16_t)(TCP_EPHEM_BASE + (r & (TCP_EPHEM_COUNT - 1u)));
    }
    for (uint32_t tries = 0; tries < TCP_EPHEM_COUNT; tries++) {
        uint16_t port = s_tcp_ephem;
        uint16_t off  = (uint16_t)((port - TCP_EPHEM_BASE + 1u)
                                   & (TCP_EPHEM_COUNT - 1u));
        s_tcp_ephem = (uint16_t)(TCP_EPHEM_BASE + off);

        int taken = 0;
        for (uint32_t k = 0; k < s_tcp_end; k++) {
            if (s_tcp[k].state == TCP_CLOSED) continue;
            if (s_tcp[k].local_port != port) continue;
            /* A LISTEN on the port, or the exact same 4-tuple, collides. */
            if (s_tcp[k].state == TCP_LISTEN ||
                (s_tcp[k].remote_ip == dst_ip &&
                 s_tcp[k].remote_port == dst_port)) { taken = 1; break; }
        }
        if (!taken)
            return port;
    }
    return 0;   /* range exhausted — caller fails the connect */
}

int
tcp_listen(uint16_t port, uint32_t sock_id, ip4_addr_t local_ip)
{
    irqflags_t fl = spin_lock_irqsave(&tcp_lock);
    uint32_t i;
    /* Refuse a duplicate listener. There was no scan at all (udp_bind has
     * one), so EADDRINUSE was unreachable for TCP and two processes could
     * listen on the same port — tcp_find_listener returns the FIRST table
     * match, so whichever landed lower in the table silently received the
     * other's connections. NET_LISTEN only gates ports < 1024, so any
     * NET_SOCKET holder could squat a high-port service this way. */
    for (i = 0; i < s_tcp_end; i++) {
        if (s_tcp[i].state == TCP_LISTEN && s_tcp[i].local_port == port) {
            spin_unlock_irqrestore(&tcp_lock, fl);
            return -1;                       /* -> EADDRINUSE */
        }
    }
    for (i = 0; i < TCP_MAX_CONNS; i++) {
        if (s_tcp[i].state == TCP_CLOSED) {
            tcp_claim_slot(i);
            s_tcp[i].state      = TCP_LISTEN;
            s_tcp[i].local_ip   = local_ip;
            s_tcp[i].local_port = port;
            s_tcp[i].sock_id    = sock_id;
            spin_unlock_irqrestore(&tcp_lock, fl);
            return 0;
        }
    }
    spin_unlock_irqrestore(&tcp_lock, fl);
    return -1;
}

/* tcp_unlisten — release the LISTEN slot `owner` holds on `port`, and abort any
 * connection to it that was never accepted.
 *
 * sys_listen records the listener only in s_tcp[]; the sock_t's tcp_conn_id
 * stays SOCK_NONE, so sock_vfs_close's `connid != SOCK_NONE` teardown never
 * fired for a listening socket and its slot was never reclaimed. That was a
 * silent leak until tcp_listen grew its duplicate-listener scan, which turned
 * it into a hard EADDRINUSE on every re-listen: bind/listen/close/listen on the
 * same port failed the second listen forever after. Go's net package does
 * exactly that sequence.
 *
 * Matching is on `owner` as well as port, never port alone — otherwise any
 * NET_SOCKET holder could close out another process's listener and take the
 * port, which is the squatting hole the duplicate scan exists to prevent.
 *
 * The second loop reclaims connections that completed a handshake but were
 * never handed to accept(): they are queued in the listener's accept_queue (or
 * still SYN_RCVD), and closing the listener discards that queue, so nothing
 * would ever close them and each leaks an s_tcp[] slot. They are identified by
 * sock_id == SOCK_NONE, which is precisely "no socket owns this yet" — accept()
 * assigns the real id via tcp_accept, so an ALREADY-ACCEPTED connection
 * fails that test and is left untouched. That distinction is load-bearing:
 * listener_id is never cleared on accept, so matching on it alone would RST
 * live, accepted connections out from under their owners when the listener
 * closes. Closing a listening socket must not disturb connections already
 * accepted from it. */
void
tcp_unlisten(uint32_t owner, uint16_t port)
{
    irqflags_t fl = spin_lock_irqsave(&tcp_lock);
    uint32_t i;
    for (i = 0; i < s_tcp_end; i++) {
        if (s_tcp[i].state == TCP_LISTEN &&
            s_tcp[i].local_port == port &&
            s_tcp[i].sock_id == owner)
            s_tcp[i].state = TCP_CLOSED;   /* reclaimable by tcp_claim_slot */
    }
    for (i = 0; i < s_tcp_end; i++) {
        if (s_tcp[i].state == TCP_CLOSED) continue;
        if (s_tcp[i].listener_id != owner) continue;
        if (s_tcp[i].sock_id != SOCK_NONE) continue;  /* accepted — not ours */
        /* ARP may wait for a timer interrupt, which takes tcp_lock in
         * tcp_tick. Retire this child before unlocking and send from a
         * snapshot since the slot can be reused immediately. The closing
         * socket retains its id until tcp_unlisten returns. */
        tcp_conn_t wire = s_tcp[i];
        s_tcp[i].state = TCP_CLOSED;
        if (wire.dev) {
            spin_unlock_irqrestore(&tcp_lock, fl);
            tcp_send_segment(wire.dev, &wire, TCP_RST | TCP_ACK, NULL, 0);
            fl = spin_lock_irqsave(&tcp_lock);
        }
    }
    spin_unlock_irqrestore(&tcp_lock, fl);
}

/* tcp_connect: send SYN, allocate conn. Returns 0 on success.
 * Unlike remote passive opens, this is an explicit local request: reserve
 * rings before the SYN so allocation failure is reported synchronously as
 * ENOMEM, and a SYN-ACK can always enter ESTABLISHED with usable rings. */
int
tcp_connect(uint32_t sock_id, ip4_addr_t source, ip4_addr_t dst_ip, uint16_t dst_port,
            uint32_t *conn_id_out)
{
    uint32_t isn;
    if (tcp_isn(&isn) != 0)
        return -EAGAIN;
    /* netdev_poll_all holds the registry lock into tcp_rx → tcp_lock. */
    ip4_addr_t local;
    netdev_t *dev = ip_route(dst_ip, source, &local);
    if (!local || !dst_ip) return -EHOSTUNREACH;
    irqflags_t fl = spin_lock_irqsave(&tcp_lock);
    uint32_t i;
    for (i = 0; i < TCP_MAX_CONNS; i++) {
        if (s_tcp[i].state == TCP_CLOSED) {
            tcp_claim_slot(i);
            if (tcp_attach_buffers(&s_tcp[i]) < 0) {
                spin_unlock_irqrestore(&tcp_lock, fl);
                return -ENOMEM;
            }
            s_tcp[i].state       = TCP_SYN_SENT;
            s_tcp[i].local_ip    = local;
            s_tcp[i].local_port  = tcp_pick_local_port(dst_ip, dst_port);
            if (s_tcp[i].local_port == 0) {      /* no free 4-tuple */
                s_tcp[i].state = TCP_CLOSED;
                spin_unlock_irqrestore(&tcp_lock, fl);
                return -1;
            }
            s_tcp[i].remote_ip   = dst_ip;
            s_tcp[i].remote_port = dst_port;
            s_tcp[i].sock_id     = sock_id;
            s_tcp[i].snd_una     = isn;
            s_tcp[i].snd_nxt     = isn + 1u;
            /* RFC 7323: offer window scaling on our SYN.  rcv_wscale set now so
             * tcp_send_syn emits the WScale option; the SYN-ACK handler keeps it
             * if the peer reciprocates, else resets it to 0 (no scaling). */
            s_tcp[i].rcv_wscale  = TCP_RCV_WSCALE;
            s_tcp[i].dev = dev;
            /* Snapshot the wire-visible fields before dropping tcp_lock.  The
             * live slot can be closed by RX and reclaimed on another CPU while
             * ip_send blocks in ARP; packet construction must not follow that
             * reusable slot after unlock. */
            tcp_conn_t wire = s_tcp[i];
            s_tcp[i].retransmit_at = (uint32_t)arch_get_ticks() + TCP_RTO_INITIAL;
            /* Publish to the pinned socket before RX or the timer can see
             * SYN_SENT. All synchronous failures leave the id untouched. */
            *conn_id_out = i;
            spin_unlock_irqrestore(&tcp_lock, fl);
            tcp_send_syn(dev, &wire, TCP_SYN);
            return 0;
        }
    }
    spin_unlock_irqrestore(&tcp_lock, fl);
    return -1;
}

/* tcp_conn_owned_locked — resolve conn_id to a slot STILL OWNED by sock_id.
 * Caller must hold tcp_lock. Returns NULL if the id is out of range or the
 * slot has moved on to another socket.
 *
 * A bare `conn_id < TCP_MAX_CONNS` bounds check (all these accessors used to
 * do) is not enough: a slot rejoins the free pool the instant its state
 * becomes TCP_CLOSED — which a single in-window RST does, remotely — WITHOUT
 * anything clearing the owning sock_t's tcp_conn_id. tcp_alloc/tcp_connect
 * then scan low-to-high, so reuse is deterministic and attacker-schedulable,
 * and tcp_claim_slot zeroes the ring indices. The stale socket would go on
 * reading the NEW connection's live stream, and its send() would splice
 * attacker bytes into a victim's outbound stream. Checking the back-reference
 * under tcp_lock closes it: the slot cannot be reclaimed while we hold it, and
 * a reclaimed slot always has a different sock_id (tcp_claim_slot resets it to
 * SOCK_NONE, and SOCK_NONE never matches a real socket id). */
static tcp_conn_t *
tcp_conn_owned_locked(uint32_t conn_id, uint32_t sock_id)
{
    if (conn_id >= TCP_MAX_CONNS) return (tcp_conn_t *)0;
    if (s_tcp[conn_id].sock_id != sock_id) return (tcp_conn_t *)0;
    return &s_tcp[conn_id];
}

/* tcp_conn_recv: read up to max_len bytes from rbuf. max_len=0 returns available count. */
int
tcp_conn_recv(uint32_t sock_id, uint32_t conn_id, void *dst, uint16_t max_len)
{
    irqflags_t fl = spin_lock_irqsave(&tcp_lock);
    tcp_conn_t *c = tcp_conn_owned_locked(conn_id, sock_id);
    if (!c) {
        spin_unlock_irqrestore(&tcp_lock, fl);
        return -1;
    }
    /* TCP_RBUF_SIZE is a power of two, so the free-running rbuf_tail/rbuf_head
     * counters mask to the live byte count — identical form to the `used`
     * computations in tcp_rx and the window-update math below. */
    uint32_t avail = (c->rbuf_tail - c->rbuf_head) & (TCP_RBUF_SIZE - 1);
    if (avail == 0) {
        int ret;
        if (c->state == TCP_CLOSE_WAIT || c->state == TCP_CLOSED
            || c->state == TCP_TIME_WAIT)
            ret = 0;  /* EOF — FIN received, no more data */
        else
            ret = -11;  /* EAGAIN — buffer empty, connection alive */
        spin_unlock_irqrestore(&tcp_lock, fl);
        return ret;
    }
    if (max_len == 0) {
        spin_unlock_irqrestore(&tcp_lock, fl);
        return (int)avail;  /* peek: report available bytes */
    }
    uint32_t n = avail < max_len ? avail : max_len;
    /* Two-segment memcpy out of the power-of-two ring (was a byte loop).
     * rbuf_head stays free-running; only the physical index wraps. dst is a
     * kernel bounce buffer (sys_socket copies it to user afterwards). */
    uint8_t *d = (uint8_t *)dst;
    uint32_t hoff  = c->rbuf_head & (TCP_RBUF_SIZE - 1);
    uint32_t first = TCP_RBUF_SIZE - hoff;
    if (first > n) first = n;
    __builtin_memcpy(d, &c->rbuf[hoff], first);
    if (first < n)
        __builtin_memcpy(d + first, &c->rbuf[0], n - first);
    c->rbuf_head += n;
    /* SWS-avoidance window update (see TCP_RX_WUPDATE_THRESH): draining n bytes
     * reopened the receive window by n. If that crossed from below one MSS to at
     * least one MSS, the sender may be parked on a closed/tiny window with
     * nothing to wake it (we only ACK from the inbound-segment path). Send a
     * bare window-update ACK so it resumes immediately instead of waiting out a
     * zero-window probe / RTO — the fix for large downloads truncating when the
     * app (curl → ext2) lags the wire. tcp_send_segment must run WITHOUT
     * tcp_lock (its ip_send → arp path can block with interrupts enabled;
     * holding the lock there deadlocks tcp_tick — see tcp_conn_send), so decide
     * under the lock, snapshot the packet fields, then send after unlocking. */
    uint32_t used_after = (c->rbuf_tail - c->rbuf_head) & (TCP_RBUF_SIZE - 1);
    uint32_t win_after  = (TCP_RBUF_SIZE - 1) - used_after;
    uint32_t win_before = win_after - n;   /* draining n freed exactly n bytes */
    netdev_t *wu_dev = NULL;
    tcp_conn_t wire;
    if (c->state == TCP_ESTABLISHED &&
        win_before < TCP_RX_WUPDATE_THRESH && win_after >= TCP_RX_WUPDATE_THRESH) {
        wu_dev = c->dev;
        wire = *c;
    }
    spin_unlock_irqrestore(&tcp_lock, fl);
    if (wu_dev)
        tcp_send_segment(wu_dev, &wire, TCP_ACK, NULL, 0);
    return (int)n;
}

/* tcp_conn_send: buffer up to `len` bytes into the retransmit ring and send
 * them (segmented to one MSS each).  Returns the number of bytes accepted
 * (>0), 0 if no buffer/window space is currently available (caller treats as
 * EAGAIN / would-block), or a negative errno.
 *
 * Bytes are copied into sbuf BEFORE transmission so tcp_tick can retransmit
 * them if they are lost — previously the data was sent once and never kept, so
 * any loss silently truncated the stream (no retransmit) and the armed timer
 * eventually RST'd the connection.  The caller (sys_sendto) loops on partial
 * counts, so a short write here is correct POSIX behaviour. */
/* tcp_conn_send_ready: classify the send side for a blocking writer.
 *   1  = send-buffer space available (a tcp_conn_send will accept data)
 *   0  = no space right now — caller should block until an ACK drains the ring
 *  -1  = connection not in a sendable state — caller should error (EPIPE)
 * Used by the socket layer's blocking send so a write larger than
 * TCP_SBUF_SIZE waits for ACKs instead of truncating. */
int
tcp_conn_send_ready(uint32_t sock_id, uint32_t conn_id)
{
    irqflags_t fl = spin_lock_irqsave(&tcp_lock);
    tcp_conn_t *c = tcp_conn_owned_locked(conn_id, sock_id);
    if (!c) {
        spin_unlock_irqrestore(&tcp_lock, fl);
        return -1;
    }
    if (c->state != TCP_ESTABLISHED && c->state != TCP_CLOSE_WAIT) {
        spin_unlock_irqrestore(&tcp_lock, fl);
        return -1;
    }
    int ready = tcp_sbuf_space(c) > 0 ? 1 : 0;
    spin_unlock_irqrestore(&tcp_lock, fl);
    return ready;
}

int
tcp_conn_send(uint32_t sock_id, uint32_t conn_id, const void *data, uint16_t len)
{
    irqflags_t fl = spin_lock_irqsave(&tcp_lock);
    tcp_conn_t *c = tcp_conn_owned_locked(conn_id, sock_id);
    if (!c) {
        spin_unlock_irqrestore(&tcp_lock, fl);
        return -1;
    }
    /* ESTABLISHED and CLOSE_WAIT both permit sending: in CLOSE_WAIT the peer
     * has closed its send side (we got its FIN) but our send side is still
     * open until we close() — POSIX half-close.  All other states (closing,
     * closed, listen, syn-*) reject with EPIPE. */
    if (c->state != TCP_ESTABLISHED && c->state != TCP_CLOSE_WAIT) {
        spin_unlock_irqrestore(&tcp_lock, fl);
        return -32;  /* EPIPE */
    }
    if (len == 0) {
        spin_unlock_irqrestore(&tcp_lock, fl);
        return 0;
    }

    /* Acceptance is gated only by retransmit-ring space — NOT by the peer's
     * window.  Gating acceptance on a transiently-closed window would make this
     * return 0, which sys_sendto turns into EPIPE on the first chunk (it has no
     * blocking/retry path for us).  Instead we buffer what the ring can hold and
     * let the peer window throttle what goes on the WIRE; anything held back is
     * flushed by the retransmit timer once the window reopens (the ESTABLISHED
     * ACK handler re-arms the timer as snd_una advances on a window update).
     * accept is also clamped to the snapshot size; sys_sendto already chunks at
     * 1460, and it loops on partial returns, so a short write here is correct
     * POSIX behaviour. */
    const uint8_t *src = (const uint8_t *)data;
    uint8_t  snap[1460];
    uint32_t accept = len;
    uint32_t space  = tcp_sbuf_space(c);
    if (accept > space)         accept = space;
    if (accept > sizeof(snap))  accept = sizeof(snap);
    if (accept == 0) {
        /* Ring momentarily full (peer not acking).  Report 0; the caller
         * returns a short count if it already sent some, otherwise EPIPE —
         * acceptable for this degenerate backpressure case without a blocking
         * path we cannot add from here. */
        spin_unlock_irqrestore(&tcp_lock, fl);
        return 0;
    }

    /* Copy accepted bytes into sbuf at the tail (== SND.NXT) and advance both
     * the ring tail and SND.NXT by the same amount, preserving
     * tcp_unacked() == SND.NXT - SND.UNA.  Stage them in a local snapshot so the
     * transmit below can run after we drop the lock without racing a concurrent
     * ACK that advances sbuf_head past these bytes. */
    uint32_t send_seq = c->snd_nxt;
    /* Two-segment memcpy into the power-of-two sbuf ring (was a byte loop), plus
     * a contiguous copy into the local snapshot. src is kernel-staged (sndbuf in
     * sock_stream_send); sbuf_tail stays free-running, only the index wraps. */
    uint32_t toff  = c->sbuf_tail & (TCP_SBUF_SIZE - 1);
    uint32_t first = TCP_SBUF_SIZE - toff;
    if (first > accept) first = accept;
    __builtin_memcpy(&c->sbuf[toff], src, first);
    if (first < accept)
        __builtin_memcpy(&c->sbuf[0], src + first, accept - first);
    __builtin_memcpy(snap, src, accept);
    c->sbuf_tail += accept;
    c->snd_nxt += accept;

    /* Decide how many of the just-accepted bytes may go on the wire NOW,
     * bounded by the peer's advertised window minus what was already in flight
     * before this call.  The remainder stays in sbuf and is sent by the
     * retransmit timer when the window opens. */
    uint32_t prev_inflight = (send_seq - c->snd_una);  /* in flight before us */
    uint32_t wnd = c->snd_wnd;
    uint32_t sendable;
    if (wnd > prev_inflight) {
        sendable = wnd - prev_inflight;
        if (sendable > accept) sendable = accept;
    } else {
        sendable = 0;  /* window already full — timer will flush */
    }
    netdev_t *dev = c->dev;
    /* Buffering behind a full window must not postpone a pending retry
     * or reset its backoff. The first write into a closed window still
     * needs a timer so tcp_tick can send a zero-window probe. */
    if (sendable || !c->retransmit_at) {
        c->retransmit_at    = (uint32_t)arch_get_ticks() + TCP_RTO_INITIAL;
        c->retransmit_count = 0;
    }
    tcp_conn_t wire = *c;

    /* Release tcp_lock before transmitting: ip_send → arp_resolve may block
     * with `sti; hlt; cli` in syscall context; holding tcp_lock across that
     * re-enables interrupts inside the irqsave critical section and the PIT ISR
     * → tcp_tick → spin_lock_irqsave(&tcp_lock) then spins forever on the lock
     * whose owner is parked in hlt.  The data is already in sbuf, so even if a
     * transmit drops (or is withheld by the window), tcp_tick will (re)send it.
     * The packet uses the snapshot above because the live slot is reusable. */
    spin_unlock_irqrestore(&tcp_lock, fl);

    /* Transmit the window-permitted prefix from the lock-free snapshot,
     * segmented to one MSS per packet. */
    uint32_t off = 0;
    uint16_t mss = tcp_snd_mss(&wire);
    while (off < sendable) {
        uint32_t chunk = sendable - off;
        if (chunk > mss) chunk = mss;
        tcp_send_at_seq(dev, &wire, TCP_PSH | TCP_ACK, send_seq + off,
                        snap + off, (uint16_t)chunk);
        off += chunk;
    }
    return (int)accept;
}

/* tcp_conn_close: send FIN (active close from ESTABLISHED, or passive close
 * from CLOSE_WAIT).  No-op in any other state. */
int
tcp_conn_close(uint32_t sock_id, uint32_t conn_id)
{
    irqflags_t fl = spin_lock_irqsave(&tcp_lock);
    tcp_conn_t *c = tcp_conn_owned_locked(conn_id, sock_id);
    if (!c) {
        spin_unlock_irqrestore(&tcp_lock, fl);
        return -1;
    }
    /* Active close (ESTABLISHED → FIN_WAIT_1) and passive close
     * (CLOSE_WAIT → LAST_ACK) both send a FIN at SND.NXT and bump it by one.
     * The old code handled only ESTABLISHED, so a server that closes after the
     * client's FIN sat in CLOSE_WAIT forever (half-open leak) and never sent
     * its own FIN.  We stamp the FIN explicitly at snd_nxt so the +1 we apply
     * here matches what the FIN-retransmit path (snd_nxt-1) and the peer's ACK
     * accounting expect.  tcp_send_* must run WITHOUT tcp_lock in syscall
     * context (ip_send → arp may block; holding the lock there deadlocks
     * tcp_tick — see tcp_conn_send), so decide and mutate state under the lock,
     * snapshot the packet fields, then send after unlocking. */
    netdev_t *dev    = NULL;
    uint32_t  finseq = 0;
    if (c->state == TCP_ESTABLISHED || c->state == TCP_CLOSE_WAIT) {
        dev    = c->dev;
        finseq = c->snd_nxt;
        c->snd_nxt++;
        c->state = (c->state == TCP_ESTABLISHED) ? TCP_FIN_WAIT_1 : TCP_LAST_ACK;
        /* Arm the FIN retransmit timer (it is otherwise unbuffered). */
        c->retransmit_at    = (uint32_t)arch_get_ticks() + TCP_RTO_INITIAL;
        c->retransmit_count = 0;
        tcp_conn_t wire = *c;
        spin_unlock_irqrestore(&tcp_lock, fl);
        tcp_send_at_seq(dev, &wire, TCP_FIN | TCP_ACK, finseq, NULL, 0);
        return 0;
    }
    spin_unlock_irqrestore(&tcp_lock, fl);
    return 0;
}

/* An accepted connection that could not be published has no user to finish
 * a FIN handshake. Release it immediately, checking ownership before reset. */
void tcp_conn_abort(uint32_t sock_id, uint32_t conn_id)
{
    irqflags_t fl = spin_lock_irqsave(&tcp_lock);
    tcp_conn_t *c = tcp_conn_owned_locked(conn_id, sock_id);
    if (!c || c->state == TCP_CLOSED) {
        spin_unlock_irqrestore(&tcp_lock, fl);
        return;
    }
    tcp_conn_t wire = *c;
    c->state = TCP_CLOSED;
    spin_unlock_irqrestore(&tcp_lock, fl);
    tcp_send_segment(wire.dev, &wire, TCP_RST | TCP_ACK, NULL, 0);
}

static tcp_conn_t *tcp_listener_locked(uint32_t sock_id)
{
    for (unsigned i = 0; i < s_tcp_end; i++)
        if (s_tcp[i].state == TCP_LISTEN && s_tcp[i].sock_id == sock_id)
            return &s_tcp[i];
    return NULL;
}

int tcp_accept_ready(uint32_t listener_id)
{
    irqflags_t fl = spin_lock_irqsave(&tcp_lock);
    tcp_conn_t *listener = tcp_listener_locked(listener_id);
    int ready = listener && listener->accept_head != listener->accept_tail;
    spin_unlock_irqrestore(&tcp_lock, fl);
    return ready;
}

int tcp_accept(uint32_t listener_id, uint32_t sock_id, tcp_conn_t *out)
{
    irqflags_t fl = spin_lock_irqsave(&tcp_lock);
    tcp_conn_t *listener = tcp_listener_locked(listener_id);
    int result = -EAGAIN;
    while (listener && listener->accept_head != listener->accept_tail) {
        unsigned slot = listener->accept_head++ & 7;
        uint32_t id = listener->accept_queue[slot];
        if (id >= TCP_MAX_CONNS) continue;
        tcp_conn_t *c = &s_tcp[id];
        if (c->generation != listener->accept_generation[slot] ||
            c->listener_id != listener_id || c->sock_id != SOCK_NONE ||
            (c->state != TCP_ESTABLISHED && c->state != TCP_CLOSE_WAIT))
            continue;
        c->sock_id = sock_id;
        *out = *c;
        result = (int)id;
        break;
    }
    spin_unlock_irqrestore(&tcp_lock, fl);
    return result;
}

/* tcp_conn_get: return pointer to tcp_conn_t for conn_id, or NULL if invalid. */
tcp_conn_t *
tcp_conn_get(uint32_t sock_id, uint32_t conn_id)
{
    /* Lockless by design (callers only peek at ->state for poll/epoll
     * readiness), so the ownership check is a hint, not a guarantee: the slot
     * could be reclaimed the instant after it passes. That is fine here and
     * only here — a stale readiness bit costs one wasted poll wakeup, and the
     * caller re-validates through tcp_conn_recv, which checks under tcp_lock.
     * Do NOT use this pointer to move data. */
    if (conn_id >= TCP_MAX_CONNS) return (tcp_conn_t *)0;
    if (__atomic_load_n(&s_tcp[conn_id].sock_id, __ATOMIC_RELAXED) != sock_id)
        return (tcp_conn_t *)0;
    return &s_tcp[conn_id];
}
