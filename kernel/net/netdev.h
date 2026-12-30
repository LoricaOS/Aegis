/* netdev.h — Network device abstraction layer
 *
 * Mirrors the blkdev_t pattern. Provides a uniform send/poll interface
 * for network devices. virtio-net, RTL8125, etc. register here.
 *
 * netdev_rx_deliver() is called by drivers from PIT ISR context —
 * it must not block and must not call sched_block().
 *
 * Carrier is independent of the configured address. Uninstrumented devices
 * report UNKNOWN, not a permanent link loss.
 */
#ifndef NETDEV_H
#define NETDEV_H

#include <stdint.h>

#define NETDEV_MAX 4

/* sys_netcfg(1) ABI. Zero is also what pre-carrier kernels returned. */
enum { NET_LINK_UNKNOWN = 0, NET_LINK_DOWN = 1, NET_LINK_UP = 2 };

typedef struct netdev {
    char     name[16];      /* "eth0", "eth1", ... */
    uint8_t  mac[6];        /* hardware MAC address */
    uint16_t mtu;           /* maximum transmission unit (1500 for Ethernet) */
    /* send: transmit one Ethernet frame (including 14-byte header).
     * Returns 0 on success, -1 on error (e.g. link down, TX timeout).
     * Called from process context (syscall path). Must not block. */
    int    (*send)(struct netdev *dev, const void *pkt, uint16_t len);
    /* poll: check for received frames. Called from PIT tick ISR at 100 Hz.
     * Must not block. Delivers received frames via netdev_rx_deliver(). */
    void   (*poll)(struct netdev *dev);
    void    *priv;          /* driver-private data */
    /* Optional carrier/association read. Called under the registry lock,
     * including in timer context: no waits, allocation or registry calls. */
    int    (*link_state)(struct netdev *dev);
    /* Registry-owned; read the pair via netdev_link_snapshot(). */
    uint8_t link;
    uint8_t link_generation;
    /* Registry assigns eth0..eth3 once at probe. IDs start at one;
     * zero means automatic selection in the userspace API. */
    uint8_t index, wireless;
    /* IPv4 state belongs to the IP layer, protected by ip_lock. */
    uint32_t ip, mask, gateway, metric;
} netdev_t;

/* Register a network device. Returns 0 on success, -1 if table full. */
int       netdev_register(netdev_t *dev);

/* Look up a network device by name. Returns NULL if not found. */
netdev_t *netdev_get(const char *name);
netdev_t *netdev_by_index(unsigned index);
/* Stable pointers: netdevs live for the entire boot. */
unsigned netdev_list(netdev_t *out[NETDEV_MAX]);

static inline int netdev_down(const netdev_t *dev)
{
    return __atomic_load_n(&dev->link, __ATOMIC_ACQUIRE) == NET_LINK_DOWN;
}

/* Generation changes on every observed transition, including down/up
 * between two userland snapshots. It wraps; compare for inequality only. */
void netdev_link_snapshot(netdev_t *dev, uint8_t *link, uint8_t *generation);
/* Refresh all carriers and report one adapter (zero selects the preferred). */
netdev_t *netdev_status(unsigned index, uint8_t *link, uint8_t *generation,
                        uint8_t *preferred);

/* Poll all registered network devices. Called from pit_handler() at 100 Hz.
 * Calls dev->poll(dev) for each registered device. ISR-safe. */
void      netdev_poll_all(void);

/* Called by drivers when a frame is received. Dispatches to upper layer.
 * frame points to the raw Ethernet frame (including 14-byte header).
 * len is the number of bytes in the frame (excluding virtio_net_hdr).
 * Safe to call from ISR context. Must not block. */
void netdev_rx_deliver(netdev_t *dev, const void *frame, uint16_t len);

#endif /* NETDEV_H */
