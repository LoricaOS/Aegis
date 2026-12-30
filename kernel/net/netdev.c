/* netdev.c — Network device registry
 *
 * Static table of up to NETDEV_MAX registered network devices.
 * netdev_rx_deliver() dispatches received frames to the Ethernet layer.
 */
#include "netdev.h"
#include "eth.h"
#include "ip.h"
#include "ipv6.h"
#include "arch.h"
#include "spinlock.h"
#include "../lib/string.h"
#include <stddef.h>

static netdev_t *s_devices[NETDEV_MAX];
static int        s_count = 0;
static spinlock_t netdev_lock = SPINLOCK_INIT;

/* Atomic nesting depth across all CPUs. Non-zero in ISR/poll context, where
 * arp_resolve must not block (see core/poll.c poll_sources_run for the whole
 * tick, and net/eth.c which consults it). Formerly g_in_netdev_poll, set only
 * inside netdev_poll_all — a narrower property than its consumers needed, which
 * is how tcp_tick came to block in an ISR while holding tcp_lock. */
/* ponytail: global depth also defers task-context ARP/NDP on other CPUs;
 * use per-CPU depth if those conservative retries affect throughput. */
volatile int g_in_isr_poll = 0;

/* Call only under netdev_lock. An unavailable reading is not evidence of
 * disconnection. Old or unsupported devices keep the zero/unknown ABI. */
static uint8_t read_link(netdev_t *dev)
{
    if (!dev->link_state) return NET_LINK_UNKNOWN;
    int state = dev->link_state(dev);
    return state == NET_LINK_UP || state == NET_LINK_DOWN ? state : NET_LINK_UNKNOWN;
}

static void sample_link(netdev_t *dev)
{
    uint8_t state = read_link(dev);
    if (state == dev->link) return;
    __atomic_store_n(&dev->link, state, __ATOMIC_RELEASE);
    ++dev->link_generation;
    arp_clear_device(dev);
    if (dev->index == 1) ndp_clear(); /* IPv6 is still primary-only. */
}

void netdev_link_snapshot(netdev_t *dev, uint8_t *link, uint8_t *generation)
{
    irqflags_t fl = spin_lock_irqsave(&netdev_lock);
    sample_link(dev);
    *link = dev->link;
    *generation = dev->link_generation;
    spin_unlock_irqrestore(&netdev_lock, fl);
}

static void sample_links(void)
{
    for (int i = 0; i < s_count; ++i)
        if (s_devices[i]->link_state) sample_link(s_devices[i]);
}

netdev_t *netdev_status(unsigned index, uint8_t *link, uint8_t *generation,
                        uint8_t *preferred)
{
    irqflags_t fl = spin_lock_irqsave(&netdev_lock);
    if (!s_count || index > (unsigned)s_count) {
        spin_unlock_irqrestore(&netdev_lock, fl);
        return NULL;
    }
    /* A different adapter may just have recovered. Keep all samples stable
     * through selection and report the same reading that won the route. */
    sample_links();
    netdev_t *best = ip_route_from(s_devices, s_count, 0, 0, NULL);
    netdev_t *dev = index ? s_devices[index-1] : best;
    *link = dev->link;
    *generation = dev->link_generation;
    *preferred = dev == best;
    spin_unlock_irqrestore(&netdev_lock, fl);
    return dev;
}

/* Observe changes even between userland reads. Use elapsed ticks rather
 * than poll invocations: on ARM more than one core can run a poll. */
static void poll_links(void)
{
    static uint64_t last;
    uint64_t now = arch_get_ticks();
    if (now - last < 10) return; /* 100 Hz clock, 10 Hz sampling */
    last = now;
    sample_links();
}

int
netdev_register(netdev_t *dev)
{
    irqflags_t fl = spin_lock_irqsave(&netdev_lock);
    if (!dev) {
        spin_unlock_irqrestore(&netdev_lock, fl);
        return -1;
    }
    /* All existing drivers request eth0. The registry, not probe code,
     * owns the stable slot and published name. */
    for (int i = 0; i < s_count; ++i) {
        netdev_t *other = s_devices[i];
        /* Early USB enumeration may have renamed the incumbent. */
        other->name[3] = '0' + i;
        if (other == dev) {
            sample_link(dev);
            spin_unlock_irqrestore(&netdev_lock, fl);
            return 0;
        }
    }
    if (s_count >= NETDEV_MAX) {
        spin_unlock_irqrestore(&netdev_lock, fl);
        return -1;
    }
    kmemcpy(dev->name, "eth0", 5);
    dev->name[3] += s_count;
    dev->index = s_count + 1;
    dev->metric = 100;
    dev->link = read_link(dev);
    dev->link_generation = 0;
    s_devices[s_count++] = dev;
    spin_unlock_irqrestore(&netdev_lock, fl);
    return 0;
}

netdev_t *netdev_by_index(unsigned index)
{
    irqflags_t fl = spin_lock_irqsave(&netdev_lock);
    netdev_t *dev = index && index <= (unsigned)s_count ? s_devices[index-1] : NULL;
    spin_unlock_irqrestore(&netdev_lock, fl);
    return dev;
}

unsigned netdev_list(netdev_t *out[NETDEV_MAX])
{
    irqflags_t fl = spin_lock_irqsave(&netdev_lock);
    unsigned n = s_count;
    for (unsigned i = 0; i < n; ++i) out[i] = s_devices[i];
    spin_unlock_irqrestore(&netdev_lock, fl);
    return n;
}

netdev_t *
netdev_get(const char *name)
{
    irqflags_t fl = spin_lock_irqsave(&netdev_lock);
    int i;
    for (i = 0; i < s_count; i++) {
        const char *a = s_devices[i]->name;
        const char *b = name;
        while (*a && *a == *b) { a++; b++; }
        if (*a == *b) {
            netdev_t *dev = s_devices[i];
            spin_unlock_irqrestore(&netdev_lock, fl);
            return dev;
        }
    }
    spin_unlock_irqrestore(&netdev_lock, fl);
    return NULL;
}

void
netdev_poll_all(void)
{
    irqflags_t fl = spin_lock_irqsave(&netdev_lock);
    /* Nested under the tick and sometimes entered from task context. */
    __atomic_fetch_add(&g_in_isr_poll, 1, __ATOMIC_SEQ_CST);
    poll_links();
    int i;
    for (i = 0; i < s_count; i++) {
        if (s_devices[i]->poll)
            s_devices[i]->poll(s_devices[i]);
    }
    __atomic_fetch_sub(&g_in_isr_poll, 1, __ATOMIC_SEQ_CST);
    spin_unlock_irqrestore(&netdev_lock, fl);
}

void
netdev_rx_deliver(netdev_t *dev, const void *frame, uint16_t len)
{
    eth_rx(dev, frame, len);
}
