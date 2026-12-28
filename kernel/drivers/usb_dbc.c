/* xHCI §7.6, polled USB 3 Debug Capability for x86 development builds.
 * DbC owns its own event ring, two bulk rings and one port. It doesn't
 * borrow slots, interrupts or command resources from the USB host driver.
 * The boot waiter and periodic poller serialize all entry points. */
#include "usb_debug.h"
#include "arch.h"
#include "kva.h"
#include "xhci.h"
#include <stddef.h>
#include <stdint.h>

enum {
    DBC_ID = 10, MAX_DBC = 4, NEVENT = 32, NTRB = 16, MAX_PACKET = 1024,
    TX = 0, RX = 1,
    /* DWORD register offsets within the extended capability. */
    DOORBELL = 1, ERST_SIZE = 2, ERST_BASE = 4, ERDP = 6, CTRL = 8,
    PORTSC = 10, CONTEXT = 12, DEV_INFO1 = 14, DEV_INFO2 = 15,
    RUN = 1, HALT_OUT = 4, HALT_IN = 8, RUN_CHANGE = 16,
    PORT_CHANGES = XHCI_PORTSC_CSC | XHCI_PORTSC_PRC | (3u << 22)
};
#define DBC_ENABLE (1u << 31)

/* One coherent page per controller. DbC always uses 64-byte contexts,
 * even on a host controller which uses 32-byte ones for ordinary slots. */
struct dbc_page {
    uint64_t descriptor[4];
    uint8_t length[4], reserved[28];
    uint32_t ep[2][16];
    uint8_t strings[3][64];
    struct { uint64_t addr; uint32_t size, reserved; } erst;
    _Alignas(64) xhci_trb_t events[NEVENT];
    xhci_trb_t ring[2][NTRB];
    uint8_t buffer[2][MAX_PACKET];
};
_Static_assert(offsetof(struct dbc_page, ep) == 64, "DbC endpoint layout");
_Static_assert(sizeof(struct dbc_page) <= 4096, "DbC DMA layout");

struct dbc {
    volatile uint32_t *regs;
    struct dbc_page *page;
    uint64_t phys, pending[2];   /* one outstanding TRB per direction */
    unsigned event, next[2];
    unsigned consumer_cycle, cycle[2];
};
static struct dbc controllers[MAX_DBC], *active;
static unsigned ncontrollers;

static uint64_t dma(const struct dbc *d, const void *ptr)
{
    return d->phys + ((uintptr_t)ptr - (uintptr_t)d->page);
}

static void write_ptr(struct dbc *d, unsigned reg, uint64_t val)
{
    d->regs[reg] = (uint32_t)val;
    d->regs[reg+1] = (uint32_t)(val >> 32);
}

/* UTF-16LE descriptors. No fabricated serial number shared by every laptop. */
static void init_page(struct dbc *d, unsigned burst)
{
    struct dbc_page *p = d->page;
    __builtin_memset(p, 0, sizeof(*p));
    static const char *const strings[] = { NULL, "LoricaOS", "Aegis USB Debug" };
    for (unsigned i = 0; i < 3; i++) {
        uint8_t *s = p->strings[i];
        unsigned size = 2;
        if (i == 0) {
            s[size++] = 9;
            s[size++] = 4; /* LANGID en-US */
        } else {
            for (const char *src = strings[i]; *src && size < sizeof(p->strings[i]); src++) {
                s[size] = (uint8_t)*src;
                size += 2;
            }
        }
        s[0] = p->length[i] = size;
        s[1] = 3;
        p->descriptor[i] = dma(d, s);
    }
    for (unsigned dir = TX; dir <= RX; dir++) {
        /* DbC rings are named from the target's perspective. OUT sends
         * data to the host on its IN pipe. IN receives host writes. */
        uint64_t base = dma(d, p->ring[dir]);
        uint32_t *ep = p->ep[dir];
        ep[1] = (MAX_PACKET << 16) | (burst << 8) | ((dir == TX ? 2 : 6) << 3);
        ep[2] = (uint32_t)base | 1u;
        ep[3] = (uint32_t)(base >> 32);
        ep[4] = MAX_PACKET;
        p->ring[dir][NTRB-1].param = base;
        d->cycle[dir] = 1;
    }
    p->erst.addr = dma(d, p->events);
    p->erst.size = NEVENT;
    d->consumer_cycle = 1;
}

/* A disabled controller may still have posted DMA writes. Keep the one
 * page pinned through shutdown, including on hardware that ignores DCE. */
static void disable(struct dbc *d)
{
    if (!d->regs) return;
    d->regs[CTRL] = 0;
    (void)d->regs[CTRL];
    d->regs = NULL;
}

int usb_dbc_probe(volatile void *bar, unsigned mapped_bytes)
{
    volatile uint32_t *base = bar;
    unsigned words = mapped_bytes / 4;
    if (!bar || words < 8 || ncontrollers == MAX_DBC) return 0;
    unsigned caplen = base[0] & 255;
    if (caplen < 32 || (caplen & 3) || caplen/4+1 >= words ||
        (base[caplen/4+1] & XHCI_STS_CNR)) return 0;

    unsigned off = base[4] >> 16;
    for (unsigned visit = 0; visit < 64 && off >= 8 && off < words; visit++) {
        uint32_t id = base[off];
        if ((id & 255) == DBC_ID) {
            if (words-off < 16) return 0;
            volatile uint32_t *regs = &base[off];
            uint32_t ctrl = regs[CTRL];
            if (ctrl & (DBC_ENABLE | RUN)) return 0; /* already owned */
            struct dbc *d = &controllers[ncontrollers];
            struct dbc_page *p = kva_alloc_pages_low(1);
            if (!p) return 0;
            *d = (struct dbc){ .regs = regs, .page = p, .phys = kva_page_phys(p) };
            init_page(d, (ctrl >> 16) & 255);
            arch_wmb();
            regs[ERST_SIZE] = 1;
            write_ptr(d, ERST_BASE, dma(d, &p->erst));
            write_ptr(d, ERDP, p->erst.addr);
            write_ptr(d, CONTEXT, d->phys);
            /* pid.codes/1209/0001 is a shared private test ID. Never use
             * this pair for redistributed, manufactured or sold devices. */
            regs[DEV_INFO1] = 0x12090000; /* vendor protocol */
            regs[DEV_INFO2] = 0x01000001;
            regs[CTRL] = DBC_ENABLE | (ctrl & RUN_CHANGE);
            uint32_t readback = regs[CTRL];
            if (readback == UINT32_MAX || !(readback & DBC_ENABLE)) {
                disable(d);
                return 0;
            }
            ncontrollers++;
            return 1;
        }
        unsigned next = (id >> 8) & 255;
        if (!next || id == UINT32_MAX) break;
        off += next;
    }
    return 0;
}

unsigned usb_dbc_count(void)
{
    unsigned count = 0;
    for (unsigned i = 0; i < ncontrollers; i++)
        if (controllers[i].regs) count++;
    return count;
}

int usb_dbc_attached(void)
{
    return active != NULL;
}

void usb_dbc_stop(void)
{
    active = NULL;
    for (unsigned i = 0; i < ncontrollers; i++) disable(&controllers[i]);
}

static void post(struct dbc *d, unsigned dir, unsigned size)
{
    xhci_trb_t *ring = d->page->ring[dir];
    xhci_trb_t *trb = &ring[d->next[dir]];
    unsigned cycle = d->cycle[dir];
    if (++d->next[dir] == NTRB-1) {
        /* Publish the toggle-cycle Link before its preceding Normal TRB. */
        ring[NTRB-1].control = (XHCI_TRB_LINK << 10) | 2u | cycle;
        d->next[dir] = 0;
        d->cycle[dir] ^= 1;
    }
    d->pending[dir] = dma(d, trb);
    trb->param = dma(d, d->page->buffer[dir]);
    trb->status = size;
    arch_wmb();
    trb->control = (XHCI_TRB_NORMAL << 10) | (1u << 5) /* IOC */ |
                   (dir == RX ? 1u << 2 : 0) /* ISP */ | cycle;
    arch_wmb();
    d->regs[DOORBELL] = dir << 8;
}

int usb_dbc_tx(const uint8_t *data, unsigned len)
{
    struct dbc *d = active;
    /* A short packet completes even a larger host read without a ZLP. */
    if (!d || !len || len >= MAX_PACKET || d->pending[TX]) return 0;
    __builtin_memcpy(d->page->buffer[TX], data, len);
    post(d, TX, len);
    return 1;
}

static int drain_events(struct dbc *d)
{
    for (unsigned budget = NEVENT; budget; budget--) {
        volatile xhci_trb_t *event = &d->page->events[d->event];
        uint32_t flags = event->control;
        if ((flags & 1u) != d->consumer_cycle) break;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint64_t param = event->param;
        uint32_t status = event->status;
        if (++d->event == NEVENT) {
            d->event = 0;
            d->consumer_cycle ^= 1;
        }
        write_ptr(d, ERDP, dma(d, &d->page->events[d->event]));
        unsigned type = (flags >> 10) & 63;
        if (type == XHCI_TRB_PORT_STATUS_CHG) {
            /* Acknowledge change bits without disabling the assigned port. */
            d->regs[PORTSC] = d->regs[PORTSC] & (PORT_CHANGES | XHCI_PORTSC_PED);
            continue;
        }
        if (type != XHCI_TRB_TRANSFER_EVENT || d != active) return 0;
        unsigned ep = (flags >> 16) & 31;
        if (ep != 2 && ep != 3) return 0;
        unsigned dir = ep-2;
        if (!param || param != d->pending[dir]) return 0;
        unsigned cc = status >> 24, residual = status & 0xffffff;
        if (dir == TX) {
            if (cc != 1 || residual) return 0;
            d->pending[TX] = 0;
            usb_debug_tx_done(1);
        } else {
            if ((cc != 1 && cc != 13) || residual > MAX_PACKET) return 0;
            if (residual < MAX_PACKET)
                usb_debug_rx(d->page->buffer[RX], MAX_PACKET-residual);
            post(d, RX, MAX_PACKET);
        }
    }
    return 1;
}

void usb_dbc_poll(void)
{
    for (unsigned i = 0; i < ncontrollers; i++) {
        struct dbc *d = &controllers[i];
        if (!d->regs) continue;
        uint32_t ctrl = d->regs[CTRL];
        if (!(ctrl & DBC_ENABLE) || (ctrl & (RUN_CHANGE | HALT_OUT | HALT_IN)) ||
            (d == active && !(ctrl & RUN)) || !drain_events(d)) {
            disable(d);
            if (d == active) {
                active = NULL;
                if (d->pending[TX]) usb_debug_tx_done(0);
                usb_debug_detach();
            }
            continue;
        }
        if ((ctrl & RUN) && !active) {
            active = d;
            for (unsigned j = 0; j < ncontrollers; j++)
                if (i != j) disable(&controllers[j]);
            post(d, RX, MAX_PACKET);
        }
    }
}
