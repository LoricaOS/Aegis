/* See iwl_ax200_test.py. Firmware replies below are synthetic fixtures, not
 * evidence of any particular firmware's behavior. No host NIC is opened. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../kernel/drivers/iwl_ax200.c"

static uint32_t mmio[0x4000 / 4], used[NRBDS];
static uint64_t free_bd[NRBDS];
static uint16_t closed, command, mgmt;
static uint8_t pages[NRBDS][4096], commands[AX_CMD_SLOTS][AX_DMA_SLOT_SIZE];
static uint8_t command_ring[AX_CMD_SLOTS][256];
static uint8_t rings[2][TXQ_SLOTS][256], bc[2][4096];
static uint8_t buffers[2][TXQ_SLOTS][AX_DMA_SLOT_SIZE];
static uint8_t packet[14];
static const uint8_t ap[6] = {2,0,0,0,0,1}, other[6] = {2,0,0,0,0,2};
static netdev_t wired, *primary;
static int registrations, delivered, join_requests, leaves, removes;
static int reject, lose_during_join, stale_ack, reject_group_removal;
static unsigned long irq;

unsigned long arch_irq_save(void) { unsigned long old = irq; irq = 1; return old; }
void arch_irq_restore(unsigned long old) { assert(irq); irq = old; }
void tlb_poll_incoming(void) { assert(0 && "unexpected lock contention"); }
void printk(const char *fmt, ...) { (void)fmt; }
int random_get_bytes(void *buf, size_t len) { (void)buf; (void)len; return -1; }
/* Both TX queues are preallocated. No control operation may replace live DMA. */
uint64_t pmm_alloc_contig_low(uint64_t n) { (void)n; assert(0); }
void pmm_free_page(uint64_t addr) { (void)addr; assert(0); }
void *kva_map_phys_pages(uint64_t p, uint32_t n) { (void)p; (void)n; assert(0); }
void *kva_alloc_pages_low(uint64_t n) { (void)n; assert(0); }
uint64_t kva_page_phys(void *va) { (void)va; assert(0); }

netdev_t *netdev_get(const char *name)
{
    assert(!irq && !strcmp(name, "eth0"));
    return primary;
}

int netdev_register(netdev_t *dev)
{
    assert(!irq && !primary && !strcmp(dev->name, "eth0"));
    assert(dev->link_state(dev) == NET_LINK_DOWN);
    registrations++;
    primary = dev;
    return 0;
}

static void check_link(int up)
{
    wifi_net_pub_t list[2];
    assert(primary->link_state(primary) == (up ? NET_LINK_UP : NET_LINK_DOWN));
    assert(iwl_wifi_list(list, 2) == 2);
    assert(!strcmp(list[0].ssid, "one") && list[0].connected == up);
    assert(!strcmp(list[1].ssid, "two") && !list[1].connected);
    assert(!!list[0].association == up && !list[1].association);
    if (!up) assert(primary->send(primary, packet, sizeof(packet)) < 0);
}

/* Deterministic re-entry from both a control wait and a receive callback.
 * Another poll cannot steal the current owner's cursor or scratch packet. */
static void check_busy(void)
{
    uint16_t before = s_rx_read;
    assert(iwl_wifi_disconnect(0) == -5);
    assert(iwl_wifi_rescan() == -5);
    assert(iwl_wifi_connect("one", NULL, 0) == -5);
    primary->poll(primary);
    assert(s_rx_read == before);
}

void netdev_rx_deliver(netdev_t *dev, const void *frame, uint16_t len)
{
    assert(!irq && dev == primary && frame && len == 14);
    check_busy();
    assert(dev->send(dev, packet, sizeof(packet)) == 0);
    delivered++;
}

static uint8_t *notification(uint16_t id, uint16_t seq, unsigned payload)
{
    unsigned i = closed;
    uint8_t *r = pages[i];
    memset(r, 0, 4096);
    wr_le32b(r, 4 + payload);
    r[4] = id;
    r[5] = id >> 8;
    r[6] = seq;
    r[7] = seq >> 8;
    used[i] = i + 1;
    s_rx_buf_va[i] = r;
    closed = (closed + 1) % NRBDS;
    return r;
}

static uint8_t *mpdu(uint8_t subtype, uint16_t len)
{
    uint8_t *d = notification(0xc1, 0x8000, RX_DESC_SIZE + len) + 8;
    uint8_t *f = d + RX_DESC_SIZE;
    d[0] = len;
    d[1] = len >> 8;
    d[12] = 3;
    d[34] = 6;
    f[0] = subtype;
    memcpy(f + 4, s_our_mac, 6);
    memcpy(f + 10, ap, 6);
    memcpy(f + 16, ap, 6);
    return f;
}

static void data_frame(void)
{
    uint8_t *f = mpdu(8, 32);
    f[1] = 2;
    memcpy(f + 24, s_llc, 6);
    f[30] = 8;
}

/* The driver uses arch_pause during firmware waits. Only touch RAM and make
 * the next notification available when a new command/frame is submitted. */
void arch_pause(void)
{
    assert(!irq);
    if (command != s_cmd_wr) {
        unsigned slot = command;
        command = (command + 1) % AX_CMD_SLOTS;
        const uint8_t *cmd = commands[slot], *p = cmd + 8;
        uint16_t id = rd_le16(cmd);
        assert(rd_le16(cmd + 2) == slot);
        if (id == 0x128 && s_connect_prepared) {
            assert(rd_le32(p + 4) == 2);
            check_busy();
            check_link(0);  /* neither joining nor awaiting cleanup is UP */
            if (p[100]) {
                assert(rd_le32(p + 136) == 5);
                if (lose_during_join) mpdu(0xc0, 26);
            } else {
                leaves++;
                assert(!rd_le32(p + 136));
                if (stale_ack) {
                    notification(id, (slot + 1) % AX_CMD_SLOTS, 0);
                    return; /* no matching ACK: bounded timeout */
                }
            }
        }
        uint8_t *r = notification(id, slot, 4);
        if (id == 0x305) {
            notification(0xfb, 0x8000, 16)[16] = 1;
        } else if (id == 0x117) {
            uint16_t flags = rd_le16(p + 2);
            r[8] = 1;
            if (flags & (1u << 11)) {
                removes++;
                if ((flags & (1u << 14)) && reject_group_removal) r[8] = 0;
            }
        } else if (id == 0x10d) {
            uint8_t *f = mpdu(0x80, 41);
            memcpy(f + 36, "\0\3one", 5);
            f = mpdu(0x80, 41);
            memcpy(f + 16, other, 6);
            memcpy(f + 36, "\0\3two", 5);
            notification(0x0f, 0x8000, 0);
        }
    }
    if (mgmt != s_mgmt_q.wr) {
        const uint8_t *f = buffers[0][mgmt] + 24;
        mgmt = (mgmt + 1) % s_mgmt_q.slots;
        check_link(0);
        if (f[0] == 0xb0) {
            join_requests++;
            mpdu(0x10, 30)[28] = 7; /* out of order: not yet authenticated */
            mpdu(0xb0, 30)[26] = 2;
        } else {
            assert(f[0] == 0);
            uint8_t *reply = mpdu(0x10, 30);
            reply[26] = reject;
            reply[28] = 5;
        }
    }
}

static void setup(void)
{
    s_mmio = (volatile uint8_t *)mmio;
    s_rb_stts = (volatile uint8_t *)&closed;
    s_used_bd = (volatile uint8_t *)used;
    s_free_rbd = free_bd;
    s_cmd_buffers = commands[0];
    s_cmd_ring = command_ring[0];
    s_our_mac[0] = 2;
    s_our_mac[5] = 3;
    for (int i = 0; i < 2; i++) {
        struct ax_txq *q = i ? &s_data_q : &s_mgmt_q;
        q->ring = rings[i][0];
        q->bc = bc[i];
        q->buffers = buffers[i][0];
        q->slots = i ? TXQ_SLOTS : 128;
        q->qid = i + 2;
    }
    assert(iwl_wifi_disconnect(0) == -1 && iwl_wifi_rescan() == -1);
    s_present = 1;
    primary = &wired;
    assert(iwl_wifi_rescan() == 2);
    assert(iwl_wifi_connect("one", NULL, 0) == -5);
    assert(!iwl_wifi_disconnect(0) && primary == &wired && !wired.link_state);
    primary = NULL;
    assert(!register_wifi_netdev() && primary == &s_wifi_dev);
    check_link(0);
}

static void check_key_cleanup(void)
{
    /* Exercise key-command lifetime without constructing a real handshake. */
    assert(!wifi_claim());
    __atomic_store_n(&s_link, WIFI_JOINING, __ATOMIC_RELEASE);
    uint8_t marker[16];
    memset(marker, 0xa5, sizeof(marker));
    unsigned slot = s_cmd_wr;
    uint16_t saved = s_cmd_rd;
    s_cmd_rd = (slot + 1) % AX_CMD_SLOTS; /* full: no key reached firmware */
    assert(set_ccmp(marker, 0, 0) < 0 && !s_key_slots);
    s_cmd_rd = saved;
    assert(!set_ccmp(marker, 0, 0) && !set_ccmp(marker, 2, 1));
    assert(s_key_slots == 9);
    for (unsigned i = 0; i < AX_DMA_SLOT_SIZE; i++) assert(!commands[slot][i]);
    wifi_down();
    wifi_release();
    reject_group_removal = 1;
    assert(iwl_wifi_disconnect(0) == -3 && s_key_slots == 8 && removes == 2);
    check_link(0);
    reject_group_removal = 0;
    assert(!iwl_wifi_disconnect(0) && !s_key_slots && removes == 3);
}

int main(void)
{
    setup();
    assert(iwl_wifi_connect("absent", NULL, 0) == -2);
    reject = 1;
    assert(iwl_wifi_connect("one", NULL, 0) == -3);
    check_link(0);
    reject = 0;
    lose_during_join = 1;
    assert(iwl_wifi_connect("one", NULL, 0) == -3);
    assert(leaves == 1 && !s_mac_ctx[100]);
    check_link(0);
    lose_during_join = 0;
    s_association = UINT8_MAX; /* wrap must not produce the legacy zero tag */
    assert(!iwl_wifi_connect("one", NULL, 0));
    check_link(1);
    assert(iwl_wifi_rescan() == -5 && iwl_wifi_connect("two", NULL, 0) == -5);
    assert(!iwl_wifi_connect("one", NULL, 0) && join_requests == 3);

    /* A partial frame, bad CRC, other peer, other station, other BSSID,
     * unrelated firmware message or unsupported protected frame is not loss. */
    mpdu(0xc0, 25);
    mpdu(0xc0, 26)[12 - RX_DESC_SIZE] = 0;
    mpdu(0xa0, 26)[10] ^= 4;
    mpdu(0xc0, 26)[4] ^= 4;
    mpdu(0xc0, 26)[16] ^= 4;
    mpdu(0xc0, 26)[1] = 0x40;
    mpdu(0xc0, 26)[4 - 8 - RX_DESC_SIZE] = 0x1c;
    wr_le32b(mpdu(0xa0, 26) - RX_DESC_SIZE - 8, 4 + RX_DESC_SIZE + 24);
    data_frame();
    primary->poll(primary);
    assert(delivered == 1 && s_rx_seq_valid[0]);
    check_link(1);

    /* Explicit leave closes TX before the command completes. Neither a stale
     * response nor a failed cleanup may resurrect the link or free live TX. */
    uint16_t wr = s_data_q.wr;
    wifi_net_pub_t list[2];
    assert(iwl_wifi_list(list, 2) == 2);
    uint8_t previous = list[0].association;
    assert(iwl_wifi_disconnect(0) == -6);
    check_link(1);
    stale_ack = 1;
    assert(iwl_wifi_disconnect(previous) == -3);
    assert(s_mac_ctx[100] && !s_rx_seq_valid[0] && !s_target_ssid[0]);
    check_link(0);
    stale_ack = 0;
    assert(!iwl_wifi_disconnect(0) && !iwl_wifi_disconnect(0));
    assert(leaves == 3 && !s_mac_ctx[100] && s_data_q.wr == wr && !s_data_q.rd);
    assert(iwl_wifi_connect("two", NULL, 0) == -5);
    assert(!iwl_wifi_connect("one", NULL, 0));
    assert(iwl_wifi_disconnect(previous) == -6);
    check_link(1);
    mpdu(0xa0, 26);
    data_frame();
    primary->poll(primary);
    check_link(0);
    assert(delivered == 1 && leaves == 3 && s_mac_ctx[100]);
    assert(!iwl_wifi_connect("one", NULL, 0) && leaves == 4);
    memset(mpdu(0xc0, 26) + 4, 255, 6);
    primary->poll(primary);
    check_link(0);
    assert(!iwl_wifi_connect("one", NULL, 0));
    csr_wr(CSR_INT, CSR_INT_BIT_HW_ERR);
    primary->poll(primary);
    check_link(0);
    csr_wr(CSR_INT, 0);
    assert(!iwl_wifi_disconnect(0));

    /* A failed secured join cannot retain the caller's temporary material. */
    s_scan.nets[0].sec = 1;
    char scratch[8];
    memset(scratch, 1, sizeof(scratch));
    assert(iwl_wifi_connect("one", scratch, 7) == -4);
    assert(iwl_wifi_connect("one", scratch, sizeof(scratch)) == -3);
    check_link(0);
    uint8_t zero[64] = {0};
    assert(!s_passphrase_len && !memcmp(s_passphrase, zero, sizeof(zero)));
    assert(!memcmp(s_ptk, zero, sizeof(zero)));
    check_key_cleanup();
    assert(registrations == 1 && !irq && !s_rx_busy);
    puts("AX200 offline association, loss, link snapshots, re-entry and teardown: ok");
}
