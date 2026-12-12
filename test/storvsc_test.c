/* Mock the Hyper-V host and run StorVSC via its registered block device.
 * Build: cc -std=c11 -Wall -Wextra -Werror -Ikernel/arch/x86_64 -Ikernel/core \
 *           -Ikernel/mm -Ikernel/fs test/storvsc_test.c -o build/storvsc-test */
#include <assert.h>
#include <string.h>

/* Stub privileged IRQ instructions and retain the production spinlock. */
#define ARCH_H
static unsigned long arch_irq_save(void) { return 0; }
static void arch_irq_restore(unsigned long flags) { (void)flags; }
static void arch_pause(void) {}

#include "../kernel/drivers/vmbus.h"
#undef VMBUS_POLL_BUDGET
#define VMBUS_POLL_BUDGET 4u
#include "../kernel/drivers/storvsc.c"

#define FIRST_LBA 0x01234567u
#define DISK_LAST_LBA 0x02345678u
#define BOUNCE_PA 0x00100000u

static vmbus_channel_t channel;
static vstor_packet_t reply, late_reply;
static uint64_t reply_id;
static uint64_t late_id;
static blkdev_t *registered_disk;
static uint32_t host_block_size;
static uint32_t blocks_remaining;
static uint32_t next_lba;
static uint8_t bounce[4096], disk[8192];
static int busy, short_read, delay_completion;
static unsigned polls;

void printk(const char *fmt, ...) { (void)fmt; }
void *kmemcpy(void *dst, const void *src, size_t n) { return memcpy(dst, src, n); }
void *kmemset(void *dst, int value, size_t n) { return memset(dst, value, n); }

int vmbus_connected(void) { return 1; }
vmbus_channel_t *vmbus_find_channel(const vmbus_guid_t *guid)
{
    assert(memcmp(guid, &GUID_STORVSC, sizeof(*guid)) == 0);
    return &channel;
}
int vmbus_open(vmbus_channel_t *ch, uint32_t pages)
{
    assert(ch == &channel && pages == 4);
    return 0;
}

void *kva_alloc_pages_low(uint64_t n)
{
    assert(n == 1);
    return bounce;
}
uint64_t kva_page_phys(void *ptr)
{
    assert(ptr == bounce);
    return BOUNCE_PA;
}
void kva_free_pages(void *ptr, uint64_t n) { assert(ptr == bounce && n == 1); }
int blkdev_register(blkdev_t *dev)
{
    registered_disk = dev;
    return 0;
}

static void prepare_reply(vmbus_channel_t *ch, uint32_t len, uint64_t tid)
{
    assert(ch == &channel && len == 64);
    reply = (vstor_packet_t){.operation = VSTOR_OP_COMPLETE_IO};
    reply.u.vm_srb.srb_status = SRB_STATUS_SUCCESS;
    reply_id = tid;
}

int vmbus_send_inband(vmbus_channel_t *ch, const void *payload, uint32_t len,
                     uint64_t tid, int need_completion)
{
    const vstor_packet_t *request = payload;
    assert(need_completion);
    prepare_reply(ch, len, tid);
    if (request->operation == VSTOR_OP_EXECUTE_SRB) {
        assert(request->u.vm_srb.cdb[0] == SCSI_TEST_UNIT_READY);
        assert(request->u.vm_srb.data_transfer_length == 0);
    }
    return 0;
}

static void store_be32(uint8_t *dst, uint32_t value)
{
    dst[0] = value >> 24;
    dst[1] = value >> 16;
    dst[2] = value >> 8;
    dst[3] = value;
}

int vmbus_send_gpa(vmbus_channel_t *ch, const void *payload, uint32_t len,
                  uint64_t pa, uint32_t bytes, uint64_t tid)
{
    const vstor_packet_t *request = payload;
    const vmscsi_request_t *srb = &request->u.vm_srb;
    const uint8_t *cdb = srb->cdb;

    assert(request->operation == VSTOR_OP_EXECUTE_SRB && pa == BOUNCE_PA);
    assert(bytes <= sizeof(bounce) && bytes == srb->data_transfer_length);
    prepare_reply(ch, len, tid);
    reply.u.vm_srb.data_transfer_length = bytes;

    if (cdb[0] == SCSI_READ_CAPACITY10) {
        assert(bytes == 8 && srb->data_in == DATA_IN_READ);
        store_be32(bounce, DISK_LAST_LBA);
        store_be32(bounce + 4, host_block_size);
        return 0;
    }

    uint32_t lba = (uint32_t)cdb[2] << 24 | (uint32_t)cdb[3] << 16 |
                   (uint32_t)cdb[4] << 8 | cdb[5];
    uint32_t blocks = (uint32_t)cdb[7] << 8 | cdb[8];
    uint32_t max_blocks = sizeof(bounce) / host_block_size;
    assert(lba == next_lba && blocks != 0);
    assert(blocks == (blocks_remaining < max_blocks ? blocks_remaining : max_blocks));
    assert(bytes == blocks * host_block_size);
    uint8_t *data = disk + (lba - FIRST_LBA) * host_block_size;
    next_lba += blocks;
    blocks_remaining -= blocks;

    if (busy) {
        reply.status = 0x80000011u; /* STATUS_DEVICE_BUSY */
        reply.u.vm_srb.srb_status = 0x05u; /* SRB_STATUS_BUSY */
        reply.u.vm_srb.data_transfer_length = 0;
    } else if (cdb[0] == SCSI_READ10) {
        assert(srb->data_in == DATA_IN_READ);
        if (short_read)
            reply.u.vm_srb.data_transfer_length = --bytes;
        memcpy(bounce, data, bytes);
    } else {
        assert(cdb[0] == SCSI_WRITE10 && srb->data_in == DATA_IN_WRITE);
        memcpy(data, bounce, bytes);
    }
    return 0;
}

int vmbus_recv(vmbus_channel_t *ch, void *buf, uint32_t size,
               uint32_t *len, uint16_t *type, uint64_t *tid)
{
    assert(ch == &channel && size == sizeof(reply));
    polls++;
    if (delay_completion) {
        late_reply = reply;
        late_id = reply_id;
        return 0;
    }
    memcpy(buf, late_id ? &late_reply : &reply, size);
    *len = size;
    *type = VMBUS_PKT_COMPLETION;
    *tid = late_id ? late_id : reply_id;
    late_id = 0;
    return 1;
}

int vmbus_recv_wait(vmbus_channel_t *ch, void *buf, uint32_t size,
                    uint32_t *len, uint16_t *type, uint64_t *tid)
{
    return vmbus_recv(ch, buf, size, len, type, tid);
}

static void expect_transfer(uint32_t count)
{
    polls = 0;
    next_lba = FIRST_LBA;
    blocks_remaining = count;
}

static void check_block_size(uint32_t block_size)
{
    host_block_size = block_size;
    registered_disk = NULL;
    storvsc_init();
    assert(registered_disk && registered_disk->block_size == block_size);
    assert(registered_disk->block_count == (uint64_t)DISK_LAST_LBA + 1);

    uint32_t count = sizeof(bounce) / block_size + 1;
    size_t bytes = count * block_size;
    uint8_t payload[sizeof(disk)], result[sizeof(disk)];
    for (size_t i = 0; i < bytes; i++)
        payload[i] = (uint8_t)(i * 3 + i / 512);

    expect_transfer(count);
    assert(registered_disk->write(registered_disk, FIRST_LBA, count, payload) == 0);
    assert(blocks_remaining == 0 && memcmp(payload, disk, bytes) == 0);

    expect_transfer(count);
    memset(result, 0xa5, sizeof(result));
    assert(registered_disk->read(registered_disk, FIRST_LBA, count, result) == 0);
    assert(blocks_remaining == 0 && memcmp(payload, result, bytes) == 0);
    assert(bytes == sizeof(result) || result[bytes] == 0xa5);
}

int main(void)
{
    check_block_size(512);
    check_block_size(4096);

    uint8_t result[sizeof(bounce)], untouched[sizeof(result)];
    memset(untouched, 0xa5, sizeof(untouched));
    memcpy(result, untouched, sizeof(result));

    busy = 1;
    expect_transfer(1);
    assert(registered_disk->read(registered_disk, FIRST_LBA, 1, result) < 0);
    expect_transfer(1);
    assert(registered_disk->write(registered_disk, FIRST_LBA, 1, result) < 0);
    busy = 0;

    short_read = 1;
    expect_transfer(1);
    assert(registered_disk->read(registered_disk, FIRST_LBA, 1, result) < 0);
    short_read = 0;

    delay_completion = 1;
    expect_transfer(1);
    assert(registered_disk->read(registered_disk, FIRST_LBA, 1, result) < 0);
    assert(polls == VMBUS_POLL_BUDGET);
    assert(memcmp(result, untouched, sizeof(result)) == 0);

    /* The old completion arrives ahead of the next request's completion. */
    delay_completion = 0;
    expect_transfer(1);
    assert(registered_disk->read(registered_disk, FIRST_LBA, 1, result) == 0);
    assert(polls == 2 && memcmp(result, disk, sizeof(result)) == 0);

    host_block_size = 1024;
    registered_disk = NULL;
    storvsc_init();
    assert(registered_disk == NULL);
    return 0;
}
