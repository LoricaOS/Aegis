/* scsi.h — SCSI CDB operation codes and READ CAPACITY(10) geometry
 * (virtio_scsi, pvscsi, storvsc). These are fixed wire-protocol values; keeping
 * one copy stops the per-driver lists from drifting (storvsc once carried an
 * INQUIRY define the others lacked).
 *
 * The READ(10)/WRITE(10) CDB-build block is near-
 * identical across drivers but writes into each driver's own buffer/zeroing
 * convention — not unified until there's bare-metal SCSI coverage to verify it.
 */
#ifndef KERNEL_DRIVERS_SCSI_H
#define KERNEL_DRIVERS_SCSI_H

#include "blkdev.h"

#define SCSI_TEST_UNIT_READY 0x00u
#define SCSI_INQUIRY         0x12u
#define SCSI_READ_CAPACITY10 0x25u
#define SCSI_READ10          0x28u
#define SCSI_WRITE10         0x2Au

/* READ CAPACITY(10) returns two big-endian words. A saturated last LBA
 * requires READ CAPACITY(16) and potentially 16-byte I/O commands. */
static inline int
scsi_capacity10(blkdev_t *dev, const uint8_t *c)
{
    uint32_t last = ((uint32_t)c[0] << 24) | ((uint32_t)c[1] << 16) |
                    ((uint32_t)c[2] << 8) | c[3];
    uint32_t size = ((uint32_t)c[4] << 24) | ((uint32_t)c[5] << 16) |
                    ((uint32_t)c[6] << 8) | c[7];
    if (last == UINT32_MAX || (size != 512 && size != 4096))
        return -1;
    dev->block_count = (uint64_t)last + 1;
    dev->block_size = size;
    return 0;
}

/* Check the whole request before splitting it or narrowing any LBA. */
static inline int
scsi_in_range(const blkdev_t *dev, uint64_t lba, uint32_t count)
{
    return lba <= dev->block_count && count <= dev->block_count - lba;
}

#endif /* KERNEL_DRIVERS_SCSI_H */
