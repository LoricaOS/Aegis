/* blkdev.h — Block device abstraction layer
 *
 * Provides a uniform read/write interface for block storage.
 * NVMe, AHCI, virtio-blk, etc. register themselves here.
 * Filesystems (ext2) hold a blkdev_t pointer.
 */
#ifndef BLKDEV_H
#define BLKDEV_H

#include <stdint.h>

typedef struct blkdev {
    char     name[16];          /* e.g. "nvme0", "nvme0p1" */
    uint64_t block_count;       /* total number of logical blocks */
    uint32_t block_size;        /* bytes per block (512 or 4096) */
    uint64_t lba_offset;        /* partition start LBA (0 for whole disk) */
    int (*read) (struct blkdev *dev, uint64_t lba, uint32_t count, void *buf);
    int (*write)(struct blkdev *dev, uint64_t lba, uint32_t count, const void *buf);
    void    *priv;              /* driver-private data */
    /* Optional physical write-cache barrier. Logical views (GPT, encrypted
     * roots) share the underlying drive; do not issue duplicate flushes. */
    int (*flush)(struct blkdev *dev);
    /* Logical devices pin their ancestors while claimed. */
    struct blkdev *parent;
    uint32_t busy, readers, changing; /* registry lock */
    uint64_t generation;    /* new on registration, including replacement media */
    uint64_t start;         /* GPT start, in native parent sectors */
    uint32_t system;        /* root or managed boot files, never user data */
    int (*eject)(struct blkdev *dev);
    uint32_t offline;       /* physical drive; also checked by cached readers */
} blkdev_t;

#define BLKDEV_MAX 16
enum { BLK_ROOTFS = 1, BLK_BOOT_FILES = 2 };

/* Register a block device. Returns 0 on success, -1 if table full. */
int       blkdev_register(blkdev_t *dev);

/* Look up a block device by name. Returns NULL if not found. */
blkdev_t *blkdev_get(const char *name);

/* A claim conflicts with ancestors and descendants, not disjoint siblings.
 * GPT checks the complete partition map before publishing any siblings.
 * The change variant is for raw writes, eject and GPT rescans; only these
 * can claim a whole disk that already has registered partition children. */
blkdev_t *blkdev_claim(const char *name);
blkdev_t *blkdev_claim_version(const char *name, uint64_t generation);
blkdev_t *blkdev_claim_change(const char *name, uint64_t generation);
/* Resolve the selected generation and exclusively claim its entire removable
 * drive in one registry operation, including all disjoint siblings. */
blkdev_t *blkdev_claim_layout(const char *name, uint64_t generation);
void blkdev_release(blkdev_t *dev);
blkdev_t *blkdev_pin_read(const char *name);
void blkdev_unpin_read(blkdev_t *dev);
int blkdev_online(blkdev_t *dev);
int blkdev_flush(blkdev_t *dev);
int blkdev_eject(const char *name, uint64_t generation);
void blkdev_disconnect(blkdev_t *drive);
int blkdev_retire(blkdev_t *drive);

enum { BLK_PART = 1, BLK_BUSY = 2, BLK_REMOVABLE = 4, BLK_OFFLINE = 8,
       BLK_BARRIER = 16, BLK_CONTAINER = 32, BLK_SYSTEM = 64 };
typedef struct {
    char name[16], drive[16];
    uint64_t generation, block_count, start;
    uint32_t block_size, flags;
} blkdev_snapshot_t;
int blkdev_snapshot(int index, blkdev_snapshot_t *out);

/* Return the number of registered block devices. */
int blkdev_count(void);

/* Drain all registered device caches, including a raw install target when
 * booted from a ramdisk. Not a durability guarantee for devices without a
 * barrier. Returns -1 if any supported flush failed. */
int blkdev_flush_all(void);

/* Return the i-th registered block device (0-based), or NULL if out of range. */
blkdev_t *blkdev_get_index(int i);

/* Unregister the named drive's child devices by parent identity.
 * Used by gpt_rescan to remove old partition blkdevs before re-scanning. */
void blkdev_unregister_children(const char *parent_prefix);

#endif /* BLKDEV_H */
