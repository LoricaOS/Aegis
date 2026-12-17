#pragma once
#include "blkdev.h"
#include "ext2.h"

/* Data mounts use 64-bit entry locations (not the legacy FAT root's
 * 32-bit synthetic inodes). All coordinates are local to this partition.
 * The mount owns the lock and serializes access, including the scratch FAT. */
typedef struct {
    blkdev_t *dev;
    uint32_t data, root, clusters, fat, length, hint, free, info, backup;
    uint32_t cached;
    uint8_t copies, spc, sector[512];
    int failed;
} fat_volume_t;

/* On a FAT volume the inode-shaped VFS record carries first cluster in
 * i_block[0]. pos counts 32-byte slots, including skipped long-name slots. */
int fv_load(fat_volume_t *v, blkdev_t *dev);
int fv_state(fat_volume_t *v, int clean);
int fv_sync(fat_volume_t *v);
int fv_inode(fat_volume_t *v, uint64_t id, ext2_inode_t *in);
int fv_next(fat_volume_t *v, const ext2_inode_t *dir, uint32_t *pos,
            char *name, uint8_t *type, uint64_t *id);
int fv_equal(const char *a, const char *b);
int fv_create(fat_volume_t *v, uint32_t parent, const char *name, int dir, uint64_t *id);
int fv_remove(fat_volume_t *v, uint32_t parent, uint64_t id);
int fv_rename(fat_volume_t *v, uint32_t parent, uint64_t id, uint32_t dest,
              const char *name, uint64_t replace);
int fv_read(fat_volume_t *v, const ext2_inode_t *in, void *buf, uint64_t off, uint32_t n);
int fv_write(fat_volume_t *v, uint64_t id, const void *buf, uint64_t off, uint32_t n);
int fv_truncate(fat_volume_t *v, uint64_t id);
