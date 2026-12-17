#pragma once
#include "blkdev.h"
#include "ext2.h"

/* Single-FAT exFAT. The bitmap, not a zero FAT entry, controls allocation.
 * Stream data and valid lengths are independent 64-bit values. */
typedef struct {
    blkdev_t *dev;
    uint32_t fat, heap, clusters, spc, root, bitmap, upcase, upcase_clusters;
    uint32_t free, hint, bitmap_lba;
    uint8_t map[512];
    uint16_t *upper;
    int failed;
} exfat_t;

int xf_load(exfat_t *v, blkdev_t *dev);
void xf_drop(exfat_t *v);
int xf_equal(const exfat_t *v,const char *a,const char *b);
int xf_state(exfat_t *v, int clean);
int xf_inode(exfat_t *v, uint64_t id, ext2_inode_t *in);
int xf_next(exfat_t *v, const ext2_inode_t *dir, uint32_t *pos, char *name,
            uint8_t *type, uint64_t *id);
int xf_read(exfat_t *v, const ext2_inode_t *in, void *buf, uint64_t off, uint32_t len);
int xf_write(exfat_t *v, uint64_t id, const void *buf, uint64_t off, uint32_t len);
int xf_create(exfat_t *v, uint64_t parent_id,const ext2_inode_t *parent,
              const char *name, int dir, uint64_t *id);
int xf_remove(exfat_t *v, uint64_t id);
int xf_rename(exfat_t *v, uint64_t id, uint64_t dest_id,const ext2_inode_t *dest,
              const char *name, uint64_t replace);
int xf_truncate(exfat_t *v, uint64_t id);
