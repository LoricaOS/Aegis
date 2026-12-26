/* ext2_internal.h — internal header for ext2 TU communication.
 * Not exported beyond kernel/fs/. Each ext2_*.c includes this. */
#pragma once

#include "ext2.h"
#include "blkdev.h"
#include "printk.h"
#include "spinlock.h"

/* Errno codes (EIO/ENAMETOOLONG/EACCES/EINVAL/ELOOP/…) come from the single
 * source of truth, aegis_errno.h — formerly duplicated here. */
#include "../include/aegis_errno.h"

extern spinlock_t ext2_lock;

/* Recursive ext2_lock API (see ext2.c).  Every public ext2 entry point and
 * every cache-touching helper acquires via these; nested calls are safe.
 * Use these INSTEAD of spin_lock_irqsave(&ext2_lock) everywhere in the ext2
 * driver, or the recursion bookkeeping desyncs and a nested acquire deadlocks. */
irqflags_t ext2_lock_acquire(void);
void       ext2_lock_release(irqflags_t fl);

/* ── Block cache — defined in ext2_cache.c ─────────────────────────────── */
/* 16-slot write-back LRU.  Measured (perfbench_fs, 2026-06): enlarging this to
 * 2048 slots gave ZERO throughput win on sequential large-file I/O and a tiny
 * regression — the single/double-indirect pointer blocks + bitmaps are touched
 * on every block iteration, so they stay resident even in 16 slots (read
 * dev_reads/data-block measured at 1.06x, i.e. no re-walk).  The real ext2
 * write-path cost was the O(n²) bitmap rescan, fixed with a per-group
 * allocation hint in ext2.c — not the cache size.  Left at 16.
 * (Sequential DATA now bypasses these slots entirely: ext2_read batches
 * contiguous uncached full blocks into one direct device read.) */
#ifdef CONFIG_EXT2_CACHE_SLOTS
#define CACHE_SLOTS CONFIG_EXT2_CACHE_SLOTS
#else
#define CACHE_SLOTS 16
#endif

/* Cap for ext2_read's multi-block direct-read run (bytes).  64 KiB = 16
 * 4 KiB blocks: well under the NVMe driver's 128 KiB per-command bounce
 * ceiling, big enough to amortize the per-command submit+poll cost. */
#define EXT2_READ_RUN_BYTES 65536u

/* A second level for repeated reads from installed roots. Only the small
 * write-back cache can own mutable blocks. Keep its scan cost independent
 * of this optional 4 MiB cache of clean, 4 KiB blocks. */
#define EXT2_CLEAN_SETS 128u
#define EXT2_CLEAN_WAYS 8u
typedef struct {
    struct { uint64_t age; uint32_t block; } tags[EXT2_CLEAN_SETS * EXT2_CLEAN_WAYS];
    uint8_t data[EXT2_CLEAN_SETS * EXT2_CLEAN_WAYS][4096];
} ext2_clean_cache_t;
#define EXT2_CLEAN_PAGES ((sizeof(ext2_clean_cache_t) + 4095) / 4096)

typedef struct {
    uint32_t block_num;
    uint8_t  dirty;
    /* age 0 = slot unused (sentinel checked by cache_find).  64-bit so the
     * counter can never wrap back to 0 in practice — a wrapped uint32 let
     * the same block load into two slots, and a stale dirty copy could
     * later be written back over newer data. */
    uint64_t age;
    uint8_t  data[4096];    /* max block size */
} cache_slot_t;

/* The geometry, device and cache belong to the volume. No switching the
 * root pointer to read another device, even under the recursive root lock.
 * The parsed inode cache and policy anchors remain private to the root. */
typedef struct {
    blkdev_t *dev;
    ext2_superblock_t sb;
    uint32_t block_size, groups, pages;
    ext2_bgd_t *descs;
    ext2_bgd_t first;
    cache_slot_t cache[CACHE_SLOTS];
    ext2_clean_cache_t *clean;
    uint64_t age, reads, writes;
    int write_error;
    uint32_t alloc_group;
    uint16_t hints[2], *block_hint, *inode_hint;
    uint8_t gdt_dirty[EXT2_MAX_GROUPS * 64 / 1024];
    int writable;
    /* Nonzero only on explicitly selected modern data volumes. */
    uint32_t csum_seed;
    uint32_t hash_seed[4];
    uint32_t orphan;
    struct ext_journal *journal;
    struct ext4_workspace *workspace;
    uint16_t desc_size, reserved_gdt;
    uint8_t extents, checksummed, extra_isize, flex_shift, hash_unsigned;
} ext2_volume_t;

extern ext2_volume_t ext2_root;
/* Root-only shorthand for the existing mutation, directory and cache APIs. */
#define s_dev              (ext2_root.dev)
#define s_sb               (ext2_root.sb)
#define s_block_size       (ext2_root.block_size)
#define s_num_groups       (ext2_root.groups)
#define s_bgd              (ext2_root.descs)
#define s_cache            (ext2_root.cache)
#define s_cache_dev_reads  (ext2_root.reads)
#define s_cache_dev_writes (ext2_root.writes)
#define s_fs_io_error      (ext2_root.write_error)
extern int s_mounted;
static inline void ext2_group_changed(ext2_volume_t *v, uint32_t group)
{
    uint32_t size = v->desc_size ? v->desc_size : sizeof(ext2_bgd_t);
    v->gdt_dirty[group / (v->block_size / size)] = 1;
}

/* Volume calls require the caller's instance lock. */
void ext2_cache_reset(ext2_volume_t *v);
int ext2_read_run(ext2_volume_t *v, uint32_t first, uint32_t count, uint8_t *out);
int ext2_volume_state(ext2_volume_t *v, uint16_t state);
int ext2_volume_sync(ext2_volume_t *v);
void ext2_volume_dirty(ext2_volume_t *v, uint32_t block);
uint8_t *ext2_volume_zero(ext2_volume_t *v, uint32_t block);
int ext2_volume_store(ext2_volume_t *v, uint32_t ino, const ext2_inode_t *in);
int ext2_volume_write(ext2_volume_t *v, uint32_t ino, const void *data, uint64_t off, uint32_t n);
int ext2_volume_truncate(ext2_volume_t *v, uint32_t ino, ext2_inode_t *in);
int ext2_volume_reclaim(ext2_volume_t *v, uint32_t ino);
int ext2_volume_create(ext2_volume_t *v, uint32_t parent, const char *name,
                       uint16_t mode, uint16_t uid, uint16_t gid, uint32_t *ino);
int ext2_volume_add(ext2_volume_t *v, uint32_t dir, uint32_t child, const char *name, uint8_t type);
int ext2_volume_remove(ext2_volume_t *v, uint32_t dir, const char *name);
int ext2_volume_replace(ext2_volume_t *v, uint32_t dir, const char *name, uint32_t child);
uint32_t ext2_volume_map(ext2_volume_t *v, uint32_t ino, const ext2_inode_t *in,
                         uint32_t index, int *rc);
int ext2_volume_load(ext2_volume_t *v, blkdev_t *dev);
int ext3_system_load(ext2_volume_t *v, blkdev_t *dev);
int ext_load_data(ext2_volume_t *v, blkdev_t *dev, unsigned version, int writable);
int ext_reload(ext2_volume_t *v);
void ext2_volume_drop(ext2_volume_t *v);
uint8_t *ext2_volume_block(ext2_volume_t *v, uint32_t blk);
int ext2_volume_inode(ext2_volume_t *v, uint32_t ino, ext2_inode_t *out);
int64_t ext2_volume_size(const ext2_volume_t *v, const ext2_inode_t *inode);
int ext2_volume_read(ext2_volume_t *v, uint32_t ino, const ext2_inode_t *inode, void *buf,
                     uint64_t offset, uint32_t len);
/* Position is the next on-disk record, not a cache pointer. */
int ext2_volume_next(ext2_volume_t *v, uint32_t dir_ino, const ext2_inode_t *dir, uint32_t *pos,
                     char *name, uint8_t *type, uint32_t *ino);
int ext2_readdir_cursor(uint32_t ino, uint64_t index, uint64_t *next,
                        uint32_t *pos, char *name, uint8_t *type);

/* Cache functions */
int     ext2_volume_cached(ext2_volume_t *v, uint32_t blk);
void    cache_mark_dirty(uint32_t block_num);
uint8_t *cache_get_slot(uint32_t block_num);
uint8_t *cache_zero_new(uint32_t block_num);
/* ext2_perfbench() is declared in the public ext2.h (called from core/main.c). */

/* ── Inode + block helpers — defined in ext2.c ─────────────────────────── */
int      ext2_read_inode(uint32_t ino, ext2_inode_t *out);
int      ext2_write_inode(uint32_t ino, const ext2_inode_t *inode);
/* ext2_dir_size — the byte length a directory walk may traverse for `inode`.
 *
 * ext2_read caps regular files against ext2_max_file_size(), but the directory
 * walkers took i_size on trust. A crafted directory inode with
 * i_size = 0xFFFFFFFF and a sparse i_block[] made every walker spin forever:
 * the uint32 position counter advances by s_block_size on the "sparse block,
 * skip it" path, wraps past 0xFFFFF000 back to 0, and is still < 0xFFFFFFFF.
 * That loop runs under ext2_lock, so on SMP it hangs every other CPU touching
 * the filesystem. Keep this limit independent of 64-bit regular files. */
uint32_t ext2_dir_size(const ext2_inode_t *inode);

uint32_t ext2_block_num(const ext2_inode_t *inode, uint32_t file_block);
uint32_t ext2_alloc_block(uint32_t preferred_group);
int ext2_bmap_alloc(ext2_volume_t *v, uint32_t ino, ext2_inode_t *inode, uint32_t file_block, uint32_t *out);
uint32_t volume_alloc_block(ext2_volume_t *v, uint32_t preferred_group);
int ext2_free_block(ext2_volume_t *v, uint32_t block);
uint32_t ext2_alloc_inode(uint32_t preferred_group);

/* ── Directory helpers — defined in ext2_dir.c ─────────────────────────── */
int ext2_lookup_parent(const char *path, uint32_t *parent_ino_out,
                       const char **basename_out);
int ext2_dir_add_entry(uint32_t dir_ino, uint32_t child_ino,
                       const char *name, uint8_t file_type);
int ext2_dir_remove_entry(uint32_t dir_ino, const char *name);

#define EXT_HAS_JOURNAL 0x4u      /* compat */
#define EXT_NEEDS_RECOVERY 0x4u   /* incompat */
#define EXT_EXTENTS 0x40u
#define EXT_64BIT 0x80u
#define EXT_FLEX_BG 0x200u
#define EXT_METADATA_CSUM 0x400u  /* ro_compat */
#define EXT_INODE_EXTENTS 0x80000u
#define EXT_INODE_INDEX 0x1000u
#define EXT_BG_INODE_UNINIT 1u
#define EXT_BG_BLOCK_UNINIT 2u
static inline uint16_t ext_u16(const uint8_t *p)
{ return p[0] | (uint16_t)p[1] << 8; }
static inline uint32_t ext_u32(const uint8_t *p)
{ return ext_u16(p) | (uint32_t)ext_u16(p+2) << 16; }
static inline void ext_put16(uint8_t *p, uint16_t n)
{ p[0] = n; p[1] = n >> 8; }
static inline void ext_put32(uint8_t *p, uint32_t n)
{ ext_put16(p,n); ext_put16(p+2,n >> 16); }

uint32_t ext_crc32c(uint32_t seed, const void *buf, uint32_t len);
int ext4_geometry(ext2_volume_t *v, const uint8_t *sb);
int ext4_workspace_init(ext2_volume_t *v);
void ext4_workspace_drop(ext2_volume_t *v);
int ext4_descriptor(ext2_volume_t *v, uint32_t group, uint8_t *raw, int update);
int ext4_summaries(ext2_volume_t *v);
int ext4_bitmaps(ext2_volume_t *v);
int ext2_backup_group(const ext2_volume_t *v, uint32_t group);
int ext4_init_bitmap(ext2_volume_t *v, uint32_t group, int inode);
int ext4_inode_crc(ext2_volume_t *v, uint32_t ino, uint8_t *raw, int update);
int ext4_directory(ext2_volume_t *v, uint32_t ino, const ext2_inode_t *in,
                   uint8_t *data, int update);
uint32_t ext4_map(ext2_volume_t *v, uint32_t ino, const ext2_inode_t *in,
                  uint32_t index, int *status);
int ext4_bmap_alloc(ext2_volume_t *v, uint32_t ino, ext2_inode_t *in,
                    uint32_t index, uint32_t *out);
int ext4_free_extents(ext2_volume_t *v, uint32_t ino, const ext2_inode_t *in);
int ext4_index_add(ext2_volume_t *v, uint32_t ino, ext2_inode_t *dir, uint32_t child,
                   const char *name, uint8_t len, uint8_t type);
int ext4_mutable(ext2_volume_t *v, uint32_t ino,const ext2_inode_t *in);
int ext4_validate_leaf(ext2_volume_t *v, const ext2_inode_t *in);
