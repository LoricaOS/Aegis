/* ext2_cache.c — 16-slot LRU block cache, ext2_sync, and the perfbench
 * micro-benchmark.
 *
 * (An enlarged PMM-backed hash+CLOCK cache was prototyped and benchmarked; it
 * gave no throughput win on sequential large-file I/O — the indirect/bitmap
 * blocks stay resident in 16 slots anyway — so it was dropped.  See
 * research/ext2-cache/design.md.) */
#include "ext2_internal.h"
#include "journal.h"
#include "kva.h"
#include "arch.h"   /* arch_get_cycles()/arch_tsc_hz() — perfbench timing */

/* On journal abort even clean entries may have come from the overlay. */
void ext2_cache_reset(ext2_volume_t *v)
{
    __builtin_memset(v->cache, 0, sizeof(v->cache));
    if (v->clean) __builtin_memset(v->clean->tags, 0, sizeof(v->clean->tags));
}

/* On a miss, return the oldest slot in this set. Block zero is never a
 * valid file or metadata block. The caller holds the volume lock. */
static unsigned clean_slot(ext2_clean_cache_t *c, uint32_t blk)
{
    unsigned first = (blk % EXT2_CLEAN_SETS) * EXT2_CLEAN_WAYS;
    unsigned oldest = first;
    for (unsigned i = first; i < first + EXT2_CLEAN_WAYS; i++) {
        if (c->tags[i].block == blk) return i;
        if (c->tags[i].age < c->tags[oldest].age) oldest = i;
    }
    return oldest;
}

static void clean_save(ext2_volume_t *v, uint32_t blk, const uint8_t *data)
{
    ext2_clean_cache_t *c = v->clean;
    unsigned i = clean_slot(c, blk);
    __builtin_memcpy(c->data[i], data, v->block_size);
    c->tags[i].block = blk;
    c->tags[i].age = ++v->age;
}

/* ext2_volume_read has already excluded every resident write-back block.
 * Preserve the single batched device command on a cold or mixed run. */
int ext2_read_run(ext2_volume_t *v, uint32_t first, uint32_t count, uint8_t *out)
{
    ext2_clean_cache_t *c = v->clean;
    uint32_t bs = v->block_size, spb = bs / 512;
    if (c) {
        uint32_t k;
        for (k = 0; k < count; k++) {
            unsigned i = clean_slot(c, first + k);
            if (c->tags[i].block != first + k) break;
            c->tags[i].age = ++v->age;
            __builtin_memcpy(out + k * bs, c->data[i], bs);
        }
        if (k == count) return 0;
    }
    v->reads++;
    if (v->dev->read(v->dev, (uint64_t)first * spb, count * spb, out))
        return -EIO;
    if (c)
        for (uint32_t k = 0; k < count; k++)
            clean_save(v, first + k, out + k * bs);
    return 0;
}

/* cache_find — return slot index of block_num, or -1 if not cached */
static int volume_find(const ext2_volume_t *v, uint32_t block_num)
{
    int i;
    for (i = 0; i < CACHE_SLOTS; i++) {
        if (v->cache[i].block_num == block_num && v->cache[i].age != 0)
            return i;
    }
    return -1;
}

/* cache_evict — find the LRU slot (lowest age, prefer clean over dirty).
 * Writes back dirty data before evicting. Returns slot index. */
static int volume_evict(ext2_volume_t *v)
{
    int i;
    int best = 0;
    cache_slot_t *slots = v->cache;

    /* Prefer a clean slot with the lowest age */
    for (i = 1; i < CACHE_SLOTS; i++) {
        /* Prefer clean over dirty */
        if (slots[i].dirty == 0 && slots[best].dirty != 0) {
            best = i;
            continue;
        }
        if (slots[i].dirty != 0 && slots[best].dirty == 0) {
            continue;
        }
        /* Same cleanliness: pick lower age */
        if (slots[i].age < slots[best].age) {
            best = i;
        }
    }

    /* Write back if dirty */
    if (slots[best].dirty) {
        if (!v->writable || !slots[best].block_num) return -1;
        uint64_t lba = (uint64_t)slots[best].block_num * (v->block_size / 512);
        v->writes++;
        int wr = v->dev->write(v->dev, lba, v->block_size / 512, slots[best].data);
        if (wr != 0) {
            printk("[EXT2] WARN: cache flush failed for block %u\n",
                   slots[best].block_num);
            /* Never reuse the only copy. Fail this cache miss; sync can
             * retry the dirty slot and will still report the earlier error. */
            v->write_error = 1;
            return -1;
        }
        slots[best].dirty = 0;
    }

    return best;
}


/* cache_mark_dirty — mark the cached slot for block_num dirty */
void cache_mark_dirty(uint32_t block_num)
{
    ext2_volume_dirty(&ext2_root, block_num);
}

void ext2_volume_dirty(ext2_volume_t *v, uint32_t block_num)
{
    int idx = volume_find(v, block_num);
    if (idx >= 0) {
        v->cache[idx].dirty = 1;
    }
}

/* Newly allocated blocks never need a device read. Reset even a cache hit:
 * the old owner may have been unlinked without a sync. */
static uint8_t *cache_slot(ext2_volume_t *v, uint32_t block_num, int fresh)
{
    /* Defense-in-depth: block numbers reach here from untrusted on-disk
     * metadata (inode i_block[], indirect blocks, group descriptors).
     * Block 0 is never a valid data/metadata block for the supported block
     * sizes (the superblock occupies the start of the volume), and any block
     * >= s_blocks_count is off the end of the filesystem.  Reject both so a
     * crafted image can't drive a read at an attacker-chosen LBA.  Callers
     * already treat a NULL return as failure. */
    if (block_num == 0 || block_num >= v->sb.s_blocks_count)
        return (uint8_t *)0;

    int idx = volume_find(v, block_num);

    if (idx < 0) {
        idx = volume_evict(v);
        if (idx < 0) return (uint8_t *)0;
        /* A block belongs to at most one cache. Move the clean victim out
         * only after successful writeback. Remove the incoming block from
         * the clean cache before exposing a writable pointer, including
         * fresh allocations that reuse a previous owner's disk block. */
        int hit = 0;
        if (v->clean) {
            cache_slot_t *slot = &v->cache[idx];
            if (slot->age) clean_save(v, slot->block_num, slot->data);
            unsigned i = clean_slot(v->clean, block_num);
            if (v->clean->tags[i].block == block_num) {
                if (!fresh) __builtin_memcpy(slot->data, v->clean->data[i], v->block_size);
                v->clean->tags[i].block = 0;
                v->clean->tags[i].age = 0;
                hit = 1;
            }
        }
        v->cache[idx].block_num = block_num;
        if (!fresh && !hit) {
            uint64_t lba = (uint64_t)block_num * (v->block_size / 512);
            v->reads++;
            if (v->dev->read(v->dev, lba, v->block_size / 512, v->cache[idx].data) != 0) {
                v->cache[idx].block_num = 0;
                v->cache[idx].age = 0;
                return (uint8_t *)0;
            }
        }
    }
    if (fresh) {
        __builtin_memset(v->cache[idx].data, 0, v->block_size);
        v->cache[idx].dirty = 1;
    }
    v->cache[idx].age = ++v->age;
    return v->cache[idx].data;
}

int ext2_volume_cached(ext2_volume_t *v, uint32_t blk) { return volume_find(v, blk) >= 0; }
uint8_t *ext2_volume_block(ext2_volume_t *v, uint32_t blk) { return cache_slot(v, blk, 0); }
uint8_t *cache_get_slot(uint32_t blk) { return ext2_volume_block(&ext2_root, blk); }
uint8_t *ext2_volume_zero(ext2_volume_t *v, uint32_t blk)
{ return v->writable ? cache_slot(v, blk, 1) : 0; }
uint8_t *cache_zero_new(uint32_t blk) { return ext2_volume_zero(&ext2_root, blk); }

/* ------------------------------------------------------------------ */
/* ext2_sync — flush all dirty cache slots to disk                     */
/* ------------------------------------------------------------------ */

int ext2_sync(void)
{
    /* Lock ordering: sched_lock > ext2_lock.  ext2_sync may be called from
     * sched_exit (which holds sched_lock), so acquiring ext2_lock here is
     * safe — it is the inner lock. */
    irqflags_t fl = ext2_lock_acquire();
    int rc = ext2_root.journal ? journal_sync(ext2_root.journal) :
             s_mounted && s_dev ? ext2_volume_sync(&ext2_root) : 0;
    ext2_lock_release(fl);
    return rc;
}

int ext2_volume_sync(ext2_volume_t *v)
{
    if (!v->writable) return 0;
    blkdev_t *dev = v->dev;
    uint32_t sectors = v->block_size / 512;
    int flushed = 0;
    for (int i = 0; i < CACHE_SLOTS; i++) {
        cache_slot_t *slot = &v->cache[i];
        if (slot->dirty && slot->block_num != 0) {
            uint64_t lba = (uint64_t)slot->block_num * sectors;
            v->writes++;
            if (dev->write(dev, lba, sectors, slot->data) != 0) {
                /* Leave the block dirty so a later sync retries it (this loop
                 * runs once, so keeping it dirty can't livelock), and latch the
                 * error for the return below. */
                printk("[EXT2] WARN: sync writeback failed for block %u\n",
                       slot->block_num);
                v->write_error = 1;
                continue;
            }
            slot->dirty = 0;
            flushed++;
        }
    }
    /* Allocation changes update s_sb/s_bgd in memory while their bitmaps and
     * inode tables flow through the block cache. Persist the summaries only
     * AFTER all dirty bitmap/data writes succeed: an older high free-count is
     * safe because the bitmap remains authoritative, while publishing a new
     * count before its bitmap could lose reusable space after a crash.
     *
     * Update only changed primary descriptor blocks. Backups are snapshots.
     * Preserve trailing bytes of the last block, and keep failed writes
     * pending for retry (including the final superblock commit). */
    uint32_t per = v->block_size / sizeof(ext2_bgd_t);
    uint32_t blocks = (v->groups + per - 1) / per;
    int changed = 0;
    for (uint32_t b = 0; b < blocks && !v->write_error && !v->extents; b++) {
        if (!v->gdt_dirty[b]) continue;
        changed = 1;
        uint32_t num = v->sb.s_first_data_block + 1 + b;
        uint8_t *data = ext2_volume_block(v, num);
        if (!data) {
            v->write_error = 1;
            break;
        }
        uint32_t count = v->groups - b * per;
        if (count > per) count = per;
        __builtin_memcpy(data, v->descs + b * per, count * sizeof(ext2_bgd_t));
        v->writes++;
        if (dev->write(dev, (uint64_t)num * sectors, sectors, data) != 0)
            v->write_error = 1;
    }
    if (v->extents && !v->write_error) {
        /* Modern writers stage the checksum-bearing descriptor blocks
         * before the cache drain; never overwrite them with 32-byte copies. */
        blocks=(v->groups*v->desc_size + v->block_size-1)/v->block_size;
        for (uint32_t b=0; b<blocks; b++) changed |= v->gdt_dirty[b];
    }
    if (changed && !v->write_error) {
        uint8_t sb_buf[1024];
        if (dev->read(dev, 2, 2, sb_buf) != 0) {
            v->write_error = 1;
        } else {
            uint8_t *src = (uint8_t *)&v->sb;
            uint32_t j;
            /* Totals + free counts are the first five uint32 fields. */
            for (j = 0; j < 5 * sizeof(uint32_t); j++)
                sb_buf[j] = src[j];
            if (v->checksummed) ext_put32(sb_buf+1020,ext_crc32c(UINT32_MAX,sb_buf,1020));
            if (dev->write(dev, 2, 2, sb_buf) != 0)
                v->write_error = 1;
            else
                __builtin_memset(v->gdt_dirty, 0, blocks);
        }
    }

    int err = v->write_error;
    v->write_error = 0;              /* consume-on-report */
    if (!(v->sb.s_feature_compat & EXT_HAS_JOURNAL))
        printk("[EXT2] sync: flushed %u dirty blocks\n", (uint32_t)flushed);
    return err ? -EIO : 0;
}

/* ------------------------------------------------------------------ */
/* ext2_perfbench — cmdline `perfbench_fs` micro-benchmark.            */
/*                                                                     */
/* Writes a large file to the ext2 root then reads it back, reporting  */
/* MiB, elapsed ms and MB/s on serial.  Sized to half the free space  */
/* (capped) so it works on the small ramdisk rootfs and the installed  */
/* NVMe root alike.  Gated by the cmdline token so it never perturbs   */
/* the boot oracle.                                                    */
/* ------------------------------------------------------------------ */

#define PERFBENCH_PATH      "/perfbench.dat"
#define PERFBENCH_CAP_BYTES (32u * 1024u * 1024u)   /* never exceed 32 MiB     */
#define PERFBENCH_CHUNK     (64u * 1024u)           /* per-call I/O size       */

void ext2_perfbench(void)
{
    /* Determine bench size: half of free space, block-rounded, <= cap. */
    uint64_t free_bytes;
    {
        irqflags_t fl = ext2_lock_acquire();
        free_bytes = (uint64_t)s_sb.s_free_blocks_count * s_block_size;
        ext2_lock_release(fl);
    }
    uint64_t want = free_bytes / 2;
    if (want > PERFBENCH_CAP_BYTES)
        want = PERFBENCH_CAP_BYTES;
    want &= ~((uint64_t)PERFBENCH_CHUNK - 1);   /* whole chunks */
    if (want < PERFBENCH_CHUNK) {
        printk("[PERFBENCH] skip: only %u KiB free\n",
               (uint32_t)(free_bytes / 1024));
        return;
    }
    uint32_t total = (uint32_t)want;

    /* Scratch buffer (PMM-backed, not BSS). */
    uint8_t *buf = (uint8_t *)kva_alloc_pages(PERFBENCH_CHUNK / 4096);
    if (!buf) {
        printk("[PERFBENCH] skip: out of memory for scratch buffer\n");
        return;
    }
    uint32_t i;
    for (i = 0; i < PERFBENCH_CHUNK; i++)
        buf[i] = (uint8_t)(i * 7 + 1);

    /* Fresh file. */
    ext2_unlink(PERFBENCH_PATH, 1);
    if (ext2_create(PERFBENCH_PATH, 0644, 1) != 0) {
        printk("[PERFBENCH] FAIL: create %s\n", PERFBENCH_PATH);
        kva_free_pages(buf, PERFBENCH_CHUNK / 4096);
        return;
    }
    uint32_t ino;
    if (ext2_open(PERFBENCH_PATH, &ino) != 0) {
        printk("[PERFBENCH] FAIL: open %s\n", PERFBENCH_PATH);
        kva_free_pages(buf, PERFBENCH_CHUNK / 4096);
        return;
    }

    uint32_t blocks = total / s_block_size;
    printk("[PERFBENCH] file=%s size=%u MiB (%u blocks) chunk=%u KiB cache=%u slots\n",
           PERFBENCH_PATH, total / (1024u * 1024u), blocks,
           PERFBENCH_CHUNK / 1024u, (uint32_t)CACHE_SLOTS);

    /* Fine-grained timing via TSC.  arch_get_ticks() (100 Hz / 10 ms) is far
     * too coarse: a 14 MiB pass over a ramdisk completes in well under a tick. */
    uint64_t hz = arch_tsc_hz();          /* cycles/sec; 0 if uncalibrated */

    /* ── Write pass ── */
    uint64_t rd0 = s_cache_dev_reads, wr0 = s_cache_dev_writes;
    uint64_t c0 = arch_get_cycles();
    uint32_t off = 0;
    int ok = 1;
    while (off < total) {
        int w = ext2_write(ino, buf, off, PERFBENCH_CHUNK);
        if (w != (int)PERFBENCH_CHUNK) {
            printk("[PERFBENCH] write short at off=%u ret=%x\n", off,
                   (uint32_t)w);
            total = off;            /* read back only what we wrote */
            ok = 0;
            break;
        }
        off += PERFBENCH_CHUNK;
    }
    ext2_sync();
    uint64_t c1 = arch_get_cycles();
    uint64_t w_devr = s_cache_dev_reads - rd0, w_devw = s_cache_dev_writes - wr0;

    /* ── Read pass (cold-ish: cache holds the tail of the write) ── */
    uint64_t rd1 = s_cache_dev_reads, wr1 = s_cache_dev_writes;
    uint64_t c2 = arch_get_cycles();
    off = 0;
    while (off < total) {
        int r = ext2_read(ino, buf, off, PERFBENCH_CHUNK);
        if (r != (int)PERFBENCH_CHUNK) {
            printk("[PERFBENCH] read short at off=%u ret=%x\n", off,
                   (uint32_t)r);
            break;
        }
        off += PERFBENCH_CHUNK;
    }
    uint64_t c3 = arch_get_cycles();
    uint64_t r_devr = s_cache_dev_reads - rd1, r_devw = s_cache_dev_writes - wr1;

    /* ── Content verify (untimed): prove the allocator + cache round-trip the
     * bytes correctly — no corruption on eviction or block remapping.  Every
     * chunk was written from the same pattern buffer, so each read chunk must
     * equal (uint8_t)(j*7+1). */
    int verify_ok = 1;
    off = 0;
    while (off < total) {
        int r = ext2_read(ino, buf, off, PERFBENCH_CHUNK);
        if (r != (int)PERFBENCH_CHUNK) { verify_ok = 0; break; }
        for (i = 0; i < PERFBENCH_CHUNK; i++) {
            if (buf[i] != (uint8_t)(i * 7 + 1)) {
                printk("[PERFBENCH] VERIFY FAIL at off=%u byte=%u got=%x want=%x\n",
                       off, i, (uint32_t)buf[i], (uint32_t)(uint8_t)(i * 7 + 1));
                verify_ok = 0;
                break;
            }
        }
        if (!verify_ok) break;
        off += PERFBENCH_CHUNK;
    }

    /* us = cycles * 1e6 / hz.  MB/s = bytes / us (since bytes/us == MB/s). */
    uint32_t mib    = total / (1024u * 1024u);
    uint64_t wr_cyc = c1 - c0, rd_cyc = c3 - c2;
    uint32_t wr_us  = hz ? (uint32_t)(wr_cyc * 1000000ULL / hz) : 0;
    uint32_t rd_us  = hz ? (uint32_t)(rd_cyc * 1000000ULL / hz) : 0;
    uint32_t wr_mbs = wr_us ? (uint32_t)((uint64_t)total / wr_us) : 0;
    uint32_t rd_mbs = rd_us ? (uint32_t)((uint64_t)total / rd_us) : 0;

    printk("[PERFBENCH] write %u MiB in %u us = %u MB/s  (dev_reads=%u dev_writes=%u)\n",
           mib, wr_us, wr_mbs, (uint32_t)w_devr, (uint32_t)w_devw);
    printk("[PERFBENCH] read  %u MiB in %u us = %u MB/s  (dev_reads=%u dev_writes=%u)\n",
           mib, rd_us, rd_mbs, (uint32_t)r_devr, (uint32_t)r_devw);
    /* The re-walk metric: dev_reads on the read pass divided by data blocks.
     * ~1.0 means no re-walk; >> 1 means indirect/bitmap blocks are thrashing. */
    if (blocks)
        printk("[PERFBENCH] read dev_reads/block x100 = %u (100=ideal, no re-walk)\n",
               (uint32_t)(r_devr * 100 / blocks));
    printk("[PERFBENCH] VERIFY %s\n", verify_ok ? "OK" : "FAIL");
    if (ok && verify_ok)
        printk("[PERFBENCH] OK\n");

    ext2_unlink(PERFBENCH_PATH, 1);
    kva_free_pages(buf, PERFBENCH_CHUNK / 4096);
}
