/* Bounded internal JBD/JBD2 log, full data journaling, synchronous home writes.
 * All writes from the filesystem (including eviction, bitmaps, GDT and the
 * 1024-byte superblock RMW) go to a private block overlay. Only the journal
 * engine can write the real device. The recovery bit is cleared LAST.
 * See https://www.kernel.org/doc/html/latest/filesystems/ext4/journal.html */
#include "journal.h"
#include "kva.h"

#define J_MAGIC 0xc03b3998u
#define J_DESCRIPTOR 1u
#define J_COMMIT 2u
#define J_SUPER 4u
#define J_REVOKE 5u
#define J_ESCAPE 1u
#define J_SAME 2u
#define J_LAST 8u
#define J_64BIT 2u
#define J_CSUM3 16u
#define J_LIMIT 128u
#define J_HISTORY 4096u
#define J_SPANS 256u
#define J_BATCH_PAGES 16u
/* Descriptor, payloads, commit and an empty end-of-log header. A new
 * transaction must not touch ANY of these blocks in the published log. */
#define J_WINDOW (J_LIMIT+3u)
#define J_MIN_BLOCKS 1024u
_Static_assert(1+2*J_WINDOW<=J_MIN_BLOCKS,"journal windows overlap");

struct ext_journal {
    blkdev_t view, *disk;
    ext2_volume_t *v;
    uint32_t bs, sectors, sequence, seed, targets[J_LIMIT], count, limit;
    uint32_t *log, blocks, spans;
    struct { uint32_t base, n; } reserved[J_SPANS];
    int v3, active, failed, overflow;
    uint8_t super[4096], desc[4096], commit[4096], scratch[4096];
    uint8_t *data[J_LIMIT], *batch;
    uint32_t crc_table[256];
};
#define JOURNAL_PAGES ((sizeof(ext_journal_t)+4095)/4096)

static uint32_t be(const uint8_t *p) { return __builtin_bswap32(ext_u32(p)); }
static void set_be(uint8_t *p, uint32_t n) { ext_put32(p,__builtin_bswap32(n)); }

/* JBD v1 uses the unreflected IEEE polynomial, not GPT's CRC or CRC32C.
 * Initialize per mount, before replay, without a shared lazy-init race. */
static void init_crc(ext_journal_t *j)
{
    for (unsigned i=0;i<256;i++) {
        uint32_t crc=i<<24;
        for (unsigned bit=0;bit<8;bit++)
            crc=(crc<<1)^((crc>>31) ? 0x04c11db7u : 0);
        j->crc_table[i]=crc;
    }
}

static uint32_t journal_crc(const ext_journal_t *j, uint32_t crc, const uint8_t *p)
{
    for (unsigned i=0;i<j->bs;i++)
        crc=(crc<<8)^j->crc_table[(crc>>24)^p[i]];
    return crc;
}

static int j_read(ext_journal_t *j, uint32_t block, void *buf)
{
    return j->disk->read(j->disk,(uint64_t)block*j->sectors,j->sectors,buf) ? -EIO : 0;
}

static const uint8_t *log_block(const ext_journal_t *j, unsigned slot)
{
    if (!slot) return j->desc;
    if (slot<=j->count) return j->data[slot-1];
    return slot==j->count+1 ? j->commit : j->scratch; /* zero tail */
}

/* One barrier epoch only. Group by actual LBA, not journal slot: even the
 * system profile has a hole for the indirect block. Under memory pressure
 * the same calls reduce to individual block writes, never a partial retry. */
static int write_blocks(ext_journal_t *j, unsigned start)
{
    const uint32_t *blocks=start ? j->log+start : j->targets;
    unsigned count=start ? j->count+3 : j->count;
    unsigned limit=j->batch ? J_BATCH_PAGES*4096/j->bs : 1;
    for (unsigned i=0;i<count;) {
        unsigned n=1;
        while (n<limit && i+n<count && blocks[i+n]==blocks[i]+n) n++;
        const uint8_t *buf=j->batch;
        if (n==1) buf=start ? log_block(j,i) : j->data[i];
        else for (unsigned k=0;k<n;k++)
            __builtin_memcpy(j->batch+k*j->bs,start ? log_block(j,i+k) : j->data[i+k],j->bs);
        if (j->disk->write(j->disk,(uint64_t)blocks[i]*j->sectors,n*j->sectors,buf)) return -EIO;
        i+=n;
    }
    return 0;
}

static int reserved(const ext_journal_t *j, uint32_t block)
{
    for (unsigned i=0; i<j->spans; i++)
        if (block>=j->reserved[i].base && block-j->reserved[i].base<j->reserved[i].n)
            return 1;
    return 0;
}

static int protect(ext_journal_t *j, uint32_t block)
{
    if (!block || block>=j->v->sb.s_blocks_count || reserved(j,block)) return -EIO;
    unsigned n=j->spans;
    if (n && j->reserved[n-1].base+j->reserved[n-1].n==block)
        j->reserved[n-1].n++;
    else {
        if (n==J_SPANS) return -EOPNOTSUPP;
        j->reserved[n].base=block;
        j->reserved[n].n=1;
        j->spans++;
    }
    return 0;
}

/* The journal is not necessarily contiguous. Pin its full mapping before
 * staging anything, including the classical single/double indirect blocks. */
static int map_log(ext_journal_t *j)
{
    ext2_volume_t *v=j->v;
    ext2_inode_t in;
    if (ext2_volume_inode(v,8,&in) || (in.i_mode & EXT2_S_IFMT)!=EXT2_S_IFREG ||
        in.i_dir_acl || in.i_size%j->bs || !in.i_links_count) return -EIO;
    unsigned blocks=in.i_size/j->bs;
    if (blocks<J_MIN_BLOCKS || blocks>65536) return -EOPNOTSUPP;
    j->blocks=blocks;
    j->log=kva_alloc_pages((blocks+1023)/1024);
    if (!j->log) return -ENOMEM;
    if (v->extents) {
        if (ext4_validate_leaf(v,&in)) return -EOPNOTSUPP;
    } else {
        if (in.i_flags || in.i_block[14]) return -EOPNOTSUPP;
        if (in.i_block[12] && protect(j,in.i_block[12])) return -EIO;
        if (in.i_block[13]) {
            if (protect(j,in.i_block[13])) return -EIO;
            uint8_t *p=ext2_volume_block(v,in.i_block[13]);
            if (!p) return -EIO;
            for (unsigned i=0; i<j->bs; i+=4)
                if (ext_u32(p+i) && protect(j,ext_u32(p+i))) return -EIO;
        }
    }
    for (uint32_t i=0; i<blocks; i++) {
        uint32_t b=ext2_volume_map(v,8,&in,i,0);
        int rc=protect(j,b);
        if (rc) return rc;
        j->log[i]=b;
    }
    uint32_t table=(v->sb.s_inodes_per_group*v->sb.s_inode_size+j->bs-1)/j->bs;
    uint32_t prefix=v->sb.s_first_data_block+1+v->reserved_gdt+
                    (v->groups*v->desc_size+j->bs-1)/j->bs;
    for (unsigned i=0; i<j->spans; i++) {
        uint32_t start=j->reserved[i].base, end=start+j->reserved[i].n;
        if (start<prefix) return -EIO;
        for (unsigned g=0; g<v->groups; g++) {
            const ext2_bgd_t *d=&v->descs[g];
            if ((start<=d->bg_block_bitmap && d->bg_block_bitmap<end) ||
                (start<=d->bg_inode_bitmap && d->bg_inode_bitmap<end) ||
                (start<d->bg_inode_table+table && d->bg_inode_table<end)) return -EIO;
        }
    }
    if (j_read(j,j->log[0],j->super)) return -EIO;
    uint8_t *s=j->super;
    if (be(s)!=J_MAGIC || be(s+4)!=J_SUPER || be(s+12)!=j->bs ||
        be(s+16)!=blocks || be(s+20)!=1 || be(s+32) || be(s+64)!=1 ||
        __builtin_memcmp(s+48,v->sb.s_uuid,16)) return -EIO;
    uint32_t compat=be(s+36), incompat=be(s+40);
    if (compat>1 || (incompat & ~(1u|J_CSUM3|J_64BIT)) || be(s+44) ||
        ((incompat&J_CSUM3) && compat) || ((incompat&J_64BIT) && !(incompat&J_CSUM3)))
        return -EOPNOTSUPP;
    j->sequence=be(s+24);
    j->seed=ext_crc32c(UINT32_MAX,s+48,16);
    j->v3=!!(incompat&J_CSUM3);
    if (j->v3) {
        uint32_t old=be(s+252);
        set_be(s+252,0);
        uint32_t crc=ext_crc32c(UINT32_MAX,s,1024);
        set_be(s+252,old);
        if (old!=crc || s[80]!=4) return -EIO;
    }
    return 0;
}

static int staged(const ext_journal_t *j, uint32_t b)
{
    for (unsigned i=0; i<j->count; i++) if (j->targets[i]==b) return (int)i;
    return -1;
}

/* Charge payload memory for the high-water mark, not the largest possible
 * transaction on every idle mount. Allocation failure precedes publication. */
static int stage_page(ext_journal_t *j)
{
    if (j->count>=j->limit) { j->overflow=-E2BIG; return -E2BIG; }
    if (!j->data[j->count]) j->data[j->count]=kva_alloc_pages(1);
    if (!j->data[j->count]) { j->overflow=-ENOMEM; return -ENOMEM; }
    return 0;
}

static int overlay_io(blkdev_t *dev, uint64_t lba, uint32_t count, uint8_t *buf, int write)
{
    ext_journal_t *j=dev->priv;
    uint64_t end=(uint64_t)j->v->sb.s_blocks_count*j->sectors;
    if (j->failed || (write && !j->active) || lba>end || count>end-lba) return -EIO;
    if (!write && !j->count) return j->disk->read(j->disk,lba,count,buf);
    while (count) {
        uint32_t b=lba/j->sectors, off=lba%j->sectors, n=j->sectors-off;
        if (n>count) n=count;
        int idx=staged(j,b);
        if (write) {
            if (reserved(j,b)) return -EIO;
            if (idx<0) {
                if (stage_page(j)) return j->overflow;
                idx=j->count;
                if (n!=j->sectors && j_read(j,b,j->data[idx])) return -EIO;
                j->targets[j->count++]=b;
            }
            __builtin_memcpy(j->data[idx]+off*512,buf,n*512);
        } else if (idx>=0) __builtin_memcpy(buf,j->data[idx]+off*512,n*512);
        else if (j->disk->read(j->disk,lba,n,buf)) return -EIO;
        count-=n;
        lba+=n;
        buf+=n*512;
    }
    return 0;
}

static int overlay_read(blkdev_t *d, uint64_t l, uint32_t n, void *b)
{ return overlay_io(d,l,n,b,0); }
static int overlay_write(blkdev_t *d, uint64_t l, uint32_t n, const void *b)
{ return overlay_io(d,l,n,(uint8_t *)(uintptr_t)b,1); }

static int recovery_bit(ext_journal_t *j, int set)
{
    uint8_t *s=j->scratch;
    if (j->disk->read(j->disk,2,2,s)) return -EIO;
    uint32_t features=ext_u32(s+96);
    ext_put32(s+96,set ? features|EXT_NEEDS_RECOVERY : features & ~EXT_NEEDS_RECOVERY);
    if (j->v->checksummed) ext_put32(s+1020,ext_crc32c(UINT32_MAX,s,1020));
    if (j->disk->write(j->disk,2,j->v->checksummed ? 2 : 1,s)) return -EIO;
    return blkdev_flush(j->disk);
}

static int publish_log(ext_journal_t *j, uint32_t start)
{
    uint8_t *s=j->super;
    set_be(s+24,j->sequence);
    set_be(s+28,start);
    if (j->v3) {
        set_be(s+252,0);
        set_be(s+252,ext_crc32c(UINT32_MAX,s,1024));
    }
    /* All fields we change, including the checksum, share one sector. */
    if (j->disk->write(j->disk,(uint64_t)j->log[0]*j->sectors,1,s)) return -EIO;
    return blkdev_flush(j->disk);
}

static void j_header(uint8_t *p, unsigned type, uint32_t seq)
{
    set_be(p,J_MAGIC);
    set_be(p+4,type);
    set_be(p+8,seq);
}

static uint32_t data_crc(ext_journal_t *j, const uint8_t *data)
{
    uint32_t seed=ext_crc32c(j->seed,j->desc+8,4);
    return ext_crc32c(seed,data,j->bs);
}

static int retire_log(ext_journal_t *j)
{
    if (publish_log(j,0)) return -EIO;
    /* An outstanding orphan is itself a reason to request recovery.
     * journal_open clears this only after the final reclaim. */
    return j->v->orphan ? 0 : recovery_bit(j,0);
}

static int checkpoint(ext_journal_t *j, int defer_retire)
{
    /* The overlay and prepared replay each have a single winner per home.
     * Reorder those pairs only after the complete log is durable/validated.
     * Most of the <=128 entries already arrive in runs from cache eviction. */
    for (unsigned i=1;i<j->count;i++) {
        uint32_t b=j->targets[i];
        uint8_t *data=j->data[i];
        unsigned k=i;
        while (k && j->targets[k-1]>b) {
            j->targets[k]=j->targets[k-1];
            j->data[k]=j->data[k-1];
            k--;
        }
        j->targets[k]=b;
        j->data[k]=data;
    }
    if (j->count && (write_blocks(j,0) || blkdev_flush(j->disk))) return -EIO;
    j->sequence++;
    return defer_retire ? 0 : retire_log(j);
}

/* The home superblock is logged with RECOVER set, including in the
 * checkpoint window. Capture a full block even for the partial SB update. */
static int commit_tx(ext_journal_t *j, int defer_retire)
{
    uint8_t *d=j->desc, *c=j->commit;
    int sb=staged(j,j->v->sb.s_first_data_block);
    if (sb>=0) {
        uint8_t *s=j->data[sb]+1024%j->bs;
        ext_put32(s+96,ext_u32(s+96)|EXT_NEEDS_RECOVERY);
        if (j->v->checksummed) ext_put32(s+1020,ext_crc32c(UINT32_MAX,s,1020));
    }
    __builtin_memset(d,0,j->bs);
    __builtin_memset(c,0,j->bs);
    j_header(d,J_DESCRIPTOR,j->sequence);
    unsigned width=j->v3 ? 16 : 8;
    uint8_t *tag=d+12;
    for (unsigned i=0; i<j->count; i++) {
        unsigned flags=(i ? J_SAME : 0) | (i+1==j->count ? J_LAST : 0);
        uint8_t *data=j->data[i];
        if (be(data)==J_MAGIC) flags|=J_ESCAPE;
        set_be(tag,j->targets[i]);
        set_be(tag+4,flags);
        if (flags & J_ESCAPE) set_be(data,0);
        if (j->v3) set_be(tag+12,data_crc(j,data));
        tag+=width;
        if (!i) { __builtin_memcpy(tag,j->super+48,16); tag+=16; }
    }
    if (j->v3) set_be(d+j->bs-4,ext_crc32c(j->seed,d,j->bs));
    j_header(c,J_COMMIT,j->sequence);
    if (j->v3) set_be(c+16,ext_crc32c(j->seed,c,j->bs));
    else {
        uint32_t crc=journal_crc(j,UINT32_MAX,d);
        for (unsigned i=0;i<j->count;i++) crc=journal_crc(j,crc,j->data[i]);
        c[12]=1; c[13]=4; set_be(c+16,crc);
    }

    /* Prepare a complete transaction, including its commit and zero tail,
     * OUTSIDE the published window. Until the single-sector start/sequence
     * switch, recovery sees either no log or the previous durable homes'
     * idempotent redo. The old tail stays intact even on a torn batch.
     * Flush the new window and RECOVER before publication, then flush that
     * publication before touching any home. No asynchronous writeback. */
    unsigned live=be(j->super+28), start=live==1 ? 1+J_WINDOW : 1;
    __builtin_memset(j->scratch,0,j->bs);
    if (write_blocks(j,start) ||
        (live ? blkdev_flush(j->disk) : recovery_bit(j,1)) ||
        publish_log(j,start)) return -EIO;
    tag=d+12;
    for (unsigned i=0;i<j->count;i++) {
        if (be(tag+4)&J_ESCAPE) set_be(j->data[i],J_MAGIC);
        tag+=width+(i ? 0 : 16);
    }
    return checkpoint(j,defer_retire);
}

/* Scan before writing. Each record identifies a log slot, or zero for a
 * revoke. Only the committed prefix participates in the reverse pass. */
typedef struct { uint32_t target, slot, crc, escape, sequence; } replay_record_t;
typedef struct {
    replay_record_t records[J_HISTORY];
    uint32_t cursor, remaining, count, committed, crc;
} replay_plan_t;

static int take_record(ext_journal_t *j, replay_plan_t *p, uint8_t *buf)
{
    if (!p->remaining) return -EIO;
    p->remaining--;
    unsigned slot=p->cursor;
    if (++p->cursor==j->blocks) p->cursor=1;
    return j_read(j,j->log[slot],buf);
}

static int valid_target(ext_journal_t *j, uint32_t b)
{
    return b>=j->v->sb.s_first_data_block && b<j->v->sb.s_blocks_count && !reserved(j,b);
}

static int scan_records(ext_journal_t *j, replay_plan_t *p)
{
    uint8_t *d=j->desc;
    uint32_t end=j->bs;
    if (j->v3) {
        end-=4;
        uint32_t saved=be(d+end);
        set_be(d+end,0);
        if (ext_crc32c(j->seed,d,j->bs)!=saved) return -EIO;
    } else p->crc=journal_crc(j,p->crc,d);
    if (be(d+4)==J_REVOKE) {
        if (!(be(j->super+40)&1)) return -EIO;
        unsigned width=(be(j->super+40)&J_64BIT) ? 8 : 4;
        uint32_t stop=be(d+12);
        if (stop<16 || stop>end || (stop-16)%width) return -EIO;
        for (unsigned i=16;i<stop;i+=width) {
            uint32_t b=be(d+i+width-4);
            if (!valid_target(j,b) || (width==8 && be(d+i))) return -EIO;
            if (p->count==J_HISTORY) return -E2BIG;
            p->records[p->count++]=(replay_record_t){.target=b,.sequence=be(d+8)};
        }
        return 0;
    }
    unsigned width=j->v3 ? 16 : 8;
    for (unsigned off=12;off+width<=end;) {
        uint32_t b=be(d+off), flags=be(d+off+4);
        if (!valid_target(j,b) || (j->v3 && be(d+off+8)) ||
            (flags & ~(J_ESCAPE|J_SAME|J_LAST)) || (off==12 && (flags&J_SAME))) return -EIO;
        if (p->count==J_HISTORY) return -E2BIG;
        uint32_t slot=p->cursor;
        if (take_record(j,p,j->scratch)) return -EIO;
        if (j->v3 && be(d+off+12)!=data_crc(j,j->scratch)) return -EIO;
        if (!j->v3) p->crc=journal_crc(j,p->crc,j->scratch);
        if ((flags&J_ESCAPE) && be(j->scratch)) return -EIO;
        uint32_t crc=ext_crc32c(j->seed,j->scratch,j->bs);
        p->records[p->count++]=(replay_record_t){b,slot,crc,flags&J_ESCAPE,be(d+8)};
        off+=width;
        if (!(flags&J_SAME)) {
            static const uint8_t zero[16]={0}; /* debugfs internal journals */
            if (off+16>end || (__builtin_memcmp(d+off,j->super+48,16) &&
                               __builtin_memcmp(d+off,zero,16))) return -EIO;
            off+=16;
        }
        if (flags&J_LAST) return 0;
    }
    return -EIO;
}

static int scan_log(ext_journal_t *j, replay_plan_t *p)
{
    uint8_t *d=j->desc;
    uint32_t seq=j->sequence;
    p->crc=UINT32_MAX;
    p->remaining=j->blocks-1;
    p->cursor=be(j->super+28);
    if (p->cursor>=j->blocks) return -EIO;
    for (;;) {
        if (take_record(j,p,d)) return -EIO;
        if (be(d)!=J_MAGIC || be(d+8)!=seq) {
            /* A stale sequence after a complete transaction ends the log.
             * Within a transaction accept only an explicitly empty commit. */
            if (p->count!=p->committed || !p->committed || be(d)!=J_MAGIC)
                for (unsigned i=0;i<j->bs;i++) if (d[i]) return -EIO;
            j->sequence=seq;
            return 0;
        }
        uint32_t kind=be(d+4);
        if (kind==J_DESCRIPTOR || kind==J_REVOKE) {
            int rc=scan_records(j,p);
            if (rc) return rc;
        } else if (kind==J_COMMIT) {
            uint32_t old=be(d+16);
            set_be(d+16,0);
            if (j->v3) p->crc=ext_crc32c(j->seed,d,j->bs);
            else if (d[12]!=1 || d[13]!=4) return -EIO;
            if (old!=p->crc) return -EIO;
            p->committed=p->count;
            p->crc=UINT32_MAX;
            seq++;
        } else return -EOPNOTSUPP;
    }
}

static int prepare_replay(ext_journal_t *j, replay_plan_t *p)
{
    /* Later data supersedes earlier data; a revoke hides earlier copies.
     * Keep all winners resident so a second read failure cannot partially
     * apply the history. */
    for (unsigned i=p->committed;i--;) {
        replay_record_t *r=&p->records[i];
        if (!r->slot) continue;
        unsigned k=i+1;
        while (k<p->committed && p->records[k].target!=r->target) k++;
        if (k<p->committed) continue;
        /* A revoke also suppresses a data tag earlier or later in the
         * same transaction. Transaction order, not tag order, decides. */
        k=i;
        while (k && p->records[k-1].sequence==r->sequence) {
            replay_record_t *prior=&p->records[--k];
            if (!prior->slot && prior->target==r->target) break;
        }
        if (k<i && !p->records[k].slot && p->records[k].target==r->target) continue;
        int rc=stage_page(j);
        if (rc) return rc;
        uint8_t *data=j->data[j->count];
        if (j_read(j,j->log[r->slot],data) || ext_crc32c(j->seed,data,j->bs)!=r->crc)
            return -EIO;
        if (r->escape) set_be(data,J_MAGIC);
        j->targets[j->count++]=r->target;
    }
    int sb=staged(j,j->v->sb.s_first_data_block);
    if (sb>=0) {
        /* Our writer changes only counters, orphan head, RECOVER and checksum.
         * Never accept a replay that would change geometry or identity. */
        if (j_read(j,j->v->sb.s_first_data_block,j->scratch)) return -EIO;
        uint8_t *image=j->data[sb], *s=image+1024%j->bs;
        if (j->v->checksummed && ext_u32(s+1020)!=ext_crc32c(UINT32_MAX,s,1020)) return -EIO;
        __builtin_memcpy(j->scratch+1024%j->bs+12,s+12,8);
        __builtin_memcpy(j->scratch+1024%j->bs+232,s+232,4);
        j->v->orphan=ext_u32(s+232);
        if (j->v->checksummed) __builtin_memcpy(j->scratch+1024%j->bs+1020,s+1020,4);
        if (__builtin_memcmp(j->scratch,image,j->bs)) return -EIO;
    }
    return 0;
}

static int replay(ext_journal_t *j)
{
    if (!be(j->super+28)) return j->v->orphan ? 0 : recovery_bit(j,0);
    if (!j->v3 && !be(j->super+36)) return -EOPNOTSUPP;
    unsigned pages=(sizeof(replay_plan_t)+4095)/4096;
    replay_plan_t *p=kva_alloc_pages(pages);
    if (!p) return -ENOMEM;
    __builtin_memset(p,0,sizeof(*p));
    int rc=scan_log(j,p);
    if (!rc) rc=prepare_replay(j,p);
    kva_free_pages(p,pages);
    if (rc) return rc;
    return checkpoint(j,0);
}

/* Classic orphan chain. The namespace removal and chain insertion share a
 * transaction. Last close or a fresh writable attach unlinks the chain
 * member and reclaims its blocks in one more transaction. */
#define J_ORPHANS 256u

static int set_orphan_head(ext_journal_t *j, uint32_t ino)
{
    uint8_t *s=j->scratch;
    if (overlay_read(&j->view,2,2,s)) return -EIO;
    ext_put32(s+232,ino);
    if (j->v->checksummed) ext_put32(s+1020,ext_crc32c(UINT32_MAX,s,1020));
    if (overlay_write(&j->view,2,2,s)) return -EIO;
    j->v->orphan=ino;
    return 0;
}

static int orphan_inode(ext2_volume_t *v, uint32_t ino, ext2_inode_t *in)
{
    if (ino<v->sb.s_first_ino || ino>v->sb.s_inodes_count ||
        ext2_volume_inode(v,ino,in) || in->i_links_count || in->i_file_acl ||
        (in->i_mode&EXT2_S_IFMT)!=EXT2_S_IFREG ||
        (v->extents ? ext4_mutable(v,ino,in) : in->i_flags!=0)) return -EUCLEAN;
    uint32_t group=(ino-1)/v->sb.s_inodes_per_group, bit=(ino-1)%v->sb.s_inodes_per_group;
    uint8_t *map=ext2_volume_block(v,v->descs[group].bg_inode_bitmap);
    return map && (map[bit/8]&(1u<<(bit%8))) ? 0 : -EUCLEAN;
}

int journal_orphan(ext_journal_t *j, uint32_t ino, ext2_inode_t *in)
{
    if (!j->active || in->i_links_count || in->i_dtime ||
        (in->i_mode&EXT2_S_IFMT)!=EXT2_S_IFREG) return -EBUSY;
    in->i_dtime=j->v->orphan;
    if (ext2_volume_store(j->v,ino,in)) return -EIO;
    return set_orphan_head(j,ino);
}

int journal_reclaim(ext_journal_t *j, uint32_t ino)
{
    ext2_volume_t *v=j->v;
    ext2_inode_t prev={0}, in;
    uint32_t id=v->orphan, before=0;
    for (unsigned n=0; id && n<J_ORPHANS; n++) {
        if (orphan_inode(v,id,&in)) return -EUCLEAN;
        if (id==ino) {
            if (before) {
                prev.i_dtime=in.i_dtime;
                if (ext2_volume_store(v,before,&prev)) return -EIO;
            } else if (set_orphan_head(j,in.i_dtime)) return -EIO;
            in.i_dtime=0;
            if (ext2_volume_store(v,id,&in)) return -EIO;
            return ext2_volume_reclaim(v,id);
        }
        before=id;
        prev=in;
        id=in.i_dtime;
    }
    return -EUCLEAN;
}

static int recover_orphans(ext_journal_t *j)
{
    ext2_volume_t *v=j->v;
    uint32_t id=v->orphan;
    for (unsigned n=0;id;n++) {
        ext2_inode_t in;
        if (n>=J_ORPHANS || orphan_inode(v,id,&in)) return -EUCLEAN;
        id=in.i_dtime;
    }
    while (v->orphan) {
        int rc=journal_begin(j);
        if (rc) return rc;
        rc=journal_finish(j,journal_reclaim(j,v->orphan));
        if (rc) return rc;
    }
    return 0;
}

int journal_open(ext2_volume_t *v, ext_journal_t **out)
{
    if (!(v->sb.s_feature_compat & EXT_HAS_JOURNAL)) return v->writable ? -EROFS : 0;
    ext_journal_t *j=kva_alloc_pages(JOURNAL_PAGES);
    if (!j) return -ENOMEM;
    __builtin_memset(j,0,sizeof(*j));
    j->disk=v->dev;
    j->v=v;
    j->bs=v->block_size;
    j->sectors=j->bs/512;
    int rc=map_log(j);
    if (!j->v3) init_crc(j);
    j->limit=J_LIMIT;
    int recover=!!(v->sb.s_feature_incompat & EXT_NEEDS_RECOVERY);
    if (!rc && !recover && be(j->super+28)) rc=-EIO;
    if (!rc && recover) {
        if (!v->writable) rc=-EROFS;
        else if (!(rc=replay(j))) rc=ext_reload(v);
    }
    if (!rc && v->writable && v->extents) rc=ext4_bitmaps(v);
    if (rc || !v->writable) {
        journal_close(j);
        return rc;
    }
    /* A failed multi-page KVA allocation may need a TLB shootdown. Try
     * before taking the volume lock; write_blocks also works without it. */
    j->batch=kva_alloc_pages(J_BATCH_PAGES);
    /* Enable a native checksum mode on first publication, never on probe. */
    if (!j->v3 && !be(j->super+36)) {
        if (v->checksummed) {
            j->v3=1;
            set_be(j->super+40,be(j->super+40)|J_CSUM3|
                   ((v->sb.s_feature_incompat & EXT_64BIT) ? J_64BIT : 0));
            j->super[80]=4;
        } else set_be(j->super+36,1);
    }
    unsigned tags=(j->bs-28-(j->v3 ? 4 : 0))/(j->v3 ? 16 : 8);
    if (tags<j->limit) j->limit=tags;
    j->view=(blkdev_t){ .block_count=j->disk->block_count, .block_size=512,
                        .read=overlay_read, .write=overlay_write, .priv=j };
    __builtin_memcpy(j->view.name,j->disk->name,sizeof(j->view.name));
    v->dev=&j->view;
    j->count=0;
    if (v->orphan && (rc=recover_orphans(j))) {
        v->dev=j->disk;
        journal_close(j);
        return rc;
    }
    *out=j;
    return 0;
}

void journal_close(ext_journal_t *j)
{
    if (!j) return;
    for (unsigned i=0;i<J_LIMIT;i++) if (j->data[i]) kva_free_pages(j->data[i],1);
    if (j->batch) kva_free_pages(j->batch,J_BATCH_PAGES);
    if (j->log) kva_free_pages(j->log,(j->blocks+1023)/1024);
    kva_free_pages(j,JOURNAL_PAGES);
}

int journal_begin(ext_journal_t *j)
{
    if (j->failed || j->active) return -EIO;
    j->active=1;
    return 0;
}

static int abort_io(ext_journal_t *j)
{
    /* A cache hit would bypass overlay_io's failure check. Invalidate all
     * entries under the same lock as the failed commit, before any reader
     * can observe the unacknowledged namespace or data. */
    ext2_cache_reset(j->v);
    j->failed=1;
    return -EIO;
}

int journal_sync(ext_journal_t *j)
{
    if (j->failed || j->active) return -EIO;
    if (!be(j->super+28)) return blkdev_flush(j->disk);
    /* The start write may have reached disk even on error. Never allow
     * another transaction to reuse a window after uncertain retirement. */
    return retire_log(j) ? abort_io(j) : 0;
}

int journal_finish(ext_journal_t *j, int result)
{
    if (!j || !j->active) return result;
    ext2_volume_t *v=j->v;
    int rc=result<0 ? result : 0;
    if (!rc && v->extents) rc=ext4_summaries(v);
    if (!rc) rc=ext2_volume_sync(v);
    j->active=0;
    if (rc || j->overflow) {
        if (j->overflow) rc=j->overflow;
        j->count=j->overflow=0;
        if (ext_reload(v)) return abort_io(j);
        return rc;
    }
    /* A positive result is a byte count. Keep just the last such log
     * published until the next commit or explicit sync. Namespace changes,
     * reclaim and replay still retire the log before returning. */
    if (j->count && commit_tx(j,result>0)) return abort_io(j);
    j->count=0;
    return result;
}
