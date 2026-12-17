/* FAT32 data volumes. Caller holds the instance lock. Sector writes are
 * synchronous; after a failed metadata write do not certify the disk clean.
 * A directory slot is a physical id, so moving/deleting an open entry is
 * refused by the mount adapter. Root is id 2, outside the data region. */
#include "fat_volume.h"
#include "../include/aegis_errno.h"

#define FV_EOC 0x0ffffff8u
#define FV_MASK 0x0fffffffu
#define FV_CLEAN (1u << 27)
#define FV_DIR 0x10
#define FV_LONG 0x0f
#define FV_UNKNOWN UINT32_MAX

static uint16_t word(const uint8_t *p) { return p[0] | (uint16_t)p[1] << 8; }
static uint32_t dword(const uint8_t *p) { return word(p) | (uint32_t)word(p+2) << 16; }
static void put16(uint8_t *p, uint16_t x) { p[0] = x; p[1] = x >> 8; }
static void put32(uint8_t *p, uint32_t x) { put16(p,x); put16(p+2,x >> 16); }
static int cluster(const fat_volume_t *v, uint32_t c) { return c >= 2 && c-2 < v->clusters; }
static uint32_t sector_of(const fat_volume_t *v, uint32_t c) { return v->data + (c-2)*v->spc; }

static int read_sector(fat_volume_t *v, uint32_t lba, void *data)
{
    if (lba >= v->dev->block_count || v->dev->read(v->dev, lba, 1, data)) return -EIO;
    return 0;
}

static int write_sector(fat_volume_t *v, uint32_t lba, const void *data)
{
    if (v->failed || lba >= v->dev->block_count || !v->dev->write ||
        v->dev->write(v->dev, lba, 1, data)) {
        v->failed = 1;
        return -EIO;
    }
    return 0;
}

static int fat_value(fat_volume_t *v, uint32_t c, uint32_t *out)
{
    if (c != 1 && !cluster(v,c)) return -EIO;
    uint32_t lba = v->fat + c/128;
    if (v->cached != lba) {
        v->cached = 0;
        if (read_sector(v,lba,v->sector)) return -EIO;
        v->cached = lba;
    }
    *out = dword(v->sector + c%128*4) & FV_MASK;
    return 0;
}

static int set_value(fat_volume_t *v, uint32_t c, uint32_t val)
{
    uint32_t old;
    if (fat_value(v,c,&old)) return -EIO;
    uint8_t *p = v->sector + c%128*4;
    put32(p,(dword(p) & ~FV_MASK) | val);
    for (unsigned i=0; i<v->copies; i++)
        if (write_sector(v, v->cached + i*v->length, v->sector)) return -EIO;
    return 0;
}

int fv_state(fat_volume_t *v, int clean)
{
    uint32_t value;
    if (fat_value(v,1,&value)) return -EIO;
    return set_value(v,1,clean ? value | FV_CLEAN : value & ~FV_CLEAN);
}

static int valid_info(const uint8_t *b)
{
    return dword(b)==0x41615252 && dword(b+484)==0x61417272 && dword(b+508)==0xaa550000;
}

int fv_load(fat_volume_t *v, blkdev_t *dev)
{
    uint8_t b[512];
    *v = (fat_volume_t){ .dev = dev, .hint = 2, .free = FV_UNKNOWN };
    if (dev->block_size != 512 || !dev->read || read_sector(v,0,b)) return -ENODEV;
    v->spc = b[13];
    v->fat = word(b+14);
    v->copies = b[16];
    v->length = dword(b+36);
    v->root = dword(b+44);
    uint32_t total = dword(b+32);
    uint64_t data = v->fat + (uint64_t)v->copies * v->length;
    if (word(b+510)!=0xaa55 || word(b+11)!=512 || word(b+17) || word(b+22) ||
        !v->spc || (v->spc & (v->spc-1)) || v->spc > 128 ||
        !v->fat || !v->copies || v->copies > 2 || !v->length ||
        word(b+40) & 0x80 || word(b+42) || data >= total || total > dev->block_count)
        return -ENODEV;
    v->data = data;
    v->clusters = (total - v->data)/v->spc;
    if (v->clusters < 65525 || v->clusters > 0x0fffffee ||
        v->clusters+2 > (uint64_t)v->length*128 || !cluster(v,v->root)) return -EINVAL;
    uint32_t value;
    if (fat_value(v,1,&value) || (value & 0x0c000000) != 0x0c000000 ||
        fat_value(v,v->root,&value) || (!cluster(v,value) && value < FV_EOC)) return -EIO;
    uint32_t info = word(b+48), backup = word(b+50);
    if (info && info < v->fat && !read_sector(v,info,b) && valid_info(b)) {
        v->info = info;
        if (dword(b+488) <= v->clusters) v->free = dword(b+488);
        if (cluster(v,dword(b+492))) v->hint = dword(b+492);
        if (backup && backup+info < v->fat && !read_sector(v,backup+info,b) && valid_info(b))
            v->backup = backup+info;
    }
    return 0;
}

int fv_sync(fat_volume_t *v)
{
    if (v->failed) return -EIO;
    uint32_t sectors[] = {v->info, v->backup};
    for (unsigned i=0; i<2 && sectors[i]; i++) {
        uint8_t b[512];
        if (read_sector(v,sectors[i],b) || !valid_info(b)) return -EIO;
        put32(b+488,v->free);
        put32(b+492,v->hint);
        if (write_sector(v,sectors[i],b)) return -EIO;
    }
    return 0;
}

static int allocate(fat_volume_t *v, uint32_t *out)
{
    for (uint32_t i=0; i<v->clusters; i++) {
        uint32_t c = v->hint, value;
        if (++v->hint == v->clusters+2) v->hint = 2;
        if (fat_value(v,c,&value)) return -EIO;
        if (value) continue;
        const uint8_t zero[512] = {0};
        for (unsigned s=0; s<v->spc; s++)
            if (write_sector(v,sector_of(v,c)+s,zero)) return -EIO;
        if (set_value(v,c,FV_MASK)) return -EIO;
        if (v->free != FV_UNKNOWN) v->free = v->free ? v->free-1 : FV_UNKNOWN;
        *out = c;
        return 0;
    }
    return -ENOSPC;
}

static int release_chain(fat_volume_t *v, uint32_t c)
{
    if (!c) return 0;
    for (uint32_t i=0; i<v->clusters; i++) {
        uint32_t next;
        if (!cluster(v,c) || c == v->root || fat_value(v,c,&next) ||
            (next < FV_EOC && !cluster(v,next)) || set_value(v,c,0)) return -EIO;
        if (v->free != FV_UNKNOWN) v->free = v->free < v->clusters ? v->free+1 : FV_UNKNOWN;
        if (c < v->hint) v->hint = c;
        if (next >= FV_EOC) return 0;
        c = next;
    }
    return -EIO;
}

/* Follow exactly one link. End of chain and an I/O error are distinct:
 * extending on a failed read would orphan the rest of the file. */
static int advance(fat_volume_t *v, uint32_t *c, int grow)
{
    uint32_t next;
    if (!cluster(v,*c) || fat_value(v,*c,&next)) return -EIO;
    if (next >= FV_EOC) {
        if (!grow) return -ENOENT;
        int rc = allocate(v,&next);
        if (rc) return rc;
        if (set_value(v,*c,next)) return -EIO;
    }
    if (!cluster(v,next) || next == *c || next == v->root) return -EIO;
    *c = next;
    return 0;
}

static int slot_id(fat_volume_t *v, uint32_t parent, uint32_t slot, int grow, uint64_t *id)
{
    /* FAT directories are limited to 65536 32-byte entries. */
    if (slot >= 65536) return grow ? -ENOSPC : -ENOENT;
    uint32_t per = 16u*v->spc;
    if (!cluster(v,parent)) return -EIO;
    for (uint32_t i=0; i<slot/per; i++) {
        int rc = advance(v,&parent,grow);
        if (rc) return rc;
    }
    *id = (uint64_t)sector_of(v,parent)*16 + slot%per;
    return 0;
}

static int entry_io(fat_volume_t *v, uint64_t id, uint8_t *e, int write)
{
    uint8_t b[512];
    if (id/16 < v->data || id/16 > UINT32_MAX || read_sector(v,id/16,b)) return -EIO;
    if (!write) {
        __builtin_memcpy(e,b+id%16*32,32);
        return 0;
    }
    __builtin_memcpy(b+id%16*32,e,32);
    return write_sector(v,id/16,b);
}

static void point(uint8_t *e, uint32_t c, uint32_t size)
{
    put16(e+20,c>>16);
    put16(e+26,c);
    put32(e+28,size);
}

int fv_inode(fat_volume_t *v, uint64_t id, ext2_inode_t *in)
{
    *in = (ext2_inode_t){ .i_links_count = 1, .i_mode = EXT2_S_IFDIR | 0700 };
    if (id == EXT2_ROOT_INODE) { in->i_block[0] = v->root; return 0; }
    uint8_t e[32];
    if (entry_io(v,id,e,0) || !e[0] || e[0]==0xe5 || (e[11]&8)) return -EIO;
    if (!(e[11] & FV_DIR)) in->i_mode = EXT2_S_IFREG | 0600;
    if (e[11]&1) in->i_mode &= ~0200;
    in->i_size = dword(e+28);
    in->i_blocks = ((uint64_t)in->i_size + 511)/512;
    uint32_t c = ((uint32_t)word(e+20)<<16 | word(e+26)) & FV_MASK;
    if ((c || in->i_size || (e[11]&FV_DIR)) && (!cluster(v,c) || c == v->root)) return -EIO;
    in->i_block[0] = c;
    return 0;
}

int fv_read(fat_volume_t *v, const ext2_inode_t *in, void *buf, uint64_t off, uint32_t n)
{
    if (off >= in->i_size || !n) return 0;
    if (n > in->i_size-off) n = in->i_size-off;
    uint32_t c = in->i_block[0], bytes = 512u*v->spc, done = 0;
    if (!cluster(v,c) || off/bytes >= v->clusters) return -EIO;
    for (unsigned i=0; i<off/bytes; i++) if (advance(v,&c,0)) return -EIO;
    while (done < n) {
        uint8_t b[512];
        uint32_t pos = (off+done)%bytes, len = 512-pos%512;
        if (done && !pos && advance(v,&c,0)) return -EIO;
        if (len > n-done) len = n-done;
        if (read_sector(v,sector_of(v,c)+pos/512,b)) return -EIO;
        __builtin_memcpy((uint8_t *)buf+done,b+pos%512,len);
        done += len;
    }
    return done;
}

int fv_truncate(fat_volume_t *v, uint64_t id)
{
    ext2_inode_t in;
    uint8_t e[32];
    if (fv_inode(v,id,&in) || entry_io(v,id,e,0)) return -EIO;
    point(e,0,0);
    if (entry_io(v,id,e,1)) return -EIO;
    return release_chain(v,in.i_block[0]);
}

int fv_write(fat_volume_t *v, uint64_t id, const void *buf, uint64_t off, uint32_t n)
{
    if (!n) return 0;
    if (off > UINT32_MAX || n > UINT32_MAX-off) return -EFBIG;
    ext2_inode_t in;
    uint8_t e[32];
    if (fv_inode(v,id,&in) || entry_io(v,id,e,0)) return -EIO;
    uint32_t bytes = 512u*v->spc, first = in.i_block[0], c = first;
    uint32_t start = off > in.i_size ? in.i_size : off;
    if (off+n > (uint64_t)v->clusters*bytes) return -ENOSPC;
    /* Reserve a detached extension before linking it. A disk-full sparse
     * write must not leave unreachable clusters or a chain past EOF. */
    uint32_t have = in.i_size ? 1+(in.i_size-1)/bytes : !!first;
    uint32_t need = 1+(off+n-1)/bytes, extra = 0, last = 0;
    for (uint32_t i=have; i<need; i++) {
        uint32_t fresh;
        int rc = allocate(v,&fresh);
        if (rc) return release_chain(v,extra) ? -EIO : rc;
        if (last && set_value(v,last,fresh)) return -EIO;
        if (!extra) extra = fresh;
        last = fresh;
    }
    if (extra && first) {
        uint32_t end = first, value;
        for (unsigned i=1; i<have; i++) if (advance(v,&end,0)) goto bad_chain;
        if (fat_value(v,end,&value) || value < FV_EOC) goto bad_chain;
        if (set_value(v,end,extra)) return -EIO;
    } else if (!first) c = first = extra;
    for (unsigned i=0; i<start/bytes; i++) if (advance(v,&c,0)) return -EIO;
    for (uint64_t at=start; at<off+n;) {
        uint8_t b[512];
        uint32_t pos = at%bytes, len = 512-pos%512;
        if (at != start && !pos && advance(v,&c,0)) return -EIO;
        uint32_t lba = sector_of(v,c)+pos/512;
        if (len > off+n-at) len = off+n-at;
        if (len < 512 && read_sector(v,lba,b)) return -EIO;
        uint32_t gap = at >= off ? 0 : off-at < len ? off-at : len;
        __builtin_memset(b+pos%512,0,gap);
        if (gap < len) __builtin_memcpy(b+pos%512+gap,(const uint8_t *)buf+(at+gap-off),len-gap);
        if (write_sector(v,lba,b)) return -EIO;
        at += len;
    }
    point(e,first,off+n > in.i_size ? off+n : in.i_size);
    return entry_io(v,id,e,1) ? -EIO : (int)n;
bad_chain:
    release_chain(v,extra);
    return -EIO;
}

static uint8_t uppercase(uint8_t c) { return c >= 'a' && c <= 'z' ? c-32 : c; }
int fv_equal(const char *a, const char *b)
{
    while (*a && uppercase(*a) == uppercase(*b)) { a++; b++; }
    return uppercase(*a) == uppercase(*b);
}

static uint8_t checksum83(const uint8_t *e)
{
    uint8_t sum = 0;
    for (int i=0; i<11; i++) sum = ((sum>>1) | (sum<<7)) + e[i];
    return sum;
}
static const uint8_t offsets[13] = {1,3,5,7,9,14,16,18,20,22,24,28,30};

int fv_next(fat_volume_t *v, const ext2_inode_t *dir, uint32_t *pos,
            char *name, uint8_t *type, uint64_t *id)
{
    int seq = -1, sum = 0;
    char longname[256] = {0};
    for (;;) {
        uint8_t e[32];
        int rc = slot_id(v,dir->i_block[0],*pos,0,id);
        if (rc) return rc;
        if (entry_io(v,*id,e,0)) return -EIO;
        if (!e[0]) return -ENOENT;
        (*pos)++;
        if (e[0]==0xe5) { seq = -1; continue; }
        if (e[11]==FV_LONG) {
            if (e[0]&64) {
                seq = e[0]&31;
                sum = e[13];
                __builtin_memset(longname,0,sizeof(longname));
            }
            if (seq<1 || seq>20 || seq!=(e[0]&31) || sum!=e[13]) { seq=-1; continue; }
            --seq;
            for (int k=0;k<13;k++) {
                uint16_t ch = word(e+offsets[k]);
                if (!ch || ch==0xffff) break;
                if (ch<32 || ch>126 || ch=='/' || ch=='\\' || seq*13+k>=255) {
                    seq=-1;
                    break;
                }
                longname[seq*13+k] = ch;
            }
            continue;
        }
        if (e[11]&8) { seq=-1; continue; }
        if (seq==0 && sum==checksum83(e) && *longname) {
            __builtin_memcpy(name,longname,256);
        } else {
            unsigned len=0;
            for (int k=0;k<11;k++) {
                if (e[k]==' ') continue;
                if (e[k]<' ' || e[k]=='/' || e[k]=='\\') return -EIO;
                if (k==8) name[len++]='.';
                name[len++]=e[k];
            }
            if (!len) return -EIO;
            name[len]=0;
        }
        *type = e[11]&FV_DIR ? 4 : 8;
        return 0;
    }
}

/* Generate a unique short alias from the physical slot, checking existing
 * aliases too. Always emit an LFN so mixed case survives a cold reopen. */
static int insert(fat_volume_t *v, uint32_t parent, const char *name, uint8_t *e, uint64_t *id)
{
    unsigned len=0;
    for (; name[len]; len++) {
        uint8_t c = name[len];
        if (len==255 || c<32 || c>126) return -EOPNOTSUPP;
        for (const char *bad="\"*/:<>?\\|"; *bad; bad++) if (c==*bad) return -EINVAL;
    }
    if (!len || name[len-1]==' ' || name[len-1]=='.') return -EINVAL;
    unsigned n=(len+12)/13, run=0, slot=0;
    int end=0;
    while (run<n+1) {
        uint8_t old[32];
        int rc=slot_id(v,parent,slot,1,id);
        if (rc) return rc;
        if (entry_io(v,*id,old,0)) return -EIO;
        if (!old[0]) end=1;
        run = end || old[0]==0xe5 ? run+1 : 0;
        slot++;
    }
    unsigned start=slot-run;
    __builtin_memcpy(e,"LR000000   ",11);
    e[12]=0;
    for (unsigned attempt=0;;attempt++) {
        if (attempt>=256) return -ENOSPC;
        unsigned alias=(start<<8)+attempt;
        for (int k=7;k>=2;k--,alias>>=4) e[k]="0123456789ABCDEF"[alias&15];
        int conflict=0;
        for (unsigned i=0;i<65536;i++) {
            uint8_t old[32];
            int rc=slot_id(v,parent,i,0,id);
            if (rc==-ENOENT) break;
            if (rc || entry_io(v,*id,old,0)) return -EIO;
            if (!old[0]) break;
            if (!__builtin_memcmp(e,old,11)) { conflict=1; break; }
        }
        if (!conflict) break;
    }
    if (end) {
        uint8_t zero[32]={0};
        int rc=slot_id(v,parent,slot,0,id);
        if (rc!=-ENOENT && (rc || entry_io(v,*id,zero,1))) return -EIO;
    }
    for (unsigned i=0; i<=n; i++) {
        if (slot_id(v,parent,start+i,0,id)) return -EIO;
        if (i==n) return entry_io(v,*id,e,1);
        uint8_t frag[32]={0};
        frag[0]=(n-i) | (i ? 0 : 64);
        frag[11]=FV_LONG;
        frag[13]=checksum83(e);
        for (unsigned k=0;k<13;k++) {
            unsigned j=13*(n-i-1)+k;
            put16(frag+offsets[k], j<len ? (uint8_t)name[j] : j==len ? 0 : 0xffff);
        }
        if (entry_io(v,*id,frag,1)) return -EIO;
    }
    return -EIO;
}

int fv_create(fat_volume_t *v, uint32_t parent, const char *name, int dir, uint64_t *id)
{
    uint8_t e[32]={0};
    uint32_t first=0;
    if (dir) {
        int rc=allocate(v,&first);
        if (rc) return rc;
        uint8_t dots[512]={0};
        __builtin_memcpy(dots,".          ",11);
        __builtin_memcpy(dots+32,"..         ",11);
        dots[11]=dots[43]=FV_DIR;
        point(dots,first,0);
        point(dots+32,parent==v->root ? 0 : parent,0);
        if (write_sector(v,sector_of(v,first),dots)) return -EIO;
    }
    e[11]=dir ? FV_DIR : 32;
    point(e,first,0);
    int rc=insert(v,parent,name,e,id);
    if (rc && first && release_chain(v,first)) return -EIO;
    return rc;
}

static int erase(fat_volume_t *v, uint32_t parent, uint64_t id)
{
    uint64_t slot;
    uint8_t e[32];
    unsigned start=0;
    for (unsigned i=0;;i++) {
        if (slot_id(v,parent,i,0,&slot) || entry_io(v,slot,e,0) || !e[0]) return -EIO;
        if (slot==id) {
            for (unsigned k=start;k<=i;k++) {
                if (slot_id(v,parent,k,0,&slot) || entry_io(v,slot,e,0)) return -EIO;
                e[0]=0xe5;
                if (entry_io(v,slot,e,1)) return -EIO;
            }
            return 0;
        }
        if (e[11]!=FV_LONG || e[0]==0xe5) start=i+1;
    }
}

int fv_remove(fat_volume_t *v, uint32_t parent, uint64_t id)
{
    ext2_inode_t in;
    if (fv_inode(v,id,&in) || erase(v,parent,id)) return -EIO;
    return release_chain(v,in.i_block[0]);
}

int fv_rename(fat_volume_t *v, uint32_t parent, uint64_t id, uint32_t dest,
              const char *name, uint64_t replace)
{
    uint8_t e[32];
    if (entry_io(v,id,e,0)) return -EIO;
    uint32_t old=0;
    if (replace) {
        uint8_t target[32];
        ext2_inode_t in;
        if (fv_inode(v,replace,&in) || entry_io(v,replace,target,0)) return -EIO;
        old=in.i_block[0];
        __builtin_memcpy(target+13,e+13,19);
        if (entry_io(v,replace,target,1)) return -EIO;
    } else {
        uint64_t created;
        int rc=insert(v,dest,name,e,&created);
        if (rc) return rc;
    }
    if (erase(v,parent,id)) return -EIO;
    return release_chain(v,old);
}
