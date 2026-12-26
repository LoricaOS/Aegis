/* exFAT data volumes (revision 1.0). Sector writes are synchronous, not
 * journaled. Never certify clean after a failed metadata write. Directory
 * identities encode the starting cluster and slot, not an assumed linear
 * byte range across potentially fragmented directory clusters. */
#include "exfat.h"
#include "fat_disk.h"
#include "kva.h"
#include "../include/aegis_errno.h"

#define XF_ROOT 2u
#define XF_DIR 0x10u
#define XF_LINEAR 2u
#define XF_END UINT32_MAX
#define XF_SLOTS 19u
#define XF_DIR_LIMIT (256u*1024*1024/32)

typedef struct {
    uint8_t e[XF_SLOTS][32];
    uint64_t id;
} entry_set_t;

static uint16_t x16(const uint8_t *p) { return p[0] | (uint16_t)p[1]<<8; }
static uint32_t x32(const uint8_t *p) { return x16(p) | (uint32_t)x16(p+2)<<16; }
static uint64_t x64(const uint8_t *p) { return x32(p) | (uint64_t)x32(p+4)<<32; }
static void xput16(uint8_t *p, uint16_t x) { p[0]=x; p[1]=x>>8; }
static void xput32(uint8_t *p, uint32_t x) { xput16(p,x); xput16(p+2,x>>16); }
static void xput64(uint8_t *p, uint64_t x) { xput32(p,x); xput32(p+4,x>>32); }
static uint32_t rotate32(uint32_t s,uint8_t c) { return ((s>>1)|(s<<31))+c; }
static uint16_t rotate16(uint16_t s,uint8_t c) { return ((s>>1)|((uint32_t)s<<15))+c; }
static uint64_t bytes_per(const exfat_t *v) { return (uint64_t)v->spc*512; }
static uint32_t needed(const exfat_t *v,uint64_t n) { return n ? 1+(n-1)/bytes_per(v) : 0; }
static int valid(const exfat_t *v,uint32_t c) { return c>=2 && c-2<v->clusters; }
static uint64_t lba_of(const exfat_t *v,uint32_t c) { return v->heap+(uint64_t)(c-2)*v->spc; }

/* UTC, 1980-01-01 through 2107-12-31. A clock not set yet must still
 * produce a real calendar date, not a zero month and day. */
void arch_clock_gettime(uint64_t *sec, uint64_t *nsec);

static void xf_timestamp(uint8_t *e, int create)
{
    static const uint8_t lengths[]={31,28,31,30,31,30,31,31,30,31,30,31};
    uint64_t sec,ns;
    arch_clock_gettime(&sec,&ns);
    if (sec<315532800 || sec>=4354819200ULL) sec=315532800;
    unsigned days=(sec-315532800)/86400, year=1980, month=0;
    for (;;) {
        unsigned n=365+(year%4==0 && year!=2100);
        if (days<n) break;
        days-=n;
        year++;
    }
    for (;month<11;month++) {
        unsigned n=lengths[month]+(month==1 && year%4==0 && year!=2100);
        if (days<n) break;
        days-=n;
    }
    uint16_t date=((year-1980)<<9)|((month+1)<<5)|(days+1);
    uint16_t time=(sec/3600%24<<11)|(sec/60%60<<5)|(sec%60/2);
    xput16(e+12,time);
    xput16(e+14,date);
    e[21]=(sec%2)*100+ns/10000000;
    __builtin_memcpy(e+16,e+12,4);
    e[23]=e[24]=0x80;
    if (create) {
        __builtin_memcpy(e+8,e+12,4);
        e[20]=e[21];
        e[22]=0x80;
    }
}

/* The high bit validates a signed seven-bit offset in quarter hours.
 * Aegis uses UTC as local time when the offset is unknown. */
static uint32_t xf_time_unix(const uint8_t *stamp,uint8_t increment,uint8_t offset)
{
    int quarters=0;
    if (offset&0x80) quarters=(offset&0x3f)-(offset&0x40);
    return fat_time_unix(x16(stamp+2),x16(stamp),increment/100-quarters*900);
}

static int sector(exfat_t *v,uint64_t lba,uint8_t *b,int write)
{
    if (v->failed || lba>=v->dev->block_count) return -EIO;
    if (!write) return v->dev->read(v->dev,lba,1,b) ? -EIO : 0;
    if (v->dev->write && !v->dev->write(v->dev,lba,1,b)) return 0;
    v->failed=1;
    return -EIO;
}

static int chain(exfat_t *v,uint32_t c,uint32_t *next,int write)
{
    uint8_t b[512];
    uint64_t lba=(uint64_t)v->fat+c/128;
    if (!valid(v,c) || sector(v,lba,b,0)) return -EIO;
    if (write) {
        xput32(b+c%128*4,*next);
        return sector(v,lba,b,1);
    }
    *next=x32(b+c%128*4);
    return *next==XF_END || valid(v,*next) ? 0 : -EIO;
}

static int system_cluster(exfat_t *v,uint32_t c)
{
    return c==v->root || (c>=v->bitmap && c-v->bitmap<needed(v,((uint64_t)v->clusters+7)/8)) ||
           (c>=v->upcase && c-v->upcase<v->upcase_clusters);
}

/* -1 tests a bit; 0 and 1 release and reserve respectively. */
static int bit(exfat_t *v,uint32_t c,int change)
{
    if (!valid(v,c)) return -EIO;
    uint32_t page=(c-2)/4096;
    uint64_t lba=lba_of(v,v->bitmap)+page;
    if (page!=v->bitmap_lba) {
        v->bitmap_lba=UINT32_MAX;
        if (sector(v,lba,v->map,0)) return -EIO;
        v->bitmap_lba=page;
    }
    uint8_t *p=v->map+(c-2)/8%512, mask=1u<<((c-2)%8);
    if (change<0) return !!(*p & mask);
    if (system_cluster(v,c) || !!(*p & mask)==change) return -EIO;
    *p ^= mask;
    if (sector(v,lba,v->map,1)) return -EIO;
    if (change) v->free--;
    else { v->free++; if (c<v->hint) v->hint=c; }
    return 0;
}

static int boot(exfat_t *v,unsigned start,uint8_t *first)
{
    uint8_t b[512];
    uint32_t sum=0;
    for (unsigned i=0; i<11; i++) {
        if (sector(v,start+i,b,0)) return -EIO;
        if (!i) __builtin_memcpy(first,b,512);
        for (unsigned k=0; k<512; k++)
            if (i || (k!=106 && k!=107 && k!=112)) sum=rotate32(sum,b[k]);
    }
    if (sector(v,start+11,b,0)) return -EIO;
    for (unsigned i=0; i<512; i+=4) if (x32(b+i)!=sum) return -EIO;
    return 0;
}

int xf_state(exfat_t *v,int clean)
{
    uint8_t b[512];
    if (sector(v,0,b,0)) return -EIO;
    if (clean) b[106]&=~2u;
    else b[106]|=2;
    b[112]=(uint64_t)(v->clusters-v->free)*100/v->clusters;
    return sector(v,0,b,1);
}

/* Bitmap and upcase system files must have consecutive FAT chains in
 * this implementation. Refuse fragmented tables instead of indexing them
 * as contiguous storage. */
static int system_file(exfat_t *v,uint32_t first,uint64_t size)
{
    if (!size || size>bytes_per(v)*v->clusters || !valid(v,first)) return -EIO;
    unsigned n=needed(v,size);
    if (n>v->clusters-(first-2)) return -EIO;
    for (unsigned i=0; i<n; i++) {
        uint32_t c=first+i,next;
        if (c==v->root || chain(v,c,&next,0) || next!=(i+1<n ? c+1 : XF_END)) return -EIO;
    }
    return 0;
}

void xf_drop(exfat_t *v)
{
    if (v->upper) kva_free_pages(v->upper,32);
    v->upper=0;
}

/* exFAT carries its own upper-case mapping. Expand identity runs once;
 * comparisons and NameHash must use exactly the same table. */
static int upcase_table(exfat_t *v,unsigned bytes,uint32_t check)
{
    if (bytes&1) return -EIO;
    v->upper=kva_alloc_pages(32);
    if (!v->upper) return -ENOMEM;
    uint8_t b[512];
    uint32_t sum=0,n=0;
    int run=0;
    for (unsigned i=0;i<bytes;i+=2) {
        if (!(i%512) && sector(v,lba_of(v,v->upcase)+i/512,b,0)) return -EIO;
        uint16_t u=x16(b+i%512);
        sum=rotate32(rotate32(sum,u),u>>8);
        if (n>=65536) return -EIO;
        if (run) {
            if (!u || n+u>65536) return -EIO;
            while (u--) { v->upper[n]=n; n++; }
            run=0;
        } else if (u==65535 && n!=65535) run=1;
        else v->upper[n++]=u;
    }
    return !run && n==65536 && check==sum ? 0 : -EIO;
}

int xf_load(exfat_t *v,blkdev_t *dev)
{
    *v=(exfat_t){ .dev=dev, .hint=2, .bitmap_lba=UINT32_MAX };
    uint8_t b[512], backup[512];
    if (!dev->read || dev->block_size!=512 || dev->block_count<24) return -ENODEV;
    if (boot(v,0,b) || boot(v,12,backup) || __builtin_memcmp(b,backup,106) ||
        __builtin_memcmp(b+108,backup+108,4)) return -EIO;
    if (__builtin_memcmp(b+3,"EXFAT   ",8) || x16(b+510)!=0xaa55 || x16(b+104)!=256 ||
        x16(b+106) || b[108]!=9 || b[109]>16 || b[110]!=1) return -EOPNOTSUPP;
    uint64_t total=x64(b+72);
    v->fat=x32(b+80);
    v->heap=x32(b+88);
    v->clusters=x32(b+92);
    v->root=x32(b+96);
    v->spc=1u<<b[109];
    if (total>dev->block_count || v->fat<24 || v->heap>=total ||
        (uint64_t)v->fat+x32(b+84)>v->heap || (uint64_t)x32(b+84)*128<v->clusters+2ULL ||
        v->clusters>0xfffffff5 || v->clusters>(total-v->heap)/v->spc ||
        !valid(v,v->root)) return -EINVAL;
    uint64_t bitmap_size=0, upcase_size=0;
    uint32_t check=0;
    for (unsigned i=0; i<v->spc && (!bitmap_size || !upcase_size); i++) {
        if (sector(v,lba_of(v,v->root)+i,b,0)) return -EIO;
        for (unsigned k=0; k<512; k+=32) {
            uint8_t *e=b+k;
            if (!*e) break;
            if (*e==0x81) {
                if (bitmap_size || e[1]) return -EIO;
                v->bitmap=x32(e+20);
                bitmap_size=x64(e+24);
            } else if (*e==0x82) {
                if (upcase_size) return -EIO;
                v->upcase=x32(e+20);
                upcase_size=x64(e+24);
                check=x32(e+4);
            }
        }
    }
    if (bitmap_size!=((uint64_t)v->clusters+7)/8 || upcase_size>131072 ||
        system_file(v,v->bitmap,bitmap_size) || system_file(v,v->upcase,upcase_size)) return -EIO;
    v->upcase_clusters=needed(v,upcase_size);
    if (v->bitmap<v->upcase+v->upcase_clusters && v->upcase<v->bitmap+needed(v,bitmap_size))
        return -EIO;
    for (uint32_t i=0; i<bitmap_size; i++) {
        if (!(i%512) && sector(v,lba_of(v,v->bitmap)+i/512,b,0)) return -EIO;
        for (unsigned k=0;k<8 && (uint64_t)i*8+k<v->clusters;k++)
            if (!(b[i%512]&(1u<<k))) {
                if (system_cluster(v,2+i*8+k)) return -EIO;
                v->free++;
            }
    }
    return upcase_table(v,upcase_size,check);
}

/* Each stream records first cluster, NoFatChain flag and valid length in
 * otherwise unused words of the VFS inode. i_dir_acl is the high size. */
static uint64_t stream_size(const ext2_inode_t *in)
{ return ((uint64_t)in->i_dir_acl<<32) | in->i_size; }

static int walk(exfat_t *v,uint32_t first,int linear,uint32_t index,uint32_t *out)
{
    if (!valid(v,first) || index>=v->clusters) return -EIO;
    uint32_t c=first;
    if (linear) {
        if (index>=v->clusters-(first-2)) return -EIO;
        c+=index;
    } else {
        for (uint32_t i=0; i<index; i++) {
            uint32_t prev=c;
            if (chain(v,c,&c,0) || prev==c) return -EIO;
            if (c==XF_END) return -ENOENT;
            if (system_cluster(v,c)) return -EIO;
        }
    }
    if ((system_cluster(v,c) && !(first==v->root && !index)) || bit(v,c,-1)!=1) return -EIO;
    *out=c;
    return 0;
}

static uint64_t slot_key(const ext2_inode_t *dir,uint32_t slot)
{
    return (uint64_t)dir->i_block[0]<<32 | ((dir->i_flags&XF_LINEAR) ? 1u<<31 : 0) | slot;
}

static int slot_io(exfat_t *v,uint64_t id,uint8_t *e,int write)
{
    uint32_t slot=(uint32_t)id&0x7fffffff, per=16*v->spc, c;
    if (slot>=XF_DIR_LIMIT) return -EFBIG;
    int rc=walk(v,id>>32,id&(1u<<31),slot/per,&c);
    if (rc) return rc;
    uint64_t lba=lba_of(v,c)+slot%per/16;
    uint8_t b[512];
    if (sector(v,lba,b,0)) return -EIO;
    if (!write) { __builtin_memcpy(e,b+slot%16*32,32); return 0; }
    __builtin_memcpy(b+slot%16*32,e,32);
    return sector(v,lba,b,1);
}

static uint16_t set_sum(const entry_set_t *set)
{
    uint16_t sum=0;
    for (unsigned i=0; i<=set->e[0][1]; i++)
        for (unsigned k=0; k<32; k++)
            if (i || (k!=2 && k!=3)) sum=rotate16(sum,set->e[i][k]);
    return sum;
}

static int load_set(exfat_t *v,uint64_t id,entry_set_t *set)
{
    set->id=id;
    uint8_t *e=set->e[0], *s=set->e[1];
    if (slot_io(v,id,e,0) || e[0]!=0x85 || e[1]<2 || e[1]>=XF_SLOTS) return -EIO;
    for (unsigned i=1; i<=e[1]; i++)
        if (slot_io(v,id+i,set->e[i],0) || set->e[i][0]!=(i==1 ? 0xc0 : 0xc1)) return -EIO;
    uint64_t size=x64(s+24);
    uint32_t first=x32(s+20);
    if (set_sum(set)!=x16(e+2) || !s[3] || e[1]!=1+(s[3]+14)/15 ||
        (s[1]&~XF_LINEAR)!=1 || x64(s+8)>size || size>bytes_per(v)*v->clusters ||
        (size ? (!valid(v,first) || system_cluster(v,first)) : first!=0) ||
        ((s[1]&XF_LINEAR) && size && needed(v,size)>v->clusters-(first-2)) ||
        ((e[4]&XF_DIR) && (!size || size%bytes_per(v) || size>XF_DIR_LIMIT*32u))) return -EIO;
    return 0;
}

static int save_set(exfat_t *v,entry_set_t *set)
{
    xput16(set->e[0]+2,set_sum(set));
    /* Publish the primary entry last. */
    for (int i=set->e[0][1]; i>=0; i--)
        if (slot_io(v,set->id+i,set->e[i],1)) return -EIO;
    return 0;
}

int xf_inode(exfat_t *v,uint64_t id,ext2_inode_t *in)
{
    *in=(ext2_inode_t){ .i_links_count=1, .i_mode=EXT2_S_IFDIR|0700 };
    if (id==XF_ROOT) { in->i_block[0]=v->root; return 0; }
    entry_set_t set;
    int rc=load_set(v,id,&set);
    if (rc) return rc;
    uint8_t *e=set.e[0], *s=set.e[1];
    if (!(e[4]&XF_DIR)) in->i_mode=EXT2_S_IFREG|0600;
    if (e[4]&1) in->i_mode &= ~0200;
    /* Like FAT32, use mtime for ctime as there is no change timestamp. */
    in->i_ctime=in->i_mtime=xf_time_unix(e+12,e[21],e[23]);
    in->i_atime=xf_time_unix(e+16,0,e[24]);
    in->i_flags=s[1];
    in->i_block[0]=x32(s+20);
    in->i_block[1]=x32(s+8);
    in->i_block[2]=x32(s+12);
    in->i_size=x32(s+24);
    in->i_dir_acl=x32(s+28);
    return 0;
}

static int unicode_name(const char *name,uint16_t *units)
{
    const uint8_t *p=(const uint8_t *)name;
    unsigned len=0;
    while (*p) {
        uint32_t c=*p++, min=0;
        unsigned more=0;
        if (c>=0xf0 && c<=0xf4) { more=3; min=65536; c&=7; }
        else if (c>=0xe0 && c<0xf0) { more=2; min=2048; c&=15; }
        else if (c>=0xc2 && c<0xe0) { more=1; min=128; c&=31; }
        else if (c>=128) return -EINVAL;
        while (more--) {
            if ((*p&192)!=128) return -EINVAL;
            c=(c<<6)|(*p++&63);
        }
        if (c<min || c<32 || c>0x10ffff || (c>=0xd800 && c<=0xdfff)) return -EINVAL;
        for (const char *bad="\"*/:<>?\\|";*bad;bad++) if (c==(uint8_t)*bad) return -EINVAL;
        if (len+(c>=65536 ? 2 : 1)>255) return -ENAMETOOLONG;
        if (c>=65536) {
            c-=65536;
            units[len++]=0xd800+(c>>10);
            c=0xdc00+(c&1023);
        }
        units[len++]=c;
    }
    return len ? (int)len : -EINVAL;
}

int xf_equal(const exfat_t *v,const char *a,const char *b)
{
    uint16_t x[255],y[255];
    int n=unicode_name(a,x);
    if (n<0 || n!=unicode_name(b,y)) return 0;
    for (int i=0;i<n;i++) if (v->upper[x[i]]!=v->upper[y[i]]) return 0;
    return 1;
}

static uint16_t name_hash(const exfat_t *v,const uint16_t *name,unsigned len)
{
    uint16_t hash=0;
    for (unsigned i=0; i<len; i++) {
        uint16_t c=v->upper[name[i]];
        hash=rotate16(rotate16(hash,c),c>>8);
    }
    return hash;
}

int xf_next(exfat_t *v,const ext2_inode_t *dir,uint32_t *pos,char *name,
            uint8_t *type,uint64_t *id)
{
    uint32_t limit=dir->i_block[0]==v->root ? XF_DIR_LIMIT : stream_size(dir)/32;
    while (*pos<limit) {
        uint8_t e[32];
        *id=slot_key(dir,(*pos)++);
        int rc=slot_io(v,*id,e,0);
        if (rc) return rc;
        if (!e[0]) return -ENOENT;
        if (!(e[0]&128) || e[0]==0x81 || e[0]==0x82 || e[0]==0x83) continue;
        if (e[0]!=0x85 || e[1]>limit-*pos) return -EOPNOTSUPP;
        entry_set_t set;
        if (load_set(v,*id,&set)) return -EIO;
        unsigned n=set.e[1][3], bytes=0;
        uint16_t units[255];
        for (unsigned i=0;i<n;i++) units[i]=x16(set.e[2+i/15]+2+i%15*2);
        if (name_hash(v,units,n)!=x16(set.e[1]+4)) return -EIO;
        for (unsigned i=0;i<n;i++) {
            uint32_t c=units[i];
            if (c<32 || c=='/' || c=='\\') return -EIO;
            if (c>=0xd800 && c<=0xdfff) {
                if (c>=0xdc00 || ++i==n || (units[i]&0xfc00)!=0xdc00) return -EIO;
                c=0x10000+((c-0xd800)<<10)+(units[i]&1023);
            }
            unsigned width=c<128 ? 1 : c<2048 ? 2 : c<65536 ? 3 : 4;
            if (bytes+width>255) return -ENAMETOOLONG;
            for (unsigned k=width-1;k;k--) {
                name[bytes+k]=128|(c&63);
                c>>=6;
            }
            name[bytes]=c|(width==1 ? 0 : width==2 ? 192 : width==3 ? 224 : 240);
            bytes+=width;
        }
        name[bytes]=0;
        *pos+=e[1];
        *type=(e[4]&XF_DIR)?4:8;
        return 0;
    }
    return -ENOENT;
}

int xf_read(exfat_t *v,const ext2_inode_t *in,void *buf,uint64_t off,uint32_t len)
{
    uint64_t size=stream_size(in), initialized=in->i_block[1]|((uint64_t)in->i_block[2]<<32);
    if (off>=size) return 0;
    if (len>size-off) len=size-off;
    uint32_t done=0;
    while (done<len) {
        uint64_t at=off+done;
        if (at>=initialized) {
            __builtin_memset((uint8_t *)buf+done,0,len-done);
            break;
        }
        uint32_t c, n=512-at%512;
        if (n>len-done) n=len-done;
        if (n>initialized-at) n=initialized-at;
        uint8_t b[512];
        if (walk(v,in->i_block[0],in->i_flags&XF_LINEAR,at/bytes_per(v),&c) ||
            sector(v,lba_of(v,c)+at/512%v->spc,b,0)) return -EIO;
        __builtin_memcpy((uint8_t *)buf+done,b+at%512,n);
        done+=n;
    }
    return len;
}

/* Allocate a consecutive run. NoFatChain permits even a very large file
 * to be addressed without a walk from its first cluster on every read. */
static int reserve_run(exfat_t *v,uint32_t first,uint32_t n,uint32_t *out)
{
    if (!n || n>v->free) return -ENOSPC;
    uint32_t c=first ? first : v->hint, run=0;
    for (uint64_t i=0; i<(first ? n : (uint64_t)v->clusters+n-1); i++,c++) {
        if (!valid(v,c)) {
            if (first) return -ENOSPC;
            c=2;
            run=0;
        }
        int used=bit(v,c,-1);
        if (used<0) return used;
        if (used) { if (first) return -ENOSPC; run=0; continue; }
        if (++run!=n) continue;
        *out=c-n+1;
        for (uint32_t k=0;k<n;k++) if (bit(v,*out+k,1)) return -EIO;
        v->hint=c+1;
        return 0;
    }
    return -ENOSPC;
}

static int release_stream(exfat_t *v,const uint8_t *s)
{
    uint32_t c=x32(s+20), n=needed(v,x64(s+24));
    for (unsigned i=0; i<n; i++) {
        uint32_t next=c+1;
        if (!valid(v,c) || system_cluster(v,c)) return -EIO;
        if (!(s[1]&XF_LINEAR)) {
            uint32_t zero=0;
            if (chain(v,c,&next,0) || (i+1==n)!=(next==XF_END) || chain(v,c,&zero,1)) return -EIO;
        }
        if (bit(v,c,0)) return -EIO;
        c=next;
    }
    return 0;
}

/* Preserve a contiguous stream when possible. Otherwise materialize its
 * old run in the FAT before linking new clusters. The directory entry
 * continues to advertise NoFatChain until the caller publishes the set. */
static int extend_stream(exfat_t *v,uint8_t *s,uint32_t have,uint32_t need,int clear)
{
    if (need<=have) return 0;
    if (need-have>v->free) return -ENOSPC;
    uint32_t first=x32(s+20), added=0, last=0;
    int linear=!!(s[1]&XF_LINEAR);
    if (!have || linear) {
        int rc=reserve_run(v,have ? first+have : 0,need-have,&added);
        if (!rc) {
            if (!have) xput32(s+20,added);
            s[1]=1|XF_LINEAR;
            if (clear) {
                uint8_t zero[512]={0};
                for (uint64_t i=0;i<(uint64_t)(need-have)*v->spc;i++)
                    if (sector(v,lba_of(v,added)+i,zero,1)) return -EIO;
            }
            return 0;
        }
        if (rc!=-ENOSPC) return rc;
    }
    if (have && linear) {
        for (unsigned i=0;i<have;i++) {
            uint32_t c=first+i,next=i+1==have ? XF_END : c+1;
            if (system_cluster(v,c) || bit(v,c,-1)!=1 || chain(v,c,&next,1)) return -EIO;
            last=c;
        }
    } else if (have) {
        uint32_t end;
        if (walk(v,first,0,have-1,&last) || chain(v,last,&end,0) || end!=XF_END) return -EIO;
    }
    while (have++<need) {
        uint32_t end=XF_END;
        if (reserve_run(v,0,1,&added) || chain(v,added,&end,1)) return -EIO;
        if (clear) {
            uint8_t zero[512]={0};
            for (unsigned i=0;i<v->spc;i++)
                if (sector(v,lba_of(v,added)+i,zero,1)) return -EIO;
        }
        if (!last) xput32(s+20,added);
        else if (chain(v,last,&added,1)) return -EIO;
        last=added;
    }
    s[1]=1;
    return 0;
}

int xf_write(exfat_t *v,uint64_t id,const void *buf,uint64_t off,uint32_t len)
{
    if (!len) return 0;
    entry_set_t set;
    if (load_set(v,id,&set)) return -EIO;
    uint8_t *s=set.e[1];
    uint64_t size=x64(s+24), initialized=x64(s+8), max=bytes_per(v)*v->clusters;
    if (off>max || len>max-off) return -EFBIG;
    /* No sparse allocation on exFAT. Bound zero-fill work per request. */
    if (off>initialized && off-initialized>1024*1024) return -EFBIG;
    int rc=extend_stream(v,s,needed(v,size),needed(v,off+len),0);
    if (rc) return rc;
    uint32_t first=x32(s+20);
    for (uint64_t at=off>initialized ? initialized : off; at<off+len;) {
        uint32_t c, n=512-at%512;
        if (n>off+len-at) n=off+len-at;
        if (walk(v,first,s[1]&XF_LINEAR,at/bytes_per(v),&c)) return -EIO;
        uint64_t lba=lba_of(v,c)+at/512%v->spc;
        uint8_t b[512]={0};
        if (n<512 && at-at%512<initialized && sector(v,lba,b,0)) return -EIO;
        uint32_t gap=at<off ? (off-at<n ? off-at : n) : 0;
        __builtin_memset(b+at%512,0,gap);
        if (gap<n) __builtin_memcpy(b+at%512+gap,(const uint8_t *)buf+(at+gap-off),n-gap);
        if (sector(v,lba,b,1)) return -EIO;
        at+=n;
    }
    if (off+len>initialized) xput64(s+8,off+len);
    if (off+len>size) xput64(s+24,off+len);
    xf_timestamp(set.e[0],0);
    return save_set(v,&set) ? -EIO : (int)len;
}

int xf_truncate(exfat_t *v,uint64_t id)
{
    entry_set_t set;
    if (load_set(v,id,&set)) return -EIO;
    uint8_t old[32];
    __builtin_memcpy(old,set.e[1],32);
    set.e[1][1]=1;
    xput64(set.e[1]+8,0);
    __builtin_memset(set.e[1]+20,0,12);
    xf_timestamp(set.e[0],0);
    if (save_set(v,&set)) return -EIO;
    return release_stream(v,old);
}

static int grow_directory(exfat_t *v,uint64_t id,ext2_inode_t *dir,unsigned slots)
{
    uint32_t per=16*v->spc;
    if (!slots || slots%per || slots>XF_DIR_LIMIT-per) return -ENOSPC;
    entry_set_t parent={0};
    uint8_t *s=parent.e[1];
    if (id==XF_ROOT) {
        s[1]=1;
        xput32(s+20,v->root);
    } else if (load_set(v,id,&parent)) return -EIO;
    int rc=extend_stream(v,s,slots/per,slots/per+1,1);
    if (rc || id==XF_ROOT) return rc;
    dir->i_size=(slots+per)*32;
    dir->i_flags=s[1];
    xput64(s+8,dir->i_size);
    xput64(s+24,dir->i_size);
    xf_timestamp(parent.e[0],0);
    return save_set(v,&parent);
}

static void set_name(exfat_t *v,entry_set_t *set,const uint16_t *units,unsigned len)
{
    set->e[0][0]=0x85;
    set->e[0][1]=1+(len+14)/15;
    set->e[1][0]=0xc0;
    set->e[1][3]=len;
    xput16(set->e[1]+4,name_hash(v,units,len));
    for (unsigned i=0;i<len;i++) {
        uint8_t *e=set->e[2+i/15];
        if (!(i%15)) {
            __builtin_memset(e,0,32);
            e[0]=0xc1;
        }
        xput16(e+2+i%15*2,units[i]);
    }
}

static int named_set(exfat_t *v,uint64_t parent_id,const ext2_inode_t *parent,
                     const char *name,entry_set_t *set)
{
    uint16_t units[255];
    int len=unicode_name(name,units);
    if (len<0) return len;
    if (units[len-1]==' ' || units[len-1]=='.') return -EINVAL;
    ext2_inode_t dir=*parent;
    unsigned count=2+(len+14)/15, run=0;
    uint32_t limit=parent_id==XF_ROOT ? XF_DIR_LIMIT : stream_size(&dir)/32;
    for (unsigned pos=0;pos<XF_DIR_LIMIT;pos++) {
        uint8_t e[32];
        int rc=pos<limit ? slot_io(v,slot_key(&dir,pos),e,0) : -ENOENT;
        if (rc==-ENOENT) {
            if (parent_id!=XF_ROOT && pos!=limit) return -EIO;
            rc=grow_directory(v,parent_id,&dir,pos);
            if (!rc) {
                if (parent_id!=XF_ROOT) limit=stream_size(&dir)/32;
                e[0]=0;
            }
        }
        if (rc) return rc;
        if (e[0]&128) { run=0; continue; }
        if (++run<count) continue;
        set->id=slot_key(&dir,pos+1-count);
        set_name(v,set,units,len);
        return 0;
    }
    return -ENOSPC;
}

int xf_create(exfat_t *v,uint64_t parent_id,const ext2_inode_t *parent,const char *name,int dir,uint64_t *id)
{
    entry_set_t set={0};
    int rc=named_set(v,parent_id,parent,name,&set);
    if (rc) return rc;
    set.e[0][4]=dir ? XF_DIR : 32;
    xf_timestamp(set.e[0],1);
    set.e[1][1]=1;
    if (dir) {
        uint32_t c;
        rc=reserve_run(v,0,1,&c);
        if (rc) return rc;
        uint8_t zero[512]={0};
        for (unsigned i=0;i<v->spc;i++)
            if (sector(v,lba_of(v,c)+i,zero,1)) return -EIO;
        set.e[1][1]|=XF_LINEAR;
        xput32(set.e[1]+20,c);
        xput64(set.e[1]+8,bytes_per(v));
        xput64(set.e[1]+24,bytes_per(v));
    }
    *id=set.id;
    return save_set(v,&set);
}

static int erase_set(exfat_t *v,entry_set_t *set)
{
    for (unsigned i=0;i<=set->e[0][1];i++) {
        set->e[i][0]&=127;
        if (slot_io(v,set->id+i,set->e[i],1)) return -EIO;
    }
    return 0;
}

int xf_remove(exfat_t *v,uint64_t id)
{
    entry_set_t set;
    if (load_set(v,id,&set) || erase_set(v,&set)) return -EIO;
    return release_stream(v,set.e[1]);
}

int xf_rename(exfat_t *v,uint64_t id,uint64_t dest_id,const ext2_inode_t *dest,
              const char *name,uint64_t replace)
{
    entry_set_t src,dst;
    if (load_set(v,id,&src)) return -EIO;
    uint8_t old[32];
    if (replace) {
        /* Case-insensitive lookup guarantees the same UTF-16 length.
         * Reuse the target's slots with the requested spelling and
         * preserve all source attributes and timestamps. */
        uint16_t units[255];
        int len=unicode_name(name,units);
        if (len<0) return len;
        if (replace==id) {
            if (len!=src.e[1][3]) return -EINVAL;
            set_name(v,&src,units,len);
            return save_set(v,&src);
        }
        if (load_set(v,replace,&dst)) return -EIO;
        if (len!=dst.e[1][3]) return -EINVAL;
        __builtin_memcpy(old,dst.e[1],32);
        dst=src;
        dst.id=replace;
        set_name(v,&dst,units,len);
    } else {
        dst=src;
        int rc=named_set(v,dest_id,dest,name,&dst);
        if (rc) return rc;
    }
    if (save_set(v,&dst) || erase_set(v,&src)) return -EIO;
    return replace ? release_stream(v,old) : 0;
}
