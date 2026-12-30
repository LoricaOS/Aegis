/* Extent and checksum layout for data mounts only. Keep the boot reader
 * strict: enabling a compatible feature here does not opt the root into it.
 * All disk fields are little endian, even on unaligned directory records. */
#include "ext2_internal.h"
#include "kva.h"

uint32_t ext_crc32c(uint32_t crc, const void *buf, uint32_t len)
{
    /* Reflected Castagnoli polynomial 0x82f63b78, four bits per step. */
    static const uint32_t table[16]={
        0x00000000,0x105ec76f,0x20bd8ede,0x30e349b1,
        0x417b1dbc,0x5125dad3,0x61c69362,0x7198540d,
        0x82f63b78,0x92a8fc17,0xa24bb5a6,0xb21572c9,
        0xc38d26c4,0xd3d3e1ab,0xe330a81a,0xf36e6f75
    };
    const uint8_t *p=buf;
    while (len--) {
        crc ^= *p++;
        crc=(crc>>4)^table[crc&15];
        crc=(crc>>4)^table[crc&15];
    }
    return crc;
}

int ext4_geometry(ext2_volume_t *v, const uint8_t *sb)
{
    const ext2_superblock_t *s=&v->sb;
    /* orphan_file may exist but must be empty (orphan_present is refused).
     * No bigalloc, encryption, inline data, meta_bg, fast commits or MMP. */
    uint32_t compat=EXT2_COMPAT_SUPPORTED | EXT_HAS_JOURNAL | 0x1000;
    uint32_t incompat=EXT2_INCOMPAT_FILETYPE | EXT_EXTENTS | EXT_64BIT |
                      EXT_FLEX_BG | 0x2000 | (v->writable ? EXT_NEEDS_RECOVERY : 0);
    uint32_t ro=EXT2_RO_SPARSE_SUPER | EXT2_RO_LARGE_FILE | 0x68 | EXT_METADATA_CSUM;
    if (!(s->s_feature_incompat & EXT_EXTENTS) || (s->s_feature_compat & ~compat) ||
        (s->s_feature_incompat & ~incompat) || (s->s_feature_ro_compat & ~ro) ||
        ext_u32(sb+336) || ext_u32(sb+340) || ext_u32(sb+344) ||
        s->s_log_frag_size!=s->s_log_block_size || s->s_blocks_per_group%8 ||
        s->s_inodes_per_group%8 || s->s_creator_os) return -EOPNOTSUPP;
    if (s->s_feature_incompat & EXT_64BIT) {
        if (ext_u16(sb+254)!=64) return -EOPNOTSUPP;
        v->desc_size=64;
    }
    if (s->s_feature_incompat & EXT_FLEX_BG) {
        if (sb[372]>8) return -EOPNOTSUPP;
        v->flex_shift=sb[372];
    }
    if (v->writable && !(s->s_feature_compat & EXT_HAS_JOURNAL)) return -EROFS;
    if (ext_u16(sb+348)>32 || (ext_u16(sb+348) && s->s_inode_size<160))
        return -EOPNOTSUPP;
    v->extra_isize=s->s_inode_size>=160 ? 32 : 0;
    for (unsigned i=0;i<4;i++) v->hash_seed[i]=ext_u32(sb+236+i*4);
    v->hash_unsigned=!!(ext_u32(sb+352)&2);
    v->extents=1;
    v->checksummed=!!(s->s_feature_ro_compat & EXT_METADATA_CSUM);
    if (v->checksummed) {
        if (sb[373]!=1 || ext_crc32c(UINT32_MAX,sb,1020)!=ext_u32(sb+1020)) return -EIO;
        v->csum_seed=(s->s_feature_incompat & 0x2000) ? ext_u32(sb+624) :
                     ext_crc32c(UINT32_MAX,s->s_uuid,16);
    } else if (s->s_feature_incompat & 0x2000) return -EOPNOTSUPP;
    return 0;
}

static uint32_t inode_seed(const ext2_volume_t *v, uint32_t ino, uint32_t gen)
{
    uint32_t crc=ext_crc32c(v->csum_seed,&ino,4);
    return ext_crc32c(crc,&gen,4);
}

int ext4_inode_crc(ext2_volume_t *v, uint32_t ino, uint8_t *raw, int update)
{
    unsigned size=v->sb.s_inode_size;
    unsigned extra=size>128 ? ext_u16(raw+128) : 0;
    if (extra>size-128 || (extra&3)) return -EIO;
    uint32_t old=ext_u16(raw+124);
    ext_put16(raw+124,0);
    if (extra>=4) {
        old|=(uint32_t)ext_u16(raw+130)<<16;
        ext_put16(raw+130,0);
    }
    uint32_t crc=ext_crc32c(inode_seed(v,ino,ext_u32(raw+100)),raw,size);
    if (extra<4) crc &= 0xffff;
    uint32_t value=update ? crc : old;
    ext_put16(raw+124,value);
    if (extra>=4) ext_put16(raw+130,value>>16);
    return update || old==crc ? 0 : -EIO;
}

/* A dx root hides its index inside '..'; an internal node masquerades as
 * one empty record. The CRC covers only live index bytes and a zero tail. */
static int dx_node(ext2_volume_t *v,uint32_t ino,const ext2_inode_t *in,
                   uint8_t *data,int root,int update)
{
    if (root) {
        if (ext_u32(data)!=ino || ext_u16(data+4)!=12 || data[6]!=1 || data[8]!='.' ||
            !ext_u32(data+12) || ext_u16(data+16)!=v->block_size-12 || data[18]!=2 ||
            data[20]!='.' || data[21]!='.' || ext_u32(data+24) || data[29]!=8 ||
            data[30]>1 || data[31]) return -EIO;
    } else if (ext_u32(data) || ext_u32(data+4)!=v->block_size) return -EIO;
    unsigned off=root ? 32 : 8;
    unsigned limit=ext_u16(data+off), count=ext_u16(data+off+2);
    if (!count || count>limit || limit!=(v->block_size-off-(v->checksummed ? 8 : 0))/8)
        return -EIO;
    uint32_t prev=0;
    for (unsigned i=0;i<count;i++) {
        uint32_t child=ext_u32(data+off+4+8*i);
        uint32_t hash=i ? ext_u32(data+off+8*i) : 0;
        if (hash<prev || !child || child>=in->i_size/v->block_size) return -EIO;
        prev=hash;
    }
    if (!v->checksummed) return 0;
    uint32_t crc=ext_crc32c(inode_seed(v,ino,in->i_generation),data,off+8*count);
    uint8_t tail[8]={0};
    crc=ext_crc32c(crc,tail,8);
    if (update) ext_put32(data+v->block_size-4,crc);
    return !ext_u32(data+v->block_size-8) && crc==ext_u32(data+v->block_size-4) ? 0 : -EIO;
}

int ext4_directory(ext2_volume_t *v, uint32_t ino, const ext2_inode_t *in,
                   uint8_t *data, int update)
{
    if (in->i_flags&EXT_INODE_INDEX) {
        if (ext_u32(data)==ino && ext_u16(data+4)==12)
            return update ? -EIO : dx_node(v,ino,in,data,1,0);
        if (!ext_u32(data) && ext_u16(data+4)==v->block_size)
            return update ? -EIO : dx_node(v,ino,in,data,0,0);
    }
    if (!v->checksummed) return 0;
    uint8_t *tail=data+v->block_size-12;
    if (ext_u32(tail) || ext_u32(tail+4)!=0xde00000c) return -EIO;
    uint32_t crc=ext_crc32c(inode_seed(v,ino,in->i_generation),data,v->block_size-12);
    if (update) ext_put32(tail+8,crc);
    return ext_u32(tail+8)==crc ? 0 : -EIO;
}

/* Keep the previous shallow fallback for non-default hash formats. */
static int ext4_linearize(ext2_volume_t *v, uint32_t ino, ext2_inode_t *dir)
{
    int rc;
    uint32_t b=ext4_map(v,ino,dir,0,&rc);
    uint8_t *d=b ? ext2_volume_block(v,b) : 0;
    if (!d || rc || ext_u32(d)!=ino || ext_u16(d+4)!=12 ||
        ext_u16(d+16)!=v->block_size-12 || d[30] ||
        ext4_directory(v,ino,dir,d,0)) return -EOPNOTSUPP;
    __builtin_memset(d+24,0,v->block_size-24);
    dir->i_flags &= ~EXT_INODE_INDEX;
    if (v->checksummed) {
        ext_put16(d+16,v->block_size-24);
        ext_put32(d+v->block_size-8,0xde00000c);
        if (ext4_directory(v,ino,dir,d,1)) return -EIO;
    }
    ext2_volume_dirty(v,b);
    return ext2_volume_store(v,ino,dir);
}

/* Ext4's default half-MD4 hashes 32-byte chunks, using the remaining
 * length for padding and the superblock's signed/unsigned byte convention. */
static uint32_t dx_hash(const ext2_volume_t *v,const uint8_t *name,unsigned len,int unsign)
{
    static const uint8_t order[24]={0,1,2,3,4,5,6,7, 1,3,5,7,0,2,4,6, 3,7,2,6,1,5,0,4};
    static const uint8_t shifts[12]={3,7,11,19, 3,5,9,13, 3,9,11,15};
    uint32_t h[4]={0x67452301,0xefcdab89,0x98badcfe,0x10325476};
    if (v->hash_seed[0]|v->hash_seed[1]|v->hash_seed[2]|v->hash_seed[3])
        __builtin_memcpy(h,v->hash_seed,sizeof(h));
    while (len) {
        uint32_t x[8], pad=len*0x01010101u;
        unsigned n=len>32 ? 32 : len;
        for (unsigned i=0;i<8;i++) {
            x[i]=pad;
            for (unsigned k=4*i;k<4*i+4 && k<n;k++)
                x[i]=(x[i]<<8)+(unsign ? name[k] : (int8_t)name[k]);
        }
        uint32_t a=h[0], b=h[1], c=h[2], d=h[3];
        for (unsigned i=0;i<24;i++) {
            unsigned shift=shifts[4*(i/8)+i%4];
            uint32_t f=i<8 ? (d^(b&(c^d))) :
                       i<16 ? ((b&c)|(d&(b|c)))+0x5a827999u : (b^c^d)+0x6ed9eba1u;
            uint32_t t=a+f+x[order[i]];
            a=d; d=c; c=b; b=(t<<shift)|(t>>(32-shift));
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d;
        name+=n;
        len-=n;
    }
    uint32_t major=h[1]&~1u;
    return major==0xfffffffeu ? 0xfffffffcu : major;
}

typedef struct { uint32_t block, slot; } dx_step_t;
typedef struct { uint32_t hash; uint16_t offset, size; } dx_item_t;
typedef struct {
    uint8_t records[4096+264]; /* old leaf plus one maximum-size entry */
    dx_item_t items[4096/12+1];
} dx_edit_t;

/* Keep a decoded copy of each node on the path: allocation, traversal and
 * bitmap edits can all evict the original block. Index entries use length 0. */
#define EXT4_MAX_DEPTH 5
typedef struct { uint32_t logical, length, physical; } extent_t;
typedef struct {
    unsigned count, selected;
    uint32_t block;
    extent_t runs[(4096-12)/12+2]; /* room to split an unwritten extent */
} extent_set_t;

/* The volume lock serializes edits. Reserve scratch before publishing the
 * mount to avoid KVA shootdowns under that lock. Splitting a directory
 * leaf may itself allocate an extent, so the two buffers cannot overlap. */
struct ext4_workspace {
    dx_edit_t edit;
    extent_set_t path[EXT4_MAX_DEPTH+1];
};
#define WORKSPACE_PAGES ((sizeof(struct ext4_workspace)+4095)/4096)

int ext4_workspace_init(ext2_volume_t *v)
{
    v->workspace=kva_alloc_pages(WORKSPACE_PAGES);
    return v->workspace ? 0 : -ENOMEM;
}

void ext4_workspace_drop(ext2_volume_t *v)
{
    kva_free_pages(v->workspace,WORKSPACE_PAGES);
    v->workspace=0;
}

static int dx_append(ext2_volume_t *v,uint32_t ino,ext2_inode_t *dir,
                     uint32_t *logical,uint32_t *physical)
{
    if (dir->i_size>UINT32_MAX-2*v->block_size) return -EFBIG;
    *logical=dir->i_size/v->block_size;
    int rc=ext4_bmap_alloc(v,ino,dir,*logical,physical);
    if (!rc) dir->i_size+=v->block_size;
    return rc;
}

static int dx_write(ext2_volume_t *v,uint32_t ino,const ext2_inode_t *dir,uint32_t block,
                    int root,const uint8_t *entries,unsigned n)
{
    unsigned off=root ? 32 : 8, limit=(v->block_size-off-8)/8;
    if (!n || n>limit) return -EIO;
    uint8_t *data=root ? ext2_volume_block(v,block) : ext2_volume_zero(v,block);
    if (!data) return -EIO;
    if (root) __builtin_memset(data+off,0,v->block_size-off);
    else ext_put16(data+4,v->block_size);
    __builtin_memcpy(data+off,entries,n*8);
    ext_put16(data+off,limit);
    ext_put16(data+off+2,n);
    if (dx_node(v,ino,dir,data,root,1)) return -EIO;
    ext2_volume_dirty(v,block);
    return 0;
}

/* A root overflow promotes the existing index into a single internal
 * block. An internal split publishes its new separator in the root. */
static int dx_insert(ext2_volume_t *v,uint32_t ino,ext2_inode_t *dir,dx_step_t *path,
                     unsigned level,uint32_t key,uint32_t child,uint8_t *scratch)
{
    for (;;) {
        uint32_t block=path[level].block;
        uint8_t *data=ext2_volume_block(v,block);
        if (!data || dx_node(v,ino,dir,data,!level,0)) return -EIO;
        uint8_t *entries=data+(level ? 8 : 32);
        unsigned limit=ext_u16(entries), n=ext_u16(entries+2), at=path[level].slot+1;
        if (at>n) return -EIO;
        __builtin_memcpy(scratch,entries,8*at);
        ext_put32(scratch+8*at,key);
        ext_put32(scratch+8*at+4,child);
        __builtin_memcpy(scratch+8*(at+1),entries+8*at,8*(n-at));
        if (++n<=limit) return dx_write(v,ino,dir,block,!level,scratch,n);
        if (!level && data[30]) return -EFBIG; /* large_dir not supported */

        uint32_t right;
        int rc=dx_append(v,ino,dir,&child,&right);
        if (rc) return rc;
        if (!level) {
            rc=dx_write(v,ino,dir,right,0,scratch,n);
            if (rc) return rc;
            data=ext2_volume_block(v,block);
            if (!data) return -EIO;
            data[30]=1;
            ext_put32(scratch+4,child);
            return dx_write(v,ino,dir,block,1,scratch,1);
        }
        unsigned mid=n/2;
        key=ext_u32(scratch+8*mid);
        rc=dx_write(v,ino,dir,block,0,scratch,mid);
        if (!rc) rc=dx_write(v,ino,dir,right,0,scratch+8*mid,n-mid);
        if (rc) return rc;
        level--;
    }
}

static int dx_pack(ext2_volume_t *v,uint32_t ino,const ext2_inode_t *dir,uint32_t block,
                   const dx_edit_t *edit,unsigned first,unsigned end)
{
    uint8_t *data=ext2_volume_zero(v,block);
    if (!data) return -EIO;
    unsigned off=0, usable=v->block_size-12;
    for (unsigned i=first;i<end;i++) {
        dx_item_t item=edit->items[i];
        if (off+item.size>usable) return -EIO;
        __builtin_memcpy(data+off,edit->records+item.offset,item.size);
        ext_put16(data+off+4,i+1==end ? usable-off : item.size);
        off+=item.size;
    }
    ext_put32(data+usable+4,0xde00000c);
    return ext4_directory(v,ino,dir,data,1);
}

static int dx_add_leaf(ext2_volume_t *v,uint32_t ino,ext2_inode_t *dir,dx_step_t *path,
                       unsigned level,uint32_t block,int unsign,dx_edit_t *edit)
{
    unsigned usable=v->block_size-12, off=0, count=0, total=0;
    for (;;) {
        if (off<usable && off+8>usable) return -EIO;
        const uint8_t *e=edit->records+off;
        unsigned n=ext_u16(e+4), size=(8u+e[6]+3)&~3u;
        if (off<usable && (n<8 || (n&3) || off+n>usable)) return -EIO;
        if (ext_u32(e)) {
            if (!e[6] || size>n || ext_u32(e)>v->sb.s_inodes_count ||
                count>=sizeof(edit->items)/sizeof(edit->items[0])) return -EIO;
            uint32_t hash=dx_hash(v,e+8,e[6],unsign);
            unsigned i=count++;
            while (i && edit->items[i-1].hash>hash) {
                edit->items[i]=edit->items[i-1];
                i--;
            }
            edit->items[i]=(dx_item_t){hash,off,size};
            total+=size;
        }
        if (off==usable) break; /* last record is the pending addition */
        off+=n;
    }
    if (total<=usable) return dx_pack(v,ino,dir,block,edit,0,count);
    unsigned mid=0, bytes=0;
    while (bytes<total/2) bytes+=edit->items[mid++].size;
    if (!mid || mid>=count) return -EIO;
    uint32_t key=edit->items[mid].hash;
    if (edit->items[mid-1].hash==key) key|=1; /* continued collision chain */
    uint32_t logical, right;
    int rc=dx_append(v,ino,dir,&logical,&right);
    if (!rc) rc=dx_pack(v,ino,dir,block,edit,0,mid);
    if (!rc) rc=dx_pack(v,ino,dir,right,edit,mid,count);
    if (!rc) rc=dx_insert(v,ino,dir,path,level,key,logical,edit->records);
    return rc ? rc : ext2_volume_store(v,ino,dir);
}

int ext4_index_add(ext2_volume_t *v,uint32_t ino,ext2_inode_t *dir,uint32_t child,
                   const char *name,uint8_t len,uint8_t type)
{
    dx_step_t path[2];
    uint32_t block=ext4_map(v,ino,dir,0,0);
    uint8_t *data=block ? ext2_volume_block(v,block) : 0;
    if (!data || dx_node(v,ino,dir,data,1,0)) return -EIO;
    if (!v->checksummed || (data[28]!=1 && data[28]!=4))
        return ext4_linearize(v,ino,dir);
    unsigned levels=data[30];
    int unsign=v->hash_unsigned || data[28]==4;
    uint32_t hash=dx_hash(v,(const uint8_t *)name,len,unsign);
    for (unsigned i=0;i<=levels;i++) {
        if (i && dx_node(v,ino,dir,data,0,0)) return -EIO;
        const uint8_t *entries=data+(i ? 8 : 32);
        unsigned at=0, n=ext_u16(entries+2);
        while (at+1<n && ext_u32(entries+8*(at+1))<=hash) at++;
        path[i]=(dx_step_t){block,at};
        uint32_t child_idx=ext_u32(entries+8*at+4);
        block=ext4_map(v,ino,dir,child_idx,0);
        data=block ? ext2_volume_block(v,block) : 0;
        if (!data) return -EIO;
    }
    unsigned usable=v->block_size-12;
    if (ext_u32(data+usable+4)!=0xde00000c || ext4_directory(v,ino,dir,data,0)) return -EIO;
    if (!v->workspace) return -EROFS;
    dx_edit_t *edit=&v->workspace->edit;
    __builtin_memcpy(edit->records,data,usable);
    uint8_t *e=edit->records+usable;
    __builtin_memset(e,0,264);
    ext_put32(e,child);
    ext_put16(e+4,264);
    e[6]=len;
    e[7]=type;
    __builtin_memcpy(e+8,name,len);
    return dx_add_leaf(v,ino,dir,path,levels,block,unsign,edit);
}

int ext4_descriptor(ext2_volume_t *v, uint32_t g, uint8_t *raw, int update)
{
    if (v->desc_size==64 && (ext_u32(raw+32) || ext_u32(raw+36) || ext_u32(raw+40) ||
        ext_u16(raw+44) || ext_u16(raw+46) || ext_u16(raw+48) || ext_u16(raw+50))) return -EIO;
    if (!v->checksummed) return 0;
    uint16_t old=ext_u16(raw+30);
    ext_put16(raw+30,0);
    uint32_t seed=ext_crc32c(v->csum_seed,&g,4);
    uint16_t crc=ext_crc32c(seed,raw,v->desc_size);
    ext_put16(raw+30,update ? crc : old);
    return update || old==crc ? 0 : -EIO;
}

/* The same reservation map checks existing bitmaps at attach and creates
 * lazy ones on demand. Positions are physical, not descriptor-relative:
 * flex_bg can put another group's bitmaps and inode table in this group. */
static int reserve_bits(uint8_t *map, uint32_t first, uint32_t end,
                        uint32_t start, uint32_t len)
{
    uint32_t stop=start+len;
    if (start<first) start=first;
    if (stop>end) stop=end;
    for (;start<stop;start++) {
        unsigned bit=start-first, mask=1u<<(bit%8);
        if (map[bit/8]&mask) return -EIO; /* includes backup GDT overlap */
        map[bit/8]|=mask;
    }
    return 0;
}

static int bitmap_layout(const ext2_volume_t *v, uint32_t g, int inode, uint8_t *map)
{
    const ext2_superblock_t *s=&v->sb;
    uint32_t n=s->s_inodes_per_group;
    __builtin_memset(map,0,v->block_size);
    if (inode) {
        if (s->s_first_ino-1>n) return -EIO;
        if (!g && reserve_bits(map,0,n,0,s->s_first_ino-1)) return -EIO;
    } else {
        uint32_t first=s->s_first_data_block+g*s->s_blocks_per_group;
        uint32_t end=first+s->s_blocks_per_group;
        if (end>s->s_blocks_count) end=s->s_blocks_count;
        n=end-first;
        if (ext2_backup_group(v,g)) {
            uint32_t gdt=(v->groups*v->desc_size+v->block_size-1)/v->block_size;
            uint32_t prefix=1+gdt+v->reserved_gdt;
            if (prefix>n || reserve_bits(map,first,end,first,prefix)) return -EIO;
        }
        uint32_t span=1u<<v->flex_shift, base=g&~(span-1);
        uint32_t table=(s->s_inodes_per_group*s->s_inode_size+v->block_size-1)/v->block_size;
        for (unsigned i=base;i<base+span && i<v->groups;i++) {
            const ext2_bgd_t *d=&v->descs[i];
            if (reserve_bits(map,first,end,d->bg_block_bitmap,1) ||
                reserve_bits(map,first,end,d->bg_inode_bitmap,1) ||
                reserve_bits(map,first,end,d->bg_inode_table,table)) return -EIO;
        }
    }
    /* Padding is allocated, including the short final group's tail. */
    if (n%8) map[n/8]|=0xffu<<(n%8);
    unsigned bytes=(n+7)/8;
    __builtin_memset(map+bytes,0xff,v->block_size-bytes);
    return 0;
}

/* Called only by the journaled allocator. Like ext4, initialize the
 * block bitmap too when the first inode in a lazy group is allocated.
 * Do not claim INODE_ZEROED: create clears each whole inode on first use. */
int ext4_init_bitmap(ext2_volume_t *v, uint32_t g, int inode)
{
    ext2_bgd_t *d=&v->descs[g];
    if (!v->checksummed || !v->writable || !g) return -EIO;
    for (int ii=0;ii<=inode;ii++) {
        unsigned flag=ii ? EXT_BG_INODE_UNINIT : EXT_BG_BLOCK_UNINIT;
        if (!(d->bg_pad&flag)) continue;
        uint32_t block=ii ? d->bg_inode_bitmap : d->bg_block_bitmap;
        uint8_t *map=ext2_volume_zero(v,block);
        if (!map || bitmap_layout(v,g,ii,map)) return -EIO;
        d->bg_pad&=~flag;
        ext2_group_changed(v,g);
    }
    return 0;
}

static int check_bitmap(const ext2_volume_t *v, uint32_t g, int inode,
                        const uint8_t *bits, uint8_t *layout)
{
    const ext2_bgd_t *d=&v->descs[g];
    if (bitmap_layout(v,g,inode,layout)) return -EIO;
    if (!bits) bits=layout; /* UNINIT: no disk bytes are meaningful */
    unsigned free=0;
    for (unsigned i=0;i<v->block_size;i++) {
        if ((bits[i]&layout[i])!=layout[i]) return -EIO;
        for (unsigned b=bits[i]^0xff;b;b&=b-1) free++;
    }
    if (!inode) return free==d->bg_free_blocks_count ? 0 : -EIO;
    unsigned n=v->sb.s_inodes_per_group, unused=ext_u16(d->bg_reserved+8);
    if (free!=d->bg_free_inodes_count || d->bg_used_dirs_count>n-free ||
        unused>free || ((d->bg_pad&EXT_BG_INODE_UNINIT) && unused!=n)) return -EIO;
    for (unsigned i=n-unused;i<n;i++) if (bits[i/8]&(1u<<(i%8))) return -EIO;
    return 0;
}

/* Copy out the descriptor before touching a bitmap: a cache miss can
 * evict the descriptor itself. */
static int group_bitmaps(ext2_volume_t *v, uint32_t g, uint8_t *raw, int update,
                         uint8_t *layout)
{
    uint16_t flags=ext_u16(raw+18);
    if (flags&~7u || ((!g || !v->checksummed) && (flags&3))) return -EIO;
    if (!v->checksummed) return 0;
    for (unsigned ii=0; ii<2; ii++) {
        /* Lazy bitmaps do not exist yet. Preserve the corresponding counts,
         * flags and checksums, even when updating a sibling descriptor. */
        if (flags & (ii ? EXT_BG_INODE_UNINIT : EXT_BG_BLOCK_UNINIT)) {
            if (!update && check_bitmap(v,g,ii,0,layout)) return -EIO;
            continue;
        }
        uint32_t block=ext_u32(raw+ii*4);
        uint32_t n=ii ? v->sb.s_inodes_per_group : v->sb.s_blocks_per_group;
        uint8_t *bits=ext2_volume_block(v,block);
        if (!bits) return -EIO;
        uint32_t crc=ext_crc32c(v->csum_seed,bits,n/8);
        unsigned off=24+ii*2;
        uint32_t saved=ext_u16(raw+off);
        if (v->desc_size==64) saved|=(uint32_t)ext_u16(raw+off+32)<<16;
        else crc &= 0xffff;
        if (!update && (saved!=crc || check_bitmap(v,g,ii,bits,layout))) return -EIO;
        if (update) {
            ext_put16(raw+off,crc);
            if (v->desc_size==64) ext_put16(raw+off+32,crc>>16);
        }
    }
    return ext4_descriptor(v,g,raw,update);
}

static int descriptors(ext2_volume_t *v, int update, uint8_t *layout)
{
    uint32_t per=v->block_size/v->desc_size;
    uint32_t blocks=0, inodes=0;
    for (uint32_t g=0; g<v->groups; g++) {
        if (update && !v->gdt_dirty[g/per]) continue;
        uint32_t num=v->sb.s_first_data_block+1+g/per, off=g%per*v->desc_size;
        uint8_t raw[64], *p=ext2_volume_block(v,num);
        if (!p) return -EIO;
        __builtin_memcpy(raw,p+off,v->desc_size);
        if (update) __builtin_memcpy(raw,&v->descs[g],sizeof(ext2_bgd_t));
        int rc=group_bitmaps(v,g,raw,update,layout);
        if (rc) return rc;
        blocks+=v->descs[g].bg_free_blocks_count;
        inodes+=v->descs[g].bg_free_inodes_count;
        if (update) {
            p=ext2_volume_block(v,num);
            if (!p) return -EIO;
            __builtin_memcpy(p+off,raw,v->desc_size);
            __builtin_memcpy(&v->descs[g],raw,sizeof(ext2_bgd_t));
            ext2_volume_dirty(v,num);
        }
    }
    if (!update && v->checksummed &&
        (blocks!=v->sb.s_free_blocks_count || inodes!=v->sb.s_free_inodes_count)) return -EIO;
    return 0;
}

int ext4_bitmaps(ext2_volume_t *v)
{
    uint8_t *layout=kva_alloc_pages(1);
    if (!layout) return -ENOMEM;
    int rc=descriptors(v,0,layout);
    kva_free_pages(layout,1);
    return rc;
}
int ext4_summaries(ext2_volume_t *v) { return descriptors(v,1,0); }

/* Every external node must cover the range advertised by its parent.
 * Validate every entry, including sibling pointers, before following one. */
static const uint8_t *extent_node(ext2_volume_t *v,uint32_t ino,const ext2_inode_t *in,
                                  uint32_t block,unsigned depth,uint32_t lo,uint64_t hi)
{
    const uint8_t *node=block ? ext2_volume_block(v,block) : (const uint8_t *)in->i_block;
    if (!node || depth>EXT4_MAX_DEPTH) return 0;
    unsigned max=block ? (v->block_size-12)/12 : 4, entries=ext_u16(node+2);
    if (ext_u16(node)!=0xf30a || entries>max || ext_u16(node+4)!=max ||
        ext_u16(node+6)!=depth || ((block || depth) && !entries) ||
        (block && ext_u32(node+12)!=lo)) return 0;
    if (block && v->checksummed && (!ino ||
        ext_crc32c(inode_seed(v,ino,in->i_generation),node,12+max*12)!=
        ext_u32(node+12+max*12))) return 0;
    uint64_t limit=lo;
    for (unsigned i=0;i<entries;i++) {
        const uint8_t *e=node+12*(i+1);
        uint32_t start=ext_u32(e), physical=ext_u32(e+(depth ? 4 : 8));
        uint32_t n=depth ? 1 : ext_u16(e+4);
        if (n>32768) n-=32768;
        if (start<limit || !physical || !n || ext_u16(e+(depth ? 8 : 6)) ||
            physical>=v->sb.s_blocks_count || n>v->sb.s_blocks_count-physical) return 0;
        limit=(uint64_t)start+n;
        if (limit>hi) return 0;
        uint32_t b=physical-v->sb.s_first_data_block;
        for (unsigned g=b/v->sb.s_blocks_per_group;g<=(b+n-1)/v->sb.s_blocks_per_group;g++)
            if (v->descs[g].bg_pad&EXT_BG_BLOCK_UNINIT) return 0;
    }
    return node;
}

/* Logical holes and unwritten extents read as zero; malformed mappings
 * return an error rather than being mistaken for holes. */
uint32_t ext4_map(ext2_volume_t *v, uint32_t ino, const ext2_inode_t *in,
                  uint32_t index, int *status)
{
    unsigned depth=ext_u16((const uint8_t *)in->i_block+6);
    uint32_t block=0, lo=0;
    uint64_t hi=1ULL<<32;
    if (status) *status=-EIO;
    for (;;) {
        const uint8_t *node=extent_node(v,ino,in,block,depth,lo,hi);
        if (!node) return 0;
        unsigned entries=ext_u16(node+2);
        unsigned i=entries;
        while (i && ext_u32(node+i*12)>index) i--;
        const uint8_t *e=node+i*12;
        if (!depth || !i) {
            if (status) *status=0;
            if (!i || ext_u16(e+4)>32768 || index-ext_u32(e)>=ext_u16(e+4)) return 0;
            return ext_u32(e+8)+(index-ext_u32(e));
        }
        block=ext_u32(e+4);
        lo=ext_u32(e);
        if (i<entries) hi=ext_u32(e+12);
        depth--;
    }
}

/* Journal mapping is deliberately stricter than ordinary file mapping. */
int ext4_validate_leaf(ext2_volume_t *v, const ext2_inode_t *in)
{
    const uint8_t *p=(const uint8_t *)in->i_block;
    if (in->i_flags!=EXT_INODE_EXTENTS || ext_u16(p+6)) return -EOPNOTSUPP;
    int rc;
    ext4_map(v,0,in,0,&rc);
    if (rc) return rc;
    for (unsigned i=0; i<ext_u16(p+2); i++)
        if (ext_u16(p+16+i*12)>32768) return -EOPNOTSUPP;
    return 0;
}

int ext4_mutable(ext2_volume_t *v,uint32_t ino,const ext2_inode_t *in)
{
    const uint8_t *p=(const uint8_t *)in->i_block;
    if ((in->i_flags&~EXT_INODE_INDEX)!=EXT_INODE_EXTENTS || ext_u16(p+6)>EXT4_MAX_DEPTH)
        return -EOPNOTSUPP;
    int rc;
    ext4_map(v,ino,in,0,&rc);
    return rc;
}

static int load_node(ext2_volume_t *v,uint32_t ino,const ext2_inode_t *in,
                     extent_set_t *set,unsigned depth,uint32_t block,uint32_t lo,uint64_t hi)
{
    const uint8_t *node=extent_node(v,ino,in,block,depth,lo,hi);
    if (!node) return -EIO;
    set->block=block;
    set->count=ext_u16(node+2);
    for (unsigned i=0;i<set->count;i++) {
        const uint8_t *e=node+12+i*12;
        set->runs[i]=(extent_t){ext_u32(e),depth ? 0 : ext_u16(e+4),ext_u32(e+(depth ? 4 : 8))};
    }
    return 0;
}

static int alloc_extent_block(ext2_volume_t *v,ext2_inode_t *in,uint32_t *out)
{
    if (in->i_blocks>UINT32_MAX-v->block_size/512) return -EFBIG;
    *out=volume_alloc_block(v,v->alloc_group);
    if (!*out) return v->write_error ? -EIO : -ENOSPC;
    in->i_blocks+=v->block_size/512;
    return 0;
}

static int write_node(ext2_volume_t *v,uint32_t ino,ext2_inode_t *in,uint32_t block,
                      unsigned depth,const extent_t *runs,unsigned n)
{
    unsigned max=block ? (v->block_size-12)/12 : 4;
    if (!n || n>max) return -EIO;
    uint8_t *node=block ? ext2_volume_zero(v,block) : (uint8_t *)in->i_block;
    if (!node) return -EIO;
    if (!block) __builtin_memset(node,0,sizeof(in->i_block));
    ext_put16(node,0xf30a);
    ext_put16(node+2,n);
    ext_put16(node+4,max);
    ext_put16(node+6,depth);
    for (unsigned i=0;i<n;i++) {
        uint8_t *e=node+12+i*12;
        ext_put32(e,runs[i].logical);
        if (!depth) ext_put16(e+4,runs[i].length);
        ext_put32(e+(depth ? 4 : 8),runs[i].physical);
    }
    if (block && v->checksummed) {
        unsigned bytes=12+max*12;
        ext_put32(node+bytes,ext_crc32c(inode_seed(v,ino,in->i_generation),node,bytes));
    }
    return 0;
}

/* Propagate splits and changed leftmost keys bottom-up. A full inline
 * root moves into one external node and grows a new level. */
static int store_path(ext2_volume_t *v,uint32_t ino,ext2_inode_t *in,extent_set_t *path,
                      uint32_t index)
{
    unsigned per=(v->block_size-12)/12;
    for (unsigned depth=0;;depth++) {
        extent_set_t *node=&path[depth];
        unsigned n=node->count;
        extent_t *runs=node->runs;
        if (!node->block) {
            if (n<=4) return write_node(v,ino,in,0,depth,runs,n);
            if (depth==EXT4_MAX_DEPTH) return -EFBIG;
            extent_t root={runs[0].logical,0,0};
            int rc=alloc_extent_block(v,in,&root.physical);
            if (!rc) rc=write_node(v,ino,in,root.physical,depth,runs,n);
            return rc ? rc : write_node(v,ino,in,0,depth+1,&root,1);
        }
        extent_set_t *parent=node+1;
        unsigned i=parent->selected;
        int changed=parent->runs[i].logical!=runs[0].logical;
        parent->runs[i].logical=runs[0].logical;
        if (n>per) {
            /* Keep full leaves packed on append; split interior edits
             * evenly to leave space around the insertion point. */
            unsigned mid=runs[n-1].logical==index ? per : n/2;
            uint32_t right;
            int rc=alloc_extent_block(v,in,&right);
            if (!rc) rc=write_node(v,ino,in,right,depth,runs+mid,n-mid);
            if (rc) return rc;
            for (unsigned k=parent->count;k>i+1;k--) parent->runs[k]=parent->runs[k-1];
            parent->runs[i+1]=(extent_t){runs[mid].logical,0,right};
            parent->count++;
            n=mid;
            changed=1;
        }
        int rc=write_node(v,ino,in,node->block,depth,runs,n);
        if (rc || !changed) return rc;
    }
}

/* Postorder, bounded by EXT4_MAX_DEPTH. Any invalid descendant aborts the
 * whole transaction, including bitmap changes from earlier siblings. */
static int free_node(ext2_volume_t *v,uint32_t ino,const ext2_inode_t *in,
                     extent_set_t *path,unsigned depth,uint32_t block,uint32_t lo,uint64_t hi)
{
    extent_set_t *node=&path[depth];
    int rc=load_node(v,ino,in,node,depth,block,lo,hi);
    for (unsigned i=0;!rc && i<node->count;i++) {
        extent_t r=node->runs[i];
        if (depth) {
            uint64_t end=i+1<node->count ? node->runs[i+1].logical : hi;
            rc=free_node(v,ino,in,path,depth-1,r.physical,r.logical,end);
        } else {
            unsigned n=r.length>32768 ? r.length-32768 : r.length;
            for (unsigned k=0;!rc && k<n;k++) rc=ext2_free_block(v,r.physical+k);
        }
    }
    return rc || !block ? rc : ext2_free_block(v,block);
}

int ext4_free_extents(ext2_volume_t *v,uint32_t ino,const ext2_inode_t *in)
{
    int rc=ext4_mutable(v,ino,in);
    if (rc) return rc;
    unsigned depth=ext_u16((const uint8_t *)in->i_block+6);
    if (!v->workspace) return -EROFS;
    return free_node(v,ino,in,v->workspace->path,depth,0,0,1ULL<<32);
}

static int insert_run(ext2_volume_t *v,ext2_inode_t *in,extent_set_t *set,
                      uint32_t index,uint32_t *out)
{
    unsigned i=0;
    while (i<set->count && set->runs[i].logical<=index) i++;
    if (i) {
        extent_t r=set->runs[i-1];
        unsigned skip=index-r.logical;
        if (r.length>32768 && skip<r.length-32768) {
            /* Initialize just this block, retaining unwritten ranges on
             * either side. Never expose old bytes from a preallocation. */
            unsigned tail=r.length-32768-skip-1, add=!!skip+!!tail;
            for (unsigned k=set->count;k>i;k--) set->runs[k-1+add]=set->runs[k-1];
            set->count+=add;
            i--;
            if (skip) set->runs[i++]=(extent_t){r.logical,32768+skip,r.physical};
            *out=r.physical+skip;
            set->runs[i++]=(extent_t){index,1,*out};
            if (tail) set->runs[i]=(extent_t){index+1,32768+tail,*out+1};
            return 0;
        }
    }
    int rc=alloc_extent_block(v,in,out);
    if (rc) return rc;
    for (unsigned k=set->count;k>i;k--) set->runs[k]=set->runs[k-1];
    set->runs[i]=(extent_t){index,1,*out};
    set->count++;
    return 0;
}

int ext4_bmap_alloc(ext2_volume_t *v,uint32_t ino,ext2_inode_t *in,uint32_t index,uint32_t *out)
{
    int rc;
    *out=ext4_map(v,ino,in,index,&rc);
    if (rc || *out) return rc;
    if ((in->i_flags&~EXT_INODE_INDEX)!=EXT_INODE_EXTENTS) return -EOPNOTSUPP;
    unsigned depth=ext_u16((const uint8_t *)in->i_block+6);
    if (!v->workspace) return -EROFS;
    extent_set_t *set=v->workspace->path;
    uint32_t block=0, lo=0;
    uint64_t hi=1ULL<<32;
    for (unsigned d=depth;;d--) {
        extent_set_t *node=&set[d];
        rc=load_node(v,ino,in,node,d,block,lo,hi);
        if (rc || !d) break;
        /* Inserting before the first run lowers the key along this path. */
        unsigned i=0;
        while (i+1<node->count && node->runs[i+1].logical<=index) i++;
        node->selected=i;
        block=node->runs[i].physical;
        lo=node->runs[i].logical;
        if (i+1<node->count) hi=node->runs[i+1].logical;
    }
    if (!rc) rc=insert_run(v,in,set,index,out);
    if (!rc) {
        unsigned n=0;
        for (unsigned i=0;i<set->count;i++) {
            extent_t r=set->runs[i], *last=n ? &set->runs[n-1] : 0;
            if (last && last->length+r.length<=32768 &&
                last->logical+last->length==r.logical && last->physical+last->length==r.physical)
                last->length+=r.length;
            else set->runs[n++]=r;
        }
        set->count=n;
        rc=store_path(v,ino,in,set,index);
        if (!rc && !ext2_volume_zero(v,*out)) rc=-EIO;
    }
    return rc;
}
