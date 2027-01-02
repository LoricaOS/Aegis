/* Secondary data mounts. The namespace, file descriptions, permissions,
 * media lifetime and synchronization are shared by the data filesystems.
 * All filesystem calls are serialized by the instance, not by the root.
 * Open transfers the mount lookup pin to the description until last close. */
#include "ext2_internal.h"
#include "fat_volume.h"
#include "exfat.h"
#include "journal.h"
#include "mount.h"
#include "kva.h"
#include "cap.h"
#include "proc.h"
#include "sched.h"
#include "../lib/refcount.h"

typedef struct disk_mount disk_mount_t;
typedef struct {
    disk_mount_t *mount;
    uint64_t id, next;
    uint32_t pos, epoch;
    refcount_t refs;
    int writable, unlinked;
} disk_handle_t;

struct disk_mount {
    union { ext2_volume_t ext; fat_volume_t fat; exfat_t xf; };
    blkdev_t *dev;
    spinlock_t lock;
    uint64_t id;
    disk_options_t options;
    enum disk_format format;
    ext_journal_t *journal;
    uint32_t epoch;
    int is_fat, writable, failed;
    enum { CLEAN, MARKING, DIRTY } state;
    disk_handle_t handles[64];
};

typedef struct {
    uint64_t id, parent;
    ext2_inode_t in, dir;
    const char *name;
    int exact_name;
} disk_path_t;

#define DISK_PAGES ((sizeof(disk_mount_t) + 4095) / 4096)
#define HANDLE_COUNT 64

static int holds(uint32_t kind, uint32_t rights)
{
    return !sched_current()->is_user ||
        !cap_check(current_proc()->caps, CAP_TABLE_SIZE, kind, rights);
}

static int authorize(disk_mount_t *m, int write)
{
    if (!blkdev_online(m->dev)) return -ENODEV;
    if (write && !m->writable) return -EROFS;
    unsigned rights = write ? CAP_RIGHTS_WRITE : CAP_RIGHTS_READ;
    if (holds(CAP_KIND_DISK_ADMIN, rights)) return 0;
    if (m->options.publish && current_proc()->uid == m->options.uid &&
        holds(CAP_KIND_VOLUME, rights) &&
        holds(write ? CAP_KIND_VFS_WRITE : CAP_KIND_VFS_READ, rights)) return 0;
    return -ENOCAP;
}

static int permitted(disk_mount_t *m, const ext2_inode_t *in, unsigned want)
{
    if (!sched_current()->is_user) return 1;
    aegis_process_t *pr = current_proc();
    unsigned shift = m->is_fat || pr->uid == in->i_uid ? 6 : pr->gid == in->i_gid ? 3 : 0;
    return ((in->i_mode >> shift) & want) == want;
}

static int get_inode(disk_mount_t *m, uint64_t id, ext2_inode_t *in)
{
    if (m->is_fat) {
        int rc = m->format==DISK_EXFAT ? xf_inode(&m->xf,id,in) : fv_inode(&m->fat,id,in);
        if (!rc) in->i_uid = m->options.uid;
        return rc;
    }
    if (ext2_volume_inode(&m->ext,id,in)) return -EIO;
    unsigned type = in->i_mode & EXT2_S_IFMT;
    if (type != EXT2_S_IFDIR && type != EXT2_S_IFREG) return -EOPNOTSUPP;
    /* Indexed directories, extended attributes, immutable/append-only
     * files and high owner ids need semantics this writer cannot preserve. */
    if (in->i_osd2[4] || in->i_osd2[5] || in->i_osd2[6] || in->i_osd2[7] ||
        (m->writable && (in->i_file_acl || in->i_osd2[0] || in->i_osd2[1] ||
         in->i_osd2[2] || in->i_osd2[3] || (in->i_mode & 07000) ||
         (in->i_flags && !m->ext.extents))))
        return -EOPNOTSUPP;
    if (m->ext.extents) {
        uint32_t allowed=EXT_INODE_EXTENTS | (type==EXT2_S_IFDIR ? EXT_INODE_INDEX : 0);
        if (in->i_flags & ~allowed) return -EOPNOTSUPP;
        if (m->writable) {
            int rc=ext4_mutable(&m->ext,id,in);
            if (rc) return rc;
        }
    }
    return ext2_volume_size(&m->ext,in) < 0 ? -EIO : 0;
}

static int64_t size_of(disk_mount_t *m, const ext2_inode_t *in)
{
    if (m->format==DISK_EXFAT) return ((uint64_t)in->i_dir_acl<<32) | in->i_size;
    return m->is_fat ? in->i_size : ext2_volume_size(&m->ext,in);
}

static int next_entry(disk_mount_t *m, uint64_t dir_id, const ext2_inode_t *dir, uint32_t *pos,
                      char *name, uint8_t *type, uint64_t *id)
{
    if ((dir->i_mode & EXT2_S_IFMT) != EXT2_S_IFDIR) return -ENOTDIR;
    if (m->format==DISK_EXFAT) return xf_next(&m->xf,dir,pos,name,type,id);
    if (m->is_fat) return fv_next(&m->fat,dir,pos,name,type,id);
    uint32_t ino;
    int rc = ext2_volume_next(&m->ext,dir_id,dir,pos,name,type,&ino);
    if (!rc) *id = ino;
    return rc;
}

/* Only return an actionable basename for the final component. In
 * particular a missing intermediate directory must not trigger O_CREAT. */
static int lookup(disk_mount_t *m, const char *p, disk_path_t *path)
{
    path->id = EXT2_ROOT_INODE;
    path->name = 0;
    int rc = get_inode(m,path->id,&path->in);
    while (!rc && *p) {
        if ((path->in.i_mode & EXT2_S_IFMT) != EXT2_S_IFDIR) return -ENOTDIR;
        if (!permitted(m,&path->in,1)) return -EACCES;
        const char *start = p;
        while (*p && *p != '/') p++;
        unsigned len = p-start;
        if (!len || len>255 || (start[0]=='.' && (len==1 || (len==2 && start[1]=='.'))))
            return -EINVAL;
        char part[256], entry[256] = {0};
        __builtin_memcpy(part,start,len);
        part[len]=0;
        path->parent = path->id;
        path->dir = path->in;
        if (!*p) path->name = start;
        uint32_t pos = 0;
        for (;;) {
            uint8_t type;
            rc = next_entry(m,path->parent,&path->dir,&pos,entry,&type,&path->id);
            if (rc) return rc;
            if (m->format==DISK_EXFAT ? xf_equal(&m->xf,entry,part) :
                m->is_fat ? fv_equal(entry,part) : !__builtin_memcmp(entry,part,len+1)) break;
        }
        if (path->name && m->format==DISK_EXFAT)
            path->exact_name = !__builtin_memcmp(entry,part,len+1);
        if (path->id == EXT2_ROOT_INODE || path->id == path->parent) return -EIO;
        if (!m->is_fat && path->id < (m->ext.sb.s_rev_level ? m->ext.sb.s_first_ino : 11))
            return -EIO;
        rc = get_inode(m,path->id,&path->in);
        if (!rc && (!path->in.i_links_count || path->in.i_dtime)) return -EIO;
        if (*p) p++;
    }
    return rc;
}

static int set_clean(disk_mount_t *m, int clean)
{
    if (m->format==DISK_EXFAT) return xf_state(&m->xf,clean);
    if (m->is_fat) return fv_state(&m->fat,clean);
    return ext2_volume_state(&m->ext,clean ? EXT2_VALID_FS : 0);
}

/* Order the dirty marker before the first mutation. Even a failed barrier
 * leaves an outstanding state change for detach to drain or report. */
static int begin_change(disk_mount_t *m)
{
    if (m->journal) return journal_begin(m->journal);
    if (m->failed) return -EIO;
    if (m->state != DIRTY) {
        m->state = MARKING;
        if (set_clean(m,0) || blkdev_flush(m->dev)) return -EIO;
        m->state = DIRTY;
    }
    return 0;
}

int disk_sync(void *ctx, int clean)
{
    disk_mount_t *m = ctx;
    irqflags_t fl = spin_lock_irqsave(&m->lock);
    int rc = 0;
    if (!blkdev_online(m->dev)) rc = -ENODEV;
    else if (m->journal) rc=m->failed ? -EIO : journal_sync(m->journal);
    else if (m->writable && m->state != CLEAN) {
        if (m->format==DISK_EXFAT) rc=m->xf.failed ? -EIO : 0;
        else rc = m->is_fat ? fv_sync(&m->fat) : ext2_volume_sync(&m->ext);
        if (m->failed || (!m->is_fat && (m->ext.sb.s_state & EXT2_ERROR_FS))) rc = -EIO;
        /* On shutdown an open, nameless inode still needs final close.
         * It is not safe to advertise a clean filesystem in that state. */
        for (unsigned i=0; clean && i<HANDLE_COUNT; i++)
            if (m->handles[i].mount && m->handles[i].unlinked) clean=0;
        if (!rc && clean) {
            if (blkdev_flush(m->dev)) rc = -EIO;
            else if (set_clean(m,1) || blkdev_flush(m->dev)) {
                /* Data is durable, but the clean marker may have landed.
                 * If rollback fails, begin_change must retry the dirty
                 * marker before any further mutation. */
                if (set_clean(m,0) || blkdev_flush(m->dev)) m->state = MARKING;
                rc = -EIO;
            } else m->state = CLEAN;
        }
    }
    spin_unlock_irqrestore(&m->lock,fl);
    return rc;
}

int disk_detach(void *ctx, uint64_t generation, int discard)
{
    disk_mount_t *m = ctx;
    if (generation && generation != m->dev->generation) return -ENODEV;
    if (!holds(CAP_KIND_DISK_ADMIN,m->writable ? CAP_RIGHTS_WRITE : CAP_RIGHTS_READ))
        return -ENOCAP;
    if (discard) return generation && !blkdev_online(m->dev) ? 0 : -EINVAL;
    return disk_sync(m,1);
}

void disk_destroy(void *ctx)
{
    disk_mount_t *m = ctx;
    journal_close(m->journal);
    if (m->format==DISK_EXFAT) xf_drop(&m->xf);
    if (!m->is_fat) ext2_volume_drop(&m->ext);
    blkdev_release(m->dev);
    kva_free_pages(m,DISK_PAGES);
}

static int detect(blkdev_t *d, enum disk_format *format)
{
    uint8_t b[1024];
    if (!d->read || d->block_size!=512 || d->block_count<4) return -ENODEV;
    if (d->read(d,0,1,b)) return -EIO;
    if (!__builtin_memcmp(b+3,"EXFAT   ",8)) *format=DISK_EXFAT;
    else if (!__builtin_memcmp(b+82,"FAT32   ",8)) *format=DISK_FAT32;
    else {
        if (d->read(d,2,2,b)) return -EIO;
        if (ext_u16(b+56)!=EXT2_MAGIC) *format=DISK_FAT32;
        else if (ext_u32(b+96)&EXT_EXTENTS) *format=DISK_EXT4;
        else if (ext_u32(b+92)&EXT_HAS_JOURNAL) *format=DISK_EXT3;
        else *format=DISK_EXT2;
    }
    return 0;
}

static int load_disk(const char *source, enum disk_format format, int writable,
                     const disk_options_t *options, int checking, disk_mount_t **out)
{
    if (!holds(CAP_KIND_DISK_ADMIN,CAP_RIGHTS_READ) ||
        ((writable || options->publish) && !holds(CAP_KIND_DISK_ADMIN,CAP_RIGHTS_WRITE)))
        return -ENOCAP;
    blkdev_t *dev = blkdev_claim_version(source,options->generation);
    if (!dev) return -EBUSY;
    if (dev->system == BLK_BOOT_FILES || (dev->system && (checking || options->publish))) {
        blkdev_release(dev);
        return -EPERM;
    }
    int rc=format==DISK_AUTO ? detect(dev,&format) : 0;
    if (!rc && (unsigned)format>DISK_EXFAT) rc=-EOPNOTSUPP;
    if (!rc && writable && !dev->write) rc=-EROFS;
    if (!rc && checking && writable && format!=DISK_EXT3 && format!=DISK_EXT4)
        rc=-EOPNOTSUPP;
    if (rc) { blkdev_release(dev); return rc; }
    disk_mount_t *m = kva_alloc_pages(DISK_PAGES);
    if (!m) { blkdev_release(dev); return -ENOMEM; }
    __builtin_memset(m,0,sizeof(*m));
    m->lock = (spinlock_t)SPINLOCK_INIT;
    m->dev = dev;
    m->options = *options;
    m->format = format;
    m->is_fat = format==DISK_FAT32 || format==DISK_EXFAT;
    m->writable = writable;
    static uint64_t identity = 256;
    m->id = __atomic_fetch_add(&identity,1,__ATOMIC_RELAXED);
    if (format==DISK_EXFAT) rc=xf_load(&m->xf,dev);
    else if (m->is_fat) rc=fv_load(&m->fat,dev);
    else {
        unsigned version=format==DISK_EXT4 ? 4 : format==DISK_EXT3 ? 3 : 2;
        rc=ext_load_data(&m->ext,dev,version,writable);
        if (!rc && m->ext.sb.s_state != EXT2_VALID_FS) rc=-EIO;
        if (!rc && checking && writable &&
            (!(m->ext.sb.s_feature_compat & EXT_HAS_JOURNAL) ||
             (!(m->ext.sb.s_feature_incompat & EXT_NEEDS_RECOVERY) && !m->ext.orphan)))
            rc=-EINVAL;
        if (!rc && version>=3) {
            if (writable) rc=blkdev_flush(dev);
            if (!rc) rc=journal_open(&m->ext,&m->journal);
            if (!rc && checking && !writable && version==4) rc=ext4_bitmaps(&m->ext);
        }
    }
    ext2_inode_t root;
    if (!rc) rc = get_inode(m,EXT2_ROOT_INODE,&root);
    if (!rc && ((root.i_mode & EXT2_S_IFMT) != EXT2_S_IFDIR ||
        (!m->is_fat && (!root.i_size || root.i_size % m->ext.block_size)))) rc = -EIO;
    if (!rc && writable && !m->journal) rc=blkdev_flush(dev);
    if (!rc && !blkdev_online(dev)) rc = -ENODEV;
    if (rc) disk_destroy(m);
    else *out=m;
    return rc;
}

int disk_attach(const char *source, const char *target, enum disk_format format, int writable,
                const disk_options_t *options)
{
    disk_mount_t *m;
    int rc=load_disk(source,format,writable,options,0,&m);
    if (rc) return rc;
    rc=mount_add(target,MOUNT_FS_DISK,m);
    if (rc) disk_destroy(m);
    return rc;
}

int disk_check(const char *source, uint64_t generation, int replay)
{
    if (!generation) return -EINVAL;
    disk_options_t options={ .generation=generation };
    disk_mount_t *m;
    int rc=load_disk(source,DISK_AUTO,replay,&options,1,&m);
    if (rc) return rc;
    int format=m->format;
    if (replay) rc=disk_sync(m,1);
    disk_destroy(m);
    return rc ? rc : format;
}

void disk_info(void *ctx, mount_info_t *out)
{
    disk_mount_t *m = ctx;
    irqflags_t fl = spin_lock_irqsave(&m->lock);
    __builtin_memcpy(out->source,m->dev->name,sizeof(out->source));
    out->generation = m->dev->generation;
    static const char *const names[]={"ext2","fat32","ext3","ext4","exfat"};
    out->type = names[m->format];
    out->writable = m->writable;
    out->offline = !blkdev_online(m->dev);
    if (m->format==DISK_EXFAT) {
        out->total_kb=(uint64_t)m->xf.clusters*m->xf.spc/2;
        out->free_kb=(uint64_t)m->xf.free*m->xf.spc/2;
    } else if (m->is_fat) {
        out->total_kb = (uint64_t)m->fat.clusters*m->fat.spc/2;
        if (m->fat.free != UINT32_MAX) out->free_kb = (uint64_t)m->fat.free*m->fat.spc/2;
    } else {
        out->total_kb = (uint64_t)m->ext.sb.s_blocks_count*(m->ext.block_size/1024);
        out->free_kb = (uint64_t)m->ext.sb.s_free_blocks_count*(m->ext.block_size/1024);
    }
    spin_unlock_irqrestore(&m->lock,fl);
}

static int is_open(disk_mount_t *m, uint64_t id)
{
    /* A directory can transition from NoFatChain to FAT during growth.
     * Its existing entries retain their slots; bit 31 is a walk hint. */
    uint64_t mask=m->format==DISK_EXFAT ? ~(1ULL<<31) : UINT64_MAX;
    for (unsigned i=0;i<HANDLE_COUNT;i++)
        if (m->handles[i].mount && !((m->handles[i].id ^ id)&mask)) return 1;
    return 0;
}

static int create_entry(disk_mount_t *m, disk_path_t *p, uint16_t mode, int dir)
{
    if (!p->name) return -ENOENT;
    if (!permitted(m,&p->dir,3)) return -EACCES;
    if (begin_change(m)) return -EIO;
    uint32_t ino;
    int rc;
    m->epoch++;
    if (m->format==DISK_EXFAT)
        rc=xf_create(&m->xf,p->parent,&p->dir,p->name,dir,&p->id);
    else if (m->is_fat)
        rc = fv_create(&m->fat,p->dir.i_block[0],p->name,dir,&p->id);
    else {
        uint32_t uid=0,gid=0;
        if (sched_current()->is_user) { uid=current_proc()->uid; gid=current_proc()->gid; }
        if (uid > UINT16_MAX || gid > UINT16_MAX) return -EINVAL;
        rc = ext2_volume_create(&m->ext,p->parent,p->name,
              (dir ? EXT2_S_IFDIR : EXT2_S_IFREG) | (mode & 0777),uid,gid,&ino);
        if (!rc) p->id=ino;
    }
    return rc ? rc : get_inode(m,p->id,&p->in);
}

static int drop_link(disk_mount_t *m, disk_path_t *p, int dir)
{
    if (dir) {
        /* Removing the name may also have converted an indexed parent to
         * a linear directory. Do not restore its stale index flag. */
        if (ext2_volume_inode(&m->ext,p->parent,&p->dir)) return -EIO;
        p->dir.i_links_count--;
        if (ext2_volume_store(&m->ext,p->parent,&p->dir)) return -EIO;
        p->in.i_links_count=0;
    } else if (p->in.i_links_count) p->in.i_links_count--;
    else return -EIO;
    if (ext2_volume_store(&m->ext,p->id,&p->in)) return -EIO;
    if (p->in.i_links_count) return 0;
    if (!is_open(m,p->id)) return ext2_volume_reclaim(&m->ext,p->id);
    if (m->journal) return journal_orphan(m->journal,p->id,&p->in);
    for (unsigned i=0; i<HANDLE_COUNT; i++)
        if (m->handles[i].mount && m->handles[i].id==p->id) m->handles[i].unlinked=1;
    return 0;
}

static int change_locked(disk_mount_t *m, enum disk_change op, const char *rel,
                         const char *to, uint16_t mode)
{
    disk_path_t p, dest;
    int rc = lookup(m,rel,&p);
    if (op==DISK_MKDIR) return rc==-ENOENT ? create_entry(m,&p,mode,1) : rc ? rc : -EEXIST;
    if (rc) return rc;
    if (!p.name) return -EBUSY;
    int dir = (p.in.i_mode & EXT2_S_IFMT)==EXT2_S_IFDIR;
    if (!permitted(m,&p.dir,3) || (m->is_fat && !permitted(m,&p.in,2))) return -EACCES;
    if ((m->is_fat || dir) && is_open(m,p.id))
        return -EBUSY;
    if (op==DISK_RENAME) {
        rc=lookup(m,to,&dest);
        if (rc && rc!=-ENOENT) return rc;
        if (!dest.name) return rc ? rc : -EBUSY;
        if (!permitted(m,&dest.dir,3)) return -EACCES;
        int replace = !rc;
        int same = replace && p.id==dest.id;
        /* exFAT preserves spelling even when both names resolve to one entry. */
        if (same && (m->format!=DISK_EXFAT || dest.exact_name)) return 0;
        if (dir && p.parent != dest.parent) return -EOPNOTSUPP;
        if (replace && !same && (dir || (dest.in.i_mode & EXT2_S_IFMT)==EXT2_S_IFDIR)) return -EEXIST;
        if (replace && m->is_fat && is_open(m,dest.id)) return -EBUSY;
        if (replace && m->is_fat && !permitted(m,&dest.in,2)) return -EACCES;
        if (begin_change(m)) return -EIO;
        m->epoch++;
        if (m->format==DISK_EXFAT)
            return xf_rename(&m->xf,p.id,dest.parent,&dest.dir,dest.name,replace ? dest.id : 0);
        if (m->is_fat)
            return fv_rename(&m->fat,p.dir.i_block[0],p.id,dest.dir.i_block[0],
                             dest.name,replace ? dest.id : 0);
        /* Replace in place. Removing the target before adding the new
         * name could lose the original on a full disk. */
        if (replace) {
            rc=ext2_volume_replace(&m->ext,dest.parent,dest.name,p.id);
            if (rc) return -EIO;
        } else {
            rc=ext2_volume_add(&m->ext,dest.parent,p.id,dest.name,
                               dir ? EXT2_FT_DIR : EXT2_FT_REG_FILE);
            if (rc) return rc;
        }
        if (ext2_volume_remove(&m->ext,p.parent,p.name)) return -EIO;
        return replace ? drop_link(m,&dest,0) : 0;
    }
    if (dir != (op==DISK_RMDIR)) return dir ? -EISDIR : -ENOTDIR;
    if (dir) {
        uint32_t pos=0;
        char name[256];
        uint8_t type;
        uint64_t id;
        while (!(rc=next_entry(m,p.id,&p.in,&pos,name,&type,&id))) {
            if (name[0]!='.' || (name[1] && (name[1]!='.' || name[2]))) return -ENOTEMPTY;
        }
        if (rc!=-ENOENT) return rc;
    }
    if (begin_change(m)) return -EIO;
    m->epoch++;
    if (m->format==DISK_EXFAT) return xf_remove(&m->xf,p.id);
    if (m->is_fat) return fv_remove(&m->fat,p.dir.i_block[0],p.id);
    if (ext2_volume_remove(&m->ext,p.parent,p.name)) return -EIO;
    return drop_link(m,&p,dir);
}

int disk_change(void *ctx, enum disk_change op, const char *rel, const char *to, uint16_t mode)
{
    disk_mount_t *m=ctx;
    int rc=authorize(m,1);
    if (rc) return rc;
    irqflags_t fl=spin_lock_irqsave(&m->lock);
    rc=change_locked(m,op,rel,to,mode);
    rc=journal_finish(m->journal,rc);
    if (rc==-EIO && m->state==DIRTY) m->failed=1;
    spin_unlock_irqrestore(&m->lock,fl);
    return rc;
}

static int disk_read_file(void *priv, void *buf, uint64_t off, uint64_t n)
{
    disk_handle_t *h=priv;
    disk_mount_t *m=h->mount;
    int rc=authorize(m,0);
    if (rc) return rc;
    irqflags_t fl=spin_lock_irqsave(&m->lock);
    ext2_inode_t in;
    rc=get_inode(m,h->id,&in);
    if (!rc && (in.i_mode & EXT2_S_IFMT)!=EXT2_S_IFREG) rc=-EISDIR;
    if (!rc && !permitted(m,&in,4)) rc=-EACCES;
    if (n>INT32_MAX) n=INT32_MAX;
    if (!rc) {
        if (m->format==DISK_EXFAT) rc=xf_read(&m->xf,&in,buf,off,n);
        else if (m->is_fat) rc=fv_read(&m->fat,&in,buf,off,n);
        else rc=ext2_volume_read(&m->ext,h->id,&in,buf,off,n);
    }
    spin_unlock_irqrestore(&m->lock,fl);
    return rc;
}

static int disk_write_at(void *priv, const void *buf, uint32_t n, uint64_t *pos, int append)
{
    disk_handle_t *h=priv;
    disk_mount_t *m=h->mount;
    int rc=authorize(m,1);
    if (rc) return rc;
    if (!h->writable) return -EBADF;
    irqflags_t fl=spin_lock_irqsave(&m->lock);
    ext2_inode_t in;
    rc=get_inode(m,h->id,&in);
    if (!rc && !permitted(m,&in,2)) rc=-EACCES;
    if (!rc) rc=begin_change(m);
    if (!rc) {
        if (append) *pos=size_of(m,&in);
        if (m->format==DISK_EXFAT) rc=xf_write(&m->xf,h->id,buf,*pos,n);
        else if (m->is_fat) rc=fv_write(&m->fat,h->id,buf,*pos,n);
        else rc=ext2_volume_write(&m->ext,h->id,buf,*pos,n);
        rc=journal_finish(m->journal,rc);
        if (rc>0) *pos+=rc;
        if (rc==-EIO && !m->journal) m->failed=1;
    }
    spin_unlock_irqrestore(&m->lock,fl);
    return rc;
}

static int disk_chmod(void *priv, uint16_t mode)
{
    disk_handle_t *h=priv;
    disk_mount_t *m=h->mount;
    int rc=authorize(m,1);
    if (rc) return rc;
    if (!h->writable || (mode & ~0777)) return -EACCES;
    irqflags_t fl=spin_lock_irqsave(&m->lock);
    ext2_inode_t in;
    rc=get_inode(m,h->id,&in);
    if (!rc && sched_current()->is_user && in.i_uid!=current_proc()->uid) rc=-EACCES;
    if (!rc && m->is_fat && mode!=(in.i_mode & 0777)) rc=-EOPNOTSUPP;
    if (!rc && !m->is_fat && !(rc=begin_change(m))) {
        in.i_mode=(in.i_mode & EXT2_S_IFMT) | mode;
        rc=ext2_volume_store(&m->ext,h->id,&in);
        rc=journal_finish(m->journal,rc);
    }
    spin_unlock_irqrestore(&m->lock,fl);
    return rc;
}

static int disk_readdir(void *priv, uint64_t index, char *name, uint8_t *type)
{
    disk_handle_t *h=priv;
    disk_mount_t *m=h->mount;
    int rc=authorize(m,0);
    if (rc) return rc;
    irqflags_t fl=spin_lock_irqsave(&m->lock);
    ext2_inode_t in;
    rc=get_inode(m,h->id,&in);
    if (!rc && !permitted(m,&in,4)) rc=-EACCES;
    if (h->epoch!=m->epoch || h->next!=index) {
        h->epoch=m->epoch;
        h->pos=h->next=0;
    }
    while (!rc && h->next<=index) {
        uint64_t id;
        rc=next_entry(m,h->id,&in,&h->pos,name,type,&id);
        if (!rc) h->next++;
    }
    spin_unlock_irqrestore(&m->lock,fl);
    return rc;
}

static void disk_dup(void *priv) { refcount_inc(&((disk_handle_t *)priv)->refs); }
static void disk_close(void *priv)
{
    disk_handle_t *h=priv;
    if (!refcount_dec_and_test(&h->refs)) return;
    disk_mount_t *m=h->mount;
    irqflags_t fl=spin_lock_irqsave(&m->lock);
    h->mount=0;
    if (blkdev_online(m->dev) && !is_open(m,h->id)) {
        if (m->journal && m->ext.orphan) {
            ext2_inode_t in;
            if (get_inode(m,h->id,&in) || (!in.i_links_count &&
                (journal_begin(m->journal) ||
                 journal_finish(m->journal,journal_reclaim(m->journal,h->id))))) m->failed=1;
        } else if (h->unlinked && ext2_volume_reclaim(&m->ext,h->id)) m->failed=1;
    }
    spin_unlock_irqrestore(&m->lock,fl);
    mount_release(m);
}

static void fill_stat(disk_mount_t *m, uint64_t id, const ext2_inode_t *in, k_stat_t *out)
{
    *out=(k_stat_t){ .st_dev=m->id, .st_ino=id, .st_nlink=in->i_links_count,
        .st_mode=in->i_mode & (EXT2_S_IFMT | (m->writable ? 0777 : 0555)),
        .st_uid=in->i_uid, .st_gid=in->i_gid, .st_size=size_of(m,in),
        .st_blksize=m->format==DISK_EXFAT ? 512u*m->xf.spc :
                    m->is_fat ? 512u*m->fat.spc : m->ext.block_size,
        .st_blocks=in->i_blocks, .st_atime=in->i_atime, .st_mtime=in->i_mtime,
        .st_ctime=in->i_ctime };
    if (m->format==DISK_EXFAT)
        out->st_blocks=((out->st_size+out->st_blksize-1)/out->st_blksize)*m->xf.spc;
    if (m->format==DISK_EXFAT) out->st_ino &= ~(1ULL<<31);
    if ((in->i_mode & EXT2_S_IFMT)==EXT2_S_IFREG) out->st_mode &= ~0111u;
}

static int disk_fstat(void *priv, k_stat_t *out)
{
    disk_handle_t *h=priv;
    disk_mount_t *m=h->mount;
    int rc=authorize(m,0);
    if (rc) return rc;
    irqflags_t fl=spin_lock_irqsave(&m->lock);
    ext2_inode_t in;
    rc=get_inode(m,h->id,&in);
    if (!rc) fill_stat(m,h->id,&in,out);
    spin_unlock_irqrestore(&m->lock,fl);
    return rc;
}

int disk_stat(void *ctx, const char *rel, k_stat_t *out)
{
    disk_mount_t *m=ctx;
    int rc=authorize(m,0);
    if (rc) return rc;
    irqflags_t fl=spin_lock_irqsave(&m->lock);
    disk_path_t path;
    rc=lookup(m,rel,&path);
    if (!rc) fill_stat(m,path.id,&path.in,out);
    spin_unlock_irqrestore(&m->lock,fl);
    return rc;
}

static int disk_fsync(void *priv)
{
    disk_mount_t *m=((disk_handle_t *)priv)->mount;
    int rc=authorize(m,0);
    if (rc || !m->writable) return rc;
    rc=disk_sync(m,0);
    return rc || m->journal ? rc : blkdev_flush(m->dev);
}

static const vfs_ops_t disk_ops = {
    .read=disk_read_file, .write_at=disk_write_at, .chmod=disk_chmod,
    .readdir=disk_readdir, .close=disk_close, .dup=disk_dup, .stat=disk_fstat,
    .sync=disk_fsync, .seekable=1
};

/* The caller pins the open description. Neither its mount nor the journal
 * binding can change during that lifetime. */
int disk_file_journaled(const vfs_file_t *f)
{
    return f->ops==&disk_ops && ((disk_handle_t *)f->priv)->mount->journal!=NULL;
}

int disk_open(void *ctx, const char *rel, int flags, uint16_t mode, vfs_file_t *out)
{
    disk_mount_t *m=ctx;
    int write=flags & VFS_O_ACCMODE;
    int rc=authorize(m,0);
    if (!rc && (write || (flags & (VFS_O_CREAT | VFS_O_APPEND | VFS_O_TRUNC))))
        rc=authorize(m,1);
    if (rc) return rc;
    irqflags_t fl=spin_lock_irqsave(&m->lock);
    disk_handle_t *h=0;
    for (unsigned i=0;i<HANDLE_COUNT;i++)
        if (!m->handles[i].mount) { h=&m->handles[i]; break; }
    disk_path_t p;
    rc=h ? lookup(m,rel,&p) : -EMFILE;
    if (rc==-ENOENT && (flags & VFS_O_CREAT) && !(flags & 0200000))
        rc=create_entry(m,&p,mode & 0666,0);
    else if (!rc) {
        int dir=(p.in.i_mode & EXT2_S_IFMT)==EXT2_S_IFDIR;
        int modify=write || (flags & VFS_O_TRUNC);
        unsigned want=(modify ? 2 : 0) | (write==VFS_O_WRONLY ? 0 : 4);
        if ((flags & VFS_O_CREAT) && (flags & VFS_O_EXCL)) rc=-EEXIST;
        else if (dir && modify) rc=-EISDIR;
        else if (!dir && (flags & 0200000)) rc=-ENOTDIR;
        else if (!permitted(m,&p.in,want)) rc=-EACCES;
        else if ((flags & VFS_O_TRUNC) && !(rc=begin_change(m))) {
            if (m->format==DISK_EXFAT) rc=xf_truncate(&m->xf,p.id);
            else if (m->is_fat) rc=fv_truncate(&m->fat,p.id);
            else rc=ext2_volume_truncate(&m->ext,p.id,&p.in);
            if (!rc) rc=get_inode(m,p.id,&p.in);
        }
    }
    rc=journal_finish(m->journal,rc);
    if (rc==-EIO && m->state==DIRTY && (flags & (VFS_O_CREAT|VFS_O_TRUNC))) m->failed=1;
    if (!rc) {
        *h=(disk_handle_t){ .mount=m, .id=p.id, .writable=write };
        refcount_init(&h->refs,1);
        *out=(vfs_file_t){ .ops=&disk_ops, .priv=h, .kflags=VFS_KF_NOEXEC,
                          .size=size_of(m,&p.in), .flags=flags };
        if (flags & VFS_O_APPEND) out->offset=out->size;
    }
    spin_unlock_irqrestore(&m->lock,fl);
    return rc;
}
