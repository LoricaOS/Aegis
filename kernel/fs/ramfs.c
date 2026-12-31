/* kernel/fs/ramfs.c — in-memory filesystem, multi-instance.
 * See ramfs.h for the inode/dentry design.  Inodes own data + identity;
 * dentries are flat-named links.  An inode is freed only when its last dentry
 * (nlink) and last open fd (open_count) are gone, so the vfs handle (priv =
 * inode*) is never aliased to the wrong file. */
#include "ramfs.h"
#include "kva.h"
#include "spinlock.h"
#include "sched.h"
#include "proc.h"
#include "../include/aegis_errno.h"
#include <stdint.h>

/* ── string helpers ───────────────────────────────────────────────────── */

static int
rfs_streq(const char *a, const char *b)
{
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}

static void
rfs_strcpy(char *dst, const char *src, uint32_t max)
{
    uint32_t i;
    for (i = 0; i < max - 1 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = '\0';
}

/* rfs_name_ok — reject a name that would not fit the dentry.
 *
 * rfs_strcpy TRUNCATES, and these are flat relative paths ("a/b/c"), so two
 * long paths sharing a 127-byte prefix collapsed onto ONE dentry: the second
 * create silently returned the first file. Refuse instead of aliasing. */
static int
rfs_name_ok(const char *name)
{
    uint32_t i = 0;
    while (name[i]) {
        if (i >= RAMFS_MAX_NAMELEN - 1)
            return 0;
        i++;
    }
    return 1;
}

/* rfs_caller_uid — identity of the calling process, or a sentinel for
 * kernel-internal work (ramfs_populate at boot), which is unrestricted. */
#define RFS_KERNEL_UID 0xFFFFFFFFu
static uint32_t
rfs_caller_uid(void)
{
    aegis_task_t *t = sched_current();
    if (!t || !t->is_user)
        return RFS_KERNEL_UID;
    return current_proc()->uid;
}

/* rfs_may — DAC check against an inode. want: 4=read, 2=write.
 * No uid-0 bypass: authority in Aegis comes from capabilities, not from being
 * root. Kernel-internal callers pass through. */
static int
rfs_may(const ramfs_inode_t *n, uint32_t want)
{
    uint32_t uid = rfs_caller_uid();
    if (uid == RFS_KERNEL_UID)
        return 1;
    uint32_t bits = uid == n->uid ? (n->mode >> 6) & 7
                  : current_proc()->gid == n->gid ? (n->mode >> 3) & 7
                  : n->mode & 7;
    return (bits & want) == want;
}

/* ── inode / dentry helpers (caller holds inst->lock) ─────────────────── */

static ramfs_dent_t *
dent_find(ramfs_t *inst, const char *name)
{
    uint32_t i;
    for (i = 0; i < RAMFS_MAX_DENTS; i++)
        if (inst->dents[i].in_use && rfs_streq(inst->dents[i].name, name))
            return &inst->dents[i];
    return (ramfs_dent_t *)0;
}

/* Flat names still obey the permissions of every real ancestor. The
 * mount root is shared/sticky; nested directories require search and a
 * mutation also needs W+X on the immediate parent. Caller holds inst->lock. */
static int rfs_path_may(ramfs_t *inst, const char *name, int mutate)
{
    if (!rfs_name_ok(name)) return -ENAMETOOLONG;
    if (!*name) return -EINVAL;
    char prefix[RAMFS_MAX_NAMELEN];
    for (uint32_t i = 0; name[i]; i++) {
        prefix[i] = name[i];
        if (name[i] != '/') continue;
        if (i == 0 || name[i-1] == '/') return -EINVAL;
        prefix[i] = '\0';
        ramfs_dent_t *d = dent_find(inst, prefix);
        if (!d) return -ENOENT;
        ramfs_inode_t *parent = &inst->inodes[d->inode];
        if (!parent->is_dir) return -ENOTDIR;
        int final_parent = 1;
        for (uint32_t k = i + 1; name[k]; k++)
            if (name[k] == '/') final_parent = 0;
        if (!rfs_may(parent, mutate && final_parent ? 3 : 1))
            return -EACCES;
        prefix[i] = '/';
    }
    return 0;
}

/* Retire data under the instance lock; free KVA only after dropping it.
 * Otherwise a CPU waiting for this lock cannot ACK the free's TLB shootdown. */
static uint32_t inode_detach_pages(ramfs_inode_t *n, uint8_t **pages)
{
    uint32_t count = n->npages;
    for (uint32_t i = 0; i < count; i++) {
        pages[i] = n->pages[i];
        n->pages[i] = 0;
    }
    n->npages = 0;
    n->size = 0;
    return count;
}

static void rfs_free_pages(uint8_t **pages, uint32_t count)
{
    for (uint32_t i = 0; i < count; i++)
        if (pages[i]) kva_free_pages(pages[i], 1);
}

/* Allocate a fresh inode; returns index or -1. */
static int
inode_alloc(ramfs_t *inst)
{
    uint32_t i;
    for (i = 0; i < RAMFS_MAX_INODES; i++) {
        if (!inst->inodes[i].in_use) {
            ramfs_inode_t *n = &inst->inodes[i];
            n->in_use     = 1;
            n->is_dir     = 0;
            n->nlink      = 0;
            n->open_count = 0;
            n->size       = 0;
            n->npages     = 0;
            n->owner      = inst;
            uint32_t k;
            for (k = 0; k < RAMFS_PAGES_PER_FILE; k++)
                n->pages[k] = (uint8_t *)0;
            return (int)i;
        }
    }
    return -1;
}

/* Free an inode's data + slot once it has no dentry and no open fd. */
static uint32_t
inode_release(ramfs_inode_t *n, uint8_t **pages)
{
    if (n->nlink || n->open_count) return 0;
    uint32_t count = inode_detach_pages(n, pages);
    n->in_use = 0;
    return count;
}

/* Create a name → new-inode link. Returns the inode, or NULL (pools full). */
static ramfs_inode_t *
create_named(ramfs_t *inst, const char *name, uint16_t mode)
{
    uint32_t di;
    for (di = 0; di < RAMFS_MAX_DENTS; di++)
        if (!inst->dents[di].in_use)
            break;
    if (di == RAMFS_MAX_DENTS)
        return (ramfs_inode_t *)0;
    int ii = inode_alloc(inst);
    if (ii < 0)
        return (ramfs_inode_t *)0;
    inst->dents[di].in_use = 1;
    rfs_strcpy(inst->dents[di].name, name, RAMFS_MAX_NAMELEN);
    inst->dents[di].inode = (uint32_t)ii;
    inst->inodes[ii].nlink = 1;
    /* Stamp the creator's identity. Kernel-internal creates (ramfs_populate at
     * boot) land as uid 0 with the same default mode. */
    {
        uint32_t uid = rfs_caller_uid();
        inst->inodes[ii].uid  = (uid == RFS_KERNEL_UID) ? 0u : uid;
        inst->inodes[ii].gid  = uid == RFS_KERNEL_UID ? 0u : current_proc()->gid;
        inst->inodes[ii].mode = mode & 0777u;
    }
    return &inst->inodes[ii];
}

/* Return data page `idx`, allocating it if `alloc`. NULL on OOM / out of range. */
static uint8_t *
inode_page(ramfs_inode_t *n, uint32_t idx, int alloc)
{
    if (idx >= RAMFS_PAGES_PER_FILE)
        return (uint8_t *)0;
    if (!n->pages[idx] && alloc) {
        n->pages[idx] = (uint8_t *)kva_alloc_pages(1);
        if (n->pages[idx]) {
            __builtin_memset(n->pages[idx], 0, 4096);
            if (idx + 1 > n->npages)
                n->npages = (uint16_t)(idx + 1);
        }
    }
    return n->pages[idx];
}

/* Each open owns a description; dup/pins share it, independent opens do not.
 * One KVA page per description keeps allocation out of the namespace lock. */
typedef struct {
    ramfs_t *owner;
    ramfs_inode_t *inode;
    uint64_t position;
    uint32_t refs;
    int flags;
} ramfs_handle_t;

/* ── file-handle vfs_ops (priv = ramfs_handle_t *) ─────────────────────── */

static int
ramfs_read_locked(ramfs_inode_t *n, void *buf, uint64_t off, uint64_t len)
{
    if (off >= n->size) return 0;
    uint64_t avail = n->size - off;
    if (len > avail) len = avail;
    uint8_t *dst = (uint8_t *)buf;
    uint64_t done = 0;
    while (done < len) {
        uint64_t pos   = off + done;
        uint32_t pidx  = (uint32_t)(pos / 4096);
        uint32_t poff  = (uint32_t)(pos % 4096);
        uint64_t chunk = 4096 - poff;
        if (chunk > len - done) chunk = len - done;
        uint8_t *pg = inode_page(n, pidx, 0);
        if (pg)
            __builtin_memcpy(dst + done, pg + poff, chunk);
        else
            __builtin_memset(dst + done, 0, chunk);  /* sparse hole reads zero */
        done += chunk;
    }
    return (int)len;
}

static int
ramfs_read_fn(void *priv, void *buf, uint64_t off, uint64_t len)
{
    ramfs_handle_t *h = priv;
    irqflags_t fl = spin_lock_irqsave(&h->owner->lock);
    int r = ramfs_read_locked(h->inode, buf, off, len);
    spin_unlock_irqrestore(&h->owner->lock, fl);
    return r;
}

static int
ramfs_read_next(void *priv, void *buf, uint64_t len)
{
    ramfs_handle_t *h = priv;
    irqflags_t fl = spin_lock_irqsave(&h->owner->lock);
    int r = ramfs_read_locked(h->inode, buf, h->position, len);
    if (r > 0) h->position += (uint64_t)r;
    spin_unlock_irqrestore(&h->owner->lock, fl);
    return r;
}

/* sys_io supplies a staged kernel buffer. One page of input may straddle
 * two file pages. Allocate outside the lock, then recheck EOF and holes so
 * a concurrent append or truncate cannot split the staged write. */
static int
ramfs_write_core(ramfs_handle_t *h, const void *buf, uint32_t len,
                 uint64_t *pos, int use_handle_pos, int append)
{
    ramfs_inode_t *n = h->inode;
    uint8_t *fresh[2];
    uint32_t count = 0, done = 0;
    if (n->is_dir) return -EISDIR;
    while (done < len) {
        irqflags_t fl = spin_lock_irqsave(&n->owner->lock);
        uint64_t start = append ? n->size : (use_handle_pos ? h->position : *pos);
        if (start >= RAMFS_MAX_SIZE) {
            spin_unlock_irqrestore(&n->owner->lock, fl);
            rfs_free_pages(fresh, count);
            return done ? (int)done : -ENOSPC;
        }
        uint32_t at = (uint32_t)start;
        uint32_t bytes = len - done;
        if (bytes > 4096) bytes = 4096;
        if (bytes > RAMFS_MAX_SIZE - at) bytes = RAMFS_MAX_SIZE - at;
        uint32_t end = at + bytes;
        uint32_t need = 0;
        for (uint32_t i = at / 4096; i <= (end - 1) / 4096; i++)
            if (!n->pages[i]) need++;
        if (need > count) {
            spin_unlock_irqrestore(&n->owner->lock, fl);
            uint8_t *page = kva_alloc_pages(1);
            if (!page) {
                rfs_free_pages(fresh, count);
                return done ? (int)done : -ENOMEM;
            }
            __builtin_memset(page, 0, 4096);
            fresh[count++] = page;
            continue;
        }
        while (at < end) {
            uint32_t idx = at / 4096, off = at % 4096;
            if (!n->pages[idx]) {
                n->pages[idx] = fresh[--count];
                if (idx + 1 > n->npages) n->npages = (uint16_t)(idx + 1);
            }
            uint32_t chunk = 4096 - off;
            if (chunk > end - at) chunk = end - at;
            __builtin_memcpy(n->pages[idx] + off, (const uint8_t *)buf + done, chunk);
            at += chunk;
            done += chunk;
        }
        if (end > n->size) n->size = end;
        if (use_handle_pos) h->position = end;
        else *pos = end;
        spin_unlock_irqrestore(&n->owner->lock, fl);
        if (use_handle_pos) break;
    }
    rfs_free_pages(fresh, count);
    return (int)done;
}

static int
ramfs_write_at(void *priv, const void *buf, uint32_t len, uint64_t *pos, int append)
{
    if (!append && ((int64_t)*pos < 0 || len > UINT64_MAX - *pos)) return -EINVAL;
    return ramfs_write_core(priv, buf, len, pos, 0, append);
}

static int
ramfs_write_next(void *priv, const void *buf, uint64_t len, int flags)
{
    uint32_t n = len > 4096 ? 4096 : (uint32_t)len;
    return ramfs_write_core(priv, buf, n, 0, 1, (flags & VFS_O_APPEND) != 0);
}

static int
ramfs_write_fn(void *priv, const void *buf, uint64_t len)
{
    return ramfs_write_next(priv, buf, len, ((ramfs_handle_t *)priv)->flags);
}

static int64_t
ramfs_lseek(void *priv, int64_t off, int whence)
{
    ramfs_handle_t *h = priv;
    irqflags_t fl = spin_lock_irqsave(&h->owner->lock);
    uint64_t base = whence == 0 ? 0 : whence == 1 ? h->position : h->inode->size;
    if (whence < 0 || whence > 2 || base > INT64_MAX ||
        (off > 0 && base > (uint64_t)(INT64_MAX - off)) ||
        (off < 0 && (uint64_t)(-(off + 1)) + 1 > base)) {
        spin_unlock_irqrestore(&h->owner->lock, fl);
        return -EINVAL;
    }
    h->position = (uint64_t)((int64_t)base + off);
    int64_t result = (int64_t)h->position;
    spin_unlock_irqrestore(&h->owner->lock, fl);
    return result;
}

static void
ramfs_close_fn(void *priv)
{
    ramfs_handle_t *h = priv;
    if (!h) return;
    ramfs_t *inst = h->owner;
    irqflags_t fl = spin_lock_irqsave(&inst->lock);
    if (--h->refs) { spin_unlock_irqrestore(&inst->lock, fl); return; }
    uint8_t *pages[RAMFS_PAGES_PER_FILE];
    uint32_t count = 0;
    if (h->inode) {
        if (h->inode->open_count) h->inode->open_count--;
        count = inode_release(h->inode, pages);
    } else {
        inst->open_dirs--;
    }
    spin_unlock_irqrestore(&inst->lock, fl);
    rfs_free_pages(pages, count);
    kva_free_pages(h, 1);
}

static void
ramfs_dup_fn(void *priv)
{
    ramfs_handle_t *h = priv;
    if (!h) return;
    irqflags_t fl = spin_lock_irqsave(&h->owner->lock);
    h->refs++;
    spin_unlock_irqrestore(&h->owner->lock, fl);
}

static void
inode_stat_locked(ramfs_inode_t *n, k_stat_t *st)
{
    __builtin_memset(st, 0, sizeof(*st));
    st->st_dev   = 3;
    /* Real, distinct inode number (index+1). Every ramfs file used to report
     * st_ino == 1, so nothing could tell two /tmp files apart by identity. */
    st->st_ino   = (uint64_t)(n - n->owner->inodes) + 1;
    st->st_nlink = n->nlink ? n->nlink : 1;
    st->st_mode  = (n->is_dir ? S_IFDIR : S_IFREG) | (n->mode & 07777);
    st->st_uid   = n->uid;
    st->st_gid   = n->gid;
    st->st_size  = (int64_t)n->size;
}

static int
ramfs_stat_fn(void *priv, k_stat_t *st)
{
    ramfs_handle_t *h = priv;
    irqflags_t fl = spin_lock_irqsave(&h->owner->lock);
    inode_stat_locked(h->inode, st);
    spin_unlock_irqrestore(&h->owner->lock, fl);
    return 0;
}

static const vfs_ops_t s_ramfs_ops = {
    .seekable = 1,
    .read_next = ramfs_read_next,
    .write_next = ramfs_write_next,
    .lseek    = ramfs_lseek,
    .read     = ramfs_read_fn,
    .write    = ramfs_write_fn,
    .write_at = ramfs_write_at,
    .close    = ramfs_close_fn,
    .readdir  = 0,
    .dup     = ramfs_dup_fn,
    .stat     = ramfs_stat_fn,
    .poll     = 0,
};

/* Directory descriptions retain an inode, not a rename-sensitive path.
 * Root descriptions have no inode and pin the instance through open_dirs. */
typedef struct {
    ramfs_t *owner;
    ramfs_inode_t *inode;
    uint32_t refs;
} ramfs_dir_handle_t;

static int
ramfs_dir_readdir_fn(void *priv, uint64_t index, char *name_out, uint8_t *type_out)
{
    ramfs_dir_handle_t *h = priv;
    ramfs_t *inst = h->owner;
    irqflags_t fl = spin_lock_irqsave(&inst->lock);
    const char *prefix = "";
    uint32_t plen = 0;
    if (h->inode) {
        /* A removed directory remains valid but empty; do not follow a new
         * directory created under its former name. Renamed directories find
         * their current dentry by retained inode identity. */
        ramfs_dent_t *self = 0;
        for (uint32_t i = 0; i < RAMFS_MAX_DENTS; i++)
            if (inst->dents[i].in_use &&
                &inst->inodes[inst->dents[i].inode] == h->inode) {
                self = &inst->dents[i]; break;
            }
        if (!self) { spin_unlock_irqrestore(&inst->lock, fl); return -1; }
        if (rfs_path_may(inst, self->name, 0) || !rfs_may(h->inode, 5)) {
            spin_unlock_irqrestore(&inst->lock, fl); return -EACCES;
        }
        prefix = self->name;
        while (prefix[plen]) plen++;
    }
    uint64_t found = 0;
    for (uint32_t i = 0; i < RAMFS_MAX_DENTS; i++) {
        ramfs_dent_t *d = &inst->dents[i];
        if (!d->in_use) continue;
        const char *name = d->name;
        if (plen) {
            uint32_t k = 0;
            while (k < plen && name[k] && name[k] == prefix[k]) k++;
            if (k != plen || name[k] != '/') continue;
            name += plen + 1;
        }
        int direct = *name != 0;
        for (uint32_t k = 0; name[k]; k++) if (name[k] == '/') direct = 0;
        if (!direct || rfs_path_may(inst, d->name, 0)) continue;
        if (found++ == index) {
            rfs_strcpy(name_out, name, RAMFS_MAX_NAMELEN);
            *type_out = inst->inodes[d->inode].is_dir ? 4 : 8;
            spin_unlock_irqrestore(&inst->lock, fl);
            return 0;
        }
    }
    spin_unlock_irqrestore(&inst->lock, fl);
    return -1;
}

static void
ramfs_dir_close_fn(void *priv)
{
    ramfs_dir_handle_t *h = priv;
    ramfs_t *inst = h->owner;
    irqflags_t fl = spin_lock_irqsave(&inst->lock);
    if (--h->refs) { spin_unlock_irqrestore(&inst->lock, fl); return; }
    uint8_t *pages[RAMFS_PAGES_PER_FILE];
    uint32_t count = 0;
    if (h->inode) {
        h->inode->open_count--;
        count = inode_release(h->inode, pages);
    } else {
        inst->open_dirs--;
    }
    spin_unlock_irqrestore(&inst->lock, fl);
    rfs_free_pages(pages, count);
    kva_free_pages(h, 1);
}

static void
ramfs_dir_dup_fn(void *priv)
{
    ramfs_dir_handle_t *h = priv;
    irqflags_t fl = spin_lock_irqsave(&h->owner->lock);
    h->refs++;
    spin_unlock_irqrestore(&h->owner->lock, fl);
}

static int
ramfs_root_stat(const ramfs_t *inst, k_stat_t *st)
{
    __builtin_memset(st, 0, sizeof(*st));
    st->st_dev   = 1;
    st->st_ino   = 1;
    st->st_nlink = 2;
    st->st_mode  = S_IFDIR | inst->root_mode;
    return 0;
}

static int
ramfs_dir_stat_fn(void *priv, k_stat_t *st)
{
    ramfs_dir_handle_t *h = priv;
    irqflags_t fl = spin_lock_irqsave(&h->owner->lock);
    if (h->inode) inode_stat_locked(h->inode, st);
    else ramfs_root_stat(h->owner, st);
    spin_unlock_irqrestore(&h->owner->lock, fl);
    return 0;
}

static const vfs_ops_t s_ramfs_dir_ops = {
    .close = ramfs_dir_close_fn,
    .readdir = ramfs_dir_readdir_fn,
    .dup     = ramfs_dir_dup_fn,
    .stat    = ramfs_dir_stat_fn,
    .poll    = 0,
};

/* ── Public API ───────────────────────────────────────────────────────── */
/* ramfs_busy — 1 if any inode in this instance still has an open fd.
 *
 * umount frees the whole ramfs_t, and an open fd's vfs priv points INTO it, so
 * tearing down a busy instance hands the freed pages back to the kva pool while
 * a live fd can still write through them. Checked by sys_umount. */
int
ramfs_busy(ramfs_t *inst)
{
    if (!inst) return 0;
    irqflags_t fl = spin_lock_irqsave(&inst->lock);
    int busy = (inst->open_dirs != 0);   /* dir handles hold the instance itself */
    for (uint32_t i = 0; !busy && i < RAMFS_MAX_INODES; i++) {
        if (inst->inodes[i].in_use && inst->inodes[i].open_count) { busy = 1; break; }
    }
    spin_unlock_irqrestore(&inst->lock, fl);
    return busy;
}


void ramfs_destroy(ramfs_t *inst)
{
    /* No open descriptions or transient users remain. Named files can
     * still own data pages even when no descriptors are open. */
    for (uint32_t i = 0; i < RAMFS_MAX_INODES; i++) {
        ramfs_inode_t *n = &inst->inodes[i];
        if (n->in_use) rfs_free_pages(n->pages, n->npages);
    }
}

void
ramfs_init(ramfs_t *inst, uint16_t root_mode)
{
    uint32_t i;
    for (i = 0; i < RAMFS_MAX_INODES; i++)
        inst->inodes[i].in_use = 0;
    for (i = 0; i < RAMFS_MAX_DENTS; i++)
        inst->dents[i].in_use = 0;
    inst->open_dirs = 0;
    inst->root_mode = root_mode & 07777;
    spinlock_t init = SPINLOCK_INIT;
    inst->lock = init;
}

static int
ramfs_open_handle(ramfs_t *inst, const char *name, int flags, uint16_t mode, vfs_file_t *out, ramfs_dir_handle_t *h)
{
    int access = flags & VFS_O_ACCMODE;
    if (access == VFS_O_ACCMODE || ((flags & VFS_O_TRUNC) && access == VFS_O_RDONLY))
        return -EINVAL;
    uint8_t *pages[RAMFS_PAGES_PER_FILE];
    uint32_t count = 0;
    irqflags_t fl = spin_lock_irqsave(&inst->lock);
    int rc = rfs_path_may(inst, name, 0);
    if (rc) { spin_unlock_irqrestore(&inst->lock, fl); return rc; }
    ramfs_dent_t *d = dent_find(inst, name);
    ramfs_inode_t *n;
    if (!d) {
        if (!h && (flags & VFS_O_CREAT)) {
            spin_unlock_irqrestore(&inst->lock, fl); return 1;
        }
        if (!(flags & VFS_O_CREAT)) { spin_unlock_irqrestore(&inst->lock, fl); return -ENOENT; }
        rc = rfs_path_may(inst, name, 1);
        if (rc) { spin_unlock_irqrestore(&inst->lock, fl); return rc; }
        n = create_named(inst, name, mode);
        if (!n) { spin_unlock_irqrestore(&inst->lock, fl); return -ENOMEM; }
    } else {
        if ((flags & VFS_O_CREAT) && (flags & VFS_O_EXCL)) {
            spin_unlock_irqrestore(&inst->lock, fl); return -EEXIST;
        }
        n = &inst->inodes[d->inode];
        uint32_t want = access == VFS_O_RDWR ? 6u : access == VFS_O_WRONLY ? 2u : 4u;
        if (!rfs_may(n, want)) { spin_unlock_irqrestore(&inst->lock, fl); return -EACCES; }
    }
    if (n->is_dir && access != VFS_O_RDONLY) {
        spin_unlock_irqrestore(&inst->lock, fl); return -EISDIR;
    }
    if (!h) {
        spin_unlock_irqrestore(&inst->lock, fl);
        return 1; /* internal retry: allocate open description unlocked */
    }
    if (flags & VFS_O_TRUNC) count = inode_detach_pages(n, pages);
    n->open_count++;
    if (n->is_dir) {
        *h = (ramfs_dir_handle_t){ .owner = inst, .inode = n, .refs = 1 };
        out->ops = &s_ramfs_dir_ops;
        out->priv = h;
    } else {
        ramfs_handle_t *file = (ramfs_handle_t *)h;
        *file = (ramfs_handle_t){ .owner = inst, .inode = n, .refs = 1, .flags = flags };
        out->ops = &s_ramfs_ops;
        out->priv = file;
    }
    out->offset = 0;
    out->size = n->size;
    out->flags = flags;
    out->kflags = 0;
    spin_unlock_irqrestore(&inst->lock, fl);
    rfs_free_pages(pages, count);
    return 0;
}

int
ramfs_open(ramfs_t *inst, const char *name, int flags, uint16_t mode, vfs_file_t *out)
{
    int rc = ramfs_open_handle(inst, name, flags, mode, out, 0);
    if (rc != 1) return rc;
    /* Allocate outside the namespace lock, then repeat lookup/authorization:
     * a concurrent rename can change the target while allocation is in flight. */
    ramfs_dir_handle_t *h = kva_alloc_pages(1);
    if (!h) return -ENOMEM;
    rc = ramfs_open_handle(inst, name, flags, mode, out, h);
    if (rc) kva_free_pages(h, 1);
    return rc;
}

int
ramfs_stat(ramfs_t *inst, const char *name, k_stat_t *st)
{
    if (!*name) return ramfs_root_stat(inst, st);
    irqflags_t fl = spin_lock_irqsave(&inst->lock);
    int rc = rfs_path_may(inst, name, 0);
    ramfs_dent_t *d = rc ? 0 : dent_find(inst, name);
    if (!d) { spin_unlock_irqrestore(&inst->lock, fl); return rc ? rc : -ENOENT; }
    inode_stat_locked(&inst->inodes[d->inode], st);
    spin_unlock_irqrestore(&inst->lock, fl);
    return 0;
}

int
ramfs_opendir(ramfs_t *inst, vfs_file_t *out)
{
    ramfs_dir_handle_t *h = kva_alloc_pages(1);
    if (!h) return -ENOMEM;
    *h = (ramfs_dir_handle_t){ .owner = inst, .refs = 1 };
    irqflags_t fl = spin_lock_irqsave(&inst->lock);
    inst->open_dirs++;                            /* fd holds the instance */
    spin_unlock_irqrestore(&inst->lock, fl);
    out->ops    = &s_ramfs_dir_ops;
    out->priv   = h;
    out->offset = 0;
    out->size   = 0;
    out->flags  = 0;
    out->kflags = 0;
    return 0;
}

int
ramfs_mkdir(ramfs_t *inst, const char *name, uint16_t mode)
{
    irqflags_t fl = spin_lock_irqsave(&inst->lock);
    if (dent_find(inst, name)) {
        spin_unlock_irqrestore(&inst->lock, fl);
        return -EEXIST;
    }
    int rc = rfs_path_may(inst, name, 1);
    if (rc) { spin_unlock_irqrestore(&inst->lock, fl); return rc; }
    ramfs_inode_t *n = create_named(inst, name, mode);
    if (!n) {
        spin_unlock_irqrestore(&inst->lock, fl);
        return -ENOMEM;
    }
    n->is_dir = 1;
    spin_unlock_irqrestore(&inst->lock, fl);
    return 0;
}

/* ramfs_rmdir — remove a directory marker, POSIX-style: it must exist, be a
 * directory, and be empty. The namespace here is FLAT (a dentry name is the
 * whole relative path, "lb/o.png"), so "empty" means no other live dentry
 * starts with "<name>/". */
int
ramfs_rmdir(ramfs_t *inst, const char *name)
{
    uint32_t nlen = 0;
    while (name[nlen]) nlen++;

    irqflags_t fl = spin_lock_irqsave(&inst->lock);
    int rc = rfs_path_may(inst, name, 1);
    if (rc) { spin_unlock_irqrestore(&inst->lock, fl); return rc; }
    ramfs_dent_t *d = dent_find(inst, name);
    if (!d) { spin_unlock_irqrestore(&inst->lock, fl); return -ENOENT; }
    ramfs_inode_t *n = &inst->inodes[d->inode];
    uint32_t uid = rfs_caller_uid();
    if (uid != RFS_KERNEL_UID && uid != n->uid) {
        spin_unlock_irqrestore(&inst->lock, fl); return -EACCES;
    }
    if (!n->is_dir) { spin_unlock_irqrestore(&inst->lock, fl); return -ENOTDIR; }

    for (int i = 0; i < RAMFS_MAX_DENTS; i++) {
        ramfs_dent_t *e = &inst->dents[i];
        if (!e->in_use || e == d) continue;
        uint32_t k = 0;
        while (k < nlen && e->name[k] == name[k]) k++;
        if (k == nlen && e->name[nlen] == '/') {
            spin_unlock_irqrestore(&inst->lock, fl);
            return -ENOTEMPTY;
        }
    }

    d->in_use = 0;
    if (n->nlink) n->nlink--;
    uint8_t *pages[RAMFS_PAGES_PER_FILE];
    uint32_t count = inode_release(n, pages);
    spin_unlock_irqrestore(&inst->lock, fl);
    rfs_free_pages(pages, count);
    return 0;
}

int
ramfs_unlink(ramfs_t *inst, const char *name)
{
    irqflags_t fl = spin_lock_irqsave(&inst->lock);
    int rc = rfs_path_may(inst, name, 1);
    if (rc) { spin_unlock_irqrestore(&inst->lock, fl); return rc; }
    ramfs_dent_t *d = dent_find(inst, name);
    if (!d) { spin_unlock_irqrestore(&inst->lock, fl); return -ENOENT; }
    ramfs_inode_t *n = &inst->inodes[d->inode];
    if (n->is_dir) { spin_unlock_irqrestore(&inst->lock, fl); return -EISDIR; }
    /* Sticky semantics, as /tmp has had since forever elsewhere: only the
     * owner may remove a name. Without this any process could unlink another's
     * lockfile or runtime state. */
    {
        uint32_t uid = rfs_caller_uid();
        if (uid != RFS_KERNEL_UID && uid != n->uid) {
            spin_unlock_irqrestore(&inst->lock, fl);
            return -EACCES;
        }
    }
    d->in_use = 0;                                /* drop the name             */
    if (n->nlink) n->nlink--;
    uint8_t *pages[RAMFS_PAGES_PER_FILE];
    uint32_t count = inode_release(n, pages);
    spin_unlock_irqrestore(&inst->lock, fl);
    rfs_free_pages(pages, count);
    return 0;
}

int
ramfs_rename(ramfs_t *inst, const char *oldname, const char *newname)
{
    irqflags_t fl = spin_lock_irqsave(&inst->lock);
    if (!rfs_name_ok(newname)) {
        spin_unlock_irqrestore(&inst->lock, fl);
        return -ENAMETOOLONG;
    }
    int rc = rfs_path_may(inst, oldname, 1);
    if (!rc) rc = rfs_path_may(inst, newname, 1);
    if (rc) { spin_unlock_irqrestore(&inst->lock, fl); return rc; }
    uint8_t *pages[RAMFS_PAGES_PER_FILE];
    uint32_t count = 0;
    ramfs_dent_t *src = dent_find(inst, oldname);
    if (!src) { spin_unlock_irqrestore(&inst->lock, fl); return -ENOENT; }
    uint32_t ruid = rfs_caller_uid();
    if (ruid != RFS_KERNEL_UID && ruid != inst->inodes[src->inode].uid) {
        spin_unlock_irqrestore(&inst->lock, fl);
        return -EACCES;                 /* not yours to move */
    }
    if (src == dent_find(inst, newname)) {
        spin_unlock_irqrestore(&inst->lock, fl); return 0;
    }
    uint32_t oldlen = 0, newlen = 0;
    while (oldname[oldlen]) oldlen++;
    while (newname[newlen]) newlen++;
    int is_dir = inst->inodes[src->inode].is_dir;
    if (is_dir && newlen > oldlen &&
        __builtin_memcmp(oldname, newname, oldlen) == 0 && newname[oldlen] == '/') {
        spin_unlock_irqrestore(&inst->lock, fl); return -EINVAL;
    }
    /* Check every renamed child before changing any name. Flat paths must
     * move together or their old ancestor permissions cease to protect them. */
    if (is_dir) {
        for (uint32_t i = 0; i < RAMFS_MAX_DENTS; i++) {
            ramfs_dent_t *d = &inst->dents[i];
            if (!d->in_use) continue;
            uint32_t len = 0;
            while (d->name[len]) len++;
            if (len <= oldlen || __builtin_memcmp(d->name, oldname, oldlen) ||
                d->name[oldlen] != '/') continue;
            if (newlen + len - oldlen >= RAMFS_MAX_NAMELEN) {
                spin_unlock_irqrestore(&inst->lock, fl); return -ENAMETOOLONG;
            }
            char target[RAMFS_MAX_NAMELEN];
            __builtin_memcpy(target, newname, newlen);
            __builtin_memcpy(target + newlen, d->name + oldlen, len - oldlen + 1);
            if (dent_find(inst, target)) {
                spin_unlock_irqrestore(&inst->lock, fl); return -EEXIST;
            }
        }
    }
    /* POSIX replace: if the destination name exists, drop its inode ref. */
    ramfs_dent_t *dst = dent_find(inst, newname);
    if (dst && dst != src) {
        ramfs_inode_t *dn = &inst->inodes[dst->inode];
        if (ruid != RFS_KERNEL_UID && ruid != dn->uid) {
            spin_unlock_irqrestore(&inst->lock, fl);
            return -EACCES;             /* would clobber someone else's file */
        }
        if (dn->is_dir != is_dir) {
            spin_unlock_irqrestore(&inst->lock, fl); return dn->is_dir ? -EISDIR : -ENOTDIR;
        }
        if (is_dir) {
            for (uint32_t i = 0; i < RAMFS_MAX_DENTS; i++) {
                ramfs_dent_t *d = &inst->dents[i];
                uint32_t k = 0;
                while (k < newlen && d->name[k] == newname[k]) k++;
                if (d->in_use && k == newlen && d->name[newlen] == '/') {
                    spin_unlock_irqrestore(&inst->lock, fl); return -ENOTEMPTY;
                }
            }
        }
        dst->in_use = 0;
        if (dn->nlink) dn->nlink--;
        count = inode_release(dn, pages);
    }
    if (is_dir) {
        for (uint32_t i = 0; i < RAMFS_MAX_DENTS; i++) {
            ramfs_dent_t *d = &inst->dents[i];
            if (!d->in_use) continue;
            uint32_t len = 0;
            while (d->name[len]) len++;
            if (len <= oldlen || __builtin_memcmp(d->name, oldname, oldlen) ||
                d->name[oldlen] != '/') continue;
            __builtin_memmove(d->name + newlen, d->name + oldlen, len - oldlen + 1);
            __builtin_memcpy(d->name, newname, newlen);
        }
    }
    rfs_strcpy(src->name, newname, RAMFS_MAX_NAMELEN);
    spin_unlock_irqrestore(&inst->lock, fl);
    rfs_free_pages(pages, count);
    return 0;
}

int
ramfs_populate(ramfs_t *inst, const char *name,
               const uint8_t *kbuf, uint32_t len)
{
    irqflags_t fl = spin_lock_irqsave(&inst->lock);
    ramfs_dent_t  *d = dent_find(inst, name);
    ramfs_inode_t *n;
    if (!d) {
        n = create_named(inst, name, 0644);
        if (!n) { spin_unlock_irqrestore(&inst->lock, fl); return -ENOMEM; }
    } else {
        n = &inst->inodes[d->inode];
    }
    n->size = 0; n->npages = 0;  /* note: assumes no concurrent fd; boot-time use */
    if (len == 0) { spin_unlock_irqrestore(&inst->lock, fl); return 0; }
    if (len > RAMFS_MAX_SIZE) len = RAMFS_MAX_SIZE;
    uint32_t done = 0;
    while (done < len) {
        uint32_t pidx  = done / 4096;
        uint32_t poff  = done % 4096;
        uint8_t *pg = inode_page(n, pidx, 1);
        if (!pg) { spin_unlock_irqrestore(&inst->lock, fl); return -ENOMEM; }
        uint32_t chunk = 4096 - poff;
        if (chunk > len - done) chunk = len - done;
        __builtin_memcpy(pg + poff, kbuf + done, chunk);
        done += chunk;
    }
    n->size = len;
    spin_unlock_irqrestore(&inst->lock, fl);
    return 0;
}
