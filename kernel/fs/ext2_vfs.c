/* ext2_vfs.c — ext2 VFS adapter: per-fd state pool + vfs_ops_t callbacks.
 *
 * Extracted from vfs.c.  Provides the glue between the generic VFS layer
 * (vfs_file_t + vfs_ops_t) and the ext2 filesystem implementation (ext2.h). */

#include "ext2_vfs.h"
#include "ext2.h"
#include "ext2_internal.h"
#include "../include/aegis_errno.h"
#include <stdint.h>

/* ── ext2 fd pool ────────────────────────────────────────────────────── */

/* 256, not 32: a self-hosting `ld` holds ALL ~150 kernel object files open at
 * once during the link — 32 slots exhausted, ext2_pool_alloc returned NULL, and
 * vfs_open mapped that to ENOMEM, so ld failed with "cannot find X: Out of
 * memory" mid-link. Just a bigger static array (ext2_fd_priv_t is tiny). */
#define EXT2_FD_POOL 256
static ext2_fd_priv_t s_ext2_pool[EXT2_FD_POOL];

ext2_fd_priv_t *
ext2_pool_alloc(uint32_t ino)
{
    irqflags_t fl = ext2_lock_acquire();
    uint32_t i;
    for (i = 0; i < EXT2_FD_POOL; i++) {
        /* CAS the claim, don't test-then-set. vfs_open_ex calls this holding
         * no lock, so on SMP two CPUs both read in_use == 0 for the same slot
         * and both returned it — A's fd then read and wrote B's inode, with
         * the DAC/AUTH decision that was made for A's path. The CAS makes
         * exactly one of them win; the loser keeps scanning. */
        uint32_t expected = 0;
        if (__atomic_compare_exchange_n(&s_ext2_pool[i].in_use, &expected, 1u,
                                        0 /* strong */, __ATOMIC_ACQUIRE,
                                        __ATOMIC_RELAXED)) {
            /* The slot is exclusively ours now, so these are plain stores —
             * nothing else can observe it until we hand the pointer back. */
            s_ext2_pool[i].ino          = ino;
            s_ext2_pool[i].write_offset = 0;
            s_ext2_pool[i].next_entry = 0;
            s_ext2_pool[i].dir_pos = 0;
            refcount_init(&s_ext2_pool[i].ref_count, 1);
            ext2_lock_release(fl);
            return &s_ext2_pool[i];
        }
    }
    ext2_lock_release(fl);
    return (ext2_fd_priv_t *)0;
}

/* ponytail: scan the 256 open descriptions; index by inode if this pool grows. */
int ext2_pool_has_inode(uint32_t ino)
{
    for (uint32_t i = 0; i < EXT2_FD_POOL; i++)
        if (s_ext2_pool[i].in_use && s_ext2_pool[i].ino == ino) return 1;
    return 0;
}

void
ext2_pool_free(ext2_fd_priv_t *p)
{
    if (!p) return;
    /* The decrement and the "was I last?" test must be one atomic step: the
     * old read-modify-write could drop two references to 0 concurrently and
     * release the slot twice, handing one inode to two unrelated fds.
     * RELEASE pairs with ext2_pool_alloc's ACQUIRE so the next claimer sees
     * our writes. */
    irqflags_t fl = ext2_lock_acquire();
    if (refcount_dec_and_test(&p->ref_count)) {
        uint32_t ino = p->ino;
        __atomic_store_n(&p->in_use, 0u, __ATOMIC_RELEASE);
        ext2_reclaim_unlinked(ino);
    }
    ext2_lock_release(fl);
}

/* ext2_vfs_ino_of — if (ops,priv) is an ext2 file, return its inode number;
 * else 0. Used by lazy file-backed mmap to record the backing inode in the
 * VMA so the page-fault handler can read file pages on demand via ext2_read. */
uint32_t
ext2_vfs_ino_of(const vfs_ops_t *ops, void *priv)
{
    if (ops != &s_ext2_ops || !priv)
        return 0;
    return ((ext2_fd_priv_t *)priv)->ino;
}

/* ── ext2 vfs_ops_t implementations ──────────────────────────────────── */

static int
ext2_vfs_read_fn(void *priv, void *buf, uint64_t off, uint64_t len)
{
    ext2_fd_priv_t *p = (ext2_fd_priv_t *)priv;
    /* sys_read passes f->offset as off; forward directly. */
    return ext2_read(p->ino, buf, off, len > INT32_MAX ? INT32_MAX : (uint32_t)len);
}

/* Offset-less kernel clients (e.g. adminconf) pass kernel buffers here.
 * User syscalls stage their own copy and use fs_ops.write with a position. */
static int
ext2_vfs_write_fn(void *priv, const void *buf, uint64_t len)
{
    ext2_fd_priv_t *p = (ext2_fd_priv_t *)priv;
    if (len > INT32_MAX) return -EINVAL;
    irqflags_t fl = ext2_lock_acquire();
    int rc = ext2_write(p->ino, buf, p->write_offset, (uint32_t)len);
    if (rc > 0) p->write_offset += (uint32_t)rc;
    ext2_lock_release(fl);
    return rc;
}

/* ext2_vfs_seek_fn — sync the write cursor with lseek. Reads already take
 * f->offset directly (ext2_vfs_read_fn), but writes track their own position,
 * so without this a seek-then-write (e.g. `as` seeking back to patch an ELF
 * header after writing sections) would write at the stale position and produce
 * a corrupt object file. */
static void
ext2_vfs_seek_fn(void *priv, uint64_t offset)
{
    irqflags_t fl = ext2_lock_acquire();
    ((ext2_fd_priv_t *)priv)->write_offset = offset;
    ext2_lock_release(fl);
}

static void
ext2_vfs_close_fn(void *priv)
{
    ext2_pool_free((ext2_fd_priv_t *)priv);
}

static void
ext2_vfs_dup_fn(void *priv)
{
    ext2_fd_priv_t *p = (ext2_fd_priv_t *)priv;
    if (p)
        refcount_inc(&p->ref_count);
}

static int
ext2_vfs_readdir_fn(void *priv, uint64_t index,
                    char *name_out, uint8_t *type_out)
{
    ext2_fd_priv_t *p = (ext2_fd_priv_t *)priv;
    return ext2_readdir_cursor(p->ino, index, &p->next_entry, &p->dir_pos,
                               name_out, type_out);
}

static int
ext2_vfs_stat_fn(void *priv, k_stat_t *st)
{
    ext2_fd_priv_t *p = (ext2_fd_priv_t *)priv;
    int64_t sz = ext2_file_size(p->ino);
    if (sz < 0) return -1;
    ext2_inode_t inode;
    if (ext2_read_inode(p->ino, &inode) != 0) return -1;
    __builtin_memset(st, 0, sizeof(*st));
    st->st_dev     = 2;           /* device 2 = nvme0 */
    st->st_ino     = (uint64_t)p->ino;
    st->st_nlink   = inode.i_links_count ? inode.i_links_count : 1;
    st->st_mode    = (uint32_t)inode.i_mode; /* preserves type + permissions from disk */
    st->st_uid     = (uint32_t)inode.i_uid;
    st->st_gid     = (uint32_t)inode.i_gid;
    st->st_size    = sz;
    st->st_blksize = 4096;
    st->st_blocks  = (int64_t)inode.i_blocks;
    st->st_atime   = (int64_t)inode.i_atime;
    st->st_mtime   = (int64_t)inode.i_mtime;
    st->st_ctime   = (int64_t)inode.i_ctime;
    return 0;
}

const vfs_ops_t s_ext2_ops = {
    .seekable = 1,
    .seek    = ext2_vfs_seek_fn,
    .read    = ext2_vfs_read_fn,
    .write   = ext2_vfs_write_fn,
    .close   = ext2_vfs_close_fn,
    .readdir = ext2_vfs_readdir_fn,
    .dup     = ext2_vfs_dup_fn,
    .stat    = ext2_vfs_stat_fn,
    .poll    = (void *)0,
};
