#include "vfs.h"
#include "ext2_vfs.h"
#include "fs_ops.h"
#include "initrd.h"
#include "ext2.h"
#include "ramfs.h"
#include "mount.h"
#include "procfs.h"
#include "pty.h"
#include "printk.h"
#include "uaccess.h"
#include "cap.h"
#include "sched.h"
#include "proc.h"
#include "dev_table.h"
#include "arch.h"        /* arch_get_ticks() — admin-credential read throttle */
#include "../include/aegis_errno.h"
#include <stdint.h>

/* Anti-brute-force throttle state for the admin elevation credential
 * (/etc/aegis/admin). See the read gate in vfs_open_ex. One read per window,
 * globally, for non-admin user processes. 200 ticks = 2 s at the 100 Hz PIT. */
#define ADMIN_CRED_MIN_TICKS 200u
static volatile uint64_t s_admin_cred_last_read = 0;

static ramfs_t s_run_ramfs;
static ramfs_t s_tmp_ramfs;

void
vfs_init(void)
{
    ramfs_init(&s_run_ramfs);
    ramfs_init(&s_tmp_ramfs);
    printk("[VFS] OK: initialized\n");
    initrd_register();
    procfs_init();
}

/* ── vfs_open ─────────────────────────────────────────────────────────── */

/*
 * vfs_open — resolve path to a vfs_file_t across all registered backends.
 *
 * Priority order:
 *   1. /dev/ptmx, /dev/pts/N -> PTY
 *   2. /proc/  -> procfs
 *   3. /dev/   -> initrd (device files: tty, urandom, random)
 *   4. /tmp/   -> tmp ramfs (volatile storage)
 *   5. /run/   -> run ramfs
 *   6. ext2 primary (writable root)
 *   7. initrd fallback (read-only boot files)
 *
 * flags: open flags forwarded from sys_open.  VFS_O_CREAT causes vfs_open
 *        to call g_rootfs->create() if the file is not found on ext2.
 *
 * Returns 0 on success, -2 (ENOENT) if not found, -12 (ENOMEM) if the
 * ext2 fd pool is exhausted.
 */
/* Collapse ".", ".." and duplicate slashes in an absolute path. */
void
path_canonicalize(const char *in, char *out, uint32_t outsz)
{
    uint32_t oi = 0;                 /* out holds "/a/b" form, no trailing slash */
    const char *p = in;
    while (*p) {
        while (*p == '/') p++;                 /* collapse slashes */
        if (!*p) break;
        const char *s = p;
        while (*p && *p != '/') p++;
        uint32_t clen = (uint32_t)(p - s);
        if (clen == 1 && s[0] == '.') continue;                /* "." */
        if (clen == 2 && s[0] == '.' && s[1] == '.') {          /* ".." */
            while (oi > 0 && out[oi - 1] != '/') oi--;          /* drop last comp */
            if (oi > 0) oi--;                                   /* drop its '/' */
            continue;
        }
        if (oi + 1 + clen >= outsz) break;                     /* truncate safely */
        out[oi++] = '/';
        for (uint32_t k = 0; k < clen; k++) out[oi++] = s[k];
    }
    if (oi == 0) out[oi++] = '/';              /* root */
    out[oi] = '\0';
}

/* A dynamic result pins the instance. Never fall through a draining mount
 * to the underlying root directory. */
static void *
mutation_target(const char *path, const char **rel, int *dynamic)
{
    *dynamic = 0;
    if (path[0]=='/' && path[1]=='t' && path[2]=='m' && path[3]=='p' && path[4]=='/') {
        *rel = path + 5;
        return &s_tmp_ramfs;
    }
    if (path[0]=='/' && path[1]=='r' && path[2]=='u' && path[3]=='n' && path[4]=='/') {
        *rel = path + 5;
        return &s_run_ramfs;
    }
    void *ctx = 0;
    *dynamic = mount_acquire(path, &ctx, rel);
    return ctx;
}

static int mutate_one(const char *path, enum disk_change op, uint16_t mode, int *out_rc)
{
    const char *rel;
    int dynamic;
    void *ctx = mutation_target(path, &rel, &dynamic);
    if (dynamic < 0) { *out_rc = dynamic; return 1; }
    if (!ctx) return 0;
#ifdef CONFIG_FS_EXT2
    if (dynamic == MOUNT_FS_DISK)
        *out_rc = disk_change(ctx, op, rel, 0, mode);
    else
#endif
    if (op == DISK_MKDIR) *out_rc = ramfs_mkdir(ctx, rel, mode);
    else if (op == DISK_RMDIR) *out_rc = ramfs_rmdir(ctx, rel);
    else *out_rc = ramfs_unlink(ctx, rel);
    if (dynamic) mount_release(ctx);
    return 1;
}

/* vfs_ramfs_unlink — if path is on a ramfs mount, unlink it there and set
 * *out_rc; returns 1 if handled, 0 if not a ramfs path (use ext2). */
int
vfs_ramfs_unlink(const char *path, int *out_rc)
{
    return mutate_one(path, DISK_UNLINK, 0, out_rc);
}

/* vfs_ramfs_mkdir — if path is on a ramfs mount, create a directory marker
 * there and set *out_rc; returns 1 if handled, 0 if not a ramfs path. */
int
vfs_ramfs_mkdir(const char *path, uint16_t mode, int *out_rc)
{
    /* The ramfs mount roots /tmp and /run always exist. A create-parents
     * mkdir (mkdir -p) walks each component and mkdir's the root first; it
     * must see EEXIST (which callers ignore), not fall through to ext2 which
     * returns EPERM and aborts the whole operation (broke Ladybird startup). */
    {
        const char *p = path;
        int is_root =
            ((p[0]=='/'&&p[1]=='t'&&p[2]=='m'&&p[3]=='p'&&(p[4]=='\0'||(p[4]=='/'&&p[5]=='\0'))) ||
             (p[0]=='/'&&p[1]=='r'&&p[2]=='u'&&p[3]=='n'&&(p[4]=='\0'||(p[4]=='/'&&p[5]=='\0'))));
        if (is_root) { *out_rc = -17; /* EEXIST */ return 1; }
    }
    return mutate_one(path, DISK_MKDIR, mode, out_rc);
}

/* vfs_ramfs_rmdir — if path is on a ramfs mount, remove the directory there
 * and set *out_rc; returns 1 if handled, 0 if not a ramfs path. Without this
 * sys_rmdir fell through to ext2_rmdir, which returns EPERM for any path it
 * does not own — so mkdir /tmp/x worked (it routes) but rmdir /tmp/x did not. */
int
vfs_ramfs_rmdir(const char *path, int *out_rc)
{
    /* The mount roots themselves are not removable. */
    {
        const char *p = path;
        int is_root =
            ((p[0]=='/'&&p[1]=='t'&&p[2]=='m'&&p[3]=='p'&&(p[4]=='\0'||(p[4]=='/'&&p[5]=='\0'))) ||
             (p[0]=='/'&&p[1]=='r'&&p[2]=='u'&&p[3]=='n'&&(p[4]=='\0'||(p[4]=='/'&&p[5]=='\0'))));
        if (is_root) { *out_rc = -EBUSY; return 1; }
    }
    return mutate_one(path, DISK_RMDIR, 0, out_rc);
}

/* vfs_ramfs_rename — same-mount rename on a ramfs. Cross-mount renames
 * return EXDEV. Returns 1 if handled, 0 if neither path is ramfs. */
int
vfs_ramfs_rename(const char *oldp, const char *newp, int *out_rc)
{
    const char *orel, *nrel;
    int odyn, ndyn;
    void *ro = mutation_target(oldp, &orel, &odyn);
    void *rn = mutation_target(newp, &nrel, &ndyn);
    if (!ro && !rn && !odyn && !ndyn) return 0;
    if (odyn < 0 || ndyn < 0) *out_rc = -EBUSY;
    else if (ro != rn || odyn != ndyn) *out_rc = -EXDEV;
#ifdef CONFIG_FS_EXT2
    else if (odyn == MOUNT_FS_DISK)
        *out_rc = disk_change(ro, DISK_RENAME, orel, nrel, 0);
#endif
    else *out_rc = ramfs_rename(ro, orel, nrel);
    if (odyn && ro) mount_release(ro);
    if (ndyn && rn) mount_release(rn);
    return 1;
}

/* Apply every post-resolution gate in one place so path opens and dirfd opens
 * cannot diverge at the syscall trust boundary. */
static int
vfs_open_ext2_inode(uint32_t ino, int is_protected, int flags,
                    vfs_file_t *out, int has_install, int created)
{
    int is_auth_gated = 0, is_account_db = 0;
    int access = flags & VFS_O_ACCMODE;
    if (access == VFS_O_ACCMODE ||
        ((flags & VFS_O_TRUNC) && access == VFS_O_RDONLY))
        return -EINVAL;
    if ((flags & VFS_O_TRUNC) && sched_current()->is_user &&
        cap_check(current_proc()->caps, CAP_TABLE_SIZE,
                  CAP_KIND_VFS_WRITE, CAP_RIGHTS_WRITE) != 0)
        return -ENOCAP;
    if (g_rootfs->is_dir(ino) && access != VFS_O_RDONLY)
        return -EISDIR;
    if ((flags & (int)VFS_O_CREAT) && (flags & (int)VFS_O_EXCL))
        return -EEXIST;
    if (sched_current()->is_user) {
        aegis_process_t *pr = current_proc();
        uint32_t shadow_ino = g_rootfs->get_shadow_ino();
        uint32_t admin_ino  = g_rootfs->get_admin_ino();
        int wr = access != VFS_O_RDONLY ||
                 (flags & (int)(VFS_O_TRUNC | VFS_O_APPEND));
        if ((shadow_ino != 0 && ino == shadow_ino) ||
            (admin_ino  != 0 && ino == admin_ino)) {
            if (cap_check(pr->caps, CAP_TABLE_SIZE, CAP_KIND_AUTH,
                          wr ? CAP_RIGHTS_WRITE : CAP_RIGHTS_READ) != 0)
                return -EACCES;
            is_auth_gated = 1;
        }
        /* AUTH READ authorizes only a read-only open of the exact cached
         * credential inode, after resolution and directory-search DAC.
         * It grants no DAC exemption for other files or mutating opens. */
        int auth_read = is_auth_gated && !wr && !(flags & (int)VFS_O_CREAT);
        if (!created && !auth_read) {
            int want = access == VFS_O_WRONLY ? 2 :
                       access == VFS_O_RDWR ? 4 | 2 : 4;
            if (g_rootfs->check_perm(ino, (uint16_t)pr->uid,
                                     (uint16_t)pr->gid, want) != 0)
                return -EACCES;
        }
        if (is_auth_gated && admin_ino != 0 && ino == admin_ino &&
            pr->admin_session == 0) {
            uint64_t now  = arch_get_ticks();
            uint64_t last = __atomic_load_n(&s_admin_cred_last_read,
                                            __ATOMIC_RELAXED);
            if (last != 0 && (now - last) < ADMIN_CRED_MIN_TICKS)
                return -EAGAIN;
            __atomic_store_n(&s_admin_cred_last_read, now,
                             __ATOMIC_RELAXED);
        }
    }
    {
        uint32_t passwd_ino = g_rootfs->get_passwd_ino();
        uint32_t group_ino  = g_rootfs->get_group_ino();
        if (sched_current()->is_user &&
            ((passwd_ino != 0 && ino == passwd_ino) ||
             (group_ino  != 0 && ino == group_ino))) {
            int wr = (flags & 1) || (flags & 2) ||
                     (flags & (int)VFS_O_TRUNC) ||
                     (flags & (int)VFS_O_APPEND);
            if (wr && current_proc()->admin_session == 0)
                return -EACCES;
            is_account_db = 1;
        }
    }
    {
        int wr = (flags & 1) || (flags & 2) ||
                 (flags & (int)VFS_O_TRUNC) ||
                 (flags & (int)VFS_O_APPEND);
        if (sched_current()->is_user && is_protected && wr && !has_install)
            return -EACCES;
    }
    if (flags & (int)VFS_O_TRUNC) {
        int rc = g_rootfs->truncate(ino);
        if (rc < 0) return rc;
    }
    int64_t sz = g_rootfs->file_size(ino);
    if (sz < 0) return -EIO;
    ext2_fd_priv_t *p = g_rootfs->pool_alloc(ino);
    if (!p) return -ENOMEM;
    if (flags & (int)VFS_O_APPEND)
        p->write_offset = (uint64_t)sz;
    out->ops = (const vfs_ops_t *)g_rootfs->file_ops;
    out->priv = p;
    out->offset = p->write_offset;
    out->size = (uint64_t)sz;
    out->flags = 0;
    out->kflags = (is_protected ? VFS_KF_PROTECTED : 0) |
                  (is_auth_gated ? VFS_KF_AUTH_GATED : 0) |
                  (is_account_db ? VFS_KF_ACCOUNT_DB : 0);
    out->cap_root_inode = 0;
    out->cap_rights = 0;
    out->cap_root_gen = 0;
    return 0;
}

/* vfs_open — read-only / non-authorized wrapper. Callers that don't create
 * under install-protected trees use this (has_install=0 is safe because a
 * non-O_CREAT open never reaches the ext2 create path). Create-with-authority
 * callers (sys_open with the caller's INSTALL cap, sys_adminconf which is
 * POWER-authorized) use vfs_open_ex directly. */
int
vfs_open(const char *path, int flags, uint16_t create_mode, vfs_file_t *out)
{
    return vfs_open_ex(path, flags, create_mode, out, 0);
}

int
vfs_openat_ext2(uint32_t start_ino, uint32_t root_ino, const char *path,
                int flags, vfs_file_t *out, int has_install,
                int starts_protected)
{
#ifndef CONFIG_FS_EXT2
    (void)start_ino; (void)root_ino; (void)path; (void)flags;
    (void)out; (void)has_install; (void)starts_protected;
    return -EOPNOTSUPP;
#else
    /* Creating by inode needs an atomic parent-relative create primitive; do
     * not fake it with a reconstructed pathname. Existing files cover the
     * capability delegation path without introducing a rename race. */
    if (flags & (int)VFS_O_CREAT)
        return -EOPNOTSUPP;
    uint32_t ino = 0;
    int is_protected = starts_protected;
    irqflags_t fl = g_rootfs->lock();
    int rc = ext2_openat_protected(start_ino, root_ino, path, &ino,
                                   &is_protected);
    if (rc >= 0)
        rc = vfs_open_ext2_inode(ino, is_protected, flags, out, has_install, 0);
    g_rootfs->unlock(fl);
    return rc;
#endif
}

int
vfs_open_ex(const char *path, int flags, uint16_t create_mode, vfs_file_t *out,
            int has_install)
{
    if ((flags & VFS_O_ACCMODE) == VFS_O_ACCMODE ||
        ((flags & VFS_O_TRUNC) && (flags & VFS_O_ACCMODE) == VFS_O_RDONLY))
        return -EINVAL;
    if ((flags & (VFS_O_CREAT | VFS_O_TRUNC)) && sched_current()->is_user &&
        cap_check(current_proc()->caps, CAP_TABLE_SIZE,
                  CAP_KIND_VFS_WRITE, CAP_RIGHTS_WRITE) != 0)
        return -ENOCAP;
    /* Default: not protected. Non-ext2 backends below don't touch kflags, so
     * this prevents a stale VFS_KF_PROTECTED bit leaking from a reused slot. */
    out->kflags = 0;
    out->cap_root_inode = 0;
    out->cap_rights = 0;
    out->cap_root_gen = 0;

    /* /dev/ptmx → allocate PTY master */
    if (path[0]=='/' && path[1]=='d' && path[2]=='e' && path[3]=='v' && path[4]=='/' &&
        path[5]=='p' && path[6]=='t' && path[7]=='m' && path[8]=='x' && path[9]=='\0')
        return ptmx_open(flags, out);

    /* /dev/pts/N → open PTY slave */
    if (path[0]=='/' && path[1]=='d' && path[2]=='e' && path[3]=='v' && path[4]=='/' &&
        path[5]=='p' && path[6]=='t' && path[7]=='s' && path[8]=='/') {
        uint32_t idx = 0;
        const char *s = path + 9;
        while (*s >= '0' && *s <= '9')
            idx = idx * 10 + (uint32_t)(*s++ - '0');
        if (*s != '\0') return -ENOENT;
        return pts_open(idx, flags, out);
    }

    /* /proc/ → procfs */
    if (path[0]=='/' && path[1]=='p' && path[2]=='r' && path[3]=='o' &&
        path[4]=='c' && (path[5]=='/' || path[5]=='\0'))
        return procfs_open(path[5]=='/' ? path + 6 : path + 5, flags, out);

    /* /dev/ -> initrd (device files: tty, urandom, random, directory) */
    if (path[0]=='/' && path[1]=='d' && path[2]=='e' && path[3]=='v' &&
        (path[4]=='/' || path[4]=='\0'))
        return initrd_open(path, out);

    /* /tmp or /tmp/ -> tmp ramfs */
    if (path[0]=='/' && path[1]=='t' && path[2]=='m' && path[3]=='p') {
        if (path[4] == '\0')
            return ramfs_opendir(&s_tmp_ramfs, out);
        if (path[4] == '/')
            return ramfs_open(&s_tmp_ramfs, path + 5, flags, create_mode, out);
    }

    /* /run or /run/ -> run ramfs */
    if (path[0]=='/' && path[1]=='r' && path[2]=='u' && path[3]=='n') {
        if (path[4] == '\0')
            return ramfs_opendir(&s_run_ramfs, out);
        if (path[4] == '/')
            return ramfs_open(&s_run_ramfs, path + 5, flags, create_mode, out);
    }

    /* An open secondary disk handle retains the lookup pin until final
     * close. A failed lookup must never fall through to the hidden root. */
    {
        void *ctx;
        const char *rel;
        int ft = mount_acquire(path, &ctx, &rel);
        if (ft < 0) return ft;
#ifdef CONFIG_FS_EXT2
        if (ft == MOUNT_FS_DISK) {
            int rc = disk_open(ctx, rel, flags, create_mode, out);
            if (rc) mount_release(ctx);
            return rc;
        }
#endif
        if (ft == MOUNT_FS_TMPFS) {
            int r = (*rel == '\0')
                  ? ramfs_opendir((ramfs_t *)ctx, out)
                  : ramfs_open((ramfs_t *)ctx, rel, flags, create_mode, out);
            mount_release(ctx);
            return r;
        }
    }

    /* ext2 primary — writable root filesystem */
    {
        uint32_t ino = 0;
        int is_protected = 0;
        /* Resolve and classify-as-protected under ONE ext2_lock hold so an SMP
         * symlink-swap can't substitute a different target between the two — see
         * ext2_open_protected. This is the authoritative, atomic replacement for
         * sys_open's racy cap_path_is_protected() pre-check. */
        irqflags_t open_fl = g_rootfs->lock();
        int opened = g_rootfs->open_protected(path, &ino, &is_protected);
        if (opened >= 0) {
            int rc = vfs_open_ext2_inode(ino, is_protected, flags, out, has_install, 0);
            g_rootfs->unlock(open_fl);
            return rc;
        }
        g_rootfs->unlock(open_fl);
        if (opened != -ENOENT)
            return opened;
        /* ext2 ENOENT + O_CREAT → check W+X on parent, then create */
        if (flags & (int)VFS_O_CREAT) {
            /* Keep the backend's namespace lock from parent authorization
             * through creation, resolution, classification, and fd-private
             * allocation. Previously create() dropped its lock and vfs_open
             * resolved the pathname again; a sibling could replace the new
             * name with a symlink to a protected inode in that gap. Backend
             * locks are recursive specifically to support compound ops. */
            irqflags_t fl = g_rootfs->lock();
            uint32_t parent_ino;
            const char *bname;
            if (g_rootfs->lookup_parent(path, &parent_ino, &bname) == 0 &&
                sched_current()->is_user) {
                aegis_process_t *pr = current_proc();
                int pperm = g_rootfs->check_perm(parent_ino,
                    (uint16_t)pr->uid, (uint16_t)pr->gid, 2 | 1); /* W+X */
                if (pperm != 0) {
                    g_rootfs->unlock(fl);
                    return -EACCES;
                }
            }
            int cr = g_rootfs->create(path,
                                      create_mode,
                                      has_install);
            if (cr == 0) {
                cr = g_rootfs->open_protected(path, &ino, &is_protected);
                if (cr >= 0) {
                    int rc = vfs_open_ext2_inode(ino, is_protected,
                        flags & ~(int)(VFS_O_CREAT | VFS_O_EXCL), out, has_install, 1);
                    g_rootfs->unlock(fl);
                    return rc;
                }
            }
            g_rootfs->unlock(fl);

            /* Another creator can win between the initial ENOENT lookup and
             * our compound lock acquisition. O_CREAT without O_EXCL opens the
             * winner normally; O_EXCL must report the collision. */
            if (cr == -EEXIST) {
                if (flags & (int)VFS_O_EXCL)
                    return -EEXIST;
                return vfs_open_ex(path, flags & ~(int)VFS_O_CREAT,
                                   create_mode, out, has_install);
            }
            if (cr < 0)
                return cr;
        }
    }

    /* initrd fallback — read-only boot files */
    if (initrd_open(path, out) == 0) {
        /* Capability gate on initrd /etc/shadow — same as ext2 path.
         * initrd has no symlinks, so the path string is already canonical. */
        if (path[0]=='/' && path[1]=='e' && path[2]=='t' && path[3]=='c' &&
            path[4]=='/' && path[5]=='s' && path[6]=='h' && path[7]=='a' &&
            path[8]=='d' && path[9]=='o' && path[10]=='w' && path[11]=='\0') {
            if (sched_current()->is_user) {
                aegis_process_t *pr = current_proc();
                if (cap_check(pr->caps, CAP_TABLE_SIZE,
                              CAP_KIND_AUTH, CAP_RIGHTS_READ) != 0) {
                    /* Close the fd that initrd_open just populated */
                    if (out->ops && out->ops->close)
                        out->ops->close(out->priv);
                    out->ops = (void *)0;
                    return -EACCES;
                }
            }
        }
        return 0;
    }

    return -ENOENT;
}

/* ── helpers ──────────────────────────────────────────────────────────── */

static int
streq(const char *a, const char *b)
{
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}

/*
 * vfs_stat_path — fill *out with stat for the file at path.
 *
 * Priority order:
 *   1. /proc or /proc/  -> procfs stat
 *   2. /dev/ device specials -> synthetic chardev stat
 *   3. Synthetic dirs: /dev, /proc, /tmp, /run -> S_IFDIR|0555
 *   4. /tmp/  -> tmp ramfs stat
 *   5. /run/  -> run ramfs stat
 *   6. ext2 primary -> disk inode stat
 *   7. initrd fallback -> static file stat
 *
 * Returns 0 on success, -2 (ENOENT) if not found.
 */
int
vfs_stat_path(const char *path, k_stat_t *out)
{
    if (!path || !out) return -ENOENT;

    /* /proc → procfs stat */
    if (path[0]=='/' && path[1]=='p' && path[2]=='r' && path[3]=='o' &&
        path[4]=='c' && (path[5]=='/' || path[5]=='\0'))
        return procfs_stat(path, out);

    /* /dev/ device specials — single source of truth in s_dev_table.
     * dev_table_stat covers: console family, urandom/random, null, mouse,
     * ptmx.  /dev/pts (directory) and /dev/pts/N (slave) stay bespoke below. */
    if (dev_table_stat(path, out) == 0) return 0;

    if (streq(path, "/dev/pts")) {
        __builtin_memset(out, 0, sizeof(*out));
        out->st_dev   = 1;
        out->st_ino   = 7;
        out->st_nlink = 2;
        out->st_mode  = S_IFDIR | 0755;
        return 0;
    }

    if (path[0]=='/' && path[1]=='d' && path[2]=='e' && path[3]=='v' && path[4]=='/' &&
        path[5]=='p' && path[6]=='t' && path[7]=='s' && path[8]=='/') {
        __builtin_memset(out, 0, sizeof(*out));
        out->st_mode  = S_IFCHR | 0620;
        out->st_ino   = 8;
        out->st_rdev  = makedev(136, 0);
        out->st_dev   = 1;
        out->st_nlink = 1;
        return 0;
    }

    /* Synthetic directory stat for pseudo-fs mount points */
    if (streq(path, "/dev") || streq(path, "/proc") ||
        streq(path, "/tmp") || streq(path, "/run")) {
        __builtin_memset(out, 0, sizeof(*out));
        out->st_dev   = 1;
        out->st_ino   = 1;
        out->st_nlink = 2;
        out->st_mode  = S_IFDIR | 0555;
        return 0;
    }

    /* /tmp/ -> tmp ramfs stat */
    if (path[0]=='/' && path[1]=='t' && path[2]=='m' && path[3]=='p' && path[4]=='/')
        return ramfs_stat(&s_tmp_ramfs, path + 5, out);

    /* /run/ -> run ramfs stat */
    if (path[0]=='/' && path[1]=='r' && path[2]=='u' && path[3]=='n' && path[4]=='/')
        return ramfs_stat(&s_run_ramfs, path + 5, out);

    /* Dynamic mounts (sys_mount): tmpfs subtree */
    {
        void *ctx;
        const char *rel;
        int ft = mount_acquire(path, &ctx, &rel);
        if (ft < 0) return ft;
#ifdef CONFIG_FS_EXT2
        if (ft == MOUNT_FS_DISK) {
            int rc = disk_stat(ctx, rel, out);
            mount_release(ctx);
            return rc;
        }
#endif
        if (ft == MOUNT_FS_TMPFS) {
            int r;
            if (*rel == '\0') {
                /* the mount root itself — a synthetic directory */
                __builtin_memset(out, 0, sizeof(*out));
                out->st_dev   = 1;
                out->st_ino   = 1;
                out->st_nlink = 2;
                out->st_mode  = S_IFDIR | 0755;
                r = 0;
            } else {
                r = ramfs_stat((ramfs_t *)ctx, rel, out);
            }
            mount_release(ctx);
            return r;
        }
    }

    /* ext2 primary */
    {
        uint32_t ino = 0;
        if (g_rootfs->open(path, &ino) == 0) {
            int64_t sz = g_rootfs->file_size(ino);
            if (sz < 0) return -EIO;
            /* Zero the inode BEFORE the read: on failure the six fields
             * copied out below (links_count, uid, gid, atime, mtime, ctime)
             * were read from an uninitialised stack struct and handed to
             * userspace. Narrow — the open has to succeed while the inode read
             * fails — but vfs_stat_path_ex already does it correctly, so this
             * just mirrors it. */
            ext2_inode_t inode;
            __builtin_memset(&inode, 0, sizeof(inode));
            uint32_t mode;
            if (g_rootfs->read_inode(ino, &inode) == 0)
                mode = (uint32_t)inode.i_mode;
            else
                mode = S_IFREG | 0644;
            __builtin_memset(out, 0, sizeof(*out));
            out->st_dev     = 2;
            out->st_ino     = (uint64_t)ino;
            out->st_nlink   = inode.i_links_count ? inode.i_links_count : 1;
            out->st_mode    = mode;
            out->st_uid     = (uint32_t)inode.i_uid;
            out->st_gid     = (uint32_t)inode.i_gid;
            out->st_size    = sz;
            out->st_blksize = 4096;
            out->st_blocks  = (int64_t)inode.i_blocks;
            /* Real inode times (ext2 stores 32-bit unix seconds) so `ls -l`,
             * make, and git see actual dates instead of the epoch. */
            out->st_atime   = (int64_t)inode.i_atime;
            out->st_mtime   = (int64_t)inode.i_mtime;
            out->st_ctime   = (int64_t)inode.i_ctime;
            return 0;
        }
    }

    /* initrd fallback */
    if (initrd_stat_entry(path, out) == 0)
        return 0;

    return -ENOENT;
}

/*
 * vfs_stat_path_ex — stat with symlink-follow control.
 *
 * follow: 1 = follow symlinks on final component (stat behavior)
 *         0 = do not follow (lstat behavior)
 *
 * For non-ext2 paths (procfs, /dev, /tmp, /run, initrd), delegates to
 * vfs_stat_path — those filesystems have no symlinks.
 * For ext2 paths, uses ext2_open_ex with the follow parameter.
 * Also populates st_uid and st_gid from the on-disk inode.
 */
int
vfs_stat_path_ex(const char *path, k_stat_t *out, int follow)
{
    if (!path || !out) return -ENOENT;

    /* Keep the lookup pinned until the delegated stat has returned. */
    {
        void *ctx;
        const char *rel;
        int ft = mount_acquire(path, &ctx, &rel);
        if (ft < 0) return ft;
        if (ft != MOUNT_FS_NONE) {
            int rc = vfs_stat_path(path, out);
            mount_release(ctx);
            return rc;
        }
    }

    /* Non-ext2 paths: no symlinks, delegate to vfs_stat_path */
    if ((path[0]=='/' && path[1]=='p' && path[2]=='r' && path[3]=='o' &&
         path[4]=='c' && (path[5]=='/' || path[5]=='\0')) ||
        (path[0]=='/' && path[1]=='d' && path[2]=='e' && path[3]=='v' &&
         (path[4]=='/' || path[4]=='\0')) ||
        (path[0]=='/' && path[1]=='t' && path[2]=='m' && path[3]=='p' &&
         (path[4]=='/' || path[4]=='\0')) ||
        (path[0]=='/' && path[1]=='r' && path[2]=='u' && path[3]=='n' &&
         (path[4]=='/' || path[4]=='\0')))
        return vfs_stat_path(path, out);

    /* ext2 primary — use ext2_open_ex for symlink control */
    {
        uint32_t ino = 0;
        if (g_rootfs->open_ex(path, &ino, follow) == 0) {
            ext2_inode_t inode;
            int64_t sz = g_rootfs->file_size(ino);
            if (sz < 0) return -EIO;
            __builtin_memset(out, 0, sizeof(*out));
            out->st_dev     = 2;
            out->st_ino     = (uint64_t)ino;
            out->st_nlink   = 1;
            if (g_rootfs->read_inode(ino, &inode) == 0) {
                out->st_mode = (uint32_t)inode.i_mode;
                out->st_uid  = (uint32_t)inode.i_uid;
                out->st_gid  = (uint32_t)inode.i_gid;
                out->st_nlink = inode.i_links_count ? inode.i_links_count : 1;
                out->st_atime = (int64_t)inode.i_atime;
                out->st_mtime = (int64_t)inode.i_mtime;
                out->st_ctime = (int64_t)inode.i_ctime;
                out->st_blocks = (int64_t)inode.i_blocks;
            } else {
                out->st_mode = S_IFREG | 0644;
            }
            out->st_size    = sz;
            out->st_blksize = 4096;
            return 0;
        }
    }

    /* initrd fallback */
    if (initrd_stat_entry(path, out) == 0)
        return 0;

    return -ENOENT;
}

/*
 * vfs_fchmod — change permission bits on an open ext2 fd.
 * Returns 0 on success, -1 if not an ext2 fd.
 */
int
vfs_fchmod(vfs_file_t *f, uint16_t mode)
{
    if (!f || f->ops != ((const vfs_ops_t *)g_rootfs->file_ops)) return -1;
    ext2_fd_priv_t *p = (ext2_fd_priv_t *)f->priv;
    ext2_inode_t inode;
    if (g_rootfs->read_inode(p->ino, &inode) != 0) return -1;
    /* Preserve file type bits, replace permission bits */
    inode.i_mode = (inode.i_mode & 0xF000) | (mode & 0x0FFF);
    return g_rootfs->write_inode(p->ino, &inode);
}

/*
 * vfs_fchown — change owner/group on an open ext2 fd.
 * Returns 0 on success, -1 if not an ext2 fd.
 */
int
vfs_fchown(vfs_file_t *f, uint16_t uid, uint16_t gid)
{
    if (!f || f->ops != ((const vfs_ops_t *)g_rootfs->file_ops)) return -1;
    ext2_fd_priv_t *p = (ext2_fd_priv_t *)f->priv;
    ext2_inode_t inode;
    if (g_rootfs->read_inode(p->ino, &inode) != 0) return -1;
    inode.i_uid = uid;
    inode.i_gid = gid;
    return g_rootfs->write_inode(p->ino, &inode);
}
