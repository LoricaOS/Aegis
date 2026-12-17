/* sys_file.c — File and filesystem syscalls */
#include "sys_impl.h"
#include "fs_ops.h"
#include "mount.h"
#include "sched.h"
#include "proc.h"
#include "vfs.h"
#include "ext2.h"
#include "pipe.h"
#include "kbd_vfs.h"
#include "tty.h"
#include "kva.h"
#include "socket.h"
#include "unix_socket.h"
#include "pty.h"
#include "blkdev.h"

static void
init_directory_cap(vfs_file_t *f)
{
    uint32_t ino = g_rootfs->ino_of(f->ops, f->priv);
    if (ino != 0 && g_rootfs->is_dir(ino)) {
        f->cap_root_inode = ino;
        f->cap_root_gen = g_rootfs->inode_gen(ino);
        f->cap_rights = CAP_RIGHTS_READ | CAP_RIGHTS_WRITE | CAP_RIGHTS_EXEC;
    }
}

static uint64_t
install_opened(aegis_process_t *proc, vfs_file_t *opened, uint32_t flags)
{
    opened->flags = flags;
    if (flags & VFS_O_CLOEXEC)
        opened->flags |= VFS_FD_CLOEXEC;
    uint64_t fd;
    irqflags_t fl = spin_lock_irqsave(&proc->fd_table->lock);
    for (fd = 0; fd < PROC_MAX_FDS; fd++)
        if (!proc->fd_table->fds[fd].ops)
            break;
    if (fd < PROC_MAX_FDS)
        proc->fd_table->fds[fd] = *opened;
    spin_unlock_irqrestore(&proc->fd_table->lock, fl);
    if (fd == PROC_MAX_FDS) {
        if (opened->ops && opened->ops->close)
            opened->ops->close(opened->priv);
        return SYS_ERR(EMFILE);
    }
    return fd;
}

/*
 * sys_open — syscall 2
 *
 * arg1 = user pointer to null-terminated path string
 * arg2 = flags (O_RDONLY, O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, O_APPEND, etc.)
 * arg3 = mode (applied only when O_CREAT actually creates the file)
 *
 * Returns fd on success, negative errno on failure.
 */
uint64_t
sys_open(uint64_t arg1, uint64_t arg2, uint64_t arg3)
{
    aegis_process_t *proc = current_proc();
    if (cap_check(proc->caps, CAP_TABLE_SIZE,
                  CAP_KIND_VFS_OPEN, CAP_RIGHTS_READ) != 0)
        return SYS_ERR(ENOCAP);

    /* arg3 = mode: applied only when O_CREAT actually creates the file.
     * Threaded through so e.g. herald-installed executables land 0755. */
    if (!user_ptr_valid(arg1, 1))
        return SYS_ERR(EFAULT);
    /* Copy byte-by-byte until null terminator — never read past the string.
     * A bulk 256-byte copy can cross a page boundary if the path string is
     * placed near the end of the mapped user stack (e.g. argv[1] from execve
     * is placed within 256 bytes of USER_STACK_TOP), causing a kernel #PF.
     * Stopping at the null avoids reading into the unmapped page above the stack. */
    char kpath[256];
    {
        uint64_t i;
        for (i = 0; i < 255; i++) {
            if (!user_ptr_valid(arg1 + i, 1))
                return SYS_ERR(EFAULT);
            char c;
            copy_from_user(&c, (const void *)(uintptr_t)(arg1 + i), 1);
            kpath[i] = c;
            if (c == '\0') break;
        }
        kpath[255] = '\0';
    }
    /* Resolve relative paths against proc->cwd.
     * "."       → cwd itself (e.g. "/")
     * "bin"     → cwd + "/" + "bin" (e.g. "/bin")
     * Absolute paths (start with '/') pass through unchanged. */
    if (kpath[0] != '/') {
        char resolved[256];
        uint64_t cwdlen = 0;
        while (proc->cwd[cwdlen]) cwdlen++;
        if (kpath[0] == '.' && kpath[1] == '\0') {
            /* "." — use cwd directly */
            __builtin_memcpy(resolved, proc->cwd, cwdlen + 1);
        } else {
            uint64_t pathlen = 0;
            while (kpath[pathlen]) pathlen++;
            /* Insert separator unless cwd already ends with '/' */
            uint64_t sep = (cwdlen > 0 && proc->cwd[cwdlen - 1] == '/') ? 0u : 1u;
            if (cwdlen + sep + pathlen >= 256)
                return SYS_ERR(ENAMETOOLONG);
            __builtin_memcpy(resolved, proc->cwd, cwdlen);
            if (sep) resolved[cwdlen] = '/';
            __builtin_memcpy(resolved + cwdlen + sep, kpath, pathlen + 1);
        }
        __builtin_memcpy(kpath, resolved, sizeof(kpath));
    }
    /* Normalize absolute path: collapse "//", ".", ".." so that path
     * traversal (e.g. "/etc/../etc/shadow") cannot bypass the shadow
     * capability gate below.  Defense-in-depth — the primary check is
     * inode-based in vfs_open (catches symlinks too). */
    {
        char norm[256];
        uint64_t ni = 0;
        const char *p = kpath;
        if (*p == '/') {
            norm[ni++] = '/';
            p++;
        }
        while (*p) {
            while (*p == '/') p++;   /* collapse multiple slashes */
            if (*p == '\0') break;
            const char *seg = p;
            uint64_t slen = 0;
            while (*p && *p != '/') { p++; slen++; }
            if (slen == 1 && seg[0] == '.') {
                continue;  /* "." — skip */
            }
            if (slen == 2 && seg[0] == '.' && seg[1] == '.') {
                /* ".." — pop last component */
                if (ni > 1) {
                    ni--;  /* remove trailing char */
                    while (ni > 0 && norm[ni - 1] != '/') ni--;
                }
                continue;
            }
            if (ni > 1) norm[ni++] = '/';
            /* Refuse rather than silently truncate. The `ni < 254` bound used
             * to just stop copying, so an over-long path normalized to a
             * DIFFERENT, shorter path — two distinct inputs collapsing to one
             * key, and the normalized form no longer naming what the caller
             * asked for. Defence-in-depth only (the authoritative check is the
             * inode-based path_under_protected / vfs_open_ex gate), but a
             * normalizer that quietly changes its answer is the wrong
             * primitive to have underneath those. (audit L4) */
            if (slen > 254 - ni)
                return SYS_ERR(ENAMETOOLONG);
            for (uint64_t k = 0; k < slen; k++)
                norm[ni++] = seg[k];
        }
        if (ni == 0) norm[ni++] = '/';
        norm[ni] = '\0';
        for (uint64_t k = 0; k <= ni; k++) kpath[k] = norm[k];
    }

    /* /etc/shadow and /etc/aegis/admin read gate: both require CAP_KIND_AUTH
     * regardless of uid.  There is no ambient root authority on Aegis — uid=0
     * is cosmetic.  /etc/aegis/admin holds the admin-elevation credential hash
     * (the sole gate on admin_session / CAP_KIND_INSTALL), so it is at least as
     * sensitive as a shadow entry and must not be world-readable.  Only the
     * single admin credential file is gated here — the rest of /etc/aegis
     * (caps.d/, anchors) stays readable.  This pre-resolution check catches
     * direct path access and normalized traversals (../etc/shadow); symlink
     * bypasses are caught by the post-resolution inode check in vfs_open. */
    int mutating = (arg2 & 1) /* O_WRONLY */ || (arg2 & 2) /* O_RDWR */ ||
                   (arg2 & VFS_O_CREAT) || (arg2 & VFS_O_TRUNC) ||
                   (arg2 & VFS_O_APPEND);
    int auth_gated = 0;
    {
        static const char shadow_path[] = "/etc/shadow";
        static const char admin_path[]  = "/etc/aegis/admin";
        int shadow_match = 1, admin_match = 1;
        for (uint64_t si = 0; si < sizeof(shadow_path); si++) {
            if (kpath[si] != shadow_path[si]) { shadow_match = 0; break; }
        }
        for (uint64_t si = 0; si < sizeof(admin_path); si++) {
            if (kpath[si] != admin_path[si]) { admin_match = 0; break; }
        }
        if (shadow_match || admin_match) {
            /* An open that can MUTATE the credential file needs AUTH|WRITE, not
             * AUTH|READ: a cap_mask-delegated child given a read-only AUTH slot
             * must not be able to rewrite the hash it is only allowed to read. */
            if (cap_check(proc->caps, CAP_TABLE_SIZE, CAP_KIND_AUTH,
                          mutating ? CAP_RIGHTS_WRITE : CAP_RIGHTS_READ) != 0)
                return SYS_ERR(EACCES);
            auth_gated = 1;   /* mark the resulting fd (see VFS_KF_AUTH_GATED) */
        }
    }

    /* Install-tree mutation gate. Read-only opens are exempt. The CREATE case
     * (O_CREAT of a new file under a protected tree) is enforced ATOMICALLY
     * inside ext2_create via vfs_open_ex below — closing the symlink-swap
     * TOCTOU the old separate check had. This pre-check is only a fast-fail;
     * vfs_open_ex authoritatively resolves and classifies existing targets in
     * one backend-lock hold, including symlink aliases. */
    int has_install = (cap_check(proc->caps, CAP_TABLE_SIZE, CAP_KIND_INSTALL,
                                 CAP_RIGHTS_WRITE) == 0);
    {
        if (mutating && !has_install && cap_path_is_protected(kpath))
            return SYS_ERR(EPERM); /* installing into the system tree needs CAP_KIND_INSTALL */
    }

    /* Construct the complete descriptor off-table. Publishing ops first and
     * filling flags/kflags afterward exposed a partially initialized slot to
     * CLONE_FILES peers; choosing a free slot before vfs_open also let another
     * opener claim it and be overwritten here. */
    vfs_file_t opened;
    __builtin_memset(&opened, 0, sizeof(opened));
    int r = vfs_open_ex(kpath, (int)arg2, (uint16_t)(arg3 & 0777u & ~proc->umask),
                        &opened, has_install);
    if (r < 0)
        return (uint64_t)(int64_t)r;
    /* Mark an AUTH-gated fd so SCM_RIGHTS can't launder secret-read authority
     * (vfs_open set kflags to PROTECTED-or-0; OR our bit in, don't clobber). */
    if (auth_gated)
        opened.kflags |= VFS_KF_AUTH_GATED;
    init_directory_cap(&opened);
    return install_opened(proc, &opened, (uint32_t)arg2);
}

/*
 * sys_openat — syscall 257
 *
 * arg1 = dirfd (AT_FDCWD = -100 means resolve relative to CWD)
 * arg2 = user pointer to path
 * arg3 = flags
 * arg4 = mode
 *
 * Absolute paths and AT_FDCWD retain ordinary path semantics. A real ext2
 * directory fd resolves relative to its inode, so renames do not retarget it.
 */
uint64_t
sys_openat(uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4)
{
    char path[256];
    uint32_t i;
    for (i = 0; i < sizeof(path) - 1; i++) {
        if (!user_ptr_valid(arg2 + i, 1))
            return SYS_ERR(EFAULT);
        if (copy_from_user(&path[i], (const void *)(uintptr_t)(arg2 + i), 1) != 0)
            return SYS_ERR(EFAULT);
        if (path[i] == '\0') break;
    }
    path[sizeof(path) - 1] = '\0';
    if (path[0] == '/' || (int64_t)(int32_t)arg1 == -100)
        return sys_open(arg2, arg3, arg4);
    if (path[0] == '\0')
        return SYS_ERR(ENOENT);

    aegis_process_t *proc = current_proc();
    fd_table_pin_t pin;
    if (!fd_table_pin(proc->fd_table, (int)arg1, &pin))
        return SYS_ERR(EBADF);
    uint32_t start = g_rootfs->ino_of(pin.file.ops, pin.file.priv);
    if (start == 0 || !g_rootfs->is_dir(start)) {
        fd_table_unpin(&pin);
        return SYS_ERR(ENOTDIR);
    }

    int confined = (pin.file.kflags & VFS_KF_CAP_CONFINED) != 0;
    if (!confined && cap_check(proc->caps, CAP_TABLE_SIZE,
                               CAP_KIND_VFS_OPEN, CAP_RIGHTS_READ) != 0) {
        fd_table_unpin(&pin);
        return SYS_ERR(ENOCAP);
    }

    uint32_t need = CAP_RIGHTS_EXEC;
    switch ((uint32_t)arg3 & VFS_O_ACCMODE) {
    case VFS_O_WRONLY: need |= CAP_RIGHTS_WRITE; break;
    case VFS_O_RDWR:   need |= CAP_RIGHTS_READ | CAP_RIGHTS_WRITE; break;
    default:           need |= CAP_RIGHTS_READ; break;
    }
    if (arg3 & (VFS_O_CREAT | VFS_O_TRUNC | VFS_O_APPEND))
        need |= CAP_RIGHTS_WRITE;
    if ((pin.file.cap_rights & need) != need) {
        fd_table_unpin(&pin);
        return SYS_ERR(EACCES);
    }

    int has_install = cap_check(proc->caps, CAP_TABLE_SIZE, CAP_KIND_INSTALL,
                                CAP_RIGHTS_WRITE) == 0;
    vfs_file_t opened;
    __builtin_memset(&opened, 0, sizeof(opened));
    irqflags_t nsfl = g_rootfs->lock();
    int rc;
    if (confined && g_rootfs->inode_gen((uint32_t)pin.file.cap_root_inode) !=
                    pin.file.cap_root_gen)
        rc = -EACCES;
    else rc = vfs_openat_ext2(start,
        confined ? (uint32_t)pin.file.cap_root_inode : EXT2_ROOT_INODE,
        path, (int)arg3, &opened, has_install,
        (pin.file.kflags & VFS_KF_PROTECTED) != 0);
    if (rc >= 0) {
        uint32_t ino = g_rootfs->ino_of(opened.ops, opened.priv);
        if (confined) {
            opened.kflags |= VFS_KF_CAP_CONFINED;
            opened.cap_root_inode = pin.file.cap_root_inode;
            opened.cap_root_gen = pin.file.cap_root_gen;
            opened.cap_rights = pin.file.cap_rights;
        } else if (ino != 0 && g_rootfs->is_dir(ino)) {
            opened.cap_root_inode = ino;
            opened.cap_root_gen = g_rootfs->inode_gen(ino);
            opened.cap_rights = pin.file.cap_rights;
        }
    }
    g_rootfs->unlock(nsfl);
    fd_table_unpin(&pin);
    if (rc < 0)
        return (uint64_t)(int64_t)rc;
    return install_opened(proc, &opened, (uint32_t)arg3);
}

/* ── stat / access / nanosleep ────────────────────────────────────────── */

int
stat_copy_path(uint64_t user_ptr, char *out, uint32_t bufsz)
{
    /* bufsz is uint32 and the loop runs to `bufsz - 1`, so a zero bufsz would
     * underflow to 0xFFFFFFFF iterations of OOB writes. Not reachable today
     * (every caller passes a compile-time sizeof), but the guard costs nothing
     * and the next runtime-bufsz caller would not think to add it. (audit L3) */
    if (bufsz == 0)
        return -EINVAL;
    uint32_t i;
    /* user_ptr_valid walks page tables; cache the validated page so a
     * path costs at most two walks, not one per byte. */
    uint64_t valid_pg = ~0ULL;
    for (i = 0; i < bufsz - 1; i++) {
        uint8_t c;
        uint64_t pg = (user_ptr + i) & ~0xFFFULL;
        if (pg != valid_pg) {
            if (!user_ptr_valid(user_ptr + i, 1))
                return -EFAULT;
            valid_pg = pg;
        }
        copy_from_user(&c, (const void *)(uintptr_t)(user_ptr + i), 1);
        out[i] = (char)c;
        if (c == 0) {
            /* Resolve relative paths against proc->cwd, matching sys_open, so
             * stat/access/lstat work after chdir (tinysshd stats a relative
             * "authorized_keys"). */
            if (out[0] != '/' && out[0] != '\0') {
                aegis_process_t *proc = current_proc();
                char tmp[256];
                uint32_t n = 0, k;
                for (k = 0; proc->cwd[k] && n < sizeof(tmp) - 1; k++)
                    tmp[n++] = proc->cwd[k];
                if (n == 0)                          tmp[n++] = '/';
                if (tmp[n - 1] != '/' && n < sizeof(tmp) - 1) tmp[n++] = '/';
                for (k = 0; out[k] && n < sizeof(tmp) - 1; k++)
                    tmp[n++] = out[k];
                tmp[n] = '\0';
                for (k = 0; k <= n && k < bufsz; k++) out[k] = tmp[k];
                out[bufsz - 1] = '\0';
            }
            return 0;
        }
    }
    out[bufsz - 1] = '\0';
    /* Loop completed without finding null — path was truncated */
    return -ENAMETOOLONG;
}

/*
 * sys_getcwd — syscall 79
 *
 * arg1 = user buffer pointer
 * arg2 = buffer size in bytes
 *
 * Copies proc->cwd (including null terminator) into the user buffer.
 * Returns the byte count (including null terminator) on success — Linux
 * sys_getcwd ABI (the libc wrapper returns the pointer, the raw syscall
 * returns the length).  -ERANGE if the buffer is too small, -EFAULT if
 * the pointer is invalid.
 */
uint64_t
sys_getcwd(uint64_t buf_ptr, uint64_t size)
{
    aegis_process_t *proc = current_proc();
    uint64_t len = 0;
    while (proc->cwd[len]) len++;
    len++;  /* include null terminator */
    if (size < len) return SYS_ERR(ERANGE);
    if (!user_ptr_valid(buf_ptr, len)) return SYS_ERR(EFAULT);
    copy_to_user((void *)(uintptr_t)buf_ptr, proc->cwd, len);
    return len;  /* raw syscall returns byte count, not pointer */
}

/*
 * sys_chdir — syscall 80
 *
 * arg1 = user pointer to null-terminated path
 *
 * Copies path to kernel buffer, validates it exists and is a directory
 * via vfs_stat_path, then updates proc->cwd.
 * Returns 0 on success, -EFAULT if pointer invalid, -ENOENT if not found,
 * -ENOTDIR if path exists but is not a directory.
 */
uint64_t
sys_chdir(uint64_t path_ptr)
{
    aegis_process_t *proc = current_proc();
    if (!user_ptr_valid(path_ptr, 1)) return SYS_ERR(EFAULT);

    char kpath[256];
    uint64_t i;
    for (i = 0; i < 255; i++) {
        if (!user_ptr_valid(path_ptr + i, 1))
            return SYS_ERR(EFAULT);
        char c;
        copy_from_user(&c, (const void *)(uintptr_t)(path_ptr + i), 1);
        kpath[i] = c;
        if (c == '\0') break;
    }
    kpath[255] = '\0';

    /* Resolve a relative path against proc->cwd. sys_chdir previously stat'd
     * the raw path and stored it verbatim — so chdir(".ssh") stat'd ".ssh"
     * relative to nothing and failed. tinysshd does exactly that. (No "."/".."
     * normalization yet — not needed by current callers.) */
    char apath[256];
    if (kpath[0] != '/') {
        uint64_t n = 0;
        for (i = 0; proc->cwd[i] && n < 255; i++) apath[n++] = proc->cwd[i];
        if (n == 0)                       apath[n++] = '/';
        if (apath[n - 1] != '/' && n < 255) apath[n++] = '/';
        for (i = 0; kpath[i] && n < 255; i++) apath[n++] = kpath[i];
        apath[n] = '\0';
    } else {
        for (i = 0; i < 256; i++) { apath[i] = kpath[i]; if (!kpath[i]) break; }
        apath[255] = '\0';
    }

    /* Validate path exists and is a directory */
    k_stat_t st;
    if (vfs_stat_path(apath, &st) != 0) return SYS_ERR(ENOENT);
    if ((st.st_mode & S_IFMT) != S_IFDIR) return SYS_ERR(ENOTDIR);

    for (i = 0; i < 256; i++) {
        proc->cwd[i] = apath[i];
        if (apath[i] == '\0') break;
    }
    return 0;
}

/* On aarch64 musl's `struct kstat` (arch/aarch64/kstat.h) orders the header
 * fields differently from x86-64: st_mode(16)/st_nlink(20) instead of
 * st_nlink(16)/st_mode(24), no 32-bit __pad0, and uid/gid/rdev shifted up.
 * k_stat_t matches the x86-64 layout (what x86 musl reads directly), so the
 * stat syscalls must repack into the aarch64 layout before copying out —
 * otherwise ls -l shows shuffled fields and stat/find deref the garbage and
 * crash. Fields from st_size onward are identical in both layouts. */
#ifdef __aarch64__
struct kstat_arm64 {
    uint64_t st_dev, st_ino;
    uint32_t st_mode, st_nlink, st_uid, st_gid;
    uint64_t st_rdev, __pad;
    int64_t  st_size;
    int32_t  st_blksize, __pad2;
    int64_t  st_blocks;
    int64_t  st_atime, st_atime_nsec, st_mtime, st_mtime_nsec, st_ctime, st_ctime_nsec;
    uint32_t __unused[2];
};
#endif

/* emit_stat — copy k_stat_t out to the user's struct stat, repacked to the
 * per-arch layout musl expects. Returns 0 or SYS_ERR(EFAULT).
 *
 * EVERY stat-family syscall must return through here. It is also the single
 * validation point for the destination: copy_to_user does NOT range-check, so
 * without the user_ptr_valid below an unprivileged stat()/fstat()/lstat() writes
 * 144 attacker-influenced bytes (st_size is a chosen qword) to any kernel
 * address — and the physmap aliases all RAM writable, making that an arbitrary
 * physical write. Callers pass arg2 through raw; do not add a caller that skips
 * this function. k_stat_t is the x86-64
 * layout (nlink at 16, mode at 24); aarch64's struct stat puts mode at 16 and
 * nlink at 20, so a raw copy_to_user of k_stat_t hands arm64 userspace a
 * struct whose mode/uid/gid/rdev are all misread — sys_lstat did exactly that,
 * which is why lstat() on arm64 reported a symlink's mode as 1. */
uint64_t
emit_stat(uint64_t uptr, const k_stat_t *ks)
{
#ifdef __aarch64__
    struct kstat_arm64 a;
    __builtin_memset(&a, 0, sizeof(a));
    a.st_dev = ks->st_dev; a.st_ino = ks->st_ino;
    a.st_mode = ks->st_mode; a.st_nlink = (uint32_t)ks->st_nlink;
    a.st_uid = ks->st_uid; a.st_gid = ks->st_gid; a.st_rdev = ks->st_rdev;
    a.st_size = ks->st_size; a.st_blksize = (int32_t)ks->st_blksize;
    a.st_blocks = ks->st_blocks;
    a.st_atime = ks->st_atime; a.st_atime_nsec = ks->st_atime_nsec;
    a.st_mtime = ks->st_mtime; a.st_mtime_nsec = ks->st_mtime_nsec;
    a.st_ctime = ks->st_ctime; a.st_ctime_nsec = ks->st_ctime_nsec;
    if (!user_ptr_valid(uptr, sizeof(a)))
        return SYS_ERR(EFAULT);
    if (copy_to_user((void *)(uintptr_t)uptr, &a, sizeof(a)) != 0)
        return SYS_ERR(EFAULT);
    return 0;
#else
    if (!user_ptr_valid(uptr, sizeof(*ks)))
        return SYS_ERR(EFAULT);
    if (copy_to_user((void *)(uintptr_t)uptr, ks, sizeof(*ks)) != 0)
        return SYS_ERR(EFAULT);
    return 0;
#endif
}

/*
 * sys_stat — syscall 4
 * arg1 = user pointer to path string (null-terminated, max 256 bytes)
 * arg2 = user pointer to struct stat output buffer
 */
uint64_t
sys_stat(uint64_t arg1, uint64_t arg2)
{
    char path[256];
    if (stat_copy_path(arg1, path, sizeof(path)) != 0)
        return SYS_ERR(EFAULT);

    /* Zero-init like sys_lstat and sys_fstat already do: padding inside
     * k_stat_t, and any field a VFS backend forgets to populate, must not
     * leak kernel stack to userspace. sys_stat was the odd one out. */
    k_stat_t ks;
    __builtin_memset(&ks, 0, sizeof(ks));
    int rc = vfs_stat_path(path, &ks);
    if (rc != 0) return SYS_ERR(ENOENT);

    return emit_stat(arg2, &ks);
}

/*
 * sys_fstat — syscall 5
 * arg1 = fd, arg2 = user pointer to struct stat output buffer
 */
uint64_t
sys_fstat(uint64_t arg1, uint64_t arg2)
{
    aegis_process_t *proc = current_proc();
    if (arg1 >= PROC_MAX_FDS)
        return SYS_ERR(EBADF);
    fd_table_pin_t pin;
    if (!fd_table_pin(proc->fd_table, (int)arg1, &pin))
        return SYS_ERR(EBADF);
    vfs_file_t *f = &pin.file;

    k_stat_t ks;
    __builtin_memset(&ks, 0, sizeof(ks));

    if (f->ops->stat) {
        int rc = f->ops->stat(f->priv, &ks);
        if (rc != 0) {
            fd_table_unpin(&pin);
            return SYS_ERR(EIO);
        }
    } else {
        /* Synthesize minimal stat for drivers without a stat hook. */
        ks.st_mode  = S_IFREG | 0444;
        ks.st_size  = (int64_t)f->size;
        ks.st_dev   = 1;
        ks.st_nlink = 1;
    }

    uint64_t result = emit_stat(arg2, &ks);
    fd_table_unpin(&pin);
    return result;
}

/*
 * sys_access — syscall 21
 * arg1 = user pointer to path string, arg2 = mode (F_OK=0, R_OK=4, W_OK=2, X_OK=1)
 * Returns 0 if accessible, -ENOENT if not found, -EACCES if permission denied.
 */
uint64_t
sys_access(uint64_t arg1, uint64_t arg2)
{
    char path[256];
    if (stat_copy_path(arg1, path, sizeof(path)) != 0)
        return SYS_ERR(EFAULT);
    k_stat_t ks;
    if (vfs_stat_path(path, &ks) != 0)
        return SYS_ERR(ENOENT);

    /* F_OK (mode==0): existence check only */
    if (arg2 == 0) return 0;
    if (mount_covers(path) == MOUNT_FS_DISK) {
        aegis_process_t *pr = current_proc();
        unsigned shift = pr->uid == ks.st_uid ? 6 : pr->gid == ks.st_gid ? 3 : 0;
        return ((ks.st_mode >> shift) & arg2) == arg2 ? 0 : SYS_ERR(EACCES);
    }

    /* For ext2 files, check permission bits via ext2_check_perm.
     * Non-ext2 files (procfs, /dev, initrd): just check existence. */
    uint32_t ino = 0;
    if (g_rootfs->open(path, &ino) == 0) {
        aegis_process_t *proc = current_proc();
        int want = 0;
        if (arg2 & 4) want |= 4; /* R_OK */
        if (arg2 & 2) want |= 2; /* W_OK */
        if (arg2 & 1) want |= 1; /* X_OK */
        int r = g_rootfs->check_perm(ino, (uint16_t)proc->uid, (uint16_t)proc->gid, want);
        if (r != 0) return SYS_ERR(EACCES);
    }
    return 0;
}

/*
 * sys_ioctl — syscall 16
 *
 * arg1 = fd, arg2 = request, arg3 = arg (user pointer or value)
 *
 * TIOCGWINSZ (0x5413): return {rows=25, cols=80, 0, 0}
 * TIOCGPGRP  (0x540F): return foreground PID
 * FIONREAD   (0x541B): for pipes, return bytes available; others return 0
 * All others: return -ENOTTY
 */
uint64_t
sys_ioctl(uint64_t arg1, uint64_t arg2, uint64_t arg3)
{
    aegis_process_t *proc = current_proc();
    fd_table_pin_t pin __attribute__((cleanup(fd_table_unpin))) = {0};
    if (!fd_table_pin(proc->fd_table, (int)arg1, &pin))
        return SYS_ERR(EBADF);
    vfs_file_t *f = &pin.file;

    /* Determine if this fd has an associated tty_t */
    tty_t *tty = (tty_t *)0;
    if (kbd_vfs_is_tty(f))
        tty = tty_console();
    else if (pty_is_slave(f))
        tty = pty_get_tty(f);

    switch ((uint32_t)arg2) {
    case TIOCGWINSZ: {
        if (tty)
            return (uint64_t)(int64_t)tty_ioctl(tty, (uint32_t)arg2, arg3);
        uint16_t ws[4] = { 25, 80, 0, 0 };
        if (!user_ptr_valid(arg3, sizeof(ws)))
            return SYS_ERR(EFAULT);
        copy_to_user((void *)(uintptr_t)arg3, ws, sizeof(ws));
        return 0;
    }
    case TIOCGPGRP:
        if (!tty) return SYS_ERR(ENOTTY);
        return (uint64_t)(int64_t)tty_ioctl(tty, (uint32_t)arg2, arg3);
    case TCGETS:
        if (!tty) return SYS_ERR(ENOTTY);
        return (uint64_t)(int64_t)tty_ioctl(tty, (uint32_t)arg2, arg3);
    case TCSETS:
    case TCSETSW:
    case TCSETSF:
        if (!tty) return SYS_ERR(ENOTTY);
        return (uint64_t)(int64_t)tty_ioctl(tty, (uint32_t)arg2, arg3);
    case TIOCSPGRP:
        if (!tty) return SYS_ERR(ENOTTY);
        return (uint64_t)(int64_t)tty_ioctl(tty, (uint32_t)arg2, arg3);
    case TIOCSCTTY:
        if (!tty) return SYS_ERR(ENOTTY);
        return (uint64_t)(int64_t)tty_ioctl(tty, (uint32_t)arg2, arg3);
    case TIOCSWINSZ: { /* 0x5414 */
        tty_t *ws_tty = tty;
        if (pty_is_master(f))
            ws_tty = &((pty_pair_t *)f->priv)->tty;
        if (!ws_tty) return SYS_ERR(ENOTTY);
        return (uint64_t)(int64_t)tty_ioctl(ws_tty, (uint32_t)arg2, arg3);
    }
    case 0x541BU: { /* FIONREAD — bytes available in pipe */
        int32_t avail = 0;
        if (f->ops == &g_pipe_read_ops) {
            pipe_t *p = (pipe_t *)f->priv;
            avail = (int32_t)p->count;
        }
        COPY_TO_USER(arg3, &avail);
        return 0;
    }
    case 0x5421U: { /* FIONBIO — set/clear O_NONBLOCK from *(int *)arg3.
                     * Equivalent to fcntl(F_SETFL, O_NONBLOCK); musl/glibc
                     * apps (e.g. Ladybird's LocalSocket::set_blocking) use this
                     * instead of fcntl. Returning ENOTTY here aborted every
                     * such socket setup. Mirror sys_fcntl's F_SETFL path so the
                     * fd flag AND the per-socket nonblocking flag both update. */
        int on = 0;
        COPY_FROM_USER(&on, arg3);
        if (!fd_table_update_flags(proc->fd_table, (int)arg1, &pin,
                                   VFS_O_NONBLOCK,
                                   on ? VFS_O_NONBLOCK : 0))
            return SYS_ERR(EBADF);
        {
            uint32_t sid2 = sock_id_from_file(f);
            if (sid2 != SOCK_NONE) {
                sock_t *sk = sock_get(sid2);
                if (sk) sk->nonblocking = on ? 1 : 0;
            }
            uint32_t uid2 = unix_sock_id_from_file(f);
            if (uid2 != UNIX_NONE) {
                unix_sock_t *us = unix_sock_get(uid2);
                if (us) us->nonblocking = on ? 1 : 0;
            }
        }
        return 0;
    }
    case 0x80045430U: { /* TIOCGPTN — get PTY number */
        if (!pty_is_master(f))
            return SYS_ERR(ENOTTY);
        pty_pair_t *pair = (pty_pair_t *)f->priv;
        uint32_t n = (uint32_t)pair->index;
        COPY_TO_USER(arg3, &n);
        return 0;
    }
    case 0x40045431U: { /* TIOCSPTLCK — lock/unlock PTY */
        if (!pty_is_master(f))
            return SYS_ERR(ENOTTY);
        pty_pair_t *pair = (pty_pair_t *)f->priv;
        uint32_t val;
        COPY_FROM_USER(&val, arg3);
        pair->locked = val ? 1 : 0;
        return 0;
    }
    default:
        return SYS_ERR(ENOTTY);
    }
}

/* Duplicate helpers serialize source validation, reference acquisition, and
 * destination installation with close/dup2/fd_table_copy. Calling ->dup after
 * dropping the table lock would leave the copied priv pointer freeable in the
 * gap; installing before taking the reference has the same race. */
static int
fd_dup_lowest(fd_table_t *table, uint32_t oldfd, uint32_t floor,
              int cloexec)
{
    irqflags_t fl = spin_lock_irqsave(&table->lock);
    vfs_file_t source = table->fds[oldfd];
    if (!source.ops || (source.ops->dup && !source.ops->close)) {
        spin_unlock_irqrestore(&table->lock, fl);
        return -EBADF;
    }
    uint32_t newfd;
    for (newfd = floor; newfd < PROC_MAX_FDS; newfd++)
        if (!table->fds[newfd].ops)
            break;
    if (newfd == PROC_MAX_FDS) {
        spin_unlock_irqrestore(&table->lock, fl);
        return -EMFILE;
    }
    if (source.ops->dup)
        source.ops->dup(source.priv);
    source.flags &= ~VFS_FD_CLOEXEC;
    if (cloexec)
        source.flags |= VFS_FD_CLOEXEC;
    table->fds[newfd] = source;
    spin_unlock_irqrestore(&table->lock, fl);
    return (int)newfd;
}

static int
fd_dup_exact(fd_table_t *table, uint32_t oldfd, uint32_t newfd,
             int cloexec, int reject_same)
{
    const vfs_ops_t *replaced_ops = (const vfs_ops_t *)0;
    void *replaced_priv = (void *)0;

    irqflags_t fl = spin_lock_irqsave(&table->lock);
    vfs_file_t source = table->fds[oldfd];
    if (!source.ops || (source.ops->dup && !source.ops->close)) {
        spin_unlock_irqrestore(&table->lock, fl);
        return -EBADF;
    }
    if (oldfd == newfd) {
        spin_unlock_irqrestore(&table->lock, fl);
        return reject_same ? -EINVAL : (int)newfd;
    }

    /* Take the source reference before detaching the target. This is required
     * when both descriptors name the same backing object and target close
     * would otherwise drop its last reference. */
    if (source.ops->dup)
        source.ops->dup(source.priv);
    replaced_ops  = table->fds[newfd].ops;
    replaced_priv = table->fds[newfd].priv;
    source.flags &= ~VFS_FD_CLOEXEC;
    if (cloexec)
        source.flags |= VFS_FD_CLOEXEC;
    table->fds[newfd] = source;
    spin_unlock_irqrestore(&table->lock, fl);

    /* Object destruction can acquire object locks and must remain outside the
     * fd-table spinlock. The installed source reference is already durable. */
    if (replaced_ops && replaced_ops->close)
        replaced_ops->close(replaced_priv);
    return (int)newfd;
}

/*
 * sys_fcntl — syscall 72
 *
 * arg1 = fd, arg2 = cmd, arg3 = arg
 *
 * F_GETFL (3): return f->flags
 * F_SETFL (4): store arg & O_NONBLOCK into f->flags (O_NONBLOCK=0x800)
 * F_GETFD (1): return FD_CLOEXEC (1) if set, 0 otherwise
 * F_SETFD (2): set or clear FD_CLOEXEC based on arg3 bit 0
 * F_DUPFD (0): find lowest fd >= arg, dup into it
 * All others: return -EINVAL
 */
uint64_t
sys_fcntl(uint64_t arg1, uint64_t arg2, uint64_t arg3)
{
    aegis_process_t *proc = current_proc();

    if (arg2 == 0 || arg2 == 1030) {
        if (arg1 >= PROC_MAX_FDS)
            return SYS_ERR(EBADF);
        if (arg3 >= PROC_MAX_FDS)
            return SYS_ERR(EINVAL);
        int new_fd = fd_dup_lowest(proc->fd_table, (uint32_t)arg1,
                                   (uint32_t)arg3, arg2 == 1030);
        return new_fd < 0 ? (uint64_t)(int64_t)new_fd
                          : (uint64_t)(uint32_t)new_fd;
    }

    fd_table_pin_t pin __attribute__((cleanup(fd_table_unpin))) = {0};
    if (!fd_table_pin(proc->fd_table, (int)arg1, &pin))
        return SYS_ERR(EBADF);
    vfs_file_t *f = &pin.file;

    switch (arg2) {
    case 1: /* F_GETFD — return FD_CLOEXEC (1) if set, 0 otherwise */
        return (f->flags & VFS_FD_CLOEXEC) ? 1 : 0;
    case 2: /* F_SETFD — set or clear FD_CLOEXEC based on arg3 bit 0 (FD_CLOEXEC=1) */
        return fd_table_update_flags(proc->fd_table, (int)arg1, &pin,
                                     VFS_FD_CLOEXEC,
                                     (arg3 & 1) ? VFS_FD_CLOEXEC : 0)
             ? 0 : SYS_ERR(EBADF);
    case 3: /* F_GETFL */ return (uint64_t)f->flags;
    case 4: /* F_SETFL */
        if (!fd_table_update_flags(proc->fd_table, (int)arg1, &pin,
                                   VFS_O_NONBLOCK,
                                   (uint32_t)arg3 & VFS_O_NONBLOCK))
            return SYS_ERR(EBADF);
        /* Also update socket nonblocking flag if fd is a socket */
        {
            uint32_t sid2 = sock_id_from_file(f);
            if (sid2 != SOCK_NONE) {
                sock_t *sk = sock_get(sid2);
                if (sk)
                    sk->nonblocking = (arg3 & 0x800U) ? 1 : 0;
            }
            uint32_t uid2 = unix_sock_id_from_file(f);
            if (uid2 != UNIX_NONE) {
                unix_sock_t *us = unix_sock_get(uid2);
                if (us)
                    us->nonblocking = (arg3 & 0x800U) ? 1 : 0;
            }
        }
        return 0;
    /* Advisory record locking. Aegis has no multi-process file locking, but
     * SQLite (Ladybird's cookie/storage store) locks its DB with fcntl and
     * reports "disk I/O error" if the call returns EINVAL. Grant locks as
     * no-ops and report GETLK as unlocked — correct for the only pattern here,
     * a single writer owning its own database.
     * ponytail: no-op locks; add real record locking only if concurrent
     * writers ever contend on one file. */
    case 6:   /* F_SETLK  — pretend the lock was acquired */
    case 7:   /* F_SETLKW */
    case 37:  /* F_OFD_SETLK  — open-file-description lock (SQLite WAL); same no-op */
    case 38:  /* F_OFD_SETLKW */
        return 0;
    case 5:   /* F_GETLK  — report no conflicting lock (l_type = F_UNLCK) */
    case 36: { /* F_OFD_GETLK */
        short unlck = 2; /* F_UNLCK */
        if (arg3) {
            if (!user_ptr_valid(arg3, sizeof(unlck)))
                return SYS_ERR(EFAULT);
            copy_to_user((void *)(uintptr_t)arg3, &unlck, sizeof(unlck));
        }
        return 0;
    }
    default:
        return SYS_ERR(EINVAL);
    }
}

/*
 * sys_lseek — syscall 8
 *
 * arg1 = fd, arg2 = offset, arg3 = whence (SEEK_SET=0, SEEK_CUR=1, SEEK_END=2)
 *
 * For non-seekable fds (pipes, console, kbd): return -ESPIPE (-29).
 * For initrd files: update f->offset accordingly and return new offset.
 * Kernel uses f->offset for position tracking; lseek must keep it consistent.
 */
uint64_t
sys_lseek(uint64_t arg1, uint64_t arg2, uint64_t arg3)
{
    aegis_process_t *proc = current_proc();
    if (arg1 >= PROC_MAX_FDS)
        return SYS_ERR(EBADF);
    fd_table_pin_t pin;
    if (!fd_table_pin(proc->fd_table, (int)arg1, &pin))
        return SYS_ERR(EBADF);
    vfs_file_t *f = &pin.file;

    /* Stream fds (pipe/console/kbd/char devices) are non-seekable: ESPIPE.
     * We only need to disambiguate at size==0 — a non-empty fd is already a
     * real file. A size-0 fd is a stream UNLESS its driver marks itself
     * seekable (a freshly-created regular file, e.g. an .o `as` is about to
     * seek around while writing the ELF). */
    if (f->size == 0 && !f->ops->seekable) {
        fd_table_unpin(&pin);
        return SYS_ERR(ESPIPE);   /* -ESPIPE */
    }

    int64_t new_off;
    int64_t off = (int64_t)arg2;
    if (arg3 == 0)        /* SEEK_SET */
        new_off = off;
    else if (arg3 == 1) { /* SEEK_CUR */
        /* S3: Safe signed overflow checks for SEEK_CUR.
         * The old guards used 0x8000000000000000LL which is UB. */
        int64_t cur = (int64_t)f->offset;
        if (off > 0 && cur > (int64_t)0x7FFFFFFFFFFFFFFFLL - off) {
            fd_table_unpin(&pin);
            return (uint64_t)(int64_t)-22;  /* -EINVAL */
        }
        if (off < 0 && cur < (int64_t)(-0x7FFFFFFFFFFFFFFFLL - 1) - off) {
            fd_table_unpin(&pin);
            return (uint64_t)(int64_t)-22;  /* -EINVAL */
        }
        new_off = (int64_t)f->offset + off;
    } else if (arg3 == 2) { /* SEEK_END */
        /* The open-time size goes stale after writes and truncation, even
         * those on a different description of the same file. */
        if ((f->ops == g_rootfs->file_ops || f->ops->write_at) && f->ops->stat) {
            k_stat_t st;
            if (f->ops->stat(f->priv, &st) != 0 || st.st_size < 0) {
                fd_table_unpin(&pin);
                return SYS_ERR(EIO);
            }
            f->size = (uint64_t)st.st_size;
        }
        /* Guard against signed overflow: f->size is uint64_t.
         * Reject if f->size itself exceeds INT64_MAX, or if adding a positive
         * off would push the result past INT64_MAX. */
        if (f->size > (uint64_t)0x7FFFFFFFFFFFFFFFLL ||
            (off > 0 && (int64_t)f->size > (int64_t)0x7FFFFFFFFFFFFFFFLL - off)) {
            fd_table_unpin(&pin);
            return SYS_ERR(EINVAL);
        }
        new_off = (int64_t)f->size + off;
    } else {
        fd_table_unpin(&pin);
        return SYS_ERR(EINVAL);
    }

    if (new_off < 0) {
        fd_table_unpin(&pin);
        return SYS_ERR(EINVAL);
    }
    /* Sync the driver's internal write cursor: ops->write takes no offset, so a
     * seek-then-write (e.g. `as` patching an ELF header) would otherwise write
     * at the stale position and corrupt the file. */
    if (f->ops->seek)
        f->ops->seek(f->priv, (uint64_t)new_off);
    fd_table_set_offset(proc->fd_table, (int)arg1, &pin,
                        (uint64_t)new_off);
    fd_table_unpin(&pin);
    return (uint64_t)new_off;
}

/*
 * sys_pipe2 — syscall 293
 *
 * arg1 = user pointer to int[2] — receives [read_fd, write_fd]
 * arg2 = flags (O_CLOEXEC = 0x80000 supported; stored in fd flags via VFS_FD_CLOEXEC)
 *
 * Allocates a pipe_t from kva, installs read and write ends into two free
 * fd slots, writes the fd numbers to user pipefd.
 */
uint64_t
sys_pipe2(uint64_t arg1, uint64_t arg2)
{
    aegis_process_t *proc = current_proc();
    uint32_t pipe_flags = (uint32_t)arg2;

    if (!user_ptr_valid(arg1, 2 * sizeof(int)))
        return SYS_ERR(EFAULT);

    /* Allocate and zero-initialize pipe_t (exactly one kva page) */
    pipe_t *p = kva_alloc_pages(1);
    if (!p)
        return SYS_ERR(ENOMEM);
    __builtin_memset(p, 0, sizeof(pipe_t));
    refcount_init(&p->read_refs, 1);
    refcount_init(&p->write_refs, 1);

    /* Build both descriptors completely before either becomes visible. */
    vfs_file_t read_end;
    vfs_file_t write_end;
    __builtin_memset(&read_end, 0, sizeof(read_end));
    __builtin_memset(&write_end, 0, sizeof(write_end));
    read_end.ops   = &g_pipe_read_ops;
    read_end.priv  = p;
    write_end.ops  = &g_pipe_write_ops;
    write_end.priv = p;
    write_end.flags = VFS_O_WRONLY;

    /* Propagate O_CLOEXEC to both pipe ends */
    if (pipe_flags & VFS_O_CLOEXEC) {
        read_end.flags  |= VFS_FD_CLOEXEC;
        write_end.flags |= VFS_FD_CLOEXEC;
    }

    /* Reserve and publish the pair in one critical section. A concurrent
     * open/dup can observe neither end or both ends, never claim one of the
     * preselected slots or see a half-initialized descriptor. */
    int rfd = -1, wfd = -1;
    irqflags_t fl = spin_lock_irqsave(&proc->fd_table->lock);
    for (int i = 0; i < PROC_MAX_FDS; i++) {
        if (!proc->fd_table->fds[i].ops) {
            if (rfd < 0)
                rfd = i;
            else {
                wfd = i;
                break;
            }
        }
    }
    if (wfd >= 0) {
        proc->fd_table->fds[rfd] = read_end;
        proc->fd_table->fds[wfd] = write_end;
    }
    spin_unlock_irqrestore(&proc->fd_table->lock, fl);
    if (wfd < 0) {
        /* Neither end was published; drop both initial references. */
        g_pipe_read_ops.close(p);
        g_pipe_write_ops.close(p);
        return SYS_ERR(EMFILE);
    }

    /* Write [rfd, wfd] to user pipefd array */
    int out[2] = { rfd, wfd };
    copy_to_user((void *)(uintptr_t)arg1, out, sizeof(out));

    return 0;
}

/*
 * sys_dup — syscall 32
 *
 * arg1 = oldfd
 *
 * Duplicates oldfd into the lowest free fd slot. Calls the dup hook
 * to increment any driver-side reference counts (e.g., pipe_t refs).
 */
uint64_t
sys_dup(uint64_t arg1)
{
    aegis_process_t *proc = current_proc();
    if (arg1 >= PROC_MAX_FDS)
        return SYS_ERR(EBADF);
    int newfd = fd_dup_lowest(proc->fd_table, (uint32_t)arg1, 0, 0);
    return newfd < 0 ? (uint64_t)(int64_t)newfd
                     : (uint64_t)(uint32_t)newfd;
}

/*
 * sys_dup2 — syscall 33
 *
 * arg1 = oldfd, arg2 = newfd
 *
 * Duplicates oldfd into newfd. Closes newfd first if it is open.
 * If oldfd == newfd, returns newfd with no changes.
 */
uint64_t
sys_dup2(uint64_t arg1, uint64_t arg2)
{
    aegis_process_t *proc = current_proc();
    if (arg1 >= PROC_MAX_FDS)
        return SYS_ERR(EBADF);
    if (arg2 >= PROC_MAX_FDS)
        return SYS_ERR(EBADF);
    int newfd = fd_dup_exact(proc->fd_table, (uint32_t)arg1,
                             (uint32_t)arg2, 0, 0);
    return newfd < 0 ? (uint64_t)(int64_t)newfd
                     : (uint64_t)(uint32_t)newfd;
}

/* sys_dup3 — syscall 292 (x86_64) / 24 (arm64): like dup2 but rejects oldfd==newfd
 * with EINVAL, and O_CLOEXEC (0x80000) in flags sets FD_CLOEXEC on newfd (dup2
 * clears it). Was previously aliased to plain dup2, dropping the flag + on x86_64
 * unwired entirely (ENOSYS). musl's fd machinery + posix_spawn rely on it. */
uint64_t
sys_dup3(uint64_t oldfd, uint64_t newfd, uint64_t flags)
{
    if (flags & ~0x80000ULL)
        return SYS_ERR(EINVAL);
    if (oldfd >= PROC_MAX_FDS || newfd >= PROC_MAX_FDS)
        return SYS_ERR(EBADF);
    aegis_process_t *proc = current_proc();
    int result = fd_dup_exact(proc->fd_table, (uint32_t)oldfd,
                              (uint32_t)newfd,
                              (flags & 0x80000ULL) != 0, 1);
    return result < 0 ? (uint64_t)(int64_t)result
                      : (uint64_t)(uint32_t)result;
}

/* sys_getrusage — syscall 98: resource usage. Aegis keeps no per-process rusage
 * yet, so zero the struct and succeed — make/configure/shells call it and only
 * need it not to fail. ponytail: fill ru_utime/ru_stime/ru_maxrss if a real
 * consumer ever needs the numbers. struct rusage = 144 bytes on x86-64/arm64. */
uint64_t
sys_getrusage(uint64_t who, uint64_t ubuf)
{
    (void)who;
    if (ubuf == 0)
        return 0;
    if (!user_ptr_valid(ubuf, 144))
        return SYS_ERR(EFAULT);
    char zero[144];
    __builtin_memset(zero, 0, sizeof(zero));
    copy_to_user((void *)(uintptr_t)ubuf, zero, sizeof(zero));
    return 0;
}

/*
 * copy_path_from_user — copy a null-terminated path string from user space.
 *
 * Uses the same byte-by-byte pattern as sys_open to avoid crossing unmapped
 * pages near the top of the user stack.  Returns 0 on success, -14 (EFAULT)
 * if any byte is in kernel space.
 */
int
copy_path_from_user(char *kpath, uint64_t user_ptr, uint32_t bufsz)
{
    if (bufsz == 0)
        return -EINVAL;                 /* `bufsz - 1` underflow — audit L3 */
    uint32_t i;
    /* user_ptr_valid walks page tables; cache the validated page so a
     * path costs at most two walks, not one per byte. */
    uint64_t valid_pg = ~0ULL;
    for (i = 0; i < bufsz - 1; i++) {
        uint64_t pg = (user_ptr + i) & ~0xFFFULL;
        if (pg != valid_pg) {
            if (!user_ptr_valid(user_ptr + i, 1))
                return -EFAULT;
            valid_pg = pg;
        }
        char c;
        if (copy_from_user(&c, (const void *)(uintptr_t)(user_ptr + i), 1))
            return -EFAULT;
        kpath[i] = c;
        if (c == '\0') return 0;
    }
    kpath[bufsz - 1] = '\0';
    /* Loop completed without finding null — path was truncated */
    return -ENAMETOOLONG;
}

/* copy_path_from_user + resolve a relative result against proc->cwd (as sys_open
 * does). The dir-mutating syscalls (mkdir/rmdir/unlink/rename/link) historically
 * passed the raw user path straight to ext2, which walks from the fs ROOT — so a
 * RELATIVE path from a process with cwd != "/" (e.g. a parallel build's atomic
 * temp+rename of build/foo.o with cwd=/aegis) failed "parent dir open". Absolute
 * paths pass through unchanged. */
int
copy_path_resolved(char *kpath, uint64_t user_ptr, uint32_t bufsz)
{
    int r = copy_path_from_user(kpath, user_ptr, bufsz);
    if (r != 0)
        return r;
    if (kpath[0] == '/' || kpath[0] == '\0')
        return 0;

    aegis_process_t *proc = current_proc();
    char tmp[256];
    uint32_t cwdlen = 0;
    while (proc->cwd[cwdlen]) cwdlen++;
    uint32_t plen = 0;
    while (kpath[plen]) plen++;
    uint32_t sep = (cwdlen > 0 && proc->cwd[cwdlen - 1] == '/') ? 0u : 1u;
    if (cwdlen + sep + plen >= sizeof(tmp) || cwdlen + sep + plen >= bufsz)
        return -ENAMETOOLONG;
    __builtin_memcpy(tmp, proc->cwd, cwdlen);
    if (sep) tmp[cwdlen] = '/';
    __builtin_memcpy(tmp + cwdlen + sep, kpath, plen + 1);
    __builtin_memcpy(kpath, tmp, cwdlen + sep + plen + 1);
    return 0;
}

/*
 * Process-wide path-string confinement was lexical and therefore followed an
 * in-scope symlink outside its promised root. Keep the syscall number reserved,
 * but fail honestly until it can share the inode-rooted *at resolver.
 */
uint64_t
sys_vfs_confine(uint64_t path_u)
{
    (void)path_u;
    return SYS_ERR(EOPNOTSUPP);
}

/* Monotonically turn an ext2 directory fd into a delegable subtree
 * capability. Neither rights nor confinement can ever be widened. */
uint64_t
sys_cap_rights_limit(uint64_t fd_u, uint64_t rights_u, uint64_t confine_u)
{
    const uint32_t all = CAP_RIGHTS_READ | CAP_RIGHTS_WRITE | CAP_RIGHTS_EXEC;
    if ((rights_u & ~((uint64_t)all)) != 0 || confine_u > 1)
        return SYS_ERR(EINVAL);

    aegis_process_t *proc = current_proc();
    fd_table_pin_t pin;
    int fd = (int)fd_u;
    if (!fd_table_pin(proc->fd_table, fd, &pin))
        return SYS_ERR(EBADF);
    uint32_t ino = g_rootfs->ino_of(pin.file.ops, pin.file.priv);
    if (ino == 0 || !g_rootfs->is_dir(ino)) {
        fd_table_unpin(&pin);
        return SYS_ERR(ENOTDIR);
    }

    uint32_t root_gen = g_rootfs->inode_gen(ino);
    irqflags_t fl = spin_lock_irqsave(&proc->fd_table->lock);
    vfs_file_t *slot = (fd >= 0 && (uint32_t)fd < PROC_MAX_FDS)
                     ? &proc->fd_table->fds[fd] : (vfs_file_t *)0;
    int same = slot && slot->ops == pin.file.ops && slot->priv == pin.file.priv;
    if (same) {
        slot->cap_rights &= (uint32_t)rights_u;
        if (confine_u) {
            if (!(slot->kflags & VFS_KF_CAP_CONFINED)) {
                slot->cap_root_inode = ino;
                slot->cap_root_gen = root_gen;
            }
            slot->kflags |= VFS_KF_CAP_CONFINED;
        }
    }
    spin_unlock_irqrestore(&proc->fd_table->lock, fl);
    fd_table_unpin(&pin);
    return same ? 0 : SYS_ERR(EBADF);
}

/* A disconnected USB mount must not prevent a document on another drive
 * from being saved. Pin the description through its own device barrier. */
uint64_t sys_fsync(uint64_t fd)
{
    fd_table_pin_t pin;
    if (fd>=PROC_MAX_FDS || !fd_table_pin(current_proc()->fd_table, (int)fd, &pin))
        return SYS_ERR(EBADF);
    int rc = 0;
    if (pin.file.ops->sync) rc=pin.file.ops->sync(pin.file.priv);
    else if (pin.file.ops==g_rootfs->file_ops) {
        rc=g_rootfs->sync();
        const char *name=g_rootfs->devname();
        blkdev_t *d=name ? blkdev_get(name) : NULL;
        if (!rc && d) {
            rc=blkdev_flush(d);
            if (rc==-EOPNOTSUPP) rc=0; /* e.g. the live RAM root */
        }
    }
    fd_table_unpin(&pin);
    return (uint64_t)(int64_t)rc;
}

/*
 * sys_sync — syscall 162
 *
 * Flush dirty filesystem blocks, then commit physical devices' volatile
 * write caches. Without the device flush, "synced" data sits
 * in the drive's volatile cache and is not guaranteed to survive the
 * controller reset at reboot — QEMU never loses it, real drives can.
 * Returns 0, or -EIO if a dirty block was dropped on a device write error
 * since the last sync (so the failure is no longer silently swallowed).
 */
uint64_t
sys_sync(void)
{
    int err = g_rootfs->sync();
    if (mount_sync_disks(0)) err = -EIO;
    if (blkdev_flush_all()) err = -EIO;
    return (uint64_t)(int64_t)err;   /* 0, or -EIO if a writeback was lost */
}
