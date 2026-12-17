#ifndef AEGIS_MOUNT_H
#define AEGIS_MOUNT_H

/* mount.h — the dynamic mount table.
 *
 * The VFS has a fixed set of BUILTIN mounts wired into vfs.c by path prefix
 * (/, /proc, /dev, /tmp, /run — see vfs_open). This table adds DYNAMIC mounts
 * created at runtime by sys_mount(): it is consulted first, so a dynamic mount
 * shadows nothing but the subtree it covers. sys_mount restricts both tmpfs
 * and disk volumes to canonical targets in the /mnt tree so a mount
 * can never shadow /, /etc/aegis, /bin, or any security-relevant tree. */

#include <stdint.h>
#include "vfs.h"

#define MOUNT_MAX 16
#define MOUNT_TARGET_MAX 64
#define MOUNT_FS_NONE   0
#define MOUNT_FS_TMPFS  1   /* a fresh ramfs instance (ctx = ramfs_t *) */
#define MOUNT_FS_DISK 2

/* Snapshot one slot without retaining any pointer into the table. */
typedef struct {
    char source[16], target[MOUNT_TARGET_MAX];
    const char *type;
    uint64_t total_kb, free_kb;
    uint64_t generation;
    int writable, offline;
} mount_info_t;
int mount_info(unsigned slot, mount_info_t *out);
int mount_covers(const char *path);

enum disk_change { DISK_MKDIR, DISK_RMDIR, DISK_UNLINK, DISK_RENAME };
enum disk_format { DISK_EXT2, DISK_FAT32, DISK_EXT3, DISK_EXT4, DISK_EXFAT, DISK_AUTO };
typedef struct {
    uint64_t generation;
    uint32_t uid, publish;
} disk_options_t;
int mount_sync_disks(int shutdown);
int mount_detach(const char *target, uint64_t generation, int discard, void **ctx_out);
#ifdef CONFIG_FS_EXT2
int disk_attach(const char *source, const char *target, enum disk_format format, int writable,
                const disk_options_t *options);
/* Offline data-volume metadata check; returns disk_format or negative errno.
 * Replay requires an outstanding journal and never publishes a mount. */
int disk_check(const char *source, uint64_t generation, int replay);
int disk_file_journaled(const vfs_file_t *f);
void disk_destroy(void *ctx);
int disk_open(void *ctx, const char *rel, int flags, uint16_t mode, vfs_file_t *out);
int disk_stat(void *ctx, const char *rel, k_stat_t *out);
int disk_change(void *ctx, enum disk_change op, const char *rel, const char *to, uint16_t mode);
void disk_info(void *ctx, mount_info_t *out);
int disk_sync(void *ctx, int clean);
int disk_detach(void *ctx, uint64_t generation, int discard);
#endif

/* mount_add — register `ctx` (an fs instance) as `fstype` at absolute path
 * `target` (canonical, no trailing slash). Returns 0, or -EEXIST / -ENOSPC /
 * -ENAMETOOLONG. */
int mount_add(const char *target, int fstype, void *ctx);

/* mount_remove — remove the mount at exactly `target`. On success writes its
 * ctx to *ctx_out (caller frees) and returns the fstype; -EINVAL if none. */
int mount_remove(const char *target, void **ctx_out);

/* Atomically refuse removal while a routed VFS operation or an open tmpfs
 * handle still owns the mount context. */
int mount_remove_idle(const char *target, void **ctx_out);

/* mount_acquire — longest-prefix match of `path`, retaining the context until
 * mount_release. Sets *ctx and *rel (relative path, no leading slash).
 * Returns -EBUSY while draining; never fall through to the underlying root. */
int mount_acquire(const char *path, void **ctx, const char **rel);
void mount_release(void *ctx);

#endif /* AEGIS_MOUNT_H */
