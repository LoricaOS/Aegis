/* mount.c — the dynamic mount table (see mount.h).
 *
 * A small fixed table of {target, fstype, ctx}. sys_mount adds entries,
 * sys_umount removes them, and the VFS calls mount_acquire() on every path to
 * route dynamic mounts before the builtin prefix chain.
 *
 * A transient reference protects every resolved operation. Open ramfs handles
 * are separately counted by ramfs_busy(); mount_remove_idle checks both while
 * holding the table lock, so no new operation can enter between the check and
 * removal.
 */
#include "mount.h"
#include "ramfs.h"
#include "spinlock.h"
#include "../include/aegis_errno.h"
#include <stddef.h>

typedef struct {
    char     target[MOUNT_TARGET_MAX];
    uint32_t target_len;
    int      fstype;
    void    *ctx;
    uint32_t refs;
    int draining;
    int      in_use;
} mount_ent_t;

static mount_ent_t s_mounts[MOUNT_MAX];
static spinlock_t  mount_lock = SPINLOCK_INIT;

static uint32_t m_strlen(const char *s)
{
    uint32_t n = 0;
    while (s[n]) n++;
    return n;
}

static int m_streqn(const char *a, const char *b, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

int mount_add(const char *target, int fstype, void *ctx)
{
    if (!target || !ctx) return -EINVAL;
    if (fstype != MOUNT_FS_TMPFS
#ifdef CONFIG_FS_EXT2
        && fstype != MOUNT_FS_DISK
#endif
    ) return -ENODEV;
    uint32_t len = m_strlen(target);
    if (len == 0 || len >= MOUNT_TARGET_MAX) return -ENAMETOOLONG;

    irqflags_t fl = spin_lock_irqsave(&mount_lock);
    int free_slot = -1;
    for (int i = 0; i < MOUNT_MAX; i++) {
        if (!s_mounts[i].in_use) { if (free_slot < 0) free_slot = i; continue; }
        mount_ent_t *other = &s_mounts[i];
        uint32_t n = other->target_len < len ? other->target_len : len;
        if (other->ctx == ctx || (m_streqn(other->target, target, n) &&
            (len == other->target_len || other->target[n] == '/' || target[n] == '/'))) {
            spin_unlock_irqrestore(&mount_lock, fl);
            return len == other->target_len ? -EEXIST : -EBUSY;
        }
    }
    if (free_slot < 0) {
        spin_unlock_irqrestore(&mount_lock, fl);
        return -ENOSPC;
    }
    mount_ent_t *m = &s_mounts[free_slot];
    for (uint32_t i = 0; i < len; i++) m->target[i] = target[i];
    m->target[len] = '\0';
    m->target_len  = len;
    m->fstype      = fstype;
    m->ctx         = ctx;
    m->refs        = 0;
    m->draining    = 0;
    m->in_use      = 1;
    spin_unlock_irqrestore(&mount_lock, fl);
    return 0;
}

int mount_remove(const char *target, void **ctx_out)
{
    return mount_remove_idle(target, ctx_out);
}

int mount_remove_idle(const char *target, void **ctx_out)
{
    return mount_detach(target, 0, 0, ctx_out);
}

int mount_detach(const char *target, uint64_t generation, int discard, void **ctx_out)
{
    uint32_t len = m_strlen(target);
    irqflags_t fl = spin_lock_irqsave(&mount_lock);
    for (int i = 0; i < MOUNT_MAX; i++) {
        mount_ent_t *m = &s_mounts[i];
        if (!m->in_use || m->target_len != len ||
            !m_streqn(m->target, target, len))
            continue;
        if (m->draining || m->refs != 0 ||
            (m->fstype == MOUNT_FS_TMPFS && ramfs_busy((ramfs_t *)m->ctx))) {
            spin_unlock_irqrestore(&mount_lock, fl);
            return -EBUSY;
        }
        int ft = m->fstype;
        if (ft == MOUNT_FS_TMPFS && (generation || discard)) {
            spin_unlock_irqrestore(&mount_lock, fl);
            return -EINVAL;
        }
#ifdef CONFIG_FS_EXT2
        if (ft == MOUNT_FS_DISK) {
            /* Reserve the namespace while the device drains. Do not hold
             * the global table lock through writeback or a hardware flush.
             * A failed detach restores the mapping, including dirty slots. */
            m->draining = 1;
            spin_unlock_irqrestore(&mount_lock, fl);
            int rc = disk_detach(m->ctx, generation, discard);
            fl = spin_lock_irqsave(&mount_lock);
            m->draining = 0;
            if (rc) {
                spin_unlock_irqrestore(&mount_lock, fl);
                return rc;
            }
        }
#endif
        if (ctx_out) *ctx_out = m->ctx;
        m->in_use = 0;
        m->ctx = NULL;
        m->target_len = 0;
        spin_unlock_irqrestore(&mount_lock, fl);
        return ft;
    }
    spin_unlock_irqrestore(&mount_lock, fl);
    return -EINVAL;
}

int mount_acquire(const char *path, void **ctx, const char **rel)
{
    if (!path || path[0] != '/') return MOUNT_FS_NONE;

    irqflags_t fl = spin_lock_irqsave(&mount_lock);
    int      best = -1;
    uint32_t best_len = 0;
    for (int i = 0; i < MOUNT_MAX; i++) {
        if (!s_mounts[i].in_use) continue;
        uint32_t L = s_mounts[i].target_len;
        /* path is covered iff it equals target or continues with '/', so a
         * mount at /mnt/x never matches /mnt/xyz. */
        if (m_streqn(path, s_mounts[i].target, L) &&
            (path[L] == '\0' || path[L] == '/')) {
            if (best < 0 || L > best_len) { best = i; best_len = L; }
        }
    }
    if (best < 0) {
        spin_unlock_irqrestore(&mount_lock, fl);
        return MOUNT_FS_NONE;
    }
    int ft = s_mounts[best].fstype;
    if (s_mounts[best].draining) {
        if (ctx) *ctx = NULL;
        spin_unlock_irqrestore(&mount_lock, fl);
        return -EBUSY;
    }
    s_mounts[best].refs++;
    if (ctx) *ctx = s_mounts[best].ctx;
    if (rel) {
        const char *r = path + best_len;   /* stable: into the caller's buffer */
        if (*r == '/') r++;
        *rel = r;
    }
    spin_unlock_irqrestore(&mount_lock, fl);
    return ft;
}

void mount_release(void *ctx)
{
    if (!ctx) return;
    irqflags_t fl = spin_lock_irqsave(&mount_lock);
    for (int i = 0; i < MOUNT_MAX; i++) {
        if (s_mounts[i].in_use && s_mounts[i].ctx == ctx) {
            if (s_mounts[i].refs) s_mounts[i].refs--;
            break;
        }
    }
    spin_unlock_irqrestore(&mount_lock, fl);
}

int mount_covers(const char *path)
{
    void *ctx;
    int ft = mount_acquire(path, &ctx, NULL);
    if (ft) mount_release(ctx);
    return ft;
}

int mount_info(unsigned slot, mount_info_t *out)
{
    if (slot >= MOUNT_MAX) return 0;
    irqflags_t fl = spin_lock_irqsave(&mount_lock);
    mount_ent_t *m = &s_mounts[slot];
    if (!m->in_use || m->draining) {
        spin_unlock_irqrestore(&mount_lock, fl);
        return 0;
    }
    __builtin_memset(out, 0, sizeof(*out));
    __builtin_memcpy(out->target, m->target, m->target_len);
    if (m->fstype == MOUNT_FS_TMPFS) {
        __builtin_memcpy(out->source, "tmpfs", 6);
        out->type = "tmpfs";
    }
#ifdef CONFIG_FS_EXT2
    else {
        void *ctx = m->ctx;
        m->refs++;
        spin_unlock_irqrestore(&mount_lock, fl);
        disk_info(ctx, out);
        mount_release(ctx);
        return 1;
    }
#endif
    spin_unlock_irqrestore(&mount_lock, fl);
    return 1;
}

int mount_sync_disks(int shutdown)
{
    int rc = 0;
#ifdef CONFIG_FS_EXT2
    for (unsigned i = 0; i < MOUNT_MAX; i++) {
        irqflags_t fl = spin_lock_irqsave(&mount_lock);
        mount_ent_t *m = &s_mounts[i];
        void *ctx = NULL;
        if (m->in_use && m->fstype == MOUNT_FS_DISK) {
            if (m->draining) rc = -EBUSY;
            else { m->refs++; ctx = m->ctx; }
        }
        spin_unlock_irqrestore(&mount_lock, fl);
        if (ctx) {
            if (disk_sync(ctx, shutdown)) rc = -EIO;
            mount_release(ctx);
        }
    }
#else
    (void)shutdown;
#endif
    return rc;
}
