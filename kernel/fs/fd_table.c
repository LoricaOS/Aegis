#include "fd_table.h"
#include "kva.h"
#include "../limits.h"
#include "../core/printk.h"
#include "../drivers/fb.h"   /* panic_halt */
#include <stddef.h>

/* Size-agnostic backing-page count for one fd table. fd_table_t embeds
 * PROC_MAX_FDS vfs_file_t inline, so a PROC_MAX_FDS bump grows it past one
 * page; compute ceil(sizeof(fd_table_t) / PAGE_SIZE) so a future capacity
 * change (limits.h, AEGIS_PROC_MAX_FDS) needs NO edit here. Both alloc and
 * free use this count. */
#define FD_TABLE_PAGES \
    ((sizeof(fd_table_t) + AEGIS_PAGE_SIZE - 1) / AEGIS_PAGE_SIZE)

fd_table_t *
fd_table_alloc(void)
{
    fd_table_t *t = (fd_table_t *)kva_alloc_pages(FD_TABLE_PAGES);
    if (!t) return (fd_table_t *)0;
    uint32_t i;
    for (i = 0; i < PROC_MAX_FDS; i++) {
        t->opening[i] = 0;
        t->fds[i].ops    = (const vfs_ops_t *)0;
        t->fds[i].kflags = 0;   /* kva pages aren't guaranteed zeroed; keep the
                                 * "free slot ⇒ kflags==0" invariant from birth */
        t->fds[i].cap_root_inode = 0;
        t->fds[i].cap_rights = 0;
    }
    t->refcount = 1;
    t->magic    = FD_TABLE_MAGIC;
    {
        spinlock_t init = SPINLOCK_INIT;
        t->lock = init;
    }
    return t;
}

/* Shared liveness check. A table that is not live is either already freed
 * (poisoned) or was never one — either way, continuing would walk memory that
 * belongs to somebody else, so fail loudly right here. */
static void
fd_table_assert_live(fd_table_t *t, const char *who)
{
    if (t->magic == FD_TABLE_MAGIC)
        return;
    printk("[FDTABLE] FAIL: %s on a %s table at 0x%lx (magic=0x%x refcount=%u)\n",
           who, t->magic == FD_TABLE_POISON ? "FREED" : "corrupt",
           (unsigned long)(uintptr_t)t, t->magic, t->refcount);
    panic_halt("[FDTABLE] FAIL: fd table use-after-free");
}

void
fd_table_ref(fd_table_t *t)
{
    if (!t) return;
    fd_table_assert_live(t, "ref");
    __atomic_fetch_add(&t->refcount, 1, __ATOMIC_SEQ_CST);
}

void
fd_table_unref(fd_table_t *t)
{
    if (!t) return;
    /* BEFORE touching refcount or walking fds[]: if this table is already gone,
     * every pointer below belongs to whoever owns these pages now. */
    fd_table_assert_live(t, "unref");
    if (__atomic_fetch_sub(&t->refcount, 1, __ATOMIC_SEQ_CST) > 1) return;
    uint32_t i;
    for (i = 0; i < PROC_MAX_FDS; i++) {
        if (t->fds[i].ops && t->fds[i].ops->close) {
            t->fds[i].ops->close(t->fds[i].priv);
            t->fds[i].ops = (const vfs_ops_t *)0;
        }
    }
    /* Keep the full poison pattern, including the liveness marker. */
    const uint64_t poison = FD_TABLE_POISON * 0x100000001ULL;
    _Static_assert(sizeof(*t) % sizeof(poison) == 0, "fd table word alignment");
    for (size_t k = 0; k < sizeof(*t); k += sizeof(poison))
        __builtin_memcpy((char *)t + k, &poison, sizeof(poison));
    kva_free_pages(t, FD_TABLE_PAGES);
}

fd_table_t *
fd_table_copy(fd_table_t *src)
{
    if (!src) return (fd_table_t *)0;
    fd_table_assert_live(src, "copy");
    fd_table_t *dst = fd_table_alloc();
    if (!dst) return (fd_table_t *)0;
    /* The new table already has empty slots. Copy only published files,
     * including all flags and capability metadata. Hold the source lock
     * through every dup so a concurrent close cannot free the object. */
    irqflags_t fl = spin_lock_irqsave(&src->lock);
    for (uint32_t i = 0; i < PROC_MAX_FDS; i++) {
        if (!src->fds[i].ops) continue;
        dst->fds[i] = src->fds[i];
        if (dst->fds[i].ops->dup)
            dst->fds[i].ops->dup(dst->fds[i].priv);
    }
    spin_unlock_irqrestore(&src->lock, fl);
    return dst;
}

int
fd_table_install(fd_table_t *t, const vfs_file_t *file)
{
    irqflags_t fl = spin_lock_irqsave(&t->lock);
    int fd = fd_first_free_locked(t, 0);
    if (fd >= 0)
        t->fds[fd] = *file;
    spin_unlock_irqrestore(&t->lock, fl);
    return fd;
}

/* Both snapshots acquire the same reference before releasing the slot
 * lock. The wrappers select exactly one output at compile time. */
static inline int
pin_slot(fd_table_t *t, int fd, fd_table_pin_t *out, fd_object_pin_t *object)
{
    if (!t || fd < 0 || (uint32_t)fd >= PROC_MAX_FDS)
        goto missing;

    fd_table_assert_live(t, "pin");
    irqflags_t fl = spin_lock_irqsave(&t->lock);
    vfs_file_t file = t->fds[fd];
    if (!file.ops || (file.ops->dup && !file.ops->close)) {
        spin_unlock_irqrestore(&t->lock, fl);
        goto missing;
    }
    if (file.ops->dup)
        file.ops->dup(file.priv);
    if (out) {
        out->referenced = file.ops->dup != 0;
        out->file = file;
    } else {
        object->ops = file.ops;
        object->priv = file.priv;
    }
    spin_unlock_irqrestore(&t->lock, fl);
    return 1;

missing:
    if (out) __builtin_memset(out, 0, sizeof(*out));
    else *object = (fd_object_pin_t){0};
    return 0;
}

int
fd_table_pin(fd_table_t *t, int fd, fd_table_pin_t *out)
{
    return pin_slot(t, fd, out, (fd_object_pin_t *)0);
}

int
fd_table_pin_object(fd_table_t *t, int fd, fd_object_pin_t *out)
{
    return pin_slot(t, fd, (fd_table_pin_t *)0, out);
}

void
fd_table_unpin_object(fd_object_pin_t *pin)
{
    const vfs_ops_t *ops = pin->ops;
    void *priv = pin->priv;
    *pin = (fd_object_pin_t){0};
    if (ops && ops->dup)
        ops->close(priv);
}

void
fd_table_unpin(fd_table_pin_t *pin)
{
    if (!pin->referenced) {
        pin->file.ops = (const vfs_ops_t *)0;
        return;
    }
    const vfs_ops_t *ops = pin->file.ops;
    void *priv = pin->file.priv;
    __builtin_memset(pin, 0, sizeof(*pin));
    ops->close(priv);
}

void
fd_table_advance_offset(fd_table_t *t, int fd,
                        const fd_table_pin_t *pin, uint64_t delta)
{
    if (!delta || !t || fd < 0 || (uint32_t)fd >= PROC_MAX_FDS)
        return;
    irqflags_t fl = spin_lock_irqsave(&t->lock);
    vfs_file_t *slot = &t->fds[fd];
    if (slot->ops == pin->file.ops && slot->priv == pin->file.priv)
        slot->offset += delta;
    spin_unlock_irqrestore(&t->lock, fl);
}

void
fd_table_set_offset(fd_table_t *t, int fd,
                    const fd_table_pin_t *pin, uint64_t offset)
{
    if (!t || fd < 0 || (uint32_t)fd >= PROC_MAX_FDS)
        return;
    irqflags_t fl = spin_lock_irqsave(&t->lock);
    vfs_file_t *slot = &t->fds[fd];
    if (slot->ops == pin->file.ops && slot->priv == pin->file.priv)
        slot->offset = offset;
    spin_unlock_irqrestore(&t->lock, fl);
}

int
fd_table_update_flags(fd_table_t *t, int fd, const fd_table_pin_t *pin,
                      uint32_t clear, uint32_t set)
{
    if (!t || fd < 0 || (uint32_t)fd >= PROC_MAX_FDS)
        return 0;
    irqflags_t fl = spin_lock_irqsave(&t->lock);
    vfs_file_t *slot = &t->fds[fd];
    int same = slot->ops == pin->file.ops && slot->priv == pin->file.priv;
    if (same)
        slot->flags = (slot->flags & ~clear) | set;
    spin_unlock_irqrestore(&t->lock, fl);
    return same;
}
