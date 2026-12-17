/* blkdev.c — Block device registration table */
#include "blkdev.h"
#include "spinlock.h"
#include "../include/aegis_errno.h"
#include <stddef.h>

static blkdev_t *s_devices[BLKDEV_MAX];
static int        s_count = 0;
static uint64_t next_generation = 1;
static spinlock_t blkdev_lock = SPINLOCK_INIT;
static blkdev_t *lookup_locked(const char *name);

int blkdev_register(blkdev_t *dev)
{
    irqflags_t fl = spin_lock_irqsave(&blkdev_lock);
    if (s_count >= BLKDEV_MAX || dev == NULL || !dev->name[0] ||
        dev->name[sizeof(dev->name)-1] || lookup_locked(dev->name) ||
        (dev->parent && lookup_locked(dev->parent->name) != dev->parent)) {
        spin_unlock_irqrestore(&blkdev_lock, fl);
        return -1;
    }
    dev->generation = next_generation++;
    dev->busy = dev->readers = dev->changing = 0;
    dev->offline = 0;
    s_devices[s_count++] = dev;
    spin_unlock_irqrestore(&blkdev_lock, fl);
    return 0;
}

static blkdev_t *lookup_locked(const char *name)
{
    int i;
    for (i = 0; i < s_count; i++) {
        const char *a = s_devices[i]->name;
        const char *b = name;
        while (*a && *a == *b) { a++; b++; }
        if (*a == *b) return s_devices[i];
    }
    return NULL;
}

blkdev_t *blkdev_get(const char *name)
{
    irqflags_t fl = spin_lock_irqsave(&blkdev_lock);
    blkdev_t *dev = lookup_locked(name);
    spin_unlock_irqrestore(&blkdev_lock, fl);
    return dev;
}

static blkdev_t *drive_of(blkdev_t *d)
{
    while (d->parent) d = d->parent;
    return d;
}

int blkdev_online(blkdev_t *d)
{
    return !__atomic_load_n(&drive_of(d)->offline, __ATOMIC_ACQUIRE);
}

static int below(blkdev_t *child, blkdev_t *parent)
{
    for (; child; child = child->parent)
        if (child == parent) return 1;
    return 0;
}

static int busy_locked(blkdev_t *d)
{
    for (int i = 0; i < s_count; i++) {
        blkdev_t *other = s_devices[i];
        if ((other->busy || other->readers) &&
            (below(other, d) || below(d, other))) return 1;
    }
    return 0;
}

int blkdev_snapshot(int index, blkdev_snapshot_t *out)
{
    irqflags_t fl = spin_lock_irqsave(&blkdev_lock);
    if (index < 0 || index >= s_count) {
        spin_unlock_irqrestore(&blkdev_lock, fl);
        return 0;
    }
    blkdev_t *d = s_devices[index], *drive = drive_of(d);
    *out = (blkdev_snapshot_t){ .generation = d->generation, .block_count = d->block_count,
        .block_size = d->block_size, .start = d->start,
        .flags = (d->parent ? BLK_PART : 0) | (busy_locked(d) ? BLK_BUSY : 0) |
                 (drive->eject ? BLK_REMOVABLE : 0) | (drive->flush && d->write ? BLK_BARRIER : 0) |
                 (d->system ? BLK_SYSTEM : 0) |
                 (blkdev_online(d) ? 0 : BLK_OFFLINE) };
    for (int i = 0; i < s_count; i++)
        if (s_devices[i]->parent == d) out->flags |= BLK_CONTAINER;
    __builtin_memcpy(out->name, d->name, 16);
    __builtin_memcpy(out->drive, drive->name, 16);
    spin_unlock_irqrestore(&blkdev_lock, fl);
    return 1;
}

static blkdev_t *claim(const char *name, uint64_t generation, int changing)
{
    irqflags_t fl = spin_lock_irqsave(&blkdev_lock);
    blkdev_t *dev = lookup_locked(name);
    if (!dev || !blkdev_online(dev) || busy_locked(dev) ||
        (generation && dev->generation != generation)) dev = NULL;
    else if (!changing) {
        /* Whole-disk filesystem mounts must not overwrite a partition
         * table. Only an explicit raw admin operation can claim a container. */
        for (int i=0; i<s_count; i++)
            if (s_devices[i]->parent == dev) { dev = NULL; break; }
        if (dev) dev->busy = 1;
    } else {
        dev->busy = 1;
        dev->changing = changing;
    }
    spin_unlock_irqrestore(&blkdev_lock, fl);
    return dev;
}

blkdev_t *blkdev_claim_version(const char *name, uint64_t generation)
{ return claim(name, generation, 0); }

blkdev_t *blkdev_claim_change(const char *name, uint64_t generation)
{ return claim(name, generation, 1); }

blkdev_t *blkdev_claim_layout(const char *name, uint64_t generation)
{
    irqflags_t fl = spin_lock_irqsave(&blkdev_lock);
    blkdev_t *selected = lookup_locked(name), *drive = NULL;
    if (!selected || !generation || selected->generation != generation ||
        !selected->write || !blkdev_online(selected)) goto out;
    blkdev_t *d = drive_of(selected);
    if (!d->eject || !d->read || !d->write || !d->flush || d->block_size != 512 ||
        busy_locked(d)) goto out;
    /* This editor handles a blank drive or its sole data partition. The
     * caller also validates both on-disk maps, including invisible slots. */
    for (int i = 0; i < s_count; i++) {
        blkdev_t *other = s_devices[i];
        if (below(other,d) && (other->system || (other != d && other != selected)))
            goto out;
    }
    drive = d;
    d->busy = d->changing = 1;
out:
    spin_unlock_irqrestore(&blkdev_lock, fl);
    return drive;
}

blkdev_t *blkdev_claim(const char *name) { return blkdev_claim_version(name, 0); }

void blkdev_release(blkdev_t *dev)
{
    irqflags_t fl = spin_lock_irqsave(&blkdev_lock);
    dev->busy = dev->changing = 0;
    spin_unlock_irqrestore(&blkdev_lock, fl);
}

/* Raw reads may inspect mounted media, but must pin partition storage
 * across user copies and controller I/O. Never race a whole-disk rescan. */
blkdev_t *blkdev_pin_read(const char *name)
{
    irqflags_t fl = spin_lock_irqsave(&blkdev_lock);
    blkdev_t *d = lookup_locked(name);
    if (!d || !blkdev_online(d) || drive_of(d)->changing) d = NULL;
    else d->readers++;
    spin_unlock_irqrestore(&blkdev_lock, fl);
    return d;
}

void blkdev_unpin_read(blkdev_t *d)
{
    irqflags_t fl = spin_lock_irqsave(&blkdev_lock);
    d->readers--;
    spin_unlock_irqrestore(&blkdev_lock, fl);
}

int blkdev_flush(blkdev_t *d)
{
    d = drive_of(d);
    if (!blkdev_online(d)) return -ENODEV;
    return !d->flush ? -EOPNOTSUPP : d->flush(d) ? -EIO : 0;
}

void blkdev_disconnect(blkdev_t *d)
{
    __atomic_store_n(&d->offline, 1, __ATOMIC_RELEASE);
}

int blkdev_eject(const char *name, uint64_t generation)
{
    if (!generation) return -EINVAL;
    blkdev_t *d = blkdev_claim_change(name, generation);
    if (!d) return -EBUSY;
    int rc = d->parent || !d->eject ? -EOPNOTSUPP : blkdev_flush(d);
    if (!rc && d->eject(d)) rc = -EIO;
    if (!rc) blkdev_disconnect(d);
    blkdev_release(d);
    return rc;
}

/* ISR-safe. Don't recycle any storage under a live description or transfer. */
int blkdev_retire(blkdev_t *drive)
{
    irqflags_t fl = spin_lock_irqsave(&blkdev_lock);
    if (blkdev_online(drive) || busy_locked(drive)) {
        spin_unlock_irqrestore(&blkdev_lock, fl);
        return -EBUSY;
    }
    int dst = 0;
    for (int i = 0; i < s_count; i++)
        if (!below(s_devices[i], drive)) s_devices[dst++] = s_devices[i];
    s_count = dst;
    spin_unlock_irqrestore(&blkdev_lock, fl);
    return 0;
}

int blkdev_count(void)
{
    irqflags_t fl = spin_lock_irqsave(&blkdev_lock);
    int n = s_count;
    spin_unlock_irqrestore(&blkdev_lock, fl);
    return n;
}

int blkdev_flush_all(void)
{
    /* Only physical drivers own callbacks; they have boot lifetime. Never
     * hold the registry lock while a controller polls for completion. */
    blkdev_t *pending[BLKDEV_MAX];
    int n = 0, rc = 0;
    irqflags_t fl = spin_lock_irqsave(&blkdev_lock);
    for (int i = 0; i < s_count; i++) {
        blkdev_t *d = s_devices[i];
        if (d->flush && d->changing) rc=-1;
        if (d->flush && !d->changing && blkdev_online(d)) {
            d->readers++;
            pending[n++] = d;
        }
    }
    spin_unlock_irqrestore(&blkdev_lock, fl);
    for (int i = 0; i < n; i++) {
        if (pending[i]->flush(pending[i]) != 0) rc = -1;
        blkdev_unpin_read(pending[i]);
    }
    return rc;
}

blkdev_t *blkdev_get_index(int i)
{
    irqflags_t fl = spin_lock_irqsave(&blkdev_lock);
    if (i < 0 || i >= s_count) {
        spin_unlock_irqrestore(&blkdev_lock, fl);
        return NULL;
    }
    blkdev_t *dev = s_devices[i];
    spin_unlock_irqrestore(&blkdev_lock, fl);
    return dev;
}

void blkdev_unregister_children(const char *parent_prefix)
{
    irqflags_t fl = spin_lock_irqsave(&blkdev_lock);
    blkdev_t *parent = lookup_locked(parent_prefix);
    if (!parent) {
        spin_unlock_irqrestore(&blkdev_lock, fl);
        return;
    }
    int dst = 0;
    int i;
    for (i = 0; i < s_count; i++) {
        if (s_devices[i] != parent && below(s_devices[i], parent)) continue;
        s_devices[dst++] = s_devices[i];
    }
    s_count = dst;
    spin_unlock_irqrestore(&blkdev_lock, fl);
}
