#include "sys_impl.h"
#include "sched.h"
#include "proc.h"
#include "vfs.h"
#include "vmm.h"
#include "vma.h"
#include "printk.h"
#include "cap.h"
#include "blkdev.h"
#include "gpt.h"
#include "fd_table.h"
#include "../lib/refcount.h"
#ifdef CONFIG_FS_EXT2
#include "mount.h"
#include "journal.h"
#include "cryptroot.h"
#endif
#include "fb.h"
#include "arch.h"
#include "virtio_gpu.h"
#include "kva.h"
#include "spinlock.h"
#include <stdint.h>

/* ── blkdev_info_t — sent to userspace by sys_blkdev_list ───────────── */
typedef struct {
    char     name[16];
    uint64_t block_count;
    uint32_t block_size;
    uint32_t _pad;
} blkdev_info_t;

/*
 * sys_blkdev_list — syscall 510
 * Enumerate registered block devices.
 * arg1 = user buffer pointer
 * arg2 = buffer size in bytes
 * Returns number of devices, or negative errno.
 */
uint64_t
sys_blkdev_list(uint64_t arg1, uint64_t arg2)
{
    aegis_process_t *proc = current_proc();
    if (cap_check(proc->caps, CAP_TABLE_SIZE,
                  CAP_KIND_DISK_ADMIN, CAP_RIGHTS_READ) != 0)
        return SYS_ERR(ENOCAP);

    int count = blkdev_count();
    uint64_t max_entries = arg2 / sizeof(blkdev_info_t);
    int i;
    for (i = 0; i < count && (uint64_t)i < max_entries; i++) {
        blkdev_snapshot_t d;
        if (!blkdev_snapshot(i, &d)) break;
        blkdev_info_t info;
        __builtin_memset(&info, 0, sizeof(info));
        /* Copy name */
        int j;
        for (j = 0; j < 15 && d.name[j]; j++)
            info.name[j] = d.name[j];
        info.name[j] = '\0';
        info.block_count = d.block_count;
        info.block_size  = d.block_size;
        COPY_TO_USER(arg1 + (uint64_t)i * sizeof(blkdev_info_t), &info);
    }
    return (uint64_t)i;
}

#ifdef CONFIG_FS_EXT2
static int recover_system(uint64_t ptr, uint64_t generation)
{
    /* Recovery runs on its own ramdisk. Reuse the boot replay engine;
     * neither a plaintext nor a decrypted view enters the mount table. */
    struct { char name[16]; uint32_t encrypted; uint8_t key[64]; } req={0};
    crypt_priv_t state={0};
    blkdev_t view;
    int rc=-EFAULT;
    if (!user_ptr_valid(ptr,sizeof(req)) ||
        copy_from_user(&req,(void *)(uintptr_t)ptr,sizeof(req))) goto done;
    rc=-EINVAL;
    if (req.name[15] || req.encrypted>1 || !generation) goto done;
    blkdev_t *d=blkdev_claim_version(req.name,generation);
    if (!d) { rc=-EBUSY; goto done; }
    if (d->system == BLK_ROOTFS && d->parent && (!req.encrypted ||
        !cryptroot_view(d,req.key,&view,&state))) {
        unsigned pages=(sizeof(ext2_volume_t)+4095)/4096;
        ext2_volume_t *v=kva_alloc_pages(pages);
        rc=v ? ext3_system_load(v,req.encrypted ? &view : d) : -ENOMEM;
        if (!rc) {
            rc=journal_sync(v->journal);
            journal_close(v->journal);
            ext2_volume_drop(v);
        }
        if (v) kva_free_pages(v,pages);
    }
    blkdev_release(d);
done:
    for (unsigned i=0;i<sizeof(req.key);i++) ((volatile uint8_t *)req.key)[i]=0;
    for (unsigned i=0;i<sizeof(state);i++) ((volatile uint8_t *)&state)[i]=0;
    return rc;
}
#endif

static uint64_t raw_transfer(blkdev_t *dev, uint64_t arg2, uint64_t arg3,
                             uint64_t arg4, uint64_t arg5);

/* A layout spans multiple reads, writes, verifications and barriers. Keep
 * the whole drive exclusive until the last reference (also on process exit).
 * The fd has no VFS read/write methods; every request rechecks DISK_ADMIN. */
typedef struct {
    blkdev_t *drive;
    refcount_t refs;
    uint32_t touched;
} layout_claim_t;

static void layout_dup(void *priv)
{
    layout_claim_t *c=priv;
    refcount_inc(&c->refs);
}

static void layout_close(void *priv)
{
    layout_claim_t *c=priv;
    if (!refcount_dec_and_test(&c->refs)) return;
    if (!c->drive->parent && __atomic_load_n(&c->touched,__ATOMIC_ACQUIRE) &&
        blkdev_online(c->drive))
        gpt_rescan(c->drive->name);
    blkdev_release(c->drive);
    kva_free_pages(c,1);
}

static const vfs_ops_t layout_ops={ .dup=layout_dup, .close=layout_close };

static uint64_t layout_open(aegis_process_t *proc, const char *name, uint64_t generation,
                            int boot_files)
{
    layout_claim_t *c=kva_alloc_pages(1);
    if (!c) return SYS_ERR(ENOMEM);
    /* An EFI file update owns just the validated, disjoint GPT sibling.
     * Pin it across verification, writes and flushes. Never claim the
     * mounted parent or rescan it when the transaction ends. */
    c->drive=boot_files ? blkdev_claim_version(name,generation) :
                          blkdev_claim_layout(name,generation);
    if (boot_files && c->drive && (c->drive->system != BLK_BOOT_FILES ||
                                   !c->drive->parent || !c->drive->write)) {
        blkdev_release(c->drive);
        c->drive=NULL;
    }
    if (!c->drive) {
        kva_free_pages(c,1);
        return SYS_ERR(EBUSY);
    }
    refcount_init(&c->refs,1);
    c->touched=0;
    vfs_file_t file = { .ops=&layout_ops, .priv=c, .flags=VFS_FD_CLOEXEC,
                        .kflags=VFS_KF_NOEXEC };
    int fd = fd_table_install(proc->fd_table, &file);
    if (fd >= 0) return (uint64_t)fd;
    layout_close(c);
    return SYS_ERR(EMFILE);
}

static uint64_t layout_io(aegis_process_t *proc, uint64_t ptr, uint64_t fd)
{
    struct { uint64_t drive_generation, lba, buf; uint32_t count, write; } req;
    if (!user_ptr_valid(ptr,sizeof(req)) ||
        copy_from_user(&req,(void *)(uintptr_t)ptr,sizeof(req))) return SYS_ERR(EFAULT);
    if (!req.drive_generation || req.write>1 || req.count>128 ||
        (!req.count && (!req.write || req.lba || req.buf))) return SYS_ERR(EINVAL);
    fd_table_pin_t pin;
    if (fd>=PROC_MAX_FDS || !fd_table_pin(proc->fd_table,(int)fd,&pin))
        return SYS_ERR(EBADF);
    uint64_t rc=SYS_ERR(EBADF);
    if (pin.file.ops==&layout_ops) {
        layout_claim_t *c=pin.file.priv;
        blkdev_t *d=c->drive;
        if (req.drive_generation!=d->generation || !blkdev_online(d)) rc=SYS_ERR(ENODEV);
        else if (!req.count) rc=(uint64_t)(int64_t)blkdev_flush(d);
        else {
            if (req.write) __atomic_store_n(&c->touched,1,__ATOMIC_RELEASE);
            rc=raw_transfer(d,req.lba,req.count,req.buf,req.write);
        }
    }
    fd_table_unpin(&pin);
    return rc;
}

/* 510 stays unchanged for Setup and Recovery. New commands require the
 * identity returned by the inventory, never just a reusable disk name. */
uint64_t sys_media(uint64_t op, uint64_t ptr, uint64_t value)
{
    aegis_process_t *p = current_proc();
    if (cap_check(p->caps, CAP_TABLE_SIZE, CAP_KIND_DISK_ADMIN,
                  !op || op==5 ? CAP_RIGHTS_READ : CAP_RIGHTS_WRITE)) return SYS_ERR(ENOCAP);
    if (!op) {
        blkdev_snapshot_t info;
        int n = 0;
        while ((uint64_t)n < value / sizeof(info) && blkdev_snapshot(n, &info)) {
            COPY_TO_USER(ptr + n * sizeof(info), &info);
            n++;
        }
        return n;
    }
    if ((op==3 || op==6 || op==7 || op==8 || op==9) &&
        cap_check(p->caps,CAP_TABLE_SIZE,CAP_KIND_DISK_ADMIN,CAP_RIGHTS_READ))
        return SYS_ERR(ENOCAP);
    if (op==8) return layout_io(p,ptr,value);
#ifdef CONFIG_FS_EXT2
    if (op==3)
        return (uint64_t)(int64_t)recover_system(ptr,value);
#endif
    char name[16];
    int rc = copy_path_from_user(name, ptr, sizeof(name));
    if (rc) return (uint64_t)(int64_t)rc;
    if (!value) return SYS_ERR(EINVAL);
#ifdef CONFIG_FS_EXT2
    if (op==5 || op==6) return (uint64_t)(int64_t)disk_check(name,value,op==6);
#endif
    if (op==7 || op==9) return layout_open(p,name,value,op==9);
    if (op == 1) return (uint64_t)(int64_t)blkdev_eject(name, value);
    if (op==4) {
        blkdev_t *target=blkdev_claim_change(name,value);
        if (!target) return SYS_ERR(EBUSY);
        rc=blkdev_flush(target);
        blkdev_release(target);
        return (uint64_t)(int64_t)rc;
    }
    if (op != 2) return SYS_ERR(EINVAL);
    blkdev_t *d = blkdev_claim_change(name, value);
    if (!d) return SYS_ERR(EBUSY);
    rc = d->parent ? -EINVAL : gpt_rescan(name);
    blkdev_release(d);
    return (uint64_t)(int64_t)rc;
}

/*
 * sys_blkdev_io — syscall 511
 * Raw block device read/write.
 * arg1 = user pointer to device name (NUL-terminated)
 * arg2 = LBA start
 * arg3 = block count
 * arg4 = user buffer
 * arg5 = 0=read, 1=write
 * Returns 0 on success, negative errno on failure.
 */
uint64_t
sys_blkdev_io(uint64_t arg1, uint64_t arg2, uint64_t arg3,
              uint64_t arg4, uint64_t arg5)
{
    aegis_process_t *proc = current_proc();
    uint32_t rights = (arg5 != 0) ? CAP_RIGHTS_WRITE : CAP_RIGHTS_READ;
    if (cap_check(proc->caps, CAP_TABLE_SIZE,
                  CAP_KIND_DISK_ADMIN, rights) != 0)
        return SYS_ERR(ENOCAP);

    char name[17];
    int cr = copy_path_from_user(name, arg1, sizeof(name));
    if (cr) return (uint64_t)(int64_t)cr;
    blkdev_t *dev = arg5 ? blkdev_claim_change(name, 0) : blkdev_pin_read(name);
    if (!dev) return blkdev_get(name) ? SYS_ERR(EBUSY) : SYS_ERR(ENODEV);
    /* Managed boot partitions require an exclusive generation-bound fd. */
    uint64_t rc = arg5 && dev->system == BLK_BOOT_FILES ? SYS_ERR(EPERM) :
                  raw_transfer(dev, arg2, arg3, arg4, arg5);
    if (arg5) blkdev_release(dev);
    else blkdev_unpin_read(dev);
    return rc;
}

static uint64_t raw_transfer(blkdev_t *dev, uint64_t arg2, uint64_t arg3,
                             uint64_t arg4, uint64_t arg5)
{
    if (arg5 ? !dev->write : !dev->read) return SYS_ERR(EIO);
    uint64_t lba   = arg2;
    uint64_t count = arg3;
    if (count == 0) return 0;
    /* Overflow-safe bounds check. `lba + count` can wrap a uint64_t when
     * lba is near 2^64, which would let an out-of-range LBA slip past a
     * naive `lba + count > block_count` test. The first clause guarantees
     * count <= block_count, so block_count - count cannot underflow. */
    if (count > dev->block_count || lba > dev->block_count - count)
        return SYS_ERR(EINVAL);

    /* Transfer via a kernel bounce buffer.  Chunk clamped so
     * chunk * block_size <= sizeof(s_bounce).  64 KiB per chunk: the NVMe
     * driver now takes multi-page PRP transfers, so the installer's whole-
     * disk copy issues 16x fewer syscall→NVMe round-trips than the old
     * one-page bounce. */
    static uint8_t s_bounce[65536];
    static spinlock_t blkdev_io_lock = SPINLOCK_INIT;

    /* Validate — and thereby pre-fault — the ENTIRE user range before taking
     * the lock. The per-chunk checks below stay, but they must not be the
     * first touch: user_ptr_valid falls through to mm_populate_fault, which
     * for a lazy file-backed page issues a full ext2 read through the block
     * layer. Doing that while holding blkdev_io_lock with interrupts off (and
     * while the block device is mid-transfer) is a lock-order inversion into
     * the very layer this call is driving. */
    {
        uint32_t vbs = dev->block_size ? dev->block_size : 512u;
        if (count > UINT64_MAX / vbs) return SYS_ERR(EINVAL);
        uint64_t total = count * (uint64_t)vbs;
        if (total && !user_ptr_valid(arg4, total))
            return SYS_ERR(EFAULT);
    }

    irqflags_t io_fl = spin_lock_irqsave(&blkdev_io_lock);
    uint32_t bs = dev->block_size ? dev->block_size : 512u;
    /* Fail closed rather than clamping the chunk count UP. With bs > 65536
     * the division floors to 0, and forcing it to 1 made a single chunk
     * overrun s_bounce by bs-65536 device-supplied bytes, after which
     * copy_to_user(..., bs) handed the adjacent .bss to userspace. The block
     * layer's contract is bs <= 4096 (see the NVMe LBA clamp); if a driver
     * ever presents more, refuse the transfer instead of corrupting memory. */
    if (bs > sizeof(s_bounce)) {
        spin_unlock_irqrestore(&blkdev_io_lock, io_fl);
        return SYS_ERR(EIO);
    }
    uint32_t max_chunk = (uint32_t)(sizeof(s_bounce) / bs);
    if (max_chunk < 1u) max_chunk = 1u;
    uint64_t done = 0;
    uint64_t rc = 0;
    while (done < count) {
        uint32_t chunk = count - done > max_chunk ? max_chunk : (uint32_t)(count - done);
        uint64_t user_off = done * (uint64_t)bs;
        uint64_t nbytes   = (uint64_t)chunk * bs;

        if (arg5 == 0) {
            /* Read: dev → bounce → user */
            if (dev->read(dev, lba + done, chunk, s_bounce) < 0)
                { rc = SYS_ERR(EIO); break; }  /* EIO */
            if (!user_ptr_valid(arg4 + user_off, nbytes))
                { rc = SYS_ERR(EFAULT); break; }
            if (copy_to_user((void *)(uintptr_t)(arg4 + user_off), s_bounce, nbytes))
                { rc = SYS_ERR(EFAULT); break; }
        } else {
            /* Write: user → bounce → dev */
            if (!user_ptr_valid(arg4 + user_off, nbytes))
                { rc = SYS_ERR(EFAULT); break; }
            if (copy_from_user(s_bounce, (const void *)(uintptr_t)(arg4 + user_off), nbytes))
                { rc = SYS_ERR(EFAULT); break; }
            if (dev->write(dev, lba + done, chunk, s_bounce) < 0)
                { rc = SYS_ERR(EIO); break; }  /* EIO */
        }
        done += chunk;
    }
    spin_unlock_irqrestore(&blkdev_io_lock, io_fl);
    return rc;
}

/*
 * sys_gpt_rescan — syscall 512
 * Re-scan GPT on a named block device.
 * arg1 = user pointer to device name
 * Returns number of partitions, or negative errno.
 */
uint64_t
sys_gpt_rescan(uint64_t arg1)
{
    aegis_process_t *proc = current_proc();
    if (cap_check(proc->caps, CAP_TABLE_SIZE,
                  CAP_KIND_DISK_ADMIN, CAP_RIGHTS_WRITE) != 0)
        return SYS_ERR(ENOCAP);

    char name[17];
    int cr = copy_path_from_user(name, arg1, sizeof(name));
    if (cr) return (uint64_t)(int64_t)cr;
    blkdev_t *dev = blkdev_claim_change(name, 0);
    if (!dev) return SYS_ERR(EBUSY);
    int n = dev->parent ? -EINVAL : gpt_rescan(name);
    blkdev_release(dev);
    return (uint64_t)(int64_t)n;
}

/* Publish the optional geometry before committing either kind of mapping.
 * A failed or short copy must not consume VA or take over the console. */
static int
fb_copy_info(uint64_t dst, uint64_t addr, uint32_t w, uint32_t h, uint32_t pitch)
{
    struct { uint64_t addr; uint32_t width, height, pitch, bpp; } info =
        { addr, w, h, pitch, 32 };
    return !dst || copy_to_user_checked(dst, &info);
}

/*
 * sys_fb_map — syscall 513
 * Map the linear framebuffer into the calling process's address space.
 * arg1 = optional user pointer to fb_info struct to fill:
 *   struct { uint64_t addr; uint32_t width, height, pitch, bpp; }
 * Returns the user virtual address of the mapped framebuffer, or negative errno.
 */
uint64_t
sys_fb_map(uint64_t arg1)
{
    aegis_process_t *proc = current_proc();
    if (cap_check(proc->caps, CAP_TABLE_SIZE,
                  CAP_KIND_FB, CAP_RIGHTS_WRITE) != 0)
        return SYS_ERR(EPERM);

    /* virtio-gpu path: when an accelerated GPU is live, publish its backing
     * framebuffer (WB-cached RAM the compositor draws into) instead of the
     * direct Limine scanout. The compositor submits damage via sys_fb_present
     * or pushes the complete backing to the host via sys_fb_flush. The
     * backing is KVA-contiguous but physically scattered, so map per page. */
    if (virtio_gpu_active()) {
        uint32_t gw, gh, gpitch;
        uint8_t *kva = virtio_gpu_framebuffer(&gw, &gh, &gpitch);
        if (kva) {
            uint32_t bytes = gpitch * gh;
            uint32_t pages = (bytes + 0xFFF) / 0x1000;
            uint64_t len_b = (uint64_t)pages * 0x1000;
            uint64_t base_va = proc->mmap_base;
            /* Bound the bump allocator against the user canonical boundary
             * before advancing (same rationale as the direct-fb path). */
            if (base_va + len_b > USER_ADDR_MAX || base_va + len_b < base_va)
                return SYS_ERR(ENOMEM);
            if (!fb_copy_info(arg1, base_va, gw, gh, gpitch))
                return SYS_ERR(EFAULT);
            proc->mmap_base += len_b;
            uint32_t k;
            for (k = 0; k < pages; k++) {
                uint64_t pa = kva_page_phys((void *)(kva + (uint64_t)k * 0x1000));
                vmm_map_user_page(proc->pml4_phys,
                                  base_va + (uint64_t)k * 0x1000, pa,
                                  VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE |
                                  VMM_FLAG_USER | VMM_FLAG_SHARED);
                                  /* WB cached — not MMIO. VMM_FLAG_SHARED: this
                                   * is the GPU driver's RAM, not owned by this
                                   * process — fork must not COW it and exit must
                                   * not free it (see vmm.h). */
            }
            /* Record the mapping as a VMA (VMA_SHARED: backing is the GPU's
             * KVA RAM, not owned by this process). Unwind on table overflow. */
            if (vma_insert(proc, base_va, len_b,
                           VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE | VMM_FLAG_USER,
                           VMA_SHARED) != 0) {
                for (k = 0; k < pages; k++)
                    vmm_unmap_user_page(proc->pml4_phys,
                                        base_va + (uint64_t)k * 0x1000);
                return SYS_ERR(ENOMEM);
            }
            fb_lock_compositor();
            printk("[FB] OK: compositor mapped virtio-gpu backing %ux%u\n",
                   gw, gh);
            return base_va;
        }
    }

    uint64_t fb_phys;
    uint32_t width, height, pitch;
    if (!fb_get_phys_info(&fb_phys, &width, &height, &pitch))
        return SYS_ERR(ENODEV);  /* ENODEV — no framebuffer */

    uint32_t fb_bytes = pitch * height;
    uint32_t fb_pages = (fb_bytes + 0xFFF) / 0x1000;
    uint64_t fb_len_b = (uint64_t)fb_pages * 0x1000;

    /* Pick a user VA for the mapping.
     * Use the process mmap_base bump allocator (same as sys_mmap).
     * Bound the bump against the user canonical boundary first: repeated
     * fb_map calls or a large FB could otherwise push mmap_base into the
     * non-canonical hole / kernel half, and subsequent sys_mmap calls would
     * hand out unusable VAs. */
    uint64_t base_va = proc->mmap_base;
    if (base_va + fb_len_b > USER_ADDR_MAX || base_va + fb_len_b < base_va)
        return SYS_ERR(ENOMEM);
    if (!fb_copy_info(arg1, base_va, width, height, pitch))
        return SYS_ERR(EFAULT);
    proc->mmap_base += fb_len_b;

    /* Map each FB physical page into the user's address space */
    uint32_t i;
    for (i = 0; i < fb_pages; i++) {
        vmm_map_user_page(proc->pml4_phys,
                          base_va + (uint64_t)i * 0x1000,
                          fb_phys + (uint64_t)i * 0x1000,
                          VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE |
                          VMM_FLAG_USER | VMM_FLAG_WC | VMM_FLAG_SHARED);
                          /* SHARED: hardware scanout frames, not owned here. */
    }

    /* Record the FB region as a VMA so sys_munmap/sys_mprotect can find it and
     * /proc/<pid>/maps is accurate. VMA_SHARED: the phys frames belong to the
     * hardware/Limine scanout, not this process, so teardown must not free
     * them. On table overflow, unwind the PTE installs and return -ENOMEM. */
    if (vma_insert(proc, base_va, fb_len_b,
                   VMM_FLAG_PRESENT | VMM_FLAG_WRITABLE | VMM_FLAG_USER,
                   VMA_SHARED) != 0) {
        for (i = 0; i < fb_pages; i++)
            vmm_unmap_user_page(proc->pml4_phys, base_va + (uint64_t)i * 0x1000);
        return SYS_ERR(ENOMEM);
    }

    fb_lock_compositor();
    return base_va;
}

/* Serialize only the counter snapshot. Never wait for a display response
 * with this lock held. Device time excludes rasterization in user space. */
static spinlock_t display_lock = SPINLOCK_INIT;
static struct fb_stats display_totals;

void
fb_stats_read(struct fb_stats *out)
{
    irqflags_t flags = spin_lock_irqsave(&display_lock);
    *out = display_totals;
    spin_unlock_irqrestore(&display_lock, flags);
}

static uint64_t
display_present(const struct fb_rect *rects, unsigned count)
{
    uint32_t w, h, pitch;
    uint64_t phys;
    int gpu = virtio_gpu_framebuffer(&w, &h, &pitch) != NULL;
    if (!gpu && !fb_get_phys_info(&phys, &w, &h, &pitch))
        return SYS_ERR(ENODEV);
    for (unsigned i = 0; i < count; ++i) {
        const struct fb_rect *r = &rects[i];
        if (!r->w || !r->h || r->x >= w || r->y >= h ||
            r->w > w - r->x || r->h > h - r->y)
            return SYS_ERR(EINVAL);
    }
    int full = !count || (count == 1 && rects->w == w && rects->h == h);
    uint64_t bytes = 0, elapsed = 0;
    if (gpu) {
        uint64_t start = arch_clock_mono_ns();
        bytes = virtio_gpu_present(rects, count, &full);
        uint64_t end = arch_clock_mono_ns();
        if (end > start) elapsed = end - start;
    }
    int failed = gpu && !bytes;
    irqflags_t flags = spin_lock_irqsave(&display_lock);
    if (failed) {
        display_totals.errors++;
    } else {
        display_totals.frames++;
        if (full) display_totals.full_frames++;
        display_totals.bytes += bytes;
        display_totals.present_ns += elapsed;
    }
    spin_unlock_irqrestore(&display_lock, flags);
    return failed ? SYS_ERR(EIO) : 0;
}

/* 515 remains a full-frame operation for older compositors and Bastion. */
uint64_t
sys_fb_flush(void)
{
    aegis_process_t *proc = current_proc();
    if (cap_check(proc->caps, CAP_TABLE_SIZE, CAP_KIND_FB, CAP_RIGHTS_WRITE) != 0)
        return SYS_ERR(ENOCAP);
    return display_present(NULL, 0);
}

/* 525 takes one immutable batch of rectangles in framebuffer pixels. */
uint64_t
sys_fb_present(uint64_t ptr, uint64_t count)
{
    aegis_process_t *proc = current_proc();
    if (cap_check(proc->caps, CAP_TABLE_SIZE, CAP_KIND_FB, CAP_RIGHTS_WRITE) != 0)
        return SYS_ERR(ENOCAP);
    if (!count || count > FB_MAX_RECTS)
        return SYS_ERR(EINVAL);
    struct fb_rect rects[FB_MAX_RECTS];
    uint64_t length = count * sizeof(*rects);
    if (!user_ptr_readable(ptr, length) ||
        copy_from_user(rects, (const void *)(uintptr_t)ptr, length))
        return SYS_ERR(EFAULT);
    return display_present(rects, (unsigned)count);
}

/* 524 only needs the sprite on a shape change. A missing device cursor
 * is normal, and lets the compositor retain its software pointer. */
uint64_t
sys_fb_cursor(uint64_t op, uint64_t x, uint64_t y, uint64_t ptr)
{
    aegis_process_t *proc = current_proc();
    if (cap_check(proc->caps, CAP_TABLE_SIZE, CAP_KIND_FB, CAP_RIGHTS_WRITE) != 0)
        return SYS_ERR(ENOCAP);
    if (!virtio_gpu_active())
        return SYS_ERR(ENODEV);
    if (op > FB_CURSOR_UPDATE || x > UINT32_MAX || y > UINT32_MAX)
        return SYS_ERR(EINVAL);
    struct fb_cursor_image image;
    if (op == FB_CURSOR_UPDATE)
        COPY_FROM_USER(&image, ptr);
    if (!virtio_gpu_cursor(op, x, y, op == FB_CURSOR_UPDATE ? &image : NULL))
        return SYS_ERR(EIO);
    irqflags_t flags = spin_lock_irqsave(&display_lock);
    display_totals.device_cursor = op != FB_CURSOR_HIDE;
    if (op == FB_CURSOR_MOVE) display_totals.cursor_moves++;
    spin_unlock_irqrestore(&display_lock, flags);
    return 0;
}
