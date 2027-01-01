/* ext2.c — ext2 filesystem driver (mount, inode ops, block alloc, public API)
 *
 * Block cache lives in ext2_cache.c.
 * Directory helpers live in ext2_dir.c.
 * Shared state and internal declarations in ext2_internal.h.
 *
 * No libc, no malloc, no VLAs.
 */

#include "ext2_internal.h"
#include "journal.h"
#include "kva.h"
#include "spinlock.h"
#include "smp.h"   /* percpu_self()->cpu_id for the recursive lock owner */
#include "sched.h"
#include "proc.h"
#include "ext2_vfs.h"
#include "vfs.h"   /* vfs_open/vfs_file_t — ext2_anchors_reload reads /etc/aegis/anchors */

spinlock_t ext2_lock = SPINLOCK_INIT;

/* ── Recursive ext2_lock ──────────────────────────────────────────────
 * The ext2 path-resolution / inode / permission / block-map helpers are
 * called BOTH from already-locked data paths (ext2_read/readdir/write) AND
 * directly from unlocked VFS/exec callers (vfs_open, sys_execve's ext2_open +
 * ext2_check_perm, fstat, etc.).  A non-recursive lock cannot serve both, so
 * historically the helpers ran lock-free — fine single-core, but on SMP the
 * unlocked callers raced the shared 16-slot block cache: cache_get_slot()
 * returns a pointer INTO a cache slot that another CPU's cache_evict() can
 * repurpose mid-use, so a concurrent stat/open while another core ran exec
 * tore the ELF/dir block → ld-musl dereferenced a garbage relocation pointer
 * (user CR2=<garbage>) or the path walk followed a corrupted inode/block
 * number into a kernel fault.  Making ext2_lock recursive lets every public
 * entry acquire it unconditionally while nested internal calls just bump a
 * depth counter.  Interrupts are disabled first so cpu_id is stable; the lock
 * owner is only ever set to / read as "mine" by the owning CPU, so the
 * lock-free owner check is sound (a stale read of another owner or -1 just
 * routes to the real spin_lock, which is always correct). */
static volatile int s_ext2_owner = -1;   /* cpu_id of the holder, -1 = free */
static int          s_ext2_depth = 0;     /* recursion depth (owner-only) */

/* Monotonic in-memory inode-generation counter (secfix M2). Every newly
 * allocated inode is stamped with a unique generation; lazy file mmap captures
 * it and revalidates at fault time so a recycled inode number (unlink → realloc
 * for a different, possibly more-privileged file) is detected and faulted
 * instead of silently leaking the new file's contents through the stale
 * mapping. Per-boot (mappings do not survive reboot); only ever read/written
 * under the recursive ext2 lock. Starts at 1 so it differs from the on-disk
 * generation 0 of files created at image-build time. */
static uint32_t     s_inode_gen_ctr = 1;

/* ext2_next_gen — allocate the next unique inode generation. ext2 lock held. */
static uint32_t ext2_next_gen(void)
{
    s_inode_gen_ctr++;
    if (s_inode_gen_ctr == 0)        /* skip 0 on the (boot-length) wrap */
        s_inode_gen_ctr = 1;
    return s_inode_gen_ctr;
}

irqflags_t ext2_lock_acquire(void)
{
    irqflags_t fl = arch_irq_save();              /* irqs off → cpu_id stable */
    int cpu = (int)percpu_self()->cpu_id;
    if (s_ext2_owner == cpu) {
        s_ext2_depth++;                            /* recursive re-entry */
        return fl;
    }
    spin_lock(&ext2_lock);                         /* irqs already off */
    s_ext2_owner = cpu;
    s_ext2_depth = 1;
    return fl;
}

void ext2_lock_release(irqflags_t fl)
{
    if (--s_ext2_depth == 0) {
        s_ext2_owner = -1;
        spin_unlock(&ext2_lock);
    }
    arch_irq_restore(fl);
}

/* Public, recursive-lock-acquiring wrappers for the cache-touching helpers
 * (bodies are the *_impl forms further below).  Every caller uses these public
 * names: internal-under-lock callers re-enter recursively (cheap depth bump),
 * external-unlocked callers (vfs_open / sys_execve / fstat) acquire fresh — so
 * all shared block-cache access is serialized. */
static int      ext2_read_inode_impl(uint32_t ino, ext2_inode_t *out);
static int      ext2_write_inode_impl(uint32_t ino, const ext2_inode_t *inode);

/* Current wall-clock Unix seconds for inode timestamps. 0 until the NTP daemon
 * sets the epoch offset, but still advances across a boot — enough for make/git
 * to see a rewritten file as newer (mtime always 0 was silently breaking
 * incremental builds and `ls -l`). */
void arch_clock_gettime(uint64_t *sec, uint64_t *nsec);
static uint32_t ext2_now(void)
{
    uint64_t s = 0, n = 0;
    arch_clock_gettime(&s, &n);
    return (uint32_t)s;
}
static uint32_t ext2_block_num_impl(const ext2_inode_t *inode, uint32_t file_block,
                                   int *status);
static int      ext2_read_symlink_target_impl(uint32_t ino, char *buf, uint32_t bufsiz);
static int      ext2_walk_impl(uint32_t start_ino, uint32_t root_ino,
                               const char *path, uint32_t *inode_out,
                               int follow_final, int *touched);
static void     icache_clear(void);   /* parsed-inode cache; defined below */

/* Keep the existing root policy and namespace locking. The outermost
 * mutation owns the transaction, even when rename calls rmdir or an fd
 * operation updates an inode under an existing recursive root lock. */
static unsigned root_tx_depth;
static int root_tx_error;

static int root_begin(void)
{
    if (!ext2_root.journal) return 0;
    if (!root_tx_depth) {
        if (journal_begin(ext2_root.journal)) return -EIO;
        root_tx_error=0;
    }
    root_tx_depth++;
    return 0;
}

static int root_finish(irqflags_t fl, int rc)
{
    if (ext2_root.journal) {
        if (rc<0 && !root_tx_error) root_tx_error=rc;
        if (!--root_tx_depth) {
            rc=journal_finish(ext2_root.journal,root_tx_error ? root_tx_error : rc);
            if (rc<0) icache_clear();
        }
    }
    ext2_lock_release(fl);
    return rc;
}

int ext2_read_inode(uint32_t ino, ext2_inode_t *out)
{
    irqflags_t fl = ext2_lock_acquire();
    int r = ext2_read_inode_impl(ino, out);
    ext2_lock_release(fl);
    return r;
}

int ext2_write_inode(uint32_t ino, const ext2_inode_t *inode)
{
    irqflags_t fl = ext2_lock_acquire();
    if (root_begin()) { ext2_lock_release(fl); return -EIO; }
    return root_finish(fl,ext2_write_inode_impl(ino,inode));
}

uint32_t ext2_block_num(const ext2_inode_t *inode, uint32_t file_block)
{
    irqflags_t fl = ext2_lock_acquire();
    uint32_t r = ext2_block_num_impl(inode, file_block, (int *)0);
    ext2_lock_release(fl);
    return r;
}

int ext2_read_symlink_target(uint32_t ino, char *buf, uint32_t bufsiz)
{
    irqflags_t fl = ext2_lock_acquire();
    int r = ext2_read_symlink_target_impl(ino, buf, bufsiz);
    ext2_lock_release(fl);
    return r;
}

static int ext2_walk(const char *path, uint32_t *inode_out, int follow_final,
                     int *touched)
{
    irqflags_t fl = ext2_lock_acquire();
    int r = ext2_walk_impl(EXT2_ROOT_INODE, EXT2_ROOT_INODE, path, inode_out,
                           follow_final, touched);
    ext2_lock_release(fl);
    return r;
}

/* ------------------------------------------------------------------ */
/* Writable boot volume and allocator                                 */
/* ------------------------------------------------------------------ */

/* Single-group boot modules don't need an allocation. Larger disks get an
 * exact-sized table plus the two per-group search hints, never on the stack. */
ext2_volume_t ext2_root = { .block_hint = ext2_root.hints,
                           .inode_hint = ext2_root.hints + 1, .writable = 1 };
int s_mounted = 0;

/* The logical block number still fits in 32 bits at all three supported
 * block sizes. i_blocks counts allocated sectors, not holes; enforce that
 * separate limit when a branch is actually allocated. */
static uint64_t ext2_max_file_size(const ext2_volume_t *v)
{
    uint64_t n = v->block_size / 4u;
    uint64_t bytes = (12 + n + n*n + n*n*n) * v->block_size;
    /* Keep the logical ceiling within the Linux ext2 sector-count range.
     * Never write high size bits without the large_file feature. */
    uint64_t cap = (v->sb.s_rev_level && (v->sb.s_feature_ro_compat & EXT2_RO_LARGE_FILE))
                 ? (uint64_t)UINT32_MAX * 512 : INT32_MAX;
    return bytes < cap ? bytes : cap;
}

int64_t ext2_volume_size(const ext2_volume_t *v, const ext2_inode_t *inode)
{
    if ((inode->i_mode & EXT2_S_IFMT) != EXT2_S_IFREG)
        return inode->i_size;
    uint64_t bytes = inode->i_size | ((uint64_t)inode->i_dir_acl << 32);
    if (bytes > ext2_max_file_size(v)) return -EIO;
    return (int64_t)bytes;
}

/* See ext2_internal.h for why every directory walker must go through this. */
uint32_t ext2_dir_size(const ext2_inode_t *inode)
{
    uint32_t max = UINT32_MAX - s_block_size;
    return inode->i_size > max ? max : inode->i_size;
}

/* Inode of /etc/shadow on the mounted ext2 volume.  Populated at mount
 * time and used by vfs_open to enforce CAP_KIND_AUTH after symlink
 * resolution — the pre-resolution string check in sys_open is
 * insufficient because symlinks and ".." can alias the path.
 * 0 = not found (live boot without ext2 shadow). */
static uint32_t s_shadow_ino = 0;

uint32_t ext2_get_shadow_ino(void) { return s_shadow_ino; }

/* Inode of /etc/aegis/admin — the admin-elevation credential hash.  Gated for
 * READS the same way /etc/shadow is (CAP_KIND_AUTH, even for uid=0): it is the
 * sole gate on admin_session / CAP_KIND_INSTALL, so a baseline process must not
 * be able to read it and crack the hash offline.  Recorded at mount; compared
 * against the resolved inode in vfs_open so symlinks/".." cannot alias it.
 * This is a per-FILE gate, NOT a gate on all of /etc/aegis (caps.d/, anchors,
 * etc. must stay readable).  0 = not present on this volume. */
static uint32_t s_admin_ino = 0;

uint32_t ext2_get_admin_ino(void) { return s_admin_ino; }

/* Inodes of /etc/passwd and /etc/group — the account/group identity database.
 * Unlike shadow/admin these are legitimately world-READABLE (login, id, ls -l
 * all read them), so they are NOT read-gated. But they must not be MUTATED by an
 * unprivileged session: the live user is cosmetic uid 0 and owns these uid-0
 * files, so ext2 DAC alone grants owner-write — letting a baseline process append
 * a uid-0 account or clobber the DB. They are admin-managed, so every mutation
 * (write-open, append, truncate, rename-over, unlink, chmod, chown, …) is gated
 * on an admin_session (the same gate the install/useradd path holds). Recorded
 * at mount; compared against the resolved inode so symlink/".." aliases cannot
 * bypass the gate. 0 = not present on this volume. */
static uint32_t s_passwd_ino = 0;
static uint32_t s_group_ino  = 0;

uint32_t ext2_get_passwd_ino(void) { return s_passwd_ino; }
uint32_t ext2_get_group_ino(void)  { return s_group_ino; }

/* Inodes of the install-protected trees, recorded at mount. Mutations under
 * these (resolved through symlinks / "..") require CAP_KIND_INSTALL. 0 = the
 * tree is absent on this volume (no protection to enforce).
 *
 * /bin and /sbin are protected for a security-critical reason: the cap-policy
 * trusted-path anchor (cap_policy_lookup) DERIVES policy capabilities from any
 * executable under /bin, /sbin, or /apps. If those trees were writable by an
 * ordinary user, that user could overwrite /bin/login (→ AUTH+SETUID) or drop
 * a /bin/reboot (→ POWER) and forge authority by filename — exactly the
 * privilege-by-filename attack the anchor exists to stop. The trusted-for-
 * granting tree and the write-protected tree MUST be the same set. /lib is
 * protected because its dynamic linker executes inside those privileged
 * processes and therefore belongs to the same code-integrity boundary. */
static uint32_t s_apps_ino = 0;
static uint32_t s_etc_aegis_ino = 0;
static uint32_t s_bin_ino = 0;
static uint32_t s_sbin_ino = 0;
static uint32_t s_lib_ino = 0;
/* Dynamic install-anchor set: extra trusted-path / install-protected dirs beyond
 * the hardcoded builtins above. Registered from /etc/aegis/anchors (one absolute
 * path per line) by ext2_anchors_reload() — called at boot after mount and by
 * sys_install_commit() when herald installs a package that writes outside /apps
 * (e.g. an engine library closure under /lib/<app>). Both the cap-policy
 * trusted-path anchor (cap_policy.c, matched by path prefix) and this fs
 * write-protection (matched by inode) derive from the SAME anchors file,
 * refreshed together — preserving the load-bearing "trusted-for-granting ==
 * write-protected" invariant. The anchors file lives under /etc/aegis (itself a
 * builtin protected tree), so only CAP_KIND_INSTALL (herald) can extend the set. */
#define EXT2_ANCHOR_MAX 16
static uint32_t s_anchor_ino[EXT2_ANCHOR_MAX];
static int      s_anchor_count = 0;

static int
ext2_ino_is_anchor(uint32_t ino)
{
    int j;
    for (j = 0; j < s_anchor_count; j++)
        if (s_anchor_ino[j] == ino)
            return 1;
    return 0;
}

/* Ancestor-guard set: the directory inodes on the path from "/" down to (but
 * not including) each protected root / sensitive file — e.g. "/" and "/etc" for
 * /etc/shadow; "/" for /bin.  Recorded at mount alongside the protected roots.
 *
 * WHY this exists (round-2 fix): the protected-tree and sensitive-file gates
 * guard a FIXED set of inodes recorded at mount, and catch aliases *to* those
 * inodes and paths *under* a protected root.  But nothing protected the ANCESTOR
 * directories.  /etc's own inode is neither a protected root nor a sensitive
 * file, so an unprivileged session could `rename("/etc","/realetc")` then
 * `rename("/fakeetc","/etc")` — after which /etc/shadow, /etc/passwd,
 * /etc/aegis/admin, … resolve to ATTACKER files with fresh inodes the gates
 * never recorded, i.e. a wholesale shadow of the protected subtree (a full
 * password-less admin-elevation chain).  Guarding the ancestor inodes makes the
 * path from "/" to every protected/sensitive inode immutable to a session that
 * lacks CAP_KIND_INSTALL. */
#define EXT2_GUARD_MAX 32
static uint32_t s_guard_ino[EXT2_GUARD_MAX];
static int      s_guard_count = 0;

static void
ext2_guard_add(uint32_t ino)
{
    int j;
    if (ino == 0)
        return;
    for (j = 0; j < s_guard_count; j++)
        if (s_guard_ino[j] == ino)
            return;
    if (s_guard_count < EXT2_GUARD_MAX)
        s_guard_ino[s_guard_count++] = ino;
}

/* Record every ANCESTOR directory of `path` (each proper prefix, plus root)
 * into the guard set.  Called at mount under ext2_lock; ext2_walk takes the
 * recursive lock so this is deadlock-free. */
static void
ext2_guard_record_ancestors(const char *path)
{
    uint32_t i, plen = 0;
    while (path[plen] != '\0' && plen < 510)
        plen++;
    /* Root is an ancestor of every absolute path. */
    ext2_guard_add(EXT2_ROOT_INODE);
    /* Each internal '/' delimits a proper-prefix directory to guard. */
    for (i = 1; i < plen; i++) {
        if (path[i] == '/') {
            char prefix[512];
            uint32_t k;
            for (k = 0; k < i; k++)
                prefix[k] = path[k];
            prefix[i] = '\0';
            uint32_t ino = 0;
            if (ext2_walk(prefix, &ino, 1, (int *)0) == 0)
                ext2_guard_add(ino);
        }
    }
}

/* True if `ino` is a protected-tree root, a recorded sensitive file, an install
 * anchor, or an ANCESTOR directory of any of those.  Removing or replacing any
 * such inode (rename source, rename destination-overwrite, unlink/rmdir target)
 * requires CAP_KIND_INSTALL — otherwise a session could rename an ancestor (e.g.
 * /etc) aside and shadow the whole protected subtree with fresh attacker inodes. */
static int
ext2_ino_is_guarded(uint32_t ino)
{
    int j;
    if (ino == 0)
        return 0;
    if (ino == s_apps_ino || ino == s_etc_aegis_ino ||
        ino == s_bin_ino  || ino == s_sbin_ino || ino == s_lib_ino)
        return 1;
    if (ino == s_shadow_ino || ino == s_admin_ino ||
        ino == s_passwd_ino || ino == s_group_ino)
        return 1;
    if (ext2_ino_is_anchor(ino))
        return 1;
    for (j = 0; j < s_guard_count; j++)
        if (s_guard_ino[j] == ino)
            return 1;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Filesystem clean/dirty state (superblock s_state)                   */
/* ------------------------------------------------------------------ */
/* ext2's s_state records whether the volume was cleanly unmounted.  We clear
 * EXT2_VALID_FS at mount (mark it "in use") and restore it only on an orderly
 * shutdown (ext2_mark_clean, from sys_reboot after ext2_sync), so the next
 * mount can DETECT an unclean shutdown — power loss or a crash — and warn.
 * Detection only: there is no journal or in-kernel fsck.  This matches the
 * standard ext2 semantics, so the image stays e2fsck-compatible.
 *
 * s_state lives at byte offset 58 of the 1024-byte superblock (LBA 2, two
 * 512-byte sectors).  Patch it with a read-modify-write of those two sectors
 * so the rest of the superblock — which this driver keeps only a truncated
 * in-memory copy of (ext2_superblock_t) — is preserved.  The superblock block
 * is never held in the block cache, so a direct device RMW is coherent.
 * Caller holds ext2_lock. */
int ext2_volume_state(ext2_volume_t *v, uint16_t state)
{
    uint8_t sb_buf[1024];
    if (!v->writable || !v->dev || v->dev->read(v->dev, 2, 2, sb_buf) != 0)
        return -EIO;
    sb_buf[58] = (uint8_t)(state & 0xffu);
    sb_buf[59] = (uint8_t)((state >> 8) & 0xffu);
    if (v->dev->write(v->dev, 2, 2, sb_buf) != 0) return -EIO;
    v->sb.s_state = state;
    return 0;
}

int ext2_mark_clean(void)
{
    irqflags_t fl = ext2_lock_acquire();
    int rc = 0;
    if (ext2_root.journal) rc=journal_sync(ext2_root.journal);
    else if (s_mounted && s_dev)
        rc = ext2_volume_state(&ext2_root, (uint16_t)(s_sb.s_state | EXT2_VALID_FS));
    ext2_lock_release(fl);
    return rc;
}

/* ------------------------------------------------------------------ */
/* ext2_mount                                                          */
/* ------------------------------------------------------------------ */

int ext2_backup_group(const ext2_volume_t *v, uint32_t g)
{
    if (g <= 1 || !(v->sb.s_feature_ro_compat & EXT2_RO_SPARSE_SUPER))
        return 1;
    for (unsigned base = 3; base <= 7; base += 2) {
        uint32_t n = g;
        while (n % base == 0) n /= base;
        if (n == 1) return 1;
    }
    return 0;
}

/* Validate the complete layout before the first write, including a short
 * final group. Classic tables are group-local; ext4 may pack the tables
 * of several groups into a single flex group. */
static int ext2_load_groups(ext2_volume_t *v, uint32_t reserved)
{
    const ext2_superblock_t *sb = &v->sb;
    uint32_t per = v->block_size / v->desc_size;
    uint32_t blocks = (v->groups + per - 1) / per;
    uint32_t isz = sb->s_rev_level ? sb->s_inode_size : 128;
    uint32_t table = (sb->s_inodes_per_group * isz + v->block_size - 1) / v->block_size;
    for (uint32_t i = 0; i < blocks; i++) {
        uint8_t *src = ext2_volume_block(v, sb->s_first_data_block + 1 + i);
        if (!src) return -EIO;
        uint32_t count = v->groups - i * per;
        if (count > per) count = per;
        for (uint32_t k = 0; k < count; k++) {
            uint32_t g = i * per + k;
            uint8_t *raw = src + k * v->desc_size;
            if (v->extents && ext4_descriptor(v,g,raw,0)) return -EIO;
            __builtin_memcpy(&v->descs[g],raw,sizeof(ext2_bgd_t));
        }
    }
    for (uint32_t g = 0; g < v->groups; g++) {
        uint32_t first = sb->s_first_data_block + g * sb->s_blocks_per_group;
        uint32_t end = first + sb->s_blocks_per_group;
        if (end > sb->s_blocks_count) end = sb->s_blocks_count;
        if (sb->s_feature_incompat & EXT_FLEX_BG) {
            uint32_t span=1u<<v->flex_shift, base=g&~(span-1);
            first=sb->s_first_data_block+base*sb->s_blocks_per_group;
            end=first+span*sb->s_blocks_per_group;
            if (end>sb->s_blocks_count) end=sb->s_blocks_count;
            if (ext2_backup_group(v,base)) first+=1+blocks+reserved;
            const ext2_bgd_t *a=&v->descs[g];
            for (uint32_t other=base;other<g;other++) {
                const ext2_bgd_t *b=&v->descs[other];
                uint32_t lo[]={a->bg_block_bitmap,a->bg_inode_bitmap,a->bg_inode_table};
                uint32_t prev[]={b->bg_block_bitmap,b->bg_inode_bitmap,b->bg_inode_table};
                for (unsigned i=0;i<3;i++)
                    for (unsigned k=0;k<3;k++)
                        if ((uint64_t)lo[i] < (uint64_t)prev[k]+(k==2 ? table : 1) &&
                            (uint64_t)prev[k] < (uint64_t)lo[i]+(i==2 ? table : 1))
                            return -EIO;
            }
        } else if (ext2_backup_group(v, g)) first += 1 + blocks + reserved;
        const ext2_bgd_t *d = &v->descs[g];
        uint32_t bb = d->bg_block_bitmap, ib = d->bg_inode_bitmap, it = d->bg_inode_table;
        if (bb < first || bb >= end || ib < first || ib >= end || bb == ib ||
            it < first || it >= end || table > end - it ||
            (bb >= it && bb - it < table) || (ib >= it && ib - it < table))
            return -EIO;
    }
    return 0;
}

void ext2_volume_drop(ext2_volume_t *v)
{
    if (v->clean) kva_free_pages(v->clean, EXT2_CLEAN_PAGES);
    v->clean = 0;
    if (v->workspace) ext4_workspace_drop(v);
    if (v->pages) kva_free_pages(v->descs, v->pages);
    v->pages = 0;
    v->descs = &v->first;
    v->dev = 0;
}

/* Probe into an unpublished instance. No writes, including on rejection. */
int ext2_volume_load(ext2_volume_t *v, blkdev_t *dev)
{
    return ext_load_data(v,dev,2,0);
}

int ext_load_data(ext2_volume_t *v, blkdev_t *dev, unsigned version, int writable)
{
    __builtin_memset(v, 0, sizeof(*v));
    v->descs = &v->first;
    if (!dev || !dev->read || dev->block_size != 512 || dev->block_count < 4)
        return -ENODEV;
    v->dev = dev;
    ext2_superblock_t *sb = &v->sb;
    uint8_t sb_buf[1024];
    if (dev->read(dev, 2, 2, sb_buf) != 0) return -EIO;
    __builtin_memcpy(sb, sb_buf, sizeof(*sb));
    if (sb->s_magic != EXT2_MAGIC) return -ENODEV;
    if (version>=3) v->orphan=ext_u32(sb_buf+232);
    if (v->orphan && !(sb->s_feature_compat & EXT_HAS_JOURNAL)) return -EUCLEAN;
    if (version>=3 && !writable && (sb->s_feature_compat & EXT_HAS_JOURNAL) &&
        ((sb->s_feature_incompat & EXT_NEEDS_RECOVERY) || v->orphan)) return -EUCLEAN;
    v->desc_size = sizeof(ext2_bgd_t);
    v->writable = writable;
    if (sb->s_rev_level > 1) return -EOPNOTSUPP;
    if (version == 4) {
        int rc = ext4_geometry(v,sb_buf);
        if (rc) return rc;
    } else {
        uint32_t journal = version == 3 ? EXT_HAS_JOURNAL : 0;
        uint32_t recover = version == 3 && writable ? EXT_NEEDS_RECOVERY : 0;
        if ((sb->s_feature_compat & ~EXT2_COMPAT_SUPPORTED) != journal ||
            (sb->s_feature_incompat & ~(EXT2_INCOMPAT_FILETYPE | recover)) ||
            (sb->s_feature_ro_compat & ~(EXT2_RO_SPARSE_SUPER | EXT2_RO_LARGE_FILE)))
            return -EOPNOTSUPP;
    }
    if (version >= 3 && (sb->s_rev_level != 1 || sb->s_state != EXT2_VALID_FS ||
        sb->s_first_ino < 11 ||
        ((sb->s_feature_compat & EXT_HAS_JOURNAL) &&
         (ext_u32(sb_buf+224)!=8 || ext_u32(sb_buf+228))))) return -EOPNOTSUPP;

    /* The whole driver assumes block size <= 4096: every cache slot is a
     * fixed 4096-byte buffer (cache_slot_t.data[4096] in ext2_internal.h)
     * and cache_get_slot reads s_block_size/512 sectors into it.  A larger
     * block (s_log_block_size > 2 → > 4096 bytes) would overflow that buffer
     * and clobber adjacent cache slots, so reject it at mount time. */
    if (sb->s_log_block_size > 2) return -EINVAL;
    uint32_t bs = v->block_size = 1024u << sb->s_log_block_size;
    /* s_inode_size must be a power of two in [128, block_size].  The inode-read
     * path computes in_block = (index * inode_size) % s_block_size and copies a
     * fixed 128 bytes from cache_slot.data + in_block; a non-power-of-two size
     * (e.g. 900) makes in_block land near the end of the slot so the 128-byte
     * read runs past it into the adjacent cache slot (OOB read).  Requiring a
     * power of two <= block_size also guarantees block_size % inode_size == 0,
     * so every inode lies wholly within one block — true for any real ext2. */
    if (sb->s_rev_level >= 1) {
        uint32_t isz = sb->s_inode_size;
        if (isz < 128 || isz > bs || (isz & (isz - 1)) != 0) return -EINVAL;
    }

    /* Both per-group counts are divisors and each bitmap is one block. */
    if (!sb->s_blocks_per_group || !sb->s_inodes_per_group ||
        sb->s_blocks_per_group > 8u * bs || sb->s_inodes_per_group > 8u * bs ||
        sb->s_first_data_block != (bs == 1024) ||
        sb->s_blocks_count <= sb->s_first_data_block ||
        (uint64_t)sb->s_blocks_count * (bs / 512) > dev->block_count)
        return -EINVAL;
    v->groups = 1 + (sb->s_blocks_count - sb->s_first_data_block - 1)
                    / sb->s_blocks_per_group;
    if (v->groups > EXT2_MAX_GROUPS ||
        sb->s_inodes_count != v->groups * sb->s_inodes_per_group)
        return -EINVAL;
    if (v->groups > 1) {
        uint32_t stride = sizeof(*v->descs) + 2 * sizeof(uint16_t);
        uint32_t pages = (v->groups * stride + 4095) / 4096;
        v->descs = kva_alloc_pages(pages);
        if (!v->descs) return -ENOMEM;
        v->pages = pages;
    }
    v->block_hint = v->groups == 1 ? v->hints : (uint16_t *)(v->descs + v->groups);
    v->inode_hint = v->block_hint + v->groups;
    __builtin_memset(v->block_hint, 0, 2 * sizeof(uint16_t) * v->groups);
    v->reserved_gdt = ext_u16(sb_buf+206);
    int rc = ext2_load_groups(v, v->reserved_gdt);
    if (!rc && v->extents && writable) rc = ext4_workspace_init(v);
    if (rc) ext2_volume_drop(v);
    return rc;
}

/* Reload counters and invalidate staged cache entries on abort/recovery.
 * The journal never changes filesystem geometry or the inode-8 mapping. */
int ext_reload(ext2_volume_t *v)
{
    uint8_t b[1024];
    if (v->dev->read(v->dev,2,2,b)) return -EIO;
    if (v->checksummed && ext_crc32c(UINT32_MAX,b,1020)!=ext_u32(b+1020)) return -EIO;
    v->sb.s_free_blocks_count=ext_u32(b+12);
    v->sb.s_free_inodes_count=ext_u32(b+16);
    v->sb.s_feature_incompat=ext_u32(b+96);
    v->orphan=ext_u32(b+232);
    ext2_cache_reset(v);
    __builtin_memset(v->gdt_dirty,0,sizeof(v->gdt_dirty));
    v->write_error=0;
    return ext2_load_groups(v,v->reserved_gdt);
}

int ext2_root_journaled(void) { return ext2_root.journal!=0; }

/* Only the installation profile, never a generic foreign journal. Check
 * this before replay: boot consumes executable and account data here. */
int ext3_system_load(ext2_volume_t *v, blkdev_t *dev)
{
    uint8_t b[1024];
    if (!dev->system || !dev->read || !dev->write || dev->block_size!=512 ||
        dev->block_count<4 || dev->read(dev,2,2,b) ||
        __builtin_memcmp(b+120,"lorica-journal",15) || ext_u32(b+24)!=2 ||
        ext_u32(b+84)!=11 || ext_u32(b+32)!=32768 ||
        !(ext_u32(b+96)&EXT2_INCOMPAT_FILETYPE) || blkdev_flush(dev)) return -EOPNOTSUPP;
    int rc=ext_load_data(v,dev,3,1);
    if (rc) return rc;
    /* Setup's fixed journal and backup must agree. A volume label alone
     * does not select a filesystem that offline recovery can maintain. */
    ext2_inode_t in;
    uint32_t first=ext_u32(b+268);
    if (b[253]!=1 || !first || first+1024ULL>=v->sb.s_blocks_count ||
        first+1024ULL>=32768 || ext2_volume_inode(v,8,&in) ||
        in.i_size!=4096*1024 || in.i_blocks!=8*1025 || in.i_block[13] || in.i_block[14] ||
        __builtin_memcmp(b+268,in.i_block,60)) rc=-EUCLEAN;
    for (unsigned i=0;!rc && i<=12;i++)
        if (in.i_block[i]!=first+i) rc=-EUCLEAN;
    uint8_t *indirect=rc ? 0 : ext2_volume_block(v,first+12);
    if (!indirect) rc=-EUCLEAN;
    for (unsigned i=0;!rc && i<1024;i++)
        if (ext_u32(indirect+4*i)!=(i<1012 ? first+13+i : 0)) rc=-EUCLEAN;
    uint8_t *bits=rc ? 0 : ext2_volume_block(v,v->descs[0].bg_block_bitmap);
    if (!bits) rc=-EUCLEAN;
    for (unsigned i=first;!rc && i<=first+1024;i++)
        if (!(bits[i/8]&(1u<<(i%8)))) rc=-EUCLEAN;
    if (!rc) rc=journal_open(v,&v->journal);
    if (rc) ext2_volume_drop(v);
    return rc;
}

int ext2_mount(const char *devname)
{
    /* Only boot may establish the writable root. Secondary volumes use
     * ext2_volume_load and never install global policy or allocation state. */
    if (s_mounted) return -EBUSY;
    blkdev_t *dev = blkdev_claim(devname);
    if (!dev) return -ENODEV;
    int rc=dev->write ? ext2_volume_load(&ext2_root,dev) : -EROFS;
    if (rc==-EOPNOTSUPP && dev->system) rc=ext3_system_load(&ext2_root,dev);
    if (!rc && dev->system && !ext2_root.journal &&
        !__builtin_memcmp(s_sb.s_volume_name,"lorica-journal",15)) {
        /* Missing has_journal is not permission to bypass journal checks. */
        ext2_volume_drop(&ext2_root);
        rc=-EUCLEAN;
    }
    if (rc) {
        blkdev_release(dev);
        return -1;
    }
    /* Installed roots run many dynamically linked programs from the same
     * disk. Allocate once before publication, outside the IRQ-off lock.
     * Allocation failure leaves the ordinary direct-read path intact. */
    if (dev->system && s_block_size == 4096) {
        ext2_root.clean = kva_alloc_pages(EXT2_CLEAN_PAGES);
        if (ext2_root.clean)
            __builtin_memset(ext2_root.clean->tags, 0, sizeof(ext2_root.clean->tags));
    }
    irqflags_t fl = ext2_lock_acquire();
    int ret = -1;
    ext2_root.writable = 1;
    icache_clear();
    s_guard_count = 0;

    /* Unclean-shutdown detection: if the volume still has EXT2_VALID_FS set it
     * was cleanly unmounted; if not, a previous run left it dirty (crash / power
     * loss) — warn.  Then clear VALID to mark the volume in use; ext2_mark_clean()
     * restores it on orderly shutdown.  Preserves the EXT2_ERROR_FS bit so the
     * state stays e2fsck-meaningful. */
    if (!(s_sb.s_state & EXT2_VALID_FS))
        printk("[EXT2] WARN: %s was not cleanly unmounted (s_state=%u)\n",
               devname, (unsigned)s_sb.s_state);
    ext2_inode_t root;
    if (ext2_volume_inode(&ext2_root, EXT2_ROOT_INODE, &root) ||
        (root.i_mode & EXT2_S_IFMT) != EXT2_S_IFDIR ||
        !root.i_size || root.i_size % s_block_size ||
        (!ext2_root.journal &&
         ext2_volume_state(&ext2_root, (uint16_t)(s_sb.s_state & ~EXT2_VALID_FS)) != 0))
        goto mount_out;
    s_mounted = 1;

    /* Record the inode of /etc/shadow for post-resolution capability
     * enforcement in vfs_open.  Must happen after s_mounted=1 so
     * ext2_open_ex can walk the directory tree. */
    {
        uint32_t shadow_ino = 0;
        if (ext2_open_ex("/etc/shadow", &shadow_ino, 1) == 0)
            s_shadow_ino = shadow_ino;
        uint32_t admin_ino = 0;
        if (ext2_open_ex("/etc/aegis/admin", &admin_ino, 1) == 0)
            s_admin_ino = admin_ino;
        /* /etc/passwd + /etc/group: mutation-gated on an admin_session (see the
         * s_passwd_ino comment).  Same registration pattern as shadow/admin so
         * the gate keys on the resolved inode, not a spoofable path string. */
        uint32_t passwd_ino = 0;
        if (ext2_open_ex("/etc/passwd", &passwd_ino, 1) == 0)
            s_passwd_ino = passwd_ino;
        uint32_t group_ino = 0;
        if (ext2_open_ex("/etc/group", &group_ino, 1) == 0)
            s_group_ino = group_ino;
    }

    /* Record the install-protected tree inodes (same rationale as shadow:
     * enforce on the resolved inode, not the path string). */
    {
        uint32_t ino = 0;
        if (ext2_open_ex("/apps", &ino, 1) == 0)
            s_apps_ino = ino;
        ino = 0;
        if (ext2_open_ex("/etc/aegis", &ino, 1) == 0)
            s_etc_aegis_ino = ino;
        ino = 0;
        if (ext2_open_ex("/bin", &ino, 1) == 0)
            s_bin_ino = ino;
        ino = 0;
        if (ext2_open_ex("/sbin", &ino, 1) == 0)
            s_sbin_ino = ino;
        ino = 0;
        if (ext2_open_ex("/lib", &ino, 1) == 0)
            s_lib_ino = ino;
        /* Dynamic anchors (e.g. /lib/<app> from installed packages) are recorded
         * post-mount by ext2_anchors_reload() — they require reading a file
         * (/etc/aegis/anchors), which can't be done under the mount lock. */
    }

    /* Record the ANCESTOR directories of every protected/sensitive path into the
     * guard set (round-2 fix), so an ancestor like /etc cannot be renamed aside
     * to shadow the whole protected subtree.  Each call records "/" plus every
     * proper-prefix directory of the path; duplicates are folded. */
    ext2_guard_record_ancestors("/etc/shadow");
    ext2_guard_record_ancestors("/etc/passwd");
    ext2_guard_record_ancestors("/etc/group");
    ext2_guard_record_ancestors("/etc/aegis/admin");
    ext2_guard_record_ancestors("/etc/aegis");
    ext2_guard_record_ancestors("/apps");
    ext2_guard_record_ancestors("/bin");
    ext2_guard_record_ancestors("/sbin");
    ext2_guard_record_ancestors("/lib");

    printk("[%s] OK: mounted %s, %u blocks, %u inodes\n",
           ext2_root.journal ? "EXT3" : "EXT2", devname, s_sb.s_blocks_count, s_sb.s_inodes_count);
    ret = 0;
mount_out:
    ext2_lock_release(fl);
    if (ret) {
        journal_close(ext2_root.journal);
        ext2_root.journal=0;
        ext2_volume_drop(&ext2_root);
        blkdev_release(dev);
    }
    return ret;
}

/* ------------------------------------------------------------------ */
/* Parsed-inode cache                                                  */
/* ------------------------------------------------------------------ */
/* ext2_read_inode_impl re-parsed each inode out of the 16-slot block cache
 * on every call: a CACHE_SLOTS linear scan in cache_find() plus a
 * sizeof(ext2_inode_t) byte copy.  Path resolution touches the same inodes
 * repeatedly — every component of every open/stat reads its parent directory
 * inode and the target inode — so a small parsed-inode cache eliminates that
 * rescan+parse for hot inodes.
 *
 * Coherence: keyed by inode number.  EVERY mutation of an inode's on-disk
 * bytes flows through ext2_write_inode_impl — it is the sole writer of the
 * inode-table blocks (verified: every other cache_mark_dirty site touches a
 * bitmap, directory data, or an indirect/data block, never an inode-table
 * block) — and it updates the matching cache entry in lockstep.  So a cached
 * copy always equals what a fresh block-cache parse would return.  The
 * superblock-state RMW in ext2_mark_clean() writes the superblock block only,
 * not inode tables, so it does not perturb this invariant.
 *
 * Locking: the only callers of ext2_{read,write}_inode_impl are the public
 * wrappers, which hold the recursive ext2_lock, so the cache is accessed
 * serialized-per-fs and needs no separate lock.  Cleared at mount.  LRU via a
 * 64-bit age (same scheme as the block cache: monotonic, never wraps in
 * practice).
 *
 * Negative caching (caching "inode is free → ENOENT") from the Serenity design
 * is intentionally NOT implemented: Aegis's read path never consults the inode
 * allocation bitmap — a non-existent name resolves to ENOENT at the directory-
 * entry layer (ext2_walk), so ext2_read_inode is only ever called for inodes
 * that exist.  A negative inode cache would have no hit path here, so it is
 * omitted rather than added as dead/speculative state. */
#define ICACHE_SLOTS 32
typedef struct {
    uint32_t     ino;    /* 0 = slot unused (inode 0 is invalid in ext2) */
    uint64_t     age;    /* LRU recency; only meaningful when ino != 0 */
    ext2_inode_t inode;
} icache_slot_t;
static icache_slot_t s_icache[ICACHE_SLOTS];
static uint64_t      s_icache_age = 0;

static void icache_clear(void)
{
    int i;
    for (i = 0; i < ICACHE_SLOTS; i++) {
        s_icache[i].ino = 0;
        s_icache[i].age = 0;
    }
}

/* Insert or update the cached copy of inode `ino`.  Caller holds ext2_lock. */
static void icache_put(uint32_t ino, const ext2_inode_t *src)
{
    if (ino == 0)
        return;
    int i, slot = -1, free_slot = -1, lru = 0;
    for (i = 0; i < ICACHE_SLOTS; i++) {
        if (s_icache[i].ino == ino) { slot = i; break; }   /* update in place */
        if (s_icache[i].ino == 0 && free_slot < 0) free_slot = i;
        if (s_icache[i].age < s_icache[lru].age) lru = i;
    }
    if (slot < 0)
        slot = (free_slot >= 0) ? free_slot : lru;

    s_icache[slot].inode = *src;
    s_icache[slot].ino = ino;
    s_icache[slot].age = ++s_icache_age;
}

/* Copy the cached inode for `ino` into `out` if present.  Returns 1 on hit
 * (bumping recency), 0 on miss.  Caller holds ext2_lock. */
static int icache_get(uint32_t ino, ext2_inode_t *out)
{
    int i;
    for (i = 0; i < ICACHE_SLOTS; i++) {
        if (ino != 0 && s_icache[i].ino == ino) {
            *out = s_icache[i].inode;
            s_icache[i].age = ++s_icache_age;
            return 1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* ext2_read_inode (internal)                                          */
/* ------------------------------------------------------------------ */

int ext2_volume_inode(ext2_volume_t *v, uint32_t ino, ext2_inode_t *out)
{
    if (!ino || ino > v->sb.s_inodes_count) return -EIO;
    uint32_t group = (ino - 1) / v->sb.s_inodes_per_group;
    uint32_t index = (ino - 1) % v->sb.s_inodes_per_group;
    if (group >= v->groups) return -EIO;
    if (v->extents && (v->descs[group].bg_pad & EXT_BG_INODE_UNINIT)) return -EIO;
    uint32_t offset = index * (v->sb.s_rev_level ? v->sb.s_inode_size : 128u);
    uint32_t block = v->descs[group].bg_inode_table + offset / v->block_size;
    uint8_t *data = ext2_volume_block(v, block);
    if (!data) return -EIO;
    if (v->checksummed && ext4_inode_crc(v,ino,data + offset % v->block_size,0)) return -EIO;
    __builtin_memcpy(out, data + offset % v->block_size, sizeof(*out));
    return 0;
}

static int ext2_read_inode_impl(uint32_t ino, ext2_inode_t *out)
{
    if (icache_get(ino, out)) return 0;
    if (ext2_volume_inode(&ext2_root, ino, out)) return -EIO;
    icache_put(ino, out);   /* warm the parsed-inode cache */
    return 0;
}

/* ------------------------------------------------------------------ */
/* ext2_write_inode (internal)                                         */
/* ------------------------------------------------------------------ */

static int ext2_write_inode_impl(uint32_t ino, const ext2_inode_t *inode)
{
    return ext2_volume_store(&ext2_root, ino, inode);
}

int ext2_volume_store(ext2_volume_t *v, uint32_t ino, const ext2_inode_t *inode)
{
    if (!v->writable) return -EROFS;
    if (!ino || ino > v->sb.s_inodes_count) return -EIO;
    uint32_t group = (ino - 1) / v->sb.s_inodes_per_group;
    uint32_t index = (ino - 1) % v->sb.s_inodes_per_group;
    if (group >= v->groups) return -EIO;
    uint32_t offset = index * (v->sb.s_rev_level ? v->sb.s_inode_size : 128u);
    uint32_t block = v->descs[group].bg_inode_table + offset / v->block_size;
    uint8_t *data = ext2_volume_block(v, block);
    if (!data) return -EIO;
    __builtin_memcpy(data + offset % v->block_size, inode, sizeof(*inode));
    if (v->checksummed && ext4_inode_crc(v,ino,data + offset % v->block_size,1)) return -EIO;
    ext2_volume_dirty(v, block);
    if (v == &ext2_root) icache_put(ino, inode);
    return 0;
}

/* ------------------------------------------------------------------ */
/* ext2_block_num (internal)                                           */
/* ------------------------------------------------------------------ */

/* One walk for lookup and allocation. path[0] indexes the inode, the
 * remaining base-n digits index indirect blocks, most significant first. */
typedef struct {
    uint32_t path[4], block[4];
    unsigned depth, found;
} ext2_branch_t;

static int ext2_branch(ext2_volume_t *v, const ext2_inode_t *inode,
                       uint32_t index, ext2_branch_t *b)
{
    uint32_t n = v->block_size / 4;
    b->depth = 0;
    if (index < EXT2_DIRECT_BLOCKS) {
        b->path[0] = index;
    } else {
        index -= EXT2_DIRECT_BLOCKS;
        uint32_t span = n;
        b->depth = 1;
        while (index >= span) {
            if (b->depth == 3) return -EFBIG;
            index -= span;
            span *= n;
            b->depth++;
        }
        b->path[0] = 11 + b->depth;
        for (unsigned i = b->depth; i; i--) {
            b->path[i] = index % n;
            index /= n;
        }
    }
    uint32_t blk = inode->i_block[b->path[0]];
    b->found = 0;
    while (blk) {
        if (blk >= v->sb.s_blocks_count) return -EIO;
        b->block[b->found++] = blk;
        if (b->found > b->depth) break;
        uint8_t *data = ext2_volume_block(v, blk);
        if (!data) return -EIO;
        __builtin_memcpy(&blk, data + b->path[b->found] * 4, 4);
    }
    return 0;
}

uint32_t ext2_volume_map(ext2_volume_t *v, uint32_t ino, const ext2_inode_t *inode,
                           uint32_t file_block, int *status)
{
    if (v->extents && (inode->i_flags & EXT_INODE_EXTENTS))
        return ext4_map(v,ino,inode,file_block,status);
    ext2_branch_t b;
    int rc = ext2_branch(v, inode, file_block, &b);
    if (status) *status = rc;
    return !rc && b.found > b.depth ? b.block[b.depth] : 0;
}

static uint32_t ext2_block_num_impl(const ext2_inode_t *inode,
                                    uint32_t file_block, int *status)
{
    return ext2_volume_map(&ext2_root, 0, inode, file_block, status);
}

/* ext2_open moved below ext2_is_dir — now a thin wrapper around ext2_open_ex */

/* ------------------------------------------------------------------ */
/* ext2_read                                                           */
/* ------------------------------------------------------------------ */

int ext2_read(uint32_t inode_num, void *buf, uint64_t offset, uint32_t len)
{
    if (!s_mounted)
        return -1;
    irqflags_t fl = ext2_lock_acquire();

    ext2_inode_t inode;
    int rc = ext2_read_inode_impl(inode_num, &inode);
    if (!rc) rc = ext2_volume_read(&ext2_root, inode_num, &inode, buf, offset, len);
    ext2_lock_release(fl);
    return rc;
}

int ext2_volume_read(ext2_volume_t *v, uint32_t ino, const ext2_inode_t *inode, void *buf,
                     uint64_t offset, uint32_t len)
{
    uint32_t bs = v->block_size;
    int64_t size = ext2_volume_size(v, inode);
    if (size < 0) return -EIO;
    if (offset >= (uint64_t)size) return 0;
    if (len > INT32_MAX) len = INT32_MAX;
    if (len > (uint64_t)size - offset)
        len = (uint32_t)((uint64_t)size - offset);

    uint8_t *out = (uint8_t *)buf;
    uint32_t bytes_read = 0;

    while (bytes_read < len) {
        uint64_t cur_off = offset + bytes_read;
        uint32_t file_block = cur_off / bs;
        uint32_t in_block   = cur_off % bs;
        uint32_t can_copy   = bs - in_block;
        if (can_copy > len - bytes_read)
            can_copy = len - bytes_read;

        int map_status = 0;
        uint32_t blk = ext2_volume_map(v, ino, inode, file_block, &map_status);
        if (map_status < 0) {
            /* The block map itself is unreadable — report that as an error (or
             * a short read), never as a hole's block of zeros. */
            return bytes_read ? (int)bytes_read : map_status;
        }
        if (blk == 0) {
            /* sparse block — fill zeros */
            uint32_t i;
            for (i = 0; i < can_copy; i++)
                out[bytes_read + i] = 0;
        } else if (in_block == 0 && can_copy == bs && !ext2_volume_cached(v, blk)) {
            /* Multi-block fast path: this and the following blocks are
             * full-block reads.  Gather a run of blocks that are consecutive
             * ON DISK and not in the cache (a cached block may be dirty — its
             * cached copy is authoritative), then issue ONE device read for
             * the whole run straight into the caller's buffer.  With the
             * NVMe multi-page bounce this turns a 128 KiB sequential read
             * from 32 serialized device round-trips into 1.  Bypassing the cache
             * also stops bulk data evicting the hot indirect/bitmap blocks
             * from its 16 slots.  Runs are capped so one request can never
             * exceed the block layer's per-command ceiling. */
            uint32_t max_run = (len - bytes_read) / bs;
            uint32_t run_cap = EXT2_READ_RUN_BYTES / bs;
            if (max_run > run_cap) max_run = run_cap;
            uint32_t run = 1;
            while (run < max_run) {
                int nb_status = 0;
                uint32_t nb = ext2_volume_map(v, ino, inode, file_block + run, &nb_status);
                if (nb_status < 0 || nb != blk + run ||
                    ext2_volume_cached(v, nb))
                    break;
                run++;
            }
            if (ext2_read_run(v, blk, run, out + bytes_read) != 0) {
                return bytes_read ? (int)bytes_read : -EIO;
            }
            bytes_read += run * bs;
            continue;
        } else {
            uint8_t *data = ext2_volume_block(v, blk);
            if (!data) {
                return bytes_read ? (int)bytes_read : -EIO;
            }
            __builtin_memcpy(out + bytes_read, data + in_block, can_copy);
        }
        bytes_read += can_copy;
    }

    return (int)bytes_read;
}

/* ------------------------------------------------------------------ */
/* ext2_inode_gen / ext2_read_validated  (secfix M2)                   */
/* ------------------------------------------------------------------ */

/* Return the current generation stamp of an inode, or 0 on error. Used by lazy
 * file mmap to capture the backing inode's identity at mmap time. */
uint32_t ext2_inode_gen(uint32_t inode_num)
{
    if (!s_mounted)
        return 0;
    irqflags_t fl = ext2_lock_acquire();
    ext2_inode_t inode;
    if (ext2_read_inode(inode_num, &inode) < 0) {
        ext2_lock_release(fl);
        return 0;
    }
    uint32_t g = inode.i_generation;
    ext2_lock_release(fl);
    return g;
}

/* Generation-validated read for the lazy file-fault path. Holds the (recursive)
 * ext2 lock across the generation check AND the read so a concurrent unlink +
 * inode reallocation cannot slip between them (TOCTOU). Returns the byte count
 * (>=0) on a generation match, or EXT2_EGEN (-2) if the backing inode's
 * generation no longer equals expect_gen — i.e. the inode number was recycled
 * for a different file; the caller must fault rather than read the new file's
 * contents through the stale mapping. */
int ext2_read_validated(uint32_t inode_num, void *buf, uint64_t offset,
                        uint32_t len, uint32_t expect_gen)
{
    if (!s_mounted)
        return -1;
    irqflags_t fl = ext2_lock_acquire();
    ext2_inode_t inode;
    if (ext2_read_inode_impl(inode_num, &inode) < 0) {
        ext2_lock_release(fl);
        return -1;
    }
    if (inode.i_generation != expect_gen) {
        ext2_lock_release(fl);
        return EXT2_EGEN;                 /* inode recycled — fault, don't leak */
    }
    /* The validated snapshot is still protected by the root lock. Pass it
     * to the same block reader as ext2_read without a second inode lookup. */
    int r = ext2_volume_read(&ext2_root, inode_num, &inode, buf, offset, len);
    ext2_lock_release(fl);
    return r;
}

/* ------------------------------------------------------------------ */
/* ext2_file_size                                                       */
/* ------------------------------------------------------------------ */

int64_t ext2_file_size(uint32_t inode_num)
{
    if (!s_mounted)
        return -1;

    ext2_inode_t inode;
    if (ext2_read_inode(inode_num, &inode) < 0)
        return -1;

    return ext2_volume_size(&ext2_root, &inode);
}

/* ------------------------------------------------------------------ */
/* ext2_statfs — filesystem totals for /proc/mounts                    */
/* ------------------------------------------------------------------ */

int ext2_statfs(uint64_t *total_kb, uint64_t *free_kb)
{
    if (!s_mounted)
        return -1;

    irqflags_t fl = ext2_lock_acquire();
    /* s_block_size is at least 1024 (1024 << s_log_block_size), so the
     * 1K-unit conversion factor is always >= 1. */
    uint64_t bs_kb = (uint64_t)(s_block_size / 1024u);
    *total_kb = (uint64_t)s_sb.s_blocks_count * bs_kb;
    *free_kb  = (uint64_t)s_sb.s_free_blocks_count * bs_kb;
    ext2_lock_release(fl);
    return 0;
}

/* ------------------------------------------------------------------ */
/* ext2_devname — name of the mounted block device                     */
/* ------------------------------------------------------------------ */

const char *ext2_devname(void)
{
    if (!s_mounted || !s_dev)
        return (const char *)0;
    return s_dev->name;
}

/* ------------------------------------------------------------------ */
/* Directory iteration. A cached byte position avoids rescanning the     */
/* entire prefix for every sequential getdents record.                  */
/* ------------------------------------------------------------------ */

int ext2_volume_next(ext2_volume_t *v, uint32_t dir_ino, const ext2_inode_t *dir, uint32_t *pos,
                     char *name, uint8_t *type, uint32_t *ino)
{
    if ((dir->i_mode & EXT2_S_IFMT) != EXT2_S_IFDIR) return -ENOTDIR;
    uint32_t bs = v->block_size;
    if (dir->i_size % bs) return -EIO;
    while (*pos < dir->i_size) {
        uint32_t off = *pos % bs;
        int rc;
        uint32_t blk = ext2_volume_map(v, dir_ino, dir, *pos / bs, &rc);
        if (rc || !blk || off + 8 > bs) return -EIO;
        uint8_t *data = ext2_volume_block(v, blk);
        if (!data) return -EIO;
        if (v->checksummed && ext4_directory(v,dir_ino,dir,data,0)) return -EIO;
        const ext2_dirent_t *de = (const ext2_dirent_t *)(data + off);
        if (de->rec_len < 8 || (de->rec_len & 3) || de->rec_len > bs - off)
            return -EIO;
        *pos += de->rec_len;
        if (!de->inode) continue;
        if (!de->name_len || de->name_len > de->rec_len - 8 ||
            de->inode > v->sb.s_inodes_count) return -EIO;
        for (unsigned i = 0; i < de->name_len; i++) {
            if (!de->name[i] || de->name[i] == '/') return -EIO;
            name[i] = de->name[i];
        }
        name[de->name_len] = 0;
        *ino = de->inode;
        *type = de->file_type == EXT2_FT_DIR ? 4 :
                de->file_type == EXT2_FT_SYMLINK ? 10 : 8;
        return 0;
    }
    return -ENOENT;
}

int ext2_readdir_cursor(uint32_t ino, uint64_t index, uint64_t *next,
                        uint32_t *pos, char *name, uint8_t *type)
{
    if (!s_mounted) return -1;
    irqflags_t fl = ext2_lock_acquire();
    ext2_inode_t dir;
    uint32_t child;
    int rc = ext2_read_inode_impl(ino, &dir);
    if (index != *next) { *next = 0; *pos = 0; }
    while (!rc && *next <= index) {
        rc = ext2_volume_next(&ext2_root, ino, &dir, pos, name, type, &child);
        if (!rc) (*next)++;
    }
    if (rc) { *next = 0; *pos = 0; }
    ext2_lock_release(fl);
    return rc ? -1 : 0;
}

int ext2_readdir(uint32_t ino, uint64_t index, char *name, uint8_t *type)
{
    uint64_t next = 0;
    uint32_t pos = 0;
    return ext2_readdir_cursor(ino, index, &next, &pos, name, type);
}

/* ------------------------------------------------------------------ */
/* ext2_is_dir — returns 1 if inode is a directory, 0 otherwise       */
/* ------------------------------------------------------------------ */

int ext2_is_dir(uint32_t ino)
{
    if (!s_mounted) return 0;
    ext2_inode_t inode;
    if (ext2_read_inode(ino, &inode) < 0) return 0;
    return ((inode.i_mode & EXT2_S_IFMT) == EXT2_S_IFDIR) ? 1 : 0;
}

/* ------------------------------------------------------------------ */
/* ext2_check_perm — POSIX DAC permission check (no root bypass)      */
/* ------------------------------------------------------------------ */

static int inode_perm(const ext2_inode_t *inode, uint16_t proc_uid,
                      uint16_t proc_gid, int want)
{
    uint16_t mode = inode->i_mode;
    uint16_t perm;

    if (inode->i_uid == proc_uid) {
        perm = (mode >> 6) & 7;
    } else if (inode->i_gid == proc_gid) {
        perm = (mode >> 3) & 7;
    } else {
        perm = mode & 7;
    }

    if ((perm & want) == (uint16_t)want)
        return 0;
    return -EACCES;
}

int ext2_check_perm(uint32_t ino, uint16_t proc_uid, uint16_t proc_gid, int want)
{
    ext2_inode_t inode;
    if (ext2_read_inode(ino, &inode) < 0)
        return -EIO;
    return inode_perm(&inode, proc_uid, proc_gid, want);
}

static int ext2_caller_perm(uint32_t ino, int want)
{
    aegis_task_t *task = sched_current();
    if (!task || !task->is_user) return 0;
    aegis_process_t *proc = current_proc();
    return ext2_check_perm(ino, (uint16_t)proc->uid, (uint16_t)proc->gid, want);
}

/* ------------------------------------------------------------------ */
/* ext2_read_symlink_target — read symlink target from inode           */
/* ------------------------------------------------------------------ */

static int ext2_read_symlink_target_impl(uint32_t ino, char *buf, uint32_t bufsiz)
{
    ext2_inode_t inode;
    if (ext2_read_inode(ino, &inode) < 0)
        return -EIO;

    if ((inode.i_mode & EXT2_S_IFMT) != EXT2_S_IFLNK)
        return -EINVAL;

    /* A zero bufsiz leaves no room for the NUL, and `bufsiz - 1` below would
     * underflow to 0xFFFFFFFF — a ~4G-iteration copy that runs off both ends
     * of the caller's buffer. POSIX lets readlink reject bufsiz <= 0. */
    if (bufsiz == 0)
        return -EINVAL;

    uint32_t tlen = inode.i_size;
    if (tlen == 0)
        return 0;
    if (tlen >= bufsiz)
        tlen = bufsiz - 1;

    if (inode.i_size <= 60) {
        /* Fast symlink — target stored in i_block[] */
        uint8_t *src = (uint8_t *)inode.i_block;
        uint32_t i;
        for (i = 0; i < tlen; i++)
            buf[i] = (char)src[i];
        buf[tlen] = '\0';
        return (int)tlen;
    }

    /* Slow symlink — target in first data block */
    uint32_t blk = inode.i_block[0];
    if (blk == 0)
        return -EIO;
    uint8_t *data = cache_get_slot(blk);
    if (!data)
        return -EIO;

    /* Defensive: a slow symlink lives in ONE data block, so its target can't
     * exceed the block size. Without this, a crafted inode with i_size and a
     * caller bufsiz both > s_block_size would read past the 4096-byte cache
     * slot. (Current callers clamp bufsiz to 256, so latent — but this is a
     * public API.) */
    if (tlen > s_block_size - 1)
        tlen = s_block_size - 1;

    uint32_t i;
    for (i = 0; i < tlen; i++)
        buf[i] = (char)data[i];
    buf[tlen] = '\0';
    return (int)tlen;
}

/* ------------------------------------------------------------------ */
/* ext2_open_ex — path walk with symlink following                     */
/* ------------------------------------------------------------------ */

/* Core resolution walk. If `touched` is non-NULL, it is set to 1 whenever the
 * resolution passes through (or ends at) a protected tree inode (/apps,
 * /etc/aegis, /bin, /sbin) — symlink- and ".."-safe, and set even when the
 * final component doesn't resolve (e.g. an O_CREAT target), so callers can gate
 * creates too. */
static int ext2_walk_impl(uint32_t start_ino, uint32_t root_ino,
                          const char *path, uint32_t *inode_out,
                          int follow_final, int *touched)
{
    if (!s_mounted)
        return -ENODEV;

    char resolved[512];
    uint32_t depth = 0;
    uint32_t plen, i;
    uint32_t walk_start = start_ino;

    /* Copy path into resolved buffer */
    plen = 0;
    while (path[plen] != '\0' && plen < 510)
        plen++;
    if (path[plen] != '\0')
        return -ENAMETOOLONG;
    for (i = 0; i < plen; i++)
        resolved[i] = path[i];
    resolved[plen] = '\0';

restart_walk:
    {
        const char *p = resolved;
        uint32_t current_ino = walk_start;

        /* skip leading slashes */
        while (*p == '/')
            p++;

        /* Root dir itself */
        if (*p == '\0') {
            *inode_out = current_ino;
            return 0;
        }

        /* Every entry to this walk holds ext2_lock. Keep the just-read
         * child as the next directory, including for the DAC check.
         * A symlink restart always reloads the correct starting inode. */
        ext2_inode_t node;
        if (ext2_read_inode_impl(current_ino, &node) < 0)
            return -EIO;
        while (*p != '\0') {
            /* Start of this component within `resolved` — the bytes before it
             * are the directory the component lives in, which is what a
             * RELATIVE symlink target must be resolved against. */
            const char *comp_begin = p;
            /* Compare the bounded slice in place. The resolved path
             * stays unchanged until a symlink restarts the walk. */
            while (*p != '\0' && *p != '/') p++;
            uint32_t clen = (uint32_t)(p - comp_begin);
            if (clen > 255) return -ENAMETOOLONG;

            /* Skip trailing slashes */
            while (*p == '/')
                p++;

            int is_final = (*p == '\0');

            aegis_task_t *task = sched_current();
            if (task && task->is_user) {
                aegis_process_t *proc = current_proc();
                int perm = inode_perm(&node, (uint16_t)proc->uid, (uint16_t)proc->gid, 1);
                if (perm) return perm;
            }

            /* ".." is normally a real ext2 entry. For an inode-rooted walk,
             * however, following it at the capability root would escape the
             * authority represented by the dirfd, so fail closed there.
             * Filesystem-root walks retain the usual clamp-at-/ behavior.
             *
             * It used to be clamped to
             * EXT2_ROOT_INODE, which silently disagreed with the lexical
             * canonicalizer the VFS confinement check uses (that one pops a
             * single component), so the path that was approved and the path
             * that was walked could differ and confinement was escapable —
             * see resolve_path() in sys_meta.c. ".." is a real directory
             * entry in ext2, so the ordinary lookup below resolves it
             * correctly, and in the root directory it points at root itself,
             * which preserves the old "cannot climb above /" behaviour.
             * Syscall paths are canonicalized at the boundary now, so a ".."
             * should not reach here at all; this just makes it harmless if
             * one does. */
            if (clen == 2 && comp_begin[0] == '.' && comp_begin[1] == '.' &&
                current_ino == root_ino) {
                if (root_ino != EXT2_ROOT_INODE)
                    return -EACCES;
                continue;
            }

            /* Must be a directory */
            if ((node.i_mode & EXT2_S_IFMT) != EXT2_S_IFDIR)
                return -ENOTDIR;
            if (!node.i_size || node.i_size % s_block_size)
                return -EIO;

            /* Search directory entries for component */
            int found = 0;
            uint32_t child_ino = 0;
            uint32_t pos = 0;

            while (pos < node.i_size) {
                uint32_t file_block = pos / s_block_size;
                uint32_t blk = ext2_block_num_impl(&node, file_block, (int *)0);
                if (blk == 0)
                    return -EIO;
                uint8_t *data = cache_get_slot(blk);
                if (!data)
                    return -EIO;
                uint32_t block_pos = pos % s_block_size;
                /* +8 <= : the dirent header (inode/rec_len/name_len/file_type)
                 * is 8 bytes; a tail of <8 bytes must not be dereferenced or
                 * reading de->rec_len/name_len runs past the 4096-byte cache
                 * slot into adjacent kernel memory on a crafted/corrupt image.
                 * Matches the guard in ext2_readdir (this walk path missed it). */
                while (block_pos + 8 <= s_block_size) {
                    ext2_dirent_t *de =
                        (ext2_dirent_t *)(data + block_pos);
                    if (de->rec_len < 8 || (de->rec_len & 3) ||
                        block_pos + de->rec_len > s_block_size)
                        return -EIO;
                    if (de->inode == 0) {
                        block_pos += de->rec_len;
                        pos += de->rec_len;
                        continue;
                    }
                    /* name_len must fit inside the record (rec_len already
                     * validated >= 8 above, so rec_len - 8 can't underflow).
                     * Malformed records cannot establish that a name is absent:
                     * first-boot authority depends on a trustworthy ENOENT. */
                    if ((uint32_t)de->name_len + 8u > (uint32_t)de->rec_len ||
                        de->inode > s_sb.s_inodes_count)
                        return -EIO;
                    if (de->name_len == (uint8_t)clen) {
                        uint32_t k;
                        int match = 1;
                        for (k = 0; k < clen; k++) {
                            if (de->name[k] != comp_begin[k]) {
                                match = 0;
                                break;
                            }
                        }
                        if (match) {
                            child_ino = de->inode;
                            found = 1;
                            break;
                        }
                    }
                    block_pos += de->rec_len;
                    pos += de->rec_len;
                }
                if (found)
                    break;
                if (!found) {
                    uint32_t block_end = (file_block + 1) * s_block_size;
                    if (pos != block_end)
                        return -EIO;
                }
            }

            if (!found)
                return -ENOENT;

            /* Flag if this resolved component is a protected-tree root. Covers
             * intermediate dirs (so /apps/<id>/file flags on "apps") and the
             * final component (so renaming/chmod'ing /apps itself flags). */
            if (touched && child_ino != 0 &&
                (child_ino == s_apps_ino || child_ino == s_etc_aegis_ino ||
                 child_ino == s_bin_ino  || child_ino == s_sbin_ino ||
                 child_ino == s_lib_ino ||
                 ext2_ino_is_anchor(child_ino)))
                *touched = 1;

            /* Check if resolved inode is a symlink */
            if (ext2_read_inode_impl(child_ino, &node) < 0)
                return -EIO;

            if ((node.i_mode & EXT2_S_IFMT) == EXT2_S_IFLNK) {
                /* Final component and no-follow requested: return the symlink inode */
                if (is_final && !follow_final) {
                    *inode_out = child_ino;
                    return 0;
                }

                /* Follow the symlink */
                depth++;
                if (depth > SYMLINK_MAX_DEPTH)
                    return -ELOOP;

                char target[256];
                if (node.i_size >= sizeof(target))
                    return -ENAMETOOLONG;
                int tlen = ext2_read_symlink_target_impl(child_ino, target, sizeof(target));
                if (tlen < 0)
                    return tlen;
                if (tlen == 0)
                    return -EIO;

                /* Build new path: [link's dir +] target + "/" + remaining.
                 *
                 * A target that does not start with '/' is relative to the
                 * directory holding the LINK, not to the filesystem root. This
                 * used to drop the prefix and restart the walk from root, so
                 * "/bin/sh -> busybox" loaded /busybox. That is not just wrong,
                 * it is an escalation: an ordinary session can create entries in
                 * / (the ancestor guard blocks rename/unlink of root, not
                 * creates in it) and ext2_path_under_protected("/busybox") is
                 * false — so an unprivileged process could plant the target
                 * while cap_policy_lookup still handed it /bin's trusted-path
                 * capabilities. The shipped rootfs happens to have no symlinks
                 * under /bin,/sbin,/apps,/lib, so nothing was live; the resolver
                 * bug was unconditional. */
                char newpath[512];
                uint32_t np = 0;
                uint32_t ti;
                uint32_t remaining = 0;
                while (p[remaining]) remaining++;
                uint32_t prefix = target[0] != '/'
                                ? (uint32_t)(comp_begin - resolved) : 0;
                if (target[0] != '/' && !prefix) prefix = 1;
                if (prefix + (uint32_t)tlen + remaining + (remaining != 0) > 510)
                    return -ENAMETOOLONG;

                if (target[0] != '/') {
                    uint32_t plen_pfx = (uint32_t)(comp_begin - resolved);
                    for (ti = 0; ti < plen_pfx && np < 510; ti++)
                        newpath[np++] = resolved[ti];
                    /* comp_begin points just past a '/' except at the very
                     * start of the path, where the prefix is empty. */
                    if (np == 0 && np < 510)
                        newpath[np++] = '/';
                }

                for (ti = 0; ti < (uint32_t)tlen && np < 510; ti++)
                    newpath[np++] = target[ti];

                /* Append remaining path if any */
                if (*p != '\0') {
                    if (np < 510)
                        newpath[np++] = '/';
                    while (*p != '\0' && np < 510)
                        newpath[np++] = *p++;
                }
                newpath[np] = '\0';

                /* Copy newpath into resolved */
                for (i = 0; i < np; i++)
                    resolved[i] = newpath[i];
                resolved[np] = '\0';

                /* Absolute links are interpreted relative to the confined
                 * root (openat2 RESOLVE_IN_ROOT semantics), never filesystem
                 * root. Relative links restart from the original dirfd and
                 * retain their textual directory prefix. */
                if (target[0] == '/')
                    walk_start = root_ino;

                goto restart_walk;
            }

            current_ino = child_ino;
        }

        *inode_out = current_ino;
        return 0;
    }
}

int ext2_open_ex(const char *path, uint32_t *inode_out, int follow_final)
{
    return ext2_walk(path, inode_out, follow_final, (int *)0);
}

/* Namespace lock held. A retained descendant may have been moved out of its
 * delegated tree; its current ancestry must still lead to the original root. */
static int ext2_descends_from(uint32_t ino, uint32_t root)
{
    for (uint32_t depth = 0; depth < 512; depth++) {
        if (ino == root) return 1;
        ext2_inode_t dir;
        if (ext2_read_inode(ino, &dir) != 0 ||
            (dir.i_mode & EXT2_S_IFMT) != EXT2_S_IFDIR)
            return 0;
        uint32_t parent = 0;
        /* Bound the walk with ext2_dir_size, never the raw on-disk i_size: a
         * crafted directory with i_size above 0xFFFFF000 lets this 32-bit pos
         * counter wrap to 0 and restart the scan forever (under ext2_lock, so
         * it wedges the whole filesystem).  ext2_dir_size caps at
         * ext2_dir_size() <= 0xFFFFFFFF - s_block_size, and rec_len is
         * checked against the block size below, so pos + rec_len cannot wrap. */
        for (uint32_t pos = 0; pos < ext2_dir_size(&dir) && !parent;) {
            uint32_t blk = ext2_block_num(&dir, pos / s_block_size);
            uint8_t *data = blk ? cache_get_slot(blk) : 0;
            if (!data) return 0;
            uint32_t bp = pos % s_block_size;
            if (bp + 8 > s_block_size) return 0;
            ext2_dirent_t *de = (ext2_dirent_t *)(data + bp);
            if (de->rec_len < 8 || bp + de->rec_len > s_block_size)
                return 0;
            if (de->name_len == 2 && de->rec_len >= 10 &&
                de->name[0] == '.' && de->name[1] == '.')
                parent = de->inode;
            pos += de->rec_len;
        }
        if (!parent || parent == ino) return 0;
        ino = parent;
    }
    return 0;
}

int ext2_openat_protected(uint32_t start_ino, uint32_t root_ino,
                          const char *path, uint32_t *inode_out,
                          int *is_protected)
{
    if (!path || path[0] == '/') return -EINVAL;
    irqflags_t fl = ext2_lock_acquire();
    if (!ext2_is_dir(start_ino) || !ext2_is_dir(root_ino) ||
        !ext2_descends_from(start_ino, root_ino)) {
        ext2_lock_release(fl);
        return -EACCES;
    }
    int touched = *is_protected;
    int rc = ext2_walk_impl(start_ino, root_ino, path, inode_out, 1, &touched);
    if (rc >= 0)
        *is_protected = touched;
    ext2_lock_release(fl);
    return rc;
}

int ext2_path_under_protected(const char *path)
{
    if (!s_mounted || (s_apps_ino == 0 && s_etc_aegis_ino == 0 &&
                       s_bin_ino == 0 && s_sbin_ino == 0 && s_lib_ino == 0 &&
                       s_anchor_count == 0))
        return 0;
    uint32_t ino = 0;
    int touched = 0;
    /* follow_final=1: a final symlink pointing into a protected tree is
     * treated as protected, matching what the real (symlink-following) open
     * would write. We ignore the return value — `touched` is set even if the
     * final component doesn't exist (O_CREAT) or resolution fails late. */
    ext2_walk(path, &ino, 1, &touched);
    return touched;
}

/* Re-read /etc/aegis/anchors and record each listed dir's inode into the dynamic
 * anchor set (s_anchor_ino). One absolute path per line; blank/relative lines are
 * ignored. Idempotent and additive — an anchor never un-registers without a
 * reboot (uninstall-time removal is future work; a stale anchor only over-protects
 * a path the package owns anyway). Called OUTSIDE the mount lock: it opens a file
 * (which re-enters ext2 read) and calls ext2_open_ex (which takes the lock), then
 * publishes results under a brief lock. Safe when the file is absent (no anchors).
 *
 * Pairs with cap_policy_load()'s reading of the same file: sys_install_commit()
 * calls both so the path-trust set and the inode-protect set stay identical. */
void
ext2_anchors_reload(void)
{
    vfs_file_t f;
    char buf[1024];
    uint64_t fsize;
    int n = 0;
    int i;

    if (vfs_open("/etc/aegis/anchors", 0, 0, &f) != 0)
        return;
    fsize = f.size;
    if (fsize > sizeof(buf) - 1)
        fsize = sizeof(buf) - 1;
    if (f.ops->read)
        n = f.ops->read(f.priv, buf, 0, fsize);
    if (f.ops->close)
        f.ops->close(f.priv);
    if (n <= 0)
        return;
    buf[n] = '\0';

    i = 0;
    while (i < n) {
        int start, end, len;
        /* skip leading whitespace / blank lines */
        while (i < n && (buf[i] == ' ' || buf[i] == '\t' ||
                         buf[i] == '\r' || buf[i] == '\n'))
            i++;
        start = i;
        while (i < n && buf[i] != '\n' && buf[i] != '\r')
            i++;
        end = i;
        while (end > start && (buf[end - 1] == ' ' || buf[end - 1] == '\t'))
            end--;
        len = end - start;
        if (len > 0 && len < 128 && buf[start] == '/') {
            char path[128];
            uint32_t ino = 0;
            int k;
            for (k = 0; k < len; k++)
                path[k] = buf[start + k];
            path[len] = '\0';
            if (ext2_open_ex(path, &ino, 1) == 0 && ino != 0) {
                irqflags_t fl = ext2_lock_acquire();
                if (!ext2_ino_is_anchor(ino) && s_anchor_count < EXT2_ANCHOR_MAX)
                    s_anchor_ino[s_anchor_count++] = ino;
                ext2_lock_release(fl);
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* ext2_open — thin wrapper around ext2_open_ex (follow all symlinks)  */
/* ------------------------------------------------------------------ */

int ext2_open(const char *path, uint32_t *inode_out)
{
    return ext2_open_ex(path, inode_out, 1);
}

/* ext2_open_protected — resolve `path` and, atomically with the resolve, report
 * whether it lands under an install-protected tree (/bin, /sbin, /apps,
 * /etc/aegis, or a registered anchor). Both the walk that resolves the inode and
 * the walk that classifies the tree run under ONE continuous ext2_lock hold, so
 * an SMP symlink-swap between "is it protected?" and "open it for write" cannot
 * substitute a different target — every mutator (rename/unlink/create/symlink)
 * takes ext2_lock, so it blocks for the duration. This is the atomic replacement
 * for the old check-then-open split (sys_open's cap_path_is_protected pre-check
 * plus a separate vfs_open_ex resolve), which was a genuine TOCTOU on SMP.
 * Returns ext2_open's rc; *protected is set to 0/1 only when rc >= 0. */
int ext2_open_protected(const char *path, uint32_t *inode_out, int *is_protected)
{
    irqflags_t fl = ext2_lock_acquire();
    int rc = ext2_open(path, inode_out);
    *is_protected = (rc >= 0) ? ext2_path_under_protected(path) : 0;
    ext2_lock_release(fl);
    return rc;
}

/* ------------------------------------------------------------------ */
/* ext2_symlink — create a symbolic link                               */
/* ------------------------------------------------------------------ */

static int root_symlink(const char *linkpath, const char *target, int has_install)
{
    if (!s_mounted)
        return -1;
    irqflags_t fl = ext2_lock_acquire();

    if (!has_install && ext2_path_under_protected(linkpath)) {
        ext2_lock_release(fl);
        return -EPERM;
    }

    uint32_t parent_ino;
    const char *basename;
    int pr = ext2_lookup_parent(linkpath, &parent_ino, &basename);
    if (pr != 0) {
        ext2_lock_release(fl);
        return pr;
    }
    if (ext2_caller_perm(parent_ino, 3) != 0) {
        ext2_lock_release(fl);
        return -EACCES;
    }

    /* Reject an existing name with EEXIST (POSIX symlink()).  Without this,
     * ext2_dir_add_entry below would append a SECOND dirent with the same name
     * (duplicate entry) and the freshly-allocated symlink inode (plus its data
     * block for a slow symlink) would leak.  ext2_open_ex takes no ext2_lock
     * (recursive lock anyway), so calling it here is deadlock-free.  Use
     * follow_final=0 so an existing symlink at linkpath is itself detected. */
    {
        uint32_t existing;
        if (ext2_open_ex(linkpath, &existing, 0) == 0) {
            ext2_lock_release(fl);
            return -EEXIST;
        }
    }

    /* Measure target length */
    uint32_t tlen = 0;
    while (target[tlen] != '\0')
        tlen++;

    /* A slow symlink (tlen > 60) stores its target inline in ONE data block, so
     * the target cannot exceed the block size — the slow-symlink COPY below
     * writes tlen bytes into a cache_get_slot() slot of exactly s_block_size.
     * The READ path already guards this (tlen > s_block_size - 1 is clamped);
     * the WRITE path did not, so a target longer than the block overflowed the
     * cache slot. Latent today — the sole caller sys_symlink bounds target to
     * 256 bytes and s_block_size is >= 1024 — but ext2_symlink is a public
     * fs_ops method, so keep the write side symmetric with the read side and
     * fail closed before allocating anything. (Red-team pass, 2026-08-09.) */
    if (tlen > s_block_size - 1) {
        ext2_lock_release(fl);
        return -ENAMETOOLONG;
    }

    uint32_t new_ino = ext2_alloc_inode(0);
    if (new_ino == 0) {
        ext2_lock_release(fl);
        return -1;
    }

    ext2_inode_t inode;
    uint32_t ci;
    for (ci = 0; ci < sizeof(inode); ci++)
        ((uint8_t *)&inode)[ci] = 0;
    inode.i_mode = EXT2_S_IFLNK | 0777;
    inode.i_size = tlen;
    inode.i_links_count = 1;

    if (tlen <= 60) {
        /* Fast symlink — target stored directly in i_block[] */
        uint8_t *dst = (uint8_t *)inode.i_block;
        for (ci = 0; ci < tlen; ci++)
            dst[ci] = (uint8_t)target[ci];
    } else {
        /* Slow symlink — allocate data block */
        uint32_t blk = ext2_alloc_block(0);
        if (blk == 0) {
            ext2_lock_release(fl);
            return -1;
        }
        inode.i_block[0] = blk;
        inode.i_blocks = s_block_size / 512;

        uint8_t *data = cache_get_slot(blk);
        if (!data) {
            ext2_lock_release(fl);
            return -1;
        }
        /* Zero the block first */
        for (ci = 0; ci < s_block_size; ci++)
            data[ci] = 0;
        /* Copy target */
        for (ci = 0; ci < tlen; ci++)
            data[ci] = (uint8_t)target[ci];
        cache_mark_dirty(blk);
    }

    if (sched_current() && sched_current()->is_user) {
        inode.i_uid = (uint16_t)current_proc()->uid;
        inode.i_gid = (uint16_t)current_proc()->gid;
    }
    inode.i_generation = ext2_next_gen();   /* secfix M2: unique per allocation */
    ext2_write_inode(new_ino, &inode);
    int r = ext2_dir_add_entry(parent_ino, new_ino, basename, EXT2_FT_SYMLINK);
    ext2_lock_release(fl);
    return r;
}

/* ------------------------------------------------------------------ */
/* ext2_link — create a hard link (newpath → same inode as oldpath)    */
/* Adds a dirent for the existing inode and bumps i_links_count. The    */
/* unlink path already only frees the inode when links_count hits 0.    */
/* ------------------------------------------------------------------ */

static int root_link(const char *oldpath, const char *newpath, int has_install)
{
    if (!s_mounted)
        return -1;
    irqflags_t fl = ext2_lock_acquire();

    if (!has_install && (ext2_path_under_protected(oldpath) ||
                         ext2_path_under_protected(newpath))) {
        ext2_lock_release(fl);
        return -EPERM;
    }

    uint32_t old_ino;
    if (ext2_open_ex(oldpath, &old_ino, 1) != 0) {
        ext2_lock_release(fl);
        return -ENOENT;
    }

    ext2_inode_t inode;
    if (ext2_read_inode(old_ino, &inode) < 0) {
        ext2_lock_release(fl);
        return -EIO;
    }
    /* POSIX: hard links to directories are not permitted. */
    if ((inode.i_mode & EXT2_S_IFMT) == EXT2_S_IFDIR) {
        ext2_lock_release(fl);
        return -EPERM;
    }

    uint32_t parent_ino;
    const char *basename;
    int pr = ext2_lookup_parent(newpath, &parent_ino, &basename);
    if (pr != 0) {
        ext2_lock_release(fl);
        return pr == -ENOTDIR ? pr : -ENOENT;
    }
    if (ext2_caller_perm(parent_ino, 3) != 0) {
        ext2_lock_release(fl);
        return -EACCES;
    }
    {
        uint32_t existing;
        if (ext2_open_ex(newpath, &existing, 0) == 0) {
            ext2_lock_release(fl);
            return -EEXIST;
        }
    }

    uint8_t ft = ((inode.i_mode & EXT2_S_IFMT) == EXT2_S_IFLNK)
                     ? EXT2_FT_SYMLINK : EXT2_FT_REG_FILE;
    int r = ext2_dir_add_entry(parent_ino, old_ino, basename, ft);
    if (r == 0) {
        inode.i_links_count++;
        inode.i_ctime = ext2_now();
        ext2_write_inode(old_ino, &inode);
    }
    ext2_lock_release(fl);
    return r;
}

/* ------------------------------------------------------------------ */
/* ext2_readlink — read symlink target by path (no-follow final)       */
/* ------------------------------------------------------------------ */

int ext2_readlink(const char *path, char *buf, uint32_t bufsiz)
{
    if (!s_mounted)
        return -1;
    irqflags_t fl = ext2_lock_acquire();

    uint32_t ino;
    if (ext2_open_ex(path, &ino, 0) != 0) {
        ext2_lock_release(fl);
        return -1;
    }

    int r = ext2_read_symlink_target(ino, buf, bufsiz);
    ext2_lock_release(fl);
    return r;
}

/* ------------------------------------------------------------------ */
/* ext2_chmod — change permission bits                                 */
/* ------------------------------------------------------------------ */

int ext2_chmod(const char *path, uint16_t mode, int has_install)
{
    if (!s_mounted)
        return -1;
    irqflags_t fl = ext2_lock_acquire();

    if (!has_install && ext2_path_under_protected(path)) {
        ext2_lock_release(fl);
        return -EPERM;
    }

    uint32_t ino;
    if (ext2_open_ex(path, &ino, 1) != 0) {
        ext2_lock_release(fl);
        return -1;
    }

    ext2_inode_t inode;
    if (ext2_read_inode(ino, &inode) < 0) {
        ext2_lock_release(fl);
        return -EIO;
    }

    /* Preserve type bits (upper 4), replace permission bits (lower 12) */
    inode.i_mode = (inode.i_mode & EXT2_S_IFMT) | (mode & 0x0FFF);
    int rc=ext2_write_inode(ino, &inode);
    ext2_lock_release(fl);
    return rc;
}

/* ------------------------------------------------------------------ */
/* ext2_chown — change owner and/or group                              */
/* ------------------------------------------------------------------ */

int ext2_chown(const char *path, uint16_t uid, uint16_t gid, int follow, int has_install)
{
    if (!s_mounted)
        return -1;
    irqflags_t fl = ext2_lock_acquire();

    if (!has_install && ext2_path_under_protected(path)) {
        ext2_lock_release(fl);
        return -EPERM;
    }

    uint32_t ino;
    if (ext2_open_ex(path, &ino, follow) != 0) {
        ext2_lock_release(fl);
        return -1;
    }

    ext2_inode_t inode;
    if (ext2_read_inode(ino, &inode) < 0) {
        ext2_lock_release(fl);
        return -EIO;
    }

    inode.i_uid = uid;
    inode.i_gid = gid;
    int rc=ext2_write_inode(ino, &inode);
    ext2_lock_release(fl);
    return rc;
}

/* ------------------------------------------------------------------ */
/* ext2_utimes — set access/modification times (for utimensat/utimes)  */
/* atime/mtime are epoch seconds; EXT2_UTIME_KEEP leaves that field.    */
/* ctime is always bumped to now (the inode metadata just changed).     */
/* ------------------------------------------------------------------ */

int ext2_utimes(const char *path, uint32_t atime, uint32_t mtime, int follow, int has_install)
{
    if (!s_mounted)
        return -1;
    irqflags_t fl = ext2_lock_acquire();

    if (!has_install && ext2_path_under_protected(path)) {
        ext2_lock_release(fl);
        return -EPERM;
    }

    uint32_t ino;
    if (ext2_open_ex(path, &ino, follow) != 0) {
        ext2_lock_release(fl);
        return -1;
    }

    ext2_inode_t inode;
    if (ext2_read_inode(ino, &inode) < 0) {
        ext2_lock_release(fl);
        return -EIO;
    }

    if (atime != EXT2_UTIME_KEEP) inode.i_atime = atime;
    if (mtime != EXT2_UTIME_KEEP) inode.i_mtime = mtime;
    inode.i_ctime = ext2_now();
    int rc=ext2_write_inode(ino, &inode);
    ext2_lock_release(fl);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Block and inode allocation                                          */
/* ------------------------------------------------------------------ */

/* ext2_free_block — clear blk's bit in its group block bitmap and bump the
 * free-block counters.  No-op for blk 0 (sparse / unallocated).  Caller holds
 * ext2_lock.  Centralizes what ext2_unlink / ext2_rmdir used to open-code so
 * the indirect-block walk (ext2_free_inode_blocks) can reuse it. */
int ext2_free_block(ext2_volume_t *v, uint32_t blk)
{
    if (!blk) return 0;
    if (blk >= v->sb.s_blocks_count || !v->sb.s_blocks_per_group) return -EIO;
    uint32_t grp = (blk - v->sb.s_first_data_block) / v->sb.s_blocks_per_group;
    if (grp >= v->groups)
        return -EIO;
    if (v->extents && (v->descs[grp].bg_pad & EXT_BG_BLOCK_UNINIT)) return -EIO;
    uint8_t *bitmap = ext2_volume_block(v, v->descs[grp].bg_block_bitmap);
    if (!bitmap)
        return -EIO;
    uint32_t bit = (blk - v->sb.s_first_data_block) % v->sb.s_blocks_per_group;
    if (!(bitmap[bit / 8] & (1u << (bit % 8)))) return -EIO;
    bitmap[bit / 8] &= (uint8_t)~(1u << (bit % 8));
    ext2_volume_dirty(v, v->descs[grp].bg_block_bitmap);
    v->descs[grp].bg_free_blocks_count++;
    ext2_group_changed(v, grp);
    v->sb.s_free_blocks_count++;
    return 0;
}

/* Postorder, depth <= 3. Never keep a cache pointer over a recursive call;
 * even the bitmap update alone can evict the parent block. */
static int ext2_free_tree(ext2_volume_t *v, uint32_t blk, unsigned depth)
{
    if (!blk) return 0;
    if (depth) {
        for (uint32_t i = 0; i < v->block_size / 4; i++) {
            uint8_t *p = ext2_volume_block(v, blk);
            uint32_t child;
            if (!p) return -EIO;
            __builtin_memcpy(&child, p + 4*i, 4);
            if (child && ext2_free_tree(v, child, depth - 1)) return -EIO;
        }
    }
    return ext2_free_block(v, blk);
}

/* Detach first: on an I/O failure leaking blocks for offline checking is
 * preferable to leaving live pointers to blocks that can be reallocated. */
int ext2_volume_truncate(ext2_volume_t *v, uint32_t ino, ext2_inode_t *inode)
{
    uint32_t roots[15];
    if (v->extents) {
        int rc=ext4_free_extents(v,ino,inode);
        if (rc) return rc;
    }
    __builtin_memcpy(roots, inode->i_block, sizeof(roots));
    __builtin_memset(inode->i_block, 0, sizeof(roots));
    if (v->extents) {
        inode->i_block[0]=0xf30a;
        inode->i_block[1]=4;
    }
    if ((inode->i_mode & EXT2_S_IFMT) == EXT2_S_IFREG)
        inode->i_dir_acl = 0;
    inode->i_size = 0;
    inode->i_blocks = inode->i_file_acl ? v->block_size / 512 : 0;
    inode->i_mtime = inode->i_ctime = ext2_now();
    if (ext2_volume_store(v, ino, inode)) return -EIO;
    if (v->extents) return 0;
    for (unsigned i = 0; i < 15; i++) {
        if (ext2_free_tree(v, roots[i], i < 12 ? 0 : i - 11)) {
            if (!(v->sb.s_feature_compat & EXT_HAS_JOURNAL))
                ext2_volume_state(v, v->sb.s_state | EXT2_ERROR_FS);
            return -EIO;
        }
    }
    return 0;
}

/* Reclaim only after the last name AND open description are gone.
 * Caller holds the recursive namespace lock (including close and allocation). */
void ext2_reclaim_unlinked(uint32_t ino)
{
    /* Most closes are for still-linked files. Check the link count before
     * scanning all open descriptions, also on non-journaled volumes. */
    ext2_inode_t in;
    if (ext2_volume_inode(&ext2_root,ino,&in)) {
        if (ext2_root.journal && root_tx_depth) root_tx_error=-EIO;
        return;
    }
    if (in.i_links_count) return;
    if (!ext2_root.journal) {
        if (!ext2_pool_has_inode(ino)) ext2_volume_reclaim(&ext2_root,ino);
        return;
    }
    if (root_tx_depth) {
        int rc=ext2_pool_has_inode(ino) ? journal_orphan(ext2_root.journal,ino,&in)
                                       : ext2_volume_reclaim(&ext2_root,ino);
        if (rc) root_tx_error=rc;
    } else if (!ext2_pool_has_inode(ino) && ext2_root.orphan) {
        irqflags_t fl=ext2_lock_acquire();
        if (root_begin()) { ext2_lock_release(fl); return; }
        int rc=root_finish(fl,journal_reclaim(ext2_root.journal,ino));
        if (rc) printk("[EXT3] orphan retained for offline recovery: %u\n",ino);
    }
}

int ext2_volume_reclaim(ext2_volume_t *v, uint32_t ino)
{
    ext2_inode_t inode;
    if (ext2_volume_inode(v, ino, &inode)) return -EIO;
    if (inode.i_links_count || inode.i_dtime) return 0;
    if ((inode.i_mode & EXT2_S_IFMT) == EXT2_S_IFLNK && inode.i_blocks == 0)
        __builtin_memset(inode.i_block, 0, sizeof(inode.i_block));
    else if (ext2_volume_truncate(v, ino, &inode))
        return -EIO;
    uint32_t grp = (ino - 1) / v->sb.s_inodes_per_group;
    if (grp >= v->groups) return -EIO;
    ext2_bgd_t *d = &v->descs[grp];
    uint8_t *bitmap = ext2_volume_block(v, d->bg_inode_bitmap);
    if (!bitmap) return -EIO;
    uint32_t bit = (ino - 1) % v->sb.s_inodes_per_group;
    if (!(bitmap[bit / 8] & (1u << (bit % 8)))) return -EIO;
    bitmap[bit / 8] &= (uint8_t)~(1u << (bit % 8));
    ext2_volume_dirty(v, d->bg_inode_bitmap);
    d->bg_free_inodes_count++;
    ext2_group_changed(v, grp);
    v->sb.s_free_inodes_count++;
    if ((inode.i_mode & EXT2_S_IFMT) == EXT2_S_IFDIR && d->bg_used_dirs_count)
        d->bg_used_dirs_count--;
    inode.i_size = inode.i_blocks = 0;
    /* On an unclean filesystem e2fsck interprets small nonzero dtime
     * values as links in the orphan list. This inode is already free.
     * If the clock isn't set yet, prefer the last filesystem write time,
     * or a nonzero marker outside the inode range for a fresh image. */
    inode.i_dtime = ext2_now();
    if (inode.i_dtime <= v->sb.s_inodes_count)
        inode.i_dtime = v->sb.s_wtime > v->sb.s_inodes_count
                      ? v->sb.s_wtime : v->sb.s_inodes_count + 1;
    return ext2_volume_store(v, ino, &inode);
}

/* ext2_alloc_block — scan block bitmaps for a free bit.
 * preferred_group: start scanning from this group (locality hint).
 * Returns allocated block number, or 0 on failure. */
uint32_t volume_alloc_block(ext2_volume_t *v, uint32_t preferred_group)
{
    uint32_t g, i;
    for (g = 0; g < v->groups; g++) {
        uint32_t grp = (g + preferred_group) % v->groups;
        ext2_bgd_t *d = &v->descs[grp];
        if (!d->bg_free_blocks_count) continue;
        if (v->extents && (d->bg_pad & EXT_BG_BLOCK_UNINIT) && ext4_init_bitmap(v,grp,0)) {
            v->write_error = 1;
            return 0;
        }
        uint8_t *bitmap = ext2_volume_block(v, d->bg_block_bitmap);
        if (!bitmap)
            continue;
        uint32_t first = v->sb.s_first_data_block + grp * v->sb.s_blocks_per_group;
        uint32_t blocks_in_group = v->sb.s_blocks_count - first;
        /* A group's block count can never exceed blocks_per_group (one
         * bitmap's worth of bits), so keep a defensive clamp even though mount
         * now rejects filesystems beyond EXT2_MAX_GROUPS. */
        if (blocks_in_group > v->sb.s_blocks_per_group)
            blocks_in_group = v->sb.s_blocks_per_group;
        if (blocks_in_group > 8u * v->block_size)
            blocks_in_group = 8u * v->block_size;
        /* Resume from the per-group hint; wrap once to cover [0, hint) so a
         * freed low bit is still found (correctness) — amortized O(1) for the
         * common sequential-allocation case. */
        uint32_t hint = v->block_hint[grp];
        if (hint >= blocks_in_group)
            hint = 0;
        uint32_t scanned;
        for (scanned = 0; scanned < blocks_in_group; scanned++) {
            i = hint + scanned;
            if (i >= blocks_in_group)
                i -= blocks_in_group;
            if (!(bitmap[i / 8] & (1u << (i % 8)))) {
                bitmap[i / 8] |= (1u << (i % 8));
                ext2_volume_dirty(v, d->bg_block_bitmap);
                d->bg_free_blocks_count--;
                ext2_group_changed(v, grp);
                v->alloc_group = grp;
                v->sb.s_free_blocks_count--;
                v->block_hint[grp] = i + 1;
                return first + i;
            }
        }
    }
    return 0; /* no free block */
}

/* ext2_alloc_inode — scan inode bitmaps for a free bit.
 * preferred_group: start scanning from this group.
 * Returns allocated inode number (1-based), or 0 on failure. */
static uint32_t volume_alloc_inode(ext2_volume_t *v, uint32_t preferred_group)
{
    uint32_t g, i;
    for (g = 0; g < v->groups; g++) {
        uint32_t grp = (g + preferred_group) % v->groups;
        ext2_bgd_t *d = &v->descs[grp];
        if (!d->bg_free_inodes_count) continue;
        if (v->extents && (d->bg_pad & (EXT_BG_INODE_UNINIT | EXT_BG_BLOCK_UNINIT)) &&
            ext4_init_bitmap(v,grp,1)) {
            v->write_error = 1;
            return 0;
        }
        uint8_t *bitmap = ext2_volume_block(v, d->bg_inode_bitmap);
        if (!bitmap)
            continue;
        uint32_t ipg = v->sb.s_inodes_per_group;
        uint32_t hint = v->inode_hint[grp];
        /* A hint can survive journal rollback. Do not skip uninitialized
         * inode slots when advancing the table's high-water mark. */
        if (hint >= ipg || (v->checksummed && hint > ipg - ext_u16(d->bg_reserved+8)))
            hint = 0;
        uint32_t scanned;
        for (scanned = 0; scanned < ipg; scanned++) {
            i = hint + scanned;
            if (i >= ipg)
                i -= ipg;
            if (!(bitmap[i / 8] & (1u << (i % 8)))) {
                bitmap[i / 8] |= (1u << (i % 8));
                ext2_volume_dirty(v, d->bg_inode_bitmap);
                d->bg_free_inodes_count--;
                if (v->checksummed && ipg-i-1 < ext_u16(d->bg_reserved+8))
                    ext_put16(d->bg_reserved+8,ipg-i-1); /* bg_itable_unused */
                ext2_group_changed(v, grp);
                v->sb.s_free_inodes_count--;
                v->inode_hint[grp] = i + 1;
                return grp * ipg + i + 1; /* 1-based, local to this volume */
            }
        }
    }
    return 0;
}

uint32_t ext2_alloc_block(uint32_t group) { return volume_alloc_block(&ext2_root, group); }
uint32_t ext2_alloc_inode(uint32_t group) { return volume_alloc_inode(&ext2_root, group); }

/* The data-mount adapter has already walked and checked the parent. No
 * lookup through root policy, symlink following or global inode numbering. */
int ext2_volume_create(ext2_volume_t *v, uint32_t parent, const char *name,
                       uint16_t mode, uint16_t uid, uint16_t gid, uint32_t *ino)
{
    int dir = (mode & EXT2_S_IFMT) == EXT2_S_IFDIR;
    ext2_inode_t p;
    if (!v->writable) return -EROFS;
    if (ext2_volume_inode(v, parent, &p)) return -EIO;
    if (dir && p.i_links_count == UINT16_MAX) return -ENOSPC;
    *ino = volume_alloc_inode(v, (parent - 1) / v->sb.s_inodes_per_group);
    if (!*ino) return v->write_error ? -EIO : -ENOSPC;
    ext2_inode_t in = { .i_mode = mode, .i_uid = uid, .i_gid = gid,
                        .i_links_count = dir ? 2 : 1 };
    if (v->extents) {
        in.i_flags=EXT_INODE_EXTENTS;
        in.i_block[0]=0xf30a;
        in.i_block[1]=4;
    }
    in.i_mtime = in.i_ctime = in.i_atime = ext2_now();
    uint32_t group = (*ino - 1) / v->sb.s_inodes_per_group;
    /* Inode reuse must not revive inline attributes from an earlier owner. */
    uint32_t stride = v->sb.s_rev_level ? v->sb.s_inode_size : 128;
    uint32_t off = (*ino - 1) % v->sb.s_inodes_per_group * stride;
    uint32_t block = v->descs[group].bg_inode_table + off / v->block_size;
    uint8_t *table = ext2_volume_block(v, block);
    if (!table) return -EIO;
    __builtin_memset(table + off % v->block_size, 0, stride);
    if (v->extra_isize) ext_put16(table + off % v->block_size + 128,v->extra_isize);
    if (ext2_volume_store(v, *ino, &in)) return -EIO;
    int rc = 0;
    if (dir) {
        v->descs[group].bg_used_dirs_count++;
        rc = ext2_volume_add(v, *ino, *ino, ".", EXT2_FT_DIR);
        if (!rc) rc = ext2_volume_add(v, *ino, parent, "..", EXT2_FT_DIR);
    }
    if (!rc) rc = ext2_volume_add(v, parent, *ino, name,
                                  dir ? EXT2_FT_DIR : EXT2_FT_REG_FILE);
    if (rc) {
        if (ext2_volume_inode(v, *ino, &in)) return -EIO;
        in.i_links_count = 0;
        if (ext2_volume_store(v, *ino, &in) || ext2_volume_reclaim(v, *ino)) return -EIO;
        return rc;
    }
    if (ext2_volume_inode(v, parent, &p)) return -EIO;
    if (dir) p.i_links_count++;
    p.i_mtime = p.i_ctime = ext2_now();
    return ext2_volume_store(v, parent, &p);
}

/* ------------------------------------------------------------------ */
/* Write path                                                          */
/* ------------------------------------------------------------------ */

/* Build a missing branch leaf-first, detached until every block is ready.
 * ENOSPC midway through a sparse write must not extend the file or leak
 * empty indirect blocks. Caller holds ext2_lock. */
int ext2_bmap_alloc(ext2_volume_t *v, uint32_t ino, ext2_inode_t *inode, uint32_t file_block, uint32_t *out)
{
    if (v->extents) return ext4_bmap_alloc(v,ino,inode,file_block,out);
    ext2_branch_t b;
    int rc = ext2_branch(v, inode, file_block, &b);
    if (rc) return rc;
    unsigned next = b.depth + 1;
    uint32_t sectors = (next - b.found) * (v->block_size / 512);
    if (sectors > UINT32_MAX - inode->i_blocks) return -EFBIG;
    while (next > b.found) {
        uint32_t blk = volume_alloc_block(v, v->alloc_group);
        if (!blk) {
            rc = -ENOSPC;
            goto rollback;
        }
        b.block[--next] = blk;
        uint8_t *p = ext2_volume_zero(v, blk);
        if (!p) goto rollback;
        if (next < b.depth)
            __builtin_memcpy(p + 4 * b.path[next+1], &b.block[next+1], 4);
    }
    if (sectors) {
        if (next == 0) {
            inode->i_block[b.path[0]] = b.block[0];
        } else {
            uint32_t parent = b.block[next-1];
            uint8_t *p = ext2_volume_block(v, parent);
            if (!p) goto rollback;
            __builtin_memcpy(p + 4 * b.path[next], &b.block[next], 4);
            ext2_volume_dirty(v, parent);
        }
        inode->i_blocks += sectors;
    }
    *out = b.block[b.depth];
    return 0;
rollback:
    while (next <= b.depth)
        if (ext2_free_block(v, b.block[next++])) rc = -EIO;
    return rc ? rc : -EIO;
}

int ext2_write(uint32_t inode_num, const void *buf,
               uint64_t offset, uint32_t len)
{
    if (!s_mounted) return -EIO;
    irqflags_t fl = ext2_lock_acquire();
    if (root_begin()) { ext2_lock_release(fl); return -EIO; }
    return root_finish(fl,ext2_volume_write(&ext2_root,inode_num,buf,offset,len));
}

int ext2_volume_write(ext2_volume_t *v, uint32_t inode_num, const void *buf,
                      uint64_t offset, uint32_t len)
{
    if (!v->writable) return -EROFS;
    if (!len) return 0;
    uint64_t max_size = ext2_max_file_size(v);
    if (offset > max_size || len > max_size - offset || len > INT32_MAX)
        return -EFBIG;

    ext2_inode_t inode;
    int rc = v == &ext2_root ? ext2_read_inode_impl(inode_num, &inode)
                             : ext2_volume_inode(v, inode_num, &inode);
    if (rc) return -EIO;
    if ((inode.i_mode & EXT2_S_IFMT) != EXT2_S_IFREG) return -EISDIR;

    const uint8_t *src = (const uint8_t *)buf;
    uint32_t bytes_written = 0;
    int64_t orig_size = ext2_volume_size(v, &inode);
    if (orig_size < 0) return -EIO;
    uint32_t bs = v->block_size;
    /* A gap after a previously partial block must read as zero, even if
     * that block was last written by another implementation. */
    if (offset > (uint64_t)orig_size && orig_size % bs) {
        uint32_t tail = ext2_volume_map(v, inode_num, &inode, orig_size / bs, &rc);
        uint8_t *data = tail ? ext2_volume_block(v, tail) : 0;
        if (rc || (tail && !data)) return -EIO;
        if (tail) {
            uint32_t used = orig_size % bs;
            __builtin_memset(data + used, 0, bs - used);
            ext2_volume_dirty(v, tail);
        }
    }

    while (bytes_written < len) {
        uint64_t cur_offset = offset + bytes_written;
        uint32_t file_block = (uint32_t)(cur_offset / bs);
        uint32_t in_block   = (uint32_t)(cur_offset % bs);
        uint32_t can_write  = bs - in_block;
        if (can_write > len - bytes_written)
            can_write = len - bytes_written;

        uint32_t blk;
        rc = ext2_bmap_alloc(v, inode_num, &inode, file_block, &blk);
        /* Allocation exhaustion is an I/O-class failure for the partial-write
         * contract (main's ext2_write maps every alloc failure the same way);
         * ENOSPC from the bitmap scan must not leak out as the write result. */
        if (rc) { rc = -EIO; break; }
        uint8_t *data = ext2_volume_block(v, blk);
        if (!data) {
            rc = -EIO;
            break;
        }
        __builtin_memcpy(data + in_block, src + bytes_written, can_write);
        ext2_volume_dirty(v, blk);
        bytes_written += can_write;
    }

    /* Update inode size.  i_blocks is maintained by ext2_bmap_alloc from the
     * blocks actually allocated (including indirect metadata), not file size:
     * ext2 records 512-byte sectors and sparse files need not match i_size. */
    /* Extent splits may have staged multiple metadata updates. Roll back
     * the entire operation rather than committing a partial tree. */
    if (!bytes_written || (v->extents && rc)) return rc;
    uint64_t end = offset + bytes_written;
    if (end > (uint64_t)orig_size) {
        inode.i_size = (uint32_t)end;
        inode.i_dir_acl = (uint32_t)(end >> 32);
    }
    inode.i_mtime = inode.i_ctime = ext2_now();   /* content changed */
    rc = ext2_volume_store(v, inode_num, &inode);
    return rc ? -EIO : (int)bytes_written;
}

/* ext2_truncate — shrink a regular file to length 0 and free ALL its data
 * blocks.  The O_TRUNC open path used to only set i_size = 0 (in vfs.c), which
 * left every data + indirect + pointer block marked allocated forever — a leak
 * on every `> existing_ext2_file` truncate.  Directories are rejected (callers
 * never truncate a dir; that would orphan its entries). */
int ext2_truncate(uint32_t inode_num)
{
    if (!s_mounted)
        return -1;
    irqflags_t fl = ext2_lock_acquire();

    ext2_inode_t inode;
    if (ext2_read_inode(inode_num, &inode) != 0) {
        ext2_lock_release(fl);
        return -1;
    }
    if ((inode.i_mode & EXT2_S_IFMT) != EXT2_S_IFREG) {
        ext2_lock_release(fl);
        return -1;
    }

    if (root_begin()) { ext2_lock_release(fl); return -EIO; }
    return root_finish(fl,ext2_volume_truncate(&ext2_root,inode_num,&inode));
}

static int root_create(const char *path, uint16_t mode, int has_install)
{
    if (!s_mounted)
        return -1;
    irqflags_t fl = ext2_lock_acquire();

    /* Install-tree TOCTOU gate: check protection under the SAME lock we hold
     * across the create, so a concurrent symlink swap can't move the target
     * under a protected tree between the check and the mutation. */
    if (!has_install && ext2_path_under_protected(path)) {
        ext2_lock_release(fl);
        return -EPERM;
    }

    uint32_t parent_ino;
    const char *basename;
    int pr = ext2_lookup_parent(path, &parent_ino, &basename);
    if (pr != 0) {
        printk("[EXT2] creat: lookup_parent failed for %s\n", path);
        ext2_lock_release(fl);
        return pr;
    }
    if (ext2_caller_perm(parent_ino, 3) != 0) {
        ext2_lock_release(fl);
        return -EACCES;
    }

    /* Reject an existing name BEFORE allocating. Every other creator in this
     * file checks; ext2_create did not, so two concurrent O_CREATs (or a
     * create over an existing file) produced TWO dirents with the same name
     * pointing at different inodes — a lookup then resolves to whichever comes
     * first, and the loser's inode is leaked with no name reachable to free
     * it. */
    {
        uint32_t existing;
        if (ext2_open_ex(path, &existing, 0) == 0) {
            ext2_lock_release(fl);
            return -EEXIST;
        }
    }

    uint32_t new_ino = ext2_alloc_inode(0);
    if (new_ino == 0) {
        printk("[EXT2] creat: alloc_inode failed\n");
        ext2_lock_release(fl);
        return -ENOSPC;
    }

    ext2_inode_t inode;
    uint32_t ci;
    for (ci = 0; ci < sizeof(inode); ci++)
        ((uint8_t *)&inode)[ci] = 0;
    inode.i_mode = EXT2_S_IFREG | (mode & 0x1FFu);
    inode.i_links_count = 1;
    if (sched_current() && sched_current()->is_user) {
        inode.i_uid = (uint16_t)current_proc()->uid;
        inode.i_gid = (uint16_t)current_proc()->gid;
    }
    inode.i_generation = ext2_next_gen();   /* secfix M2: unique per allocation */
    inode.i_atime = inode.i_mtime = inode.i_ctime = ext2_now();
    if (ext2_write_inode(new_ino, &inode)) {
        ext2_lock_release(fl);
        return -EIO;
    }
    int r = ext2_dir_add_entry(parent_ino, new_ino, basename, EXT2_FT_REG_FILE);
    if (r != 0) {
        inode.i_links_count = 0;
        if (!ext2_write_inode(new_ino, &inode)) ext2_reclaim_unlinked(new_ino);
        printk("[EXT2] creat: dir_add_entry failed parent=%u ino=%u\n",
               parent_ino, new_ino);
    }
    ext2_lock_release(fl);
    return r;
}

static int root_unlink(const char *path, int has_install)
{
    if (!s_mounted)
        return -1;
    irqflags_t fl = ext2_lock_acquire();

    if (!has_install && ext2_path_under_protected(path)) {
        ext2_lock_release(fl);
        return -EPERM;
    }

    uint32_t parent_ino;
    const char *basename;
    int pr = ext2_lookup_parent(path, &parent_ino, &basename);
    if (pr != 0) {
        ext2_lock_release(fl);
        return pr;
    }
    if (ext2_caller_perm(parent_ino, 3) != 0) {
        ext2_lock_release(fl);
        return -EACCES;
    }

    /* NO-FOLLOW: unlink() operates on the final component itself, never on
     * what a symlink points at (POSIX). Resolving with follow=1 meant
     * `unlink(link-to-dir)` returned EISDIR — the link could not be removed
     * at all — and `unlink(link-to-file)` would have deleted the TARGET while
     * leaving the dangling link behind. */
    uint32_t ino;
    if (ext2_open_ex(path, &ino, 0) != 0) {
        ext2_lock_release(fl);
        return -1;
    }

    /* Ancestor-guard (round-2): unlinking a protected root / sensitive file /
     * install anchor / ancestor directory of any of those requires INSTALL. */
    if (!has_install && ext2_ino_is_guarded(ino)) {
        ext2_lock_release(fl);
        return -EPERM;
    }

    ext2_inode_t inode;
    if (ext2_read_inode(ino, &inode) != 0) {
        ext2_lock_release(fl);
        return -1;
    }

    /* Directories must go through ext2_rmdir — blindly unlinking one
     * orphans its contents and leaves the parent's link count wrong. */
    if ((inode.i_mode & EXT2_S_IFMT) == EXT2_S_IFDIR) {
        ext2_lock_release(fl);
        return -EISDIR;
    }

    if (inode.i_links_count > 0)
        inode.i_links_count--;

    int r = ext2_dir_remove_entry(parent_ino, basename);
    if (r == 0) {
        ext2_write_inode(ino, &inode);
        ext2_reclaim_unlinked(ino);
    }
    ext2_lock_release(fl);
    return r;
}

static int root_mkdir(const char *path, uint16_t mode, int has_install)
{
    if (!s_mounted)
        return -1;
    irqflags_t fl = ext2_lock_acquire();

    if (!has_install && ext2_path_under_protected(path)) {
        ext2_lock_release(fl);
        return -EPERM;
    }

    uint32_t parent_ino;
    const char *basename;
    int pr = ext2_lookup_parent(path, &parent_ino, &basename);
    if (pr != 0) {
        ext2_lock_release(fl);
        return pr;
    }
    if (ext2_caller_perm(parent_ino, 3) != 0) {
        ext2_lock_release(fl);
        return -EACCES;
    }

    /* Reject an existing name with EEXIST (POSIX). Without this, mkdir of an
     * existing directory would add a duplicate dirent; callers also rely on
     * EEXIST to treat "already there" as success (e.g. the herald tar
     * extractor's mkdir -p over /apps). ext2_open_ex takes no ext2_lock, so
     * calling it while we hold the lock is deadlock-free. */
    {
        uint32_t existing;
        if (ext2_open_ex(path, &existing, 0) == 0) {
            ext2_lock_release(fl);
            return -EEXIST;
        }
    }

    uint32_t blk = ext2_alloc_block(0);
    if (blk == 0) {
        ext2_lock_release(fl);
        return -1;
    }

    uint32_t new_ino = ext2_alloc_inode(0);
    if (new_ino == 0) {
        ext2_free_block(&ext2_root, blk);
        ext2_lock_release(fl);
        return -1;
    }

    ext2_inode_t inode;
    uint32_t ci;
    for (ci = 0; ci < sizeof(inode); ci++)
        ((uint8_t *)&inode)[ci] = 0;
    inode.i_mode = EXT2_S_IFDIR | (mode & 0x1FFu);
    inode.i_links_count = 2; /* "." + parent's ".." */
    inode.i_size = s_block_size;
    inode.i_blocks = s_block_size / 512;
    inode.i_block[0] = blk;
    if (sched_current() && sched_current()->is_user) {
        inode.i_uid = (uint16_t)current_proc()->uid;
        inode.i_gid = (uint16_t)current_proc()->gid;
    }
    inode.i_generation = ext2_next_gen();   /* secfix M2: unique per allocation */
    inode.i_atime = inode.i_mtime = inode.i_ctime = ext2_now();
    ext2_write_inode(new_ino, &inode);

    /* initialise "." and ".." entries in the new block */
    uint8_t *data = cache_get_slot(blk);
    if (!data) {
        ext2_lock_release(fl);
        return -1;
    }
    uint32_t zi;
    for (zi = 0; zi < s_block_size; zi++)
        data[zi] = 0;

    /* "." entry */
    ext2_dirent_t *dot = (ext2_dirent_t *)data;
    dot->inode     = new_ino;
    dot->rec_len   = 12;
    dot->name_len  = 1;
    dot->file_type = EXT2_FT_DIR;
    dot->name[0]   = '.';

    /* ".." entry */
    ext2_dirent_t *dotdot = (ext2_dirent_t *)(data + 12);
    dotdot->inode     = parent_ino;
    dotdot->rec_len   = (uint16_t)(s_block_size - 12);
    dotdot->name_len  = 2;
    dotdot->file_type = EXT2_FT_DIR;
    dotdot->name[0]   = '.';
    dotdot->name[1]   = '.';
    cache_mark_dirty(blk);

    /* increment parent link count for ".." back-reference */
    ext2_inode_t parent;
    if (ext2_read_inode(parent_ino, &parent) == 0) {
        parent.i_links_count++;
        ext2_write_inode(parent_ino, &parent);
    } else if (root_tx_depth) root_tx_error=-EIO;

    /* update block group directory count */
    uint32_t grp = (new_ino - 1) / s_sb.s_inodes_per_group;
    if (grp < s_num_groups) {
        s_bgd[grp].bg_used_dirs_count++;
        ext2_group_changed(&ext2_root, grp);
    }

    int r = ext2_dir_add_entry(parent_ino, new_ino, basename, EXT2_FT_DIR);
    ext2_lock_release(fl);
    return r;
}

/* ext2_rmdir — remove an empty directory.
 * Returns 0 on success, -20 (ENOTDIR) if path is not a directory,
 * -39 (ENOTEMPTY) if it holds anything besides "." and "..",
 * -1 on other failures. */
static int root_rmdir(const char *path, int has_install)
{
    if (!s_mounted)
        return -1;
    if (path[0] == '/' && path[1] == '\0')
        return -1; /* never the root */
    irqflags_t fl = ext2_lock_acquire();

    if (!has_install && ext2_path_under_protected(path)) {
        ext2_lock_release(fl);
        return -EPERM;
    }

    uint32_t parent_ino;
    const char *basename;
    int pr = ext2_lookup_parent(path, &parent_ino, &basename);
    if (pr != 0) {
        ext2_lock_release(fl);
        return pr;
    }
    if (ext2_caller_perm(parent_ino, 3) != 0) {
        ext2_lock_release(fl);
        return -EACCES;
    }

    /* NO-FOLLOW: rmdir() must not traverse a final-component symlink. With
     * follow=1, `rmdir(link-to-dir)` removed the DIRECTORY the link pointed
     * at and left the link dangling; POSIX says ENOTDIR (the S_IFDIR check
     * below now sees the link itself and reports it). */
    uint32_t ino;
    if (ext2_open_ex(path, &ino, 0) != 0) {
        ext2_lock_release(fl);
        return -1;
    }

    /* Ancestor-guard (round-2): rmdir of a protected root / install anchor /
     * ancestor directory of any protected/sensitive inode requires INSTALL. */
    if (!has_install && ext2_ino_is_guarded(ino)) {
        ext2_lock_release(fl);
        return -EPERM;
    }

    ext2_inode_t inode;
    if (ext2_read_inode(ino, &inode) != 0) {
        ext2_lock_release(fl);
        return -1;
    }
    if ((inode.i_mode & EXT2_S_IFMT) != EXT2_S_IFDIR) {
        ext2_lock_release(fl);
        return -ENOTDIR;
    }

    /* Emptiness walk: any live dirent besides "." and ".." → ENOTEMPTY.
     * Inline (not ext2_readdir) because ext2_lock is already held.
     * Same rec_len/name_len bounds as the readdir walk. */
    {
        uint32_t file_block_idx = 0;
        uint32_t bytes_walked = 0;
        uint32_t dir_bytes = ext2_dir_size(&inode);  /* crafted i_size → wrap */
        while (bytes_walked < dir_bytes) {
            uint32_t blk = ext2_block_num(&inode, file_block_idx);
            if (blk == 0) {
                bytes_walked += s_block_size;
                file_block_idx++;
                continue;
            }
            uint8_t *data = cache_get_slot(blk);
            if (!data) {
                ext2_lock_release(fl);
                return -1;
            }
            uint32_t block_pos = 0;
            while (block_pos + 8 <= s_block_size) {
                ext2_dirent_t *de = (ext2_dirent_t *)(data + block_pos);
                if (de->rec_len < 8 || block_pos + de->rec_len > s_block_size)
                    break;
                if ((uint32_t)de->name_len + 8u > (uint32_t)de->rec_len) {
                    block_pos += de->rec_len;
                    continue;
                }
                if (de->inode != 0) {
                    int is_dot = (de->name_len == 1 && de->name[0] == '.');
                    int is_dotdot = (de->name_len == 2 &&
                                     de->name[0] == '.' && de->name[1] == '.');
                    if (!is_dot && !is_dotdot) {
                        ext2_lock_release(fl);
                        return -ENOTEMPTY;
                    }
                }
                block_pos += de->rec_len;
            }
            bytes_walked += s_block_size;
            file_block_idx++;
        }
    }

    int removed = ext2_dir_remove_entry(parent_ino, basename);
    if (removed != 0) { ext2_lock_release(fl); return removed; }
    inode.i_links_count = 0;
    ext2_write_inode(ino, &inode);
    ext2_reclaim_unlinked(ino);

    /* Parent loses the child's ".." back-reference. */
    {
        ext2_inode_t parent;
        if (ext2_read_inode(parent_ino, &parent) == 0) {
            if (parent.i_links_count > 0)
                parent.i_links_count--;
            ext2_write_inode(parent_ino, &parent);
        } else if (root_tx_depth) root_tx_error=-EIO;
    }

    int r = 0;
    ext2_lock_release(fl);
    return r;
}

static int root_rename(const char *old_path, const char *new_path, int has_install)
{
    if (!s_mounted)
        return -1;
    irqflags_t fl = ext2_lock_acquire();

    if (!has_install && (ext2_path_under_protected(old_path) ||
                         ext2_path_under_protected(new_path))) {
        ext2_lock_release(fl);
        return -EPERM;
    }

    /* follow_final = 0: rename operates on the LINK, never on what it points
     * at (POSIX, and what unlink/rmdir here already do). ext2_open follows the
     * final symlink, so renaming a symlink used to add a dirent naming the
     * TARGET inode and remove the dirent naming the SYMLINK, adjusting no
     * i_links_count either way. The target then had two names with
     * links_count == 1 and the symlink inode was orphaned — so unlinking the
     * original name freed the target's inode and blocks while a live dirent
     * still named it, and the next allocation handed those blocks to a new
     * (possibly privileged) file reachable through a path that is not
     * install-gated. */
    uint32_t ino;
    if (ext2_open_ex(old_path, &ino, 0) != 0) {
        ext2_lock_release(fl);
        return -1;
    }

    /* Ancestor-guard (round-2): renaming the SOURCE inode away is the ancestor-
     * shadowing break — `rename("/etc","/realetc")` then `rename("/fakeetc",
     * "/etc")` re-points /etc/{shadow,passwd,aegis/admin,…} at fresh attacker
     * inodes.  If the source is a protected root / sensitive file / install
     * anchor / ancestor directory of any of those, require INSTALL. */
    if (!has_install && ext2_ino_is_guarded(ino)) {
        ext2_lock_release(fl);
        return -EPERM;
    }

    uint32_t old_parent_ino;
    const char *old_basename;
    int pr = ext2_lookup_parent(old_path, &old_parent_ino, &old_basename);
    if (pr != 0) {
        ext2_lock_release(fl);
        return pr;
    }

    uint32_t new_parent_ino;
    const char *new_basename;
    pr = ext2_lookup_parent(new_path, &new_parent_ino, &new_basename);
    if (pr != 0) {
        ext2_lock_release(fl);
        return pr;
    }
    if (ext2_caller_perm(old_parent_ino, 3) != 0 ||
        ext2_caller_perm(new_parent_ino, 3) != 0) {
        ext2_lock_release(fl);
        return -EACCES;
    }

    ext2_inode_t inode;
    if (ext2_read_inode(ino, &inode) != 0) {
        ext2_lock_release(fl);
        return -1;
    }
    uint8_t ftype = ((inode.i_mode & EXT2_S_IFMT) == EXT2_S_IFDIR) ? EXT2_FT_DIR :
                    ((inode.i_mode & EXT2_S_IFMT) == EXT2_S_IFLNK) ? EXT2_FT_SYMLINK :
                    EXT2_FT_REG_FILE;

    /* A directory cannot become its own ancestor. Resolve ancestry by inode,
     * not path spelling: symlink aliases can hide the destination subtree.
     * First require a valid chain to root so corrupt/cyclic ancestry fails
     * closed rather than looking like a harmless non-descendant. The namespace
     * lock remains held across both walks and the following mutation. */
    if (ftype == EXT2_FT_DIR) {
        if (!ext2_descends_from(new_parent_ino, EXT2_ROOT_INODE)) {
            ext2_lock_release(fl);
            return -EIO;
        }
        if (ext2_descends_from(new_parent_ino, ino)) {
            ext2_lock_release(fl);
            return -EINVAL;
        }
    }

    /* If the destination name already exists, deal with it BEFORE adding the
     * new entry — otherwise ext2_dir_add_entry appends a SECOND dirent with the
     * same name (duplicate entry) and the old target's inode + blocks leak. */
    uint32_t dst_ino = 0;
    if (ext2_walk_impl(EXT2_ROOT_INODE, EXT2_ROOT_INODE, new_path, &dst_ino,
                       0 /*don't follow final*/, 0) == 0 &&
        dst_ino != 0) {
        /* Ancestor-guard (round-2): renaming something OVER a guarded inode
         * (protected root / sensitive file / anchor / ancestor dir) requires
         * INSTALL — belt-and-suspenders for the destination-overwrite case. */
        if (!has_install && ext2_ino_is_guarded(dst_ino)) {
            ext2_lock_release(fl);
            return -EPERM;
        }
        if (dst_ino == ino) {
            /* Source and destination resolve to the same inode (e.g. a no-op
             * rename, or hard-link aliases): nothing to move. */
            ext2_lock_release(fl);
            return 0;
        }
        ext2_inode_t dst;
        if (ext2_read_inode(dst_ino, &dst) != 0) {
            ext2_lock_release(fl);
            return -1;
        }
        int dst_is_dir = ((dst.i_mode & EXT2_S_IFMT) == EXT2_S_IFDIR);
        int src_is_dir = (ftype == EXT2_FT_DIR);
        /* POSIX: a non-dir can't replace a dir and vice-versa. */
        if (dst_is_dir != src_is_dir) {
            ext2_lock_release(fl);
            return dst_is_dir ? -EISDIR : -ENOTDIR;
        }
        /* Replacing a directory: only if empty (no entries beyond . and ..).
         * Reuse ext2_rmdir for correctness (emptiness check, link counts, block
         * free); on failure (ENOTEMPTY) abort the rename without side effects. */
        if (dst_is_dir) {
            /* Internal to an already-authorized rename (has_install checked at
             * entry); pass it through so a legit protected-tree rename isn't
             * self-blocked when replacing an existing dir. */
            int rr = ext2_rmdir(new_path, has_install);
            if (rr != 0) {
                ext2_lock_release(fl);
                return rr;
            }
        } else {
            /* Replacing a regular file: drop its dir entry, then free its inode
             * + blocks if that was its last link (mirrors ext2_unlink). */
            int rr = ext2_dir_remove_entry(new_parent_ino, new_basename);
            if (rr != 0) { ext2_lock_release(fl); return rr; }
            if (dst.i_links_count) dst.i_links_count--;
            ext2_write_inode(dst_ino, &dst);
            ext2_reclaim_unlinked(dst_ino);
        }
    }

    /* Add the new name FIRST, then remove the old — so a failed add (e.g. the
     * destination directory is full) leaves the file reachable under its old
     * name instead of orphaning it. */
    int r = ext2_dir_add_entry(new_parent_ino, ino, new_basename, ftype);
    if (r != 0) {
        ext2_lock_release(fl);
        return r;
    }
    if (ext2_dir_remove_entry(old_parent_ino, old_basename) != 0) {
        ext2_lock_release(fl);
        return -1;
    }

    /* Directory moved to a different parent: fix its ".." back-reference and the
     * two parents' link counts (a child dir contributes 1 to its parent's
     * i_links_count via "..").  Same-parent moves need none of this. */
    if (ftype == EXT2_FT_DIR && new_parent_ino != old_parent_ino) {
        if (ext2_volume_replace(&ext2_root,ino,"..",new_parent_ino)) {
            ext2_lock_release(fl);
            return -EIO;
        }
        ext2_inode_t op, np;
        if (ext2_read_inode(old_parent_ino, &op) == 0) {
            if (op.i_links_count > 0) op.i_links_count--;
            ext2_write_inode(old_parent_ino, &op);
        } else if (root_tx_depth) root_tx_error=-EIO;
        if (ext2_read_inode(new_parent_ino, &np) == 0) {
            np.i_links_count++;
            ext2_write_inode(new_parent_ino, &np);
        } else if (root_tx_depth) root_tx_error=-EIO;
    }

    ext2_lock_release(fl);
    return 0;
}

/* Namespace routines retain the permission checks under the root lock.
 * The transaction spans all nested inode and directory updates. */
#define ROOT_MUTATION(op, signature, args)                 \
    int ext2_##op signature                               \
    {                                                     \
        irqflags_t fl=ext2_lock_acquire();                 \
        if (root_begin()) { ext2_lock_release(fl); return -EIO; } \
        return root_finish(fl,root_##op args);             \
    }
ROOT_MUTATION(create, (const char *p,uint16_t m,int a), (p,m,a))
ROOT_MUTATION(mkdir, (const char *p,uint16_t m,int a), (p,m,a))
ROOT_MUTATION(unlink, (const char *p,int a), (p,a))
ROOT_MUTATION(rmdir, (const char *p,int a), (p,a))
ROOT_MUTATION(rename, (const char *p,const char *q,int a), (p,q,a))
ROOT_MUTATION(link, (const char *p,const char *q,int a), (p,q,a))
ROOT_MUTATION(symlink, (const char *p,const char *q,int a), (p,q,a))
#undef ROOT_MUTATION
