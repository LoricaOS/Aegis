#!/usr/bin/env python3
"""Check ext2 sizes through real inode and VFS code on an in-memory device."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from c_source import ROOT

STUBS = {
    'host_compat.h': r'''#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* Darwin's libc defines a macro with the same name as a k_stat_t member. */
#undef __unused
''',
    'spinlock.h': r'''#pragma once
#include <assert.h>
typedef unsigned long irqflags_t;
typedef struct { unsigned held; } spinlock_t;
#define SPINLOCK_INIT {0}
extern _Thread_local unsigned host_locks;
static inline void spin_lock(spinlock_t *s) {
    while (__atomic_exchange_n(&s->held,1,__ATOMIC_ACQUIRE)) {}
    host_locks++;
}
static inline void spin_unlock(spinlock_t *s) {
    assert(host_locks);
    host_locks--;
    __atomic_store_n(&s->held,0,__ATOMIC_RELEASE);
}
static inline irqflags_t arch_irq_save(void) { return 0; }
static inline void arch_irq_restore(irqflags_t f) { (void)f; }
static inline irqflags_t spin_lock_irqsave(spinlock_t *s) { spin_lock(s); return 0; }
static inline void spin_unlock_irqrestore(spinlock_t *s, irqflags_t f) { (void)f; spin_unlock(s); }
''',
    'smp.h': r'''#pragma once
typedef struct { unsigned cpu_id; } host_cpu_t;
static inline host_cpu_t *percpu_self(void) { static host_cpu_t cpu; return &cpu; }
''',
    'sched.h': r'''#pragma once
typedef struct { int is_user; } aegis_task_t;
extern aegis_task_t task;
static inline aegis_task_t *sched_current(void) { return &task; }
''',
    'proc.h': r'''#pragma once
#include "cap.h"
typedef struct { unsigned uid, gid, admin_session; cap_slot_t caps[CAP_TABLE_SIZE]; } aegis_process_t;
extern aegis_process_t proc;
static inline aegis_process_t *current_proc(void) { return &proc; }
''',
    'arch.h': r'''#pragma once
#include <stdint.h>
static inline uint64_t arch_get_ticks(void) { return 0; }
static inline uint64_t arch_get_cycles(void) { return 0; }
static inline uint64_t arch_tsc_hz(void) { return 0; }
''',
    'printk.h': '#pragma once\n#define printk(...) ((void)0)\n',
    'kva.h': '#pragma once\n#include <stdint.h>\nvoid *kva_alloc_pages(uint64_t);\nvoid kva_free_pages(void *, uint64_t);\n',
    'uaccess.h': r'''#pragma once
#include <stdint.h>
#include <string.h>
static inline uint64_t copy_from_user(void *d, const void *s, uint64_t n) { memcpy(d, s, n); return 0; }
''',
}

HARNESS = r'''
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ext2_internal.h"
#include "fs_ops.h"
#include "mount.h"
#include "ramfs.h"

/* Keep TLB shootdowns out of the filesystem's locked paths. Even a failed
 * multi-page allocation may have to unmap a partially mapped range. */
_Thread_local unsigned host_locks;
void *kva_alloc_pages(uint64_t n) {
    assert(n == 1 || !host_locks);
    return calloc(n, 4096);
}
void kva_free_pages(void *p, uint64_t n) {
    assert(!p || !n || !host_locks);
    free(p);
}
extern int image_test(const char *path, const char *mode);
int ptmx_open(int f, vfs_file_t *o) { (void)f; (void)o; abort(); }
int pts_open(uint32_t i, int f, vfs_file_t *o) { (void)i; (void)f; (void)o; abort(); }
int procfs_open(const char *p, int f, vfs_file_t *o) { (void)p; (void)f; (void)o; abort(); }
int procfs_stat(const char *p, k_stat_t *o) { (void)p; (void)o; abort(); }
int dev_table_open(const char *p, vfs_file_t *o) { (void)p; (void)o; abort(); }
int dev_table_stat(const char *p, k_stat_t *o) { (void)p; (void)o; return -ENOENT; }
int ramfs_opendir(ramfs_t *r, vfs_file_t *o) { (void)r; (void)o; abort(); }
int ramfs_open(ramfs_t *r, const char *p, int f, uint16_t m, vfs_file_t *o)
{ (void)r; (void)p; (void)f; (void)m; (void)o; abort(); }
int ramfs_stat(ramfs_t *r, const char *p, k_stat_t *o) { (void)r; (void)p; (void)o; abort(); }
int ramfs_busy(ramfs_t *r) { (void)r; abort(); }
int ramfs_unlink(ramfs_t *r, const char *p) { (void)r; (void)p; abort(); }
int ramfs_rmdir(ramfs_t *r, const char *p) { (void)r; (void)p; abort(); }
int ramfs_mkdir(ramfs_t *r, const char *p, uint16_t m) { (void)r; (void)p; (void)m; abort(); }
int ramfs_rename(ramfs_t *r, const char *p, const char *t) { (void)r; (void)p; (void)t; abort(); }
void arch_clock_gettime(uint64_t *sec, uint64_t *nsec) { *sec = *nsec = 0; }

enum { BLOCK_SIZE = 4096, BLOCKS = 8, INODE_TABLE = 4, ROOT_DIR = 5,
       LARGE_INO = 12, SMALL_INO = 13 };
#define LARGE_SIZE UINT32_C(0x90000004)
static uint8_t disk[BLOCKS][BLOCK_SIZE];

static int disk_read(blkdev_t *dev, uint64_t lba, uint32_t count, void *buf)
{
    if (lba > dev->block_count || count > dev->block_count - lba)
        return -1;
    memcpy(buf, (const uint8_t *)&disk + lba * dev->block_size, count * dev->block_size);
    return 0;
}

static void setup(void)
{
    static blkdev_t dev = {
        .block_count = sizeof(disk) / 512, .block_size = 512, .read = disk_read,
    };
    s_dev = &dev;
    s_mounted = 1;
    s_block_size = BLOCK_SIZE;
    s_num_groups = 1;
    s_bgd = &ext2_root.first;
    s_sb.s_rev_level = 1;
    s_sb.s_inode_size = sizeof(ext2_inode_t);
    s_sb.s_feature_ro_compat = EXT2_RO_LARGE_FILE;
    s_sb.s_inodes_count = s_sb.s_inodes_per_group = 32;
    s_sb.s_blocks_count = s_sb.s_blocks_per_group = BLOCKS;
    s_bgd[0].bg_inode_table = INODE_TABLE;

    const ext2_inode_t root = {
        .i_mode = EXT2_S_IFDIR | 0755, .i_size = BLOCK_SIZE, .i_links_count = 2,
        .i_block = { ROOT_DIR },
    };
    ext2_inode_t file = { .i_mode = EXT2_S_IFREG | 0644, .i_links_count = 1 };
    const ext2_dirent_t large = { LARGE_INO, 16, 5, EXT2_FT_REG_FILE, "large" };
    const ext2_dirent_t small = { SMALL_INO, BLOCK_SIZE - 16, 5, EXT2_FT_REG_FILE, "small" };
    memcpy(disk[ROOT_DIR], &large, 16);
    memcpy(disk[ROOT_DIR] + 16, &small, sizeof(small));
    memcpy(disk[INODE_TABLE] + (EXT2_ROOT_INODE - 1) * sizeof(root), &root, sizeof(root));
    file.i_size = LARGE_SIZE; /* sparse: no large allocation needed */
    memcpy(disk[INODE_TABLE] + (LARGE_INO - 1) * sizeof(file), &file, sizeof(file));
    file.i_size = 5;
    file.i_generation = 23;
    file.i_block[0] = 6;
    memcpy(disk[6], "hello", 5);
    memcpy(disk[INODE_TABLE] + (SMALL_INO - 1) * sizeof(file), &file, sizeof(file));
}

static void clean_cache_test(void)
{
    static ext2_volume_t v;
    blkdev_t dev = { .block_count = sizeof(disk) / 512, .block_size = 512,
                     .read = disk_read };
    v.dev = &dev;
    v.sb.s_blocks_count = BLOCKS;
    v.block_size = BLOCK_SIZE;
    v.writable = 1;
    uint8_t out[2 * BLOCK_SIZE];
    ext2_inode_t in = { .i_mode = EXT2_S_IFREG, .i_size = sizeof(out), .i_block = {6, 7} };
    memset(disk[6], 0x31, BLOCK_SIZE);
    memset(disk[7], 0x72, BLOCK_SIZE);

    /* With no extra memory, keep the original batched read. */
    assert(ext2_volume_read(&v, 1, &in, out, 0, sizeof(out)) == sizeof(out));
    assert(v.reads == 1 && !memcmp(out, disk[6], sizeof(out)));
    v.clean = calloc(1, sizeof(*v.clean));
    assert(v.clean);
    dev.block_count--; /* second block unreadable, nothing to cache */
    assert(ext2_volume_read(&v, 1, &in, out, 0, sizeof(out)) == -EIO);
    dev.block_count++;
    for (int i = 0; i < 3; i++) {
        memset(out, 0, sizeof(out));
        assert(ext2_volume_read(&v, 1, &in, out, 0, sizeof(out)) == sizeof(out));
        assert(v.reads == 3 && !memcmp(out, disk[6], sizeof(out)));
    }

    /* A partial edit promotes its block. Reuse must discard every byte
     * left by the old file, even when the block was read just now. */
    uint8_t *p = ext2_volume_block(&v, 6);
    assert(p && !memcmp(p, disk[6], BLOCK_SIZE));
    p[2] = 0xab;
    ext2_volume_dirty(&v, 6);
    assert(ext2_volume_zero(&v, 7));
    assert(ext2_volume_read(&v, 1, &in, out, 0, sizeof(out)) == sizeof(out));
    assert(v.reads == 3 && out[2] == 0xab && out[3] == 0x31);
    for (unsigned i = BLOCK_SIZE; i < sizeof(out); i++) assert(!out[i]);
    ext2_cache_reset(&v);
    assert(ext2_volume_read(&v, 1, &in, out, 0, sizeof(out)) == sizeof(out));
    assert(v.reads == 4 && !memcmp(out, disk[6], sizeof(out)));
    disk[6][0] = 0x55;  /* simulate rollback replacing a cached block */
    ext2_cache_reset(&v);
    assert(ext2_volume_read(&v, 1, &in, out, 0, sizeof(out)) == sizeof(out));
    assert(v.reads == 5 && out[0] == 0x55);
    ext2_volume_drop(&v);
    assert(!v.clean);
    puts("ext2 cold and warm reads, retry, promotion, block reuse and reset: PASS");
}

static int64_t fail_file_size(uint32_t ino) { (void)ino; return -1; }

int main(int argc, char **argv)
{
    if (argc == 3) return image_test(argv[1], argv[2]);
    clean_cache_test();
    setup();
    assert(ext2_file_size(LARGE_INO) == (int64_t)LARGE_SIZE);
    puts("large inode size: PASS");
    assert(ext2_file_size(SMALL_INO) == 5);
    puts("small inode size: PASS");
    assert(ext2_file_size(0) == -1);
    puts("invalid inode size: PASS");

    uint8_t readbuf[8];
    memset(readbuf, 0x5a, sizeof(readbuf));
    assert(ext2_inode_gen(SMALL_INO) == 23);
    assert(ext2_read_validated(SMALL_INO, readbuf, 1, 8, 22) == EXT2_EGEN);
    assert(ext2_read_validated(0, readbuf, 0, 8, 0) < 0);
    assert(!host_locks && readbuf[0] == 0x5a);
    assert(ext2_read_validated(SMALL_INO, readbuf, 1, 8, 23) == 4);
    assert(!memcmp(readbuf, "elloZZZZ", 8));
    assert(!ext2_read_validated(SMALL_INO, readbuf, 5, 8, 23));
    assert(!host_locks && !memcmp(readbuf, "elloZZZZ", 8));
    puts("ext2 generation, EOF, error paths and lock release: PASS");

    vfs_file_t f;
    assert(vfs_open("/large", VFS_O_WRONLY | VFS_O_APPEND, 0, &f) == 0);
    assert(f.size == LARGE_SIZE);
    assert(((ext2_fd_priv_t *)f.priv)->write_offset == LARGE_SIZE);
    puts("VFS open size and append offset: PASS");

    k_stat_t st;
    assert(f.ops->stat(f.priv, &st) == 0 && st.st_size == (int64_t)LARGE_SIZE);
    f.ops->close(f.priv);
    assert(vfs_stat_path("/large", &st) == 0 && st.st_size == (int64_t)LARGE_SIZE);
    assert(vfs_stat_path_ex("/large", &st, 0) == 0 && st.st_size == (int64_t)LARGE_SIZE);
    puts("VFS fd and path stat size: PASS");

    /* Resolve a real inode, then fail the size lookup. */
    fs_ops_t fault_ops = *g_rootfs;
    fault_ops.file_size = fail_file_size;
    g_rootfs = &fault_ops;
    assert(vfs_open("/large", VFS_O_RDONLY, 0, &f) == -EIO);
    assert(vfs_stat_path("/large", &st) == -EIO);
    assert(vfs_stat_path_ex("/large", &st, 0) == -EIO);
    puts("VFS size lookup errors: PASS");
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--no-sanitize', action='store_true', help='disable UBSan')
    parser.add_argument('--images', action='store_true', help='also exercise real mke2fs images')
    parser.add_argument('--volumes', action='store_true', help='parallel FAT32/ext2 data mounts (needs mtools)')
    parser.add_argument('--journal', action='store_true', help='ext3/4 journal replay and power cuts')
    parser.add_argument('--journal-bench',action='store_true',
                        help='measure ext3 4/64 KiB overwrites + sync (CPU, writes and barriers)')
    parser.add_argument('--exfat', action='store_true', help='exFAT with mkfs.exfat and fsck.exfat')
    parser.add_argument('--large-image', action='store_true',
                        help='also write the final group of a sparse 2 TiB ext2 filesystem')
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix='aegis-ext2-filesize-') as temp:
        temp = Path(temp)
        for name, source in STUBS.items():
            (temp / name).write_text(source)
        harness = temp / 'filesize.c'
        harness.write_text(HARNESS)
        exe = temp / 'filesize'
        sources = [ROOT / 'kernel/fs' / f'{name}.c' for name in
                   ('ext2', 'ext2_cache', 'ext2_dir', 'ext2_vfs', 'ext2_ops',
                    'disk_mount', 'fat_volume', 'exfat', 'ext4', 'journal', 'vfs', 'mount', 'blkdev')]
        includes = [ROOT / 'kernel' / name for name in ('fs', 'cap', 'tty')]
        sanitizers = [] if args.no_sanitize else [
            '-fsanitize=undefined', '-fno-sanitize-recover=undefined',
        ]
        gc_sections = '-Wl,-dead_strip' if sys.platform == 'darwin' else '-Wl,--gc-sections'
        subprocess.run(
            ['cc', '-O1', '-g', '-pthread', *sanitizers, '-Werror=incompatible-pointer-types',
             '-ffunction-sections', '-fdata-sections', gc_sections,
             '-include', str(temp / 'host_compat.h'),
             '-DCONFIG_FS_EXT2=1', f'-I{temp}', *(f'-I{path}' for path in includes),
             harness, ROOT / 'test/ext2_image.c', *sources, ROOT / 'kernel/cap/cap.c', '-o', exe],
            check=True,
        )
        subprocess.run([exe], check=True, timeout=60)
        if args.images:
            check_images(temp, exe)
        if args.volumes:
            check_volumes(temp, exe)
        if args.journal_bench:
            from journal_images import benchmark
            benchmark(temp,exe)
        if args.journal:
            from journal_images import check_journal
            from ext4_images import check_ext4
            check_journal(temp, exe)
            check_ext4(temp, exe)
        if args.exfat:
            from journal_images import check_exfat
            check_exfat(temp, exe)
        if args.large_image:
            image = temp / 'maximum'
            # The filesystem and the group descriptors have full geometry.
            # Keep inode tables small enough for a developer laptop.
            subprocess.run(['mke2fs', '-q', '-F', '-t', 'ext2', '-b', '4096',
                            '-O', '^resize_inode,^meta_bg', '-I', '256',
                            '-N', '524288', image, '536870912'], check=True, timeout=180)
            exercise_image(image, exe)


def check_volumes(temp, exe):
    import shutil
    from journal_images import run as capture
    checker = shutil.which('fsck.fat') or shutil.which('fsck_msdos')
    if not checker:
        raise SystemExit('--volumes requires fsck.fat or fsck_msdos to verify FAT32 consistency')
    ext, fat = temp / 'data', temp / 'fat'
    def run(*args):
        subprocess.run(args, check=True, timeout=120)
    run('mke2fs', '-q', '-F', '-t', 'ext2', '-b', '4096', ext, '64M')
    with fat.open('wb') as f:
        f.truncate(64 << 20)
    run('mformat', '-i', fat, '-F', '::')
    for phase in ('volumes', 'reopen'):
        run(exe, ext, phase)
        run('e2fsck', '-fn', ext)
        assert capture('debugfs', '-R', 'cat "/Shared file.txt"', ext) == b'new payload'
        run(checker, '-n', fat)
        run('mcopy', '-i', fat, '::/Shared file.txt', temp / phase)
        assert (temp / phase).read_bytes() == b'new payload'


def exercise_image(image, exe):
    for action in ('write', 'secondary', 'read', 'truncate'):
        subprocess.run([exe, image, action], check=True, timeout=90)
        subprocess.run(['e2fsck', '-fn', image], check=True, timeout=180)


def check_images(temp, exe):
    def run(*cmd):
        subprocess.run(cmd, check=True, timeout=120)

    image = temp / 'disk'
    for bs in (1024, 2048, 4096):
        # 136 real groups, including a partial last descriptor block. With
        # small groups mke2fs may otherwise select the incompatible meta_bg.
        run('mke2fs', '-q', '-F', '-t', 'ext2', '-b', str(bs), '-g', '1024',
            '-O', '^resize_inode,^meta_bg', '-N', '8192', image, str(135 * 1024 + 512))
        exercise_image(image, exe)
        image.unlink()
    run('mke2fs', '-q', '-t', 'ext2', '-b', '4096', '-F', image, '8M')
    run(exe, image, 'full')
    run('e2fsck', '-fn', image)
    image.unlink()
    for fs in ('ext3', 'ext4'):
        run('mke2fs', '-q', '-F', '-t', fs, '-b', '4096', image, '32M')
        run('e2fsck', '-fn', image)
        run(exe, image, 'unsupported')
        image.unlink()
    run('mke2fs', '-q', '-t', 'ext2', '-b', '4096', '-F', image, '32M')
    os.truncate(image, 31 << 20)
    run(exe, image, 'truncated')


if __name__ == '__main__':
    main()
