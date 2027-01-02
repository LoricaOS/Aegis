#!/usr/bin/env python3
"""Run real filesystem C against bounded in-memory devices and host threads.

Hardware, allocation and process identity are stubbed; filesystem algorithms,
VFS open authorization and descriptor write gates come from the current tree.
Run: python3 test/fs_security_test.py
"""
from pathlib import Path
import argparse
import subprocess
import tempfile

from c_source import kernel_function as function

ROOT = Path(__file__).resolve().parents[1]

STUBS = {
'spinlock.h': r'''#pragma once
#include <stdint.h>
typedef unsigned long irqflags_t;
typedef struct { unsigned value; } spinlock_t;
#define SPINLOCK_INIT {0}
extern _Thread_local unsigned host_locks;
static inline void spin_lock(spinlock_t *s) { while (__atomic_exchange_n(&s->value,1,__ATOMIC_ACQUIRE)) {} host_locks++; }
static inline int spin_trylock(spinlock_t *s) { if (__atomic_exchange_n(&s->value,1,__ATOMIC_ACQUIRE)) return 0; host_locks++; return 1; }
static inline void spin_unlock(spinlock_t *s) { host_locks--; __atomic_store_n(&s->value,0,__ATOMIC_RELEASE); }
static inline irqflags_t arch_irq_save(void) { return 0; }
static inline void arch_irq_restore(irqflags_t f) { (void)f; }
static inline irqflags_t spin_lock_irqsave(spinlock_t *s) { spin_lock(s); return 0; }
static inline void spin_unlock_irqrestore(spinlock_t *s,irqflags_t f) { (void)f; spin_unlock(s); }
static inline void arch_pause(void) {}
''',
'sched.h': r'''#pragma once
typedef struct { int is_user; int read_nonblock,write_nonblock; } aegis_task_t;
extern _Thread_local aegis_task_t host_task;
static inline aegis_task_t *sched_current(void) { return &host_task; }
''',
'proc.h': r'''#pragma once
#include "cap.h"
#include "fd_table.h"
typedef struct { unsigned uid,gid,admin_session; cap_slot_t caps[64]; fd_table_t *fd_table; char cwd[256]; } aegis_process_t;
extern _Thread_local aegis_process_t host_proc;
static inline aegis_process_t *current_proc(void) { return &host_proc; }
''',
'kva.h': '#pragma once\n#include <stdint.h>\nvoid *kva_alloc_pages(uint64_t);\nvoid kva_free_pages(void *,uint64_t);\n',
'uaccess.h': r'''#pragma once
#include <stdint.h>
#include <string.h>
extern _Thread_local int host_fault;
static inline uint64_t copy_from_user(void *d,const void *s,uint64_t n) { if(host_fault) return n; memcpy(d,s,n); return 0; }
''',
'syscall_util.h': '#pragma once\n',
'smp.h': r'''#pragma once
#include "spinlock.h"
typedef struct { unsigned cpu_id; } host_cpu_t;
extern _Thread_local host_cpu_t host_cpu;
static inline host_cpu_t *percpu_self(void) { return &host_cpu; }
''',
'printk.h': '#pragma once\n#define printk(...) ((void)0)\n',
'arch.h': r'''#pragma once
#include "spinlock.h"
extern uint64_t host_ticks;
static inline uint64_t arch_get_ticks(void) { return host_ticks; }
static inline uint64_t arch_get_cycles(void) { return 1000; }
static inline uint64_t arch_tsc_hz(void) { return 1000; }
''',
'pmm.h': '#pragma once\n#include <stdint.h>\nuint64_t pmm_alloc_page(void);\nvoid pmm_free_page(uint64_t);\nint pmm_ref_page(uint64_t);\n',
'vmm.h': '#pragma once\n#include <stdint.h>\nvoid vmm_zero_page(uint64_t);\nvoid vmm_write_phys_bytes(uint64_t,uint32_t,const void *,uint32_t);\nvoid vmm_copy_from_phys(void *,uint64_t,uint32_t,uint32_t);\n',
'tlb.h': '#pragma once\nstatic inline void tlb_poll_incoming(void) {}\n',
}
COMMON = r'''
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#undef __unused
#include "proc.h"
#include "sched.h"
#include "smp.h"
#include "arch.h"
_Thread_local unsigned host_locks;
_Thread_local int host_fault;
_Thread_local aegis_task_t host_task = {1};
_Thread_local aegis_process_t host_proc;
_Thread_local host_cpu_t host_cpu;
static int check_alloc_locks;
static unsigned host_pages, host_frames;
void *kva_alloc_pages(uint64_t n) { if(check_alloc_locks) assert(!host_locks); void *p=calloc(n,4096); if(p) __atomic_add_fetch(&host_pages,n,__ATOMIC_SEQ_CST); return p; }
void kva_free_pages(void *p,uint64_t n) { if(check_alloc_locks) assert(!host_locks); free(p); __atomic_sub_fetch(&host_pages,n,__ATOMIC_SEQ_CST); }
void *kmemcpy(void *d,const void *s,size_t n) { return memcpy(d,s,n); }
void *kmemset(void *d,int c,size_t n) { return memset(d,c,n); }
int kmemcmp(const void *a,const void *b,size_t n) { return memcmp(a,b,n); }
uint64_t host_ticks=1000;
static uint64_t host_clock_seconds = 1;
void arch_clock_gettime(uint64_t *s,uint64_t *n) { *s=host_clock_seconds;*n=0; }
static void check_large_seeks(vfs_file_t *f, uint64_t max_size, int expected_error) {
    const uint64_t offsets[] = {max_size, UINT64_C(1) << 32, (UINT64_C(1) << 32) + 1, UINT64_MAX};
    char data[2];
    assert(f->ops->write(f->priv, "AB", 2) == 2);
    for (unsigned i = 0; i < sizeof offsets / sizeof offsets[0]; i++) {
        if (offsets[i] == max_size) continue;   /* legal reseek, covered below */
        f->ops->seek(f->priv, offsets[i]);
        assert(f->ops->write(f->priv, "X", 0) == 0);
        assert(f->ops->write(f->priv, "X", 1) == expected_error);
    }
    assert(f->ops->read(f->priv, data, 0, sizeof data) == sizeof data);
    assert(!memcmp(data, "AB", sizeof data));
    f->ops->seek(f->priv, 1);
    assert(f->ops->write(f->priv, "X", 1) == 1);
    assert(f->ops->read(f->priv, data, 0, sizeof data) == sizeof data);
    assert(!memcmp(data, "AX", sizeof data));
    puts("file writes after large seeks: size limit, no overwrite and valid reseek PASS");
}
''' + function('kernel/cap/cap.c', 'cap_check') + '\n' + function('kernel/cap/cap.c', 'cap_grant')
OPEN_GATE = ('#define ADMIN_CRED_MIN_TICKS 200u\nstatic volatile uint64_t s_admin_cred_last_read;\n'
             + function('kernel/fs/vfs.c', 'vfs_open_ext2_inode') + '\n'
             + function('kernel/syscall/sys_io.c', 'fd_content_write_allowed'))
FIRSTBOOT = r'''
#include "kernel/fs/ramfs.h"
#include "kernel/fs/mount.h"
static ramfs_t s_run_ramfs, s_tmp_ramfs;
int ptmx_open(int f,vfs_file_t*out){(void)f;(void)out;abort();}
int pts_open(uint32_t i,int f,vfs_file_t*out){(void)i;(void)f;(void)out;abort();}
int procfs_open(const char*p,int f,vfs_file_t*out){(void)p;(void)f;(void)out;abort();}
int dev_table_open(const char*p,vfs_file_t*out){(void)p;(void)out;abort();}
int ramfs_opendir(ramfs_t*r,vfs_file_t*out){(void)r;(void)out;abort();}
int ramfs_open(ramfs_t*r,const char*p,int f,uint16_t m,vfs_file_t*out){(void)r;(void)p;(void)f;(void)m;(void)out;abort();}
int mount_add(const char*p,int ft,void*ctx){(void)p;(void)ft;(void)ctx;abort();}
int mount_acquire(const char*p,void**ctx,const char**rel){(void)p;(void)ctx;(void)rel;return MOUNT_FS_NONE;}
void mount_release(void*ctx){(void)ctx;abort();}
int g_first_boot;
int cap_policy_lookup(const char*p,cap_policy_entry_t*out){assert(!host_locks);if(strcmp(p,"/bin/configure"))return 0;if(out)*out=(cap_policy_entry_t){.count=1,.caps={{.tier=CAP_TIER_FIRSTBOOT}}};return 1;}
''' + '\n'.join(function('kernel/fs/vfs.c', n) for n in ['vfs_open_ex', 'vfs_open']) + '\n' + '\n'.join(
    function('kernel/cap/cap_policy.c', n) for n in ['cap_policy_detect_first_boot', 'cap_policy_is_firstboot']) + r'''
static void marker_absent(void){
 vfs_file_t f;
 assert(vfs_open("/etc/aegis/configured",0,0,&f)==-ENOENT);
 assert(vfs_open("/etc/aegis/caps.d",0,0,&f)==-ENOENT);
 assert(vfs_open("/etc/aegis/caps.d/login",0,0,&f)==-ENOENT);
 assert(vfs_open("/etc/vigil/services",0,0,&f)==-ENOENT);
 assert(vfs_open("/etc/motd",0,0,&f)==-ENOENT);
 cap_policy_detect_first_boot();assert(g_first_boot);assert(cap_policy_is_firstboot("/bin/configure"));assert(!cap_policy_is_firstboot("/bin/other"));assert(g_first_boot);
}
static void marker_unavailable(int error){
 vfs_file_t f;
 assert(vfs_open("/etc/aegis/configured",0,0,&f)==error);
 cap_policy_detect_first_boot();assert(!g_first_boot);
 g_first_boot=1;assert(!cap_policy_is_firstboot("/bin/configure"));assert(!g_first_boot);
}
static void marker_present(void){
 g_first_boot=1;assert(!cap_policy_is_firstboot("/bin/configure"));assert(!g_first_boot);
 cap_policy_detect_first_boot();assert(!g_first_boot);
}
'''
DEVICES = r'''
#include "kernel/fs/nullfs.c"
#include "kernel/fs/ramfs.c"
#include "kernel/fs/mount.c"
#include "kernel/fs/dev_table.c"
#include "kernel/fs/vfs.c"
/* The VFS and policy parser both have a private streq helper. */
#define streq policy_streq
#include "kernel/cap/cap_policy.c"
#undef streq
waitq_t g_mouse_waiters = WAITQ_INIT;
static int mouse_pending = 1;
int mouse_has_data(void) { return mouse_pending; }
int mouse_poll(mouse_event_t *out) {
    if (!mouse_pending) return 0;
    *out = (mouse_event_t){.dx = 1};
    mouse_pending = 0;
    return 1;
}
int random_get_bytes(void *buf, size_t size) { return -EAGAIN; }
int hda_audio_write(const void *buf, uint32_t size) { return size; }
void hda_audio_close(void) {}
int tty_open_current(vfs_file_t *out) { return -ENXIO; }
int ptmx_open(int flags, vfs_file_t *out) { return -ENOMEM; }
int pts_open(uint32_t i, int flags, vfs_file_t *out) { assert(i == 3); return -EACCES; }
void procfs_init(void) {}
int procfs_open(const char *path, int flags, vfs_file_t *out) { abort(); }
int procfs_stat(const char *path, k_stat_t *st) { abort(); }

int main(void) {
    vfs_init();
    vfs_file_t f;
    k_stat_t st;
    const char *missing[] = {
        "/", "/bin/vigil", "/etc", "/etc/motd", "/etc/banner", "/etc/banner.net",
        "/etc/profile", "/etc/hosts", "/etc/passwd", "/etc/shadow",
        "/etc/vigil/services", "/etc/vigil/services/getty/run",
        "/etc/aegis/caps.d", "/etc/aegis/caps.d/login", "/dev/unknown"
    };
    for (size_t i = 0; i < sizeof missing / sizeof *missing; i++) {
        assert(vfs_open(missing[i], 0, 0, &f) == -ENOENT);
        assert(vfs_stat_path(missing[i], &st) == -ENOENT);
        assert(vfs_stat_path_ex(missing[i], &st, 0) == -ENOENT);
    }
    cap_policy_load();
    assert(!s_entry_count);
    assert(!cap_policy_lookup("/bin/login", NULL));
    assert(!cap_policy_lookup("/bin/installer", NULL));
    assert(!vfs_open("/dev", 0, 0, &f));
    assert(!f.ops->stat(f.priv, &st) && st.st_mode == (S_IFDIR | 0555));
    const char *expected[] = {"urandom", "random", "null", "audio", "mouse", "tty"};
    char name[256];
    uint8_t type;
    unsigned n = 0;
    while (!f.ops->readdir(f.priv, n, name, &type)) {
        assert(n < sizeof expected / sizeof *expected && !strcmp(name, expected[n]));
        n++;
    }
    assert(n == sizeof expected / sizeof *expected);
    f.ops->close(f.priv);
    assert(vfs_open("/dev/tty", 0, 0, &f) == -ENXIO);
    assert(vfs_open("/dev/ptmx", 0, 0, &f) == -ENOMEM);
    assert(vfs_open("/dev/pts/3", 0, 0, &f) == -EACCES);
    assert(!vfs_open("/dev/null", 0, 0, &f));
    assert(f.ops->write(f.priv, "x", 1) == 1 && !f.ops->read(f.priv, name, 0, 1));
    f.ops->close(f.priv);
    assert(!vfs_open("/dev/random", 0, 0, &f));
    assert(f.ops->read(f.priv, name, 0, 1) == -EAGAIN);
    f.ops->close(f.priv);
    assert(!vfs_open("/dev/mouse", 0, 0, &f));
    assert(!vfs_stat_path("/dev/mouse", &st) && st.st_mode == (S_IFCHR | 0400));
    mouse_event_t event;
    assert(f.ops->read(f.priv, &event, 0, sizeof event) == -EACCES && mouse_pending);
    host_proc.caps[0] = (cap_slot_t){CAP_KIND_FB, CAP_RIGHTS_READ};
    assert(f.ops->read(f.priv, &event, 0, sizeof event) == sizeof event && event.dx == 1);
    f.ops->close(f.priv);
    assert(!vfs_open("/dev/audio", VFS_O_WRONLY, 0, &f) && s_audio_refs == 1);
    f.ops->dup(f.priv);
    f.ops->close(f.priv);
    assert(s_audio_refs == 1);
    f.ops->close(f.priv);
    assert(!s_audio_refs);
    puts("nullfs: no OS files or policies, device dispatch and permissions PASS");
}
'''
RAMFS = r'''
#include "kernel/fs/ramfs.c"
#include "kernel/fs/mount.c"
static int copy_path_from_user(char *dst, uint64_t addr, uint32_t n) {
    const char *src = (const char *)(uintptr_t)addr;
    assert(strlen(src) < n);
    strcpy(dst, src);
    return 0;
}
int vfs_stat_path_ex(const char *path, k_stat_t *st, int follow) {
    assert(!strcmp(path, "/mnt/check") && !follow);
    st->st_mode = S_IFDIR;
    return 0;
}
''' + ''.join(function('kernel/syscall/sys_mount.c', name) for name in (
    'm_str_eq', 'mount_target_ok', 'mount_capable', 'sys_mount', 'sys_umount')) + r'''
static void check_tmpfs_mount(void) {
    uintptr_t dst = (uintptr_t)"/mnt/check", type = (uintptr_t)"tmpfs";
    assert(sys_mount(0, dst, type, 1, 0) == SYS_ERR(ENOCAP));
    assert(cap_grant(host_proc.caps, CAP_TABLE_SIZE, CAP_KIND_MOUNT, CAP_RIGHTS_WRITE) == 0);
    assert(sys_mount(0, dst, type, 1, 0) == SYS_ERR(EOPNOTSUPP));
    assert(sys_mount(0, dst, type, 0, (uintptr_t)"size=1M") == SYS_ERR(EOPNOTSUPP));
    assert(!mount_covers("/mnt/check") && !host_pages);
    assert(sys_mount(0, dst, type, 0, 0) == 0 && mount_covers("/mnt/check"));
    void *ctx;
    vfs_file_t dir;
    k_stat_t st, fst;
    assert(mount_acquire("/mnt/check", &ctx, 0) == MOUNT_FS_TMPFS);
    assert(!ramfs_opendir(ctx, &dir));
    assert(!ramfs_stat(ctx, "", &st) && st.st_mode == (S_IFDIR | 0755));
    assert(!dir.ops->stat(dir.priv, &fst) && !memcmp(&st, &fst, sizeof st));
    mount_release(ctx);
    assert(sys_umount(dst, 0) == SYS_ERR(EBUSY));
    dir.ops->close(dir.priv);
    assert(sys_umount(dst, 0) == 0 && !mount_covers("/mnt/check") && !host_pages);
}
static ramfs_t fs;
static void check_positions(void) {
    vfs_file_t f;
    k_stat_t st;
    char buf[8];
    assert(!ramfs_open(&fs, "pos", VFS_O_CREAT | VFS_O_RDWR, 0600, &f));
    uint64_t pos = 8191;
    assert(f.ops->write_at(f.priv, "AB", 2, &pos, 0) == 2 && pos == 8193);
    assert(host_pages == 3); /* 2 data pages + 1 open description */ /* The first file page is still a hole. */
    memset(buf, '?', sizeof buf);
    assert(f.ops->read(f.priv, buf, 0, 1) == 1 && !buf[0]);
    assert(f.ops->read(f.priv, buf, 8190, 3) == 3 && !memcmp(buf, "\0AB", 3));
    pos = RAMFS_MAX_SIZE - 1;
    assert(f.ops->write_at(f.priv, "XY", 2, &pos, 0) == 1 && pos == RAMFS_MAX_SIZE);
    assert(f.ops->write_at(f.priv, "Z", 1, &pos, 0) == -ENOSPC);
    pos = UINT64_C(1) << 32;
    assert(!f.ops->write_at(f.priv, "", 0, &pos, 0));
    assert(f.ops->write_at(f.priv, "Z", 1, &pos, 0) == -ENOSPC);
    assert(pos == (UINT64_C(1) << 32));
    pos = 0;
    assert(f.ops->write_at(f.priv, "Z", 1, &pos, 1) == -ENOSPC && !pos);
    assert(f.ops->write_at(f.priv, "A", 1, &pos, 0) == 1 && pos == 1);
    assert(!f.ops->stat(f.priv, &st) && st.st_size == RAMFS_MAX_SIZE);
    assert(f.ops->read(f.priv, buf, RAMFS_MAX_SIZE - 2, 2) == 2 && !memcmp(buf, "\0X", 2));
    f.ops->close(f.priv);
    assert(!ramfs_unlink(&fs, "pos") && !host_pages);
    puts("ramfs: sparse cross-page writes, 64-bit offsets and file limits PASS");
}
static void *writer(void *unused) {
    (void)unused;
    vfs_file_t f;
    char data[200];
    memset(data, 0x55, sizeof data);
    assert(!ramfs_open(&fs, "race", VFS_O_RDWR, 0600, &f));
    for (int i = 0; i < 2000; i++)
        assert(f.ops->write_at(f.priv, data, sizeof data, &f.offset, 1) == sizeof data);
    f.ops->close(f.priv);
    return 0;
}
static void *truncater(void *unused) { (void)unused; for(int i=0;i<2000;i++){vfs_file_t f; assert(!ramfs_open(&fs,"race",VFS_O_RDWR|VFS_O_TRUNC,0600,&f));f.ops->close(f.priv);}return 0; }
int main(void) {
 check_alloc_locks=1; check_tmpfs_mount(); ramfs_init(&fs, 0755); check_positions(); vfs_file_t f,g; char buf[8];
 host_proc.uid=10;host_proc.gid=20;
 assert(!ramfs_open(&fs,"secret",VFS_O_CREAT|VFS_O_RDWR,0600,&f));
 assert(f.ops->write_at(f.priv,"secret",6,&f.offset,0)==6); k_stat_t st;assert(!ramfs_stat(&fs,"secret",&st));assert(st.st_mode==(S_IFREG|0600));assert(st.st_gid==20);
 host_proc.uid=11;host_proc.gid=21;
 assert(ramfs_open(&fs,"secret",VFS_O_RDONLY,0,&g)==-EACCES);
 assert(ramfs_open(&fs,"secret",VFS_O_RDWR,0,&g)==-EACCES);
 assert(!ramfs_mkdir(&fs,"private",0700));
 host_proc.uid=10;
 assert(ramfs_open(&fs,"private/x",VFS_O_CREAT|VFS_O_RDWR,0600,&g)==-EACCES);
 assert(ramfs_rmdir(&fs,"private")==-EACCES);
 assert(ramfs_open(&fs,"secret",VFS_O_TRUNC,0,&g)==-EINVAL);
 assert(!ramfs_unlink(&fs,"secret"));assert(f.ops->read(f.priv,buf,0,6)==6);assert(!memcmp(buf,"secret",6));f.ops->close(f.priv);
 host_proc.uid=11;assert(!ramfs_open(&fs,"private/x",VFS_O_CREAT|VFS_O_RDWR,0600,&f));f.ops->close(f.priv);
 assert(!ramfs_rename(&fs,"private","moved"));assert(!ramfs_open(&fs,"moved/x",VFS_O_RDONLY,0,&f));f.ops->close(f.priv);
 assert(ramfs_open(&fs,"private/x",VFS_O_RDONLY,0,&g)==-ENOENT);assert(!ramfs_unlink(&fs,"moved/x"));assert(!ramfs_rmdir(&fs,"moved"));
 host_proc.uid=0;host_proc.gid=0;
 assert(!ramfs_open(&fs,"race",VFS_O_CREAT|VFS_O_RDWR,0600,&f));
 pthread_t a,b;assert(!pthread_create(&a,0,writer,0));assert(!pthread_create(&b,0,truncater,0));pthread_join(a,0);pthread_join(b,0);
 assert(!ramfs_unlink(&fs,"race"));f.ops->close(f.priv);assert(host_pages==0);
 /* Directory descriptors follow inode identity across rename/removal. */
 assert(!ramfs_mkdir(&fs,"tree",0700));assert(!ramfs_mkdir(&fs,"tree/sub",0700));
 assert(!ramfs_open(&fs,"tree/item",VFS_O_CREAT|VFS_O_RDWR,0600,&f));f.ops->close(f.priv);
 assert(!ramfs_open(&fs,"tree/sub/deep",VFS_O_CREAT|VFS_O_RDWR,0600,&f));f.ops->close(f.priv);
 assert(!ramfs_open(&fs,"tree",VFS_O_RDONLY,0,&f));assert(f.ops->readdir);
 assert(!f.ops->stat(f.priv,&st)&&(st.st_mode&S_IFMT)==S_IFDIR);
 char name[128];uint8_t type;
 assert(!f.ops->readdir(f.priv,0,name,&type)&&!strcmp(name,"sub")&&type==4);
 assert(!f.ops->readdir(f.priv,1,name,&type)&&!strcmp(name,"item")&&type==8);
 assert(f.ops->readdir(f.priv,2,name,&type)<0);
 assert(!ramfs_rename(&fs,"tree","movedtree"));
 assert(!f.ops->readdir(f.priv,1,name,&type)&&!strcmp(name,"item"));
 assert(!ramfs_opendir(&fs,&g));unsigned trees=0;
 for(uint64_t i=0;!g.ops->readdir(g.priv,i,name,&type);i++){assert(!strchr(name,'/'));if(!strcmp(name,"movedtree"))trees++;}assert(trees==1);g.ops->close(g.priv);
 assert(!ramfs_unlink(&fs,"movedtree/sub/deep"));assert(!ramfs_rmdir(&fs,"movedtree/sub"));
 assert(!ramfs_unlink(&fs,"movedtree/item"));assert(!ramfs_rmdir(&fs,"movedtree"));
 assert(!ramfs_mkdir(&fs,"movedtree",0700));
 assert(!ramfs_open(&fs,"movedtree/new",VFS_O_CREAT|VFS_O_RDWR,0600,&g));g.ops->close(g.priv);
 assert(f.ops->readdir(f.priv,0,name,&type)<0); /* not the replacement directory */
 f.ops->dup(f.priv);vfs_file_t alias=f;f.ops->close(f.priv);assert(ramfs_busy(&fs));alias.ops->close(alias.priv);
 assert(!ramfs_unlink(&fs,"movedtree/new"));assert(!ramfs_rmdir(&fs,"movedtree"));
 assert(!ramfs_busy(&fs));assert(host_pages==0);
 assert(!ramfs_opendir(&fs,&g));g.ops->dup(g.priv);vfs_file_t root_alias=g;
 g.ops->close(g.priv);assert(ramfs_busy(&fs));root_alias.ops->close(root_alias.priv);
 assert(!ramfs_busy(&fs));assert(host_pages==0);
 puts("ramfs: nested directory enumeration and retained inode lifetime PASS");
 assert(!mount_add("/mnt/a",MOUNT_FS_TMPFS,&fs));
 assert(!ramfs_open(&fs,"named",VFS_O_CREAT|VFS_O_RDWR,0600,&f));
 assert(f.ops->write_at(f.priv,"data",4,&f.offset,0)==4);void *ctx=0;
 assert(mount_remove_idle("/mnt/a",&ctx)==-EBUSY);f.ops->close(f.priv);
 assert(mount_acquire("/mnt/a/named",&ctx,0)==MOUNT_FS_TMPFS);
 assert(mount_remove_idle("/mnt/a",&ctx)==-EBUSY);mount_release(ctx);
 assert(mount_remove_idle("/mnt/a",&ctx)==MOUNT_FS_TMPFS);
 assert(host_pages);ramfs_destroy(ctx);assert(!host_pages);
 puts("ramfs: private modes, namespace DAC, open-unlinked, concurrent truncate/write PASS");
}
'''
# Exercise the metadata syscalls with both root backends and no dynamic mounts.
METADATA = r'''
#include "uaccess.h"
#define UACCESS_H
#define USER_ADDR_MAX (UINT64_MAX >> 1)
#define copy_to_user(d, s, n) (abort(), 0)
#include "kernel/mm/uaccess_user.h"
int uaccess_range_mapped(uint64_t addr, uint64_t len) {
    assert(!host_locks);
    return addr && len;
}
int uaccess_range_accessible(uint64_t addr, uint64_t len, uint32_t prot) {
    /* Timestamp struct or the checked portion of this path page. */
    assert(prot == 1 && (len == 32 || (len && len <= 255 && len <= 4096 - (addr & 4095))));
    return uaccess_range_mapped(addr, len);
}
int mount_covers(const char *path) { (void)path; return 0; }
#define fd_table_assert_live(t, who) assert((t)->magic == FD_TABLE_MAGIC)
'''
METADATA += ''.join(line for line in (ROOT / 'kernel/syscall/sys_meta.c').read_text().splitlines(True)
                    if line.startswith('#define UTIME_'))
for path, names in (
    ('kernel/fs/fd_table.c', ('pin_slot', 'fd_table_pin', 'fd_table_unpin')),
    ('kernel/fs/vfs.c', ('vfs_fchmod', 'vfs_fchown')),
    ('kernel/mm/uaccess.h', ('copy_string_chunk',)),
    ('kernel/syscall/uaccess_check.c', ('copy_user_string',)),
    ('kernel/syscall/sys_file.c', ('copy_path_from_user',)),
    ('kernel/syscall/sys_meta.c', ('resolve_path', 'sensitive_write_gate', 'meta_inode_gate_locked',
                                   'meta_gate_locked', 'fd_meta_gate_locked',
                                   'sys_chmod', 'sys_chown', 'sys_lchown', 'sys_fchmod',
                                   'sys_fchown', 'sys_utimensat')),
):
    METADATA += ''.join(function(path, name) for name in names)

RAMFS_POSITION = r'''
#include "kernel/fs/ramfs.c"
int vfs_read_nonblock;
typedef struct { uint64_t iov_base, iov_len; } aegis_iovec_t;
typedef struct {
    const vfs_ops_t *file_ops;
    uint32_t (*ino_of)(const vfs_ops_t *, void *);
    irqflags_t (*lock)(void);
    void (*unlock)(irqflags_t);
    int64_t (*file_size)(uint32_t);
    int (*write)(uint32_t, const void *, uint64_t, uint32_t);
} rootfs_ops_t;
static const rootfs_ops_t host_rootfs = {0};
static const rootfs_ops_t *g_rootfs = &host_rootfs;
static int user_ptr_valid(uint64_t p,uint64_t n){return !n||p!=0;}
static uint64_t copy_to_user(void*d,const void*s,uint64_t n){if(host_fault)return n;memcpy(d,s,n);return 0;}
static uint64_t copy_from_user(void*d,const void*s,uint64_t n){if(host_fault)return n;memcpy(d,s,n);return 0;}
static const vfs_ops_t g_pipe_read_ops;
static void fd_table_assert_live(fd_table_t*t,const char*w){(void)w;assert(t->magic==FD_TABLE_MAGIC);}
''' + '\n'.join(function('kernel/fs/fd_table.c', n) for n in ['pin_slot', 'fd_table_pin','fd_table_unpin','fd_table_advance_offset','fd_table_set_offset']) + '\n' + '\n'.join(function('kernel/syscall/sys_io.c', n) for n in ['fd_content_write_allowed','write_chunk','write_user_chunk','finish_write','read_user_chunk','sys_read','sys_write','sys_writev','sys_readv','sys_pread64','sys_pwrite64']) + '\n' + '\n'.join(function('kernel/syscall/sys_file.c', n) for n in ['fd_dup_lowest','sys_dup','sys_lseek']) + r'''
static ramfs_t fs;
static fd_table_t table;
static char data[8192] __attribute__((aligned(4096)));
static unsigned legacy_calls;
static int legacy_partial(void*p,const void*b,uint64_t n){(void)p;(void)b;(void)n;return legacy_calls++ ? -ENOSPC : 3;}
static const vfs_ops_t legacy_ops={.write=legacy_partial};
static uint64_t addr(void*p){return (uint64_t)(uintptr_t)p;}
static void *position_writer(void *arg){
 unsigned fd=(unsigned)(uintptr_t)arg;host_proc.fd_table=&table;
 assert(cap_grant(host_proc.caps,64,CAP_KIND_VFS_WRITE,CAP_RIGHTS_WRITE)>=0);
 char ch=fd?'B':'A';
 for(unsigned i=0;i<100;i++)assert(sys_write(fd,addr(&ch),1)==1);
 return 0;
}
int main(void){
 ramfs_init(&fs, 01777);host_proc.fd_table=&table;table.magic=FD_TABLE_MAGIC;
 assert(cap_grant(host_proc.caps,64,CAP_KIND_VFS_READ,CAP_RIGHTS_READ)>=0);
 assert(cap_grant(host_proc.caps,64,CAP_KIND_VFS_WRITE,CAP_RIGHTS_WRITE)>=0);
 assert(!ramfs_open(&fs,"pos",VFS_O_CREAT|VFS_O_RDWR,0600,&table.fds[0]));
 memcpy(data,"abcdef",6);assert(sys_write(0,addr(data),6)==6);
 assert(sys_lseek(0,0,2)==6); /* live size, not open-time zero */
 assert(sys_lseek(0,0,0)==0);assert(sys_read(0,addr(data),1)==1&&data[0]=='a');
 data[0]='X';assert(sys_write(0,addr(data),1)==1);assert(sys_lseek(0,0,1)==2);
 assert(sys_pread64(0,addr(data),6,0)==6&&!memcmp(data,"aXcdef",6));
 assert(sys_lseek(0,0,1)==2); /* pread leaves shared offset */
 data[0]='Y';assert(sys_pwrite64(0,addr(data),1,4)==1);assert(sys_lseek(0,0,1)==2);
 assert(sys_pread64(0,addr(data),6,0)==6&&!memcmp(data,"aXcdYf",6));
 uint64_t alias=sys_dup(0);assert(alias==1);
 assert(sys_read(alias,addr(data),1)==1&&data[0]=='c');assert(sys_lseek(0,0,1)==3);
 data[0]='Z';assert(sys_write(0,addr(data),1)==1);assert(sys_lseek(alias,0,1)==4);
 assert(sys_lseek(alias,1,0)==1);assert(sys_read(0,addr(data),1)==1&&data[0]=='X');
 assert(!ramfs_open(&fs,"pos",VFS_O_RDWR,0,&table.fds[2]));
 assert(sys_read(2,addr(data),1)==1&&data[0]=='a');assert(sys_lseek(0,0,1)==2);
 assert(sys_lseek(0,2,2)==8);data[0]='Q';assert(sys_write(0,addr(data),1)==1);
 assert(sys_pread64(0,addr(data),9,0)==9&&!memcmp(data,"aXcZYf\0\0Q",9));
 assert(sys_lseek(alias,0,2)==9);
 assert(!ramfs_open(&fs,"pos",VFS_O_WRONLY|VFS_O_APPEND,0,&table.fds[3]));
 assert(sys_lseek(3,0,0)==0);data[0]='!';assert(sys_write(3,addr(data),1)==1);assert(sys_lseek(3,0,1)==10);
 assert(sys_pwrite64(3,addr(data),1,0)==1);assert(sys_lseek(3,0,1)==10); /* POSIX positional write ignores append */
 assert((int64_t)sys_lseek(0,(uint64_t)-11,2)==-EINVAL);
 assert((int64_t)sys_lseek(0,0,7)==-EINVAL);
 assert(sys_lseek(0,0,1)==9);
 assert((int64_t)sys_lseek(0,0,UINT64_C(0x100000000))==-EINVAL);
 assert(sys_lseek(0,0,0)==0);
 data[0]='M';data[1]='N';aegis_iovec_t vectors[2]={{addr(data),1},{addr(data+1),1}};
 assert(sys_writev(alias,addr(vectors),2)==2);assert(sys_lseek(0,0,1)==2);
 assert(sys_lseek(alias,0,0)==0);data[0]=data[1]=0;
 assert(sys_readv(0,addr(vectors),2)==2&&!memcmp(data,"MN",2));assert(sys_lseek(alias,0,1)==2);
 assert((int64_t)sys_pwrite64(0,addr(data),1,UINT64_MAX)==-EINVAL);assert(sys_lseek(0,0,1)==2);
 /* A short final-page transfer followed by ENOSPC must report the bytes
  * already committed inside the current iovec, not the later error. */
 assert(sys_lseek(0,RAMFS_MAX_SIZE-3,0)==RAMFS_MAX_SIZE-3);
 memset(data,'R',8);vectors[0]=(aegis_iovec_t){addr(data),8};
 assert(sys_writev(0,addr(vectors),1)==3);assert(sys_lseek(alias,0,1)==RAMFS_MAX_SIZE);
 assert(sys_lseek(2,0,0)==0);memset(data,'B',sizeof(data));
 assert(sys_write(2,addr(data),sizeof(data))==4096); /* single atomic transfer */
 assert(sys_lseek(2,0,1)==4096);
 table.fds[4]=(vfs_file_t){.ops=&legacy_ops,.flags=VFS_O_WRONLY};
 vectors[0]=(aegis_iovec_t){addr(data),8};
 assert(sys_writev(4,addr(vectors),1)==3);assert(table.fds[4].offset==3);
 assert(!ramfs_unlink(&fs,"pos"));
 for(unsigned i=0;i<4;i++)table.fds[i].ops->close(table.fds[i].priv);
 assert(!ramfs_busy(&fs)&&host_pages==0);
 memset(&table.fds,0,sizeof(table.fds));
 assert(!ramfs_open(&fs,"concurrent",VFS_O_CREAT|VFS_O_RDWR,0600,&table.fds[0]));
 assert(sys_dup(0)==1);pthread_t pa,pb;
 assert(!pthread_create(&pa,0,position_writer,(void*)0));
 assert(!pthread_create(&pb,0,position_writer,(void*)1));pthread_join(pa,0);pthread_join(pb,0);
 assert(sys_lseek(0,0,1)==200);assert(sys_pread64(0,addr(data),200,0)==200);
 unsigned ac=0,bc=0;for(unsigned i=0;i<200;i++){ac+=data[i]=='A';bc+=data[i]=='B';}assert(ac==100&&bc==100);
 assert(!ramfs_unlink(&fs,"concurrent"));table.fds[0].ops->close(table.fds[0].priv);table.fds[1].ops->close(table.fds[1].priv);
 assert(!ramfs_busy(&fs)&&host_pages==0);
 puts("ramfs syscall positions: read/write, pread/pwrite, dup, independent opens, seek-end, append, concurrent writers PASS");
}
'''
FAT_DISK = r'''
@CANON@
#include "kernel/fs/fat.c"
static uint8_t disk[272][512];
static int fail_write, fail_read_lba=-1, fail_write_lba=-1, skip_reads;
static int skip_writes, write_then_fail;
static blkdev_t *test_dev;
static int disk_read(blkdev_t *dev, uint64_t lba, uint32_t count, void *buf) {
 if (lba + count > dev->block_count) return -1;
 if (fail_read_lba >= 0 && lba <= (uint64_t)fail_read_lba && lba + count > (uint64_t)fail_read_lba) {
     if (!skip_reads) return -1;
     skip_reads--;
 }
 memcpy(buf, disk[lba], count * sizeof disk[0]);
 return 0;
}
static int disk_write(blkdev_t *dev, uint64_t lba, uint32_t count, const void *buf) {
 if (fail_write || lba + count > dev->block_count) return -1;
 if (fail_write_lba >= 0 && lba <= (uint64_t)fail_write_lba && lba + count > (uint64_t)fail_write_lba) {
     if (!skip_writes) {
         if (write_then_fail) memcpy(disk[lba], buf, count * sizeof disk[0]);
         return -1;
     }
     skip_writes--;
 }
 memcpy(disk[lba], buf, count * sizeof disk[0]);
 return 0;
}
blkdev_t *blkdev_get(const char *name) {
 return test_dev && !strcmp(name, test_dev->name) ? test_dev : 0;
}
blkdev_t *blkdev_claim(const char *name) {
 return test_dev && !strcmp(name, test_dev->name) ? test_dev : 0;
}
void blkdev_release(blkdev_t *d) { (void)d; }
static void fat_fixture(blkdev_t *dev) {
 test_dev = dev;
 s_dev = 0;
 dev->block_count = sizeof disk / sizeof disk[0];
 memset(disk, 0, sizeof disk);
 disk[0][12] = 2; /* 512-byte sectors */
 disk[0][13] = 2; /* 1 KiB clusters */
 disk[0][14] = 1; /* reserved sectors */
 disk[0][16] = 2; /* FAT copies */
 disk[0][32] = 11; disk[0][33] = 1; /* 267 sectors, 130 data clusters */
 disk[0][36] = 3; /* FAT sectors per copy */
 disk[0][44] = 2; /* root cluster */
 const uint32_t eoc = 0x0fffffff, reserved_bits = 0xf0000000, bad = 0x0ffffff7;
 memcpy(disk[1] + 2 * 4, &eoc, sizeof eoc);
 memcpy(disk[1] + 3 * 4, &reserved_bits, sizeof reserved_bits);
 memcpy(disk[2] + 3 * 4, &bad, sizeof bad); /* last data cluster */
 memcpy(disk + 4, disk + 1, 3 * sizeof disk[0]);
}
'''
FAT_IO = FAT_DISK + r'''
static void fat_mkdir_errors(blkdev_t *dev) {
    fat_fixture(dev);
    assert(!fat_ops.mount(dev->name));
    uint32_t ino;
    uint64_t free;
    fail_write_lba = cluster_lba(3);
    skip_writes = 1; /* zeroing succeeds, writing the dot entries fails */
    assert(fat_ops.mkdir("/child", 0755, 0) == -EIO);
    fail_write_lba = -1;
    assert(fat_ops.open("/child", &ino) == -ENOENT);
    assert(!fat_ops.statfs(NULL, &free) && free == 128);

    /* Both slot search and final read-modify-write can fail before the
     * parent ever receives a reference to the initialized child. */
    fail_read_lba = cluster_lba(s_root_cluster);
    for (int i = 1; i <= 2; i++) {
        skip_reads = i;
        assert(fat_ops.mkdir("/child", 0755, 0) == -EIO);
        assert(!fat_ops.statfs(NULL, &free) && free == 128);
    }
    fail_read_lba = -1;
    fail_write_lba = cluster_lba(s_root_cluster);
    assert(fat_ops.mkdir("/long directory", 0755, 0) == -EIO);
    assert(!fat_ops.statfs(NULL, &free) && free == 128);

    /* Failure reported after a completed parent write. Do not reclaim. */
    write_then_fail = 1;
    assert(fat_ops.mkdir("/child", 0755, 0) == -EIO);
    write_then_fail = 0;
    fail_write_lba = -1;
    assert(!fat_ops.open("/child", &ino));
    assert(!fat_ops.statfs(NULL, &free) && free == 127);
    char name[256];
    uint8_t type;
    assert(!fat_ops.readdir(ino, 0, name, &type) && !strcmp(name, "."));
    assert(!fat_ops.readdir(ino, 1, name, &type) && !strcmp(name, ".."));
    assert(!fat_ops.rmdir("/child", 0));
    assert(!fat_ops.statfs(NULL, &free) && free == 128);
    puts("fat: directory initialization, failed parent updates and reclamation PASS");
}

static void fat_growth(blkdev_t *dev, const char *name) {
    fat_fixture(dev);
    assert(!fat_ops.mount(dev->name));
    /* Fill the root and use clusters 3..127 so allocation touches the
     * second FAT sector. A fault in the first one targets the root link. */
    uint32_t ino;
    assert(!fat_ops.create("/fill", 0600, 0) && !fat_ops.open("/fill", &ino));
    assert(fat_ops.write(ino, "Z", 125 * 1024 - 1, 1) == 1);
    for (int i = 1; i < 32; i++) {
        char path[16];
        snprintf(path, sizeof path, "/file%d", i);
        assert(!fat_ops.create(path, 0600, 0));
    }
    fail_read_lba = s_fat_lba;
    skip_reads = 1; /* lookup succeeds, then the free-slot scan fails */
    assert(fat_ops.create(name, 0600, 0) == -EIO);
    fail_read_lba = s_fat_lba + 1; /* allocation read, not disk full */
    assert(fat_ops.create(name, 0600, 0) == -EIO);
    fail_read_lba = -1;
    fail_write_lba = s_fat_lba;
    assert(fat_ops.create(name, 0600, 0) == -EIO);
    assert(fat_ops.rename("/file1", "/moved", 0) == -EIO);
    fail_write_lba = -1;
    assert(!fat_ops.open("/file1", &ino) && fat_ops.open("/moved", &ino) == -ENOENT);
    assert(fat_ops.open(name, &ino) == -ENOENT);
    assert(fat_count_free_clusters() == 3);

    /* A failed mirror write leaves a linked but empty cluster on the
     * primary. Reusing it as free space would corrupt the directory. */
    fail_write_lba = s_fat_lba + s_fat_size;
    assert(fat_ops.create(name, 0600, 0) == -EIO);
    fail_write_lba = -1;
    assert(fat_ops.open(name, &ino) == -ENOENT);
    assert(fat_count_free_clusters() == 2);
    assert(!fat_ops.create(name, 0600, 0) && !fat_ops.open(name, &ino));

    /* A failed chain read must preserve the already linked second cluster. */
    fail_read_lba = s_fat_lba;
    assert(fat_ops.create("/next", 0600, 0) == -EIO);
    fail_read_lba = -1;
    assert(fat_ops.open("/next", &ino) == -ENOENT);
    assert(!fat_ops.open(name, &ino));
    assert(!fat_ops.create("/next", 0600, 0) && !fat_ops.open("/next", &ino));
}

int main(void) {
    blkdev_t dev = {.name="hostfat", .block_size=512, .read=disk_read, .write=disk_write};
    fat_mkdir_errors(&dev);
    fat_growth(&dev, "/short");
    fat_growth(&dev, "/Long file name.txt");
    puts("fat: failed directory growth, chain reads and retry PASS");
    fat_fixture(&dev);
    assert(!fat_ops.mount(dev.name));
    uint32_t ino, other;
    uint64_t free;
    uint8_t data[1500], actual[sizeof data];
    memset(data, 'A', sizeof data);
    assert(!fat_ops.create("/keep", 0600, 0) && !fat_ops.open("/keep", &ino));
    assert(fat_ops.write(ino, data, 0, sizeof data) == sizeof data);
    assert(!fat_ops.mkdir("/empty", 0755, 0));
    assert(!fat_ops.statfs(NULL, &free) && free == 125);

    /* A failed directory write leaves the original entry on disk. A new file
     * must not get any of its clusters, even after a failed truncate. */
    fail_write_lba = cluster_lba(s_root_cluster);
    assert(fat_ops.truncate(ino) == -EIO);
    fail_write_lba = -1;
    assert(!fat_ops.create("/other", 0600, 0) && !fat_ops.open("/other", &other));
    assert(fat_ops.write(other, "B", 0, 1) == 1);
    assert(fat_ops.read(ino, actual, 0, sizeof actual) == sizeof actual);
    assert(!memcmp(data, actual, sizeof data));

    fail_read_lba = cluster_lba(s_root_cluster);
    assert(fat_ops.truncate(ino) == -EIO);
    fail_read_lba = -1;
    fail_write_lba = cluster_lba(s_root_cluster);
    assert(fat_ops.unlink("/keep", 0) == -EIO);
    assert(fat_ops.rmdir("/empty", 0) == -EIO);
    fail_write_lba = -1;
    assert(!fat_ops.statfs(NULL, &free) && free == 124);
    assert(!fat_ops.open("/keep", &ino) && !fat_ops.open("/empty", NULL));
    assert(fat_ops.read(ino, actual, 0, sizeof actual) == sizeof actual);
    assert(!memcmp(data, actual, sizeof data));
    assert(!fat_ops.truncate(ino) && !fat_ops.file_size(ino));
    assert(!fat_ops.unlink("/keep", 0) && !fat_ops.rmdir("/empty", 0));
    assert(!fat_ops.statfs(NULL, &free) && free == 127);

    /* Once detached, an unreadable chain or a failed mirror update must
     * report an error without restoring a reference to partially freed data. */
    fail_read_lba = s_fat_lba;
    assert(fat_ops.truncate(other) == -EIO);
    fail_read_lba = -1;
    assert(!fat_ops.file_size(other));
    assert(!fat_ops.statfs(NULL, &free) && free == 127);
    assert(fat_ops.write(other, "C", 0, 1) == 1);
    fail_write_lba = s_fat_lba + s_fat_size;
    assert(fat_ops.unlink("/other", 0) == -EIO);
    fail_write_lba = -1;
    assert(fat_ops.open("/other", &other) == -ENOENT);
    assert(fat_ops.rmdir("/", 1) == -EBUSY); /* no parent entry to remove */
    puts("fat: failed directory writes preserve live chains, cleanup errors propagate PASS");
}
'''
FAT = FAT_DISK + r'''
#include "kernel/fs/fat_volume.c"
@OPEN@
@FIRSTBOOT@
@METADATA@
static void fat_metadata(uint32_t ino) {
    uintptr_t path = (uintptr_t)"/sparse";
    fd_table_t table = {.magic = FD_TABLE_MAGIC};
    ext2_inode_t before, after;
    assert(!fat_read_inode(ino, &before));
    host_task.is_user = 1;
    host_proc.fd_table = &table;
    assert(!vfs_open_ext2_inode(ino, 0, VFS_O_RDWR, &table.fds[3], 0, 0));
    assert(sys_chmod(path, 0600) == SYS_ERR(ENOCAP));
    assert(sys_fchown(3, 0, 1) == SYS_ERR(ENOCAP));
    assert(sys_utimensat(-100, path, 0, 0) == SYS_ERR(ENOCAP));
    host_proc.caps[0] = (cap_slot_t){CAP_KIND_VFS_WRITE, CAP_RIGHTS_WRITE};
    host_proc.caps[1] = (cap_slot_t){CAP_KIND_SETUID, CAP_RIGHTS_WRITE};
    assert(sys_chmod(path, 0600) == SYS_ERR(EOPNOTSUPP));
    assert(sys_chown(path, 0, 1) == SYS_ERR(EOPNOTSUPP));
    assert(sys_lchown(path, 0, 1) == SYS_ERR(EOPNOTSUPP));
    assert(sys_utimensat(-100, path, 0, 0) == SYS_ERR(EOPNOTSUPP));
    assert(sys_fchmod(3, 0600) == SYS_ERR(EOPNOTSUPP));
    assert(sys_fchown(3, 0, 1) == SYS_ERR(EOPNOTSUPP));
    assert(sys_chmod((uintptr_t)"/absent", 0600) == SYS_ERR(ENOENT));
    fail_read_lba = cluster_lba(s_root_cluster);
    assert(sys_utimensat(-100, path, 0, 0) == SYS_ERR(EIO));
    irqflags_t fl = g_rootfs->lock();
    assert(vfs_fchmod(&table.fds[3], 0600) == -EIO);
    assert(vfs_fchown(&table.fds[3], 0, 1) == -EIO);
    g_rootfs->unlock(fl);
    assert(sys_fchmod(3, 0600) == SYS_ERR(EIO));
    assert(sys_fchown(3, 0, 1) == SYS_ERR(EIO));
    fail_read_lba = -1;
    assert(!fat_read_inode(ino, &after) && !memcmp(&before, &after, sizeof before));
    table.fds[3].ops->close(table.fds[3].priv);
    host_proc = (aegis_process_t){0};
    host_task.is_user = 0;
    puts("fat: unsupported metadata changes rejected on paths and fds PASS");
}
/* Read each writer's slots through the other backend. The small in-memory
 * fixture already has a one-sector root cluster and a one-sector FAT. */
static void fat_names(blkdev_t *dev) {
 memset(disk, 0, sizeof disk);
 s_next_free = 3;
 assert(!fat_set(2, 0x0fffffff));
 const char *path = "/A Long Filename.txt";
 uint32_t ino;
 assert(!fat_ops.create(path, 0600, 1));
 assert(!fat_ops.open("/a LONG filename.TXT", &ino) && ino == (3u << 5) + 2);
 assert(fat_ops.write(ino, "data", 0, 4) == 4);
 uint8_t *slots = disk[3];
 assert(slots[0] == 0x42 && slots[32] == 1 && slots[13] == 2 && slots[45] == 2);
 assert(!memcmp(slots + 64, "ALONGF~1TXT", 11));
 assert(slots[1] == 'm' && !slots[2] && !slots[16] && slots[18] == 0xff);
 slots[64+21] |= 0xf0; /* reserved bits of the first cluster */
 fat_volume_t v = {.dev=dev, .data=3, .root=2, .clusters=96, .fat=1, .length=1,
                   .copies=1, .spc=1, .hint=3, .free=UINT32_MAX};
 ext2_inode_t root, in;
 char name[256];
 uint8_t type;
 uint64_t id;
 uint32_t pos = 0;
 assert(fat_ops.read(ino, name, 0, 4) == 4 && !memcmp(name, "data", 4));
 assert(!fv_inode(&v, EXT2_ROOT_INODE, &root));
 assert(!fv_next(&v, &root, &pos, name, &type, &id));
 assert(pos == 3 && id == 3*16 + 2 && type == 8 && !strcmp(name, path+1));
 assert(!fv_inode(&v, id, &in) && in.i_size == 4 && in.i_block[0] == 3);
 assert(fv_read(&v, &in, name, 0, 4) == 4 && !memcmp(name, "data", 4));

 /* An exact fragment has no terminator. A 255-byte name spans clusters. */
 const char *exact = "MixedCase.txt";
 assert(!fv_create(&v, 2, exact, 0, &id));
 assert(slots[96] == 0x41 && slots[96+30] == 't' && !slots[96+31]);
 assert(!fat_ops.readdir(FAT_ROOT_INO, 1, name, &type) && !strcmp(name, exact));
 char longest[256];
 for (int i=0; i<255; i++) longest[i] = 'a' + i%26;
 longest[255] = 0;
 assert(!fv_create(&v, 2, longest, 0, &id));
 assert(!fat_ops.readdir(FAT_ROOT_INO, 2, name, &type) && !strcmp(name, longest));
 assert(!fv_next(&v, &root, &pos, name, &type, &id) && fv_equal(name, "mixedcase.TXT"));
 assert(!fv_next(&v, &root, &pos, name, &type, &id) && !strcmp(name, longest));
 assert(pos == 26 && fv_next(&v, &root, &pos, name, &type, &id) == -ENOENT);

 /* Data volumes fall back to the alias. The root retains its byte-valued
  * names but reports a directory error for out-of-range fragment numbers. */
 const struct { unsigned offset; uint8_t value; const char *alias; } cases[] = {
     {64, 'B', "BLONGF~1.TXT"}, /* checksum mismatch */
     {32, 2, "ALONGF~1.TXT"},   /* wrong sequence */
     {34, 1, "ALONGF~1.TXT"},   /* high byte of the first UCS-2 unit */
     {0, 0x40, "ALONGF~1.TXT"}, /* fragment 0 */
     {0, 0x55, "ALONGF~1.TXT"}, /* fragment 21 */
 };
 for (unsigned i=0; i<sizeof cases / sizeof cases[0]; i++) {
     uint8_t *byte = slots + cases[i].offset, original = *byte;
     *byte = cases[i].value;
     pos = 0;
     assert(!fv_next(&v, &root, &pos, name, &type, &id));
     assert(!strcmp(name, cases[i].alias));
     if (cases[i].offset == 0)
         assert(fat_ops.readdir(FAT_ROOT_INO, 0, name, &type) == -EIO);
     if (cases[i].offset == 34)
         assert(!fat_ops.readdir(FAT_ROOT_INO, 0, name, &type) && !strcmp(name, path+1));
     *byte = original;
 }
 puts("fat: root and data-volume VFAT interoperability, slot bounds and alias fallback PASS");
}
static void fat_space(blkdev_t *dev) {
 uint64_t total, free;
 uint32_t ino;
 fat_fixture(dev);

 fail_read_lba = 2;
 assert(!fat_ops.mount(dev->name));
 assert(fat_ops.mount(dev->name) == -EBUSY); /* v2 refuses a second mount */
 assert(fat_ops.statfs(&total, &free) == -EIO);
 fail_read_lba = -1;
 s_dev = 0; /* v2 keeps the EBUSY guard; clear for the remount below */
 assert(!fat_ops.mount(dev->name));
 assert(!fat_ops.statfs(&total, &free) && total == 130 && free == 128);
 assert(!fat_ops.create("/space", 0600, 1) && !fat_ops.open("/space", &ino));
 assert(fat_ops.write(ino, "x", 0, 1) == 1);
 assert(!fat_ops.statfs(&total, &free) && total == 130 && free == 127);
 assert(!fat_ops.unlink("/space", 1));
 assert(!fat_ops.statfs(&total, &free) && free == 128);

 assert(!fat_ops.create("/mirror", 0600, 1) && !fat_ops.open("/mirror", &ino));
 fail_write_lba = 4;
 assert(fat_ops.write(ino, "x", 0, 1) < 0);
 assert(!fat_ops.statfs(&total, &free) && free == 127); /* primary write succeeded */
 fail_write_lba = 1;
 assert(fat_ops.write(ino, "x", 0, 1) < 0);
 assert(fat_ops.statfs(&total, &free) == -EIO);
 fail_write_lba = -1;

 memset(disk + 1, 0xff, 3 * sizeof disk[0]);
 s_dev = 0;
 assert(!fat_ops.mount(dev->name));
 assert(!fat_ops.statfs(&total, &free) && total == 130 && free == 0);
 puts("fat: mounted capacity, allocation and reclamation, failed reads/writes, full volume PASS");
}
int main(void) {
 blkdev_t dev={.name="hostfat",.block_count=128,.block_size=512,.read=disk_read,.write=disk_write};
 s_dev=&dev;s_bps=512;s_spc=1;s_fat_lba=1;s_data_lba=3;s_root_cluster=2;s_total_clusters=96;s_nfats=1;s_fat_size=1;s_next_free=3;
 assert(!fat_set(2,0x0fffffff));
 assert(fat_under_prot("/BiN/login"));assert(fat_under_prot("/LiB/loader"));assert(!fat_under_prot("/binary"));assert(fat_under_prot("/./BiN//login"));assert(fat_under_prot("/BiN/../LiB/loader"));assert(fat_path_guarded("/EtC"));
 assert(fat_ino_of((void*)1,(void*)1)==0);
 host_task.is_user=0;assert(!fat_mkdir("/etc",0755,1));host_task.is_user=1;
 assert(fat_create("/EtC/PASSWD",0600,1)==-EACCES);host_proc.admin_session=1;assert(!fat_create("/EtC/PASSWD",0600,1));
 uint32_t ino;assert(!fat_open("/etc/passwd",&ino));assert(fat_passwd_ino()==ino);
 vfs_file_t f;assert(!vfs_open_ext2_inode(ino,0,VFS_O_RDWR,&f,0,0));assert(f.kflags&VFS_KF_ACCOUNT_DB);host_proc.admin_session=0;assert(!fd_content_write_allowed(&host_proc,&f));f.ops->close(f.priv);
 assert(vfs_open_ext2_inode(ino,0,VFS_O_TRUNC,&f,0,0)==-EINVAL);
 assert(vfs_open_ext2_inode(FAT_ROOT_INO,0,VFS_O_RDWR,&f,1,0)==-EISDIR);
 host_task.is_user=0;assert(!fat_create("/sparse",0600,1));assert(!fat_open("/sparse",&ino));
 fat_metadata(ino);
 for(int i=10;i<128;i++)memset(disk[i],0xA5,512);
 assert(fat_write(ino,"A",0,1)==1);assert(fat_write(ino,"Z",1700,1)==1);
 assert(fat_write(ino,"x",1ULL<<32,1)<0);
 uint8_t data[1701];assert(fat_read(ino,data,0,sizeof data)==sizeof data);assert(data[0]=='A'&&data[1700]=='Z');for(int i=1;i<1700;i++)assert(!data[i]);
 assert(!vfs_open_ext2_inode(ino,0,VFS_O_RDWR,&f,0,0));
 check_large_seeks(&f,UINT32_MAX,-ENOSPC);f.ops->close(f.priv);
 fail_write=1;assert(fat_write(ino,"x",3000,1)<0);fail_write=0;
 assert(!fat_mkdir("/etc/aegis",0755,1));marker_absent();
 fail_read_lba=cluster_lba(s_root_cluster);marker_unavailable(-EIO);fail_read_lba=-1;marker_absent();
 uint32_t parent;fat_dirent_t pd;assert(!resolve("/etc/aegis",&parent,&pd,0,0));uint32_t plba=cluster_lba(pd.first_cluster);
 fail_read_lba=(int)plba;marker_unavailable(-EIO);fail_read_lba=-1;
 uint8_t saved[512];memcpy(saved,disk[plba],512);for(unsigned i=2;i<16;i++)disk[plba][i*32]=0xE5;
 fail_read_lba=(int)s_fat_lba;marker_unavailable(-EIO);fail_read_lba=-1;marker_absent();
 assert(!fat_set(pd.first_cluster,pd.first_cluster));marker_unavailable(-EIO);assert(!fat_set(pd.first_cluster,0x0fffffff));
 memcpy(disk[plba],saved,512);assert(!fat_create("/etc/aegis/configured",0644,1));marker_present();
 for(unsigned i=0;i<sizeof(s_fds)/sizeof(s_fds[0]);i++)assert(!s_fds[i].in_use);
 fail_read_lba=(int)plba;marker_unavailable(-EIO);fail_read_lba=-1;marker_present();
 s_dev=0;marker_unavailable(-ENODEV);s_dev=&dev;
 puts("fat firstboot: missing marker, directory/FAT read faults, corrupt chain, present marker PASS");
 puts("fat: equivalent-name protection, account authority, foreign descriptors, sparse zeroing PASS");
 fat_names(&dev);
 fat_space(&dev);
}
'''
MEMFD = r'''
#include "kernel/fs/memfd.c"
int fd_table_install(fd_table_t *t, const vfs_file_t *file){(void)t;(void)file;abort();}
uint64_t pmm_alloc_page(void){void*p=calloc(1,4096);if(p)__atomic_add_fetch(&host_frames,1,__ATOMIC_SEQ_CST);return(uintptr_t)p;}
void pmm_free_page(uint64_t p){free((void*)(uintptr_t)p);__atomic_sub_fetch(&host_frames,1,__ATOMIC_SEQ_CST);}
int pmm_ref_page(uint64_t p){(void)p;return 0;}
void vmm_zero_page(uint64_t p){memset((void*)(uintptr_t)p,0,4096);}
void vmm_write_phys_bytes(uint64_t p,uint32_t o,const void*s,uint32_t n){assert(!memfd_lock.value);memcpy((char*)(uintptr_t)p+o,s,n);}
void vmm_copy_from_phys(void*d,uint64_t p,uint32_t o,uint32_t n){memcpy(d,(char*)(uintptr_t)p+o,n);}
static void *grower(void *id){for(int i=0;i<1000;i++)assert(!memfd_truncate((uintptr_t)id,(i%8+1)*4096));return 0;}
static void partial_tail(void) {
 int id=memfd_alloc("tail");assert(id>=0);
 assert(!memfd_truncate(id,4096));
 unsigned char *p=(void*)(uintptr_t)memfd_get(id)->phys_pages[0];
 memset(p,0xA5,4096);
 assert(!memfd_truncate(id,100));
 for(int i=0;i<100;i++)assert(p[i]==0xA5);
 for(int i=100;i<4096;i++)assert(!p[i]);
 /* A mapping can dirty bytes outside EOF after the shrink. */
 memset(p+100,0xCC,3996);
 assert(!memfd_truncate(id,200));
 for(int i=100;i<200;i++)assert(!p[i]);
 assert(p[200]==0xCC);
 assert(!memfd_truncate(id,8192));
 for(int i=200;i<4096;i++)assert(!p[i]);
 assert(!memfd_truncate(id,4196));
 unsigned char *q=(void*)(uintptr_t)memfd_get(id)->phys_pages[1];
 memset(q,0xDD,100);
 assert(!memfd_truncate(id,8192));
 for(int i=0;i<100;i++)assert(q[i]==0xDD);
 for(int i=100;i<4096;i++)assert(!q[i]);
 memfd_vfs_close((void*)(uintptr_t)id);
 assert(!host_frames && !host_pages);
 puts("memfd: partial-page shrink/regrow, mapped tail writes and prefix preservation PASS");
}
int main(void){partial_tail();int id=memfd_alloc("race");assert(id>=0);pthread_t a,b;assert(!pthread_create(&a,0,grower,(void*)(uintptr_t)id));assert(!pthread_create(&b,0,grower,(void*)(uintptr_t)id));pthread_join(a,0);pthread_join(b,0);memfd_vfs_close((void*)(uintptr_t)id);assert(host_frames==0);assert(host_pages==0);puts("memfd: concurrent resize ownership and final reclamation PASS");}
'''
EXT2 = r'''
#define CONFIG_FS_EXT2 1
#include "kernel/fs/ext2.c"
#include "kernel/fs/ext2_cache.c"
#include "kernel/fs/ext2_dir.c"
#include "kernel/fs/ext2_vfs.c"
#include "kernel/fs/ext2_ops.c"
#include "kernel/fs/fat_volume.c"
#include "kernel/fs/exfat.c"
#include "kernel/fs/ext4.c"
#include "kernel/fs/journal.c"
#include "kernel/fs/disk_mount.c"
#include "kernel/fs/blkdev.c"
static uint8_t disk[256][512];
static int fail_read_lba=-1;
static int fail_next_read;
static int disk_read(blkdev_t*d,uint64_t l,uint32_t n,void*b){
    (void)d;
    if (fail_next_read) { fail_next_read = 0; return -1; }
    if (l+n>256 || (fail_read_lba>=0 && l<=(uint64_t)fail_read_lba && l+n>(uint64_t)fail_read_lba))
        return -1;
    memcpy(b,disk[l],n*512);
    return 0;
}
static int disk_write(blkdev_t*d,uint64_t l,uint32_t n,const void*b){(void)d;if(l+n>256)return -1;memcpy(disk[l],b,n*512);return 0;}
@OPEN@
@FIRSTBOOT@
@OPENAT@
@CANON@
@METADATA@
static void drop_cache(void);
static void ext2_metadata(uint32_t ino) {
    uintptr_t path = (uintptr_t)"/other", relative = (uintptr_t)"other";
    int64_t ts[4] = {17, 999999999, 23, 0};
    uintptr_t times = (uintptr_t)ts;
    ext2_inode_t before, after;
    assert(!ext2_read_inode(ino, &before));
    strcpy(host_proc.cwd, "/");
    host_proc.caps[0] = (cap_slot_t){CAP_KIND_VFS_WRITE, CAP_RIGHTS_WRITE};
    assert(sys_utimensat(3, relative, times, 0) == SYS_ERR(EOPNOTSUPP));
    assert(sys_utimensat(-100, path, times, 0x200) == SYS_ERR(EINVAL));
    assert(sys_utimensat(-100, (uintptr_t)"", times, 0) == SYS_ERR(ENOENT));
    assert(sys_utimensat(-100, path, UINT64_MAX, 0) == SYS_ERR(EFAULT));
    ts[1] = -1;
    assert(sys_utimensat(-100, path, times, 0) == SYS_ERR(EINVAL));
    ts[1] = 999999999;
    ts[3] = 1000000000;
    assert(sys_utimensat(-100, path, times, 0) == SYS_ERR(EINVAL));
    ts[3] = 0;
    const int64_t invalid_sec[] = {-1, UINT32_MAX, 1LL << 32, INT64_MAX};
    for (unsigned i = 0; i < sizeof invalid_sec / sizeof *invalid_sec; i++) {
        ts[2] = invalid_sec[i];
        assert(sys_utimensat(-100, path, times, 0) == SYS_ERR(EINVAL));
    }
    ts[2] = 23;
    uint64_t saved_seconds = host_clock_seconds;
    host_clock_seconds = UINT32_MAX;
    assert(sys_utimensat(-100, path, 0, 0) == SYS_ERR(EINVAL));
    host_clock_seconds = saved_seconds;
    host_proc.uid = 1;
    assert(sys_utimensat(-100, path, times, 0) == SYS_ERR(EACCES));
    host_proc.uid = 0;
    fd_table_t table = {.magic = FD_TABLE_MAGIC};
    host_proc.fd_table = &table;
    host_proc.caps[1] = (cap_slot_t){CAP_KIND_SETUID, CAP_RIGHTS_WRITE};
    assert(!vfs_open_ext2_inode(ino, 0, VFS_O_RDWR, &table.fds[3], 0, 0));
    /* Fail just the ownership lookup. A second read would succeed, so a
     * syscall that ignored the failed stat would go on to change the file. */
    drop_cache();
    fail_next_read = 1;
    assert(sys_fchmod(3, 0644) == SYS_ERR(EIO) && !fail_next_read);
    drop_cache();
    fail_next_read = 1;
    assert(sys_fchown(3, 0, 1) == SYS_ERR(EIO) && !fail_next_read);
    assert(!ext2_read_inode(ino, &after) && !memcmp(&before, &after, sizeof before));
    host_proc.uid = 1;
    assert(sys_fchmod(3, 0644) == SYS_ERR(EACCES));
    assert(sys_fchown(3, 1, 1) == SYS_ERR(EACCES));
    host_proc.uid = 0;
    table.fds[3].kflags |= VFS_KF_PROTECTED;
    assert(sys_fchmod(3, 0644) == SYS_ERR(EPERM));
    assert(sys_fchown(3, 0, 1) == SYS_ERR(EPERM));
    table.fds[3].kflags &= ~VFS_KF_PROTECTED;
    s_shadow_ino = ino;
    assert(sys_fchmod(3, 0644) == SYS_ERR(EACCES));
    assert(sys_fchown(3, 0, 1) == SYS_ERR(EACCES));
    s_shadow_ino = 0;
    ext2_root.writable = 0;
    assert(sys_fchmod(3, 0644) == SYS_ERR(EROFS));
    assert(sys_fchown(3, 0, 1) == SYS_ERR(EROFS));
    assert(sys_utimensat(-100, path, times, 0) == SYS_ERR(EROFS));
    ext2_root.writable = 1;
    assert(!ext2_read_inode(ino, &after) && !memcmp(&before, &after, sizeof before));
    assert(!sys_fchmod(3, 0644) && !sys_fchown(3, 0, 1));
    {
        ext2_inode_t original, current;
        cap_slot_t saved_install = host_proc.caps[2];
        host_proc.caps[2] = (cap_slot_t){0};
        assert(!ext2_read_inode(ino, &original));
        assert(original.i_uid == 0 && original.i_gid == 1);
        assert(sys_fchown(3, 7, 2) == SYS_ERR(EPERM));
        assert(!ext2_read_inode(ino, &current));
        assert(current.i_uid == 0 && current.i_gid == 1);

        assert(!sys_fchown(3, (uint64_t)-1, (uint64_t)-1));
        assert(!ext2_read_inode(ino, &current));
        assert(current.i_uid == 0 && current.i_gid == 1);
        assert(!sys_fchown(3, (uint64_t)-1, 2));
        assert(!ext2_read_inode(ino, &current));
        assert(current.i_uid == 0 && current.i_gid == 2);

        host_proc.caps[2] = (cap_slot_t){CAP_KIND_INSTALL, CAP_RIGHTS_WRITE};
        assert(!sys_fchown(3, 7, (uint64_t)-1));
        assert(!ext2_read_inode(ino, &current));
        assert(current.i_uid == 7 && current.i_gid == 2);
        assert(current.i_mode == original.i_mode);
        assert(!ext2_write_inode(ino, &original));
        host_proc.caps[2] = saved_install;
        puts("ext2: fchown ownership rule and unchanged ids PASS");
    }
    table.fds[3].ops->close(table.fds[3].priv);
    drop_cache();
    assert(!ext2_read_inode(ino, &after) && (after.i_mode & 0777) == 0644 && after.i_gid == 1);
    puts("ext2: descriptor metadata authorization, transient stat failure and persistence PASS");
    assert(!sys_utimensat(3, path, times, 0));
    assert(!ext2_read_inode(ino, &after) && after.i_atime == 17 && after.i_mtime == 23);
    ts[0] = ts[2] = -1;
    ts[1] = UTIME_OMIT;
    ts[3] = UTIME_NOW;
    assert(!sys_utimensat((uint32_t)-100, relative, times, 0x100));
    assert(!ext2_read_inode(ino, &before) && before.i_atime == 17 && before.i_mtime == host_clock_seconds);
    host_clock_seconds++;
    ts[3] = UTIME_OMIT;
    assert(!sys_utimensat(-100, path, times, 0));
    assert(!ext2_read_inode(ino, &after) && !memcmp(&before, &after, sizeof before));
    assert(!sys_utimensat(-100, path, 0, 0));
    assert(!ext2_read_inode(ino, &after) && after.i_atime == host_clock_seconds && after.i_mtime == host_clock_seconds);
    host_proc = (aegis_process_t){0};
    puts("ext2: utimensat input validation and stored seconds PASS");
}
/* Real ext2 resolution/DAC, live cap slots and the production VFS open gate.
 * Aliases to credential inodes retain AUTH; similarly named copies do not.
 * AUTH never authorizes directory traversal or any mutating open's DAC. */
static void credential_opens(void){
 host_task.is_user=0;
 assert(!ext2_create("/etc/shadow",0600,1));
 assert(!ext2_create("/etc/aegis/admin",0600,1));
 assert(!ext2_create("/shadow-copy",0600,1));
 assert(!ext2_symlink("/credential-alias","/etc/shadow",1));
 assert(!ext2_symlink("/wrong-alias","/shadow-copy",1));
 assert(!ext2_mkdir("/locked",0700,1));
 assert(!ext2_symlink("/locked/alias","/etc/shadow",1));
 /* Seed the mount-time credential/protected caches for this in-memory fs. */
 assert(!ext2_open("/etc/shadow",&s_shadow_ino));
 assert(!ext2_open("/etc/aegis/admin",&s_admin_ino));
 assert(!ext2_open("/etc/aegis",&s_etc_aegis_ino));
 uint32_t shadow=ext2_get_shadow_ino(),admin=ext2_get_admin_ino(),copy;
 assert(shadow&&admin);assert(!ext2_open("/shadow-copy",&copy));assert(copy!=shadow&&copy!=admin);
 ext2_inode_t inode;assert(!ext2_read_inode(shadow,&inode));assert(!inode.i_uid&&(inode.i_mode&0777)==0600);
 assert(ext2_write(shadow,"secret",0,6)==6);
 host_task.is_user=1;host_proc.uid=1000;host_proc.gid=1000;host_proc.admin_session=0;
 vfs_file_t f;
 assert(vfs_open("/etc/shadow",VFS_O_RDONLY,0,&f)==-EACCES);
 assert(vfs_open("/etc/aegis/admin",VFS_O_RDONLY,0,&f)==-EACCES);
 host_proc.caps[0]=(cap_slot_t){CAP_KIND_AUTH,CAP_RIGHTS_WRITE};
 assert(vfs_open("/etc/shadow",VFS_O_RDONLY,0,&f)==-EACCES);
 host_proc.caps[0].rights=CAP_RIGHTS_READ;
 assert(!vfs_open("/etc/shadow",VFS_O_RDONLY,0,&f));
 assert(f.kflags&VFS_KF_AUTH_GATED);assert(!fd_content_write_allowed(&host_proc,&f));f.ops->close(f.priv);
 assert(!vfs_open("/credential-alias",VFS_O_RDONLY,0,&f));
 assert(f.kflags&VFS_KF_AUTH_GATED);assert(((ext2_fd_priv_t*)f.priv)->ino==shadow);f.ops->close(f.priv);
 assert(!vfs_openat_ext2(2,2,"credential-alias",VFS_O_RDONLY,&f,0,0));
 assert(f.kflags&VFS_KF_AUTH_GATED);f.ops->close(f.priv);
 assert(vfs_open("/shadow-copy",VFS_O_RDONLY,0,&f)==-EACCES);
 assert(vfs_open("/wrong-alias",VFS_O_RDONLY,0,&f)==-EACCES);
 assert(vfs_open("/locked/alias",VFS_O_RDONLY,0,&f)==-EACCES);
 assert(vfs_openat_ext2(2,2,"locked/alias",VFS_O_RDONLY,&f,0,0)==-EACCES);
 /* No cached identity means no exemption, even for the familiar path. */
 uint32_t saved=s_shadow_ino;s_shadow_ino=0;
 assert(vfs_open("/etc/shadow",VFS_O_RDONLY,0,&f)==-EACCES);s_shadow_ino=saved;
 const int mutations[]={VFS_O_WRONLY,VFS_O_RDWR,VFS_O_WRONLY|VFS_O_TRUNC,
                        VFS_O_APPEND,VFS_O_WRONLY|VFS_O_APPEND,VFS_O_CREAT};
 host_proc.caps[1]=(cap_slot_t){CAP_KIND_VFS_WRITE,CAP_RIGHTS_WRITE};
 host_proc.caps[2]=(cap_slot_t){CAP_KIND_INSTALL,CAP_RIGHTS_WRITE};
 host_proc.admin_session=1;
 assert(vfs_open("/shadow-copy",VFS_O_RDONLY,0,&f)==-EACCES);
 for(unsigned i=0;i<sizeof mutations/sizeof mutations[0];i++){
  assert(vfs_open_ex("/etc/shadow",mutations[i],0,&f,1)==-EACCES);
  host_proc.caps[0].rights=CAP_RIGHTS_READ|CAP_RIGHTS_WRITE;
  assert(vfs_open_ex("/etc/shadow",mutations[i],0,&f,1)==-EACCES);
  host_proc.caps[0].rights=CAP_RIGHTS_READ;
 }
 host_proc.admin_session=0;
 assert(vfs_open("/etc/shadow",VFS_O_TRUNC,0,&f)==-EINVAL);
 assert(ext2_file_size(shadow)==6);
 /* Owner DAC still does not replace AUTH or protected-tree INSTALL. */
 host_proc.uid=host_proc.gid=0;host_proc.caps[0]=(cap_slot_t){0};
 assert(vfs_open("/etc/shadow",VFS_O_RDONLY,0,&f)==-EACCES);
 assert(vfs_open("/credential-alias",VFS_O_RDONLY,0,&f)==-EACCES);
 assert(vfs_open("/etc/aegis/admin",VFS_O_RDONLY,0,&f)==-EACCES);
 host_proc.caps[0]=(cap_slot_t){CAP_KIND_AUTH,CAP_RIGHTS_READ};
 assert(vfs_open_ex("/etc/aegis/admin",VFS_O_WRONLY,0,&f,1)==-EACCES);
 host_proc.caps[0].rights=CAP_RIGHTS_WRITE;
 assert(vfs_open_ex("/etc/aegis/admin",VFS_O_WRONLY,0,&f,0)==-EACCES);
 assert(s_admin_cred_last_read==host_ticks);
 assert(vfs_open_ex("/etc/aegis/admin",VFS_O_WRONLY,0,&f,1)==-EAGAIN);
 host_ticks+=ADMIN_CRED_MIN_TICKS;
 assert(!vfs_open_ex("/etc/aegis/admin",VFS_O_WRONLY,0,&f,1));f.ops->close(f.priv);
 /* Throttle is global for non-admin readers, unchanged at the boundary. */
 host_proc.uid=host_proc.gid=1000;host_proc.caps[0].rights=CAP_RIGHTS_READ;
 s_admin_cred_last_read=0;host_ticks=1000;
 assert(!vfs_open("/etc/aegis/admin",VFS_O_RDONLY,0,&f));
 assert((f.kflags&(VFS_KF_AUTH_GATED|VFS_KF_PROTECTED))==(VFS_KF_AUTH_GATED|VFS_KF_PROTECTED));f.ops->close(f.priv);
 host_proc.uid=1001;host_ticks=1199;
 assert(vfs_open("/etc/aegis/admin",VFS_O_RDONLY,0,&f)==-EAGAIN);
 assert(s_admin_cred_last_read==1000);
 host_ticks=1200;assert(!vfs_open("/etc/aegis/admin",VFS_O_RDONLY,0,&f));f.ops->close(f.priv);
 host_proc.admin_session=1;host_ticks=1201;
 assert(!vfs_open("/etc/aegis/admin",VFS_O_RDONLY,0,&f));f.ops->close(f.priv);
 assert(s_admin_cred_last_read==1200);
 host_proc.caps[0]=(cap_slot_t){0};
 assert(vfs_open("/etc/aegis/admin",VFS_O_RDONLY,0,&f)==-EACCES);
 assert(s_admin_cred_last_read==1200);
 memset(host_proc.caps,0,sizeof host_proc.caps);host_proc.admin_session=0;
 host_proc.uid=host_proc.gid=0;
 for(unsigned i=0;i<EXT2_FD_POOL;i++)assert(!s_ext2_pool[i].in_use);
 puts("credential opens: exact inode AUTH READ, aliases, DAC isolation, mutation denial, uid0 denial, throttle PASS");
}
/* Either allocation can run out first. A failed mkdir must leave the other
 * resource's bitmap and both of its free counts intact. */
static void mkdir_allocation_failures(void) {
 ext2_bgd_t group = s_bgd[0];
 uint32_t free_inodes = s_sb.s_free_inodes_count, free_blocks = s_sb.s_free_blocks_count;
 uint8_t bitmap[1024];
 assert(s_block_size == sizeof bitmap);

 memcpy(bitmap, cache_get_slot(group.bg_inode_bitmap), sizeof bitmap);
 s_sb.s_free_blocks_count = s_bgd[0].bg_free_blocks_count = 0;
 assert(ext2_mkdir("/no-blocks", 0700, 1) < 0);
 assert(s_sb.s_free_inodes_count == free_inodes);
 assert(s_bgd[0].bg_free_inodes_count == group.bg_free_inodes_count);
 assert(!memcmp(bitmap, cache_get_slot(group.bg_inode_bitmap), sizeof bitmap));
 s_sb.s_free_blocks_count = free_blocks;
 s_bgd[0].bg_free_blocks_count = group.bg_free_blocks_count;

 memcpy(bitmap, cache_get_slot(group.bg_block_bitmap), sizeof bitmap);
 s_sb.s_free_inodes_count = s_bgd[0].bg_free_inodes_count = 0;
 assert(ext2_mkdir("/no-inodes", 0700, 1) < 0);
 assert(s_sb.s_free_blocks_count == free_blocks);
 assert(s_bgd[0].bg_free_blocks_count == group.bg_free_blocks_count);
 assert(!memcmp(bitmap, cache_get_slot(group.bg_block_bitmap), sizeof bitmap));
 s_sb.s_free_inodes_count = free_inodes;
 s_bgd[0].bg_free_inodes_count = group.bg_free_inodes_count;
 puts("ext2: mkdir preserves free resources on block or inode exhaustion PASS");
}
static void drop_cache(void){assert(!ext2_sync());memset(s_cache,0,sizeof s_cache);icache_clear();}
/* Point every entry of block `blk` at `target`. */
static void crafted_pointers(uint32_t blk,uint32_t target){
 uint8_t *p=cache_get_slot(blk);assert(p);
 for(unsigned i=0;i<s_block_size/4;i++)memcpy(p+i*4,&target,4);
 cache_mark_dirty(blk);
}
/* One directory block: "." (rec_len 12) then a single entry whose rec_len
 * finishes exactly at the end of a 4 KiB block.  `parent` (0 = none) makes
 * that second entry "..", otherwise it is a plain name — so a block written
 * with parent==0 has no ".." at all. */
static void crafted_dirblock(uint32_t blk,uint32_t self,uint32_t parent){
 assert(s_block_size==4096);
 uint8_t *d=cache_get_slot(blk);assert(d);
 memset(d,0,s_block_size);
 ext2_dirent_t *e=(ext2_dirent_t*)d;
 e->inode=self;e->rec_len=12;e->name_len=1;e->file_type=EXT2_FT_DIR;e->name[0]='.';
 e=(ext2_dirent_t*)(d+12);e->rec_len=4084;
 if(parent){e->inode=parent;e->name_len=2;e->file_type=EXT2_FT_DIR;e->name[0]='.';e->name[1]='.';}
 else{e->inode=self;e->name_len=1;e->file_type=EXT2_FT_REG_FILE;e->name[0]='x';}
 cache_mark_dirty(blk);
}
/* A failed metadata read is not an empty region.  The inode's indirect pointer
 * block is unreadable, so reads that need it must fail (or stop short) instead
 * of handing back a block of zeros that a hole would also produce. */
static void crafted_block_map(uint32_t ino){
 ext2_inode_t f;assert(!ext2_read_inode(ino,&f));
 f.i_mode=EXT2_S_IFREG|0600;f.i_size=13*s_block_size;
 memset(f.i_block,0,sizeof f.i_block);
 f.i_block[12]=ext2_alloc_block(0);assert(f.i_block[12]);
 assert(cache_zero_new(f.i_block[12]));
 f.i_blocks=s_block_size/512;
 assert(!ext2_write_inode(ino,&f));drop_cache();
 uint8_t buf[2048];memset(buf,0xA5,sizeof buf);
 assert(ext2_read(ino,buf,0,1024)==1024);
 for(unsigned i=0;i<1024;i++)assert(!buf[i]);   /* real hole → zeros */
 fail_read_lba=f.i_block[12]*f.i_blocks;memset(buf,0xA5,sizeof buf);
 assert(ext2_read(ino,buf,12*s_block_size,1024)==-EIO);
 for(unsigned i=0;i<1024;i++)assert((uint8_t)buf[i]==0xA5); /* buffer untouched */
 assert(ext2_read(ino,buf,11*s_block_size,2048)==1024);  /* short read at the fault */
 fail_read_lba=-1;drop_cache();
 assert(ext2_read(ino,buf,12*s_block_size,1024)==1024);  /* readable again */
}
/* A crafted directory scan must terminate.  On a 4 KiB volume an inode
 * claiming i_size=0xFFFFFFFF, with every block pointer aimed at one block and
 * no "..", drives the 32-bit position counter to 0xFFFFF000; the next
 * += rec_len used to wrap to 0 and restart the walk forever.  ext2_dir_size
 * bounds that scan at 0xFFFFEFFF, i.e. the last whole block. */
static void crafted_dir_scan(uint32_t ino){
 const uint32_t bad=13,ptr=14,outer=15,inner=16,ok=17;
 drop_cache();                       /* flush the 1 KiB image */
 s_block_size=4096;drop_cache();     /* the volume this case is crafted for */
 /* Root only has to be a directory here; the scan starts at `ino`. */
 ext2_inode_t root={.i_mode=EXT2_S_IFDIR|0777,.i_links_count=2};
 assert(!ext2_write_inode(EXT2_ROOT_INODE,&root));
 crafted_dirblock(bad,ino,0);crafted_dirblock(ok,ino,EXT2_ROOT_INODE);
 crafted_pointers(ptr,bad);crafted_pointers(outer,inner);crafted_pointers(inner,bad);
 /* Every block pointer names the same block: 12 direct slots, the indirect
  * block and both levels of the double-indirect one.  i_size is not
  * block-aligned, so only the scan (never the walk) sees this inode. */
 ext2_inode_t dir={.i_mode=EXT2_S_IFDIR|0777,.i_links_count=2,.i_size=0xFFFFFFFFu};
 for(unsigned i=0;i<12;i++)dir.i_block[i]=bad;
 dir.i_block[12]=ptr;dir.i_block[13]=outer;
 assert(!ext2_write_inode(ino,&dir));
 int prot=0;uint32_t out=0;
 assert(ext2_openat_protected(ino,EXT2_ROOT_INODE,".",&out,&prot)==-EACCES);
 /* With ".." present the same walk resolves instead of running out.  i_size
  * stays above the ext2_dir_size cap but block-aligned, which the real walk
  * requires of any directory it descends into. */
 dir.i_size=0xFFFFF000u;
 dir.i_block[0]=ok;dir.i_block[12]=0;dir.i_block[13]=0;
 assert(!ext2_write_inode(ino,&dir));drop_cache();
 prot=0;out=0;
 assert(!ext2_openat_protected(ino,EXT2_ROOT_INODE,".",&out,&prot));
 assert(out==ino);
 s_block_size=1024;drop_cache();   /* leave the fixture as it was */
}
static void ext2_read_errors(void){
 const unsigned block = s_block_size;
 uint8_t data[2048];
 uint32_t ino;
 ext2_inode_t inode;
 vfs_file_t f;
 assert(sizeof data == 2 * block);
 assert(!ext2_create("/read-errors", 0600, 1));
 assert(!ext2_open("/read-errors", &ino));
 assert(ext2_write(ino, "x", sizeof data - 1, 1) == 1);
 assert(!ext2_read_inode(ino, &inode));
 assert(!inode.i_block[0] && inode.i_block[1]);
 assert(!vfs_open("/read-errors", VFS_O_RDONLY, 0, &f));
 drop_cache();
 fail_read_lba = inode.i_block[1] * (block / 512);
 assert(f.ops->read(f.priv, data, block, block) == -EIO); /* direct */
 assert(f.ops->read(f.priv, data, block, 1) == -EIO);     /* cache fill */
 assert(f.ops->read(f.priv, data, 0, sizeof data) == (int)block);
 assert(f.ops->read(f.priv, data, 0, block + 1) == (int)block);
 assert(f.ops->read(f.priv, data, sizeof data, 1) == 0); /* EOF */
 fail_read_lba = -1;
 assert(f.ops->read(f.priv, data, sizeof data - 1, 1) == 1 && data[0] == 'x');
 f.ops->close(f.priv);
 assert(!ext2_unlink("/read-errors", 1));
 puts("ext2: initial and partial data read errors, EOF and retry PASS");
}
static void ext2_partial_write_times(void) {
 _Alignas(4096) char data[2048];
 char prefix[1024];
 vfs_file_t f;
 k_stat_t before, after;
 uint32_t free_blocks = s_sb.s_free_blocks_count;
 uint16_t group_free_blocks = s_bgd[0].bg_free_blocks_count;
 assert(sizeof prefix == s_block_size && sizeof data == 2 * sizeof prefix);
 memset(data, 'x', sizeof data);
 assert(!ext2_create("/partial-write", 0600, 1));
 assert(!vfs_open("/partial-write", VFS_O_RDWR, 0, &f));
 assert(!f.ops->stat(f.priv, &before));
 s_sb.s_free_blocks_count = s_bgd[0].bg_free_blocks_count = 1;

 host_clock_seconds++;
 assert(f.ops->write(f.priv, data, sizeof data) == sizeof prefix);
 assert(!f.ops->stat(f.priv, &after));
 assert(after.st_size == sizeof prefix);
 assert(after.st_mtime == host_clock_seconds && after.st_ctime == host_clock_seconds);
 assert(after.st_mtime > before.st_mtime && after.st_ctime > before.st_ctime);
 assert(f.ops->read(f.priv, prefix, 0, sizeof prefix) == sizeof prefix);
 assert(!memcmp(prefix, data, sizeof prefix));

 host_clock_seconds++;
 assert(f.ops->write(f.priv, data, 1) == -EIO);
 assert(!f.ops->stat(f.priv, &before));
 assert(before.st_mtime == after.st_mtime && before.st_ctime == after.st_ctime);
 s_sb.s_free_blocks_count = free_blocks - 1;
 s_bgd[0].bg_free_blocks_count = group_free_blocks - 1;
 f.ops->close(f.priv);
 assert(!ext2_unlink("/partial-write", 1));
 puts("ext2: partial write updates mtime/ctime, zero progress preserves them PASS");
}
int main(void){
 blkdev_t dev={.block_count=256,.block_size=512,.read=disk_read,.write=disk_write};s_dev=&dev;s_mounted=1;s_block_size=1024;s_num_groups=1;
 s_sb.s_inodes_count=32;s_sb.s_blocks_count=128;s_sb.s_blocks_per_group=128;s_sb.s_inodes_per_group=32;s_sb.s_inode_size=128;s_sb.s_first_data_block=1;
 s_bgd=&ext2_root.first;
 s_bgd[0].bg_block_bitmap=2;s_bgd[0].bg_inode_bitmap=3;s_bgd[0].bg_inode_table=4;s_bgd[0].bg_free_blocks_count=110;s_bgd[0].bg_free_inodes_count=22;
 s_sb.s_free_blocks_count=s_bgd[0].bg_free_blocks_count;s_sb.s_free_inodes_count=s_bgd[0].bg_free_inodes_count;
 memset(disk[4],0xff,2);disk[6][0]=0xff;disk[6][1]=3;
 ext2_inode_t root={.i_mode=EXT2_S_IFDIR|0777,.i_links_count=2};assert(!ext2_write_inode(2,&root));
 assert(!ext2_dir_add_entry(2,2,".",EXT2_FT_DIR));assert(!ext2_dir_add_entry(2,2,"..",EXT2_FT_DIR));
 ext2_read_errors();
 ext2_partial_write_times();
 assert(!ext2_create("/held",0600,1));uint32_t ino;assert(!ext2_open("/held",&ino));assert(ext2_write(ino,"safe",0,4)==4);
 ext2_fd_priv_t *held=ext2_pool_alloc(ino);assert(held);assert(!ext2_unlink("/held",1));char data[8];assert(s_ext2_ops.read(held,data,0,4)==4&&!memcmp(data,"safe",4));
 assert(!ext2_create("/other",0600,1));uint32_t other;assert(!ext2_open("/other",&other)&&other!=ino);ext2_pool_free(held);ext2_inode_t old;
 ext2_metadata(other);
 /* Even before the first clock sync, a freed inode isn't an orphan link. */
 assert(!ext2_read_inode(ino,&old)&&old.i_dtime>s_sb.s_inodes_count);
 assert(ext2_write(2,"BAD",0,3)==-EISDIR);vfs_file_t f;assert(vfs_open_ext2_inode(2,0,VFS_O_WRONLY,&f,1,0)==-EISDIR);assert(vfs_open_ext2_inode(other,0,VFS_O_TRUNC,&f,1,0)==-EINVAL);
 assert(!vfs_open_ext2_inode(other,0,VFS_O_RDWR,&f,0,0));
 check_large_seeks(&f,ext2_max_file_size(&ext2_root),-EFBIG);f.ops->close(f.priv);
 host_proc.uid=11;host_proc.gid=11;assert(!ext2_mkdir("/private",0700,1));assert(!ext2_create("/private/readable",0644,1));
 host_proc.uid=12;host_proc.gid=12;uint32_t x;assert(ext2_open("/private/readable",&x)==-EACCES);assert(ext2_symlink("/private/link","/other",1)<0);assert(ext2_link("/other","/private/link",1)<0);
 host_proc.uid=0;host_proc.gid=0;assert(!ext2_mkdir("/grant",0777,1));assert(!ext2_mkdir("/grant/child",0777,1));assert(!ext2_mkdir("/outside",0777,1));
 uint32_t grant,child;assert(!ext2_open("/grant",&grant));assert(!ext2_open("/grant/child",&child));int prot=0;assert(!ext2_openat_protected(child,grant,".",&x,&prot));assert(!ext2_rename("/grant/child","/outside/child",1));assert(ext2_openat_protected(child,grant,"..",&x,&prot)==-EACCES);
 /* Renaming into one's own subtree must leave every source name intact,
  * including when the destination parent is reached through a symlink. */
 assert(!ext2_mkdir("/cycle",0777,1));assert(!ext2_mkdir("/cycle/child",0777,1));
 uint32_t cycle,cycle_child;assert(!ext2_open("/cycle",&cycle));assert(!ext2_open("/cycle/child",&cycle_child));
 assert(ext2_rename("/cycle","/cycle/child/moved",0)==-EINVAL);
 assert(ext2_rename("/cycle","/cycle/moved",0)==-EINVAL);
 assert(!ext2_symlink("/alias-child","/cycle/child",1));
 assert(ext2_rename("/cycle","/alias-child/moved",0)==-EINVAL);
 assert(!ext2_open("/cycle",&x)&&x==cycle);assert(!ext2_open("/cycle/child",&x)&&x==cycle_child);
 assert(!ext2_rename("/cycle","/cycle",0));
 assert(!ext2_rename("/cycle","/moved-cycle",0));
 assert(!ext2_open("/moved-cycle/child",&x)&&x==cycle_child);
 assert(!ext2_create("/destination",0600,1));uint32_t dst;assert(!ext2_open("/destination",&dst));assert(ext2_write(dst,"old",0,3)==3);held=ext2_pool_alloc(dst);assert(!ext2_rename("/other","/destination",1));assert(s_ext2_ops.read(held,data,0,3)==3&&!memcmp(data,"old",3));ext2_pool_free(held);
 assert(!ext2_read_inode(dst,&old)&&old.i_dtime>s_sb.s_inodes_count);
 assert(!old.i_links_count&&!old.i_blocks&&!old.i_size);
 assert(!ext2_open("/destination",&x)&&x==other);
 s_sb.s_wtime=1700000000;
 assert(!ext2_create("/early",0600,1));assert(!ext2_open("/early",&dst));
 assert(!ext2_unlink("/early",1));assert(!ext2_read_inode(dst,&old)&&old.i_dtime==s_sb.s_wtime);
 assert(!ext2_mkdir("/empty",0700,1));assert(!ext2_open("/empty",&dst));held=ext2_pool_alloc(dst);assert(!ext2_rmdir("/empty",1));assert(!ext2_read_inode(dst,&old)&&!old.i_dtime);
 host_clock_seconds=1700001000;
 ext2_pool_free(held);assert(!ext2_read_inode(dst,&old)&&old.i_dtime==host_clock_seconds);
 host_task.is_user=0;assert(!ext2_mkdir("/etc",0755,1));assert(!ext2_mkdir("/etc/aegis",0755,1));marker_absent();
 drop_cache();fail_read_lba=s_bgd[0].bg_inode_table*2;marker_unavailable(-EIO);fail_read_lba=-1;marker_absent();
 uint32_t parent;assert(!ext2_open("/etc/aegis",&parent));ext2_inode_t pd;assert(!ext2_read_inode(parent,&pd));uint32_t plba=pd.i_block[0]*2;
 drop_cache();fail_read_lba=(int)plba;marker_unavailable(-EIO);fail_read_lba=-1;marker_absent();
 drop_cache();uint8_t saved[1024];memcpy(saved,disk[plba],1024);disk[plba][4]=0;disk[plba][5]=0;marker_unavailable(-EIO);memcpy(disk[plba],saved,1024);drop_cache();marker_absent();
 assert(!ext2_create("/etc/aegis/configured",0644,1));marker_present();for(unsigned i=0;i<EXT2_FD_POOL;i++)assert(!s_ext2_pool[i].in_use);
 drop_cache();fail_read_lba=(int)plba;marker_unavailable(-EIO);fail_read_lba=-1;marker_present();
 s_mounted=0;marker_unavailable(-ENODEV);s_mounted=1;
 mkdir_allocation_failures();
 credential_opens();
 assert(!ext2_create("/crafted",0600,1));uint32_t crafted;assert(!ext2_open("/crafted",&crafted));
 crafted_block_map(crafted);
 crafted_dir_scan(crafted);
 puts("ext2: unreadable indirect block errors instead of reading zeros, crafted directory scan terminates PASS");
 puts("ext2 firstboot: missing marker, inode/directory read faults, corrupt record, present marker PASS");
 puts("ext2: retained unlinked inode, content type, truncate DAC, ancestor DAC, confined moves PASS");
}
'''

GPT = r'''
#include "kernel/fs/gpt.c"
#include "kernel/fs/blkdev.c"
#include "kernel/fs/cryptroot.h"
#include "kernel/fs/cryptroot_crypto.c"
#define HEADER_SECTORS 8u
''' + function('kernel/fs/cryptroot.c', 'crypt_read') + '\n' + function('kernel/fs/cryptroot.c', 'crypt_write') + r'''
static uint8_t disk[4096];
static int disk_read(blkdev_t*d,uint64_t l,uint32_t n,void*b){(void)d;assert(!l&&n==1);memcpy(b,disk,4096);return 0;}
static int disk_write(blkdev_t*d,uint64_t l,uint32_t n,const void*b){(void)d;assert(!l&&n==1);memcpy(disk,b,4096);return 0;}
static uint8_t table[34][512];
static int layout_ok(blkdev_t *d){(void)d;return 0;}
static uint8_t backing[20*4096];
static unsigned reads,writes;
static int batch_read(blkdev_t*d,uint64_t l,uint32_t n,void*b){
 assert(n && n<=16 && l+n<=d->block_count);
 reads++;memcpy(b,backing+4096*l,4096*n);return 0;
}
static int batch_write(blkdev_t*d,uint64_t l,uint32_t n,const void*b){
 assert(n && n<=16 && l+n<=d->block_count);
 writes++;memcpy(backing+4096*l,b,4096*n);return 0;
}
/* Re-enter before consuming the outer buffer to force contention without
 * relying on host thread scheduling. Forward both writes to the 4Kn disk. */
struct write_probe { blkdev_t *view,*part; unsigned batches,singles; };
static int probe_write(blkdev_t *d,uint64_t l,uint32_t n,const void *b){
 struct write_probe *p=d->priv;
 if(l==HEADER_SECTORS){
   assert(n==8);
   if(++p->batches==1) return -1;
   uint8_t other[4096];
   memset(other,0x39,sizeof other);
   assert(!crypt_write(p->view,8,8,other));
 } else {
   assert(n==1 && l==HEADER_SECTORS+8+p->singles);
   p->singles++;
 }
 return gpt_part_write(p->part,l,n,b);
}
static void check_runs(void){
 blkdev_t d={.block_count=20,.block_size=4096,.read=batch_read,.write=batch_write};
 gpt_part_priv_t p={.parent=&d,.lba_offset=1};
 blkdev_t v={.block_count=18*8,.block_size=512,.priv=&p};
 uint8_t buf[18*4096];
 memset(backing,0x53,sizeof(backing));
 memset(buf,0x94,sizeof(buf));
 assert(!gpt_part_write(&v,0,144,buf) && writes==2 && !reads);
 assert(!gpt_part_read(&v,0,144,buf) && reads==2);
 memset(buf,0xa3,sizeof(buf));
 reads=writes=0;
 assert(!gpt_part_write(&v,1,142,buf) && writes==3 && reads==2);
 assert(!gpt_part_read(&v,1,142,buf) && reads==5);
 for(unsigned i=0;i<sizeof(backing);i++){
   int edge=i<4096 || i>=19*4096;
   assert(backing[i]==(edge?0x53:i<4608 || i>=19*4096-512?0x94:0xa3));
 }
 assert(!memcmp(buf,backing+4608,142*512));
 puts("gpt: 4Kn full runs bypass bounce, unaligned edges preserved PASS");
 /* A 64 KiB encrypted write through a 512e GPT view should be one native
  * write, not 128 read-modify-writes. Check the XTS unit boundaries too. */
 v.read=gpt_part_read;
 v.write=gpt_part_write;
 crypt_priv_t c={.parent=&v};
 uint8_t key[64];
 for(unsigned i=0;i<64;i++) key[i]=(uint8_t)i;
 cryptroot_xts_init(&c.xts,key);
 blkdev_t view={.block_count=v.block_count-HEADER_SECTORS,.block_size=512,.priv=&c};
 reads=writes=0;
 /* Writeback holds the ext2 lock with interrupts masked. Neither allocation
  * rollback nor freeing a mapping may wait for a remote TLB flush here. */
 spinlock_t fs_lock=SPINLOCK_INIT;
 check_alloc_locks=1;
 irqflags_t flags=spin_lock_irqsave(&fs_lock);
 assert(!crypt_write(&view,0,128,buf) && !reads && writes==1);
 spin_unlock_irqrestore(&fs_lock,flags);
 check_alloc_locks=0;
 assert(!host_locks);
 for(unsigned i=0;i<65536;i++) assert(buf[i]==0xa3);
 assert(memcmp(backing+8192,buf,512) && memcmp(backing+8192,backing+8704,512));
 assert(!crypt_read(&view,0,128,buf) && reads==1);
 for(unsigned i=0;i<65536;i++) assert(buf[i]==0xa3);
 memset(buf,0x71,512);
 assert(!crypt_write(&view,2,1,buf) && reads==2 && writes==2);
 assert(!crypt_read(&view,0,8,buf));
 for(unsigned i=0;i<4096;i++) assert(buf[i]==(i/512==2 ? 0x71 : 0xa3));
 assert(crypt_write(&view,view.block_count,1,buf)<0 && writes==2 && !host_pages);
 puts("gpt: encrypted 64 KiB = one 4Kn request; partial write preserves neighbors PASS");

 struct write_probe probe={.view=&view,.part=&v};
 blkdev_t parent={.write=probe_write,.priv=&probe};
 c.parent=&parent;
 memset(buf,0x87,4096);
 check_alloc_locks=1;
 flags=spin_lock_irqsave(&fs_lock);
 assert(crypt_write(&view,0,8,buf)<0 && probe.batches==1 && writes==2);
 assert(!crypt_write(&view,0,8,buf) && probe.batches==2 && probe.singles==8);
 spin_unlock_irqrestore(&fs_lock,flags);
 check_alloc_locks=0;
 assert(!host_locks && !host_pages);
 c.parent=&v;
 assert(!crypt_read(&view,0,16,buf));
 for(unsigned i=0;i<8192;i++) assert(buf[i]==(i<4096 ? 0x87 : 0x39));
 puts("gpt: locked writeback avoids KVA, releases batch on error, preserves both nested writes PASS");
}
static int read_table(blkdev_t *d,uint64_t l,uint32_t n,void *b){
 (void)d;assert(l<34 && n==1);memcpy(b,table[l],512);return 0;
}
static void check_partitions(void){
 check_runs();
 blkdev_t drive={.name="test",.block_count=8192,.block_size=512,.read=read_table};
 assert(!blkdev_register(&drive));
 gpt_header_t *hdr=(void *)table[1];
 memcpy(hdr->signature,"EFI PART",8);hdr->header_size=92;hdr->my_lba=1;
 hdr->first_usable_lba=34;hdr->last_usable_lba=8158;
 hdr->partition_entry_lba=2;hdr->partition_entry_size=128;hdr->num_partition_entries=128;
 gpt_entry_t *e=(void *)table[2];
 memcpy(e[0].type_guid,linux_data,16);e[0].start_lba=100;e[0].end_lba=299;
 memcpy(e[9].type_guid,basic_data,16);e[9].start_lba=300;e[9].end_lba=500;
 memcpy(e[12].type_guid,k_aegis_guid_prefix,8);e[12].start_lba=501;e[12].end_lba=900;
 const uint8_t efi[16]={0x28,0x73,0x2a,0xc1,0x1f,0xf8,0xd2,0x11,0xba,0x4b,0x00,0xa0,0xc9,0x3e,0xc9,0x3b};
 memcpy(e[13].type_guid,efi,16);e[13].start_lba=1000;e[13].end_lba=1100;
 e[14]=e[13];e[14].start_lba=1101;e[14].end_lba=1200;
 for(int i=0;i<10;i++)e[14].name[i]="Aegis Boot"[i];
 e[127].type_guid[0]=1;e[127].start_lba=500;e[127].end_lba=505;
 for(int valid=0;valid<=1;valid++){
   hdr->partition_array_crc32=crc32_compute((void*)e,16384);hdr->header_crc32=0;
   hdr->header_crc32=crc32_compute(table[1],92);
   assert(gpt_scan("test")==valid*4);
   assert(blkdev_count()==1+valid*4);
   e[127].start_lba=901;e[127].end_lba=950;
 }
 blkdev_t *root=blkdev_get("testp1");
 assert(root && root->start==501 && root->system);
 blkdev_t crypt={.name="crypt",.parent=root};
 assert(!blkdev_register(&crypt) && blkdev_claim("crypt")==&crypt);
 assert(!blkdev_claim_change("test",0) && !blkdev_claim_change("testp1",0));
 assert(!blkdev_get("testb14") && !blkdev_get("testd14") && !blkdev_get("testd15"));
 blkdev_t *boot=blkdev_get("testb15");
 assert(boot && boot->start==1101 && boot->system==BLK_BOOT_FILES);
 assert(!blkdev_claim_version(boot->name,boot->generation+1));
 assert(blkdev_claim_version(boot->name,boot->generation)==boot);
 assert(!blkdev_claim(boot->name) && !blkdev_claim_change("test",0));
 blkdev_release(boot);
 blkdev_t *a=blkdev_claim("testd1"), *b=blkdev_claim("testd10");
 assert(a && b && a->start==100 && b->start==300);
 blkdev_release(a);blkdev_release(b);blkdev_release(&crypt);
 assert(blkdev_pin_read("testd1")==a && !blkdev_claim_change("test",0));
 blkdev_unpin_read(a);
 assert(blkdev_claim_change("test",0)==&drive && !blkdev_pin_read("testd1"));
 blkdev_release(&drive);
 drive.eject=drive.flush=layout_ok;
 drive.write=a->write=disk_write;
 assert(!blkdev_claim_layout("testd1",a->generation)); /* system sibling */
 blkdev_unregister_children("test");
 assert(!blkdev_claim_layout("test",0));
 assert(blkdev_claim_layout("test",drive.generation)==&drive);
 blkdev_release(&drive);
 assert(!blkdev_register(a));
 assert(!blkdev_claim_layout("test",drive.generation)); /* not blank */
 assert(!blkdev_claim_layout("testd1",a->generation-1));
 assert(blkdev_pin_read("test")==&drive);
 assert(!blkdev_claim_layout("testd1",a->generation));
 blkdev_unpin_read(&drive);
 assert(blkdev_claim_layout("testd1",a->generation)==&drive);
 assert(!blkdev_pin_read("testd1") && !blkdev_claim("testd1"));
 assert(!blkdev_claim_change("test",0));
 blkdev_release(&drive);
 drive.eject=NULL;
 assert(!blkdev_claim_layout("testd1",a->generation));
 puts("gpt: exclusive removable layout generation, sibling and busy guards PASS");
 puts("gpt: reject overlapping maps, stable boot names, encrypted aliases and raw pins PASS");
}
static blkdev_t part;
static void *writer(void *arg){unsigned sector=(unsigned)(uintptr_t)arg;host_cpu.cpu_id=sector+1;uint8_t b[512],r[512];memset(b,sector+17,sizeof b);for(int i=0;i<2000;i++){assert(!gpt_part_write(&part,sector,1,b));assert(!gpt_part_read(&part,sector,1,r));assert(!memcmp(b,r,512));}return 0;}
int main(void){check_partitions();blkdev_t diskdev={.block_count=1,.block_size=4096,.read=disk_read,.write=disk_write};gpt_part_priv_t priv={.parent=&diskdev,.lba_offset=0};part=(blkdev_t){.block_count=8,.block_size=512,.priv=&priv};pthread_t a,b;assert(!pthread_create(&a,0,writer,(void*)0));assert(!pthread_create(&b,0,writer,(void*)1));pthread_join(a,0);pthread_join(b,0);assert(gpt_part_read(&part,UINT64_MAX,2,disk)==-1);puts("gpt: shared 4Kn bounce read/modify/write serialization and overflow bounds PASS");}
'''

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--case', choices=('devices', 'ramfs', 'ramfs-position', 'fat', 'fat-io', 'memfd', 'ext2', 'gpt'),
                    help='run just one production-code host fixture')
parser.add_argument('--no-sanitize', action='store_true',
                    help='disable sanitizers when the host runtime is unavailable')
args = parser.parse_args()

with tempfile.TemporaryDirectory(prefix='aegis-fs-security-') as temp:
    temp = Path(temp)
    for name, contents in STUBS.items():
        (temp / name).write_text(contents)
    for name, source in [('devices', DEVICES), ('ramfs', RAMFS), ('ramfs-position', RAMFS_POSITION), ('fat', FAT), ('fat-io', FAT_IO),
                         ('memfd', MEMFD), ('ext2', EXT2), ('gpt', GPT)]:
        if args.case and name != args.case:
            continue
        file = temp / f'{name}.c'
        file.write_text(COMMON + source.replace('@OPEN@', OPEN_GATE).replace('@FIRSTBOOT@', FIRSTBOOT)
                        .replace('@CANON@', function('kernel/fs/vfs.c', 'path_canonicalize'))
                        .replace('@OPENAT@', function('kernel/fs/vfs.c', 'vfs_openat_ext2'))
                        .replace('@METADATA@', METADATA))
        exe = temp / name
        sanitizers = [] if args.no_sanitize else ['-fsanitize=address,undefined']
        extra = []
        if name == 'devices':
            extra = ['-I'+str(ROOT/'kernel/core'), '-I'+str(ROOT/'kernel/drivers'),
                     '-I'+str(ROOT/'kernel/tty')]
        subprocess.run(['cc', '-O1', '-g', *sanitizers, '-pthread',
                        '-I'+str(temp), '-I'+str(ROOT), '-I'+str(ROOT/'kernel/fs'),
                        '-I'+str(ROOT/'kernel/cap'), '-I'+str(ROOT/'kernel/syscall'),
                        *extra, str(file), '-o', str(exe)], check=True)
        subprocess.run([str(exe)], check=True, timeout=60)

# Cross-file propagation is also required: the runtime checks above cannot
# substitute for the syscall keeping the lock through identity capture.
vfs = (ROOT/'kernel/fs/vfs.c').read_text()
file = (ROOT/'kernel/syscall/sys_file.c').read_text()
assert 'cap_root_gen = pin.file.cap_root_gen' in file
assert 'pin.file.cap_root_gen' in function('kernel/syscall/sys_file.c','sys_openat')
assert vfs.index('irqflags_t open_fl = g_rootfs->lock()') < vfs.index('int opened = g_rootfs->open_protected')
assert '"/etc/' not in (ROOT/'kernel/fs/dev_table.c').read_text()
print('filesystem security checks: PASS')
