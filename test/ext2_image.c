/* File-backed blkdev for ext2_filesize_test.py --images. Each phase runs in
 * a new process, so a stale kernel cache cannot make readback pass. */
#include "ext2_internal.h"
#include "fs_ops.h"
#include "mount.h"
#include "sched.h"
#include "proc.h"
#include <pthread.h>
#include <time.h>

aegis_task_t task;
aegis_process_t proc;

static FILE *disk;
static blkdev_t dev;
static int writes;
static int64_t fail_lba = -1;
static int cut, step, fail_step;
static uint64_t sectors_written;
static uint32_t largest_write;
static FILE *trace;

/* Stop after a specific completed write or barrier. No guest shutdown,
 * sync, close or cache drain. The next process has only the disk image. */
static void power_step(void)
{
    if (++step==cut) {
        assert(!fflush(disk));
        _Exit(77);
    }
}
static int image_flush(blkdev_t *d)
{
    if (step+1==fail_step) { fail_step=0; return -1; }
    assert(d==&dev && !fflush(disk));
    if (trace) fputs("flush\n",trace);
    power_step();
    return 0;
}

static int barriers;
static int flush(blkdev_t *d)
{
    barriers++;
    return d == &dev ? -1 : 0;
}

static int image_read(blkdev_t *d, uint64_t lba, uint32_t count, void *buf)
{
    assert(lba <= d->block_count && count <= d->block_count - lba);
    assert(!fseek(disk, (long)(lba * 512), SEEK_SET));
    return fread(buf, 512, count, disk) == count ? 0 : -1;
}

/* Check the actual superblock, independently of the in-memory mount. */
static uint16_t disk_state(void)
{
    uint8_t sb[1024];
    assert(!image_read(&dev,2,2,sb) && ext_u16(sb+56)==EXT2_MAGIC);
    return ext_u16(sb+58);
}

static int image_write(blkdev_t *d, uint64_t lba, uint32_t count, const void *buf)
{
    if (step+1==fail_step) { fail_step=0; return -1; }
    writes++;
    if ((int64_t)lba == fail_lba) return -1;
    assert(lba <= d->block_count && count <= d->block_count - lba);
    assert(!fseek(disk, (long)(lba * 512), SEEK_SET));
    if (fwrite(buf, 512, count, disk) != count) return -1;
    sectors_written+=count;
    if (count>largest_write) largest_write=count;
    if (trace) {
        fprintf(trace,"%llu %u\n",(unsigned long long)lba,count);
        assert(fwrite(buf,512,count,trace)==count);
    }
    power_step();
    return 0;
}

static void check_directory(void)
{
    assert(!ext2_mkdir("/many", 0755, 1));
    uint32_t dir;
    assert(!ext2_open("/many", &dir));
    for (int i = 0; i < 300; i++) {
        char path[240];
        snprintf(path, sizeof(path), "/many/%0200d", i);
        assert(!ext2_create(path, 0600, 1));
    }
    assert(ext2_file_size(dir) > 12 * s_block_size);
    vfs_file_t f;
    assert(!vfs_open("/many", VFS_O_RDONLY, 0, &f));
    char name[256], expected[256];
    uint8_t type;
    for (int i = 0; i < 302; i++) {
        assert(!f.ops->readdir(f.priv, i, name, &type));
        if (i < 2) assert(type == 4 && !strcmp(name, i ? ".." : "."));
        else {
            snprintf(expected, sizeof(expected), "%0200d", i - 2);
            assert(type == 8 && !strcmp(name, expected));
        }
    }
    assert(f.ops->readdir(f.priv, 302, name, &type));
    assert(!f.ops->readdir(f.priv, 0, name, &type) && !strcmp(name, "."));
    f.ops->close(f.priv);
}

static void secondary(void)
{
    /* The fixture is a child of a physical drive. A mount pins both. */
    blkdev_t parent = {.name = "disk", .flush = flush};
    blkdev_t other = dev;
    strcpy(other.name, "diskp1");
    other.parent = &parent;
    dev.flush = flush;
    assert(!blkdev_register(&parent) && !blkdev_register(&other));
    assert(blkdev_flush_all() < 0 && barriers == 2);
    task.is_user = 1;
    disk_options_t opt = {0};
    assert(disk_attach("diskp1", "/mnt/data", 0, 0, &opt) == -ENOCAP);
    assert(disk_check("diskp1",other.generation,0)==-ENOCAP);
    proc.caps[0] = (cap_slot_t){CAP_KIND_DISK_ADMIN, CAP_RIGHTS_READ};
    assert(disk_check("diskp1",0,0)==-EINVAL);
    assert(disk_check("diskp1",other.generation+1,0)==-EBUSY);
    assert(disk_check("diskp1",other.generation,1)==-ENOCAP);
    other.system=1;
    assert(disk_check("diskp1",other.generation,0)==-EPERM);
    other.system=0;
    assert(disk_check("diskp1",other.generation,0)==DISK_EXT2 && !writes);
    assert(!disk_attach("diskp1", "/mnt/data", 0, 0, &opt));
    assert(disk_check("diskp1",other.generation,0)==-EBUSY);
    assert(!disk_attach("fixture", "/mnt/second", 0, 0, &opt));
    assert(!blkdev_claim("fixture"));
    assert(!blkdev_claim("disk") && !blkdev_claim("diskp1"));
    assert(disk_attach("diskp1", "/mnt/other", 0, 0, &opt) == -EBUSY);
    mount_info_t info;
    assert(mount_info(0, &info) && !strcmp(info.source, "diskp1"));
    assert(!mount_covers("/mnt/database"));
    vfs_file_t f;
    k_stat_t st;
    assert(!vfs_stat_path("/mnt/data/large", &st) && st.st_dev != 2);
    uint64_t first_id = st.st_dev;
    assert(!vfs_stat_path("/mnt/second/large", &st) && st.st_dev != first_id);
    assert(!vfs_open("/mnt/second", 0, 0, &f));
    void *ctx;
    assert(mount_remove_idle("/mnt/second", &ctx) == -EBUSY);
    f.ops->close(f.priv);
    assert(mount_remove_idle("/mnt/second", &ctx) == MOUNT_FS_DISK);
    disk_destroy(ctx);
    assert(vfs_open("/mnt/data/large", VFS_O_WRONLY, 0, &f) == -EROFS);
    assert(vfs_open("/mnt/data/absent", 0, 0, &f) == -ENOENT);
    assert(!vfs_open("/mnt/data/large", 0, 0, &f));
    assert(!f.ops->write && (f.kflags & VFS_KF_NOEXEC));
    assert(!g_rootfs->ino_of(f.ops, f.priv));
    char buf[5];
    assert(f.ops->read(f.priv, buf, 0, 5) == 5 && !memcmp(buf, "start", 5));
    proc.caps[0] = (cap_slot_t){0};
    assert(f.ops->read(f.priv, buf, 0, 5) == -ENOCAP);
    proc.caps[0] = (cap_slot_t){CAP_KIND_DISK_ADMIN, CAP_RIGHTS_READ};
    f.ops->dup(f.priv);
    f.ops->close(f.priv);
    assert(mount_remove_idle("/mnt/data", &ctx) == -EBUSY);
    f.ops->close(f.priv);
    int rc;
    assert(vfs_ramfs_unlink("/mnt/data/large", &rc) && rc == -EROFS);
    assert(mount_remove_idle("/mnt/data", &ctx) == MOUNT_FS_DISK);
    disk_destroy(ctx);
    assert(!blkdev_claim("disk"));
    assert(blkdev_claim_change("disk",0) == &parent && !writes);
    blkdev_release(&parent);
    puts("read-only volume, claim, authority, busy detach and flush errors: PASS");
}

static int barrier_error, ejected;
static int test_barrier(blkdev_t *d)
{
    (void)d;
    /* Fail from the selected barrier onward, until the drive recovers. */
    if (barrier_error>1) { barrier_error--; return 0; }
    return barrier_error;
}
static int test_eject(blkdev_t *d) { (void)d; ejected++; return 0; }
static int data_read(blkdev_t *d, uint64_t lba, uint32_t count, void *buf)
{
    FILE *f=d->priv;
    assert(lba+count<=d->block_count);
    assert(!fseek(f,lba*512,SEEK_SET));
    return fread(buf,512,count,f)==count ? 0 : -1;
}
static int data_write(blkdev_t *d, uint64_t lba, uint32_t count, const void *buf)
{
    FILE *f=d->priv;
    assert(lba+count<=d->block_count);
    assert(!fseek(f,lba*512,SEEK_SET));
    return fwrite(buf,512,count,f)==count ? 0 : -1;
}
static void *parallel_writer(void *arg)
{
    unsigned worker=(uintptr_t)arg;
    char path[80], data[777], actual[777];
    for (int i=0; i<40; i++) {
        snprintf(path,sizeof(path),"/mnt/%c/worker %u round %d",worker%2?'b':'a',worker,i);
        vfs_file_t f;
        assert(!vfs_open(path,VFS_O_CREAT|VFS_O_EXCL|VFS_O_RDWR,0600,&f));
        memset(data,worker*41+i,sizeof(data));
        uint64_t pos=8190;
        assert(f.ops->write_at(f.priv,data,sizeof(data),&pos,0)==sizeof(data));
        assert(f.ops->read(f.priv,actual,8190,sizeof(actual))==sizeof(actual));
        assert(!memcmp(actual,data,sizeof(actual)));
        f.ops->close(f.priv);
        int rc;
        assert(vfs_ramfs_unlink(path,&rc) && !rc);
        if (!(i%10)) assert(!mount_sync_disks(0));
    }
    return 0;
}
static void volumes(const char *path, int reopen)
{
    char file[1024];
    assert(strlen(path)<sizeof(file) && strrchr(path,'/'));
    strcpy(file,path);
    strcpy(strrchr(file,'/')+1,"fat");
    FILE *fat=fopen(file,"r+b");
    assert(fat);
    blkdev_t drive={.name="usb0", .flush=test_barrier, .eject=test_eject};
    blkdev_t a={.name="usb0d1",.parent=&drive,.block_size=512,.block_count=131072,
                 .read=data_read,.write=data_write,.priv=disk};
    blkdev_t b=a;
    strcpy(b.name,"usb0d2");
    b.priv=fat;
    assert(!blkdev_register(&drive) && !blkdev_register(&a) && !blkdev_register(&b));
    disk_options_t opt={.generation=a.generation,.publish=1};
    task.is_user=1;
    proc.caps[0]=(cap_slot_t){CAP_KIND_DISK_ADMIN,CAP_RIGHTS_READ};
    assert(disk_attach(a.name,"/mnt/a",0,1,&opt)==-ENOCAP);
    proc.caps[0].rights=3;
    assert(!disk_attach(a.name,"/mnt/a",0,1,&opt));
    assert(!blkdev_claim(drive.name) && !blkdev_claim(a.name));
    assert(disk_attach(b.name,"/mnt/b",1,1,&opt)==-EBUSY);
    opt.generation=b.generation;
    assert(!disk_attach(b.name,"/mnt/b",1,1,&opt));
    assert(blkdev_eject(drive.name,drive.generation)==-EBUSY && !ejected);
    proc.caps[0]=(cap_slot_t){CAP_KIND_VOLUME,3};
    proc.caps[1]=(cap_slot_t){CAP_KIND_VFS_WRITE,2};
    proc.caps[2]=(cap_slot_t){CAP_KIND_VFS_READ,1};
    vfs_file_t f;
    proc.uid=123;
    assert(vfs_open("/mnt/b",0,0,&f)==-ENOCAP);
    proc.uid=0;
    if (!reopen) {
        /* The per-file sync must not dispatch to the boot disk. Keep two
         * descriptions across unlink and exercise the last-close path. */
        int result;
        vfs_file_t second;
        assert(!vfs_open("/mnt/a/held",VFS_O_CREAT|VFS_O_RDWR,0600,&f));
        assert(!vfs_open("/mnt/a/held",VFS_O_RDONLY,0,&second));
        uint64_t pos=1ULL<<40;
        assert(f.ops->write_at(f.priv,"x",1,&pos,0)==1);
        barrier_error=1;
        assert(f.ops->sync(f.priv)==-EIO);
        barrier_error=0;
        assert(!f.ops->sync(f.priv));
        assert(vfs_ramfs_unlink("/mnt/a/held",&result) && !result);
        f.ops->close(f.priv);
        char byte;
        assert(second.ops->read(second.priv,&byte,1ULL<<40,1)==1 && byte=='x');
        second.ops->close(second.priv);
        assert(!vfs_open("/mnt/b/held",VFS_O_CREAT|VFS_O_RDWR,0600,&f));
        assert(vfs_ramfs_unlink("/mnt/b/held",&result) && result==-EBUSY);
        pos=UINT32_MAX;
        assert(f.ops->write_at(f.priv,"x",1,&pos,0)==-EFBIG);
        f.ops->close(f.priv);
        assert(vfs_ramfs_unlink("/mnt/b/held",&result) && !result);
        pthread_t t[4];
        for (uintptr_t i=0;i<4;i++) assert(!pthread_create(t+i,0,parallel_writer,(void *)i));
        for (int i=0;i<4;i++) assert(!pthread_join(t[i],0));
    }
    void *ctx;
    for (int i=0;i<2;i++) {
        const char *target=i?"/mnt/b/Shared file.txt":"/mnt/a/Shared file.txt";
        const char *tmp=i?"/mnt/b/.save-test":"/mnt/a/.save-test";
        const char *dir=i?"/mnt/b/New Folder":"/mnt/a/New Folder";
        int rc;
        if (!reopen) {
            assert(vfs_ramfs_mkdir(dir,0755,&rc) && !rc);
            assert(vfs_ramfs_rmdir(dir,&rc) && !rc);
            assert(!vfs_open(target,VFS_O_CREAT|VFS_O_RDWR,0644,&f));
            uint64_t pos=0;
            assert(f.ops->write_at(f.priv,"old",3,&pos,0)==3);
            f.ops->close(f.priv);
            assert(!vfs_open(tmp,VFS_O_CREAT|VFS_O_EXCL|VFS_O_RDWR,0600,&f));
            pos=0;
            assert(f.ops->write_at(f.priv,"new ",4,&pos,0)==4);
            pos=0;
            assert(f.ops->write_at(f.priv,"payload",7,&pos,1)==7 && pos==11);
            assert(f.ops->chmod(f.priv,i?0600:0644)==0);
            f.ops->close(f.priv);
            assert(vfs_ramfs_rename(tmp,target,&rc) && !rc);
        }
        assert(!vfs_open(target,0,0,&f));
        char data[16];
        assert(f.ops->read(f.priv,data,0,sizeof(data))==11 && !memcmp(data,"new payload",11));
        proc.caps[0].rights=2;
        assert(f.ops->read(f.priv,data,0,1)==-ENOCAP);
        proc.caps[0].rights=3;
        assert(mount_remove_idle(i?"/mnt/b":"/mnt/a",&ctx)==-EBUSY);
        f.ops->close(f.priv);
    }
    int rc;
    assert(vfs_ramfs_rename("/mnt/a/Shared file.txt","/mnt/b/new",&rc) && rc==-EXDEV);
    proc.caps[0]=(cap_slot_t){CAP_KIND_DISK_ADMIN,3};
    if (!reopen) {
        /* Reopen and debugfs both check the recovered "new payload". */
        assert(!vfs_open("/mnt/a/Shared file.txt",VFS_O_RDWR,0,&f));
        uint64_t pos=0;
        assert(f.ops->write_at(f.priv,"old",3,&pos,0)==3);
        f.ops->close(f.priv);
        barrier_error=1;
        assert(mount_remove_idle("/mnt/a",&ctx)==-EIO);
        assert(mount_covers("/mnt/a") && !blkdev_claim(a.name));
        /* Data is durable, but the clean marker and its rollback both
         * fail to flush. A new write must wait for a durable dirty marker. */
        barrier_error=2;
        assert(mount_remove_idle("/mnt/a",&ctx)==-EIO);
        assert(mount_covers("/mnt/a") && !blkdev_claim(a.name) && !disk_state());
        assert(!vfs_open("/mnt/a/Shared file.txt",VFS_O_RDWR,0,&f));
        pos=0;
        assert(f.ops->write_at(f.priv,"new",3,&pos,0)==-EIO && !pos);
        barrier_error=0;
        assert(f.ops->write_at(f.priv,"new",3,&pos,0)==3 && pos==3);
        f.ops->close(f.priv);
    }
    assert(mount_detach("/mnt/a",b.generation,0,&ctx)==-ENODEV);
    assert(mount_remove_idle("/mnt/a",&ctx)==MOUNT_FS_DISK);
    assert(disk_state()==EXT2_VALID_FS);
    disk_destroy(ctx);
    assert(!blkdev_claim(drive.name) && blkdev_claim(a.name)==&a);
    blkdev_release(&a);
    if (reopen) {
        assert(!vfs_open("/mnt/b/Shared file.txt",0,0,&f));
        blkdev_disconnect(&drive);
        char byte;
        assert(f.ops->read(f.priv,&byte,0,1)==-ENODEV);
        assert(blkdev_retire(&drive)==-EBUSY);
        f.ops->close(f.priv);
        assert(mount_remove_idle("/mnt/b",&ctx)==-ENODEV);
        assert(mount_detach("/mnt/b",b.generation,1,&ctx)==MOUNT_FS_DISK);
    } else assert(mount_remove_idle("/mnt/b",&ctx)==MOUNT_FS_DISK);
    disk_destroy(ctx);
    if (!reopen) {
        barrier_error=1;
        assert(blkdev_eject(drive.name,drive.generation)==-EIO && !ejected);
        barrier_error=0;
        assert(!blkdev_eject(drive.name,drive.generation) && ejected==1);
    }
    uint64_t old=drive.generation;
    assert(!blkdev_retire(&drive) && !blkdev_register(&drive));
    assert(!blkdev_claim_version(drive.name,old));
    assert(!fclose(fat));
    puts(reopen ? "cold reopen, unplug and stale media identity: PASS" :
                  "four writers, ext2 + FAT32 siblings, replacement, barriers and eject: PASS");
}

static int modern(const char *mode)
{
    disk_options_t opt={.generation=dev.generation};
    dev.flush=image_flush;
    if (!strcmp(mode,"offline")) {
        mount_info_t info;
        assert(disk_check("fixture",dev.generation,0)==-EUCLEAN && !writes);
        assert(!mount_info(0,&info));
        int type=disk_check("fixture",dev.generation,1);
        assert(type==DISK_EXT3 || type==DISK_EXT4);
        assert(writes && !mount_info(0,&info));
        int saved=writes;
        assert(disk_check("fixture",dev.generation,0)==type);
        assert(disk_check("fixture",dev.generation,1)==-EINVAL && writes==saved);
        assert(blkdev_claim("fixture")==&dev);
        puts(type==DISK_EXT3 ? "ext3" : "ext4");
        return 0;
    }
    int dirty=!strcmp(mode,"dirty");
    int ro=dirty || !strcmp(mode,"ro") || !strcmp(mode,"badro") || !strcmp(mode,"deep") ||
           !strcmp(mode,"badread") || !strcmp(mode,"exread");
    int rc=disk_attach("fixture","/mnt/m",DISK_AUTO,!ro,&opt);
    mount_info_t info;
    if (dirty || !strcmp(mode,"badro") || !strcmp(mode,"badrw") || !strcmp(mode,"unsupported")) {
        int expected=dirty ? -EUCLEAN : !strcmp(mode,"unsupported") ? -EOPNOTSUPP : -EIO;
        if (rc!=expected) fprintf(stderr,"attach %s: got %d, expected %d\n",mode,rc,expected);
        assert(rc==expected && !writes && !mount_info(0,&info));
        assert(blkdev_claim("fixture")==&dev);
        return 0;
    }
    if (rc) fprintf(stderr,"attach %s: %d\n",mode,rc);
    assert(!rc);
    assert(mount_info(0,&info) && info.writable==!ro);
    vfs_file_t f;
    char buf[4096];
    const char *name="/mnt/m/report";
    if (!strcmp(mode,"exread") || !strcmp(mode,"exappend")) {
        assert(!strcmp(info.type,"exfat"));
        assert(!vfs_open("/mnt/m/REPORT",ro ? 0 : VFS_O_RDWR,0,&f));
        uint64_t pos=(1ULL<<32)+29;
        if (!ro) assert(f.ops->write_at(f.priv,"end",3,&pos,1)==3);
        assert(f.ops->read(f.priv,buf,(1ULL<<32)+28,4)==4 && !memcmp(buf,"\0end",4));
        k_stat_t st;
        assert(!f.ops->stat(f.priv,&st) && st.st_size==(1LL<<32)+32);
        f.ops->close(f.priv);
    } else if (!strcmp(mode,"unicode")) {
        assert(vfs_ramfs_mkdir("/mnt/m/東京",0755,&rc) && !rc);
        const char *path="/mnt/m/東京/Été-🌊.txt";
        assert(!vfs_open(path,VFS_O_CREAT|VFS_O_RDWR,0644,&f));
        uint64_t pos=0;
        assert(f.ops->write_at(f.priv,"open",4,&pos,0)==4);
        vfs_file_t g;
        assert(vfs_open("/mnt/m/東京/ÉTÉ-🌊.TXT",VFS_O_CREAT|VFS_O_EXCL,0644,&g)==-EEXIST);
        assert(vfs_open("/mnt/m/東京/\xc0\xaf",VFS_O_CREAT|VFS_O_RDWR,0644,&g)==-EINVAL);
        assert(!vfs_open("/mnt/m/gap",VFS_O_CREAT|VFS_O_RDWR,0644,&g));
        uint64_t offset=0;
        assert(g.ops->write_at(g.priv,"stay",4,&offset,0)==4);
        g.ops->close(g.priv);
        pos=8192;
        assert(f.ops->write_at(f.priv,"tail",4,&pos,0)==4);
        for (int i=0;i<52;i++) {
            char file[80];
            snprintf(file,sizeof(file),"/mnt/m/東京/épreuve numéro %d.txt",i);
            assert(!vfs_open(file,VFS_O_CREAT|VFS_O_EXCL|VFS_O_RDWR,0644,&g));
            g.ops->close(g.priv);
        }
        assert(vfs_ramfs_unlink(path,&rc) && rc==-EBUSY);
        assert(f.ops->read(f.priv,buf,8192,4)==4 && !memcmp(buf,"tail",4));
        f.ops->close(f.priv);
        assert(vfs_ramfs_rename(path,"/mnt/m/東京/final 🌊.txt",&rc) && !rc);
    } else if (!strcmp(mode,"unicode-read")) {
        assert(!vfs_open("/mnt/m/東京/FINAL 🌊.TXT",0,0,&f));
        assert(f.ops->read(f.priv,buf,0,4)==4 && !memcmp(buf,"open",4));
        assert(f.ops->read(f.priv,buf,8191,5)==5 && !memcmp(buf,"\0tail",5));
        f.ops->close(f.priv);
        assert(!vfs_open("/mnt/m/東京/ÉPREUVE NUMÉRO 51.txt",0,0,&f));
        f.ops->close(f.priv);
        assert(!vfs_open("/mnt/m/gap",0,0,&f));
        assert(f.ops->read(f.priv,buf,0,4)==4 && !memcmp(buf,"stay",4));
        f.ops->close(f.priv);
        assert(vfs_ramfs_unlink("/mnt/m/東京/final 🌊.txt",&rc) && !rc);
    } else if (!strcmp(mode,"orphans")) {
        vfs_file_t other;
        assert(!vfs_open(name,VFS_O_RDWR,0,&f));
        assert(!vfs_open("/mnt/m/temp",VFS_O_RDWR,0,&other));
        assert(vfs_ramfs_unlink(name,&rc) && !rc);
        assert(vfs_ramfs_unlink("/mnt/m/temp",&rc) && !rc);
        assert(f.ops->read(f.priv,buf,0,3)==3 && !memcmp(buf,"old",3));
        uint64_t off=3;
        assert(f.ops->write_at(f.priv,"!",1,&off,0)==1);
        assert(f.ops->read(f.priv,buf,0,4)==4 && !memcmp(buf,"old!",4));
        f.ops->close(f.priv);
        assert(other.ops->read(other.priv,buf,0,3)==3 && !memcmp(buf,"new",3));
        assert(!fflush(disk));
        _Exit(0); /* neither close nor unmount the remaining orphan */
    } else if (!strcmp(mode,"cleanup")) {
        assert(vfs_open(name,0,0,&f)==-ENOENT);
        assert(vfs_open("/mnt/m/temp",0,0,&f)==-ENOENT);
    } else if (!strcmp(mode,"groups")) {
        for (unsigned i=0;i<20;i++) {
            char path[40];
            snprintf(path,sizeof(path),"/mnt/m/file%u",i);
            assert(!vfs_open(path,VFS_O_CREAT|VFS_O_EXCL|VFS_O_RDWR,0644,&f));
            uint64_t off=0;
            assert(f.ops->write_at(f.priv,path,strlen(path),&off,0)==(int)strlen(path));
            f.ops->close(f.priv);
        }
    } else if (!strcmp(mode,"series")) {
        /* Exercise both windows and reuse of the first. A failed switch
         * can leave the next version durable, but not lose an earlier one. */
        assert(!vfs_open(name,VFS_O_RDWR,0,&f));
        if (getenv("FAULT_AT")) fail_step=atoi(getenv("FAULT_AT"));
        const char *version[]={"one","two","new"};
        unsigned done=0;
        for (;done<3;done++) {
            uint64_t off=0;
            rc=f.ops->write_at(f.priv,version[done],3,&off,0);
            if (rc<0) { assert(!off); break; }
            assert(rc==3 && off==3);
            assert(f.ops->read(f.priv,buf,0,3)==3 && !memcmp(buf,version[done],3));
        }
        if (done==3) rc=f.ops->sync(f.priv);
        if (getenv("FAULT_AT")) {
            uint64_t off=0;
            assert(rc==-EIO && !fail_step);
            assert(f.ops->write_at(f.priv,"bad",3,&off,0)==-EIO && !off);
            assert(f.ops->read(f.priv,buf,0,3)==-EIO && f.ops->sync(f.priv)==-EIO);
            f.ops->close(f.priv);
            void *ctx;
            assert(mount_remove_idle("/mnt/m",&ctx)==-EIO);
            printf("%u\n",done);
            return 0;
        }
        assert(!rc && done==3);
        assert(!image_read(&dev,2,2,buf) && !(buf[96]&4));
        f.ops->close(f.priv);
    } else if (!strcmp(mode,"failure")) {
        assert(getenv("FAULT_AT"));
        fail_step=atoi(getenv("FAULT_AT"));
        assert(fail_step>0);
        assert(vfs_ramfs_rename("/mnt/m/temp",name,&rc) && rc==-EIO);
        assert(!fail_step);
        void *ctx;
        assert(mount_remove_idle("/mnt/m",&ctx)==-EIO);
        assert(vfs_open(name,0,0,&f)==-EIO);
        return 0;
    } else if (!strcmp(mode,"overflow")) {
        assert(!vfs_open(name,VFS_O_RDWR,0,&f));
        static char oversize[1024*1024];
        uint64_t off=0;
        assert(f.ops->write_at(f.priv,oversize,sizeof(oversize),&off,0)==-E2BIG);
        assert(!off && !writes);
        assert(f.ops->read(f.priv,buf,0,sizeof(buf))==3 && !memcmp(buf,"old",3));
        f.ops->close(f.priv);
    } else if (!strcmp(mode,"badread")) {
        rc=vfs_open(name,0,0,&f);
        if (!rc) {
            assert(f.ops->read(f.priv,buf,0,sizeof(buf))==-EIO);
            f.ops->close(f.priv);
        } else assert(rc==-EIO);
    } else if (!strcmp(mode,"split")) {
        assert(!vfs_open(name,VFS_O_RDWR,0,&f));
        for (int i=0;i<360;i++) {
            uint64_t pos=(uint64_t)i*8192;
            char value='A'+i%26;
            assert(f.ops->write_at(f.priv,&value,1,&pos,0)==1);
        }
        f.ops->close(f.priv);
        assert(!vfs_open("/mnt/m/index/n310",0,0,&f));
        f.ops->close(f.priv);
        assert(!vfs_open("/mnt/m/index/added",VFS_O_CREAT|VFS_O_RDWR,0644,&f));
        f.ops->close(f.priv);
    } else if (!strcmp(mode,"split-check")) {
        assert(!vfs_open(name,VFS_O_RDWR,0,&f));
        for (int i=0;i<360;i++) {
            assert(f.ops->read(f.priv,buf,(uint64_t)i*8192,1)==1 && buf[0]=='A'+i%26);
            if (i<359) assert(f.ops->read(f.priv,buf,(uint64_t)i*8192+4096,1)==1 && !buf[0]);
        }
        f.ops->close(f.priv);
        assert(!vfs_open(name,VFS_O_RDWR|VFS_O_TRUNC,0,&f));
        f.ops->close(f.priv);
    } else if (!strcmp(mode,"deep")) {
        assert(!vfs_open(name,0,0,&f));
        for (int i=0;i<16;i++) {
            assert(f.ops->read(f.priv,buf,4096*i,4096)==4096);
            for (int k=0;k<4096;k++) assert(buf[k]==(i%2 ? 0 : 'A'+i));
        }
        f.ops->close(f.priv);
    } else if (!strcmp(mode,"ro") || !strcmp(mode,"recover") ||
               !strcmp(mode,"recover-rename") || !strcmp(mode,"read-series")) {
        assert(!vfs_open(name,0,0,&f));
        int len=f.ops->read(f.priv,buf,0,sizeof(buf));
        assert(len==3 && (!memcmp(buf,"old",3) || !memcmp(buf,"new",3) ||
               (!strcmp(mode,"read-series") && (!memcmp(buf,"one",3) || !memcmp(buf,"two",3)))));
        printf("%.3s\n",buf);
        f.ops->close(f.priv);
        if (!strcmp(mode,"recover-rename")) {
            /* The source and destination must change atomically. */
            rc=vfs_open("/mnt/m/temp",0,0,&f);
            if (!memcmp(buf,"new",3)) assert(rc==-ENOENT);
            else {
                assert(!rc);
                assert(f.ops->read(f.priv,buf,0,sizeof(buf))==3 && !memcmp(buf,"new",3));
                f.ops->close(f.priv);
            }
        }
        if (ro) assert(vfs_open(name,VFS_O_RDWR,0,&f)==-EROFS);
    } else if (!strcmp(mode,"data") || !strcmp(mode,"recover-data")) {
        /* More than the 16-slot block cache, with magic at every block
         * boundary. Exercise escaped tags as well as early eviction. */
        static uint8_t payload[17*4096], recovered[sizeof(payload)];
        memset(payload,'x',sizeof(payload));
        for (unsigned i=0;i<sizeof(payload);i+=4096)
            memcpy(payload+i,"\xc0\x3b\x39\x98",4);
        assert(!vfs_open(name,VFS_O_RDWR,0,&f));
        if (!strcmp(mode,"data")) {
            uint64_t off=0;
            assert(f.ops->write_at(f.priv,payload,sizeof(payload),&off,0)==sizeof(payload));
        } else {
            int len=f.ops->read(f.priv,recovered,0,sizeof(recovered));
            if (len==3) { assert(!memcmp(recovered,"old",3)); puts("old"); }
            else {
                assert(len==sizeof(payload) && !memcmp(recovered,payload,sizeof(payload)));
                puts("new");
            }
        }
        f.ops->close(f.priv);
    } else if (!strcmp(mode,"replace")) {
        assert(vfs_ramfs_rename("/mnt/m/temp",name,&rc) && !rc);
    } else if (!strcmp(mode,"exercise")) {
        assert(vfs_ramfs_mkdir("/mnt/m/folder",0755,&rc) && !rc);
        assert(!vfs_open("/mnt/m/folder/file",VFS_O_RDWR|VFS_O_CREAT,0600,&f));
        memset(buf,'q',sizeof(buf));
        memcpy(buf,"\xc0\x3b\x39\x98",4);
        uint64_t off=0;
        for (int i=0;i<20;i++) assert(f.ops->write_at(f.priv,buf,sizeof(buf),&off,0)==4096);
        off=!strcmp(info.type,"exfat") ? off+31 : (1ULL<<32)+31;
        assert(f.ops->write_at(f.priv,"xyz",3,&off,0)==3);
        assert(f.ops->read(f.priv,buf,off-4,4)==4 && !memcmp(buf,"\0xyz",4));
        assert(!f.ops->sync(f.priv));
        f.ops->close(f.priv);
        assert(!vfs_open("/mnt/m/folder/file",VFS_O_RDWR|VFS_O_TRUNC,0,&f));
        k_stat_t st;
        assert(!f.ops->stat(f.priv,&st) && st.st_size==0);
        assert(f.ops->read(f.priv,buf,0,1)==0);
        f.ops->close(f.priv);
        assert(vfs_ramfs_unlink("/mnt/m/folder/file",&rc) && !rc);
        assert(vfs_ramfs_rmdir("/mnt/m/folder",&rc) && !rc);
        assert(vfs_open("/mnt/m/folder",0,0,&f)==-ENOENT);
        assert(!vfs_open("/mnt/m/file",VFS_O_CREAT|VFS_O_RDWR,0644,&f));
        off=0;
        assert(f.ops->write_at(f.priv,"persist",7,&off,0)==7);
        f.ops->close(f.priv);
        printf("%s: directory, positioned I/O, truncate and reclaim PASS\n",info.type);
    } else if (!strcmp(mode,"excreate")) {
        for (unsigned i=0;i<2;i++) {
            assert(!vfs_open(i ? "/mnt/m/temporary name.txt" : name,
                             VFS_O_CREAT|VFS_O_RDWR,0644,&f));
            uint64_t off=0;
            assert(f.ops->write_at(f.priv,i ? "new" : "old",3,&off,0)==3);
            f.ops->close(f.priv);
        }
        assert(vfs_ramfs_rename("/mnt/m/temporary name.txt","/mnt/m/temp",&rc) && !rc);
        assert(vfs_ramfs_rename("/mnt/m/temp",name,&rc) && !rc);
    } else assert(0);
    void *ctx;
    assert(mount_remove_idle("/mnt/m",&ctx)==MOUNT_FS_DISK);
    disk_destroy(ctx);
    if (ro) assert(!writes);
    return 0;
}

static void bench_overwrite(uint32_t ino, unsigned size)
{
    static uint8_t data[65536];
    unsigned ops=2*1024*1024/size;
    /* Preallocate outside the timing and include the final retirement. */
    assert(ext2_write(ino,data,0,size)==(int)size && !ext2_sync());
    uint64_t before=sectors_written;
    int start_step=step,start_writes=writes;
    largest_write=0;
    clock_t start=clock();
    for (unsigned i=0;i<ops;i++) {
        memset(data,i,size);
        assert(ext2_write(ino,data,0,size)==(int)size);
    }
    assert(!ext2_sync());
    double elapsed=(double)(clock()-start)/CLOCKS_PER_SEC;
    int requests=writes-start_writes, flushes=step-start_step-requests;
    assert(flushes==(int)(ops*3+2) && largest_write>8 && largest_write<=128);
    memset(data,0,size);
    assert(ext2_read(ino,data,0,size)==(int)size);
    for (unsigned i=0;i<size;i++) assert(data[i]==(uint8_t)(ops-1));
    printf("%u x %u KiB: %.2f MiB/s CPU, %.2f us/op, %d barriers, %d writes, "
           "%llu sectors, largest %u KiB (includes sync)\n",ops,size/1024,
           2/elapsed,elapsed*1000000/ops,flushes,requests,
           (unsigned long long)(sectors_written-before),largest_write/2);
}

static void journal_root(const char *mode)
{
    dev.system=1;
    dev.flush=image_flush;
    if (!strcmp(mode,"reject")) {
        assert(ext2_mount("fixture")<0 && !writes);
        return;
    }
    assert(!ext2_mount("fixture") && ext2_root_journaled());
    assert(!strcmp(ext2_devname(),"fixture"));
    uint32_t ino;
    if (!strcmp(mode,"bench")) {
        assert(!ext2_open("/report",&ino));
        bench_overwrite(ino,4096);
        bench_overwrite(ino,65536);
    } else if (!strcmp(mode,"series") || !strcmp(mode,"replace")) {
        assert(getenv("IO_TRACE"));
        trace=fopen(getenv("IO_TRACE"),"wb");
        assert(trace);
        if (!strcmp(mode,"series")) {
            assert(!ext2_open("/report",&ino));
            assert(ext2_write(ino,"one",0,3)==3);
            assert(ext2_write(ino,"two",0,3)==3);
            assert(ext2_write(ino,"new",0,3)==3);
            assert(!ext2_mark_clean());
        } else assert(!ext2_rename("/temp","/report",1));
        assert(!fclose(trace));
        trace=0;
    } else if (!strcmp(mode,"read")) {
        char data[4]={0};
        assert(!ext2_open("/report",&ino) && ext2_read(ino,data,0,4)==3);
        assert(!strcmp(data,"old") || !strcmp(data,"new") ||
               !strcmp(data,"one") || !strcmp(data,"two"));
        puts(data);
    } else if (!strcmp(mode,"exercise")) {
        assert(!ext2_mkdir("/case",0755,1));
        assert(!ext2_create("/case/file",0600,1));
        assert(!ext2_open("/case/file",&ino));
        static char large[64*4096];
        memset(large,0xa5,sizeof(large));
        assert(ext2_write(ino,large,0,sizeof(large))==sizeof(large));
        assert(!ext2_link("/case/file","/alias",1));
        assert(!ext2_symlink("/sym","/alias",1));
        assert(!ext2_chmod("/alias",0640,1));
        assert(!ext2_chown("/alias",23,45,1,1));
        assert(!ext2_unlink("/sym",1));
        assert(!ext2_unlink("/alias",1));
        vfs_file_t f;
        assert(!vfs_open("/case/file",VFS_O_RDWR,0,&f));
        assert(!ext2_unlink("/case/file",1) && ext2_root.orphan==ino);
        char c;
        assert(f.ops->read(f.priv,&c,10000,1)==1 && (unsigned char)c==0xa5);
        f.ops->close(f.priv);
        assert(!ext2_root.orphan && !ext2_rmdir("/case",1));
    } else assert(0);
    assert(!ext2_sync() && !ext2_mark_clean());
}

int image_test(const char *path, const char *mode)
{
    disk = fopen(path, "r+b");
    assert(disk && !fseek(disk, 0, SEEK_END));
    dev.block_count = ftell(disk) / 512;
    dev.block_size = 512;
    dev.read = image_read;
    dev.write = image_write;
    strcpy(dev.name, "fixture");
    assert(!blkdev_register(&dev));
    if (!strncmp(mode,"root-",5)) {
        journal_root(mode+5);
        return fclose(disk);
    }
    if (!strncmp(mode,"modern-",7)) {
        if (getenv("POWER_CUT")) cut=atoi(getenv("POWER_CUT"));
        if (modern(mode+7)) return 1;
        return fclose(disk);
    }
    if (!strcmp(mode,"volumes") || !strcmp(mode,"reopen")) {
        volumes(path,!strcmp(mode,"reopen"));
        return fclose(disk);
    }
    if (!strcmp(mode, "secondary")) {
        secondary();
        return fclose(disk);
    }
    if (!strcmp(mode, "unsupported") || !strcmp(mode, "truncated")) {
        /* ext2_mount collapses probe errors to -1. Check the cause too. */
        ext2_volume_t probe;
        int expected = !strcmp(mode, "unsupported") ? -EOPNOTSUPP : -EINVAL;
        assert(ext2_volume_load(&probe, &dev) == expected);
        assert(ext2_mount("fixture") == -1 && !writes && !s_mounted);
        assert(blkdev_claim("fixture") == &dev);
        printf("%s image refused without writes: PASS\n", mode);
        return fclose(disk);
    }
    assert(!strcmp(mode, "full") || !strcmp(mode, "write") ||
           !strcmp(mode, "read") || !strcmp(mode, "truncate"));
    assert(disk_state() == EXT2_VALID_FS);
    assert(!ext2_mount("fixture") && disk_state() == 0);
    uint64_t bs = s_block_size, n = bs / 4;
    if (!strcmp(mode, "full")) {
        uint32_t ino;
        assert(!ext2_create("/fill", 0600, 1) && !ext2_open("/fill", &ino));
        char buf[4096] = {0};
        uint64_t pos = 0;
        while (s_sb.s_free_blocks_count > 3) {
            assert(ext2_write(ino, buf, pos, bs) == (int)bs);
            pos += bs;
        }
        uint32_t left = s_sb.s_free_blocks_count;
        assert(left == 3);
        /* A fresh triple-indirect branch needs four blocks. Check the
         * allocator's ENOSPC and the write API's EIO mapping separately. */
        ext2_inode_t before, inode;
        uint32_t block;
        assert(!ext2_read_inode(ino, &before));
        inode = before;
        irqflags_t flags = ext2_lock_acquire();
        assert(ext2_bmap_alloc(&ext2_root, ino, &inode, (1ULL << 40) / bs, &block) == -ENOSPC);
        ext2_lock_release(flags);
        assert(!memcmp(&inode, &before, sizeof(inode)) && s_sb.s_free_blocks_count == left);
        assert(ext2_write(ino, "x", 1ULL << 40, 1) == -EIO);
        assert(!ext2_read_inode(ino, &inode) && !memcmp(&inode, &before, sizeof(inode)));
        assert(ext2_file_size(ino) == (int64_t)pos && s_sb.s_free_blocks_count == left);
        assert(!ext2_sync());
        fail_lba = 2;
        assert(ext2_mark_clean() == -EIO && disk_state() == 0);
        fail_lba = -1;
        assert(!ext2_mark_clean() && disk_state() == EXT2_VALID_FS);
        puts("ENOSPC branch rollback and failed clean marker: PASS");
        return fclose(disk);
    }
    assert(s_num_groups > 128);
    uint64_t end = bs == 4096 ? 1ULL << 40 : 8ULL << 30;
    uint64_t cuts[] = {12 * bs, (12 + n) * bs, 1ULL << 32, (12 + n + n*n) * bs, end};
    /* Unique data on each side of each boundary makes aliasing visible. */
    const char markers[][4] = {"ABCD", "EFGH", "IJKL", "MNOP", "QRST"};
    uint32_t ino;
    if (!strcmp(mode, "write")) {
        assert(!ext2_create("/large", 0644, 1));
        assert(!ext2_open("/large", &ino));
        /* Force a genuine allocation in a later descriptor block. */
        if (dev.block_count == (1ULL << 32)) assert(s_num_groups == 16384);
        uint32_t high = ext2_alloc_block(s_num_groups - 1);
        assert(high && high >= (s_num_groups - 1) * s_sb.s_blocks_per_group);
        ext2_inode_t inode;
        assert(!ext2_read_inode(ino, &inode));
        inode.i_block[0] = high;
        inode.i_blocks = bs / 512;
        inode.i_size = bs;
        assert(cache_zero_new(high));
        assert(!ext2_write_inode(ino, &inode));
        assert(ext2_write(ino, "start", 0, 5) == 5);
        assert(ext2_write(ino, "bad", UINT64_MAX - 1, 3) == -EFBIG);
        assert(ext2_file_size(ino) == (int64_t)bs);
        for (unsigned i = 0; i < sizeof(cuts)/sizeof(*cuts); i++)
            assert(ext2_write(ino, markers[i], cuts[i] - 2, 4) == 4);
        vfs_file_t f;
        assert(!vfs_open("/large", VFS_O_WRONLY | VFS_O_APPEND, 0, &f));
        assert(f.ops->write(f.priv, "!", 1) == 1);
        f.ops->seek(f.priv, end + 3);
        assert(f.ops->write(f.priv, "?", 1) == 1);
        f.ops->close(f.priv);
        /* The final GDT block cannot be dropped if writeback fails. */
        fail_lba = (s_sb.s_first_data_block + 1 +
                    (s_num_groups - 1) / (bs / sizeof(ext2_bgd_t))) * (bs / 512);
        assert(ext2_sync() == -EIO);
        fail_lba = -1;
        assert(!ext2_sync());
        writes = 0;
        assert(!ext2_sync() && !writes);
        /* Dirty eviction must keep the only live copy on a device error.
         * Dirty unchanged blocks from the inode table and data area only
         * in this disposable fixture; sync must retry and still signal EIO. */
        uint32_t first = s_bgd[0].bg_inode_table;
        for (unsigned i = 0; i < CACHE_SLOTS; i++) {
            assert(cache_get_slot(first + i));
            cache_mark_dirty(first + i);
        }
        fail_lba = (uint64_t)first * (bs / 512);
        assert(!cache_get_slot(first + CACHE_SLOTS));
        assert(ext2_volume_cached(&ext2_root, first));
        fail_lba = -1;
        assert(ext2_sync() == -EIO);
        assert(!ext2_sync());
    } else {
        assert(!ext2_open("/large", &ino));
        k_stat_t st;
        assert(!vfs_stat_path("/large", &st));
        assert(st.st_size == (int64_t)end + 4 && st.st_blocks < 512);
        char data[8];
        assert(ext2_read(ino, data, 0, 5) == 5 && !memcmp(data, "start", 5));
        for (unsigned i = 0; i < sizeof(cuts)/sizeof(*cuts); i++) {
            assert(ext2_read(ino, data, cuts[i] - 2, 4) == 4);
            assert(!memcmp(data, markers[i], 4));
        }
        assert(ext2_read(ino, data, end + 2, 4) == 2 && !memcmp(data, "!?", 2));
        assert(ext2_read(ino, data, end - bs * 4, 8) == 8);
        assert(!memcmp(data, (char[8]){0}, 8));
        if (!strcmp(mode, "truncate")) {
            uint32_t free_before = s_sb.s_free_blocks_count;
            assert(!ext2_truncate(ino) && !ext2_file_size(ino));
            assert(s_sb.s_free_blocks_count - free_before == st.st_blocks / (bs / 512));
            assert(ext2_write(ino, "unlink", end, 6) == 6);
            assert(!ext2_unlink("/large", 1));
            check_directory();
        }
    }
    assert(!ext2_sync());
    assert(disk_state() == 0);
    assert(!ext2_mark_clean() && disk_state() == EXT2_VALID_FS);
    printf("%s: %u groups, %u-byte blocks, offset %llu PASS\n",
           mode, s_num_groups, s_block_size, (unsigned long long)end);
    return fclose(disk);
}
