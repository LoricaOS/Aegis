#!/usr/bin/env python3
"""Exercise exFAT file edits on an in-memory directory and allocation bitmap."""

from c_source import ROOT, run_host_c


run_host_c(r'''
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include "exfat.c"

static uint8_t disk[8][512];
static uint16_t upper[65536];
static uint64_t now;
void arch_clock_gettime(uint64_t *sec, uint64_t *ns) { *sec=now; *ns=990000000; }
void *kva_alloc_pages(uint64_t n) { return calloc(n,4096); }
void kva_free_pages(void *p,uint64_t n) { (void)n; free(p); }

static int read_sector(blkdev_t *dev,uint64_t lba,uint32_t n,void *buf)
{
    assert(n==1 && lba<dev->block_count);
    memcpy(buf,disk[lba],512);
    return 0;
}

static int write_sector(blkdev_t *dev,uint64_t lba,uint32_t n,const void *buf)
{
    assert(n==1 && lba<dev->block_count);
    memcpy(disk[lba],buf,512);
    return 0;
}

int main(void)
{
    blkdev_t dev={.block_count=8,.block_size=512,.read=read_sector,.write=write_sector};
    exfat_t v={.dev=&dev,.fat=1,.heap=2,.clusters=6,.spc=1,.root=2,.bitmap=3,
               .upcase=4,.upcase_clusters=1,.free=3,.hint=5,.bitmap_lba=UINT32_MAX,.upper=upper};
    disk[3][0]=7; /* root, bitmap and upcase clusters are in use */
    for (unsigned i=0;i<65536;i++) upper[i]=i>='a' && i<='z' ? i-32 : i;
    ext2_inode_t root,in;
    assert(!xf_inode(&v,XF_ROOT,&root));
    uint64_t dst,src;
    now=1709251199; /* 2024-02-29 23:59:59 UTC */
    assert(!xf_create(&v,XF_ROOT,&root,"Annual Report.txt",0,&dst));
    assert(xf_write(&v,dst,"old",0,3)==3);
    assert(!xf_inode(&v,dst,&in));
    assert(in.i_mtime==now && in.i_atime==now-1 && in.i_ctime==now);

    now+=2;
    assert(!xf_create(&v,XF_ROOT,&root,"temp",0,&src));
    now+=4;
    assert(xf_write(&v,src,"fresh",0,5)==5);
    assert(!xf_inode(&v,src,&in));
    assert(in.i_mtime==now && in.i_atime==now-1);

    /* A file from another machine can carry distinct UTC offsets.
     * Keep the original local clock fields and set +05:45 and -03:30. */
    entry_set_t set;
    assert(!load_set(&v,src,&set));
    set.e[0][4]|=2; /* hidden */
    set.e[0][23]=0x97;
    set.e[0][24]=0xf2;
    assert(!save_set(&v,&set));
    uint32_t mtime=now-23*900, atime=now-1+14*900;
    assert(!xf_inode(&v,src,&in));
    assert(in.i_mtime==mtime && in.i_atime==atime);

    now+=100;
    const char *name="Annual REPORT.TXT";
    assert(xf_equal(&v,name,"Annual Report.txt"));
    assert(!xf_rename(&v,src,XF_ROOT,&root,name,dst));
    assert(v.free==2);
    uint32_t pos=0;
    uint8_t type;
    uint64_t id;
    char buf[256];
    assert(!xf_next(&v,&root,&pos,buf,&type,&id));
    assert(!strcmp(buf,name) && type==8 && id==dst);
    assert(xf_next(&v,&root,&pos,buf,&type,&id)==-ENOENT);
    assert(!xf_inode(&v,dst,&in));
    assert(in.i_mtime==mtime && in.i_atime==atime);
    assert(xf_read(&v,&in,buf,0,sizeof(buf))==5 && !memcmp(buf,"fresh",5));
    entry_set_t after;
    assert(!load_set(&v,dst,&after));
    assert(!memcmp(after.e[0]+4,set.e[0]+4,21)); /* attributes and times */

    /* A case-only rename reuses its own slots and keeps its data. */
    assert(!xf_rename(&v,dst,XF_ROOT,&root,"annual report.txt",dst));
    pos=0;
    assert(!xf_next(&v,&root,&pos,buf,&type,&id) && id==dst);
    assert(!strcmp(buf,"annual report.txt") && v.free==2);
    assert(!xf_inode(&v,id,&in) && in.i_mtime==mtime);
    assert(xf_read(&v,&in,buf,0,sizeof(buf))==5 && !memcmp(buf,"fresh",5));

    /* A new name moves to different slots. The emoji spans two entries. */
    const char *new_name="annual report 🌊.txt";
    assert(!xf_rename(&v,dst,XF_ROOT,&root,new_name,0));
    pos=0;
    assert(!xf_next(&v,&root,&pos,buf,&type,&dst) && !strcmp(buf,new_name));
    assert(!xf_inode(&v,dst,&in) && in.i_mtime==mtime && in.i_atime==atime);

    /* Convert local time to UTC before clamping to 32-bit inode seconds. */
    now=4294967297ULL;
    assert(!xf_truncate(&v,dst));
    assert(!xf_inode(&v,dst,&in));
    assert(!in.i_size && in.i_mtime==UINT32_MAX && in.i_atime==UINT32_MAX);
    assert(!load_set(&v,dst,&after));
    after.e[0][23]=0x81;
    assert(!save_set(&v,&after));
    assert(!xf_inode(&v,dst,&in) && in.i_mtime==now-900);
}
''', "-I", ROOT / "kernel/fs", "-I", ROOT / "kernel/mm")
print("exFAT file edit and timestamp checks: ok")
