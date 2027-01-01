#!/usr/bin/env python3
"""Run the indexed disk driver on real block boundaries with mocked KVA."""
from c_source import ROOT, run_host_c

HARNESS = r"""
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define ARCH_H
static unsigned long arch_irq_save(void) { return 0; }
static void arch_irq_restore(unsigned long old) { assert(!old); }
static void arch_pause(void) {}
void tlb_poll_incoming(void) {}
static unsigned held;
#include "drivers/packed_disk.c"

static _Alignas(4096) uint32_t media[2][CHUNK];
static int maps, fail_map, fail_alloc, fail_register;
static unsigned frames;
static _Alignas(4096) uint8_t pool[32][4096];
uint64_t pmm_alloc_page(void) {
    if (fail_alloc && !--fail_alloc) return 0;
    assert(frames < 32);
    memset(pool[frames],0xa5,4096);
    return (uintptr_t)pool[frames++];
}
void *vmm_window_map(uint64_t phys) {
    assert(phys && !(phys % 4096));
    return (void *)(uintptr_t)phys;
}
static blkdev_t *registered[2];
void *kva_map_phys_pages(uint64_t phys, uint32_t pages) {
    assert(pages && pages*4096 <= sizeof(media[0]));
    if (fail_map && !--fail_map) return NULL;
    maps++; return (void *)(uintptr_t)phys;
}
void kva_unmap_keep_frames(void *va, uint64_t pages) {
    assert(va && pages && maps); maps--;
}
void *kva_alloc_pages(uint64_t pages) {
    if (fail_alloc && !--fail_alloc) return NULL;
    __atomic_fetch_add(&held,1,__ATOMIC_RELAXED);
    void *p = malloc(pages*4096);
    assert(p); memset(p,0xa5,pages*4096); return p;
}
void kva_free_pages(void *p, uint64_t pages) {
    assert(p && pages); free(p);
    assert(__atomic_fetch_sub(&held,1,__ATOMIC_RELAXED));
}
void printk(const char *fmt, ...) { (void)fmt; }
int blkdev_register(blkdev_t *dev) {
    if (fail_register) return -1;
    assert(!strcmp(dev->name,"ramdisk0") || !strcmp(dev->name,"ramdisk1"));
    unsigned i = dev->name[7] - '0';
    assert(!registered[i] && dev->block_size == 512);
    registered[i] = dev;
    return 0;
}

static int probe(unsigned i, unsigned size) {
    return ramdisk_try_packed(i, (uintptr_t)media[i], size);
}
static void invalid(unsigned i, unsigned size) {
    unsigned before = held;
    int m = maps;
    assert(probe(i,size) < 0);
    assert(held == before && maps == m && !registered[i]);
}

/* Four literal bytes, a long overlapping match, then eight final literals. */
static unsigned encode(uint8_t *dst, unsigned distance) {
    uint8_t *p=dst;
    *p++=0x4f; memcpy(p,"abcd",4); p+=4; *p++=distance; *p++=0;
    unsigned n=CHUNK-12-19;
    while (n>=255) { *p++=255; n-=255; }
    *p++=n; *p++=0x80;
    memcpy(p,"01234567",8); p+=8;
    return p-dst;
}

static void *writer(void *arg) {
    uint8_t sector[512];
    uintptr_t num=(uintptr_t)arg;
    memset(sector, 0x10+num, sizeof(sector));
    for (unsigned i=0;i<100;i++)
        assert(!registered[0]->write(registered[0],128+num,1,sector));
    return NULL;
}

static void short_matches(void) {
    for (unsigned literal=1;literal<=32;literal++)
    for (unsigned distance=1;distance<=literal;distance++)
    for (unsigned match=4;match<=72;match++) {
        uint8_t input[64], output[128], *p=input;
        *p++=((literal<15?literal:15)<<4) | (match<19?match-4:15);
        if (literal>=15) *p++=literal-15;
        for (unsigned i=0;i<literal;i++) *p++=i+1;
        *p++=distance; *p++=0;
        if (match>=19) *p++=match-19;
        *p++=0x50; memcpy(p,"trail",5); p+=5;
        struct block b={.source=input, .stored=p-input, .length=literal+match+5};
        if (b.stored>=b.length) continue; /* would be stored uncompressed */
        memset(output,0xaa,sizeof(output));
        assert(!unpack(&b,output+1));
        for (unsigned i=0;i<literal;i++) assert(output[1+i]==i+1);
        for (unsigned i=0;i<match;i++)
            assert(output[1+literal+i]==1+literal-distance+i%distance);
        assert(!memcmp(output+1+literal+match,"trail",5));
        assert(output[0]==0xaa && output[1+b.length]==0xaa);
    }
}

int main(void) {
    short_matches();
    uint32_t *a=media[0], *b=media[1];
    assert(probe(0,512)==0 && !maps);
    assert(probe(0,LIMIT*2)==0 && !maps);
    assert(ramdisk_try_packed(0,(uintptr_t)media[0],UINT64_MAX)<0 && !maps);
    memcpy(a,"AEGISRD1",8); memcpy(b,a,8);
    invalid(0,8);
    invalid(0,LIMIT*2);
    a[2]=CHUNK*3; a[3]=CHUNK; a[4]=REFERENCE;
    invalid(0,28); /* no self-references */
    a[4]=CHUNK+1; invalid(0,28);
    a[4]=encode((uint8_t *)&a[7],4); a[5]=0; a[6]=CHUNK;
    uint8_t *plain=(uint8_t *)&a[7]+a[4];
    memset(plain,0x33,CHUNK);
    unsigned size=28+a[4]+CHUNK;
    invalid(0,size-1); invalid(0,size+1);
    for (int i=1;i<=2;++i) {
        fail_map=i; invalid(0,size);
        fail_alloc=i; invalid(0,size);
    }
    fail_register=1; invalid(0,size); fail_register=0;
    b[2]=512+2*CHUNK; b[3]=CHUNK;
    b[4]=512; b[5]=REFERENCE; b[6]=REFERENCE|2;
    memset(&b[7],0x77,512);
    invalid(1,28+512); /* missing base */
    assert(probe(0,size)==1);
    b[5]=REFERENCE|3; invalid(1,28+512);
    b[4]=REFERENCE; invalid(1,28);
    b[4]=512; b[5]=REFERENCE;
    assert(probe(1,28+512)==1 && maps==2 && held==4);
    assert(probe(0,size)<0 && maps==2 && held==4);
    blkdev_t *live=registered[0], *factory=registered[1];
    uint8_t buf[512+2*CHUNK], saved[512+2*CHUNK];
    assert(factory->block_count==257 && live->block_count==384);
    assert(!factory->read(factory,0,257,saved));
    for (unsigned i=0;i<512;++i) assert(saved[i]==0x77);
    for (unsigned i=0;i<CHUNK-8;++i) assert(saved[512+i]=="abcd"[i%4]);
    assert(!memcmp(saved+512+CHUNK-8,"01234567",8));
    for (unsigned i=0;i<CHUNK;++i) assert(saved[512+CHUNK+i]==0x33);
    assert(live->read(live,UINT64_MAX,2,buf)<0);
    assert(factory->write(factory,257,1,buf)<0);
    assert(factory->read(factory,257,0,buf)==0);
    assert(!live->read(live,128,128,buf));
    for (unsigned i=0;i<CHUNK;++i) assert(!buf[i]);
    memset(buf,0x44,sizeof(buf)); fail_alloc=1;
    assert(live->write(live,0,1,buf)<0 && held==4);
    /* An OOM crossing a page boundary leaves even the first page's
     * bytes unchanged. Its private copy can service the next write. */
    fail_alloc=2;
    assert(live->write(live,7,2,buf)<0 && frames==1);
    assert(!live->read(live,7,2,buf) && !memcmp(buf,saved+512+7*512,1024));
    memset(buf,0x44,sizeof(buf));
    assert(!live->write(live,0,128,buf));
    assert(frames==16);
    assert(!factory->read(factory,0,257,buf) && !memcmp(buf,saved,sizeof(buf)));
    assert(!factory->write(factory,128,2,buf));
    assert(frames==18);
    assert(!live->read(live,0,128,buf));
    for (unsigned i=0;i<CHUNK;++i) assert(buf[i]==0x44);
    assert(!live->read(live,256,1,buf) && buf[0]==0x33 && plain[0]==0x33);
    pthread_t writers[8];
    for (uintptr_t i=0;i<8;++i) assert(!pthread_create(&writers[i],NULL,writer,(void *)i));
    for (uintptr_t i=0;i<8;++i) assert(!pthread_join(writers[i],NULL));
    assert(!live->read(live,128,8,buf) && held==4 && frames==19);
    for (unsigned i=0;i<4096;++i) assert(buf[i]==0x10+i/512);
    assert(!live->read(live,135,2,buf) && buf[0]==0x17 && buf[512]==0);
    assert(!factory->write(factory,0,1,buf) && frames==20);
    for (unsigned i=512;i<4096;++i) assert(pool[19][i]==0);

    uint8_t input[CHUNK];
    unsigned len=encode(input,1);
    struct block block={.source=input,.stored=len,.length=CHUNK};
    assert(!unpack(&block,buf));
    for (unsigned i=4;i<CHUNK-8;++i) assert(buf[i]=='d');
    for (unsigned i=1;i<len;++i) { block.stored=i; assert(unpack(&block,buf)<0); }
    block.stored=len;
    input[5]=0; assert(unpack(&block,buf)<0);
    input[5]=5; assert(unpack(&block,buf)<0);
    memset(input,255,len); assert(unpack(&block,buf)<0);
    return 0;
}
"""

kernel = ROOT / "kernel"
run_host_c(HARNESS, "-O2", "-pthread", "-fsanitize=undefined", "-fno-sanitize-recover=all",
           *(f"-I{kernel / subdir}" for subdir in ("", "fs", "mm", "core", "arch/x86_64")))
print("packed disks: bounds, rollback, LZ4, concurrent writes and snapshot isolation PASS")
