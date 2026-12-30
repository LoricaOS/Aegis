#include "cryptroot.h"
#include "cryptroot_crypto.h"
#include "blkdev.h"
#include "kbd.h"
#include "arch.h"
#include "spinlock.h"
#include "printk.h"
#include <stddef.h>
#include <stdint.h>

#define HEADER_SECTORS 8u
#define PBKDF2_MIN 10000u
#define PBKDF2_MAX 2000000u
static const uint8_t magic[8]={'L','O','R','I','C','R','Y','1'};

static crypt_priv_t priv;
static blkdev_t cryptdev;

static uint32_t le32(const uint8_t *p)
{ return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24; }

static int ct_equal(const uint8_t *a,const uint8_t *b,uint32_t n)
{ uint8_t d=0;for(uint32_t i=0;i<n;i++)d|=a[i]^b[i];return d==0; }

static uint32_t password_read(uint8_t out[128])
{
    uint32_t n=0; char c;
    for (;;) {
        while (!kbd_poll(&c)) arch_wait_for_irq();
        if (c=='\r'||c=='\n') { printk("\n"); return n; }
        if ((c=='\b'||c==127) && n) { n--; continue; }
        if (c>=32 && c<127 && n<127) out[n++]=(uint8_t)c;
    }
}

static int crypt_read(blkdev_t *d,uint64_t lba,uint32_t count,void *buf)
{
    crypt_priv_t *p=d->priv;
    if (lba>d->block_count || count>d->block_count-lba ||
        p->parent->read(p->parent,lba+HEADER_SECTORS,count,buf)<0) return -1;
    uint8_t *b=buf;for(uint32_t i=0;i<count;i++)cryptroot_xts(&p->xts,b+512u*i,512,lba+i,0);
    return 0;
}

static int crypt_write(blkdev_t *d,uint64_t lba,uint32_t count,const void *buf)
{
    crypt_priv_t *p=d->priv;
    const uint8_t *b=buf;
    if (lba>d->block_count || count>d->block_count-lba) return -1;
    /* ext2 can call here with its lock held and interrupts masked. Freeing
     * a KVA mapping would wait for a TLB shootdown on CPUs spinning for
     * that same lock. Keep the 4Kn batch buffer permanently mapped, and
     * use the private sector if another writer is already using it. */
    static uint8_t batch[128 * 512];
    static spinlock_t batch_lock = SPINLOCK_INIT;
    uint8_t single[512];
    int batched=count>=8 && spin_trylock(&batch_lock);
    uint8_t *out=batched ? batch : single;
    unsigned limit=batched ? sizeof(batch)/512 : 1;
    int rc=0;
    while (count) {
        unsigned n=count<limit ? count : limit;
        __builtin_memcpy(out,b,n*512);
        for (unsigned i=0;i<n;i++) cryptroot_xts(&p->xts,out+512*i,512,lba+i,1);
        if (p->parent->write(p->parent,lba+HEADER_SECTORS,n,out)) { rc=-1; break; }
        lba+=n;
        b+=512*n;
        count-=n;
    }
    if (batched) spin_unlock(&batch_lock);
    return rc;
}

int cryptroot_view(blkdev_t *parent, const uint8_t key[64], blkdev_t *view,
                   crypt_priv_t *state)
{
    uint8_t header[512],check[32];
    if (parent->block_size!=512 || parent->block_count<=HEADER_SECTORS ||
        !parent->read || parent->read(parent,0,1,header) ||
        __builtin_memcmp(header,magic,8) || le32(header+8)!=1 ||
        le32(header+12)!=HEADER_SECTORS) return -1;
    cryptroot_verifier(key,check);
    int ok=ct_equal(check,header+36,32);
    __builtin_memset(check,0,sizeof(check));
    if (!ok) return -1;
    state->parent=parent;
    cryptroot_xts_init(&state->xts,key);
    *view=(blkdev_t){.name="cryptroot", .block_count=parent->block_count-HEADER_SECTORS,
        .block_size=512, .read=crypt_read, .write=parent->write ? crypt_write : 0,
        .parent=parent, .priv=state, .system=1};
    return 0;
}

const char *cryptroot_open(const char *devname)
{
    static uint8_t header[4096];uint8_t pw[128],key[64],check[32];
    blkdev_t *parent=blkdev_get(devname);if(!parent||parent->block_size!=512||parent->block_count<=HEADER_SECTORS)return devname;
    if(parent->read(parent,0,HEADER_SECTORS,header)<0)return devname;
    if(__builtin_memcmp(header,magic,8)!=0)return devname;
    uint32_t version=le32(header+8),hs=le32(header+12),rounds=le32(header+16);
    if(version!=1||hs!=HEADER_SECTORS||rounds<PBKDF2_MIN||rounds>PBKDF2_MAX){printk("[CRYPT] FAIL: invalid encrypted-root header on %s\n",devname);return 0;}
    int quiet=printk_get_quiet();printk_set_quiet(0);
    for(int tries=0;tries<3;tries++){
        printk("Unlock LoricaOS root: ");uint32_t n=password_read(pw);
        cryptroot_pbkdf2(pw,n,header+20,rounds,key);cryptroot_verifier(key,check);__builtin_memset(pw,0,sizeof(pw));
        if(ct_equal(check,header+36,32)){
            int rc=cryptroot_view(parent,key,&cryptdev,&priv);
            __builtin_memset(key,0,sizeof(key));__builtin_memset(check,0,sizeof(check));
            if(rc){printk_set_quiet(quiet);return 0;}
            if(blkdev_register(&cryptdev)<0){printk("[CRYPT] FAIL: block device table full\n");printk_set_quiet(quiet);return 0;}
            printk("[CRYPT] OK: encrypted root unlocked\n");printk_set_quiet(quiet);return cryptdev.name;
        }
        __builtin_memset(key,0,sizeof(key));__builtin_memset(check,0,sizeof(check));printk("Incorrect passphrase\n");
    }
    printk("[CRYPT] FAIL: unlock attempts exhausted\n");printk_set_quiet(quiet);return 0;
}
