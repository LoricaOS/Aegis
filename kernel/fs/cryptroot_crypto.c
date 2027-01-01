#include "cryptroot_crypto.h"

#if defined(__x86_64__) && !__STDC_HOSTED__
#include "arch.h"
#include "smp.h"
#endif

typedef struct {
    uint32_t h[8];
    uint64_t bits;
    uint8_t buf[64];
    uint32_t used;
#if defined(__x86_64__) && !__STDC_HOSTED__
    int hardware;
#endif
} sha256_t;
static const uint32_t k256[64]={
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static uint32_t rr(uint32_t x,uint32_t n){return(x>>n)|(x<<(32-n));}

/* Both supported targets are little endian. Use unaligned-safe word
 * copies for the SHA-256 big-endian input and output. */
static void block(sha256_t *c, const uint8_t *p)
{
#if defined(__x86_64__) && !__STDC_HOSTED__
    if (c->hardware) {
        x86_sha256_block(c->h, p, k256);
        return;
    }
#endif
    uint32_t w[64],a,b,d,e,f,g,h,i,t,u,cc;
    for (i = 0; i < 16; ++i) {
        __builtin_memcpy(&w[i], p + i*4, 4);
        w[i] = __builtin_bswap32(w[i]);
    }
    for (; i < 64; ++i) {
        a = w[i-15];
        b = w[i-2];
        w[i] = (rr(b,17)^rr(b,19)^(b>>10))+w[i-7]+(rr(a,7)^rr(a,18)^(a>>3))+w[i-16];
    }
    a=c->h[0]; b=c->h[1]; cc=c->h[2]; d=c->h[3];
    e=c->h[4]; f=c->h[5]; g=c->h[6]; h=c->h[7];
    for (i = 0; i < 64; ++i) {
        t = h+(rr(e,6)^rr(e,11)^rr(e,25))+((e&f)^(~e&g))+k256[i]+w[i];
        u = (rr(a,2)^rr(a,13)^rr(a,22))+((a&b)^(a&cc)^(b&cc));
        h=g; g=f; f=e; e=d+t; d=cc; cc=b; b=a; a=t+u;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d;
    c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}

static void sha256_init(sha256_t *c)
{
    static const uint32_t v[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    __builtin_memcpy(c->h, v, sizeof(v));
#if defined(__x86_64__) && !__STDC_HOSTED__
    /* Boot unlock already runs with IF clear. These private contexts live
     * entirely within synchronous arithmetic on resident buffers. Never
     * mask IRQs across key derivation for callers that can migrate. */
    unsigned long flags;
    __asm__ volatile("pushfq; pop %0" : "=r"(flags) :: "memory");
    c->hardware = !(flags & (1u << 9)) && percpu_self()->has_shani;
#endif
    c->bits = 0;
    c->used = 0;
}

static void sha256_update(sha256_t *c, const uint8_t *p, uint32_t n)
{
    while (n) {
        uint32_t z = 64 - c->used;
        if (z > n) z = n;
        __builtin_memcpy(c->buf + c->used, p, z);
        c->used += z;
        p += z;
        n -= z;
        c->bits += (uint64_t)z * 8;
        if (c->used == 64) {
            block(c, c->buf);
            c->used = 0;
        }
    }
}

static void sha256_final(sha256_t *c, uint8_t out[32])
{
    uint64_t bits = __builtin_bswap64(c->bits);
    c->buf[c->used++] = 0x80;
    if (c->used > 56) {
        __builtin_memset(c->buf + c->used, 0, 64 - c->used);
        block(c, c->buf);
        c->used = 0;
    }
    __builtin_memset(c->buf + c->used, 0, 56 - c->used);
    __builtin_memcpy(c->buf + 56, &bits, sizeof(bits));
    block(c, c->buf);
    for (unsigned i = 0; i < 8; ++i) {
        uint32_t word = __builtin_bswap32(c->h[i]);
        __builtin_memcpy(out + 4*i, &word, sizeof(word));
    }
}

/* RFC 2104 section 4. A single unlock uses the same HMAC key for every
 * invocation of its PRF. Keep the two post-pad SHA-256 states on the
 * caller's stack, confined to this attempt, just as the installer does. */
typedef struct {
    uint32_t inner[8], outer[8];
    sha256_t work;
    uint8_t digest[32];
} hmac_sha256_t;

static void
hmac_init(hmac_sha256_t *ctx, const uint8_t *key, uint32_t len)
{
    uint8_t pad[64] = {0};
    sha256_t *c = &ctx->work;
    if (len > sizeof(pad)) {
        sha256_init(c);
        sha256_update(c, key, len);
        sha256_final(c, pad);
    } else {
        __builtin_memcpy(pad, key, len);
    }
    for (unsigned i = 0; i < sizeof(pad); ++i) pad[i] ^= 0x36;
    sha256_init(c);
    block(c, pad);
    __builtin_memcpy(ctx->inner, c->h, sizeof(c->h));
    for (unsigned i = 0; i < sizeof(pad); ++i) pad[i] ^= 0x36 ^ 0x5c;
    sha256_init(c);
    block(c, pad);
    __builtin_memcpy(ctx->outer, c->h, sizeof(c->h));
    cryptroot_wipe(pad, sizeof(pad));
}

static void
hmac_run(hmac_sha256_t *ctx, const uint8_t *msg, uint32_t len, uint8_t out[32])
{
    sha256_t *c = &ctx->work;
    __builtin_memcpy(c->h, ctx->inner, sizeof(c->h));
    c->bits = 512;    /* exactly one 64-byte pad already compressed */
    c->used = 0;
    sha256_update(c, msg, len);
    sha256_final(c, ctx->digest);
    __builtin_memcpy(c->h, ctx->outer, sizeof(c->h));
    c->bits = 512;
    c->used = 0;
    sha256_update(c, ctx->digest, sizeof(ctx->digest));
    sha256_final(c, out);
}

void
cryptroot_pbkdf2(const uint8_t *pw, uint32_t pn, const uint8_t salt[16],
                 uint32_t rounds, uint8_t key[64])
{
    hmac_sha256_t ctx;
    uint8_t m[20] = {0}, u[32], t[32];
    hmac_init(&ctx, pw, pn);
    __builtin_memcpy(m, salt, 16);
    for (unsigned b = 1; b <= 2; ++b) {
        m[19] = (uint8_t)b;   /* INT_32_BE(b) follows the 16-byte salt */
        hmac_run(&ctx, m, sizeof(m), u);
        __builtin_memcpy(t, u, sizeof(t));
        for (uint32_t r = 1; r < rounds; ++r) {
            hmac_run(&ctx, u, sizeof(u), u);
            for (unsigned i = 0; i < sizeof(t); ++i) t[i] ^= u[i];
        }
        __builtin_memcpy(key + 32*(b-1), t, sizeof(t));
    }
    cryptroot_wipe(&ctx, sizeof(ctx));
    cryptroot_wipe(u, sizeof(u));
    cryptroot_wipe(t, sizeof(t));
}

void
cryptroot_verifier(const uint8_t key[64], uint8_t out[32])
{
    static const uint8_t msg[] = "LoricaOS encrypted root";
    hmac_sha256_t ctx;
    hmac_init(&ctx, key, 64);
    hmac_run(&ctx, msg, sizeof(msg)-1, out);
    cryptroot_wipe(&ctx, sizeof(ctx));
}

/* Fixed-work GF(2^8) arithmetic: neither addresses nor branch decisions
 * depend on the disk key or intermediate AES state. */
static uint8_t gm(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    for (int i = 0; i < 8; i++) {
        r ^= a & (uint8_t)-(int)(b & 1);
        a = (uint8_t)((a << 1) ^ (0x1b & -(int)(a >> 7)));
        b >>= 1;
    }
    return r;
}
static uint8_t rot8(uint8_t x,int n){return(uint8_t)((x<<n)|(x>>(8-n)));}
static uint8_t inverse(uint8_t x)
{
    uint8_t y = 1;
    for (int bit = 7; bit >= 0; bit--) {
        y = gm(y, y);
        if (bit != 0) y = gm(y, x); /* public exponent 254; zero maps to zero */
    }
    return y;
}
static uint8_t sb(uint8_t x)
{
    uint8_t y = inverse(x);
    return y ^ rot8(y,1) ^ rot8(y,2) ^ rot8(y,3) ^ rot8(y,4) ^ 0x63;
}
static uint8_t ib(uint8_t x)
{
    return inverse(rot8(x,1) ^ rot8(x,3) ^ rot8(x,6) ^ 0x05);
}
static void expand(const uint8_t k[32],uint8_t r[240]){uint8_t rc=1,t[4];uint32_t n=32;__builtin_memcpy(r,k,32);while(n<240){for(int i=0;i<4;i++)t[i]=r[n-4+i];if(n%32==0){uint8_t q=t[0];t[0]=sb(t[1])^rc;t[1]=sb(t[2]);t[2]=sb(t[3]);t[3]=sb(q);rc=gm(rc,2);}else if(n%32==16)for(int i=0;i<4;i++)t[i]=sb(t[i]);for(int i=0;i<4;i++){r[n]=r[n-32]^t[i];n++;}}}
static void ak(uint8_t *s, const uint8_t *k)
{
    /* Neither the sector buffer nor a key requires word alignment. */
    uint64_t data[2], key[2];
    __builtin_memcpy(data, s, 16);
    __builtin_memcpy(key, k, 16);
    data[0] ^= key[0];
    data[1] ^= key[1];
    __builtin_memcpy(s, data, 16);
}
static void sh(uint8_t*s,int inv){uint8_t t[16];for(int r=0;r<4;r++)for(int c=0;c<4;c++)t[r+4*c]=s[r+4*((c+(inv?4-r:r))&3)];__builtin_memcpy(s,t,16);}
static void mx(uint8_t*s,int inv){for(int c=0;c<4;c++){uint8_t*p=s+4*c,a=p[0],b=p[1],d=p[2],e=p[3];if(!inv){p[0]=gm(a,2)^gm(b,3)^d^e;p[1]=a^gm(b,2)^gm(d,3)^e;p[2]=a^b^gm(d,2)^gm(e,3);p[3]=gm(a,3)^b^d^gm(e,2);}else{p[0]=gm(a,14)^gm(b,11)^gm(d,13)^gm(e,9);p[1]=gm(a,9)^gm(b,14)^gm(d,11)^gm(e,13);p[2]=gm(a,13)^gm(b,9)^gm(d,14)^gm(e,11);p[3]=gm(a,11)^gm(b,13)^gm(d,9)^gm(e,14);}}}
static void aes(uint8_t*s,const uint8_t*r,int enc){if(enc){ak(s,r);for(int n=1;n<14;n++){for(int i=0;i<16;i++)s[i]=sb(s[i]);sh(s,0);mx(s,0);ak(s,r+16*n);}for(int i=0;i<16;i++)s[i]=sb(s[i]);sh(s,0);ak(s,r+224);}else{ak(s,r+224);for(int n=13;n>0;n--){sh(s,1);for(int i=0;i<16;i++)s[i]=ib(s[i]);ak(s,r+16*n);mx(s,1);}sh(s,1);for(int i=0;i<16;i++)s[i]=ib(s[i]);ak(s,r);}}
void cryptroot_xts_init(cryptroot_xts_ctx_t *ctx, const uint8_t k[64])
{
    expand(k, ctx->data_rk);
    expand(k + 32, ctx->tweak_rk);
#if defined(__x86_64__) && !__STDC_HOSTED__
    /* AESDEC takes inverse-mixed intermediate keys. Prepare these once
     * per volume, before publication. The software path can still use the
     * original schedule on another CPU. Neither schedule gets mutated. */
    __builtin_memcpy(ctx->aesdec_rk, ctx->data_rk, sizeof(ctx->data_rk));
    for (int i = 1; i < 14; ++i) mx(ctx->aesdec_rk + 16*i, 1);
#endif
}

static void mulx(uint8_t *t)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    uint64_t v[2];
    __builtin_memcpy(v, t, 16);
    uint64_t reduction = 0x87 & -(v[1] >> 63);
    v[1] = (v[1] << 1) | (v[0] >> 63);
    v[0] = (v[0] << 1) ^ reduction;
    __builtin_memcpy(t, v, 16);
#else
    uint8_t carry = 0;
    for (int i = 0; i < 16; i++) {
        uint8_t next = t[i] >> 7;
        t[i] = (uint8_t)((t[i] << 1) | carry);
        carry = next;
    }
    t[0] ^= (uint8_t)(0x87 & -(int)carry);
#endif
}

/* Use the same sector numbering, whitening and round keys on all CPUs. */
static void xts_blocks(const uint8_t *tweak_rk, const uint8_t *data_rk,
                       uint8_t *data, uint32_t bytes,
                       uint64_t sector, int enc,
                       void (*block_fn)(uint8_t *, const uint8_t *, int))
{
    uint8_t tweak[16] = {0};
    for (int i = 0; i < 8; ++i)
        tweak[i] = (uint8_t)(sector >> (8*i));
    block_fn(tweak, tweak_rk, 1);
    for (; bytes >= 16; bytes -= 16, data += 16) {
        ak(data, tweak);
        block_fn(data, data_rk, enc);
        ak(data, tweak);
        mulx(tweak);
    }
    cryptroot_wipe(tweak, sizeof(tweak));
}

void cryptroot_xts(cryptroot_xts_ctx_t *ctx, uint8_t *data, uint32_t bytes,
                   uint64_t sector, int enc)
{
#if defined(__x86_64__) && !__STDC_HOSTED__
    /* Keep the feature check and register borrowing on the same CPU.
     * One resident disk sector at most, with no I/O or scheduling here.
     * Restore the incoming IRQ state even when called under an ext2 lock. */
    if (bytes <= 512) {
        unsigned long flags = arch_irq_save();
        if (percpu_self()->has_aesni) {
            xts_blocks(ctx->tweak_rk, enc ? ctx->data_rk : ctx->aesdec_rk,
                       data, bytes, sector, enc, x86_aes256_block);
            arch_irq_restore(flags);
            return;
        }
        arch_irq_restore(flags);
    }
#endif
    xts_blocks(ctx->tweak_rk, ctx->data_rk, data, bytes, sector, enc, aes);
}
