/* Test-only link wrappers. Stop on the BSP before the scheduler starts. */
#include "arch.h"
#include "smp.h"
#include "xstate.h"
#include "printk.h"
#include "cryptroot_crypto.h"
#include "../kernel/lib/string.h"

void __real_arch_sse_init(void);
void __real_x86_aes256_block(uint8_t *, const uint8_t *, int);
void __real_x86_sha256_block(uint32_t *, const uint8_t *, const uint32_t *);

static unsigned calls, sha_calls;

static unsigned irq_enabled(void)
{
    unsigned long flags;
    __asm__ volatile("pushfq; pop %0" : "=r"(flags) :: "memory");
    return (flags >> 9) & 1;
}

#define CHECK(condition) do { if (!(condition)) { \
    printk("[XTS] FAIL at line %d\n", __LINE__); \
    arch_disable_irq(); for (;;) arch_halt(); \
} } while (0)

/* As in the kernel, the compiler uses general registers only. Seed all
 * borrowed registers and check the upper lanes too when AVX is enabled. */
#define LANES(op) op(0) op(1) op(2) op(3) op(4) op(5) op(6) op(7)
#define LOAD_Y(n) "vmovdqu " #n "*32(%0), %%ymm" #n ";"
#define LOAD_X(n) "movdqu "  #n "*16(%0), %%xmm" #n ";"
#define SAVE_Y(n) "vmovdqu %%ymm" #n ", " #n "*32(%0);"
#define SAVE_X(n) "movdqu %%xmm"  #n ", " #n "*16(%0);"
static uint8_t before[256], after[256];

static void seed(unsigned n)
{
    CHECK(!irq_enabled());
    for (unsigned i = 0; i < sizeof(before); ++i)
        before[i] = (uint8_t)(i * 37 + n);
    if (g_xsave_mask)
        __asm__ volatile(LANES(LOAD_Y) :: "r"(before) : "memory");
    else
        __asm__ volatile(LANES(LOAD_X) :: "r"(before) : "memory");
}

static void check_registers(void)
{
    if (g_xsave_mask)
        __asm__ volatile(LANES(SAVE_Y) :: "r"(after) : "memory");
    else
        __asm__ volatile(LANES(SAVE_X) :: "r"(after) : "memory");
    CHECK(!kmemcmp(before, after, g_xsave_mask ? 256 : 128));
    CHECK(!irq_enabled());
}

void __wrap_x86_aes256_block(uint8_t *data, const uint8_t *keys, int enc)
{
    seed(++calls);
    __real_x86_aes256_block(data, keys, enc);
    check_registers();
}

void __wrap_x86_sha256_block(uint32_t *h, const uint8_t *data, const uint32_t *k)
{
    seed(++sha_calls);
    __real_x86_sha256_block(h, data, k);
    check_registers();
}

void __wrap_arch_sse_init(void)
{
    __real_arch_sse_init();
    arch_disable_irq();
    /* Keep legacy IRQs masked while checking callers that enter with IF set. */
    outb(0x21, 0xff);
    outb(0xa1, 0xff);
    unsigned hw = percpu_self()->has_aesni;
    const uint64_t lba = 0x12345678abcdef04ULL;
    cryptroot_xts_ctx_t ctx;
    uint8_t key[64], plain[512], reference[512];
    uint8_t data[514] __attribute__((aligned(16))) = {0};
    for (unsigned i = 0; i < sizeof(key); ++i) key[i] = (uint8_t)i;
    for (unsigned i = 0; i < sizeof(plain); ++i) plain[i] = (uint8_t)(i * 97 + (i >> 8));
    cryptroot_xts_init(&ctx, key);
    kmemcpy(reference, plain, 512);
    percpu_self()->has_aesni = 0;
    cryptroot_xts(&ctx, reference, 512, lba, 1);
    percpu_self()->has_aesni = hw;
    CHECK(!calls && kmemcmp(reference, plain, 512));

    for (unsigned enabled = 0; enabled <= 1; ++enabled) {
        kmemcpy(data + 1, plain, 512);
        if (enabled) arch_enable_irq();
        cryptroot_xts(&ctx, data + 1, 512, lba, 1);
        CHECK(irq_enabled() == enabled);
        CHECK(!kmemcmp(data + 1, reference, 512));
        cryptroot_xts(&ctx, data + 1, 512, lba, 0);
        CHECK(irq_enabled() == enabled);
        arch_disable_irq();
        CHECK(!kmemcmp(data + 1, plain, 512));
        CHECK(!data[0] && !data[513]);
    }
    /* Each sector needs one tweak and 32 data blocks, in both directions. */
    CHECK(calls == hw * 4 * 33);
    unsigned sha = percpu_self()->has_shani;
    /* Some older TCGs do not implement SHA, even for -cpu max. Check
     * what the model exposes independently of the kernel dispatch flag. */
    uint32_t max_leaf, ebx, ecx, edx, eax;
    __asm__ volatile("cpuid" : "=a"(max_leaf), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0));
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1));
    unsigned ssse3 = (ecx >> 9) & 1;
    if (max_leaf >= 7) {
        __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(7), "c"(0));
        CHECK(sha == (ssse3 & (ebx >> 29)));
    } else CHECK(!sha);
    /* Long passphrase, unaligned salt, both halves of the disk key. */
    arch_enable_irq();
    cryptroot_pbkdf2(plain + 1, 81, plain + 97, 5, reference);
    CHECK(irq_enabled() && !sha_calls);
    arch_disable_irq();
    cryptroot_pbkdf2(plain + 1, 81, plain + 97, 5, key);
    CHECK(!irq_enabled() && !kmemcmp(reference, key, 64));
    CHECK(!!sha_calls == sha);
    printk("[XTS] PASS aes=%u avx=%u calls=%u sha=%u\n", hw, (unsigned)!!g_xsave_mask, calls, sha);
    for (;;) arch_halt();
}
