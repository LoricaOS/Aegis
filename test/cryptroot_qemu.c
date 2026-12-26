/* Test-only link wrappers. Stop on the BSP before the scheduler starts. */
#include "arch.h"
#include "smp.h"
#include "printk.h"
#include "cryptroot_crypto.h"
#include "../kernel/lib/string.h"

extern uint8_t g_use_xsave;
void __real_arch_sse_init(void);
void __real_x86_aes256_block(uint8_t *, const uint8_t *, int);

static unsigned calls;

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

/* As in the kernel, the compiler uses general registers only. Seed both
 * borrowed registers and check the upper lanes too when AVX is enabled. */
void __wrap_x86_aes256_block(uint8_t *data, const uint8_t *keys, int enc)
{
    uint8_t before[64], after[64];
    CHECK(!irq_enabled());
    ++calls;
    for (unsigned i = 0; i < sizeof(before); ++i)
        before[i] = (uint8_t)(i * 37 + calls);
    if (g_use_xsave)
        __asm__ volatile("vmovdqu (%0), %%ymm0; vmovdqu 32(%0), %%ymm1" :: "r"(before) : "memory");
    else
        __asm__ volatile("movdqu (%0), %%xmm0; movdqu 16(%0), %%xmm1" :: "r"(before) : "memory");
    __real_x86_aes256_block(data, keys, enc);
    if (g_use_xsave)
        __asm__ volatile("vmovdqu %%ymm0, (%0); vmovdqu %%ymm1, 32(%0)" :: "r"(after) : "memory");
    else
        __asm__ volatile("movdqu %%xmm0, (%0); movdqu %%xmm1, 16(%0)" :: "r"(after) : "memory");
    CHECK(!kmemcmp(before, after, g_use_xsave ? 64 : 32));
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
    printk("[XTS] PASS aes=%u avx=%u calls=%u\n", hw, (unsigned)g_use_xsave, calls);
    for (;;) arch_halt();
}
