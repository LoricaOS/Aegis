#include "arch.h"
#include "smp.h"
#include "xstate.h"
#include "printk.h"
#include <stdint.h>

int arch_smap_enabled = 0;

uint8_t g_xsave_mask;

struct xstate_cpuid {
    uint32_t eax, ebx, ecx, edx;
};

static struct xstate_cpuid
xstate_cpuid(uint32_t leaf, uint32_t subleaf)
{
    struct xstate_cpuid r;
    __asm__ volatile("cpuid" : "=a"(r.eax), "=b"(r.ebx), "=c"(r.ecx), "=d"(r.edx)
                     : "0"(leaf), "2"(subleaf));
    return r;
}

/* A task may migrate between any two scheduling CPUs. Check the layout as
 * well as the feature bits. In particular, standard XSAVE may have holes
 * between YMM and the opmask depending on which other features exist. */
static uint8_t
xstate_probe(uint32_t features, unsigned cpu)
{
    static uint32_t bsp_offsets[3];
    const uint32_t widths[] = {64, 512, 1024};
    const uint32_t required = (1u << 26) | (1u << 28); /* XSAVE, AVX */
    if ((features & required) != required || xstate_cpuid(0, 0).eax < 0x0d)
        return 0;

    uint32_t supported = xstate_cpuid(0x0d, 0).eax;
    struct xstate_cpuid ymm = xstate_cpuid(0x0d, 2);
    if ((supported & XSTATE_AVX) != XSTATE_AVX || ymm.ebx != 576 ||
        ymm.eax != XSTATE_AVX_BYTES - 576 || (ymm.ecx & 1))
        return 0;

    if (!(xstate_cpuid(7, 0).ebx & (1u << 16)) || /* AVX512F */
        (supported & XSTATE_ZMM) != XSTATE_ZMM)
        return XSTATE_AVX;

    uint32_t end = XSTATE_AVX_BYTES;
    for (unsigned i = 0; i < 3; i++) {
        struct xstate_cpuid part = xstate_cpuid(0x0d, 5 + i);
        if ((part.ecx & 1) || part.eax != widths[i] || part.ebx < end ||
            part.ebx > XSTATE_MAX_BYTES - widths[i])
            return XSTATE_AVX;
        if (!cpu)
            bsp_offsets[i] = part.ebx;
        else if (part.ebx != bsp_offsets[i])
            return XSTATE_AVX;
        end = part.ebx + widths[i];
    }
    return XSTATE_AVX | XSTATE_ZMM;
}

static void
xstate_enable(uint8_t mask)
{
    uint64_t cr4;
    __asm__ volatile("mov %%cr4, %0" : "=r"(cr4));
    if (mask) {
        cr4 |= 1u << 18; /* OSXSAVE */
        __asm__ volatile("mov %0, %%cr4" : : "r"(cr4) : "memory");
        __asm__ volatile("xsetbv" : : "c"(0), "a"((uint32_t)mask), "d"(0) : "memory");
    } else {
        cr4 &= ~(1ul << 18);
        __asm__ volatile("mov %0, %%cr4" : : "r"(cr4) : "memory");
    }
}

/*
 * arch_sse_init — enable SSE/SSE2 for user-mode code.
 *
 * musl's TLS initialisation uses SSE instructions (movq xmm0, punpcklqdq,
 * movaps) even on a simple binary.  Without this sequence the CPU raises #UD
 * (exception 6) on the first SSE instruction in user space.
 *
 * Required bits:
 *   CR0.EM (bit 2) — must be 0 ("no emulation"; set by BIOS/UEFI, clear it to be safe)
 *   CR0.MP (bit 1) — must be 1 (monitor co-processor, lets WAIT fault on TS)
 *   CR4.OSFXSR     (bit 9)  — OS declares it supports FXSAVE/FXRSTOR
 *   CR4.OSXMMEXCPT (bit 10) — OS handles SSE numeric exceptions (#XF)
 *
 * This must be called before sched_start() hands control to user space.
 * Kernel C is built without SSE. The disk AES and SHA assembly leaves
 * preserve every borrowed XMM register and require this setup.
 */
void
arch_sse_init(void)
{
    /* Eager context switching needs both EM and TS clear on every CPU. */
    __asm__ volatile (
        "mov %%cr0, %%rax\n"
        "and $0xFFFFFFFFFFFFFFF3, %%rax\n"  /* clear bits 2 (EM), 3 (TS) */
        "or  $0x2, %%rax\n"                 /* set   bit 1 (MP) */
        "mov %%rax, %%cr0\n"
        : : : "rax"
    );
    /* Set CR4.OSFXSR (bit 9 = 0x200) and CR4.OSXMMEXCPT (bit 10 = 0x400) */
    __asm__ volatile (
        "mov %%cr4, %%rax\n"
        "or  $0x600, %%rax\n"               /* set bits 9 and 10 */
        "mov %%rax, %%cr4\n"
        : : : "rax"
    );

    percpu_t *cpu = percpu_self();
    uint32_t features = xstate_cpuid(1, 0).ecx;
    cpu->has_aesni = (features >> 25) & 1u;
    cpu->has_shani = (features & (1u << 9)) && xstate_cpuid(0, 0).eax >= 7 &&
                     (xstate_cpuid(7, 0).ebx & (1u << 29));
    cpu->xsave_mask = xstate_probe(features, cpu->cpu_id);
    if (!cpu->cpu_id) {
        printk("[CPU] disk AES: %s\n", cpu->has_aesni ? "AES-NI" : "software");
        /* The BSP can run early diagnostics before the APs are started. */
        g_xsave_mask = cpu->xsave_mask;
        xstate_enable(g_xsave_mask);
    }
}

/* The BSP reduces the mask once, after AP discovery. APs wait for scheduler
 * readiness before reading it. No CPU changes the policy during scheduling. */
void
arch_xstate_activate(void)
{
    percpu_t *cpu = percpu_self();
    if (!cpu->cpu_id) {
        if (g_ap_sched_enabled)
            for (unsigned i = 1; i < MAX_CPUS; i++)
                if (g_ap_online[i])
                    g_xsave_mask &= g_percpu[i].xsave_mask;
        printk("[CPU] XSTATE %s mask=0x%x\n",
               g_xsave_mask & XSTATE_ZMM ? "AVX-512" : g_xsave_mask ? "AVX" : "SSE",
               (unsigned)g_xsave_mask);
    }
    if ((cpu->xsave_mask & g_xsave_mask) != g_xsave_mask) {
        /* A late AP missed the BSP's startup deadline and cannot restore
         * the chosen task format. Keep it available for interrupts only. */
        printk("[CPU] AP %u incompatible XSAVE layout, parked\n", cpu->cpu_id);
        for (;;) __asm__ volatile("sti; hlt; cli" ::: "memory");
    }
    xstate_enable(g_xsave_mask);
}

/* Enhanced REP MOVSB is a performance hint only. The exception handling
 * and access checks are identical with either transfer width. */
static int x86_erms;

void
arch_smap_init(void)
{
    uint32_t features = xstate_cpuid(0, 0).eax >= 7 ? xstate_cpuid(7, 0).ebx : 0;
    x86_erms = !!(features & (1u << 9));
    if (!(features & (1u << 20))) {
        printk("[SMAP] WARN: not supported by CPU\n");
        return;
    }
    /* Set CR4.SMAP (bit 21 = 0x200000) */
    __asm__ volatile (
        "mov %%cr4, %%rax\n"
        "or $0x200000, %%rax\n"
        "mov %%rax, %%cr4\n"
        : : : "rax"
    );
    arch_smap_enabled = 1;
    printk("[SMAP] OK: supervisor access prevention active\n");
}

static int
cpuid_smep_supported(void)
{
    uint32_t eax, ebx, ecx, edx;
    /* CPUID leaf 7, subleaf 0, EBX bit 7 = SMEP.
     * cpuid overwrites all four registers; declare them all as outputs so
     * the compiler does not assume EAX/ECX retain their input values.
     * "0"(7) places leaf 7 in EAX (same register as output operand 0);
     * "2"(0) places subleaf 0 in ECX (same register as output operand 2). */
    __asm__ volatile (
        "cpuid"
        : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
        : "0"(7), "2"(0)
    );
    (void)eax; (void)ecx; (void)edx;
    return (ebx >> 7) & 1;   /* bit 7 = SMEP */
}

void
arch_smep_init(void)
{
    if (!cpuid_smep_supported()) {
        printk("[SMEP] WARN: not supported by CPU\n");
        return;
    }
    /* Set CR4.SMEP (bit 20 = 0x100000) */
    __asm__ volatile (
        "mov %%cr4, %%rax\n"
        "or $0x100000, %%rax\n"
        "mov %%rax, %%cr4\n"
        : : : "rax"
    );
    printk("[SMEP] OK: supervisor mode execution prevention active\n");
}

/* ── Fault-tolerant user copy (exception table) ─────────────────────────────
 *
 * __uaccess_copy is the single primitive behind copy_from_user / copy_to_user.
 * Each instruction that touches the user buffer is registered in __ex_table
 * (a {fault_pc, fixup_pc} pair emitted into .rodata by linker.ld). If that
 * access faults — e.g. a sibling thread munmap'd the buffer during a blocking
 * syscall, the validate-then-block-then-copy TOCTOU class — the #PF handler
 * (isr_dispatch) looks the faulting RIP up via ex_table_lookup and redirects
 * execution to the fixup instead of panic_halt()ing the kernel. This makes
 * EVERY copy_*_user fault-safe (graceful, no ring-0 panic) without each caller
 * having to re-validate. stac/clac live inside the asm block (not around a
 * function call) to honor the arch.h "no call between stac/clac" rule.
 *
 * Returns the number of bytes NOT copied (0 = full success, Linux convention).
 * On a fault, rcx holds the remaining element count at the faulting
 * iteration. Convert it back to bytes before returning. */
uint64_t
__uaccess_copy(void *dst, const void *src, uint64_t len)
{
    /* Every transfer has one faulting instruction. A fixup resumes at
     * label 2 with RCX, RSI and RDI exactly as the CPU left them. */
#define UACCESS_MOVS(insn, count)                                       \
    __asm__ volatile (                                                  \
        "   test %3, %3\n"                                              \
        "   jz 1f\n"                                                    \
        "   stac\n"                                                     \
        "1: " insn "\n"                                                 \
        "2: test %3, %3\n"                                              \
        "   jz 3f\n"                                                    \
        "   clac\n"                                                     \
        "3:\n"                                                          \
        ".pushsection __ex_table,\"a\"\n"                               \
        "   .align 8\n"                                                 \
        "   .quad 1b, 2b\n"                                             \
        ".popsection\n"                                                 \
        : "+&c"(count), "+&D"(dst), "+&S"(src)                          \
        : "r"(arch_smap_enabled)                                        \
        : "memory", "cc")

    /* Futex comparisons and clear_child_tid need one aligned word load
     * and store. A fault skips the count clear and reports all four bytes. */
    if (len == 4 && !(((uintptr_t)dst | (uintptr_t)src) & 3)) {
        UACCESS_MOVS("movsl\n   xor %%ecx, %%ecx", len);
        return len;
    }
    if (len == 8 && !(((uintptr_t)dst | (uintptr_t)src) & 7)) {
        UACCESS_MOVS("movsq\n   xor %%ecx, %%ecx", len);
        return len;
    }
    /* ERMS helps short and differently aligned copies. For bulk data
     * use words if the 8-byte alignments match outside the first 32
     * bytes of a page delta, or when the destination follows
     * the source by less than 16 bytes modulo a page. That last case can
     * stall byte strings on a false 4 KiB alias even across user/kernel
     * buffers. These are throughput hints, never permission checks. */
    uintptr_t delta = ((uintptr_t)dst - (uintptr_t)src) & 4095;
    int bulk_words = len >= 2048 && (delta < 16 || (delta >= 32 && !(delta & 7)));
    if (x86_erms && !bulk_words) {
        UACCESS_MOVS("rep movsb", len);
        return len;
    }
    while (len) {
        uint64_t bytes = len;
        if (len >= 8) {
            /* An aligned word never straddles pages. For misaligned
             * buffers stop at either page boundary and finish the
             * fragment with MOVSB. Even on a fault the byte prefix and
             * residual are exact, including after a COW retry. */
            if ((uintptr_t)src & 7) {
                uint64_t left = 4096 - ((uintptr_t)src & 4095);
                if (bytes > left) bytes = left;
            }
            if ((uintptr_t)dst & 7) {
                uint64_t left = 4096 - ((uintptr_t)dst & 4095);
                if (bytes > left) bytes = left;
            }
            if (bytes >= 8) {
                uint64_t words = bytes / 8;
                UACCESS_MOVS("rep movsq", words);
                len -= bytes & ~7ULL;
                if (words) return words * 8 + len;
                bytes &= 7;
                if (!bytes) continue;
            }
        }

        uint64_t remaining = bytes;
        UACCESS_MOVS("rep movsb", remaining);
        len -= bytes;
        if (remaining) return remaining + len;
    }
    return 0;
#undef UACCESS_MOVS
}

/* A single SMAP window for a checked page fragment. Stop on the NUL
 * itself: no second read of user memory, and no read past the string.
 * Either faulting instruction returns zero via the common CLAC path. */
uint64_t
copy_string_chunk(char *dst, const char *src, uint64_t limit)
{
    if (!limit) return 0;
    uint64_t used = 0;
    __asm__ volatile (
        "   test %[smap], %[smap]\n"
        "   jz 1f\n"
        "   stac\n"
        "1: movzbl (%[src],%[used]), %%eax\n"
        "2: movb %%al, (%[dst],%[used])\n"
        "   inc %[used]\n"
        "   test %%al, %%al\n"
        "   jz 4f\n"
        "   cmp %[limit], %[used]\n"
        "   jb 1b\n"
        "   jmp 4f\n"
        "3: xor %[used], %[used]\n"
        "4: test %[smap], %[smap]\n"
        "   jz 5f\n"
        "   clac\n"
        "5:\n"
        ".pushsection __ex_table,\"a\"\n"
        "   .align 8\n"
        "   .quad 1b, 3b\n"
        "   .quad 2b, 3b\n"
        ".popsection\n"
        : [used] "+&r"(used)
        : [src] "r"(src), [dst] "r"(dst), [limit] "r"(limit),
          [smap] "r"(arch_smap_enabled)
        : "rax", "memory", "cc");
    return used;
}

/* ex_table entry layout must match the .quad pairs emitted above. */
typedef struct { uint64_t fault_pc; uint64_t fixup_pc; } ex_entry_t;
extern const ex_entry_t __start_ex_table[];
extern const ex_entry_t __stop_ex_table[];

/* ex_table_lookup — if `rip` is a registered faulting instruction, return its
 * fixup address; else 0. Called from the #PF/#GP path in isr_dispatch for
 * kernel-mode faults only. Linear scan over the few copy instructions. */
uint64_t
ex_table_lookup(uint64_t rip)
{
    const ex_entry_t *e;
    for (e = __start_ex_table; e < __stop_ex_table; e++) {
        if (e->fault_pc == rip)
            return e->fixup_pc;
    }
    return 0;
}
