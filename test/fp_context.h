#ifdef __x86_64__
static int fp_avx, fp_avx512;

/* Exercise all three extra XSAVE components. ZMM13's high 256 bits,
 * all of ZMM31 and K7 each occupy a different component. */
static unsigned long fp_pattern(int child, int lane)
{
    return (child ? 0x6162636465666768UL : 0x1020304050607080UL) + lane;
}

static void fp_load_zmm(int child)
{
    unsigned long lanes[2][8];
    unsigned short mask = child ? 0x5aa5 : 0xa55a;
    for (int i = 0; i < 16; i++) lanes[i/8][i%8] = fp_pattern(child, i);
    __asm__ volatile("vmovdqu64 %0, %%zmm13\n\tvmovdqu64 %1, %%zmm31\n\t"
                     "kmovw %2, %%k7"
                     : : "m"(lanes[0]), "m"(lanes[1]), "m"(mask) : "memory");
}

static int fp_matches_zmm(int child)
{
    unsigned long lanes[2][8];
    unsigned short mask;
    __asm__ volatile("vmovdqu64 %%zmm13, %0\n\tvmovdqu64 %%zmm31, %1\n\t"
                     "kmovw %%k7, %2"
                     : "=m"(lanes[0]), "=m"(lanes[1]), "=m"(mask) : : "memory");
    for (int i = 0; i < 16; i++)
        if (lanes[i/8][i%8] != fp_pattern(child, i)) return 0;
    return mask == (child ? 0x5aa5 : 0xa55a);
}
#endif

/* Keep both lanes live in a high vector register. Round +/-1.5 upward in
 * the parent and +/-3.5 downward in the child. The two signs distinguish
 * each directed mode from both truncation and round-to-nearest. */
static void fp_load(int child)
{
    static const double inputs[][2] = { { 1.5, -1.5 }, { 3.5, -3.5 } };
#ifdef __aarch64__
    unsigned long mode = (child ? 2UL : 1UL) << 22;
    __asm__ volatile("msr fpcr, %0\n\tldr q31, [%1]"
                     : : "r"(mode), "r"(inputs[child]) : "v31", "memory");
#else
    unsigned mxcsr = child ? 0x3f80 : 0x5f80;
    unsigned short cw = child ? 0x077f : 0x0b7f;
    /* The x86 guest is built with -mno-sse, so the compiler cannot
     * allocate XMM registers or accept them in the clobber list. */
    __asm__ volatile("ldmxcsr %0\n\tfninit\n\tfldcw %1\n\t"
                     "movupd %2, %%xmm15\n\tfldl %3"
                     : : "m"(mxcsr), "m"(cw), "m"(inputs[child]),
                         "m"(inputs[child][0]) : "memory");
    if (fp_avx)
        __asm__ volatile("vinsertf128 $1, %%xmm15, %%ymm15, %%ymm15" ::: "memory");
    if (fp_avx512)
        fp_load_zmm(child);
#endif
}

static int fp_matches(int child)
{
    int expected = child ? 3 : 2;
#ifdef __aarch64__
    long lo, hi;
    __asm__ volatile("frinti v30.2d, v31.2d\n\tfcvtzs v30.2d, v30.2d\n\t"
                     "umov %0, v30.d[0]\n\tumov %1, v30.d[1]"
                     : "=r"(lo), "=r"(hi) : : "v30");
    return lo == expected && hi == (child ? -4 : -1);
#else
    int lanes[2], scalar;
    __asm__ volatile("cvtpd2dq %%xmm15, %%xmm14\n\tmovq %%xmm14, %0\n\t"
                     "fld %%st(0)\n\tfistpl %1"
                     : "=m"(lanes), "=m"(scalar));
    if (lanes[0] != expected || lanes[1] != (child ? -4 : -1) || scalar != expected)
        return 0;
    if (fp_avx) {
        __asm__ volatile("vextractf128 $1, %%ymm15, %%xmm14\n\t"
                         "cvtpd2dq %%xmm14, %%xmm14\n\tmovq %%xmm14, %0"
                         : "=m"(lanes));
        if (lanes[0] != expected || lanes[1] != (child ? -4 : -1))
            return 0;
    }
    return !fp_avx512 || fp_matches_zmm(child);
#endif
}

static void fp_handler(int signum)
{
    fp_load(1);
    if (!sys3(SYS_sched_yield, 0, 0, 0) && fp_matches(1))
        g_sig_got = signum;
}

static __attribute__((noinline)) int check_fp_context(void)
{
#ifdef __x86_64__
    /* The default QEMU CPU only has SSE. Check upper YMM halves when the
     * guest CPU advertises AVX and the kernel has enabled both components. */
    unsigned features, xcr0;
    __asm__ volatile("cpuid" : "=a"(xcr0), "=c"(features) : "0"(1) : "ebx", "edx");
    if ((features & (3u << 27)) == (3u << 27)) {
        __asm__ volatile("xgetbv" : "=a"(xcr0) : "c"(0) : "edx");
        fp_avx = (xcr0 & 6) == 6;
        fp_avx512 = (xcr0 & 0xe7) == 0xe7;
        if (fp_avx512)
            out("[KTEST] checking AVX-512 state\n");
    }
#endif
    /* Only init holds the signal grant. Install before loading the test
     * register so compiler-generated struct copies cannot reuse it. */
    struct ksigaction act = { fp_handler, 0, sig_restorer, 0 }, prev;
    if (sys6(SYS_rt_sigaction, SIGUSR1, (long)&act, (long)&prev, 8, 0, 0))
        return 0;
    g_sig_got = 0;
    fp_load(0);
    long child = k_clone(SIGCHLD, 0, 0, 0, 0);
    int ok = fp_matches(0);
    if (!child) {
        fp_load(1);
        ok &= sys3(SYS_sched_yield, 0, 0, 0) == 0 && fp_matches(1);
        sys3(SYS_exit, !ok, 0, 0);
    }
    int status = -1;
    ok &= child > 0 && sys3(SYS_wait4, child, (long)&status, 0) == child &&
          status == 0 && fp_matches(0);
    ok &= sys3(SYS_kill, sys3(SYS_getpid, 0, 0, 0), SIGUSR1, 0) == 0 &&
          g_sig_got == SIGUSR1 && fp_matches(0);
#ifdef __aarch64__
    __asm__ volatile("msr fpcr, xzr\n\tmsr fpsr, xzr");
#else
    unsigned mxcsr = 0x1f80;
    __asm__ volatile("fninit\n\tldmxcsr %0" : : "m"(mxcsr));
#endif
    return sys6(SYS_rt_sigaction, SIGUSR1, (long)&prev, 0, 8, 0, 0) == 0 && ok;
}
