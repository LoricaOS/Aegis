/* RAM-only /bin/configure stand-in. No libc, credentials, device input or
 * first-boot elevation. Each contained failure is reported before continuing. */
#include <stdint.h>
#include "../kernel/cap/cap.h"

/* Writable ELF datum: QEMU alone patches this to prove failure aggregation. */
volatile uint32_t suite_inject __attribute__((section(".data"))) = 0;
static volatile uint64_t cow_word = 0x11223344;

static long call(long n, long a, long b, long c, long d)
{
    register long x0 __asm__("x0") = a, x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c, x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = 0, x5 __asm__("x5") = 0;
    register long x8 __asm__("x8") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3),
                     "r"(x4), "r"(x5), "r"(x8) : "memory", "cc");
    return x0;
}
static __attribute__((noreturn)) void leave(int status)
{
    call(93, status, 0, 0, 0);
    for (;;) __asm__ volatile("wfe");
}
static void result(unsigned index, unsigned code)
{
    char line[] = "[S]0:0\n";
#ifdef APPLE_SHELL_CHECKPOINT
    line[3] = "0123456789abcdef"[index];
#else
    line[3] += index;
#endif
    line[5] += code;
    if (call(64, 1, (long)line, 7, 0) != 7) leave(99);
}
static long fork_child(void) { return call(220, 17, 0, 0, 0); }
static int reap(long pid, int expected)
{
    int status = -1;
    return pid > 0 && call(260, pid, (long)&status, 0, 0) == pid &&
           status == (expected << 8);
}
static int caps_count(int expected)
{
    cap_slot_t slots[CAP_TABLE_SIZE];
    if (call(362, 0, (long)slots, sizeof(slots), 0) != CAP_TABLE_SIZE) return 0;
    int count = 0;
    for (unsigned i = 0; i < CAP_TABLE_SIZE; i++)
        if (slots[i].kind) count++;
    return count == expected;
}
static long execute(const char *path, const char *mode)
{
    const char *args[] = { path, mode, 0 };
    const char *env[] = { 0 };
    return call(221, (long)path, (long)args, (long)env, 0);
}
#ifdef APPLE_RUNTIME_CHECKPOINT
extern int apple_runtime_spin(const void *, void *, uint64_t, uint64_t);
static uint64_t ns_now(void)
{
    struct { int64_t sec, nsec; } ts;
    if (call(113, 1, (long)&ts, 0, 0)) leave(98);
    return (uint64_t)ts.sec * 1000000000ULL + ts.nsec;
}
static __attribute__((noreturn)) void runtime_worker(unsigned id, int status)
{
    uint8_t expected[528] __attribute__((aligned(16)));
    uint8_t actual[528] __attribute__((aligned(16)));
    for (unsigned i = 0; i < 512; i++) expected[i] = i * 23 + id * 61 + 1;
    uint32_t fpsr = 1u << id, fpcr = id ? 1u << 22 : 0;
    __builtin_memcpy(expected + 512, &fpsr, 4);
    __builtin_memcpy(expected + 516, &fpcr, 4);
    uint64_t counter, frequency;
    __asm__ volatile("mrs %0, cntpct_el0" : "=r"(counter));
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
    int good = !apple_runtime_spin(expected, actual, counter + frequency / 10,
                                  0x61610000 + id);
    for (unsigned i = 0; i < 520; i++) good &= actual[i] == expected[i];
    leave(good ? status : 98);
}
#endif
void suite_main(uint64_t *stack) __attribute__((noreturn));
void suite_main(uint64_t *stack)
{
    uint64_t argc = stack[0];
    const char **argv = (const char **)&stack[1];
    if (argc == 2 && argv[1][0] == 'e') {
        /* A fresh exec must regain only baseline, never parent's bootstrap or
         * firstboot configure policy, even though uid is still zero. */
        int ok = caps_count(5) && call(161, (long)"forbidden", 9, 0, 0) == -1;
        leave(ok ? 42 : 98);
    }
    /* Case 0: service-baseline authority and denied privileged syscalls. */
    int ok = caps_count(5) && call(161, (long)"forbidden", 9, 0, 0) == -1 &&
             call(510, 0, 0, 0, 0) < 0;
    result(0, ok ? 0 : 2);

    /* Case 1: normal RAM-backed fd lifetime and read/write contents. */
    static const char path[] = "/run/aegis-suite";
    long fd = call(56, -100, (long)path, 0x242, 0600);
    static const char text[] = "RAM suite\n";
    ok = fd >= 3;
    if (fd >= 3) {
        ok &= call(64, fd, (long)text, sizeof(text)-1, 0) == sizeof(text)-1;
        ok &= call(57, fd, 0, 0, 0) == 0;
        fd = call(56, -100, (long)path, 0, 0);
        char back[sizeof(text)] = {0};
        ok &= fd >= 3;
        if (fd >= 3) {
            ok &= call(63, fd, (long)back, sizeof(text)-1, 0) == sizeof(text)-1;
            for (unsigned i = 0; i < sizeof(text)-1; i++) ok &= back[i] == text[i];
            ok &= call(57, fd, 0, 0, 0) == 0;
        }
    }
    result(1, ok && !suite_inject ? 0 : 3);

    /* Case 2: an independent fork inherits NO authority. */
    long pid = fork_child();
    if (!pid) {
        ok = caps_count(0) && call(64, 1, (long)"!", 1, 0) == -1 &&
             call(56, -100, (long)"/proc/cmdline", 0, 0) == -1 &&
             call(161, (long)"forbidden", 9, 0, 0) == -1;
        leave(ok ? 7 : 98);
    }
    result(2, reap(pid, 7) ? 0 : 4);

    /* Case 3: real COW fault, isolated user data, ordinary exit and reap. */
    cow_word = 0x11223344;
    pid = fork_child();
    if (!pid) { cow_word = 0xaabbccdd; leave(cow_word == 0xaabbccdd ? 8 : 98); }
    ok = reap(pid, 8) && cow_word == 0x11223344;
    result(3, ok ? 0 : 5);

    /* Case 4: replace a child's complete address space through real execve. */
    pid = fork_child();
    if (!pid) { execute("/bin/configure", "exec"); leave(99); }
    result(4, reap(pid, 42) ? 0 : 6);

    /* Case 5: failed exec leaves the child alive and independently reapable. */
    pid = fork_child();
    if (!pid) leave(execute("/bin/aegis-suite-missing", "missing") == -2 ? 9 : 98);
    result(5, reap(pid, 9) ? 0 : 6);

    /* Case 6: WNOHANG must report a still-runnable child, not fabricate an exit. */
    pid = fork_child();
    if (!pid) leave(10);
    int status = -1;
    long waiting = pid > 0 ? call(260, pid, (long)&status, 1, 0) : -1;
    ok = waiting == 0;
    if (waiting == 0) ok &= reap(pid, 10);
    else if (waiting == pid) ok = status == (10 << 8); /* legal if scheduling changes */
    result(6, ok ? 0 : 7);

    /* Case 7: all children gone; bad user pointers stay ordinary EFAULT. */
    ok = call(260, -1, (long)&status, 1, 0) == -10 &&
         call(64, 1, 0x50000000, 1, 0) == -14;
    result(7, ok ? 0 : 8);
#ifdef APPLE_RUNTIME_CHECKPOINT
    /* Case 8: two no-SVC user workers plus a sleeping parent. The kernel
     * independently requires delivered/resumed FIQs in BOTH worker PIDs. */
    uint64_t tls_before, tls_after;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tls_before));
    /* Keep an ordinary child-exit signal from legitimately interrupting the
     * timed sleep on a slow/cache-off target. waitpid's wakeup is independent. */
    uint64_t blocked = 1ULL << 17, saved_mask = 0; /* SIGCHLD */
    ok = call(135, 0, (long)&blocked, (long)&saved_mask, 8) == 0;
    long a = fork_child();
    if (!a) runtime_worker(0, 20);
    long b = fork_child();
    if (!b) runtime_worker(1, 21);
    struct { int64_t sec, nsec; } request = {0, 30000000};
    uint64_t begin = ns_now();
    long slept = call(101, (long)&request, 0, 0, 0);
    uint64_t elapsed = ns_now() - begin;
    ok &= slept == 0 && elapsed >= 30000000 && elapsed < 5000000000ULL;
    ok &= reap(a, 20);
    ok &= reap(b, 21);
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tls_after));
    ok &= tls_before == tls_after;
    ok &= call(135, 2, (long)&saved_mask, 0, 8) == 0;
    result(8, ok ? 0 : 7);

    /* Case 9: batch a reproducible fast syscall, then absolute and expired
     * monotonic sleeps. These sleeps force an idle-only timer/wakeup path. */
    long me = call(172, 0, 0, 0, 0);
    ok = me > 0;
    uint64_t batch_begin, batch_end;
    __asm__ volatile("isb\nmrs %0, cntpct_el0" : "=r"(batch_begin) : : "memory");
    for (unsigned i = 0; i < 256; i++) ok &= call(172, 0, 0, 0, 0) == me;
    __asm__ volatile("isb\nmrs %0, cntpct_el0" : "=r"(batch_end) : : "memory");
    uint64_t batch_ticks = batch_end - batch_begin;
    char batch[] = "[B]0000000000000000\n";
    for (unsigned i = 0; i < 16; i++)
        batch[3+i] = "0123456789abcdef"[(batch_ticks >> (60-i*4)) & 15];
    ok &= call(64, 1, (long)batch, 20, 0) == 20;
    uint64_t target = ns_now() + 20000000;
    request.sec = target / 1000000000ULL;
    request.nsec = target % 1000000000ULL;
    ok &= call(115, 1, 1, (long)&request, 0) == 0 && ns_now() >= target;
    request.sec = request.nsec = 0;
    ok &= call(115, 1, 1, (long)&request, 0) == 0;
    result(9, ok ? 0 : 7);
#endif
#ifdef APPLE_SHELL_CHECKPOINT
    extern void apple_shell_cases(void);
    apple_shell_cases();
#endif
    if (call(64, 1, (long)"[S]done\n", 8, 0) != 8) leave(99);
    leave(0);
}
__asm__(".global _start\n_start:\nmov x0, sp\nb suite_main\n");
