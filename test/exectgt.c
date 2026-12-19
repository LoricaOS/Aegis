/* exectgt — a second freestanding program the test-init execs to validate
 * the execve path (ELF load of a NEW image + the ring-3/EL0 entry
 * trampoline). It writes a marker and exits 42; the parent checks that
 * exit status to confirm exec succeeded (execve only returns on failure,
 * in which case the child exits 99). Built with the kernel toolchain, no
 * libc — raw syscalls, per-arch numbers matching test/init.c. */

#include "../kernel/cap/cap.h"

#ifdef __aarch64__
static long sys6(long n, long a, long b, long c, long d, long e, long f)
{
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}
#else
static long sys6(long n, long a, long b, long c, long d, long e, long f)
{
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall" : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
#endif

static long sys3(long n, long a, long b, long c) { return sys6(n, a, b, c, 0, 0, 0); }

#define SYS_write        1
#define SYS_exit         60
#define SYS_blkdev_list  510   /* gated on CAP_KIND_DISK_ADMIN */
#define SYS_spawn        514
#define SYS_cap_query    362
#ifdef __aarch64__
#define SYS_openat       56
#define SYS_close        57
#define SYS_clone        220
#define SYS_wait4        260
#define SYS_execve       221
#define SYS_futex        98
#define SYS_mmap         222
#define SYS_exit_group   94
#define SYS_sched_yield  124
#else
#define SYS_openat       257
#define SYS_close        3
#define SYS_clone        56
#define SYS_wait4        61
#define SYS_execve       59
#define SYS_futex        202
#define SYS_mmap         9
#define SYS_exit_group   231
#define SYS_sched_yield  24
#endif
#define AT_FDCWD         -100

static long k_open(const char *p)
{
    return sys3(SYS_openat, AT_FDCWD, (long)p, 0 /* O_RDONLY */);
}

static void finish(int status)
{
    sys3(SYS_exit, status, 0, 0);
    for (;;) { }
}

static void reexec(const char *mode)
{
    const char *argv[] = { "/bin/exectest", mode, 0 };
    const char *envp[] = { 0 };
    sys3(SYS_execve, (long)argv[0], (long)argv, (long)envp);
    finish(99);
}

static int waited(long pid)
{
    int st = 0;
    return pid > 0 && sys6(SYS_wait4, pid, (long)&st, 0, 0, 0, 0) == pid &&
           st == (42 << 8);
}

static int spawned(const char *mode, const cap_slot_t *mask)
{
    const char *argv[] = { "/bin/exectest", mode, 0 };
    return waited(sys6(SYS_spawn, (long)argv[0], (long)argv, 0, 2, (long)mask, 0));
}

/* Check exact tables: masked descendants may not regain ANY excluded grant. */
static int policy_table(int confined)
{
    cap_slot_t caps[CAP_TABLE_SIZE];
    if (sys3(SYS_cap_query, 0, (long)caps, sizeof(caps)) != CAP_TABLE_SIZE)
        return 0;
    unsigned seen = 0;
    for (unsigned i = 0; i < CAP_TABLE_SIZE; i++) {
        unsigned kind = caps[i].kind, rights = caps[i].rights, expected;
        if (!kind) { if (rights) return 0; continue; }
        if (kind == CAP_KIND_VFS_OPEN || kind == CAP_KIND_VFS_READ)
            expected = CAP_RIGHTS_READ;
        else if (kind == CAP_KIND_VFS_WRITE) expected = CAP_RIGHTS_WRITE;
        else if (kind == CAP_KIND_CAP_DELEGATE)
            expected = confined ? CAP_RIGHTS_READ :
                       CAP_RIGHTS_READ | CAP_RIGHTS_WRITE | CAP_RIGHTS_EXEC;
        else if (!confined && (kind == CAP_KIND_IPC || kind == CAP_KIND_THREAD_CREATE))
            expected = CAP_RIGHTS_READ;
        else if (!confined && kind == CAP_KIND_NET_SOCKET)
            expected = CAP_RIGHTS_READ | CAP_RIGHTS_WRITE | CAP_RIGHTS_EXEC;
        else return 0;
        if (rights != expected || (seen & (1u << kind))) return 0;
        seen |= 1u << kind;
    }
    unsigned wanted = (1u << CAP_KIND_VFS_OPEN) | (1u << CAP_KIND_VFS_READ) |
                      (1u << CAP_KIND_VFS_WRITE) | (1u << CAP_KIND_CAP_DELEGATE);
    if (!confined) wanted |= (1u << CAP_KIND_IPC) | (1u << CAP_KIND_THREAD_CREATE) |
                            (1u << CAP_KIND_NET_SOCKET);
    return seen == wanted;
}

/* Park mode (audit futex-F1 PoC, resized): clone threads until the process
 * table stops us (EAGAIN) — each clone consumes a MAX_PROCESSES slot whether
 * or not its FUTEX_WAIT park succeeds — and report the count. Demonstrates
 * that at MAX_PROCESSES=256 the table binds before the 256-slot futex pool
 * can be filled by a second address space. */
static volatile int g_park_count;
static int g_park_words[128];

static void pout(const char *s)
{
    unsigned n = 0;
    while (s[n]) n++;
    sys3(SYS_write, 2, (long)s, n);
}

static void pout_long(const char *pre, long v)
{
    char b[24];
    int n = 0;
    unsigned long u = v < 0 ? (unsigned long)(-v) : (unsigned long)v;
    if (v < 0) b[n++] = '-';
    do { b[n++] = (char)('0' + u % 10); u /= 10; } while (u);
    for (int i = (v < 0 ? 1 : 0), j = n - 1; i < j; i++, j--) {
        char c = b[i]; b[i] = b[j]; b[j] = c;
    }
    b[n] = 0;
    pout(pre);
    pout(b);
    pout("\n");
}

static void park_mode(int unused_fd)
{
    (void)unused_fd;
    pout("[F1-POC] C2: park enter (clone until table stops us)\n");
    int n = 0;
    for (;;) {
        long stk = sys6(SYS_mmap, 0, 65536, 3 /* PROT_RW */,
                        0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
        if (stk <= 0) { pout_long("[F1-POC] C2: mmap stopped stk=", stk); break; }
        long t = sys6(SYS_clone, 0x100 | 0x200 | 0x400 | 0x800 | 0x10000,
                      (stk + 65536 - 4096) & ~15L, 0, 0, 0, 0);
        if (t < 0) { pout_long("[F1-POC] C2: clone stopped t=", t); break; }
        if (t == 0) {
            /* Child: claim a word index; park while our quota allows. */
            int idx = __atomic_fetch_add(&g_park_count, 1, __ATOMIC_RELAXED);
            if (idx < 128)
                sys6(SYS_futex, (long)&g_park_words[idx], 0, 0, 0, 0, 0);
            sys3(SYS_exit, 0, 0, 0);
            for (;;) { }
        }
        n++;
    }
    pout_long("[F1-POC] C2: cloned until stop: ", n);
    sys3(SYS_exit, 0, 0, 0);
    for (;;) { }
}

/* ── Mode S/s: clone×exit_group teardown-race PoC (audit fork/exec F1) ──
 * A storm thread issues clones that park in sched_yield; mode S has the
 * main thread exit_group(0) mid-storm, mode s waits for the storm to be
 * fully published first (control — every clone visible to the final scan,
 * every clone marked, expected zero bytes). Each clone, once its yield
 * park ends, writes one 'S' byte to the pipe fd in argv[2] and exits.
 * Teardown marks every visible same-tgid sibling SIGKILL and SIGKILL is
 * delivered on the syscall RETURN path, so a marked clone dies at its
 * next yield's return — before it can write. A 'S' byte therefore means
 * "no teardown scan ever marked me": published after the final liveness
 * scan, a survivor of exit_group's teardown. init reads the pipe only
 * after its blocking wait4 returns (whole group reaped, leader-reap guard
 * included), ordering every byte after the race. */
#define STORM_CLONES 20
#define STORM_YIELDS 10000

static volatile int g_storm_issued;

static void storm_child(int pipefd)
{
    for (int y = 0; y < STORM_YIELDS; y++)
        sys6(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
    sys3(SYS_write, pipefd, (long)"S", 1);
    sys3(SYS_exit, 0, 0, 0);
    for (;;) { }
}

static void storm_mode(int pipefd, int ctl)
{
    long stk = sys6(SYS_mmap, 0, 65536, 3 /* PROT_RW */,
                    0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
    if (stk <= 0) sys3(SYS_exit, 90, 0, 0);
    long b = sys6(SYS_clone, 0x100 | 0x200 | 0x400 | 0x800 | 0x10000,
                  (stk + 65536 - 4096) & ~15L, 0, 0, 0, 0);
    if (b == 0) {
        /* Storm thread B: issue clones, then park yielding (B is itself a
         * visible sibling — marked and dead at its first yield return). */
        for (int i = 0; i < STORM_CLONES; i++) {
            long cs = sys6(SYS_mmap, 0, 65536, 3, 0x22, -1, 0);
            if (cs <= 0) { pout("[F1-RACE] B: mmap fail\n"); break; }
            long c = sys6(SYS_clone, 0x100 | 0x200 | 0x400 | 0x800 | 0x10000,
                          (cs + 65536 - 4096) & ~15L, 0, 0, 0, 0);
            if (c == 0) storm_child(pipefd);   /* child: park, write, exit */
            __atomic_fetch_add(&g_storm_issued, 1, __ATOMIC_RELAXED);
        }
        pout("[F1-RACE] B: storm done\n");
        for (;;) sys6(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
    }
    if (ctl) {
        /* Control: the whole storm is published before the release.
         * Bounded wait — if B stalled (mmap/clone failure), proceed
         * anyway rather than spin forever. */
        for (int w = 0; w < 200000; w++) {
            if (__atomic_load_n(&g_storm_issued, __ATOMIC_RELAXED) >= STORM_CLONES)
                break;
            sys6(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
        }
    } else {
        /* Race: brief ramp, then exit_group mid-storm. */
        for (volatile long i = 0; i < 1500000L; i++) { }
    }
    pout("[F1-RACE] main: release\n");
    sys6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    for (;;) { }
}

/* Capture the ABI stack before a C prologue changes SP. */
#ifdef __aarch64__
__asm__(".global _start\n_start:\nmov x0, sp\nbl test_main\n1: b 1b\n");
#else
__asm__(".global _start\n_start:\nmov %rsp, %rdi\nand $-16, %rsp\ncall test_main\n1: jmp 1b\n");
#endif

__attribute__((used)) static void test_main(const unsigned long *stack)
{
    unsigned long argc = *stack++;
    if (!argc || argc > 64) finish(46);
    const char *mode = argc > 1 ? (const char *)stack[1] : "";
    const char *arg2 = argc > 2 ? (const char *)stack[2] : 0;
    stack += argc + 1;
    unsigned envc = 0;
    while (*stack && envc < 32) { stack++; envc++; }
    if (*stack) finish(46);
    stack++;
    int secure = -1;
    for (unsigned i = 0; i < 32 && stack[0]; i++, stack += 2)
        if (stack[0] == 23) secure = (int)stack[1];

    /* Park mode: pure PoC fixture — skip the policy machinery entirely. */
    if (mode[0] == 'P') {
        int fd = 0;
        for (const char *p = arg2; p && *p >= '0' && *p <= '9'; p++)
            fd = fd * 10 + (*p - '0');
        park_mode(fd);
    }
    /* Race-PoC modes (see storm_mode above): S = exit_group mid-storm,
     * s = control with the storm fully published first. */
    if (mode[0] == 'S' || mode[0] == 's') {
        int fd = 0;
        for (const char *p = arg2; p && *p >= '0' && *p <= '9'; p++)
            fd = fd * 10 + (*p - '0');
        storm_mode(fd, mode[0] == 's');
    }

    /* f/F: fresh spawn then same-policy exec are unconfined, ALWAYS secure.
     * m/r/l: masked spawn, same-policy exec and unmasked spawn under a ceiling
     * add no authority (secure=0). Confined fork->exec gains from an empty
     * table (g, secure=1), without escaping its inherited ceiling. */
    int confined = mode[0] == 'm' || mode[0] == 'r' || mode[0] == 'l' || mode[0] == 'g';
    int expected_secure = !confined || mode[0] == 'g';
    if (secure != expected_secure) finish(47);
    if (!policy_table(confined)) finish(48);
    if (mode[0] == 'f') reexec("F");
    if (mode[0] == 'F' || mode[0] == 'r' || mode[0] == 'l' || mode[0] == 'g')
        finish(42);
    if (mode[0] == 'm') {
        if (!spawned("l", 0)) finish(49);
        long pid = sys6(SYS_clone, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
        if (pid == 0) reexec("g");
        if (!waited(pid)) finish(50);
        reexec("r");
    }
    if (mode[0]) finish(46);

    const char *m = "[KTEST] exec-target running\n";
    unsigned n = 0; while (m[n]) n++;
    sys3(SYS_write, 2, (long)m, n);

    static const cap_slot_t mask[CAP_TABLE_SIZE] = {
        { CAP_KIND_VFS_OPEN, CAP_RIGHTS_READ },
        { CAP_KIND_VFS_READ, CAP_RIGHTS_READ },
        { CAP_KIND_VFS_WRITE, CAP_RIGHTS_WRITE },
        { CAP_KIND_CAP_DELEGATE, CAP_RIGHTS_READ },
    };
    if (!spawned("f", 0) || !spawned("m", mask)) finish(51);
    m = "[KTEST] PASS fresh exec policy and persistent spawn ceilings + AT_SECURE\n";
    n = 0; while (m[n]) n++;
    sys3(SYS_write, 2, (long)m, n);

    /* Service-tier privilege-laundering guard: this binary ships a policy of
     * `service DISK_ADMIN` (test rootfs /etc/aegis/caps.d/exectest). DISK_ADMIN
     * is admin_session-gated, so the kernel must REFUSE to grant it through the
     * unconditional SERVICE tier — otherwise the tier word forges elevation.
     * blkdev_list needs DISK_ADMIN: refused (<0) = fix holds → exit 42; granted
     * (>=0) = the laundering hole is open → exit 43 so the parent FAILs. */
    long r = sys3(SYS_blkdev_list, 0, 0, 0);
    if (r >= 0)
        sys3(SYS_exit, 43, 0, 0);

    /* procfs cap gate (audit H10). /proc/stackshot dumps every task's identity
     * and kernel backtrace to the log, holding sched_lock across kilobytes of
     * serial output; ungated it was an unprivileged system-wide freeze and a
     * kernel-address leak. It now needs PROC_READ, which this service-tier
     * binary does not have (PROC_READ is deliberately not baseline).
     *
     * Check a PUBLIC procfs file opens first — otherwise a /proc that isn't
     * reachable at all would make the denial below pass for the wrong reason. */
    long pub = k_open("/proc/uptime");
    if (pub < 0)
        sys3(SYS_exit, 44, 0, 0);          /* procfs broken — gate untestable */
    sys3(SYS_close, pub, 0, 0);

    long ss = k_open("/proc/stackshot");
    if (ss >= 0)
        sys3(SYS_exit, 45, 0, 0);          /* not gated → parent FAILs */

    sys3(SYS_exit, 42, 0, 0);
    for (;;) { }
}
