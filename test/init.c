/* Aegis kernel test-init — a freestanding test program the kernel boots as init
 * (pid 1) from a minimal test rootfs. NO libc, NO userland dependency: raw
 * `syscall` instructions only, built with the kernel's cross toolchain.
 *
 * It proves the kernel boots a user process end-to-end AND that the capability
 * model holds at the syscall boundary: a privileged syscall (sethostname, gated
 * on CAP_KIND_POWER) succeeds with its explicit bootstrap grant, while raw
 * disk access is denied —
 * the no-ambient-authority guarantee, even for pid 1. Results go to fd 1/2
 * (the kernel pre-opens both to /dev/console → serial). The host checks
 * individual results, the final verdict and the subsequent halt.
 */

#include "../kernel/cap/cap.h"
#include "../kernel/limits.h"
#include "../kernel/include/login_scope.h"
#include "../kernel/tty/tty.h"
#include "startup.h"
#include "syscalls.h"
#include "epoll_abi.h"

#define AT_SYMLINK_NOFOLLOW  0x100
#define AT_REMOVEDIR         0x200

/* Portable wrappers over the two syscall dialects, so the checks below read
 * the same on both arches. */
static long k_mkdir(const char *p)
{
#ifdef __aarch64__
    return sys3(SYS_mkdirat, AT_FDCWD, (long)p, 0755);
#else
    return sys3(SYS_mkdir, (long)p, 0755, 0);
#endif
}
static long k_rmdir(const char *p)
{
#ifdef __aarch64__
    return sys3(SYS_unlinkat, AT_FDCWD, (long)p, AT_REMOVEDIR);
#else
    return sys3(SYS_rmdir, (long)p, 0, 0);
#endif
}
static long k_unlink(const char *p)
{
#ifdef __aarch64__
    return sys3(SYS_unlinkat, AT_FDCWD, (long)p, 0);
#else
    return sys3(SYS_unlink, (long)p, 0, 0);
#endif
}
static long k_symlink(const char *target, const char *link)
{
#ifdef __aarch64__
    return sys3(SYS_symlinkat, (long)target, AT_FDCWD, (long)link);
#else
    return sys3(SYS_symlink, (long)target, (long)link, 0);
#endif
}
static long k_readlink(const char *p, char *buf, unsigned long bufsiz)
{
#ifdef __aarch64__
    return sys6(SYS_readlinkat, AT_FDCWD, (long)p, (long)buf, (long)bufsiz, 0, 0);
#else
    return sys3(SYS_readlink, (long)p, (long)buf, (long)bufsiz);
#endif
}
/* Fills the caller's struct-stat buffer; returns 0 or negative errno. */
static long k_stat_at(const char *p, void *st, int nofollow)
{
#ifdef __aarch64__
    return sys6(SYS_newfstatat, AT_FDCWD, (long)p, (long)st,
                nofollow ? AT_SYMLINK_NOFOLLOW : 0, 0, 0);
#else
    return sys3(nofollow ? SYS_lstat : SYS_stat, (long)p, (long)st, 0);
#endif
}
/* st_mode's byte offset differs per arch (x86-64 puts st_nlink first). */
static unsigned k_stat_mode(const void *st)
{
#ifdef __aarch64__
    return *(const unsigned *)((const char *)st + 16);
#else
    return *(const unsigned *)((const char *)st + 24);
#endif
}
/* st_blocks is at byte 64 in both supported userspace stat layouts. */
static long k_stat_blocks(const void *st)
{
    return *(const long *)((const char *)st + 64);
}
#define K_IFMT  0170000
#define K_IFDIR 0040000
#define K_IFLNK 0120000

#define SIGCHLD 17
#define SIGCONT 18
#define SIGSTOP 19
#define SIGTSTP 20
#define SIGTTIN 21
#define SIGTTOU 22
#define SIGUSR1 10
#define SIGUSR2 12
#define SIGWINCH 28
#define SA_ONSTACK 0x08000000UL
#define PROT_RW        0x3        /* PROT_READ | PROT_WRITE */
#define MAP_ANON_PRIV  0x22       /* MAP_PRIVATE | MAP_ANONYMOUS */
#define MAP_FIXED      0x10
#define MAP_FIXED_NOREPLACE 0x100000
#define MREMAP_MAYMOVE 1

/* Linux clone places TLS before child-TID on arm64, after it on x86. */
static long k_clone(long flags, long stack, long ptid, long ctid, long tls)
{
#ifdef __aarch64__
    return sys6(SYS_clone, flags, stack, ptid, tls, ctid, 0);
#else
    return sys6(SYS_clone, flags, stack, ptid, ctid, tls, 0);
#endif
}

struct test_sysinfo {
    uint64_t uptime, loads[3], total, free, shared, buffers, swap, swap_free;
    uint16_t procs, pad[3];
    uint64_t high, high_free;
    uint32_t unit, tail;
    uint64_t guard;
};
_Static_assert(__builtin_offsetof(struct test_sysinfo, guard) == 112, "sysinfo size");

static volatile int g_vm_control;

/* The reader starts on a fresh stack. Publish the result through done. */
static long g_efd_fd, g_efd_result;
static uint64_t g_efd_value;
static int g_efd_ready, g_efd_done;

static unsigned slen(const char *s) { unsigned n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { sys3(SYS_write, 2, (long)s, slen(s)); }

/* Reopen for each snapshot. Adjacent mappings may have merged, so match
 * the address against the whole interval before checking its permissions. */
static int maps_has_perms(unsigned long addr, const char *perms)
{
    long fd = sys6(SYS_openat, AT_FDCWD, (long)"/proc/self/maps", 0, 0, 0, 0);
    if (fd < 0) return 0;
    _Alignas(4096) static char buf[4096];
    long n = sys3(SYS_read, fd, (long)buf, sizeof(buf));
    sys3(SYS_close, fd, 0, 0);
    for (long i = 0; i < n; ) {
        unsigned long bounds[2] = {0};
        for (int j = 0; j < 2; j++) {
            while (i < n && buf[i] != (j ? ' ' : '-')) {
                char c = buf[i++];
                if (c >= '0' && c <= '9') bounds[j] = bounds[j] * 16 + c - '0';
                else if (c >= 'a' && c <= 'f') bounds[j] = bounds[j] * 16 + c - 'a' + 10;
                else return 0;
            }
            i++;
        }
        if (bounds[0] <= addr && addr < bounds[1]) {
            if (i + 4 >= n || buf[i + 4] != ' ') return 0;
            for (int k = 0; k < 4; k++)
                if (buf[i + k] != perms[k]) return 0;
            return 1;
        }
        while (i < n && buf[i++] != '\n') { }
    }
    return 0;
}

/* Tiny signed-decimal printer for PoC diagnostics (no libc here). */
static void out_num(const char *pre, long v)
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
    out(pre);
    out(b);
    out("\n");
}

static int empty_child_authority(void)
{
    cap_slot_t caps[CAP_TABLE_SIZE];
    for (int attempt = 0; attempt < 3; attempt++) {
        if (sys3(SYS_cap_query, 0, (long)caps, sizeof(caps)) != CAP_TABLE_SIZE)
            return 0;
        for (unsigned i = 0; i < CAP_TABLE_SIZE; i++)
            if (caps[i].kind || caps[i].rights) return 0;
        if (sys3(SYS_write, 2, (long)"!", 1) != -1 ||
            sys6(SYS_openat, AT_FDCWD, (long)"/proc/uptime", 0, 0, 0, 0) != -1 ||
            sys3(SYS_sethostname, (long)"forbidden", 9, 0) != -1)
            return 0;
        /* Repeated no-op drops cannot refresh policy or bootstrap grants. */
        if (sys3(SYS_admin_session, 0, 0, 0) != 0) return 0;
    }
    return 1;
}

/* Both bootstrap init and its empty fork child lack ADMIN_AUTH. SELF must
 * reject them, and undefined legacy selectors must fail as EINVAL rather
 * than being interpreted as parent elevation. Check each call's cap/flag
 * nonpublication, not just its errno. These Aegis numbers are arch-shared. */
static int denied_admin_issuance(void)
{
    cap_slot_t before[CAP_TABLE_SIZE], after[CAP_TABLE_SIZE];
    if (sys3(SYS_cap_query, 0, (long)before, sizeof(before)) != CAP_TABLE_SIZE ||
        sys3(SYS_admin_session_active, 0, 0, 0) != 0)
        return 0;
    for (unsigned i = 0; i < CAP_TABLE_SIZE; i++)
        if (before[i].kind == CAP_KIND_ADMIN_AUTH) return 0;
    const long invalid[] = { 2, 3, -1L, 1L << 32, (1L << 32) | 1, (1L << 32) | 2 };
    for (unsigned call = 0; call <= sizeof(invalid) / sizeof(invalid[0]); call++) {
        long ret = call == 0 ? sys3(SYS_admin_self, 0, 0, 0)
                            : sys3(SYS_admin_session, invalid[call - 1], 0, 0);
        if (ret != (call == 0 ? -1 /* EPERM */ : -22 /* EINVAL */) ||
            sys3(SYS_cap_query, 0, (long)after, sizeof(after)) != CAP_TABLE_SIZE ||
            sys3(SYS_admin_session_active, 0, 0, 0) != 0)
            return 0;
        for (unsigned i = 0; i < CAP_TABLE_SIZE; i++)
            if (before[i].kind != after[i].kind || before[i].rights != after[i].rights)
                return 0;
    }
    return 1;
}

/* Signal handling: a handler + a restorer trampoline. On return, the handler
 * branches to the restorer (x30/pretcode), which calls rt_sigreturn to
 * restore the interrupted context. */
static volatile int g_sig_got = 0;
static void sig_handler(int signum) { g_sig_got = signum; }

/* Globals for the exit_group teardown case (14). The cloned THREAD lands on a
 * fresh stack, so it must not read anything off its creator's frame — every
 * value it needs lives here. */
static volatile long g_tg_rfd = -1;
static volatile int g_lifecycle_mode;
static unsigned join_tid, worker_tid;
static volatile long g_cow = 0;   /* dedicated COW test page (data, not stack) */

/* sigaltstack test: a SA_ONSTACK handler records the stack region it ran on
 * (the address of a local), which must fall inside g_altstack if delivery used
 * the alternate signal stack. */
static char g_altstack[8192];
static volatile unsigned long g_altsp = 0;
static void sig_alt_handler(int signum) {
    char probe;
    g_altsp = (unsigned long)(void *)&probe;
    g_sig_got = signum;
}
struct kstack { void *ss_sp; int ss_flags; unsigned long ss_size; };

#ifdef __aarch64__
__asm__(".globl sig_restorer\nsig_restorer:\n\tmov x8, #139\n\tsvc #0\n");
#else
__asm__(".globl sig_restorer\nsig_restorer:\n\tmovq $15, %rax\n\tsyscall\n");
#endif
extern void sig_restorer(void);

/* Kernel k_sigaction_t layout (kernel/signal/signal.h): identical on both
 * arches — handler, flags, restorer, mask, each 8 bytes. */
struct ksigaction {
    void (*sa_handler)(int);
    unsigned long sa_flags;
    void (*sa_restorer)(void);
    unsigned long sa_mask;
};

/* The self-exec lifecycle modes below need fresh baseline policy, not inherited
 * fork authority. Keep the fd in argv: pre-exec formatting needs no caps. */
static void exec_lifecycle(int mode, int fd)
{
    char m[] = { (char)('0' + mode), 0 };
    char f[12];
    unsigned v = (unsigned)fd, n = 0;
    do { f[n++] = (char)('0' + v % 10); v /= 10; } while (v);
    for (unsigned i = 0; i < n / 2; i++) {
        char c = f[i]; f[i] = f[n - i - 1]; f[n - i - 1] = c;
    }
    f[n] = 0;
    char *argv[] = { (char *)"/bin/vigil", (char *)"lifecycle", m, f, 0 };
    char *envp[] = { 0 };
    sys3(SYS_execve, (long)argv[0], (long)argv, (long)envp);
    sys3(SYS_exit, 99, 0, 0);
    for (;;) { }
}

#include "futex.h"

/* Exercise a signal at a fresh stack depth and both user and kernel
 * accesses near the bottom of the reservation. Fork must preserve the
 * zero-fill contract independently in both address spaces. */
__attribute__((noinline)) static int deep_stack(void)
{
    volatile unsigned char frame[512 * 1024];
    volatile unsigned char *base = (void *)AEGIS_USER_STACK_BASE;
    g_sig_got = 0;
    long self = sys3(SYS_getpid, 0, 0, 0);
    if (sys3(SYS_kill, self, SIGUSR1, 0) || g_sig_got != SIGUSR1)
        return 0;
    for (unsigned i = 0; i < sizeof(frame); i += AEGIS_PAGE_SIZE)
        frame[i] = 37;
    if (sys3(SYS_getrandom, (long)base + AEGIS_PAGE_SIZE - 1, 2, 0) != 2 ||
        base[0] || base[AEGIS_PAGE_SIZE + 1]) return 0;
    base[0] = 11;
    long pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        int ok = frame[0] == 37 && base[0] == 11 && !base[8192];
        base[0] = base[8192] = frame[0] = 91;
        sys3(SYS_exit, ok ? 42 : 99, 0, 0);
    }
    int status = 0;
    if (pid < 1 || sys3(SYS_wait4, pid, (long)&status, 0) != pid ||
        status != (42 << 8) || base[0] != 11 || base[8192]) return 0;
    for (unsigned i = 0; i < sizeof(frame); i += AEGIS_PAGE_SIZE)
        if (frame[i] != 37) return 0;
    return 1;
}

/* Both the strings and the pointer/auxiliary vectors have to be present
 * before the child can take its first user-mode page fault. */
static int large_exec(int spawn)
{
    static char arg[32769], env[24577];
    for (unsigned i = 0; i < sizeof(arg)-1; ++i) arg[i] = 'a' + i % 23;
    for (unsigned i = 0; i < sizeof(env)-1; ++i) env[i] = 'A' + i % 19;
    const char *argv[] = { "/bin/exectest", "big", arg, 0 };
    const char *envp[] = { env, 0 };
    long pid = spawn ? sys6(SYS_spawn, (long)argv[0], (long)argv, (long)envp, 2, 0, 0)
                     : sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (!pid && !spawn) {
        sys3(SYS_execve, (long)argv[0], (long)argv, (long)envp);
        sys3(SYS_exit, 99, 0, 0);
    }
    int status = 0;
    return pid > 0 && sys3(SYS_wait4, pid, (long)&status, 0) == pid &&
           status == (42 << 8);
}

/* Runs only after exec has independently issued THREAD_CREATE and VFS_READ.
 * New-stack thread bodies use globals, never the creator's local frame. */
static void lifecycle_child(int mode, int fd)
{
    g_tg_rfd = fd;
    g_lifecycle_mode = mode;
    if (mode == 9) sys3(SYS_exit_group, futex_threads(), 0, 0);
    if (mode == 8) {
        /* Reuse one stack only after CLONE_CHILD_CLEARTID signals exit.
         * The child must have observed its own ID before it was cleared. */
        long stack = sys6(SYS_mmap, 0, 65536, PROT_RW, MAP_ANON_PRIV, -1, 0);
        long flags = 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 |
                     0x01000000 | 0x00200000; /* CHILD_SETTID | CHILD_CLEARTID */
        if (stack <= 0) sys3(SYS_exit_group, 91, 0, 0);
        for (int i = 0; i < 2 * AEGIS_MAX_PROCESSES; i++) {
            __atomic_store_n(&join_tid, ~0u, __ATOMIC_RELEASE);
            __atomic_store_n(&worker_tid, 0, __ATOMIC_RELEASE);
            long tid = k_clone(flags, stack + 65536 - 4096, 0, (long)&join_tid, 0);
            if (!tid) {
                unsigned id = __atomic_load_n(&join_tid, __ATOMIC_ACQUIRE);
                __atomic_store_n(&worker_tid, id, __ATOMIC_RELEASE);
                sys3(SYS_exit, 0, 0, 0);
                for (;;) { }
            }
            if (tid < 0) {
                out_num("[KTEST] completed joins: ", i);
                sys3(SYS_exit_group, 92, 0, 0);
            }
            for (int spins = 0; __atomic_load_n(&join_tid, __ATOMIC_ACQUIRE); spins++) {
                if (spins == 100000) sys3(SYS_exit_group, 93, 0, 0);
                sys3(SYS_sched_yield, 0, 0, 0);
            }
            if (__atomic_load_n(&worker_tid, __ATOMIC_ACQUIRE) != (unsigned)tid)
                sys3(SYS_exit_group, 94, 0, 0);
        }
        struct test_sysinfo si = {0};
        /* init, this leader and at most a few workers finishing teardown */
        int ok = sys3(SYS_sysinfo, (long)&si, 0, 0) == 0 && si.procs >= 2 && si.procs <= 8;
        sys3(SYS_exit_group, ok ? 0 : 95, 0, 0);
    }
    if (mode == 4) {
        /* Fresh exec, then spawn into a new POSIX session. Leave both
         * children for init to adopt, one with a blocked worker. */
        if (sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_MEMBER, 0, 0) != 1)
            sys3(SYS_exit, 98, 0, 0);
        long stack = sys6(SYS_mmap, 0, 65536, PROT_RW, MAP_ANON_PRIV, -1, 0);
        if (stack <= 0) sys3(SYS_exit, 98, 0, 0);
        long borrowed = k_clone(0x100 | 0x4000 | SIGCHLD, stack + 32768, 0, 0, 0);
        if (!borrowed) {
            int scoped = sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_MEMBER, 0, 0) == 1;
            sys3(SYS_exit, scoped && empty_child_authority() ? 0 : 98, 0, 0);
        }
        int st = -1;
        if (borrowed < 0 || sys3(SYS_wait4, borrowed, (long)&st, 0) != borrowed || st)
            sys3(SYS_exit, 98, 0, 0);
        char *args[] = { "/bin/vigil", "lifecycle", "5", "1", 0 };
        long spawned = sys6(SYS_spawn, (long)args[0], (long)args, 0, fd, 0, 0);
        if (spawned <= 0) sys3(SYS_exit, 97, 0, 0);
        long child = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (child != 0) sys3(SYS_exit, child > 0 ? 0 : 96, 0, 0);
        if (!empty_child_authority()) sys3(SYS_exit, 95, 0, 0);
        exec_lifecycle(6, fd);
    }
    if (mode == 5 || mode == 6) {
        /* A real wait status must show KILL, not a cooperative exit. */
        struct ksigaction term = { (void (*)(int))1, 0, 0, 0 };
        if (mode == 5) {
            term.sa_handler = sig_handler;
            term.sa_restorer = sig_restorer;
        }
        if (sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_MEMBER, 0, 0) != 1 ||
            sys6(SYS_rt_sigaction, 15, (long)&term, 0, 8, 0, 0))
            sys3(SYS_exit, 94, 0, 0);
        if (mode == 5) {
            if (sys3(SYS_write, fd, (long)"s", 1) != 1) sys3(SYS_exit, 93, 0, 0);
            while (g_sig_got != 15) sys3(SYS_sched_yield, 0, 0, 0);
            /* TERM has definitely reached this member. New work must be
             * refused before even validating spawn's invalid path. */
            if (k_clone(SIGCHLD, 0, 0, 0, 0) != -1 ||
                sys3(SYS_spawn, 0, 0, 0) != -1 ||
                sys3(SYS_write, fd, (long)"c", 1) != 1)
                sys3(SYS_exit, 93, 0, 0);
            for (;;) sys3(SYS_sched_yield, 0, 0, 0);
        }
    }
    int count = mode == 3 ? 3 : 1;
    for (int j = 0; j < count; j++) {
        long stk = sys6(SYS_mmap, 0, 65536, PROT_RW, MAP_ANON_PRIV, -1, 0);
        if (stk <= 0) { sys3(SYS_exit_group, 98, 0, 0); for (;;) { } }
        long t = k_clone(0x100 | 0x200 | 0x400 | 0x800 | 0x10000,
                         (stk + 65536 - 4096) & ~15L, 0, 0, 0);
        if (t < 0) { sys3(SYS_exit_group, 98, 0, 0); for (;;) { } }
        if (t == 0) {
            if (g_lifecycle_mode == 2) sys3(SYS_exit_group, 88, 0, 0);
            if (g_lifecycle_mode == 6) {
                if (sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_MEMBER, 0, 0) != 1 ||
                    sys3(SYS_write, g_tg_rfd, (long)"t", 1) != 1)
                    sys3(SYS_exit_group, 92, 0, 0);
                for (;;) {
                    long ts[2] = { 60, 0 };
                    sys6(SYS_clock_nanosleep, 1, 0, (long)ts, 0, 0, 0);
                }
            }
            for (;;) {
                char b;
                if (g_lifecycle_mode == 1) {
                    if (sys3(SYS_read, g_tg_rfd, (long)&b, 1) < 0)
                        sys3(SYS_exit_group, 98, 0, 0);
                }
                else sys3(SYS_sched_yield, 0, 0, 0);
            }
        }
    }
    if (mode == 6) for (;;) sys3(SYS_sched_yield, 0, 0, 0);
    if (mode == 2) {
        char b;
        for (;;) sys3(SYS_read, g_tg_rfd, (long)&b, 1);
    }
    if (mode == 1) {
        long ts[2] = { 0, 150000000L };
        sys6(SYS_clock_nanosleep, 0, 0, (long)ts, 0, 0, 0);
    }
    sys3(SYS_exit_group, mode == 1 ? 77 : 0, 0, 0);
    for (;;) { }
}

/* Two simultaneous logins and one ordinary boot service, all uid 0.
 * Synchronize with pipes, not a guess at how long adoption takes. */
static int login_scopes(void)
{
    int ready[2], release[2], status;
    if (sys3(SYS_pipe2, (long)ready, 0, 0) || sys3(SYS_pipe2, (long)release, 0, 0))
        return 0;
    if (sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_MEMBER, 0, 0) != 0 ||
        sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_KILL, 0, 0) != -22 ||
        sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_FORK, 1, 0) != -22) return 0;
    long a = sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_FORK, 0, 0);
    if (!a) {
        if (!empty_child_authority() ||
            sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_FORK, 0, 0) != -1 ||
            sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_KILL, 1, 0) != -1)
            sys3(SYS_exit, 91, 0, 0);
        exec_lifecycle(4, ready[1]);
    }
    if (a <= 0 || sys3(SYS_wait4, (unsigned)a, (long)&status, 0) != (unsigned)a ||
        status != 0) return 0;
    sys3(SYS_close, ready[1], 0, 0);
    char x, y;
    if (sys3(SYS_read, ready[0], (long)&x, 1) != 1 ||
        sys3(SYS_read, ready[0], (long)&y, 1) != 1 ||
        !((x == 's' && y == 't') || (x == 't' && y == 's'))) return 0;
    long controls[2];
    for (int i = 0; i < 2; i++) {
        long c = i ? k_clone(SIGCHLD, 0, 0, 0, 0) :
                     sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_FORK, 0, 0);
        if (!c) {
            if (sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_MEMBER, 0, 0) != !i)
                sys3(SYS_exit, 90, 0, 0);
            exec_lifecycle(7, release[0]);
        }
        if (c < 0) return 0;
        controls[i] = c;
    }
    long id = a >> 32;
    if (!id || (controls[0] >> 32) <= id ||
        sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_TERM, id, 0) != 3 ||
        sys3(SYS_read, ready[0], (long)&x, 1) != 1 || x != 'c' ||
        sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_KILL, id, 0) != 3) return 0;
    sys3(SYS_close, ready[0], 0, 0);
    for (int i = 0; i < 2; i++)
        if (sys3(SYS_wait4, -1, (long)&status, 0) <= 0 || status != 9) return 0;
    if (sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_KILL, id, 0) != 0 ||
        sys3(SYS_write, release[1], (long)"xx", 2) != 2) return 0;
    for (int i = 0; i < 2; i++)
        if (sys3(SYS_wait4, (unsigned)controls[i], (long)&status, 0) !=
            (unsigned)controls[i] || status != (42 << 8)) return 0;
    sys3(SYS_close, release[0], 0, 0);
    sys3(SYS_close, release[1], 0, 0);
    return sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_TERM, controls[0] >> 32, 0) == 0;
}

#include "fp_context.h"

/* Grow only AFTER clone. A copied break can look right at thread creation.
 * The fresh-stack worker uses globals until it exits. */
static __attribute__((noinline)) int check_shared_brk(void)
{
    static _Alignas(16) char stack[16384];
    static long published;
    static unsigned joined = ~0u, grew;
    long base = sys3(SYS_brk, 0, 0, 0);
    if (base <= 0) return 1;
    /* CLONE_VM | FILES | SIGHAND | THREAD | CHILD_CLEARTID */
    const long flags = 0x100 | 0x400 | 0x800 | 0x10000 | 0x200000;
    long tid = k_clone(flags, (long)(stack + sizeof(stack)), 0, (long)&joined, 0);
    if (tid < 0) return 2;
    if (!tid) {
        for (int i = 0; i < 100000; i++) {
            long b = __atomic_load_n(&published, __ATOMIC_ACQUIRE);
            if (!b) { sys3(SYS_sched_yield, 0, 0, 0); continue; }
            volatile unsigned char *heap = (volatile unsigned char *)b;
            if (sys3(SYS_brk, 0, 0, 0) == b + 4096 &&
                sys3(SYS_brk, b + 8192, 0, 0) == b + 8192 && heap[4095] == 0x31) {
                heap[8191] = 0x62;
                __atomic_store_n(&grew, 1, __ATOMIC_RELEASE);
            }
            break;
        }
        sys3(SYS_exit, 0, 0, 0);
        for (;;) { }
    }

    volatile unsigned char *heap = (volatile unsigned char *)base;
    if (sys3(SYS_brk, base + 4096, 0, 0) != base + 4096) return 3;
    heap[4095] = 0x31;
    __atomic_store_n(&published, base, __ATOMIC_RELEASE);
    for (int i = 0; __atomic_load_n(&joined, __ATOMIC_ACQUIRE); i++) {
        if (i >= 100000) return 4;
        sys3(SYS_sched_yield, 0, 0, 0);
    }
    if (!__atomic_load_n(&grew, __ATOMIC_ACQUIRE)) return 5;
    if (sys3(SYS_brk, 0, 0, 0) != base + 8192 ||
        sys3(SYS_brk, base + 12288, 0, 0) != base + 12288 ||
        heap[4095] != 0x31 || heap[8191] != 0x62) return 6;

    /* Fork copies the current break. Its next growth and writes are private. */
    heap[12287] = 0x93;
    long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
    if (!pid) {
        int copied = sys3(SYS_brk, 0, 0, 0) == base + 12288 &&
                     sys3(SYS_brk, base + 16384, 0, 0) == base + 16384 &&
                     heap[12287] == 0x93;
        if (copied) heap[12287] = 0;
        sys3(SYS_exit, !copied, 0, 0);
        for (;;) { }
    }
    int status = -1;
    if (pid < 0 || sys3(SYS_wait4, pid, (long)&status, 0) != pid || status) return 7;
    return sys3(SYS_brk, 0, 0, 0) == base + 12288 && heap[12287] == 0x93 ? 0 : 8;
}

/* Run in a child so fixed replacement and the allocator state are isolated. */
static int mmap_hints(void)
{
    const long page = 4096, top = 0x800000000000L;
    const long hint = top - 2 * page;
    volatile unsigned *word = (volatile unsigned *)hint;
    if (sys6(SYS_mmap, hint, page, PROT_RW, MAP_ANON_PRIV, -1, 0) != hint)
        return 1;

    /* The rounded second page overlaps the untouched reservation. A high
     * hint must leave room for the ordinary allocator below it. */
    long other = sys6(SYS_mmap, hint - page, page + 1, PROT_RW, MAP_ANON_PRIV, -1, 0);
    if (other <= 0 || (other & (page - 1)) || other > hint - 2 * page)
        return 2;
    *(volatile unsigned *)(other + page) = 42;
    if (*word != 0) return 3;

    *word = 73;
    long copy = sys6(SYS_mmap, hint, page, PROT_RW, MAP_ANON_PRIV, -1, 0);
    if (copy <= 0 || copy == hint || (copy & (page - 1)) || *word != 73)
        return 4;
    *(volatile unsigned *)copy = 99;
    if (*word != 73 || *(volatile unsigned *)(other + page) != 42) return 5;

    /* Reuse a cached hole as a PROT_NONE guard. Neither the hint nor the
     * fallback through the now-stale cache may hand it out a second time. */
    if (sys3(SYS_munmap, copy, page, 0) ||
        sys6(SYS_mmap, copy, page, 0, MAP_ANON_PRIV, -1, 0) != copy)
        return 6;
    long fallback = sys6(SYS_mmap, copy, page, PROT_RW, MAP_ANON_PRIV, -1, 0);
    if (fallback <= 0 || fallback == copy || fallback == hint || (fallback & (page - 1)))
        return 7;

    /* Unaligned, crossing the user limit, out of range and wrapping. */
    const long bad[] = { 0x600000000001L, top - page, top, -page };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        long p = sys6(SYS_mmap, bad[i], 2 * page, PROT_RW, MAP_ANON_PRIV, -1, 0);
        if (p <= 0 || (p & (page - 1)) || p > hint - 2 * page) return 8;
    }

    /* Aegis rejects standalone NOREPLACE at a nonzero address. Only a
     * valid MAP_FIXED request may replace the page and discard its data. */
    const long fixed = MAP_ANON_PRIV | MAP_FIXED;
    if (sys6(SYS_mmap, hint, page, PROT_RW, MAP_ANON_PRIV | MAP_FIXED_NOREPLACE, -1, 0) != -22 ||
        sys6(SYS_mmap, hint + 1, page, PROT_RW, fixed, -1, 0) != -22 ||
        sys6(SYS_mmap, top - page, 2 * page, PROT_RW, fixed, -1, 0) != -22 ||
        *word != 73) return 9;
    if (sys6(SYS_mmap, hint, page, PROT_RW, fixed, -1, 0) != hint || *word != 0)
        return 10;
    return 0;
}

/* Make more disjoint holes than the small mmap cache can hold. Every
 * replacement must reuse a hole, leave its neighbour alone and return
 * zeroed pages. Then release the whole span and reuse it in one piece. */
static int fragmented_mmap(void)
{
    enum { pairs = 512, block = 65536, span = 2 * block * pairs };
    long base = sys6(SYS_mmap, 0, span, PROT_RW, MAP_ANON_PRIV, -1, 0);
    if (base <= 0) return 1;
    for (unsigned i = 0; i < pairs; i++) {
        long slot = base + i * 2 * block;
        *(volatile unsigned *)(slot + block) = i + 1;
        if (sys3(SYS_munmap, slot, block, 0)) return 2;
    }
    for (unsigned i = 0; i < pairs; i++) {
        long slot = sys6(SYS_mmap, 0, block, PROT_RW, MAP_ANON_PRIV, -1, 0);
        if (slot < base || slot >= base + span || (slot - base) % (2 * block))
            return 3;
        if (*(volatile unsigned *)slot) return 4;
        *(volatile unsigned *)slot = 99;
    }
    for (unsigned i = 0; i < pairs; i++) {
        long slot = base + i * 2 * block;
        if (*(volatile unsigned *)slot != 99 || *(volatile unsigned *)(slot + block) != i + 1)
            return 5;
    }
    if (sys3(SYS_munmap, base, span, 0)) return 6;
    return sys6(SYS_mmap, 0, span, PROT_RW, MAP_ANON_PRIV, -1, 0) == base ? 0 : 7;
}

#include "syscall_validation.h"

__attribute__((used)) static void test_main(const unsigned long *stack)
{
    if (stack[0] == 4) {
        const char *arg = (const char *)stack[2];
        const char *m = (const char *)stack[3], *f = (const char *)stack[4];
        if (arg[0] == 'l' && m[0] >= '0' && m[0] <= '9' && !m[1]) {
            if (m[0] == '0') sys3(SYS_exit_group, check_shared_brk(), 0, 0);
            int fd = 0;
            for (unsigned i = 0; i < 10 && f[i]; i++) {
                if (f[i] < '0' || f[i] > '9' || fd > 1000000)
                    sys3(SYS_exit, 98, 0, 0);
                fd = fd * 10 + f[i] - '0';
            }
            if (m[0] == '7') {
                char b;
                sys3(SYS_exit, sys3(SYS_read, fd, (long)&b, 1) == 1 && b == 'x' ? 42 : 89, 0, 0);
            }
            lifecycle_child(m[0] - '0', fd);
        }
    }
    int pass = 0, total = 0;
    int init_secure;
    int init_auxv_ok = static_elf_auxv(stack, &init_secure) && init_secure == -1;

    out("[KTEST] init running\n");

    /* 1. init is pid 1 */
    total++;
    if (sys3(SYS_getpid, 0, 0, 0) == 1) { pass++; out("[KTEST] PASS getpid==1\n"); }
    else out("[KTEST] FAIL getpid\n");

    total++;
    {
        static const char init[] = "/bin/vigil";
        char path[sizeof(init)] = { [sizeof(init) - 1] = '!' };
        int ok = k_readlink("/proc/self/exe", path, sizeof(path)) == sizeof(init) - 1 &&
                 path[sizeof(init) - 1] == '!'; /* readlink adds no terminator */
        for (unsigned i = 0; ok && i < sizeof(init) - 1; i++)
            ok = path[i] == init[i];
        if (ok) { pass++; out("[KTEST] PASS init executable path\n"); }
        else out("[KTEST] FAIL init executable path\n");
    }

    /* 2. write() returns the byte count it wrote */
    total++;
    if (sys3(SYS_write, 1, (long)"ok\n", 3) == 3) { pass++; out("[KTEST] PASS write\n"); }
    else out("[KTEST] FAIL write\n");

    /* Check the Linux LP64 byte layout independently of the kernel type.
     * Before the first fork the only user task is this init. */
    total++;
    {
        struct test_sysinfo si = { .tail = ~0u, .guard = 0x1122334455667788ULL };
        int ok = sys3(SYS_sysinfo, (long)&si, 0, 0) == 0 &&
                 si.guard == 0x1122334455667788ULL && si.tail == 0 && si.unit == 1 &&
                 si.procs == 1 && si.free > 0 && si.free < si.total &&
                 (si.total | si.free) % 4096 == 0;
        out_num("[KTEST] managed KiB: ", (long)(si.total / 1024));
        if (ok) { pass++; out("[KTEST] PASS sysinfo layout and live counts\n"); }
        else out("[KTEST] FAIL sysinfo layout and live counts\n");
    }

    /* Before forking (no pending SIGCHLD), time an empty read on the
     * first PTY, then verify that an available byte is returned. */
    total++;
    {
        long master = sys6(SYS_openat, AT_FDCWD, (long)"/dev/ptmx", 2, 0, 0, 0);
        unsigned locked = 0;
        int ok = master >= 0 &&
                 sys3(SYS_ioctl, master, 0x40045431 /* TIOCSPTLCK */, (long)&locked) == 0;
        long slave = ok ? sys6(SYS_openat, AT_FDCWD, (long)"/dev/pts/0",
                               2 | 0400 /* O_RDWR | O_NOCTTY */, 0, 0, 0) : -1;
        k_termios_t term = {0};
        term.c_cc[K_VTIME] = 1; /* VMIN=0, wait up to 100 ms */
        ok = slave >= 0 && sys3(SYS_ioctl, slave, TCSETS, (long)&term) == 0;
        k_winsize_t set = { 37, 91, 910, 740 }, got = {0};
        ok = ok && sys3(SYS_ioctl, master, TIOCSWINSZ, (long)&set) == 0 &&
             sys3(SYS_ioctl, slave, TIOCGWINSZ, (long)&got) == 0 &&
             got.rows == 37 && got.cols == 91 && got.xpixel == 910 && got.ypixel == 740 &&
             sys3(SYS_ioctl, master, TIOCGWINSZ, (long)&got) == 0 &&
             got.rows == 37 && got.cols == 91 && got.xpixel == 910 && got.ypixel == 740 &&
             sys3(SYS_write, master, (long)"stale", 5) == 5 &&
             sys3(SYS_ioctl, slave, TCSETSF, (long)&term) == 0;
        long start[2] = {-1, -1}, end[2] = {-1, -1};
        char byte = 0;
        ok = ok && sys3(SYS_clock_gettime, 1, (long)start, 0) == 0 &&
             sys3(SYS_read, slave, (long)&byte, 1) == 0 && byte == 0 &&
             sys3(SYS_clock_gettime, 1, (long)end, 0) == 0 &&
             start[0] >= 0 && end[0] >= start[0] &&
             (unsigned long)start[1] < 1000000000 && (unsigned long)end[1] < 1000000000 &&
             (end[0] - start[0]) * 1000000000L + end[1] - start[1] >= 100000000L &&
             sys3(SYS_write, master, (long)"x", 1) == 1 &&
             sys3(SYS_read, slave, (long)&byte, 1) == 1 && byte == 'x';
        if (ok) { pass++; out("[KTEST] PASS PTY first-byte timeout and data\n"); }
        else out("[KTEST] FAIL PTY first-byte timeout and data\n");

        /* A short read leaves a readable suffix. An unfinished line must
         * survive repeated nonblocking reads until the newline arrives. */
        total++;
        term.c_lflag = K_ICANON;
        struct { int fd; short events, revents; } pfd = { slave, 1 /* POLLIN */, 0 };
        long zero[2] = {0};
        _Alignas(4) char line[4] = {0};
        ok = slave >= 0 && sys3(SYS_ioctl, slave, TCSETSF, (long)&term) == 0 &&
             sys3(SYS_fcntl, slave, 4 /* F_SETFL */, 0x800 /* O_NONBLOCK */) == 0 &&
             sys3(SYS_write, master, (long)"xy\n", 3) == 3 &&
             sys3(SYS_read, slave, (long)line, 1) == 1 && line[0] == 'x' &&
             sys6(SYS_ppoll, (long)&pfd, 1, (long)zero, 0, 0, 0) == 1 && pfd.revents == 1 &&
             sys3(SYS_read, slave, (long)line, 4) == 2 && line[0] == 'y' && line[1] == '\n' &&
             sys6(SYS_ppoll, (long)&pfd, 1, (long)zero, 0, 0, 0) == 0 && !pfd.revents &&
             sys3(SYS_write, master, (long)"a", 1) == 1 &&
             sys3(SYS_read, slave, (long)line, 4) == -EAGAIN &&
             sys3(SYS_read, slave, (long)line, 4) == -EAGAIN &&
             sys3(SYS_write, master, (long)"b\n", 2) == 2 &&
             sys3(SYS_read, slave, (long)line, 4) == 3 &&
             line[0] == 'a' && line[1] == 'b' && line[2] == '\n';
        if (master >= 0) sys3(SYS_close, master, 0, 0);
        if (slave >= 0) sys3(SYS_close, slave, 0, 0);
        if (ok) { pass++; out("[KTEST] PASS PTY line readiness and nonblocking retry\n"); }
        else out("[KTEST] FAIL PTY line readiness or nonblocking retry\n");
    }

    /* Leave the default ONLCR conversion enabled. A full queue must not
     * acknowledge a dropped byte or emit half a CRLF on a failed retry. */
    total++;
    {
        enum { NONBLOCK = 0x800, NOCTTY = 0400, POLLOUT = 4 };
        long master = sys6(SYS_openat, AT_FDCWD, (long)"/dev/ptmx", 2 | NONBLOCK, 0, 0, 0);
        unsigned locked = 0;
        long slave = master >= 0 &&
                     sys3(SYS_ioctl, master, 0x40045431, (long)&locked) == 0
                   ? sys6(SYS_openat, AT_FDCWD, (long)"/dev/pts/0",
                          2 | NOCTTY | NONBLOCK, 0, 0, 0) : -1;
        struct { int fd; short events, revents; } pfd = { slave, POLLOUT, -1 };
        long zero[2] = {0};
        /* sys_read can return short at a user page boundary. */
        _Alignas(4096) static char bytes[4096];
        for (unsigned i = 0; i < sizeof(bytes); i++) bytes[i] = 'a' + i % 26;
        long n = slave < 0 ? -1 : sys3(SYS_write, slave, (long)bytes, sizeof(bytes));
        int ok = n == 4095 && /* 4 KiB ring with one reserved slot */
                 sys6(SYS_ppoll, (long)&pfd, 1, (long)zero, 0, 0, 0) == 0 && !pfd.revents &&
                 sys3(SYS_write, slave, (long)"Z", 1) == -EAGAIN &&
                 sys3(SYS_read, master, (long)bytes, 1) == 1 && bytes[0] == 'a' &&
                 sys6(SYS_ppoll, (long)&pfd, 1, (long)zero, 0, 0, 0) == 1 && pfd.revents == POLLOUT &&
                 sys3(SYS_write, slave, (long)"\n", 1) == -EAGAIN &&
                 sys3(SYS_write, slave, (long)"Z", 1) == 1 &&
                 sys3(SYS_read, master, (long)bytes, sizeof(bytes)) == n && bytes[n-1] == 'Z';
        for (long i = 0; ok && i < n-1; i++) ok = bytes[i] == 'a' + (i+1) % 26;
        ok = ok && sys3(SYS_write, slave, (long)"\n", 1) == 1 &&
             sys3(SYS_read, master, (long)bytes, sizeof(bytes)) == 2 &&
             bytes[0] == '\r' && bytes[1] == '\n' &&
             sys3(SYS_read, master, (long)bytes, 1) == -EAGAIN;
        /* Blocking writev must make the same progress as writing "B\n"
         * with two slots left. The newline needs two slots of its own. */
        struct { const char *base; unsigned long len; } parts[] = {{"B", 1}, {"\n", 1}};
        ok = ok && sys3(SYS_fcntl, slave, 4 /* F_SETFL */, 0) == 0 &&
             sys3(SYS_write, slave, (long)bytes + 2, n - 2) == n - 2 &&
             sys3(SYS_writev, slave, (long)parts, 2) == 1 &&
             sys3(SYS_fcntl, slave, 3 /* F_GETFL */, 0) == 2 &&
             sys3(SYS_read, master, (long)bytes, sizeof(bytes)) == n - 1 &&
             bytes[n-2] == 'B' && sys3(SYS_read, master, (long)bytes, 1) == -EAGAIN;
        if (slave >= 0) sys3(SYS_close, slave, 0, 0);
        if (master >= 0) sys3(SYS_close, master, 0, 0);
        if (ok) { pass++; out("[KTEST] PASS PTY backpressure and newline retry\n"); }
        else out("[KTEST] FAIL PTY backpressure and newline retry\n");
    }

    total++;
    {
        /* Check copy-out as well as the count. Invalid flags must leave
         * the destination untouched, and nonblocking reads must be ready. */
        uint64_t a[2] = {0}, b[2] = {0};
        int ok = sys3(SYS_getrandom, (long)a, sizeof(a), 0x80000000) == -EINVAL &&
                 !a[0] && !a[1] &&
                 sys3(SYS_getrandom, (long)a, sizeof(a), 0) == sizeof(a) &&
                 sys3(SYS_getrandom, (long)b, sizeof(b), 1 /* GRND_NONBLOCK */) == sizeof(b) &&
                 (a[0] || a[1]) && (b[0] || b[1]) && (a[0] != b[0] || a[1] != b[1]);
        if (ok) {
            pass++; out("[KTEST] PASS getrandom ready + flags validated\n");
        } else out("[KTEST] FAIL getrandom\n");
    }

    total++;
    {
        enum { AF_UNIX = 1, SOCK_STREAM = 1, SOCK_NONBLOCK = 0x800,
               SOL_SOCKET = 1, WAIT = 0x41470001 };
        struct { unsigned short family; char path[32]; } addr = {AF_UNIX, "/ktest/missing"};
        long fd = sys3(SYS_socket, AF_UNIX, SOCK_STREAM, 0);
        long nb = sys3(SYS_socket, AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
        unsigned ms = 30;
        int ok = fd >= 0 && nb >= 0 &&
                 sys3(SYS_connect, fd, (long)&addr, sizeof(addr)) == -ECONNREFUSED &&
                 !sys6(SYS_setsockopt, fd, SOL_SOCKET, WAIT, (long)&ms, sizeof(ms), 0) &&
                 !sys6(SYS_setsockopt, nb, SOL_SOCKET, WAIT, (long)&ms, sizeof(ms), 0) &&
                 sys3(SYS_connect, nb, (long)&addr, sizeof(addr)) == -ECONNREFUSED &&
                 sys3(SYS_connect, fd, (long)&addr, sizeof(addr)) == -ETIMEDOUT &&
                 sys3(SYS_bind, fd, (long)&addr, sizeof(addr)) == -EPERM;
        ms = 0;
        ok &= !sys6(SYS_setsockopt, fd, SOL_SOCKET, WAIT, (long)&ms, sizeof(ms), 0) &&
              sys3(SYS_connect, fd, (long)&addr, sizeof(addr)) == -ECONNREFUSED;
        if (fd >= 0) sys3(SYS_close, fd, 0, 0);
        if (nb >= 0) sys3(SYS_close, nb, 0, 0);
        if (ok) { pass++; out("[KTEST] PASS local connect deadline + IPC_BIND gate\n"); }
        else out("[KTEST] FAIL local connect deadline + IPC_BIND gate\n");
    }

    /* Unsupported compatibility surfaces must fail explicitly: a successful
     * inert inotify fd hangs watchers forever, while ignoring MSG_PEEK consumes
     * data the caller asked to leave queued. */
    total++;
    {
        enum { AF_UNIX = 1, SOCK_STREAM = 1, MSG_PEEK = 2,
               MSG_DONTWAIT = 0x40, MSG_WAITALL = 0x100 };
        int pair[2] = {-1, -1};
        char byte = 0;
        int ok = sys3(SYS_inotify_init1, 0, 0, 0) == -ENOSYS &&
                 sys3(SYS_inotify_add_watch, -1, (long)"/tmp", 1) == -ENOSYS &&
                 sys3(SYS_inotify_rm_watch, -1, 1, 0) == -ENOSYS &&
                 sys6(SYS_socketpair, AF_UNIX, SOCK_STREAM, 0, (long)pair, 0, 0) == 0 &&
                 pair[0] >= 3 && pair[1] >= 3 && pair[0] != pair[1] &&
                 sys6(SYS_sendto, pair[0], (long)"x", 1, 1 /* MSG_OOB */, 0, 0) == -EOPNOTSUPP &&
                 sys6(SYS_sendto, pair[0], (long)"q", 1, MSG_DONTWAIT, 0, 0) == 1 &&
                 (sys3(SYS_fcntl, pair[0], 3 /* F_GETFL */, 0) & 0x800) == 0 &&
                 sys6(SYS_recvfrom, pair[1], (long)&byte, 1, MSG_PEEK, 0, 0) == -EOPNOTSUPP &&
                 byte == 0 &&
                 sys6(SYS_recvfrom, pair[1], (long)&byte, 1, MSG_WAITALL, 0, 0) == -EOPNOTSUPP &&
                 byte == 0 &&
                 sys6(SYS_recvfrom, pair[1], (long)&byte, 1, MSG_DONTWAIT, 0, 0) == 1 &&
                 byte == 'q' &&
                 sys6(SYS_recvfrom, pair[1], (long)&byte, 1, MSG_DONTWAIT, 0, 0) == -EAGAIN;
        for (int i = 0; i < 2; i++)
            if (pair[i] >= 3) ok &= sys3(SYS_close, pair[i], 0, 0) == 0;
        if (ok) {
            pass++; out("[KTEST] PASS unsupported syscall semantics fail honestly\n");
        } else out("[KTEST] FAIL unsupported syscall semantics accepted\n");
    }

    total++;
    {
        uint32_t gid = 123;
        long outbuf[20] = { 123 };
        long robust[3] = { (long)robust, 0, 0 };
        int ok = sys3(SYS_getgroups, 0, 0, 0) == 0 &&
                 sys3(SYS_setgroups, 0, 0, 0) == 0 &&
                 sys3(SYS_setgroups, 1, (long)&gid, 0) == -EOPNOTSUPP &&
                 sys3(SYS_getgroups, 1, (long)&gid, 0) == 0 && gid == 123 &&
                 sys3(SYS_membarrier, 0, 0, 0) == 0 &&
                 sys3(SYS_membarrier, 1, 0, 0) == -EINVAL &&
                 sys3(SYS_membarrier, 0, 1, 0) == -EINVAL &&
                 sys3(SYS_set_robust_list, (long)robust, sizeof(robust), 0) == -ENOSYS &&
                 sys3(SYS_get_mempolicy, (long)outbuf, 0, 0) == -ENOSYS &&
                 sys3(SYS_prctl, 16 /* PR_GET_NAME */, (long)outbuf, 0) == -ENOSYS &&
                 sys3(SYS_getrusage, 0, (long)outbuf, 0) == -ENOSYS && outbuf[0] == 123;
        if (ok) { pass++; out("[KTEST] PASS process controls and unsupported accounting\n"); }
        else out("[KTEST] FAIL process controls or accounting\n");
    }

    /* A loader often reads program headers into an unaligned stack buffer.
     * The destination page boundary must not truncate a small file read. */
    total++;
    {
        static unsigned char pages[8192] __attribute__((aligned(4096)));
        unsigned char *buf = pages + 4094;
        const char *exe = "/bin/vigil";
        long fd = sys6(SYS_openat, AT_FDCWD, (long)exe, 0, 0, 0, 0);
        unsigned long st[20] = {0};
        int ok = fd >= 0 &&
            sys6(SYS_newfstatat, AT_FDCWD, (long)exe, (long)st, 0, 0, 0) == 0 &&
            (k_stat_mode(st) & 0170000) == 0100000 &&
            sys6(SYS_pread64, fd, (long)buf, 1024, 0, 0, 0) == 1024 &&
            buf[0] == 127 && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F';
        buf[3] = 0;
        ok &= sys3(SYS_read, fd, (long)buf, 1024) == 1024 && buf[3] == 'F';
        if (fd >= 0) sys3(SYS_close, fd, 0, 0);
#ifdef __x86_64__
        long tv[2] = {-1,-1};
        ok &= !sys3(SYS_gettimeofday, (long)tv, 0, 0) &&
              tv[0] >= 0 && tv[1] >= 0 && tv[1] < 1000000;
        long stored = -1;
        long seconds = sys3(SYS_time, (long)&stored, 0, 0);
        ok &= seconds == stored && seconds >= tv[0] && seconds <= tv[0] + 1 &&
              sys3(SYS_time, 0, 0, 0) >= seconds && sys3(SYS_time, 1, 0, 0) == -14;
#endif
        if (ok) { pass++; out("[KTEST] PASS loader file reads across pages and metadata\n"); }
        else out("[KTEST] FAIL loader reads or metadata\n");
    }

    /* Ask for a real lock on a writable regular file. A failed F_GETLK
     * must not report that the file is unlocked by overwriting l_type. */
    total++;
    {
        enum { F_GETFL = 3, F_SETFL = 4, O_RDWR = 2, O_APPEND = 0x400 };
#ifdef __aarch64__
        enum { O_DIRECT = 0x10000 };
#else
        enum { O_DIRECT = 0x4000 };
#endif
        const char *path = "/tmp/.kt-fcntl";
        long fd = sys6(SYS_openat, AT_FDCWD, (long)path, 0x242, 0600, 0, 0);
        struct { short type, whence; long start, len; int pid; } lock = { .type = 1 };
        char data[2];
        int ok = fd >= 3 &&
                 sys3(SYS_fcntl, fd, 6, (long)&lock) == -EOPNOTSUPP &&
                 sys3(SYS_fcntl, fd, 5, (long)&lock) == -EOPNOTSUPP && lock.type == 1 &&
                 sys3(SYS_write, fd, (long)"a", 1) == 1 &&
                 sys3(SYS_lseek, fd, 0, 0) == 0 &&
                 sys3(SYS_fcntl, fd, F_SETFL, O_APPEND) == 0 &&
                 sys3(SYS_fcntl, fd, F_SETFL, O_DIRECT) == -EOPNOTSUPP &&
                 sys3(SYS_fcntl, fd, F_GETFL, 0) == (O_RDWR | O_APPEND) &&
                 sys3(SYS_write, fd, (long)"b", 1) == 1 &&
                 sys6(SYS_pread64, fd, (long)data, 2, 0, 0, 0) == 2 &&
                 data[0] == 'a' && data[1] == 'b';
        if (fd >= 0) ok &= sys3(SYS_close, fd, 0, 0) == 0;
        ok &= k_unlink(path) == 0;
        if (ok) { pass++; out("[KTEST] PASS record locks refused and append applied\n"); }
        else out("[KTEST] FAIL record locks or append\n");
    }

    total++;
    {
        long ts[2] = { 0, 0 }, mask = 1, sigarg[2] = { (long)&mask, 8 };
        long ep = sys3(SYS_epoll_create1, 0x80000 /* EPOLL_CLOEXEC */, 0, 0);
        int ok = ep >= 3 && sys3(SYS_fcntl, ep, 1 /* F_GETFD */, 0) == 1 &&
                 sys3(SYS_epoll_create1, 1, 0, 0) == -EINVAL &&
                 sys6(SYS_ppoll, 0, 0, (long)ts, (long)&mask, 8, 0) == -ENOSYS &&
                 sys6(SYS_pselect6, 0, 0, 0, 0, (long)ts, (long)sigarg) == -ENOSYS &&
                 sys6(SYS_clock_nanosleep, 1, 2, (long)ts, 0, 0, 0) == -EINVAL;
        sigarg[0] = 0;  /* musl can wrap a null mask */
        ok &= sys6(SYS_pselect6, 0, 0, 0, 0, (long)ts, (long)sigarg) == 0;
        if (ep >= 0) ok &= sys3(SYS_close, ep, 0, 0) == 0;
        if (ok) { pass++; out("[KTEST] PASS wait masks and creation flags\n"); }
        else out("[KTEST] FAIL wait masks or creation flags\n");
    }

    total++;
    {
        enum { NONBLOCK = 0x800, CLOEXEC = 0x80000, FIONREAD = 0x541b };
        int pf[2] = {-1, -1}, queued = -1;
        k_winsize_t ws = {0};
        char data = 0;
        int ok = sys3(SYS_pipe2, (long)pf, 1, 0) == -EINVAL &&
                 pf[0] == -1 && pf[1] == -1 &&
                 sys3(SYS_pipe2, (long)pf, NONBLOCK | CLOEXEC, 0) == 0 &&
                 pf[0] >= 3 && pf[1] >= 3 && pf[0] != pf[1] &&
                 sys3(SYS_fcntl, pf[0], 3, 0) == NONBLOCK &&
                 sys3(SYS_fcntl, pf[1], 3, 0) == (NONBLOCK | 1) &&
                 sys3(SYS_fcntl, pf[1], 1, 0) == 1 &&
                 sys3(SYS_ioctl, pf[0], TIOCGWINSZ, (long)&ws) == -ENOTTY && !ws.rows &&
                 sys3(SYS_read, pf[0], (long)&data, 1) == -EAGAIN &&
                 sys3(SYS_write, pf[1], (long)"q", 1) == 1 &&
                 sys3(SYS_ioctl, pf[0], FIONREAD, (long)&queued) == 0 && queued == 1 &&
                 sys3(SYS_read, pf[0], (long)&data, 1) == 1 && data == 'q' &&
                 sys3(SYS_ioctl, pf[0], FIONREAD, (long)&queued) == 0 && queued == 0;
        for (int i = 0; i < 2; i++)
            if (pf[i] >= 3) ok &= sys3(SYS_close, pf[i], 0, 0) == 0;
        if (ok) { pass++; out("[KTEST] PASS nonblocking pipe and descriptor probes\n"); }
        else out("[KTEST] FAIL nonblocking pipe or descriptor probes\n");
    }

    total++;
    {
        long name = (long)"kt-memfd";
        long fd = sys3(SYS_memfd_create, name, 1 /* MFD_CLOEXEC */, 0);
        long plain = sys3(SYS_memfd_create, name, 0, 0);
        int ok = fd >= 3 && plain >= 3 && fd != plain &&
                 sys3(SYS_fcntl, fd, 1, 0) == 1 && sys3(SYS_fcntl, plain, 1, 0) == 0 &&
                 sys3(SYS_memfd_create, name, 2 /* MFD_ALLOW_SEALING */, 0) == -EINVAL &&
                 sys3(SYS_memfd_create, 0, 0, 0) == -EFAULT &&
                 sys3(SYS_memfd_create, (long)"01234567890123456789012345678901", 0, 0) == -ENAMETOOLONG;
        if (fd >= 0) ok &= sys3(SYS_close, fd, 0, 0) == 0;
        if (plain >= 0) ok &= sys3(SYS_close, plain, 0, 0) == 0;
        if (ok) { pass++; out("[KTEST] PASS memfd names and close-on-exec\n"); }
        else out("[KTEST] FAIL memfd names or close-on-exec\n");
    }

    /* 3–4b. Check the actual bootstrap grants and exercise their effects
     * with valid inputs. A bad buffer or absent mountpoint proves nothing. */
    {
        static cap_slot_t caps[CAP_TABLE_SIZE];
        int queried = sys3(SYS_cap_query, 0, (long)caps, sizeof(caps)) == CAP_TABLE_SIZE &&
                      sys3(SYS_admin_session_active, 0, 0, 0) == 0;
        int power = 0, disk = 0, mount = 0;
        for (unsigned i = 0; i < CAP_TABLE_SIZE; i++) {
            power |= caps[i].kind == CAP_KIND_POWER && (caps[i].rights & CAP_RIGHTS_WRITE);
            disk |= caps[i].kind == CAP_KIND_DISK_ADMIN;
            mount |= caps[i].kind == CAP_KIND_MOUNT;
        }

        total++;
        /* Read back two distinct names so the default cannot hide a no-op. */
        static const char names[][6] = {"ktest", "aegis"};
        int ok = queried && power;
        for (unsigned i = 0; i < 2; i++) {
            static char uts[6][65];
            uts[1][5] = '!';
            ok &= sys3(SYS_sethostname, (long)names[i], 5, 0) == 0 &&
                  sys3(SYS_uname, (long)uts, 0, 0) == 0;
            for (unsigned j = 0; j < sizeof(names[i]); j++)
                ok &= uts[1][j] == names[i][j];
        }
        if (ok) { pass++; out("[KTEST] PASS power-held\n"); }
        else out("[KTEST] FAIL power grant or hostname round-trip\n");

        total++;
        unsigned char info[32] = {0}; /* one blkdev_info_t */
        ok = queried && !disk && sys3(SYS_blkdev_list, (long)info, sizeof(info), 0) == -EPERM;
        for (unsigned i = 0; i < sizeof(info); i++) ok &= info[i] == 0;
        if (ok) { pass++; out("[KTEST] PASS diskadmin-denied\n"); }
        else out("[KTEST] FAIL diskadmin denial or output changed\n");

        total++;
        ok = queried && !mount && k_mkdir("/mnt") == 0 && k_mkdir("/mnt/x") == 0 &&
             sys6(SYS_mount, 0, (long)"/mnt/x", (long)"tmpfs", 0, 0, 0) == -EPERM &&
             k_rmdir("/mnt/x") == 0 && k_rmdir("/mnt") == 0;
        if (ok) { pass++; out("[KTEST] PASS mount-denied\n"); }
        else out("[KTEST] FAIL mount denial or mountpoint setup/cleanup\n");
    }

    /* 4c. The old process-wide path scope followed in-scope symlinks outside
     * its root. It is retired until every operation uses the inode-rooted dirfd
     * resolver; fake confinement is worse than an explicit refusal. */
    total++;
    if (sys3(SYS_vfs_confine, (long)"/tmp", 0, 0) == -95)
        { pass++; out("[KTEST] PASS unsafe vfs-confine retired\n"); }
    else out("[KTEST] FAIL unsafe vfs-confine still active\n");

    total++;
    {
        cap_slot_t before[CAP_TABLE_SIZE], after[CAP_TABLE_SIZE];
        long before_count = sys3(SYS_cap_query, 0, (long)before, sizeof(before));
        int ok = before_count == CAP_TABLE_SIZE && denied_admin_issuance();
        long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (pid == 0) sys3(SYS_exit, denied_admin_issuance() ? 0 : 98, 0, 0);
        int status = -1;
        ok &= pid > 0 && sys6(SYS_wait4, pid, (long)&status, 0, 0, 0, 0) == pid &&
              status == 0;
        /* The child's invalid selectors must not elevate its direct parent,
         * either through cap publication or the separate admin-session flag. */
        long after_count = sys3(SYS_cap_query, 0, (long)after, sizeof(after));
        ok &= sys3(SYS_admin_session_active, 0, 0, 0) == 0;
        if (before_count == CAP_TABLE_SIZE && after_count == CAP_TABLE_SIZE) {
            for (unsigned i = 0; i < CAP_TABLE_SIZE; i++)
                ok &= before[i].kind == after[i].kind && before[i].rights == after[i].rights;
        } else ok = 0;
        if (ok) { pass++; out("[KTEST] PASS admin SELF denied + invalid legacy selectors preserve caller/parent authority\n"); }
        else out("[KTEST] FAIL admin issuance denial or authority changed\n");
    }

    /* 5. A vfork child must run before its parent resumes. Check the
     * inherited FP register, clear it in the child and verify the parent's
     * copy survived. Keep the entire child off the shared user stack. */
#ifdef __aarch64__
    total++;
    {
        unsigned long sent = 0x123456789ABCDEF0UL, got;
        register long result __asm__("x0") = 0x100 | 0x4000 | SIGCHLD; /* VM | VFORK */
        __asm__ volatile(
            "fmov d0, %[sent]\n"
            "mov x1, xzr\n" /* child_stack = 0, no TLS or TID flags */
            "mov x8, %[clone]\n"
            "svc #0\n"
            "fmov %[got], d0\n"
            "cbnz x0, 1f\n"
            "fmov d0, xzr\n"
            "cmp %[got], %[sent]\n"
            "cset x0, ne\n"
            "mov x8, %[exit]\n"
            "svc #0\n"
            "1:\n"
            : "+&r"(result), [got] "=&r"(got)
            : [sent] "r"(sent), [clone] "i"(SYS_clone), [exit] "i"(SYS_exit)
            : "x1", "x8", "v0", "cc", "memory");
        long pid = result; /* preserve before wait4 reuses x0 */
        int status = -1;
        if (pid > 0 && sys3(SYS_wait4, pid, (long)&status, 0) == pid &&
            status == 0 && got == sent) { pass++; out("[KTEST] PASS fp-survives-switch\n"); }
        else out("[KTEST] FAIL fp-corrupted-across-switch\n");
    }
#endif

    total++;
    if (check_epoll_abi()) { pass++; out("[KTEST] PASS epoll event layout\n"); }
    else out("[KTEST] FAIL epoll event layout\n");

    /* dup takes one argument. An unused register must never select the
     * destination slot as it would with dup2. Check the new descriptor. */
    total++;
    {
        long fd = sys3(SYS_dup, 1, -1, 0);
        int ok = fd >= 3 && sys3(SYS_close, fd, 0, 0) == 0;
        if (ok) { pass++; out("[KTEST] PASS dup allocates a descriptor\n"); }
        else out("[KTEST] FAIL dup\n");
    }

    /* A failed open must not create or empty a file. With only one slot
     * freed, even the intervening ENOENT must leave that slot reusable. */
    total++;
    {
        enum { CREATE = 0x40, EXCL = 0x80, TRUNC = 0x200, RDWR = 2 };
        long dir = sys6(SYS_openat, AT_FDCWD, (long)"/", 0, 0, 0, 0);
        long file = sys6(SYS_openat, AT_FDCWD, (long)"/kept", RDWR | CREATE, 0600, 0, 0);
        char ch = 0;
        int ok = dir >= 0 && file >= 0 && sys3(SYS_write, file, (long)"K", 1) == 1;
        if (file >= 0) ok &= sys3(SYS_close, file, 0, 0) == 0;
        int held[AEGIS_PROC_MAX_FDS], count = 0;
        while (ok && count < AEGIS_PROC_MAX_FDS) {
            long fd = sys3(SYS_dup, 1, 0, 0);
            if (fd < 0) { ok = fd == -24; break; } /* EMFILE */
            held[count++] = (int)fd;
        }
        if (ok) {
            ok = count > 0 && sys6(SYS_openat, AT_FDCWD, (long)"/new",
                                   RDWR | CREATE, 0600, 0, 0) == -24;
            ok &= sys6(SYS_openat, dir, (long)"kept", RDWR | TRUNC, 0, 0, 0) == -24;
        }
        if (count > 0) ok &= sys3(SYS_close, held[--count], 0, 0) == 0;
        file = sys6(SYS_openat, AT_FDCWD, (long)"/new", 0, 0, 0, 0);
        ok &= file == -2; /* ENOENT */
        if (file >= 0) sys3(SYS_close, file, 0, 0);
        file = sys6(SYS_openat, dir, (long)"kept", 0, 0, 0, 0);
        ok &= file >= 0 && sys3(SYS_read, file, (long)&ch, 1) == 1 && ch == 'K';
        if (file >= 0) sys3(SYS_close, file, 0, 0);
        file = sys6(SYS_openat, dir, (long)"kept", RDWR | TRUNC, 0, 0, 0);
        ok &= file >= 0 && sys3(SYS_read, file, (long)&ch, 1) == 0;
        if (file >= 0) sys3(SYS_close, file, 0, 0);
        file = sys6(SYS_openat, AT_FDCWD, (long)"/new", RDWR | CREATE | EXCL, 0600, 0, 0);
        ok &= file >= 0;
        if (file >= 0) sys3(SYS_close, file, 0, 0);
        while (count > 0) sys3(SYS_close, held[--count], 0, 0);
        if (dir >= 0) sys3(SYS_close, dir, 0, 0);
        k_unlink("/kept");
        k_unlink("/new");
        if (ok) { pass++; out("[KTEST] PASS open retry preserves files at descriptor limit\n"); }
        else out("[KTEST] FAIL open retry at descriptor limit\n");
    }

    /* Job control in a fresh child must leave the supervisor's group alone. */
    total++;
    {
        long group = sys3(SYS_getpgid, 0, 0, 0);
        long child = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (!child) {
            long self = sys3(SYS_getpid, 0, 0, 0);
            int ok = sys3(SYS_setpgid, 0, 0, 0) == 0 &&
                     sys3(SYS_getpgid, 0, 0, 0) == self &&
                     sys3(SYS_getpgid, self, 0, 0) == self &&
                     sys3(SYS_setsid, 0, 0, 0) == -1; /* EPERM for group leader */
            sys3(SYS_exit, ok ? 0 : 1, 0, 0);
        }
        int status = -1;
        int ok = child > 0 && sys3(SYS_wait4, child, (long)&status, 0) == child &&
                 status == 0 && group >= 0 && sys3(SYS_getpgid, 0, 0, 0) == group;
        if (ok) { pass++; out("[KTEST] PASS process group lifecycle\n"); }
        else out("[KTEST] FAIL process group lifecycle\n");
    }

    /* 6. fork (via clone(SIGCHLD)) + copy-on-write isolation + wait/reap.
     *    A stack variable is COW-shared with the child; the child writes it
     *    (breaking COW on its own page) and exits with a status derived from
     *    what it read back; the parent reaps and checks BOTH the child's exit
     *    status AND that its own copy is untouched. Exercises the fork frame
     *    (fork_child_return), vmm_cow_user_pages, and vmm_cow_fault_handle. */
    total++;
    {
        g_cow = 0xAAAA;                    /* parent writes the shared page */
        long pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
        if (pid == 0) {
            g_cow = 0xBBBB;                /* COW break in the child only */
            sys3(SYS_exit, (g_cow == 0xBBBB) ? 7 : 8, 0, 0);
        }
        int status = 0;
        sys6(SYS_wait4, pid, (long)&status, 0, 0, 0, 0);
        int cs = (status >> 8) & 0xff;
        /* parent must NOT have observed the child's write (COW isolation) */
        if (pid > 0 && cs == 7 && g_cow == 0xAAAA) {
            pass++; out("[KTEST] PASS fork+cow (child isolated)\n");
        } else out("[KTEST] FAIL fork/cow\n");
    }

    total++;
    {
        long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (pid == 0) sys3(SYS_exit, empty_child_authority() ? 0 : 98, 0, 0);
        int st = 0;
        if (pid > 0 && sys6(SYS_wait4, pid, (long)&st, 0, 0, 0, 0) == pid && st == 0) {
            pass++; out("[KTEST] PASS independent child empty and admin-drop cannot regrant\n");
        } else out("[KTEST] FAIL independent child authority\n");
    }

    total++;
    {
        long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (!pid) sys3(SYS_exit, mmap_hints(), 0, 0);
        int status = -1;
        if (pid > 0 && sys6(SYS_wait4, pid, (long)&status, 0, 0, 0, 0) == pid && !status) {
            pass++; out("[KTEST] PASS mmap hints and fixed replacement\n");
        } else out("[KTEST] FAIL mmap hints and fixed replacement\n");
    }

    total++;
    {
        long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (!pid) sys3(SYS_exit, fragmented_mmap(), 0, 0);
        int status = -1;
        if (pid > 0 && sys6(SYS_wait4, pid, (long)&status, 0, 0, 0, 0) == pid && !status) {
            pass++; out("[KTEST] PASS fragmented mmap reuse and coalescing\n");
        } else out("[KTEST] FAIL fragmented mmap reuse or coalescing\n");
    }

    /* The second page is untouched until the child writes it. A shared
     * PROT_NONE reservation must also survive fork and a later upgrade. */
    total++;
    {
        int ok = 1;
        for (int mode = 0; mode < 3 && ok; ++mode) {
            int shared = mode != 0;
            long addr = sys6(SYS_mmap, 0, 8192, mode == 2 ? 0 : PROT_RW,
                             shared ? 0x21 : MAP_ANON_PRIV, -1, 0);
            if (addr <= 0) { ok = 0; break; }
            volatile unsigned *p = (volatile unsigned *)addr;
            if (mode != 2) p[0] = 17;
            else ok = maps_has_perms(addr, "---s");
            long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
            if (pid == 0) {
                if (mode == 2 && sys3(SYS_mprotect, addr, 8192, PROT_RW))
                    sys3(SYS_exit, 98, 0, 0);
                if (p[0] != (mode == 2 ? 0u : 17u) || p[1024] != 0)
                    sys3(SYS_exit, 99, 0, 0);
                p[0] = 111;
                p[1024] = 222;
                sys3(SYS_exit, 0, 0, 0);
            }
            int status = -1;
            ok &= pid > 0 && sys6(SYS_wait4, pid, (long)&status, 0, 0, 0, 0) == pid && !status;
            if (mode == 2) ok &= sys3(SYS_mprotect, addr, 8192, PROT_RW) == 0;
            ok &= maps_has_perms(addr, shared ? "rw-s" : "rw-p");
            if (ok) ok = p[0] == (shared ? 111u : 17u) && p[1024] == (shared ? 222u : 0u);
            ok &= sys3(SYS_munmap, addr, 8192, 0) == 0;
        }
        if (ok) { pass++; out("[KTEST] PASS anonymous shared/private fork and protection\n"); }
        else out("[KTEST] FAIL anonymous shared/private fork and protection\n");
    }

    /* mprotect must preserve private fork isolation across a read-only
     * source mapping, including PROT_NONE save/restore. Revoking WRITE on a
     * COW mapping must also revoke the fault handler's permission to write. */
    total++;
    {
        int ok = 1;
        long page = sys6(SYS_mmap, 0, 4096, PROT_RW, MAP_ANON_PRIV, -1, 0);
        if (page <= 0) ok = 0;
        for (int mode = 0; mode < 3 && ok; mode++) {
            sys3(SYS_mprotect, page, 4096, PROT_RW);
            *(volatile unsigned *)page = 0x1234;
            if (mode < 2) ok &= sys3(SYS_mprotect, page, 4096, 1) == 0;
            long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
            if (pid == 0) {
                if (mode == 1 && sys3(SYS_mprotect, page, 4096, 0) != 0)
                    sys3(SYS_exit, 98, 0, 0);
                if (sys3(SYS_mprotect, page, 4096, mode == 2 ? 1 : PROT_RW) != 0)
                    sys3(SYS_exit, 98, 0, 0);
                *(volatile unsigned *)page = 0x5678;
                sys3(SYS_exit, 7, 0, 0);
            }
            int st = 0;
            if (pid <= 0 || sys6(SYS_wait4, pid, (long)&st, 0, 0, 0, 0) != pid)
                ok = 0;
            else if (mode == 2) ok &= (st & 0x7f) == 11; /* SIGSEGV */
            else ok &= st == (7 << 8);
            ok &= *(volatile unsigned *)page == 0x1234;
        }
        if (page > 0) sys3(SYS_munmap, page, 4096, 0);
        if (ok) { pass++; out("[KTEST] PASS mprotect COW isolation and write revocation\n"); }
        else out("[KTEST] FAIL mprotect COW isolation or revocation\n");
    }

    /* Grow a single arena in page-sized increments, like glibc's secondary
     * heaps. The committed prefix and untouched suffix need only two VMAs. */
    total++;
    {
        enum { pages = 3072, bytes = pages * 4096 };
        long arena = sys6(SYS_mmap, 0, bytes, 0, MAP_ANON_PRIV, -1, 0);
        int ok = arena > 0;
        for (int i = 0; i < pages && ok; ++i) {
            long addr = arena + i * 4096;
            ok = sys3(SYS_mprotect, addr, 4096, PROT_RW) == 0;
            if (ok) *(volatile unsigned *)addr = (unsigned)i + 1;
        }
        for (int i = 0; i < pages && ok; ++i)
            ok = *(volatile unsigned *)(arena + i * 4096) == (unsigned)i + 1;
        if (arena > 0) ok &= sys3(SYS_munmap, arena, bytes, 0) == 0;
        if (ok) { pass++; out("[KTEST] PASS incremental anonymous arena growth\n"); }
        else out("[KTEST] FAIL incremental anonymous arena growth\n");
    }

    /* Exit clear_child_tid must neither bypass read-only permission nor
     * modify another process's still-shared private frame. */
    total++;
    {
        int ok = 1;
        long page = sys6(SYS_mmap, 0, 4096, PROT_RW, MAP_ANON_PRIV, -1, 0);
        if (page <= 0) ok = 0;
        if (ok) {
            *(volatile unsigned *)page = 0x7654;
            ok &= sys3(SYS_mprotect, page, 4096, 1) == 0;
            long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
            if (pid == 0) {
                long tid = sys3(SYS_set_tid_address, page, 0, 0);
                sys3(SYS_exit, tid > 0 ? 0 : 98, 0, 0);
            }
            int st = 0;
            ok &= pid > 0 && sys6(SYS_wait4, pid, (long)&st, 0, 0, 0, 0) == pid && st == 0;
            ok &= *(volatile unsigned *)page == 0x7654;
            sys3(SYS_munmap, page, 4096, 0);
        }
        if (ok) { pass++; out("[KTEST] PASS clear-tid respects readonly COW\n"); }
        else out("[KTEST] FAIL clear-tid readonly COW\n");
    }

    total++;
    {
        int ok = 1;
        const char *path = "/tmp/.kt-mmap-access";
        long fd = sys6(SYS_openat, AT_FDCWD, (long)path, 0x242, 0600, 0, 0);
        if (fd < 0) ok = 0;
        if (fd >= 0) { ok &= sys3(SYS_write, fd, (long)"mmap", 4) == 4; sys3(SYS_close, fd, 0, 0); }
        fd = sys6(SYS_openat, AT_FDCWD, (long)path, 1, 0, 0, 0);
        ok &= fd >= 0 && sys6(SYS_mmap, 0, 4096, 1, 2, fd, 0) == -13;
        if (fd >= 0) sys3(SYS_close, fd, 0, 0);
        fd = sys6(SYS_openat, AT_FDCWD, (long)path, 0, 0, 0, 0);
        ok &= fd >= 0 && sys6(SYS_mmap, 0, 4096, PROT_RW, 1, fd, 0) == -13;
        long page = fd >= 0 ? sys6(SYS_mmap, 0, 4096, 1, 1, fd, 0) : -1;
        ok &= page > 0;
        if (page > 0) {
            ok &= *(volatile char *)page == 'm';
            ok &= sys3(SYS_madvise, page, 4096, 4) == -EOPNOTSUPP;
            ok &= *(volatile char *)page == 'm';
            sys3(SYS_munmap, page, 4096, 0);
        }
        if (fd >= 0) sys3(SYS_close, fd, 0, 0);
        k_unlink(path);
        if (ok) { pass++; out("[KTEST] PASS mmap fd read/write authority\n"); }
        else out("[KTEST] FAIL mmap fd authority\n");
    }

    total++;
    {
#ifdef __aarch64__
        const long bad = 0x0001000000000000L;
#else
        const long bad = 0x0000800000000000L;
#endif
        const long thread = 0x100 | 0x800 | 0x10000;
        int ok = k_clone(0x100 | SIGCHLD, 0, 0, 0, 0) == -22;
        ok &= k_clone(thread | 0x80000, 0, 0, 0, bad) == -14;
        ok &= k_clone(SIGCHLD | 0x80000, 0, 0, 0, bad) == -14;
        ok &= k_clone(thread | 0x200000, 0, 0, bad - 2, 0) == -14;
        ok &= k_clone(thread | 0x100000, 0, bad - 2, 0, 0) == -14;
        ok &= k_clone(thread, bad, 0, 0, 0) == -14;
        ok &= k_clone(SIGCHLD, bad, 0, 0, 0) == -14;
        ok &= k_clone((1L << 40) | SIGCHLD, 0, 0, 0, 0) == -22;
#ifndef __aarch64__
        ok &= sys3(158 /* arch_prctl */, 0x1002 /* ARCH_SET_FS */, bad, 0) == -14;
#endif
        long page = sys6(SYS_mmap, 0, 4096, PROT_RW, MAP_ANON_PRIV, -1, 0);
        long stk = sys6(SYS_mmap, 0, 65536, PROT_RW, MAP_ANON_PRIV, -1, 0);
        if (page <= 0 || stk <= 0) ok = 0;
        if (page > 0 && stk > 0) {
            *(volatile unsigned *)page = 0x9876;
            sys3(SYS_mprotect, page, 4096, 1);
            ok &= k_clone(thread | 0x100000, stk + 32768, page, 0, 0) == -14;
            ok &= k_clone(thread | 0x1000000, stk + 32768, 0, page, 0) == -14;
            ok &= *(volatile unsigned *)page == 0x9876;
        }
        if (page > 0) sys3(SYS_munmap, page, 4096, 0);
        if (stk > 0) sys3(SYS_munmap, stk, 65536, 0);
        if (ok) { pass++; out("[KTEST] PASS clone VM TLS stack and TID boundaries\n"); }
        else out("[KTEST] FAIL clone VM TLS stack or TID boundaries\n");
    }

    /* Positive vfork control: the suspended parent observes a shared write
     * only after the child exits. Existing thread tests below cover THREAD. */
    total++;
    {
        int ok = 1;
        long stk = sys6(SYS_mmap, 0, 65536, PROT_RW, MAP_ANON_PRIV, -1, 0);
        if (stk <= 0) ok = 0;
        if (ok) {
            g_vm_control = 0;
            long pid = k_clone(0x100 | 0x4000 | SIGCHLD, stk + 32768, 0, 0, 0);
            if (pid == 0) {
                g_vm_control = empty_child_authority() ? 1 : -1;
                sys3(SYS_exit, g_vm_control == 1 ? 0 : 98, 0, 0);
            }
            int st = 0;
            ok &= pid > 0 && g_vm_control == 1;
            ok &= pid > 0 && sys6(SYS_wait4, pid, (long)&st, 0, 0, 0, 0) == pid && st == 0;
            sys3(SYS_munmap, stk, 65536, 0);
        }
        if (ok) { pass++; out("[KTEST] PASS vfork shared VM control and empty authority\n"); }
        else out("[KTEST] FAIL vfork shared VM control\n");
    }

#ifndef __aarch64__
    total++;
    {
        unsigned long flags;
        /* Timer interrupts occur while user DF is set. The kernel must clear
         * its own DF before C, while preserving the interrupted user's flag. */
        __asm__ volatile("std; mov $50000000, %%ecx; 1: dec %%ecx; jnz 1b; pushfq; pop %0; cld"
                         : "=r"(flags) : : "rcx", "cc", "memory");
        if (flags & (1UL << 10)) { pass++; out("[KTEST] PASS interrupt user DF preserved\n"); }
        else out("[KTEST] FAIL interrupt user DF\n");
    }
#endif

    /* 7. Signal delivery + sigreturn. Install a SIGUSR1 handler, kill self,
     *    and check the handler ran and returned cleanly. On arm64 this
     *    exercises signal_deliver (incl. the x30=restorer fix) and
     *    sys_rt_sigreturn's full-frame restore. */
    total++;
    {
        struct ksigaction act;
        act.sa_handler  = sig_handler;
        act.sa_flags    = 0;
        act.sa_restorer = sig_restorer;
        act.sa_mask     = 0;
        g_sig_got = 0;
        sys6(SYS_rt_sigaction, SIGUSR1, (long)&act, 0, 8, 0, 0);
        long mypid = sys3(SYS_getpid, 0, 0, 0);
        sys3(SYS_kill, mypid, SIGUSR1, 0);
        if (g_sig_got == SIGUSR1) { pass++; out("[KTEST] PASS signal+sigreturn\n"); }
        else out("[KTEST] FAIL signal\n");
    }

    total++;
    if (deep_stack()) { pass++; out("[KTEST] PASS deep stack, signals, zero fill and fork\n"); }
    else out("[KTEST] FAIL deep stack, signals, zero fill and fork\n");
    total++;
    if (large_exec(0) && large_exec(1)) {
        pass++; out("[KTEST] PASS large exec and spawn startup stacks\n");
    } else out("[KTEST] FAIL large exec and spawn startup stacks\n");

    /* A terminal resize must be harmless by default, but still reach a
     * program that opts in. Use self-delivery: tty group sends skip PID 1. */
    total++;
    {
        long pid = sys3(SYS_getpid, 0, 0, 0);
        struct ksigaction act = { sig_handler, 0, sig_restorer, 0 };
        struct ksigaction dfl = { 0 };
        g_sig_got = 0;
        int ok = sys3(SYS_kill, pid, SIGWINCH, 0) == 0 && g_sig_got == 0;
        ok &= sys6(SYS_rt_sigaction, SIGWINCH, (long)&act, 0, 8, 0, 0) == 0;
        ok &= sys3(SYS_kill, pid, SIGWINCH, 0) == 0 && g_sig_got == SIGWINCH;
        ok &= sys6(SYS_rt_sigaction, SIGWINCH, (long)&dfl, 0, 8, 0, 0) == 0;
        if (ok) { pass++; out("[KTEST] PASS SIGWINCH default and handler\n"); }
        else out("[KTEST] FAIL SIGWINCH default or handler\n");
    }

    /* 7b. sigaltstack + SA_ONSTACK. Install an alternate signal stack, register
     *     a SA_ONSTACK handler for SIGUSR2, raise it, and confirm the handler
     *     ran ON the alt stack (a local's address lands inside g_altstack).
     *     Was a no-op stub aliased to rt_sigaction. */
    total++;
    {
        struct kstack ss = { g_altstack, 0, sizeof(g_altstack) };
        struct ksigaction act;
        act.sa_handler  = sig_alt_handler;
        act.sa_flags    = SA_ONSTACK;
        act.sa_restorer = sig_restorer;
        act.sa_mask     = 0;
        g_altsp = 0;
        g_sig_got = 0;
        long r = sys3(SYS_sigaltstack, (long)&ss, 0, 0);
        sys6(SYS_rt_sigaction, SIGUSR2, (long)&act, 0, 8, 0, 0);
        sys3(SYS_kill, sys3(SYS_getpid, 0, 0, 0), SIGUSR2, 0);
        unsigned long lo = (unsigned long)(void *)g_altstack;
        unsigned long hi = lo + sizeof(g_altstack);
        if (r == 0 && g_sig_got == SIGUSR2 && g_altsp >= lo && g_altsp < hi) {
            pass++; out("[KTEST] PASS sigaltstack (handler on alt stack)\n");
        } else out("[KTEST] FAIL sigaltstack\n");
    }

    /* Each default job-control stop must be reported, then return to the
     * child's interrupted context when the parent continues it. */
    total++;
    {
        const int stops[] = { SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU };
        int ok = 1;
        for (unsigned i = 0; i < sizeof(stops) / sizeof(stops[0]); i++) {
            long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
            if (pid == 0) {
                long ts[2] = { 0, 250000000L };
                sys6(SYS_clock_nanosleep, 1, 0, (long)ts, 0, 0, 0);
                sys3(SYS_exit, 42, 0, 0);
            }
            int status = 0;
            if (pid <= 0) { ok = 0; break; }
            ok &= sys3(SYS_kill, pid, stops[i], 0) == 0;
            if (sys3(SYS_wait4, pid, (long)&status, 2 /* WUNTRACED */) != pid ||
                (status & 0xff) != 0x7f) {
                ok = 0;
                continue;
            }
            ok &= status == ((stops[i] << 8) | 0x7f);
            ok &= sys3(SYS_kill, pid, SIGCONT, 0) == 0;
            ok &= sys3(SYS_wait4, pid, (long)&status, 0) == pid &&
                  status == (42 << 8);
        }
        if (ok) { pass++; out("[KTEST] PASS job-control stop and continue\n"); }
        else out("[KTEST] FAIL job-control stop and continue\n");
    }

    /* 8. execve: fork a child that execs a SECOND binary (/bin/exectest).
     *    Validates the full exec path — ELF load of a new image + the EL0/
     *    ring-3 entry trampoline. exectest exits 42; execve only returns on
     *    failure, in which case the child exits 99.
     *
     *    exectest ALSO doubles as the service-tier privilege-laundering guard:
     *    it ships `service DISK_ADMIN` policy and probes blkdev_list. The kernel
     *    must refuse an admin-gated cap through the unconditional SERVICE tier,
     *    so exectest exits 42 (refused, good) — NOT 43 (granted = privesc). */
    total++;
    {
        long pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
        if (pid == 0) {
            static char *const argv[] = { (char *)"/bin/exectest", 0 };
            static char *const envp[] = { 0 };
            sys3(SYS_execve, (long)"/bin/exectest", (long)argv, (long)envp);
            sys3(SYS_exit, 99, 0, 0);   /* exec failed */
        }
        int status = 0;
        sys6(SYS_wait4, pid, (long)&status, 0, 0, 0, 0);
        int cs = (status >> 8) & 0xff;
        if (pid > 0 && status == (42 << 8)) { pass++; out("[KTEST] PASS exec (+procfs cap gate)\n"); }
        else if (cs == 43) out("[KTEST] FAIL svc-tier-DISK_ADMIN-granted (privesc!)\n");
        else if (cs == 44) out("[KTEST] FAIL procfs-unreachable (gate untestable)\n");
        else if (cs == 45) out("[KTEST] FAIL proc-stackshot-ungated (freeze+leak!)\n");
        else if (cs == 46) out("[KTEST] FAIL exec startup stack\n");
        else if (cs == 47) out("[KTEST] FAIL exec AT_SECURE\n");
        else if (cs == 48) out("[KTEST] FAIL exec fresh-policy cap table\n");
        else if (cs >= 49 && cs <= 51) out("[KTEST] FAIL spawn/exec authority regression\n");
        else out("[KTEST] FAIL exec\n");

        /* exectest returns 42 only after checking its own entry stack and
         * those of its spawned and re-exec'd children. */
        total++;
        if (init_auxv_ok && pid > 0 && status == (42 << 8)) {
            pass++;
            out("[KTEST] PASS static ELF auxv for init, exec and spawn\n");
        } else out("[KTEST] FAIL static ELF auxv for init, exec and spawn\n");
    }

    /* A private discard must survive a fork without clearing the other
     * process's bytes. A rejected range must leave its valid prefix intact. */
    total++;
    {
        enum { DONTNEED = 4, FREE = 8 };
        long p = sys6(SYS_mmap, 0, 12288, PROT_RW, MAP_ANON_PRIV, -1, 0);
        int ok = p > 0;
        if (ok) {
            volatile unsigned char *b = (volatile unsigned char *)p;
            b[0] = 42; b[4096] = 77; b[8191] = 88; b[8192] = 99;
            long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
            if (pid == 0) {
                int good = b[4096] == 77 && sys3(SYS_madvise, p+4096, 1, DONTNEED) == 0 &&
                           !b[4096] && !b[8191] && b[0] == 42 && b[8192] == 99;
                b[4096] = 7;
                sys3(SYS_exit, good && b[4096] == 7 ? 23 : 98, 0, 0);
            }
            int status = 0;
            long usage[20] = { 123 };
            ok &= pid > 0 && sys6(SYS_wait4, pid, (long)&status, 0, (long)usage, 0, 0) == -EOPNOTSUPP;
            ok &= pid > 0 && sys3(SYS_wait4, pid, (long)&status, 0) == pid && status == (23 << 8);
            ok &= usage[0] == 123 && b[4096] == 77 && b[8191] == 88;
            ok &= sys3(SYS_madvise, p, 4096, 3) == 0 && b[0] == 42;
            ok &= sys3(SYS_madvise, p+1, 1, DONTNEED) == -EINVAL;
            ok &= sys3(SYS_madvise, p, 1, -1) == -EINVAL;
            ok &= sys3(SYS_madvise, p+8192, 4096, FREE) == 0 && b[8192] == 0;
            ok &= sys3(SYS_munlock, p+1, 1, 0) == 0 && sys3(SYS_munlockall, 0, 0, 0) == 0;
            ok &= sys3(SYS_mlock, p, 4096, 0) == -ENOSYS && sys3(SYS_mlockall, 1, 0, 0) == -ENOSYS;
            ok &= sys3(SYS_munmap, p+8192, 4096, 0) == 0;
            ok &= sys3(SYS_madvise, p, 12288, DONTNEED) == -ENOMEM && b[0] == 42 && b[4096] == 77;
            ok &= sys3(SYS_munlock, p+8192, 4096, 0) == -ENOMEM;
            ok &= sys3(SYS_munmap, p, 8192, 0) == 0;
        }
        if (ok) { pass++; out("[KTEST] PASS private discard and fork isolation\n"); }
        else out("[KTEST] FAIL private discard or fork isolation\n");
    }

    /* The kernel must actually deliver every byte before reporting a result. */
    total++;
    {
        long p = sys6(SYS_mmap, 0, 4096, PROT_RW, MAP_ANON_PRIV, -1, 0);
        int ok = p > 0;
        if (ok) {
            ok &= sys3(SYS_sched_getaffinity, 0, 8, p) == 8 && (*(volatile long *)p & 1);
            ok &= sys3(SYS_sched_getaffinity, 0x7fffffff, 8, p) == -ESRCH;
            ok &= sys3(SYS_getrlimit, 7, p, 0) == 0 && *(volatile long *)p > 0;
            ok &= sys3(SYS_getcwd, p, 4096, 0) > 0 && *(volatile char *)p == '/';
            ok &= sys3(SYS_mprotect, p, 4096, 1) == 0;
            ok &= sys3(SYS_uname, p, 0, 0) == -EFAULT;
            ok &= sys3(SYS_clock_gettime, 1, p, 0) == -EFAULT;
            ok &= sys3(SYS_cap_query, 0, p, sizeof(cap_slot_t)) == -EFAULT;
            ok &= sys3(SYS_sched_getaffinity, 0, 8, p) == -EFAULT;
            ok &= sys3(SYS_getrlimit, 7, p, 0) == -EFAULT;
            ok &= sys3(SYS_getcwd, p, 4096, 0) == -EFAULT;
            ok &= sys3(SYS_pipe2, p, 0, 0) == -EFAULT;
            ok &= *(volatile char *)p == '/';
            ok &= sys3(SYS_munmap, p, 4096, 0) == 0;
        }
        if (ok) { pass++; out("[KTEST] PASS query results require writable output\n"); }
        else out("[KTEST] FAIL queries accepted unwritable output\n");
    }

    /* 8b. mremap: grow a lazy anon mapping in place (data preserved + new area
     *     usable), then shrink it back. Was absent (ENOSYS). */
    total++;
    {
        long p = sys6(SYS_mmap, 0, 4096, PROT_RW, MAP_ANON_PRIV, -1, 0);
        int ok = (p > 0);
        if (ok) {
            volatile unsigned char *m = (volatile unsigned char *)p;
            m[0] = 0x42; m[4095] = 0x24;
            long p2 = sys6(SYS_mremap, p, 4096, 8192, MREMAP_MAYMOVE, 0, 0);
            if (p2 != p) ok = 0;                       /* grew in place */
            else {
                m[8191] = 0x7;                         /* the new area is usable */
                if (m[0] != 0x42 || m[4095] != 0x24 || m[8191] != 0x7) ok = 0;
                long p3 = sys6(SYS_mremap, p, 8192, 4096, 0, 0, 0);   /* shrink back */
                if (p3 != p || m[0] != 0x42) ok = 0;
            }
        }
        if (ok) { pass++; out("[KTEST] PASS mremap (grow-in-place + shrink)\n"); }
        else out("[KTEST] FAIL mremap\n");
    }

    /* 8b'. mmap page-work ceiling: an absurd length must be REFUSED, not walked.
     *      sys_mmap scans the requested range a page at a time to pick a gap,
     *      with IF=0 — so a multi-TiB anonymous request was ~10^9 uninterruptible
     *      page-table walks, wedging the core from an unprivileged process. The
     *      other range syscalls already enforced MM_MAX_RANGE_PAGES (4 GiB); mmap
     *      did not. If this test HANGS rather than fails, the guard is gone. */
    total++;
    {
        long huge = sys6(SYS_mmap, 0, 0x100000000000L /* 16 TiB */,
                         PROT_RW, MAP_ANON_PRIV, -1, 0);
        /* Kernel returns -errno; a "success" here would be a bogus mapping. */
        if (huge < 0) { pass++; out("[KTEST] PASS mmap ceiling (huge len refused)\n"); }
        else out("[KTEST] FAIL mmap-huge-len-not-refused\n");
    }

    /* 8c. Audit regressions (2026-07-30 pass): two integer-underflow paths that
     *     were stock-reachable from an unprivileged process.
     *
     *     C1 — readlink(path, buf, 0): the ext2 backend did `tlen = bufsiz - 1`
     *     with bufsiz uint32, underflowing to 0xFFFFFFFF and running a ~4G-byte
     *     copy off both ends of a 256-byte kernel stack buffer. Must be EINVAL.
     *     A bufsiz of exactly 2^32 hit the same bug by narrowing to 0.
     *
     *     H1/H3 — mremap with a huge new_size: unbounded, so `old+new` wrapped
     *     the address space (yielding a VMA overlapping every other mapping →
     *     later double-free) and the grow scan ran billions of unpreemptible
     *     page walks with IF=0. Must be EINVAL, not a wedged core. */
    total++;
    {
        int ok = 1;
        char lbuf[64];

        /* A fast symlink (target <= 60 bytes, stored inline in i_block) — the
         * common on-disk case the underflow was reachable through. The target
         * need not exist; readlink just returns the stored string. */
        if (k_mkdir("/ktrl") == 0 && k_symlink("/tgt45678", "/ktrl/rl") == 0) {
            /* The underflow trigger itself. */
            if (k_readlink("/ktrl/rl", lbuf, 0) >= 0) ok = 0;
            /* Same bug via 32-bit narrowing of the length argument. */
            if (k_readlink("/ktrl/rl", lbuf, 0x100000000UL) == 0) ok = 0;
            /* ...while an ordinary readlink still works. */
            if (k_readlink("/ktrl/rl", lbuf, sizeof(lbuf)) != 9) ok = 0;
            k_unlink("/ktrl/rl");
            k_rmdir("/ktrl");
        } else ok = 0;

        /* Keep a guard before the test page so mmap cannot merge it into a
         * neighbor's VMA; reserve then free its growth page explicitly. */
        long reserve = sys6(SYS_mmap, 0, 12288, 0, MAP_ANON_PRIV, -1, 0);
        long q = reserve > 0 ? reserve + 4096 : -1;
        if (q > 0 && sys3(SYS_mprotect, q, 4096, PROT_RW) == 0 &&
            sys3(SYS_munmap, q + 4096, 4096, 0) == 0) {
            *(volatile unsigned *)q = 0x13579;
            /* Wraps the address space when unchecked. */
            if (sys6(SYS_mremap, q, 4096, -8192L, MREMAP_MAYMOVE, 0, 0) > 0)
                ok = 0;
            /* Huge but non-wrapping: the unpreemptible-scan wedge. */
            if (sys6(SYS_mremap, q, 4096, 0x7FFFFFFFFFFF0000L,
                     MREMAP_MAYMOVE, 0, 0) > 0)
                ok = 0;
            if (*(volatile unsigned *)q != 0x13579 ||
                sys6(SYS_mremap, q, 4096, 8192, MREMAP_MAYMOVE, 0, 0) != q ||
                *(volatile unsigned *)q != 0x13579)
                ok = 0;
        } else ok = 0;
        if (reserve > 0) sys3(SYS_munmap, reserve, 12288, 0);

        if (ok) { pass++; out("[KTEST] PASS readlink/mremap underflow guards\n"); }
        else out("[KTEST] FAIL readlink/mremap underflow guards\n");
    }

    /* 8d. brk grow/shrink and the heap VMA that tracks it.
     *
     *     Nothing else in this suite touches brk (the test programs are
     *     freestanding, so there is no musl malloc to drive it), yet the audit
     *     fix for M5 changed how brk reserves its range: it now reserves
     *     [brk, new) in the VMA table via vma_insert BEFORE mapping, which is
     *     what makes it atomic against a sibling MAP_FIXED landing mid-grow
     *     (previously that hit vmm_map_user_page's double-map panic). That
     *     reservation also merges into the heap VMA, replacing the by-hand
     *     len fixup the grow path used to do. If the merge ever stopped
     *     happening, the heap would end up described by two entries and the
     *     second grow below would overlap the first — so exercise
     *     grow / write / grow / shrink / regrow and check the data survives. */
    total++;
    {
        int ok = 1;
        long b0 = sys3(SYS_brk, 0, 0, 0);                  /* query */
        if (b0 <= 0) ok = 0;
        else {
            if (sys3(SYS_brk, b0 + 8192, 0, 0) != b0 + 8192) ok = 0;
            if (ok) {
                volatile unsigned char *h = (volatile unsigned char *)b0;
                h[0] = 0xA5; h[8191] = 0x5A;
                /* Second grow must EXTEND the same heap VMA, not overlap it. */
                if (sys3(SYS_brk, b0 + 12288, 0, 0) != b0 + 12288) ok = 0;
                if (h[0] != 0xA5 || h[8191] != 0x5A) ok = 0;  /* data preserved */
                h[12287] = 0x7;                               /* new page usable */
                /* Shrink all the way back, then regrow: the bookkeeping has to
                 * stay consistent across the whole cycle. */
                if (sys3(SYS_brk, b0, 0, 0) != b0) ok = 0;
                if (sys3(SYS_brk, b0 + 4096, 0, 0) != b0 + 4096) ok = 0;
                h[0] = 0x11;                                  /* refaults clean */
                if (h[0] != 0x11) ok = 0;
                if (sys3(SYS_brk, b0, 0, 0) != b0) ok = 0;

                /* The invariant the reservation relies on: the heap is
                 * described by exactly ONE VMA. Grow twice, then count
                 * "[heap]" in /proc/self/maps — if the reservation ever stops
                 * merging into the existing heap entry, the heap gets split
                 * across several entries and the extras go stale (they keep
                 * describing ranges brk has since dropped). Checking the
                 * syscall's return values alone cannot see that. */
                if (sys3(SYS_brk, b0 + 4096, 0, 0) != b0 + 4096) ok = 0;
                if (sys3(SYS_brk, b0 + 8192, 0, 0) != b0 + 8192) ok = 0;
                int mf = (int)sys6(SYS_openat, AT_FDCWD,
                                   (long)"/proc/self/maps", 0, 0, 0, 0);
                if (mf < 0) ok = 0;
                else {
                    char mb[2048];
                    long n = sys3(SYS_read, mf, (long)mb, (long)sizeof(mb) - 1);
                    sys3(SYS_close, mf, 0, 0);
                    if (n <= 0) ok = 0;
                    else {
                        int heaps = 0;
                        for (long q = 0; q + 6 <= n; q++)
                            if (mb[q] == '[' && mb[q+1] == 'h' && mb[q+2] == 'e' &&
                                mb[q+3] == 'a' && mb[q+4] == 'p' && mb[q+5] == ']')
                                heaps++;
                        if (heaps != 1) ok = 0;
                    }
                }
                if (sys3(SYS_brk, b0, 0, 0) != b0) ok = 0;
            }
        }
        if (ok) {
            /* Run in a fresh group so wait4 also reaps the worker. */
            long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
            if (!pid) exec_lifecycle(0, 0);
            int status = -1;
            ok = pid > 0 && sys3(SYS_wait4, pid, (long)&status, 0) == pid && !status;
            if (!ok) out_num("[KTEST] CLONE_VM and fork brk worker status: ", status);
        }
        if (ok) { pass++; out("[KTEST] PASS brk (grow/shrink + heap VMA)\n"); }
        else out("[KTEST] FAIL brk (grow/shrink + heap VMA)\n");
    }

    /* An empty pipe must time out, clear stale revents and remain usable.
     * Even a delayed timer interrupt that accounts for multiple ticks
     * must not shorten the requested interval. */
    total++;
    {
        int ok = 1;
        for (int iter = 0; iter < 40 && ok; iter++) {
            int pf[2] = { -1, -1 };
            if (sys3(SYS_pipe2, (long)pf, 0, 0) != 0) { ok = 0; break; }
            struct { int fd; short events, revents; } pfd = { pf[0], 1, -1 };
            const long wait_ns = 20000000L;
            long start[2], end[2], timeout[2] = { 0, wait_ns }, zero[2] = {0};
            ok = sys3(SYS_clock_gettime, 1, (long)start, 0) == 0 &&
                 sys6(SYS_ppoll, (long)&pfd, 1, (long)timeout, 0, 0, 0) == 0 &&
                 pfd.revents == 0 && sys3(SYS_clock_gettime, 1, (long)end, 0) == 0 &&
                 (end[0] - start[0]) * 1000000000L + end[1] - start[1] >= wait_ns;
            pfd.fd = pf[1]; pfd.events = 4; pfd.revents = -1;
            ok = ok && sys6(SYS_ppoll, (long)&pfd, 1, (long)zero, 0, 0, 0) == 1 &&
                 pfd.revents == 4 && sys3(SYS_write, pf[1], (long)"p", 1) == 1;
            pfd.fd = pf[0]; pfd.events = 1; pfd.revents = -1;
            char byte = 0;
            ok = ok && sys6(SYS_ppoll, (long)&pfd, 1, (long)zero, 0, 0, 0) == 1 &&
                 pfd.revents == 1 && sys3(SYS_read, pf[0], (long)&byte, 1) == 1 && byte == 'p';
            if (sys3(SYS_close, pf[0], 0, 0) || sys3(SYS_close, pf[1], 0, 0)) ok = 0;
        }
        if (ok) { pass++; out("[KTEST] PASS ppoll timeout and pipe readiness (40 cycles)\n"); }
        else out("[KTEST] FAIL ppoll timeout or pipe readiness\n");
    }

    /* Init's stdin is the console keyboard, which has no write path. */
    total++;
    {
        struct { int fd; short events; short revents; } pfd = { 0, 0x004 /* POLLOUT */, -1 };
        struct { long tv_sec; long tv_nsec; } zero = { 0, 0 };
        long ready = sys6(SYS_ppoll, (long)&pfd, 1, (long)&zero, 0, 0, 0);
        if (ready == 0 && pfd.revents == 0 &&
            sys3(SYS_write, 0, (long)"x", 1) < 0) {
            pass++;
            out("[KTEST] PASS keyboard stdin is never writable\n");
        } else {
            out("[KTEST] FAIL keyboard stdin is never writable\n");
        }
    }

    /* 8f. PTY pool slots must be released exactly once, and only after the
     *     close path has finished touching the pair.
     *
     *     in_use was cleared under pair->lock while ptmx_open scans it and
     *     memsets the whole pair under pty_pool_lock — two different locks
     *     guarding one word. The slot is now released under pty_pool_lock and
     *     only AFTER the wakes, so a new owner cannot re-init pair->lock and
     *     both waitqueues under a thread that is still closing.
     *
     *     What this catches: the release is now conditional on `release`, so
     *     getting that wrong leaks the slot. The pool is PTY_MAX_PAIRS (16), so
     *     a leak fails within 17 iterations; 48 gives margin. It does NOT
     *     reproduce the cross-CPU re-init — that needs two threads racing
     *     open and close, and the corruption is silent without poisoning. */
    total++;
    {
        int ok = 1;
        for (int i = 0; i < 48 && ok; i++) {
            long fd = sys6(SYS_openat, AT_FDCWD, (long)"/dev/ptmx", 2 /*O_RDWR*/, 0, 0, 0);
            if (fd < 0) { ok = 0; break; }
            sys3(SYS_close, fd, 0, 0);
        }
        if (ok) { pass++; out("[KTEST] PASS ptmx slot release (48 cycles)\n"); }
        else out("[KTEST] FAIL ptmx slot release — pool exhausted (leak)\n");
    }

    /* A short buffer must leave the first entry pending. /dev is a
     * virtual directory, so its byte size says nothing about seekability. */
    total++;
    {
        struct {
            unsigned long ino, off;
            unsigned short reclen;
            unsigned char type;
            char name[13];
        } first, second, replay;
        long fd = sys6(SYS_openat, AT_FDCWD, (long)"/dev", 0, 0, 0, 0);
        int ok = fd >= 0 &&
                 sys3(SYS_getdents64, fd, (long)&first, 23) == -22 /* EINVAL */;
        long n = sys3(SYS_getdents64, fd, (long)&first, sizeof(first));
        long m = sys3(SYS_getdents64, fd, (long)&second, sizeof(second));
        ok &= n >= 24 && n <= (long)sizeof(first) && n == first.reclen &&
              m >= 24 && m <= (long)sizeof(second) && m == second.reclen &&
              first.off != second.off && first.name[0] && second.name[0];
        if (ok) ok = sys3(SYS_lseek, fd, first.off, 0) == (long)first.off &&
                     sys3(SYS_getdents64, fd, (long)&replay, sizeof(replay)) == m &&
                     replay.off == second.off;
        for (long i = 0; ok && i < m - 19; i++) ok = replay.name[i] == second.name[i];
        if (ok) ok = sys3(SYS_lseek, fd, 0, 0) == 0 &&
                     sys3(SYS_getdents64, fd, (long)&replay, sizeof(replay)) == n &&
                     replay.off == first.off;
        for (long i = 0; ok && i < n - 19; i++) ok = replay.name[i] == first.name[i];
        if (fd >= 0) ok &= sys3(SYS_close, fd, 0, 0) == 0;
        if (ok) { pass++; out("[KTEST] PASS directory short buffer and seek cookies\n"); }
        else out("[KTEST] FAIL directory short buffer or seek cookies\n");
    }

    /* 8g. Give getdents64 room for the entire directory so only the
     * 512-entry cap can split the listing. Every name fits a 24-byte
     * record. Require each name exactly once, in any order, then EOF. */
    total++;
    {
        enum { NFILES = 600, ENTRIES = NFILES + 2, LIMIT = 512 };
        static struct {
            unsigned long ino, off;
            unsigned short reclen;
            unsigned char type;
            char name[5];
        } dbuf[ENTRIES];
        _Static_assert(sizeof(dbuf[0]) == 24, "dirent64 record size");
        static unsigned char seen[ENTRIES];
        static char paths[NFILES][9];
        int ok = k_mkdir("/gd") == 0, created = 0;
        for (int i = 0; i < NFILES && ok; i++) {
            char *nm = paths[i];
            __builtin_memcpy(nm, "/gd/f000", sizeof(paths[i]));
            nm[5] += i / 100;
            nm[6] += i / 10 % 10;
            nm[7] += i % 10;
            long fd = sys6(SYS_openat, AT_FDCWD, (long)nm, 0x40 /*O_CREAT*/ | 1, 0644, 0, 0);
            if (fd < 0) { ok = 0; break; }
            created++;
            ok = sys3(SYS_close, fd, 0, 0) == 0;
        }

        long dfd = ok ? sys6(SYS_openat, AT_FDCWD, (long)"/gd", 0, 0, 0, 0) : -1;
        ok = dfd >= 0;
        for (int batch = 0; batch < 2 && ok; batch++) {
            int count = batch == 0 ? LIMIT : ENTRIES - LIMIT;
            long n = sys3(SYS_getdents64, dfd, (long)dbuf, sizeof(dbuf));
            if (n != count * (long)sizeof(dbuf[0])) { ok = 0; break; }
            for (int j = 0; j < count && ok; j++) {
                const char *s = dbuf[j].name;
                int id;
                if (s[0] == '.' && !s[1]) id = NFILES;
                else if (s[0] == '.' && s[1] == '.' && !s[2]) id = NFILES + 1;
                else if (s[0] == 'f' && s[1] >= '0' && s[1] <= '5' &&
                         s[2] >= '0' && s[2] <= '9' && s[3] >= '0' && s[3] <= '9' && !s[4])
                    id = (s[1] - '0') * 100 + (s[2] - '0') * 10 + s[3] - '0';
                else { ok = 0; break; }
                ok = dbuf[j].reclen == sizeof(dbuf[0]) &&
                     dbuf[j].type == (id < NFILES ? 8 : 4) && !seen[id];
                seen[id] = 1;
            }
        }
        if (ok) ok = sys3(SYS_getdents64, dfd, (long)dbuf, sizeof(dbuf)) == 0;
        if (dfd >= 0) ok &= sys3(SYS_close, dfd, 0, 0) == 0;
        for (int i = 0; i < created; i++) ok &= k_unlink(paths[i]) == 0;
        ok &= k_rmdir("/gd") == 0;

        if (ok) { pass++; out("[KTEST] PASS getdents64 cap is transparent (600 entries)\n"); }
        else out("[KTEST] FAIL getdents64 cap or directory contents\n");
    }

    /* 9. Concurrent multi-core scheduling: fork 4 children that each spin
     *    (long enough to overlap in wall time) and exit with a distinct
     *    code; the parent reaps all four and checks every code came back.
     *    Under -smp N the children run on different cores simultaneously,
     *    exercising cross-core scheduling, per-core COW faults, and TLB
     *    coherence. Correct (sequential) on a single core too. */
    total++;
    {
        long pids[4];
        int i, ok = 1;
        for (i = 0; i < 4; i++) {
            long p = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
            if (p == 0) {
                volatile unsigned long x = 0;
                for (unsigned long s = 0; s < 8000000UL; s++) x++;
                sys3(SYS_exit, 20 + i, 0, 0);
            }
            if (p < 0) ok = 0;
            pids[i] = p;
        }
        int seen = 0;
        for (i = 0; i < 4; i++) {
            int status = 0;
            long w = sys6(SYS_wait4, pids[i], (long)&status, 0, 0, 0, 0);
            int cs = (status >> 8) & 0xff;
            if (w == pids[i] && cs >= 20 && cs <= 23) seen |= (1 << (cs - 20));
        }
        if (ok && seen == 0xF) { pass++; out("[KTEST] PASS smp-fork (4 concurrent)\n"); }
        else out("[KTEST] FAIL smp-fork\n");
    }

    /* 9. Directory + symlink surface. Every one of these was silently broken
     *    at some point: rmdir under /tmp fell through to ext2 and returned
     *    EPERM; unlink/rmdir resolved THROUGH a final-component symlink; and
     *    on aarch64 the flags of unlinkat/newfstatat were dropped in
     *    translation, so rmdir() unlinked and lstat() followed. A recursive
     *    delete built on those primitives escapes the tree it was given, so
     *    these are correctness AND safety checks. */
    {
        /* st_ino and st_size have the same offsets in both LP64 ABIs. */
        enum { ST_INO = 8 / sizeof(long), ST_SIZE = 48 / sizeof(long) };
        long st[32];
        int ok = 1;

        /* Empty vs non-empty on the ext2 root. */
        ok &= (k_mkdir("/ktdir") == 0);
        ok &= (k_mkdir("/ktdir/sub") == 0);
        ok &= (k_rmdir("/ktdir") == -39);         /* ENOTEMPTY */
        ok &= (k_rmdir("/ktdir/sub") == 0);
        ok &= (k_stat_at("/ktdir/sub", st, 1) == -2);  /* ENOENT */
        ok &= (k_rmdir("/ktdir") == 0);
        ok &= (k_stat_at("/ktdir", st, 1) == -2);
        total++;
        if (ok) { pass++; out("[KTEST] PASS rmdir (empty vs non-empty)\n"); }
        else out("[KTEST] FAIL rmdir\n");

        /* A symlink is its own object: lstat must not follow it, stat must,
         * and unlink must remove the LINK, leaving the target alone. */
        ok = k_mkdir("/ktdir") == 0;
        ok &= (k_mkdir("/ktdir/tgt") == 0);
        st[ST_INO] = 0;
        ok &= k_stat_at("/ktdir/tgt", st, 1) == 0 && st[ST_INO] != 0 &&
              (k_stat_mode(st) & K_IFMT) == K_IFDIR;
        long target = st[ST_INO];
        ok &= (k_symlink("/ktdir/tgt", "/ktdir/lnk") == 0);
        ok &= (k_rmdir("/ktdir/lnk") == -20);     /* ENOTDIR */
        ok &= k_stat_at("/ktdir/lnk", st, 1) == 0 && st[ST_INO] != target &&
              (k_stat_mode(st) & K_IFMT) == K_IFLNK;
        ok &= k_stat_at("/ktdir/lnk", st, 0) == 0 && st[ST_INO] == target &&
              (k_stat_mode(st) & K_IFMT) == K_IFDIR;
        ok &= (k_unlink("/ktdir/lnk") == 0);
        ok &= (k_stat_at("/ktdir/lnk", st, 1) == -2);
        st[ST_INO] = 0;
        ok &= k_stat_at("/ktdir/tgt", st, 1) == 0 && st[ST_INO] == target &&
              (k_stat_mode(st) & K_IFMT) == K_IFDIR;
        ok &= (k_rmdir("/ktdir/tgt") == 0);
        ok &= (k_rmdir("/ktdir") == 0);
        total++;
        if (ok) { pass++; out("[KTEST] PASS symlink (lstat/stat/unlink)\n"); }
        else out("[KTEST] FAIL symlink\n");

        /* ext2 i_blocks counts allocated 512-byte sectors, not file bytes. */
        ok = 1;
        long bfd = sys6(SYS_openat, AT_FDCWD, (long)"/kt-blocks",
                        0x40 /*O_CREAT*/ | 1 /*O_WRONLY*/, 0644, 0, 0);
        ok &= (bfd >= 0);
        if (bfd >= 0) {
            ok &= k_stat_at("/kt-blocks", st, 0) == 0 && st[ST_SIZE] == 0 &&
                  k_stat_blocks(st) == 0;
            ok &= (sys3(SYS_write, bfd, (long)"x", 1) == 1);
            ok &= (sys3(SYS_close, bfd, 0, 0) == 0);
        }
        ok &= k_stat_at("/kt-blocks", st, 0) == 0 && st[ST_SIZE] == 1 &&
              k_stat_blocks(st) == 8; /* one 4 KiB block */
        ok &= (k_unlink("/kt-blocks") == 0);
        total++;
        if (ok) { pass++; out("[KTEST] PASS ext2 block accounting\n"); }
        else out("[KTEST] FAIL ext2 block accounting\n");

        /* Cross 4 GiB and land in a different triple-indirect branch at
         * 1 TiB. No large image required: only the touched blocks exist. */
        const long high = 1L << 40;
        const char *large = "/kt-sparse";
        static char sample[8] __attribute__((aligned(4096)));
        bfd = sys6(SYS_openat, AT_FDCWD, (long)large, 0x242, 0600, 0, 0);
        ok = bfd >= 0;
        if (ok) {
            ok &= sys3(SYS_write, bfd, (long)"L", 1) == 1;
            ok &= sys3(SYS_lseek, bfd, high, 0) == high;
            ok &= sys3(SYS_write, bfd, (long)"H", 1) == 1;
            ok &= sys6(SYS_pwrite64, bfd, (long)"xy", 2, (1L << 32)-1, 0, 0) == 2;
            ok &= sys3(SYS_lseek, bfd, 0, 1) == high + 1;
            ok &= sys3(SYS_lseek, bfd, -2, 2) == high - 1;
            sample[0] = '?';  /* a hole must overwrite existing bytes with zero */
            ok &= sys3(SYS_read, bfd, (long)sample, 2) == 2 && !sample[0] && sample[1] == 'H';
            ok &= sys3(SYS_write, bfd, (long)"!", 1) == 1;
            ok &= sys3(SYS_fsync, bfd, 0, 0) == 0;
            ok &= sys3(SYS_close, bfd, 0, 0) == 0;
            bfd = sys6(SYS_openat, AT_FDCWD, (long)large, 0x402, 0, 0, 0);
            ok &= bfd >= 0 && sys3(SYS_write, bfd, (long)"+", 1) == 1;
            ok &= k_stat_at(large, st, 0) == 0 && st[ST_SIZE] == high + 3;
            ok &= sys3(SYS_lseek, bfd, 0, 2) == high + 3;
            sample[3] = '?';
            ok &= sys6(SYS_pread64, bfd, (long)sample, 4, high, 0, 0) == 3;
            ok &= sample[0] == 'H' && sample[1] == '!' && sample[2] == '+' && sample[3] == '?';
            ok &= sys6(SYS_pread64, bfd, (long)sample, 4, (1L << 32)-2, 0, 0) == 4;
            ok &= !sample[0] && sample[1] == 'x' && sample[2] == 'y' && !sample[3];
            ok &= sys6(SYS_pread64, bfd, (long)sample, 1, 0, 0, 0) == 1 && sample[0] == 'L';
            ok &= sys3(SYS_lseek, bfd, 0, 1) == high + 3;
            ok &= sys3(SYS_read, bfd, (long)sample, 1) == 0;
            ok &= sys3(SYS_close, bfd, 0, 0) == 0;
            ok &= k_unlink(large) == 0;
        }
        total++;
        if (ok) { pass++; out("[KTEST] PASS ext2 sparse 64-bit I/O\n"); }
        else out("[KTEST] FAIL ext2 sparse 64-bit I/O\n");

        /* A directory fd is a real inode-relative root. Once confined its
         * rights only shrink and neither .. nor writes can escape that root. */
        ok = 1;
        ok &= (k_mkdir("/ktcap") == 0);
        long cfd = sys6(SYS_openat, AT_FDCWD, (long)"/ktcap/file",
                        0x40 | 1, 0644, 0, 0);
        ok &= (cfd >= 0);
        if (cfd >= 0) {
            ok &= (sys3(SYS_write, cfd, (long)"x", 1) == 1);
            sys3(SYS_close, cfd, 0, 0);
        }
        long dfd = sys6(SYS_openat, AT_FDCWD, (long)"/ktcap", 0, 0, 0, 0);
        ok &= (dfd >= 0);
        long rfd = dfd >= 0
                 ? sys6(SYS_openat, dfd, (long)"file", 0, 0, 0, 0) : -1;
        ok &= (rfd >= 0);
        if (rfd >= 0) sys3(SYS_close, rfd, 0, 0);
        ok &= (dfd >= 0 && sys3(SYS_cap_rights_limit, dfd,
                                 1 /*READ*/ | 4 /*EXEC*/, 0) == 0);
        ok &= (sys6(SYS_openat, dfd, (long)"file", 1 /*O_WRONLY*/, 0, 0, 0) < 0);
        ok &= (sys3(SYS_cap_rights_limit, dfd,
                    1 /*READ*/ | 4 /*EXEC*/, 1) == 0);
        ok &= (sys6(SYS_openat, dfd, (long)"../bin/sh", 0, 0, 0, 0) < 0);
        ok &= (sys3(SYS_cap_rights_limit, dfd, 1 /*READ*/, 0) == 0);
        ok &= (sys6(SYS_openat, dfd, (long)"file", 0, 0, 0, 0) < 0);
        if (dfd >= 0) sys3(SYS_close, dfd, 0, 0);
        ok &= (k_unlink("/ktcap/file") == 0);
        ok &= (k_rmdir("/ktcap") == 0);
        total++;
        if (ok) { pass++; out("[KTEST] PASS confined directory openat\n"); }
        else out("[KTEST] FAIL confined directory openat\n");

        /* /tmp is ramfs, a different backend with its own routing. */
        ok = 1;
        ok &= (k_mkdir("/tmp/ktdir") == 0);
        ok &= (k_mkdir("/tmp/ktdir/sub") == 0);
        ok &= (k_rmdir("/tmp/ktdir") == -39);     /* ENOTEMPTY */
        ok &= (k_rmdir("/tmp/ktdir/sub") == 0);
        ok &= (k_stat_at("/tmp/ktdir/sub", st, 1) == -2);
        ok &= (k_rmdir("/tmp/ktdir") == 0);
        ok &= (k_stat_at("/tmp/ktdir", st, 1) == -2);
        total++;
        if (ok) { pass++; out("[KTEST] PASS ramfs mkdir/rmdir (/tmp)\n"); }
        else out("[KTEST] FAIL ramfs mkdir/rmdir\n");

        const char *roots[] = {"/tmp", "/run"};
        const char *files[] = {"/tmp/kt-pos", "/run/kt-pos"};
        ok = 1;
        for (unsigned i = 0; i < 2; i++) {
            long fst[32];
            dfd = sys6(SYS_openat, AT_FDCWD, (long)roots[i], 0, 0, 0, 0);
            ok &= dfd >= 0 && k_stat_at(roots[i], st, 0) == 0 &&
                  (k_stat_mode(st) & K_IFMT) == K_IFDIR &&
                  sys3(SYS_fstat, dfd, (long)fst, 0) == 0 &&
                  k_stat_mode(fst) == k_stat_mode(st) &&
                  fst[0] == st[0] && fst[ST_INO] == st[ST_INO];
            if (dfd >= 0) ok &= sys3(SYS_close, dfd, 0, 0) == 0;
        }
        total++;
        if (ok) { pass++; out("[KTEST] PASS ramfs directory stat and fstat\n"); }
        else out("[KTEST] FAIL ramfs directory stat and fstat\n");

        /* Keep two descriptions open to distinguish live EOF from the size
         * cached at open, and pwrite's explicit position from O_APPEND. */
        ok = 1;
        for (unsigned i = 0; i < 2; i++) {
            long fd = sys6(SYS_openat, AT_FDCWD, (long)files[i], 0x242, 0600, 0, 0);
            long app = sys6(SYS_openat, AT_FDCWD, (long)files[i], 0x402, 0, 0, 0);
            ok &= fd >= 0 && app >= 0 &&
                  sys3(SYS_write, fd, (long)"abc", 3) == 3 &&
                  sys3(SYS_lseek, fd, 0, 2) == 3 &&
                  sys3(SYS_lseek, fd, 1, 0) == 1 &&
                  sys3(SYS_write, fd, (long)"X", 1) == 1 &&
                  sys3(SYS_lseek, fd, 0, 1) == 2 &&
                  sys6(SYS_pread64, fd, (long)sample, 4, 0, 0, 0) == 3 &&
                  sample[0] == 'a' && sample[1] == 'X' && sample[2] == 'c' &&
                  sys3(SYS_lseek, app, 0, 0) == 0 &&
                  sys3(SYS_write, app, (long)"!", 1) == 1 &&
                  sys3(SYS_lseek, app, 0, 1) == 4 &&
                  sys6(SYS_pwrite64, app, (long)"Y", 1, 1, 0, 0) == 1 &&
                  sys3(SYS_lseek, app, 0, 1) == 4 &&
                  sys3(SYS_lseek, fd, 0, 2) == 4 &&
                  sys6(SYS_pread64, fd, (long)sample, 4, 0, 0, 0) == 4 &&
                  sample[0] == 'a' && sample[1] == 'Y' && sample[2] == 'c' && sample[3] == '!';
            if (app >= 0) ok &= sys3(SYS_close, app, 0, 0) == 0;
            app = sys6(SYS_openat, AT_FDCWD, (long)files[i], 0x201 /* O_TRUNC | O_WRONLY */, 0, 0, 0);
            ok &= app >= 0 && sys3(SYS_lseek, fd, 0, 2) == 0;
            if (app >= 0) ok &= sys3(SYS_close, app, 0, 0) == 0;
            if (fd >= 0) ok &= sys3(SYS_close, fd, 0, 0) == 0;
            ok &= k_unlink(files[i]) == 0;
        }
        total++;
        if (ok) { pass++; out("[KTEST] PASS ramfs positioned writes and append\n"); }
        else out("[KTEST] FAIL ramfs positioned writes and append\n");

        /* Start one byte into a page. Each writev adds one page until
         * ramfs reaches its file limit partway through the second vector.
         * The next backend call fails with ENOSPC. */
        total++;
        static char page[4096];
        struct { void *base; unsigned long len; } vec[] = {{page, 1}, {page, 4095}};
        long fd = sys6(SYS_openat, AT_FDCWD, (long)"/tmp/kt-wv", 0x41, 0600, 0, 0);
        ok = fd >= 0 && sys3(SYS_write, fd, (long)page, 1) == 1;
        long pos = 1, written = 0;
        while (ok) {
            written = sys3(SYS_writev, fd, (long)vec, 2);
            pos += written;
            if (written != 4096) break;
        }
        ok = ok && written == 4095 && sys3(SYS_lseek, fd, 0, 1 /* SEEK_CUR */) == pos &&
             sys3(SYS_writev, fd, (long)vec, 2) == -28 /* ENOSPC */;
        if (fd >= 0) sys3(SYS_close, fd, 0, 0);
        k_unlink("/tmp/kt-wv");
        if (ok) { pass++; out("[KTEST] PASS writev partial vector count and offset\n"); }
        else out("[KTEST] FAIL writev partial vector count and offset\n");
    }

    /* 10. Use a fresh child so pending SIGCHLD cannot interrupt the sleep.
     * Sleep twice to the same deadline. The second call must not sleep for
     * the timestamp as a relative duration, even on a slow emulator. */
    total++;
    {
        long cp = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (cp == 0) {
            enum { MONOTONIC = 1, ABSTIME = 1, NS = 1000000000 };
            long target[2] = {0, 0};
            int ok = sys3(SYS_clock_nanosleep, -1, ABSTIME, (long)target) == -EINVAL;
            uint64_t time[3] = {0}, deadline = 0;
            for (int i = 0; ok && i < 3; i++) {
                long ts[2] = {-1, -1};
                ok = sys3(SYS_clock_gettime, MONOTONIC, (long)ts, 0) == 0 &&
                     ts[0] >= 0 && (unsigned long)ts[1] < NS;
                if (!ok) break;
                time[i] = (uint64_t)ts[0] * NS + ts[1];
                if (i == 0) {
                    deadline = time[0] + 50000000; /* +50 ms */
                    target[0] = deadline / NS;
                    target[1] = deadline % NS;
                }
                if (i < 2)
                    ok = sys3(SYS_clock_nanosleep, MONOTONIC, ABSTIME, (long)target) == 0;
            }
            /* Bound both calls together. Interpreting either as a relative
             * sleep adds roughly a full uptime, far beyond this allowance. */
            ok = ok && deadline > time[0] && time[1] >= deadline &&
                 time[2] >= time[1] && time[2] - deadline < deadline / 2;
            sys3(SYS_exit, ok ? 0 : 1, 0, 0);
        }
        int st = -1;
        if (cp > 0 && sys3(SYS_wait4, cp, (long)&st, 0) == cp && st == 0) {
            pass++; out("[KTEST] PASS clock_nanosleep (ABSTIME honored)\n");
        } else out("[KTEST] FAIL clock_nanosleep\n");
    }

    /* 11. A bad TID must leave the handler untouched. Targeting this
     * single-threaded init's own TID must run it before returning. */
    total++;
    {
        struct ksigaction act = { sig_handler, 0, sig_restorer, 0 };
        long mypid = sys3(SYS_getpid, 0, 0, 0);
        g_sig_got = 0;
        int ok = mypid == 1 && sys6(SYS_rt_sigaction, SIGUSR1, (long)&act, 0, 8, 0, 0) == 0 &&
                 sys3(SYS_tgkill, mypid, 0, SIGUSR1) == -EINVAL && g_sig_got == 0 &&
                 sys3(SYS_tgkill, mypid, mypid, SIGUSR1) == 0 && g_sig_got == SIGUSR1;
        if (ok) { pass++; out("[KTEST] PASS tgkill (thread-directed)\n"); }
        else out("[KTEST] FAIL tgkill\n");
    }

    /* 12. Both tasks must progress while the parent polls without blocking.
     * Yield takes no arguments, so unused registers must be ignored even
     * when they would be invalid pointers for the old nanosleep alias. */
    total++;
    {
        long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (pid == 0)
            sys3(SYS_exit, sys3(SYS_sched_yield, -1, -1, -1) == 0 ? 42 : 1, 0, 0);
        int ok = pid > 0, status = -1;
        long reaped = 0;
        while (ok && reaped == 0) {
            ok = sys3(SYS_sched_yield, -1, -1, -1) == 0;
            reaped = sys3(SYS_wait4, pid, (long)&status, ok ? 1 /* WNOHANG */ : 0);
        }
        if (ok && reaped == pid && status == (42 << 8)) {
            pass++; out("[KTEST] PASS sched_yield\n");
        } else out("[KTEST] FAIL sched_yield\n");
    }

    /* 13. uaccess boundary: a stat-family destination in the KERNEL half must be
     *     refused, not written. emit_stat used to hand its raw arg2 to
     *     copy_to_user with no user_ptr_valid, so stat/fstat/lstat wrote 144
     *     attacker-influenced bytes (st_size is a chosen qword) anywhere in the
     *     kernel — and since the physmap aliases all RAM writable, that was an
     *     arbitrary PHYSICAL write from an unprivileged process. sys_utimensat
     *     had the mirror bug on the read side: 32 bytes copied FROM an
     *     unvalidated pointer into inode timestamps you read back with stat(),
     *     i.e. an arbitrary kernel read oracle.
     *
     *     The address must be one that is actually MAPPED in the kernel half —
     *     an unmapped or non-canonical one returns EFAULT through copy_to_user's
     *     fixup whether or not the range check exists, which would make this
     *     test pass spuriously. The physmap base is mapped, so this is
     *     discriminating on x86-64. (On arm64 it may be unmapped, in which case
     *     the check still passes but proves less.) If the range check is ever
     *     removed, the failure is loud: this writes into low physical memory. */
    total++;
    {
        volatile long kdst = (long)0xFFFF800010000000UL;  /* physmap + 256 MB */
        int ok = 1;

        /* stat() and lstat() into kernel memory → must fail */
        ok &= (k_stat_at("/", (void *)kdst, 0) < 0);
        ok &= (k_stat_at("/", (void *)kdst, 1) < 0);
        ok &= (sys3(SYS_fstat, 1, kdst, 0) < 0);
        /* A valid destination must still work — this is a range check, not a
         * blanket refusal. Guards against "fixing" it by breaking stat. */
        {
            char st[256];
            ok &= (k_stat_at("/", st, 0) == 0);
        }

        if (ok) { pass++; out("[KTEST] PASS uaccess-stat-dest (kernel ptr refused)\n"); }
        else out("[KTEST] FAIL uaccess-stat-dest (ARBITRARY KERNEL WRITE!)\n");
    }

    /* 14. exit_group must UNWIND a blocked sibling thread, not zombify it where
     *     it stands. A thread parked in a pipe read owns a waitq_entry_t on its
     *     KERNEL stack, linked into that pipe's read_waiters. The old
     *     sys_exit_group flipped siblings to TASK_ZOMBIE + dequeued them
     *     without waking them, so the entry stayed linked; waitpid then
     *     kva_free_pages'd the stack, and the next waitq_wake_all on that pipe
     *     walked freed memory and handed sched_wake() whatever had been
     *     reissued there — a run-list splice into an attacker-shaped task whose
     *     ->sp ctx_switch loads. Ring 0, from baseline caps only
     *     (THREAD_CREATE is baseline).
     *
     *     Shape: child execs this image for fresh baseline caps, then clones a
     *     thread that blocks reading an empty pipe, then
     *     exit_group()s. We reap it and then WRITE to that pipe, which is what
     *     walks read_waiters. Three things are asserted: the reap completes at
     *     all (a leader is not reapable while a sibling is non-zombie, so a
     *     teardown that fails to kill the sibling HANGS here), the status is
     *     the one exit_group passed, and the post-reap pipe traffic survives.
     *
     *     This is a "does not corrupt" test, so a regression shows up as a
     *     panic/hang rather than a clean FAIL — which is exactly what the old
     *     behaviour deserved. */
    total++;
    {
        int  ok = 1;
        int  pfd[2] = { -1, -1 };   /* pipe2 writes two ints, not two longs */
        if (sys3(SYS_pipe2, (long)pfd, 0, 0) != 0) ok = 0;
        if (ok) {
            g_tg_rfd = pfd[0];
            long pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
            if (pid == 0) exec_lifecycle(1, pfd[0]);
            int status = 0;
            long w = sys6(SYS_wait4, pid, (long)&status, 0, 0, 0, 0);
            if (w != pid || ((status >> 8) & 0xff) != 77) ok = 0;
            /* Drain any reparented sibling zombie so it does not leak into the
             * later cases (exit_group reparents orphans to init == us). */
            { int st2 = 0; while (sys6(SYS_wait4, -1, (long)&st2, 1 /*WNOHANG*/,
                                       0, 0, 0) > 0) { } }
            /* THE PROBE: this walks the pipe's read_waiters. If the dead
             * thread's entry is still linked, it points at a freed kernel
             * stack. */
            if (sys3(SYS_write, pfd[1], (long)"x", 1) != 1) ok = 0;
            { char b = 0;
              if (sys3(SYS_read, pfd[0], (long)&b, 1) != 1 || b != 'x') ok = 0; }
            sys3(SYS_close, pfd[0], 0, 0);
            sys3(SYS_close, pfd[1], 0, 0);
        }
        if (ok) { pass++; out("[KTEST] PASS exit_group-blocked-sibling (unwound)\n"); }
        else out("[KTEST] FAIL exit_group-blocked-sibling\n");
    }

    /* 15. exit_group called by a NON-LEADER thread must still wake the parent
     *     blocked in wait4. Case 14 has the leader call exit_group, so the
     *     leader zombifies LAST (thread_group_teardown does not return until
     *     every sibling is a zombie) and the waiting parent always sees a
     *     complete group on its first look. Invert that and the wedge appears:
     *
     *       - the thread calls exit_group, so the LEADER is SIGKILLed by the
     *         teardown like any other sibling and zombifies FIRST;
     *       - the leader's SIGCHLD wakes us, but sys_waitpid refuses to reap a
     *         leader while a sibling is still live (it would free the shared
     *         PML4), so we skip it and block again;
     *       - the sibling then zombifies and notifies ITS ppid — which
     *         sys_clone set to the thread's creator, another thread of the same
     *         dying group, never us.
     *
     *     Nothing else reports the group is complete, so the parent sleeps
     *     forever. On a real system that parent is the shell, and the console
     *     goes silent with the kernel otherwise healthy.
     *
     *     Ordering is deterministic, not racy: the teardown waits for the
     *     leader to reach TASK_ZOMBIE before the thread that called exit_group
     *     runs its own. Like case 14 this is a liveness test, so a regression
     *     shows up as the harness timing out here rather than a clean FAIL. */
    total++;
    {
        int ok = 1;
        int pfd[2] = { -1, -1 };
        if (sys3(SYS_pipe2, (long)pfd, 0, 0) != 0) ok = 0;
        if (ok) {
            long pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
            if (pid == 0) exec_lifecycle(2, pfd[0]);
            /* THE PROBE: a BLOCKING wait4. WNOHANG would poll its own way out
             * of the bug and prove nothing — the defect is precisely that the
             * blocked parent is never woken again. */
            int status = 0;
            long w = sys6(SYS_wait4, pid, (long)&status, 0, 0, 0, 0);
            /* Non-leader exit_group kills the leader with SIGKILL; wait4
             * reports that leader's signal death, not the caller's code 88. */
            if (pid <= 0 || w != pid || status != 9) ok = 0;
            { int st2 = 0; while (sys6(SYS_wait4, -1, (long)&st2, 1 /*WNOHANG*/,
                                       0, 0, 0) > 0) { } }
            sys3(SYS_close, pfd[0], 0, 0);
            sys3(SYS_close, pfd[1], 0, 0);
        }
        if (ok) { pass++; out("[KTEST] PASS exit_group-from-thread (parent woken)\n"); }
        else out("[KTEST] FAIL exit_group-from-thread\n");
    }

    /* Reaping a child and its three threads must return the live count
     * to one. A hundred successful launches alone cannot prove this with
     * a process table larger than the number of threads created here. */
    total++;
    {
        int ok = 1;
        for (int i = 0; i < 100 && ok; i++) {
            long pid = sys6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
            if (pid < 0) { ok = 0; break; }
            if (pid == 0) exec_lifecycle(3, 0);
            int st = 0;
            if (sys6(SYS_wait4, pid, (long)&st, 0, 0, 0, 0) != pid) { ok = 0; break; }
            struct test_sysinfo si = {0};
            ok = st == 0 && sys3(SYS_sysinfo, (long)&si, 0, 0) == 0 && si.procs == 1;
        }
        if (ok) { pass++; out("[KTEST] PASS thread-zombie reap (slots returned)\n"); }
        else out("[KTEST] FAIL thread-zombie reap\n");
    }

    /* Keep one leader alive for more joins than the entire task table. */
    total++;
    {
        long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (!pid) exec_lifecycle(8, 0);
        int status = -1;
        struct test_sysinfo si = {0};
        int ok = pid > 0 && sys3(SYS_wait4, pid, (long)&status, 0) == pid && !status &&
                 sys3(SYS_sysinfo, (long)&si, 0, 0) == 0 && si.procs == 1;
        if (ok) { pass++; out("[KTEST] PASS thread joins reuse slots in a live process\n"); }
        else {
            out_num("[KTEST] join worker status: ", status);
            out("[KTEST] FAIL thread joins in a live process\n");
        }
    }

    total++;
    {
        long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (!pid) exec_lifecycle(9, 0);
        int status = -1;
        if (pid > 0 && sys3(SYS_wait4, pid, (long)&status, 0) == pid && !status) {
            pass++; out("[KTEST] PASS futex wait, wake and compare-requeue\n");
        } else {
            out_num("[KTEST] futex worker status: ", status);
            out("[KTEST] FAIL futex wait, wake and compare-requeue\n");
        }
    }

    total++;
    if (login_scopes()) {
        pass++; out("[KTEST] PASS login scope adoption, escalation and isolation\n");
    } else out("[KTEST] FAIL login scope adoption, escalation and isolation\n");

    /* ── Hostile-syscall robustness battery ────────────────────────────────
     * Hammer the syscall boundary with pointers no libc ever passes — kernel
     * higher-half, non-canonical, huge/negative lengths — focused on the
     * Aegis-specific syscalls (500-519, cap/auth) and structured-buffer calls.
     * The in-tree loricaos `sysfuzz` covers this for the generic Linux syscalls
     * but is never run under a kernel test harness AND never touches the custom
     * Aegis numbers — the newest, least-exercised copy_from_user sites. Property:
     * memory safety at the uaccess boundary — every probe must return an errno,
     * NEVER dereference the bad pointer, panic, or corrupt memory. If any does,
     * the kernel dies before the marker below and captest fails. init holds
     * POWER but not DISK_ADMIN/INSTALL/AUTH, so the cap-gated calls must reject
     * at the cap check BEFORE any copy — that ordering is what this tests. The
     * cap_query(pid=0) probe needs no cap and copies TO the user buffer, so a
     * kernel-pointer output arg exercises its user_ptr_valid directly. (Added
     * during a 2026-08-09 memory-safety pass.) */
    total++;
    {
        const long KPTR   = (long)0xFFFFFFFF80000000UL; /* kernel higher-half  */
        const long NONCAN = (long)0x0000800000000000UL; /* first non-canonical */
        const long HUGE   = (long)0x7FFFFFFFFFFFFFFFUL;
        const long NEG1   = (long)0xFFFFFFFFFFFFFFFFUL;

        /* Aegis raw-disk (511 io, 510 list): hostile buffer + lba/count. */
        sys6(511, 0, 0, KPTR, HUGE, 0, 0);
        sys6(511, 1, NEG1, NONCAN, HUGE, 0, 0);
        sys3(510, KPTR, HUGE, 0);
        /* Aegis netcfg (500) + adminconf (501 autologin, 502 ntp). */
        sys6(500, KPTR, HUGE, 0, 0, 0, 0);
        sys3(501, NEG1, 0, 0);
        sys3(502, HUGE, 0, 0);
        /* Aegis install/session gates (516 commit, 517 elevate, 519 query). */
        sys3(516, 0, 0, 0);
        sys3(517, NEG1, 0, 0);
        sys3(519, 0, 0, 0);
        /* Cap/auth: 362 cap_query copies TO the user buffer; 364 auth_session. */
        sys6(362, 0, KPTR, HUGE, 0, 0, 0);
        sys6(362, NEG1, NONCAN, HUGE, 0, 0, 0);
        sys3(364, NEG1, NEG1, 0);
        /* Retired vfs_confine (518) must ignore hostile path pointers safely. */
        sys3(518, KPTR, 0, 0);
        sys3(518, NONCAN, 0, 0);
        /* Structured buffers: ppoll (huge nfds + kernel fds), getdents64. */
        sys6(SYS_ppoll, KPTR, HUGE, 0, 0, 0, 0);
        sys6(SYS_ppoll, NONCAN, 16, KPTR, 0, 0, 0);
        sys6(SYS_getdents64, NEG1, KPTR, HUGE, 0, 0, 0);

        /* Reached here → the kernel survived every hostile probe. */
        pass++;
        out("[KTEST] PASS hostile-syscall battery (kernel survived)\n");
    }

    /* Only the parent that filled its budget proves recovery. Check
     * the precise bound and errno, reap one slot and use it again. */
    total++;
    {
        long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (pid == 0) {
            int st = -1, count = 0;
            for (; count < AEGIS_MAX_CHILDREN_PER_PROC; count++) {
                long child = k_clone(SIGCHLD, 0, 0, 0, 0);
                if (child == 0) sys3(SYS_exit, 0, 0, 0);
                if (child < 0) break;
            }
            int ok = count == AEGIS_MAX_CHILDREN_PER_PROC;
            long extra = k_clone(SIGCHLD, 0, 0, 0, 0);
            if (extra == 0) sys3(SYS_exit, 0, 0, 0);
            ok = ok && extra == -11 /* EAGAIN */ &&
                 sys3(SYS_wait4, -1, (long)&st, 0) > 0 && st == 0;
            if (ok) {
                long replacement = k_clone(SIGCHLD, 0, 0, 0, 0);
                if (!replacement) sys3(SYS_exit, 0, 0, 0);
                ok = replacement > 0;
            }
            while (ok && count-- > 0) {
                st = -1;
                ok = sys3(SYS_wait4, -1, (long)&st, 0) > 0 && st == 0;
            }
            ok = ok && sys3(SYS_wait4, -1, 0, 1) == -10 /* ECHILD */;
            sys3(SYS_exit, !ok, 0, 0);
        }
        int st = -1;
        if (pid > 0 && sys3(SYS_wait4, pid, (long)&st, 0) == pid && st == 0) {
            pass++; out("[KTEST] PASS per-parent fork cap (bounded fill + recovery)\n");
        } else out("[KTEST] FAIL per-parent fork cap\n");
    }

    total++;
    {
        /* Forked children do not inherit init's filesystem capabilities. */
        int status = validation_fchown() << 8;
        if (status == 0) {
            pass++; out("[KTEST] PASS fchown ownership validation\n");
        } else {
            out_num("[KTEST] FAIL fchown ownership validation status=", status);
        }
    }

    total++;
    {
        long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (pid == 0) sys3(SYS_exit, validation_mprotect(), 0, 0);
        int status = -1;
        if (pid > 0 && sys3(SYS_wait4, pid, (long)&status, 0) == pid && status == 0) {
            pass++; out("[KTEST] PASS mprotect rejects unknown protection bits\n");
        } else {
            out_num("[KTEST] FAIL mprotect rejects unknown protection bits status=", status);
        }
    }

    total++;
    {
        /* Forked children do not inherit init's filesystem capabilities. */
        int status = validation_copies() << 8;
        if (status == 0) {
            pass++; out("[KTEST] PASS syscall user buffer permissions\n");
        } else {
            out_num("[KTEST] FAIL syscall user buffer permissions status=", status);
        }
    }

    total++;
    {
        long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (pid == 0) sys3(SYS_exit, validation_mremap(), 0, 0);
        int status = -1;
        if (pid > 0 && sys3(SYS_wait4, pid, (long)&status, 0) == pid && status == 0) {
            pass++; out("[KTEST] PASS mremap shrink releases tail\n");
        } else {
            out_num("[KTEST] FAIL mremap shrink releases tail status=", status);
        }
    }

    total++;
    {
        long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (pid == 0) sys3(SYS_exit, validation_sigaltstack(), 0, 0);
        int status = -1;
        if (pid > 0 && sys3(SYS_wait4, pid, (long)&status, 0) == pid && status == 0) {
            pass++; out("[KTEST] PASS sigaltstack validates whole range\n");
        } else {
            out_num("[KTEST] FAIL sigaltstack validates whole range status=", status);
        }
    }

    total++;
    {
        long pid = k_clone(SIGCHLD, 0, 0, 0, 0);
        if (pid == 0) sys3(SYS_exit, validation_spawn(), 0, 0);
        int status = -1;
        if (pid > 0 && sys3(SYS_wait4, pid, (long)&status, 0) == pid && status == 0) {
            pass++; out("[KTEST] PASS per-parent spawn cap (bounded fill + recovery)\n");
        } else {
            out_num("[KTEST] FAIL per-parent spawn cap (bounded fill + recovery) status=", status);
        }
    }

    total++;
    {
        /* Forked children do not inherit init's filesystem capabilities. */
        int status = validation_paths() << 8;
        if (status == 0) {
            pass++; out("[KTEST] PASS openat paths and pts index validation\n");
        } else {
            out_num("[KTEST] FAIL openat paths and pts index validation status=", status);
        }
    }

    /* The reader signals after dup. It may or may not be asleep when the
     * original descriptor closes. Both duplicates must still share a counter. */
    total++;
    {
        g_efd_fd = sys3(SYS_eventfd2, 0, 0, 0);
        long wakefd = g_efd_fd < 0 ? -1 : sys3(SYS_dup, g_efd_fd, 0, 0);
        int ok = wakefd >= 0 && wakefd != g_efd_fd;
        long stk = sys6(SYS_mmap, 0, 65536, PROT_RW, MAP_ANON_PRIV, -1, 0);
        if (stk <= 0) ok = 0;
        if (ok) {
            long t = k_clone(0x100 /*VM*/ | 0x400 /*FILES*/ |
                             0x800 /*SIGHAND*/ | 0x10000 /*THREAD*/,
                             (stk + 65536 - 4096) & ~15L, 0, 0, 0);
            if (t == 0) {
                long myfd = sys3(SYS_dup, g_efd_fd, 0, 0);
                __atomic_store_n(&g_efd_ready, 1, __ATOMIC_RELEASE);
                g_efd_result = sys3(SYS_read, myfd, (long)&g_efd_value, 8);
                if (sys3(SYS_close, myfd, 0, 0) != 0) g_efd_result = -1;
                __atomic_store_n(&g_efd_done, 1, __ATOMIC_RELEASE);
                sys3(SYS_exit, 0, 0, 0);
                for (;;) { }
            }
            if (t < 0) ok = 0;
        }
        for (long i = 0; ok && !__atomic_load_n(&g_efd_ready, __ATOMIC_ACQUIRE); i++) {
            if (i >= 100000) ok = 0;
            sys3(SYS_sched_yield, 0, 0, 0);
        }
        if (sys3(SYS_close, g_efd_fd, 0, 0) != 0) ok = 0;
        uint64_t value = 0x123456789ULL;
        if (sys3(SYS_write, wakefd, (long)&value, 8) != 8) ok = 0;
        for (long i = 0; ok && !__atomic_load_n(&g_efd_done, __ATOMIC_ACQUIRE); i++) {
            if (i >= 100000) ok = 0;
            sys3(SYS_sched_yield, 0, 0, 0);
        }
        if (sys3(SYS_close, wakefd, 0, 0) != 0) ok = 0;
        if (ok && g_efd_result == 8 && g_efd_value == value) {
            pass++;
            out("[KTEST] PASS eventfd duplicates deliver value after close\n");
        } else out("[KTEST] FAIL eventfd duplicates deliver value after close\n");
    }

    total++;
    if (check_fp_context()) {
        pass++; out("[KTEST] PASS floating-point and SIMD state across fork, yield and signals\n");
    } else out("[KTEST] FAIL floating-point and SIMD state across fork, yield and signals\n");

    if (pass == total) out("[KTEST] DONE all-pass\n");
    else                out("[KTEST] DONE FAIL\n");

    sys3(SYS_exit, pass != total, 0, 0);
    for (;;) { }
}
