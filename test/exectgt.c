/* exectgt — a second freestanding program the test-init execs to validate
 * the execve path (ELF load of a NEW image + the ring-3/EL0 entry
 * trampoline). It writes a marker and exits 42; the parent checks that
 * exit status to confirm exec succeeded (execve only returns on failure,
 * in which case the child exits 99). Built with the kernel toolchain, no
 * libc — raw syscalls, per-arch numbers matching test/init.c. */

#include "../kernel/cap/cap.h"
#include "startup.h"
#include "syscalls.h"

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

__attribute__((used)) static void test_main(const unsigned long *stack)
{
    int secure;
    if (!static_elf_auxv(stack, &secure)) finish(46);
    const char *mode = stack[0] > 1 ? (const char *)stack[2] : "";

    /* f/F: fresh spawn then same-policy exec are unconfined, ALWAYS secure.
     * m/r/l: masked spawn, same-policy exec and unmasked spawn under a ceiling
     * add no authority (secure=0). Confined fork->exec gains from an empty
     * table (g, secure=1), without escaping its inherited ceiling. */
    int confined = mode[0] == 'm' || mode[0] == 'r' || mode[0] == 'l' || mode[0] == 'g';
    int expected_secure = !confined || mode[0] == 'g';
    if (secure != expected_secure) finish(47);
    if (!policy_table(confined)) finish(48);
    if (mode[0] == 'b') {
        if (stack[0] != 3 || !stack[3] || !stack[5] || stack[6]) finish(46);
        const char *arg = (const char *)stack[3];
        const char *env = (const char *)stack[5];
        for (unsigned i = 0; i < 32768; ++i)
            if (arg[i] != (int)('a' + i % 23)) finish(46);
        for (unsigned i = 0; i < 24576; ++i)
            if (env[i] != (int)('A' + i % 19)) finish(46);
        finish(arg[32768] || env[24576] ? 46 : 42);
    }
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

    /* Supply a full blkdev_info_t and require the policy error. A bad
     * argument or a missing syscall must not count as a denial. */
    unsigned char info[32] = {0};
    if (sys3(SYS_blkdev_list, (long)info, sizeof(info), 0) != -EPERM)
        finish(43);

    /* Prove procfs is mounted, then distinguish denial from a missing file. */
    long pub = k_open("/proc/uptime");
    if (pub < 0 || sys3(SYS_close, pub, 0, 0) != 0)
        finish(44);
    if (k_open("/proc/stackshot") != -EPERM)
        finish(45);
    finish(42);
}
