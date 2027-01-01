/* Optional ring-3 runtime benchmark. Time whole batches on the running
 * kernel, including data copies, permission checks and scheduling. */
#include "startup.h"
#include "syscalls.h"

static char *app(char *p, const char *s)
{
    while (*s) *p++ = *s++;
    return p;
}

static char *number(char *p, unsigned long n)
{
    if (n >= 10) p = number(p, n / 10);
    *p++ = '0' + n % 10;
    return p;
}

static void report(const char *name, unsigned count, unsigned long elapsed)
{
    char line[128], *p = app(line, "[BENCH] ");
    p = app(p, name);
    *p++ = ' ';
    p = number(p, count);
    *p++ = ' ';
    p = number(p, elapsed);
    *p++ = '\n';
    sys3(SYS_write, 1, (long)line, p - line);
}

static __attribute__((noreturn)) void finish(int code)
{
    sys3(SYS_exit, code, 0, 0);
    for (;;) {}
}

#define CHECK(expr) do { if (!(expr)) { report("FAIL", __LINE__, 0); finish(1); } } while (0)

static unsigned long now(void)
{
    unsigned long ts[2];
    CHECK(!sys3(SYS_clock_gettime, 1, (long)ts, 0));
    return ts[0] * 1000000000UL + ts[1];
}

static unsigned completed;

/* Warm up code, page mappings and caches before sampling. Keep serial
 * output outside both loops. Every operation must actually succeed. */
#define TIME(label, n, ...) do {                                        \
    for (int i = 0; i < (n) / 16 + 1; ++i) { __VA_ARGS__; }             \
    unsigned long start = now();                                        \
    for (int i = 0; i < (n); ++i) { __VA_ARGS__; }                      \
    unsigned long end = now();                                          \
    CHECK(end > start);                                                 \
    ++completed;                                                        \
    report(label, (n), end - start);                                    \
} while (0)

static void close_fd(int fd)
{
    CHECK(!sys3(SYS_close, fd, 0, 0));
}

static unsigned char buf[131072] __attribute__((aligned(4096)));
static unsigned char out[65536] __attribute__((aligned(4096)));

static void roundtrip(int in, int dst, long size)
{
    for (long sent = 0; sent < size; ) {
        long n = sys3(SYS_write, dst, (long)out + sent, size - sent);
        CHECK(n > 0 && n <= size - sent);
        sent += n;
    }
    for (long got = 0; got < size; ) {
        long n = sys3(SYS_read, in, (long)buf + got, size - got);
        CHECK(n > 0 && n <= size - got);
        got += n;
    }
    CHECK(buf[0] == out[0] && buf[size - 1] == out[size - 1]);
}

/* A complete producer/consumer transfer, including setup, short transfers,
 * blocking, EOF and reaping. Give every block a sequence number. */
static void stream(int socket)
{
    int p[2], status;
    if (socket) CHECK(!sys6(SYS_socketpair, 1, 1, 0, (long)p, 0, 0));
    else CHECK(!sys3(SYS_pipe2, (long)p, 0, 0));
    /* A fork has no implicit VFS write permission. Run a producer with
     * its own executable policy and pass only the write endpoint. */
    const char *argv[] = {"/bin/vigil", "producer", 0};
    long pid = sys6(SYS_spawn, (long)argv[0], (long)argv, 0, p[1], 0, 0);
    CHECK(pid > 0);
    close_fd(p[1]);
    for (int block = 0; block < 16; ++block) {
        for (long pos = 0; pos < (long)sizeof(out); ) {
            long left = sizeof(out) - pos;
            long n = sys3(SYS_read, p[0], (long)buf + pos, left);
            CHECK(n > 0 && n <= left);
            pos += n;
        }
        CHECK(buf[0] == block);
        buf[0] = out[0];
        for (unsigned j = 0; j < sizeof(out); j += sizeof(unsigned long)) {
            unsigned long a, b;
            __builtin_memcpy(&a, buf + j, sizeof(a));
            __builtin_memcpy(&b, out + j, sizeof(b));
            CHECK(a == b);
        }
    }
    CHECK(sys3(SYS_read, p[0], (long)buf, 1) == 0);
    close_fd(p[0]);
    CHECK(sys3(SYS_wait4, pid, (long)&status, 0) == pid && status == 42 << 8);
}

/* Bidirectional request/reply, with a separate process and a real wait
 * for readability. Exclude process startup by warming up the same peer. */
static void pingpong(void)
{
    int p[2], status;
    CHECK(!sys6(SYS_socketpair, 1, 1, 0, (long)p, 0, 0));
    const char *argv[] = {"/bin/vigil", "echo", 0};
    long pid = sys6(SYS_spawn, (long)argv[0], (long)argv, 0, p[1], 0, 0);
    CHECK(pid > 0);
    close_fd(p[1]);
    struct { int fd; unsigned short events, revents; } in = {p[0], 1, 0};
    unsigned long timeout[2] = {2, 0};
    unsigned char seq = 0, reply;
    TIME("unix-pingpong", 512,
         ++seq;
         CHECK(sys3(SYS_write, p[0], (long)&seq, 1) == 1);
         CHECK(sys3(SYS_ppoll, (long)&in, 1, (long)timeout) == 1 && in.revents == 1);
         CHECK(sys3(SYS_read, p[0], (long)&reply, 1) == 1 && reply == seq));
    close_fd(p[0]);
    CHECK(sys3(SYS_wait4, pid, (long)&status, 0) == pid && status == 42 << 8);
}

static void ipc(void)
{
    int p[2];
    CHECK(!sys3(SYS_pipe2, (long)p, 0, 0));
    TIME("pipe-64", 8000, roundtrip(p[0], p[1], 64));
    TIME("pipe-3072", 2000, roundtrip(p[0], p[1], 3072));
    for (int k = 0; k < 3072; ++k) CHECK(buf[k] == out[k]);
    close_fd(p[0]);
    close_fd(p[1]);
    CHECK(!sys6(SYS_socketpair, 1, 1, 0, (long)p, 0, 0));
    TIME("unix-64", 8000, roundtrip(p[0], p[1], 64));
    TIME("unix-3072", 2000, roundtrip(p[0], p[1], 3072));
    for (int k = 0; k < 3072; ++k) CHECK(buf[k] == out[k]);
    close_fd(p[0]);
    close_fd(p[1]);

    struct { int fd; unsigned short events, revents; } set[32];
    unsigned long zero[2] = {0, 0};
    for (int k = 0; k < 32; ++k) {
        set[k].fd = sys3(SYS_eventfd2, 0, 0, 0);
        CHECK(set[k].fd >= 0);
        set[k].events = 1;
        set[k].revents = 0;
    }
    TIME("ppoll-1", 16000,
         CHECK(!sys3(SYS_ppoll, (long)set, 1, (long)zero)));
    TIME("ppoll-32", 2000,
         CHECK(!sys3(SYS_ppoll, (long)set, 32, (long)zero)));
    long ep = sys3(SYS_epoll_create1, 0, 0, 0);
    CHECK(ep >= 0);
    /* Zero these arrays in BSS. Large automatic initializers can lower
     * to a libc memset in the freestanding guest on newer GCC. */
    static struct __attribute__((packed)) {
        unsigned events;
        unsigned long data;
    } ev[32]; /* x86-64 epoll_event ABI */
    for (int k = 0; k < 32; ++k) {
        ev[0].events = 1;
        ev[0].data = 100 + k;
        CHECK(!sys6(SYS_epoll_ctl, ep, 1, set[k].fd, (long)ev, 0, 0));
    }
    TIME("epoll-empty-32", 2000,
         CHECK(!sys6(SYS_epoll_pwait, ep, (long)ev, 32, 0, 0, 0)));
    unsigned long value = 1;
    TIME("eventfd", 8000,
         CHECK(sys3(SYS_write, set[0].fd, (long)&value, 8) == 8);
         CHECK(sys3(SYS_read, set[0].fd, (long)&value, 8) == 8 && value == 1));
    CHECK(sys3(SYS_write, set[31].fd, (long)&value, 8) == 8);
    TIME("ppoll-ready-32", 2000,
         CHECK(sys3(SYS_ppoll, (long)set, 32, (long)zero) == 1 && set[31].revents == 1));
    TIME("epoll-ready-32", 2000,
         ev[0].data = 0;
         CHECK(sys6(SYS_epoll_pwait, ep, (long)ev, 32, 0, 0, 0) == 1 &&
               ev[0].data == 131 && ev[0].events == 1));
    close_fd(ep);
    static unsigned long readfds[16];
    CHECK(set[31].fd < 64);
    unsigned long bit = 1UL << set[31].fd;
    TIME("pselect-sparse", 4000,
         readfds[0] = bit;
         CHECK(sys6(SYS_pselect6, 1024, (long)readfds, 0, 0, (long)zero, 0) == 1 &&
               readfds[0] == bit));
    for (int k = 0; k < 32; ++k) close_fd(set[k].fd);
    TIME("pipe-stream-1m", 4, stream(0));
    TIME("unix-stream-1m", 4, stream(1));
    pingpong();
}

static void shared_file(void)
{
    long fd = sys3(SYS_memfd_create, (long)"bench", 1, 0);
    CHECK(fd >= 0 && !sys3(SYS_ftruncate, fd, 8192, 0));
    long a = sys6(SYS_mmap, 0, 8192, 3, 1, fd, 0);
    CHECK(a > 0);
    for (int k = 0; k < 8192; ++k) ((unsigned char *)a)[k] = out[k];
    TIME("memfd-read-4k", 4000,
         CHECK(sys6(SYS_pread64, fd, (long)buf, 4096, 17, 0, 0) == 4096));
    for (int k = 0; k < 4096; ++k) CHECK(buf[k] == out[k + 17]);
    CHECK(!sys3(SYS_munmap, a, 8192, 0));
    close_fd(fd);
}

/* NUL as the very last readable byte, a valid split string, and a
 * bulk transfer into a range missing just its final byte.
 * Run outside the timed loops, on both the reference and test kernels. */
static void boundaries(long fd)
{
    unsigned long st[32];
    long a = sys6(SYS_mmap, 0, 3 * 4096, 3, 0x22, -1, 0);
    CHECK(a > 0);
    static const char path[] = "/sample";
    char *edge = (char *)(a + 8192);
    for (int i = 0; i < 2; ++i) {
        char *p = edge - sizeof(path) + i;
        for (unsigned j = 0; j < sizeof(path); ++j) p[j] = path[j];
        CHECK(!sys6(SYS_newfstatat, AT_FDCWD, (long)p, (long)st, 0, 0, 0));
        CHECK(!sys3(SYS_mprotect, a + 8192, 4096, 0));
        CHECK(sys6(SYS_newfstatat, AT_FDCWD, (long)p, (long)st, 0, 0, 0) ==
              (i ? -14 : 0));
        CHECK(sys6(SYS_pread64, fd, a + 4096 + i, 4096, 0, 0, 0) ==
              (i ? -14 : 4096));
        CHECK(!sys3(SYS_mprotect, a + 8192, 4096, 3));
    }
    CHECK(!sys3(SYS_munmap, a, 3 * 4096, 0));
}

static void files(void)
{
    const char *path = "/etc/aegis/caps.d/exectest";
    unsigned long st[32];
    TIME("stat", 2500,
         CHECK(!sys6(SYS_newfstatat, AT_FDCWD, (long)path, (long)st, 0, 0, 0)));
    TIME("stat-missing", 2500,
         CHECK(sys6(SYS_newfstatat, AT_FDCWD, (long)"/etc/aegis/caps.d/missing",
                    (long)st, 0, 0, 0) == -2));
    TIME("open-read-close", 1000,
         long f = sys3(SYS_openat, AT_FDCWD, (long)path, 0);
         CHECK(f >= 0 && sys3(SYS_read, f, (long)buf, 64) > 0 && buf[0] == 's');
         close_fd(f));
    long fd = sys6(SYS_openat, AT_FDCWD, (long)"/sample", 0x242, 0600, 0, 0);
    CHECK(fd >= 0);
    for (int k = 0; k < 32; ++k) CHECK(sys3(SYS_write, fd, (long)out, 4096) == 4096);
    boundaries(fd);
    TIME("fstat", 12000, CHECK(!sys3(SYS_fstat, fd, (long)st, 0)));
    TIME("pread-64", 12000, CHECK(sys6(SYS_pread64, fd, (long)buf, 64, 0, 0, 0) == 64));
    TIME("pread-4k", 4000, CHECK(sys6(SYS_pread64, fd, (long)buf, 4096, 0, 0, 0) == 4096));
    TIME("pread-4k-unaligned", 4000,
         CHECK(sys6(SYS_pread64, fd, (long)buf + 3, 4096, 7, 0, 0) == 4096));
    for (int k = 0; k < 4096; ++k) CHECK(buf[k + 3] == out[k + 7]);
    TIME("pread-128k", 160,
         CHECK(sys6(SYS_pread64, fd, (long)buf, sizeof(buf), 0, 0, 0) == sizeof(buf)));
    for (unsigned k = 0; k < sizeof(buf); ++k) CHECK(buf[k] == out[k % sizeof(out)]);
    TIME("pread-128k-offset", 32,
         CHECK(sys6(SYS_pread64, fd, (long)buf + 1, sizeof(buf) - 1, 0, 0, 0) == sizeof(buf) - 1));
    for (unsigned k = 1; k < sizeof(buf); ++k) CHECK(buf[k] == out[(k - 1) % sizeof(out)]);
    TIME("pwrite-4k", 4000, CHECK(sys6(SYS_pwrite64, fd, (long)out, 4096, 0, 0, 0) == 4096));
    close_fd(fd);
}

/* Exercise insertion/removal in a populated address space, then split
 * a large reservation into alternating guard and writable pages. */
static void many_maps(void)
{
    long va[128];
    for (int i = 0; i < 128; ++i) {
        va[i] = sys6(SYS_mmap, 0, 4096, (i & 1) ? 1 : 3, 0x22, -1, 0);
        CHECK(va[i] > 0);
    }
    for (int i = 127; i >= 0; --i) CHECK(!sys3(SYS_munmap, va[i], 4096, 0));
}

/* Measure a small checked copy in an address space with hundreds of
 * mappings, independently of the cost of constructing the mappings. */
static void many_vmas(void)
{
    long va[512];
    for (int i = 0; i < 512; ++i) {
        va[i] = sys6(SYS_mmap, 0, 4096, (i & 1) ? 1 : 3, 0x22, -1, 0);
        CHECK(va[i] > 0);
    }
    TIME("monotonic-512-vmas", 60000, (void)now());
    for (int i = 511; i >= 0; --i) CHECK(!sys3(SYS_munmap, va[i], 4096, 0));
}

static void split_maps(void)
{
    long base = sys6(SYS_mmap, 0, 256 * 4096, 0, 0x22, -1, 0);
    CHECK(base > 0);
    for (int i = 0; i < 256; i += 2)
        CHECK(!sys3(SYS_mprotect, base + i * 4096, 4096, 3));
    for (int i = 0; i < 256; i += 32) {
        volatile unsigned char *p = (volatile unsigned char *)(base + i * 4096);
        CHECK(!*p);
        *p = i + 1;
    }
    CHECK(!sys3(SYS_munmap, base, 256 * 4096, 0));
}

static void map_touch(long size)
{
    long addr = sys6(SYS_mmap, 0, size, 3, 0x22, -1, 0);
    CHECK(addr > 0);
    for (long i = 0; i < size; i += 4096) {
        volatile char *p = (volatile char *)(addr + i);
        CHECK(!*p);
        *p = 1;
    }
    CHECK(!sys3(SYS_munmap, addr, size, 0));
}

/* Exercise script argument substitution as well as a direct ELF exec. */
static void fork_exec(const char *const argv[])
{
    int status;
    long pid = sys3(SYS_clone, 17, 0, 0);
    if (!pid) {
        sys3(SYS_execve, (long)argv[0], (long)argv, 0);
        finish(99);
    }
    CHECK(pid > 0 && sys3(SYS_wait4, pid, (long)&status, 0) == pid && status == 42 << 8);
}

static void processes(void)
{
    const char *argv[] = { "/bin/exectest", "F", 0 };
    int status;
    TIME("fork-wait", 100,
         long pid = sys3(SYS_clone, 17, 0, 0);
         if (pid == 0) finish(42);
         CHECK(pid > 0 && sys3(SYS_wait4, pid, (long)&status, 0) == pid &&
               status == 42 << 8));
    TIME("fork-exec-wait", 32, fork_exec(argv));
    const char *script[] = {"/bench-script", "tail", 0};
    static const char body[] = "#!/bin/vigil script\n";
    long fd = sys6(SYS_openat, AT_FDCWD, (long)script[0], 0x241, 0755, 0, 0);
    CHECK(fd >= 0 && sys3(SYS_write, fd, (long)body, sizeof(body) - 1) == sizeof(body) - 1);
    close_fd(fd);
    TIME("script-wait", 24, fork_exec(script));
    TIME("spawn-wait", 40,
         long pid = sys6(SYS_spawn, (long)argv[0], (long)argv, 0, 2, 0, 0);
         CHECK(pid > 0 && sys3(SYS_wait4, pid, (long)&status, 0) == pid &&
               status == 42 << 8));
    /* exectgt's "big" mode verifies both strings byte for byte. */
    static char arg[32769], env[24577];
    for (unsigned k = 0; k < sizeof(arg) - 1; ++k) arg[k] = 'a' + k % 23;
    for (unsigned k = 0; k < sizeof(env) - 1; ++k) env[k] = 'A' + k % 19;
    const char *big[] = { argv[0], "big", arg, 0 }, *envp[] = { env, 0 };
    TIME("spawn-wait-56k", 10,
         long pid = sys6(SYS_spawn, (long)big[0], (long)big, (long)envp, 2, 0, 0);
         CHECK(pid > 0 && sys3(SYS_wait4, pid, (long)&status, 0) == pid &&
               status == 42 << 8));
}

static int same(const char *a, const char *b)
{
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

__attribute__((used)) static void test_main(const unsigned long *stack)
{
    int secure;
    CHECK(static_elf_auxv(stack, &secure));
    if (stack[0] == 4) {
        CHECK(same((const char *)stack[1], "/bin/vigil"));
        CHECK(same((const char *)stack[2], "script"));
        CHECK(same((const char *)stack[3], "/bench-script"));
        CHECK(same((const char *)stack[4], "tail"));
        finish(42);
    }
    if (stack[0] == 2 && same((const char *)stack[2], "echo")) {
        unsigned char msg;
        for (;;) {
            long n = sys3(SYS_read, 0, (long)&msg, 1);
            if (!n) finish(42);
            if (n != 1 || sys3(SYS_write, 1, (long)&msg, 1) != 1) finish(99);
        }
    }
    for (unsigned i = 0; i < sizeof(out); ++i) out[i] = (i * 17 + 13) & 255;
    if (stack[0] == 2 && same((const char *)stack[2], "producer")) {
        for (int block = 0; block < 16; ++block) {
            out[0] = block;
            for (long pos = 0; pos < (long)sizeof(out); ) {
                long left = sizeof(out) - pos;
                long n = sys3(SYS_write, 1, (long)out + pos, left);
                if (n <= 0 || n > left) finish(99);
                pos += n;
            }
        }
        finish(42);
    }
    long pid = sys3(SYS_getpid, 0, 0, 0);
    CHECK(pid > 0);
    TIME("getpid", 120000, CHECK(sys3(SYS_getpid, 0, 0, 0) == pid));
    TIME("monotonic", 60000, (void)now());
    TIME("yield", 40000, CHECK(!sys3(SYS_sched_yield, 0, 0, 0)));
    unsigned futex = 1;
    TIME("futex-changed", 20000,
         CHECK(sys3(SYS_futex, (long)&futex, 128, 0) == -11));
    TIME("futex-wake", 20000,
         CHECK(!sys3(SYS_futex, (long)&futex, 129, 1)));
    files();
    shared_file();
    ipc();
    TIME("map-touch-unmap-4k", 1200, map_touch(4096));
    TIME("map-touch-unmap-1m", 40, map_touch(1048576));
    TIME("map-sparse-16m", 100,
         long addr = sys6(SYS_mmap, 0, 1UL << 24, 3, 0x22, -1, 0);
         CHECK(addr > 0);
         for (int j = 0; j < 16; ++j) {
             volatile char *p = (volatile char *)(addr + (j << 20));
             CHECK(!*p);
             *p = 1;
         }
         CHECK(!sys3(SYS_munmap, addr, 1UL << 24, 0)));
    TIME("map-many-128", 40, many_maps());
    many_vmas();
    TIME("map-split-256", 24, split_maps());
    long area = sys6(SYS_mmap, 0, 4UL << 20, 3, 0x22, -1, 0);
    CHECK(area > 0);
    volatile unsigned char *pages = (volatile unsigned char *)area;
    for (unsigned n = 0; n < 1024; ++n) pages[n * 4096] = n % 251;
    TIME("mprotect-256k", 120,
         CHECK(!sys3(SYS_mprotect, area, 64 * 4096, 0));
         CHECK(!sys3(SYS_mprotect, area, 64 * 4096, 3)));
    for (unsigned n = 0; n < 64; ++n) CHECK(pages[n * 4096] == n % 251);
    TIME("fork-cow-4m", 24,
         int status;
         long child = sys3(SYS_clone, 17, 0, 0);
         if (!child) {
             for (unsigned n = 0; n < 1024; n += 256) {
                 if (pages[n * 4096] != n % 251) finish(99);
                 pages[n * 4096] = 255;
                 if (pages[n * 4096] != 255) finish(99);
             }
             finish(42);
         }
         CHECK(child > 0 && sys3(SYS_wait4, child, (long)&status, 0) == child &&
               status == 42 << 8);
         for (unsigned n = 0; n < 1024; n += 256) CHECK(pages[n * 4096] == n % 251));
    CHECK(!sys3(SYS_munmap, area, 4UL << 20, 0));
    processes();
    report("PASS", completed, 0);
    finish(0);
}
