/* Optional ring-3 test for large file faults. The same disk boots under both
 * kernels. No test calls into the kernel or special grants are needed. */
#include "startup.h"
#include "syscalls.h"

enum { PAGE = 4096, N = 8192, OFFSET = 3, TAIL = 137, THREADS = 11 };
#define BASE 0x4000001ff000UL  /* deliberately cross a leaf table immediately */
#define ANON_RW 0x22
#define READ_PRIVATE 2
static volatile unsigned char *const data = (void *)BASE;
static unsigned ready, go, done;
static unsigned long stacks[THREADS - 1][2048] __attribute__((aligned(4096)));
static unsigned joined[THREADS - 1];

static char *append(char *p, const char *s)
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

static void row(const char *name, unsigned readers, unsigned long ns,
                unsigned long before, unsigned long after)
{
    char line[160], *p = append(line, "[FAULT] ");
    p = append(p, name);
    *p++ = ' '; p = number(p, readers);
    *p++ = ' '; p = number(p, ns);
    *p++ = ' '; p = number(p, before);
    *p++ = ' '; p = number(p, after);
    *p++ = '\n';
    sys3(SYS_write, 1, (long)line, p - line);
}

static __attribute__((noreturn)) void fail(int line)
{
    row("FAIL", line, 0, 0, 0);
    sys3(SYS_exit_group, line % 255 + 1, 0, 0);
    for (;;) {}
}
#define CHECK(x) do { if (!(x)) fail(__LINE__); } while (0)

static unsigned long now(void)
{
    unsigned long ts[2];
    CHECK(!sys3(SYS_clock_gettime, 1, (long)ts, 0));
    return ts[0] * 1000000000UL + ts[1];
}

static unsigned long free_pages(void)
{
    unsigned long info[14];
    CHECK(!sys3(SYS_sysinfo, (long)info, 0, 0) && (unsigned)info[13] == 1);
    return info[5] / PAGE;
}

static void check(unsigned page)
{
    unsigned char b = 1 + ((page + OFFSET) * 67u) % 251u;
    volatile unsigned char *p = data + page * PAGE;
    CHECK(p[0] == b && p[127] == (unsigned char)(b + 127) &&
          p[PAGE - 1] == (unsigned char)(b - 1));
}

enum pattern { FORWARD, REVERSE, CHUNKS, INTERLEAVED, SPARSE, SHIFTED,
               SHARED, ENDS, PRESSURE };
static const char *const names[] = {
    "forward", "reverse", "chunks", "interleaved", "sparse", "sparse-offset",
    "shared", "ends", "pressure"
};
static enum pattern job;

static void read_pages(enum pattern mode, unsigned id, unsigned readers)
{
    unsigned count = N;
    if (mode == SPARSE || mode == SHIFTED) count = N / 128;
    if (mode == PRESSURE) count = 16;
    if (mode == SHARED) {
        /* Same address, then different pages in the same window. */
        for (unsigned i = 0; i < N; i += 32) {
            check(i + 23);
            check(i + (id * 7) % 32);
        }
        return;
    }
    if (mode == ENDS) {
        /* Last full page, exact EOF, zero tail and whole pages past EOF.
         * Race on the tail and visit the short final window backwards. */
        check(N - 1);
        for (unsigned j = 0; j < 3 * PAGE; j++) {
            unsigned char b = 1 + ((N + OFFSET) * 67u) % 251u;
            CHECK(data[N * PAGE + j] == (j < TAIL ? (unsigned char)(b + j) : 0));
        }
        for (unsigned i = id; i < 51; i += readers) check(N - 1 - i);
        check(0);
        return;
    }
    for (unsigned i = id; i < count; i += readers) {
        unsigned p = i;
        if (mode == REVERSE) p = N - 1 - i;
        if (mode == CHUNKS)
            p = (i % readers) * (N / readers) + (i % readers < N % readers ?
                i % readers : N % readers) + i / readers;
        if (mode == INTERLEAVED) p = (i % (N / 16)) * 16 + i / (N / 16);
        if (mode == SPARSE || mode == PRESSURE) p = i * 128;
        if (mode == SHIFTED) p = i * 128 + (i * 29) % 128;
        check(p);
    }
}

static void wait_for(unsigned *word, unsigned target)
{
    for (;;) {
        unsigned n = __atomic_load_n(word, __ATOMIC_ACQUIRE);
        if (n == target) return;
        long rc = sys3(SYS_futex, (long)word, 128, n); /* WAIT_PRIVATE */
        CHECK(!rc || rc == -11 || rc == -4);
    }
}

static void wake(unsigned *word)
{
    CHECK(sys3(SYS_futex, (long)word, 129, THREADS) >= 0);
}

static __attribute__((noreturn, noinline)) void worker(void)
{
    unsigned id = __atomic_add_fetch(&ready, 1, __ATOMIC_ACQ_REL);
    if (id == THREADS - 1) wake(&ready);
    wait_for(&go, 1);
    read_pages(job, id, THREADS);
    if (__atomic_add_fetch(&done, 1, __ATOMIC_ACQ_REL) == THREADS - 1)
        wake(&done);
    wait_for(&go, 2);
    sys3(SYS_exit, 0, 0, 0);
    for (;;) {}
}

static void spawn(void)
{
    ready = go = done = 0;
    for (unsigned i = 0; i < THREADS - 1; i++) {
        /* CLONE_VM | FS | FILES | SIGHAND | THREAD | CHILD_SETTID | CLEARTID.
         * The child has a new stack. Only the parent uses caller locals. */
        long top = (long)stacks[i] + sizeof(stacks[i]);
        __atomic_store_n(&joined[i], ~0u, __ATOMIC_RELEASE);
#ifdef __aarch64__
        long tid = sys6(SYS_clone, 0x01210f00, top, 0, 0, (long)&joined[i], 0);
#else
        long tid = sys6(SYS_clone, 0x01210f00, top, 0, (long)&joined[i], 0, 0);
#endif
        if (!tid) worker();
        CHECK(tid > 0);
    }
    wait_for(&ready, THREADS - 1);
}

static void map_file(unsigned pages)
{
    long fd = sys6(SYS_openat, -100, (long)"/sample", 0, 0, 0, 0);
    CHECK(fd >= 0);
    CHECK(sys6(SYS_mmap, BASE, pages * PAGE - 13, 1, READ_PRIVATE, fd, OFFSET * PAGE) == BASE);
    CHECK(!sys3(SYS_close, fd, 0, 0));
}

static void run(enum pattern mode, unsigned readers)
{
    unsigned pages = N + (mode == ENDS ? 3 : 0);
    unsigned long end = BASE + pages * PAGE;
    CHECK(sys6(SYS_mmap, BASE - PAGE, PAGE, 3, ANON_RW, -1, 0) == BASE - PAGE);
    CHECK(sys6(SYS_mmap, end, PAGE, 3, ANON_RW, -1, 0) == (long)end);
    data[-1] = 0x6b;
    data[pages * PAGE] = 0xd9;
    job = mode;
    if (readers > 1) spawn();
    unsigned long start_free = free_pages();
    map_file(pages);
    unsigned long before = free_pages();
    CHECK(before + 32 >= start_free); /* detect eager population */
    unsigned long start = now();
    if (readers > 1) {
        __atomic_store_n(&go, 1, __ATOMIC_RELEASE);
        wake(&go);
    }
    read_pages(mode, 0, readers);
    if (readers > 1) wait_for(&done, THREADS - 1);
    unsigned long ns = now() - start;
    unsigned long after = free_pages();
    if (readers > 1) {
        __atomic_store_n(&go, 2, __ATOMIC_RELEASE);
        wake(&go);
        for (unsigned i = 0; i < THREADS - 1; i++)
            while (__atomic_load_n(&joined[i], __ATOMIC_ACQUIRE))
                sys3(SYS_sched_yield, 0, 0, 0);
    }
    CHECK(ns > 0 && data[-1] == 0x6b && data[pages * PAGE] == 0xd9);
    CHECK(!sys3(SYS_munmap, BASE, pages * PAGE, 0));
    CHECK(data[-1] == 0x6b && data[pages * PAGE] == 0xd9);
    CHECK(!sys3(SYS_munmap, BASE - PAGE, PAGE, 0));
    CHECK(!sys3(SYS_munmap, end, PAGE, 0));
    row(names[mode], readers, ns, before, after);
}

/* Cross-address-space check outside the measured intervals. Different
 * offsets at the same user VA must never exchange scratch-buffer data. */
static void independent_reader(unsigned off)
{
    long fd = sys6(SYS_openat, -100, (long)"/sample", 0, 0, 0, 0);
    CHECK(fd >= 0);
    for (unsigned j = 0; j < 3; ++j) {
        long at = BASE + 2*N*PAGE;
        CHECK(sys6(SYS_mmap, at, 2048*PAGE, 1, READ_PRIVATE, fd, off*PAGE) == at);
        volatile unsigned char *p = (void *)at;
        for (unsigned i = 0; i < 2048; ++i) {
            unsigned page = (i * 499) % 2048;
            unsigned char b = 1 + ((off + page) * 67u) % 251u;
            CHECK(p[page*PAGE] == b && p[page*PAGE + 4095] == (unsigned char)(b - 1));
        }
        CHECK(!sys3(SYS_munmap, at, 2048*PAGE, 0));
        off += 31;
    }
    CHECK(!sys3(SYS_close, fd, 0, 0));
}

static void independent_readers(void)
{
    long pid = sys3(SYS_clone, 17, 0, 0); /* fork, SIGCHLD */
    CHECK(pid >= 0);
    if (!pid) {
        /* A process fork gets no usable caps. Require the denial, then
         * exec so policy grants the second reader its own file access. */
        CHECK(sys6(SYS_openat, -100, (long)"/sample", 0, 0, 0, 0) == -1);
        const char *argv[] = { "/bin/vigil", "reader", 0 };
        sys3(SYS_execve, (long)argv[0], (long)argv, 0);
        sys3(SYS_exit, 99, 0, 0);
        for (;;) {}
    }
    independent_reader(1);
    int status = -1;
    long child = sys3(SYS_wait4, pid, (long)&status, 0);
    if (child != pid || status)
        row("child", pid, (unsigned long)child, (unsigned)status, 0);
    CHECK(child == pid && !status);
}

void test_main(unsigned long *stack)
{
    int secure;
    CHECK(static_elf_auxv(stack, &secure));
    if (stack[0] == 2) {
        independent_reader(4127);
        sys3(SYS_exit, 0, 0, 0);
        for (;;) {}
    }
    for (unsigned n = 1; n <= THREADS; n += THREADS - 1)
        for (enum pattern k = FORWARD; k <= ENDS; k++) run(k, n);

    /* Leave less than 16 MiB free using ordinary touched pages. Keep enough
     * for all demands, page tables, worker stacks and both reference policies. */
    unsigned long free = free_pages();
    CHECK(free > 4096 && free < 1024 * 1024);
    unsigned long size = (free - 3500) * PAGE;
    long a = sys6(SYS_mmap, 0, size, 3, ANON_RW, -1, 0);
    CHECK(a > 0);
    for (unsigned long i = 0; i < size; i += PAGE)
        ((volatile unsigned char *)a)[i] = 1;
    CHECK(free_pages() < 4096 && free_pages() > 2048);
    run(PRESSURE, 1);
    run(PRESSURE, THREADS);
    CHECK(!sys3(SYS_munmap, a, size, 0));

    /* Split the VMA before the first fault. The private replacement must
     * survive both adjacent reads, with the right-hand file offset intact. */
    map_file(N);
    unsigned mid = N / 2 + 5;
    long at = BASE + mid * PAGE;
    CHECK(sys6(SYS_mmap, at, PAGE, 3, ANON_RW | 0x10, -1, 0) == at);
    data[mid * PAGE] = 0x35;
    check(mid - 1); check(mid + 1);
    CHECK(data[mid * PAGE] == 0x35);
    CHECK(!sys3(SYS_munmap, BASE, N * PAGE, 0));
    independent_readers();
    row("PASS", 18, 0, 0, 0);
    sys3(SYS_exit, 0, 0, 0);
    for (;;) {}
}
