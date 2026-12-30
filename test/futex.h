/* Run in a separate thread group so a failed count can unwind all sleepers. */
#ifndef AEGIS_TEST_FUTEX_H
#define AEGIS_TEST_FUTEX_H

enum {
    WAIT_PRIVATE = 128, WAKE_PRIVATE = 129,
    REQUEUE_PRIVATE = 131, CMP_REQUEUE_PRIVATE = 132,
    WAIT_BITS = 9, WAKE_BITS = 10, REALTIME = 256
};
static unsigned futex_entry = 0x76543210, futex_src = 0x12345678, futex_dst;
static unsigned futex_done;

static int futex_completed(unsigned count)
{
    for (int i = 0; i < 100000; i++) {
        unsigned n = __atomic_load_n(&futex_done, __ATOMIC_ACQUIRE);
        if (n >= count) return n == count;
        sys3(SYS_sched_yield, 0, 0, 0);
    }
    return 0;
}

static int futex_threads(void)
{
    long src = (long)&futex_src, dst = (long)&futex_dst;
    if (sys6(SYS_futex, src, WAIT_PRIVATE, 0, 0, 0, 0) != -11) return 1;
    long zero[2] = {0,0}, delay[2] = {0,1000000};
    if (sys6(SYS_futex, src, WAIT_BITS, futex_src, (long)zero, 0, 0) != -22 ||
        sys6(SYS_futex, src, WAKE_BITS, 1, 0, 0, 0) != -22 ||
        sys6(SYS_futex, src, WAIT_BITS, 0, (long)zero, 0, 1) != -11 ||
        sys6(SYS_futex, src, WAIT_BITS, futex_src, (long)zero, 0, 1) != -110 ||
        sys6(SYS_futex, src, WAIT_BITS|REALTIME, futex_src, (long)zero, 0, -1) != -110 ||
        sys6(SYS_futex, src, WAIT_PRIVATE, futex_src, (long)delay, 0, 0) != -110)
        return 14;
    long stack = sys6(SYS_mmap, 0, 4 * 65536, PROT_RW, MAP_ANON_PRIV, -1, 0);
    if (stack <= 0) return 2;
    for (int i = 1; i <= 4; i++) {
        long t = k_clone(0x100 | 0x200 | 0x400 | 0x800 | 0x10000,
                         stack + i * 65536 - 4096, 0, 0, 0);
        if (t < 0) return 3;
        if (!t) {
            /* Fresh stack. Use only globals until thread exit. */
            long ret = sys6(SYS_futex, (long)&futex_entry, WAIT_BITS|REALTIME,
                            0x76543210, 0, 0, 2);
            if (ret) sys3(SYS_exit_group, 4, 0, 0);
            __atomic_fetch_add(&futex_done, 1, __ATOMIC_RELEASE);
            sys3(SYS_exit, 0, 0, 0);
            for (;;) { }
        }
    }

    /* Count actual registrations. A flag set before WAIT could still race
     * the first wake on another CPU. No sleeps or task ordering required. */
    long ready = 0;
    for (int i = 0; ready < 4 && i < 100000; i++) {
        long n = sys6(SYS_futex, (long)&futex_entry, REQUEUE_PRIVATE, 0, 4, src, 0);
        if (n < 0) return 5;
        ready += n;
        if (ready < 4) sys3(SYS_sched_yield, 0, 0, 0);
    }
    if (ready != 4 || !futex_completed(0)) return 6;
    if (sys6(SYS_futex, src, WAKE_BITS, 4, 0, 0, 1) != 0) return 15;
    if (sys6(SYS_futex, src, CMP_REQUEUE_PRIVATE, 1, 2, dst, 0) != -11) return 7;
    if (sys6(SYS_futex, src, REQUEUE_PRIVATE, -1, 0, dst, 0) != -22 ||
        sys6(SYS_futex, src, CMP_REQUEUE_PRIVATE, 0, -1, dst, futex_src) != -22)
        return 8;
    if (sys3(SYS_futex, src, WAKE_PRIVATE, 0) ||
        sys3(SYS_futex, dst, WAKE_PRIVATE, 4)) return 9;
    if (sys6(SYS_futex, src, CMP_REQUEUE_PRIVATE, 1, 2, dst, futex_src) != 3 ||
        !futex_completed(1)) return 10;
    if (sys6(SYS_futex, src, WAKE_BITS, 4, 0, 0, 2) != 1 || !futex_completed(2)) return 11;
    if (sys3(SYS_futex, dst, WAKE_PRIVATE, 4) != 2 || !futex_completed(4)) return 12;
    return sys3(SYS_futex, dst, WAKE_PRIVATE, 4) != 0 ? 13 : 0;
}
#endif
