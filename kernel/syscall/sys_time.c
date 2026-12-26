/* sys_time.c — nanosleep and wall/monotonic clock syscalls */
#include "sys_impl.h"
#include "sched.h"
#include "waitq.h"
#include "proc.h"
#include "arch.h"

#define TIMER_ABSTIME 1
#define NS_PER_SEC    1000000000ULL
#define NS_PER_TICK   10000000ULL   /* 100 Hz on both architectures */

typedef struct {
    int64_t tv_sec;
    int64_t tv_nsec;
} k_timespec_t;

static int
timespec_valid(k_timespec_t ts)
{
    return ts.tv_sec >= 0 && (uint64_t)ts.tv_nsec < NS_PER_SEC;
}

static k_timespec_t
timespec_from_ns(uint64_t ns)
{
    return (k_timespec_t){ ns / NS_PER_SEC, ns % NS_PER_SEC };
}

/* CLOCK_REALTIME_COARSE (5) and CLOCK_MONOTONIC_COARSE (6) are aliases
 * of the corresponding base clocks for both clock_gettime and sleep. */
uint64_t
sys_clock_nanosleep(uint64_t clk_id, uint64_t flags, uint64_t req_uptr, uint64_t rem_uptr)
{
    int is_realtime  = (clk_id == 0 || clk_id == 5);
    int is_monotonic = (clk_id == 1 || clk_id == 6);
    if (!is_realtime && !is_monotonic) return SYS_ERR(EINVAL);
    if (flags != 0 && flags != TIMER_ABSTIME) return SYS_ERR(EINVAL);

    k_timespec_t req;
    COPY_FROM_USER(&req, req_uptr);
    if (!timespec_valid(req) ||
        (uint64_t)req.tv_sec > (UINT64_MAX - req.tv_nsec) / NS_PER_SEC)
        return SYS_ERR(EINVAL);
    uint64_t target = (uint64_t)req.tv_sec * NS_PER_SEC + req.tv_nsec;

    /* Relative sleeps always measure elapsed time, even on CLOCK_REALTIME. */
    if (!flags) {
        uint64_t start = arch_clock_mono_ns();
        if (target > UINT64_MAX - start) return SYS_ERR(EINVAL);
        target += start;
    }

    aegis_task_t *cur = sched_current();
    /* Register before sampling wall time. A step between that sample and
     * sched_block sets wake_pending, so we cannot park on a stale deadline. */
    int wall = flags == TIMER_ABSTIME && is_realtime;
    waitq_entry_t waiter = { .task = cur };
    if (wall) waitq_add(&g_realtime_waitq, &waiter);
    uint64_t result = 0, left = 0;
    for (;;) {
        uint64_t now;
        if (wall) {
            uint64_t sec, nsec;
            arch_clock_gettime(&sec, &nsec);
            /* A wall time beyond the ns range exceeds every valid target. */
            if (sec > (UINT64_MAX - nsec) / NS_PER_SEC) break;
            now = sec * NS_PER_SEC + nsec;
        } else {
            now = arch_clock_mono_ns();
        }
        if (now >= target) break;

        left = target - now;
        if (signal_check_pending()) {
            result = SYS_ERR(EINTR);
            break;
        }

        /* Ticks only schedule the next check. Early wakes and tick catch-up
         * can both leave time on the clock, even when sched_tick cleared
         * sleep_deadline. A signal wake can leave it armed, so clear it
         * before any return (including a fault copying the remainder). */
        uint64_t ticks = left / NS_PER_TICK;
        if (!ticks) ticks = 1;
        uint64_t base = arch_get_ticks();
        if (ticks > UINT64_MAX - base) {
            result = SYS_ERR(EINVAL);
            break;
        }
        cur->sleep_deadline = base + ticks;
        sched_block();
        cur->sleep_deadline = 0;
    }
    if (wall) waitq_remove(&g_realtime_waitq, &waiter);
    if (result == SYS_ERR(EINTR) && !flags && rem_uptr) {
        k_timespec_t rem = timespec_from_ns(left);
        COPY_TO_USER(rem_uptr, &rem);
    }
    return result;
}

uint64_t
sys_nanosleep(uint64_t req_uptr, uint64_t rem_uptr)
{
    return sys_clock_nanosleep(1, 0, req_uptr, rem_uptr);
}

uint64_t
sys_time(uint64_t seconds_uptr)
{
    /* x86-64 glibc uses time(2) directly when no vDSO is available. */
    uint64_t sec, nsec;
    arch_clock_gettime(&sec, &nsec);
    if (seconds_uptr)
        COPY_TO_USER(seconds_uptr, &sec);
    return sec;
}

uint64_t
sys_gettimeofday(uint64_t tv_uptr, uint64_t tz_uptr)
{
    /* Without a vDSO glibc uses the kernel's timeval interface directly. */
    if (tv_uptr) {
        uint64_t sec, nsec;
        arch_clock_gettime(&sec, &nsec);
        struct { int64_t sec, usec; } tv = { (int64_t)sec, (int64_t)(nsec / 1000) };
        COPY_TO_USER(tv_uptr, &tv);
    }
    if (tz_uptr) {
        /* System clock is UTC. Local time zone handling is in userland. */
        struct { int32_t minuteswest, dsttime; } tz = { 0, 0 };
        COPY_TO_USER(tz_uptr, &tz);
    }
    return 0;
}

uint64_t
sys_clock_gettime(uint64_t clk_id, uint64_t timespec_uptr)
{
    k_timespec_t ts;
    if (clk_id == 0 || clk_id == 5) {
        uint64_t sec, nsec;
        arch_clock_gettime(&sec, &nsec);
        ts = (k_timespec_t){ (int64_t)sec, (int64_t)nsec };
    } else if (clk_id == 1 || clk_id == 6) {
        ts = timespec_from_ns(arch_clock_mono_ns());
    } else {
        return SYS_ERR(EINVAL);
    }
    COPY_TO_USER(timespec_uptr, &ts);
    return 0;
}

uint64_t
sys_clock_settime(uint64_t clk_id, uint64_t timespec_uptr)
{
    aegis_process_t *proc = current_proc();
    if (cap_check(proc->caps, CAP_TABLE_SIZE,
                  CAP_KIND_TIME, CAP_RIGHTS_WRITE) != 0)
        return SYS_ERR(EPERM);
    if (clk_id != 0) return SYS_ERR(EINVAL); /* CLOCK_REALTIME only */

    k_timespec_t ts;
    COPY_FROM_USER(&ts, timespec_uptr);
    if (!timespec_valid(ts)) return SYS_ERR(EINVAL);
    arch_clock_settime((uint64_t)ts.tv_sec, (uint64_t)ts.tv_nsec);
    return 0;
}
