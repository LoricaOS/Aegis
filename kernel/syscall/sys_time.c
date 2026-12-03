/* sys_time.c — Time-related syscalls: nanosleep, clock_gettime, clock_settime */
#include "sys_impl.h"
#include "sched.h"
#include "proc.h"
#include "arch.h"

/* Both APIs use elapsed monotonic time, not a rounded tick count. A tick
 * can be imminent at entry or delayed by a critical section. Keep the
 * existing interruptible/return ABI while sharing the deadline rule. */
static uint64_t
sleep_until(uint64_t target)
{
    aegis_task_t *cur = sched_current();
    uint64_t now;
    while ((now = arch_clock_mono_ns()) < target) {
        if (signal_check_pending()) break;
        uint64_t ticks = (target - now) / 10000000ULL;
        if (!ticks) ticks = 1;
        cur->sleep_deadline = arch_get_ticks() + ticks;
        sched_block();
    }
    cur->sleep_deadline = 0;
    return 0;
}

/*
 * sys_nanosleep — syscall 35
 * arg1 = user pointer to struct timespec { int64_t tv_sec; int64_t tv_nsec; }
 * arg2 = user pointer to remainder (NULL allowed; not populated)
 *
 * Sets sleep_deadline in the task struct and calls sched_block().
 * sched_tick auto-wakes the task when the deadline passes.
 * This properly removes the task from scheduling, unlike the old
 * sti;hlt;cli busy-wait which kept the task RUNNING and stole 50%
 * of CPU from other tasks.
 */
uint64_t
sys_nanosleep(uint64_t arg1, uint64_t arg2)
{
    (void)arg2;
    struct { int64_t tv_sec; int64_t tv_nsec; } ts;
    COPY_FROM_USER(&ts, arg1);

    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000)
        return SYS_ERR(EINVAL);

    if ((uint64_t)ts.tv_sec > (UINT64_MAX - (uint64_t)ts.tv_nsec) / 1000000000ULL)
        return SYS_ERR(EINVAL);
    uint64_t duration = (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
    uint64_t now = arch_clock_mono_ns();
    if (duration > UINT64_MAX - now) return SYS_ERR(EINVAL);
    return sleep_until(now + duration);
}

/*
 * sys_clock_nanosleep — syscall 230
 * arg1 = clk_id, arg2 = flags, arg3 = user *req timespec, arg4 = *rem (ignored)
 *
 * Was aliased to nanosleep(req) on arm64, silently discarding clk_id AND flags —
 * so TIMER_ABSTIME (an absolute deadline) became a relative sleep of the whole
 * deadline's magnitude (e.g. pthread_cond_timedwait against an absolute
 * CLOCK_MONOTONIC time slept for ~that many seconds from now). This honors both:
 * TIMER_ABSTIME converts the absolute target in the clk_id domain to a relative
 * sleep; a deadline already in the past returns immediately.
 */
#define TIMER_ABSTIME 1
uint64_t
sys_clock_nanosleep(uint64_t clk_id, uint64_t flags, uint64_t req_uptr, uint64_t rem_uptr)
{
    (void)rem_uptr;
    int is_realtime  = (clk_id == 0 || clk_id == 5);
    int is_monotonic = (clk_id == 1 || clk_id == 6);
    if (!is_realtime && !is_monotonic) return SYS_ERR(EINVAL);

    struct { int64_t tv_sec; int64_t tv_nsec; } req;
    COPY_FROM_USER(&req, req_uptr);
    if (req.tv_sec < 0 || req.tv_nsec < 0 || req.tv_nsec >= 1000000000)
        return SYS_ERR(EINVAL);
    if ((uint64_t)req.tv_sec > (UINT64_MAX - (uint64_t)req.tv_nsec) / 1000000000ULL)
        return SYS_ERR(EINVAL);
    uint64_t req_ns = (uint64_t)req.tv_sec * 1000000000ULL + (uint64_t)req.tv_nsec;

    /* Resolve an absolute target in the MONOTONIC ns domain, and drive the sleep
     * off arch_clock_mono_ns() — the same source clock_gettime reports — rather
     * than the 10 ms tick counter. The two can drift (QEMU TCG delivers timer
     * catch-up ticks, so s_ticks races ahead of the monotonic counter), and a
     * tick-quantized sleep would then end early relative to the caller's clock.
     * Ticks are used only to schedule periodic wakeups; the monotonic clock is
     * the authoritative deadline, so ABSTIME is honored precisely. */
    uint64_t mono_now = arch_clock_mono_ns();
    uint64_t target_mono;
    if (flags & TIMER_ABSTIME) {
        if (is_monotonic) {
            target_mono = req_ns;
        } else {
            uint64_t s, n; arch_clock_gettime(&s, &n);
            uint64_t rt_now = s * 1000000000ULL + n;
            if (req_ns <= rt_now) return 0;                 /* deadline passed */
            if (req_ns - rt_now > UINT64_MAX - mono_now) return SYS_ERR(EINVAL);
            target_mono = mono_now + (req_ns - rt_now);     /* realtime → mono */
        }
    } else {
        if (req_ns > UINT64_MAX - mono_now) return SYS_ERR(EINVAL);
        target_mono = mono_now + req_ns;                    /* relative */
    }
    if (mono_now >= target_mono) return 0;

    return sleep_until(target_mono);
}

/*
 * sys_clock_gettime — syscall 228
 *
 * arg1 = clk_id  (CLOCK_REALTIME=0, CLOCK_MONOTONIC=1)
 * arg2 = user pointer to struct timespec { int64_t tv_sec; int64_t tv_nsec; }
 *
 * CLOCK_REALTIME returns wall-clock time (epoch_offset + ticks/100).
 * CLOCK_MONOTONIC returns raw PIT ticks (no epoch offset).
 * Returns 0 on success, negative errno on failure.
 */
uint64_t
sys_clock_gettime(uint64_t clk_id, uint64_t timespec_uptr)
{
    /* Accept the _COARSE variants as aliases of their base clocks: 5 =
     * CLOCK_REALTIME_COARSE → CLOCK_REALTIME, 6 = CLOCK_MONOTONIC_COARSE →
     * CLOCK_MONOTONIC. They are just lower-resolution forms, and Aegis's clock
     * is already coarse (100 Hz). musl/glibc event loops use the COARSE clocks
     * (e.g. Ladybird's Core::EventLoop via AK MonotonicTime::now_coarse); EINVAL
     * here froze every timer because the monotonic clock never advanced. */
    int is_realtime  = (clk_id == 0 || clk_id == 5);
    int is_monotonic = (clk_id == 1 || clk_id == 6);
    if (!is_realtime && !is_monotonic) return SYS_ERR(EINVAL);
    if (!user_ptr_valid(timespec_uptr, 16)) return SYS_ERR(EFAULT);

    int64_t tv_sec, tv_nsec;
    if (is_realtime) {
        /* CLOCK_REALTIME — wall clock set by NTP */
        uint64_t sec, nsec;
        arch_clock_gettime(&sec, &nsec);
        tv_sec  = (int64_t)sec;
        tv_nsec = (int64_t)nsec;
    } else {
        /* CLOCK_MONOTONIC — ns resolution (TSC/CNTVCT-derived), no epoch
         * offset. Was 10 ms tick-quantized, which made musl mkstemp derive
         * IDENTICAL temp names in same-tick processes (parallel-build killer). */
        uint64_t ns = arch_clock_mono_ns();
        tv_sec  = (int64_t)(ns / 1000000000ULL);
        tv_nsec = (int64_t)(ns % 1000000000ULL);
    }
    copy_to_user((void *)(uintptr_t)timespec_uptr,       &tv_sec,  8);
    copy_to_user((void *)(uintptr_t)(timespec_uptr + 8), &tv_nsec, 8);
    return 0;
}

/*
 * sys_clock_settime — syscall 227
 *
 * arg1 = clk_id (CLOCK_REALTIME=0 only)
 * arg2 = user pointer to struct timespec { int64_t tv_sec; int64_t tv_nsec; }
 *
 * Sets the wall clock epoch offset so that subsequent clock_gettime(CLOCK_REALTIME)
 * returns real Unix time. Called by the chronos NTP daemon.
 * Returns 0 on success, negative errno on failure.
 */
uint64_t
sys_clock_settime(uint64_t clk_id, uint64_t timespec_uptr)
{
    aegis_process_t *proc = current_proc();
    if (cap_check(proc->caps, CAP_TABLE_SIZE,
                  CAP_KIND_TIME, CAP_RIGHTS_WRITE) != 0)
        return SYS_ERR(EPERM);
    if (clk_id != 0) return SYS_ERR(EINVAL); /* EINVAL: only CLOCK_REALTIME */
    if (!user_ptr_valid(timespec_uptr, 16)) return SYS_ERR(EFAULT);

    uint64_t sec;
    copy_from_user(&sec, (const void *)(uintptr_t)timespec_uptr, 8);
    arch_clock_settime(sec);
    return 0;
}
