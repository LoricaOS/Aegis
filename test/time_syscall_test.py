#!/usr/bin/env python3
"""Exercise time syscalls with independently controlled clocks, wakes and copy faults."""

from c_source import ROOT, kernel_function, run_host_c


time = (ROOT / "kernel/syscall/sys_time.c").read_text()
time = "\n".join(line for line in time.splitlines() if not line.startswith("#include"))
program = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "kernel/cap/cap.h"
#include "kernel/include/aegis_errno.h"

typedef struct { cap_slot_t caps[CAP_TABLE_SIZE]; } aegis_process_t;
static aegis_process_t proc;
static aegis_process_t *current_proc(void) { return &proc; }
''' + kernel_function("kernel/cap/cap.c", "cap_check") + r'''
/* Use the actual wait queue, wake_pending path and shared wall clock.
 * Simulate a clock step either just before parking or while blocked. */
#define ARCH_H
#define AEGIS_SCHED_H
static inline unsigned long arch_irq_save(void) { return 0; }
static inline void arch_irq_restore(unsigned long flags) { (void)flags; }
static inline void arch_pause(void) { assert(0); }
void tlb_poll_incoming(void) { assert(0); } /* no contention on the test CPU */
#include "kernel/sched/waitq.h"
static spinlock_t sched_lock;
enum { TASK_RUNNING, TASK_BLOCKED, TASK_ZOMBIE };
enum { SCHED_POLICY_FAIR = 1, s_sched_policy = SCHED_POLICY_FAIR };
typedef struct aegis_task_t {
    uint64_t sleep_deadline;
    int state, on_cpu, wake_pending;
} aegis_task_t;
static aegis_task_t task;
static aegis_task_t *sched_current(void) { return &task; }
static void sched_block(void);
static void run_list_insert_locked(aegis_task_t *t) { assert(t == &task); }
''' + kernel_function("kernel/sched/sched.c", "sched_wake_locked") + r'''
#include "kernel/sched/waitq.c"
static uint64_t ticks, mono, elapsed;
static uint64_t step_before_park, step_while_blocked;
static int pending, interrupt_on_wake, blocks;
static int signal_check_pending(void) { return pending; }
static uint64_t arch_clock_mono_ns(void) { return mono; }
#include "kernel/core/wall_clock.c"
static uint64_t arch_get_ticks(void) {
    if (step_before_park) {
        arch_clock_settime(step_before_park, 0);
        step_before_park = 0;
        assert(task.wake_pending);
    }
    return ticks;
}
static void sched_block(void) {
    assert(++blocks < 20 && task.sleep_deadline > ticks);
    if (task.wake_pending) {
        task.wake_pending = 0;
        return;
    }
    if (step_while_blocked) {
        task.state = TASK_BLOCKED;
        arch_clock_settime(step_while_blocked, 0);
        step_while_blocked = 0;
        if (task.state == TASK_RUNNING) {
            assert(task.wake_pending);
            task.wake_pending = 0;
            return;                     /* clock wake, no ticks elapsed */
        }
        task.state = TASK_RUNNING;       /* unrelated sleep: timer wins */
    }
    mono += elapsed;
    if (interrupt_on_wake) {
        pending = 1;                     /* signal leaves deadline armed */
    } else {
        ticks = task.sleep_deadline;     /* timer may run ahead of mono */
        task.sleep_deadline = 0;
    }
}

/* Retain the kernel's checked copy macros. Inject both permission failures
 * and faults after the range check has succeeded. */
static int64_t req[2], rem[2];
#define REQ ((uintptr_t)req)
#define REM ((uintptr_t)rem)
static int writable = 1;
static uint64_t in_fault, out_fault;
static int user_ptr_readable(uint64_t addr, uint64_t n) {
    return addr == REQ && n == sizeof(req);
}
static int user_ptr_writable(uint64_t addr, uint64_t n) {
    return writable && (addr == REQ || addr == REM) &&
           (n == sizeof(rem) || n == sizeof(rem[0]));
}
static uint64_t copy_from_user(void *dst, const void *src, uint64_t n) {
    memcpy(dst, src, n - in_fault);
    return in_fault;
}
static uint64_t copy_to_user(void *dst, const void *src, uint64_t n) {
    assert(!task.sleep_deadline && !g_realtime_waitq.head);
    memcpy(dst, src, n - out_fault);
    return out_fault;
}
#define UACCESS_H
#define SYSCALL_UTIL_H
#include "kernel/mm/uaccess_user.h"
''' + time + r'''
int main(void)
{
    arch_clock_settime(1234, 0);
    mono = 900000007;
    rem[0] = rem[1] = -1;
    assert(sys_gettimeofday(REM, 0) == 0 && rem[0] == 1234 && rem[1] == 900000);
    rem[0] = -1;
    assert(sys_time(0) == 1234 && rem[0] == -1);
    assert(sys_time(REM) == 1234 && rem[0] == 1234 && rem[1] == 900000);
    assert(sys_time(1) == SYS_ERR(EFAULT));
    assert(sys_gettimeofday(0, 0) == 0);
    assert(sys_gettimeofday(1, 0) == SYS_ERR(EFAULT));
    assert(sys_gettimeofday(0, 1) == SYS_ERR(EFAULT));
    rem[0] = rem[1] = -1;

    /* Invalid pointers, timespec fields, flags, clock IDs and arithmetic. */
    assert(sys_nanosleep(0, 0) == SYS_ERR(EFAULT));
    in_fault = 1;
    assert(sys_clock_nanosleep(1, 0, REQ, 0) == SYS_ERR(EFAULT));
    in_fault = 0;
    assert(sys_clock_nanosleep(2, 0, REQ, 0) == SYS_ERR(EINVAL));
    assert(sys_clock_nanosleep(1, 2, REQ, 0) == SYS_ERR(EINVAL));
    assert(sys_clock_nanosleep(1, 3, REQ, 0) == SYS_ERR(EINVAL));
    req[0] = -1;
    assert(sys_nanosleep(REQ, 0) == SYS_ERR(EINVAL));
    req[0] = 0;
    req[1] = -1;
    assert(sys_nanosleep(REQ, 0) == SYS_ERR(EINVAL));
    req[1] = 1000000000;
    assert(sys_nanosleep(REQ, 0) == SYS_ERR(EINVAL));
    req[0] = INT64_MAX;
    req[1] = 0;
    assert(sys_nanosleep(REQ, 0) == SYS_ERR(EINVAL));
    req[0] = UINT64_MAX / 1000000000;
    req[1] = UINT64_MAX % 1000000000 + 1;
    assert(sys_clock_nanosleep(1, 1, REQ, 0) == SYS_ERR(EINVAL));
    req[1]--;       /* valid duration, overflows when added to start */
    assert(sys_nanosleep(REQ, 0) == SYS_ERR(EINVAL));
    req[0] = 0;
    req[1] = 1;
    ticks = UINT64_MAX;
    assert(sys_nanosleep(REQ, 0) == SYS_ERR(EINVAL));
    ticks = 0;
    assert(!blocks && !task.sleep_deadline);

    /* A 15 ms request cannot complete after a 10 ms timer wake. */
    req[1] = 15000000;
    elapsed = 10000000;
    assert(sys_nanosleep(REQ, REM) == 0);
    assert(blocks == 2 && !task.sleep_deadline && rem[0] == -1 && rem[1] == -1);

    /* Relative sleep crosses a second. Remainder uses the precise clock. */
    interrupt_on_wake = 1;
    elapsed = 120000007;
    req[0] = 2;
    req[1] = 100000000;
    assert(sys_nanosleep(REQ, REM) == SYS_ERR(EINTR));
    assert(blocks == 3 && !task.sleep_deadline && rem[0] == 1 && rem[1] == 979999993);
    pending = 0;
    assert(sys_clock_nanosleep(0, 0, REQ, REQ) == SYS_ERR(EINTR));
    assert(req[0] == 1 && req[1] == 979999993 && !task.sleep_deadline);
    req[0] = 0;
    req[1] = 1;
    assert(sys_nanosleep(REQ, REM) == SYS_ERR(EINTR));
    assert(blocks == 4 && rem[0] == 0 && rem[1] == 1);
    assert(sys_nanosleep(REQ, 0) == SYS_ERR(EINTR));
    writable = 0;
    assert(sys_nanosleep(REQ, REM) == SYS_ERR(EFAULT));
    writable = 1;
    req[0] = 1;
    out_fault = 1;
    pending = 0;
    assert(sys_clock_nanosleep(1, 0, REQ, REM) == SYS_ERR(EFAULT));
    assert(blocks == 5 && !task.sleep_deadline);
    out_fault = 0;

    /* Absolute sleeps ignore rem. Expiry wins over a simultaneous signal. */
    req[0] = 2;
    req[1] = 0;
    assert(sys_clock_nanosleep(6, 1, REQ, 1) == SYS_ERR(EINTR));
    assert(sys_clock_nanosleep(0, 1, REQ, 1) == 0);
    req[0] = 0;
    assert(sys_nanosleep(REQ, 1) == 0 && blocks == 5);
    pending = 0;
    req[0] = 1234 + mono / 1000000000;
    req[1] = mono % 1000000000 + 1;
    elapsed = 1;
    assert(sys_clock_nanosleep(5, 1, REQ, 1) == 0);
    assert(blocks == 6 && !task.sleep_deadline);

    assert(sys_clock_gettime(2, REM) == SYS_ERR(EINVAL));
    assert(sys_clock_gettime(6, REM) == 0);
    assert((uint64_t)rem[0] == mono / 1000000000 && (uint64_t)rem[1] == mono % 1000000000);
    assert(sys_clock_gettime(5, REM) == 0);
    assert(rem[0] == req[0] && rem[1] == req[1]);
    writable = 0;
    assert(sys_clock_gettime(1, REM) == SYS_ERR(EFAULT));
    writable = 1;
    out_fault = 8;
    assert(sys_clock_gettime(0, REM) == SYS_ERR(EFAULT));

    /* Denial must precede user access. A partial request cannot set time. */
    assert(sys_clock_settime(0, 0) == SYS_ERR(EPERM));
    proc.caps[0] = (cap_slot_t){ CAP_KIND_TIME, CAP_RIGHTS_WRITE };
    assert(sys_clock_settime(1, REQ) == SYS_ERR(EINVAL));
    req[0] = 4040;
    req[1] = -1;
    assert(sys_clock_settime(0, REQ) == SYS_ERR(EINVAL));
    req[1] = 0;
    in_fault = 1;
    assert(sys_clock_settime(0, REQ) == SYS_ERR(EFAULT));
    in_fault = out_fault = 0;
    assert(sys_clock_gettime(0, REM) == 0);
    assert(rem[0] == 1234 + (int64_t)(mono / NS_PER_SEC) && rem[1] == (int64_t)(mono % NS_PER_SEC));
    assert(sys_clock_settime(0, REQ) == 0);
    assert(sys_clock_gettime(0, REM) == 0 && rem[0] == 4040 && rem[1] == 0);

    /* One year of hourly corrections at changing subsecond phases.
     * Cross a second after every sample without changing monotonic time. */
    for (int h = 0; h < 365 * 24; h++) {
        mono += 3600 * NS_PER_SEC + 137;
        uint64_t before = mono;
        req[0] = 1700000000 + h * 3600;
        req[1] = 999999999 - h;
        assert(sys_clock_settime(0, REQ) == 0 && mono == before);
        assert(sys_clock_gettime(0, REM) == 0 && rem[0] == req[0] && rem[1] == req[1]);
        mono += h + 7;
        assert(sys_clock_gettime(5, REM) == 0 && rem[0] == req[0] + 1 && rem[1] == 6);
    }

    /* A forward step past the target must not wait for the old deadline.
     * Check the pre-park race and an already-blocked coarse-clock waiter. */
    ticks = mono = 0;
    blocks = interrupt_on_wake = pending = 0;
    arch_clock_settime(4000, 0);
    req[0] = 4060;
    req[1] = 0;
    step_before_park = 4100;
    assert(sys_clock_nanosleep(0, 1, REQ, 1) == 0);
    assert(blocks == 1 && !ticks && !task.sleep_deadline && !g_realtime_waitq.head);
    req[0] = 4160;
    step_while_blocked = 4200;
    assert(sys_clock_nanosleep(5, 1, REQ, 1) == 0);
    assert(blocks == 2 && !ticks && !task.sleep_deadline && !g_realtime_waitq.head);

    /* A partial advance shortens the next park. A backward step extends it. */
    req[0] = 4260;
    step_while_blocked = 4250;
    elapsed = 10 * NS_PER_SEC;
    assert(sys_clock_nanosleep(0, 1, REQ, 1) == 0);
    assert(blocks == 4 && ticks == 1000 && !g_realtime_waitq.head);
    req[0] = 4270;
    step_while_blocked = 4250;
    elapsed = 20 * NS_PER_SEC;
    assert(sys_clock_nanosleep(0, 1, REQ, 1) == 0);
    assert(blocks == 6 && ticks == 3000 && !g_realtime_waitq.head);

    /* Clock steps do not wake relative realtime or absolute monotonic waits. */
    req[0] = 5;
    elapsed = 5 * NS_PER_SEC;
    step_while_blocked = 8000;
    assert(sys_clock_nanosleep(0, 0, REQ, 0) == 0);
    assert(blocks == 7 && ticks == 3500 && !g_realtime_waitq.head);
    req[0] = 40;
    step_while_blocked = 100;
    assert(sys_clock_nanosleep(1, 1, REQ, 0) == 0);
    assert(blocks == 8 && ticks == 4000 && !g_realtime_waitq.head);

    /* Every exit unlinks the stack entry, even without a timer wake. */
    req[0] = 200;
    interrupt_on_wake = 1;
    assert(sys_clock_nanosleep(0, 1, REQ, 1) == SYS_ERR(EINTR));
    assert(!task.sleep_deadline && !g_realtime_waitq.head);
    pending = 0;
    ticks = UINT64_MAX;
    assert(sys_clock_nanosleep(0, 1, REQ, 1) == SYS_ERR(EINVAL));
    assert(!g_realtime_waitq.head);
    arch_clock_settime(INT64_MAX, 0);
    assert(sys_clock_nanosleep(0, 1, REQ, 1) == 0 && !g_realtime_waitq.head);
    return 0;
}
'''

run_host_c(program, "-I", ROOT, "-I", ROOT / "kernel/core", "-I", ROOT / "kernel/sched",
           "-I", ROOT / "kernel/arch/x86_64", "-O2")
print("Time syscalls and 8,760 hourly clock corrections: ok")
