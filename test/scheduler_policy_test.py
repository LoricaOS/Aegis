#!/usr/bin/env python3
"""Exercise fair scheduler accounting and guard boot policy and SMP wiring."""

from c_source import ROOT, function, run_host_c

sched = (ROOT / "kernel/sched/sched.c").read_text()
header = (ROOT / "kernel/sched/sched.h").read_text()
arm_timer = (ROOT / "kernel/arch/arm64/timer.c").read_text()
identity = (ROOT / "kernel/syscall/sys_identity.c").read_text()

assert "static enum sched_policy_id s_sched_policy = SCHED_POLICY_FAIR" in sched
assert 'cmdline_has(arch_get_cmdline(), "sched=rr")' in sched
wake = function(sched, "sched_wake_locked")
assert "was_running &&" in wake and "task->on_cpu >= 0" in wake
assert "if (cpu == 0)" in arm_timer
assert "if (g_ap_sched_enabled)" in identity
assert "g_ap_online[cpu] && g_percpu[cpu].idle_task" in identity

program = r'''
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include "kernel/arch/x86_64/xstate.h"
#undef __aarch64__
#ifndef __x86_64__
#define __x86_64__ 1
#endif
#define MAX_CPUS 2
#define panic_halt(msg) abort()
static uint64_t now_ns;
static uint64_t arch_clock_mono_ns(void) { return now_ns; }
static struct { unsigned cpu_id; } fake_cpu;
#define percpu_self() (&fake_cpu)
#define fair_cpu_online(id) ((id) < MAX_CPUS)
#define this_cpu_idle() NULL
'''
# Use the kernel's task, queue and CPU list declarations without the arch helpers.
for source, first, last in ((header, "#define TASK_RUNNING", "} aegis_task_t;"),
                            (sched, "enum sched_policy_id {", "s_sched_cpu_count;")):
    start = source.index(first)
    program += source[start:source.index(last, start) + len(last)] + "\n"
program += r'''
static aegis_task_t s_run_sentinel;
static struct { aegis_task_t *current_task; } g_percpu[MAX_CPUS];
typedef struct { aegis_task_t task; uint32_t tgid; } aegis_process_t;
static unsigned kicks;
static void arch_wake_idle_cpu(unsigned cpu) {
    assert(cpu == 1 && s_fair_rq[cpu].nr_queued == 1);
    kicks++;
}
#define vfork_is_frozen(tgid) 0
'''
program += function(sched, "task_pickable")
begin = sched.index(function(sched, "fair_cpu_load"))
end = sched.index(function(sched, "sched_policy_name"))
program += sched[begin:end]
program += function(sched, "sched_take_locked")

program += r'''
static void check_parallel_wake(void) {
    s_sched_cpu_count = 2;
    s_sched_cpu_ids[1] = 1;
    fake_cpu.cpu_id = 0;
    s_fair_rq[0] = s_fair_rq[1] = (fair_runq_t){0};
    aegis_process_t owner = {.tgid = 20, .task = {.is_user = 1, .on_cpu = 0}};
    aegis_process_t next = {.tgid = 21, .task = {.is_user = 1, .on_cpu = -1}};
    g_percpu[0].current_task = &owner.task;
    /* A serial fork stays local even if CPU 1 is idle. */
    fair_enqueue_locked(&next.task);
    assert(next.task.sched_rq_cpu == 0 && !kicks);
    fair_remove_locked(&next.task);
    /* An already running sibling cannot migrate on a premature wake. */
    next.tgid = owner.tgid;
    next.task.on_cpu = 0;
    fair_enqueue_locked(&next.task);
    assert(next.task.sched_rq_cpu == 0 && !kicks);
    fair_remove_locked(&next.task);
    next.task.on_cpu = -1;
    fair_enqueue_locked(&next.task);
    assert(next.task.sched_rq_cpu == 1 && kicks == 1);
    fair_enqueue_locked(&next.task);
    assert(kicks == 1 && s_fair_rq[1].nr_queued == 1);
    fake_cpu.cpu_id = 1;
    assert(fair_pick_next_locked(NULL) == &next.task);
    g_percpu[0].current_task = NULL;
}

static void check_migration(void) {
    /* CPU 0 has run a serial job all day. CPU 1 was mostly idle. */
    const uint64_t day = 86400ULL * 1000000000;
    const uint64_t slice = 1000000;
    s_sched_cpu_count = 2;
    s_sched_cpu_ids[1] = 1;
    s_fair_rq[0] = (fair_runq_t){.min_vruntime = day};
    s_fair_rq[1] = (fair_runq_t){.min_vruntime = slice};
    aegis_task_t peers[6] = {0};
    for (int i = 0; i < 6; i++) {
        peers[i].on_cpu = -1;
        peers[i].last_cpu = i < 4 ? 0 : 1;
        fair_insert_cpu_locked(&peers[i], peers[i].last_cpu);
    }

    /* Load balancing sends a waking worker to CPU 1. It owes half a
     * slice and should run after each local peer gets one turn. */
    aegis_task_t worker = {.on_cpu = -1, .last_cpu = 0,
                           .sched_vruntime = day + slice / 2};
    fair_enqueue_locked(&worker);
    assert(worker.sched_rq_cpu == 1);
    /* Stops before dispatch and repeated migrations must neither erase
     * that half-slice nor charge it again on each trip. */
    for (int i = 0; i < 1024; i++) {
        fair_remove_locked(&worker);
        fair_insert_cpu_locked(&worker, 0);
        assert(worker.sched_vruntime == day + slice / 2);
        fair_remove_locked(&worker);
        fair_enqueue_locked(&worker);
    }
    fake_cpu.cpu_id = 1;
    for (int i = 4; i < 6; i++) {
        aegis_task_t *t = fair_pick_next_locked(NULL);
        assert(t == &peers[i]);
        t->on_cpu = 1;
        now_ns += slice;
        fair_put_prev_locked(t);
        t->on_cpu = -1;
    }
    assert(fair_pick_next_locked(NULL) == &worker);
    assert(worker.sched_vruntime == slice + slice / 2);

    /* A child can exit on CPU 1 and directly dispatch its waiting parent
     * from CPU 0. Preserve the parent's remaining service on this path too. */
    aegis_task_t parent = {.on_cpu = -1, .last_cpu = 0,
                           .sched_vruntime = day + slice / 4};
    fair_insert_cpu_locked(&parent, 0);
    sched_take_locked(&parent);
    assert(parent.last_cpu == 1 && !parent.sched_queued);
    assert(parent.sched_vruntime == s_fair_rq[1].min_vruntime + slice / 4);

    /* Stealing the final waiter must retire it in the donor's time base. */
    s_fair_rq[0] = (fair_runq_t){.min_vruntime = day};
    s_fair_rq[1] = (fair_runq_t){.min_vruntime = slice};
    aegis_task_t lone = {.on_cpu = -1, .last_cpu = 1, .sched_vruntime = 2 * slice};
    fair_insert_cpu_locked(&lone, 1);
    fake_cpu.cpu_id = 0;
    assert(fair_pick_next_locked(NULL) == &lone);
    assert(lone.sched_vruntime == day + slice);
    assert(!s_fair_rq[1].nr_queued && s_fair_rq[1].min_vruntime == 2 * slice);
}

int main(void) {
    aegis_task_t a = {.on_cpu = -1, .sched_vruntime = 20};
    aegis_task_t b = {.on_cpu = -1, .sched_vruntime = 35};
    aegis_task_t sleeper = {.on_cpu = -1};
    fair_runq_t *rq = &s_fair_rq[0];
    now_ns = 100;
    fair_insert_cpu_locked(&a, 0);
    assert(fair_pick_next_locked(NULL) == &a);
    assert(a.sched_exec_start == 100 && !rq->nr_queued && rq->min_vruntime == 20);
    a.on_cpu = 0;
    fair_insert_cpu_locked(&b, 0);
    now_ns = 140;
    fake_cpu.cpu_id = 1;
    fair_account_current_locked(&a);  /* A remote CPU cannot bill this slice. */
    assert(a.sched_vruntime == 20 && a.sched_exec_start == 100);
    fake_cpu.cpu_id = 0;
    fair_put_prev_locked(&a);
    assert(a.sched_vruntime == 60 && !a.sched_exec_start && rq->nr_queued == 2);
    assert(fair_pick_next_locked(&a) == &b);
    assert(b.sched_exec_start == 140 && rq->min_vruntime == 60);
    a.on_cpu = -1;
    b.on_cpu = 0;
    now_ns = 170;
    fair_put_prev_locked(&b);
    fair_insert_cpu_locked(&sleeper, 0);
    assert(b.sched_vruntime == 65 && sleeper.sched_vruntime == 60);
    /* At equal service the existing waiter wins, ahead of the returning sleeper. */
    assert(fair_pick_next_locked(&b) == &a);
    assert(rq->head == &sleeper && rq->tail == &b && rq->nr_queued == 2);
    check_migration();
    check_parallel_wake();
    puts("scheduler complete");
}
'''

output = run_host_c(program, "-I", ROOT, "-O2")
assert output == "scheduler complete\n", output
print("scheduler accounting, task selection and policy wiring: ok")
