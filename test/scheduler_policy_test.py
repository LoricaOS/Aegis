#!/usr/bin/env python3
"""Exercise scheduler accounting, SMP placement and round-robin handoffs."""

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
static uint32_t frozen;
#define vfork_is_frozen(tgid) (frozen && (tgid) == frozen)
static unsigned g_cpu_count = 2;
'''
for name in ("task_pickable", "rr_run_list_next_locked", "rr_run_list_insert_locked",
             "rr_run_list_remove_locked"):
    program += function(sched, name)
begin = sched.index(function(sched, "fair_cpu_load"))
end = sched.index(function(sched, "sched_policy_name"))
program += sched[begin:end]
program += function(sched, "sched_take_locked")
program += function(sched, "sched_reschedule_locked")

program += r'''
static void check_reselection(void) {
    s_sched_cpu_count = 2;
    s_sched_cpu_ids[1] = 1;
    fake_cpu.cpu_id = 0;
    s_fair_rq[0] = s_fair_rq[1] = (fair_runq_t){0};
    fair_runq_t *rq = &s_fair_rq[0];
    aegis_process_t p = {.tgid = 7, .task = {.is_user = 1, .on_cpu = 0, .last_cpu = 0,
                                             .sched_rq_cpu = -1, .sched_exec_start = 1}};
    aegis_task_t *cur = &p.task;
    aegis_task_t remote = {.on_cpu = -1, .last_cpu = 1};
    fair_insert_cpu_locked(&remote, 1);
    /* Compare both the task and the fairness frontier to enqueue + pick. */
    for (unsigned i = 1; i < 4096; ++i) {
        now_ns = i * 13;
        if (i % 17 == 0) rq->min_vruntime += i;
        aegis_task_t copy = *cur;
        uint64_t before = rq->min_vruntime;
        fair_put_prev_locked(&copy);
        assert(fair_pick_next_locked(&copy) == &copy);
        uint64_t after = rq->min_vruntime;
        rq->min_vruntime = before;
        assert(sched_reschedule_locked(cur) == cur);
        assert(rq->min_vruntime == after && !rq->head && !rq->tail && !rq->nr_queued);
        assert(copy.sched_vruntime == cur->sched_vruntime && copy.sched_exec_start == cur->sched_exec_start);
        assert(!cur->sched_queued && cur->sched_rq_cpu == -1 && remote.sched_queued);
    }
    /* A queued peer wins a tie, and a vfork-frozen task cannot run. */
    aegis_task_t peer = {.on_cpu = -1, .last_cpu = 0};
    fair_insert_cpu_locked(&peer, 0);
    assert(sched_reschedule_locked(cur) == &peer && cur->sched_queued);
    assert(fair_pick_next_locked(&peer) == cur);
    frozen = p.tgid;
    assert(sched_reschedule_locked(cur) == &remote && cur->sched_queued);
    frozen = 0;
    fair_remove_locked(cur);
    cur->state = TASK_BLOCKED;
    assert(!sched_reschedule_locked(cur) && !cur->sched_queued);
    cur->state = TASK_RUNNING;
    cur->is_idle = 1;
    assert(!sched_reschedule_locked(cur) && !cur->sched_queued);
}

static void check_round_robin(void) {
    s_sched_policy = SCHED_POLICY_RR;
    fake_cpu.cpu_id = 0;
    s_run_sentinel.next_run = s_run_sentinel.prev_run = &s_run_sentinel;
    aegis_task_t idle = {.is_idle = 1, .on_cpu = 1, .last_cpu = 1};
    g_percpu[1].current_task = &idle;
    aegis_task_t cur = {.on_cpu = 0, .last_cpu = 0};
    aegis_process_t peer = {.tgid = 9, .task = {.is_user = 1, .on_cpu = -1, .last_cpu = 1}};
    aegis_task_t other = {.on_cpu = -1, .last_cpu = 1};
    rr_run_list_insert_locked(&cur);
    assert(sched_reschedule_locked(&cur) == &cur);
    rr_run_list_insert_locked(&peer.task);
    rr_run_list_insert_locked(&other);
    peer.task.last_cpu = 0;
    assert(sched_reschedule_locked(&cur) == &peer.task);
    peer.task.last_cpu = 1;
    /* A running task or idle tick still respects an idle owner's affinity. */
    assert(sched_reschedule_locked(&cur) == &cur);
    assert(peer.task.last_cpu == 1 && other.last_cpu == 1);
    cur.state = TASK_BLOCKED;
    assert(!rr_run_list_next_locked(NULL));
    /* Prefer queued local work, then normal steals over a handoff. */
    other.last_cpu = 0;
    assert(rr_run_list_next_locked(&cur) == &other);
    other.last_cpu = -1;
    assert(rr_run_list_next_locked(&cur) == &other && other.last_cpu == 0);
    other.last_cpu = 1;
    assert(rr_run_list_next_locked(&cur) == &peer.task);
    assert(peer.task.last_cpu == 0 && other.last_cpu == 1);
    /* No migration of a live stack, a frozen vfork sibling, a stopped
     * task, or work whose home CPU has not published its idle task. */
    rr_run_list_remove_locked(&other);
    peer.task.last_cpu = 1;
    peer.task.on_cpu = 1;
    assert(!rr_run_list_next_locked(&cur));
    peer.task.on_cpu = -1;
    frozen = peer.tgid;
    assert(!rr_run_list_next_locked(&cur));
    frozen = 0;
    peer.task.state = TASK_STOPPED;
    assert(!rr_run_list_next_locked(&cur));
    peer.task.state = TASK_RUNNING;
    g_percpu[1].current_task = NULL;
    assert(!rr_run_list_next_locked(&cur));
    g_cpu_count = 1;
    assert(rr_run_list_next_locked(&cur) == &peer.task);
    rr_run_list_remove_locked(&peer.task);
    assert(!rr_run_list_next_locked(&cur));
    rr_run_list_remove_locked(&cur);
    g_cpu_count = 2;
    rr_run_list_insert_locked(&peer.task);
    peer.task.last_cpu = peer.task.on_cpu = 0;
    frozen = peer.tgid;
    assert(!sched_reschedule_locked(&peer.task));
    frozen = 0;
    assert(sched_reschedule_locked(&peer.task) == &peer.task);
    rr_run_list_remove_locked(&peer.task);
    s_sched_policy = SCHED_POLICY_FAIR;
}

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
    check_reselection();
    check_round_robin();
    puts("scheduler complete");
}
'''

output = run_host_c(program, "-I", ROOT, "-O2")
assert output == "scheduler complete\n", output
print("scheduler accounting, task selection and policy wiring: ok")
