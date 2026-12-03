#!/usr/bin/env python3
"""Execute actual first-entry policy transition, then pick its runnable child."""
from pathlib import Path
import subprocess
import tempfile
from apple_memory_handoff_test import ROOT, function

source = (ROOT / "kernel/sched/sched.c").read_text()
prefix = r'''
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#define MAX_CPUS 2
#define TASK_RUNNING 0
#define TASK_BLOCKED 1
#define SCHED_POLICY_FAIR 0
#define SCHED_POLICY_RR 1
typedef uint64_t irqflags_t;
typedef struct aegis_task {
    struct aegis_task *next_run,*prev_run;
    int sched_queued,sched_rq_cpu,is_idle,on_cpu,last_cpu,is_user,state;
    uint64_t sched_vruntime,sched_exec_start,kernel_stack_top;
} aegis_task_t;
typedef struct { aegis_task_t task; unsigned tgid; } aegis_process_t;
typedef struct { aegis_task_t *head,*tail; unsigned nr_queued; uint64_t min_vruntime; } fair_runq_t;
static fair_runq_t s_fair_rq[MAX_CPUS];
static unsigned s_sched_cpu_count=1,s_sched_cpu_ids[]={0},s_task_count=2;
static int s_sched_policy,s_sched_ready,sched_lock,locked;
static aegis_task_t first,child,s_run_sentinel;
static struct { unsigned cpu_id; aegis_task_t *idle_task; } cpu;
static aegis_task_t *sched_current(void) { return &first; }
#define percpu_self() (&cpu)
static irqflags_t spin_lock_irqsave(int *p) { assert(p==&sched_lock && !locked); locked=1; return 0; }
static void spin_unlock_irqrestore(int *p,irqflags_t f) { assert(p==&sched_lock && locked && !f); locked=0; }
static uint64_t arch_clock_mono_ns(void) { return 1; }
static void arch_set_kernel_stack(uint64_t p) { assert(p==first.kernel_stack_top); }
static const char *sched_policy_name(void) { return "test"; }
static void printk(const char *s,...) { assert(s); }
static _Noreturn void panic_halt(const char *s) { (void)s; exit(99); }
static int fair_cpu_online(unsigned cpu) { return cpu==0; }
static int vfork_is_frozen(unsigned tgid) { (void)tgid; return 0; }
static aegis_task_t *this_cpu_idle(void) { return cpu.idle_task; }
static _Noreturn void ctx_switch(aegis_task_t *,aegis_task_t *);
'''
body = ""
for name in ("fair_update_min_locked", "fair_remove_locked", "sched_take_locked"):
    body += function(source, name)
body += function(source.replace("static inline int\n", "static int\n"), "task_pickable")
# Pointer-returning helpers are small, unmodified excerpts.
for name, end in (("fair_pick_from_cpu_locked", "static aegis_task_t *\nfair_pick_next_locked"),
                  ("fair_pick_next_locked", "static int\ncmdline_sched_is")):
    start = source.index("static aegis_task_t *\n" + name)
    body += source[start:source.index(end, start+1)]
body += function(source, "sched_start")
main = r'''
static _Noreturn void ctx_switch(aegis_task_t *old,aegis_task_t *next) {
    assert(old!=&first && next==&first && s_sched_ready && !locked);
    assert(first.on_cpu==0);
    if(s_sched_policy==SCHED_POLICY_RR) {
        assert(first.sched_queued && s_fair_rq[0].nr_queued==2);
    } else {
        assert(!first.sched_queued && s_fair_rq[0].head==&child);
        first.state=TASK_BLOCKED;
        assert(fair_pick_next_locked(&first)==&child);
        assert(!s_fair_rq[0].nr_queued && !child.sched_queued);
    }
    exit(0);
}
int main(int argc,char **argv) {
    assert(argc==2); s_sched_policy=argv[1][0]=='r'?SCHED_POLICY_RR:SCHED_POLICY_FAIR;
    first.next_run=&child; child.prev_run=&first;
    first.sched_queued=child.sched_queued=1;
    first.kernel_stack_top=0x10000; first.on_cpu=child.on_cpu=-1;
    s_fair_rq[0]=(fair_runq_t){&first,&child,2,0};
    sched_start();
}
'''
with tempfile.TemporaryDirectory(prefix="aegis-first-entry-") as directory:
    path = Path(directory) / "check.c"
    binary = path.with_suffix("")
    path.write_text(prefix + body + main)
    subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    str(path), "-o", str(binary)], check=True)
    for policy in ("fair", "rr"):
        subprocess.run([str(binary), policy], check=True, timeout=5)
print("PASS: actual first-entry fair dequeue/child selection and unchanged RR admission")
