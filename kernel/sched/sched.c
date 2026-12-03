#include "sched.h"
#include "fs_ops.h"
#include "arch.h"
#include "kva.h"
#include "pmm.h"
#include "printk.h"
#include "trace.h"
#include "vmm.h"
#include "proc.h"
#include "fd_table.h"
#include "ext2.h"
#include "spinlock.h"
#include "smp.h"
#include "fb.h"
#include "stackshot.h"
#include "../limits.h"
#include <stddef.h>

/* Compile-time guard: ctx_switch.asm assumes sp is at offset 0 of TCB.
 * If anyone adds a field before sp, this catches it immediately. */
_Static_assert(offsetof(aegis_task_t, sp) == 0,
    "sp must be first field in aegis_task_t — ctx_switch depends on this");

/* ctx_switch.asm hardcodes ON_CPU_OFF equ 8 to release the outgoing task
 * (on_cpu = -1) right after saving its stack pointer. */
_Static_assert(offsetof(aegis_task_t, on_cpu) == 8,
    "on_cpu must be at offset 8 — ON_CPU_OFF in ctx_switch.asm");

#ifdef __x86_64__
/* ctx_switch.asm hardcodes FPU_STATE_OFF equ 64 for its xsave/fxsave.
 * The 64-byte alignment is a hard XSAVE/XRSTOR requirement (#GP if violated;
 * FXSAVE only needed 16).  aligned(64) on the member pads its offset to 64 and
 * raises the TCB alignment to 64; kva pages are 4 KiB aligned and the struct
 * alignment propagates to statics/stack locals, so the area is always
 * 64-aligned. */
_Static_assert(offsetof(aegis_task_t, fpu_state) == 64,
    "fpu_state must be at offset 64 — FPU_STATE_OFF in ctx_switch.asm");
_Static_assert(sizeof(((aegis_task_t *)0)->fpu_state) == 1024,
    "fpu_state must be the 1024-byte XSAVE area size");
/* ctx_switch.asm hardcodes IS_USER_OFF to skip the FPU save/restore for
 * kernel tasks (-mno-sse: they never own live FPU state). */
_Static_assert(offsetof(aegis_task_t, is_user) == 1108,
    "is_user must be at offset 1108 — IS_USER_OFF in ctx_switch.asm");
#endif

#ifdef __aarch64__
/* ctx_switch.S hardcodes FPU_OFF = 16 for its ldp/stp q. The V-register
 * store area is 512 bytes (32 × 128-bit) with FPSR/FPCR at +512. */
_Static_assert(offsetof(aegis_task_t, fpu_state) == 16,
    "fpu_state must be at offset 16 — FPU_OFF in ctx_switch.S");
_Static_assert(sizeof(((aegis_task_t *)0)->fpu_state) == 528,
    "fpu_state must be 528 bytes (V0-31 + FPSR/FPCR)");
/* ctx_switch.S saves/restores TPIDR_EL0 (userland TLS base) at FS_BASE_OFF. */
_Static_assert(offsetof(aegis_task_t, fs_base) == 592,
    "fs_base must be at offset 592 — FS_BASE_OFF in ctx_switch.S");
#endif

/* 16KB per task; values single-sourced in limits.h (shared with proc.c). */
#define STACK_PAGES  AEGIS_STACK_PAGES
#define STACK_SIZE   AEGIS_STACK_SIZE

static uint32_t      s_next_tid = 0;
static uint32_t      s_task_count = 0;
static volatile int  s_sched_ready = 0;  /* set by sched_start; guards sched_tick */

spinlock_t sched_lock = SPINLOCK_INIT;

/* Idle tasks — ONE PER CPU (g_percpu[cpu].idle_task), NEVER linked into the
 * RUNNING-only run queue (task->is_idle == 1).  Keeping idle off the queue
 * means round-robin never burns a full slice in its hlt loop.  Every pick-next
 * site falls back to THIS CPU's idle (this_cpu_idle()) when no runnable task is
 * available — per-CPU so two idle CPUs never adopt the same idle task.  An idle
 * task's state stays TASK_RUNNING but its next_run/prev_run stay NULL. */
static inline aegis_task_t *this_cpu_idle(void)
{
    return (aegis_task_t *)percpu_self()->idle_task;
}

/* RUNNING-only run queue sentinel (P3 audit fix).
 *
 * Circular doubly-linked list of tasks with state == TASK_RUNNING, threaded
 * through aegis_task_t::next_run/prev_run.  The sentinel is a stable anchor:
 * the list is always non-empty (sentinel is in the list even when there are
 * no runnable tasks), so iteration and insertion never need a null check.
 * The sentinel itself is never scheduled — sched_tick et al. skip it by
 * testing `t == &s_run_sentinel`.
 *
 * All mutations (insert/remove) require sched_lock.  The atomic-release
 * state flip from the M1 audit fix is preserved: it now happens under
 * sched_lock alongside the list insert. */
static aegis_task_t s_run_sentinel = {
    .sp               = 0,
    .stack_base       = 0,
    .kernel_stack_top = 0,
    .tid              = 0xFFFFFFFFu,
    .is_user          = 0,
    .stack_pages      = 0,
    .state            = TASK_BLOCKED,   /* never picked by iteration */
    .waiting_for      = 0,
    .fs_base          = 0,
    .clear_child_tid  = 0,
    .sleep_deadline   = 0,
    .read_nonblock    = 0,
    .next             = 0,
    .next_run         = &s_run_sentinel,
    .prev_run         = &s_run_sentinel,
};

/* Boot-selectable scheduler policies.  Both remain behind sched_lock for this
 * release: per-CPU queues remove the O(runnable-tasks) hot-path scan without
 * disturbing the kernel-wide task-lifetime and lost-wakeup ordering that also
 * relies on this lock. */
enum sched_policy_id {
    SCHED_POLICY_FAIR,
    SCHED_POLICY_RR,
};

static enum sched_policy_id s_sched_policy = SCHED_POLICY_FAIR;

typedef struct fair_runq {
    aegis_task_t *head;
    aegis_task_t *tail;
    uint32_t      nr_queued;
    uint64_t      min_vruntime;
} fair_runq_t;

static fair_runq_t s_fair_rq[MAX_CPUS];
static uint16_t    s_sched_cpu_ids[MAX_CPUS];
static uint32_t    s_sched_cpu_count;

/* Insert task at the tail of the run list (just before the sentinel).
 * Idempotent: if the task is already in the list, this is a no-op.
 * Caller must hold sched_lock. */
static void
rr_run_list_insert_locked(aegis_task_t *task)
{
    if (task->is_idle)
        return;   /* idle is the empty-queue fallback, never queued —
                   * defends against a stray sched_wake/sched_resume on it */
    if (task->next_run != (aegis_task_t *)0)
        return;   /* already in list */
    aegis_task_t *tail = s_run_sentinel.prev_run;
    task->prev_run          = tail;
    task->next_run          = &s_run_sentinel;
    tail->next_run          = task;
    s_run_sentinel.prev_run = task;
}

/* Remove task from the run list.  Idempotent: if task is not in the list,
 * this is a no-op.  Caller must hold sched_lock. */
static void
rr_run_list_remove_locked(aegis_task_t *task)
{
    if (task->next_run == (aegis_task_t *)0)
        return;   /* not in list */
    task->prev_run->next_run = task->next_run;
    task->next_run->prev_run = task->prev_run;
    task->next_run = (aegis_task_t *)0;
    task->prev_run = (aegis_task_t *)0;
}

/* Return the next task to run after `cur`: the next RUNNING task in the
 * run list (skipping the sentinel), or the idle task when the run list is
 * empty.  If `cur` is not in the list, start from the list head — this is
 * also what rotates AWAY from idle: the idle task is never linked in, so
 * its next_run is NULL and the pick after an idle slice is always the
 * current head of the run list (subsequent ticks then round-robin from
 * there as usual).  Returns NULL only if the list is empty AND no idle
 * task has been registered (pre-sched_start; genuine bug afterwards). */
/* vfork freeze: while a process vforks, its OTHER threads must not run — they
 * share the address space with the suspended main thread AND the vfork child
 * until the child execs.  Letting them run races the child in the shared VM
 * (Ladybird's transport threads vs the posix_spawn child).  The run picker skips
 * every task whose tgid is in this frozen SET.  Entries are cleared by the
 * child's execve (before it wakes the parent) or by sched_exit if the child dies
 * first.
 *
 * A SET, not a single global: with SMP two thread groups can vfork concurrently
 * on different cores, and a single global let the second vfork overwrite (thaw)
 * the first parent's freeze mid-window — its siblings then ran in the address
 * space the first vfork child still shared (the exact corruption the freeze
 * prevents).  All access is under sched_lock (task_pickable reads it there).
 * Bounded by CPU count in practice; on the never-hit overflow we simply skip
 * freezing that vfork (best-effort, never a corrupt set). */
/* Sized so the set CANNOT overflow: a thread group has at most one vfork in
 * flight, so there can never be more frozen tgids than process slots. It was
 * 16, with the overflow documented as "never hit" — but ~17 thread groups all
 * vforking at once is reachable from hostile userspace, and the 17th silently
 * skipped its freeze, letting siblings run in the address space that vfork
 * child still shares: exactly the corruption the freeze exists to prevent.
 * 256 * 4 B = 1 KiB of BSS to make the failure mode impossible. (audit L12) */
#define VFORK_FROZEN_MAX AEGIS_MAX_PROCESSES
static uint32_t s_vfork_frozen[VFORK_FROZEN_MAX];
static uint32_t s_vfork_frozen_count = 0;

/* *_locked variants: caller already holds sched_lock (the sched_exit path).
 * tgid 0 is the empty-slot sentinel; user tgids are >= 1 so it never collides. */
static void vfork_freeze_add_locked(uint32_t tgid)
{
    int free_slot = -1;
    for (int i = 0; i < VFORK_FROZEN_MAX; i++) {
        if (s_vfork_frozen[i] == tgid) return;   /* already frozen */
        if (s_vfork_frozen[i] == 0 && free_slot < 0) free_slot = i;
    }
    if (free_slot >= 0) { s_vfork_frozen[free_slot] = tgid; s_vfork_frozen_count++; }
    /* else: set full (>16 concurrent vforks) — skip; best-effort, never corrupt. */
}

void vfork_freeze_remove_locked(uint32_t tgid)
{
    if (tgid == 0) return;
    for (int i = 0; i < VFORK_FROZEN_MAX; i++)
        if (s_vfork_frozen[i] == tgid) { s_vfork_frozen[i] = 0; s_vfork_frozen_count--; }
}

/* Public, self-locking wrappers for the syscall paths (vfork / execve) that do
 * NOT already hold sched_lock. sched_lock is non-recursive, so callers that DO
 * hold it must use the _locked forms above instead. */
void vfork_freeze_add(uint32_t tgid)
{
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    vfork_freeze_add_locked(tgid);
    spin_unlock_irqrestore(&sched_lock, fl);
}

void vfork_freeze_remove(uint32_t tgid)
{
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    vfork_freeze_remove_locked(tgid);
    spin_unlock_irqrestore(&sched_lock, fl);
}

/* task_pickable — true if `t` is a real, runnable task this CPU may switch to:
 * not the sentinel, not already live on another core (on_cpu >= 0 && != me,
 * which would run its single kernel stack on two CPUs = corruption), and not
 * frozen by an in-flight vfork in its thread group. Caller holds sched_lock. */
static inline int
vfork_is_frozen(uint32_t tgid)
{
    if (s_vfork_frozen_count == 0) return 0;   /* fast path: no vfork in flight */
    for (int i = 0; i < VFORK_FROZEN_MAX; i++)
        if (s_vfork_frozen[i] == tgid) return 1;
    return 0;
}

static inline int
task_pickable(aegis_task_t *t, int me)
{
    return t != &s_run_sentinel &&
           (t->on_cpu < 0 || t->on_cpu == me) &&
           !(t->is_user && vfork_is_frozen(((aegis_process_t *)t)->tgid));
}

static aegis_task_t *
rr_run_list_next_locked(aegis_task_t *cur)
{
    int me = (int)percpu_self()->cpu_id;
    aegis_task_t *start;
    if (cur && cur->next_run)
        start = cur->next_run;
    else
        start = s_run_sentinel.next_run;

    /* Single core: affinity is moot (nowhere to migrate) and the two-pass walk
     * only adds overhead — first pickable in strict round-robin, as before. */
    if (g_cpu_count <= 1) {
        aegis_task_t *t = start;
        do {
            if (task_pickable(t, me))
                return t;
            t = t->next_run;
        } while (t != start);
        return this_cpu_idle();
    }

    /* Affinity-preserving work-stealing. A task that blocks then wakes used to
     * be grabbed by whichever core ticked next, so a single busy task (a serial
     * build) ping-ponged between cores, cold-starting cache + TLB every hop —
     * ~5x slower at smp2. Two round-robin passes from `start`:
     *
     *  Pass 1 — OWN CORE (last_cpu == me): warm cache/TLB, no cross-core cost.
     *  Pass 2 — STEAL, but ONLY a task whose home core is right now running a
     *  DIFFERENT non-idle task (so the owner won't reclaim it soon). A task whose
     *  home core is idle is left for that core's own pass 1 — this is exactly
     *  what keeps a lone task from bouncing. home < 0 (never ran) is free to grab.
     *
     * A task waits at most ~one tick for its home core, so pass 2's restraint
     * never starves it. Nothing pickable → this CPU's idle. */
    aegis_task_t *t = start;
    do {
        if (task_pickable(t, me) && t->last_cpu == me)
            return t;
        t = t->next_run;
    } while (t != start);

    t = start;
    do {
        if (task_pickable(t, me)) {
            int home  = t->last_cpu;
            int steal = (home < 0);
            if (!steal && home < (int)MAX_CPUS) {
                aegis_task_t *hc = (aegis_task_t *)g_percpu[home].current_task;
                steal = (hc && !hc->is_idle && hc != t);
            }
            if (steal) {
                t->last_cpu = (int16_t)me;  /* migrate: this core is its new home */
                return t;
            }
        }
        t = t->next_run;
    } while (t != start);

    return this_cpu_idle();   /* nothing pickable — this CPU's idle */
}

/* ── Fair policy ───────────────────────────────────────────────────────────
 *
 * A compact, equal-weight virtual-runtime scheduler.  This deliberately takes
 * the stable core of Linux's fair schedulers (per-CPU runqueues, measured
 * runtime, least-served task first, soft CPU affinity) without importing nice,
 * cgroups, PELT, NUMA domains, or an rbtree.  Aegis admits at most 256 user
 * processes, so an intrusive sorted list is the smaller and safer first data
 * structure; pick-next is O(1), and enqueue's O(local runnable tasks) ceiling is
 * explicit.  `sched_lock` guards every queue.
 */

static int
fair_cpu_online(uint32_t cpu)
{
    if (cpu >= MAX_CPUS)
        return 0;
    if (cpu == 0)
        return 1;
    return g_ap_sched_enabled && g_ap_online[cpu] && g_percpu[cpu].idle_task;
}

static uint32_t
fair_cpu_load(uint32_t cpu)
{
    uint32_t load = s_fair_rq[cpu].nr_queued;
    aegis_task_t *cur = (aegis_task_t *)g_percpu[cpu].current_task;
    if (cur && !cur->is_idle && cur->state == TASK_RUNNING)
        load++;
    return load;
}

static void
fair_update_min_locked(uint32_t cpu)
{
    fair_runq_t *rq = &s_fair_rq[cpu];
    if (rq->head && rq->head->sched_vruntime > rq->min_vruntime)
        rq->min_vruntime = rq->head->sched_vruntime;
}

static void
fair_insert_cpu_locked(aegis_task_t *task, uint32_t cpu)
{
    fair_runq_t *rq = &s_fair_rq[cpu];
    if (task->sched_queued || task->is_idle)
        return;

    /* A fresh or long-sleeping task starts at this CPU's fairness frontier,
     * never at zero, so fork/sleep loops cannot mint extra CPU service. */
    if (task->sched_vruntime < rq->min_vruntime)
        task->sched_vruntime = rq->min_vruntime;

    aegis_task_t *at = rq->head;
    while (at && at->sched_vruntime <= task->sched_vruntime)
        at = at->next_run;

    if (!at) {
        task->prev_run = rq->tail;
        task->next_run = NULL;
        if (rq->tail) rq->tail->next_run = task;
        else          rq->head = task;
        rq->tail = task;
    } else {
        task->next_run = at;
        task->prev_run = at->prev_run;
        if (at->prev_run) at->prev_run->next_run = task;
        else              rq->head = task;
        at->prev_run = task;
    }
    task->sched_rq_cpu = (int16_t)cpu;
    task->sched_queued = 1;
    rq->nr_queued++;
}

static void
fair_account_current_locked(aegis_task_t *task)
{
    if (!task || task->is_idle || task->sched_exec_start == 0)
        return;
    if (task->on_cpu != (int32_t)percpu_self()->cpu_id)
        return; /* a remote stop/dequeue cannot account another CPU's live task */

    uint64_t now = arch_clock_mono_ns();
    if (now > task->sched_exec_start)
        task->sched_vruntime += now - task->sched_exec_start;
    task->sched_exec_start = 0;
}

static void
fair_remove_locked(aegis_task_t *task)
{
    if (!task->sched_queued)
        return;
    int cpu = task->sched_rq_cpu;
    if (cpu < 0 || cpu >= (int)MAX_CPUS)
        panic_halt("[SCHED] FAIL: fair task has invalid runqueue owner");

    fair_runq_t *rq = &s_fair_rq[cpu];
    if (task->prev_run) task->prev_run->next_run = task->next_run;
    else                rq->head = task->next_run;
    if (task->next_run) task->next_run->prev_run = task->prev_run;
    else                rq->tail = task->prev_run;
    task->next_run = NULL;
    task->prev_run = NULL;
    task->sched_rq_cpu = -1;
    task->sched_queued = 0;
    if (rq->nr_queued == 0)
        panic_halt("[SCHED] FAIL: fair runqueue count underflow");
    rq->nr_queued--;
    if (!rq->head && task->sched_vruntime > rq->min_vruntime)
        rq->min_vruntime = task->sched_vruntime;
    fair_update_min_locked((uint32_t)cpu);
}

static uint32_t
fair_select_cpu_locked(aegis_task_t *task)
{
    uint32_t best = 0;
    uint32_t best_load = fair_cpu_load(0);
    for (uint32_t i = 1; i < s_sched_cpu_count; i++) {
        uint32_t cpu = s_sched_cpu_ids[i];
        if (!fair_cpu_online(cpu))
            continue;
        uint32_t load = fair_cpu_load(cpu);
        if (load < best_load) {
            best = cpu;
            best_load = load;
        }
    }

    int prev = task->last_cpu;
    if (prev >= 0 && fair_cpu_online((uint32_t)prev) &&
        fair_cpu_load((uint32_t)prev) <= best_load + 1)
        return (uint32_t)prev;
    return best;
}

static void
fair_enqueue_locked(aegis_task_t *task)
{
    if (task->state != TASK_RUNNING || task->is_idle || task->sched_queued)
        return;
    fair_insert_cpu_locked(task, fair_select_cpu_locked(task));
}

static void
fair_put_prev_locked(aegis_task_t *task)
{
    fair_account_current_locked(task);
    if (!task || task->state != TASK_RUNNING || task->is_idle)
        return;
    uint32_t cpu = percpu_self()->cpu_id;
    task->last_cpu = (int16_t)cpu;
    fair_insert_cpu_locked(task, cpu);
}

static aegis_task_t *
fair_pick_from_cpu_locked(uint32_t cpu, int me)
{
    for (aegis_task_t *t = s_fair_rq[cpu].head; t; t = t->next_run)
        if (task_pickable(t, me))
            return t;
    return NULL;
}

static aegis_task_t *
fair_pick_next_locked(aegis_task_t *cur)
{
    (void)cur;
    uint32_t me = percpu_self()->cpu_id;
    aegis_task_t *next = fair_pick_from_cpu_locked(me, (int)me);

    if (!next) {
        /* Idle stealing: choose the busiest queue, but steal only queued work.
         * The currently executing task is not counted here, so a lone serial
         * workload remains cache-local while fork/parallel work spreads. */
        uint32_t busiest = MAX_CPUS;
        uint32_t most = 0;
        for (uint32_t i = 0; i < s_sched_cpu_count; i++) {
            uint32_t cpu = s_sched_cpu_ids[i];
            if (cpu == me || !fair_cpu_online(cpu))
                continue;
            if (s_fair_rq[cpu].nr_queued > most &&
                fair_pick_from_cpu_locked(cpu, (int)me)) {
                busiest = cpu;
                most = s_fair_rq[cpu].nr_queued;
            }
        }
        if (busiest != MAX_CPUS) {
            next = fair_pick_from_cpu_locked(busiest, (int)me);
            if (next) {
                uint64_t lag = next->sched_vruntime >= s_fair_rq[busiest].min_vruntime
                             ? next->sched_vruntime - s_fair_rq[busiest].min_vruntime
                             : 0;
                next->sched_vruntime = s_fair_rq[me].min_vruntime + lag;
            }
        }
    }

    if (!next)
        return this_cpu_idle();
    fair_remove_locked(next);
    next->last_cpu = (int16_t)me;
    next->sched_exec_start = arch_clock_mono_ns();
    return next;
}

static int
cmdline_sched_is(const char *wanted)
{
    const char *p = arch_get_cmdline();
    while (p && *p) {
        while (*p == ' ') p++;
        const char *start = p;
        while (*p && *p != ' ') p++;
        const char prefix[] = "sched=";
        uint32_t n = (uint32_t)(p - start);
        uint32_t wlen = 0;
        while (wanted[wlen]) wlen++;
        if (n == 6 + wlen && __builtin_memcmp(start, prefix, 6) == 0 &&
            __builtin_memcmp(start + 6, wanted, wlen) == 0)
            return 1;
    }
    return 0;
}

const char *
sched_policy_name(void)
{
    return s_sched_policy == SCHED_POLICY_RR ? "rr" : "fair";
}

static void
run_list_insert_locked(aegis_task_t *task)
{
    if (s_sched_policy == SCHED_POLICY_RR)
        rr_run_list_insert_locked(task);
    else
        fair_enqueue_locked(task);
}

static void
run_list_remove_locked(aegis_task_t *task)
{
    if (s_sched_policy == SCHED_POLICY_RR)
        rr_run_list_remove_locked(task);
    else {
        fair_account_current_locked(task);
        fair_remove_locked(task);
    }
}

static aegis_task_t *
run_list_next_locked(aegis_task_t *cur)
{
    return s_sched_policy == SCHED_POLICY_RR
         ? rr_run_list_next_locked(cur)
         : fair_pick_next_locked(cur);
}

static void
sched_put_prev_locked(aegis_task_t *task)
{
    if (s_sched_policy == SCHED_POLICY_FAIR)
        fair_put_prev_locked(task);
}

static void
sched_take_locked(aegis_task_t *task)
{
    if (s_sched_policy == SCHED_POLICY_FAIR) {
        fair_remove_locked(task);
        task->last_cpu = (int16_t)percpu_self()->cpu_id;
        task->sched_exec_start = arch_clock_mono_ns();
    }
}

void
sched_init(void)
{
    if (cmdline_sched_is("rr"))
        s_sched_policy = SCHED_POLICY_RR;
    else
        s_sched_policy = SCHED_POLICY_FAIR; /* default; sched=fair is explicit too */
    percpu_set_current((aegis_task_t *)0);
    s_next_tid   = 0;
    s_task_count = 0;
    s_run_sentinel.next_run = &s_run_sentinel;
    s_run_sentinel.prev_run = &s_run_sentinel;
    __builtin_memset(s_fair_rq, 0, sizeof(s_fair_rq));
    s_sched_cpu_count = 1;
    s_sched_cpu_ids[0] = 0;
    if (g_ap_sched_enabled)
        for (uint32_t cpu = 1; cpu < MAX_CPUS; cpu++)
            if (g_ap_online[cpu])
                s_sched_cpu_ids[s_sched_cpu_count++] = (uint16_t)cpu;
    lockrank_register(&sched_lock, LOCK_RANK_SCHED);  /* debug lock-order check */
}

/* Common body of sched_spawn/sched_spawn_idle: allocate TCB + stack, build
 * the initial ctx_switch frame, link into the FULL task list and bump the
 * task count.  Does NOT insert into the RUNNING-only run queue — callers
 * decide (regular tasks are queued; the idle task never is).
 * Caller must hold sched_lock. */
static aegis_task_t *
sched_spawn_task_locked(void (*fn)(void))
{
    /* Allocate TCB (one kva page — higher-half VA, no identity-map dependency). */
    aegis_task_t *task = kva_alloc_pages(1);
    if (!task)
        return NULL;
    /* KVA pages may be recycled. Fields without explicit creation values
     * (TLS, sleep deadlines, debug state) must not inherit another task. */
    __builtin_memset(task, 0, sizeof(*task));

    /* Allocate stack: STACK_PAGES usable pages plus one unmapped guard page
     * at the bottom.  Stack grows downward; the guard page causes a #PF on
     * overflow instead of silently corrupting adjacent KVA allocations.
     * The guard VA is permanently abandoned (bump allocator does not rewind). */
    uint8_t *stack_region = kva_alloc_pages(STACK_PAGES + 1);
    if (!stack_region) {
        kva_free_pages(task, 1);
        return NULL;
    }
    uint64_t guard_phys   = kva_page_phys(stack_region);
    vmm_unmap_page((uint64_t)(uintptr_t)stack_region);
    pmm_free_page(guard_phys);
    /* Usable stack starts one page above the (now-unmapped) guard page. */
    uint8_t *stack = stack_region + 4096UL;

    /* Set up the stack to look like ctx_switch already ran.
     * The frame layout must match the push/pop order in ctx_switch.asm/S. */
    uint64_t *sp = (uint64_t *)(stack + STACK_SIZE);
#ifdef __aarch64__
    /* ARM64 ctx_switch pushes 6 pairs via stp (x19/x20 ... x29/x30).
     * x30 (lr) = fn. Build from high to low matching ldp order:
     * [x19][x20] [x21][x22] [x23][x24] [x25][x26] [x27][x28] [x29][x30] */
    *--sp = 0;                          /* x20 */
    *--sp = 0;                          /* x19 */
    *--sp = 0;                          /* x22 */
    *--sp = 0;                          /* x21 */
    *--sp = 0;                          /* x24 */
    *--sp = 0;                          /* x23 */
    *--sp = 0;                          /* x26 */
    *--sp = 0;                          /* x25 */
    *--sp = 0;                          /* x28 */
    *--sp = 0;                          /* x27 */
    *--sp = (uint64_t)(uintptr_t)fn;   /* x30 (lr) — ret jumps here */
    *--sp = 0;                          /* x29 (fp) */
#else
    /* x86-64 ctx_switch pops: r15, r14, r13, r12, rbp, rbx, then ret → fn. */
    *--sp = (uint64_t)(uintptr_t)fn;   /* return address */
    *--sp = 0;                          /* rbx */
    *--sp = 0;                          /* rbp */
    *--sp = 0;                          /* r12 */
    *--sp = 0;                          /* r13 */
    *--sp = 0;                          /* r14 */
    *--sp = 0;                          /* r15 */
#endif

    task->sp               = (uint64_t)(uintptr_t)sp;
    task->stack_base       = stack;
    task->kernel_stack_top = (uint64_t)(uintptr_t)(stack + STACK_SIZE);
    /* kva pages are not zeroed — the FXSAVE area must hold valid default
     * state before the first switch-in fxrstors it (no-op on non-x86). */
    fpu_state_init(task);
    task->is_user          = 0;
    task->tid              = s_next_tid++;
    task->stack_pages      = STACK_PAGES;
    task->state            = TASK_RUNNING;
    task->wake_pending     = 0;
    task->waiting_for      = 0;
    task->on_cpu           = -1;   /* not running on any CPU yet */
    task->last_cpu         = -1;   /* scheduler affinity: no home core yet */
    task->is_idle          = 0;
    task->next_run         = (aegis_task_t *)0;
    task->prev_run         = (aegis_task_t *)0;
    task->sched_vruntime   = 0;
    task->sched_exec_start = 0;
    task->sched_rq_cpu     = -1;
    task->sched_queued     = 0;

    /* Add to circular list */
    aegis_task_t *cur = sched_current();
    if (!cur) {
        task->next = task;
        percpu_set_current(task);
    } else {
        /* Insert after current */
        task->next = cur->next;
        cur->next  = task;
    }

    s_task_count++;

    return task;
}

void
sched_spawn(void (*fn)(void))
{
    irqflags_t fl = spin_lock_irqsave(&sched_lock);

    aegis_task_t *task = sched_spawn_task_locked(fn);
    if (!task) {
        spin_unlock_irqrestore(&sched_lock, fl);
        printk("[SCHED] FAIL: out of memory spawning kernel task\n");
        return;
    }

    /* Insert into the RUNNING-only run queue. */
    run_list_insert_locked(task);

    spin_unlock_irqrestore(&sched_lock, fl);
}

void
sched_spawn_idle(void (*fn)(void))
{
    irqflags_t fl = spin_lock_irqsave(&sched_lock);

    aegis_task_t *task = sched_spawn_task_locked(fn);
    if (!task)
        panic_halt("[SCHED] FAIL: out of memory spawning BSP idle task");

    /* Register as THIS CPU's idle fallback — deliberately NOT inserted into
     * the RUNNING-only run queue (is_idle == 1 makes run_list_insert_locked
     * refuse it).  Pick-next paths select this CPU's idle only when no other
     * task is runnable here, so idle never consumes a round-robin slice while
     * real work waits.  Per-CPU: each AP calls this for its own idle task. */
    task->is_idle = 1;
    percpu_self()->idle_task = task;

    spin_unlock_irqrestore(&sched_lock, fl);
}

/* Spawn an idle task FOR a specific CPU and record it in g_percpu[cpu].idle_task.
 * Called by the BSP (whose sched_current() is valid, so sched_spawn_task_locked
 * links the idle into the global task list correctly) to pre-create each AP's
 * idle task before the APs enter the scheduler.  The idle is NOT inserted into
 * the run queue (is_idle) and is NOT made any CPU's current task here — the AP
 * adopts it in ap_entry. */
void
sched_spawn_idle_for(uint32_t cpu, void (*fn)(void))
{
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    aegis_task_t *task = sched_spawn_task_locked(fn);
    if (!task)
        panic_halt("[SCHED] FAIL: out of memory spawning AP idle task");
    task->is_idle = 1;
    g_percpu[cpu].idle_task = task;
    spin_unlock_irqrestore(&sched_lock, fl);
}

/* True once sched_start has run — APs poll this before entering the scheduler. */
int
sched_is_ready(void)
{
    return s_sched_ready;
}

void
sched_add(aegis_task_t *task)
{
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    task->next_run = (aegis_task_t *)0;
    task->prev_run = (aegis_task_t *)0;
    task->sched_exec_start = 0;
    task->sched_rq_cpu = -1;
    task->sched_queued = 0;
    /* Processes (aegis_process_t) are memset(0) before sched_add, which would
     * leave on_cpu == 0 ("running on CPU 0").  Force the not-running sentinel
     * so the SMP picker treats the new task as free. */
    task->on_cpu  = -1;
    /* Inherit the CREATING core's affinity: a fork/spawn child prefers the core
     * its parent runs on (warm shared cache; keeps a serial fork/exec pipeline —
     * make->gcc->cc1->as — on ONE core instead of hopping to whichever core is
     * free). Pass 2 still steals it onto an idle core when the parent's core is
     * busy with other work, so parallel builds spread. */
    task->last_cpu = (int16_t)percpu_self()->cpu_id;
    /* Fork/clone/spawn begins at the creator's fairness position rather than
     * zero, which would let fork-heavy workloads repeatedly jump the queue. */
    task->sched_vruntime = sched_current() && !sched_current()->is_idle
                         ? sched_current()->sched_vruntime : 0;
    task->is_idle = 0;
    aegis_task_t *cur = sched_current();
    if (cur && cur->is_user && task->is_user) {
        aegis_process_t *child = (aegis_process_t *)task;
        aegis_process_t *creator = (aegis_process_t *)cur;
        /* Reparenting may have changed the creator's parent while clone
         * allocated the unpublished thread. Refresh under the same lock as
         * adoption, so a new sibling cannot retain an already-dead parent. */
        if (child->pid != child->tgid && child->tgid == creator->tgid)
            child->ppid = creator->ppid;
    }
    if (!cur) {
        task->next = task;
        percpu_set_current(task);
    } else {
        task->next = cur->next;
        cur->next  = task;
    }
    /* Only insert into the run list if the task is actually runnable.
     * proc_spawn may set state to TASK_BLOCKED for clone() threads that
     * will be woken later — insert_if_running makes this explicit. */
    if (task->state == TASK_RUNNING)
        run_list_insert_locked(task);
    s_task_count++;
    spin_unlock_irqrestore(&sched_lock, fl);
}

/* Children belong to a parent process, not to one of its threads. Wake every
 * blocked member so cross-thread waits, including competing waiters whose
 * last child was just reaped, recheck under sched_lock. Spurious wakes are
 * harmless: blocking primitives recheck their own conditions. */
void
sched_wake_child_waiters_locked(uint32_t parent_tgid)
{
    if (!parent_tgid)
        return;
    aegis_task_t *cur = sched_current();
    aegis_task_t *t = cur;
    do {
        if (t->is_user && ((aegis_process_t *)t)->tgid == parent_tgid &&
            t->state == TASK_BLOCKED)
            sched_wake_locked(t);
        t = t->next;
    } while (t != cur);
}

/* SIGCHLD targets a parent process, not necessarily its leader task. Prefer
 * an unmasked, non-stopped member; a zombie can never consume a pending signal.
 * If every live member masks SIGCHLD (or is stopped), retain it on one member
 * without changing its mask or continuing a stopped job. Caller holds
 * sched_lock through selection and the existing per-task signal enqueue. */
static void
notify_parent_locked(uint32_t parent_tgid)
{
    if (!parent_tgid)
        return;
    aegis_task_t *cur = sched_current();
    aegis_task_t *t = cur;
    aegis_process_t *recipient = (void *)0;
    int best_rank = 3;
    do {
        if (t->is_user && t->state != TASK_ZOMBIE) {
            aegis_process_t *p = (aegis_process_t *)t;
            if (p->tgid == parent_tgid) {
                int rank = t->state == TASK_STOPPED ? 2 :
                    (p->signal_mask & (1ULL << SIGCHLD)) ? 1 : 0;
                /* Keep the leader preference only among equally suitable
                 * recipients; its mask/state must not strand a worker's signal. */
                if (rank < best_rank ||
                    (rank == best_rank && p->pid == parent_tgid)) {
                    recipient = p;
                    best_rank = rank;
                }
            }
        }
        t = t->next;
    } while (t != cur);

    if (recipient)
        signal_send_pid_locked(recipient->pid, SIGCHLD);
    sched_wake_child_waiters_locked(parent_tgid);
}

/* Common exit path, after publishing TASK_ZOMBIE. A leader's pthread_exit
 * does not orphan the process's children while any other thread survives.
 * This must live here rather than in sys_exit: fatal signals call sched_exit
 * directly too. Caller holds sched_lock across the last-member test,
 * adoption and parent notification. */
static int
reparent_children_locked(aegis_process_t *dying)
{
    aegis_task_t *cur = sched_current();
    aegis_task_t *t = cur->next;
    while (t != cur) {
        if (t->is_user && ((aegis_process_t *)t)->tgid == dying->tgid &&
            t->state != TASK_ZOMBIE)
            return 0;
        t = t->next;
    }

    int adopted_zombie = 0;
    t = cur->next;
    while (t != cur) {
        if (t->is_user) {
            aegis_process_t *child = (aegis_process_t *)t;
            if (child->ppid == dying->tgid) {
                child->ppid = 1;
                if (child->pid == child->tgid && t->state == TASK_ZOMBIE)
                    adopted_zombie = 1;
            }
        }
        t = t->next;
    }
    /* An already-zombie adoptee will never generate another exit event. */
    if (adopted_zombie)
        notify_parent_locked(1);
    return 1;
}

/* Stop notification is emitted only AFTER TASK_STOPPED is visible, under
 * the same lock as waitpid's scan/block transition. */
static void
notify_stopped_parent_locked(aegis_task_t *task)
{
    if (task->is_user) {
        aegis_process_t *p = (aegis_process_t *)task;
        if (p->pid == p->tgid && p->ppid)
            notify_parent_locked(p->ppid);
    }
}

/* Deferred cleanup: dying task's resources cannot be freed before ctx_switch
 * (ctx_switch writes dying->sp; the dying stack is live until the stack pointer switches).
 * Recorded in percpu_t (prev_dying_tcb/stack/stack_pages) and freed at the
 * entry of the next sched_exit call. Per-CPU storage prevents two CPUs
 * exiting tasks simultaneously from overwriting each other's dying state. */

void
sched_exit(void)
{
    {
        aegis_task_t *t = sched_current();
        if (t && t->is_user) {
            aegis_process_t *p = (aegis_process_t *)t;
            proc_trace_log("exit", p->pid, p->ppid, p->exe_path);
        }
    }
    /* ── fd-table teardown MUST run with sched_lock NOT held ──
     * fd_table_unref closes every fd when the refcount hits 0.  The pipe /
     * AF_UNIX / PTY close ops wake their blocked peer via the PUBLIC
     * sched_wake() / waitq_wake_all(), both of which do
     * spin_lock_irqsave(&sched_lock).  sched_lock is a non-recursive ticket
     * lock, so doing this while sched_lock is already held (as the old code
     * did, around the original fd_table_unref site below the lock) is a
     * permanent self-hang on the same CPU.  Hoisting it above the lock
     * acquisition keeps the close-path wakes lock-free, honouring the
     * "producers wake outside any object lock, with sched_lock not held"
     * invariant.
     *
     * Safe to run here without the lock: SYSCALL entry cleared IF
     * (IA32_SFMASK), so 'dying' is the current task and cannot be preempted
     * or migrated; nothing in the sched_lock critical section below must
     * happen before fd teardown (the zombie transition, parent SIGCHLD, and
     * yield all follow it).  fd_table_unref only frees kva-mapped kernel
     * structures (pipe_t / unix_sock_t / pty_pair_t live in higher-half kva,
     * visible from the dying task's own CR3) and never blocks/sleeps, so the
     * later switch to the master PML4 is not a prerequisite. */
    aegis_task_t *exiting = sched_current();
    if (exiting->is_user) {
        aegis_process_t *dp = (aegis_process_t *)exiting;
        /* dp->exit_status was set by sys_exit before calling sched_exit. */
        if (dp->fd_table) {
            fd_table_unref(dp->fd_table);
            dp->fd_table = (fd_table_t *)0;  /* guard against double-unref */
        }
    }

    /* ── Deferred cleanup from the PREVIOUS exiting kernel/orphaned task ──
     * Free TCB + kernel stack of the task that exited last time on this CPU.
     * Safe: ctx_switch has completed; that TCB and stack are no longer live
     * on any CPU.  The prev_dying_* fields are per-CPU (only this CPU reads or
     * writes them) so no lock guards them.
     *
     * MUST run OUTSIDE sched_lock: kva_free_pages now triggers a cross-CPU TLB
     * shootdown (vmm_unmap_page → tlb_shootdown_kernel) which spins for every
     * other CPU to ack the IPI.  A CPU spinning for sched_lock with IF=0 cannot
     * ack until it gets the lock — which this CPU won't release until the
     * shootdown completes → deadlock.  Capture the pointers under a brief
     * irq-save (keeps percpu_self stable), then free with the lock not held. */
    irqflags_t dfl = arch_irq_save();
    percpu_t *pc = percpu_self();
    void    *dying_stack = pc->prev_dying_stack;
    uint64_t dying_stack_pages = pc->prev_dying_stack_pages;
    void    *dying_tcb = pc->prev_dying_tcb;
    int      dying_tcb_pages = dying_tcb &&
                 ((aegis_task_t *)dying_tcb)->is_user ? 2 : 1;
    pc->prev_dying_tcb = NULL;
    arch_irq_restore(dfl);
    if (dying_tcb) {
        kva_free_pages(dying_stack, dying_stack_pages);
        kva_free_pages(dying_tcb, dying_tcb_pages);
    }

    irqflags_t fl = spin_lock_irqsave(&sched_lock);

    /* Switch to master PML4 so kernel structures are safely accessible.
     * TCBs are kva-mapped higher-half VAs visible from any CR3 (pd_hi is
     * shared), so this is a defensive measure rather than a hard requirement. */
    vmm_switch_to(vmm_get_master_pml4());

    aegis_task_t *s_cur = sched_current();
    if (s_cur->is_user) {
        aegis_process_t *dying = (aegis_process_t *)s_cur;
        /* dying->exit_status was set by sys_exit before calling sched_exit. */

        /* The shared fd table was already released at the TOP of sched_exit,
         * BEFORE sched_lock was acquired (dying->fd_table is NULL now).
         * fd_table_unref must run lock-free because pipe/AF_UNIX/PTY close
         * ops wake their blocked peer via sched_wake()/waitq_wake_all(),
         * which re-acquire the non-recursive sched_lock — doing so while we
         * already hold it self-hangs the CPU.  Those wakes still fire while
         * the task is TASK_RUNNING (the zombie transition is below), so woken
         * peers schedule correctly. */

        /* Mark self zombie — stays in the full task list until waitpid
         * reaps, but must be removed from the RUNNING-only run queue
         * immediately so sched_tick does not schedule a dying task. */
        s_cur->state = TASK_ZOMBIE;
        run_list_remove_locked(s_cur);
        int group_exited = reparent_children_locked(dying);
        /* vfork child dying BEFORE exec: thaw the parent's frozen threads so the
         * parent (woken by SIGCHLD below) can run.  Without this the parent stays
         * frozen and the whole tgid deadlocks. */
        if (s_cur->is_user && ((aegis_process_t *)s_cur)->vfork_parent) {
            aegis_task_t *vp = ((aegis_process_t *)s_cur)->vfork_parent;
            vfork_freeze_remove_locked(((aegis_process_t *)vp)->tgid);  /* sched_lock held */
        }

        /* Notify parent of child exit via SIGCHLD.
         * signal_send_pid_locked sets SIGCHLD pending on the parent and
         * calls sched_wake_locked() if the parent is TASK_BLOCKED
         * (sigsuspend path or blocking waitpid path), transitioning it to
         * TASK_RUNNING and inserting it into the run list.  We hold
         * sched_lock here, so we must use the _locked variant to avoid
         * recursive acquisition.
         * Must run before the woken_parent scan so the scan finds the
         * parent in TASK_RUNNING state. */
        if (group_exited && dying->ppid != 0) {
            /* Includes the final sibling exit that makes a zombie leader
             * reapable, even when the parent leader has already exited.
             * A normal pthread_exit is not a process-child death event. */
            notify_parent_locked(dying->ppid);
        }

        /* Find parent for direct ctx_switch (avoids PIT dependency).
         * signal_send_pid may have transitioned the parent BLOCKED→RUNNING;
         * check TASK_RUNNING here.
         *
         * CRITICAL (SMP): only direct-switch to the parent if it is NOT already
         * executing on another CPU (on_cpu < 0).  signal_send_pid_locked wakes a
         * BLOCKED parent to RUNNING with on_cpu == -1 (sched_wake_locked does not
         * claim a CPU) — that is the legitimate fast-path target.  But a parent
         * that is RUNNING with on_cpu >= 0 is currently running elsewhere (e.g.
         * spinning for sched_lock inside its OWN waitpid).  ctx_switch'ing to it
         * would run the SAME task — and its single kernel stack — on two CPUs at
         * once, instantly corrupting that stack (saved context sprayed across it:
         * the SMP concurrent fork/exec corruption).  Skip such a parent and fall
         * through to sched_yield_to_next(); it will reap us itself when it gets
         * the lock, or be picked up by a timer tick. */
        aegis_task_t *woken_parent = (void *)0;
        aegis_task_t *t = s_cur->next;
        while (t != s_cur) {
            if (t->is_user && t->state == TASK_RUNNING && t->on_cpu < 0) {
                aegis_process_t *p = (aegis_process_t *)t;
                if (group_exited && p->tgid == dying->ppid &&
                    (t->waiting_for == 0 || t->waiting_for == dying->tgid)) {
                    woken_parent = t;
                    break;
                }
            }
            t = t->next;
        }

        /* Shutdown detection: scan for remaining RUNNING user tasks.
         * Zombies have is_user=1 but state==TASK_ZOMBIE — they are not live.
         * Without the state check, this scan would never trigger shutdown
         * because the just-zombified task is still in the queue with is_user=1. */
        int live_users = 0;
        t = s_cur->next;
        while (t != s_cur) {
            if (t->is_user && t->state != TASK_ZOMBIE)
                live_users = 1;
            t = t->next;
        }
        if (!live_users) {
            g_rootfs->sync();    /* flush dirty blocks to NVMe before exit */
            printk("[AEGIS] System halted.\n");
            arch_request_shutdown();
        }

        /* Yield — zombie stays in queue until waitpid reaps.
         * Do NOT use the deferred-cleanup (g_prev_dying_tcb) path; that is
         * for non-zombie kernel task exits only.
         *
         * Direct-to-parent switch: if we woke a parent, switch to it
         * immediately instead of calling sched_yield_to_next().
         * sched_yield_to_next starts scanning from zombie->next in the
         * circular queue; when the queue is task_idle→parent→zombie,
         * zombie->next==task_idle and task_idle is picked first.  On AMD
         * bare metal the 8259A PIC IRQ0 may never reach the CPU (LAPIC not
         * in ExtINT/virtual-wire mode), so task_idle's sti+hlt never gets
         * preempted and the parent is never scheduled.  Switching directly
         * to the parent eliminates the PIT dependency for this path. */
        if (woken_parent) {
            aegis_task_t *zombie_task = s_cur;
            /* Defensive regression guard (SMP): the selection above requires
             * woken_parent->on_cpu < 0, so it must not be running on another
             * CPU here.  If it is, claiming + ctx_switch'ing to it would run one
             * task on two CPUs (the kernel-stack-corruption bug fixed alongside
             * this guard).  Survivable-but-shouldn't-happen → WARN_ONCE. */
            WARN_ONCE(woken_parent->on_cpu >= 0 &&
                      woken_parent->on_cpu != (int)pc->cpu_id,
                      "sched_exit: woken_parent already running on another CPU");
            sched_take_locked(woken_parent);
            woken_parent->on_cpu = (int)pc->cpu_id;
            percpu_set_current(woken_parent);
            arch_set_kernel_stack(woken_parent->kernel_stack_top);
            if (woken_parent->is_user) {
                /* sched_exit switched to the master PML4 above; restore the
                 * parent's CR3 and FS.base before resuming it (mirrors every
                 * other pick site — incomplete restores here surface as a
                 * user-context fault, the CR2=0x8 family). */
                vmm_switch_to(((aegis_process_t *)woken_parent)->pml4_phys);
                arch_set_fs_base(woken_parent->fs_base);
            }
            spin_unlock_irqrestore(&sched_lock, fl);
            ctx_switch(zombie_task, woken_parent);
            /* unreachable — zombie never resumes after direct switch */
        } else {
            spin_unlock_irqrestore(&sched_lock, fl);
            sched_yield_to_next();
        }
        /* unreachable — zombie never resumes */
        panic_halt("[SCHED] FAIL: zombie task resumed after exit");
    }

    /* ── Kernel task (non-user) exit path ── */

    /* IF=0 throughout (IA32_SFMASK cleared IF on SYSCALL entry) —
     * no preemption can occur during list manipulation. */
    aegis_task_t *prev = s_cur;
    while (prev->next != s_cur)
        prev = prev->next;

    aegis_task_t *dying_k = s_cur;
    aegis_task_t *next_k  = dying_k->next;
    prev->next            = next_k;

    /* Remove from the RUNNING-only run queue as well.  Capture the next
     * runnable task via the run list so we preserve round-robin order
     * instead of following the full-list successor.  When the run list is
     * empty, fall back to the idle task — the full-list successor could be
     * a BLOCKED task, which must never be switched to (idle used to be a
     * permanent run-list member; it no longer is). */
    run_list_remove_locked(dying_k);
    /* Pick the next runnable task via run_list_next_locked, which SKIPS any task
     * already executing on another CPU (on_cpu >= 0 && != me) and falls back to
     * this CPU's idle.  Using the raw next_run successor here was an SMP bug: it
     * could select a task currently running on another core, then ctx_switch to
     * it — running that task (and its single kernel stack) on two CPUs at once,
     * corrupting the stack.  run_list_next_locked already encodes the correct
     * pick policy used by every other scheduler site. */
    aegis_task_t *next_run = run_list_next_locked(dying_k);
    if (next_run != (aegis_task_t *)0 && next_run != &s_run_sentinel)
        next_k = next_run;
    else if (this_cpu_idle() != (aegis_task_t *)0 && this_cpu_idle() != dying_k)
        next_k = this_cpu_idle();

    s_task_count--;

    if (next_k == dying_k) {  /* last task — everything has exited */
        arch_request_shutdown();
        for (;;) arch_halt();
    }

    next_k->on_cpu = (int)pc->cpu_id;
    percpu_set_current(next_k);
    arch_set_kernel_stack(next_k->kernel_stack_top);

    /* If the next task is a user task, switch to its PML4 AND restore its
     * FS.base (TLS).  The missing arch_set_fs_base was a latent bug: every
     * other pick site sets it before ctx_switch, and neither the ISR-return
     * path nor sysret restores FS.base (it is an MSR, not on the stack), so a
     * user task resumed here ran with a stale/zero FS.base → a musl TLS access
     * (%fs:0x8) faults at linear 0x8 (the CR2=0x8 signature). */
    if (next_k->is_user) {
        vmm_switch_to(((aegis_process_t *)next_k)->pml4_phys);
        arch_set_fs_base(next_k->fs_base);
    }

    /* Record dying kernel task for deferred cleanup at the next sched_exit entry.
     * Must be set AFTER all list manipulation and BEFORE ctx_switch:
     * ctx_switch writes dying_k->sp, so the TCB must remain valid until
     * after the stack pointer switch completes. Per-CPU storage is safe here
     * because sched_lock is held and the dying task runs on this CPU only. */
    pc->prev_dying_stack       = (void *)dying_k->stack_base;
    pc->prev_dying_stack_pages = dying_k->stack_pages;
    pc->prev_dying_tcb         = dying_k;
    spin_unlock_irqrestore(&sched_lock, fl);
    ctx_switch(dying_k, next_k);
    __builtin_unreachable();
}

/* sched_block_locked — block the current task with sched_lock ALREADY HELD by
 * the caller (fl = the flags it captured on acquire).  Releases the lock before
 * switching away.  Lets a caller make "test a condition then block" atomic w.r.t.
 * a waker that runs under sched_lock — closing the classic lost-wakeup window
 * where the waker sees the task still TASK_RUNNING (between the caller's unlock
 * and sched_block's own re-acquire) and skips the wake.  sys_waitpid uses this:
 * it scans for a zombie and, finding none, blocks WITHOUT dropping sched_lock,
 * so a child's sched_exit (which takes sched_lock to zombify + SIGCHLD-wake the
 * parent) is fully ordered either before the scan (parent reaps) or after the
 * parent is BLOCKED (parent gets woken). */
void
sched_block_locked(irqflags_t fl)
{
    aegis_task_t *old = sched_current();

    /* Lost-wakeup guard. If a wake landed after the caller registered its
     * waiter but before we took sched_lock, wake_pending is set: consume it and
     * return WITHOUT blocking so the caller re-checks its condition (all
     * sched_block callers loop). The whole check-and-block below runs under
     * sched_lock, and sched_wake_locked sets wake_pending under the same lock,
     * so a waker is fully ordered either before this check (→ we early-return)
     * or after we mark BLOCKED (→ it does a normal wake). Without this, a wake
     * in that window would be clobbered by state=BLOCKED → sleep forever. */
    if (old->wake_pending) {
        old->wake_pending = 0;
        spin_unlock_irqrestore(&sched_lock, fl);
        return;
    }

    old->state = TASK_BLOCKED;

    /* Pick the next runnable task, skipping any running on another CPU, from
     * old's run-list position (round-robin preserved).  Must run BEFORE
     * removing old so run_list_next_locked starts from old->next_run.  If old
     * is the only candidate it returns, fall back to this CPU's idle (old is
     * about to block and must not be switched to). */
    aegis_task_t *next = run_list_next_locked(old);
    run_list_remove_locked(old);

    /* Note: the task remains in the FULL circular list (next/prev via `next`)
     * so sched_exit's signal_send_pid scan and waitpid iteration can still
     * find it by pid.  It is only removed from the RUNNING-only run queue. */

    if (next == old || next == (aegis_task_t *)0)
        next = this_cpu_idle();
    if (next == (aegis_task_t *)0) {
        /* No runnable task AND no idle task registered.  The idle task is
         * spawned before sched_start on every arch, so this is a genuine
         * bug (blocking before the scheduler exists, or corruption). */
        panic_halt("[SCHED] FAIL: sched_block with no runnable task and no idle task");
    }
    next->on_cpu = (int)percpu_self()->cpu_id;
    percpu_set_current(next);

    /* Update TSS RSP0 and percpu.kernel_stack for the incoming task
     * before ctx_switch so the next syscall from this task uses its own
     * kernel stack, not the stack of whatever task ran last. */
    arch_set_kernel_stack(next->kernel_stack_top);

    /* Set FS.base for the incoming task before ctx_switch. */
    if (next->is_user)
        arch_set_fs_base(next->fs_base);

    spin_unlock_irqrestore(&sched_lock, fl);
    ctx_switch(old, next);

    /* Resumed: consume the wake_pending the waker set when it unblocked us so
     * it does not linger and spuriously short-circuit this task's NEXT block.
     * Single-core safe — only this task runs here after ctx_switch returns; on
     * SMP a concurrent fresh wake racing this clear just re-arms wake_pending
     * for a condition the caller's loop will re-check, so nothing is lost. */
    old->wake_pending = 0;

    /* Restore CR3 for the incoming user task after ctx_switch returns.
     * sched_exit switches to master PML4 before context-switching to this
     * task (via sched_yield_to_next).  Without this restore, a user task
     * that was unblocked by sched_exit would resume with master PML4 loaded,
     * causing any copy_to_user call (e.g. sys_waitpid wstatus write) to #PF
     * because user stack pages are only mapped in the process's user PML4. */
    aegis_task_t *resumed = sched_current();
    if (resumed->is_user)
        vmm_switch_to(((aegis_process_t *)resumed)->pml4_phys);

    /* Restore FS.base for the incoming user task after ctx_switch returns.
     * sched_tick does this in its path; sched_block must mirror it.
     * Without this, a user task that was blocked while another user task
     * ran and set a different FS_BASE would resume with the wrong FS_BASE,
     * corrupting TLS access (__errno_location, stack canary, etc.). */
    if (resumed->is_user)
        arch_set_fs_base(resumed->fs_base);
}

/* sched_block — acquire sched_lock and block (the common case, for callers that
 * do NOT already hold it: wait_event, nanosleep, futex, vfork, sigsuspend). */
void
sched_block(void)
{
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    sched_block_locked(fl);
}

void
sched_wake_locked(aegis_task_t *task)
{
    if (!task || task->state == TASK_ZOMBIE)
        return;
    /* Caller holds sched_lock.  Flip state to TASK_RUNNING and insert the
     * task into the RUNNING-only run queue if it is not already there.
     *
     * The atomic-release state write (M1 audit fix) is preserved: sched_tick
     * reads task->state without the lock under some paths, and the release
     * ordering makes the state flip visible to other CPUs along with any
     * wake-up condition the caller arranged before invoking us. */
    /* Record the wake even if the task has not blocked yet — it may be in the
     * window between registering its waiter and calling sched_block(). The flag
     * makes that sched_block() return immediately instead of losing this wake
     * (consumed there). run_list_insert_locked is a no-op if the task is still
     * in the run list (RUNNING, not yet blocked), so this is safe either way. */
    uint32_t was_running = task->state == TASK_RUNNING;
    task->wake_pending = 1;
    __atomic_store_n(&task->state, TASK_RUNNING, __ATOMIC_RELEASE);
    /* A wake before sched_block marks the task blocked is represented solely
     * by wake_pending.  Conversely, a wake after the state flip must remain
     * queued even if ctx_switch has not cleared on_cpu yet; remote pickers will
     * skip it until its live stack is safely suspended. */
    if (!(s_sched_policy == SCHED_POLICY_FAIR && was_running &&
          task->on_cpu >= 0))
        run_list_insert_locked(task);
}

void
sched_dequeue_locked(aegis_task_t *task)
{
    /* Public wrapper for run-queue removal.  Caller must hold sched_lock.
     *
     * Needed by sys_exit_group when force-zombifying sibling threads: a
     * bare `state = TASK_ZOMBIE` write is no longer sufficient now that
     * pick-next walks the RUNNING-only run list (the list membership, not
     * the state field, is what sched_tick consults), so the task must be
     * unlinked in the same critical section as the state flip or the
     * scheduler keeps switching into a zombie. */
    run_list_remove_locked(task);
}

void
sched_wake(aegis_task_t *task)
{
    /* Public entry — acquires sched_lock.  Most callers (pipe close,
     * socket rx, futex wake, signal_send_pid outside sched_exit) do not
     * hold sched_lock, so they use this variant.
     *
     * sched_exit → signal_send_pid_locked → sched_wake_locked takes the
     * other path because sched_lock is already held there. */
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    sched_wake_locked(task);
    spin_unlock_irqrestore(&sched_lock, fl);
}

void
sched_stop(aegis_task_t *task)
{
    irqflags_t fl = spin_lock_irqsave(&sched_lock);

    aegis_task_t *cur = sched_current();
    if (task != cur) {
        /* Stopping a different task: flip state and remove from run list. */
        task->state = TASK_STOPPED;
        run_list_remove_locked(task);
        notify_stopped_parent_locked(task);
        spin_unlock_irqrestore(&sched_lock, fl);
        return;
    }

    /* Self-stop: mirrors sched_block exactly, but sets TASK_STOPPED. */
    aegis_task_t *old = cur;

    old->state = TASK_STOPPED;
    notify_stopped_parent_locked(old);

    /* Pick next runnable, skipping tasks running on other CPUs (see
     * sched_block).  Must run before removing old so the walk starts from
     * old's position. */
    aegis_task_t *next = run_list_next_locked(old);
    run_list_remove_locked(old);

    if (next == old || next == (aegis_task_t *)0)
        next = this_cpu_idle();
    if (next == (aegis_task_t *)0)
        panic_halt("[SCHED] FAIL: sched_stop with no runnable task and no idle task");
    next->on_cpu = (int)percpu_self()->cpu_id;
    percpu_set_current(next);

    arch_set_kernel_stack(next->kernel_stack_top);

    if (next->is_user)
        arch_set_fs_base(next->fs_base);

    spin_unlock_irqrestore(&sched_lock, fl);
    ctx_switch(old, next);

    /* After ctx_switch returns (SIGCONT has resumed us), restore CR3 + FS.base.
     * Mirrors sched_block tail exactly. */
    aegis_task_t *resumed = sched_current();
    if (resumed->is_user)
        vmm_switch_to(((aegis_process_t *)resumed)->pml4_phys);

    if (resumed->is_user)
        arch_set_fs_base(resumed->fs_base);
}

void
sched_resume(aegis_task_t *task)
{
    /* Mirrors sched_wake: flip state back to RUNNING and insert the task
     * into the run queue.  Works for both TASK_STOPPED and TASK_BLOCKED
     * (SIGCONT while blocked on a read must also let the read return EINTR).
     * Acquires sched_lock; no caller currently holds it when calling this. */
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    __atomic_store_n(&task->state, TASK_RUNNING, __ATOMIC_RELEASE);
    run_list_insert_locked(task);
    spin_unlock_irqrestore(&sched_lock, fl);
}

void
sched_yield_to_next(void)
{
    irqflags_t fl = spin_lock_irqsave(&sched_lock);

    aegis_task_t *old = sched_current();
    /* Fair tasks are not queued while executing. Account and return the
     * yielding task to its local queue before selecting its successor. */
    sched_put_prev_locked(old);
    /* old may or may not still be in the run list (zombie callers remove
     * it before invoking us).  run_list_next_locked handles both, and
     * falls back to the idle task when the run list is empty. */
    aegis_task_t *next = run_list_next_locked(old);
    if (next == (aegis_task_t *)0)
        panic_halt("[SCHED] FAIL: sched_yield_to_next with no runnable task and no idle task");
    if (next == old) {
        /* Only one runnable task (old itself) — nothing to switch to.
         * Caller is expected to have removed old from the run list before
         * calling; if we end up with old still as the only option, just
         * return and let the original context continue. */
        spin_unlock_irqrestore(&sched_lock, fl);
        return;
    }
    next->on_cpu = (int)percpu_self()->cpu_id;
    percpu_set_current(next);
    arch_set_kernel_stack(next->kernel_stack_top);

    /* Set FS.base for the incoming task before ctx_switch. */
    if (next->is_user)
        arch_set_fs_base(next->fs_base);

    spin_unlock_irqrestore(&sched_lock, fl);
    ctx_switch(old, next);

    /* Restore CR3 for the incoming user task after ctx_switch returns.
     * sched_exit calls vmm_switch_to(master_pml4) at its top, then calls
     * sched_yield_to_next to switch away from the dying task.  The task
     * that resumes here would have master PML4 loaded; any subsequent
     * copy_to_user (e.g. sys_waitpid wstatus write) would #PF because the
     * user stack pages are only mapped in the process's user PML4. */
    aegis_task_t *resumed = sched_current();
    if (resumed->is_user)
        vmm_switch_to(((aegis_process_t *)resumed)->pml4_phys);

    /* Restore FS.base for the incoming user task after ctx_switch returns.
     * sched_tick does this in its path; sched_yield_to_next must mirror it.
     * Without this, a user task that was blocked while another user task
     * ran and set a different FS_BASE would resume with the wrong FS_BASE,
     * corrupting TLS access (__errno_location, stack canary, etc.). */
    if (resumed->is_user)
        arch_set_fs_base(resumed->fs_base);
}

void
sched_start(void)
{
    aegis_task_t *first = sched_current();
    if (!first) {
        printk("[SCHED] FAIL: sched_start called with no tasks\n");
        panic_halt("[SCHED] FAIL: sched_start called with no tasks");
    }

    /* First entry must obey the same policy transition as every later pick.
     * Fair executing tasks are NOT queued. Leaving first queued let its first
     * blocking wait select itself ahead of a runnable child; without an idle
     * task that panicked, and with one it needlessly stalled until a tick. */
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    sched_take_locked(first); /* RR deliberately retains its circular run list */
    first->on_cpu = (int)percpu_self()->cpu_id;  /* BSP claims the first task */
    s_sched_ready = 1;  /* guard: sched_tick now safe to context-switch */
    spin_unlock_irqrestore(&sched_lock, fl);
    printk("[SCHED] OK: %s scheduler started, %u tasks\n",
           sched_policy_name(), s_task_count);

    /* One-way switch into the first task.
     *
     * IMPORTANT: Do NOT enable interrupts and return here. If we returned to
     * the idle loop and the first timer tick fired from there, sched_tick would call
     * ctx_switch(task_kbd, task_heartbeat) while RSP is deep in the ISR frame.
     * ctx_switch would save the ISR stack pointer into task_kbd->sp, corrupting
     * the TCB. Resuming task_kbd later would load a garbage stack pointer and crash.
     *
     * Fix: switch directly into the first task using a stack-local dummy TCB.
     * ctx_switch saves our current stack pointer into dummy.sp (which we immediately
     * abandon). The first task starts on its own correctly-constructed initial
     * stack. Each task enables interrupts at startup (arch-specific).
     *
     * sched_start() never returns.
     */
    arch_set_kernel_stack(first->kernel_stack_top);
    /* sched_start always enters the first task (kbd, a kernel task).
     * No CR3 switch here: if the first task is a user task, proc_enter_user
     * handles the PML4 switch before iretq (same as the timer-preemption
     * first-entry path). */

    /* dummy is outgoing-only: ctx_switch writes dummy.sp and fxsaves the
     * live FPU state into dummy.fpu_state (x86), both immediately abandoned.
     * The compiler 16-byte-aligns the local because the fpu_state member's
     * alignment propagates to the struct — FXSAVE requires it. */
    aegis_task_t dummy;
    ctx_switch(&dummy, first);
    __builtin_unreachable();
}

void
sched_tick(void)
{
    if (!s_sched_ready)                    /* PIT fires before sched_start */
        return;
    aegis_task_t *cur = sched_current();
    if (!cur)                              /* no tasks spawned yet */
        return;

    spin_lock(&sched_lock);

    /* Wake any tasks whose nanosleep deadline has passed.
     *
     * We still need to iterate the FULL task list (`next`) here because
     * sleeping tasks are TASK_BLOCKED and therefore NOT in the RUNNING-only
     * run queue.  The run queue does not contain them, so we cannot use it
     * to find them.  Once a sleeping task's deadline expires we flip its
     * state to TASK_RUNNING and insert it into the run list. */
    if (percpu_self()->cpu_id == 0) {
        uint64_t now = arch_get_ticks();
        aegis_task_t *t = cur->next;
        aegis_task_t *stop = cur;
        do {
            if (t->state == TASK_BLOCKED && t->sleep_deadline != 0 &&
                now >= t->sleep_deadline) {
                t->sleep_deadline = 0;
                t->state = TASK_RUNNING;
                run_list_insert_locked(t);
            }
            t = t->next;
        } while (t != stop);
    }

    aegis_task_t *old = cur;
    /* Return the current task to its policy queue, then choose the next task.
     * Round-robin keeps the current task linked and rotates from its successor;
     * fair scheduling accounts runtime, inserts it by vruntime, and takes the
     * least-served task.  Neither policy scans blocked/zombie/stopped tasks. */
    sched_put_prev_locked(old);
    aegis_task_t *next = run_list_next_locked(old);
    if (next == (aegis_task_t *)0 || next == old) {
        /* Nothing else runnable — stay on `cur`. */
        spin_unlock(&sched_lock);
        return;
    }
    next->on_cpu = (int)percpu_self()->cpu_id;
    percpu_set_current(next);

    arch_set_kernel_stack(next->kernel_stack_top);

    /* Set FS.base for the incoming task before ctx_switch so that the task
     * enters user space (or resumes) with the correct TLS pointer.
     * Must be paired with the arch_set_fs_base after ctx_switch (for the
     * outgoing task's subsequent resume). */
    if (next->is_user)
        arch_set_fs_base(next->fs_base);

    /*
     * CR3 switch policy in sched_tick:
     *
     * sched_tick always runs inside isr_common_stub which switches to the
     * master PML4 at interrupt entry.  sched_tick therefore always executes
     * with the master PML4 loaded, regardless of whether the interrupted task
     * was a kernel or user task.
     *
     * (a) Switching TO a user task: do NOT switch CR3 here.  The switch to
     *     the user PML4 is performed by proc_enter_user (first entry) or by
     *     isr_common_stub's saved-CR3 restore (subsequent preemptions).
     *
     *     CRITICAL: sched_tick runs on the OUTGOING kernel task's kva-mapped
     *     stack.  Calling vmm_switch_to(user_pml4) from mid-sched_tick would
     *     switch away from the task being context-switched out while its stack
     *     is still live on the CPU — the next stack access would use the wrong
     *     CR3 context.  CR3 switches happen only in proc_enter_user (ring-3
     *     entry) and sched_exit (task teardown).
     *
     * (b) Switching FROM a user task to a kernel task: isr_common_stub
     *     already switched to master PML4 at interrupt entry.  No further
     *     CR3 switch is needed here.
     */

    /* ctx_switch is declared in arch.h with a forward struct declaration.
     * It saves old->sp, loads next->sp, and returns into new task. */
    spin_unlock(&sched_lock);
    ctx_switch(old, next);

    /* Restore the incoming user process's FS base.
     * This must run AFTER ctx_switch returns (sched_current() is now the new task).
     * proc_enter_user handles only the first entry; preempted tasks resume
     * via isr_common_stub which does not reload FS.base. IF=0 here (PIT ISR). */
    aegis_task_t *resumed = sched_current();
    if (resumed->is_user) {
#ifdef __aarch64__
        /* arm64 has no per-task TTBR0 save/restore in the exception vectors
         * (x86 does it in isr_common_stub via the saved CR3). So the timer-
         * preemption resume path MUST reload the resumed task's address
         * space here — otherwise the RESTORE_ALL+eret returns to EL0 with
         * whatever TTBR0 was active (the preempted-out task's or master),
         * and the resumed task's code faults with a level-0 instruction
         * abort. The cooperative yields (sched_block/stop/resume) already
         * do this; sched_tick is the preemption twin. */
        vmm_switch_to(((aegis_process_t *)resumed)->pml4_phys);
#endif
        arch_set_fs_base(resumed->fs_base);
    }
}

/* dump_all_tasks — stackshot.  Walk the circular all-task list and print each
 * task's identity/state plus a kernel backtrace.  See stackshot.h for what
 * `blocking` selects and why the trylock mode is panic-path-only. */
void
dump_all_tasks(const char *reason, int blocking)
{
    aegis_task_t *cur = sched_current();
    printk("[STACKSHOT] ==== all tasks (%s) ====\n", reason ? reason : "?");
    if (!cur) {
        printk("[STACKSHOT] no current task\n");
        return;
    }

    irqflags_t fl;
    int locked;
    if (blocking) {
        /* Healthy-system caller: the list MUST NOT mutate under the walk — a
         * concurrent waitpid reaper frees the PCB that `t->next` points at. */
        fl = spin_lock_irqsave(&sched_lock);
        locked = 1;
    } else {
        fl = arch_irq_save();
        locked = spin_trylock(&sched_lock);
        if (!locked)
            printk("[STACKSHOT] WARN: sched_lock busy; walk may be inconsistent\n");
    }

    aegis_task_t *t = cur;
    int n = 0;
    do {
        const char *name = "<kthread>";
        uint32_t pid = 0, ppid = 0, tgid = 0;
        if (t->is_user) {
            aegis_process_t *proc = (aegis_process_t *)t;
            name = proc->exe_path[0] ? proc->exe_path : "<user>";
            pid  = proc->pid;
            /* ppid/tgid are what distinguish a thread from a process here, and
             * a stuck waitpid is almost always a question of which task the
             * exit notification was aimed at — without them a stackshot of a
             * hung thread group cannot be read. */
            ppid = proc->ppid;
            tgid = proc->tgid;
        }
        const char *mark = (t == cur) ? " <== current" : "";
        /* printk has no %d; on_cpu is int32 (-1 when not running on any CPU). */
        if (t->on_cpu < 0)
            printk("[STACKSHOT] pid=%u ppid=%u tgid=%u %s state=%u on_cpu=-1 "
                   "sc=%u wait=%u%s\n",
                   pid, ppid, tgid, name, t->state, t->last_syscall,
                   t->waiting_for, mark);
        else
            printk("[STACKSHOT] pid=%u ppid=%u tgid=%u %s state=%u on_cpu=%u "
                   "sc=%u wait=%u%s\n",
                   pid, ppid, tgid, name, t->state, (uint32_t)t->on_cpu,
                   t->last_syscall, t->waiting_for, mark);

        if (t == cur) {
            print_backtrace_from((uint64_t)__builtin_frame_address(0), 12);
        } else if (t->on_cpu >= 0) {
            printk("    [running on cpu%u - live stack elsewhere]\n",
                   (uint32_t)t->on_cpu);
        } else {
            /* Saved ctx_switch frame.  ctx_switch pushes rbx,rbp,r12,r13,r14,r15
             * then stores rsp into ->sp, so from the saved sp:
             *   [+0]=r15 [+8]=r14 [+16]=r13 [+24]=r12 [+32]=rbp [+40]=rbx
             *   [+48]=return address. */
            uint64_t sp = t->sp;
            if (sp >= 0xFFFFFFFF80000000ULL && !(sp & 7ULL)) {
                uint64_t *s = (uint64_t *)sp;
                uint64_t resume = s[6];
                if (resume >= 0xFFFFFFFF80000000ULL)
                    printk("    [resume] 0x%lx\n", resume);
                print_backtrace_from(s[4], 12);
            } else {
                printk("    [no saved frame: sp=0x%lx]\n", sp);
            }
        }
        t = t->next;
    } while (t != cur && ++n < 256);

    if (locked)
        spin_unlock(&sched_lock);
    arch_irq_restore(fl);
    printk("[STACKSHOT] ==== end (%u tasks) ====\n", (uint32_t)(n + 1));
}
