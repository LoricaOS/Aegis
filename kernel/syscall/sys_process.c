/* sys_process.c — Process lifecycle syscalls: exit, fork, clone, waitpid */
#include "sys_impl.h"
#include "sched.h"
#include "proc.h"
#include "signal.h"
#include "vfs.h"
#include "vmm.h"
#include "kva.h"
#include "tty.h"
#include "printk.h"
#include "trace.h"
#include "arch.h"
#ifndef __aarch64__
#include "idt.h"  /* cpu_state_t restored by isr_post_dispatch */
#endif
#include "futex.h"
#include "vma.h"
#include "tlb.h"   /* tlb_flush_all_cpus — COW write-protect SMP shootdown */

/* Boot-flag globals (parsed from the kernel cmdline in main.c). See proc.h. */
int g_cow_fork     = 1;   /* DEFAULT-ON; `nocow` cmdline forces eager copy     */
int g_perfbench_mm = 0;   /* `perfbench_mm` — print [PERFMM] fork timing     */

/*
 * sys_sched_yield — syscall 24
 *
 * Yield the CPU to the next runnable task, staying runnable ourselves. Was
 * aliased to nanosleep(0) on arm64 — which, with tv_nsec==0, computes a 0-tick
 * deadline and returns WITHOUT yielding at all (a no-op), so a cooperative
 * spin-loop calling sched_yield() never actually gave up the CPU. This is the
 * real thing: rotate to the next task via the scheduler (a no-op only when we
 * are the sole runnable task, which is correct).
 */
uint64_t
sys_sched_yield(void)
{
    sched_yield_to_next();
    return 0;
}

/* sched_lock protects the global circular task list (and the RUNNING-only
 * run queue) — defined in sched.c.  Every ->next walk in this file must
 * hold it: sched_add (fork/clone/spawn) and the sys_waitpid zombie unlink
 * mutate the chain concurrently on SMP. */
extern spinlock_t sched_lock;

/* s_fork_count — occupied user-task slots, capped at MAX_PROCESSES.
 * Incremented by fork/clone (here) and spawn (proc_inc_fork_count),
 * decremented when a process or thread is reaped. Plain int updates would lose
 * counts under SMP, so all accesses use __atomic builtins (RELAXED:
 * pure resource counter, no ordering conveyed).  The check-then-inc in
 * fork/clone is not a single atomic op, so concurrent forks at the limit
 * can overshoot by at most (#CPUs - 1) — accepted, like Linux. */
static uint32_t s_fork_count = 1;  /* starts at 1 for init */

static int reap_group_zombies(uint32_t tgid);

uint32_t proc_fork_count(void)
{
    return __atomic_load_n(&s_fork_count, __ATOMIC_RELAXED);
}

void proc_inc_fork_count(void)
{
    __atomic_fetch_add(&s_fork_count, 1, __ATOMIC_RELAXED);
}

/* Count the caller's direct child processes — live AND zombie, since both hold
 * a process-table slot until reaped. Threads drop out of the count by design:
 * a CLONE_THREAD child shares its creator's tgid (and carries parent->ppid,
 * not parent->tgid, as its ppid), so a group's own threads never match the
 * ppid/tgid test. Backs the per-parent fork cap (AEGIS_MAX_CHILDREN_PER_PROC):
 * one process cannot monopolize the global table with its own children.
 * Caller must hold sched_lock — every ->next walk in this file does. Approximate
 * by design: a concurrent fork can land between this walk and sched_add,
 * overshooting by at most (#CPUs - 1), exactly like the s_fork_count check. */
static uint32_t
proc_child_count(aegis_process_t *parent)
{
    aegis_task_t *cur = &parent->task;
    const uint32_t my_tgid = parent->tgid;
    uint32_t n = 0;
    for (aegis_task_t *t = cur->next; t != cur; t = t->next) {
        if (!t->is_user)
            continue;
        aegis_process_t *p = (aegis_process_t *)t;
        if (p->ppid == my_tgid && p->tgid != my_tgid)
            n++;
    }
    return n;
}

int
proc_child_limit_reached(aegis_process_t *parent)
{
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    uint32_t n = proc_child_count(parent);
    spin_unlock_irqrestore(&sched_lock, fl);
    return n >= AEGIS_MAX_CHILDREN_PER_PROC;
}

/* ── Clone flags (Linux ABI) ──────────────────────────────────────────────── */
#define CLONE_VM             0x00000100u
#define CLONE_FS             0x00000200u
#define CLONE_FILES          0x00000400u
#define CLONE_SIGHAND        0x00000800u
#define CLONE_VFORK          0x00004000u
#define CLONE_THREAD         0x00010000u
#define CLONE_SYSVSEM        0x00040000u
#define CLONE_SETTLS         0x00080000u
#define CLONE_PARENT_SETTID  0x00100000u
#define CLONE_CHILD_CLEARTID 0x00200000u
#define CLONE_CHILD_SETTID   0x01000000u
#define CLONE_DETACHED       0x00400000u   /* legacy no-op; musl pthread sets it */

/* Flags we recognise. Some are real semantics (VM/THREAD/SETTLS/…), others
 * (DETACHED) are legacy no-ops the C library still ORs in. Any bit OUTSIDE this
 * mask is unimplemented and must be REJECTED rather than silently downgraded to
 * a plain thread clone: a caller asking for CLONE_NEWUSER / CLONE_NEWPID /
 * CLONE_NEW{NET,NS,UTS,IPC} expects real namespace isolation, and CLONE_PIDFD /
 * CLONE_IO / CLONE_PTRACE expect their documented behavior.
 *
 * CLONE_DETACHED IS in the mask: musl's pthread_create unconditionally sets it
 * (src/thread/pthread_create.c) — omitting it would EINVAL every thread create
 * and break all userspace threading (the audit-branch mask had this bug). */
#define CLONE_IMPLEMENTED_MASK \
    (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_VFORK | \
     CLONE_THREAD | CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID | \
     CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID | CLONE_DETACHED)

/* Only threads remain in the parent's security principal. A new process
 * inherits restrictions, never usable caps or latent session/identity grants.
 * Snapshot under the publication lock so threads cannot copy torn authority.
 * An inactive ceiling stays inactive: exec may issue fresh trusted policy,
 * but an existing active ceiling must constrain that issuance forever. */
static void
init_child_authority(aegis_process_t *child, const aegis_process_t *parent,
                     int is_thread)
{
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    __builtin_memcpy(child->cap_ceiling, parent->cap_ceiling,
                     sizeof(child->cap_ceiling));
    child->cap_ceiling_active = parent->cap_ceiling_active;
    if (is_thread) {
        __builtin_memcpy(child->caps, parent->caps, sizeof(child->caps));
        child->authenticated = parent->authenticated;
        child->admin_session = parent->admin_session;
        child->admin_session_firstboot = parent->admin_session_firstboot;
        child->auth_uid = parent->auth_uid;
        child->auth_gid = parent->auth_gid;
    } else {
        __builtin_memset(child->caps, 0, sizeof(child->caps));
        child->authenticated = 0;
        child->admin_session = 0;
        child->admin_session_firstboot = 0;
        child->auth_uid = AUTH_ID_NONE;
        child->auth_gid = AUTH_ID_NONE;
    }
    spin_unlock_irqrestore(&sched_lock, fl);
}

/*
 * sys_exit — syscall 60
 *
 * arg1 = exit code (stored in proc->exit_status, returned by waitpid)
 * Calls sched_exit_task() which never returns.
 */
uint64_t
sys_exit(uint64_t arg1)
{
    int init_exit = 0;
    if (sched_current()->is_user) {
        aegis_process_t *proc = current_proc();
        proc->exit_status = arg1 & 0xFF;

        /* clear_child_tid: write 0 and futex wake (for pthread_join) */
        if (sched_current()->clear_child_tid) {
            uint32_t zero = 0;
            uint64_t addr = sched_current()->clear_child_tid;
            if (user_ptr_valid(addr, sizeof(zero)) &&
                copy_to_user((void *)(uintptr_t)addr, &zero, sizeof(zero)) == 0)
                futex_wake_addr(addr, 1, proc->pml4_phys);
        }

        /* Session leader exit: SIGHUP + SIGCONT to foreground group */
        if (proc->pid == proc->sid) {
            tty_t *ctty = tty_find_controlling(proc->sid);
            if (ctty && ctty->fg_pgrp) {
                signal_send_pgrp(ctty->fg_pgrp, SIGHUP);
                signal_send_pgrp(ctty->fg_pgrp, SIGCONT);
                ctty->session_id = 0; /* disassociate terminal */
            }
        }

        init_exit = proc->pid == 1;
    }
    sched_exit_task(init_exit);
    __builtin_unreachable();
}

/*
 * thread_group_teardown — kill every OTHER thread in the caller's thread group
 * and do not return until each one is really, verifiably gone.
 *
 * Both callers (sys_exit_group and sys_execve) are about to destroy state the
 * whole group shares, so POSIX requires the group to be a single thread first.
 *
 * WHY NOT ZOMBIFY IN PLACE (what this replaces): flipping a sibling to
 * TASK_ZOMBIE + sched_dequeue_locked stops it being *scheduled*, but it does
 * not unwind anything the sibling left behind:
 *   - a thread parked in wait_event*() has a STACK-ALLOCATED waitq_entry_t
 *     still linked into a pipe/PTY/socket waitq;
 *   - a thread in FUTEX_WAIT still owns a pool slot pointing at its TCB.
 * waitpid then frees both the stack and the PCB (kva_free_pages), so the next
 * waitq_wake_all/futex_wake_addr over that queue walks freed memory and hands
 * sched_wake() whatever now occupies it — a run-list splice into an
 * attacker-shaped "task" whose ->sp ctx_switch loads. Ring 0 from baseline
 * caps (THREAD_CREATE is baseline). It also freed the kernel stack of a
 * sibling still executing on another CPU.
 *
 * INSTEAD: set SIGKILL and WAKE each sibling, then wait. SIGKILL is unmaskable
 * and uncatchable, so every blocking primitive's own exit path runs —
 * waitq_remove, futex slot release, fd_table_unref — and the sibling reaches
 * sched_exit() by itself. That is the only way those unwinds can happen: the
 * waitq an entry is linked into is known to the blocked task and to nobody
 * else (sys_poll registers on many queues at once, so there is no single
 * back-pointer we could chase from here).
 *
 * The wait is on TASK_ZOMBIE **and** on_cpu < 0: a task publishes ZOMBIE in
 * sched_exit while still running on its own kernel stack, and does not leave
 * it until the final ctx_switch (which is where on_cpu = -1 is published).
 * Same invariant sys_waitpid's reaper spins on before freeing a stack.
 *
 * TIE-BREAK: if another thread is concurrently tearing the same group down, it
 * has set SIGKILL on US. Rather than two threads waiting on each other
 * forever, whoever sees its own kill first stops and dies. Two threads racing
 * into exit_group both die, which is the requested outcome; a thread racing
 * execve against exit_group dies, which is also correct (the exit wins). Two
 * threads racing execve against each other can both lose, killing the process
 * — a legitimate outcome for a program with that bug, and fail-closed.
 */
void
thread_group_teardown(void)
{
    aegis_task_t *cur = sched_current();
    if (!cur->is_user)
        return;
    uint32_t my_tgid = ((aegis_process_t *)cur)->tgid;

    for (;;) {
        /* Lost the race to a concurrent teardown — die instead of deadlocking.
         * sched_exit() does not return. */
        if (signal_fatal_pending())
            sched_exit();

        int live = 0;
        irqflags_t fl = spin_lock_irqsave(&sched_lock);
        aegis_task_t *t = cur->next;
        while (t != cur) {
            if (t->is_user && ((aegis_process_t *)t)->tgid == my_tgid) {
                if (t->state != TASK_ZOMBIE) {
                    live = 1;
                    signal_enqueue_locked(t, SIGKILL);
                } else if (__atomic_load_n(&t->on_cpu, __ATOMIC_ACQUIRE) >= 0) {
                    live = 1;   /* zombie, but still on its own kernel stack */
                }
            }
            t = t->next;
        }
        spin_unlock_irqrestore(&sched_lock, fl);

        if (!live)
            return;
        /* The syscall can still have interrupts masked, and a yield can
         * pick this same task again. A sibling releasing its kernel stack
         * on another CPU may need our TLB acknowledgment to finish. */
        tlb_poll_incoming();
        sched_yield_to_next();
    }
}

/* ── exit_group ────────────────────────────────────────────────────────── */
uint64_t sys_exit_group(uint64_t arg1)
{
    int init_exit = 0;
    aegis_task_t *cur = sched_current();
    if (cur->is_user) {
        aegis_process_t *proc = (aegis_process_t *)cur;
        proc->exit_status = arg1 & 0xFF;

        /* Kill all other threads in the group and wait for them to unwind.
         * The clear_child_tid writes the old in-place zombification did here
         * are gone with it: they existed so a pthread_join'er would wake, and
         * after this call there is no thread left in the group to join. */
        thread_group_teardown();

        /* Session leader exit: SIGHUP + SIGCONT to foreground group */
        if (proc->pid == proc->sid) {
            tty_t *ctty = tty_find_controlling(proc->sid);
            if (ctty && ctty->fg_pgrp) {
                signal_send_pgrp(ctty->fg_pgrp, SIGHUP);
                signal_send_pgrp(ctty->fg_pgrp, SIGCONT);
                ctty->session_id = 0; /* disassociate terminal */
            }
        }

        init_exit = proc->pid == 1 || proc->tgid == 1;
    }
    sched_exit_task(init_exit);
    __builtin_unreachable();
}

/* Resume a fork/clone child at the caller's syscall return, with a zero
 * return value and the caller-selected user stack. This frame is separate
 * from the fresh ELF entry path, which has no saved user registers. */
static void
build_child_frame(aegis_process_t *child, uint8_t *kstack,
                  const syscall_frame_t *frame, uint64_t user_sp,
                  uint64_t u_rdi, uint64_t u_rsi, uint64_t u_rdx)
{
    uint8_t *top = kstack + AEGIS_STACK_SIZE;
#ifdef __aarch64__
    (void)u_rdi; (void)u_rsi; (void)u_rdx;
    /* fork_child_return restores the same SAVE_ALL frame as vectors.S. */
    syscall_frame_t *saved = (syscall_frame_t *)(top - sizeof(*saved));
    *saved = *frame;
    saved->regs[0] = 0;
    saved->user_sp = user_sp;
    uint64_t *sp = (uint64_t *)saved - 12;
    __builtin_memset(sp, 0, 12 * sizeof(*sp));
    sp[1] = (uintptr_t)fork_child_return;  /* ctx_switch x30 */
#else
    /* SYSCALL leaves RIP in rcx and RFLAGS in r11. rdi/rsi/rdx arrive
     * separately from the frame. musl vfork keeps its return PC in rdx. */
    cpu_state_t *saved = (cpu_state_t *)(top - sizeof(*saved));
    *saved = (cpu_state_t){
        .r15 = frame->r15, .r14 = frame->r14, .r13 = frame->r13, .r12 = frame->r12,
        .r11 = frame->rflags, .r10 = frame->r10, .r9 = frame->r9, .r8 = frame->r8,
        .rbp = frame->rbp, .rdi = u_rdi, .rsi = u_rsi, .rdx = u_rdx,
        .rcx = frame->rip, .rbx = frame->rbx, .rax = 0,
        .vector = 0, .error_code = 0,
        .rip = frame->rip, .cs = ARCH_USER_CS, .rflags = frame->rflags,
        .rsp = user_sp, .ss = ARCH_USER_DS,
    };
    uint64_t *sp = (uint64_t *)saved;
    *--sp = child->pml4_phys;  /* isr_post_dispatch pops CR3 first */
    *--sp = (uintptr_t)isr_post_dispatch;
    sp -= 6;  /* ctx_switch restores r15, r14, r13, r12, rbp, rbx */
    __builtin_memset(sp, 0, 6 * sizeof(*sp));
#endif
    child->task.sp               = (uintptr_t)sp;
    child->task.stack_base       = kstack;
    child->task.kernel_stack_top = (uintptr_t)top;
    child->task.stack_pages      = AEGIS_STACK_PAGES;
}

/*
 * sys_clone — syscall 56
 *
 * Creates a new thread (CLONE_VM) or delegates to sys_fork (no CLONE_VM).
 *
 * flags       = clone flags | signal_number (low byte stripped)
 * child_stack = user stack pointer for new thread (0 = copy parent's)
 * ptid        = user pointer for CLONE_PARENT_SETTID
 * ctid        = user pointer for CLONE_CHILD_SETTID / CLONE_CHILD_CLEARTID
 * tls         = TLS pointer for CLONE_SETTLS
 */
uint64_t
sys_clone(syscall_frame_t *frame, uint64_t flags, uint64_t child_stack,
          uint64_t ptid, uint64_t ctid, uint64_t tls,
          uint64_t u_rdi, uint64_t u_rsi, uint64_t u_rdx)
{
    /* u_rdi/u_rsi/u_rdx are the caller's raw rdi/rsi/rdx at syscall entry (the x86
     * syscall_frame_t doesn't save them). For a real clone they equal flags/
     * child_stack/ptid; for a vfork routed here (sys_vfork) they are the vfork
     * caller's registers — and musl's vfork asm keeps its RETURN ADDRESS in rdx,
     * so the child frame must carry it (a zeroed rdx → child rets to 0 → SIGSEGV). */
    /* Strip low byte (signal number — ignored). */
    uint32_t cl = (uint32_t)(flags & ~0xFFu);

    /* Reject any flag bit we don't implement so callers asking for namespace
     * isolation (CLONE_NEW*), pidfd handles (CLONE_PIDFD), CLONE_IO, or ptrace
     * bits don't get silently downgraded to a plain thread/fork clone. The
     * recognised set (incl. the legacy CLONE_DETACHED that musl sets) is in
     * CLONE_IMPLEMENTED_MASK above. */
    if ((flags >> 32) || (cl & ~(uint32_t)CLONE_IMPLEMENTED_MASK))
        return SYS_ERR(EINVAL);

    /* Reject invalid return/TLS addresses before either clone route. */
    uint64_t user_rsp = child_stack ? child_stack : FRAME_SP(frame);
    if (user_rsp > USER_ADDR_MAX ||
        ((cl & CLONE_SETTLS) && tls > USER_ADDR_MAX) ||
        ((cl & CLONE_PARENT_SETTID) && ptid > USER_ADDR_MAX - sizeof(uint32_t)) ||
        ((cl & (CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID)) &&
         ctid > USER_ADDR_MAX - sizeof(uint32_t)))
        return SYS_ERR(EFAULT);

    if (!(cl & CLONE_VM)) {
        /* The fork route does not implement clone's TLS/TID/sharing options. */
        if (cl & ~CLONE_DETACHED)
            return SYS_ERR(EINVAL);
        return sys_fork(frame, flags, child_stack, ptid);
    }
    /* Independent processes cannot concurrently borrow an unowned PML4.
     * Thread groups and suspended-parent vfork have explicit teardown rules. */
    if (!(cl & (CLONE_THREAD | CLONE_VFORK)) ||
        ((cl & CLONE_THREAD) && (cl & CLONE_VFORK)))
        return SYS_ERR(EINVAL);

    aegis_task_t    *parent_task = sched_current();
    if (!parent_task || !parent_task->is_user)
        return SYS_ERR(EPERM);
    aegis_process_t *parent = (aegis_process_t *)parent_task;

    /* THREAD_CREATE gates concurrent shared-address-space threads. A vfork
     * child is a separate process with no inherited authority, just like fork.
     * Its parent and siblings are frozen until exec/_exit. This shared-memory
     * window is an ABI mechanism, not a sandbox against the borrowing child. */
    int is_vfork = (cl & CLONE_VFORK) && !(cl & CLONE_THREAD);
    if (!is_vfork &&
        cap_check(parent->caps, CAP_TABLE_SIZE,
                  CAP_KIND_THREAD_CREATE, CAP_RIGHTS_READ) != 0)
        return SYS_ERR(ENOCAP);

    /* Threads join via clear_child_tid and a futex. Reclaim completed
     * siblings before testing the limit so a long-lived process can reuse
     * its slots. A thread still switching out can wait for the next pass. */
    reap_group_zombies(parent->tgid);
    if (__atomic_load_n(&s_fork_count, __ATOMIC_RELAXED) >= MAX_PROCESSES)
        return (uint64_t)(int64_t)-11;  /* -EAGAIN */

    /* Per-parent child cap (see sys_fork): on this CLONE_VM route only vfork
     * makes a new process — threads (CLONE_THREAD) share the group's tgid and
     * are exempt. Fail closed with EAGAIN. */
    if (!(cl & CLONE_THREAD)) {
        irqflags_t cfl = spin_lock_irqsave(&sched_lock);
        uint32_t nkids = proc_child_count(parent);
        spin_unlock_irqrestore(&sched_lock, cfl);
        if (nkids >= AEGIS_MAX_CHILDREN_PER_PROC)
            return (uint64_t)(int64_t)-11;  /* -EAGAIN */
    }

    /* 1. Allocate child PCB. */
    uint32_t pid = proc_alloc_pid();
    if (!pid)
        return SYS_ERR(ENOSPC);
    aegis_process_t *child = kva_alloc_pages(2);
    if (!child)
        return SYS_ERR(ENOMEM);  /* -ENOMEM */
    /* Recycled pages may retain timer, alternate-stack and join state. */
    __builtin_memset(child, 0, sizeof(*child));

    /* 2. Share address space — same PML4, no page copy. */
    child->pml4_phys = parent->pml4_phys;
    child->vfork_parent = (void *)0;  /* set below only for CLONE_VFORK */

    /* 3. File descriptor table: share or copy. */
    if (cl & CLONE_FILES) {
        fd_table_ref(parent->fd_table);
        child->fd_table = parent->fd_table;
    } else {
        child->fd_table = fd_table_copy(parent->fd_table);
        if (!child->fd_table) {
            kva_free_pages(child, 2);
            return SYS_ERR(ENOMEM);  /* -ENOMEM */
        }
    }

    /* 4. Threads retain their principal; independent/vfork children do not. */
    init_child_authority(child, parent, (cl & CLONE_THREAD) != 0);

    /* 5. Scalar fields. */
    child->brk_base  = parent->brk_base;
    child->mmap_base = parent->mmap_base;
    __builtin_memcpy(child->mmap_free, parent->mmap_free,
                     parent->mmap_free_count * sizeof(mmap_free_t));
    child->mmap_free_count = parent->mmap_free_count;
    /* M2: child gets a fresh lock — freelist is copied, not shared. */
    {
        spinlock_t init = SPINLOCK_INIT;
        child->mmap_free_lock = init;
    }
    vma_share(child, parent);
    __builtin_memcpy(child->exe_path, parent->exe_path, sizeof(parent->exe_path));
    __builtin_memcpy(child->cwd, parent->cwd, sizeof(parent->cwd));
    child->pid       = pid;
    /* Threads have their process's parent; new processes belong to the
     * creator's group, not to the particular thread that called clone. */
    child->ppid      = (cl & CLONE_THREAD) ? parent->ppid : parent->tgid;
    child->uid       = parent->uid;
    child->gid       = parent->gid;
    child->pgid      = parent->pgid;
    child->sid       = parent->sid;
    child->umask     = parent->umask;

    /* Live membership is tracked by the task list under sched_lock. */
    child->tgid = (cl & CLONE_THREAD) ? parent->tgid : child->pid;

    /* Signal state: inherit mask and dispositions; clear pending. */
    child->signal_mask     = parent->signal_mask;
    __builtin_memcpy(child->sigactions, parent->sigactions,
                     sizeof(parent->sigactions));
    child->pending_signals = 0;
    child->suspend_saved_mask = 0;
    child->suspend_restore = 0;
    child->stop_signum     = 0;
    child->exit_status     = 0;
    child->term_signal     = 0;  /* PCB not memset; stale value would forge a signal death */

    /* TLS */
    if (cl & CLONE_SETTLS)
        child->task.fs_base = tls;
    else
        child->task.fs_base = parent_task->fs_base;

    /* clear_child_tid for futex-based thread join. */
    if (cl & CLONE_CHILD_CLEARTID)
        child->task.clear_child_tid = ctid;
    else
        child->task.clear_child_tid = 0;

    child->task.state       = TASK_RUNNING;
    child->task.wake_pending = 0;
    child->task.waiting_for = 0;
    child->task.is_user     = 1;
    child->task.tid         = child->pid;
    proc_trace_log("fork", child->pid, child->ppid, child->exe_path);

    /* FPU/SSE inheritance: the live registers hold the parent's user state
     * (the -mno-sse kernel hasn't touched them since SYSCALL entry, and
     * IF=0 prevents preemption), so FXSAVE them into the CHILD's area —
     * the new thread starts with a copy of the caller's FPU state, same as
     * Linux clone.  Mandatory: the child PCB is NOT memset and the area
     * must be valid before the first switch-in fxrstors it. */
    fpu_state_save_live(&child->task);

    /* 6. Allocate child kernel stack (4 pages / 16 KB). */
    uint8_t *kstack = kva_alloc_stack(AEGIS_STACK_PAGES);
    if (!kstack) {
        vma_free(child);
        fd_table_unref(child->fd_table);
        kva_free_pages(child, 2);
        return SYS_ERR(ENOMEM);  /* -ENOMEM */
    }

    build_child_frame(child, kstack, frame, user_rsp, u_rdi, u_rsi, u_rdx);

    /* Update TSS RSP0 for parent (it remains current) */
    arch_set_kernel_stack(parent_task->kernel_stack_top);

    /* Finish user stores before publishing a runnable child. copy_to_user
     * enforces WRITE and breaks COW; the physical-window helper does neither. */
    uint32_t tid_val = child->pid;
    if (((cl & CLONE_PARENT_SETTID) &&
         (!user_ptr_valid(ptid, sizeof(tid_val)) ||
          copy_to_user((void *)(uintptr_t)ptid, &tid_val, sizeof(tid_val)))) ||
        ((cl & CLONE_CHILD_SETTID) &&
         (!user_ptr_valid(ctid, sizeof(tid_val)) ||
          copy_to_user((void *)(uintptr_t)ctid, &tid_val, sizeof(tid_val))))) {
        kva_free_stack(kstack, AEGIS_STACK_PAGES);
        vma_free(child);
        fd_table_unref(child->fd_table);
        kva_free_pages(child, 2);
        return SYS_ERR(EFAULT);
    }
    if (is_vfork) {
        child->vfork_parent = parent_task;
        parent_task->waiting_for = child->pid;
        vfork_freeze_add(parent->tgid);
    }
    uint32_t child_pid = child->pid;
    __atomic_fetch_add(&s_fork_count, 1, __ATOMIC_RELAXED);
    sched_add(&child->task);

    /* 11. CLONE_VFORK: block until exec detaches the borrowed address space
     * or exit makes the child a zombie. Once thawed, another parent-group
     * thread can reap it before we resume: retain only its PID, and look the
     * PCB up under sched_lock on each check. */
    if (is_vfork) {
        /* Block via sched_block_locked so the condition recheck and the
         * transition to TASK_BLOCKED are ONE critical section under sched_lock,
         * closing the same lost-wakeup window fixed in sys_waitpid: a child that
         * EXITS before exec wakes us via sched_exit→signal_send_pid_locked, which
         * only wakes a parent already TASK_BLOCKED.  With the old unlocked check
         * + sched_block(), the child could zombify on another CPU between our
         * recheck and the block → wake skipped → vfork parent hung forever.
         * The exec-success path clears vfork_parent and wakes us under
         * this same lock, finishing its use of parent_task before we return. */
        for (;;) {
            irqflags_t vfl = spin_lock_irqsave(&sched_lock);
            aegis_process_t *vp_child = proc_find_by_pid_locked(child_pid);
            if (!vp_child || vp_child->task.state == TASK_ZOMBIE ||
                vp_child->vfork_parent != parent_task) {
                spin_unlock_irqrestore(&sched_lock, vfl);
                break;
            }
            sched_block_locked(vfl);   /* releases sched_lock; returns unlocked */
        }
        vfork_freeze_remove(parent->tgid);  /* belt-and-suspenders thaw (self-locking) */
        parent_task->waiting_for = 0;
    }

    return (uint64_t)child_pid;
}

/*
 * sys_vfork — syscall 58 (true vfork).
 *
 * Routes to the CLONE_VM|CLONE_VFORK clone path: the child shares the parent's
 * ENTIRE address space including the stack (child_stack=0 → the child runs on
 * the parent's rsp), the parent is SUSPENDED until the child execs or _exits
 * (sibling threads frozen for the window), and the child's execve un-shares
 * (fresh PML4 + vma_table) and wakes the parent. This is the exact path
 * posix_spawn already uses. Sharing memory (not a fork copy) is what lets a
 * vfork+exec caller like gcc (spawning cc1/as) communicate the child's exec
 * result back to the parent.
 *
 * musl's vfork() issues the raw syscall with no args, so the caller's real
 * rdi/rsi/rdx are threaded through (rdx carries musl's saved return address).
 */
uint64_t
sys_vfork(syscall_frame_t *frame, uint64_t u_rdi, uint64_t u_rsi, uint64_t u_rdx)
{
    return sys_clone(frame,
                     CLONE_VM | CLONE_VFORK | 17u /* SIGCHLD in the low byte */,
                     0 /* child_stack=0 → share the parent's stack */,
                     0, 0, 0,
                     u_rdi, u_rsi, u_rdx);
}

/* sys_fork and scoped fork share allocation and publication. The child
 * resumes with zero via build_child_frame, the parent gets the new PID. */
static uint64_t
fork_process(syscall_frame_t *frame, uint64_t u_rdi, uint64_t u_rsi, uint64_t u_rdx,
             uint32_t new_scope)
{
    aegis_task_t    *parent_task = sched_current();
    if (!parent_task || !parent_task->is_user) return SYS_ERR(EPERM);
    aegis_process_t *parent      = (aegis_process_t *)parent_task;

    /* S10: Prevent fork bombs — cap total process count. */
    if (__atomic_load_n(&s_fork_count, __ATOMIC_RELAXED) >= MAX_PROCESSES)
        return (uint64_t)(int64_t)-11;  /* -EAGAIN */

    /* Per-parent child cap (root-cause fix for the fork-freeze): the global cap
     * alone let one zero-cap process fill every table slot with its own
     * fork-and-abandon zombies. Bound each parent to AEGIS_MAX_CHILDREN_PER_PROC
     * so a system-wide freeze takes several coordinated processes, not one.
     * Fail closed with EAGAIN. */
    {
        irqflags_t cfl = spin_lock_irqsave(&sched_lock);
        uint32_t nkids = proc_child_count(parent);
        spin_unlock_irqrestore(&sched_lock, cfl);
        if (nkids >= AEGIS_MAX_CHILDREN_PER_PROC)
            return (uint64_t)(int64_t)-11;  /* -EAGAIN */
    }

    /* 1. Allocate child PCB */
    uint32_t pid = proc_alloc_pid();
    if (!pid)
        return SYS_ERR(ENOSPC);
    aegis_process_t *child = kva_alloc_pages(2);
    if (!child)
        return SYS_ERR(ENOMEM);   /* -ENOMEM */
    /* See sys_clone: kva_alloc_pages does not zero, and not every field below
     * is assigned. */
    __builtin_memset(child, 0, sizeof(*child));

    /* 2. Copy parent fd table (allocates new table, bumps driver refs) */
    child->fd_table = fd_table_copy(parent->fd_table);
    if (!child->fd_table) {
        kva_free_pages(child, 2);
        return SYS_ERR(ENOMEM);   /* -ENOMEM */
    }

    init_child_authority(child, parent, 0);

    child->vfork_parent    = (void *)0;  /* a forked child owns its own pml4 */
    child->brk_base        = parent->brk_base;
    child->mmap_base       = parent->mmap_base;
    __builtin_memcpy(child->mmap_free, parent->mmap_free,
                     parent->mmap_free_count * sizeof(mmap_free_t));
    child->mmap_free_count = parent->mmap_free_count;
    /* M2: child gets a fresh lock — freelist is copied, not shared. */
    {
        spinlock_t init = SPINLOCK_INIT;
        child->mmap_free_lock = init;
    }
    if (vma_clone(child, parent) != 0) {
        fd_table_unref(child->fd_table);
        kva_free_pages(child, 2);
        return SYS_ERR(ENOMEM);
    }
    __builtin_memcpy(child->exe_path, parent->exe_path, sizeof(parent->exe_path));
#ifdef __aarch64__
    /* ARM64: musl sets TPIDR_EL0 directly, not via arch_prctl.
     * Read the current TPIDR_EL0 value and save to child. */
    {
        uint64_t tpidr;
        __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tpidr));
        child->task.fs_base = tpidr;
    }
#else
    child->task.fs_base    = parent_task->fs_base;
#endif
    __builtin_memcpy(child->cwd, parent->cwd, sizeof(parent->cwd));
    child->pid             = pid;
    child->tgid            = child->pid;
    child->ppid            = parent->tgid;
    child->login_scope     = new_scope;
    child->pgid            = parent->pgid;
    child->sid             = parent->sid;
    child->uid             = parent->uid;
    child->gid             = parent->gid;
    child->umask           = parent->umask;
    child->stop_signum     = 0;
    child->exit_status     = 0;
    child->term_signal     = 0;  /* PCB not memset; stale value would forge a signal death */
    /* Signal state: inherit mask and dispositions; clear pending (Linux semantics) */
    child->signal_mask     = parent->signal_mask;
    __builtin_memcpy(child->sigactions, parent->sigactions, sizeof(parent->sigactions));
    child->pending_signals = 0;
    child->suspend_saved_mask = 0;
    child->suspend_restore = 0;
    child->task.state      = TASK_RUNNING;
    child->task.wake_pending = 0;
    child->task.waiting_for = 0;
    child->task.is_user    = 1;
    child->task.tid        = child->pid;   /* use pid as tid */

    /* FPU/SSE inheritance (POSIX fork semantics): the live registers hold
     * the parent's user state — the -mno-sse kernel hasn't touched them
     * since SYSCALL entry and IF=0 prevents preemption — so FXSAVE them
     * into the CHILD's area.  Mandatory: the child PCB is NOT memset and
     * the area must be valid before the first switch-in fxrstors it. */
    fpu_state_save_live(&child->task);

    /* 3. Create child PML4 */
    child->pml4_phys = vmm_create_user_pml4();
    if (!child->pml4_phys) {
        /* C3: release fd_table + VMA allocated above.  The child was never
         * added to the run queue, so sched_exit (the canonical fd-table
         * owner) will never run for it — this error path must release the
         * table itself.  fd_table_copy bumped every inherited fd's driver
         * refcount via .dup(); fd_table_unref (refcount is 1 → drops to 0)
         * runs the matching .close() on each before freeing the page.  A
         * bare kva_free_pages would leak every one of those driver refs
         * (pipe peers never woken, AF_UNIX/PTY peer refs and ext2 fd-pool
         * slots leaked). */
        fd_table_unref(child->fd_table);
        /* vma_clone (step 2) allocated a fresh 8-page (32 KB) child vma_table
         * with refcount 1; vma_free drops that ref and frees the page. A bare
         * vma_clear only zeroes the entry count, leaking the whole table —
         * 32 KB of KVA-backed physical memory per failed fork, exactly under
         * the memory pressure that triggered this OOM path. Match the
         * sys_clone and other rollback paths, which already use vma_free. */
        vma_free(child);
        kva_free_pages(child, 2);
        return SYS_ERR(ENOMEM);           /* -ENOMEM */
    }

    /* 4. Fork uses COW by default. Write-protect private writable pages
     * in both mappings until a writer needs its own copy. If the other
     * process has already dropped its reference (e.g. on exec), the writer
     * can reuse the frame. `nocow` copies private pages up front. */
    uint64_t dup_t0 = g_perfbench_mm ? arch_get_cycles() : 0;
    int dup_rc = g_cow_fork
        ? vmm_cow_user_pages(parent->pml4_phys, child->pml4_phys)
        : vmm_copy_user_pages(parent->pml4_phys, child->pml4_phys);
    if (g_perfbench_mm) {
        uint64_t dt = arch_get_cycles() - dup_t0;
        printk("[PERFMM] fork pid=%u %s dup=%lu cycles\n",
               parent->pid, g_cow_fork ? "cow" : "eager", dt);
    }
    if (dup_rc != 0) {
        vmm_free_user_pml4(child->pml4_phys);
        /* Release the copied fd_table through its refcount/close path, not a
         * bare kva_free_pages — see the PML4-creation error path above for
         * why (child not yet scheduled; .dup'd driver refs must be .close'd). */
        fd_table_unref(child->fd_table);
        vma_free(child);   /* free the cloned vma_table, not just zero its count */
        kva_free_pages(child, 2);
        return SYS_ERR(ENOMEM);           /* -ENOMEM */
    }

    /* Flush all CPUs after every successful COW walk, outside the page-table
     * lock. A CLONE_VM sibling could otherwise write through a stale writable
     * translation, including when the caller is itself a worker. */
    if (g_cow_fork)
        tlb_flush_all_cpus();

    /* 5. Allocate the child's guarded kernel stack. */
    uint8_t *kstack = kva_alloc_stack(AEGIS_STACK_PAGES);
    if (!kstack) {
        vmm_free_user_pml4(child->pml4_phys);
        /* Release the copied fd_table through its refcount/close path, not a
         * bare kva_free_pages — see the PML4-creation error path above for
         * why (child not yet scheduled; .dup'd driver refs must be .close'd). */
        fd_table_unref(child->fd_table);
        vma_free(child);   /* free the cloned vma_table, not just zero its count */
        kva_free_pages(child, 2);
        return SYS_ERR(ENOMEM);           /* -ENOMEM */
    }

    build_child_frame(child, kstack, frame, FRAME_SP(frame), u_rdi, u_rsi, u_rdx);

    /* Update TSS RSP0 for parent (it remains current) */
    arch_set_kernel_stack(parent_task->kernel_stack_top);

    /* 7. Add child to run queue. A sibling can reap immediately on SMP, so
     * capture the return value and account for the child before publication. */
    uint32_t child_pid = child->pid;
    __atomic_fetch_add(&s_fork_count, 1, __ATOMIC_RELAXED);
    sched_add(&child->task);

    /* Return child PID to parent */
    return (uint64_t)child_pid;
}

uint64_t
sys_fork(syscall_frame_t *frame, uint64_t u_rdi, uint64_t u_rsi, uint64_t u_rdx)
{
    return fork_process(frame, u_rdi, u_rsi, u_rdx, 0);
}

/* A scoped fork avoids a window in which an already-runnable child
 * could create untagged descendants. No attach, detach, arbitrary signal,
 * or target PID interface. Scope IDs never repeat during this boot. */
uint64_t
sys_login_scope(syscall_frame_t *frame, uint64_t op, uint64_t generation)
{
    static uint32_t last_scope;
    aegis_task_t *cur = sched_current();
    if (!cur || !cur->is_user) return SYS_ERR(EPERM);
    aegis_process_t *caller = current_proc();
    if (op == AEGIS_SCOPE_MEMBER)
        return generation ? SYS_ERR(EINVAL) : (caller->login_scope != 0);

    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    if (caller->pid != 1 || caller->tgid != 1 || caller->login_scope ||
        cap_check(caller->caps, CAP_TABLE_SIZE, CAP_KIND_PROC_READ, CAP_RIGHTS_WRITE)) {
        spin_unlock_irqrestore(&sched_lock, fl);
        return SYS_ERR(EPERM);
    }
    if (op == AEGIS_SCOPE_FORK && !generation) {
        /* Keep the packed success value positive even through libc's
         * signed syscall wrapper. Failed forks consume their generation. */
        if (last_scope == INT32_MAX) {
            spin_unlock_irqrestore(&sched_lock, fl);
            return SYS_ERR(ENOSPC);
        }
        uint32_t id = ++last_scope;
        spin_unlock_irqrestore(&sched_lock, fl);
        uint64_t pid = fork_process(frame, op, 0, 0, id);
        if (sc_is_err(pid)) return pid;
        return ((uint64_t)id << 32) | pid;
    }
    if ((op != AEGIS_SCOPE_TERM && op != AEGIS_SCOPE_KILL) ||
        !generation || generation > last_scope) {
        spin_unlock_irqrestore(&sched_lock, fl);
        return SYS_ERR(EINVAL);
    }

    /* Keep counting through adoption and zombie publication. Only the
     * ordinary wait/reap paths unlink tasks. Never sleep, free a PCB, or
     * force a task to ZOMBIE here: each must unwind its own kernel waits. */
    uint32_t count = 0;
    for (aegis_task_t *t = cur->next; t != cur; t = t->next) {
        if (!t->is_user) continue;
        aegis_process_t *p = (aegis_process_t *)t;
        if (p->login_scope != generation) continue;
        count++;
        if (t->state == TASK_ZOMBIE) continue;
        if (op == AEGIS_SCOPE_TERM && p->login_stop) continue;
        uint32_t sig = op == AEGIS_SCOPE_TERM ? SIGTERM : SIGKILL;
        __atomic_store_n(&p->login_stop, sig, __ATOMIC_RELEASE);
        signal_enqueue_locked(t, sig);
    }
    spin_unlock_irqrestore(&sched_lock, fl);
    return count;
}

/* Only process leaders are waitable and own the shared PML4. Collect
 * non-leaders in one locked pass, then free their private resources and
 * drop their VMA references outside sched_lock. Return nonzero if a zombie
 * still occupies its kernel stack. Only the final waitpid needs to retry. */
static int
reap_group_zombies(uint32_t tgid)
{
    aegis_task_t *dead = NULL;
    int busy = 0;
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    aegis_task_t *cur = sched_current();
    aegis_task_t *prev = cur;
    while (prev->next != cur) {
        aegis_task_t *t = prev->next;
        aegis_process_t *p = (aegis_process_t *)t;
        if (!t->is_user || t->state != TASK_ZOMBIE ||
            p->tgid != tgid || p->pid == tgid) {
            prev = t;
            continue;
        }
        /* sched_exit publishes ZOMBIE before ctx_switch leaves this stack.
         * Keep it visible to thread_group_teardown until the switch finishes. */
        if (__atomic_load_n(&t->on_cpu, __ATOMIC_ACQUIRE) >= 0) {
            busy = 1;
            prev = t;
            continue;
        }
        prev->next = t->next;
        t->next = dead;
        dead = t;
        if (__atomic_load_n(&s_fork_count, __ATOMIC_RELAXED) > 0)
            __atomic_fetch_sub(&s_fork_count, 1, __ATOMIC_RELAXED);
    }
    spin_unlock_irqrestore(&sched_lock, fl);

    while (dead) {
        aegis_process_t *sib = (aegis_process_t *)dead;
        dead = dead->next;

        /* sched_exit released the fd table before the task ever reached ZOMBIE;
         * the leader's reap pins the same invariant with this warning, and it
         * must never fire on a correct kernel. */
        if (sib->fd_table) {
            printk("[PROC] WARN: reaping thread %u with live fd_table "
                   "(sched_exit teardown regressed)\n", sib->pid);
            fd_table_unref(sib->fd_table);
            sib->fd_table = (fd_table_t *)0;
        }
        kva_free_stack(sib->task.stack_base, sib->task.stack_pages);
        vma_free(sib);
        kva_free_pages(sib, 2);
    }
    return busy;
}

/*
 * sys_waitpid — syscall 61
 *
 * pid_arg = PID (>0), any child (-1), caller's process group (0), or -pgid
 * wstatus_ptr = user pointer to write exit status (0 = ignored)
 * options = WNOHANG (1) = return 0 immediately if no zombie child
 *
 * Scans the run queue for a zombie child matching the request.
 * On match: writes exit status (if wstatus_ptr != 0), removes zombie from
 * run queue, frees its resources, and returns the child's PID.
 * If no matching process child exists: returns ECHILD, even with WNOHANG.
 * Otherwise, if WNOHANG is set: returns 0.
 * If a matching child exists and WNOHANG is not set: blocks until a child exits
 * (sched_block), then retries via goto.
 */
uint64_t
sys_waitpid(uint64_t pid_arg, uint64_t wstatus_ptr, uint64_t options)
{
    aegis_process_t *caller = current_proc();
    int32_t          pid    = (int32_t)(uint32_t)pid_arg;

    if (options & ~(uint64_t)(WNOHANG | WUNTRACED))
        return SYS_ERR(EINVAL);
    /* Check before consuming a child event. The actual copy can still
     * fault after unlocking, so also check its result below. */
    if (wstatus_ptr && !user_ptr_writable(wstatus_ptr, 4))
        return SYS_ERR(EFAULT);

retry:;
    /* Scan the task list for a matching child (stopped or zombie).
     *
     * The whole scan — and the zombie unlink — runs under sched_lock:
     * other CPUs mutate the ->next chain in sched_add (fork/clone/spawn)
     * and right here (a concurrent waitpid by another thread).  Heavy
     * work (copy_to_user, freeing the zombie's pages) runs after the
     * unlock, on values captured / a PCB unlinked inside the critical
     * section.  user_ptr_valid IS called under sched_lock — it only takes
     * vmm_window_lock, which ranks below sched_lock in the canonical
     * order (sched_lock > all others). */
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    int has_child = 0;
    aegis_task_t *t = sched_current()->next;
    while (t != sched_current()) {
        if (t->is_user) {
            aegis_process_t *child = (aegis_process_t *)t;

            /* A process's children are shared by all its threads. CLONE_THREAD
             * tasks are joined through clear_child_tid/futex, never waitpid. */
            int matches_pid = pid == -1 ||
                (pid > 0 && (uint32_t)pid == child->pid) ||
                (pid == 0 && child->pgid == caller->pgid) ||
                (pid < -1 && child->pgid == (uint32_t)-(int64_t)pid);
            if (child->pid != child->tgid ||
                child->ppid != caller->tgid || !matches_pid) {
                t = t->next;
                continue;
            }
            has_child = 1;

            /* Check for stopped child (WUNTRACED) */
            if (t->state == TASK_STOPPED && (options & WUNTRACED) &&
                child->stop_signum != 0) {
                uint32_t child_pid   = child->pid;
                uint32_t stop_signum = child->stop_signum;
                /* Validate before consuming the stop event so EFAULT
                 * leaves it re-reportable (same behavior as before). */
                if (wstatus_ptr && !user_ptr_writable(wstatus_ptr, 4)) {
                    spin_unlock_irqrestore(&sched_lock, fl);
                    return SYS_ERR(EFAULT);
                }
                /* Clear stop_signum so repeated waitpid doesn't re-report */
                child->stop_signum = 0;
                sched_current()->waiting_for = 0;
                spin_unlock_irqrestore(&sched_lock, fl);
                if (wstatus_ptr) {
                    /* WIFSTOPPED encoding: (signum << 8) | 0x7f */
                    uint32_t wstatus_val = (stop_signum << 8) | 0x7fU;
                    if (copy_to_user((void *)(uintptr_t)wstatus_ptr,
                                     &wstatus_val, 4) != 0)
                        return SYS_ERR(EFAULT);
                }
                return (uint64_t)child_pid;
            }

            /* Refuse to reap a group leader while any sibling thread in the
             * same group is still live (non-zombie). Siblings share the
             * leader's PML4 (clone CLONE_THREAD), and the reap path below frees
             * that PML4 (free_pml4 = tgid==pid) — doing so while a sibling can
             * still run is a kernel-page UAF the instant the sibling next
             * touches user memory. Reachable when the leader pthread_exit()s
             * (plain sys_exit, not exit_group) and the parent waitpid()s it
             * while worker threads run on. The locked task list covers plain exit,
             * exit_group and mixed teardown uniformly.
             * Skipping leaves the zombie leader queued for a later waitpid
             * retry once the last live sibling becomes zombie. */
            int leader_not_reapable = 0;
            if (t->state == TASK_ZOMBIE && child->tgid == child->pid) {
                aegis_task_t *scan = sched_current()->next;
                while (scan != sched_current()) {
                    if (scan->is_user) {
                        aegis_process_t *sib = (aegis_process_t *)scan;
                        if (sib->tgid == child->pid &&
                            sib->pid  != child->pid &&
                            scan->state != TASK_ZOMBIE) {
                            leader_not_reapable = 1;
                            break;
                        }
                    }
                    scan = scan->next;
                }
            }

            /* Check for zombie child (normal reap) */
            if (t->state == TASK_ZOMBIE &&
                !leader_not_reapable) {
                /* Found a zombie to reap. */
                uint32_t child_pid = child->pid;
                uint64_t status    = child->exit_status & 0xFF;
                /* POSIX: killed-by-signal = signum in the low 7 bits
                 * (WIFSIGNALED); normal exit = code << 8 (WIFEXITED). */
                uint32_t wstatus_val = child->term_signal
                    ? (child->term_signal & 0x7FU)
                    : (uint32_t)(status << 8);

                /* Validate before unlinking so EFAULT leaves the zombie
                 * reapable (same behavior as before). */
                if (wstatus_ptr && !user_ptr_writable(wstatus_ptr, 4)) {
                    spin_unlock_irqrestore(&sched_lock, fl);
                    return SYS_ERR(EFAULT);
                }

                /* Unlink zombie from the full task list (find
                 * predecessor).  After this no other CPU can reach the
                 * PCB, so it is exclusively ours to free post-unlock. */
                aegis_task_t *prev = t;
                while (prev->next != t) prev = prev->next;
                prev->next = t->next;
                /* Other waiters must rescan too: the last matching child may
                 * now be gone, so they owe ECHILD instead of sleeping forever. */
                sched_wake_child_waiters_locked(caller->tgid);

                /* The process is gone — release its slot in the
                 * MAX_PROCESSES live-process limit.  s_fork_count was a
                 * monotonic counter before 1.0.7: after 63 forks since
                 * boot, fork/spawn returned EAGAIN forever (unreachable
                 * until the 1.0.6 exec fix allowed >11 execs per boot).
                 * Both decrement sites run under sched_lock so the >0
                 * guard cannot race another decrementer. */
                if (__atomic_load_n(&s_fork_count, __ATOMIC_RELAXED) > 0)
                    __atomic_fetch_sub(&s_fork_count, 1, __ATOMIC_RELAXED);

                /* Capture what the free path needs, then drop the lock:
                 * the page-table teardown (vmm_free_user_pml4 walks and
                 * frees every user frame under vmm_window_lock) is far
                 * too slow for a sched_lock critical section — it would
                 * stall scheduling on every CPU. Keep this critical
                 * section independent of remote TLB acknowledgments,
                 * including the kernel-wide flush for the stack and
                 * process descriptor. */
                uint8_t *stack_base  = child->task.stack_base;
                uint64_t stack_pages = child->task.stack_pages;
                uint64_t pml4_phys   = child->pml4_phys;
                /* Security: threads (tgid != pid) share the leader's PML4.
                 * Freeing it here would destroy the address space of all
                 * sibling threads still running.  Only free for the group
                 * leader (tgid == pid) or standalone processes.
                 * Also skip if vfork_parent is still set: this is a vfork child
                 * that died BEFORE exec (e.g. a posix_spawn file-action failed),
                 * so its PML4 is still BORROWED from the suspended parent —
                 * freeing it would destroy the parent's image. The parent frees
                 * it on its own exit; vma_free below drops the shared vma ref. */
                int free_pml4 = (child->tgid == child->pid) &&
                                (child->vfork_parent == (void *)0);
                /* Captured here because the PCB is freed below, and only a
                 * group leader can have thread zombies behind it. */
                int was_leader = (child->tgid == child->pid);

                /* Clear waiting_for on the caller — no longer blocked. */
                sched_current()->waiting_for = 0;
                spin_unlock_irqrestore(&sched_lock, fl);

                /* Write exit status to user if requested (validated
                 * above, before the unlink). */
                int copy_failed = wstatus_ptr &&
                    copy_to_user((void *)(uintptr_t)wstatus_ptr, &wstatus_val, 4) != 0;

                /* SMP: wait until the dying task has actually left its kernel
                 * stack before freeing it.  A task becomes TASK_ZOMBIE in
                 * sched_exit (and wakes its parent there) while STILL EXECUTING
                 * on its own kernel stack — it does not leave that stack until
                 * the final ctx_switch, which is also where it publishes
                 * on_cpu = -1 (ctx_switch.asm).  On another CPU the just-woken
                 * parent can reach this reaper and free the stack in that
                 * window, yanking it out from under the still-running child;
                 * the freed frame returns to the PMM, gets reused (as a page
                 * table or another stack), and the child's next ret/write
                 * through its recycled stack sprays kernel memory → the SMP
                 * concurrent-startup wrong-physical-frame corruption. Dropping
                 * sched_lock restores the caller's flags, which can still
                 * mask IPIs. Service shootdowns until the switch completes,
                 * including in the sibling wait below. Single-core /
                 * same-CPU (woken_parent direct switch) already has on_cpu == -1
                 * by the time we get here, so the loop is a no-op there. */
                while (__atomic_load_n(&child->task.on_cpu,
                                      __ATOMIC_ACQUIRE) >= 0) {
                    tlb_poll_incoming();
                    arch_pause();
                }

                /* Free zombie resources.
                 *
                 * The fd_table is deliberately NOT touched here: it is owned
                 * and released by sched_exit() on the dying task itself, which
                 * runs fd_table_unref() (closing every fd / dropping every
                 * shared CLONE_FILES reference) BEFORE the task ever reaches
                 * TASK_ZOMBIE, then NULLs child->fd_table.  By the time a
                 * zombie is reachable from this reaper its fd_table is already
                 * NULL.  Unref'ing it here would be wrong: for a CLONE_FILES
                 * table shared with a still-living sibling, a second decrement
                 * would corrupt the survivor's refcount; for an unshared table
                 * already freed by sched_exit it would be a double-free.  The
                 * defensive check below pins the invariant so a future
                 * regression in sched_exit's teardown is logged and recovered
                 * (via the refcount-correct, NULL-safe unref) instead of
                 * silently leaking — it must never fire on a correct kernel. */
                if (child->fd_table) {
                    printk("[PROC] WARN: reaping pid %u with live fd_table "
                           "(sched_exit teardown regressed)\n", child_pid);
                    fd_table_unref(child->fd_table);
                    child->fd_table = (fd_table_t *)0;
                }
                kva_free_stack(stack_base, stack_pages);
                if (free_pml4)
                    vmm_free_user_pml4(pml4_phys);
                vma_free(child);
                kva_free_pages(child, 2);

                /* Every sibling was already a zombie at leader unlink. Wait
                 * for any last context switch and drain the group completely. */
                if (was_leader)
                    while (reap_group_zombies(child_pid)) {
                        tlb_poll_incoming();
                        arch_pause();
                    }

                return copy_failed ? SYS_ERR(EFAULT) : (uint64_t)child_pid;
            }
        }
        t = t->next;
    }

    /* Distinguish "no matching child" from "matching child not ready". Keep
     * this under the same lock as the scan and the blocking transition. */
    if (!has_child) {
        sched_current()->waiting_for = 0;
        spin_unlock_irqrestore(&sched_lock, fl);
        return SYS_ERR(ECHILD);
    }
    if (options & WNOHANG) {
        sched_current()->waiting_for = 0;
        spin_unlock_irqrestore(&sched_lock, fl);
        return 0;
    }
    /* Don't sleep again with a fatal signal queued. In particular, a
     * parent and its children may all be cancelled in the same sweep. */
    if (signal_fatal_pending()) {
        sched_current()->waiting_for = 0;
        spin_unlock_irqrestore(&sched_lock, fl);
        return SYS_ERR(EINTR);
    }

    /* Block until a child changes state, then retry.  We BLOCK WITHOUT DROPPING
     * sched_lock (sched_block_locked) so the no-zombie scan above and the
     * transition to TASK_BLOCKED are one atomic critical section w.r.t. a child's
     * sched_exit (which takes sched_lock to zombify + SIGCHLD-wake the parent).
     * This closes the SMP lost-wakeup window: previously we dropped the lock
     * here and called sched_block(), and a child exiting on another CPU in that
     * gap saw this task still TASK_RUNNING and skipped the wake → the parent
     * blocked forever (a hang).  It was masked while only the BSP scheduled and
     * by the old woken_parent direct-switch grabbing the RUNNING parent — but
     * that direct-switch was the same-task-on-two-CPUs corruption, now correctly
     * gated on on_cpu < 0, which re-exposed this window under smp_sched. */
    sched_current()->waiting_for = (pid > 0) ? (uint32_t)pid : 0;
    sched_block_locked(fl);
    goto retry;
}
