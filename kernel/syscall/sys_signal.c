/* sys_signal.c — Signal handling syscalls */
#include "sys_impl.h"
#include "sched.h"
#include "proc.h"
#include "signal.h"
#include "tty.h"
#include "kbd.h"
#ifndef __aarch64__
#include "arch.h"   /* ARCH_USER_CS/DS */
#include "idt.h"    /* cpu_state_t */
/* Return to user space via IRETQ with a full register restore (isr.asm). */
void sigreturn_iretq(const cpu_state_t *cs, uint64_t user_cr3) __attribute__((noreturn));
#endif

/*
 * sys_rt_sigaction — syscall 13
 *
 * arg1 = signum, arg2 = user pointer to new k_sigaction_t (NULL = query),
 * arg3 = user pointer to old k_sigaction_t output (NULL = discard),
 * arg4 = sigset size in bytes (must be 8)
 *
 * Installs a signal handler for signum. Copies old handler to oldact if non-NULL.
 */
uint64_t
sys_rt_sigaction(uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4)
{
    if (arg4 != 8) return SYS_ERR(EINVAL);
    int signum = (int)arg1;
    if (signum <= 0 || signum >= 64) return SYS_ERR(EINVAL);
    /* Only SIGKILL and SIGSTOP are uncatchable (POSIX). SIGCONT IS catchable —
     * shells / foreground-pgrp managers install a SIGCONT handler to redraw the
     * prompt or re-signal children after being resumed. The old reject list
     * also barred SIGCONT, which was over-restrictive (and inconsistent with
     * sigprocmask/sigreturn, which only special-case SIGKILL|SIGSTOP). The
     * delivery path already handles a SIGCONT handler: signal_deliver checks
     * SIG_DFL (SIGCONT default = ignore/continue) before building a handler
     * frame, so an installed handler runs on resume as POSIX requires.
     * Recovered from the April audit (96d55a6), lost in refactoring. */
    if (signum == SIGKILL || signum == SIGSTOP)
        return SYS_ERR(EINVAL);

    aegis_process_t *proc = current_proc();

    /* Copy out old action first (before overwriting) */
    if (arg3 != 0) {
        k_sigaction_t old = proc->sigactions[signum];
        old.sa_mask = signal_mask_to_user(old.sa_mask);
        COPY_TO_USER(arg3, &old);
    }

    /* Install new action */
    if (arg2 != 0) {
        k_sigaction_t sa;
        COPY_FROM_USER(&sa, arg2);
        /* Validate handler: must be SIG_DFL (0), SIG_IGN (1),
         * or a user-space address — never a kernel address. */
        if (sa.sa_handler != SIG_DFL && sa.sa_handler != SIG_IGN) {
            if (!user_ptr_valid((uint64_t)(uintptr_t)sa.sa_handler, 1))
                return SYS_ERR(EFAULT);
        }
        /* Validate restorer similarly if provided */
        if (sa.sa_restorer != 0) {
            if (!user_ptr_valid((uint64_t)(uintptr_t)sa.sa_restorer, 1))
                return SYS_ERR(EFAULT);
        }
        sa.sa_mask = signal_mask_from_user(sa.sa_mask);
        proc->sigactions[signum] = sa;
    }
    return 0;
}

/*
 * sys_sigaltstack — syscall 131 (x86-64; aarch64 132 translates to 131).
 *
 * arg1 = user ptr to new stack_t (NULL = query only)
 * arg2 = user ptr to old stack_t output (NULL = discard)
 *
 * Establishes the alternate stack a SA_ONSTACK handler runs on. This was a
 * no-op stub aliased to rt_sigaction, so anything that survives a stack-overflow
 * SIGSEGV on an alt stack (glibc/musl stack-overflow reporting, Go/Rust
 * runtimes, JITs) got a success-shaped return and then failed strangely later.
 * The state now lives in the PCB and signal delivery honours it.
 */
uint64_t
sys_sigaltstack(uint64_t arg1, uint64_t arg2)
{
    aegis_process_t *proc = current_proc();

    if (arg2 != 0) {                     /* report the current alt stack */
        k_stack_t o;
        o.ss_sp    = proc->altstack_sp;
        o.ss_flags = proc->altstack_size == 0 ? SS_DISABLE : 0;
        o._pad     = 0;
        o.ss_size  = proc->altstack_size;
        COPY_TO_USER(arg2, &o);
    }

    if (arg1 != 0) {                     /* install / disable an alt stack */
        k_stack_t n;
        COPY_FROM_USER(&n, arg1);
        if (n.ss_flags & SS_DISABLE) {
            proc->altstack_sp   = 0;
            proc->altstack_size = 0;
        } else {
            if (n.ss_flags & ~(uint32_t)SS_ONSTACK)   /* SS_ONSTACK ignored, others invalid */
                return SYS_ERR(EINVAL);
            if (n.ss_size < MINSIGSTKSZ)
                return SYS_ERR(ENOMEM);
            if (n.ss_size > UINT64_MAX - n.ss_sp ||
                !user_ptr_valid(n.ss_sp, n.ss_size))
                return SYS_ERR(EFAULT);
            proc->altstack_sp   = n.ss_sp;
            proc->altstack_size = n.ss_size;
        }
    }
    return 0;
    /* v1: no EPERM guard against changing the alt stack while running on it
     * (a caller footgun, not a kernel-safety issue), and SS_ONSTACK is not
     * reported in ss_flags — both are refinements a follow-up can add. */
}

/*
 * sys_rt_sigprocmask — syscall 14
 *
 * arg1 = how (SIG_BLOCK=0, SIG_UNBLOCK=1, SIG_SETMASK=2)
 * arg2 = user pointer to new sigset_t (uint64_t; NULL = query only)
 * arg3 = user pointer to old sigset_t output (NULL = discard)
 * arg4 = sigset size in bytes (must be 8)
 */
uint64_t
sys_rt_sigprocmask(uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4)
{
    if (arg4 != 8) return SYS_ERR(EINVAL);

    aegis_process_t *proc = current_proc();

    /* Copy out old mask */
    if (arg3 != 0) {
        uint64_t old = signal_mask_to_user(proc->signal_mask);
        COPY_TO_USER(arg3, &old);
    }

    /* Apply new mask */
    if (arg2 != 0) {
        uint64_t newset;
        COPY_FROM_USER(&newset, arg2);
        newset = signal_mask_from_user(newset);
        switch (arg1) {
        case 0: proc->signal_mask |=  newset; break; /* SIG_BLOCK */
        case 1: proc->signal_mask &= ~newset; break; /* SIG_UNBLOCK */
        case 2: proc->signal_mask  =  newset; break; /* SIG_SETMASK */
        default: return SYS_ERR(EINVAL);
        }
        /* SIGKILL and SIGSTOP cannot be masked */
        proc->signal_mask &= ~((1ULL << SIGKILL) | (1ULL << SIGSTOP));
    }
    return 0;
}

/*
 * sys_rt_sigreturn — syscall 15
 *
 * Called by musl's __restore_rt after a signal handler returns.
 * frame->user_rsp points at the rt_sigframe_t.pretcode slot.
 *
 * Reads rt_sigframe_t from user stack, restores the full register context
 * (rip, rflags, rsp, r8-r15, rbx, rbp) into the syscall_frame_t, restores
 * signal_mask from uc_sigmask, and returns SIGRETURN_MAGIC to tell
 * syscall_entry.asm to skip signal delivery.
 */
uint64_t
sys_rt_sigreturn(syscall_frame_t *frame)
{
    aegis_process_t *proc = current_proc();

#ifdef __aarch64__
    /* AArch64: the handler returns via `ret` (x30 = restorer) — nothing was
     * popped off the user stack — and signal_deliver set SP_EL0 to the
     * rt_sigframe base. So the frame is exactly at SP_EL0, with NO x86-style
     * pretcode adjustment (subtracting 8 here reads the gregs one slot low,
     * restoring a garbage ELR from the stack → a wild jump). */
    uint64_t sigframe_addr = FRAME_SP(frame);
#else
    /* musl's __restore_rt calls sys_rt_sigreturn via SYSCALL with RSP still
     * pointing past the pretcode slot — the signal handler's `ret` already
     * popped pretcode (8 bytes) before jumping to __restore_rt.  Linux
     * compensates with `frame = regs->sp - sizeof(long)`.  Do the same: the
     * actual rt_sigframe_t starts at frame->user_rsp - 8. */
    uint64_t sigframe_addr = FRAME_SP(frame) - sizeof(uint64_t);
#endif
    if (!user_ptr_valid(sigframe_addr, sizeof(rt_sigframe_t))) {
        sched_exit(); /* signal frame corrupted — terminate */
        __builtin_unreachable();
    }
    rt_sigframe_t sf;
    if (copy_from_user(&sf, (const void *)(uintptr_t)sigframe_addr,
                       sizeof(sf))) {
        sched_exit();
        __builtin_unreachable();
    }

#ifdef __x86_64__
    /* FXRSTOR/XRSTOR require a supported MXCSR and XRSTOR also needs
     * a valid standard-format header. Obtain this CPU's MXCSR_MASK from
     * FXSAVE, ignoring the user's copy. Zero means the architectural
     * fallback (no denormals-are-zero bit). */
    uint32_t mxcsr, mask;
    __asm__ volatile("fxsave %0" : "=m"(proc->task.fpu_state));
    __builtin_memcpy(&mask, proc->task.fpu_state + 28, sizeof(mask));
    __builtin_memcpy(&mxcsr, sf.fp_state + 24, sizeof(mxcsr));
    if (mxcsr & ~(mask ? mask : 0xffbfU)) {
        sched_exit();
        __builtin_unreachable();
    }
    /* Rebuild a standard header using only components enabled on every
     * CPU. Absent components reset to their initial values on XRSTOR. */
    uint8_t present = sf.fp_state[512] & g_xsave_mask;
    __builtin_memset(sf.fp_state + 512, 0, 64);
    sf.fp_state[512] = present;
    uint64_t tail = x86_signal_tail(&sf);
    if (tail && (!user_ptr_valid(sigframe_addr, sizeof(sf) + tail) ||
                 copy_from_user(proc->task.fpu_state + XSTATE_AVX_BYTES,
                                (const void *)(sigframe_addr + sizeof(sf)), tail))) {
        sched_exit();
        __builtin_unreachable();
    }
#endif
    __builtin_memcpy(proc->task.fpu_state, sf.fp_state, sizeof(sf.fp_state));
    fpu_state_restore_live(&proc->task);

    /* Restore interrupted execution context */
#ifdef __aarch64__
    /* Full GPR restore: signal_deliver saved x0-x30 into gregs[0..30];
     * the ERET path replays the whole frame, so every register must come
     * back from the (user-controlled) sigframe — then be sanitized. */
    for (int ri = 0; ri < 31; ri++)
        frame->regs[ri] = (uint64_t)sf.gregs[ri];
    FRAME_IP(frame) = (uint64_t)sf.gregs[REG_RIP];
    FRAME_SP(frame) = (uint64_t)sf.gregs[REG_RSP];

    /* SECURITY (X1 equivalent): the restored PC must be a user address —
     * a crafted frame must not make the kernel ERET into the higher half. */
    if (FRAME_IP(frame) > USER_ADDR_MAX || FRAME_SP(frame) > USER_ADDR_MAX) {
        sched_exit(); /* kernel PC in sigframe — kill the process */
        __builtin_unreachable();
    }

    /* SECURITY (X2 equivalent): sanitize the restored PSTATE. The sigframe
     * is user-controlled — a crafted SPSR could request EL1 (M[3:0]),
     * masked interrupts (DAIF), or debug single-step (SS). Preserve only
     * the arithmetic flags NZCV; force EL0t with interrupts enabled. */
    frame->spsr = (uint64_t)sf.gregs[REG_EFL] & 0xF0000000UL;
#else
    /* x86-64: restore the FULL interrupted register set by returning through
     * the IRETQ path, not SYSRET.
     *
     * SYSRET cannot faithfully return from a signal handler: it forces rcx=RIP
     * and r11=RFLAGS, and syscall_entry.asm pops rdi/rsi/rdx from the slots
     * saved at THIS sigreturn syscall's entry — i.e. musl __restore_rt's
     * registers, not the interrupted context's. signal_deliver saved the real
     * rdi/rsi/rdx/rcx/r11 into the sigframe, but the old sysret restore dropped
     * them. A signal landing mid-`rep movs`/memcpy then resumed with a garbage
     * rdi and faulted (GNU make SIGSEGV, dst=0xffffffff, under `make -j`).
     *
     * Build a cpu_state_t from the (user-controlled, so sanitized) sigframe and
     * hand it to sigreturn_iretq, which iretqs with every GPR restored — the
     * same mechanism a fork child uses (isr_post_dispatch). */
    cpu_state_t cs;
    cs.r15 = (uint64_t)sf.gregs[REG_R15];
    cs.r14 = (uint64_t)sf.gregs[REG_R14];
    cs.r13 = (uint64_t)sf.gregs[REG_R13];
    cs.r12 = (uint64_t)sf.gregs[REG_R12];
    cs.r11 = (uint64_t)sf.gregs[REG_R11];
    cs.r10 = (uint64_t)sf.gregs[REG_R10];
    cs.r9  = (uint64_t)sf.gregs[REG_R9];
    cs.r8  = (uint64_t)sf.gregs[REG_R8];
    cs.rbp = (uint64_t)sf.gregs[REG_RBP];
    cs.rdi = (uint64_t)sf.gregs[REG_RDI];
    cs.rsi = (uint64_t)sf.gregs[REG_RSI];
    cs.rdx = (uint64_t)sf.gregs[REG_RDX];
    cs.rcx = (uint64_t)sf.gregs[REG_RCX];
    cs.rbx = (uint64_t)sf.gregs[REG_RBX];
    cs.rax = (uint64_t)sf.gregs[REG_RAX];
    cs.vector = 0;
    cs.error_code = 0;
    cs.rip = (uint64_t)sf.gregs[REG_RIP];
    cs.cs  = ARCH_USER_CS;
    cs.rsp = (uint64_t)sf.gregs[REG_RSP];
    cs.ss  = ARCH_USER_DS;

    /* SECURITY (X1): restored RIP must be canonical user space — a crafted
     * frame must not iretq into the kernel half (CVE-2014-4699 class). */
    if (cs.rip > USER_ADDR_MAX || cs.rsp > USER_ADDR_MAX) {
        sched_exit(); /* non-canonical or kernel RIP — kill the process */
        __builtin_unreachable();
    }

    /* SECURITY (X2): sanitize restored RFLAGS. The frame is user-controlled;
     * preserve only arithmetic flags (CF/PF/AF/ZF/SF/OF) + DF, force IF=1,
     * IOPL=0, NT=0, TF=0, AC=0 — else a crafted frame could clear IF (hang),
     * raise IOPL (direct port I/O), or set TF (single-step flood). */
    cs.rflags = ((uint64_t)sf.gregs[REG_EFL] & 0xCD5) | 0x202;

    /* Restore signal mask (SIGKILL/SIGSTOP can never be masked). */
    proc->signal_mask = signal_mask_from_user(sf.uc_sigmask);

    sigreturn_iretq(&cs, proc->pml4_phys);  /* noreturn: iretq to user space */
    __builtin_unreachable();
#endif

    /* Restore signal mask from saved uc_sigmask */
    proc->signal_mask = signal_mask_from_user(sf.uc_sigmask);
    /* SIGKILL and SIGSTOP cannot be masked */
    proc->signal_mask &= ~((1ULL << SIGKILL) | (1ULL << SIGSTOP));

    /* ARM64 returns the interrupted syscall's saved rax via the frame. */
    return (uint64_t)sf.gregs[REG_RAX];
}

/*
 * sys_rt_sigsuspend — syscall 130
 *
 * arg1 = user pointer to sigset_t (uint64_t mask)
 * arg2 = sigset size in bytes (must be 8)
 *
 * Atomically replaces the signal mask, blocks until a signal arrives, then
 * returns -EINTR after delivery; sigreturn restores the original mask.
 * If a signal is already pending and unmasked when sigsuspend is called, skips the block and returns
 * immediately so signal_deliver_sysret can run the handler.
 *
 * oksh's j_waitj() uses this to wait for foreground job completion:
 *   while (j->state == PRUNNING) sigsuspend(&sm_default);
 * SIGCHLD delivery (from sched_exit) wakes the block; the handler
 * j_sigchld() calls waitpid(-1, WNOHANG) and sets j->state = PEXITED.
 */
uint64_t
sys_rt_sigsuspend(uint64_t arg1, uint64_t arg2)
{
    if (arg2 != 8) return SYS_ERR(EINVAL);

    aegis_process_t *proc = current_proc();

    uint64_t newmask;
    COPY_FROM_USER(&newmask, arg1);
    newmask = signal_mask_from_user(newmask);
    proc->suspend_saved_mask = proc->signal_mask;
    proc->suspend_restore = 1;
    proc->signal_mask = newmask;

    /* Wakes may be spurious or caused by masked/ignored signals. Keep the
     * temporary mask until delivery builds a frame carrying the original mask. */
    while (!signal_check_pending())
        sched_block();

    return SYS_ERR(EINTR);
}

/*
 * sys_kill — syscall 62
 *
 * arg1 = pid (target process ID), arg2 = signum
 *
 * Sends signal signum to process with PID pid.
 * pid < 0: deliver to process group -pid.
 * pid == 0: deliver to calling process's own group.
 * pid > 0: deliver to individual process.
 * signal_send_pid internally guards is_user before treating a task as aegis_process_t.
 */
uint64_t
sys_kill(uint64_t arg1, uint64_t arg2)
{
    int32_t  pid = (int32_t)(uint32_t)arg1;
    int      sig = (int)arg2;
    if (sig <= 0 || sig >= 64) return SYS_ERR(EINVAL);

    /* Capability gate: sending signals is a process management operation. */
    aegis_process_t *cur = current_proc();
    if (cap_check(cur->caps, CAP_TABLE_SIZE,
                  CAP_KIND_PROC_READ, CAP_RIGHTS_WRITE) < 0)
        return SYS_ERR(EPERM);

    /* S14: Signaling init (PID 1) requires CAP_KIND_POWER.
     * This allows the compositor's Power Off button to work while
     * preventing unprivileged processes from killing init. */
    if (pid == 1 && cur->pid != 1) {
        if (cap_check(cur->caps, CAP_TABLE_SIZE,
                      CAP_KIND_POWER, CAP_RIGHTS_WRITE) < 0)
            return SYS_ERR(EPERM);
    }

    if (pid < 0) {
        /* kill(-pgid, sig): deliver to entire process group */
        signal_send_pgrp((uint32_t)(-pid), sig);
        return 0;
    }
    if (pid == 0) {
        /* kill(0, sig): deliver to own process group */
        signal_send_pgrp(cur->pgid, sig);
        return 0;
    }
    signal_send_pid((uint32_t)pid, sig);
    return 0;
}

/*
 * sys_tgkill — syscall 234
 *
 * arg1 = tgid (thread-group id), arg2 = tid (target thread), arg3 = signum
 *
 * Deliver signum to thread `tid`. In Aegis tid == pid (one task per id;
 * sys_gettid returns the pid), so this targets that specific task via the same
 * mechanism as sys_kill. Was aliased on arm64 to rt_sigaction (aarch64 131) —
 * a lying syscall: musl's raise()/pthread_kill() call tgkill, so abort() and
 * every thread-directed signal was silently reinterpreted as "install a signal
 * handler" with garbage arguments. This is the real implementation.
 *
 * ponytail: tgid is not validated against tid's thread group — tid alone
 * uniquely identifies the task here, and musl always passes the matching tgid.
 */
uint64_t
sys_tgkill(uint64_t arg1, uint64_t arg2, uint64_t arg3)
{
    (void)arg1;                              /* tgid — see note above */
    int32_t tid = (int32_t)(uint32_t)arg2;
    int     sig = (int)arg3;
    if (sig <= 0 || sig >= 64 || tid <= 0) return SYS_ERR(EINVAL);

    /* Same gate as sys_kill: directing a signal at a task is process mgmt. */
    aegis_process_t *cur = current_proc();
    if (cap_check(cur->caps, CAP_TABLE_SIZE,
                  CAP_KIND_PROC_READ, CAP_RIGHTS_WRITE) < 0)
        return SYS_ERR(EPERM);
    if (tid == 1 && cur->pid != 1) {         /* init: same POWER guard as kill */
        if (cap_check(cur->caps, CAP_TABLE_SIZE,
                      CAP_KIND_POWER, CAP_RIGHTS_WRITE) < 0)
            return SYS_ERR(EPERM);
    }

    signal_send_pid((uint32_t)tid, sig);
    return 0;
}

/*
 * sys_setfg — syscall 360 (Aegis private)
 *
 * arg1 = pid of the foreground process (0 = clear foreground)
 *
 * Registers the foreground PID with the keyboard driver so Ctrl-C sends
 * SIGINT to that process. The shell calls this before waitpid and clears
 * it after.
 */
uint64_t
sys_setfg(uint64_t arg1)
{
    aegis_process_t *proc = current_proc();
    if (cap_check(proc->caps, CAP_TABLE_SIZE,
                  CAP_KIND_PROC_READ, CAP_RIGHTS_WRITE) < 0)
        return SYS_ERR(EPERM);
    /* Set fg_pgrp on the caller's controlling terminal, not blindly the
     * console.  A shell inside a PTY must only affect its own PTY's
     * fg_pgrp — changing the console's fg_pgrp would SIGTTIN the
     * compositor (lumen) which continuously reads the console TTY. */
    tty_t *tty = tty_find_controlling(proc->sid);
    if (tty)
        tty->fg_pgrp = (uint32_t)arg1;
    else if (tty_console_allowed())
        kbd_set_tty_pgrp((uint32_t)arg1);
    else
        return SYS_ERR(ENOCAP);
    return 0;
}
