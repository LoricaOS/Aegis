#ifndef AEGIS_SIGNAL_H
#define AEGIS_SIGNAL_H

#include <stdint.h>

/* ── Signal numbers (POSIX, same on all architectures) ─────────── */

#define SIGHUP    1
#define SIGINT    2
#define SIGQUIT   3
#define SIGILL    4
#define SIGTRAP   5
#define SIGABRT   6
#define SIGBUS    7
#define SIGFPE    8
#define SIGKILL   9
#define SIGUSR1  10
#define SIGSEGV  11
#define SIGUSR2  12
#define SIGPIPE  13
#define SIGALRM  14
#define SIGTERM  15
#define SIGCHLD  17
#define SIGCONT  18
#define SIGSTOP  19
#define SIGTSTP  20
#define SIGTTIN  21
#define SIGTTOU  22
#define SIGWINCH 28

#define SIG_DFL ((void (*)(int))0)
#define SIG_IGN ((void (*)(int))1)

/* The kernel keeps bit N for signal N (signals 1..63). Linux sigsets use
 * bit N-1. Convert only at ABI boundaries, never mix the representations. */
static inline uint64_t signal_mask_from_user(uint64_t mask)
{
    return (mask << 1) & ~((1ULL << SIGKILL) | (1ULL << SIGSTOP));
}
static inline uint64_t signal_mask_to_user(uint64_t mask)
{
    return mask >> 1;
}

/* ── Alternate signal stack (sigaltstack / SA_ONSTACK) ─────────── */
#define SA_ONSTACK   0x08000000u   /* deliver this signal on the alt stack */
#define SS_ONSTACK   1             /* ss_flags: currently executing on it   */
#define SS_DISABLE   2             /* ss_flags: no alt stack installed      */
#define MINSIGSTKSZ  2048          /* minimum acceptable ss_size            */

/* Userland stack_t, LP64 layout {void*, int, size_t} = 24 bytes both arches. */
typedef struct {
    uint64_t ss_sp;
    uint32_t ss_flags;
    uint32_t _pad;
    uint64_t ss_size;
} k_stack_t;
_Static_assert(sizeof(k_stack_t) == 24, "k_stack_t must be 24 bytes (stack_t)");

/* ── Architecture-specific signal frame structures ─────────────── */

/* k_sigaction_t: kernel's view of struct sigaction.
 * rt_sigframe_t: signal frame pushed to user stack.
 * REG_*: gregset_t indices for register save/restore.
 *
 * These differ between x86-64 and ARM64 because:
 * - Register sets are different (16 GPRs vs 31 GPRs)
 * - musl's sigaction layout differs per-arch
 * - The ucontext/mcontext structure varies */

#ifdef __aarch64__

/* ARM64 musl struct sigaction layout */
typedef struct {
    void    (*sa_handler)(int);
    uint64_t sa_flags;
    void    (*sa_restorer)(void);
    uint64_t sa_mask;
} k_sigaction_t;

/* ARM64 gregset_t indices — 31 GPRs + SP + PC + PSTATE */
#define REG_X0       0
#define REG_X1       1
#define REG_X8       8
#define REG_X29     29
#define REG_X30     30
#define REG_SP      31
#define REG_PC      32
#define REG_PSTATE  33

/* Aliases for code that uses x86 names in generic signal paths */
#define REG_RIP     REG_PC
#define REG_RSP     REG_SP
#define REG_EFL     REG_PSTATE
#define REG_R8      REG_X8
#define REG_RAX     REG_X0   /* syscall return-value register */

/* Keep the existing signal context offsets. Each frame carries its own
 * inline FP/SIMD snapshot so nested handlers can independently return. */
typedef struct {
    uint64_t pretcode;              /* &__restore_rt (sa_restorer) */
    uint8_t  siginfo[128];         /* struct siginfo — zeroed */
    uint64_t uc_flags;
    uint64_t uc_link;
    uint64_t uc_stack_sp;
    uint32_t uc_stack_flags;
    uint32_t uc_stack_pad;
    uint64_t uc_stack_size;
    /* mcontext_t: 34 registers (x0-x30, sp, pc, pstate) */
    int64_t  gregs[34];
    uint64_t fpregs;                /* unused, state is inline */
    uint64_t __reserved1[8];
    uint64_t uc_sigmask;
    uint8_t  _uc_sigmask_pad[120];
    uint8_t  fp_state[520];         /* V0-31, FPSR and FPCR */
} rt_sigframe_t;

#else /* x86-64 */
#include "../arch/x86_64/xstate.h"

/* x86-64 musl struct sigaction layout */
typedef struct {
    void    (*sa_handler)(int);
    uint64_t sa_flags;
    void    (*sa_restorer)(void);
    uint64_t sa_mask;
} k_sigaction_t;

_Static_assert(sizeof(k_sigaction_t) == 32,
    "k_sigaction_t must be 32 bytes (musl struct sigaction x86-64)");

/* x86-64 gregset_t indices (Linux, REG_* in <sys/ucontext.h>) */
#define REG_R8       0
#define REG_R9       1
#define REG_R10      2
#define REG_R11      3
#define REG_R12      4
#define REG_R13      5
#define REG_R14      6
#define REG_R15      7
#define REG_RDI      8
#define REG_RSI      9
#define REG_RBP     10
#define REG_RBX     11
#define REG_RDX     12
#define REG_RAX     13
#define REG_RCX     14
#define REG_RSP     15
#define REG_RIP     16
#define REG_EFL     17
#define REG_CSGSFS  18
#define REG_ERR     19
#define REG_TRAPNO  20
#define REG_OLDMASK 21
#define REG_CR2     22

/* x86-64 signal frame with a private FP snapshot after the original
 * 560-byte context. Only the kernel's aligned task buffer is used for
 * hardware save/restore, never the user stack or an fpregs pointer. */
typedef struct {
    uint64_t pretcode;
    uint8_t  siginfo[128];
    uint64_t uc_flags;
    uint64_t uc_link;
    uint64_t uc_stack_sp;
    uint32_t uc_stack_flags;
    uint32_t uc_stack_pad;
    uint64_t uc_stack_size;
    int64_t  gregs[23];
    uint64_t fpregs;
    uint64_t __reserved1[8];
    uint64_t uc_sigmask;
    uint8_t  _uc_sigmask_pad[120];
    uint8_t  fp_state[XSTATE_AVX_BYTES]; /* legacy state, XSAVE header and YMM */
} rt_sigframe_t;

_Static_assert(__builtin_offsetof(rt_sigframe_t, fp_state) == 560,
    "signal context offsets must remain unchanged");

/* Keep the original frame and alternate-stack requirements for callers
 * without live AVX-512 state. Non-initial ZMM/opmask components append the
 * rest of the standard XSAVE image, including any holes in the layout. */
static inline uint64_t x86_signal_tail(const rt_sigframe_t *sf)
{
    return (sf->fp_state[512] & XSTATE_ZMM) ? XSTATE_MAX_BYTES - XSTATE_AVX_BYTES : 0;
}

#endif /* __aarch64__ / x86-64 */

/* ── Architecture-agnostic signal API ──────────────────────────── */

/* Magic return value from sys_rt_sigreturn — signals the syscall
 * return path to skip signal check (frame already patched). */
#define SIGRETURN_MAGIC 0xdeadbeefcafebabeULL

/* Forward declarations (avoid circular includes) */
struct cpu_state;

/* x86-64 calls this on IRETQ. ARM64 uses it for both syscall and IRQ
 * returns to EL0 via ERET. */
void signal_deliver(struct cpu_state *s);

#ifndef __aarch64__
struct syscall_frame;
/* Deliver pending signals on syscall return path.
 * Returns 1 if a handler was set up, 0 otherwise. */
int signal_deliver_sysret(struct syscall_frame *frame,
                          uint64_t *saved_rdi_ptr);
#endif

/* Send signal to a process by PID. Safe from ISR context. */
void signal_send_pid(uint32_t pid, int signum);

/* Same as signal_send_pid, but caller already holds sched_lock.
 * Calls sched_wake_locked / sched_resume_locked instead of the
 * lock-acquiring variants.  Used by sched_exit to signal SIGCHLD
 * to the parent while still holding sched_lock. */
void signal_send_pid_locked(uint32_t pid, int signum);
/* Caller already selected a live task under sched_lock. */
struct aegis_task_t;
void signal_enqueue_locked(struct aegis_task_t *task, int signum);

/* Send signal to all processes in a process group. */
void signal_send_pgrp(uint32_t pgid, int signum);

/* Return 1 if current process has deliverable pending signals. */
int signal_check_pending(void);

/* Return 1 if a FATAL kill is queued on the current task — i.e. SIGKILL is
 * pending.  Unlike signal_check_pending this ignores the signal mask and the
 * disposition table, because SIGKILL can be neither blocked, caught nor
 * ignored (sys_sigaction rejects it; every mask write clears it).  A task that
 * observes this WILL die on its next return to user mode.
 *
 * Exists so UNINTERRUPTIBLE waits can still bail: a thread parked in
 * wait_event() holds a STACK-ALLOCATED waitq_entry_t linked into a shared
 * waitq, so it must unwind through waitq_remove() itself.  If the group-exit
 * path zombified it in place instead, waitpid would free that stack while the
 * entry was still linked and the next waitq_wake_all would walk freed memory.
 * See thread_group_teardown() in sys_process.c. */
int signal_fatal_pending(void);

#endif /* AEGIS_SIGNAL_H */
