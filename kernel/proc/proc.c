#include "proc.h"
#include "tty.h"
#include "elf.h"
#include "vmm.h"
#include "pmm.h"
#include "kva.h"
#include "printk.h"
#include "arch.h"
#include "console.h"
#include "kbd_vfs.h"
#include "kbd.h"
#include "vma.h"
#include "spinlock.h"
#include "random.h"
#include "../include/aegis_errno.h"
#include "fb.h"
#include "vfs.h"
#include "../limits.h"
#include <stdint.h>
#include <stddef.h>

static uint32_t s_next_pid = 1;
static spinlock_t pid_lock = SPINLOCK_INIT;

/* sched_lock protects the circular task list — defined in sched.c */
extern spinlock_t sched_lock;

uint32_t
proc_alloc_pid(void)
{
    irqflags_t fl = spin_lock_irqsave(&pid_lock);
    /* wait/kill selectors and userspace pid_t are signed 32-bit. Leave
     * the cursor at INT32_MAX + 1 after the last successful allocation:
     * lifetime IDs must never wrap or alias an earlier process. */
    uint32_t pid = s_next_pid <= INT32_MAX ? s_next_pid++ : 0;
    spin_unlock_irqrestore(&pid_lock, fl);
    return pid;
}

_Static_assert(offsetof(aegis_process_t, task) == 0,
               "aegis_process_t: task must be at offset 0 for safe cast");

/* Every PCB allocation site (proc_spawn / sys_fork / sys_clone / sys_spawn)
 * uses kva_alloc_pages(2).  Guard the budget — the 512-byte FXSAVE area in
 * aegis_task_t made the PCB noticeably bigger. */
_Static_assert(sizeof(aegis_process_t) <= 2 * 4096,
               "aegis_process_t must fit in the 2 kva pages every PCB allocation uses");

/* proc_spawn_init reads the initial executable from the mounted root. */
#ifdef AEGIS_NATIVE_REPRO
/* Auto-repro build (Makefile.pi5native NATIVE_REPRO=1): boot straight into a
 * login shell instead of vigil, so main.c can drive the reported userland
 * crash path (shell fork+execve of uname/cat/ls) via kbd_inject — no human at
 * the console. Everything else (fd 0/1/2 = console, argv, auxv) is identical. */
#define INIT_PATH "/bin/sh"
#else
#define INIT_PATH "/bin/vigil"
#endif


/* Keep the full stack reserved by VMA_STACK. The initial image is written
 * through the page tables before that address space can take faults. Map
 * enough pages for it and a small working set, then fault in the rest as
 * zeroed private pages. The caller tears down partial mappings on OOM. */
int
proc_map_user_stack(uint64_t pml4_phys, uint64_t initial_bytes)
{
    if (initial_bytes > AEGIS_USER_STACK_TOP - AEGIS_USER_STACK_BASE)
        return -E2BIG;
    uint64_t pages = (initial_bytes + AEGIS_PAGE_SIZE - 1) / AEGIS_PAGE_SIZE;
    if (pages < 4) pages = 4;
    for (uint64_t pn = AEGIS_USER_STACK_PAGES - pages; pn < AEGIS_USER_STACK_PAGES; pn++) {
        uint64_t phys = pmm_alloc_page();
        if (!phys)
            return -ENOMEM;
        vmm_zero_page(phys);
        vmm_map_user_page(pml4_phys, AEGIS_USER_STACK_BASE + pn * AEGIS_PAGE_SIZE,
                          phys, VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_WRITABLE | VMM_FLAG_NX);
    }
    return 0;
}

/* Fresh image only (init and spawn). execve redirects its live syscall
 * frame. Fork and clone resume saved user registers instead. */
void
proc_build_user_frame(aegis_process_t *proc, uint8_t *kstack,
                      uint64_t entry, uint64_t user_sp)
{
    extern void proc_enter_user(void);
    uint64_t *sp = (uint64_t *)(kstack + AEGIS_STACK_SIZE);

#ifdef __aarch64__
    /* proc_enter.S restores SPSR, ELR, SP_EL0 and TTBR0, then ERETs. */
    *--sp = proc->pml4_phys;
    *--sp = user_sp;
    *--sp = entry;
    *--sp = 0;  /* EL0 with interrupts enabled */
    /* ctx_switch restores x29/x30 first, then x27/x28 through x19/x20. */
    sp -= 12;
    __builtin_memset(sp, 0, 12 * sizeof(*sp));
    sp[1] = (uintptr_t)proc_enter_user;
#else
    /* proc_enter_user pops CR3 before the five-word IRETQ frame. */
    *--sp = ARCH_USER_DS;
    *--sp = user_sp;
    *--sp = 0x202;  /* RFLAGS: IF and reserved bit 1 */
    *--sp = ARCH_USER_CS;
    *--sp = entry;
    *--sp = proc->pml4_phys;
    *--sp = (uintptr_t)proc_enter_user;
    sp -= 6;  /* ctx_switch restores r15, r14, r13, r12, rbp and rbx */
    __builtin_memset(sp, 0, 6 * sizeof(*sp));
#endif
    proc->task.sp               = (uintptr_t)sp;
    proc->task.stack_base       = kstack;
    proc->task.stack_pages      = AEGIS_STACK_PAGES;
    proc->task.kernel_stack_top = (uintptr_t)(kstack + AEGIS_STACK_SIZE);
}

static void __attribute__((noreturn))
init_failed(enum init_failure why, const char *message)
{
    printk("%s\n", message);
    panic_init(why, INIT_PATH, message);
}

static void
proc_spawn(const uint8_t *elf_data, size_t elf_len)
{
    /* Allocate process control block (2 kva pages — PCB exceeds 4KB with
     * CAP_TABLE_SIZE=64 caps + sigactions[64] + mmap_free[64]). */
    aegis_process_t *proc = kva_alloc_pages(2);
    if (!proc)
        init_failed(INIT_MEMORY, "[PROC] FAIL: OOM allocating init process");
    __builtin_memset(proc, 0, sizeof(*proc));

    /* Allocate kernel stack (AEGIS_STACK_PAGES kva pages — per-process higher-half VA).
     * kva pages are mapped into pd_hi (shared with user PML4s), so this
     * stack VA is reachable regardless of which PML4 is loaded in CR3.
     * Each proc_spawn call gets a distinct kva-mapped VA.
     * 4 pages (16KB) matches the sched task stack size and is sufficient to
     * handle deep PIT ISR → virtio → tcp_rx call chains from user mode. */
    uint8_t *kstack = kva_alloc_stack(AEGIS_STACK_PAGES);
    if (!kstack)
        init_failed(INIT_MEMORY, "[PROC] FAIL: OOM allocating init kernel stack");

    /* Create per-process page tables (kernel high entries shared) */
    proc->pml4_phys = vmm_create_user_pml4();
    if (!proc->pml4_phys)
        init_failed(INIT_MEMORY, "[PROC] FAIL: OOM allocating init page tables");

    /* Load ELF into the user address space */
    elf_load_result_t er;
    if (elf_load(proc, proc->pml4_phys, elf_data, elf_len, 0, &er) != 0)
        init_failed(INIT_FORMAT, "[PROC] FAIL: ELF parse error");

    /* If boot init requests an interpreter, it must be protected. */
    uint64_t entry = er.entry;
    if (er.interp[0] && elf_load_interp(proc, er.interp, 0, 0, 1, &entry) != 0)
        init_failed(INIT_LOADER, "[PROC] FAIL: cannot load trusted interpreter");
    /* PID 1 has one login-style argument and an empty environment. */
    const char login_name[] = "-init";
    uint8_t random[16];
    if (random_get_bytes(random, sizeof(random)) != 0)
        panic_halt("[RNG] FAIL: init requires a seeded random pool");
    uint64_t str_va = AEGIS_USER_STACK_TOP - sizeof(login_name);
    uint64_t random_va = str_va - sizeof(random);
    uint64_t args[] = { 1, str_va, 0, 0 };
    elf_auxv_t auxv;
    elf_build_auxv(&auxv, &er, random_va, ELF_AUXV_NO_SECURE);
    uint64_t aux_bytes = auxv.nwords * sizeof(uint64_t);
    /* Align argc, just as for execve and spawn. */
    uint64_t user_sp = (random_va - sizeof(args) - aux_bytes) & ~15ULL;
    if (proc_map_user_stack(proc->pml4_phys, AEGIS_USER_STACK_TOP - user_sp) != 0)
        init_failed(INIT_MEMORY, "[PROC] FAIL: OOM allocating user stack");
    if (vmm_write_user_bytes(proc->pml4_phys, str_va, login_name, sizeof(login_name)) ||
        vmm_write_user_bytes(proc->pml4_phys, random_va, random, sizeof(random)) ||
        vmm_write_user_bytes(proc->pml4_phys, user_sp, args, sizeof(args)) ||
        vmm_write_user_bytes(proc->pml4_phys, user_sp + sizeof(args), auxv.words, aux_bytes))
        panic_halt("[PROC] FAIL: cannot write init stack");

    proc_build_user_frame(proc, kstack, entry, user_sp);
    proc->task.tid     = 0xFF;   /* placeholder TID for init process */
    proc->task.is_user = 1;
    /* Valid default FPU state — the memset above zeroed the FXSAVE area,
     * and all-zeros (FCW=0/MXCSR=0) unmasks every x87/SSE exception.
     * fxrstor runs when this task is first switched in (no-op on non-x86). */
    fpu_state_init(&proc->task);

    /* Allocate refcounted fd table — all slots start as free (ops == NULL). */
    proc->fd_table = fd_table_alloc();
    if (!proc->fd_table)
        init_failed(INIT_MEMORY, "[PROC] FAIL: OOM allocating fd_table");

    /* Start with every capability slot empty before issuing bootstrap grants. */
    {
        uint32_t ci;
        for (ci = 0; ci < CAP_TABLE_SIZE; ci++) {
            proc->caps[ci].kind   = CAP_KIND_NULL;
            proc->caps[ci].rights = 0;
        }
    }

    proc->authenticated    = 0;  /* init is not authenticated until login succeeds */
    proc->admin_session    = 0;  /* no admin session until a future sudo-style auth */
    proc->auth_uid         = AUTH_ID_NONE;  /* no bound identity until auth_session */
    proc->auth_gid         = AUTH_ID_NONE;

    proc->pid              = proc_alloc_pid();   /* 1 for init */
    if (proc->pid != 1)
        panic_halt("[PROC] FAIL: init did not receive PID 1");
    proc->tgid             = proc->pid;
    proc->ppid             = 0;
    proc->uid              = 0;
    proc->gid              = 0;
    proc->pgid             = proc->pid;
    proc->sid              = proc->pid;  /* init is its own session leader */
    proc->umask            = 022U;
    proc->stop_signum      = 0;
    proc->cwd[0]           = '/';
    proc->cwd[1]           = '\0';
    proc->exit_status      = 0;
    proc->mmap_free_count  = 0;

    /* Initialize VMA tracking */
    if (vma_init((struct aegis_process *)proc) != 0)
        init_failed(INIT_MEMORY, "[PROC] FAIL: out of memory for init VMA table");
    /* Record user stack VMA. The table is freshly allocated and empty here,
     * so this cannot legitimately fail — but check anyway and treat a failure
     * as fatal, matching every other error in proc_spawn (init must come up
     * fully or the system is dead). */
    if (vma_insert((struct aegis_process *)proc, AEGIS_USER_STACK_BASE,
                   AEGIS_USER_STACK_PAGES * AEGIS_PAGE_SIZE,
                   0x01 | 0x02,  /* PROT_READ | PROT_WRITE */
                   VMA_STACK) != 0) {
        printk("[PROC] FAIL: VMA insert for init user stack\n");
        panic_halt("[PROC] FAIL: VMA insert for init user stack");
    }
    /* /proc/self/exe and stackshots must name the image we actually loaded. */
    __builtin_memcpy(proc->exe_path, INIT_PATH, sizeof(INIT_PATH));

    proc->pending_signals  = 0;
    proc->suspend_saved_mask = 0;
    proc->suspend_restore = 0;
    proc->signal_mask      = 0;
    __builtin_memset(proc->sigactions, 0, sizeof(proc->sigactions));
    proc->task.state       = TASK_RUNNING;
    proc->task.on_cpu      = -1;
    proc->task.waiting_for = 0;

    /* PID 1 starts with explicit bootstrap grants, independent of caps.d.
     * In addition to the exec baseline it needs PROC_READ with WRITE for
     * signalling and POWER for system shutdown. */
    cap_grant(proc->caps, CAP_TABLE_SIZE, CAP_KIND_VFS_OPEN,      CAP_RIGHTS_READ);
    cap_grant(proc->caps, CAP_TABLE_SIZE, CAP_KIND_VFS_WRITE,     CAP_RIGHTS_WRITE);
    cap_grant(proc->caps, CAP_TABLE_SIZE, CAP_KIND_VFS_READ,      CAP_RIGHTS_READ);
    cap_grant(proc->caps, CAP_TABLE_SIZE, CAP_KIND_IPC,           CAP_RIGHTS_READ);
    cap_grant(proc->caps, CAP_TABLE_SIZE, CAP_KIND_PROC_READ,     CAP_RIGHTS_READ | CAP_RIGHTS_WRITE);
    cap_grant(proc->caps, CAP_TABLE_SIZE, CAP_KIND_THREAD_CREATE, CAP_RIGHTS_READ);
    /* POWER carries WRITE: its sinks (reboot, sethostname, kill(PID 1)) all
     * MUTATE global state and now demand WRITE rights, so that a read-only
     * POWER delegation cannot reboot the machine. This bootstrap grant is the
     * one cap source that is not a policy file (which grant R|W|X), so it has
     * to spell the rights out — same as PROC_READ above. */
    cap_grant(proc->caps, CAP_TABLE_SIZE, CAP_KIND_POWER,
              CAP_RIGHTS_READ | CAP_RIGHTS_WRITE);

    /* Pre-open fd 1 (stdout) to the console device.
     * User process inherits stdout without a sys_open call. */
    proc->fd_table->fds[1] = *console_open();

    /* Pre-open fd 0 (stdin) to keyboard device. */
    proc->fd_table->fds[0] = *kbd_vfs_open();
    (void)tty_claim(tty_console(), proc->sid, proc->pgid);

    /* Pre-open fd 2 (stderr) to console device. */
    proc->fd_table->fds[2] = *console_open();

    /* Honest access modes — sys_read/sys_write enforce them now. */
    proc->fd_table->fds[0].flags = VFS_O_RDONLY;
    proc->fd_table->fds[1].flags = VFS_O_RDWR;
    proc->fd_table->fds[2].flags = VFS_O_RDWR;

    /* Initialise heap break to top of ELF segments. */
    vma_set_brk(proc, er.brk);
    proc->brk_base = er.brk;

    /* Initialise mmap bump allocator base (112 TB — safely above heap, below stack). */
    proc->mmap_base = AEGIS_MMAP_BASE;

    /* FS base starts at zero; arch_prctl(ARCH_SET_FS) sets it at musl startup. */
    proc->task.fs_base = 0;

    /* Register init as the terminal foreground process group so that
     * TIOCGPGRP returns proc->pgid immediately on first access.
     * Without this, oksh's job-control startup loop sees pgid=0 != its own
     * pgid and sends itself SIGTTIN repeatedly. */
    kbd_set_tty_pgrp(proc->pgid);

    printk("[CAP] OK: 7 baseline capabilities granted to init\n");

    sched_add(&proc->task);
}

void
proc_spawn_init(void)
{
    void *buf;
    uint64_t pages;
    int size = elf_read_image(INIT_PATH, 0, 0, ELF_PROGRAM, &buf, &pages);
    if (size < 0) {
        switch (size) {
        case -ENODEV:
            /* Preserve the standalone smoke-test marker. An unavailable
             * root is different from a missing file on a mounted root. */
            printk("[INIT] no init at %s on root filesystem\n", INIT_PATH);
            init_failed(INIT_ROOT, "[INIT] root filesystem unavailable");
        case -ENOENT:
            printk("[INIT] no init at %s on root filesystem\n", INIT_PATH);
            init_failed(INIT_MISSING, "[INIT] no init found on root filesystem");
        case -ENOMEM:
            init_failed(INIT_MEMORY, "[INIT] OOM loading init");
        case -EIO:
            init_failed(INIT_READ, "[INIT] error reading init from root filesystem");
        case -EACCES:
            init_failed(INIT_ACCESS, "[INIT] cannot execute startup program");
        case -ENOEXEC:
            init_failed(INIT_FORMAT, "[INIT] invalid startup executable");
        default:
            printk("[INIT] open %s failed (%d)\n", INIT_PATH, size);
            init_failed(INIT_OTHER, "[INIT] cannot open startup program");
        }
    }
    proc_spawn(buf, (size_t)size);
    kva_free_pages(buf, pages);
}

/*
 * proc_find_by_pid_locked — walk the task list for `pid`. THE CALLER MUST HOLD
 * sched_lock, AND MUST NOT DEREFERENCE THE RESULT AFTER DROPPING IT.
 *
 * There is no refcount or pin on a PCB. sys_waitpid's reaper unlinks a zombie
 * under sched_lock and then kva_free_pages() the PCB, so a pointer handed out
 * by the old lock-internally-then-return version was stale the instant the
 * lock dropped. Callers wrote through it: setpgid stored a pgid and
 * sys_admin_session set
 * admin_session = 1 and then blitted a full 64-slot cap_apply_policy result
 * into what could already be a recycled page. That is an attacker-timed
 * capability-table write.
 *
 * Hence the _locked suffix and the contract: do the whole operation inside the
 * critical section, or snapshot what you need and re-find afterwards.
 */
aegis_process_t *
proc_find_by_pid_locked(uint32_t pid)
{
    aegis_task_t *cur = sched_current();
    if (!cur)
        return (aegis_process_t *)0;

    /* Check current task first */
    if (cur->is_user) {
        aegis_process_t *p = (aegis_process_t *)cur;
        if (p->pid == pid)
            return p;
    }

    /* Walk the circular list */
    aegis_task_t *t = cur->next;
    while (t != cur) {
        if (t->is_user) {
            aegis_process_t *p = (aegis_process_t *)t;
            if (p->pid == pid)
                return p;
        }
        t = t->next;
    }
    return (aegis_process_t *)0;
}

/* proc_pid_exists — "is there a live process with this pid right now?" for
 * callers that only need an existence check and never touch the PCB. Safe
 * because nothing escapes the lock. */
int
proc_pid_exists(uint32_t pid)
{
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    int found = proc_find_by_pid_locked(pid) != (aegis_process_t *)0;
    spin_unlock_irqrestore(&sched_lock, fl);
    return found;
}
