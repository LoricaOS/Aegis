/* sys_identity.c — Identity, info, session, and resource syscalls */
#include "sys_impl.h"
#include "mount.h"
#include "fs_ops.h"
#include "sched.h"
#include "proc.h"
#include "arch.h"
#include "pmm.h"
#include "ext2.h"
#include "printk.h"
#include "acpi.h"
#include "blkdev.h"
#ifdef CONFIG_NVIDIA_PERSISTENT
#include "nvidia/nvidia.h"
#endif
#ifdef __x86_64__
#include "thermal.h"
#endif

/* tools/version.mk combines VERSION and the optional PRERELEASE suffix. */
#ifndef AEGIS_VERSION
#define AEGIS_VERSION "untracked"
#endif

/* sched_lock protects the global circular task list — defined in sched.c.
 * Task-list walks below must hold it: sched_add (fork/clone/spawn) and the
 * sys_waitpid zombie unlink mutate the chain concurrently on SMP. */
extern spinlock_t sched_lock;

uint64_t
sys_getpid(void)
{
    aegis_task_t *task = sched_current();
    if (!task->is_user) return 0;
    return (uint64_t)((aegis_process_t *)task)->tgid;
}

uint64_t
sys_gettid(void)
{
    aegis_task_t *task = sched_current();
    if (!task->is_user) return 0;
    return (uint64_t)((aegis_process_t *)task)->pid;
}

/*
 * sys_getppid — syscall 110
 *
 * Returns the parent PID of the calling process.
 * No capability gate — a process may always query its own parent.
 */
uint64_t
sys_getppid(void)
{
    aegis_process_t *proc = current_proc();
    return (uint64_t)proc->ppid;
}

uint64_t
sys_set_tid_address(uint64_t arg1)
{
    aegis_task_t *task = sched_current();
    if (arg1 && !user_ptr_valid(arg1, sizeof(uint32_t)))
        return SYS_ERR(EFAULT);
    task->clear_child_tid = arg1;
    if (!task->is_user) return 1;
    return (uint64_t)((aegis_process_t *)task)->pid;
}

/*
 * sys_hwmon — syscall 506
 *
 * arg1 = user pointer to struct aegis_hwmon. Fills CPU die temperature and,
 * when a platform battery driver exists, battery state. Read-only telemetry:
 * no capability gate — querying temperature/charge confers no authority.
 */
struct aegis_hwmon {
    int32_t  cpu_temp_c;        /* CPU die temp °C, -1 = unavailable        */
    int32_t  cpu_temp_max_c;    /* nominal throttle ceiling °C, -1 = unknown */
    uint8_t  battery_present;   /* 0 / 1                                     */
    uint8_t  battery_percent;   /* 0 - 100                                   */
    uint8_t  battery_charging;  /* 0 / 1                                     */
    uint8_t  ac_online;         /* 0 / 1                                     */
    uint8_t  reserved[4];
};

uint64_t
sys_hwmon(uint64_t ubuf)
{
    struct aegis_hwmon hw;
    __builtin_memset(&hw, 0, sizeof(hw));

#ifdef __x86_64__
    int tjmax = -1;
    int t = cpu_temp_read(&tjmax);
    hw.cpu_temp_c     = t;
    hw.cpu_temp_max_c = (t >= 0) ? tjmax : -1;

    int pct, charging, ac;
    if (battery_read(&pct, &charging, &ac)) {
        hw.battery_present  = 1;
        hw.battery_percent  = (uint8_t)pct;
        hw.battery_charging = (uint8_t)charging;
        hw.ac_online        = (uint8_t)ac;
    }
#else
    /* arm64: no AMD SMN thermal / battery path yet — report unavailable
     * (cpu_temp_c = -1, not the memset 0, so the widget hides it). */
    hw.cpu_temp_c     = -1;
    hw.cpu_temp_max_c = -1;
#endif

    COPY_TO_USER(ubuf, &hw);
    return 0;
}

/*
 * sys_arch_prctl — syscall 158
 *
 * arg1 = code
 * arg2 = addr
 *
 * ARCH_SET_FS (0x1002): set FS.base to addr. Writes IA32_FS_BASE MSR
 *   and saves to proc->fs_base.
 * ARCH_GET_FS (0x1003): write current fs_base to *addr.
 * All other codes: return -EINVAL.
 */
uint64_t
sys_arch_prctl(uint64_t arg1, uint64_t arg2)
{
    if (arg1 == ARCH_SET_FS) {
        /* WRMSR itself faults on noncanonical addresses. */
        if (arg2 > USER_ADDR_MAX)
            return SYS_ERR(EFAULT);
        sched_current()->fs_base = arg2;
        arch_set_fs_base(arg2);
        return 0;
    }
    if (arg1 == ARCH_GET_FS) {
        COPY_TO_USER(arg2, &sched_current()->fs_base);
        return 0;
    }
    return SYS_ERR(EINVAL);
}

/* sys_setpgid — syscall 109: set pgid of process pid to pgid.
 * pid=0 means current process. pgid=0 means use target's pid.
 * Allows creating own group (pgid == pid) or joining existing group in same session. */
uint64_t
sys_setpgid(uint64_t pid_arg, uint64_t pgid_arg)
{
    aegis_process_t *caller = current_proc();
    uint32_t pid  = (uint32_t)pid_arg;
    uint32_t pgid = (uint32_t)pgid_arg;

    /* Everything that touches the target PCB happens inside ONE sched_lock
     * hold: the target has no refcount, so a pointer that outlived the lock
     * could be freed by sys_waitpid's reaper before the pgid store below —
     * writing an attacker-influenced word into a recycled page. The whole body
     * is a bounded list walk with no I/O, so one critical section is fine. */
    irqflags_t fl = spin_lock_irqsave(&sched_lock);

    aegis_process_t *target = caller;
    if (pid != 0 && pid != caller->pid) {
        target = proc_find_by_pid_locked(pid);
        if (!target) {
            spin_unlock_irqrestore(&sched_lock, fl);
            return SYS_ERR(ESRCH);
        }
        /* Can only setpgid on self or direct child */
        if (target->ppid != caller->tgid) {
            spin_unlock_irqrestore(&sched_lock, fl);
            return SYS_ERR(EPERM);
        }
    }

    if (pgid == 0)
        pgid = target->pid;

    /* Always allow: pgid == target->pid (create own group) */
    if (pgid != target->pid) {
        /* Verify pgid belongs to a process in the same session. */
        int found = 0;
        aegis_task_t *t = sched_current();
        aegis_task_t *start = t;
        do {
            if (t->is_user) {
                aegis_process_t *p = (aegis_process_t *)t;
                if (p->pgid == pgid && p->sid == target->sid) {
                    found = 1;
                    break;
                }
            }
            t = t->next;
        } while (t != start);
        if (!found) {
            spin_unlock_irqrestore(&sched_lock, fl);
            return SYS_ERR(EPERM);
        }
    }

    target->pgid = pgid;
    spin_unlock_irqrestore(&sched_lock, fl);
    return 0;
}

/* sys_getpgrp — syscall 111: return current->pgid */
uint64_t
sys_getpgrp(void)
{
    aegis_process_t *proc = current_proc();
    return (uint64_t)proc->pgid;
}

/* sys_setsid — syscall 112: create new session.
 * Fails with EPERM if caller is already a process group leader. */
uint64_t
sys_setsid(void)
{
    aegis_process_t *proc = current_proc();
    /* POSIX: EPERM if already a process group leader */
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    if (proc->pgid == proc->pid) {
        spin_unlock_irqrestore(&sched_lock, fl);
        return SYS_ERR(EPERM);
    }
    proc->sid  = proc->pid;
    proc->pgid = proc->pid;
    proc->authority_epoch++;
    spin_unlock_irqrestore(&sched_lock, fl);
    return (uint64_t)proc->pid;
}

/* sys_getpgid — syscall 121: return pgid of process pid (0 = self). */
uint64_t
sys_getpgid(uint64_t pid_arg)
{
    uint32_t pid = (uint32_t)pid_arg;
    irqflags_t fl = spin_lock_irqsave(&sched_lock);
    aegis_process_t *target = pid ? proc_find_by_pid_locked(pid) : current_proc();
    uint64_t result = target ? target->pgid : SYS_ERR(ESRCH);
    spin_unlock_irqrestore(&sched_lock, fl);
    return result;
}

/* sys_umask — syscall 95: set file creation mask; return previous value.
 * Not yet wired to ext2 create. */
uint64_t
sys_umask(uint64_t mask)
{
    aegis_process_t *proc = current_proc();
    uint32_t old = proc->umask;
    proc->umask  = (uint32_t)(mask & 0777U);
    return (uint64_t)old;
}

/* sys_getrlimit — syscall 97. Keep this on the same implementation as
 * prlimit64 so reported fixed kernel ceilings cannot drift. */
uint64_t
sys_getrlimit(uint64_t resource, uint64_t rlim_ptr)
{
    return sys_prlimit64(0, resource, 0, rlim_ptr);
}

/*
 * sys_uname — syscall 63
 * arg1 = user pointer to struct utsname (6 x 65-byte char arrays).
 * Returns kernel identity strings; oksh uses these for $HOSTNAME and PS1.
 */
uint64_t
sys_uname(uint64_t buf_uptr)
{
    /* struct utsname: sysname[65] nodename[65] release[65]
     *                 version[65] machine[65] domainname[65] */
    char uts[6 * 65];
    __builtin_memset(uts, 0, sizeof(uts));
    __builtin_memcpy(uts + 0*65,  "Aegis",   5); /* sysname    */
    hostname_get(uts + 1*65, 65);                 /* nodename — live, settable */
    {
        /* Report the same release as /proc/version. */
        const char *rel = AEGIS_VERSION;
        uint32_t rlen = 0;
        while (rel[rlen] && rlen < 64) rlen++;
        __builtin_memcpy(uts + 2*65, rel, rlen);
    }
    __builtin_memcpy(uts + 3*65,  "#1",      2); /* version    */
#ifdef __aarch64__
    __builtin_memcpy(uts + 4*65,  "aarch64", 7); /* machine    */
#else
    __builtin_memcpy(uts + 4*65,  "x86_64",  6); /* machine    */
#endif
    __builtin_memcpy(uts + 5*65,  "(none)",  6); /* domainname */
    COPY_TO_USER(buf_uptr, &uts);
    return 0;
}

/*
 * sys_setuid — syscall 105
 *
 * uid is cosmetic in Aegis (capabilities are the real authority), but it still
 * drives ext2 DAC checks, so an arbitrary "setuid(0)" would let a SETUID holder
 * gain DAC authority over root-owned files — ambient authority by the back
 * door. The rule:
 *   - target == current uid: always allowed (no-op; never an escalation).
 *   - otherwise: require CAP_KIND_SETUID AND target == the identity bound at
 *     sys_auth_session (proc->auth_uid). A process that never authenticated
 *     (auth_uid == AUTH_ID_NONE) cannot change its uid at all.
 * This binds a SETUID holder to the single identity whose credentials were
 * actually verified, instead of letting it become any uid including 0.
 */
uint64_t
sys_setuid(uint64_t uid_arg)
{
    aegis_process_t *proc = current_proc();
    uint32_t target = (uint32_t)uid_arg;
    if (target == proc->uid)
        return 0;  /* no-op */
    if (cap_check(proc->caps, CAP_TABLE_SIZE,
                  CAP_KIND_SETUID, CAP_RIGHTS_WRITE) != 0)
        return SYS_ERR(EACCES);
    if (proc->auth_uid == AUTH_ID_NONE || target != proc->auth_uid)
        return SYS_ERR(EPERM);  /* EPERM — not the bound identity */
    proc->uid = target;
    return 0;
}

/*
 * sys_setgid — syscall 106
 * Same bound-identity rule as sys_setuid, against proc->auth_gid.
 */
uint64_t
sys_setgid(uint64_t gid_arg)
{
    aegis_process_t *proc = current_proc();
    uint32_t target = (uint32_t)gid_arg;
    if (target == proc->gid)
        return 0;  /* no-op */
    if (cap_check(proc->caps, CAP_TABLE_SIZE,
                  CAP_KIND_SETUID, CAP_RIGHTS_WRITE) != 0)
        return SYS_ERR(EACCES);
    if (proc->auth_gid == AUTH_ID_NONE || target != proc->auth_gid)
        return SYS_ERR(EPERM);  /* EPERM — not the bound identity */
    proc->gid = target;
    return 0;
}

/* Identity syscalls — moved from sys_file.c. */
uint64_t sys_getuid(void) {
    aegis_process_t *p = current_proc();
    return p ? (uint64_t)p->uid : 0;
}
uint64_t sys_geteuid(void) { return sys_getuid(); }
uint64_t sys_getgid(void) {
    aegis_process_t *p = current_proc();
    return p ? (uint64_t)p->gid : 0;
}
uint64_t sys_getegid(void) { return sys_getgid(); }

/*
 * sys_reboot — syscall 169
 *
 * cmd=0: ACPI S5 power off
 * cmd=1: keyboard controller reset (reboot)
 *
 * Requires CAP_KIND_POWER — granted via kernel cap policy.
 */
uint64_t
sys_reboot(uint64_t cmd)
{
    aegis_process_t *proc = current_proc();
    if (cap_check(proc->caps, CAP_TABLE_SIZE,
                  CAP_KIND_POWER, CAP_RIGHTS_WRITE) != 0)
        return SYS_ERR(ENOCAP);

#ifdef __x86_64__
    extern volatile uint32_t g_bc_kernel, g_bc_user, g_bc_full;
    printk("[TLBSTAT] broadcasts kernel=%u user=%u full=%u\n",
           (unsigned)g_bc_kernel, (unsigned)g_bc_user, (unsigned)g_bc_full);
#endif

    if (cmd == 0 || cmd == 1) {
        /* A clean marker must never overtake dirty data. Give callers a
         * chance to retry instead of resetting after a failed barrier. */
        irqflags_t fl = g_rootfs->lock();
        int failed = sys_sync() != 0 || mount_sync_disks(1) ||
                     g_rootfs->mark_clean() || blkdev_flush_all();
        g_rootfs->unlock(fl);
        if (failed) return SYS_ERR(EIO);
#ifdef CONFIG_NVIDIA_PERSISTENT
        /* Quiesce the GPU only after a successful sync, outside the FS lock. */
        if (!nvidia_worker_stop()) return SYS_ERR(EIO);
#endif
    }
    if (cmd == 0) {
#ifdef __x86_64__
        acpi_do_poweroff();
#else
        arch_debug_exit(0);    /* QEMU virt: write to power device */
#endif
        arch_disable_irq();
        for (;;) arch_halt();
    } else if (cmd == 1) {
        /* Reboot */
        printk("[AEGIS] Rebooting...\n");
#ifdef __x86_64__
        /* 8042 keyboard-controller pulse reset (QEMU / legacy firmware). */
        __asm__ volatile ("outb %0, %1" : : "a"((uint8_t)0xFE), "Nd"((uint16_t)0x64));
        /* Hyper-V Gen 2 and other modern VMs have no 8042, so the pulse above
         * is ignored.  Fall back to a triple fault: load a null IDT and raise an
         * exception → no handler → double fault → no handler → triple fault →
         * the CPU/VM resets.  Works on Hyper-V, QEMU q35, and bare metal. */
        {
            struct __attribute__((packed)) { uint16_t limit; uint64_t base; }
                null_idtr = { 0, 0 };
            __asm__ volatile ("lidt %0; int3" : : "m"(null_idtr));
        }
#elif defined(AEGIS_BOOT_NATIVE)
        /* Real Pi 5: BCM2712 watchdog hard reset (stock armstub has no PSCI
         * SYSTEM_RESET — see arch_native_reset). Never returns. */
        arch_native_reset();
#else
        /* QEMU virt: PSCI SYSTEM_RESET via HVC. */
        arch_debug_exit(1);
#endif
        arch_disable_irq();
        for (;;) arch_halt();
    }
    return SYS_ERR(EINVAL);
}

/* ── ladybird/musl compat shims (multi-process browser needs these) ─────── */

/* Linux LP64 sysinfo. The libc5 padding formula gives zero extra bytes
 * here. Both the alignment padding and untracked statistics stay zero. */
uint64_t sys_sysinfo(uint64_t buf)
{
    struct sysinfo {
        int64_t  uptime;
        uint64_t loads[3];
        uint64_t totalram, freeram, sharedram, bufferram, totalswap, freeswap;
        uint16_t procs, pad[3];
        uint64_t totalhigh, freehigh;
        uint32_t mem_unit, tail_pad;
    } info = {0};
    _Static_assert(sizeof(info) == 112 && offsetof(struct sysinfo, mem_unit) == 104,
                   "Linux LP64 sysinfo ABI");

    if (!user_ptr_writable(buf, sizeof(info)))
        return SYS_ERR(EFAULT);
    uint64_t ticks = arch_get_ticks();  /* 100 Hz since boot on both arches */
    info.uptime   = ticks / 100 + (ticks % 100 != 0);  /* round up as Linux does */
    info.totalram = pmm_total_pages() * AEGIS_PAGE_SIZE;
    info.freeram  = pmm_free_pages() * AEGIS_PAGE_SIZE;
    info.procs    = (uint16_t)proc_fork_count();
    info.mem_unit = 1;
    if (copy_to_user((void *)(uintptr_t)buf, &info, sizeof(info)) != 0)
        return SYS_ERR(EFAULT);
    return 0;
}

/* sched_getaffinity(204): report CPUs that can actually run scheduler tasks.
 * This used to claim only CPU 0 even while AP scheduling was active, causing
 * musl applications to under-size worker pools on SMP systems. */
uint64_t sys_sched_getaffinity(uint64_t pid, uint64_t len, uint64_t mask)
{
    if (pid && pid != sys_getpid() && pid != sys_gettid()) {
        if (pid > INT32_MAX) return SYS_ERR(ESRCH);
        irqflags_t fl = spin_lock_irqsave(&sched_lock);
        int found = proc_find_by_pid_locked((uint32_t)pid) != 0;
        spin_unlock_irqrestore(&sched_lock, fl);
        if (!found) return SYS_ERR(ESRCH);
    }
    unsigned long n = len;
    if (n > 128) n = 128;
    if (n < 8) return SYS_ERR(EINVAL);
    unsigned char buf[128];
    __builtin_memset(buf, 0, sizeof(buf));
    buf[0] = 0x01;                            /* BSP is always schedulable */
    if (g_ap_sched_enabled) {
        for (uint32_t cpu = 1; cpu < MAX_CPUS && cpu < n * 8; cpu++)
            if (g_ap_online[cpu] && g_percpu[cpu].idle_task)
                buf[cpu / 8] |= (unsigned char)(1u << (cpu % 8));
    }
    if (!copy_to_user_checked_(mask, buf, n)) return SYS_ERR(EFAULT);
    return n;
}

/* prlimit64(302): report the limits Aegis actually enforces. Per-process
 * mutable limits do not exist yet, so reject changes instead of lying about
 * accepting them. */
uint64_t sys_prlimit64(uint64_t pid, uint64_t res, uint64_t newp, uint64_t oldp)
{
    if (res >= 16)
        return SYS_ERR(EINVAL);
    if (pid && pid != sys_getpid())
        return SYS_ERR(ESRCH);
    if (newp) {
        if (!user_ptr_valid(newp, 16))
            return SYS_ERR(EFAULT);
        return SYS_ERR(EOPNOTSUPP);
    }
    if (oldp) {
        struct rl { unsigned long cur, max; } k;
        unsigned long INF = ~0UL;
        if (res == 7) { k.cur = PROC_MAX_FDS; k.max = PROC_MAX_FDS; }
        else if (res == 6) { k.cur = MAX_PROCESSES; k.max = MAX_PROCESSES; }
        else if (res == 3) {
            k.cur = AEGIS_USER_STACK_PAGES * AEGIS_PAGE_SIZE;
            k.max = k.cur;
        }
        else { k.cur = INF; k.max = INF; }
        COPY_TO_USER(oldp, &k);
    }
    return 0;
}

/* inotify is not implemented.  Report that honestly so callers can fall back
 * instead of accepting watches that can never produce an event. */
uint64_t sys_inotify_init1(uint64_t flags)
{
    (void)flags;
    return SYS_ERR(ENOSYS);
}

uint64_t sys_inotify_add_watch(uint64_t fd, uint64_t path, uint64_t mask)
{
    (void)fd; (void)path; (void)mask;
    return SYS_ERR(ENOSYS);
}
