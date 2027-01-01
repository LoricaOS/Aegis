/* sys_exec.c — exec-related syscalls: execve, spawn */
#include "sys_impl.h"
#include "trace.h"
#include "sched.h"
#include "proc.h"
#include "signal.h"
#include "vfs.h"
#include "elf.h"
#include "vmm.h"
#include "kva.h"
#include "tty.h"
#include "arch.h"
#include "random.h"
#include "vma.h"
#include "printk.h"

extern spinlock_t sched_lock;

/* The kva allocation must cover the struct — EXECVE_ARGBUF_PAGES is a
 * hand-computed ceiling and the struct has grown before. */
_Static_assert(sizeof(execve_argbuf_t) <= EXECVE_ARGBUF_PAGES * 4096,
               "EXECVE_ARGBUF_PAGES too small for execve_argbuf_t");

/* Tell the dynamic loader when policy grants authority the caller lacked. */
static int
exec_gains_caps(const cap_slot_t *before, const cap_slot_t *after)
{
    for (uint32_t i = 0; i < CAP_TABLE_SIZE; i++)
        if (after[i].kind != CAP_KIND_NULL &&
            cap_check(before, CAP_TABLE_SIZE, after[i].kind, after[i].rights) != 0)
            return 1;
    return 0;
}

/* An unattenuated image may receive in-place admin_session authority from a
 * login child AFTER its auxv is frozen, even if exec itself adds no caps.
 * Start it secure from the outset; holding authority_busy until SYSRET would
 * not cover userspace loader startup. A persistent ceiling prevents that
 * elevation (including session-only authority), but does not excuse gains at
 * this exec/spawn boundary. Keep both creation paths on the same rule.
 *
 * This supplies AT_SECURE, not kernel-side environment filtering: the OS's
 * interpreter/libc must honor it. See docs/audits/capability-secure-start.md. */
static int
exec_requires_secure_start(const cap_slot_t *before, const cap_slot_t *after,
                           int ceiling_active, int admin_gain)
{
    return !ceiling_active || admin_gain || exec_gains_caps(before, after);
}

/* Copy a NULL-terminated user array of C-strings into a FLAT kernel buffer:
 * up to `max` entries, appended NUL-separated into strbuf[strbuf_sz], with a
 * NULL-terminated pointer table ptrs[0..n] pointing into strbuf. Returns the
 * entry count, or -1 if a user pointer is invalid OR the strings don't fit
 * (caller maps -1 to EFAULT — a too-large argv/env fails the exec rather than
 * silently truncating an arg, which used to chop long `sh -c "<recipe>"` args).
 * Shared by sys_execve and sys_spawn for both argv and envp. Callers guard
 * arr_uptr==0 themselves (argv requires a valid array; envp treats 0 as empty). */
static int
copy_user_argv(uint64_t arr_uptr, char *strbuf, int strbuf_sz, char *ptrs[], int max)
{
    int n = 0, off = 0;
    uint64_t ptr_addr = arr_uptr;
    while (n < max) {
        if (!user_ptr_valid(ptr_addr, 8))
            return -1;
        uint64_t str_ptr;
        if (copy_from_user(&str_ptr, (const void *)(uintptr_t)ptr_addr, 8))
            return -1;
        if (!str_ptr)
            break;  /* NULL terminator */
        ptrs[n] = &strbuf[off];
        for (;;) {
            if (off >= strbuf_sz - 1)
                return -1;  /* arg strings exceed the buffer — fail, don't truncate */
            if (!user_ptr_valid(str_ptr, 1))
                return -1;
            char c;
            if (copy_from_user(&c, (const void *)(uintptr_t)str_ptr, 1))
                return -1;
            strbuf[off++] = c;
            str_ptr++;
            if (c == '\0')
                break;
        }
        n++;
        ptr_addr += 8;
    }
    ptrs[n] = (char *)0;
    return n;
}

/* Count the final kernel-owned vectors, including any shebang rewrite.
 * Include AT_RANDOM, up to 15 bytes of alignment, and the maximum auxv. */
static int
map_exec_stack(uint64_t pml4, const execve_argbuf_t *a, int argc, int envc)
{
    uint64_t size = 16 + 15 + sizeof(elf_auxv_t) +
                    (argc + envc + 3) * sizeof(uint64_t);
    for (int i = 0; i < argc; ++i)
        size += __builtin_strlen(a->argv_ptrs[i]) + 1;
    for (int i = 0; i < envc; ++i)
        size += __builtin_strlen(a->env_ptrs[i]) + 1;
    return proc_map_user_stack(pml4, size);
}

/* Place strings in reverse order and remember their relocated addresses.
 * The pointer arrays stay in the KVA argument buffer, off the kernel stack. */
static int
write_stack_strings(uint64_t pml4_phys, uint64_t *sp, int n,
                    char *const strings[], uint64_t user_ptrs[])
{
    for (int i = n - 1; i >= 0; i--) {
        uint64_t len = __builtin_strlen(strings[i]) + 1;
        if (len > *sp - AEGIS_USER_STACK_BASE)
            return -E2BIG;
        *sp -= len;
        if (vmm_write_user_bytes(pml4_phys, *sp, strings[i], len) != 0)
            return -EFAULT;
        user_ptrs[i] = *sp;
    }
    return 0;
}

/* Build the initial user stack for execve and spawn. Spawn needs the VA
 * of AT_SECURE's value to publish its final policy decision before sched_add. */
static int
build_exec_stack(uint64_t pml4_phys, execve_argbuf_t *abuf, int argc, int envc,
                 const elf_load_result_t *er, int secure, uint64_t *user_sp,
                 uint64_t *secure_va)
{
    uint64_t sp = AEGIS_USER_STACK_TOP;
    int rc = write_stack_strings(pml4_phys, &sp, envc, abuf->env_ptrs, abuf->env_str_ptrs);
    if (rc) return rc;
    rc = write_stack_strings(pml4_phys, &sp, argc, abuf->argv_ptrs, abuf->str_ptrs);
    if (rc) return rc;

    uint8_t random[16];
    if (sizeof(random) > sp - AEGIS_USER_STACK_BASE)
        return -E2BIG;
    sp -= sizeof(random);
    if (random_get_bytes(random, sizeof(random)) != 0)
        return -EAGAIN;
    if (vmm_write_user_bytes(pml4_phys, sp, random, sizeof(random)) != 0)
        return -EFAULT;

    elf_auxv_t auxv;
    elf_build_auxv(&auxv, er, sp, secure);
    /* argc, argv, NULL, envp, NULL, then the complete auxiliary vector. */
    uint64_t table_bytes = (argc + envc + 3 + auxv.nwords) * sizeof(uint64_t);
    /* ELF process entry has no pushed return address. Both AMD64 SysV
     * and AArch64 require 16-byte alignment at the argc word. */
    sp = (sp - table_bytes) & ~15ULL;
    if (sp < AEGIS_USER_STACK_BASE)
        return -E2BIG;

    uint64_t argv_va = sp + sizeof(uint64_t);
    uint64_t envp_va = argv_va + (argc + 1) * sizeof(uint64_t);
    uint64_t auxv_va = envp_va + (envc + 1) * sizeof(uint64_t);
    if (vmm_write_user_u64(pml4_phys, sp, argc) ||
        vmm_write_user_bytes(pml4_phys, argv_va, abuf->str_ptrs, argc * sizeof(uint64_t)) ||
        vmm_write_user_u64(pml4_phys, envp_va - sizeof(uint64_t), 0) ||
        vmm_write_user_bytes(pml4_phys, envp_va, abuf->env_str_ptrs, envc * sizeof(uint64_t)) ||
        vmm_write_user_u64(pml4_phys, auxv_va - sizeof(uint64_t), 0) ||
        vmm_write_user_bytes(pml4_phys, auxv_va, auxv.words, auxv.nwords * sizeof(uint64_t)))
        return -EFAULT;
    if (secure_va)
        *secure_va = auxv_va + auxv.secure_index * sizeof(uint64_t);
    *user_sp = sp;
    return 0;
}

/* sys_execve — replace the running image. Copy path, arguments and environment
 * before crossing the point of no return. Success redirects the syscall return
 * to the ELF entry (or its interpreter) with a freshly built stack. */
uint64_t
sys_execve(syscall_frame_t *frame,
           uint64_t path_uptr, uint64_t argv_uptr, uint64_t envp_uptr)
{
    aegis_process_t *proc = current_proc();
    cap_slot_t prior_caps[CAP_TABLE_SIZE];
    int prior_admin;
    uint64_t authority_epoch = 0;
    int authority_pending = 0;
    if (!random_is_ready())
        return SYS_ERR(EAGAIN);
    /* Allocate argv working area from kva — too large for kernel stack. */
    execve_argbuf_t *abuf = kva_alloc_pages(EXECVE_ARGBUF_PAGES);
    if (!abuf)
        return SYS_ERR(ENOMEM);

    uint64_t ret = 0;  /* overwritten on error; 0 = success */
    void    *image_buf   = (void *)0;
    uint64_t image_pages = 0;

    /* 1. Copy path from user (<=255 bytes) */
    char path[256];
    if (!user_ptr_valid(path_uptr, 1)) { ret = SYS_ERR(EFAULT); goto done; }
    {
        uint64_t i;
        for (i = 0; i < sizeof(path) - 1; i++) {
            if (!user_ptr_valid(path_uptr + i, 1))
                { ret = SYS_ERR(EFAULT); goto done; }
            char c;
            if (copy_from_user(&c, (const void *)(uintptr_t)(path_uptr + i), 1))
                { ret = SYS_ERR(EFAULT); goto done; }
            path[i] = c;
            if (c == '\0') break;
        }
        path[sizeof(path) - 1] = '\0';
    }

    /* 1.5 Resolve a relative program path against the cwd (execve("./script")
     * or execve("bin/tool")). Absolute paths are unaffected. Without this, `./configure`-style relative execs — and every
     * shebang script run as ./foo — fail ENOENT before the shebang is read. */
    if (path[0] != '/') {
        char resolved[256];
        if (resolve_path(path, proc->cwd, resolved, sizeof(resolved)) == 0) {
            uint64_t i;
            for (i = 0; i < sizeof(path) - 1 && resolved[i]; i++) path[i] = resolved[i];
            path[i] = '\0';
        }
    }

    /* 2. Copy argv and envp from user. */
    int argc = copy_user_argv(argv_uptr, abuf->argv_strs, EXECVE_ARGV_STRBYTES,
                              abuf->argv_ptrs, EXECVE_MAX_ARGV);
    if (argc < 0) { ret = SYS_ERR(EFAULT); goto done; }

    int envc = 0;
    if (envp_uptr != 0) {
        envc = copy_user_argv(envp_uptr, abuf->env_strs, EXECVE_ENV_STRBYTES, abuf->env_ptrs, EXECVE_MAX_ENV);
        if (envc < 0) { ret = SYS_ERR(EFAULT); goto done; }
    } else {
        abuf->env_ptrs[0] = (char *)0;
    }

    /* Shebang re-exec state: a #! script is re-exec'd with its interpreter,
     * looping back to the lookup below (bounded depth). Buffers live on the
     * stack for the whole call. */
    int  shebang_depth = 0;
    char shebang_interp[256];
    char shebang_arg[256];
    char script_path[256];

reload_binary:
    /* On a shebang reload, free the previous image before re-looking-up. */
    if (image_buf) {
        kva_free_pages(image_buf, image_pages);
        image_buf = 0;
    }

    /* 3. Check the opened executable on every iteration, including #!. */
    int image_size = elf_read_image(path, (uint16_t)proc->uid, (uint16_t)proc->gid,
                                    ELF_PROGRAM, &image_buf, &image_pages);
    if (image_size < 0) { ret = (uint64_t)(int64_t)image_size; goto done; }
    const uint8_t *elf_data = image_buf;
    uint64_t elf_size = (uint64_t)image_size;

    /* 3.5 Shebang: a "#!" script → re-exec with its interpreter. Done here,
     * before the point-of-no-return below, so a malformed script returns an
     * error instead of killing the caller. POSIX allows one optional arg after
     * the interpreter path. New argv = [interp, (arg,) scriptpath, orig_argv[1..]];
     * argv[0] of the original invocation is dropped. Nested shebangs bounded. */
    if (elf_size >= 2 && elf_data[0] == '#' && elf_data[1] == '!') {
        if (++shebang_depth > 4) { ret = SYS_ERR(ENOEXEC); goto done; }
        uint64_t p = 2;
        while (p < elf_size && (elf_data[p] == ' ' || elf_data[p] == '\t')) p++;
        uint64_t is = 0;
        while (p < elf_size && elf_data[p] != '\n' && elf_data[p] != ' ' &&
               elf_data[p] != '\t' && is < sizeof(shebang_interp) - 1)
            shebang_interp[is++] = (char)elf_data[p++];
        shebang_interp[is] = '\0';
        if (is == 0) { ret = SYS_ERR(ENOEXEC); goto done; }   /* "#!" with no interpreter */
        while (p < elf_size && (elf_data[p] == ' ' || elf_data[p] == '\t')) p++;
        uint64_t as = 0;
        while (p < elf_size && elf_data[p] != '\n' && as < sizeof(shebang_arg) - 1)
            shebang_arg[as++] = (char)elf_data[p++];
        while (as > 0 && (shebang_arg[as-1] == ' ' || shebang_arg[as-1] == '\t' ||
                          shebang_arg[as-1] == '\r')) as--;
        shebang_arg[as] = '\0';
        int has_arg = (as > 0);
        /* Rebuild argv. Snapshot the original pointers first (they index into
         * abuf->argv_strs, which stays valid) before overwriting the array. */
        for (uint64_t i = 0; i < sizeof(path); i++) script_path[i] = path[i];
        char **saved = abuf->saved_ptrs;   /* kva, not the kernel stack — L6 */
        int saved_n = argc;
        if (saved_n > EXECVE_MAX_ARGV) saved_n = EXECVE_MAX_ARGV;
        for (int i = 0; i < saved_n; i++) saved[i] = abuf->argv_ptrs[i];
        int na = 0;
        abuf->argv_ptrs[na++] = shebang_interp;
        if (has_arg) abuf->argv_ptrs[na++] = shebang_arg;
        abuf->argv_ptrs[na++] = script_path;
        for (int i = 1; i < saved_n && na < EXECVE_MAX_ARGV - 1; i++)
            abuf->argv_ptrs[na++] = saved[i];
        abuf->argv_ptrs[na] = (char *)0;
        argc = na;
        for (uint64_t i = 0; i < sizeof(shebang_interp) && i < sizeof(path); i++)
            path[i] = shebang_interp[i];
        goto reload_binary;
    }

    /* Exclude remote elevation before tearing down the old image. Policy
     * derivation below must not race a login child publishing authority for
     * that image, even when this exec keeps the same executable pathname. */
    {
        irqflags_t fl = spin_lock_irqsave(&sched_lock);
        if (proc->authority_busy) {
            spin_unlock_irqrestore(&sched_lock, fl);
            ret = SYS_ERR(EPERM);
            goto done;
        }
        proc->authority_busy = 1;
        authority_epoch = ++proc->authority_epoch;
        authority_pending = 1;
        __builtin_memcpy(prior_caps, proc->caps, sizeof(prior_caps));
        prior_admin = (int)proc->admin_session;
        spin_unlock_irqrestore(&sched_lock, fl);
    }

    /* 3b. POSIX: execve reduces the thread group to the calling thread BEFORE
     * anything shared is touched (Linux de_thread in flush_old_exec). Three
     * separate defects close here, all of which needed a live sibling:
     *
     *  - CLONE_VM siblings share pml4_phys VERBATIM. vmm_free_user_pages below
     *    clears PTEs and pmm_free_page()s the frames with no invalidation at
     *    all, and vmm_switch_to only flushes the calling CPU — so a sibling on
     *    another core kept WRITABLE TLB entries for frames already back in the
     *    PMM and about to be reissued as page tables, kernel stacks and TCBs.
     *  - cap_apply_policy below resets only OUR cap table. Each CLONE_THREAD
     *    sibling holds its own copy (sys_clone step 4), so a thread of a
     *    privileged binary kept its caps after the leader exec'd something
     *    unprivileged — and an unprivileged thread survived into the address
     *    space of a newly-exec'd policy-privileged binary with write access to
     *    its stack. "ptrace a setuid binary", without a debugger.
     *  - the signal-state and clear_child_tid resets are likewise per-thread.
     *
     * This is irreversible, so a failure after it (a bad ELF at step 6) leaves
     * a single-threaded process rather than restoring the group — permitted,
     * and the same thing Linux does. */
    thread_group_teardown();

    /* 4. Install a fresh address space for the new image.
     *
     * vfork child (CLONE_VM|CLONE_VFORK): our PML4 + vma_table are BORROWED
     * from the suspended parent. We must NOT free those pages (they are the
     * parent's image). Instead allocate a brand-new PML4 + vma_table — this is
     * the only place a graceful ENOMEM is still possible (nothing destroyed
     * yet) — then wake the parent: vfork semantics end at exec.
     *
     * Normal exec: free our own user leaf pages in place and reuse the PML4
     * structure. POINT OF NO RETURN: after this, the old image is gone; any
     * failure below must kill the process via sched_exit (returning an error
     * would SYSRET to unmapped memory). Matches Linux flush_old_exec. */
    if (proc->vfork_parent) {
        uint64_t new_pml4 = vmm_create_user_pml4();
        if (!new_pml4) { ret = SYS_ERR(ENOMEM); goto done; }
        if (vma_init(proc) != 0) {
            vmm_free_user_pml4(new_pml4);
            ret = SYS_ERR(ENOMEM);
            goto done;
        }
        proc->pml4_phys = new_pml4;
        vmm_switch_to(new_pml4);
        /* The parent checks vfork_parent under sched_lock. Once it sees
         * NULL it can return from clone, exit and be reaped by a sibling.
         * Finish all use of its task pointer before releasing the lock. */
        irqflags_t fl = spin_lock_irqsave(&sched_lock);
        aegis_task_t *vp = proc->vfork_parent;
        proc->vfork_parent = (void *)0;
        vfork_freeze_remove_locked(((aegis_process_t *)vp)->tgid);
        sched_wake_locked(vp);
        spin_unlock_irqrestore(&sched_lock, fl);
    } else {
        vmm_free_user_pages(proc->pml4_phys);
        vmm_switch_to(proc->pml4_phys);   /* reload CR3 to flush stale TLBs */
    }

    /* 5. Reset heap/mmap/TLS state */
    vma_set_brk(proc, 0);
    proc->brk_base  = 0;
    proc->mmap_base = AEGIS_MMAP_BASE;
    proc->mmap_free_count = 0;
    /* execve must drop any inherited clear_child_tid (Linux flush_old_exec):
     * a stale VA would make the kernel write 0 (+futex_wake) into the NEW
     * image on exit, clobbering whatever the new program mapped there. This
     * matters for posix_spawn (clone+execve), which is how Ladybird launches
     * RequestServer/WebContent. */
    proc->task.clear_child_tid = 0;
    vma_clear(proc);
    proc->task.fs_base = 0;

    /* Reset capability table to baseline + policy on exec — exec is a
     * capability boundary. Login's AUTH/SETUID caps must not propagate to the
     * exec'd shell. Policy caps come from /etc/aegis/caps.d/ (see
     * cap_apply_policy — shared with sys_spawn). */
    /* FIRST-BOOT elevation does not survive exec; credential-backed elevation
     * does. The distinction matters both ways:
     *
     *  - A verified process retains its own session when replacing its image.
     *    This is not child inheritance: fork/vfork/spawn clear latent session
     *    authority, so launchers that relied on elevated children must migrate
     *    to explicit bounded grants or separately authenticated execution.
     *  - Dropping it for the first-boot case closes the leak: `configure` runs
     *    elevated before any credential exists, g_first_boot is latched for the
     *    whole boot, and the setup flow ends by LAUNCHING THE DESKTOP rather
     *    than rebooting — so the elevation rode exec into the entire desktop
     *    session tree and stayed there. Nothing verified a credential to earn
     *    that, so it stops at the binary the exception was granted to.
     *
     * The firstboot re-grant below re-establishes both flags if this exec is
     * itself the anchored setup program. */
    int new_admin = proc->admin_session_firstboot ? 0 : prior_admin;
    int new_firstboot = 0;
    cap_slot_t newcaps[CAP_TABLE_SIZE];
    cap_apply_policy(newcaps, path, proc->authenticated, new_admin);
    if (proc->cap_ceiling_active)
        cap_apply_ceiling(newcaps, proc->cap_ceiling);

    /* First-boot exception: the anchored setup program (caps.d/configure) runs
     * before any login on an unconfigured system, so it has no admin_session to
     * write the account DB it is there to create. Grant it one here — bounded to
     * g_first_boot (one-shot; the marker it writes flips the exception off) and
     * to the firstboot-tier policy (only configure declares it). This is the
     * session half of the same exception that hands it the AUTH/INSTALL caps. */
    if (!proc->cap_ceiling_active && cap_policy_is_firstboot(path)) {
        new_admin = 1;
        new_firstboot = 1;   /* not credential-backed */
    }
    {
        irqflags_t fl = spin_lock_irqsave(&sched_lock);
        if (!proc->authority_busy || proc->authority_epoch != authority_epoch) {
            spin_unlock_irqrestore(&sched_lock, fl);
            /* Past flush_old_exec: never return to an image whose authority
             * transaction was invalidated. Do not clear another owner's busy. */
            sched_exit();
            __builtin_unreachable();
        }
        uint64_t pi;
        for (pi = 0; pi < sizeof(proc->exe_path) - 1 && path[pi]; pi++)
            proc->exe_path[pi] = path[pi];
        proc->exe_path[pi] = '\0';
        proc->admin_session = (uint32_t)new_admin;
        proc->admin_session_firstboot = (uint32_t)new_firstboot;
        __builtin_memcpy(proc->caps, newcaps, sizeof(newcaps));
        proc->authority_busy = 0;
        proc->authority_epoch++;
        authority_pending = 0;
        spin_unlock_irqrestore(&sched_lock, fl);
    }
    proc_trace_log("exec", proc->pid, proc->ppid, proc->exe_path);
    int secure_exec = exec_requires_secure_start(prior_caps, newcaps,
                          (int)proc->cap_ceiling_active, new_admin && !prior_admin);

    /* C2: Reset signal state, but never erase a concurrent fatal
     * teardown or lose a login stop across an in-place exec. */
    {
        irqflags_t fl = spin_lock_irqsave(&sched_lock);
        __atomic_fetch_and(&proc->pending_signals, 1ULL << SIGKILL, __ATOMIC_RELAXED);
        if (proc->login_stop) signal_enqueue_locked(&proc->task, proc->login_stop);
        spin_unlock_irqrestore(&sched_lock, fl);
    }
    proc->suspend_saved_mask = 0;
    proc->suspend_restore = 0;
    proc->signal_mask = 0;
    __builtin_memset(proc->sigactions, 0, sizeof(proc->sigactions));
    proc->altstack_sp = 0;          /* execve resets the alternate signal stack */
    proc->altstack_size = 0;

    /* 6. Load new ELF */
    elf_load_result_t er;
    int load_rc = elf_load(proc, proc->pml4_phys, elf_data, (size_t)elf_size, 0, &er);
    kva_free_pages(image_buf, image_pages);
    image_buf = 0;
    if (load_rc != 0)
        goto fatal;
    vma_set_brk(proc, er.brk);
    proc->brk_base = er.brk;

    /* The interpreter runs with the image's already-committed authority. */
    uint64_t entry = er.entry;
    if (er.interp[0] &&
        elf_load_interp(proc, er.interp, (uint16_t)proc->uid, (uint16_t)proc->gid,
                        cap_policy_lookup(path, 0), &entry) != 0)
        goto fatal;

    /* 7-8. The old image is gone. A partial stack must never reach user mode. */
    uint64_t sp_va;
    if (map_exec_stack(proc->pml4_phys, abuf, argc, envc) != 0 ||
        vma_insert(proc, AEGIS_USER_STACK_BASE, AEGIS_USER_STACK_PAGES * AEGIS_PAGE_SIZE,
                   0x01 | 0x02, VMA_STACK) != 0 ||
        build_exec_stack(proc->pml4_phys, abuf, argc, envc, &er, secure_exec,
                         &sp_va, 0) != 0)
        goto fatal;

    /* 9. Close all O_CLOEXEC file descriptors before loading new image.
     *
     * Unshare the table first if it is shared. POSIX requires exec to give the
     * process a private descriptor table, and this sweep MUTATES it: on a
     * CLONE_FILES-shared table it closed the CLOEXEC descriptors of every
     * other thread/process sharing it, out from under them. (The thread-group
     * teardown above means siblings are gone by now, but a CLONE_FILES share
     * with a process outside the group survives — vfork/posix_spawn shapes.)
     * If the copy fails we keep the shared table rather than fail the exec:
     * we are past the point of no return. */
    if (proc->fd_table &&
        __atomic_load_n(&proc->fd_table->refcount, __ATOMIC_ACQUIRE) > 1) {
        fd_table_t *priv_tbl = fd_table_copy(proc->fd_table);
        if (priv_tbl) {
            fd_table_unref(proc->fd_table);
            proc->fd_table = priv_tbl;
        } else {
            printk("[EXEC] WARN: could not unshare fd table; CLOEXEC sweep "
                   "will affect sharers\n");
        }
    }
    {
        int cfd;
        for (cfd = 0; cfd < PROC_MAX_FDS; cfd++) {
            const vfs_ops_t *ops = (const vfs_ops_t *)0;
            void *priv = (void *)0;
            /* A CLONE_FILES peer can close/reuse a slot while exec sweeps it
             * (notably if the unshare allocation above failed). Detach the
             * exact CLOEXEC slot under the table lock, then destroy its object
             * after unlocking: ->close can take object locks and must never
             * run under this spinlock. */
            irqflags_t fl = spin_lock_irqsave(&proc->fd_table->lock);
            vfs_file_t *slot = &proc->fd_table->fds[cfd];
            if (slot->ops && (slot->flags & VFS_FD_CLOEXEC)) {
                ops = slot->ops;
                priv = slot->priv;
                __builtin_memset(slot, 0, sizeof(*slot));
            }
            spin_unlock_irqrestore(&proc->fd_table->lock, fl);
            if (ops && ops->close)
                ops->close(priv);
        }
    }

    /* 10. Redirect return to new ELF entry point (or interpreter if present) */
    FRAME_IP(frame) = entry;
    FRAME_SP(frame) = sp_va;

    /* 10a. Reset FPU/SSE state for the new image (exec semantics, like the
     * C2 signal reset above): write ABI defaults into the TCB save area and
     * load them into the live registers, so the new program starts with
     * default x87/SSE control words and zeroed data registers instead of
     * inheriting the old image's.  Back-to-back init+restore is safe from
     * a ctx_switch fxsave overwriting the area in between because syscall
     * context runs with IF=0 (no preemption).  No-ops on non-x86. */
    fpu_state_init(&proc->task);
    fpu_state_restore_live(&proc->task);
    goto done;

fatal:
    kva_free_pages(abuf, EXECVE_ARGBUF_PAGES);
    sched_exit();
    __builtin_unreachable();

done:
    if (authority_pending) {
        irqflags_t fl = spin_lock_irqsave(&sched_lock);
        if (proc->authority_busy && proc->authority_epoch == authority_epoch) {
            proc->authority_busy = 0;
            proc->authority_epoch++;
        }
        spin_unlock_irqrestore(&sched_lock, fl);
    }
    if (image_buf) kva_free_pages(image_buf, image_pages);
    kva_free_pages(abuf, EXECVE_ARGBUF_PAGES);
    return ret;
}

/*
 * sys_spawn — syscall 514
 *
 * Load an ELF into a fresh address space without walking the parent's
 * page tables. The child starts a new session and process group.
 *
 * arg1 = user pointer to null-terminated path
 * arg2 = user pointer to argv[] (NULL-terminated)
 * arg3 = user pointer to envp[] (NULL for an empty environment)
 * arg4 = stdio_fd: if >= 0, child's fd 0/1/2 are copies of parent's fd[arg4]
 *         if (uint64_t)-1, child gets no open fds
 * arg5 = optional cap_mask (CAP_TABLE_SIZE slots). Requires CAP_DELEGATE.
 *        Only requested, parent-held rights allowed by destination policy
 *        survive, and the resulting ceiling persists across exec.
 *
 * Unmasked spawn derives fresh, unauthenticated policy. Any existing
 * ceiling still applies. Neither mode passes on the parent's session.
 *
 * Returns child PID on success, negative errno on failure.
 */
uint64_t
sys_spawn(uint64_t path_uptr, uint64_t argv_uptr,
          uint64_t envp_uptr, uint64_t stdio_fd_arg,
          uint64_t cap_mask_uptr)
{

    aegis_process_t *parent = current_proc();
    if (!sched_current()->is_user)
        return SYS_ERR(EPERM);

    if (proc_fork_count() >= MAX_PROCESSES)
        return SYS_ERR(EAGAIN);
    if (proc_child_limit_reached(parent))
        return SYS_ERR(EAGAIN);
    if (!random_is_ready())
        return SYS_ERR(EAGAIN);

    /* Allocate argv working area from kva — too large for kernel stack. */
    execve_argbuf_t *abuf = kva_alloc_pages(EXECVE_ARGBUF_PAGES);
    if (!abuf)
        return SYS_ERR(ENOMEM);

    uint64_t result = 0;
    void    *image_buf   = (void *)0;
    uint64_t image_pages = 0;

    /* 1. Copy path from user (<=255 bytes) */
    char path[256];
    if (!user_ptr_valid(path_uptr, 1)) { result = SYS_ERR(EFAULT); goto fail_early; }
    {
        uint64_t i;
        for (i = 0; i < sizeof(path) - 1; i++) {
            if (!user_ptr_valid(path_uptr + i, 1))
                { result = SYS_ERR(EFAULT); goto fail_early; }
            char c;
            if (copy_from_user(&c, (const void *)(uintptr_t)(path_uptr + i), 1))
                { result = SYS_ERR(EFAULT); goto fail_early; }
            path[i] = c;
            if (c == '\0') break;
        }
        path[sizeof(path) - 1] = '\0';
    }

    /* Resolve a relative spawn path against the cwd (parity with sys_execve). */
    if (path[0] != '/') {
        char resolved[256];
        if (resolve_path(path, parent->cwd, resolved, sizeof(resolved)) == 0) {
            uint64_t i;
            for (i = 0; i < sizeof(path) - 1 && resolved[i]; i++) path[i] = resolved[i];
            path[i] = '\0';
        }
    }

    /* 2. Copy argv and envp from user. */
    int argc = copy_user_argv(argv_uptr, abuf->argv_strs, EXECVE_ARGV_STRBYTES, abuf->argv_ptrs, EXECVE_MAX_ARGV);
    if (argc < 0) { result = SYS_ERR(EFAULT); goto fail_early; }

    int envc = 0;
    if (envp_uptr != 0) {
        envc = copy_user_argv(envp_uptr, abuf->env_strs, EXECVE_ENV_STRBYTES, abuf->env_ptrs, EXECVE_MAX_ENV);
        if (envc < 0) { result = SYS_ERR(EFAULT); goto fail_early; }
    } else {
        abuf->env_ptrs[0] = (char *)0;
    }

    /* 3. Read the executable using the parent's identity. */
    int elf_size = elf_read_image(path, (uint16_t)parent->uid, (uint16_t)parent->gid,
                                  ELF_PROGRAM, &image_buf, &image_pages);
    if (elf_size < 0) { result = (uint64_t)(int64_t)elf_size; goto fail_early; }

    /* 4. Allocate child PCB */
    aegis_process_t *child = kva_alloc_pages(2);
    if (!child) { result = SYS_ERR(ENOMEM); goto fail_early; }
    __builtin_memset(child, 0, sizeof(*child));

    /* 5. Create fresh PML4 for child */
    child->pml4_phys = vmm_create_user_pml4();
    if (!child->pml4_phys) { kva_free_pages(child, 2); result = SYS_ERR(ENOMEM); goto fail_early; }

    /* 5a. Initialize the child's VMA table BEFORE loading its ELF, so that
     * elf_load records the child's PT_LOAD + interpreter segments into the
     * CHILD (not the spawner).  Previously vma_init ran after elf_load, leaving
     * child->vma_table NULL during the load; elf_load then fell back to
     * sched_current() (the spawner) and leaked the child's VMAs into the
     * spawner's table — an unbounded per-spawn VmSize leak that eventually
     * exhausted the spawner's vma_table.  vma_free runs on every fail path
     * below (fail_child, and the main-ELF inline cleanup). */
    if (vma_init((struct aegis_process *)child) != 0) {
        vmm_free_user_pml4(child->pml4_phys);
        kva_free_pages(child, 2);
        result = SYS_ERR(ENOMEM);
        goto fail_early;
    }

    /* 6. Load ELF into child's PML4 */
    elf_load_result_t er;
    if (elf_load(child, child->pml4_phys, image_buf, (size_t)elf_size, 0, &er) != 0) {
        result = SYS_ERR(ENOEXEC);
        goto fail_child;
    }
    kva_free_pages(image_buf, image_pages);
    image_buf = 0;

    uint64_t entry = er.entry;
    if (er.interp[0]) {
        int rc = elf_load_interp(child, er.interp, (uint16_t)parent->uid,
                                 (uint16_t)parent->gid, cap_policy_lookup(path, 0),
                                 &entry);
        if (rc) { result = (uint64_t)(int64_t)rc; goto fail_child; }
    }

    /* 7-8. Reserve the AT_SECURE value until the child's policy is final. */
    uint64_t sp_va, secure_auxv_va;
    if (map_exec_stack(child->pml4_phys, abuf, argc, envc) != 0)
        goto fail_child;
    int rc = build_exec_stack(child->pml4_phys, abuf, argc, envc, &er, 0,
                              &sp_va, &secure_auxv_va);
    if (rc) { result = (uint64_t)(int64_t)rc; goto fail_child; }

    /* Only reserve an ID after validating/loading the image. On
     * exhaustion fail_child still owns all resources, with no stack. */
    child->pid = proc_alloc_pid();
    if (!child->pid) {
        result = SYS_ERR(ENOSPC);
        goto fail_child;
    }

    /* 9. Allocate kernel stack for child (4 pages / 16KB) */
    uint8_t *kstack = kva_alloc_stack(AEGIS_STACK_PAGES);
    if (!kstack) goto fail_child;

    /* 10. Enter through the same first-schedule trampoline as boot init. */
    proc_build_user_frame(child, kstack, entry, sp_va);

    /* 11. Initialize child PCB fields */
    child->task.is_user     = 1;
    child->task.state       = TASK_RUNNING;
    child->task.waiting_for = 0;
    child->task.tid         = 0;  /* set below */
    child->task.fs_base     = 0;
    child->task.clear_child_tid = 0;
    child->task.sleep_deadline  = 0;
    /* Fresh image, fresh FPU state: ABI defaults (FCW=0x037F, MXCSR=0x1F80),
     * not the all-zeros the memset left (zeros unmask every x87/SSE
     * exception).  fxrstor'd when the child is first switched in. */
    fpu_state_init(&child->task);

    child->tgid            = child->pid;
    child->ppid            = parent->tgid;
    child->uid             = parent->uid;
    child->gid             = parent->gid;
    child->pgid            = child->pid;   /* new process group */
    child->sid             = child->pid;   /* new session leader */
    child->umask           = parent->umask;
    child->stop_signum     = 0;
    child->exit_status     = 0;
    child->term_signal     = 0;  /* no fatal signal */
    child->task.tid        = child->pid;

    vma_set_brk(child, er.brk);
    child->brk_base        = er.brk;
    child->mmap_base       = AEGIS_MMAP_BASE;
    child->mmap_free_count = 0;

    /* exe_path */
    {
        uint64_t pi;
        for (pi = 0; pi < sizeof(child->exe_path) - 1 && path[pi]; pi++)
            child->exe_path[pi] = path[pi];
        child->exe_path[pi] = '\0';
    }
    proc_trace_log("spawn", child->pid, child->ppid, child->exe_path);

    /* cwd: inherit from parent */
    __builtin_memcpy(child->cwd, parent->cwd, sizeof(parent->cwd));

    /* VMA tracking for the stack.  The table was already allocated in step 5a
     * (vma_init, before elf_load) and now also holds the child's ELF segments.
     * A failure here means the table is full — tear the half-built child down
     * via fail_child (which frees the fd table, PML4, VMA page and PCB) after
     * releasing the kernel stack, matching the other post-kstack error paths. */
    if (vma_insert((struct aegis_process *)child, AEGIS_USER_STACK_BASE,
                   AEGIS_USER_STACK_PAGES * AEGIS_PAGE_SIZE, 0x01 | 0x02, VMA_STACK) != 0) {
        kva_free_stack(kstack, AEGIS_STACK_PAGES);
        result = SYS_ERR(ENOMEM);
        goto fail_child;
    }

    /* Signal state: default dispositions, no pending, no mask. */
    child->pending_signals = 0;
    child->suspend_saved_mask = 0;
    child->suspend_restore = 0;
    child->signal_mask     = 0;
    __builtin_memset(child->sigactions, 0, sizeof(child->sigactions));

    /* 12. Fresh policy issuance, optionally narrowed by explicit delegation.
     * Snapshot parent authority under its publication lock, never across I/O. */
    {
        uint32_t ci;
        cap_slot_t parent_caps[CAP_TABLE_SIZE];
        uint32_t parent_authenticated, parent_admin, parent_auth_uid, parent_auth_gid;
        irqflags_t auth_fl = spin_lock_irqsave(&sched_lock);
        __builtin_memcpy(parent_caps, parent->caps, sizeof(parent_caps));
        parent_authenticated = parent->authenticated;
        parent_admin = parent->admin_session;
        parent_auth_uid = parent->auth_uid;
        parent_auth_gid = parent->auth_gid;
        __builtin_memcpy(child->cap_ceiling, parent->cap_ceiling,
                         sizeof(child->cap_ceiling));
        child->cap_ceiling_active = parent->cap_ceiling_active;
        spin_unlock_irqrestore(&sched_lock, auth_fl);

        /* Session authority never passes to a new process. In masked mode
         * only, the parent's session qualifies the policy intersection used
         * to issue explicitly requested, parent-held caps; it is not itself
         * delegated. Unmasked spawn gets unauthenticated destination policy. */
        child->authenticated = 0;
        child->admin_session = 0;
        child->admin_session_firstboot = 0;
        child->auth_uid = AUTH_ID_NONE;
        child->auth_gid = AUTH_ID_NONE;
        cap_apply_policy(child->caps, path,
                         cap_mask_uptr ? (int)parent_authenticated : 0,
                         cap_mask_uptr ? (int)parent_admin : 0);
        if (child->cap_ceiling_active)
            cap_apply_ceiling(child->caps, child->cap_ceiling);

        /* cap_mask restricts the computed cap set (baseline + policy).
         * If provided, only caps that appear in BOTH the computed set AND
         * the mask survive. */
        if (cap_mask_uptr != 0) {
            /* cap_mask mode: caller must hold CAP_DELEGATE */
            if (cap_check(parent_caps, CAP_TABLE_SIZE,
                          CAP_KIND_CAP_DELEGATE, CAP_RIGHTS_READ) != 0) {
                kva_free_stack(kstack, AEGIS_STACK_PAGES);
                result = SYS_ERR(ENOCAP);
                goto fail_child;
            }

            /* Copy cap_mask from userspace.
             *
             * Zeroed first, and a SHORT copy is fatal. copy_from_user is
             * fault-tolerant: it returns the residual byte count when the
             * source is unmapped mid-copy (a CLONE_VM sibling racing the
             * mask's tail). Ignoring that left the tail of an UNINITIALISED
             * stack array in play, so whatever kinds happened to be on the
             * kernel stack became mask entries — and an entry the caller
             * meant to REMOVE could survive as stale stack data, silently
             * un-attenuating the child. Both shipped uaccess backends
             * (x86-64, arm64) report the residual, so fail closed on it. */
            cap_slot_t mask[CAP_TABLE_SIZE];
            __builtin_memset(mask, 0, sizeof(mask));
            if (!user_ptr_valid(cap_mask_uptr, sizeof(mask))) {
                kva_free_stack(kstack, AEGIS_STACK_PAGES);
                result = SYS_ERR(EFAULT);
                goto fail_child;
            }
            if (copy_from_user(mask, (const void *)cap_mask_uptr,
                               sizeof(mask)) != 0) {
                kva_free_stack(kstack, AEGIS_STACK_PAGES);
                result = SYS_ERR(EFAULT);
                goto fail_child;
            }

            /* Validate and apply: caller can only grant caps it holds.
             * Zero the child's caps and re-grant only those in the mask
             * that the parent also holds. */
            cap_slot_t computed[CAP_TABLE_SIZE];
            for (ci = 0; ci < CAP_TABLE_SIZE; ci++)
                computed[ci] = child->caps[ci];
            for (ci = 0; ci < CAP_TABLE_SIZE; ci++) {
                child->caps[ci].kind   = CAP_KIND_NULL;
                child->caps[ci].rights = 0;
            }
            for (ci = 0; ci < CAP_TABLE_SIZE; ci++) {
                if (mask[ci].kind == CAP_KIND_NULL)
                    continue;
                /* Validate against the highest DEFINED cap kind (CAP_KIND_MAX),
                 * not CAP_TABLE_SIZE (the slot count). Kinds above CAP_KIND_MAX
                 * are undefined and must be rejected, else a CAP_DELEGATE holder
                 * could seed a child's table with bogus kinds. Using the
                 * CAP_KIND_MAX sentinel (vs the old literal CAP_KIND_INSTALL)
                 * fixes an off-by-one that rejected CAP_KIND_NET_LISTEN (18) —
                 * the bound wasn't bumped when that kind was added, so it was
                 * silently undelegatable. */
                if (mask[ci].kind == CAP_KIND_NULL ||
                    mask[ci].kind > CAP_KIND_MAX) {
                    kva_free_stack(kstack, AEGIS_STACK_PAGES);
                    result = SYS_ERR(EINVAL);
                    goto fail_child;
                }
                /* One ceiling entry stores the rights for one kind. Reject
                 * duplicate kinds rather than ORing disjoint mask slots: the
                 * live cap checker does not combine rights across slots, so
                 * combining them only after exec would increase authority. */
                for (uint32_t mi = 0; mi < ci; mi++) {
                    if (mask[mi].kind == mask[ci].kind) {
                        kva_free_stack(kstack, AEGIS_STACK_PAGES);
                        result = SYS_ERR(EINVAL);
                        goto fail_child;
                    }
                }
                if (cap_check(parent_caps, CAP_TABLE_SIZE,
                              mask[ci].kind, mask[ci].rights) != 0) {
                    kva_free_stack(kstack, AEGIS_STACK_PAGES);
                    result = SYS_ERR(ENOCAP);
                    goto fail_child;
                }
                /* Only grant if it was in the computed set (baseline+policy) */
                if (cap_check(computed, CAP_TABLE_SIZE,
                              mask[ci].kind, mask[ci].rights) == 0) {
                    cap_grant(child->caps, CAP_TABLE_SIZE,
                              mask[ci].kind, mask[ci].rights);
                }
            }

            /* Persist the already-ceiling-filtered intersection across future
             * execs. Descendants inherit constraints, never session authority. */
            cap_ceiling_from_table(child->cap_ceiling, child->caps);
            child->cap_ceiling_active = 1;

            /* Bound identity is usable authority too: retain it only when the
             * caller explicitly selected SETUID and it survived all filters. */
            if (cap_check(child->caps, CAP_TABLE_SIZE,
                          CAP_KIND_SETUID, CAP_RIGHTS_WRITE) == 0) {
                child->auth_uid = parent_auth_uid;
                child->auth_gid = parent_auth_gid;
            }
        }
    }

    /* Publish the final policy/attenuation result before the child can run. */
    if (vmm_write_user_u64(child->pml4_phys, secure_auxv_va,
            exec_requires_secure_start(parent->caps, child->caps,
                (int)child->cap_ceiling_active,
                child->admin_session && !parent->admin_session)) != 0) {
        kva_free_stack(kstack, AEGIS_STACK_PAGES);
        result = SYS_ERR(EFAULT);
        goto fail_child;
    }

    /* 13. File descriptor table. */
    child->fd_table = fd_table_alloc();
    if (!child->fd_table) {
        kva_free_stack(kstack, AEGIS_STACK_PAGES);
        goto fail_child;
    }

    {
        int64_t sfd = (int64_t)stdio_fd_arg;
        if (sfd >= 0 && sfd < PROC_MAX_FDS) {
            vfs_file_t source;
            int have_source = 0;
            /* Snapshot and acquire all three child references while close and
             * dup2 are excluded from the parent slot. Acquiring refs after an
             * unlocked struct copy allowed a CLONE_FILES peer to free/recycle
             * priv before ->dup touched it. */
            irqflags_t pfl = spin_lock_irqsave(&parent->fd_table->lock);
            source = parent->fd_table->fds[sfd];
            if (source.ops && !(source.ops->dup && !source.ops->close)) {
                if (source.ops->dup) {
                    source.ops->dup(source.priv);
                    source.ops->dup(source.priv);
                    source.ops->dup(source.priv);
                }
                have_source = 1;
            }
            spin_unlock_irqrestore(&parent->fd_table->lock, pfl);

            if (have_source) {
                irqflags_t cfl = spin_lock_irqsave(&child->fd_table->lock);
                for (int fd_i = 0; fd_i < 3; fd_i++)
                    child->fd_table->fds[fd_i] = source;
                spin_unlock_irqrestore(&child->fd_table->lock, cfl);
            }
        }
    }

    /* 14. A sibling can wait/reap as soon as the child is published. */
    uint32_t child_pid = child->pid;
    proc_inc_fork_count();
    sched_add(&child->task);

    /* Success — free argv buffer and return child PID */
    kva_free_pages(abuf, EXECVE_ARGBUF_PAGES);
    return (uint64_t)child_pid;

fail_child:
    /* Tear the child's fd table down through fd_table_unref so each fd's
     * .close() handler runs — a raw kva_free_pages() (or skipping it, as the
     * old code did) leaks dup'd driver references (pipe/AF_UNIX/PTY peers,
     * ext2 fd-pool slots — the fd-pool-exhaustion class behind the 1.0.6
     * "ENOENT after N execs" bug). The error-path table is unshared
     * (refcount 1), so unref closes every fd and frees the page. NULL-guarded
     * because child is zero-initialized, so this is a no-op for failures that
     * occur before fd_table_alloc(). Mirrors sched_exit (kernel/sched/sched.c)
     * and the fork error paths in sys_process.c. */
    if (child->fd_table) {
        fd_table_unref(child->fd_table);
        child->fd_table = (fd_table_t *)0;  /* guard against double-unref */
    }
    /* Release the VMA tracking page if vma_init ran (it allocates a kva page
     * with refcount 1). NULL-guarded: child was memset to 0, so vma_table is
     * NULL for failures before vma_init and vma_free is then a no-op. Without
     * this, every fail_child reached after vma_init leaks one kva page. */
    vma_free((struct aegis_process *)child);
    vmm_free_user_pml4(child->pml4_phys);
    kva_free_pages(child, 2);
    if (!result) result = SYS_ERR(ENOMEM);

fail_early:
    if (image_buf) kva_free_pages(image_buf, image_pages);
    kva_free_pages(abuf, EXECVE_ARGBUF_PAGES);
    return result;
}
