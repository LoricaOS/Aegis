/* Real init binary and normal bootstrap authority. Bounded libc startup ends
 * at the main-entry write, or explicit bootstrap mode extends to boot-mode
 * discovery. No child, device, async source or diagnostic fault recovery. */
#include "kernel_vigil.h"
#include "kernel_rootfs.h"
#include "qr_report.h"
#include "probe_console.h"
#include "arch.h"
#include "proc.h"
#include "pmm.h"
#include "vmm.h"
#include "console.h"
#include "ext2.h"
#include "random.h"
#include "uaccess.h"
#include "syscall_util.h"
#include "../../../limits.h"
#ifdef APPLE_SUITE_CHECKPOINT
#include "kernel_suite.h"
#endif
#ifdef APPLE_RUNTIME_CHECKPOINT
#include "kernel_runtime.h"
#endif

extern volatile uint64_t apple_kernel_atomic_report[4];
volatile struct apple_vigil_report apple_vigil_report;
static aegis_process_t *init;
static char output[128];
static uint64_t output_size;
static int marker;
static __attribute__((noreturn)) void stop(uint64_t reason);

#ifdef APPLE_BOOTSTRAP_CHECKPOINT
/* Ordered, bounded continuation of the unmodified init. No generic filesystem
 * admission: the sole admitted fd is the read-only /proc/cmdline snapshot.
 * state: hostname, open, read, close, logs, complete. */
volatile uint64_t apple_bootstrap_report[6]; /* state, fd, log step, host, read, bytes */
static uint64_t bootstrap_pointer;
static int bootstrap_call;

static int bootstrap_string(uint64_t pointer, const char *expected, uint64_t length)
{
    char bytes[32];
    if (length > sizeof(bytes) || !user_ptr_readable(pointer, length) ||
        copy_from_user(bytes, (const void *)(uintptr_t)pointer, length)) return 0;
    for (uint64_t i = 0; i < length; i++)
        if (bytes[i] != expected[i]) return 0;
    return 1;
}

static void bootstrap_before(cpu_state_t *s)
{
    uint64_t state = apple_bootstrap_report[0], nr = s->x[8];
    bootstrap_call = 1;
    if (state == 0 && nr == 161 && s->x[1] == 6 &&
        bootstrap_string(s->x[0], "lorica", 6)) return;
    /* ARM64 musl adds O_LARGEFILE (0x20000), which does not grant writes. */
    if (state == 1 && nr == 56 && s->x[0] == (uint64_t)-100 &&
        !(s->x[2] & ~0x20000ULL) &&
        bootstrap_string(s->x[1], "/proc/cmdline", 14)) return;
    if (state == 2 && nr == 63 && s->x[0] == apple_bootstrap_report[1] &&
        s->x[2] == 255) {
        bootstrap_pointer = s->x[1];
        return;
    }
    if (state == 3 && nr == 57 && s->x[0] == apple_bootstrap_report[1]) return;
    if (state != 4) stop(16);
    if (nr == 48 && s->x[0] == (uint64_t)-100 && s->x[2] == 1 &&
        !s->x[3] && !apple_bootstrap_report[2] &&
        bootstrap_string(s->x[1], "/bin/bastion", 13)) return;
    if (nr == 113 && s->x[0] == 1 &&
        (apple_bootstrap_report[2] == 0 || apple_bootstrap_report[2] == 3)) return;
    if (nr != 64 || s->x[0] != 1 || !s->x[2] || s->x[2] >= sizeof(output) ||
        !user_ptr_readable(s->x[1], s->x[2]) ||
        copy_from_user(output, (const void *)(uintptr_t)s->x[1], s->x[2])) stop(16);
    output_size = s->x[2];
    uint64_t step = apple_bootstrap_report[2];
    if (step == 0 || step == 3) {
        static const char suffix[] = " ms] vigil: ";
        if (output_size < sizeof(suffix) + 1 || output[0] != '[') stop(16);
        uint64_t end = output_size - (sizeof(suffix) - 1);
        for (uint64_t i = 1; i < end; i++)
            if (output[i] < '0' || output[i] > '9') stop(16);
        for (unsigned i = 0; i < sizeof(suffix) - 1; i++)
            if (output[end + i] != suffix[i]) stop(16);
    } else {
        const char *expected = step == 1 ? "starting" :
                               step == 4 ? "boot mode: text" : "\n";
        uint64_t length = step == 1 ? 8 : step == 4 ? 15 : 1;
        if (step > 5 || output_size != length ||
            !bootstrap_string(s->x[1], expected, length)) stop(16);
    }
}

static void bootstrap_result(cpu_state_t *s)
{
    uint64_t state = apple_bootstrap_report[0], nr = apple_vigil_report.nr;
    if (nr == 48) {
        if (s->x[0] != (uint64_t)-2) stop(17); /* absent desktop compositor */
        return;
    }
    if (s->x[0] >= (uint64_t)-4095) stop(17);
    if (state == 0) {
        if (s->x[0]) stop(17);
        apple_bootstrap_report[3] = 1;
    } else if (state == 1) {
        if (s->x[0] < 3 || s->x[0] > 0x7fffffff) stop(17);
        apple_bootstrap_report[1] = s->x[0];
    } else if (state == 2) {
        char bytes[255];
        if (!s->x[0] || s->x[0] > sizeof(bytes) ||
            copy_from_user(bytes, (const void *)(uintptr_t)bootstrap_pointer, s->x[0]))
            stop(17);
        apple_bootstrap_report[4] = 1;
        apple_bootstrap_report[5] = s->x[0];
    } else if (state == 3) {
        if (s->x[0]) stop(17);
    } else if (nr == 113) {
        if (s->x[0]) stop(17);
        return;
    } else {
        if (s->x[0] != output_size) stop(17);
        apple_vigil_report.bytes += output_size;
        if (++apple_bootstrap_report[2] != 6) return;
        apple_bootstrap_report[0] = 5;
        stop(0); /* after mode newline, before diagnostics/first-boot/fork */
    }
    apple_bootstrap_report[0]++;
}
#endif

static void report(const char *phase)
{
    apple_qr_vigil[0] = apple_vigil_report.pid;
    apple_qr_vigil[1] = apple_vigil_report.entered;
    apple_qr_vigil[2] = apple_vigil_report.svcs;
    apple_qr_vigil[3] = apple_vigil_report.nr;
    apple_qr_vigil[4] = apple_vigil_report.result;
    apple_qr_vigil[5] = apple_vigil_report.main;
    apple_qr_vigil[6] = apple_vigil_report.console;
    apple_qr_vigil[7] = apple_vigil_report.caps;
    apple_qr_vigil[8] = apple_vigil_report.reason;
    apple_qr_vigil[9] = apple_vigil_report.root;
    apple_qr_vigil[10] = apple_vigil_report.usp;
    apple_qr_vigil[11] = pmm_free_pages();
    apple_qr_progress(phase, apple_kernel_atomic_report);
}

static __attribute__((noreturn)) void stop(uint64_t reason)
{
    arch_disable_irq();
    __asm__ volatile("msr cntp_ctl_el0, %0\nisb" : : "r"(2ULL) : "memory");
    apple_vigil_report.reason = reason;
    apple_vigil_report.free = pmm_free_pages();
#ifdef APPLE_BOOTSTRAP_CHECKPOINT
    probe_puts(reason ? "AEGIS - INIT BOOTSTRAP CHECKPOINT FAILED\n" :
                        "AEGIS - INIT BOOT MODE DISCOVERED\n");
#else
    probe_puts(reason ? "AEGIS - REAL VIGIL CHECKPOINT FAILED\n" :
                        "AEGIS - REAL VIGIL MAIN ENTERED\n");
#endif
    probe_puts("HALTED BEFORE SERVICES - NO INPUT OR USER PREEMPTION\n");
#ifdef APPLE_BOOTSTRAP_CHECKPOINT
    report(reason ? "bootstrap-failed" : "bootstrap-complete");
#else
    report(reason ? "vigil-failed" : "vigil-complete");
#endif
    apple_vigil_report.stage = reason ? 255 : 3;
    for (;;) __asm__ volatile("wfe");
}

static int baseline_caps(void)
{
    static const uint32_t kinds[] = {
        CAP_KIND_VFS_OPEN, CAP_KIND_VFS_WRITE, CAP_KIND_VFS_READ, CAP_KIND_IPC,
        CAP_KIND_PROC_READ, CAP_KIND_THREAD_CREATE, CAP_KIND_POWER,
    };
    static const uint32_t rights[] = {
        CAP_RIGHTS_READ, CAP_RIGHTS_WRITE, CAP_RIGHTS_READ, CAP_RIGHTS_READ,
        CAP_RIGHTS_READ | CAP_RIGHTS_WRITE, CAP_RIGHTS_READ,
        CAP_RIGHTS_READ | CAP_RIGHTS_WRITE,
    };
    unsigned seen = 0;
    for (unsigned i = 0; i < CAP_TABLE_SIZE; i++) {
        const cap_slot_t *c = &init->caps[i];
        if (!c->kind) { if (c->rights) return 0; continue; }
        unsigned j;
        for (j = 0; j < 7 && kinds[j] != c->kind; j++) {}
        if (j == 7 || c->rights != rights[j] || (seen & (1u << j))) return 0;
        seen |= 1u << j;
    }
    return seen == 127;
}

void apple_vigil_before_sync(cpu_state_t *s, uint64_t esr)
{
    uint64_t root;
    __asm__ volatile("mrs %0, ttbr0_el1" : "=r"(root));
    if (apple_vigil_report.stage != 2 || !init || sched_current() != &init->task ||
        !init->task.is_user || init->pid != 1 || init->tgid != 1 || init->task.on_cpu != 0 ||
        root != init->pml4_phys ||
        (uintptr_t)s < (uintptr_t)init->task.stack_base ||
        (uintptr_t)s > init->task.kernel_stack_top - sizeof(*s)) stop(2);
    apple_vigil_report.nr = s->x[8];
    apple_vigil_report.pc = s->elr;
    apple_vigil_report.usp = s->sp_el0;
    apple_vigil_report.frame = (uintptr_t)s;
    if ((s->spsr & 15) || (s->spsr & 0x3c0) != 0x3c0 ||
        s->sp_el0 < AEGIS_USER_STACK_BASE || s->sp_el0 >= AEGIS_USER_STACK_TOP ||
        (s->sp_el0 & 15)) stop(2);
    if (!baseline_caps()) stop(3);
    apple_vigil_report.entered = 1;
    apple_vigil_report.caps = 7;
    if (((esr >> 26) & 63) != 0x15 || (esr & 0xffff)) stop(4);
    if (s->elr < 4 || s->elr > USER_ADDR_MAX) stop(5);
    uint64_t pte = vmm_pte_of_user_raw(root, s->elr - 4);
    if ((pte & (VMM_FLAG_PRESENT | VMM_FLAG_USER)) != (VMM_FLAG_PRESENT | VMM_FLAG_USER) ||
        (pte & (VMM_FLAG_WRITABLE | VMM_FLAG_NX))) stop(5);
    pte = vmm_pte_of_user_raw(root, s->sp_el0);
    if ((pte & (VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_WRITABLE | VMM_FLAG_NX)) !=
        (VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_WRITABLE | VMM_FLAG_NX)) stop(6);
    if (apple_vigil_report.svcs >= sizeof(apple_vigil_report.trace) /
                                   sizeof(apple_vigil_report.trace[0])) stop(7);
    apple_vigil_report.trace[apple_vigil_report.svcs] = s->x[8];
    marker = 0;
#ifdef APPLE_BOOTSTRAP_CHECKPOINT
    bootstrap_call = 0;
    if (apple_vigil_report.main) {
        bootstrap_before(s);
        return;
    }
#endif
    switch (s->x[8]) {
    case 96: case 99: case 113: case 172: case 173: case 174: case 175:
    case 176: case 177: case 178: case 214:
        break;
    case 222:
        if ((s->x[2] & ~3ULL) || (s->x[3] & 0x22) != 0x22 ||
            (s->x[3] & 0x10)) stop(8);
        break;
    case 64: {
        output_size = s->x[2];
        if (s->x[0] != 1 || !output_size || output_size >= sizeof(output) ||
            !user_ptr_readable(s->x[1], output_size) ||
            copy_from_user(output, (const void *)(uintptr_t)s->x[1], output_size)) stop(9);
        static const char prefix[] = "[PROF] ", suffix[] = "vigil-enter\n";
        if (output_size < sizeof(prefix) - 1 + sizeof(suffix) - 1) stop(10);
        for (unsigned i = 0; i < sizeof(prefix) - 1; i++)
            if (output[i] != prefix[i]) stop(10);
        for (unsigned i = 0; i < sizeof(suffix) - 1; i++)
            if (output[output_size - (sizeof(suffix) - 1) + i] != suffix[i]) stop(10);
        marker = 1;
        break;
    }
    default:
        stop(11); /* no fork/exec/reboot/exit/network/input/device path */
    }
}

void apple_vigil_syscall_result(cpu_state_t *s)
{
    apple_vigil_report.result = s->x[0];
    apple_vigil_report.svcs++;
    if (!baseline_caps()) stop(3);
#ifdef APPLE_BOOTSTRAP_CHECKPOINT
    if (bootstrap_call) {
        bootstrap_result(s);
        return;
    }
#endif
    if (s->x[0] >= (uint64_t)-4095) stop(12);
    if ((apple_vigil_report.nr == 96 && s->x[0] != 1) ||
        ((apple_vigil_report.nr == 99 || apple_vigil_report.nr == 113) && s->x[0]))
        stop(12);
    if (marker) {
        if (s->x[0] != output_size) stop(13);
        apple_vigil_report.bytes = output_size;
        apple_vigil_report.main = 1;
        apple_vigil_report.console = 1; /* actual normal sys_write completed */
#ifndef APPLE_BOOTSTRAP_CHECKPOINT
        stop(0);
#endif
    }
}

void apple_vigil_run(void)
{
    arch_disable_irq();
    if (apple_rootfs_report.stage != 3 || apple_rootfs_report.reason ||
        !apple_rootfs_report.mounted || !random_is_ready() || apple_vigil_report.stage) stop(1);
    probe_console_reset();
    probe_puts("AEGIS - REAL VIGIL PROCESS ENTRY\n");
    apple_vigil_report.stage = 1;
    report("vigil-before-policy");
#ifdef APPLE_SUITE_CHECKPOINT
    apple_suite_prepare(); /* RAM-only fixture overlay, before policy/anchor load */
#endif
    console_init();
    cap_policy_load();
    ext2_anchors_reload();
    cap_anchor_audit();
    cap_policy_detect_first_boot();
    arm64_timer_clock_init(); /* counter conversion only; timer stays disabled */
    sched_init();
    report("vigil-before-spawn");
#ifdef APPLE_RUNTIME_CHECKPOINT
    uint64_t spawn_start = apple_runtime_counter();
#endif
    proc_spawn_init(); /* exact existing rootfs/ELF/bootstrap-capability path */
#ifdef APPLE_RUNTIME_CHECKPOINT
    apple_runtime_report.spawn = apple_runtime_counter() - spawn_start;
#endif
    aegis_task_t *task = sched_current();
    if (!task || !task->is_user || task->next != task) stop(14);
    init = (aegis_process_t *)task;
    if (init->pid != 1 || !baseline_caps()) stop(3);
    _Static_assert(ARCH_CTX_SLOTS == 12, "initial context frame changed");
    uint64_t *frame = (uint64_t *)(uintptr_t)task->sp;
    if (frame[1] != (uintptr_t)proc_enter_user || frame[12] ||
        frame[15] != init->pml4_phys) stop(15);
    frame[12] = 0x3c0; /* diagnostic first entry: all async sources remain masked */
    apple_vigil_report.pid = init->pid;
    apple_vigil_report.root = init->pml4_phys;
    apple_vigil_report.entry = frame[13];
    apple_vigil_report.initial_sp = frame[14];
    apple_vigil_report.caps = 7;
    report("vigil-before-eret");
    apple_vigil_report.stage = 2;
#ifdef APPLE_RUNTIME_CHECKPOINT
    frame[12] = 0x380; /* IRQ masked; physical timer FIQ only at EL0/idle */
    apple_runtime_start();
#endif
    sched_start();
    __builtin_unreachable();
}
