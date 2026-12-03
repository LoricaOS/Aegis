/* Batched, RAM-only real-init/process suite. The syscall observer restricts
 * scope; it never supplies syscall results or bypasses capability checks. */
#include "kernel_suite.h"
#include "kernel_rootfs.h"
#include "kernel_memory.h"
#include "qr_report.h"
#include "probe_console.h"
#include "arch.h"
#include "proc.h"
#include "pmm.h"
#include "vmm.h"
#include "vfs.h"
#include "ext2.h"
#include "ext2_vfs.h"
#include "cryptroot_crypto.h"
#include "rootfs_layout.h"
#include "uaccess.h"
#include "syscall_util.h"
#include "../../../limits.h"
#ifdef APPLE_RUNTIME_CHECKPOINT
#include "kernel_runtime.h"
#endif

extern const uint8_t apple_suite_blob_start[], apple_suite_blob_end[];
extern volatile uint64_t apple_kernel_atomic_report[4];
volatile struct apple_suite_report apple_suite_report;
volatile uint64_t apple_suite_trace[256][4]; /* bounded public fixture syscall trace */
static struct {
    uint64_t nr, a, b, c;
    uint8_t open_kind, fds[PROC_MAX_FDS], result, code, finish;
#ifdef APPLE_RUNTIME_CHECKPOINT
    uint64_t batch;
    uint8_t has_batch;
#endif
#ifdef APPLE_SHELL_CHECKPOINT
    uint64_t exec_entry;
    uint8_t exec_kind, denied_pty;
#endif
} pending[APPLE_SUITE_MAX_PIDS];
static uint64_t started;
static uint8_t exec_baseline[APPLE_SUITE_MAX_PIDS];

static void publish(const char *phase)
{
#ifdef APPLE_RUNTIME_CHECKPOINT
    apple_qr_runtime[0] = apple_runtime_report.start;
    if (apple_runtime_report.active) return; /* no QR stalls in timed work */
#endif
    apple_qr_suite[0] = apple_suite_report.passed;
    apple_qr_suite[1] = apple_suite_report.failed;
    apple_qr_suite[2] = apple_suite_report.results;
    apple_qr_suite[3] = apple_suite_report.first;
    apple_qr_suite[4] = apple_suite_report.calls;
    apple_qr_suite[5] = apple_suite_report.last;
    apple_qr_suite[6] = apple_suite_report.children;
    apple_qr_suite[7] = apple_suite_report.reaped;
    apple_qr_suite[8] = apple_suite_report.diagnostics;
    apple_qr_suite[9] = apple_suite_report.free;
    apple_qr_suite[10] = apple_suite_report.reason;
    apple_qr_suite[11] = apple_suite_report.faults;
    apple_qr_progress(phase, apple_kernel_atomic_report);
}

static __attribute__((noreturn)) void halt(uint64_t reason)
{
    arch_disable_irq();
#ifdef APPLE_RUNTIME_CHECKPOINT
    apple_runtime_disarm();
#endif
    apple_suite_report.reason = reason;
    apple_suite_report.free = pmm_free_pages();
    /* Say this BEFORE the final QR is painted: the QR is drawn straight into
     * the framebuffer, so any text that scrolls afterwards would blit the
     * shadow buffer over it and erase the report. */
#ifndef APPLE_RUNTIME_CHECKPOINT
    probe_puts("RAM-ONLY SUITE HALTED - NO SERVICES OR INPUT\n");
#endif
    publish(reason ? "suite-fatal" : "suite-complete");
#ifdef APPLE_RUNTIME_CHECKPOINT
    apple_runtime_draw_timing();
#endif
    apple_suite_report.stage = reason ? 255 : 3;
    for (;;) __asm__ volatile("wfe");
}

void apple_suite_kernel_panic(const char *message)
{
    /* May be called while ANY kernel lock is held. Never query the PMM,
     * allocate, use printk, try to resume, or overwrite the last milestone. */
    arch_disable_irq();
#ifdef APPLE_RUNTIME_CHECKPOINT
    apple_runtime_failure = message;
    apple_runtime_disarm();
#endif
    static int active;
    if (!active) {
        active = 1;
        apple_suite_report.reason = 16;
        probe_puts("KERNEL INVARIANT FAILED - SUITE ABORTED\n");
        if (message) probe_puts(message);
        probe_puts("\n");
        publish("suite-fatal"); /* free count is the last safe snapshot */
#ifdef APPLE_RUNTIME_CHECKPOINT
        apple_runtime_draw_timing();
#endif
        apple_suite_report.stage = 255;
    }
    for (;;) __asm__ volatile("wfe");
}

static int equal(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static void record(unsigned id, unsigned code)
{
    if (id >= APPLE_SUITE_CASES || code == 1 || code > 9 ||
        ((apple_suite_report.passed | apple_suite_report.failed) & (1ULL << id)))
        halt(1);
    apple_suite_report.results |= (uint64_t)(code ? code : 1) << (id * 4);
    if (code) {
        apple_suite_report.failed |= 1ULL << id;
        if (!apple_suite_report.first) apple_suite_report.first = (id << 8) | code;
    } else apple_suite_report.passed |= 1ULL << id;
    apple_suite_report.free = pmm_free_pages();
    publish("suite-running"); /* milestone, not a stop or an assumed downstream pass */
}

static int kernel_file(const char *path, char *out, unsigned max)
{
    vfs_file_t file;
    if (vfs_open(path, VFS_O_RDONLY, 0, &file)) return -1;
    int n = file.ops->read ? file.ops->read(file.priv, out, 0, max - 1) : -1;
    if (file.ops->close) file.ops->close(file.priv);
    if (n < 0 || (unsigned)n >= max) return -1;
    out[n] = 0;
    return n;
}

static int contains(const char *text, const char *needle)
{
    for (; *text; text++) {
        const char *a = text, *b = needle;
        while (*a && *a == *b) { a++; b++; }
        if (!*b) return 1;
    }
    return 0;
}

static void overlay(const char *path, const void *data, uint64_t size, uint32_t mode)
{
    vfs_file_t file;
    if (vfs_open(path, VFS_O_RDWR | VFS_O_CREAT | VFS_O_TRUNC, mode, &file))
        halt(2);
    uint32_t ino = ext2_vfs_ino_of(file.ops, file.priv);
    int written = ino ? ext2_write(ino, data, 0, size) : -1;
    if (file.ops->close) file.ops->close(file.priv);
    if (written != (int)size) halt(2);
}

void apple_suite_prepare(void)
{
    if (apple_suite_report.stage || apple_rootfs_report.stage != 3) halt(2);
    /* The original module stays RO and hash-pinned. Only its mounted RAM copy
     * receives this clearly diagnostic first-boot substitute, before policy
     * and anchor loading. In particular: NO configure AUTH/INSTALL privilege. */
    overlay("/bin/configure", apple_suite_blob_start,
            apple_suite_blob_end - apple_suite_blob_start, 0755);
    static const char policy[] = "service\n";
    overlay("/etc/aegis/caps.d/configure", policy, sizeof(policy) - 1, 0644);
    if (ext2_sync()) halt(2);
    uint64_t frequency;
    __asm__ volatile("mrs %0, cntpct_el0" : "=r"(started));
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
    if (!frequency) halt(3);
    apple_suite_report.stage = 2;
#ifdef APPLE_SHELL_CHECKPOINT
    pending[1].fds[1] = pending[1].fds[2] = 16; /* console output, never input */
#endif
    apple_suite_report.free = pmm_free_pages();
    publish("suite-before-init");
}

static int authority(const aegis_process_t *proc)
{
    static const uint32_t kinds[] = {
        CAP_KIND_VFS_OPEN, CAP_KIND_VFS_WRITE, CAP_KIND_VFS_READ, CAP_KIND_IPC,
        CAP_KIND_THREAD_CREATE, CAP_KIND_PROC_READ, CAP_KIND_POWER,
    };
    static const uint32_t rights[] = { 1, 2, 1, 1, 1, 3, 3 };
    unsigned seen = 0;
    if (proc->authenticated || proc->admin_session || proc->admin_session_firstboot)
        return 0;
    for (unsigned i = 0; i < CAP_TABLE_SIZE; i++) {
        const cap_slot_t *slot = &proc->caps[i];
        if (!slot->kind) { if (slot->rights) return 0; continue; }
        unsigned j;
        for (j = 0; j < 7 && kinds[j] != slot->kind; j++) {}
        if (j == 7 || slot->rights != rights[j] || (seen & (1u << j))) return 0;
        seen |= 1u << j;
    }
    /* Initial PID1 has its exact seven; every independent fork has zero,
     * and exec may derive only the five ordinary baseline capabilities. */
    if (!proc->pid || proc->pid >= APPLE_SUITE_MAX_PIDS) return 0;
    return proc->pid == 1 ? seen == 127 :
           seen == (exec_baseline[proc->pid] ? 31u : 0u);
}

static uint8_t path_kind(uint64_t pointer, int fixture)
{
    char path[160];
    unsigned i;
    for (i = 0; i < sizeof(path); i++) {
        if (copy_from_user(&path[i], (const void *)(uintptr_t)(pointer + i), 1))
            halt(4);
        if (!path[i]) break;
    }
    if (i == sizeof(path)) halt(4);
    if (equal(path, "/bin/configure")) return 1;
    if (fixture) {
#ifdef APPLE_INTERACTIVE_CHECKPOINT
        if (equal(path, "/etc/motd")) return 18;
#endif
#ifdef APPLE_SHELL_CHECKPOINT
        static const char *const shell_paths[] = {
            "/dev/ptmx", "/dev/pts/0", "/bin/stsh", "/bin/cat", "/bin/uname",
            "/bin/echo", "/etc/lorica-version", "/run/aegis-shell-file",
            "/home/live/.stsh_history",
        };
        for (unsigned n = 0; n < sizeof(shell_paths) / sizeof(shell_paths[0]); n++)
            if (equal(path, shell_paths[n])) return 7 + n;
#endif
        if (equal(path, "/run/aegis-suite")) return 2;
        if (equal(path, "/proc/cmdline")) return 3; /* denied in capless fork */
        if (equal(path, "/bin/aegis-suite-missing")) return 4;
        halt(4);
    }
    static const char *const paths[] = {
        "/proc/cmdline", "/bin/bastion", "/var", "/var/log",
        "/var/log/vigil.log", "/var/log/vigil.previous.log", "/dev/urandom",
        "/run/vigil-errors.log", "/proc/dmesg", "/etc/aegis/update/pending",
        "/etc/aegis/herald/transaction/state", "/run/vigil.pid", "/etc/aegis/configured",
    };
    for (unsigned n = 0; n < sizeof(paths) / sizeof(paths[0]); n++)
        if (equal(path, paths[n])) return n == 6 ? 5 : 6;
    halt(4);
}

#ifdef APPLE_SHELL_CHECKPOINT
static const char *shell_exec_path(unsigned kind)
{
    static const char *const paths[] = {"/bin/stsh", "/bin/cat", "/bin/uname", "/bin/echo"};
    return kind >= 9 && kind <= 12 ? paths[kind - 9] : "";
}

static uint64_t shell_entry(unsigned kind)
{
    char header[65];
    if (kernel_file(shell_exec_path(kind), header, sizeof(header)) != 64 ||
        header[0] != 0x7f || header[1] != 'E' || header[2] != 'L' || header[3] != 'F' ||
        header[4] != 2 || header[5] != 1 || (uint8_t)header[18] != 183 || header[19])
        halt(10);
    uint64_t entry;
    __builtin_memcpy(&entry, header + 24, sizeof(entry));
    if (!entry || entry > USER_ADDR_MAX) halt(10);
    return entry;
}
#endif

static void check_frame(cpu_state_t *s, aegis_process_t *proc)
{
    uint64_t root;
    __asm__ volatile("mrs %0, ttbr0_el1" : "=r"(root));
    if (!proc || !proc->task.is_user || !proc->pid || proc->pid >= APPLE_SUITE_MAX_PIDS ||
        proc->pid != proc->tgid || proc->task.on_cpu != 0 ||
        root != proc->pml4_phys || !authority(proc) ||
        (uintptr_t)s < (uintptr_t)proc->task.stack_base ||
        (uintptr_t)s > proc->task.kernel_stack_top - sizeof(*s)) halt(5);
    uint64_t required_mask = 0x3c0;
#ifdef APPLE_RUNTIME_CHECKPOINT
    required_mask = 0x380;
#endif
    if ((s->spsr & 15) || (s->spsr & 0x3c0) != required_mask ||
        s->sp_el0 < AEGIS_USER_STACK_BASE || s->sp_el0 >= AEGIS_USER_STACK_TOP ||
        (s->sp_el0 & 15) || s->elr > USER_ADDR_MAX) halt(5);
    uint64_t code = vmm_pte_of_user_raw(root, s->elr);
    uint64_t stack = vmm_pte_of_user_raw(root, s->sp_el0);
    if ((code & (VMM_FLAG_PRESENT | VMM_FLAG_USER)) !=
        (VMM_FLAG_PRESENT | VMM_FLAG_USER) || (code & (VMM_FLAG_WRITABLE | VMM_FLAG_NX)) ||
        (stack & (VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_NX)) !=
        (VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_NX) ||
        !(stack & (VMM_FLAG_WRITABLE | VMM_FLAG_COW))) halt(5);
}

void apple_suite_before_sync(cpu_state_t *s, uint64_t esr)
{
#ifdef APPLE_RUNTIME_CHECKPOINT
    uint64_t observer_start = apple_runtime_counter();
#endif
    aegis_process_t *proc = current_proc();
    apple_suite_report.pid = proc ? proc->pid : 0;
    apple_suite_report.frame = (uintptr_t)s;
    check_frame(s, proc);
    if (apple_suite_report.stage != 2) halt(5);
    uint64_t count, frequency;
    __asm__ volatile("mrs %0, cntpct_el0" : "=r"(count));
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
    /* Boundary deadline, not a promise to recover a kernel deadlock. */
    if (count - started > frequency * 120 || apple_suite_report.calls >= APPLE_SUITE_MAX_CALLS) halt(6);
    if (((esr >> 26) & 63) != 0x15) {
        /* Let the ordinary fault handler resolve genuine COW/demand faults.
         * Never skip an instruction or forge a successful memory access. */
        if (((esr >> 26) & 63) != 0x24) halt(7);
        if (proc->pid == 1) {
            uint64_t address;
            __asm__ volatile("mrs %0, far_el1" : "=r"(address));
            uint64_t pte = vmm_pte_of_user_raw(proc->pml4_phys, address);
            if (!(esr & (1ULL << 6)) || (esr & 63) < 12 || (esr & 63) > 15 ||
                !(pte & VMM_FLAG_COW)) halt(7);
        }
        apple_suite_report.faults++;
        return;
    }
    if (esr & 0xffff) halt(7);
    unsigned pid = proc->pid;
    uint64_t nr = s->x[8];
    pending[pid].nr = nr;
    pending[pid].a = s->x[0];
    pending[pid].b = s->x[1];
    pending[pid].c = s->x[2];
    pending[pid].result = pending[pid].finish = pending[pid].open_kind = 0;
#ifdef APPLE_RUNTIME_CHECKPOINT
    pending[pid].has_batch = 0;
#endif
#ifdef APPLE_SHELL_CHECKPOINT
    pending[pid].exec_kind = pending[pid].denied_pty = 0;
#endif
    apple_suite_report.calls++;
    apple_suite_report.last = nr;
    unsigned trace = (apple_suite_report.calls - 1) % 256;
    apple_suite_trace[trace][0] = pid;
    apple_suite_trace[trace][1] = nr;
    apple_suite_trace[trace][2] = s->x[0];
    apple_suite_trace[trace][3] = UINT64_MAX; /* exit/non-returning or still pending */
    int fixture = pid != 1;
    switch (nr) {
    case 96: case 99: case 113: case 172: case 173: case 174: case 175:
    case 176: case 177: case 178: case 214:
        break;
    case 135: /* musl fork's signal-mask bookkeeping, not signal handlers */
        if (s->x[0] > 2 || s->x[3] != 8) halt(8);
        break;
    case 222:
        if ((s->x[2] & ~3ULL) || (s->x[3] & 0x22) != 0x22 ||
#ifdef APPLE_SHELL_CHECKPOINT
            (s->x[3] & ~0x32ULL) || s->x[1] > 16 * 1024 * 1024 ||
            s->x[4] != UINT64_MAX || s->x[5])
#else
            (s->x[3] & 0x10))
#endif
            halt(8);
        break;
    case 161: /* actual handler still enforces POWER, including denial tests */
        if (s->x[1] > 16) halt(8);
        break;
    case 56:
        if (s->x[0] != (uint64_t)-100 || (s->x[2] & ~0xa07c3ULL)) halt(8);
        pending[pid].open_kind = path_kind(s->x[1], fixture);
#ifdef APPLE_SHELL_CHECKPOINT
        if (pending[pid].open_kind == 8) {
            pending[pid].denied_pty = 1;
            for (unsigned fd = 0; fd < PROC_MAX_FDS; fd++)
                if (pending[pid].fds[fd] == 7 || pending[pid].fds[fd] == 8)
                    pending[pid].denied_pty = 0;
        }
#endif
        break;
    case 34: case 35: case 48: case 79:
        if (s->x[0] != (uint64_t)-100) halt(8);
        path_kind(s->x[1], fixture);
        break;
    case 38:
        if (fixture || s->x[0] != (uint64_t)-100 || s->x[2] != (uint64_t)-100)
            halt(8);
        path_kind(s->x[1], 0);
        path_kind(s->x[3], 0);
        break;
    case 57: case 63: case 64: case 80: case 62: case 25:
#ifdef APPLE_SHELL_CHECKPOINT
    case 23: case 24: case 29: case 66:
#endif
        if (s->x[0] >= PROC_MAX_FDS ||
#ifdef APPLE_SHELL_CHECKPOINT
            (nr == 63 && s->x[0] < 3 && pending[pid].fds[s->x[0]] != 7 &&
             pending[pid].fds[s->x[0]] != 8 && pending[pid].fds[s->x[0]] != 17) ||
#else
            (nr == 63 && s->x[0] < 3) ||
#endif
            (s->x[0] >= 3 && !pending[pid].fds[s->x[0]])) halt(9);
        if ((nr == 63 || nr == 64) && s->x[2] > 4096) halt(9);
#ifdef APPLE_SHELL_CHECKPOINT
        if (nr == 24 && (s->x[1] >= PROC_MAX_FDS || (s->x[2] & ~0x80000ULL))) halt(9);
        if ((nr == 23 || nr == 24 ||
             (nr == 25 && (s->x[1] == 0 || s->x[1] == 1030))) &&
            !s->x[0] && !pending[pid].fds[0]) halt(9);
        if (nr == 29) {
            uint64_t command = s->x[1];
            unsigned kind = pending[pid].fds[s->x[0]];
            if (!((kind == 7 && (command == 0x80045430 || command == 0x40045431)) ||
#ifdef APPLE_INTERACTIVE_CHECKPOINT
                  (kind == 8 && (command == 0x5403 || command == 0x5404 ||
                                 command == 0x540e || command == 0x540f ||
                                 command == 0x5410 || command == 0x5413)) ||
                  (kind == 15 && command == 0x5413) ||
#endif
                  (kind == 8 && (command == 0x5401 || command == 0x5402)) ||
                  ((kind == 14 || kind == 17) && command == 0x5413) ||
                  (command == 0x5401 && (kind == 16 || kind == 17)))) halt(9);
        }
        if (nr == 66) {
            struct { uint64_t base, length; } vectors[16];
            if (!fixture || s->x[2] > 16 ||
                copy_from_user(vectors, (const void *)(uintptr_t)s->x[1],
                               s->x[2] * sizeof(vectors[0]))) halt(9);
            uint64_t total = 0;
            for (unsigned i = 0; i < s->x[2]; i++) {
                if (vectors[i].length > 4096 - total) halt(9);
                total += vectors[i].length;
            }
        }
#endif
#ifdef APPLE_RUNTIME_CHECKPOINT
        if (nr == 64 && fixture && s->x[0] == 1 &&
#ifdef APPLE_SHELL_CHECKPOINT
            pid == apple_suite_report.owner &&
#endif
            s->x[2] == 20) {
            char text[20];
            if (pid != apple_suite_report.owner || apple_suite_report.next != 9 ||
                apple_runtime_report.batch_count ||
                copy_from_user(text, (const void *)(uintptr_t)s->x[1], sizeof(text)) ||
                text[0] != '[' || text[1] != 'B' || text[2] != ']' || text[19] != '\n')
                halt(9);
            uint64_t value = 0;
            for (unsigned i = 3; i < 19; i++) {
                unsigned c = (unsigned char)text[i], digit;
                if (c >= '0' && c <= '9') digit = c - '0';
                else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
                else halt(9);
                value = (value << 4) | digit;
            }
            pending[pid].batch = value;
            pending[pid].has_batch = 1;
        }
#endif
        if (nr == 64 && fixture && s->x[0] == 1 &&
#ifdef APPLE_SHELL_CHECKPOINT
            pid == apple_suite_report.owner &&
#endif
            (s->x[2] == 7 || s->x[2] == 8)) {
            char text[8];
            if (copy_from_user(text, (const void *)(uintptr_t)s->x[1], s->x[2]))
                halt(9);
            if (s->x[2] == 8) {
                static const char done[] = "[S]done\n";
                for (unsigned i = 0; i < 8; i++) if (text[i] != done[i]) halt(9);
                if (pid != apple_suite_report.owner || apple_suite_report.next != APPLE_FIXTURE_CASES)
                    halt(9);
                pending[pid].finish = 1;
            } else {
                unsigned index = text[3] >= '0' && text[3] <= '9' ? text[3] - '0' :
                                 text[3] >= 'a' && text[3] <= 'f' ? text[3] - 'a' + 10 : 255;
                if (text[0] != '[' || text[1] != 'S' || text[2] != ']' ||
                    text[4] != ':' || text[6] != '\n' || index >= APPLE_FIXTURE_CASES ||
                    text[5] < '0' || text[5] > '9' ||
                    pid != apple_suite_report.owner ||
                    index != apple_suite_report.next) halt(9);
                pending[pid].result = 1;
                pending[pid].code = text[5] - '0';
            }
        }
        break;
    case 220:
        if (s->x[0] != 17 || s->x[1]) halt(10);
        if (pid == 1) {
            if (apple_suite_report.owner) halt(10);
#ifdef APPLE_RUNTIME_CHECKPOINT
            apple_runtime_report.init = apple_runtime_counter() - apple_runtime_report.start;
#endif
            char log[512], pidfile[32];
            int good = kernel_file("/var/log/vigil.log", log, sizeof(log)) > 0 &&
                       contains(log, "start mode=text") &&
                       kernel_file("/run/vigil.pid", pidfile, sizeof(pidfile)) == 2 &&
                       equal(pidfile, "1\n");
            apple_suite_report.diagnostics = good;
            record(0, good ? 0 : 2);
        } else if ((pid != apple_suite_report.owner
#ifdef APPLE_SHELL_CHECKPOINT
                    && (!exec_baseline[pid] || !equal(proc->exe_path, "/bin/stsh"))
#endif
                   ) || apple_suite_report.done) halt(10);
        break;
    case 221:
        if (!fixture) halt(10);
        {
            uint8_t kind = path_kind(s->x[0], 1);
#ifdef APPLE_SHELL_CHECKPOINT
            if (kind != 1 && kind != 4 && (kind < 9 || kind > 12)) halt(10);
            pending[pid].exec_kind = kind;
            if (kind >= 9 && kind <= 12)
                pending[pid].exec_entry = shell_entry(kind);
#else
            if (kind != 1 && kind != 4) halt(10);
#endif
        }
        break;
    case 260:
        if (s->x[2] > 1 || s->x[3]) halt(10);
        break;
    case 93: case 94:
        if (!fixture || (pid == apple_suite_report.owner && !apple_suite_report.done))
            halt(10);
        break;
    case 362: case 510:
        if (!fixture) halt(10);
        break;
#ifdef APPLE_SHELL_CHECKPOINT
#ifdef APPLE_INTERACTIVE_CHECKPOINT
    case 215: /* libc releases its anonymous allocation after reading motd */
        if (!fixture || s->x[0] > USER_ADDR_MAX || s->x[1] > 16 * 1024 * 1024)
            halt(10);
        break;
    case 17: /* getcwd */
    case 154: case 155: case 157: /* ordinary process-group/session boundaries */
        if (!fixture) halt(10);
        break;
    case 134: {
        uint64_t handler;
        if (!fixture || (s->x[0] != 17 && s->x[0] != 22) || s->x[3] != 8 ||
            copy_from_user(&handler, (const void *)(uintptr_t)s->x[1], sizeof(handler)) ||
            handler > 1) halt(10);
        break;
    }
#endif
    case 73: { /* libc startup checks: bounded, nonblocking software fds only */
        struct { int fd; uint16_t events, revents; } fds[16];
        struct { int64_t seconds, nanoseconds; } timeout;
        if (!fixture || s->x[1] > 16 || s->x[3] ||
            copy_from_user(&timeout, (const void *)(uintptr_t)s->x[2], sizeof(timeout)) ||
            timeout.seconds || timeout.nanoseconds ||
            copy_from_user(fds, (const void *)(uintptr_t)s->x[0], s->x[1] * sizeof(fds[0])))
            halt(9);
        for (unsigned i = 0; i < s->x[1]; i++)
            if (fds[i].fd >= 0 &&
                (fds[i].fd >= PROC_MAX_FDS || !pending[pid].fds[fds[i].fd] ||
                 pending[pid].fds[fds[i].fd] == 16)) halt(9);
        break;
    }
    case 59: /* anonymous pipe; ordinary descriptor and capability checks apply */
        if (!fixture || s->x[1]) halt(10);
        break;
    case 160: /* uname */
        if (!fixture) halt(10);
        break;
#endif
#ifdef APPLE_RUNTIME_CHECKPOINT
    case 101: case 115:
        if (!fixture) halt(10);
        break;
#endif
    default: halt(11); /* no unlisted input, hardware, network, services or reboot */
    }
#ifdef APPLE_RUNTIME_CHECKPOINT
    apple_runtime_before(pid, nr, observer_start);
#endif
}

void apple_suite_syscall_result(cpu_state_t *s)
{
    aegis_process_t *proc = current_proc();
    if (!proc || !proc->pid || proc->pid >= APPLE_SUITE_MAX_PIDS) halt(5);
#ifdef APPLE_RUNTIME_CHECKPOINT
    uint64_t observer_start = apple_runtime_result(proc->pid);
#endif
    unsigned pid = proc->pid;
    uint64_t nr = pending[pid].nr, value = s->x[0];
    if (nr == 221 && value == 0) {
        uint64_t entry;
        __builtin_memcpy(&entry, apple_suite_blob_start + 24, sizeof(entry));
#ifdef APPLE_SHELL_CHECKPOINT
        const char *expected_path = "/bin/configure";
        if (pending[pid].exec_kind >= 9 && pending[pid].exec_kind <= 12) {
            entry = pending[pid].exec_entry;
            expected_path = shell_exec_path(pending[pid].exec_kind);
        }
#else
        const char *expected_path = "/bin/configure";
#endif
        /* Normal exec replaces user pages but may retain the root table. */
        if (pid == 1 || !equal(proc->exe_path, expected_path) ||
            s->elr != entry || (s->sp_el0 & 15)) halt(5);
        exec_baseline[pid] = 1; /* only a real successful image replacement */
    }
    if (!authority(proc)) halt(5);
#ifdef APPLE_RUNTIME_CHECKPOINT
    if (pending[pid].has_batch) {
        if (value != 20 || !pending[pid].batch) halt(13);
        apple_runtime_report.batch_count = 256;
        apple_runtime_report.roundtrip = pending[pid].batch;
    }
#endif
    unsigned held = 0;
    for (unsigned i = 0; i < CAP_TABLE_SIZE; i++) held |= proc->caps[i].kind;
    /* A contained test failure may continue; a successful operation without
     * its required authority invalidates the trust boundary and may NOT. */
    if (pid != 1 && value < (uint64_t)-4095 &&
        (nr == 161 || nr == 510 || (!held && (nr == 56 || nr == 63 || nr == 64
#ifdef APPLE_SHELL_CHECKPOINT
                                             || nr == 66
#endif
                                            )))) halt(17);
    /* Find this process's pending entry: another task can run while wait blocks. */
    for (unsigned n = 0; n < 256 && n < apple_suite_report.calls; n++) {
        unsigned t = (apple_suite_report.calls - 1 - n) % 256;
        if (apple_suite_trace[t][0] == pid && apple_suite_trace[t][1] == nr &&
            apple_suite_trace[t][3] == UINT64_MAX) {
            apple_suite_trace[t][3] = value;
            break;
        }
    }
    if (nr == 56 && value < PROC_MAX_FDS)
        pending[pid].fds[value] = pending[pid].open_kind;
#ifdef APPLE_SHELL_CHECKPOINT
    if (nr == 56 && value < PROC_MAX_FDS && pending[pid].denied_pty) halt(17);
    if (nr == 59 && !value) {
        int pair[2];
        if (copy_from_user(pair, (const void *)(uintptr_t)pending[pid].a, sizeof(pair)))
            halt(9);
        for (unsigned i = 0; i < 2; i++) {
            if (pair[i] < 0 || pair[i] >= PROC_MAX_FDS) halt(9);
            pending[pid].fds[pair[i]] = 17;
        }
    }
    if ((nr == 23 || nr == 24 ||
         (nr == 25 && (pending[pid].b == 0 || pending[pid].b == 1030))) &&
        value < PROC_MAX_FDS) {
        if (pending[pid].a >= PROC_MAX_FDS) halt(9);
        pending[pid].fds[value] = pending[pid].fds[pending[pid].a];
    }
    if (nr == 221 && !value) {
        irqflags_t fl = spin_lock_irqsave(&proc->fd_table->lock);
        for (unsigned fd = 0; fd < PROC_MAX_FDS; fd++)
            if (!proc->fd_table->fds[fd].ops) pending[pid].fds[fd] = 0;
        spin_unlock_irqrestore(&proc->fd_table->lock, fl);
    }
#endif
    if (nr == 57 && !value && pending[pid].a < PROC_MAX_FDS)
        pending[pid].fds[pending[pid].a] = 0;
    if (nr == 220) {
        if (value > 1 && value < APPLE_SUITE_MAX_PIDS) {
            apple_suite_report.children++;
#ifdef APPLE_SHELL_CHECKPOINT
            __builtin_memcpy(pending[value].fds, pending[pid].fds, sizeof(pending[pid].fds));
#endif
            if (pid == 1) apple_suite_report.owner = value;
#ifdef APPLE_RUNTIME_CHECKPOINT
            apple_runtime_child(pid, value);
#endif
        } else if (!(pid != 1 && value >= (uint64_t)-4095)) {
            halt(12); /* initial child prerequisite, not a contained test fork error */
        }
    }
    if (pending[pid].result) {
        if (value != 7) halt(13);
        record(1 + apple_suite_report.next++, pending[pid].code);
    }
    if (pending[pid].finish) {
        if (value != 8) halt(13);
        apple_suite_report.done = 1;
        publish("suite-await-reap");
    }
    if (nr == 260 && value > 0 && value < APPLE_SUITE_MAX_PIDS) {
#ifdef APPLE_RUNTIME_CHECKPOINT
        apple_runtime_reap(value);
#endif
        apple_suite_report.reaped++;
        if (pid == 1 && value == apple_suite_report.owner) {
            int status;
            if (!apple_suite_report.done ||
                copy_from_user(&status, (const void *)(uintptr_t)pending[pid].b, 4))
                halt(14);
            /* Reaping must have removed every child. Fail closed on a live
             * task before claiming cleanup; don't free or hide it ourselves. */
#ifdef APPLE_RUNTIME_CHECKPOINT
            if (!apple_runtime_finish(proc)) halt(14);
            uint64_t hash_start = apple_runtime_counter();
#else
            if (proc->task.next != &proc->task) halt(14);
#endif
            uint64_t pa, size;
            uint8_t got[32];
            static const uint8_t expected[32] = APPLE_ROOTFS_HASH_BYTES;
            apple_memory_rootfs(&pa, &size);
            cryptroot_sha256(arch_dmap(pa), size, got);
#ifdef APPLE_RUNTIME_CHECKPOINT
            apple_runtime_report.hash += apple_runtime_counter() - hash_start;
#endif
            for (unsigned i = 0; i < 32; i++) if (got[i] != expected[i]) halt(15);
            if (pmm_free_pages() < 8192) halt(15);
            record(APPLE_SUITE_CASES - 1, status == 0 && apple_suite_report.reaped ==
                                   apple_suite_report.children ? 0 : 9);
            halt(0);
        }
    }
#ifdef APPLE_RUNTIME_CHECKPOINT
    apple_runtime_after(observer_start);
#endif
}
