/* Checked single-CPU runtime baseline. No device pollers, PMU, kernel
 * preemption or new authority. All reported durations are COUNTER TICKS. */
#include "kernel_runtime.h"
#include "kernel_suite.h"
#include "qr_report.h"
#include "probe_console.h"
#include "qrcodegen.h"
#include "arch.h"
#include "proc.h"
#include "pmm.h"
#include "sched.h"

volatile struct apple_runtime_report apple_runtime_report;
const char *apple_runtime_failure;
static struct { uint64_t nr, entered; } pending[APPLE_SUITE_MAX_PIDS];
static aegis_task_t *idle;
static uint64_t deadline, old_cntkctl;
extern void apple_runtime_idle(void);
extern char apple_runtime_idle_begin[], apple_runtime_idle_end[];
char apple_timing_text[1280];
uint8_t apple_timing_matrix[qrcodegen_BUFFER_LEN_FOR_VERSION(28)];
static uint8_t timing_scratch[qrcodegen_BUFFER_LEN_FOR_VERSION(28)];

uint64_t apple_runtime_counter(void)
{
    uint64_t n;
    __asm__ volatile("isb\nmrs %0, cntpct_el0" : "=r"(n));
    return n;
}

void apple_runtime_disarm(void)
{
    arch_disable_irq();
    __asm__ volatile("msr cntp_ctl_el0, %0\nisb" : : "r"(2ULL) : "memory");
    if (apple_runtime_report.active) {
        apple_runtime_report.end = apple_runtime_counter();
        apple_runtime_report.active = 0;
        __asm__ volatile("msr cntkctl_el1, %0\nisb" : : "r"(old_cntkctl) : "memory");
    }
}

void apple_runtime_start(void)
{
    arch_disable_irq();
    if (apple_runtime_report.active || !sched_current())
        apple_suite_kernel_panic("runtime start invariant");
    uint64_t frequency;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
    if (frequency < 100) apple_suite_kernel_panic("runtime counter frequency");
    apple_runtime_report.frequency = frequency;
    apple_runtime_report.counter_min = UINT64_MAX;
    for (unsigned i = 0; i < 64; i++) {
        uint64_t a = apple_runtime_counter(), b = apple_runtime_counter();
        if (b - a < apple_runtime_report.counter_min)
            apple_runtime_report.counter_min = b - a;
    }
    sched_spawn_idle(apple_runtime_idle);
    idle = percpu_self()->idle_task;
    if (!idle || !idle->is_idle || idle->is_user)
        apple_suite_kernel_panic("runtime idle creation");
    __asm__ volatile("mrs %0, cntkctl_el1" : "=r"(old_cntkctl));
    /* Read-only EL0 counter access, not access to timer control registers.
     * It measures no-SVC user windows; the diagnostic restores it on halt. */
    uint64_t access = (old_cntkctl & ~(3ULL << 8)) | 1;
    __asm__ volatile("msr cntkctl_el1, %0\nisb" : : "r"(access) : "memory");
    apple_runtime_report.start = apple_runtime_counter();
    deadline = apple_runtime_report.start + frequency / 100;
    apple_runtime_report.active = 1;
    __asm__ volatile("msr cntp_cval_el0, %0\nmsr cntp_ctl_el0, %1\nisb"
                     : : "r"(deadline), "r"(1ULL) : "memory");
}

/* The QEMU-only adapter acknowledges its GIC before this scheduling boundary.
 * The native Image neither maps nor acknowledges a GIC/AIC. */
__attribute__((noinline))
void apple_runtime_schedule(void)
{
    sched_tick();
    __asm__ volatile("" ::: "memory");
}

void apple_runtime_interrupt(cpu_state_t *s)
{
    arch_disable_irq();
    aegis_task_t *self = sched_current();
    uint64_t ctl;
    __asm__ volatile("mrs %0, cntp_ctl_el0" : "=r"(ctl));
    if (!apple_runtime_report.active || (ctl & 7) != 5 || !self ||
        self->on_cpu != 0 || (uintptr_t)s < (uintptr_t)self->stack_base ||
        (uintptr_t)s > self->kernel_stack_top - sizeof(*s) ||
        (s->spsr & 0xc0) != 0x80)
        apple_suite_kernel_panic("runtime FIQ source/frame/mask");
    unsigned pid = 0;
    if (self->is_user) {
        aegis_process_t *proc = (aegis_process_t *)self;
        uint64_t root;
        __asm__ volatile("mrs %0, ttbr0_el1" : "=r"(root));
        pid = proc->pid;
        if ((s->spsr & 15) || !pid || pid >= APPLE_SUITE_MAX_PIDS ||
            root != proc->pml4_phys || s->elr > USER_ADDR_MAX)
            apple_suite_kernel_panic("runtime EL0 interrupt identity");
        apple_runtime_report.user_fiq++;
        apple_runtime_report.interrupted[pid]++;
    } else {
        if (self != idle || (s->spsr & 15) != 5 ||
            s->elr < (uintptr_t)apple_runtime_idle_begin ||
            s->elr >= (uintptr_t)apple_runtime_idle_end)
            apple_suite_kernel_panic("FIQ outside EL0 or bounded idle");
        apple_runtime_report.idle_fiq++;
    }
    uint64_t now = apple_runtime_counter();
    if (now > deadline && now - deadline > apple_runtime_report.lateness)
        apple_runtime_report.lateness = now - deadline;
    if (++apple_runtime_report.ticks > 2000)
        apple_suite_kernel_panic("runtime tick budget");
    deadline = now + apple_runtime_report.frequency / 100;
    __asm__ volatile("msr cntp_cval_el0, %0\nisb" : : "r"(deadline) : "memory");
    arm64_timer_account_tick();
    apple_runtime_schedule();
    if (sched_current() != self || self->on_cpu != 0)
        apple_suite_kernel_panic("runtime interrupted task did not resume itself");
    if (pid) apple_runtime_report.resumed[pid]++;
}

static unsigned category(uint64_t nr)
{
    if (nr == 172) return 0;
    if (nr == 220) return 1;
    if (nr == 221) return 2;
    if (nr == 260) return 3;
    if (nr == 101 || nr == 115) return 4;
    if (nr == 56 || nr == 57 || nr == 63 || nr == 64) return 5;
    return 6;
}

void apple_runtime_before(unsigned pid, uint64_t nr, uint64_t began)
{
    uint64_t now = apple_runtime_counter();
    apple_runtime_report.observer += now - began;
    pending[pid].nr = nr;
    pending[pid].entered = now;
}

static void sample(unsigned index, uint64_t duration)
{
    volatile struct apple_runtime_stat *stat = &apple_runtime_report.ops[index];
    stat->n++;
    stat->total += duration;
    if (stat->n == 1 || duration < stat->min) stat->min = duration;
    if (duration > stat->max) stat->max = duration;
}

uint64_t apple_runtime_result(unsigned pid)
{
    uint64_t now = apple_runtime_counter();
    sample(category(pending[pid].nr), now - pending[pid].entered);
    return now;
}

void apple_runtime_reap(unsigned pid)
{
    if (pending[pid].nr == 93 || pending[pid].nr == 94)
        sample(7, apple_runtime_counter() - pending[pid].entered);
}

void apple_runtime_child(unsigned parent, unsigned child)
{
    if (parent != apple_suite_report.owner || apple_suite_report.next != 8) return;
    if (!apple_runtime_report.worker[0]) apple_runtime_report.worker[0] = child;
    else if (!apple_runtime_report.worker[1]) apple_runtime_report.worker[1] = child;
    else apple_suite_kernel_panic("runtime worker count");
}

void apple_runtime_after(uint64_t began)
{
    apple_runtime_report.observer += apple_runtime_counter() - began;
}

int apple_runtime_finish(struct aegis_process *proc)
{
    apple_runtime_disarm();
    unsigned a = apple_runtime_report.worker[0], b = apple_runtime_report.worker[1];
    return idle && proc->task.next == idle && idle->next == &proc->task &&
           apple_runtime_report.user_fiq >= 2 && apple_runtime_report.idle_fiq >= 1 &&
           a && b && a < APPLE_SUITE_MAX_PIDS && b < APPLE_SUITE_MAX_PIDS && a != b &&
           apple_runtime_report.interrupted[a] && apple_runtime_report.resumed[a] &&
           apple_runtime_report.interrupted[b] && apple_runtime_report.resumed[b];
}

static unsigned length;
static int put(const char *s)
{
    while (*s) {
        if (length + 1 >= sizeof(apple_timing_text)) return 0;
        apple_timing_text[length++] = *s++;
    }
    return 1;
}
static int hex(uint64_t n)
{
    char text[21] = "\"0x";
    unsigned at = 3, shift = 60;
    while (shift && !(n >> shift)) shift -= 4;
    for (;;) {
        text[at++] = "0123456789abcdef"[(n >> shift) & 15];
        if (!shift) break;
        shift -= 4;
    }
    text[at++] = '"';
    text[at] = 0;
    return put(text);
}
static int field(const char *name, uint64_t value)
{
    return put(",\"") && put(name) && put("\":") && hex(value);
}

void apple_runtime_draw_timing(void)
{
    uint64_t midr, sctlr, ctr;
    __asm__ volatile("mrs %0, midr_el1" : "=r"(midr));
    __asm__ volatile("mrs %0, sctlr_el1" : "=r"(sctlr));
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    length = 0;
#ifdef APPLE_INTERACTIVE_CHECKPOINT
    const char *build = "interactive-qr1";
#elif defined(APPLE_SHELL_CHECKPOINT)
    const char *build = "shell-qr1";
#elif defined(APPLE_ICACHE_CHECKPOINT)
    const char *build = "icache-qr1";
#else
    const char *build = "runtime-qr1";
#endif
    int good = put("{\"schema\":\"aegis.apple.timing1\",\"build\":\"") &&
        put(build) && put("\",\"unit\":\"counter-ticks\"") &&
        field("freq", apple_runtime_report.frequency) && field("run", apple_runtime_report.start) &&
        field("hz", 100) &&
        field("midr", midr) && field("sctlr", sctlr) && field("ctr", ctr) &&
        field("ticks", apple_runtime_report.ticks) && field("user_fiq", apple_runtime_report.user_fiq) &&
        field("idle_fiq", apple_runtime_report.idle_fiq) && field("late_max", apple_runtime_report.lateness) &&
        field("wall", apple_runtime_report.start && apple_runtime_report.end >= apple_runtime_report.start ?
              apple_runtime_report.end - apple_runtime_report.start : 0) &&
        field("qr", apple_runtime_report.qr) && field("observer", apple_runtime_report.observer) &&
        field("counter_min", apple_runtime_report.counter_min) &&
        field("hash", apple_runtime_report.hash) && field("copy", apple_runtime_report.copy) &&
        field("mount", apple_runtime_report.mount) && field("cache", apple_runtime_report.cache) &&
        field("fault", apple_runtime_report.fault) &&
        field("init", apple_runtime_report.init) && field("spawn", apple_runtime_report.spawn) &&
        field("boot", apple_runtime_report.end >= apple_runtime_report.boot ?
              apple_runtime_report.end - apple_runtime_report.boot : 0) && put(",\"panic\":\"");
    if (apple_runtime_failure)
        for (unsigned i = 0; good && i < 80 && apple_runtime_failure[i]; i++) {
            char c = apple_runtime_failure[i];
            char text[2] = {c >= 32 && c <= 126 && c != '"' && c != '\\' ? c : '?', 0};
            good = put(text);
        }
    good = good && put("\",\"batch\":[") && hex(apple_runtime_report.batch_count) &&
           put(",") && hex(apple_runtime_report.roundtrip) && put("],\"ops\":{");
    static const char *const names[] = { "getpid", "fork", "exec", "wait", "sleep", "io", "other", "exit_reap" };
    for (unsigned i = 0; good && i < 8; i++) {
        volatile struct apple_runtime_stat *s = &apple_runtime_report.ops[i];
        good = (!i || put(",")) && put("\"") && put(names[i]) && put("\":[") &&
               hex(s->n) && put(",") && hex(s->total) && put(",") &&
               hex(s->min) && put(",") && hex(s->max) && put("]");
    }
    good = good && put("}}");
    apple_timing_text[length] = 0;
    if (good && qrcodegen_encodeText(apple_timing_text, timing_scratch, apple_timing_matrix,
            qrcodegen_Ecc_MEDIUM, 28, 28, qrcodegen_Mask_0, false))
        probe_console_draw_timing_qr(apple_timing_matrix, qrcodegen_getSize(apple_timing_matrix));
    else probe_puts("TIMING QR UNAVAILABLE\n");
    __asm__ volatile("dsb sy" ::: "memory");
}
