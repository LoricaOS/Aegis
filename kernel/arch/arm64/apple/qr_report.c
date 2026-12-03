#include "qr_report.h"
#include "probe_console.h"
#include "qrcodegen.h"
#include <stddef.h>
#if defined(APPLE_RUNTIME_CHECKPOINT) && defined(AEGIS_APPLE_CHECKPOINT)
#include "kernel_runtime.h"
#endif
#ifdef APPLE_SUITE_CHECKPOINT
#include "kernel_suite.h"
#endif

#ifdef APPLE_TIMER_CHECKPOINT
#ifdef APPLE_SCHED_CHECKPOINT
#ifdef APPLE_USER_CHECKPOINT
#define QR_VERSION 28
char apple_qr_text[1280];
volatile uint64_t apple_qr_user[12];
#ifdef APPLE_INIT_CHECKPOINT
volatile uint64_t apple_qr_init[4];
#ifdef APPLE_ROOTFS_CHECKPOINT
volatile uint64_t apple_qr_rootfs[10];
#ifdef APPLE_VIGIL_CHECKPOINT
volatile uint64_t apple_qr_vigil[12];
#ifdef APPLE_SUITE_CHECKPOINT
volatile uint64_t apple_qr_suite[12];
#ifdef APPLE_RUNTIME_CHECKPOINT
volatile uint64_t apple_qr_runtime[1];
#endif
#ifdef APPLE_SWEEP_CHECKPOINT
#define QR_BUILD "sweep-qr1"
#elif defined(APPLE_RUNTIME_CHECKPOINT)
#ifdef APPLE_INTERACTIVE_CHECKPOINT
#define QR_BUILD "interactive-qr1"
#elif defined(APPLE_SHELL_CHECKPOINT)
#define QR_BUILD "shell-qr1"
#elif defined(APPLE_ICACHE_CHECKPOINT)
#define QR_BUILD "icache-qr1"
#else
#define QR_BUILD "runtime-qr1"
#endif
#else
#define QR_BUILD "process-qr1"
#endif
#elif defined(APPLE_BOOTSTRAP_CHECKPOINT)
#define QR_BUILD "bootstrap-qr1"
#else
#define QR_BUILD "vigil-qr1"
#endif
#else
#define QR_BUILD "rootfs-qr1"
#endif
#else
#define QR_BUILD "init-qr1"
#endif
#else
#define QR_BUILD "user-qr1"
#endif
#elif defined(APPLE_PREEMPT_CHECKPOINT)
#define QR_VERSION 28
char apple_qr_text[1280];
volatile uint64_t apple_qr_preempt[6];
#define QR_BUILD "preempt-qr1"
#else
#define QR_VERSION 24
char apple_qr_text[896];
#define QR_BUILD "sched-qr1"
#endif
volatile uint64_t apple_qr_sched[8];
#else
#define QR_VERSION 22
char apple_qr_text[768];
#define QR_BUILD "timer-qr1"
#endif
volatile uint64_t apple_qr_timer[8];
volatile uint64_t apple_qr_memory[4];
#else
#define QR_VERSION 20
#ifdef APPLE_MEMORY_CHECKPOINT
char apple_qr_text[640];
volatile uint64_t apple_qr_memory[4];
#define QR_BUILD "mem-qr1"
#else
char apple_qr_text[512];
#define QR_BUILD "wb-qr2"
#endif
#endif
uint8_t apple_qr_matrix[qrcodegen_BUFFER_LEN_FOR_VERSION(QR_VERSION)];
static uint8_t scratch[qrcodegen_BUFFER_LEN_FOR_VERSION(QR_VERSION)];
static unsigned length;
static int busy;

__attribute__((noreturn))
void apple_qr_assert_fail(void)
{
    probe_puts("HALTED - QR ENCODER ASSERTION\n");
    for (;;) __asm__ volatile("wfe");
}

static int append(const char *s, unsigned bound)
{
    for (unsigned i = 0; i < bound; i++) {
        if (!s[i]) return 1;
        if (length == sizeof(apple_qr_text) - 1) return 0;
        apple_qr_text[length++] = s[i];
    }
    return 0;
}

static int field(const char *key, uint64_t value)
{
    static const char hex[] = "0123456789abcdef";
    if (!append("\",\"", 4) || !append(key, 32) || !append("\":\"0x", 7) ||
        length + 16 >= sizeof(apple_qr_text)) return 0;
    for (int shift = 60; shift >= 0; shift -= 4)
        apple_qr_text[length++] = hex[(value >> shift) & 15];
    return 1;
}

void apple_qr_progress(const char *phase, const volatile uint64_t *atomic)
{
#ifdef APPLE_NATIVE_BOOT
    /* A real boot reports on the console, not through a scannable code. The
     * checkpoint profiles draw one per phase; here nothing reads a QR, and the
     * encoder's buffers are sized for the checkpoint text. */
    (void)phase;
    (void)atomic;
    return;
#endif
    if (busy) return; /* a fatal fault while encoding must not recurse */
    busy = 1;
#if defined(APPLE_RUNTIME_CHECKPOINT) && defined(AEGIS_APPLE_CHECKPOINT)
    uint64_t render_start = apple_runtime_counter();
    if (!apple_runtime_report.boot) apple_runtime_report.boot = render_start;
#endif
    uint64_t el, sctlr, pc, sp, esr, far, elr;
    __asm__ volatile("mrs %0, CurrentEL" : "=r"(el));
    __asm__ volatile("adr %0, ." : "=r"(pc));
    __asm__ volatile("mov %0, sp" : "=r"(sp));
    if (el == 8) {
        __asm__ volatile("mrs %0, sctlr_el2" : "=r"(sctlr));
        __asm__ volatile("mrs %0, esr_el2" : "=r"(esr));
        __asm__ volatile("mrs %0, far_el2" : "=r"(far));
        __asm__ volatile("mrs %0, elr_el2" : "=r"(elr));
    } else {
        __asm__ volatile("mrs %0, sctlr_el1" : "=r"(sctlr));
        __asm__ volatile("mrs %0, esr_el1" : "=r"(esr));
        __asm__ volatile("mrs %0, far_el1" : "=r"(far));
        __asm__ volatile("mrs %0, elr_el1" : "=r"(elr));
    }
    length = 0;
    int good = append("{\"schema\":\"aegis.apple.qr1\",\"build\":\"" QR_BUILD "\",\"phase\":\"", 80) &&
        append(phase, 40) && field("el", el >> 2) && field("sctlr", sctlr) &&
        field("pc", pc) && field("sp", sp) && field("esr", esr) &&
        field("far", far) && field("elr", elr);
    if (good && atomic)
        good = field("attempts", atomic[0]) && field("status", atomic[1]) &&
               field("value", atomic[2]) && field("lock", atomic[3]);
#ifdef APPLE_MEMORY_CHECKPOINT
    if (good)
        good = field("arena", apple_qr_memory[0]) && field("arena_bytes", apple_qr_memory[1]) &&
               field("free", apple_qr_memory[2]) && field("root", apple_qr_memory[3]);
#endif
#ifdef APPLE_SUITE_CHECKPOINT
    if (good)
        good = field("passed", apple_qr_suite[0]) && field("failed", apple_qr_suite[1]) &&
               field("not_run", ((1ULL << APPLE_SUITE_CASES) - 1) & ~(apple_qr_suite[0] | apple_qr_suite[1])) &&
               field("results", apple_qr_suite[2]) && field("first", apple_qr_suite[3]) &&
               field("calls", apple_qr_suite[4]) && field("last", apple_qr_suite[5]) &&
               field("children", apple_qr_suite[6]) && field("reaped", apple_qr_suite[7]) &&
               field("diag", apple_qr_suite[8]) && field("free_now", apple_qr_suite[9]) &&
               field("reason", apple_qr_suite[10]) && field("faults", apple_qr_suite[11]) &&
               field("mounted", apple_qr_rootfs[3]) && field("seeded", apple_qr_init[1]);
#ifdef APPLE_RUNTIME_CHECKPOINT
    if (good) good = field("run", apple_qr_runtime[0]);
#endif
#elif defined(APPLE_VIGIL_CHECKPOINT)
    if (good)
        good = field("pid", apple_qr_vigil[0]) && field("entered", apple_qr_vigil[1]) &&
               field("svcs", apple_qr_vigil[2]) && field("nr", apple_qr_vigil[3]) &&
               field("ret", apple_qr_vigil[4]) && field("main", apple_qr_vigil[5]) &&
               field("console", apple_qr_vigil[6]) && field("caps", apple_qr_vigil[7]) &&
               field("reason", apple_qr_vigil[8]) && field("ttbr0", apple_qr_vigil[9]) &&
               field("usp", apple_qr_vigil[10]) && field("free_now", apple_qr_vigil[11]) &&
               field("mounted", apple_qr_rootfs[3]) && field("seeded", apple_qr_init[1]);
#elif defined(APPLE_ROOTFS_CHECKPOINT)
    if (good)
        good = field("module", apple_qr_rootfs[0]) && field("module_bytes", apple_qr_rootfs[1]) &&
               field("copied", apple_qr_rootfs[2]) && field("mounted", apple_qr_rootfs[3]) &&
               field("vigil", apple_qr_rootfs[4]) && field("version", apple_qr_rootfs[5]) &&
               field("ram_write", apple_qr_rootfs[6]) && field("source_ro", apple_qr_rootfs[7]) &&
               field("free_now", apple_qr_rootfs[8]) && field("reason", apple_qr_rootfs[9]) &&
               field("seed_bytes", apple_qr_init[0]) && field("seeded", apple_qr_init[1]) &&
               field("wiped", apple_qr_init[2]);
#elif defined(APPLE_USER_CHECKPOINT)
    if (good)
        good = field("pid", apple_qr_user[0]) && field("uid", apple_qr_user[1]) &&
               field("svcs", apple_qr_user[2]) && field("kernel_deny", apple_qr_user[3]) &&
               field("text_deny", apple_qr_user[4]) && field("nx_deny", apple_qr_user[5]) &&
               field("capdeny", apple_qr_user[6]) && field("badptr", apple_qr_user[7]) &&
               field("reason", apple_qr_user[8]) && field("ttbr0", apple_qr_user[9]) &&
               field("usp", apple_qr_user[10]) && field("entered", apple_qr_user[11]);
#ifdef APPLE_INIT_CHECKPOINT
    if (good)
        good = field("seed_bytes", apple_qr_init[0]) && field("seeded", apple_qr_init[1]) &&
               field("wiped", apple_qr_init[2]) && field("abi", apple_qr_init[3]);
#endif
#elif defined(APPLE_SCHED_CHECKPOINT)
    if (good)
        good = field("a", apple_qr_sched[0]) && field("b", apple_qr_sched[1]) &&
               field("rounds", apple_qr_sched[2]) && field("reason", apple_qr_sched[3]) &&
               field("cpacr", apple_qr_sched[4]) && field("daif", apple_qr_sched[5]) &&
               field("tasks", apple_qr_sched[6]) && field("free_now", apple_qr_sched[7]);
#ifdef APPLE_PREEMPT_CHECKPOINT
    if (good)
        good = field("ticks", apple_qr_preempt[0]) && field("fiq_a", apple_qr_preempt[1]) &&
               field("fiq_b", apple_qr_preempt[2]) && field("ret_a", apple_qr_preempt[3]) &&
               field("ret_b", apple_qr_preempt[4]) && field("freq", apple_qr_preempt[5]);
#endif
#elif defined(APPLE_TIMER_CHECKPOINT)
    if (good)
        good = field("freq", apple_qr_timer[0]) && field("fiq", apple_qr_timer[1]) &&
               field("returned", apple_qr_timer[2]) && field("reason", apple_qr_timer[3]) &&
               field("hcr", apple_qr_timer[4]) && field("gate_before", apple_qr_timer[5]) &&
               field("gate_after", apple_qr_timer[6]) && field("cnthctl", apple_qr_timer[7]);
#endif
#ifdef APPLE_SWEEP_CHECKPOINT
    /* Additive per-gate outcome so one boot reports every stage that ran.
     * The legacy block above still selects its single profile section, so the
     * keys it defines keep their existing names; these are prefixed to stay
     * unique. A non-zero value is the gate's reason/first-difference, and a
     * missing stage means execution stopped before it (see "phase"). */
#ifdef APPLE_MEMORY_CHECKPOINT
    if (good) good = field("s_mem", apple_qr_memory[2]);
#endif
#ifdef APPLE_TIMER_CHECKPOINT
    if (good) good = field("s_tmr", apple_qr_timer[3]);
#endif
#ifdef APPLE_SCHED_CHECKPOINT
    if (good) good = field("s_sch", apple_qr_sched[3]);
#endif
#ifdef APPLE_PREEMPT_CHECKPOINT
    if (good) good = field("s_pre", apple_qr_preempt[0]);
#endif
#ifdef APPLE_USER_CHECKPOINT
    if (good) good = field("s_usr", apple_qr_user[8]);
#endif
#ifdef APPLE_INIT_CHECKPOINT
    if (good) good = field("s_ini", apple_qr_init[1]);
#endif
#ifdef APPLE_ROOTFS_CHECKPOINT
    if (good) good = field("s_rfs", apple_qr_rootfs[9]);
#endif
#ifdef APPLE_VIGIL_CHECKPOINT
    if (good) good = field("s_vig", apple_qr_vigil[8]);
#endif
#ifdef APPLE_SUITE_CHECKPOINT
    if (good) good = field("s_kit", apple_qr_suite[10]);
#endif
#endif
    good = good && append("\"}", 3);
    apple_qr_text[length] = 0;
    if (good && qrcodegen_encodeText(apple_qr_text, scratch, apple_qr_matrix,
            qrcodegen_Ecc_MEDIUM, QR_VERSION, QR_VERSION, qrcodegen_Mask_0, false))
        probe_console_draw_qr(apple_qr_matrix, qrcodegen_getSize(apple_qr_matrix));
    else
        probe_puts("QR REPORT UNAVAILABLE - USE TEXT\n");
    __asm__ volatile("dsb sy" ::: "memory");
#if defined(APPLE_RUNTIME_CHECKPOINT) && defined(AEGIS_APPLE_CHECKPOINT)
    apple_runtime_report.qr += apple_runtime_counter() - render_start;
#endif
    busy = 0;
}
