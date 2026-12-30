#include "trace.h"
#include "printk.h"
#include "arch.h"
#ifdef __x86_64__
#include "lapic.h"   /* lapic_id() — originating CPU; x86-specific */
#endif

/* Ring size — power of two so the index masks.  16384 records (640 KiB BSS)
 * holds enough IPC history to catch an early event (e.g. a URL passed
 * frontend->RequestServer) before a busy render wraps it. */
#ifdef CONFIG_TRACE

#define TRACE_N 16384u

/* The slot index supplies the low 14 sequence bits. Pack the one-based lap,
 * 4-bit event and 8-bit LAPIC ID into one publication word, keeping the full
 * sequence and the 40-byte record. Zero means empty, UINT64_MAX means busy. */
#define TRACE_LAP_SHIFT 12
_Static_assert(TRACE_N >= 1u << (TRACE_LAP_SHIFT + 1), "trace lap must fit");
_Static_assert(TRACE_UNIX_RECV < 16, "trace event must fit");

typedef struct {
    uint64_t tsc;          /* arch_get_cycles() — relative ordering across CPUs */
    uint64_t a, b, c;      /* event-specific args                               */
    uint64_t tag;
} trace_rec_t;

static trace_rec_t      s_trace[TRACE_N];
static volatile uint64_t s_trace_head = 0;   /* next slot (monotonic) */

void
trace_emit(uint16_t event, uint64_t a, uint64_t b, uint64_t c)
{
    uint64_t i = __atomic_fetch_add(&s_trace_head, 1, __ATOMIC_RELAXED);
    trace_rec_t *r = &s_trace[i & (TRACE_N - 1)];
    uint64_t tsc = arch_get_cycles();
    uint64_t lap = i / TRACE_N + 1;
    uint64_t tag = (lap << TRACE_LAP_SHIFT) | ((event < 16 ? event : 0) << 8);
#ifdef __x86_64__
    tag |= lapic_id();
#endif
    /* Never wait for an interrupted producer or let a late writer replace
     * a newer lap. Invalidate before changing any part of the payload. */
    uint64_t old = __atomic_load_n(&r->tag, __ATOMIC_RELAXED);
    if ((old >> TRACE_LAP_SHIFT) >= lap ||
        !__atomic_compare_exchange_n(&r->tag, &old, UINT64_MAX, 0,
                                     __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
        return;
    r->tsc = tsc;
    __atomic_store_n(&r->a, a, __ATOMIC_RELEASE);
    __atomic_store_n(&r->b, b, __ATOMIC_RELEASE);
    __atomic_store_n(&r->c, c, __ATOMIC_RELEASE);
    __atomic_store_n(&r->tag, tag, __ATOMIC_RELEASE);
}

static const char *
trace_evname(uint16_t e)
{
    switch (e) {
    case TRACE_KBD_INJECT:  return "KBD_INJECT";
    case TRACE_KBD_CONSUME: return "KBD_CONSUME";
    case TRACE_UNIX_SEND:   return "UNIX_SEND";
    case TRACE_UNIX_RECV:   return "UNIX_RECV";
    default:                return "?";
    }
}

void
trace_dump(const char *reason)
{
    uint64_t head  = __atomic_load_n(&s_trace_head, __ATOMIC_ACQUIRE);
    uint64_t count = head < TRACE_N ? head : TRACE_N;
    uint64_t start = head - count;
    uint64_t printed = 0;
    printk("[TRACE] ==== ring dump (%s) %lu slots ====\n",
           reason ? reason : "?", count);
    for (uint64_t k = 0; k < count; k++) {
        uint64_t i = start + k;
        trace_rec_t *r = &s_trace[i & (TRACE_N - 1)];
        uint64_t tag = __atomic_load_n(&r->tag, __ATOMIC_ACQUIRE);
        if ((tag >> TRACE_LAP_SHIFT) != i / TRACE_N + 1)
            continue;
        /* If any load sees next lap's payload, it also sees the preceding
         * invalidation. Only print the private copy after rechecking. */
        uint64_t a = __atomic_load_n(&r->a, __ATOMIC_ACQUIRE);
        uint64_t b = __atomic_load_n(&r->b, __ATOMIC_ACQUIRE);
        uint64_t c = __atomic_load_n(&r->c, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&r->tag, __ATOMIC_RELAXED) != tag)
            continue;
        unsigned cpu = tag & 0xff;
        uint16_t event = (tag >> 8) & 0xf;
        if (event == TRACE_KBD_INJECT || event == TRACE_KBD_CONSUME) {
            char ch = (char)(a & 0xFF);
            int pr  = (ch >= 32 && ch < 127);
            printk("[TRACE] seq=%lu cpu=%u %s byte=0x%lx '%c' head=%lu tail=%lu\n",
                   i, cpu, trace_evname(event), a, pr ? ch : '.', b, c);
        } else {
            printk("[TRACE] seq=%lu cpu=%u %s a=0x%lx b=0x%lx c=0x%lx\n",
                   i, cpu, trace_evname(event), a, b, c);
        }
        printed++;
    }
    printk("[TRACE] ==== end (%lu records, %lu skipped) ====\n", printed, count - printed);
}

#else /* !CONFIG_TRACE — flight recorder compiled out; reclaims the 640 KB ring.
       * trace_emit()/trace_dump() stay defined (as no-ops) so the ~dozen
       * call-sites across the tree link unchanged — the Linux tracepoint model. */

void trace_emit(uint16_t event, uint64_t a, uint64_t b, uint64_t c)
{
    (void)event; (void)a; (void)b; (void)c;
}
void trace_dump(const char *reason) { (void)reason; }

#endif /* CONFIG_TRACE */

/* ── Process-lifecycle tracing ────────────────────────────────────────────── */

int g_proc_trace = 0;   /* set from the `proc_trace` kernel cmdline flag */

void
proc_trace_log(const char *verb, uint32_t pid, uint32_t ppid, const char *name)
{
    if (!g_proc_trace)
        return;
    printk("[PROC] %s pid=%u ppid=%u %s\n", verb, pid, ppid,
           (name && name[0]) ? name : "?");
}
