#!/usr/bin/env python3
"""Drive the real worker across scheduler ticks, startup failure and power requests."""
from c_source import ROOT, run_host_c

HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <stdarg.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#define ARCH_H
#define AEGIS_WAIT_EVENT_H
typedef unsigned spinlock_t, irqflags_t, waitq_t;
#define SPINLOCK_INIT 0
#define WAITQ_INIT 0
#define BLOCK_OK 0
static int irq;
#define START_TICK 37
static uint64_t ticks;
static uint64_t arch_clock_mono_ns(void) { return ticks * 10000000; }
static uint64_t arch_get_ticks(void) { return ticks; }
static void arch_enable_irq(void) { irq = 1; }
static void arch_disable_irq(void) { irq = 0; }
static irqflags_t spin_lock_irqsave(spinlock_t *lock) {
    assert(!*lock); *lock = 1; return irq;
}
static void spin_unlock_irqrestore(spinlock_t *lock, irqflags_t f) {
    assert(*lock && (unsigned)irq == f); *lock = 0;
}
static int sched_spawn(void (*fn)(void));
static void sched_exit(void);
static void waitq_wake_all(waitq_t *wq);
static void pause_task(waitq_t *wq, uint64_t deadline);
#define wait_event_timeout(wq, cond, deadline, rc) do { \
    if (!(cond)) pause_task(wq, deadline); \
    (rc) = (cond) ? BLOCK_OK : -110; \
} while (0)
#include "nvidia/gsp_worker.c"

static enum { NORMAL, NO_TASK, BAD_SERVICE, BAD_COPY, BAD_CLOSE, EARLY,
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
              BAD_MATH,
#ifdef CONFIG_NVIDIA_TENSOR_TEST
              STOP_BEFORE_LOAN, STOP_DURING_LOAN, BAD_TENSOR,
#endif
#endif
              JOIN_TIMEOUT } mode;
static void (*entry)(void);
static jmp_buf resume;
static unsigned active_card, starts, closes, releases, events, wakes, calls, idle, pending;
static unsigned queued, reports, stops;
static uint64_t issued, retired, last;
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
static uint64_t compute_issued, compute_retired;
static unsigned math_calls, math_only, copy_only, borrowed_ticks;
#endif
#ifdef CONFIG_NVIDIA_TENSOR_TEST
static unsigned phase, tensor_calls, tensor_event, rounds, drain_sleeps;
static uint64_t last_round;
#endif
static void run_task(void) {
    assert(entry && !irq);
    if (!setjmp(resume)) {
        entry();
        assert(0);
    }
}
static int sched_spawn(void (*fn)(void)) {
    assert(active_card && running && !starts++);
    entry = fn;
    return mode != NO_TASK;
}
static void sched_exit(void) {
    assert(!irq && !running && closes && releases && !stats_lock);
    longjmp(resume, 1);
}
static void waitq_wake_all(waitq_t *wq) {
    assert(wq == &control && !stats_lock);
    wakes++;
}
static void pause_task(waitq_t *wq, uint64_t deadline) {
    assert(wq == &control && !irq && !stats_lock && running);
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    if (stop_requested && mode == STOP_DURING_LOAN) {
        /* Stop arrived after upload. Sleep once between compute and readback,
         * then leave the worker immediately when the stage is returned. */
        assert(phase == 2 && deadline == ticks + 1);
        drain_sleeps++;
        ticks = deadline;
        return;
    }
#endif
    if (stop_requested) {
        assert(deadline == ticks + 4500 && wakes);
        if (mode != JOIN_TIMEOUT) run_task();
        return;
    }
    assert(calls && events < 800);
    struct nvidia_progress snapshot;
    nvidia_progress_read(&snapshot);
    assert(snapshot.running && !snapshot.failed);
    assert(snapshot.issued == issued && snapshot.retired == retired);
    assert(snapshot.fences == retired * 5 && snapshot.bursts == retired / 8);
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    assert(math_calls + borrowed_ticks == events && snapshot.compute_issued == compute_issued &&
           snapshot.compute_retired == compute_retired);
    if (issued != retired && compute_issued == compute_retired) copy_only++;
#endif
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    assert(snapshot.tensor_rounds == rounds);
    if (events == tensor_event) {
        assert(deadline == ticks + 1);
        ticks = deadline;
        if (mode == STOP_DURING_LOAN) {
            assert(phase == 1);
            stop_requested = 1;
        }
        /* Leave the copy deadline behind while its stage is still lent. */
        if (mode == BAD_TENSOR) ticks += 100;
        return;
    }
    assert(!phase);
#endif
    if (issued != retired) {
        assert(deadline == ticks + 1);
        pending++;
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    } else if (compute_issued != compute_retired) {
        assert(deadline == ticks + 1);
        if (retired >= 1024) math_only++;
#endif
    } else if (retired >= 1024) {
        assert(deadline == ticks + 5);
        idle++;
    }
    ticks = deadline;
    if (retired >= 1080 && issued != retired)
        stop_requested = 1; /* Drain an outstanding burst at poweroff. */
}

void printk(const char *fmt, ...) {
    char line[240];
    va_list ap;
    va_start(ap,fmt);
    vsnprintf(line,sizeof(line),fmt,ap);
    va_end(ap);
    if (strstr(line,"live queued")) {
        assert(!queued++ && strstr(line,"issued=8 retired=0 fences=0"));
    }
    if (strstr(line,"live verified")) {
        assert(queued && retired > last && issued == retired);
        reports++;
        last = retired;
    }
    if (strstr(line,"live stop requested")) stops++;
}
int nv_gsp_native_active(void) { return active_card; }
int nv_gsp_service(void) {
    assert(irq && active_card && running && !closes);
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    if (stop_requested) assert(mode == STOP_DURING_LOAN && phase);
#else
    assert(!stop_requested);
#endif
    assert(++events < 800);
    return mode != BAD_SERVICE || events != 2;
}
int nv_gsp_live_step(void) {
    assert(irq && active_card && !stop_requested && !closes);
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    assert(!phase);
#endif
    assert(++calls <= events);
    if (mode == BAD_COPY && calls == 2) return -1;
    if (issued != retired) { retired = issued; return 1; }
    issued += 8;
    return 0;
}
void nv_gsp_live_counts(uint64_t *sent, uint64_t *done, uint64_t *fences, uint64_t *bursts) {
    *sent = issued; *done = retired; *fences = retired * 5; *bursts = retired / 8;
}
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
int nv_gsp_math_step(uint64_t now, uint64_t start) {
    assert(irq && active_card && !stop_requested && !closes && !stats_lock);
    assert(now == arch_clock_mono_ns() && start == START_TICK * 10000000);
    assert(++math_calls + borrowed_ticks == events);
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    assert(!phase);
#endif
    if (mode == BAD_MATH && events == 2) return -1;
    if (compute_issued != compute_retired) {
        compute_retired = compute_issued;
#ifdef CONFIG_NVIDIA_TENSOR_TEST
        if (compute_retired < 1024) return 0;
        if (mode == STOP_BEFORE_LOAN) stop_requested = 1;
    } else if (compute_retired < 1024) {
        /* A one-tick skew makes the last math batch pending when copy
         * reaches its idle interval. Both must retire before lending. */
        if (events != 3) compute_issued += 8;
        return 0;
#endif
    } else if (events % 7 == 1 || issued == 1088) {
        /* Submit on a different cadence, including during the copy
         * worker's long sleeps and just before the normal poweroff. */
        compute_issued += 8;
        return 0;
    }
    return 1;
}
void nv_gsp_math_counts(uint64_t *sent, uint64_t *done) {
    assert(!stats_lock);
    *sent = compute_issued;
    *done = compute_retired;
}
#endif
#ifdef CONFIG_NVIDIA_TENSOR_TEST
int nv_gsp_live_tensor_step(void) {
    assert(irq && active_card && running && !closes && !stats_lock);
    assert(issued == retired && retired >= 1024);
    assert(compute_issued == compute_retired && compute_retired >= 1024);
    assert(tensor_event < events);
    if (phase) {
        assert(tensor_event + 1 == events);
        borrowed_ticks++;
    } else {
        assert(!stop_requested);
        if (rounds) assert(ticks >= last_round + 500);
    }
    tensor_event = events;
    tensor_calls++;
    if (mode == BAD_TENSOR && phase) return -1;
    /* Three worker advances stand in for upload, compute and readback. */
    if (++phase < 3) return 1;
    phase = 0;
    last_round = ticks;
    rounds++;
    return 0;
}
uint64_t nv_gsp_tensor_rounds(void) {
    assert(!stats_lock);
    return rounds;
}
#endif
int nv_gsp_shutdown(void) {
    assert(!closes++ && active_card && !stats_lock && running);
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    assert(phase == (mode == BAD_TENSOR));
#endif
    if (mode == NORMAL) assert(issued - retired == 8);
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    if (mode == NORMAL || mode == BAD_MATH) assert(compute_issued - compute_retired == 8);
    compute_retired = compute_issued;
#endif
    active_card = 0;
    retired = issued;
    return mode != BAD_CLOSE;
}
void nv_gsp_unmap_module(void) {
    assert(closes && !releases++ && running);
}
static void check(int which) {
    mode = which;
    starts = closes = releases = wakes = events = calls = pending = idle = 0;
    queued = reports = stops = 0;
    ticks = START_TICK;
    issued = retired = last = 0;
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    math_calls = math_only = copy_only = borrowed_ticks = 0;
    compute_issued = compute_retired = 0;
#endif
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    phase = tensor_calls = tensor_event = rounds = drain_sleeps = last_round = 0;
#endif
    running = stop_requested = active_card = irq = 0;
    nvidia_worker_start();
    assert(!running && !starts && nvidia_worker_stop());
    active_card = 1;
    nvidia_worker_start();
    nvidia_worker_start();
    assert(starts == 1);
    if (which == EARLY || which == JOIN_TIMEOUT) {
        if (which == JOIN_TIMEOUT) {
            assert(!nvidia_worker_stop() && running && !closes && !releases);
            mode = EARLY;
        }
        assert(nvidia_worker_stop() && !events && !calls && wakes >= 2);
    } else if (which != NO_TASK) {
        run_task();
    }
    struct nvidia_progress out;
    nvidia_progress_read(&out);
    assert(!out.running && !running && !stats_lock && !active_card);
    int failed = which == BAD_SERVICE || which == BAD_COPY || which == NO_TASK || which == BAD_CLOSE;
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    failed |= which == BAD_MATH;
    assert(out.compute_issued == compute_issued && out.compute_retired == compute_retired);
    if (which == NORMAL) assert(math_only && copy_only && math_calls + borrowed_ticks == events);
    if (which == BAD_MATH) assert(math_calls == 2 && events == 2 && calls == 2 && !stops);
    if (which == BAD_COPY || which == BAD_SERVICE) assert(math_calls == 1);
#endif
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    failed |= which == BAD_TENSOR;
    assert(out.tensor_rounds == rounds);
    if (which == NORMAL) assert(rounds == 2 && tensor_calls == 6);
    if (which == STOP_BEFORE_LOAN) assert(stops == 1 && !tensor_calls && compute_retired == 1024);
    if (which == STOP_DURING_LOAN)
        assert(stops == 1 && rounds == 1 && tensor_calls == 3 && drain_sleeps == 1);
    if (which == BAD_TENSOR) assert(!stops && !rounds && tensor_calls == 2);
#endif
    assert(out.failed == failed);
    assert(out.retired == retired && out.issued == issued &&
           out.fences == retired * 5 && out.bursts == retired / 8);
    if (which == NORMAL) {
        assert(pending == 136 && idle >= 140 && calls == 271 && events > calls);
        assert(queued == 1 && reports >= 4 && stops == 1 && ticks > 900);
    }
    if (which == BAD_SERVICE) assert(events == 2 && calls == 1);
    if (which == BAD_COPY) assert(events == 2 && calls == 2);
    if (which == NO_TASK) assert(!events && !calls && entry);
    assert(nvidia_worker_stop() && closes == 1 && releases == 1 && wakes >= 1);
}
int main(void) {
    for (int i = NORMAL; i <= JOIN_TIMEOUT; i++) check(i);
}
"""
k = ROOT / "kernel"
for flags in ([], ["-DCONFIG_NVIDIA_COMPUTE_LIVE"],
              ["-DCONFIG_NVIDIA_COMPUTE_LIVE", "-DCONFIG_NVIDIA_TENSOR_TEST"]):
    run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
               "-DCONFIG_NVIDIA_GSP_TEST", "-DCONFIG_NVIDIA_PERSISTENT", *flags,
               *(f"-I{k / d}" for d in ("drivers", "arch/x86_64", "core", "sched")))
print("GB205 copy and compute cadence, tensor stage lending, drain, snapshots and failure paths passed")

# Independently track ownership of the Limine module. It has two lifetimes.
# CPU queue views end at shutdown. Pages exposed to DMA remain reserved.
MAPPING = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#define ARCH_H
void arch_get_module4(uint64_t *pa, uint64_t *bytes);
#include "nvidia/gsp.c"

static struct nv_gsp_queue queues[2];
static struct nv_gsp_boot *saved;
static pcie_device_t gpu;
static unsigned lookups, maps, unmaps, released, prepared, active, pin;
void printk(const char *fmt, ...) { (void)fmt; }
void arch_get_module4(uint64_t *pa, uint64_t *bytes) {
    *pa = 0x88000000; *bytes = NV_FIRMWARE_BYTES; lookups++;
}
void *kva_map_phys_pages(uint64_t pa, uint32_t n) {
    assert(pa == 0x88000000 && n == 16135 && maps == unmaps);
    maps++;
    return queues;
}
void kva_unmap_keep_frames(void *data, uint64_t n) {
    assert(data == queues && n == 16135 && maps == unmaps+1 && !active);
    unmaps++;
}
uint64_t pmm_unreserve_region(uint64_t base, uint64_t len) {
    assert(!pin && base == 0x88000000 && len == NV_FIRMWARE_BYTES && maps == unmaps);
    released++;
    return 16135;
}
int nv_firmware_parse(const void *ptr, uint64_t n, struct nv_firmware *fw) {
    assert(ptr == queues && n == NV_FIRMWARE_BYTES);
    memset(fw, 0, sizeof(*fw));
    return 1;
}
int gb205_preflight(uint64_t bar, struct nv_preflight *s) {
    assert(bar == gpu.bar[0]);
    s->vram_mib = 12227; return 1;
}
uint32_t pcie_read32(uint8_t bus,uint8_t dev,uint8_t fn,uint16_t off) {
    assert(!bus && !dev && !fn && off == 0x2c); return 0x89f21043;
}
uint8_t pcie_read8(uint8_t bus,uint8_t dev,uint8_t fn,uint16_t off) {
    assert(!bus && !dev && !fn && off == 8); return 0xa1;
}
int nv_gsp_prepare(struct nv_gsp_boot *b, const pcie_device_t *d, uint32_t sub,
                   uint8_t rev, void *module, uint64_t pa, const struct nv_firmware *fw) {
    assert(d == &gpu && sub == 0x89f21043 && rev == 0xa1 && module == queues);
    assert(pa == 0x88000000 && fw);
    b->commands = queues;
    b->status = queues+1;
    prepared++; return 1;
}
int nv_gsp_boot_test(const pcie_device_t *d, struct nv_gsp_boot *b) {
    assert(d == &gpu && b->vram_mib == 12227);
    saved = b;
    return pin;
}
int nv_gsp_native_active(void) { return active; }

int main(void) {
    nv_gsp_init(NULL, 0);
    nv_gsp_init(&gpu, 1);
    assert(maps == 2 && unmaps == 2 && released == 2 && prepared == 1 && !saved);
    pin = 1;
    nv_gsp_init(&gpu, 0); /* DMA began, then the device failed to start. */
    assert(unmaps == 3 && released == 2 && saved && !module_mapping);
    active = 1;
    nv_gsp_init(&gpu, 0);
    assert(unmaps == 3 && module_mapping == queues && prepared == 3);
    nv_gsp_init(&gpu, 0);
    assert(maps == 4 && lookups == 4 && prepared == 3);
    assert(saved->commands == queues && saved->status == queues+1 && saved->vram_mib == 12227);
    active = 0;
    nv_gsp_unmap_module();
    nv_gsp_unmap_module();
    assert(unmaps == 4 && released == 2 && !module_mapping);
}
"""
run_host_c(MAPPING, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
           "-DCONFIG_NVIDIA_GSP_TEST", "-DCONFIG_NVIDIA_PERSISTENT",
           *(f"-I{k / d}" for d in ("drivers", "arch/x86_64", "core", "mm")))
print("GB205 persistent CPU mapping and pinned DMA lifetime passed")
