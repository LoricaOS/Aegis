/* The worker is the sole owner of firmware events and queue retirement after
 * early boot. Never poll for GPU work from an ISR, procfs or the compositor. */
#include "nvidia.h"
#include "gsp_live.h"
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
#include "gsp_math.h"
#endif
#include "gsp_native.h"
#include "arch.h"
#include "printk.h"
#include "wait_event.h"
#ifdef CONFIG_NVIDIA_INFERENCE
#include "gsp_projection.h"
#include "kva.h"
#include "../../include/aegis_errno.h"
#endif

static waitq_t control = WAITQ_INIT;
static int running, stop_requested;
static spinlock_t stats_lock = SPINLOCK_INIT;
static struct nvidia_progress stats;

#ifdef CONFIG_NVIDIA_INFERENCE
/* The caller owns the slot from acquire through copyout. If a signal or
 * deadline interrupts the caller, pending still prevents reuse until the
 * worker finishes. Neither user memory nor a task stack is loaned to it. */
static struct nv_projection *projection;
#define JOB_PAGES ((sizeof(*projection) + 4095u) / 4096u)
static spinlock_t slot_lock = SPINLOCK_INIT;
static int claimed, pending, succeeded;

/* The worker may shut down while the syscall is copying out. Keep both
 * the snapshot and the coherent readback mapping until the last owner
 * drops the slot. The firmware is halted independently of copyout. */
static void drop_slot(int worker)
{
    struct nv_projection *free_job = NULL;
    irqflags_t flags = spin_lock_irqsave(&slot_lock);
    if (worker) {
        /* A stop or service failure can precede the next dequeue. Never
         * report the previous job's success or leave this one queued. */
        if (__atomic_load_n(&pending, __ATOMIC_ACQUIRE)) {
            succeeded = 0;
            __atomic_store_n(&pending, 0, __ATOMIC_RELEASE);
        }
        __atomic_store_n(&running, 0, __ATOMIC_RELEASE);
    } else {
        claimed = 0;
    }
    int last = !claimed && !__atomic_load_n(&running, __ATOMIC_ACQUIRE);
    if (last) {
        free_job = projection;
        projection = NULL;
    }
    spin_unlock_irqrestore(&slot_lock, flags);
    if (last)
        nv_gsp_unmap_module();
    if (free_job)
        kva_free_pages(free_job, JOB_PAGES);
}

void nvidia_projection_release(void)
{
    drop_slot(0);
}

int nvidia_projection_acquire(struct nv_projection **out)
{
    int rc = 0;
    irqflags_t flags = spin_lock_irqsave(&slot_lock);
    if (!__atomic_load_n(&running, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&stop_requested, __ATOMIC_ACQUIRE))
        rc = -ENODEV;
    else if (claimed || __atomic_load_n(&pending, __ATOMIC_ACQUIRE))
        rc = -EAGAIN;
    else {
        claimed = 1;
        *out = projection;
    }
    spin_unlock_irqrestore(&slot_lock, flags);
    return rc;
}

int nvidia_projection_submit(void)
{
    /* Publish under the same lock that retires the worker's last job. */
    irqflags_t flags = spin_lock_irqsave(&slot_lock);
    if (!__atomic_load_n(&running, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&stop_requested, __ATOMIC_ACQUIRE)) {
        spin_unlock_irqrestore(&slot_lock, flags);
        return -ENODEV;
    }
    __atomic_store_n(&pending, 1, __ATOMIC_RELEASE);
    spin_unlock_irqrestore(&slot_lock, flags);
    waitq_wake_all(&control);
    uint64_t deadline = arch_get_ticks() + 1500;
    int rc;
    wait_event_timeout(&control, !__atomic_load_n(&pending, __ATOMIC_ACQUIRE) ||
                       !__atomic_load_n(&running, __ATOMIC_ACQUIRE), deadline, rc);
    if (rc != BLOCK_OK)
        return rc;
    if (__atomic_load_n(&pending, __ATOMIC_ACQUIRE) || !succeeded)
        return -EIO;
    return 0;
}
#endif

void nvidia_progress_read(struct nvidia_progress *out)
{
    irqflags_t flags = spin_lock_irqsave(&stats_lock);
    *out = stats;
    spin_unlock_irqrestore(&stats_lock, flags);
}

static void publish(struct nvidia_progress *s)
{
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    nv_gsp_math_counts(&s->compute_issued, &s->compute_retired);
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    s->tensor_rounds = nv_gsp_tensor_rounds();
#endif
#endif
    irqflags_t flags = spin_lock_irqsave(&stats_lock);
    stats = *s;
    spin_unlock_irqrestore(&stats_lock, flags);
}

static void finish(int failed)
{
#ifdef CONFIG_NVIDIA_INFERENCE
    /* A fault can start teardown without an explicit stop request. */
    __atomic_store_n(&stop_requested, 1, __ATOMIC_RELEASE);
#endif
    if (!nv_gsp_shutdown())
        failed = 1;
#ifndef CONFIG_NVIDIA_INFERENCE
    nv_gsp_unmap_module();
#endif
    struct nvidia_progress s = { .failed = failed };
    nv_gsp_live_counts(&s.issued, &s.retired, &s.fences, &s.bursts);
    publish(&s);
#ifdef CONFIG_NVIDIA_INFERENCE
    drop_slot(1);
#else
    __atomic_store_n(&running, 0, __ATOMIC_RELEASE);
#endif
    waitq_wake_all(&control);
}

static void service(void)
{
    arch_enable_irq();
    struct nvidia_progress s = { .running = 1 };
#ifdef CONFIG_NVIDIA_INFERENCE
    printk("[NV-GSP] inference ready\n");
    while (!__atomic_load_n(&stop_requested, __ATOMIC_ACQUIRE)) {
        if (!nv_gsp_service()) {
            s.failed = 1;
            break;
        }
        if (__atomic_load_n(&pending, __ATOMIC_ACQUIRE)) {
            succeeded = nv_gsp_live_project(projection);
            s.failed = !succeeded;
            __atomic_store_n(&pending, 0, __ATOMIC_RELEASE);
            waitq_wake_all(&control);
            if (s.failed)
                break;
            nv_gsp_live_counts(&s.issued, &s.retired, &s.fences, &s.bursts);
        }
        publish(&s);
        arch_disable_irq();
        uint64_t deadline = arch_get_ticks() + 5;
        int rc;
        wait_event_timeout(&control, __atomic_load_n(&pending, __ATOMIC_ACQUIRE) ||
                           __atomic_load_n(&stop_requested, __ATOMIC_ACQUIRE), deadline, rc);
        arch_enable_irq();
        (void)rc;
    }
#else
    uint64_t start = arch_clock_mono_ns(), report = 0, next = 0;
    int first = 1, lending = 0;
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    uint64_t next_tensor = 0;
#endif
    /* Complete a borrowed-stage round before shutdown. No new round is
     * started after a stop request. Each phase has its own fence timeout. */
    while (lending || !__atomic_load_n(&stop_requested, __ATOMIC_ACQUIRE)) {
        if (!nv_gsp_service()) {
            s.failed = 1;
            break;
        }
        uint64_t now = arch_clock_mono_ns();
        if (!lending && now >= next) {
            int done = nv_gsp_live_step();
            nv_gsp_live_counts(&s.issued, &s.retired, &s.fences, &s.bursts);
            if (done < 0) {
                s.failed = 1;
                break;
            }
            if (first) {
                printk("[NV-GSP] live queued issued=%lu retired=%lu fences=%lu\n",
                       (unsigned long)s.issued, (unsigned long)s.retired, (unsigned long)s.fences);
                first = 0;
            }
            if (done) {
                if (now >= report || s.bursts == 64 || s.bursts == 128) {
                    printk("[NV-GSP] live verified ms=%lu bursts=%lu issued=%lu retired=%lu fences=%lu bytes=%lu\n",
                           (unsigned long)((now - start) / 1000000), (unsigned long)s.bursts,
                           (unsigned long)s.issued, (unsigned long)s.retired, (unsigned long)s.fences,
                           (unsigned long)s.bursts * NV_GSP_LIVE_BYTES);
                    report = now + 5000000000ULL;
                }
                /* Exercise two complete ring wraps, then check one burst
                 * per second while continuing to service GSP between jobs. */
                if (s.bursts >= 128)
                    next = now + 1000000000ULL;
            }
        }
        int idle = next > now;
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
        int math = lending ? 0 : nv_gsp_math_step(now, start);
        if (math < 0) {
            s.failed = 1;
            break;
        }
        idle = idle && math;
#ifdef CONFIG_NVIDIA_TENSOR_TEST
        if (lending || (idle && now >= next_tensor &&
                        !__atomic_load_n(&stop_requested, __ATOMIC_ACQUIRE))) {
            lending = nv_gsp_live_tensor_step();
            if (lending < 0) {
                s.failed = 1;
                break;
            }
            if (!lending)
                next_tensor = now + 5000000000ull;
            idle = 0;
        }
#endif
#endif
        publish(&s);
        /* 100 Hz scheduler clock. Sleep even with pending completions.
         * Context switches via sched_block require the usual IRQ-off entry. */
        arch_disable_irq();
        uint64_t deadline = arch_get_ticks() + (idle ? 5 : 1);
        int rc;
        /* A stop can end this wait only once the tensor stage is back. */
        wait_event_timeout(&control, !lending && __atomic_load_n(&stop_requested, __ATOMIC_ACQUIRE),
                           deadline, rc);
        arch_enable_irq();
        (void)rc;
    }
#endif
    printk("[NV-GSP] live %s\n", s.failed ? "service failed" : "stop requested");
    finish(s.failed);
    arch_disable_irq();
    sched_exit();
    __builtin_unreachable();
}

void nvidia_worker_start(void)
{
    if (!nv_gsp_native_active() || __atomic_load_n(&running, __ATOMIC_ACQUIRE))
        return;
#ifdef CONFIG_NVIDIA_INFERENCE
    /* A 512-row embedding and rotation snapshot is larger than 3 MiB.
     * Only the inference worker needs this space, outside the boot image. */
    irqflags_t flags = spin_lock_irqsave(&slot_lock);
    int held = projection != NULL;
    spin_unlock_irqrestore(&slot_lock, flags);
    if (held)
        return;
    projection = kva_alloc_pages(JOB_PAGES);
    if (!projection) {
        printk("[NV-GSP] inference staging allocation failed\n");
        finish(1);
        return;
    }
    __builtin_memset(projection, 0, sizeof(*projection));
    __atomic_store_n(&stop_requested, 0, __ATOMIC_RELEASE);
#endif
    __atomic_store_n(&running, 1, __ATOMIC_RELEASE);
    if (!sched_spawn(service)) {
        printk("[NV-GSP] worker allocation failed\n");
        finish(1);
    }
}

int nvidia_worker_stop(void)
{
    if (!__atomic_load_n(&running, __ATOMIC_ACQUIRE))
        return 1;
    __atomic_store_n(&stop_requested, 1, __ATOMIC_RELEASE);
    waitq_wake_all(&control);
    /* Leave the worker in sole control even if the power request is
     * interrupted. A later request can join the same drain. */
    uint64_t deadline = arch_get_ticks() + 4500;
    int rc;
    wait_event_timeout(&control, !__atomic_load_n(&running, __ATOMIC_ACQUIRE),
                       deadline, rc);
    if (rc != BLOCK_OK)
        printk("[NV-GSP] worker stop incomplete\n");
    return rc == BLOCK_OK;
}
