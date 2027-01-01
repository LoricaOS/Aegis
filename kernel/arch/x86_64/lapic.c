/*
 * lapic.c — Local APIC driver for x86-64
 *
 * Maps the LAPIC MMIO page (typically 0xFEE00000) into kernel VA and provides
 * EOI, IPI, and ID accessors. BSP calls lapic_init(); APs call lapic_init_ap()
 * which reuses the BSP's MMIO mapping (same physical address, per-CPU register
 * file selected by hardware).
 */

#include "lapic.h"
#include "arch.h"
#include "sched.h"
#include "vmm.h"
#include "kva.h"
#include "printk.h"
#include "hyperv.h"
#include "pit.h"
#include "acpi.h"    /* g_ioapic_addr — 0 when no I/O APIC (ACPI-less microVM) */

#include <stdint.h>

/* IA32_APIC_BASE MSR */
#define MSR_APIC_BASE       0x1B

/* LAPIC register offsets (byte offsets from base) */
#define LAPIC_ID            0x020
#define LAPIC_TPR           0x080
#define LAPIC_EOI           0x0B0
#define LAPIC_SVR           0x0F0
#define LAPIC_ICR_LOW       0x300
#define LAPIC_ICR_HIGH      0x310
#define LAPIC_TIMER_LVT     0x320
#define LAPIC_TIMER_ICR     0x380
#define LAPIC_TIMER_CCR     0x390
#define LAPIC_TIMER_DCR     0x3E0

/* SVR bits */
#define SVR_ENABLE          (1u << 8)
#define SVR_SPURIOUS_VEC    0xFF

/* ICR bits */
#define ICR_DELIVERY_STATUS (1u << 12)
#define ICR_SHORTHAND_SHIFT 18

static volatile uint32_t *s_lapic_base;   /* kernel VA of LAPIC MMIO page */
static int                s_active;       /* 1 after successful init       */
uint8_t g_bsp_apic_id;

/* --------------------------------------------------------------------------
 * MMIO helpers — all accesses are 32-bit aligned register reads/writes.
 * -------------------------------------------------------------------------- */

static inline uint32_t
lapic_read(uint32_t offset)
{
    return s_lapic_base[offset / 4];
}

static inline void
lapic_write(uint32_t offset, uint32_t val)
{
    s_lapic_base[offset / 4] = val;
}

/* --------------------------------------------------------------------------
 * MSR helpers
 * -------------------------------------------------------------------------- */

static inline uint64_t
rdmsr(uint32_t msr)
{
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | lo;
}

/* --------------------------------------------------------------------------
 * Internal: configure SVR + TPR (shared between BSP and AP init)
 * -------------------------------------------------------------------------- */

static void
lapic_configure(void)
{
    /* Enable LAPIC via SVR: set enable bit + spurious vector 0xFF */
    lapic_write(LAPIC_SVR, SVR_ENABLE | SVR_SPURIOUS_VEC);

    /* Clear task priority — accept all interrupts */
    lapic_write(LAPIC_TPR, 0);
}

/* --------------------------------------------------------------------------
 * Public API
 * -------------------------------------------------------------------------- */

static uint64_t sample_start;

/*
 * lapic_init — BSP initialization.
 *
 * Reads IA32_APIC_BASE MSR to find the LAPIC physical address, maps one
 * 4KB MMIO page into kernel VA (uncached), and configures SVR + TPR.
 */
void
lapic_init(void)
{
    /* Record the BSP even when firmware doesn't provide ACPI tables. */
    uint32_t eax, ebx, ecx, edx;
    __asm__ volatile("cpuid"
                     : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                     : "a"(1));
    g_bsp_apic_id = (uint8_t)(ebx >> 24);

    uint64_t msr_val  = rdmsr(MSR_APIC_BASE);
    uint64_t phys     = msr_val & 0xFFFFF000ULL;  /* bits [35:12] */

    /* Allocate a kernel VA page, then remap it to the LAPIC MMIO address.
     * Pattern: kva gives us a PMM-backed page; we unmap that backing and
     * remap to the device physical address with uncacheable flags. */
    void *va = kva_map_mmio(phys, 1);
    if (!va) {
        printk("[LAPIC] FAIL: kva_alloc_pages returned NULL\n");
        return;
    }
    s_lapic_base = (volatile uint32_t *)va;

    lapic_configure();

    s_active = 1;

    /* PIT channel 0 remains the scheduler reference. Run channel 2 and a
     * masked LAPIC countdown in parallel with the rest of BSP discovery.
     * Hyper-V Gen 2 has no PIT and uses its partition counter below. */
    if (!hyperv_present()) {
        lapic_write(LAPIC_TIMER_DCR, 0x03);
        lapic_write(LAPIC_TIMER_LVT, 0x00010030);
        outb(0x61, (inb(0x61) & 0xFD) | 0x01);
        outb(0x43, 0xB0);              /* channel 2, mode 0, binary */
        outb(0x42, 0xFF);
        outb(0x42, 0xFF);              /* 65535 ticks, about 55 ms */
        sample_start = arch_get_cycles();
        lapic_write(LAPIC_TIMER_ICR, 0xFFFFFFFF);
    }
    printk("[LAPIC] OK: id=%u base=0x%lx\n",
           (unsigned)lapic_id(), phys);
}

/*
 * lapic_init_ap — AP initialization.
 *
 * Reuses the BSP's MMIO mapping (the LAPIC physical address is the same for
 * all cores; hardware selects the per-CPU register file internally).
 * Configures SVR + TPR for this AP.
 */
void
lapic_init_ap(void)
{
    lapic_configure();
}

/*
 * lapic_id — return this CPU's LAPIC ID (bits [31:24] of the ID register).
 */
uint8_t
lapic_id(void)
{
    return (uint8_t)(lapic_read(LAPIC_ID) >> 24);
}

/*
 * lapic_eoi — signal end-of-interrupt to the local APIC.
 */
void
lapic_eoi(void)
{
    lapic_write(LAPIC_EOI, 0);
}

/*
 * lapic_send_ipi — send a fixed IPI to a specific APIC ID.
 *
 * Waits for the ICR delivery-status bit to clear before writing.
 */
void
lapic_send_ipi(uint8_t dest_apic_id, uint8_t vector)
{
    /* Wait for previous IPI to complete */
    while (lapic_read(LAPIC_ICR_LOW) & ICR_DELIVERY_STATUS)
        arch_pause();

    /* Set destination in ICR_HIGH bits [31:24] */
    lapic_write(LAPIC_ICR_HIGH, (uint32_t)dest_apic_id << 24);

    /* Fire: fixed delivery, edge, assert, physical destination */
    lapic_write(LAPIC_ICR_LOW, (uint32_t)vector);
}

/* An idle task waits in STI/HLT. Wake it for newly queued work without
 * waiting on the ICR under sched_lock. A missed hint costs at most the
 * next scheduling tick. Mask local interrupts across both halves of ICR. */
void
arch_wake_idle_cpu(unsigned cpu)
{
    if (!s_active || !g_ap_sched_enabled || !sched_is_ready() ||
        cpu >= MAX_CPUS || !g_ap_online[cpu])
        return;

    percpu_t *to = &g_percpu[cpu];
    uint8_t dest = cpu ? to->lapic_id : g_bsp_apic_id;
    if (dest == 0xff || !to->idle_task || to->current_task != to->idle_task)
        return; /* 0xff is xAPIC physical broadcast */

    unsigned long flags = arch_irq_save();
    if (cpu != percpu_self()->cpu_id &&
        !(lapic_read(LAPIC_ICR_LOW) & ICR_DELIVERY_STATUS)) {
        lapic_write(LAPIC_ICR_HIGH, (uint32_t)dest << 24);
        lapic_write(LAPIC_ICR_LOW, LAPIC_IDLE_WAKE_VECTOR);
    }
    arch_irq_restore(flags);
}

static void
lapic_startup_write(uint8_t dest_apic_id, uint32_t command)
{
    while (lapic_read(LAPIC_ICR_LOW) & ICR_DELIVERY_STATUS)
        arch_pause();
    lapic_write(LAPIC_ICR_HIGH, (uint32_t)dest_apic_id << 24);
    lapic_write(LAPIC_ICR_LOW, command);
}

static void
lapic_startup_delay_us(uint32_t us)
{
    uint64_t hz = arch_tsc_hz();
    /* The BSP calibrated the invariant TSC before SMP startup.  The fallback
     * assumes a deliberately high 10 GHz so an uncalibrated machine waits
     * longer, never shorter, than the architectural minimum. */
    uint64_t cycles = hz ? (hz / 1000000ULL) * us : 10000ULL * us;
    uint64_t start = arch_get_cycles();
    while (arch_get_cycles() - start < cycles)
        arch_pause();
}

/* Reset and start one AP using the architectural INIT-SIPI-SIPI sequence.
 * Real APICs require level-triggered INIT assert/deassert; the former
 * edge-triggered shortcut happened to work under QEMU/KVM but left most
 * bare-metal APs offline. */
void
lapic_start_ap(uint8_t dest_apic_id, uint8_t vector)
{
    lapic_startup_write(dest_apic_id, 0x0000C500); /* INIT, level, assert */
    lapic_startup_delay_us(10000);
    lapic_startup_write(dest_apic_id, 0x00008500); /* INIT, level, deassert */

    lapic_startup_write(dest_apic_id, 0x00004600 | vector);
    lapic_startup_delay_us(300);
    lapic_startup_write(dest_apic_id, 0x00004600 | vector);
}

/*
 * lapic_send_ipi_all_excl_self — broadcast IPI to all CPUs except this one.
 *
 * Uses shorthand 11b (all-excluding-self) in ICR_LOW bits [19:18].
 */
void
lapic_send_ipi_all_excl_self(uint8_t vector)
{
    while (lapic_read(LAPIC_ICR_LOW) & ICR_DELIVERY_STATUS)
        arch_pause();

    /* Shorthand = 11 (all excluding self), no destination needed */
    lapic_write(LAPIC_ICR_LOW,
                (uint32_t)vector | (3u << ICR_SHORTHAND_SHIFT));
}

/*
 * lapic_active — return 1 if LAPIC has been initialized, 0 otherwise.
 */
int
lapic_active(void)
{
    return s_active;
}

/* --------------------------------------------------------------------------
 * LAPIC Timer — calibrated via PIT channel 2, configured for periodic mode.
 *
 * Vector 0x30 (avoids conflict with PIT on 0x20).
 * The BSP samples a masked countdown during device discovery. Each CPU
 * arms its own periodic timer at the measured rate (~100 Hz). APs do it
 * before setting g_ap_online and the BSP just before sched_start.
 * This timer is the ONLY sched_tick source
 * per CPU: the PIT (vector 0x20, BSP) does timekeeping + polling only.
 * -------------------------------------------------------------------------- */

/* BSP-measured LAPIC-timer period (ticks per ~10ms scheduler tick) + TSC. The
 * LAPIC timer and TSC run at the same frequency on every core, so this is
 * measured ONCE (on the BSP, before the APs are woken) and every other core
 * inherits it. Re-measuring per-AP was the dominant SMP bring-up cost: the
 * measurement is a ~10ms PIT-channel-2 spin, and because PIT ch2 is a single
 * shared resource the APs serialized through it (~10ms × (ncpu-1)). This
 * matches how Linux shares one calibrated lapic_timer_period across all CPUs. */
static uint32_t s_lapic_timer_ticks;
static int      s_lapic_timer_calibrated;

/* Latch the 8254 count before reading its halves. OUT stays high after
 * terminal count in mode 0. Reject an expired sample even if the counter
 * wrapped back to a plausible value. On slow boots (or a missing latch)
 * fall back to the standalone one-shot below. */
static int
lapic_finish_sample(void)
{
    if (!sample_start) return 0;
    for (unsigned tries = 0; tries < 100000; tries++) {
        outb(0x43, 0x80);              /* latch counter 2 */
        uint64_t cycles = arch_get_cycles() - sample_start;
        uint32_t ticks = UINT32_MAX - lapic_read(LAPIC_TIMER_CCR);
        uint32_t count = inb(0x42);
        count |= (uint32_t)inb(0x42) << 8;
        if ((inb(0x61) & 0x21) != 1 || !count || ticks == UINT32_MAX)
            return 0;
        uint32_t pit = 65535u - count;
        if (pit < 11932u) {
            arch_pause();             /* always measure at least 10 ms */
            continue;
        }
        /* Convert the shared interval into ticks per 10 ms. Limit the
         * input before scaling and retain the clock's 0.1–100 GHz gate. */
        if (cycles > 10000000000ULL) return 0;
        uint64_t divisor = pit * 100u;
        uint64_t tsc = (cycles * 1193182u + divisor / 2) / divisor;
        uint64_t apic = (ticks * 1193182ULL + divisor / 2) / divisor;
        if (tsc < 1000000 || tsc > 1000000000 || !apic || apic > UINT32_MAX)
            return 0;
        arch_tsc_calibrate(tsc);
        s_lapic_timer_ticks = (uint32_t)apic;
        s_lapic_timer_calibrated = 1;
        return 1;
    }
    return 0;
}

/* Finish the BSP sample or measure a fresh 10 ms window. Later callers
 * reuse the period. Only lapic_timer_init enables preemption. */
void
lapic_timer_calibrate(void)
{
    if (!s_active || s_lapic_timer_calibrated)
        return;

    if (lapic_finish_sample())
        return;

    lapic_write(LAPIC_TIMER_DCR, 0x03);        /* divide by 16 */
    lapic_write(LAPIC_TIMER_LVT, 0x00010030);  /* masked, vector 0x30 */

    /* Measure how many LAPIC ticks elapse in a known ~10ms window.  The 8254
     * PIT is the reference on real hardware / QEMU, but Hyper-V Gen 2 VMs do
     * not emulate it at all (PIT is Gen 1 only) — calibrating against it there
     * yields garbage (elapsed≈21 → a multi-kHz runaway timer).  On Hyper-V we
     * time the window with the partition reference counter (100ns units). */
    uint32_t elapsed;
    uint64_t tsc_c0 = arch_get_cycles();   /* TSC over the same 10 ms window → calibrate */
    if (hyperv_present()) {
        lapic_write(LAPIC_TIMER_ICR, 0xFFFFFFFF);
        uint64_t t0 = hyperv_ref_time();
        while (hyperv_ref_time() - t0 < 100000ull)   /* 100000 * 100ns = 10ms */
            arch_pause();
        elapsed = 0xFFFFFFFF - lapic_read(LAPIC_TIMER_CCR);
    } else {
        /* PIT channel 2 one-shot for ~10ms (11932 ticks at 1.193182 MHz).
         * Port 0x61 bit 0 = gate, bit 1 = speaker (keep off).
         * Port 0x43 = 0xB0: channel 2, lo/hi, mode 0 (one-shot), binary.
         * Port 0x61 bit 5 = output of channel 2 (goes high when count expires). */
        outb(0x61, (inb(0x61) & 0xFD) | 0x01);   /* gate on, speaker off */
        outb(0x43, 0xB0);                          /* ch2 mode 0 */
        outb(0x42, 0x9C);                          /* 11932 low byte */
        outb(0x42, 0x2E);                          /* 11932 high byte */

        lapic_write(LAPIC_TIMER_ICR, 0xFFFFFFFF);  /* start countdown from max */

        while (!(inb(0x61) & 0x20))                /* spin until ch2 output high */
            arch_pause();

        elapsed = 0xFFFFFFFF - lapic_read(LAPIC_TIMER_CCR);
    }

    /* Use the same 10 ms sample for the monotonic clock. Calibration
     * falls back to interrupt ticks if the measured rate is implausible. */
    arch_tsc_calibrate(arch_get_cycles() - tsc_c0);

    s_lapic_timer_ticks = elapsed;
    s_lapic_timer_calibrated = 1;
}

/*
 * lapic_timer_init — program THIS core's LAPIC timer for periodic preemption.
 * The period is inherited from the one-time BSP calibration (lapic_timer_calibrate),
 * so an AP does zero measurement here — it just points its own LAPIC at the
 * shared period. Only the LAPIC register writes are per-core.
 */
void
lapic_timer_init(void)
{
    if (!s_active)
        return;

    /* Ensure the shared period exists. On the BSP's first call (if it never ran
     * the early calibrate) this measures; on every AP it is already set and this
     * returns immediately — no 10ms spin, no PIT-ch2 serialization. */
    lapic_timer_calibrate();

    lapic_write(LAPIC_TIMER_DCR, 0x03);                /* divide by 16 */
    lapic_write(LAPIC_TIMER_LVT, 0x00010030);          /* mask while reconfiguring */
    lapic_write(LAPIC_TIMER_LVT, (1u << 17) | 0x30);   /* periodic, vector 0x30, unmasked */
    lapic_write(LAPIC_TIMER_ICR, s_lapic_timer_ticks);
    if (hyperv_present())   /* Hyper-V-only: confirms the ref-counter calibration */
        printk("[LAPIC] OK: timer calibrated via HV ref counter (icr=%u)\n",
               (unsigned)s_lapic_timer_ticks);
}

/*
 * lapic_timer_handler — called from isr_dispatch on vector 0x30.
 *
 * Drives the scheduler tick. EOI is sent by the generic IRQ path in
 * isr_dispatch (EOI-before-handler pattern, safe for edge-triggered LAPIC
 * timer in periodic mode).
 */
void
lapic_timer_handler(void)
{
    sched_tick();
    /* When the 8254 PIT does not deliver a periodic IRQ, the LAPIC timer is
     * also the device-poll + timekeeping source (it drives timer_bsp_tick, which
     * advances the tick counter nanosleep waits on). Two cases: Hyper-V Gen 2
     * has no PIT at all, and an ACPI-less microVM (Firecracker / QEMU microvm)
     * has no I/O APIC to route IRQ0 — detected by g_ioapic_addr == 0. Run it on
     * the BSP only (the pollers are single-producer); AP timers do preemption
     * only. On real hardware / QEMU-pc the PIT does this, the I/O APIC is
     * present, and hyperv_present() is false, so neither condition fires. */
    if ((hyperv_present() || g_ioapic_addr == 0) && lapic_id() == g_bsp_apic_id)
        timer_bsp_tick();
}
