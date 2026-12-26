/*
 * timer.c — ARM64 generic timer (virtual timer, PPI 27) + timekeeping.
 *
 * Every CPU receives a 100 Hz local preemption tick.  CPU 0 alone performs
 * global timekeeping, polling, and timer-waiter wakeups, matching x86's
 * BSP-PIT/local-LAPIC split.  Running global work from every PPI made the
 * clock advance N times too fast and raced single-producer pollers on SMP.
 */

#include "arch.h"
#include "printk.h"
#include "random.h"
#include "poll.h"
#include "../../sched/waitq.h"
#include "../../sched/sched.h"
#include <stdint.h>

#define TIMER_HZ 100

/* Timer register + PPI selection. On real Pi 5 (entered at EL2, dropped to
 * EL1) the VIRTUAL timer PPI (27) does not deliver — the scheduler tick never
 * fires and no task past the idle loop runs. Use the PHYSICAL timer (cntp,
 * PPI 30) there instead: boot_probe.S sets CNTHCTL_EL2.EL1PC{EN,TEN} so EL1
 * may access it and zeros CNTVOFF. QEMU virt / Limine keep the virtual timer,
 * which works at EL1 on that path. The PPI number is mirrored in gic_v2.c
 * (enable) and traps.c (dispatch) under the same guard. */
#ifdef AEGIS_BOOT_NATIVE
#define TMR_CTL_EL0   "cntp_ctl_el0"
#define TMR_CVAL_EL0  "cntp_cval_el0"
#define TMR_CT_EL0    "cntpct_el0"
#else
#define TMR_CTL_EL0   "cntv_ctl_el0"
#define TMR_CVAL_EL0  "cntv_cval_el0"
#define TMR_CT_EL0    "cntvct_el0"
#endif

static uint64_t s_freq;             /* CNTFRQ_EL0 */
static uint64_t s_tick_origin;     /* counter at BSP timer initialization */
static volatile uint64_t s_ticks;
static volatile int s_shutdown;

void gic_enable_ppi(uint32_t intid);
#ifdef AEGIS_BOOT_NATIVE
void pi5_fan_governor(void);   /* native/pi5_thermal.c — temp→fan-speed curve */
#endif

static inline uint64_t
timer_counter(void)
{
    uint64_t now;
    __asm__ volatile("isb\n\tmrs %0, " TMR_CT_EL0 : "=r"(now));
    return now;
}

/* Anchor the next compare to the original 100 Hz schedule. A late PPI
 * accounts for all elapsed ticks without replaying the missed IRQ work. */
static uint64_t
rearm(void)
{
    uint64_t now = timer_counter();
    uint64_t elapsed = now - s_tick_origin;
    /* Split off whole seconds before scaling. Round the next boundary up
     * so even a fractional counter period never fires a tick early. */
    uint64_t within_sec = elapsed % s_freq;
    uint64_t tick = within_sec * TIMER_HZ / s_freq;
    uint64_t next = ((tick + 1) * s_freq + TIMER_HZ - 1) / TIMER_HZ;
    uint64_t deadline = now - within_sec + next;
    __asm__ volatile("msr " TMR_CVAL_EL0 ", %0\n\tisb" : : "r"(deadline));
    return (elapsed / s_freq) * TIMER_HZ + tick;
}

void
timer_init(void)
{
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(s_freq));
    if (s_freq == 0)
        s_freq = 62500000;          /* QEMU default 62.5 MHz */

    s_tick_origin = timer_counter();
    rearm();
    __asm__ volatile("msr " TMR_CTL_EL0 ", %0" : : "r"(1UL));  /* enable, unmasked */
    /* The timer PPI is enabled per-core in gic_cpu_init. */
#ifdef AEGIS_BOOT_NATIVE
    printk("[PIT] OK: timer at 100 Hz (physical, PPI 30)\n");
#else
    printk("[PIT] OK: timer at 100 Hz (virtual, PPI 27)\n");
#endif
}

/* The BSP established the time base. Each AP programs its own compare. */
void
timer_ap_init(void)
{
    rearm();
    __asm__ volatile("msr " TMR_CTL_EL0 ", %0" : : "r"(1UL));
}

#ifdef AEGIS_BOOT_NATIVE
void native_watchdog_tick(void);   /* kernel/arch/arm64/main.c — petted watchdog */
#endif

/* timer_irq — INTID 27 handler (called from arm64_irq AFTER gic_eoi:
 * sched_tick may context-switch away and not return promptly). */
void
timer_irq(void)
{
    uint64_t ticks = rearm();
    uint32_t cpu = percpu_self()->cpu_id;
    if (cpu == 0) {
        s_ticks = ticks;
#ifdef AEGIS_BOOT_NATIVE
        native_watchdog_tick(); /* pet BCM2712 watchdog during its boot window */
        {
            static uint32_t s_fan_ticks = 0;
            if (++s_fan_ticks >= TIMER_HZ) {
                s_fan_ticks = 0;
                pi5_fan_governor();
            }
        }
#endif
        random_add_interrupt_entropy();
        poll_sources_run();
        waitq_wake_all(&g_timer_waitq);
    }
    if (s_shutdown)
        arch_debug_exit(0);  /* PSCI SYSTEM_OFF */
    sched_tick();
}

uint64_t
arch_get_ticks(void)
{
    return s_ticks;
}

void
arch_request_shutdown(void)
{
    s_shutdown = 1;
}

/* PSCI power control. value==1 => SYSTEM_RESET (reboot), else SYSTEM_OFF (power
 * off). Conduit differs: QEMU virt's PSCI is at EL2 (HVC); the real Pi 5's is at
 * EL3, reached via SMC — so the native build issues `smc` and shutdown/reboot
 * actually cut/cycle power instead of hanging in a WFI halt. */
void
arch_debug_exit(unsigned char value)
{
    uint64_t fn = (value == 1) ? 0x84000009UL   /* PSCI SYSTEM_RESET */
                               : 0x84000008UL;   /* PSCI SYSTEM_OFF   */
    register uint64_t x0 __asm__("x0") = fn;
#ifdef AEGIS_BOOT_NATIVE
    __asm__ volatile("smc #0" : "+r"(x0) : : "x1", "x2", "x3", "memory");
#else
    __asm__ volatile("hvc #0" : "+r"(x0) : : "x1", "x2", "x3", "memory");
#endif
    for (;;)
        arch_halt();
}

#ifdef AEGIS_BOOT_NATIVE
/* arch_native_reset — deliberate hard reboot of the real Pi 5.
 *
 * The BCM2712 PM watchdog is the *proven* reset path on this board (the whole
 * netboot dev-loop relies on it firing even a wedged CPU); the stock EL3 armstub
 * does not implement PSCI SYSTEM_RESET, so `smc` reboot just falls through to a
 * halt. Arm the watchdog with a tiny timeout (~10 ticks @ ~65 kHz ≈ 150 µs) and
 * set PM_RSTC WRCFG_FULL_RESET → the board resets almost immediately and re-runs
 * the firmware (→ TFTP netboot in dev). Register layout matches native_arm_
 * watchdog() in main.c: watchdog@7d200000 → CPU-phys 0x10_7d200000, password
 * 0x5a000000, PM_WDOG=+0x24, PM_RSTC=+0x1c. */
void
arch_native_reset(void)
{
    volatile uint8_t *pm = (volatile uint8_t *)arch_dmap(0x107d200000UL);
    *(volatile uint32_t *)(pm + 0x24) = 0x5a000000UL | 0x0000000aUL;   /* PM_WDOG ~10 ticks */
    uint32_t rstc = *(volatile uint32_t *)(pm + 0x1c);
    *(volatile uint32_t *)(pm + 0x1c) =
        0x5a000000UL | (rstc & 0xffffffcfUL) | 0x00000020UL;           /* WRCFG_FULL_RESET */
    for (;;)
        arch_halt();
}
#endif

/* TSC-equivalent: the generic timer IS the calibrated clock. */
void
arch_tsc_calibrate(uint64_t cycles_per_10ms)
{
    (void)cycles_per_10ms;
}

uint64_t
arch_tsc_hz(void)
{
    return s_freq;
}

/* Nanoseconds since counter start. Split off whole seconds as in rearm()
 * so rounding never accumulates. CNTFRQ_EL0 is 32 bits, so the remaining
 * count times 10^9 fits in 64 bits even at the maximum frequency. */
uint64_t
arch_clock_mono_ns(void)
{
    if (!s_freq)
        return s_ticks * (1000000000ULL / TIMER_HZ);
    uint64_t count = timer_counter();
    return (count / s_freq) * 1000000000ULL +
           (count % s_freq) * 1000000000ULL / s_freq;
}
