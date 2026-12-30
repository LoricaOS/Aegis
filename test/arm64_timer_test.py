#!/usr/bin/env python3
"""Drive the ARM64 timer with controlled counter samples and delayed PPIs."""
import re

from c_source import ROOT, run_host_c

timer = (ROOT / "kernel/arch/arm64/timer.c").read_text()
# Omit platform headers and PSCI reset code, retaining the clock functions.
timer = (timer[timer.index("#define TIMER_HZ"):timer.index("void\narch_request_shutdown")]
         + timer[timer.index("void\narch_tsc_calibrate"):])

# Replace only system register accesses. Keep the clock math and IRQ path.
timer = re.sub(r'__asm__ volatile\("[^"]*mrs %0, " TMR_CT_EL0 : "=r"\((\w+)\)\);',
               r'\1 = counter;', timer)
timer = timer.replace('__asm__ volatile("mrs %0, cntfrq_el0" : "=r"(s_freq));',
                      's_freq = frequency;')
timer = re.sub(r'__asm__ volatile\("msr " TMR_CVAL_EL0 "[^"]*" : : "r"\((.*?)\)\);',
               r'compare_reg[fake_cpu.cpu_id] = \1;', timer)
timer = re.sub(r'__asm__ volatile\("msr " TMR_CTL_EL0 "[^"]*" : : "r"\((.*?)\)\);',
               r'control_reg[fake_cpu.cpu_id] = \1;', timer)

wall = (ROOT / "kernel/core/wall_clock.c").read_text()
wall = "\n".join(line for line in wall.splitlines() if not line.startswith("#include"))
code = r"""
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#define ARCH_H
static inline unsigned long arch_irq_save(void) { return 0; }
static inline void arch_irq_restore(unsigned long flags) { (void)flags; }
static inline void arch_pause(void) { assert(0); }
#include "spinlock.h"
static uint64_t counter, frequency, compare_reg[2], control_reg[2];
static struct { unsigned cpu_id; } fake_cpu;
static unsigned polls, wakeups, scheduled, entropy;
static int g_timer_waitq, g_realtime_waitq;
#define percpu_self() (&fake_cpu)
#define printk(...) ((void)0)
#define arch_debug_exit(value) assert(0)
#define random_add_interrupt_entropy() (entropy++)
#define poll_sources_run() (polls++)
#define sched_tick() (scheduled++)
static void waitq_wake_all(int *queue) {
    if (queue == &g_realtime_waitq) {
        g_realtime_waitq++;
        return;
    }
    assert(queue == &g_timer_waitq);
    wakeups++;
}
#ifdef AEGIS_BOOT_NATIVE
static unsigned watchdog, fan;
void native_watchdog_tick(void) { watchdog++; }
void pi5_fan_governor(void) { fan++; }
#endif
""" + timer + wall + r"""
int main(void)
{
#ifdef AEGIS_BOOT_NATIVE
    assert(!strcmp(TMR_CT_EL0, "cntpct_el0"));
    assert(!strcmp(TMR_CVAL_EL0, "cntp_cval_el0"));
    assert(!strcmp(TMR_CTL_EL0, "cntp_ctl_el0"));
#else
    assert(!strcmp(TMR_CT_EL0, "cntvct_el0"));
    assert(!strcmp(TMR_CVAL_EL0, "cntv_cval_el0"));
    assert(!strcmp(TMR_CTL_EL0, "cntv_ctl_el0"));
#endif
    uint64_t start = 9876543210ULL;
    frequency = 62500000;
    counter = start;
    timer_init();
    assert(control_reg[0] == 1 && control_reg[1] == 0);
    assert(arch_get_ticks() == 0 && compare_reg[0] == start + 625000);
    assert(arch_tsc_hz() == frequency && arch_clock_mono_ns() == start * 16);
    arch_clock_settime(1234, 999999990);
    assert(g_realtime_waitq == 1 && !wakeups);
    counter++;
    uint64_t sec = UINT64_MAX, nsec = UINT64_MAX;
    arch_clock_gettime(&sec, &nsec);
    assert(sec == 1235 && nsec == 6);
    assert(arch_clock_mono_ns() == (start + 1) * 16);
    counter = start + 3 * 625000 + 12345;
    timer_irq();
    assert(arch_get_ticks() == 3 && compare_reg[0] == start + 4 * 625000);
    assert(polls == 1 && wakeups == 1 && entropy == 1 && scheduled == 1);

    fake_cpu.cpu_id = 1;
    timer_ap_init();
    assert(control_reg[1] == 1 && compare_reg[1] == start + 4 * 625000);
    counter += 5 * 625000;
    timer_irq();
    assert(compare_reg[1] == start + 9 * 625000 && arch_get_ticks() == 3);
    assert(compare_reg[0] == start + 4 * 625000);
    assert(polls == 1 && wakeups == 1 && entropy == 1 && scheduled == 2);
#ifdef AEGIS_BOOT_NATIVE
    assert(watchdog == 1 && fan == 0);
#endif
    fake_cpu.cpu_id = 0;
    timer_irq();
    assert(arch_get_ticks() == 8 && compare_reg[0] == start + 9 * 625000);
    assert(polls == 2 && wakeups == 2 && entropy == 2 && scheduled == 3);
#ifdef AEGIS_BOOT_NATIVE
    /* The fan governor runs once per 100 delivered BSP interrupts. */
    for (unsigned delivered = 3; delivered <= 100; delivered++) {
        counter += 625000;
        timer_irq();
        assert(watchdog == delivered && fan == (delivered == 100));
    }
#endif

    /* Counter frequencies need not divide evenly into 100 Hz. */
    frequency = 10000003;
    counter = start;
    timer_init();
    assert(compare_reg[0] == start + 100001);
    counter = start + 100000;
    timer_irq();
    assert(arch_get_ticks() == 0 && compare_reg[0] == start + 100001);
    counter++;
    timer_irq();
    assert(arch_get_ticks() == 1 && compare_reg[0] == start + 200001);
    counter = start + frequency * 86400 * 365 + frequency - 1;
    timer_irq();
    assert(compare_reg[0] == counter + 1);
    assert(arch_get_ticks() == 365ULL * 86400 * 100 + 99);
    counter++;
    timer_irq();
    assert(compare_reg[0] == counter + 100001);
    assert(arch_get_ticks() == 365ULL * 86400 * 100 + 100);

    /* The monotonic clock counts from counter start. Ticks count from
     * timer_init, even past the 32-bit tick boundary and after late PPIs. */
    const uint64_t rates[] = {10000003, 54000000, UINT32_MAX};
    const uint64_t days[] = {1, 30, 365, 730};
    for (unsigned i = 0; i < sizeof(rates) / sizeof(*rates); i++) {
        frequency = rates[i];
        counter = start;
        timer_init();
        for (unsigned j = 0; j < sizeof(days) / sizeof(*days); j++) {
            uint64_t boundary = start + days[j] * 86400 * frequency;
            for (counter = boundary - 1; counter <= boundary + 1; counter++) {
                timer_irq();
                /* Host-only wide arithmetic gives independent references. */
                uint64_t ns = (__uint128_t)counter * 1000000000 / frequency;
                uint64_t ticks = (__uint128_t)(counter - start) * 100 / frequency;
                assert(arch_clock_mono_ns() == ns && arch_get_ticks() == ticks);
                assert(compare_reg[0] == start + ((ticks + 1) * (__uint128_t)frequency + 99) / 100);
            }
        }
    }

    frequency = 0;
    timer_init();
    assert(arch_tsc_hz() == 62500000 && compare_reg[0] == counter + 625000);
    assert(g_realtime_waitq == 1);
    puts("timer complete");
}
"""

for flags in ([], ["-DAEGIS_BOOT_NATIVE"]):
    output = run_host_c(code, "-O2", "-I", ROOT / "kernel/core",
                        "-I", ROOT / "kernel/arch/arm64", *flags)
    assert output == "timer complete\n", output

print("ARM64 virtual and physical timer deadlines, IRQ work and clocks: PASS")
