#!/usr/bin/env python3
"""Drive the ARM64 timer with controlled counter samples and delayed PPIs."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
timer = (ROOT / "kernel/arch/arm64/timer.c").read_text()
timer = timer[timer.index("#define TIMER_HZ"):timer.index("void\narch_request_shutdown")]

# Replace only system register accesses. Keep the clock math and IRQ path.
timer = re.sub(r'__asm__ volatile\("[^"]*mrs %0, " TMR_CT_EL0 : "=r"\((\w+)\)\);',
               r'\1 = counter;', timer)
timer = timer.replace('__asm__ volatile("mrs %0, cntfrq_el0" : "=r"(s_freq));',
                      's_freq = frequency;')
timer = re.sub(r'__asm__ volatile\("msr " TMR_CVAL_EL0 "[^"]*" : : "r"\((.*?)\)\);',
               r'compare_reg[fake_cpu.cpu_id] = \1;', timer)
timer = re.sub(r'__asm__ volatile\("msr " TMR_CTL_EL0 .*?;', '(void)0;', timer)

code = r"""
#include <assert.h>
#include <stdint.h>
static uint64_t counter, frequency, compare_reg[2];
static struct { unsigned cpu_id; } fake_cpu;
static unsigned polls, wakeups, scheduled;
#define percpu_self() (&fake_cpu)
#define printk(...) ((void)0)
#define arch_debug_exit(value) assert(0)
#define random_add_interrupt_entropy() ((void)0)
#define poll_sources_run() (polls++)
#define waitq_wake_all(queue) (wakeups++)
#define sched_tick() (scheduled++)
""" + timer + r"""
int main(void)
{
    uint64_t start = 9876543210ULL;
    frequency = 62500000;
    counter = start;
    timer_init();
    assert(arch_get_ticks() == 0 && compare_reg[0] == start + 625000);
    counter += 3 * 625000 + 12345;
    timer_irq();
    assert(arch_get_ticks() == 3 && compare_reg[0] == start + 4 * 625000);
    assert(polls == 1 && wakeups == 1 && scheduled == 1);

    fake_cpu.cpu_id = 1;
    timer_ap_init();
    counter += 5 * 625000;
    timer_irq();
    assert(compare_reg[1] > counter && arch_get_ticks() == 3);
    assert(polls == 1 && wakeups == 1 && scheduled == 2);
    fake_cpu.cpu_id = 0;
    timer_irq();
    assert(arch_get_ticks() == 8 && compare_reg[0] == start + 9 * 625000);
    assert(polls == 2 && wakeups == 2 && scheduled == 3);

    /* Counter frequencies need not divide evenly into 100 Hz. */
    frequency = 10000003;
    counter = start;
    timer_init();
    assert(compare_reg[0] == start + 100001);
    counter += frequency * 86400 * 365 + frequency - 1;
    timer_irq();
    assert(compare_reg[0] == counter + 1);
    assert(arch_get_ticks() == 365ULL * 86400 * 100 + 99);
    counter++;
    timer_irq();
    assert(compare_reg[0] == counter + 100001);
    assert(arch_get_ticks() == 365ULL * 86400 * 100 + 100);
}
"""

with tempfile.TemporaryDirectory(prefix="aegis-arm64-timer-") as tmp:
    binary = Path(tmp) / "timer"
    subprocess.run([os.environ.get("HOSTCC", "cc"), "-std=c11", "-O2", "-x", "c",
                    "-", "-o", str(binary)], input=code, text=True, check=True)
    subprocess.run([str(binary)], check=True, timeout=10)

print("ARM64 delayed interrupts, per-CPU rearm and tick phase: PASS")
