#!/usr/bin/env python3
"""Execute actual FIQ identity/source/frame/resume validation with counter mocks."""
from pathlib import Path
import subprocess
import tempfile
from apple_memory_handoff_test import ROOT, function

source = (ROOT / "kernel/arch/arm64/apple/kernel_runtime.c").read_text()
body = function(source, "apple_runtime_interrupt")
body = body.replace('__asm__ volatile("mrs %0, cntp_ctl_el0" : "=r"(ctl));', "ctl=observed_ctl;")
body = body.replace('__asm__ volatile("mrs %0, ttbr0_el1" : "=r"(root));', "root=observed_root;")
body = body.replace('__asm__ volatile("msr cntp_cval_el0, %0\\nisb" : : "r"(deadline) : "memory");',
                    "armed=deadline;")
assert "__asm__" not in body
prefix = r'''
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "kernel/arch/arm64/apple/kernel_runtime.h"
#define USER_ADDR_MAX 0x0000ffffffffffffULL
typedef struct { uint8_t *stack_base; uint64_t kernel_stack_top; int is_user,on_cpu; } aegis_task_t;
typedef struct { aegis_task_t task; uint32_t pid; uint64_t pml4_phys; } aegis_process_t;
static aegis_process_t proc;
static aegis_task_t idle_task,other,*current=&proc.task,*idle=&idle_task;
_Alignas(16) static uint8_t stack[16384];
static uint64_t deadline=90,armed,observed_ctl=5,observed_root=0x100000;
static unsigned scheduled,accounted,wrong_resume;
volatile struct apple_runtime_report apple_runtime_report;
#define apple_runtime_idle_begin ((char *)0x1000)
#define apple_runtime_idle_end ((char *)0x1100)
static void arch_disable_irq(void) {}
static aegis_task_t *sched_current(void) { return current; }
uint64_t apple_runtime_counter(void) { return 100; }
static _Noreturn void apple_suite_kernel_panic(const char *s) { assert(s); exit(77); }
static void arm64_timer_account_tick(void) { accounted++; }
static void apple_runtime_schedule(void) { scheduled++; if(wrong_resume) current=&other; }
'''
main = r'''
int main(int argc,char **argv) {
    assert(argc==2); const char *n=argv[1];
    apple_runtime_report.active=1; apple_runtime_report.frequency=100;
    proc.pid=2; proc.pml4_phys=observed_root;
    proc.task=(aegis_task_t){stack,(uintptr_t)stack+sizeof(stack),1,0};
    idle_task=(aegis_task_t){stack,(uintptr_t)stack+sizeof(stack),0,0};
    cpu_state_t *s=(cpu_state_t *)(stack+4096);
    s->spsr=0x380; s->elr=0x400100;
    if(!strcmp(n,"source")) observed_ctl=1;
    if(!strcmp(n,"inactive")) apple_runtime_report.active=0;
    if(!strcmp(n,"frame")) s=(cpu_state_t *)(uintptr_t)1;
    if(!strcmp(n,"cpu")) proc.task.on_cpu=1;
    if(!strcmp(n,"masked")) s->spsr|=0x40;
    if(!strcmp(n,"mode")) s->spsr|=5;
    if(!strcmp(n,"pid")) proc.pid=16;
    if(!strcmp(n,"root")) observed_root+=4096;
    if(!strcmp(n,"kernel-pc")) s->elr=UINT64_MAX;
    if(!strcmp(n,"resume")) wrong_resume=1;
    if(!strcmp(n,"budget")) apple_runtime_report.ticks=2000;
    if(!strcmp(n,"idle") || !strcmp(n,"bad-idle") || !strcmp(n,"foreign-kernel")) {
        current=idle; s->spsr=0x385; s->elr=0x1008;
        if(!strcmp(n,"bad-idle")) s->elr=0x1100;
        if(!strcmp(n,"foreign-kernel")) { other=idle_task; current=&other; }
    }
    apple_runtime_interrupt(s);
    assert(scheduled==1 && accounted==1 && armed==101);
    assert(apple_runtime_report.lateness==10 && apple_runtime_report.ticks==1);
    if(!strcmp(n,"idle")) assert(apple_runtime_report.idle_fiq==1);
    else assert(apple_runtime_report.user_fiq==1 &&
                apple_runtime_report.interrupted[2]==1 && apple_runtime_report.resumed[2]==1);
}
'''
cases = {name:77 for name in ("source","inactive","frame","cpu","masked","mode","pid",
                             "root","kernel-pc","resume","budget","bad-idle","foreign-kernel")}
cases.update({"user":0,"idle":0})
with tempfile.TemporaryDirectory(prefix="aegis-runtime-state-") as directory:
    path = Path(directory) / "check.c"
    binary = path.with_suffix("")
    path.write_text(prefix + body + main)
    subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-I", str(ROOT), str(path), "-o", str(binary)], check=True)
    for name, expected in cases.items():
        result = subprocess.run([str(binary), name], timeout=5)
        assert result.returncode == expected, (name,result.returncode,expected)
print(f"PASS: {len(cases)} actual runtime FIQ source/frame/identity/resume-state cases")
