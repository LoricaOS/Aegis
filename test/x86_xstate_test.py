#!/usr/bin/env python3
"""Exercise x86 XSAVE negotiation and signal roundtrips on any build host.

The guest test in fp_context.h drives the real instructions. Stub only
hardware access and user copies here so the frame code also runs on ARM.
"""
from c_source import ROOT, function, kernel_function, run_host_c

arch = (ROOT / "kernel/arch/x86_64/arch_smap.c").read_text()
sched = (ROOT / "kernel/sched/sched.h").read_text()
program = r"""
#include <assert.h>
#include <setjmp.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#undef __aarch64__
#ifndef __x86_64__
#define __x86_64__ 1
#endif
#include "kernel/signal/signal.h"
#include "kernel/arch/x86_64/idt.h"

struct xstate_cpuid { uint32_t eax, ebx, ecx, edx; };
static struct xstate_cpuid cpuid[14][8];
static struct xstate_cpuid xstate_cpuid(unsigned leaf, unsigned subleaf) {
    return cpuid[leaf][subleaf];
}
#define MAX_CPUS 3
typedef struct { unsigned cpu_id, xsave_mask; } percpu_t;
static percpu_t g_percpu[MAX_CPUS];
static int g_ap_online[MAX_CPUS] = {1,1,0}, g_ap_sched_enabled = 1;
static unsigned current, enabled;
#define percpu_self() (&g_percpu[current])
#define printk(...) ((void)0)
uint8_t g_xsave_mask;
static void xstate_enable(uint8_t mask) { enabled = mask; }
"""
program += function(arch, "xstate_probe")
program += function(arch, "arch_xstate_activate").replace(
    'for (;;) __asm__ volatile("sti; hlt; cli" ::: "memory");', 'assert(0);')
program += r"""
static void check_cpu(void) {
    uint32_t avx = (1u << 26) | (1u << 28);
    cpuid[0][0].eax = 13;
    cpuid[13][0].eax = 0xe7;
    cpuid[13][2] = (struct xstate_cpuid){256, 576, 0, 0};
    cpuid[13][5] = (struct xstate_cpuid){64, 1088, 0, 0};
    cpuid[13][6] = (struct xstate_cpuid){512, 1152, 0, 0};
    cpuid[13][7] = (struct xstate_cpuid){1024, 1664, 0, 0};
    assert(xstate_probe(0, 0) == 0);
    assert(xstate_probe(avx, 0) == 7);
    cpuid[7][0].ebx = 1u << 16;
    assert(xstate_probe(avx, 0) == 0xe7);
    assert(xstate_probe(avx, 1) == 0xe7);
    for (unsigned i = 5; i <= 7; i++) {
        cpuid[13][0].eax ^= 1u << i;
        assert(xstate_probe(avx, 1) == 7);
        cpuid[13][0].eax ^= 1u << i;
    }
    /* Detect overflow on the BSP itself and mismatched layouts on APs. */
    cpuid[13][7].ebx = 1665;
    assert(xstate_probe(avx, 0) == 7);
    cpuid[13][7].ebx = 1664;
    cpuid[13][5].ebx = 832;
    assert(xstate_probe(avx, 1) == 7);
    assert(xstate_probe(avx, 0) == 0xe7);
    for (unsigned mask = 0xe7; ; mask = mask == 0xe7 ? 7 : 0) {
        g_xsave_mask = g_percpu[0].xsave_mask = 0xe7;
        g_percpu[1] = (percpu_t){1, mask};
        for (current = 0; current < 2; current++) {
            enabled = 0xff;
            arch_xstate_activate();
            assert(enabled == mask && g_xsave_mask == mask);
        }
        if (!mask) break;
    }
}
"""
start = sched.index("typedef struct aegis_task_t")
program += sched[start:sched.index("} aegis_task_t;", start)] + "} aegis_task_t;\n"
program += function(sched, "fpu_state_init")
program += r"""
typedef struct {
    aegis_task_t task;
    uint64_t altstack_sp, altstack_size, signal_mask, pml4_phys;
} aegis_process_t;
typedef struct { uint64_t sp; } syscall_frame_t;
#define FRAME_SP(f) ((f)->sp)
#define ARCH_USER_CS 0x23
#define ARCH_USER_DS 0x1b
#define USER_ADDR_MAX 0x7fffffffffffULL
static aegis_process_t proc;
static aegis_process_t *current_proc(void) { return &proc; }
static unsigned char stack[8192], live[XSTATE_MAX_BYTES];
static jmp_buf resume;
static int user_ptr_valid(uint64_t addr, uint64_t n) {
    return addr >= (uintptr_t)stack && addr + n <= (uintptr_t)(stack + sizeof(stack));
}
static int copy_to_user(void *to, const void *from, uint64_t n) {
    assert(user_ptr_valid((uintptr_t)to, n));
    memcpy(to, from, n);
    return 0;
}
static int copy_from_user(void *to, const void *from, uint64_t n) {
    assert(user_ptr_valid((uintptr_t)from, n));
    memcpy(to, from, n);
    return 0;
}
static void fpu_state_save_live(aegis_task_t *t) { memcpy(t->fpu_state, live, sizeof(live)); }
static void fpu_state_restore_live(aegis_task_t *t) { memcpy(live, t->fpu_state, sizeof(live)); }
static void sched_exit(void) { assert(0); }
static void sigreturn_iretq(cpu_state_t *cs, uint64_t cr3) {
    assert(cs->rip == 0x400010 && !cr3);
    longjmp(resume, 1);
}
"""
for name in ("signal_save_fp", "signal_frame_rsp", "signal_write_frame"):
    program += kernel_function("kernel/signal/signal.c", name)
program += kernel_function("kernel/syscall/sys_signal.c", "sys_rt_sigreturn").replace(
    '__asm__ volatile("fxsave %0" : "=m"(proc->task.fpu_state));',
    '__builtin_memset(proc->task.fpu_state + 28, 0, 4);')
program += r"""
static void roundtrip(unsigned components, uint64_t bytes) {
    unsigned char expected[XSTATE_MAX_BYTES];
    k_sigaction_t sa = { .sa_flags = SA_ONSTACK };
    rt_sigframe_t sf = {0};
    sf.gregs[REG_RIP] = 0x400010;
    for (unsigned i = 0; i < sizeof(live); i++) live[i] = i * 29 + 1;
    memset(live + 24, 0, 4);
    memset(live + 512, 0, 64);
    live[512] = components;
    memcpy(expected, live, sizeof(live));
    signal_save_fp(&sf, &proc.task);
    assert(sizeof(sf) + x86_signal_tail(&sf) == bytes);
    proc.altstack_sp = (uintptr_t)stack;
    proc.altstack_size = MINSIGSTKSZ;
    assert(!!signal_frame_rsp(&proc, &sa, 0, bytes) == (bytes == 1392));
    proc.altstack_size = sizeof(stack);
    uintptr_t addr = signal_frame_rsp(&proc, &sa, 0, bytes);
    assert(addr % 16 == 8 && addr + bytes <= (uintptr_t)(stack + sizeof(stack)));
    uintptr_t nested = signal_frame_rsp(&proc, &sa, addr, bytes);
    assert(nested >= proc.altstack_sp && nested + bytes <= addr - 128);
    memset(stack, 0xcc, sizeof(stack));
    assert(!signal_write_frame(addr, &sf, &proc.task));
    assert(*(unsigned char *)(addr + bytes) == 0xcc);
    memset(live, 0, sizeof(live));
    memset(&proc.task, 0, sizeof(proc.task));
    syscall_frame_t frame = {addr + 8};
    if (!setjmp(resume)) {
        sys_rt_sigreturn(&frame);
        assert(0);
    }
    assert(!memcmp(expected, live, bytes - 560));
}
int main(void) {
    check_cpu();
    memset(&proc.task, 0xff, sizeof(proc.task));
    fpu_state_init(&proc.task);
    unsigned char defaults[2688] = {[0]=0x7f, [1]=3, [24]=0x80, [25]=0x1f, [512]=3};
    assert(!memcmp(proc.task.fpu_state, defaults, sizeof(defaults)));
    g_xsave_mask = 0;
    roundtrip(0, 1392);
    g_xsave_mask = 7;
    roundtrip(7, 1392);
    g_xsave_mask = 0xe7;
    roundtrip(7, 1392);
    roundtrip(0x20, 3248);
    roundtrip(0x40, 3248);
    roundtrip(0x80, 3248);
    roundtrip(0xe7, 3248);
}
"""
run_host_c(program, "-I", ROOT, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all")
print("XSAVE CPU negotiation, initial state and signal frame roundtrips passed")
