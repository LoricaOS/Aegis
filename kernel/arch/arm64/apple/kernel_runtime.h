#ifndef APPLE_KERNEL_RUNTIME_H
#define APPLE_KERNEL_RUNTIME_H
#include "../idt.h"
#include "suite_limits.h"
struct aegis_process;
struct apple_runtime_stat { uint64_t n, total, min, max; };
struct apple_runtime_report {
    uint64_t active, frequency, start, end, ticks, user_fiq, idle_fiq, lateness;
    uint64_t counter_min, observer, qr, hash, copy, mount, fault, init, spawn, boot;
    uint64_t worker[2];
    uint64_t interrupted[APPLE_SUITE_MAX_PIDS], resumed[APPLE_SUITE_MAX_PIDS];
    struct apple_runtime_stat ops[8];
    uint64_t cache;
    uint64_t batch_count, roundtrip;
};
extern volatile struct apple_runtime_report apple_runtime_report;
extern const char *apple_runtime_failure;
uint64_t apple_runtime_counter(void);
void apple_runtime_start(void);
void apple_runtime_disarm(void);
int apple_runtime_finish(struct aegis_process *);
void apple_runtime_interrupt(cpu_state_t *);
void apple_runtime_before(unsigned pid, uint64_t nr, uint64_t began);
uint64_t apple_runtime_result(unsigned pid);
void apple_runtime_after(uint64_t began);
void apple_runtime_reap(unsigned pid);
void apple_runtime_child(unsigned parent, unsigned child);
void apple_runtime_draw_timing(void);
#endif
