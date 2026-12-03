#ifndef APPLE_KERNEL_SUITE_H
#define APPLE_KERNEL_SUITE_H
#include "../idt.h"
#include "suite_limits.h"
struct apple_suite_report {
    uint64_t stage, reason, passed, failed, results, first, calls, last;
    uint64_t owner, children, reaped, diagnostics, free, faults, done, next;
    uint64_t pid, frame;
};
extern volatile struct apple_suite_report apple_suite_report;
void apple_suite_prepare(void);
void apple_suite_before_sync(cpu_state_t *, uint64_t);
void apple_suite_syscall_result(cpu_state_t *);
void apple_suite_kernel_panic(const char *) __attribute__((noreturn));
#endif
