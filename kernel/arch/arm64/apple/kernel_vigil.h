#ifndef APPLE_KERNEL_VIGIL_H
#define APPLE_KERNEL_VIGIL_H
#include "../idt.h"
struct apple_vigil_report {
    uint64_t stage, reason, pid, entered, svcs, nr, result, main, console, caps;
    uint64_t root, usp, pc, frame, free, bytes, entry, initial_sp, trace[64];
};
extern volatile struct apple_vigil_report apple_vigil_report;
void apple_vigil_run(void) __attribute__((noreturn));
void apple_vigil_before_sync(cpu_state_t *, uint64_t);
void apple_vigil_syscall_result(cpu_state_t *);
#endif
