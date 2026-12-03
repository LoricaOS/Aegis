#ifndef APPLE_KERNEL_ROOTFS_H
#define APPLE_KERNEL_ROOTFS_H
#include <stdint.h>
struct apple_rootfs_report {
    uint64_t stage, reason, module, bytes, free_before, free_after;
    uint64_t copied, mounted, vigil, version, ram_write, source_ro;
    uint64_t copy_va;
};
extern volatile struct apple_rootfs_report apple_rootfs_report;
void apple_rootfs_run(void) __attribute__((noreturn));
#endif
