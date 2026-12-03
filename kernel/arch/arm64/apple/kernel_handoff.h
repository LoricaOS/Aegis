#ifndef AEGIS_APPLE_KERNEL_HANDOFF_H
#define AEGIS_APPLE_KERNEL_HANDOFF_H
#include "../fdt.h"
#define APPLE_KERNEL_HANDOFF_MAGIC 0x41454749534b3031ULL
#ifdef APPLE_ICACHE_CHECKPOINT
#define APPLE_KERNEL_CACHE_STATE 0x1005ULL
#else
#define APPLE_KERNEL_CACHE_STATE 5ULL
#endif
/* Owned by the RAM-only bridge; no usable-memory authority is conveyed. */
struct apple_kernel_handoff {
    uint64_t magic, kernel_phys, kernel_size, dtb, dtb_size;
    struct fdt_bootfb fb;
#ifdef APPLE_MEMORY_CHECKPOINT
    uint64_t loader_phys, loader_size, arena, arena_size;
#endif
#ifdef APPLE_TIMER_CHECKPOINT
    uint64_t timer_hcr, timer_gate_before, timer_gate_after, timer_cnthctl;
#endif
#ifdef APPLE_INIT_CHECKPOINT
    uint64_t seed_bytes;
    uint8_t seed[128];
#endif
#ifdef APPLE_ROOTFS_CHECKPOINT
    uint64_t rootfs_phys, rootfs_size;
#endif
};
#ifdef APPLE_ROOTFS_CHECKPOINT
#define APPLE_BOOT_ARENA_SIZE (128ULL * 1024 * 1024)
#define APPLE_BOOT_IMAGE_LIMIT (256ULL * 1024 * 1024)
#else
#define APPLE_BOOT_ARENA_SIZE (8ULL * 1024 * 1024)
#define APPLE_BOOT_IMAGE_LIMIT (24ULL * 1024 * 1024)
#endif
#endif
