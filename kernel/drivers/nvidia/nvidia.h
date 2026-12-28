#ifndef AEGIS_NVIDIA_H
#define AEGIS_NVIDIA_H

#include <stdint.h>

/* Snapshot of the boot adapter. Timing is valid only for the framebuffer
 * actually on screen and only while the scan counters are moving. */
struct nvidia_info {
    uint32_t boot0, subsystem;
    uint8_t bus, dev, fn;
    int timer_running, framebuffer, timing;
    uint64_t timer;
    uint32_t width, height, head, htotal, vtotal, vblank_start;
    uint32_t refresh_millihz, scanline;
    uint64_t pixel_hz, vblank_ns; /* previous blank, monotonic nanoseconds */
};

void nvidia_init(void);
#ifdef CONFIG_NVIDIA_PERSISTENT
struct nvidia_progress {
    uint64_t issued, retired, fences, bursts;
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    uint64_t compute_issued, compute_retired;
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    uint64_t tensor_rounds;
#endif
#endif
    int running, failed;
};
void nvidia_worker_start(void);
int nvidia_worker_stop(void);
void nvidia_progress_read(struct nvidia_progress *out);
#endif
#ifdef CONFIG_NVIDIA_COPY_TEST
void nvidia_copy_test(void);
#endif
int nvidia_read(struct nvidia_info *out);
#endif
