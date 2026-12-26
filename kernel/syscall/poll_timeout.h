#ifndef AEGIS_POLL_TIMEOUT_H
#define AEGIS_POLL_TIMEOUT_H

#include <stdint.h>
#include "arch.h"

/* Timer interrupts wake the waiter. Only elapsed time can expire a wait:
 * one delayed interrupt can advance the tick count by several ticks.
 * Retain 100 Hz accounting for intervals too large to measure in ns. */
static inline uint64_t poll_clock(uint64_t ms)
{
    if (!ms || ms == UINT64_MAX) return 0;
    return ms > UINT64_MAX / 1000000ULL ? arch_get_ticks() : arch_clock_mono_ns();
}

static inline int poll_expired(uint64_t start, uint64_t ms)
{
    if (ms == UINT64_MAX) return 0;
    uint64_t elapsed = poll_clock(ms) - start;
    if (ms > UINT64_MAX / 1000000ULL)
        return elapsed >= ms / 10 + (ms % 10 != 0);
    return elapsed >= ms * 1000000ULL;
}

#endif
