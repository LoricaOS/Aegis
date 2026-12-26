/* Realtime advances from the last synchronization using the same monotonic
 * source as relative sleeps. Keep seconds separate so the full timespec
 * range survives a clock step, even when the new time predates uptime. */
#include "arch.h"
#include "spinlock.h"
#include "waitq.h"

static spinlock_t clock_lock = SPINLOCK_INIT;
static uint64_t base_sec, base_nsec, base_mono;

void
arch_clock_gettime(uint64_t *sec, uint64_t *nsec)
{
    irqflags_t flags = spin_lock_irqsave(&clock_lock);
    uint64_t elapsed = arch_clock_mono_ns() - base_mono;
    uint64_t seconds = base_sec;
    uint64_t fraction = base_nsec;
    spin_unlock_irqrestore(&clock_lock, flags);

    fraction += elapsed % 1000000000ULL;
    if (sec)  *sec  = seconds + elapsed / 1000000000ULL + fraction / 1000000000ULL;
    if (nsec) *nsec = fraction % 1000000000ULL;
}

void
arch_clock_settime(uint64_t sec, uint64_t nsec)
{
    irqflags_t flags = spin_lock_irqsave(&clock_lock);
    base_mono = arch_clock_mono_ns();
    base_sec = sec;
    base_nsec = nsec;
    spin_unlock_irqrestore(&clock_lock, flags);
    waitq_wake_all(&g_realtime_waitq);
}
