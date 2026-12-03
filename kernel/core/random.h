#ifndef RANDOM_H
#define RANDOM_H

#include <stdint.h>
#include <stddef.h>

/*
 * random.h — Kernel CSPRNG interface.
 *
 * ChaCha20-based cryptographically secure PRNG seeded from hardware
 * entropy sources (CPU cycle counter, timer jitter, interrupt timing).
 * Provides getrandom(2) and /dev/urandom backing.
 */

/* Initialize the CSPRNG. Seeds from RDTSC/CNTVCT + PIT ticks.
 * Must be called after pit_init() (timer running) and before any
 * user process is spawned. Prints [RNG] OK. */
void random_init(void);

/* Trusted bootloader seed only, after random_init and before userspace.
 * Accept 64..128 bytes once; absorb the full input into the 256-bit key
 * rather than collapsing it through the timing accumulator. Returns -EINVAL
 * for invalid input or -EAGAIN before initialization/after prior consumption.
 * This API does not establish provenance: the boot boundary must do that. */
int random_seed_boot(const void *seed, size_t len);

/* Mix additional entropy into the pool. Called from interrupt handlers
 * (keyboard, timer, network) to continuously gather timing jitter.
 * Safe to call from ISR context — no locks, no allocation. */
void random_add_entropy(const void *data, size_t len);

/* Fill buf with cryptographically random bytes. Returns 0, or -EAGAIN while
 * the pool has only untrusted boot timing state. */
int random_get_bytes(void *buf, size_t len);

/* random_is_ready — 1 once the pool has been seeded from a real entropy source
 * (the CPU's hardware RNG at init, or enough accumulated interrupt/device
 * entropy since). */
int random_is_ready(void);

/* Called from interrupt handlers to mix in cycle-counter jitter.
 * Cheaper than random_add_entropy — just mixes one 64-bit timestamp. */
void random_add_interrupt_entropy(void);

#endif /* RANDOM_H */
