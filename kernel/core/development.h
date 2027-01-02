/* x86-64 development builds only. Nothing here is a boot parameter. */
#ifndef AEGIS_DEVELOPMENT_H
#define AEGIS_DEVELOPMENT_H

#ifdef AEGIS_DEVELOPMENT
#include <stdint.h>

struct boot_phase {
    const char *name;
    uint64_t ticks;
    uint64_t free_pages;
};
int development_phase(unsigned index, struct boot_phase *out);
void development_confirm(void);

/* Consume local key transitions until a fresh Enter press AND release.
 * IRQs on the BSP are the sole producer before AP startup. The per-device
 * state keeps a release on a second keyboard from accepting a press. */
struct development_keys {
    uint8_t held, armed;
};
int development_key(struct development_keys *device, uint16_t key, int down);

#endif
#endif
