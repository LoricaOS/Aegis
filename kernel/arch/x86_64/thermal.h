#ifndef AEGIS_THERMAL_H
#define AEGIS_THERMAL_H

/* Current CPU die temperature in °C, or -1 if unavailable. When non-NULL,
 * *tjmax_out receives the throttle ceiling. Supports Intel architectural DTS
 * and AMD Zen/Zen2/Zen3 via a k10temp-style SMN read. */
int cpu_temp_read(int *tjmax_out);

/* Battery state. Returns 1 and fills *percent (0-100), *charging (0/1), *ac
 * (1 when charging indicates AC, 0 otherwise) when a battery is readable.
 * Returns 0 when none is present/readable. */
int battery_read(int *percent, int *charging, int *ac);

#endif /* AEGIS_THERMAL_H */
