#include "pvpanic.h"

/* The arm64 builds have no pvpanic driver. */
void pvpanic_signal_panic(void) {}
