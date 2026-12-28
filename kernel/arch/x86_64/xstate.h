#ifndef AEGIS_X86_XSTATE_H
#define AEGIS_X86_XSTATE_H

#include <stdint.h>

/* Standard (non-compacted) XSAVE. CPUID.0D determines where the extended
 * components go. Never enable a component beyond the task's storage. */
#define XSTATE_AVX         0x07u  /* x87, SSE, YMM_Hi128 */
#define XSTATE_ZMM         0xe0u  /* opmask, ZMM_Hi256, Hi16_ZMM */
#define XSTATE_AVX_BYTES    832u
#define XSTATE_MAX_BYTES   2688u

/* Common XCR0 on all scheduling CPUs. Zero selects FXSAVE/FXRSTOR. */
extern uint8_t g_xsave_mask;

#endif
