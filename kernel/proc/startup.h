#ifndef AEGIS_PROC_STARTUP_H
#define AEGIS_PROC_STARTUP_H
#include "elf.h"
/* All user-image constructors pass an 8-byte-aligned table candidate >= 8.
 * AAPCS64 requires SP % 16 == 0; retain the existing x86 entry convention. */
static inline uint64_t proc_stack_pointer(uint64_t sp)
{
#ifdef __aarch64__
    return sp & ~15ULL;
#else
    return (sp & 15) == 8 ? sp : sp - 8;
#endif
}
/* PID-1 startup ABI shared by normal init and bounded bring-up. Stack pages
 * must already be writable/user-owned. Requires a genuinely seeded RNG.
 * Returns 0 and initial SP, or -1 before publishing any stack bytes. */
int proc_initial_stack(uint64_t root, const elf_load_result_t *elf,
                       const elf_load_result_t *interp,
                       uint64_t base, uint64_t top, uint64_t *sp_out);
#endif
