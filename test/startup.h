#ifndef AEGIS_TEST_STARTUP_H
#define AEGIS_TEST_STARTUP_H

/* Capture argv before a C prologue changes the initial ABI stack. */
#ifdef __aarch64__
__asm__(".global _start\n_start:\nmov x0, sp\nbl test_main\n1: b 1b\n");
#else
__asm__(".global _start\n_start:\nmov %rsp, %rdi\nand $-16, %rsp\ncall test_main\n1: jmp 1b\n");
#endif

/* Inspect the real entry stack of the freestanding ELF64 test binaries.
 * Both are static. AT_PHENT is required even without an interpreter. */
extern void _start(void);

static int
static_elf_auxv(const unsigned long *stack, int *secure)
{
    if ((unsigned long)stack & 15) return 0;
    unsigned long argc = stack[0];
    if (!argc || argc > 64 || !stack[1] || stack[argc + 1])
        return 0;
    const unsigned long *p = stack + argc + 2;
    unsigned envc = 0;
    while (*p && envc < 32) { p++; envc++; }
    if (*p++) return 0;

    *secure = -1;
    unsigned seen = 0;
    unsigned long random_va = 0;
    for (unsigned i = 0; i < 16; i++, p += 2) {
        unsigned long tag = p[0], value = p[1];
        if (tag == 0) {  /* AT_NULL */
            unsigned required = (1u << 3) | (1u << 4) | (1u << 5) |
                                (1u << 6) | (1u << 9) | (1u << 25);
            return value == 0 && (seen & required) == required &&
                   random_va >= (unsigned long)(p + 2) &&
                   random_va <= stack[1] - 16;
        }
        if (tag >= 32 || (seen & (1u << tag))) return 0;
        seen |= 1u << tag;
        switch (tag) {
        case 3:  if (!value) return 0; break;                     /* AT_PHDR */
        case 4:  if (value != 56) return 0; break;                /* AT_PHENT */
        case 5:  if (!value) return 0; break;                     /* AT_PHNUM */
        case 6:  if (value != 4096) return 0; break;              /* AT_PAGESZ */
        case 7:  return 0;                                       /* AT_BASE */
        case 9:  if (value != (unsigned long)_start) return 0; break;
        case 23: if (value > 1) return 0; *secure = (int)value; break;
        case 25: random_va = value; break;                       /* AT_RANDOM */
        }
    }
    return 0;
}

#endif
