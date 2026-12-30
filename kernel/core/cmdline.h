#ifndef AEGIS_CMDLINE_H
#define AEGIS_CMDLINE_H

#include <stddef.h>

static inline int
cmdline_space(char c)
{
    return c == ' ' || (c >= '\t' && c <= '\r');
}

/* Match a whole flag or key=value token in the bootloader's read-only line. */
static inline int
cmdline_has(const char *cmdline, const char *token)
{
    if (!cmdline || !token || !*token)
        return 0;

    size_t len = __builtin_strlen(token);
    while (*cmdline) {
        while (cmdline_space(*cmdline))
            cmdline++;
        const char *start = cmdline;
        while (*cmdline && !cmdline_space(*cmdline))
            cmdline++;
        if ((size_t)(cmdline - start) == len && !__builtin_memcmp(start, token, len))
            return 1;
    }
    return 0;
}

#endif /* AEGIS_CMDLINE_H */
