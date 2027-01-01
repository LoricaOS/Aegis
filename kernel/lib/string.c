/* kernel/lib/string.c — see string.h. Word-wide (uint64_t) bodies with byte
 * head/tail: these back ~70 call sites across net/fs/drivers, and GCC keeps
 * the named kmem* loops as byte loops even at -O2 (the memcpy-idiom rewrite
 * only fires for the standard names). Unaligned uint64_t loads/stores are
 * fine on x86-64 and on arm64 with MMU on (normal memory). */
#include "string.h"
#include <stdint.h>

/* Stage through a local word so even overlapping memmove ranges separated
 * by a single byte never pass overlapping regions to __builtin_memcpy. */
static inline void
copy_word(unsigned char *d, const unsigned char *s)
{
    uint64_t w;
    __builtin_memcpy(&w, s, 8);
    __builtin_memcpy(d, &w, 8);
}

static inline void
copy_forward(unsigned char *d, const unsigned char *s, size_t n)
{
    while (n >= 64) {
        copy_word(d, s);
        copy_word(d + 8, s + 8);
        copy_word(d + 16, s + 16);
        copy_word(d + 24, s + 24);
        copy_word(d + 32, s + 32);
        copy_word(d + 40, s + 40);
        copy_word(d + 48, s + 48);
        copy_word(d + 56, s + 56);
        d += 64; s += 64; n -= 64;
    }
    if (n >= 32) {
        copy_word(d, s);
        copy_word(d + 8, s + 8);
        copy_word(d + 16, s + 16);
        copy_word(d + 24, s + 24);
        d += 32; s += 32; n -= 32;
    }
    while (n >= 8) {
        copy_word(d, s);
        d += 8; s += 8; n -= 8;
    }
    while (n--)
        *d++ = *s++;
}

void *
kmemcpy(void *dst, const void *src, size_t n)
{
    copy_forward(dst, src, n);
    return dst;
}

void *
kmemset(void *dst, int val, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    uint64_t w = 0x0101010101010101ULL * (unsigned char)val;
    while (n >= 32) {
        __builtin_memcpy(d, &w, 8);
        __builtin_memcpy(d + 8, &w, 8);
        __builtin_memcpy(d + 16, &w, 8);
        __builtin_memcpy(d + 24, &w, 8);
        d += 32; n -= 32;
    }
    while (n >= 8) {
        __builtin_memcpy(d, &w, 8);
        d += 8; n -= 8;
    }
    while (n--)
        *d++ = (unsigned char)val;
    return dst;
}

int
kmemcmp(const void *a, const void *b, size_t n)
{
    const unsigned char *x = (const unsigned char *)a;
    const unsigned char *y = (const unsigned char *)b;
    while (n >= 8) {
        uint64_t wx, wy;
        __builtin_memcpy(&wx, x, 8);
        __builtin_memcpy(&wy, y, 8);
        if (wx != wy) break;   /* fall through to the byte loop for the diff */
        x += 8; y += 8; n -= 8;
    }
    while (n--) {
        if (*x != *y)
            return (int)*x - (int)*y;
        x++;
        y++;
    }
    return 0;
}

/*
 * Standard C mem* symbols. GCC emits calls to these for struct assignments,
 * array initializers, and the like even in a freestanding kernel.
 * They delegate to the kmem* bodies above, which -O2 keeps as real loops rather
 * than rewriting into a self-call. memmove carries the no-pattern attribute so
 * its own byte loops are never turned back into a memmove/memcpy call.
 */
void *memcpy(void *dst, const void *src, size_t n) { return kmemcpy(dst, src, n); }
void *memset(void *dst, int val, size_t n)         { return kmemset(dst, val, n); }
int   memcmp(const void *a, const void *b, size_t n) { return kmemcmp(a, b, n); }

/* strlen: gcc lowers __builtin_strlen(non-const) to a strlen call at -O0 (the
 * -O2 host build inlines it, which is why this only surfaced self-hosting on
 * Aegis at -O0). no-pattern attribute so the loop isn't rewritten into a
 * strlen self-call. */
__attribute__((optimize("no-tree-loop-distribute-patterns")))
size_t strlen(const char *s) { const char *p = s; while (*p) p++; return (size_t)(p - s); }

__attribute__((optimize("no-tree-loop-distribute-patterns")))
void *
memmove(void *dst, const void *src, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    if (d == s || n == 0)
        return dst;
    if ((uintptr_t)d - (uintptr_t)s >= n) {
        copy_forward(d, s, n);
    } else {
        while (n >= 8) {
            n -= 8;
            copy_word(d + n, s + n);
        }
        while (n) {
            --n;
            d[n] = s[n];
        }
    }
    return dst;
}
