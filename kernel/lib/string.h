/* Freestanding memory primitives for ordinary RAM. On both architectures
 * string.c also provides memcpy, memset and memcmp for compiler-generated
 * calls, including __builtin_mem* operations the compiler doesn't inline.
 */
#ifndef KERNEL_LIB_STRING_H
#define KERNEL_LIB_STRING_H

#include <stddef.h>

void *kmemcpy(void *dst, const void *src, size_t n);
void *kmemset(void *dst, int val, size_t n);
int   kmemcmp(const void *a, const void *b, size_t n);

#endif /* KERNEL_LIB_STRING_H */
