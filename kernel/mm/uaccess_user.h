#ifndef AEGIS_UACCESS_USER_H
#define AEGIS_UACCESS_USER_H
/*
 * Fixed-size user copies use the same size for the permission check and
 * the transfer. A fault can leave a partial copy, so never consume the
 * destination after an error. The raw copy routines in uaccess.h report
 * how many bytes remain uncopied.
 *
 * COPY_FROM_USER and COPY_TO_USER return SYS_ERR(EFAULT) from the calling
 * syscall on failure. If it holds resources, use the _checked variants
 * and release them on false. Variable-length copies need explicit checks
 * over the entire range and must also handle short copies.
 */
#include "uaccess.h"               /* copy_from_user / copy_to_user        */
#include "../syscall/syscall_util.h"  /* user_ptr_readable / user_ptr_writable */
#include "../include/aegis_errno.h"   /* SYS_ERR, EFAULT                   */
#include <stdint.h>
#include <stdbool.h>

/*
 * COPY_FROM_USER(dst, uptr) — validate [uptr, uptr+sizeof(*dst)) and copy that
 * many bytes from user space into *dst. On a bad pointer, returns
 * SYS_ERR(EFAULT) from the enclosing function. `dst` must be a typed pointer
 * (sizeof(*(dst)) is the copy length); `uptr` is the user address (any
 * integer/pointer type — cast through uintptr_t).
 */
#define COPY_FROM_USER(dst, uptr)                                              \
    do {                                                                      \
        if (!user_ptr_readable((uint64_t)(uintptr_t)(uptr), sizeof(*(dst))))  \
            return SYS_ERR(EFAULT);                                           \
        if (copy_from_user((dst), (const void *)(uintptr_t)(uptr),            \
                           sizeof(*(dst))) != 0)                              \
            return SYS_ERR(EFAULT);                                           \
    } while (0)

/*
 * COPY_TO_USER(uptr, src) — validate [uptr, uptr+sizeof(*src)) and copy that
 * many bytes from *src out to user space. On a bad pointer, returns
 * SYS_ERR(EFAULT) from the enclosing function. `src` must be a typed pointer.
 */
#define COPY_TO_USER(uptr, src)                                               \
    do {                                                                      \
        if (!user_ptr_writable((uint64_t)(uintptr_t)(uptr), sizeof(*(src))))  \
            return SYS_ERR(EFAULT);                                           \
        if (copy_to_user((void *)(uintptr_t)(uptr), (src),                    \
                         sizeof(*(src))) != 0)                                \
            return SYS_ERR(EFAULT);                                           \
    } while (0)

/* Return true only when the entire object was copied. */
static inline bool
copy_from_user_checked_(void *dst, uint64_t uptr, uint64_t n)
{
    if (!user_ptr_readable(uptr, n))
        return false;
    return copy_from_user(dst, (const void *)(uintptr_t)uptr, n) == 0;
}

static inline bool
copy_to_user_checked_(uint64_t uptr, const void *src, uint64_t n)
{
    if (!user_ptr_writable(uptr, n))
        return false;
    return copy_to_user((void *)(uintptr_t)uptr, src, n) == 0;
}

/* Sizeof-binding wrappers so call sites never pass a length (same anti-drift
 * guarantee as the macro forms). */
#define copy_from_user_checked(dst, uptr) \
    copy_from_user_checked_((dst), (uint64_t)(uintptr_t)(uptr), sizeof(*(dst)))
#define copy_to_user_checked(uptr, src) \
    copy_to_user_checked_((uint64_t)(uintptr_t)(uptr), (src), sizeof(*(src)))

#endif /* AEGIS_UACCESS_USER_H */
