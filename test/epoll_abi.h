/* Exercise the native epoll ABI independently of the kernel's event type. */
#ifndef AEGIS_TEST_EPOLL_ABI_H
#define AEGIS_TEST_EPOLL_ABI_H

#include <stdint.h>
#include "syscalls.h"

static int check_epoll_abi(void)
{
    enum { EPOLLIN = 1, EPOLLOUT = 4, EPOLL_CTL_ADD = 1, EPOLL_CTL_DEL = 2 };
    struct event {
        uint32_t events;
#ifdef __aarch64__
        uint32_t pad;
#endif
        uint64_t data;
    } __attribute__((packed));

    struct event watch[2] = {
        { .events = EPOLLIN,  .data = 0x0123456789abcdefULL },
        { .events = EPOLLOUT, .data = 0xfedcba9876543210ULL },
    };
    struct event ready[3] = { [2] = { .events = 0x5a5a5a5a } };
#ifdef __aarch64__
    watch[0].pad = watch[1].pad = ready[0].pad = ready[1].pad = ~0u;
#endif

    long ep = sys3(SYS_epoll_create1, 0, 0, 0);
    long fd[2] = { sys3(SYS_eventfd2, 1, 0, 0), sys3(SYS_eventfd2, 0, 0, 0) };
    int ok = ep >= 0 && fd[0] >= 0 && fd[1] >= 0;
    for (int i = 0; ok && i < 2; i++)
        ok = sys6(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, fd[i], (long)&watch[i], 0, 0) == 0;
    if (ok)
        ok = sys6(SYS_epoll_pwait, ep, (long)ready, 2, 0, 0, 8) == 2;

    /* Both events must fit in two slots, in either delivery order. */
    int first = ready[0].events == EPOLLIN ? 0 : 1;
    for (int i = 0; i < 2; i++) {
        ok &= ready[i].events == watch[first ^ i].events;
        ok &= ready[i].data == watch[first ^ i].data;
#ifdef __aarch64__
        ok &= ready[i].pad == 0;
#endif
    }
    /* A loop echoing back both registrations would pass the layout check.
     * Remove the always-writable fd, drain the other, then make it readable. */
    uint64_t value = 0;
    ok = ok && ready[2].events == 0x5a5a5a5a &&
         sys3(SYS_epoll_ctl, ep, EPOLL_CTL_DEL, fd[1]) == 0 &&
         sys3(SYS_read, fd[0], (long)&value, sizeof(value)) == sizeof(value) && value == 1;
    ready[0].events = ready[1].events = 0x5a5a5a5a;
    ready[0].data = 0;
    ok = ok && sys6(SYS_epoll_pwait, ep, (long)ready, 2, 0, 0, 8) == 0 &&
         ready[0].events == 0x5a5a5a5a &&
         sys3(SYS_write, fd[0], (long)&value, sizeof(value)) == sizeof(value) &&
         sys6(SYS_epoll_pwait, ep, (long)ready, 2, 0, 0, 8) == 1 &&
         ready[0].events == EPOLLIN && ready[0].data == watch[0].data &&
         ready[1].events == 0x5a5a5a5a;

    if (ep >= 0) sys3(SYS_close, ep, 0, 0);
    for (int i = 0; i < 2; i++)
        if (fd[i] >= 0) sys3(SYS_close, fd[i], 0, 0);
    return ok && ready[2].events == 0x5a5a5a5a;
}

#endif /* AEGIS_TEST_EPOLL_ABI_H */
