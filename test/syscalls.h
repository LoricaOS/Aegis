/* Freestanding guest tests call the native ABI directly on each architecture.
 * Keep these numbers independent of the kernel's dispatch implementation. */
#ifndef AEGIS_TEST_SYSCALLS_H
#define AEGIS_TEST_SYSCALLS_H

#ifdef __aarch64__
/* aarch64: nr in x8, args x0-x5, svc #0, ret in x0. */
static long sys6(long n, long a, long b, long c, long d, long e, long f)
{
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}
#else
/* x86-64: nr in rax; args rdi,rsi,rdx,r10,r8,r9; ret in rax. */
static long sys6(long n, long a, long b, long c, long d, long e, long f)
{
    register long r10 __asm__("r10") = d;
    register long r8  __asm__("r8")  = e;
    register long r9  __asm__("r9")  = f;
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
#endif
static long sys3(long n, long a, long b, long c) { return sys6(n, a, b, c, 0, 0, 0); }

/* Aegis-specific calls use the same numbers on both architectures. */
#define SYS_blkdev_list  510   /* gated on CAP_KIND_DISK_ADMIN — init LACKS this */
#define SYS_vfs_confine  518   /* reserved; unsafe lexical version retired */
#define SYS_cap_rights_limit 520
#define SYS_cap_query    362
#define SYS_admin_session 517
#define SYS_admin_session_active 519
#define SYS_admin_self   AEGIS_SYS_ADMIN_SELF
#define SYS_spawn        514

#ifdef __aarch64__
#define SYS_write        64
#define SYS_exit         93
#define SYS_sysinfo      179
#define SYS_sethostname  161
#define SYS_setpgid      154
#define SYS_getpgid      155
#define SYS_setsid       157
#define SYS_getpid       172
#define SYS_mount        40
#define SYS_clone        220
#define SYS_wait4        260
#define SYS_kill         129
#define SYS_execve       221
#define SYS_rt_sigaction 134
#define SYS_rt_sigreturn 139
#define SYS_sigaltstack  132
#define SYS_memfd_create     279
#define SYS_ftruncate        46
#define SYS_madvise          233
#define SYS_mlock            228
#define SYS_munlock          229
#define SYS_mlockall         230
#define SYS_munlockall       231
#define SYS_get_mempolicy    236
#define SYS_membarrier       283
#define SYS_getgroups        158
#define SYS_setgroups        159
#define SYS_prctl            167
#define SYS_set_robust_list  99
#define SYS_getrusage        165
#define SYS_getrlimit        163
#define SYS_getcwd           17
#define SYS_sched_getaffinity 123
#define SYS_fcntl            25
#define SYS_pselect6         72
#define SYS_sendto           206
#define SYS_mmap         222
#define SYS_mprotect     226
#define SYS_munmap       215
#define SYS_set_tid_address 96
#define SYS_futex        98
#define SYS_mremap       216
#define SYS_brk          214
#define SYS_clock_gettime  113
#define SYS_clock_nanosleep 115
#define SYS_sched_yield  124
#define SYS_tgkill       131
/* The *at forms are the only ones aarch64 has; musl builds every legacy call
 * out of them, so the test must use them too — that is precisely the path
 * where the kernel's aarch64 translation has to preserve the flags. */
#define SYS_mkdirat      34
#define SYS_unlinkat     35
#define SYS_symlinkat    36
#define SYS_openat       56
#define SYS_close        57
#define SYS_readlinkat   78
#define SYS_newfstatat   79
#define SYS_fstat        80
#define SYS_pipe2        59
#define SYS_ppoll        73    /* aarch64 has no poll(2); dispatch maps 73→271 */
#define SYS_getdents64   61
#define SYS_read         63
#define SYS_writev       66
#define SYS_ioctl        29
#define SYS_lseek        62
#define SYS_pread64      67
#define SYS_pwrite64     68
#define SYS_fsync        82
#define SYS_exit_group   94
#define SYS_uname        160
#define SYS_socket       198
#define SYS_socketpair   199
#define SYS_bind         200
#define SYS_connect      203
#define SYS_setsockopt   208
#define SYS_recvfrom     207
#define SYS_getrandom    278
#define SYS_inotify_init1 26
#define SYS_inotify_add_watch 27
#define SYS_inotify_rm_watch 28
#define SYS_epoll_create1 20
#define SYS_epoll_ctl     21
#define SYS_epoll_pwait   22
#define SYS_eventfd2     19
#define SYS_dup          23
#else
#define SYS_write        1
#define SYS_exit         60
#define SYS_sysinfo      99
#define SYS_sethostname  170
#define SYS_setpgid      109
#define SYS_getpgid      121
#define SYS_setsid       112
#define SYS_getpid       39
#define SYS_mount        165
#define SYS_clone        56
#define SYS_wait4        61
#define SYS_kill         62
#define SYS_execve       59
#define SYS_rt_sigaction 13
#define SYS_rt_sigreturn 15
#define SYS_sigaltstack  131
#define SYS_memfd_create     319
#define SYS_ftruncate        77
#define SYS_madvise          28
#define SYS_mlock            149
#define SYS_munlock          150
#define SYS_mlockall         151
#define SYS_munlockall       152
#define SYS_get_mempolicy    239
#define SYS_membarrier       324
#define SYS_getgroups        115
#define SYS_setgroups        116
#define SYS_prctl            157
#define SYS_set_robust_list  273
#define SYS_getrusage        98
#define SYS_getrlimit        97
#define SYS_getcwd           79
#define SYS_sched_getaffinity 204
#define SYS_fcntl            72
#define SYS_pselect6         270
#define SYS_sendto           44
#define SYS_mmap         9
#define SYS_mprotect     10
#define SYS_munmap       11
#define SYS_set_tid_address 218
#define SYS_futex        202
#define SYS_mremap       25
#define SYS_brk          12
#define SYS_clock_gettime  228
#define SYS_clock_nanosleep 230
#define SYS_sched_yield  24
#define SYS_tgkill       234
#define SYS_stat         4
#define SYS_newfstatat   262
#define SYS_gettimeofday 96
#define SYS_time        201
#define SYS_fstat        5
#define SYS_lseek        8
#define SYS_pread64      17
#define SYS_pwrite64     18
#define SYS_fsync        74
#define SYS_lstat        6
#define SYS_close        3
#define SYS_openat       257
#define SYS_mkdir        83
#define SYS_rmdir        84
#define SYS_unlink       87
#define SYS_symlink      88
#define SYS_readlink     89
#define SYS_pipe2        293
#define SYS_ppoll        271
#define SYS_getdents64   217
#define SYS_read         0
#define SYS_writev       20
#define SYS_ioctl        16
#define SYS_exit_group   231
#define SYS_uname        63
#define SYS_socket       41
#define SYS_connect      42
#define SYS_bind         49
#define SYS_socketpair   53
#define SYS_setsockopt   54
#define SYS_recvfrom     45
#define SYS_getrandom    318
#define SYS_inotify_init1 294
#define SYS_inotify_add_watch 254
#define SYS_inotify_rm_watch 255
#define SYS_epoll_create1 291
#define SYS_epoll_ctl     233
#define SYS_epoll_pwait   281
#define SYS_eventfd2     290
#define SYS_dup          32
#endif

#define AT_FDCWD             -100

#endif
