/* syscall.c — Syscall dispatch table.
 * Implementation split into sys_io.c, sys_memory.c, sys_process.c,
 * sys_file.c, sys_signal.c. */
#include "sys_impl.h"
#include "sched.h"
#include "proc.h"
#include "signal.h"
#include "printk.h"
#include "eventfd.h"

uint64_t
syscall_dispatch(syscall_frame_t *frame, uint64_t num,
                 uint64_t arg1, uint64_t arg2, uint64_t arg3,
                 uint64_t arg4, uint64_t arg5, uint64_t arg6)
{
#ifdef __aarch64__
    /* Translate musl's AArch64 numbers to the shared x86-64 table.
     * Only explicitly supported calls may enter that table. An untranslated
     * number can name an unrelated operation there (e.g. 231 = exit_group). */
    switch (num) {
    /* Files, directories and descriptors */
    case  17: num = 79;  break;  /* getcwd */
    case  19: num = 290; break;  /* eventfd2 */
    case  20: num = 291; break;  /* epoll_create1 */
    case  21: num = 233; break;  /* epoll_ctl */
    case  22: num = 281; break;  /* epoll_pwait */
    case  23: num = 32;  break;  /* dup */
    case  24: num = 292; break;  /* dup3 */
    case  25: num = 72;  break;  /* fcntl */
    case  26: num = 294; break;  /* inotify_init1 */
    case  27: num = 254; break;  /* inotify_add_watch */
    case  29: num = 16;  break;  /* ioctl */
    /* These legacy handlers resolve names from the CWD. Like renameat,
     * refuse a directory descriptor rather than silently substituting CWD.
     * openat has its own directory-aware implementation. */
    case  34:                    /* mkdirat */
    case  48:                    /* faccessat */
    case  53:                    /* fchmodat */
        if ((int32_t)arg1 != -100) return SYS_ERR(ENOSYS);
        num = num == 34 ? 83 : num == 48 ? 21 : 90;
        arg1 = arg2; arg2 = arg3;
        break;
    case  35:                    /* unlinkat, including AT_REMOVEDIR */
        if ((int32_t)arg1 != -100) return SYS_ERR(ENOSYS);
        if (arg3 & ~0x200ULL) return SYS_ERR(EINVAL);
        num = (arg3 & 0x200) ? 84 : 87;
        arg1 = arg2;
        break;
    case  36:                    /* symlinkat */
        if ((int32_t)arg2 != -100) return SYS_ERR(ENOSYS);
        num = 88; arg2 = arg3; break;
    case  37:                    /* linkat */
        if ((int32_t)arg1 != -100 || (int32_t)arg3 != -100 || arg5)
            return SYS_ERR(ENOSYS);
        num = 86; arg1 = arg2; arg2 = arg4; break;
    case  38:                    /* renameat */
    case 276:                    /* renameat2 */
        /* Only renameat2 supplies flags. Never drop RENAME_NOREPLACE or
         * reinterpret a directory-relative rename against the CWD. */
        if ((num == 276 && arg5 != 0) ||
            (int32_t)arg1 != -100 || (int32_t)arg3 != -100) /* AT_FDCWD */
            return SYS_ERR(ENOSYS);
        num = 82; arg1 = arg2; arg2 = arg4; break;
    case  39: num = 166; break;  /* umount2 */
    case  40: num = 165; break;  /* mount */
    case  46: num = 77;  break;  /* ftruncate */
    case  49: num = 80;  break;  /* chdir */
    case  52: num = 91;  break;  /* fchmod */
    case  54:                    /* fchownat, including AT_SYMLINK_NOFOLLOW */
        if ((int32_t)arg1 != -100 || (arg5 & ~0x100ULL)) return SYS_ERR(ENOSYS);
        num = (arg5 & 0x100) ? 94 : 92;
        arg1 = arg2; arg2 = arg3; arg3 = arg4;
        break;
    case  55: num = 93;  break;  /* fchown */
    case  56: num = 257; break;  /* openat */
    case  57: num = 3;   break;  /* close */
    case  59: num = 293; break;  /* pipe2 */
    case  61: num = 217; break;  /* getdents64 */
    case  62: num = 8;   break;  /* lseek */
    case  63: num = 0;   break;  /* read */
    case  64: num = 1;   break;  /* write */
    case  65: num = 19;  break;  /* readv */
    case  66: num = 20;  break;  /* writev */
    case  67: num = 17;  break;  /* pread64 */
    case  68: num = 18;  break;  /* pwrite64 */
    case  72: num = 270; break;  /* pselect6 */
    case  73: num = 271; break;  /* ppoll */
    case  78:                    /* readlinkat */
        if ((int32_t)arg1 != -100) return SYS_ERR(ENOSYS);
        num = 89; arg1 = arg2; arg2 = arg3; arg3 = arg4; break;
    case  79:                    /* newfstatat, including AT_SYMLINK_NOFOLLOW */
        if ((int32_t)arg1 != -100 || (arg4 & ~0x100ULL)) return SYS_ERR(ENOSYS);
        num = (arg4 & 0x100) ? 6 : 4;
        arg1 = arg2; arg2 = arg3;
        break;
    case  80: num = 5;   break;  /* fstat */
    case  81: num = 162; break;  /* sync */
    case  82: num = 74;  break;  /* fsync */
    case  83: num = 75;  break;  /* fdatasync */
    case  88: num = 280; break;  /* utimensat */

    /* Process, signal and time */
    case  93: num = 60;  break;  /* exit */
    case  94: num = 231; break;  /* exit_group */
    case  96: num = 218; break;  /* set_tid_address */
    case  98: num = 202; break;  /* futex */
    case 101: num = 35;  break;  /* nanosleep */
    case 112: num = 227; break;  /* clock_settime */
    case 113: num = 228; break;  /* clock_gettime */
    case 115: num = 230; break;  /* clock_nanosleep */
    case 123: num = 204; break;  /* sched_getaffinity */
    case 124: num = 24;  break;  /* sched_yield */
    case 129: num = 62;  break;  /* kill */
    case 131: num = 234; break;  /* tgkill */
    case 132: num = 131; break;  /* sigaltstack */
    case 133: num = 130; break;  /* rt_sigsuspend */
    case 134: num = 13;  break;  /* rt_sigaction */
    case 135: num = 14;  break;  /* rt_sigprocmask */
    case 139: num = 15;  break;  /* rt_sigreturn */
    case 144: num = 106; break;  /* setgid */
    case 146: num = 105; break;  /* setuid */
    case 154: num = 109; break;  /* setpgid */
    case 155: num = 121; break;  /* getpgid */
    case 157: num = 112; break;  /* setsid */
    case 158: num = 115; break;  /* getgroups */
    case 159: num = 116; break;  /* setgroups */
    case 160: num = 63;  break;  /* uname */
    case 161: num = 170; break;  /* sethostname */
    case 163: num = 97;  break;  /* getrlimit */
    case 164: num = 160; break;  /* setrlimit */
    case 165: num = 98;  break;  /* getrusage */
    case 166: num = 95;  break;  /* umask */
    case 172: num = 39;  break;  /* getpid */
    case 173: num = 110; break;  /* getppid */
    case 174: num = 102; break;  /* getuid */
    case 175: num = 107; break;  /* geteuid */
    case 176: num = 104; break;  /* getgid */
    case 177: num = 108; break;  /* getegid */
    case 178: num = 186; break;  /* gettid */
    case 179: num = 99;  break;  /* sysinfo */
    case 220: {                  /* clone: TLS precedes child_tid on AArch64 */
        uint64_t tls = arg4;
        arg4 = arg5;
        arg5 = tls;
        num = 56;
        break;
    }
    case 221: num = 59;  break;  /* execve */
    case 260: num = 61;  break;  /* wait4 */
    case 261: num = 302; break;  /* prlimit64 */
    case 278: num = 318; break;  /* getrandom */
    case 283: num = 324; break;  /* membarrier */

    /* Networking */
    case 198: num = 41;  break;  /* socket */
    case 199: num = 53;  break;  /* socketpair */
    case 200: num = 49;  break;  /* bind */
    case 201: num = 50;  break;  /* listen */
    case 202: num = 43;  break;  /* accept */
    case 203: num = 42;  break;  /* connect */
    case 204: num = 51;  break;  /* getsockname */
    case 205: num = 52;  break;  /* getpeername */
    case 206: num = 44;  break;  /* sendto */
    case 207: num = 45;  break;  /* recvfrom */
    case 208: num = 54;  break;  /* setsockopt */
    case 209: num = 55;  break;  /* getsockopt */
    case 210: num = 48;  break;  /* shutdown */
    case 211: num = 46;  break;  /* sendmsg */
    case 212: num = 47;  break;  /* recvmsg */
    case 242: num = 288; break;  /* accept4 */

    /* Memory */
    case 214: num = 12;  break;  /* brk */
    case 215: num = 11;  break;  /* munmap */
    case 216: num = 25;  break;  /* mremap */
    case 222: num = 9;   break;  /* mmap */
    case 226: num = 10;  break;  /* mprotect */
    case 228: num = 149; break;  /* mlock */
    case 229: num = 150; break;  /* munlock */
    case 230: num = 151; break;  /* mlockall */
    case 231: num = 152; break;  /* munlockall */
    case 233: num = 28;  break;  /* madvise */
    case 279: num = 319; break;  /* memfd_create */

    /* Older LoricaOS binaries issue these Aegis calls directly. */
    case 105: case 106:          /* libauth setuid / setgid */
    case 170:                    /* hostname */
    case 217:                    /* Vigil service directory scan */
        break;
    case 169:                    /* Aegis poweroff / reboot, not gettimeofday */
        if (arg1 > 1) return SYS_ERR(ENOSYS);
        break;
    case 360: case 362: case 364: /* Aegis setfg, cap_query, auth_session */
    case 441:                     /* epoll_pwait2 */
        break;
    default:
        /* The private 500+ range is shared. Its own default rejects holes. */
        if (num < 500) return SYS_ERR(ENOSYS);
        break;
    }
#endif
    /* DIAG: record the syscall this task is entering so /proc/tasks can show
     * what a hung/blocked task is stuck in. */
    {
        aegis_task_t *sc_cur = sched_current();
        if (sc_cur) sc_cur->last_syscall = (uint32_t)num;
        /* A closing login cannot start new work. A creation already in
         * flight inherits the stop at sched_add under sched_lock. */
        if ((num == 56 || num == 57 || num == 58 || num == 514) &&
            sc_cur && sc_cur->is_user &&
            __atomic_load_n(&current_proc()->login_stop, __ATOMIC_ACQUIRE))
            return SYS_ERR(EPERM);
    }
    switch (num) {
    case  0: return sys_read(arg1, arg2, arg3);
    case 19: return sys_readv(arg1, arg2, arg3);
    case  1: return sys_write(arg1, arg2, arg3);
    case  2: return sys_open(arg1, arg2, arg3);
    case  3: return sys_close(arg1);
    case  4: return sys_stat(arg1, arg2);
    case  5: return sys_fstat(arg1, arg2);
    case  6: return sys_lstat(arg1, arg2);
    case  8: return sys_lseek(arg1, arg2, arg3);
    case 21: return sys_access(arg1, arg2);
    case 35: return sys_nanosleep(arg1, arg2);
    case 230: return sys_clock_nanosleep(arg1, arg2, arg3, arg4);
    case 24: return sys_sched_yield();
    case 10: return sys_mprotect(arg1, arg2, arg3);
    case 16: return sys_ioctl(arg1, arg2, arg3);
    case 22: return sys_pipe2(arg1, 0); /* pipe(2) = pipe2(pipefd, 0) */
    case 32: return sys_dup(arg1);
    case 33: return sys_dup2(arg1, arg2);
    case 292: return sys_dup3(arg1, arg2, arg3);
    case 98: return sys_getrusage(arg1, arg2);
    case  9: return sys_mmap(arg1, arg2, arg3, arg4, arg5, arg6);
    case 11: return sys_munmap(arg1, arg2);
    case 25: return sys_mremap(arg1, arg2, arg3, arg4, arg5);
    case 28: return sys_madvise(arg1, arg2, arg3);
    case 12: return sys_brk(arg1);
    case 72: return sys_fcntl(arg1, arg2, arg3);
    case 13: return sys_rt_sigaction(arg1, arg2, arg3, arg4);
    case 14: return sys_rt_sigprocmask(arg1, arg2, arg3, arg4);
    case 15: return sys_rt_sigreturn(frame);
    case 130: return sys_rt_sigsuspend(arg1, arg2);
    case 131: return sys_sigaltstack(arg1, arg2);   /* real alt signal stack */
    case 20: return sys_writev(arg1, arg2, arg3);
    case 39: return sys_getpid();
    case 56: return sys_clone(frame, arg1, arg2, arg3, arg4, arg5, arg1, arg2, arg3);
    case 57: return sys_fork(frame, arg1, arg2, arg3);
    /* vfork borrows the parent's address space until exec or exit. Preserve
     * the caller's registers even though the syscall takes no arguments. */
    case 58: return sys_vfork(frame, arg1, arg2, arg3);
    case 59: return sys_execve(frame, arg1, arg2, arg3);
    case 60: return sys_exit(arg1);
    case 61: /* wait4: refuse unsupported accounting before reaping. */
        if (arg4) return SYS_ERR(EOPNOTSUPP);
        return sys_waitpid(arg1, arg2, arg3);
    case 62: return sys_kill(arg1, arg2);
    case 234: return sys_tgkill(arg1, arg2, arg3);
    case 360: return sys_setfg(arg1);
    case 364: return sys_auth_session(arg1, arg2);
    case  79: return sys_getcwd(arg1, arg2);
    case  80: return sys_chdir(arg1);
    case 217: return sys_getdents64(arg1, arg2, arg3);
    case 102: return sys_getuid();
    case 104: return sys_getgid();
    case 105: return sys_setuid(arg1);
    case 106: return sys_setgid(arg1);
    /* There are no supplementary memberships to report or clear. */
    case 115: return (int32_t)arg1 < 0 ? SYS_ERR(EINVAL) : 0;  /* getgroups */
    case 116:  /* setgroups */
        if (arg1 > 65536) return SYS_ERR(EINVAL);
        return arg1 ? SYS_ERR(EOPNOTSUPP) : 0;
    case 107: return sys_geteuid();
    case 108: return sys_getegid();
    case 110: return sys_getppid();
    case  95: return sys_umask(arg1);
    case  97: return sys_getrlimit(arg1, arg2);
    case 109: return sys_setpgid(arg1, arg2);
    case 111: return sys_getpgrp();
    case 112: return sys_setsid();
    case 121: return sys_getpgid(arg1);
    case  63: return sys_uname(arg1);
    case 170: return sys_sethostname(arg1, arg2);
    case 158: return sys_arch_prctl(arg1, arg2);
    case 186: return sys_gettid();
    case 218: return sys_set_tid_address(arg1);
    case 231: return sys_exit_group(arg1);
    case 293: return sys_pipe2(arg1, arg2);
    case 290: return sys_eventfd2(arg1, arg2); /* eventfd2 */
    case 284: return sys_eventfd2(arg1, 0);    /* eventfd */
    case  82: return sys_rename(arg1, arg2);
    case  83: return sys_mkdir(arg1, arg2);
    case  84: return sys_rmdir(arg1);
    case  87: return sys_unlink(arg1);
    case  88: return sys_symlink(arg1, arg2);
    case  89: return sys_readlink(arg1, arg2, arg3);
    case  90: return sys_chmod(arg1, arg2);
    case  91: return sys_fchmod(arg1, arg2);
    case  92: return sys_chown(arg1, arg2, arg3);
    case  93: return sys_fchown(arg1, arg2, arg3);
    case  94: return sys_lchown(arg1, arg2, arg3);
    case  86: return sys_link(arg1, arg2);
    case 280: return sys_utimensat(arg1, arg2, arg3, arg4);
    case 257: return sys_openat(arg1, arg2, arg3, arg4);
    case 262: /* newfstatat: match the existing AArch64 CWD-only subset */
        if ((int32_t)arg1 != -100 || (arg4 & ~0x100ULL)) return SYS_ERR(ENOSYS);
        return (arg4 & 0x100) ? sys_lstat(arg2, arg3) : sys_stat(arg2, arg3);
    case 162: return sys_sync();
    case 165: return sys_mount(arg1, arg2, arg3, arg4, arg5);   /* mount   */
    case 166: return sys_umount(arg1, arg2);                    /* umount2 */
    case  74: case 75: return sys_fsync(arg1);
    case 227: return sys_clock_settime(arg1, arg2);
    case 228: return sys_clock_gettime(arg1, arg2);
    case  96: return sys_gettimeofday(arg1, arg2);
    case 201: return sys_time(arg1);
    case  41: return sys_socket(arg1, arg2, arg3);
    case  42: return sys_connect(arg1, arg2, arg3);
    case  43: return sys_accept(arg1, arg2, arg3);
    /* accept4(fd, addr, addrlen, flags): musl's accept() wrapper issues this on
     * x86_64. sys_accept4 applies SOCK_NONBLOCK/SOCK_CLOEXEC (arg4) to the
     * accepted fd — without it a close-on-exec accepted fd leaked across execve. */
    case 288: return sys_accept4(arg1, arg2, arg3, arg4);
    case  44: return sys_sendto(arg1, arg2, arg3, arg4, arg5, arg6);
    case  45: return sys_recvfrom(arg1, arg2, arg3, arg4, arg5, arg6);
    case  46: return sys_sendmsg(arg1, arg2, arg3);
    case  47: return sys_recvmsg(arg1, arg2, arg3);
    case  48: return sys_shutdown(arg1, arg2);
    case  49: return sys_bind(arg1, arg2, arg3);
    case  50: return sys_listen(arg1, arg2);
    case  51: return sys_getsockname(arg1, arg2, arg3);
    case  52: return sys_getpeername(arg1, arg2, arg3);
    case  53: return sys_socketpair(arg1, arg2, arg3, arg4);
    case  54: return sys_setsockopt(arg1, arg2, arg3, arg4, arg5);
    case  55: return sys_getsockopt(arg1, arg2, arg3, arg4, arg5);
    case   7: return sys_poll(arg1, arg2, arg3);
    case 271: return sys_ppoll(arg1, arg2, arg3, arg4, arg5);
    case  23: return sys_select(arg1, arg2, arg3, arg4, arg5);
    case 270: return sys_pselect6(arg1, arg2, arg3, arg4, arg5, arg6);
    case 291: return sys_epoll_create1(arg1);
    case 233: return sys_epoll_ctl(arg1, arg2, arg3, arg4);
    case 232: return sys_epoll_wait(arg1, arg2, arg3, arg4);
    /* Go's netpoller: it tries epoll_pwait2 (441) first and falls back to
     * epoll_pwait (281). Without these it cannot initialise and every network
     * operation blocks forever. */
    case 281: return sys_epoll_pwait(arg1, arg2, arg3, arg4, arg5);
    case 441: return sys_epoll_pwait2(arg1, arg2, arg3, arg4, arg5);
    case 500: return sys_netcfg(arg1, arg2, arg3, arg4);
    case 501: return sys_set_autologin(arg1);
    case 502: return sys_set_ntp(arg1);
    case 503: return sys_audio_volume(arg1);
    case 504: return sys_audio_stop();
    case 505: return sys_audio_position();
    case 506: return sys_hwmon(arg1);
    case 318: return sys_getrandom(arg1, arg2, arg3);
    case 202: return sys_futex(arg1, arg2, arg3, arg4, arg5, arg6);
    case 510: return sys_blkdev_list(arg1, arg2);
    case 522: return sys_media(arg1, arg2, arg3);
    case AEGIS_SYS_LOGIN_SCOPE: return sys_login_scope(frame, arg1, arg2);
    case 511: return sys_blkdev_io(arg1, arg2, arg3, arg4, arg5);
    case 518: return sys_vfs_confine(arg1);   /* retired: lexical scope was escapable */
    case 512: return sys_gpt_rescan(arg1);
    case 513: return sys_fb_map(arg1);
    case 514: return sys_spawn(arg1, arg2, arg3, arg4, arg5);
    case 515: return sys_fb_flush();
    case 524: return sys_fb_cursor(arg1, arg2, arg3, arg4);
    case 525: return sys_fb_present(arg1, arg2);
#ifdef CONFIG_NVIDIA_INFERENCE
    case 526: return sys_projection(arg1, arg2, arg3, arg4, arg5, arg6, 0);
    case 527: return sys_projection(arg1, arg2, arg3, arg4, arg5, arg6, 1);
    case 528: return sys_gpu_step(arg1, arg2, arg3, arg4, arg5, arg6);
    case 529: return sys_gpu_prefill(arg1, arg2, arg3, arg4, arg5, arg6);
    case 530: return sys_gpu_select(arg1, arg2, arg3, arg4, arg5, arg6);
    case 531: return sys_gpu_attention(arg1, arg2, arg3, arg4, arg5, arg6);
    case 532: return sys_gpu_dot_group(arg1, arg2, arg3, arg4, arg5, arg6);
    case 533: return sys_gpu_expert_chain(arg1, arg2, arg3, arg4, arg5, arg6);
#endif
    case 516: return sys_install_commit();
    case 517: return sys_admin_session(arg1);
    case 519: return sys_admin_session_active();  /* Aegis: query own admin session */
    case 520: return sys_cap_rights_limit(arg1, arg2, arg3);
    case AEGIS_SYS_ADMIN_SELF: return sys_admin_self(); /* explicit credential issuance */
    case 362: return sys_cap_query(arg1, arg2, arg3);
    /* Leave 363 unimplemented. Arbitrary cross-process grants bypass policy. */
    case  77: return sys_ftruncate(arg1, arg2);
    case 319: return sys_memfd_create(arg1, arg2);
    case 169: return sys_reboot(arg1);
    /* Demand paging means no swap alone cannot promise page residency.
     * Leave mlock, mlockall and prctl unimplemented. libc also unlocks
     * ranges during startup, which is valid with no outstanding locks. */
    case 150: return sys_munlock(arg1, arg2);
    case 152: return 0;  /* munlockall */
    case 160: return sys_prlimit64(0, arg1, arg2, 0); /* setrlimit */
    case  99: return sys_sysinfo(arg1);
    case 204: return sys_sched_getaffinity(arg1, arg2, arg3);
    case 302: return sys_prlimit64(arg1, arg2, arg3, arg4);
    case 294: return sys_inotify_init1(arg1);
    case 254: return sys_inotify_add_watch(arg1, arg2, arg3);
    case  17: return sys_pread64(arg1, arg2, arg3, arg4);
    case  18: return sys_pwrite64(arg1, arg2, arg3, arg4);
    case 324: /* membarrier: QUERY reports an empty set of commands. */
        return (arg1 == 0 && arg2 == 0) ? 0 : SYS_ERR(EINVAL);
    default:
        return SYS_ERR(ENOSYS);
    }
}
