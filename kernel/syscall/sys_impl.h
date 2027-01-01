/* sys_impl.h — internal header for syscall TU communication.
 * Not exported beyond kernel/syscall/. Each sys_*.c includes this. */
#pragma once

#include "syscall.h"
#include "syscall_util.h"
#include "uaccess.h"
#include "../mm/uaccess_user.h"   /* COPY_FROM_USER / COPY_TO_USER (+ _checked) */
#include "../limits.h"
#include "../include/aegis_errno.h"
#include "../include/login_scope.h"
#include "../fs/vfs.h"       /* k_stat_t (emit_stat below) */
#include <stdint.h>
#include <stddef.h>

/* Arch-specific asm labels used by fork/proc stack frame construction.
 * x86-64: isr_post_dispatch (ISR return path after ctx_switch).
 * ARM64: fork_child_return (restores EL0 frame and ERETs). */
#ifdef __aarch64__
extern void fork_child_return(void);
#else
extern void isr_post_dispatch(void);
#endif

/* emit_stat — the ONE copy-out for every stat-family syscall: repacks k_stat_t
 * (x86-64 field order) into the per-arch struct stat musl expects. Defined in
 * sys_file.c; sys_lstat in sys_meta.c must use it too. */
uint64_t emit_stat(uint64_t uptr, const k_stat_t *ks);

/* ── Common defines ─────────────────────────────────────────────────────── */

#ifndef MAP_SHARED
#define MAP_SHARED      0x01
#define MAP_PRIVATE     0x02
#define MAP_FIXED       0x10
#define MAP_ANONYMOUS   0x20
#define PROT_READ       0x01
#define PROT_WRITE      0x02
#define PROT_EXEC       0x04
#endif

#define WNOHANG  1
#define WUNTRACED 2

#ifndef ARCH_SET_FS
#define ARCH_SET_FS 0x1002
#define ARCH_GET_FS 0x1003
#endif

/* errno names (ERANGE/EBADF/ENOTDIR/EISDIR/…) come from aegis_errno.h,
 * included above — the single source of truth. */

/* ── Shared types ───────────────────────────────────────────────────────── */

typedef struct {
    uint64_t iov_base;   /* user pointer */
    uint64_t iov_len;
} aegis_iovec_t;

/* linux_dirent64 matches the Linux kernel structure exactly. */
typedef struct {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[1];  /* flexible — actual size determined by d_reclen */
} __attribute__((packed)) linux_dirent64_t;

/* execve_argbuf_t — argv+envp working storage allocated from kva.
 *
 * FLAT string buffers (not [N][256]): a single argv string can be large — a
 * shell run as a `make` recipe interpreter gets the WHOLE recipe as one arg
 * (`stsh -c "<400-char gcc line>"`), and a link step passes ~150 object args.
 * A [N][256] layout truncated the recipe at 255 bytes (dropping the trailing
 * source file → "gcc: input from standard input") and capped argv at 64. The
 * flat buffer bounds the TOTAL bytes instead, POSIX ARG_MAX style, so it serves
 * both few-long-args and many-short-args. Overflow → copy fails (E2BIG-ish),
 * never silent truncation. kva-allocated: too large for a 4-page kernel stack. */
#define EXECVE_MAX_ARGV      1024
#define EXECVE_MAX_ENV       256
#define EXECVE_ARGV_STRBYTES (128 * 1024)
#define EXECVE_ENV_STRBYTES  (64 * 1024)
/* Most launches fit each vector's text into one page. Larger vectors
 * retain their full limits in an independent KVA allocation. */
typedef struct {
    char  local[4096];
    char *large;
} exec_strings_t;

/* A nested interpreter retains the script path and optional argument of
 * every earlier level. Keep them in the spare space of the KVA buffer. */
#define EXECVE_MAX_SCRIPTS 4
typedef struct {
    char path[256], arg[256];
} exec_script_t;

typedef struct {
    exec_strings_t argv_strs, env_strs;
    char    *argv_ptrs[EXECVE_MAX_ARGV + 1];
    uint64_t str_ptrs[EXECVE_MAX_ARGV];    /* lengths, then user addresses */
    char    *env_ptrs[EXECVE_MAX_ENV + 1];
    uint64_t env_str_ptrs[EXECVE_MAX_ENV]; /* lengths, then user addresses */
    exec_script_t scripts[EXECVE_MAX_SCRIPTS];
} execve_argbuf_t;

#define EXECVE_ARGBUF_PAGES 8

/* Value single-sourced in limits.h (AEGIS_MAX_PROCESSES). */
#define MAX_PROCESSES AEGIS_MAX_PROCESSES

/* ── Fork count accessors (sys_process.c owns the state) ─────────────── */
uint32_t proc_fork_count(void);
struct aegis_process;
int proc_child_limit_reached(struct aegis_process *parent);
void     proc_inc_fork_count(void);

/* ── Path helpers (sys_file.c) ──────────────────────────────────────────── */
/* Includes the NUL on success. Zero means the reserved final byte was
 * used to terminate a truncated string. Negative errno on fault. */
int copy_user_string(char *dst, uint64_t src, uint32_t capacity);
int copy_path_from_user(char *kpath, uint64_t user_ptr, uint32_t bufsz);
/* Like copy_path_from_user but resolves a relative result against proc->cwd. */
int copy_path_resolved(char *kpath, uint64_t user_ptr, uint32_t bufsz);
int stat_copy_path(uint64_t user_ptr, char *out, uint32_t bufsz);

/* sensitive_write_gate (sys_meta.c) — fail-closed authority check for mutating a
 * security-sensitive inode, keyed on the RESOLVED inode number so symlink/".."
 * aliases cannot bypass it.  `ino` is the resolved source/target inode of a
 * mutator (rename/unlink/link/symlink/chmod/chown/utimes/…); pass 0 for "no such
 * inode" (unresolved) — that is allowed.  Returns 0 if permitted, else a negative
 * errno:
 *   - /etc/shadow, /etc/aegis/admin  → require CAP_KIND_AUTH   (mirrors vfs_open)
 *   - /etc/passwd, /etc/group        → require an admin_session (account DB)
 * Only user processes are gated; kernel-internal callers pass through. */
int sensitive_write_gate(uint32_t ino);

/* ── sys_io.c ───────────────────────────────────────────────────────────── */
uint64_t sys_write(uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t sys_writev(uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t sys_read(uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t sys_readv(uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t sys_close(uint64_t a1);

/* ── sys_memory.c ───────────────────────────────────────────────────────── */
uint64_t sys_brk(uint64_t a1);
uint64_t sys_mmap(uint64_t a1, uint64_t a2, uint64_t a3,
                  uint64_t a4, uint64_t a5, uint64_t a6);
uint64_t sys_munmap(uint64_t a1, uint64_t a2);
uint64_t sys_madvise(uint64_t addr, uint64_t len, uint64_t advice);
uint64_t sys_munlock(uint64_t addr, uint64_t len);
uint64_t sys_mprotect(uint64_t a1, uint64_t a2, uint64_t a3);

/* ── sys_process.c ──────────────────────────────────────────────────────── */
uint64_t sys_exit(uint64_t a1);
uint64_t sys_exit_group(uint64_t a1);
uint64_t sys_clone(syscall_frame_t *frame, uint64_t flags, uint64_t child_stack,
                   uint64_t ptid, uint64_t ctid, uint64_t tls,
                   uint64_t u_rdi, uint64_t u_rsi, uint64_t u_rdx);
uint64_t sys_fork(syscall_frame_t *frame, uint64_t u_rdi, uint64_t u_rsi, uint64_t u_rdx);
uint64_t sys_login_scope(syscall_frame_t *frame, uint64_t op, uint64_t generation);
uint64_t sys_vfork(syscall_frame_t *frame, uint64_t u_rdi, uint64_t u_rsi, uint64_t u_rdx);
uint64_t sys_waitpid(uint64_t a1, uint64_t a2, uint64_t a3);

/* ── sys_exec.c ────────────────────────────────────────────────────────── */
uint64_t sys_execve(syscall_frame_t *frame,
                    uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t sys_spawn(uint64_t path, uint64_t argv, uint64_t envp, uint64_t stdio_fd, uint64_t cap_mask);

/* ── sys_identity.c ────────────────────────────────────────────────────── */
uint64_t sys_getpid(void);
uint64_t sys_gettid(void);
uint64_t sys_getppid(void);
uint64_t sys_set_tid_address(uint64_t a1);
uint64_t sys_arch_prctl(uint64_t a1, uint64_t a2);
uint64_t sys_setuid(uint64_t uid_arg);
uint64_t sys_setgid(uint64_t gid_arg);
uint64_t sys_getuid(void);
uint64_t sys_geteuid(void);
uint64_t sys_getgid(void);
uint64_t sys_getegid(void);
uint64_t sys_reboot(uint64_t cmd);
uint64_t sys_sysinfo(uint64_t buf);
uint64_t sys_hwmon(uint64_t ubuf);
uint64_t sys_sched_getaffinity(uint64_t pid, uint64_t len, uint64_t mask);
uint64_t sys_prlimit64(uint64_t pid, uint64_t res, uint64_t newp, uint64_t oldp);
uint64_t sys_inotify_init1(uint64_t flags);
uint64_t sys_inotify_add_watch(uint64_t fd, uint64_t path, uint64_t mask);
uint64_t sys_pread64(uint64_t fd, uint64_t buf, uint64_t count, uint64_t off);
uint64_t sys_pwrite64(uint64_t fd, uint64_t buf, uint64_t count, uint64_t off);


/* ── sys_adminconf.c ───────────────────────────────────────────────────── */
uint64_t sys_set_autologin(uint64_t enable);
uint64_t sys_set_ntp(uint64_t enable);

/* ── sys_io.c ──────────────────────────────────────────────────────────── */
uint64_t sys_audio_volume(uint64_t pct);
uint64_t sys_audio_stop(void);
uint64_t sys_audio_position(void);

/* ── sys_hostname.c ────────────────────────────────────────────────────── */
uint64_t sys_sethostname(uint64_t name_uptr, uint64_t len);
void     hostname_get(char *out, uint32_t n);
/* hostname_set — kernel-internal setter (no cap check). For boot-time config
 * sources such as fw_cfg opt/aegis.hostname. len clamped to HOSTNAME_MAX. */
void     hostname_set(const char *name, uint32_t len);

/* ── sys_cap.c ─────────────────────────────────────────────────────────── */
uint64_t sys_auth_session(uint64_t uid_arg, uint64_t gid_arg);
/* sys_cap_grant_runtime (363) removed — see kernel/syscall/sys_cap.c. */
uint64_t sys_cap_query(uint64_t pid_arg, uint64_t buf_uptr, uint64_t buflen);

/* ── sys_file.c ─────────────────────────────────────────────────────────── */
uint64_t sys_open(uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t sys_openat(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4);
uint64_t sys_getcwd(uint64_t a1, uint64_t a2);
uint64_t sys_chdir(uint64_t a1);
uint64_t sys_stat(uint64_t a1, uint64_t a2);
uint64_t sys_fstat(uint64_t a1, uint64_t a2);
uint64_t sys_access(uint64_t a1, uint64_t a2);
uint64_t sys_ioctl(uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t sys_fcntl(uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t sys_lseek(uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t sys_pipe2(uint64_t a1, uint64_t a2);
uint64_t sys_dup(uint64_t a1);
uint64_t sys_dup2(uint64_t a1, uint64_t a2);
uint64_t sys_dup3(uint64_t oldfd, uint64_t newfd, uint64_t flags);
uint64_t sys_getrusage(uint64_t who, uint64_t ubuf);
uint64_t sys_sync(void);
uint64_t sys_fsync(uint64_t fd);
uint64_t sys_mount(uint64_t source, uint64_t target, uint64_t fstype,
                   uint64_t mountflags, uint64_t data);
uint64_t sys_umount(uint64_t target, uint64_t flags);
void mount_selftest(void);
uint64_t sys_vfs_confine(uint64_t path);
uint64_t sys_cap_rights_limit(uint64_t fd, uint64_t rights, uint64_t confine);
uint64_t sys_sigaltstack(uint64_t ss, uint64_t old_ss);
uint64_t sys_mremap(uint64_t old_addr, uint64_t old_size, uint64_t new_size,
                    uint64_t flags, uint64_t new_addr);

/* ── sys_time.c ────────────────────────────────────────────────────────── */
uint64_t sys_nanosleep(uint64_t a1, uint64_t a2);
uint64_t sys_clock_nanosleep(uint64_t clk_id, uint64_t flags, uint64_t req_uptr, uint64_t rem_uptr);
uint64_t sys_sched_yield(void);
uint64_t sys_tgkill(uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t sys_clock_gettime(uint64_t clk_id, uint64_t timespec_uptr);
uint64_t sys_gettimeofday(uint64_t tv_uptr, uint64_t tz_uptr);
uint64_t sys_time(uint64_t seconds_uptr);
uint64_t sys_clock_settime(uint64_t clk_id, uint64_t timespec_uptr);

/* ── sys_dir.c ─────────────────────────────────────────────────────────── */
uint64_t sys_getdents64(uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t sys_mkdir(uint64_t a1, uint64_t a2);
uint64_t sys_rmdir(uint64_t a1);
uint64_t sys_unlink(uint64_t a1);
uint64_t sys_rename(uint64_t a1, uint64_t a2);

/* ── sys_meta.c ────────────────────────────────────────────────────────── */
uint64_t sys_lstat(uint64_t arg1, uint64_t arg2);
uint64_t sys_symlink(uint64_t arg1, uint64_t arg2);
uint64_t sys_readlink(uint64_t arg1, uint64_t arg2, uint64_t arg3);
uint64_t sys_chmod(uint64_t arg1, uint64_t arg2);
uint64_t sys_fchmod(uint64_t arg1, uint64_t arg2);
uint64_t sys_chown(uint64_t arg1, uint64_t arg2, uint64_t arg3);
uint64_t sys_fchown(uint64_t arg1, uint64_t arg2, uint64_t arg3);
uint64_t sys_utimensat(uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4);
uint64_t sys_link(uint64_t arg1, uint64_t arg2);
int resolve_path(const char *kpath, const char *cwd, char *out, uint32_t outsz);
uint64_t sys_lchown(uint64_t arg1, uint64_t arg2, uint64_t arg3);

/* ── sys_signal.c ───────────────────────────────────────────────────────── */
uint64_t sys_rt_sigaction(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4);
uint64_t sys_rt_sigprocmask(uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4);
uint64_t sys_rt_sigreturn(syscall_frame_t *frame);
uint64_t sys_rt_sigsuspend(uint64_t a1, uint64_t a2);
uint64_t sys_kill(uint64_t a1, uint64_t a2);
uint64_t sys_setfg(uint64_t a1);

/* ── sys_socket.c ───────────────────────────────────────────────────────── */
uint64_t sys_socket(uint64_t domain, uint64_t type, uint64_t proto);
uint64_t sys_bind(uint64_t fd, uint64_t addr, uint64_t addrlen);
uint64_t sys_listen(uint64_t fd, uint64_t backlog);
uint64_t sys_accept(uint64_t fd, uint64_t addr, uint64_t addrlen);
uint64_t sys_accept4(uint64_t fd, uint64_t addr, uint64_t addrlen, uint64_t flags);
uint64_t sys_connect(uint64_t fd, uint64_t addr, uint64_t addrlen);
uint64_t sys_sendto(uint64_t fd, uint64_t buf, uint64_t len,
                    uint64_t flags, uint64_t addr, uint64_t addrlen);
uint64_t sys_recvfrom(uint64_t fd, uint64_t buf, uint64_t len,
                      uint64_t flags, uint64_t addr, uint64_t addrlen);
uint64_t sys_sendmsg(uint64_t fd, uint64_t msg, uint64_t flags);
uint64_t sys_recvmsg(uint64_t fd, uint64_t msg, uint64_t flags);
uint64_t sys_shutdown(uint64_t fd, uint64_t how);
uint64_t sys_getsockname(uint64_t fd, uint64_t addr, uint64_t addrlen);
uint64_t sys_getpeername(uint64_t fd, uint64_t addr, uint64_t addrlen);
uint64_t sys_socketpair(uint64_t domain, uint64_t type, uint64_t proto, uint64_t sv);
uint64_t sys_setsockopt(uint64_t fd, uint64_t level, uint64_t optname,
                        uint64_t optval, uint64_t optlen);
uint64_t sys_getsockopt(uint64_t fd, uint64_t level, uint64_t optname,
                        uint64_t optval, uint64_t optlen);
uint64_t sys_poll(uint64_t fds, uint64_t nfds, uint64_t timeout_ms);
uint64_t sys_ppoll(uint64_t fds, uint64_t nfds, uint64_t ts_ptr,
                   uint64_t sigmask, uint64_t sigsetsize);
uint64_t sys_select(uint64_t nfds, uint64_t rfds, uint64_t wfds,
                    uint64_t efds, uint64_t timeout);
uint64_t sys_pselect6(uint64_t nfds, uint64_t rfds, uint64_t wfds,
                      uint64_t efds, uint64_t ts_ptr, uint64_t sigmask);
uint64_t sys_epoll_create1(uint64_t flags);
uint64_t sys_epoll_ctl(uint64_t epfd, uint64_t op, uint64_t fd, uint64_t event);
uint64_t sys_epoll_wait(uint64_t epfd, uint64_t events,
                        uint64_t maxevents, uint64_t timeout_ms);
/* epoll_wait + signal mask. Go's netpoller needs these (441 preferred, 281
 * fallback); a non-NULL sigmask is REFUSED, not ignored. See sys_poll.c. */
uint64_t sys_epoll_pwait(uint64_t epfd, uint64_t events, uint64_t maxevents,
                         uint64_t timeout_ms, uint64_t sigmask);
uint64_t sys_epoll_pwait2(uint64_t epfd, uint64_t events, uint64_t maxevents,
                          uint64_t ts_ptr, uint64_t sigmask);
uint64_t sys_netcfg(uint64_t op, uint64_t arg1, uint64_t arg2, uint64_t arg3);

/* ── Process group / session / resource syscalls (sys_identity.c) ───────── */
uint64_t sys_setpgid(uint64_t pid_arg, uint64_t pgid_arg);
uint64_t sys_getpgrp(void);
uint64_t sys_setsid(void);
uint64_t sys_getpgid(uint64_t pid_arg);
uint64_t sys_umask(uint64_t mask);
uint64_t sys_getrlimit(uint64_t resource, uint64_t rlim_ptr);
uint64_t sys_uname(uint64_t buf_uptr);

/* ── sys_random.c ──────────────────────────────────────────────────────── */
uint64_t sys_getrandom(uint64_t buf, uint64_t buflen, uint64_t flags);

/* ── sys_disk.c ────────────────────────────────────────────────────────── */
uint64_t sys_blkdev_list(uint64_t arg1, uint64_t arg2);
uint64_t sys_media(uint64_t op, uint64_t ptr, uint64_t value);
uint64_t sys_blkdev_io(uint64_t arg1, uint64_t arg2, uint64_t arg3,
                        uint64_t arg4, uint64_t arg5);
uint64_t sys_gpt_rescan(uint64_t arg1);
uint64_t sys_fb_map(uint64_t arg1);
uint64_t sys_fb_flush(void);
uint64_t sys_fb_cursor(uint64_t op, uint64_t x, uint64_t y, uint64_t image);
uint64_t sys_fb_present(uint64_t rects, uint64_t count);
#ifdef CONFIG_NVIDIA_INFERENCE
uint64_t sys_projection(uint64_t input, uint64_t weights, uint64_t output,
                        uint64_t n, uint64_t k, uint64_t descriptor, int resident);
uint64_t sys_gpu_expert_chain(uint64_t activations, uint64_t handles, uint64_t dst,
                              uint64_t count, uint64_t tokens, uint64_t token_index);
uint64_t sys_gpu_dot_group(uint64_t activations, uint64_t handles, uint64_t dst,
                           uint64_t n, uint64_t k, uint64_t count);
uint64_t sys_gpu_attention(uint64_t lhs, uint64_t rhs, uint64_t dst,
                           uint64_t m, uint64_t n, uint64_t descriptor);
uint64_t sys_gpu_step(uint64_t input, uint64_t rotation, uint64_t logits,
                      uint64_t layout, uint64_t position, uint64_t sequence);
uint64_t sys_gpu_select(uint64_t input, uint64_t rotation, uint64_t winner,
                        uint64_t layout, uint64_t position, uint64_t sequence);
uint64_t sys_gpu_prefill(uint64_t input, uint64_t rotation, uint64_t rows,
                         uint64_t layout, uint64_t position, uint64_t sequence);
#endif
uint64_t sys_install_commit(void);
uint64_t sys_admin_session(uint64_t on);
uint64_t sys_admin_self(void);
uint64_t sys_admin_session_active(void);

/* ── memfd / ftruncate (sys_memory.c) ──────────────────────────────────── */
uint64_t sys_memfd_create(uint64_t name, uint64_t flags);
uint64_t sys_ftruncate(uint64_t fd, uint64_t length);

/* ── futex.c ───────────────────────────────────────────────────────────── */
uint64_t sys_futex(uint64_t a1, uint64_t a2, uint64_t a3,
                   uint64_t a4, uint64_t a5, uint64_t a6);
