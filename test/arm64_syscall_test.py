#!/usr/bin/env python3
"""Run the ARM64 dispatcher on the host and record the actual handler arguments."""

import os
from pathlib import Path
import re
import subprocess
import tempfile

from c_source import ROOT, kernel_function


# Generate recording handlers from the kernel declarations. Keep the expected
# Linux AArch64 numbers and argument order independent of the dispatch code.
program = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#ifndef __aarch64__
#define __aarch64__ 1
#endif
#include "kernel/syscall/syscall.h"
#include "kernel/include/aegis_errno.h"
#include "kernel/include/login_scope.h"
#include "kernel/cap/cap.h"

typedef struct { uint32_t last_syscall, is_user, login_stop; } aegis_task_t;
static aegis_task_t task = { .is_user = 1 };
static aegis_task_t *sched_current(void) { return &task; }
static aegis_task_t *current_proc(void) { return &task; }
static struct call { const char *name; uint64_t args[9]; } seen;
'''

for header in ("kernel/syscall/sys_impl.h", "kernel/fs/eventfd.h"):
    declarations = (ROOT / header).read_text()
    for name, params in re.findall(r"uint64_t\s+(sys_\w+)\s*\(([^()]*)\);", declarations):
        args = re.findall(r"\b(\w+)\s*(?:,|$)", params) if params != "void" else []
        values = ", ".join(f"(uint64_t){arg}" for arg in args) or "0"
        program += f"""
uint64_t {name}({params})
{{
    seen = (struct call){{__func__, {{{values}}}}};
    return 42;
}}
"""

program += kernel_function("kernel/syscall/syscall.c", "syscall_dispatch")
program += r'''
static syscall_frame_t frame;

#define CHECK(nr, handler, ...) do {                                          \
    assert(syscall_dispatch(&frame, nr, 1, 2, 3, 4, 5, 6) == 42);              \
    assert(!strcmp(seen.name, "sys_" #handler));                               \
    assert(!memcmp(seen.args, (uint64_t[9]){__VA_ARGS__}, sizeof(seen.args))); \
} while (0)

int main(void)
{
    CHECK(19, eventfd2, 1, 2);
    CHECK(20, epoll_create1, 1);
    CHECK(21, epoll_ctl, 1, 2, 3, 4);
    CHECK(22, epoll_pwait, 1, 2, 3, 4, 5);
    CHECK(23, dup, 1);
    CHECK(24, dup3, 1, 2, 3);
    CHECK(52, fchmod, 1, 2);
    CHECK(55, fchown, 1, 2, 3);
    assert(syscall_dispatch(&frame, 260, 1, 2, 3, 4, 0, 0) == SYS_ERR(EOPNOTSUPP));
    assert(syscall_dispatch(&frame, 260, 1, 2, 3, 0, 0, 0) == 42);
    assert(!strcmp(seen.name, "sys_waitpid") && seen.args[2] == 3);
    CHECK(123, sched_getaffinity, 1, 2, 3);
    CHECK(129, kill, 1, 2);
    CHECK(131, tgkill, 1, 2, 3);
    CHECK(133, rt_sigsuspend, 1, 2);
    CHECK(144, setgid, 1);
    CHECK(146, setuid, 1);
    CHECK(154, setpgid, 1, 2);
    CHECK(155, getpgid, 1);
    CHECK(157, setsid, 0);
    CHECK(161, sethostname, 1, 2);
    CHECK(163, getrlimit, 1, 2);
    CHECK(164, prlimit64, 0, 1, 2, 0);
    CHECK(166, umask, 1);
    CHECK(179, sysinfo, 1);
    CHECK(199, socketpair, 1, 2, 3, 4);
    CHECK(205, getpeername, 1, 2, 3);
    CHECK(220, clone, (uintptr_t)&frame, 1, 2, 3, 5, 4, 1, 2, 3);
    CHECK(242, accept4, 1, 2, 3, 4);
    CHECK(261, prlimit64, 1, 2, 3, 4);
    CHECK(441, epoll_pwait2, 1, 2, 3, 4, 5);

    /* No CWD-only handler may silently consume a real directory fd. */
    const unsigned cwd_only[] = {34, 35, 37, 38, 48, 53, 54, 78, 79, 276};
    for (unsigned i = 0; i < sizeof(cwd_only) / sizeof(cwd_only[0]); i++) {
        seen.name = NULL;
        assert(syscall_dispatch(&frame, cwd_only[i], 3, 2, 0, 0, 0, 0) == SYS_ERR(ENOSYS));
        assert(!seen.name);
    }
    assert(syscall_dispatch(&frame, 36, 1, 3, 2, 0, 0, 0) == SYS_ERR(ENOSYS));
    assert(syscall_dispatch(&frame, 37, -100, 1, 3, 2, 0, 0) == SYS_ERR(ENOSYS));
    assert(syscall_dispatch(&frame, 37, -100, 1, -100, 2, 0x400, 0) == SYS_ERR(ENOSYS));
    assert(syscall_dispatch(&frame, 35, -100, 1, 1, 0, 0, 0) == SYS_ERR(EINVAL));
    assert(syscall_dispatch(&frame, 54, -100, 1, 2, 3, 0x1000, 0) == SYS_ERR(ENOSYS));
    assert(syscall_dispatch(&frame, 79, -100, 1, 2, 0x1000, 0, 0) == SYS_ERR(ENOSYS));
    assert(!seen.name);
    assert(syscall_dispatch(&frame, 48, -100, 1, 2, 3, 4, 0) == 42);
    assert(!strcmp(seen.name, "sys_access") && seen.args[0] == 1 && seen.args[1] == 2);
    assert(syscall_dispatch(&frame, 53, -100, 1, 2, 3, 4, 0) == 42);
    assert(!strcmp(seen.name, "sys_chmod") && seen.args[0] == 1 && seen.args[1] == 2);

    /* renameat has no flags argument. Nonzero x4 must be ignored only there. */
    assert(syscall_dispatch(&frame, 38, -100, 2, -100, 4, 1, 0) == 42);
    assert(!strcmp(seen.name, "sys_rename") && seen.args[0] == 2 && seen.args[1] == 4);
    assert(syscall_dispatch(&frame, 276, -100, 2, -100, 4, 1, 0) == SYS_ERR(ENOSYS));
    assert(syscall_dispatch(&frame, 276, -100, 2, -100, 4, 0, 0) == 42);
    assert(!strcmp(seen.name, "sys_rename") && seen.args[0] == 2 && seen.args[1] == 4);
    assert(syscall_dispatch(&frame, 276, 3, 2, -100, 4, 0, 0) == SYS_ERR(ENOSYS));

    /* Validate dispatch as well as the empty groups/barrier queries. */
    CHECK(229, munlock, 1, 2);
    CHECK(233, madvise, 1, 2, 3);
    assert(syscall_dispatch(&frame, 158, 0, 0, 0, 0, 0, 0) == 0);
    assert(syscall_dispatch(&frame, 159, 0, 0, 0, 0, 0, 0) == 0);
    assert(syscall_dispatch(&frame, 159, 1, 2, 0, 0, 0, 0) == SYS_ERR(EOPNOTSUPP));
    assert(syscall_dispatch(&frame, 231, 1, 2, 3, 4, 5, 6) == 0);
    assert(syscall_dispatch(&frame, 283, 0, 0, 0, 0, 0, 0) == 0);
    assert(syscall_dispatch(&frame, 283, 1, 0, 0, 0, 0, 0) == SYS_ERR(EINVAL));

    /* Unsupported calls must not alias x86-64 operations. Include statx
     * (epoll_create1), tkill (sigsuspend), and the retired grant number. */
    const uint64_t unknown[] = {0, 1, 15, 28, 32, 33, 58, 60, 99, 130, 149, 156,
                                167, 228, 230, 234, 236, 284, 291, 293, 363, 509, UINT64_MAX};
    for (unsigned i = 0; i < sizeof(unknown) / sizeof(unknown[0]); i++)
        assert(syscall_dispatch(&frame, unknown[i], 1, 2, 3, 4, 5, 6) == SYS_ERR(ENOSYS));

    /* Existing LoricaOS binaries use these raw calls on both architectures. */
    CHECK(105, setuid, 1);
    CHECK(106, setgid, 1);
    CHECK(169, reboot, 1);
    assert(syscall_dispatch(&frame, 169, 0x1000, 0, 0, 0, 0, 0) == SYS_ERR(ENOSYS));
    CHECK(170, sethostname, 1, 2);
    CHECK(217, getdents64, 1, 2, 3);
    CHECK(360, setfg, 1);
    CHECK(362, cap_query, 1, 2, 3);
    CHECK(364, auth_session, 1, 2);
    CHECK(514, spawn, 1, 2, 3, 4, 5);
    CHECK(521, admin_self, 0);
    CHECK(523, login_scope, (uintptr_t)&frame, 1, 2);

    task.login_stop = 1;
    assert(syscall_dispatch(&frame, 220, 1, 2, 3, 4, 5, 6) == SYS_ERR(EPERM));
    assert(syscall_dispatch(&frame, 514, 1, 2, 3, 4, 5, 6) == SYS_ERR(EPERM));
    CHECK(56, openat, 1, 2, 3, 4);
    return 0;
}
'''

with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "dispatch"
    subprocess.run([os.getenv("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-I", ROOT, "-x", "c", "-", "-o", exe],
                   input=program, text=True, check=True)
    subprocess.run([exe], check=True, timeout=5)

print("ARM64 syscall dispatch checks: ok")
