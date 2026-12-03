#!/usr/bin/env python3
"""Actual setsid semantics and ARM64 translation; no authority is granted."""
from pathlib import Path
import subprocess
import tempfile
from apple_memory_handoff_test import ROOT

source = (ROOT / "kernel/syscall/sys_identity.c").read_text()
setter = source[source.index("uint64_t\nsys_setsid("):source.index("/* sys_getpgid")]
dispatch = (ROOT / "kernel/syscall/syscall.c").read_text()
translation = dispatch[dispatch.index("    switch (num)"):dispatch.index("#endif")]
assert "case 112: return sys_setsid();" in dispatch
prefix = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#define EPERM 1
#define ENOSYS 38
#define SYS_ERR(n) ((uint64_t)-(n))
typedef unsigned irqflags_t;
typedef struct {
    uint32_t pid, sid, pgid;
    uint64_t authority_epoch;
    uint64_t caps[8];
    int authenticated, admin_session;
} aegis_process_t;
static aegis_process_t proc;
static unsigned sched_lock;
static aegis_process_t *current_proc(void) { return &proc; }
static irqflags_t spin_lock_irqsave(unsigned *p) { assert(p==&sched_lock); return 42; }
static void spin_unlock_irqrestore(unsigned *p,irqflags_t f) { assert(p==&sched_lock && f==42); }
'''
mapper = r'''
static uint64_t translate(uint64_t num) {
    uint64_t arg1=0,arg2=0,arg3=0,arg4=0,arg5=0,arg6=0;
''' + translation + r'''
    (void)arg1; (void)arg2; (void)arg3; (void)arg4; (void)arg5; (void)arg6;
    return num;
}
'''
main = r'''
int main(void) {
    assert(translate(157)==112);
    assert(translate(154)==109 && translate(155)==121);
    assert(translate(112)==227); /* clock_settime must retain its mapping */
    proc.pid=19; proc.sid=proc.pgid=1; proc.authority_epoch=7;
    proc.caps[0]=0x12345678;
    assert(sys_setsid()==19);
    assert(proc.sid==19 && proc.pgid==19 && proc.authority_epoch==8);
    assert(proc.caps[0]==0x12345678 && !proc.authenticated && !proc.admin_session);
    aegis_process_t before=proc;
    assert(sys_setsid()==SYS_ERR(EPERM));
    assert(!memcmp(&before,&proc,sizeof(proc)));
}
'''
with tempfile.TemporaryDirectory(prefix="aegis-session-") as directory:
    path = Path(directory)/"check.c"
    binary = path.with_suffix("")
    path.write_text(prefix+setter+mapper+main)
    subprocess.run(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror",str(path),"-o",str(binary)],check=True)
    subprocess.run([str(binary)],check=True,timeout=5)
print("PASS: actual setsid identity/epoch/refusal/no-grant and ARM64 syscall translation")
