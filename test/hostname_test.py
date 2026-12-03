#!/usr/bin/env python3
"""Execute actual hostname setter: capability, bounds and failed-copy atomicity."""
from pathlib import Path
import subprocess
import tempfile
from apple_memory_handoff_test import ROOT

source = (ROOT / "kernel/syscall/sys_hostname.c").read_text()
setter = source[source.index("uint64_t\nsys_sethostname("):]
dispatch = (ROOT / "kernel/syscall/syscall.c").read_text()
assert "case 161: num = 170; break;" in dispatch
assert "case 170: return sys_sethostname(arg1, arg2);" in dispatch
prefix = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#define HOSTNAME_MAX 64
#define CAP_TABLE_SIZE 8
#define CAP_KIND_POWER 1
#define CAP_RIGHTS_WRITE 2
#define EPERM 1
#define EFAULT 14
#define EINVAL 22
#define SYS_ERR(e) ((uint64_t)-(e))
typedef struct { int caps[CAP_TABLE_SIZE]; } aegis_process_t;
static aegis_process_t proc;
static int allowed=1,valid=1,copy_failure=0;
static struct { char name[65]; uint32_t len; } s_host;
#define WITH_LOCKED(lock,h) for (__typeof__(lock) h=(lock); h; h=0)
static aegis_process_t *current_proc(void) { return &proc; }
static int cap_check(int *caps,int count,int kind,int rights) {
    assert(caps==proc.caps && count==8 && kind==1 && rights==2);
    return !allowed;
}
static int user_ptr_valid(uint64_t p,uint64_t n) { return p && n<=64 && valid; }
static int copy_from_user(void *out,const void *p,uint64_t n) {
    if(copy_failure) { memset(out,'x',n); return -1; }
    memcpy(out,p,n); return 0;
}
'''
main = r'''
int main(void) {
    const char name[]="lorica";
    memcpy(s_host.name,"aegis",6); s_host.len=5;
    allowed=0;
    assert(sys_sethostname((uintptr_t)name,6)==SYS_ERR(EPERM));
    allowed=1;
    assert(sys_sethostname((uintptr_t)name,65)==SYS_ERR(EINVAL));
    valid=0;
    assert(sys_sethostname((uintptr_t)name,6)==SYS_ERR(EFAULT));
    valid=1; copy_failure=1;
    assert(sys_sethostname((uintptr_t)name,6)==SYS_ERR(EFAULT));
    assert(!strcmp(s_host.name,"aegis") && s_host.len==5);
    copy_failure=0;
    assert(sys_sethostname((uintptr_t)name,6)==0);
    assert(!strcmp(s_host.name,"lorica") && s_host.len==6);
    assert(sys_sethostname(0,0)==0 && !s_host.name[0] && !s_host.len);
}
'''
with tempfile.TemporaryDirectory(prefix="aegis-hostname-") as directory:
    path = Path(directory) / "check.c"
    binary = path.with_suffix("")
    path.write_text(prefix + setter + main)
    subprocess.run(["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                    str(path), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True, timeout=5)
print("PASS: hostname capability/bounds/uaccess/atomicity and ARM64 dispatch mapping")
