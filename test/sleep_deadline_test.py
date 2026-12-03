#!/usr/bin/env python3
"""Execute both actual sleep APIs near tick edges, with drift and early wakes."""
from pathlib import Path
import subprocess
import tempfile
from apple_memory_handoff_test import ROOT, function

source = (ROOT / "kernel/syscall/sys_time.c").read_text()
body = function(source, "sleep_until") + function(source, "sys_nanosleep")
body += "\n#define TIMER_ABSTIME 1\n" + function(source, "sys_clock_nanosleep")
prefix = r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
#define EINVAL 22
#define EFAULT 14
#define SYS_ERR(e) ((uint64_t)-(e))
typedef struct { uint64_t sleep_deadline; } aegis_task_t;
static aegis_task_t task;
static uint64_t now,ticks;
static unsigned blocks,mode,signalled;
static uint64_t arch_clock_mono_ns(void) { return now; }
static uint64_t arch_get_ticks(void) { return ticks; }
static aegis_task_t *sched_current(void) { return &task; }
static int signal_check_pending(void) { return signalled; }
static void arch_clock_gettime(uint64_t *s,uint64_t *n) {
    uint64_t rt=1000000000000ULL+now; *s=rt/1000000000; *n=rt%1000000000;
}
static void sched_block(void) {
    assert(++blocks<100);
    if(mode==1 && blocks==1) return;  /* raced wake, no elapsed time */
    ticks=task.sleep_deadline;
    now=mode==2?now+1000000:mode==3?now+50000000:ticks*10000000;
}
#define COPY_FROM_USER(out,p) do { \
    if(!(p)) { return SYS_ERR(EFAULT); } \
    memcpy((out),(void *)(uintptr_t)(p),sizeof(*(out))); \
} while(0)
'''
main = r'''
int main(void) {
    struct { int64_t tv_sec,tv_nsec; } req={0,20000000};
    for(mode=0;mode<4;mode++) {
        now=9900000; ticks=0; blocks=0;
        assert(sys_nanosleep((uintptr_t)&req,0)==0);
        assert(now>=29900000 && blocks && !task.sleep_deadline);
        now=9900000; ticks=0; blocks=0;
        assert(sys_clock_nanosleep(1,0,(uintptr_t)&req,0)==0);
        assert(now>=29900000 && blocks && !task.sleep_deadline);
    }
    mode=0; now=19000000; ticks=1; blocks=0;
    assert(sys_clock_nanosleep(1,1,(uintptr_t)&req,0)==0 && now>=20000000);
    blocks=0;
    assert(sys_clock_nanosleep(1,1,(uintptr_t)&req,0)==0 && !blocks);
    now=9900000; ticks=0; blocks=0;
    req.tv_sec=1000; req.tv_nsec=29900000;
    assert(sys_clock_nanosleep(0,1,(uintptr_t)&req,0)==0 && now>=29900000);
    req.tv_sec=0; req.tv_nsec=0; blocks=0;
    assert(sys_nanosleep((uintptr_t)&req,0)==0 && !blocks);
    req.tv_nsec=20000000; signalled=1;
    assert(sys_nanosleep((uintptr_t)&req,0)==0 && !blocks && !task.sleep_deadline);
    signalled=0;
    assert(sys_nanosleep(0,0)==SYS_ERR(EFAULT));
    assert(sys_clock_nanosleep(999,0,(uintptr_t)&req,0)==SYS_ERR(EINVAL));
    req.tv_nsec=1000000000;
    assert(sys_nanosleep((uintptr_t)&req,0)==SYS_ERR(EINVAL));
    req.tv_sec=INT64_MAX; req.tv_nsec=0;
    assert(sys_nanosleep((uintptr_t)&req,0)==SYS_ERR(EINVAL));
    assert(sys_clock_nanosleep(1,0,(uintptr_t)&req,0)==SYS_ERR(EINVAL));
    req.tv_sec=0; req.tv_nsec=100; now=UINT64_MAX-50;
    assert(sys_nanosleep((uintptr_t)&req,0)==SYS_ERR(EINVAL));
    assert(sys_clock_nanosleep(1,0,(uintptr_t)&req,0)==SYS_ERR(EINVAL));
}
'''
with tempfile.TemporaryDirectory(prefix="aegis-sleep-deadline-") as directory:
    path = Path(directory) / "check.c"
    binary = path.with_suffix("")
    path.write_text(prefix + body + main)
    subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    str(path), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True, timeout=5)
print("PASS: actual sleep APIs honor elapsed deadlines across tick phase/drift/wakes and overflow refusals")
