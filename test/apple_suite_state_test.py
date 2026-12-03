#!/usr/bin/env python3
"""Execute actual batch collector, authority/frame and syscall-scope guards."""
from pathlib import Path
import subprocess
import tempfile
from apple_memory_handoff_test import ROOT, function

source = (ROOT / "kernel/arch/arm64/apple/kernel_suite.c").read_text()
prefix = r'''
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "kernel/arch/arm64/apple/kernel_suite.h"
#include "kernel/cap/cap.h"
#include "kernel/mm/vmm.h"
#include "kernel/limits.h"
#define PROC_MAX_FDS 64
#define USER_ADDR_MAX 0x0000ffffffffffffULL
typedef struct aegis_process {
    struct { uint8_t *stack_base; uint64_t kernel_stack_top; int is_user,on_cpu;
             void *next; } task;
    uint64_t pml4_phys;
    uint32_t pid,tgid,authenticated,admin_session,admin_session_firstboot;
    cap_slot_t caps[CAP_TABLE_SIZE];
    char exe_path[256];
} aegis_process_t;
static aegis_process_t process;
static aegis_process_t *current_proc(void) { return &process; }
_Alignas(16) static uint8_t stack[16384];
static uint64_t observed_root=0x100000;
static uint64_t code_flags=VMM_FLAG_PRESENT|VMM_FLAG_USER;
static uint64_t stack_flags=VMM_FLAG_PRESENT|VMM_FLAG_USER|VMM_FLAG_NX|VMM_FLAG_WRITABLE;
volatile struct apple_suite_report apple_suite_report;
volatile uint64_t apple_suite_trace[256][4];
static unsigned published;
static int panic_snapshot_only;
static uint64_t pmm_free_pages(void) { assert(!panic_snapshot_only); return 10000; }
volatile uint64_t apple_qr_suite[12],apple_kernel_atomic_report[4];
static const uint8_t apple_suite_blob_start[32]={[26]=0x40};
static void apple_qr_progress(const char *phase,const volatile uint64_t *atomic) {
    assert(atomic==apple_kernel_atomic_report);
    assert(!strcmp(phase,"suite-running") || !strcmp(phase,"suite-fatal")); published++;
}
static void arch_disable_irq(void) {}
static void probe_puts(const char *text) { assert(text); }
static _Noreturn void halt(uint64_t reason) { assert(reason<=17); exit(70+(int)reason); }
static void apple_memory_rootfs(uint64_t *pa,uint64_t *n) { *pa=1; *n=1; }
static void *arch_dmap(uint64_t pa) { assert(pa==1); return &process; }
static void cryptroot_sha256(const void *p,uint64_t n,uint8_t *out) {
    assert(p==&process && n==1); memset(out,0,32);
}
#define APPLE_ROOTFS_HASH_BYTES {0}
static int copy_from_user(void *out,const void *in,uint64_t n) {
    if ((uintptr_t)in < 4096) return -1;
    memcpy(out,in,n); return 0;
}
uint64_t vmm_pte_of_user_raw(uint64_t root,uint64_t va) {
    assert(root==observed_root); return va<0x500000?code_flags:stack_flags;
}
static int kernel_file(const char *path,char *out,unsigned max) {
    const char *text=!strcmp(path,"/run/vigil.pid")?"1\n":"start mode=text";
    assert(strlen(text)+1<max); strcpy(out,text); return strlen(text);
}
'''
globals_start = source.index("static struct {")
globals_end = source.index("static void publish", globals_start)
body = source[globals_start:globals_end]
body += function(source, "publish")
body += function(source, "equal") + function(source, "record")
panic = function(source, "apple_suite_kernel_panic").replace(
    'for (;;) __asm__ volatile("wfe");',
    'assert(apple_suite_report.stage==255 && apple_qr_suite[10]==16 && '
    'apple_qr_suite[9]==1234 && apple_suite_report.passed==1); exit(86);')
assert "__asm__" not in panic
body += panic
body += function(source, "contains") + function(source, "authority")
# Existing extractor intentionally accepts void/int; this helper returns uint8_t.
path = source.index("static uint8_t path_kind(")
path_end = source.index("\nstatic void check_frame", path)
body += source[path:path_end]
frame = function(source, "check_frame").replace(
    '__asm__ volatile("mrs %0, ttbr0_el1" : "=r"(root));', "root=observed_root;")
before = function(source, "apple_suite_before_sync")
before = before.replace('__asm__ volatile("mrs %0, cntpct_el0" : "=r"(count));', "count=1;")
before = before.replace('__asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));', "frequency=1;")
before = before.replace('__asm__ volatile("mrs %0, far_el1" : "=r"(address));', "address=0x700000;")
assert "__asm__" not in frame + before
body += frame + before
body += function(source, "apple_suite_syscall_result")
main = r'''
static void setup(unsigned pid) {
    memset(&process,0,sizeof(process));
    process.pid=process.tgid=pid;
    exec_baseline[pid]=pid!=1;
    process.pml4_phys=observed_root;
    process.task.stack_base=stack;
    process.task.kernel_stack_top=(uintptr_t)stack+sizeof(stack);
    process.task.is_user=1;
    const unsigned kinds[]={CAP_KIND_VFS_OPEN,CAP_KIND_VFS_WRITE,CAP_KIND_VFS_READ,
        CAP_KIND_IPC,CAP_KIND_THREAD_CREATE,CAP_KIND_PROC_READ,CAP_KIND_POWER};
    const unsigned rights[]={1,2,1,1,1,3,3};
    for(unsigned i=0;i<(pid==1?7:5);i++) {
        process.caps[i].kind=kinds[i]; process.caps[i].rights=rights[i];
    }
}
int main(int argc,char **argv) {
    assert(argc==2);
    const char *name=argv[1];
    setup(2);
    apple_suite_report.stage=2; apple_suite_report.owner=2;
    cpu_state_t *s=(cpu_state_t *)(stack+4096);
    s->spsr=0xa00003c0; s->elr=0x400100; s->sp_el0=AEGIS_USER_STACK_TOP-1024;
    s->x[8]=113; s->x[0]=1;
    if(!strcmp(name,"aggregate")) {
        record(0,0); record(1,3); record(2,0); record(3,5); record(4,0);
        assert(apple_suite_report.passed==21 && apple_suite_report.failed==10);
        assert(apple_suite_report.results==0x15131 && apple_suite_report.first==259);
        assert(published==5); return 0;
    }
    if(!strcmp(name,"panic")) {
        panic_snapshot_only=1; apple_suite_report.free=1234; apple_suite_report.passed=1;
        apple_suite_kernel_panic("fixture panic");
    }
    if(!strcmp(name,"duplicate")) { record(1,3); record(1,0); assert(0); }
    if(!strcmp(name,"record-range")) { record(10,0); assert(0); }
    if(!strcmp(name,"init-authority")) { setup(1); assert(authority(&process)); return 0; }
    if(!strcmp(name,"empty-authority")) {
        exec_baseline[2]=0;
        memset(process.caps,0,sizeof(process.caps)); assert(authority(&process)); return 0;
    }
    if(!strcmp(name,"exec-transition") || !strcmp(name,"exec-fake-entry") ||
       !strcmp(name,"exec-wrong-path") || !strcmp(name,"exec-error-no-refresh")) {
        exec_baseline[2]=0; pending[2].nr=221;
        strcpy(process.exe_path,!strcmp(name,"exec-wrong-path")?"/bin/other":"/bin/configure");
        s->x[0]=0; s->elr=!strcmp(name,"exec-fake-entry")?0x400004:0x400000;
        if(!strcmp(name,"exec-error-no-refresh")) {
            memset(process.caps,0,sizeof(process.caps)); s->x[0]=(uint64_t)-2;
        }
        apple_suite_syscall_result(s);
        assert(exec_baseline[2]==(s->x[0]==0)); return 0;
    }
    if(!strcmp(name,"power-bypass") || !strcmp(name,"disk-bypass") ||
       !strcmp(name,"capless-write") || !strcmp(name,"denied-write")) {
        pending[2].nr=!strcmp(name,"power-bypass")?161:
                      !strcmp(name,"disk-bypass")?510:64;
        if(pending[2].nr==64) {
            exec_baseline[2]=0; memset(process.caps,0,sizeof(process.caps));
        }
        s->x[0]=!strcmp(name,"denied-write")?(uint64_t)-1:0;
        apple_suite_syscall_result(s); return 0;
    }
    if(!strcmp(name,"extra-authority")) process.caps[6]=(cap_slot_t){CAP_KIND_POWER,3};
    if(!strcmp(name,"inherited-baseline")) exec_baseline[2]=0;
    if(!strcmp(name,"zero-after-exec")) memset(process.caps,0,sizeof(process.caps));
    if(!strcmp(name,"admin")) process.admin_session=1;
    if(!strcmp(name,"auth")) process.authenticated=1;
    if(!strcmp(name,"duplicate-cap")) process.caps[6]=process.caps[0];
    if(!strcmp(name,"rights")) process.caps[0].rights=3;
    if(!strcmp(name,"wrong-root")) observed_root+=4096;
    if(!strcmp(name,"frame")) s=(cpu_state_t *)(uintptr_t)1;
    if(!strcmp(name,"unmasked")) s->spsr&=~0x40ULL;
    if(!strcmp(name,"writable-code")) code_flags|=VMM_FLAG_WRITABLE;
    if(!strcmp(name,"executable-stack")) stack_flags&=~VMM_FLAG_NX;
    if(!strcmp(name,"cow-stack")) stack_flags=(stack_flags&~VMM_FLAG_WRITABLE)|VMM_FLAG_COW;
    if(!strcmp(name,"budget")) apple_suite_report.calls=2048;
    if(!strcmp(name,"input")) { s->x[8]=63; s->x[0]=0; }
    if(!strcmp(name,"untracked-fd")) { s->x[8]=63; s->x[0]=3; }
    if(!strcmp(name,"unknown")) s->x[8]=198;
    if(!strcmp(name,"fork-flags")) { s->x[8]=220; s->x[0]=0x1000011; }
    if(!strcmp(name,"exec-mmap")) { s->x[8]=222; s->x[2]=7; s->x[3]=0x22; }
    if(!strcmp(name,"arbitrary-path") || !strcmp(name,"device")) {
        s->x[8]=56; s->x[0]=-100ULL;
        s->x[1]=(uintptr_t)(!strcmp(name,"device")?"/dev/nvme0":"/etc/shadow");
    }
    if(!strcmp(name,"exec-path")) { s->x[8]=221; s->x[0]=(uintptr_t)"/proc/cmdline"; }
    if(!strcmp(name,"oversized")) {
        s->x[8]=64; s->x[0]=1; s->x[2]=4097;
    }
    const char *line="[S]0:0\n";
    if(!strcmp(name,"report-order")) line="[S]1:0\n";
    if(!strcmp(name,"report-owner")) apple_suite_report.owner=3;
    if(!strcmp(name,"report-order") || !strcmp(name,"report-owner") ||
       !strcmp(name,"report-valid")) {
        s->x[8]=64; s->x[0]=1; s->x[1]=(uintptr_t)line; s->x[2]=7;
    }
    apple_suite_before_sync(s,0x15ULL<<26);
    if(!strcmp(name,"report-valid")) assert(pending[2].result && !pending[2].code);
    return 0;
}
'''
cases = {"aggregate":0, "panic":86, "duplicate":71, "record-range":71, "init-authority":0,
         "power-bypass":87, "disk-bypass":87, "capless-write":87, "denied-write":0,
         "inherited-baseline":75, "zero-after-exec":75,
         "exec-transition":0, "exec-fake-entry":75, "exec-wrong-path":75,
         "exec-error-no-refresh":0,
         "empty-authority":0, "extra-authority":75, "admin":75, "auth":75,
         "duplicate-cap":75, "rights":75, "wrong-root":75, "frame":75,
         "unmasked":75, "writable-code":75, "executable-stack":75, "cow-stack":0,
         "budget":76, "input":79, "untracked-fd":79, "unknown":81,
         "fork-flags":80, "exec-mmap":78, "arbitrary-path":74, "device":74,
         "exec-path":80, "oversized":79, "report-order":79, "report-owner":79,
         "report-valid":0}
def run_cases(program, cases):
    with tempfile.TemporaryDirectory(prefix="aegis-suite-state-") as directory:
        path = Path(directory) / "check.c"
        binary = path.with_suffix("")
        path.write_text(program)
        subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-I", str(ROOT), str(path), "-o", str(binary)], check=True)
        for name, expected in cases.items():
            completed = subprocess.run([str(binary), name], timeout=5)
            assert completed.returncode == expected, (name, completed.returncode, expected)


if __name__ == "__main__":
    run_cases(prefix + body + main, cases)
    print(f"PASS: {len(cases)} actual batch collector/authority/frame/scope cases")
