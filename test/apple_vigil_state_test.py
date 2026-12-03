#!/usr/bin/env python3
"""Execute actual startup observer/capability guard, with CPU/uaccess mocks."""
from pathlib import Path
import subprocess
import tempfile
from apple_memory_handoff_test import ROOT, function

prefix=r'''
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "kernel/arch/arm64/apple/kernel_vigil.h"
#include "kernel/cap/cap.h"
#include "kernel/mm/vmm.h"
#include "kernel/limits.h"
#define USER_ADDR_MAX 0x0000ffffffffffffULL
typedef struct {
    struct { uint8_t *stack_base; uint64_t kernel_stack_top; int is_user,on_cpu; } task;
    uint64_t pml4_phys;
    uint32_t pid,tgid;
    cap_slot_t caps[CAP_TABLE_SIZE];
} process_t;
_Alignas(16) static uint8_t stack[16384];
static process_t proc,*init=&proc;
static void *current=&proc.task;
static uint64_t observed_root=0x100000,code_flags=VMM_FLAG_PRESENT|VMM_FLAG_USER;
static uint64_t stack_flags=VMM_FLAG_PRESENT|VMM_FLAG_USER|VMM_FLAG_WRITABLE|VMM_FLAG_NX;
static char output[128];
static uint64_t output_size;
static int marker,readable=1;
static const char good[]="[PROF] 1 ms vigil-enter\n";
static const char *message=good;
volatile struct apple_vigil_report apple_vigil_report;
static void *sched_current(void) { return current; }
uint64_t vmm_pte_of_user_raw(uint64_t root,uint64_t va) {
    assert(root==observed_root);
    return va<0x500000 ? code_flags : stack_flags;
}
static int user_ptr_readable(uint64_t p,uint64_t n) {
    return readable && p==0x12340000 && n<128;
}
static int copy_from_user(void *out,const void *p,uint64_t n) {
    assert((uintptr_t)p==0x12340000); memcpy(out,message,n); return 0;
}
static _Noreturn void stop(uint64_t reason) {
    assert(reason<=15);
    exit(70+(int)reason);
}
'''
main=r'''
static void call(cpu_state_t *s,uint64_t nr,uint64_t result) {
    s->x[8]=nr;
    apple_vigil_before_sync(s,0x15ULL<<26);
    s->x[0]=result;
    apple_vigil_syscall_result(s);
}
int main(int argc,char **argv) {
    assert(argc==2);
    const char *n=argv[1];
    init->task.stack_base=stack;
    init->task.kernel_stack_top=(uintptr_t)stack+sizeof(stack);
    init->task.is_user=1;
    init->pid=init->tgid=1;
    init->pml4_phys=observed_root;
    const uint32_t k[]={CAP_KIND_VFS_OPEN,CAP_KIND_VFS_WRITE,CAP_KIND_VFS_READ,
        CAP_KIND_IPC,CAP_KIND_PROC_READ,CAP_KIND_THREAD_CREATE,CAP_KIND_POWER};
    const uint32_t r[]={1,2,1,1,3,1,3};
    for(unsigned i=0;i<7;i++) { init->caps[i].kind=k[i]; init->caps[i].rights=r[i]; }
    apple_vigil_report.stage=2;
    cpu_state_t *s=(cpu_state_t *)(stack+4096);
    s->spsr=0xa00003c0; s->sp_el0=AEGIS_USER_STACK_TOP-1024; s->elr=0x400104;
    s->x[8]=96;
    uint64_t esr=0x15ULL<<26;
    if(!strcmp(n,"foreign-frame")) s=(cpu_state_t *)(uintptr_t)1;
    else if(!strcmp(n,"foreign-task")) current=NULL;
    else if(!strcmp(n,"wrong-root")) observed_root+=4096;
    else if(!strcmp(n,"kernel-mode")) s->spsr|=5;
    else if(!strcmp(n,"unmasked")) s->spsr&=~0x40ULL;
    else if(!strcmp(n,"extra-cap")) { init->caps[8].kind=CAP_KIND_NET_SOCKET; init->caps[8].rights=1; }
    else if(!strcmp(n,"wrong-rights")) init->caps[4].rights=1;
    else if(!strcmp(n,"duplicate-cap")) init->caps[8]=init->caps[0];
    else if(!strcmp(n,"fault")) esr=0x24ULL<<26;
    else if(!strcmp(n,"writable-code")) code_flags|=VMM_FLAG_WRITABLE;
    else if(!strcmp(n,"executable-stack")) stack_flags&=~VMM_FLAG_NX;
    else if(!strcmp(n,"budget")) apple_vigil_report.svcs=65;
    else if(!strcmp(n,"exec-mmap")) { s->x[8]=222; s->x[2]=4; s->x[3]=0x22; }
    else if(!strcmp(n,"fixed-mmap")) { s->x[8]=222; s->x[2]=3; s->x[3]=0x32; }
    else if(!strcmp(n,"fork")) s->x[8]=220;
    else if(!strcmp(n,"exec")) s->x[8]=221;
    else if(!strcmp(n,"reboot")) s->x[8]=169;
    else if(!strcmp(n,"exit")) s->x[8]=93;
    else if(!strcmp(n,"network")) s->x[8]=198;
    else if(!strcmp(n,"input")) s->x[8]=63;
    else if(!strcmp(n,"bad-result")) { call(s,96,(uint64_t)-22); assert(0); }
    else if(!strcmp(n,"wrong-tid")) { call(s,96,0); assert(0); }
    else if(!strcmp(n,"bad-clock")) { call(s,113,1); assert(0); }
    else {
        call(s,96,1); call(s,113,0);
        s->x[8]=64; s->x[0]=1; s->x[1]=0x12340000; s->x[2]=sizeof(good)-1;
        if(!strcmp(n,"wrong-fd")) s->x[0]=0;
        else if(!strcmp(n,"bad-pointer")) readable=0;
        else if(!strcmp(n,"bad-marker")) message="[FAIL] 1 ms vigil-enter\n";
        else assert(!strcmp(n,"valid") || !strcmp(n,"short-write"));
        apple_vigil_before_sync(s,esr);
        s->x[0]=!strcmp(n,"short-write") ? 1 : sizeof(good)-1;
        apple_vigil_syscall_result(s);
        assert(0);
    }
    apple_vigil_before_sync(s,esr);
    assert(0);
}
'''
source=(ROOT/"kernel/arch/arm64/apple/kernel_vigil.c").read_text()
before=function(source,"apple_vigil_before_sync")
old='__asm__ volatile("mrs %0, ttbr0_el1" : "=r"(root));'
assert before.count(old)==1
before=before.replace(old,"root=observed_root;")
body=function(source,"baseline_caps")+before+function(source,"apple_vigil_syscall_result")
cases={"valid":70,"foreign-frame":72,"foreign-task":72,"wrong-root":72,"kernel-mode":72,
       "unmasked":72,"extra-cap":73,"wrong-rights":73,"duplicate-cap":73,"fault":74,
       "writable-code":75,"executable-stack":76,"budget":77,"exec-mmap":78,"fixed-mmap":78,
       "fork":81,"exec":81,"reboot":81,"exit":81,"network":81,"input":81,
       "bad-result":82,"wrong-tid":82,"bad-clock":82,
       "wrong-fd":79,"bad-pointer":79,"bad-marker":80,"short-write":83}
def run_cases():
    with tempfile.TemporaryDirectory(prefix="aegis-vigil-state-") as directory:
        path=Path(directory)/"check.c"; binary=path.with_suffix("")
        path.write_text(prefix+body+main)
        subprocess.run(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-I",str(ROOT),
                        str(path),"-o",str(binary)],check=True)
        for name,expected in cases.items():
            result=subprocess.run([str(binary),name],timeout=5)
            assert result.returncode==expected,(name,result.returncode,expected)
    print(f"PASS: {len(cases)} actual vigil observer/capability/source/refusal cases")

if __name__ == "__main__":
    run_cases()
