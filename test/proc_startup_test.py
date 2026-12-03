#!/usr/bin/env python3
"""Host-execute actual initial-stack builder for ARM64 and x86 conventions."""
from pathlib import Path
import subprocess
import tempfile
ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / "kernel/proc/startup.c").read_text()
source = "\n".join(line for line in source.splitlines() if not line.startswith("#include"))
prefix = r'''
#include <stdint.h>
#include <stddef.h>
#include <assert.h>
#include <string.h>
#include "kernel/proc/elf.h"
#include "kernel/proc/startup.h"
#define USER_ADDR_MAX 0x0000ffffffffffffULL
#define VMM_FLAG_PRESENT 1
#define VMM_FLAG_WRITABLE 2
#define VMM_FLAG_USER 4
static uint8_t memory[4096];
static unsigned writes;
static int ready, writable=1;
static uint64_t vmm_pte_of_user_raw(uint64_t r,uint64_t va) {
    assert(r==1 && va==0x1000); return writable ? 7 : 5;
}
static int random_get_bytes(void *p,size_t n) {
    assert(n==16); if(!ready) return -11; memset(p,0x5a,n); return 0;
}
static void vmm_write_user_bytes(uint64_t r,uint64_t va,const void *p,uint64_t n) {
    assert(r==1 && va>=0x1000 && va+n<=0x2000);
    memcpy(memory+va-0x1000,p,n); writes++;
}
'''
main = r'''
int main(void) {
    for (uint64_t candidate=0x1000;candidate<0x1100;candidate+=8) {
        uint64_t aligned=proc_stack_pointer(candidate);
        assert(aligned<=candidate && candidate-aligned<16);
#ifdef __aarch64__
        assert(!(aligned&15));
#else
        assert((aligned&15)==8);
#endif
    }
    elf_load_result_t e={.entry=0x400078,.phdr_va=0x400040,.phdr_count=1};
    elf_load_result_t interp={.base=0x600000};
    uint64_t sp=0xdead;
    memset(memory,0xa5,sizeof(memory));
    assert(proc_initial_stack(1,&e,0,0x1000,0x2000,&sp)==-1);
    assert(!writes && sp==0xdead);
    ready=1; writable=0;
    assert(proc_initial_stack(1,&e,0,0x1000,0x2000,&sp)==-1 && !writes);
    writable=1;
    for(unsigned dynamic=0;dynamic<2;dynamic++) {
        assert(proc_initial_stack(1,&e,dynamic?&interp:0,0x1000,0x2000,&sp)==0);
#ifdef __aarch64__
        assert(!(sp&15));
#else
        assert((sp&15)==8);
#endif
        uint64_t words[30]; memcpy(words,memory+sp-0x1000,sizeof(words));
        assert(words[0]==1 && words[1]==0x2000-6 && !words[2] && !words[3]);
        assert(words[4]==3 && words[5]==0x400040 && words[6]==4 && words[7]==56);
        assert(words[8]==5 && words[9]==1 && words[10]==6 && words[11]==4096);
        assert(words[12]==7 && words[13]==(dynamic?0x600000:0));
        assert(words[14]==9 && words[15]==e.entry && words[26]==25);
        for(unsigned i=16;i<26;i+=2) assert(!words[i+1]);
        assert(!words[28] && !words[29]);
        assert(!memcmp(memory+4096-6,"-init",6));
        for(unsigned i=0;i<16;i++) assert(memory[words[27]-0x1000+i]==0x5a);
    }
}
'''
with tempfile.TemporaryDirectory(prefix="aegis-startup-") as directory:
    path=Path(directory)/"check.c"
    path.write_text(prefix+source+main)
    for arch in ("arm64","x86"):
        binary=Path(directory)/arch
        subprocess.run(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-I",str(ROOT),
                        *(["-D__aarch64__=1"] if arch=="arm64" else []),
                        str(path),"-o",str(binary)],check=True)
        subprocess.run([str(binary)],check=True)
print("PASS: actual ARM64/x86 initial stacks, complete auxv, entropy/permission refusals")
