#!/usr/bin/env python3
"""Audit cache-on entry ordering; execute real ELF publication with dirty frame reuse.

Host/QEMU cannot model native stale I-cache behavior. These checks establish
the production ordering contract; the unchanged native runtime batch is still
required for hardware qualification.
"""
from pathlib import Path
import subprocess
import tempfile
from apple_memory_handoff_test import ROOT, function

start = ROOT / "kernel/arch/arm64/apple/kernel_start.S"
plain = subprocess.check_output(["cc","-E","-P","-x","assembler-with-cpp",str(start)],text=True)
enabled = subprocess.check_output(["cc","-E","-P","-x","assembler-with-cpp",
                                  "-DAPPLE_ICACHE_CHECKPOINT=1",str(start)],text=True)
assert "ic iallu" not in plain and "sctlr_el1" not in plain
ordered = ["mov sp, x1","dsb sy","ic iallu","dsb sy","isb",
           "mrs x1, sctlr_el1","orr x1, x1, #0x1000","msr sctlr_el1, x1","isb",
           "b apple_kernel_entry"]
position = 0
for instruction in ordered:
    position = enabled.index(instruction,position)+len(instruction)
sync = function((ROOT/"kernel/arch/arm64/arch.h").read_text(),"arch_sync_icache_range")
assert sync.index("dc cvau") < sync.index("dsb ish") < sync.index("ic ivau")
assert sync.index("ic ivau") < sync.index(r"dsb ish\n\tisb")
bridge = (ROOT/"kernel/arch/arm64/apple/kernel_bridge.c").read_text()
assert bridge.index("remove_blob_identity(q, physical)") < bridge.index("dc civac")
assert bridge.index("dc civac") < bridge.index("sctlr | 4ULL") < bridge.index("KERNEL_ENTRY)(&handoff)")

elf = (ROOT/"kernel/proc/elf.c").read_text()
prefix = r'''
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "kernel/limits.h"
#include "kernel/proc/elf.h"
#define printk(...) ((void)0)
#define USER_ADDR_MAX 0x0000ffffffffffffULL
#define VMM_FLAG_USER 4ULL
#define VMM_FLAG_WRITABLE 2ULL
#define VMM_FLAG_NX (1ULL<<63)
#define VMA_ELF_TEXT 1
#define VMA_ELF_DATA 2
typedef struct aegis_process { void *vma_table; } aegis_process_t;
_Alignas(4096) static uint8_t frame[4096];
static unsigned allocations,mappings,syncs,retired,sequence,expected_byte,executable;
static void *kva_alloc_pages(uint64_t n) {
    assert(n==1); allocations++; memset(frame,0xa5,sizeof(frame)); return frame;
}
static void kva_unmap_keep_frames(void *p,uint64_t n) {
    assert(p==frame && n==1 && mappings==1 && sequence==2);
    retired++; sequence=3;
}
static uint64_t kva_page_phys(void *p) { assert(p==frame); return (uintptr_t)p; }
static uint64_t vmm_phys_of_user_raw(uint64_t root,uint64_t va) {
    assert(root==4096); (void)va; return 0;
}
static void arch_sync_icache_range(void *p,uint64_t n) {
    assert(p==frame && n==4096 && !mappings && !retired && sequence==0 && executable);
    for(unsigned i=0;i<4096;i++)
        assert(frame[i]==(i>=32 && i<48?expected_byte:0));
    syncs++; sequence=1;
}
static void vmm_map_user_page(uint64_t root,uint64_t va,uint64_t physical,uint64_t flags) {
    assert(root==4096 && va==0x400000 && physical==(uintptr_t)frame);
    assert(flags&VMM_FLAG_USER);
    assert(!((flags&VMM_FLAG_WRITABLE) && !(flags&VMM_FLAG_NX)));
    assert(executable ? syncs==1 && sequence==1 && !(flags&VMM_FLAG_NX) :
                        !syncs && !sequence && (flags&VMM_FLAG_NX));
    mappings++; sequence=2;
}
static int vma_insert(aegis_process_t *p,uint64_t va,uint64_t n,uint32_t prot,uint8_t type) {
    (void)p;(void)va;(void)n;(void)prot;(void)type; return 0;
}
'''
body = elf[elf.index("/* ELF64 header */"):elf.index("/* elf_interp_trusted")]
body += function(elf,"elf_load")
main = r'''
static struct { Elf64_Ehdr eh; Elf64_Phdr ph; uint8_t payload[16]; } image;
static int load(unsigned flags,unsigned byte) {
    memset(&image,0,sizeof(image));
    memcpy(image.eh.e_ident,"\177ELF",4); image.eh.e_ident[4]=2;
    image.eh.e_type=ET_EXEC; image.eh.e_machine=EM_CURRENT;
    image.eh.e_phoff=sizeof(Elf64_Ehdr); image.eh.e_phnum=1;
    image.eh.e_entry=0x400020;
    image.ph.p_type=PT_LOAD; image.ph.p_flags=flags;
    image.ph.p_vaddr=0x400020; image.ph.p_memsz=64;
    image.ph.p_offset=offsetof(__typeof__(image),payload); image.ph.p_filesz=16;
    memset(image.payload,byte,sizeof(image.payload));
    allocations=mappings=syncs=retired=sequence=0;
    expected_byte=byte; executable=!!(flags&PF_X);
    elf_load_result_t result;
    return elf_load(0,4096,(const uint8_t *)&image,sizeof(image),0,&result);
}
int main(void) {
    for(unsigned byte=1;byte<4;byte++) {
        assert(load(PF_X,byte*0x33)==0);
        assert(allocations==1 && mappings==1 && syncs==1 && retired==1 && sequence==3);
    }
    assert(load(PF_W,0x55)==0 && !syncs && retired==1);
    assert(load(PF_X|PF_W,0x66)<0 && !allocations && !mappings && !syncs);
}
'''
with tempfile.TemporaryDirectory(prefix="aegis-icache-publication-") as directory:
    path = Path(directory)/"check.c"
    binary = path.with_suffix("")
    path.write_text(prefix+body+main)
    subprocess.run(["cc","-std=gnu11","-O2","-Wall","-Wextra","-Werror","-D__aarch64__",
                    "-I",str(ROOT),str(path),"-o",str(binary)],check=True)
    subprocess.run([str(binary)],check=True,timeout=5)
print("PASS: cache-on high-entry barriers, unchanged cache-off entry and actual ELF sync-before-execute/dirty-frame reuse/W^X")
