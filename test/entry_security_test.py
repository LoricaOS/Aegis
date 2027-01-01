#!/usr/bin/env python3
"""Run production ELF/exec/TLS checks with host stubs; check trap-frame offsets."""
from pathlib import Path
import subprocess
import tempfile

from c_source import kernel_function as function

ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return (ROOT / path).read_text()


code = r'''
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "kernel/limits.h"
#include "kernel/proc/elf.h"
#include "kernel/arch/x86_64/idt.h"
#include "kernel/cap/cap.c"
#undef __unused
#define AEGIS_SPINLOCK_H
typedef unsigned long irqflags_t;
#include "kernel/fs/fs_ops.h"
void serial_write_string(const char *s) { (void)s; }
#define printk(...) ((void)0)
#define USER_ADDR_MAX 0x7fffffffffffULL
#define VMM_FLAG_USER 4ULL
#define VMM_FLAG_WRITABLE 2ULL
#define VMM_FLAG_NX (1ULL << 63)
#define VMA_ELF_TEXT 1
#define VMA_ELF_DATA 2
typedef struct aegis_process { void *vma_table; uint64_t pml4_phys; } aegis_process_t;
static unsigned allocations, mappings;
static uint64_t mapped[16];
static void *kva_alloc_pages(uint64_t n) {
    assert(n && n < 16); allocations++; return calloc(n, 4096);
}
static void kva_free_pages(void *p, uint64_t n) { assert(n == 1); free(p); }
static uint8_t frames[16][4096];
static uint64_t leaf_flags[16];
static int map_failure;
static unsigned freed, synced;
static uint64_t pmm_alloc_page(void) {
    assert(allocations < 16);
    memset(frames[allocations], 0xa5, 4096);
    return ++allocations * 4096;
}
static void pmm_free_page(uint64_t f) { assert(f == allocations*4096); freed++; }
static void *vmm_window_map(uint64_t f) { return frames[f/4096-1]; }
static void vmm_window_unmap(void) {}
static void arch_sync_icache_range(void *p, uint64_t n) {
    assert(p==frames[allocations-1] && n==4096); synced++;
}
static int vmm_try_map_user_page(uint64_t p, uint64_t a, uint64_t f, uint64_t flags) {
    assert(p==4096 && f==allocations*4096 && mappings<16);
    if (map_failure) return map_failure;
    for (unsigned i=0; i<mappings; i++) if (mapped[i]==a) return 1;
    leaf_flags[mappings]=flags;
    mapped[mappings++]=a;
    return 0;
}
static int vma_insert(aegis_process_t *p, uint64_t a, uint64_t n, uint32_t prot, uint8_t t) {
    (void)p; (void)a; (void)n; (void)prot; (void)t; return 0;
}

/* Test the loader against a real VFS handle with a memory-backed inode. */
static ext2_inode_t inode;
static uint32_t flags, ino;
static int execute, reads, closes, bytes;
static uint32_t file_id(const void *ops, void *priv) {
    assert(ops && priv == &inode); return ino;
}
static int check_perm(uint32_t id, uint16_t uid, uint16_t gid, int want) {
    assert(id == ino && uid == 10 && gid == 20 && want == 1);
    return execute ? 0 : -EACCES;
}
static int read_inode(uint32_t id, ext2_inode_t *out) {
    assert(id == ino); *out = inode; return 0;
}
static const fs_ops_t fs = {
    .ino_of = file_id, .check_perm = check_perm, .read_inode = read_inode
};
const fs_ops_t *g_rootfs = &fs;
static int read_image(void *priv, void *buf, uint64_t off, uint64_t len) {
    assert(priv == &inode && !off && len == 4);
    reads++;
    memcpy(buf, "ELF!", bytes);
    return bytes;
}
static void close_image(void *priv) { assert(priv == &inode); closes++; }
int vfs_open(const char *path, int mode, uint16_t create, vfs_file_t *file) {
    static const vfs_ops_t ops = { .read = read_image, .close = close_image };
    assert(mode == VFS_O_RDONLY && !create);
    if (!strcmp(path, "/missing")) return -ENOENT;
    *file = (vfs_file_t){.ops=&ops, .priv=&inode, .size=4, .kflags=flags};
    return 0;
}
'''
# Keep the complete ELF translation unit. Only its kernel headers need stubs.
code += "\n".join(line for line in read("kernel/proc/elf.c").splitlines()
                  if not line.startswith("#include")) + "\n"
code += function("kernel/syscall/sys_exec.c", "exec_gains_caps")
code += r'''
typedef struct { uint64_t fs_base, clear_child_tid; int is_user; } aegis_task_t;
static aegis_task_t task;
static aegis_task_t *sched_current(void) { return &task; }
static uint64_t installed_tls;
static void arch_set_fs_base(uint64_t a) { installed_tls=a; }
#define ARCH_SET_FS 0x1002
#define ARCH_GET_FS 0x1003
#define COPY_TO_USER(a,p) do { (void)(a); (void)(p); } while (0)
'''
code += function("kernel/syscall/sys_identity.c", "sys_arch_prctl")
code += r'''
static struct { Elf64_Ehdr eh; Elf64_Phdr ph[2]; uint8_t content[8801]; } image;
static void check_image(enum elf_image_kind kind, int expected) {
    void *buf = NULL;
    uint64_t pages = 0;
    reads = closes = 0;
    assert(elf_read_image("/file", 10, 20, kind, &buf, &pages) == expected);
    assert(closes == 1 && reads == (expected == 4 || expected == -EIO));
    if (expected == 4) {
        assert(pages == 1 && !memcmp(buf, "ELF!", 4));
        kva_free_pages(buf, pages);
    } else {
        assert(!buf && !pages);
    }
}
static void check_executable_files(void) {
    void *buf = NULL;
    uint64_t pages = 0;
    assert(elf_read_image("/missing",10,20,ELF_PROGRAM,&buf,&pages) == -ENOENT);
    assert(!closes);
    ino = 1; bytes = 4; execute = 1;
    inode.i_mode = S_IFREG | 0755;
    check_image(ELF_PROGRAM, 4);
    check_image(ELF_INTERPRETER, 4);
    check_image(ELF_PROTECTED_INTERPRETER, -EACCES);
    flags = VFS_KF_PROTECTED;
    check_image(ELF_PROTECTED_INTERPRETER, 4);
    inode.i_uid = 10;
    check_image(ELF_PROTECTED_INTERPRETER, -EACCES);
    inode.i_uid = 0; inode.i_mode |= 0020;
    check_image(ELF_INTERPRETER, -EACCES);
    flags = VFS_KF_NOEXEC;
    check_image(ELF_PROGRAM, -ENOEXEC);
    flags = 0; execute = 0;
    check_image(ELF_PROGRAM, -EACCES);
    execute = 1; bytes = 3;
    check_image(ELF_PROGRAM, -EIO);
    inode.i_mode = S_IFDIR | 0755;
    check_image(ELF_PROGRAM, -EACCES);
    ino = 0;
    check_image(ELF_PROGRAM, -EACCES);
}
static int load_at(uint64_t address, uint64_t bytes, uint64_t base) {
    memset(&image,0,sizeof(image));
    memcpy(image.eh.e_ident,"\177ELF",4); image.eh.e_ident[4]=2;
    image.eh.e_type=ET_EXEC; image.eh.e_machine=EM_CURRENT;
    image.eh.e_phoff=sizeof(Elf64_Ehdr); image.eh.e_phnum=1;
    image.eh.e_entry=address;
    image.ph[0].p_type=PT_LOAD; image.ph[0].p_flags=PF_X;
    image.ph[0].p_vaddr=address; image.ph[0].p_memsz=bytes;
    allocations=mappings=synced=freed=0;
    elf_load_result_t out;
    return elf_load(0,4096,(const uint8_t *)&image,sizeof(image),base,&out);
}
int main(void) {
    check_executable_files();
    uint64_t bad[]={AEGIS_USER_STACK_BASE, AEGIS_USER_STACK_BASE+1,
                    AEGIS_USER_STACK_TOP-1};
    for (unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);i++) {
        assert(load_at(bad[i],1,0)<0); assert(!allocations && !mappings);
        assert(load_at(bad[i]-INTERP_BASE,1,INTERP_BASE)<0);
        assert(!allocations && !mappings);
    }
    assert(load_at(AEGIS_USER_STACK_BASE-1,2,0)<0 && !allocations);
    assert(load_at(AEGIS_USER_STACK_BASE-4096,4096,0)==0 && mappings==1);
    assert(load_at(AEGIS_USER_STACK_TOP,4096,0)==0 && mappings==1);
    assert(load_at(0x400000,4096,0)==0 && mappings==1);
    assert(load_at(0x400059,12530,0)==0 && mappings==4 && synced==4);
    for (unsigned j=0; j<4; j++)
        for (unsigned i=0; i<4096; i++) assert(!frames[j][i]);
    allocations=mappings=synced=0;
    image.ph[0].p_offset = sizeof(image.eh) + sizeof(image.ph);
    image.ph[0].p_filesz = sizeof(image.content);
    for (unsigned i=0; i<sizeof(image.content); i++) image.content[i] = (i%249)+1;
    image.eh.e_phnum = 2;
    image.ph[1] = image.ph[0];
    image.ph[1].p_flags = PF_W;
    image.ph[1].p_vaddr += 0x4000;
    elf_load_result_t out;
    assert(!elf_load(NULL,4096,(const uint8_t *)&image,sizeof(image),0,&out));
    assert(mappings==8 && synced==4 && !freed);
    for (unsigned j=0; j<8; j++) {
        assert(leaf_flags[j]==(VMM_FLAG_USER | (j<4 ? 0 : VMM_FLAG_WRITABLE|VMM_FLAG_NX)));
        for (unsigned i=0; i<4096; i++) {
            unsigned offset = (j%4)*4096+i-0x59;
            assert(frames[j][i]==(offset<sizeof(image.content) ? image.content[offset] : 0));
        }
    }
    image.ph[1].p_vaddr = image.ph[0].p_vaddr + 4096;
    allocations=mappings=0;
    assert(elf_load(NULL,4096,(const uint8_t *)&image,sizeof(image),0,&out)<0);
    assert(allocations==5 && mappings==4 && freed==1);
    map_failure=-1;
    assert(load_at(0x400000,4096,0)<0 && allocations==1 && !mappings && freed==1);
    map_failure=0;
    assert(load_at(UINT64_MAX-4096,4096,INTERP_BASE)<0 && !allocations);
    cap_slot_t before[CAP_TABLE_SIZE]={0}, after[CAP_TABLE_SIZE]={0};
    assert(!exec_gains_caps(before,after));
    cap_grant(after,CAP_TABLE_SIZE,CAP_KIND_AUTH,CAP_RIGHTS_READ);
    assert(exec_gains_caps(before,after));
    cap_grant(before,CAP_TABLE_SIZE,CAP_KIND_AUTH,CAP_RIGHTS_READ|CAP_RIGHTS_WRITE);
    assert(!exec_gains_caps(before,after));
    after[0].rights=CAP_RIGHTS_READ|CAP_RIGHTS_WRITE;
    before[0].rights=CAP_RIGHTS_READ;
    cap_grant(before,CAP_TABLE_SIZE,CAP_KIND_AUTH,CAP_RIGHTS_WRITE);
    assert(exec_gains_caps(before,after)); /* disjoint slots do not combine */
    const uint64_t invalid[]={0x800000000000ULL,0x1000000000000ULL,UINT64_MAX};
    for (unsigned i=0;i<3;i++) {
        task.fs_base=installed_tls=0x1234;
        assert(sys_arch_prctl(ARCH_SET_FS,invalid[i])==SYS_ERR(EFAULT));
        assert(task.fs_base==0x1234 && installed_tls==0x1234);
    }
    assert(sys_arch_prctl(ARCH_SET_FS,0)==0 && !installed_tls);
    assert(sys_arch_prctl(ARCH_SET_FS,USER_ADDR_MAX)==0 && installed_tls==USER_ADDR_MAX);
    assert(offsetof(cpu_state_t,rip)+8==144);
    assert(offsetof(cpu_state_t,cs)+8==152);
    assert(offsetof(cpu_state_t,rsp)+8==168);
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix="aegis-entry-test-") as tmp:
    path = Path(tmp) / "entry.c"
    path.write_text(code)
    binary = Path(tmp) / "entry"
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined", "-I", str(ROOT),
                    "-iquote", str(ROOT / "kernel/core"), str(path),
                    "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True, timeout=10)

# Trap instructions cannot execute at host CPL3. Check the actual assembly
# choke points and the frame offsets exercised against cpu_state_t above.
isr = read("kernel/arch/x86_64/isr.asm")
entry = isr.split("isr_common_stub:\n", 1)[1].split("isr_post_dispatch:\n", 1)[0]
assert entry.index("cld") < entry.index("call isr_dispatch")
iret = isr.split("isr_post_dispatch:\n", 1)[1].split("    iretq", 1)[0]
assert iret.index("[rsp + 168]") < iret.index("pop  rax") < iret.index("swapgs")
sysret = read("kernel/arch/x86_64/syscall_entry.asm").split(".sig_sysret_done:\n", 1)[1]
assert sysret.index("shr  rcx, 47") < sysret.index("pop  rsp") < sysret.index("swapgs")
signal = function("kernel/syscall/sys_signal.c", "sys_rt_sigreturn")
assert "if (copy_from_user(&sf" in signal
assert "cs.rsp > USER_ADDR_MAX" in signal and "FRAME_SP(frame) > USER_ADDR_MAX" in signal
print("entry/exec security checks: PASS")
