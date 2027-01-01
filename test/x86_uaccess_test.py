#!/usr/bin/env python3
"""Run the x86 user-copy instructions against guard pages on an x86-64 Linux host."""
from c_source import ROOT, function, run_host_c

arch = (ROOT / "kernel/arch/x86_64/arch_smap.c").read_text()
code = r"""
#define _GNU_SOURCE
#include <assert.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

int arch_smap_enabled; /* The privileged STAC/CLAC path runs in the guest. */
int x86_erms;
typedef struct { uint64_t fault_pc, fixup_pc; } ex_entry_t;
extern const ex_entry_t __start_ex_table[] __asm__("__start___ex_table");
extern const ex_entry_t __stop_ex_table[] __asm__("__stop___ex_table");
"""
code += function(arch, "__uaccess_copy")
code += function(arch, "copy_string_chunk")
code += function(arch, "ex_table_lookup")
code += r"""
/* Use the same exception table and fixup addresses as the kernel. */
static volatile sig_atomic_t faults;
static void on_fault(int signo, siginfo_t *info, void *context)
{
    (void)signo;
    (void)info;
    ucontext_t *ctx = context;
    greg_t *ip = &ctx->uc_mcontext.gregs[REG_RIP];
    uintptr_t fixup = ex_table_lookup(*ip);
    if (!fixup || faults++) _exit(2);
    *ip = fixup;
}

enum { PAGE = 4096 };

static void check_strings(char *end)
{
    char other[64];
    faults = 0;
    assert(!copy_string_chunk(other, end, 0) && !faults);
    for (int n = 1; n <= 32; n++) {
        char *src = end - n;
        memset(src, 'x', n);
        memset(other, 'y', sizeof(other));
        faults = 0;
        assert(copy_string_chunk(other, src, n) == (unsigned)n && !faults);
        assert(!memcmp(other, src, n) && other[n] == 'y');
        assert(!copy_string_chunk(other, src, n + 1) && faults == 1);
        faults = 0;
        assert(!copy_string_chunk(src, other, n + 1) && faults == 1);
        faults = 0;
        src[n - 1] = 0;
        assert(copy_string_chunk(other, src, n + 1) == (unsigned)n && !faults);
        assert(!memcmp(other, src, n) && other[n] == 'y');
    }
}

static void check_copies(unsigned char *area)
{
    unsigned char other[2*PAGE] __attribute__((aligned(64)));
    for (int writing=0; writing<2; ++writing)
        for (int shift=0; shift<8; ++shift)
            for (int i=0; i<64; ++i) {
                int prefix = i < 32 ? i : PAGE + i - 32;
                unsigned char *edge = area + PAGE*2 - prefix;
                unsigned char *src = writing ? other+shift : edge;
                unsigned char *dst = writing ? edge : other+shift;
                memset(src, 0x5a, prefix);
                for (int extra=0; extra<16; ++extra) {
                    faults = 0;
                    memset(dst, 0x17, prefix + (writing ? 0 : 16));
                    assert(__uaccess_copy(dst, src, prefix+extra) == (uint64_t)extra);
                    assert(faults == (extra != 0));
                    assert(!memcmp(dst, src, prefix));
                    if (!writing)
                        for (int j=0; j<16; ++j) assert(dst[prefix+j] == 0x17);
                }
            }
}

int main(void)
{
    struct sigaction sa = {.sa_sigaction=on_fault, .sa_flags=SA_SIGINFO};
    assert(sigaction(SIGSEGV, &sa, NULL)==0);
    unsigned char *area = mmap(NULL, PAGE*3, PROT_READ|PROT_WRITE,
                               MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    assert(area != MAP_FAILED && !mprotect(area+2*PAGE, PAGE, PROT_NONE));
    for (x86_erms=0; x86_erms<2; ++x86_erms)
        check_copies(area);
    check_strings((char *)area + 2*PAGE);
    assert(!munmap(area, 3*PAGE));
}
"""
run_host_c(code, "-O2", "-no-pie")
print("x86 user copies, guard-page fixups and exact byte residuals: ok")
