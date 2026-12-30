#!/usr/bin/env python3
"""Host checks for generated kernel symbols and both saved-frame layouts."""

from itertools import product
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from c_source import ROOT, function

core = ROOT / "kernel/core"
sched = (ROOT / "kernel/sched/sched.c").read_text()
program = r'''
#include "arch.h"
#include "printk.h"
#include "stackshot.h"
#include <stdarg.h>
#include <stdio.h>

#ifdef COUNT
const uint32_t ksym_count = COUNT;
const uint64_t ksym_addrs[] = {0x2000, 0x2020};
const char *const ksym_names[] = {"first", "second"};
#endif

void printk(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
}

typedef struct {
    uint64_t sp, kernel_stack_top;
    uint8_t *stack_base;
} aegis_task_t;

#undef __aarch64__
#if TEST_ARM64
#define __aarch64__ 1
#endif
'''
start = sched.index("struct switch_frame {")
program += sched[start:sched.index("};", start) + 2] + "\n"
program += function(sched, "dump_saved_stack")
program += r'''
int main(void)
{
    uint64_t frames[] = {
        (uint64_t)&frames[2], 0x1fff,  /* before the first symbol */
        (uint64_t)&frames[4], 0x2000,
        (uint64_t)&frames[6], 0x2023,
        (uint64_t)&frames[0], 0xfff,   /* outside the kernel */
    };
    print_backtrace_from((uint64_t)frames, 8);
    print_backtrace_from((uint64_t)&frames[2], 1);
    print_backtrace_from((uint64_t)frames, 0);
    print_backtrace_from(0xff8, 1);
    print_backtrace_from(0x1001, 1);
    print_backtrace_from(UINT64_MAX - 7, 1);

    /* Set up the raw words in ctx_switch restore order, independent of
     * the C decoder. Only one full caller record fits before the top. */
    _Static_assert(sizeof(struct switch_frame) == (TEST_ARM64 ? 12 : 7) * 8,
                   "ctx_switch frame size");
    _Alignas(16) uint64_t stack[20] = {0};
    stack[TEST_ARM64 ? 0 : 4] = (uintptr_t)&stack[16];
    stack[TEST_ARM64 ? 1 : 6] = 0x2010;
    stack[16] = (uintptr_t)&stack[17];
    stack[17] = 0x2000;
    stack[18] = 0x2023;
    aegis_task_t t = { .sp = (uintptr_t)stack, .stack_base = (uint8_t *)stack,
                       .kernel_stack_top = (uintptr_t)&stack[18] };
    dump_saved_stack(&t);
    stack[TEST_ARM64 ? 0 : 4] = 0x2000;  /* outside this task's stack */
    dump_saved_stack(&t);

    /* A truncated switch frame must be rejected before either load. */
    t.stack_base = (uint8_t *)0x1000;
    t.sp = 0x1000;
    t.kernel_stack_top = t.sp + (TEST_ARM64 ? 11 : 6) * 8;
    dump_saved_stack(&t);
}
'''

with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    (tmp / "arch.h").write_text("#define ARCH_KERNEL_VIRT_BASE 0x1000UL\n")
    cc = [os.getenv("HOSTCC", "cc"), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
          "-I", tmp, "-I", core]
    if sys.platform == "darwin":
        # Darwin's uint64_t is unsigned long long.
        cc.append("-Wno-format")

    # Use the real generator and lookup code. Only nm's sorted input is
    # synthetic, so this works without a cross compiler or a prior build.
    nm = tmp / "nm"
    nm.write_text('#!/bin/sh\n[ "$1" = -n ] || exit 1\ncat "$2"\nexit "$NM_STATUS"\n')
    nm.chmod(0o755)
    elf = tmp / "kernel.elf"
    ignored = "                 w undefined\n0000000000001000 T low\n"
    records = ignored + """ffffffff80001000 T first
ffffffff80001008 D data
ffffffff80001010 t local.isra.1
ffffffff80001018 T invalid-name
ffffffff80001020 W last
"""
    for symbols, status in [(records, 0), (records, 1), (ignored, 0)]:
        elf.write_text(symbols)
        generated = subprocess.run(
            ["sh", ROOT / "tools/gen-ksyms.sh", elf], text=True, capture_output=True,
            check=True, timeout=10, env=dict(os.environ, NM=str(nm), NM_STATUS=str(status)))
        if status or symbols == ignored:
            # Even a partial dump with plausible records must be discarded.
            if generated.stdout.strip() or "no symbol table" not in generated.stderr:
                raise AssertionError(generated)
            continue
        (tmp / "ksyms.c").write_text(generated.stdout)
        (tmp / "lookup.c").write_text(r"""
#include "ksym.h"
#include <string.h>
extern const uint32_t ksym_count;
void printk(const char *fmt, ...) { (void)fmt; }
int main(void) {
    uint64_t off;
    const char *a = ksym_lookup(0xffffffff80001000UL, NULL);
    const char *b = ksym_lookup(0xffffffff8000101fUL, &off);
    const char *c = ksym_lookup(0xffffffff80001020UL, NULL);
    return ksym_count != 3 || !a || strcmp(a, "first") ||
           !b || strcmp(b, "local.isra.1") || off != 15 || !c || strcmp(c, "last");
}
""")
        subprocess.run([*cc, core / "ksym.c", tmp / "ksyms.c", tmp / "lookup.c",
                        "-o", tmp / "lookup"], check=True, timeout=30)
        subprocess.run([tmp / "lookup"], check=True, timeout=5)

    (tmp / "main.c").write_text(program)
    for arm64, count in product((0, 1), (None, 0, 2)):
        flags = [f"-DTEST_ARM64={arm64}"]
        if count is not None:
            flags.append(f"-DCOUNT={count}")
        if sys.platform == "darwin" and count is None:
            # Darwin's linker requires permission for unresolved weak references.
            flags.append("-Wl,-U,_ksym_count,-U,_ksym_addrs,-U,_ksym_names")
        binary = tmp / f"test-{arm64}-{count}"
        subprocess.run([*cc, *flags, core / "ksym.c", tmp / "main.c", "-o", binary],
                       check=True, timeout=30)
        output = subprocess.check_output([binary], text=True, timeout=5)
        first, second = (" first+0x0", " second+0x3") if count else ("", "")
        expected = (f"    [0] 0x1fff\n    [1] 0x2000{first}\n"
                    f"    [2] 0x2023{second}\n    [0] 0x2000{first}\n"
                    f"    [resume] 0x2010\n    [0] 0x2000{first}\n"
                    "    [resume] 0x2010\n"
                    "    [no saved frame: sp=0x1000]\n")
        if output != expected:
            raise AssertionError(f"arm64={arm64}, count={count}: {output!r} != {expected!r}")

print("Host symbol generation and x86-64/arm64 saved-frame decoding: ok")
