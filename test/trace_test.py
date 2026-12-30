#!/usr/bin/env python3
"""Interrupt the production trace recorder at deterministic points on the host."""

from pathlib import Path
import tempfile

from c_source import ROOT, run_host_c

program = r'''
#include <stdarg.h>
#include <stdio.h>
#include <stdint.h>
/* Both kernel targets use LP64, even when the host's uint64_t is a long long. */
#define uint64_t unsigned long
#undef __x86_64__
#define __x86_64__ 1
#ifdef CONFIG_TRACE
static uint64_t after_load(uint64_t value);
#define __atomic_load_n(p, order) after_load(__atomic_load_n(p, order))
#endif
#include "trace.c"

static int interrupt;

void printk(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
}

#ifdef CONFIG_TRACE
static int overwrite;
static uint64_t after_load(uint64_t value)
{
    if (overwrite && --overwrite == 0)
        trace_emit(TRACE_UNIX_RECV, 8, 9, 10);
    return value;
}
#endif

uint64_t arch_get_cycles(void)
{
#ifdef CONFIG_TRACE
    int action = interrupt;
    interrupt = 0;
    if (action == 1)
        trace_dump("reserved");
    if (action == 2) {
        /* One full lap while the original producer is paused. */
        for (unsigned i = 1; i <= TRACE_N; i++)
            trace_emit(TRACE_UNIX_SEND, i, i + 1, i + 2);
    }
#endif
    return 123;
}

int main(void)
{
    interrupt = 1;
    trace_emit(TRACE_KBD_INJECT, 'A', 1, 0);
    trace_dump("first");
#ifdef CONFIG_TRACE
    /* Reuse slot zero with the same low 32 bits as the first ticket. */
    s_trace_head = UINT64_C(1) << 32;
    interrupt = 1;
    trace_emit(TRACE_KBD_CONSUME, 10, 1, 1);
    trace_dump("wide");
    interrupt = 2;
    trace_emit(TRACE_UNIX_RECV, 3, 4, 5);
    trace_dump("wrapped");
    /* Interrupt the reader after loading head, the first tag and argument a. */
    overwrite = 3;
    trace_dump("overlap");
    if (overwrite)
        return 1;
#endif
}
'''

with tempfile.TemporaryDirectory() as tmp:
    (Path(tmp) / "arch.h").write_text("uint64_t arch_get_cycles(void);\n")
    (Path(tmp) / "lapic.h").write_text("#define lapic_id() 255\n")
    flags = ("-O2", "-I", tmp, "-I", ROOT / "kernel/core")
    assert not run_host_c(program, *flags)
    output = run_host_c(program, "-DCONFIG_TRACE", *flags)

reserved, first, alias, wide, wrapped, overlap = [
    block.splitlines() for block in output.split("[TRACE] ==== ring dump ")[1:]
]
assert len(reserved) == len(alias) == 2, (reserved, alias)
assert first[1:-1] == ["[TRACE] seq=0 cpu=255 KBD_INJECT byte=0x41 'A' head=1 tail=0"]
assert wide[1:-1] == ["[TRACE] seq=4294967296 cpu=255 KBD_CONSUME byte=0xa '.' head=1 tail=1"]
n = 16384
expected = [f"[TRACE] seq={2**32 + 1 + i} cpu=255 UNIX_SEND a=0x{i:x} b=0x{i+1:x} c=0x{i+2:x}"
            for i in range(1, n + 1)]
assert wrapped[1:-1] == expected
assert overlap[1:-1] == expected[1:]
assert f"{n - 1} records, 1 skipped" in overlap[-1]
print("Trace reservations, wraparound and concurrent dumps: ok")
