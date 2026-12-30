#!/usr/bin/env python3
"""Run the kernel's boot option matcher on the host."""

import os
from pathlib import Path
import subprocess
import tempfile


root = Path(__file__).resolve().parents[1]
program = r'''
#include <assert.h>
#include "cmdline.h"

int main(void)
{
    assert(!cmdline_has(NULL, "quiet"));
    assert(!cmdline_has("", "quiet"));
    assert(!cmdline_has(" \t \r\n", "quiet"));
    assert(!cmdline_has("quiet ", ""));
    assert(!cmdline_has("quiet", NULL));
    assert(!cmdline_has("quiet nocow", "quiet nocow"));

    const char *line = "boot=text\t quiet\r\nnocow\vperfbench_mm\f sched=rr";
    assert(cmdline_has(line, "boot=text"));
    assert(cmdline_has(line, "quiet"));
    assert(cmdline_has(line, "nocow"));
    assert(cmdline_has(line, "perfbench_mm"));
    assert(cmdline_has(line, "sched=rr"));
    assert(cmdline_has("   quietish  quiet quiet  ", "quiet"));
    assert(cmdline_has("sched=fair sched=rr sched=fair", "sched=rr"));

    assert(!cmdline_has("quietish unquiet quiet=0 QUIET", "quiet"));
    assert(!cmdline_has("label=nocow nocow,quiet", "nocow"));
    assert(!cmdline_has("reboot=text boot=textual", "boot=text"));
    assert(!cmdline_has("nosched=rr sched=rrx sched=r", "sched=rr"));
    assert(!cmdline_has("log=kasantest", "kasantest"));
    assert(!cmdline_has("socktest=off", "socktest"));
    assert(!cmdline_has("perfbench_mm perfbench_f", "perfbench_fs"));
    return 0;
}
'''

with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "cmdline"
    subprocess.run([os.getenv("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-I", root / "kernel/core", "-x", "c", "-", "-o", exe],
                   input=program, text=True, check=True)
    subprocess.run([exe], check=True, timeout=5)

print("boot option checks: ok")
