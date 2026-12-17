#!/usr/bin/env python3
"""Run AX200 association/teardown in RAM, without PCI, a radio or a network.

Run: python3 test/iwl_ax200_test.py
"""
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]

with tempfile.TemporaryDirectory(prefix="aegis-ax200-") as tmp:
    tmp = Path(tmp)
    (tmp / "arch.h").write_text("""
unsigned long arch_irq_save(void);
void arch_irq_restore(unsigned long);
void arch_pause(void);
""")
    # Discard unused PCI/boot code; exercise the driver and its actual locks.
    gc = "-Wl,-dead_strip" if sys.platform == "darwin" else "-Wl,--gc-sections"
    exe = tmp / "test"
    subprocess.run([
        *shlex.split(os.environ.get("CC", "cc")), "-std=gnu11", "-O2", "-g",
        "-Wall", "-Wextra", "-Werror", "-ffunction-sections", "-fdata-sections",
        "-fsanitize=undefined", "-fno-sanitize-recover=all", gc, f"-I{tmp}",
        *[f"-I{ROOT / 'kernel' / d}" for d in ("arch/x86_64", "core", "mm", "net")],
        str(ROOT / "test/iwl_ax200_test.c"), str(ROOT / "kernel/drivers/wpa2_crypto.c"),
        "-o", str(exe),
    ], check=True, timeout=60)
    subprocess.run([str(exe)], check=True, timeout=30)
