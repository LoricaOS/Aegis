#!/usr/bin/env python3
"""Check the headless stub, then run the FB terminal with guarded RAM.

Only privileged arch hooks, hardware discovery and KVA allocation are mocked.
The production ticket spinlock, renderer, parser, scroll and panic code run.
No ASan: some development hosts hang in its runtime. Each process is bounded.
Run: python3 test/fb_console_test.py
"""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

from c_source import ROOT, kernel_function, run_host_c

ARCH = r"""
#ifndef ARCH_H
#define ARCH_H
#include <stdint.h>
typedef struct {
    uint64_t addr;
    uint32_t pitch, width, height;
    uint8_t bpp, type;
} arch_fb_info_t;
int arch_get_fb_info(arch_fb_info_t *);
unsigned long arch_irq_save(void);
void arch_irq_restore(unsigned long);
void arch_disable_irq(void);
void arch_halt(void);
void arch_pause(void);
static inline void arch_wmb(void) { __atomic_thread_fence(__ATOMIC_RELEASE); }
#endif
"""


def check_headless():
    # Isolate the query from the stub's x86-only panic instructions.
    run_host_c(r"""
#include <assert.h>
#include "kernel/drivers/fb.h"
""" + kernel_function("kernel/drivers/fb_stub.c", "fb_get_phys_info") + r"""
int main(void)
{
    uint64_t phys = 0x123456789abcdef0ULL;
    uint32_t width = 640, height = 480, pitch = 2560;
    assert(fb_get_phys_info(&phys, &width, &height, &pitch) == 0);
    assert(phys == 0x123456789abcdef0ULL);
    assert(width == 640 && height == 480 && pitch == 2560);
}
""", "-I", ROOT)
    print("fb-console headless: PASS", flush=True)


def main():
    check_headless()
    with tempfile.TemporaryDirectory(prefix="aegis-fb-test-") as tmp:
        temp = Path(tmp)
        (temp / "arch.h").write_text(ARCH)
        compiler = shlex.split(os.environ.get("CC", "cc"))
        common = [
            "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
            "-pthread", f"-I{temp}",
            *[f"-I{ROOT / 'kernel' / directory}" for directory in (
                "arch/x86_64", "core", "mm", "drivers")],
            str(ROOT / "test/fb_console_test.c"),
            str(ROOT / "kernel/drivers/horizon.S"),
        ]
        for name, flags in (
            ("plain", []),
            ("development-ubsan", ["-DAEGIS_DEVELOPMENT", "-fsanitize=undefined",
                                    "-fno-sanitize-recover=all"]),
        ):
            binary = temp / name
            subprocess.run(compiler + common + flags + ["-o", str(binary)],
                           cwd=ROOT, check=True, timeout=60)
            subprocess.run([str(binary)], check=True, timeout=60)
            print(f"fb-console {name}: PASS", flush=True)


if __name__ == "__main__":
    main()
