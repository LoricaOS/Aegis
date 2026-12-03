#!/usr/bin/env python3
"""Admit a monitor only when its C BootArgs agrees with the proxy wire schema.

Reads external source only. Compiles a temporary host layout probe, never
imports proxy setup, opens serial/USB, or executes monitor/device code.
"""
import argparse
import importlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def c_layout(monitor):
    source = r'''
#include "types.h"
#include "xnuboot.h"
#include <stdio.h>
_Static_assert(sizeof(void *) == 8, "layout probe requires a 64-bit host");
_Static_assert(_Alignof(u64) == 8, "layout probe requires 8-byte u64 alignment");
int main(void) {
    printf("%zu %zu %zu\n", offsetof(struct boot_args, rv1.cmdline),
           offsetof(struct boot_args, rv1.boot_flags),
           offsetof(struct boot_args, rv1.mem_size_actual));
    printf("%zu %zu %zu\n", offsetof(struct boot_args, rv2.cmdline),
           offsetof(struct boot_args, rv2.boot_flags),
           offsetof(struct boot_args, rv2.mem_size_actual));
    printf("%zu %zu %zu\n", offsetof(struct boot_args, rv3.cmdline),
           offsetof(struct boot_args, rv3.boot_flags),
           offsetof(struct boot_args, rv3.mem_size_actual));
}
'''
    with tempfile.TemporaryDirectory(prefix="aegis-bootargs-abi-") as tmp:
        tmp = Path(tmp)
        path, binary = tmp / "layout.c", tmp / "layout"
        path.write_text(source)
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                        "-I", str(monitor / "src"), str(path), "-o", str(binary)], check=True)
        text = subprocess.check_output([str(binary)], text=True, timeout=5)
    return [tuple(map(int, line.split())) for line in text.splitlines()]


def wire_layout(proxyclient):
    sys.path.insert(0, str(proxyclient))
    types = importlib.import_module("m1n1.tgtypes")  # NOT m1n1.setup
    marker = "AEGIS_BOOTARGS_ABI"
    flags, actual = 0x0123456789ABCDEF, 0x76543210FEDCBA98
    result = []
    for revision in (1, 2, 3):
        schema = getattr(types, f"BootArgs_r{revision}")
        data = schema.build({
            "revision": revision, "version": 2, "virt_base": 0, "phys_base": 0,
            "mem_size": 0, "top_of_kernel_data": 0,
            "video": dict(base=0, display=0, stride=0, width=0, height=0, depth=0),
            "machine_type": 0, "devtree": 0, "devtree_size": 0, "cmdline": marker,
            "boot_flags": flags, "mem_size_actual": actual,
        })
        result.append((data.index(marker.encode()), data.index(struct.pack("<Q", flags)),
                       data.index(struct.pack("<Q", actual))))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("monitor", type=Path)
    parser.add_argument("proxyclient", type=Path)
    args = parser.parse_args()
    c = c_layout(args.monitor.resolve())
    wire = wire_layout(args.proxyclient.resolve())
    if c != wire:
        for revision, (left, right) in enumerate(zip(c, wire), 1):
            print(f"BootArgs r{revision}: C(cmdline,flags,memory)="
                  f"{tuple(hex(n) for n in left)}; wire={tuple(hex(n) for n in right)}")
        parser.exit(1, "REFUSED: monitor C/proxy BootArgs ABI mismatch; no target requests\n")
    print("PASS: C/proxy BootArgs command line, flags and memory offsets agree for r1/r2/r3")


if __name__ == "__main__":
    main()
