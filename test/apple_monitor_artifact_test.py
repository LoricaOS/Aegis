#!/usr/bin/env python3
"""Check the pinned raw monitor/ELF pair and execute only its option parser.

No monitor startup, peripherals, proxy imports or target requests. QEMU runs
the actual pinned binary's pure boot-option functions in synthetic RAM.
"""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile

PIN = "59550fd89d026b27926ce785ca2390f01381a9aa2f480cd765ff3ce307bec2a0"
BASE = 0x40400000
CASES = [
    (b"m1n1-debug\0", 11, 1, 0),
    (b"-v m1n1-debug keepsyms=1\0", 25, 1, 0),
    (b"\tm1n1-debug\r\n\0", 14, 1, 0),
    (b"m1n1-debug m1n1-debug\0", 22, 1, 0),
    (b"\0", 1, 0, 0),
    (b"no-m1n1-debug\0", 14, 0, 0),
    (b"m1n1-debugger\0", 14, 0, 0),
    (b"m1n1-debug=0\0", 13, 0, 0),
    (b"other=m1n1-debug\0", 17, 0, 0),
    (b"-v\0", 3, 0, 0),
    (b"m1n1-proxy m1n1-debug\0", 22, 1, 1),
    (b"m1n1-proxy=0\0", 13, 0, 0),
    (b"m1n1-debug", 10, 0, 0),  # no NUL within the declared capacity
    (b" " * 900 + b"m1n1-debug\0", 911, 1, 0),
    (b" " * 900 + b"m1n1-debug\0", 608, 0, 0),
    (None, 0, 0, 0),
]


def run(monitor):
    image = monitor / "build/m1n1.bin"
    elf = monitor / "build/m1n1-raw.elf"
    image_bytes = image.read_bytes()
    if hashlib.sha256(image_bytes).hexdigest() != PIN:
        raise ValueError("monitor image differs from the native-used frozen artifact")
    symbols = {}
    for line in subprocess.check_output(
            ["aarch64-linux-gnu-nm", str(elf)], text=True).splitlines():
        parts = line.split()
        if len(parts) == 3:
            symbols[parts[2]] = int(parts[0], 16)
    functions = ("boot_options_init", "m1n1_debug_enabled",
                 "m1n1_proxy_enabled", "boot_options_set_stage1")
    for name in functions:
        if name not in symbols or not 0 < symbols[name] < len(image_bytes):
            raise ValueError(f"missing/out-of-image function: {name}")
    if symbols.get("_base") != 0 or symbols.get("_payload_start") != len(image_bytes):
        raise ValueError("unexpected raw-monitor payload cursor/layout")
    with tempfile.TemporaryDirectory(prefix="aegis-monitor-artifact-") as tmp:
        tmp = Path(tmp)
        rebuilt = tmp / "from-raw-elf.bin"
        subprocess.run(["aarch64-linux-gnu-objcopy", "-O", "binary", "--strip-debug",
                        str(elf), str(rebuilt)], check=True)
        if rebuilt.read_bytes() != image_bytes:
            raise ValueError("raw ELF does not generate the exact pinned binary")
        lines = [".global _start", ".text", "_start:",
                 "ldr x0, =0x40300000", "mov sp, x0"]
        def call(name):
            lines.extend([f"ldr x16, ={BASE + symbols[name]:#x}", "blr x16"])
        for i, (data, capacity, debug, proxy) in enumerate(CASES, 1):
            lines.extend([f"mov x19, #{i}",
                          f"adr x0, input_{i}" if data is not None else "mov x0, xzr",
                          f"mov x1, #{capacity}"])
            call("boot_options_init")
            call("m1n1_debug_enabled")
            lines.extend([f"cmp x0, #{debug}", "b.ne failed"])
            call("m1n1_proxy_enabled")
            lines.extend([f"cmp x0, #{proxy}", "b.ne failed", "mov x0, xzr"])
            call("boot_options_set_stage1")
            call("m1n1_debug_enabled")
            lines.extend([f"cmp x0, #{debug}", "b.ne failed"])
            call("m1n1_proxy_enabled")
            lines.extend(["cbnz x0, failed"])
        lines.extend(["mov x19, xzr", "failed:", "adr x1, exit_block",
                      "str x19, [x1, #8]", "mov x0, #0x20", "hlt #0xf000",
                      "b .", ".balign 8", "exit_block:", ".quad 0x20026, 0"])
        for i, (data, _, _, _) in enumerate(CASES, 1):
            if data is not None:
                lines.extend([f"input_{i}:", ".byte " + ",".join(map(str, data))])
        source = tmp / "parser.S"
        source.write_text("\n".join(lines) + "\n")
        binary = tmp / "parser.elf"
        subprocess.run(["aarch64-linux-gnu-gcc", "-nostdlib", "-static", "-no-pie",
                        "-Wl,-Ttext=0x40200000,-e,_start", str(source), "-o", str(binary)],
                       check=True)
        completed = subprocess.run([
            "qemu-system-aarch64", "-M", "virt,virtualization=on", "-cpu", "cortex-a72",
            "-m", "64M", "-nodefaults", "-display", "none", "-monitor", "none",
            "-serial", "none", "-semihosting-config", "enable=on,target=native",
            "-device", f"loader,file={image},addr={BASE:#x},force-raw=on",
            "-kernel", str(binary),
        ], capture_output=True, timeout=10)
        if completed.returncode:
            raise AssertionError((completed.returncode, completed.stderr.decode(),
                                  "case index is the semihost exit code"))
    print(f"PASS: exact pinned raw ELF/binary pair and {len(CASES)} actual-binary "
          "boot-option/stage2-retention cases; no monitor or hardware startup")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("monitor", type=Path, help="read-only pinned m1n1 source/artifact directory")
    run(parser.parse_args().monitor.resolve())
