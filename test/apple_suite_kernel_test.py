#!/usr/bin/env python3
"""Batch diagnostics + fork/COW/exec/exit/wait; failure must not stop later cases."""
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
os.environ["APPLE_ROOTFS_TEST_BUILD"] = "build/applesuite"
from apple_rootfs_kernel_test import case, BUILD, PROFILE, SYMS, BASE
from apple_probe_test import symbols_for
case()
case(high=True, native=True)

# QEMU-only patch of a public fixture datum in a temporary Image. This makes
# the RAM-file case report failure, but all subsequent lifecycle cases must
# still run and reap. Never patch the candidate/native Image or syscall results.
fixture = (PROFILE / "suite.elf").read_bytes()
symbols = {}
for line in subprocess.check_output(
        ["aarch64-linux-gnu-nm", str(PROFILE / "suite.elf")], text=True).splitlines():
    fields = line.split()
    if len(fields) == 3:
        symbols[fields[2]] = int(fields[0], 16)
address = symbols["suite_inject"]
phoff, = struct.unpack_from("<Q", fixture, 32)
phsize, phnum = struct.unpack_from("<HH", fixture, 54)
offset = None
for i in range(phnum):
    kind, flags, off, va, pa, size, memory, align = struct.unpack_from(
        "<II6Q", fixture, phoff + i * phsize)
    if kind == 1 and va <= address and address + 4 <= va + size:
        offset = off + address - va
assert offset is not None and fixture[offset:offset+4] == bytes(4)
loader = symbols_for(BUILD)
patch = loader["apple_kernel_blob"] + SYMS["apple_suite_blob_start"] - BASE + offset
with tempfile.TemporaryDirectory(prefix="aegis-suite-inject-") as directory:
    build = Path(directory)
    image = bytearray((BUILD / "Image").read_bytes())
    assert image[patch:patch+4] == bytes(4)
    struct.pack_into("<I", image, patch, 1)
    (build / "Image").write_bytes(image)
    shutil.copyfile(BUILD / "probe.elf", build / "probe.elf")
    case(build=build, suite_failed=1 << 2)
