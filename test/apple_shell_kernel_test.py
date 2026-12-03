#!/usr/bin/env python3
"""Real PTYs and pinned stsh commands through ordinary ARM64 syscalls."""
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

os.environ["APPLE_ROOTFS_TEST_BUILD"] = "build/appleshell"
from apple_rootfs_kernel_test import case, BUILD, PROFILE, SYMS, BASE
from apple_probe_test import symbols_for

case()
case(high=True, native=True)

# An early contained RAM-file failure must still reach PTYs, the real shell,
# and cleanup. Patch public fixture data in a temporary QEMU-only Image.
fixture = (PROFILE / "suite.elf").read_bytes()
address = None
for line in subprocess.check_output(
        ["aarch64-linux-gnu-nm", str(PROFILE / "suite.elf")], text=True).splitlines():
    fields = line.split()
    if len(fields) == 3 and fields[2] == "suite_inject":
        address = int(fields[0], 16)
assert address is not None
phoff, = struct.unpack_from("<Q", fixture, 32)
phsize, phnum = struct.unpack_from("<HH", fixture, 54)
offset = None
for i in range(phnum):
    kind, flags, off, va, pa, size, memory, align = struct.unpack_from(
        "<II6Q", fixture, phoff + i * phsize)
    if kind == 1 and va <= address and address + 4 <= va + size:
        offset = off + address - va
assert offset is not None and fixture[offset:offset+4] == bytes(4)
patch = symbols_for(BUILD)["apple_kernel_blob"] + SYMS["apple_suite_blob_start"] - BASE + offset
with tempfile.TemporaryDirectory(prefix="aegis-shell-inject-") as directory:
    build = Path(directory)
    image = bytearray((BUILD / "Image").read_bytes())
    assert image[patch:patch+4] == bytes(4)
    struct.pack_into("<I", image, patch, 1)
    (build / "Image").write_bytes(image)
    shutil.copyfile(BUILD / "probe.elf", build / "probe.elf")
    case(build=build, suite_failed=1 << 2)
