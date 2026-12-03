#!/usr/bin/env python3
"""Stage the pinned, already-built LoricaOS rootfs as an owned loader module."""
import hashlib
from pathlib import Path
import struct
import sys

source, build = map(Path, sys.argv[1:])
data = source.read_bytes()
digest = hashlib.sha256(data).hexdigest()
expected = "25d8f742a9f8ff96f7e2ecf8f5f8088d8b102dcfd86b5d155685a4b7cfe0374f"
if len(data) != 64 * 1024 * 1024 or digest != expected:
    sys.exit("Refusing changed/unqualified server rootfs; rebuild and qualify explicitly")
assert struct.unpack_from("<H", data, 1024 + 56)[0] == 0xef53
assert struct.unpack_from("<I", data, 1024 + 24)[0] == 2
assert struct.unpack_from("<I", data, 1024 + 4)[0] * 4096 == len(data)
build.mkdir(parents=True, exist_ok=True)
for path, content in (
    (build / "rootfs.bin", data),
    (build / "rootfs_layout.h",
     (f'#define APPLE_ROOTFS_BINARY_PATH "{build / "rootfs.bin"}"\n'
      f'#define APPLE_ROOTFS_BYTES {len(data)}ULL\n'
      '#define APPLE_ROOTFS_HASH_BYTES {' +
      ",".join(f"0x{x:02x}" for x in bytes.fromhex(expected)) + '}\n').encode()),
):
    if not path.exists() or path.read_bytes() != content:
        path.write_bytes(content)
