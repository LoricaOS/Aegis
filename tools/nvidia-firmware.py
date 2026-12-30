#!/usr/bin/env python3
"""Pack stock GB205 firmware for an Aegis development boot module.

Use the three uncompressed linux-firmware binaries and LICENCE.nvidia
in one directory. See linux-firmware WHENCE for the gb205 -> gb202 alias
and the shared ga102 GSP image. Keep the licence with the payload.
"""
import argparse
import hashlib
from pathlib import Path
import struct
import tempfile


# File, byte length, offset of the image to page-align, SHA-256 of the
# complete file. No firmware section is rewritten or removed.
FILES = (
    ("fmc-570.144.bin", 199820, 0x244, "cb59a35c1d4bd1274d7267fd10243c29f843ff41c851b9cbd59f5af2ddd7fece"),
    ("bootloader-570.144.bin", 200812, 0x6C, "d40b48e431d1707dc77af3605db358ed7a32ebfc2830eb74de2eddb4d3025071"),
    ("gsp-570.144.bin", 63571696, 0x40, "a8c3ebeed280323aedb51c061f321e73379cce7a9ae643a33dd03915df027f7f"),
    ("LICENCE.nvidia", 6212, 0, "bc5225a57f49c5249dcf238e4ae6437811677a2a8a7f579c3d839e058653ee44"),
)
HEADER = struct.Struct("<16s10I")  # version, four (offset, size) pairs, scratch pair
SCRATCH = 2 * 1024 * 1024


def pack(directory, output):
    # Write only checked bytes. A missing or incorrect input leaves any
    # previously built payload in place.
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        path = Path(tmp) / "payload"
        with path.open("wb") as stream:
            stream.seek(HEADER.size)
            entries = []
            for name, size, prefix, digest in FILES:
                source = directory / name
                if source.resolve() == output.resolve():
                    raise ValueError("output would replace an input file")
                with source.open("rb") as f:
                    data = f.read(size + 1)
                if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
                    raise ValueError(f"{name} does not match the pinned 570.144 payload")
                offset = ((stream.tell() + prefix + 4095) & ~4095) - prefix
                stream.seek(offset)
                stream.write(data)
                entries.extend((offset, size))
            workspace = (stream.tell() + 4095) & ~4095
            stream.truncate(workspace + SCRATCH)
            stream.seek(0)
            stream.write(HEADER.pack(b"AEGISNV-570.144", *entries, workspace, SCRATCH))
        path.replace(output)
    return workspace + SCRATCH


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="flat directory with the four original files")
    parser.add_argument("output", type=Path, help="development boot module")
    args = parser.parse_args()
    try:
        length = pack(args.directory, args.output)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(f"{args.output} ({length} bytes including {SCRATCH} bytes of scratch space)")
