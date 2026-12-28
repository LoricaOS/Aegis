#!/usr/bin/env python3
"""Test the GB205 module layout, optionally packing a local stock firmware directory."""
import argparse
import json
import mmap
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from c_source import ROOT, run_host_c

PACKER = ROOT / "tools/nvidia-firmware.py"
NV = ROOT / "kernel/drivers/nvidia"
FILES = (
    (0xDBC, 199820, "fmc-570.144.bin"),
    (0x31F94, 200812, "bootloader-570.144.bin"),
    (0x63FC0, 63571696, "gsp-570.144.bin"),
    (0x3D05000, 6212, "LICENCE.nvidia"),
)
WORKSPACE = 0x3D07000
TOTAL = WORKSPACE + 0x200000


def synthetic(path):
    """Only public container metadata and distinctive dummy section bytes."""
    with path.open("w+b") as file:
        file.truncate(TOTAL)
        with mmap.mmap(file.fileno(), TOTAL) as buf:
            struct.pack_into("<16s10I", buf, 0, b"AEGISNV-570.144",
                             *(v for pair in FILES for v in pair[:2]), WORKSPACE, 0x200000)
            fmc, boot, gsp, _ = (entry[0] for entry in FILES)
            struct.pack_into("<6I", buf, boot, 0x10DE, 1, 200960, 24, 108, 200704)
            struct.pack_into("<14I", buf, boot + 24, 5, *([0] * 7), 0, 2560, 2560, 43008, 45568, 153600)

            def elf(base, wide, table, count, strings, names, names_size, sections):
                stride = 64 if wide else 40
                struct.pack_into("<4sBBB", buf, base, b"\x7fELF", 2 if wide else 1, 1, 1)
                struct.pack_into("<Q" if wide else "<I", buf, base + (40 if wide else 32), table)
                struct.pack_into("<HHH", buf, base + (58 if wide else 46), stride, count, strings)
                for i, index, name, offset, size in [(strings, 1, b".shstrtab", names, names_size), *sections]:
                    struct.pack_into("<IIQQQQ" if wide else "<IIIIII", buf, base + table + i * stride,
                                     index, 3 if i == strings else 1, 0, 0, offset, size)
                    buf[base + names + index:base + names + index + len(name)] = name
                    if i != strings:
                        for j in range(min(size, 4096)):
                            buf[base + offset + j] = (i * 11 + j) & 255

            elf(fmc, False, 52, 6, 1, 292, 42, [
                (2, 11, b"hash", 336, 48), (3, 16, b"signature", 384, 96),
                (4, 26, b"publickey", 480, 97), (5, 36, b"image", 580, 199240)])
            elf(gsp, True, 63570800, 14, 13, 63570594, 205, [
                (1, 27, b".fwimage", 64, 63541248), (4, 66, b".fwsignature_gb20x", 63541356, 4096)])


def packed(directory, path):
    subprocess.run([sys.executable, PACKER, directory, path], check=True)
    assert path.stat().st_size == TOTAL
    with path.open("rb") as f:
        for offset, length, name in FILES:
            f.seek(offset)
            assert f.read(length) == (directory / name).read_bytes()
        f.seek(WORKSPACE)
        assert f.read() == bytes(0x200000)


COMMON = r"""
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "firmware.h"
_Alignas(4096) static uint8_t module[NV_FIRMWARE_BYTES];

static void load_module(void)
{
    FILE *f = fopen(MODULE_PATH, "rb");
    assert(f && fread(module, 1, sizeof(module), f) == sizeof(module));
    assert(fgetc(f) == EOF && !ferror(f));
    fclose(f);
}
"""


def run_check(test, *sources, directory=None, flags=()):
    with tempfile.TemporaryDirectory(prefix="aegis-GB205-") as tmp:
        path = Path(tmp) / "module"
        if directory is None:
            synthetic(path)
        else:
            packed(directory, path)
        run_host_c(COMMON + test, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                   f"-DMODULE_PATH={json.dumps(str(path))}", f"-I{NV}", f"-I{ROOT}/kernel/arch/x86_64",
                   *flags, str(NV / "firmware.c"), *(str(NV / src) for src in sources))


PARSER = r"""
static void rejected(const void *base, uint64_t bytes)
{
    struct nv_firmware out, saved;
    memset(&out, 0x5a, sizeof(out));
    memcpy(&saved, &out, sizeof(out));
    assert(!nv_firmware_parse(base, bytes, &out));
    assert(!memcmp(&out, &saved, sizeof(out)));
}

int main(void)
{
    load_module();
    struct nv_firmware fw;
    assert(nv_firmware_parse(module, sizeof(module), &fw));
    assert(fw.fmc.data == module + 4096 && fw.fmc.size == 199240);
    assert(fw.hash.data == module + 0xdbc + 336 && fw.hash.size == 48);
    assert(fw.signature.data == module + 0xdbc + 384 && fw.signature.size == 96);
    assert(fw.public_key.data == module + 0xdbc + 480 && fw.public_key.size == 97);
    assert(fw.bootloader.data == module + 0x32000 && fw.bootloader.size == 200704);
    assert(fw.code_offset == 45568 && fw.data_offset == 2560 && !fw.manifest_offset);
    assert(fw.gsp.data == module + 0x64000 && fw.gsp.size == 63541248);
    assert(fw.gsp_signature.data == module + 0x63fc0 + 63541356 && fw.gsp_signature.size == 4096);
    assert(fw.workspace.data == module + 0x3d07000 && fw.workspace.size == 0x200000);
    memset(module + 0x3d07000, 0x7f, fw.workspace.size);
    assert(nv_firmware_parse(module, sizeof(module), &fw));

    rejected(NULL, sizeof(module));
    rejected(module + 1, sizeof(module));
    rejected(module, 0);
    rejected(module, sizeof(module) - 1);
    rejected(module, UINT64_MAX);
    assert(!nv_firmware_parse(module, sizeof(module), NULL));
    const unsigned f = 0xdbc, b = 0x31f94, g = 0x63fc0;
    const unsigned changed[] = {
        0, 16, 28, 32, 44, 48, 52,                      /* module directory */
        f, f+32, f+50, f+92+16, f+132+20, f+252+16,    /* ELF32 tables */
        b, b+8, b+12, b+16, b+20, b+24, b+56, b+72,   /* loader descriptor */
        g+4, g+47, g+63570864+31, g+63571056+39,        /* ELF64 high words */
        g+63571056+3, g+63570594+66, g+63571632+24,    /* section names */
    };
    for (unsigned i = 0; i < sizeof(changed) / sizeof(changed[0]); i++) {
        module[changed[i]] ^= 0x80;
        rejected(module, sizeof(module));
        module[changed[i]] ^= 0x80;
    }
}
"""


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path, nargs="?", help="also pack and test the four local files")
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp) / "module"
        output.write_bytes(b"old")
        (Path(tmp) / FILES[0][2]).write_bytes(bytes(FILES[0][1]))
        result = subprocess.run([sys.executable, PACKER, tmp, output], capture_output=True)
        assert result.returncode != 0 and b"does not match" in result.stderr
        assert output.read_bytes() == b"old"
    run_check(PARSER)
    if args.directory:
        run_check(PARSER, directory=args.directory)
    print("NVIDIA 570.144 packer, ELF images, boot descriptor, workspace and rejection checks passed")
