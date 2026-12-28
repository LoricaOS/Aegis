#!/usr/bin/env python3
"""Check Q4_0 extraction offline. Optionally pass stories15M-q4_0.gguf."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch

from c_source import ROOT, run_host_c


SCRIPT = ROOT / "tools/nvidia-weights.py"
spec = spec_from_file_location("weights", SCRIPT)
weights = module_from_spec(spec)
spec.loader.exec_module(weights)


def compiled(header):
    # Read the actual initializer as seen by the kernel's C compiler.
    return bytes.fromhex(run_host_c(r"""
#include <stdio.h>
#include "sample.h"
_Static_assert(sizeof(nv_q4_weights) == 16 * 9 * 18, "Q4_0 weight slice");
int main(void) {
    for (unsigned i = 0; i < sizeof(nv_q4_weights); i++)
        printf("%02x", nv_q4_weights[i]);
    return 0;
}
""", "-I", str(header.parent)))


def projection(sample):
    # GGML dequantize_row_q4_0 expands each block in two groups of 16.
    # Each output uses one packed row and the same dense activation.
    activation = [(17 * j + 3) % 13 - 6 for j in range(288)]
    result = []
    for offset in range(0, len(sample), 162):
        row = []
        for d, packed in struct.iter_unpack("<e16s", sample[offset:offset+162]):
            row.extend(((x & 15) - 8) * d for x in packed)
            row.extend(((x >> 4) - 8) * d for x in packed)
        result.append(sum(a * b for a, b in zip(activation, row)))
    return result


def synthetic(tmp):
    # Only reproduce the fields consumed by the pinned extractor. Use
    # alternate digests in memory so CI needs no download or model files.
    model, header = tmp / "fixture.gguf", tmp / "sample.h"
    data = bytearray(19077344)
    struct.pack_into("<4sIQQ", data, 0, b"GGUF", 3, 57, 20)
    struct.pack_into("<Q19sIQQIQ", data, 723958, 19, b"blk.0.attn_q.weight", 2,
                     288, 288, 2, 14977152)
    sample = bytearray()
    expected = []
    for row in range(16):
        total = 0
        for block in range(9):
            scale = (-1)**block * (row + 1) / 128
            codes = [(j * 7 + block + row) % 16 for j in range(32)]
            sample.extend(struct.pack("<e", scale))
            sample.extend(a | b << 4 for a, b in zip(codes[:16], codes[16:]))
            for j, code in enumerate(codes, 32 * block):
                total += ((17 * j + 3) % 13 - 6) * (code - 8) * scale
        expected.append(total)
    data[15704288:15704288+2592] = sample
    model.write_bytes(data)

    def reject():
        try:
            weights.generate(model, header)
        except ValueError:
            assert not header.exists()
        else:
            raise AssertionError("unexpected GGUF input accepted")

    reject()  # genuine pins must reject this artificial model
    with patch.object(weights, "SAMPLE_SHA256", sha256(sample).hexdigest()):
        for pos in (4, 723966, 723985, 723989, 723997, 724005, 724009, 15704288):
            data[pos] ^= 1
            model.write_bytes(data)
            with patch.object(weights, "MODEL_SHA256", sha256(data).hexdigest()):
                reject()
            data[pos] ^= 1
        model.write_bytes(data)
        with patch.object(weights, "MODEL_SHA256", sha256(data).hexdigest()):
            weights.generate(model, header)
            try:
                weights.generate(model, header)
            except FileExistsError:
                pass
            else:
                raise AssertionError("overwrote an existing header")
    exported = compiled(header)
    assert exported == sample and projection(exported) == expected


def real(tmp, model):
    header = tmp / "sample.h"
    subprocess.run([sys.executable, SCRIPT, model, header], check=True)
    sample = compiled(header)
    with model.open("rb") as f:
        f.seek(15704288)
        assert sample == f.read(2592)
    # Independent known answers in exact units of 2^-17 for the pinned
    # first sixteen query rows and the activation above.
    assert [x * 131072 for x in projection(sample)] == [
        -39342, 692471, 133672, 779219, -172689, -35834, -564915, 240460,
        -183131, 72865, 307128, 41749, -17416, -501669, -707843, -114507,
    ]
    print("stories15M blk.0.attn_q.weight sample and 16 projection outputs verified")


with tempfile.TemporaryDirectory() as directory:
    synthetic(Path(directory))
print("Q4_0 header extraction, row layout, scales, nibbles and rejection checks passed")
if len(sys.argv) == 2:
    with tempfile.TemporaryDirectory() as directory:
        real(Path(directory), Path(sys.argv[1]))
