#!/usr/bin/env python3
"""Compile the boot artwork. Only artists need Pillow==12.2.0 and resvg-py==0.2.6.

The kernel includes the checked-in output directly. No font, PNG, or vector
parser, filesystem, or memory allocator is needed to draw a failure screen.
"""
import argparse
import io
from pathlib import Path
import struct

from PIL import Image, ImageFont
from resvg_py import svg_to_bytes

ART = Path(__file__).resolve().parents[1] / "assets"
SOURCE = ART / "horizon"
OUTPUT = SOURCE / "compiled"


def landscape(name):
    # Per scanline, store piecewise linear RGB ramps. Each knot specifies
    # distance to the next (zero for end of row). Bound channel error by
    # intersecting the allowed slopes at each successive sample.
    image = Image.open(SOURCE / f"{name}.png").convert("RGB")
    width, height = image.size
    assert (width, height) == (1024, 640)
    error = 3
    out = bytearray()
    pixels = image.load()
    for y in range(height):
        x = 0
        while x < width - 1:
            start = pixels[x, y]
            low = [-256.] * 3
            high = [256.] * 3
            for dx in range(1, min(256, width - x)):
                point = pixels[x + dx, y]
                valid = True
                for i in range(3):
                    diff = point[i] - start[i]
                    slope = diff / dx
                    if not low[i] <= slope <= high[i]:
                        valid = False
                    low[i] = max(low[i], (diff - error) / dx)
                    high[i] = min(high[i], (diff + error) / dx)
                if valid:
                    run = dx
                if any(a > b for a, b in zip(low, high)):
                    break
            out.extend((run, *start))
            x += run
        out.extend((0, *pixels[x, y]))
    return out


def coverage(alpha):
    """Two 4-bit alpha samples per byte, high nibble first."""
    data = bytes((a + 8) // 17 for a in alpha)
    return bytes(a * 16 + b for a, b in zip(data[::2], (data + b"\0")[1::2]))


def wordmark():
    png = svg_to_bytes(svg_path=str(ART / "aegis.svg"))
    alpha = Image.open(io.BytesIO(png)).getchannel("A")
    return coverage(alpha.resize((704, 136), Image.Resampling.BOX).tobytes())


def font(name, em):
    # Printable ASCII and a middle dot for the version and exception labels.
    face = ImageFont.truetype(SOURCE / f"Lorica{name}-Regular.ttf", em,
                              layout_engine=ImageFont.Layout.BASIC)
    glyphs = bytearray()
    masks = bytearray()
    for code in range(32, 128):
        char = chr(code) if code != 127 else "·"
        mask, (x, y) = face.getmask2(char, "L", anchor="ls")
        width, height = mask.size
        advance = round(face.getlength(char) * 64)
        glyphs.extend(struct.pack("<IbbBBHxx", len(masks), x, y, width, height, advance))
        masks.extend(coverage(bytes(mask)))
    return glyphs + masks


def write(name, data, check):
    path = OUTPUT / f"{name}.bin"
    if check:
        if path.read_bytes() != data:
            raise SystemExit(f"Stale artwork: {path}")
    else:
        path.write_bytes(data)
    print(f"{name:8} {len(data):7} bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not args.check:
        OUTPUT.mkdir(exist_ok=True)
    for scene in ("night", "dawn", "panic", "init", "dev"):
        write(scene, landscape(scene), args.check)
    write("mark", wordmark(), args.check)
    write("sans", font("Sans", 64), args.check)
    write("mono", font("Mono", 36), args.check)
