#!/usr/bin/env python3
"""Rebuild the checked-in AEGIS masks from assets/aegis.svg, or verify with --check.

Artwork only: pip install resvg-py==0.2.6 Pillow==12.2.0
The kernel build does not need either dependency.
"""
import argparse
import io
from pathlib import Path

from PIL import Image
from resvg_py import svg_to_bytes

ROOT = Path(__file__).resolve().parents[1]


def header(name, width, height, art):
    # The splash averages 2x2 blocks, so its 437th column is unused.
    # Center the design within the visible 436. Keep the existing array
    # extents and render the 1:1 panic mark directly from the same master.
    mask = Image.new("L", (width, height))
    mask.paste(art.resize((width & ~1, height), Image.Resampling.BOX))
    values = mask.tobytes()
    lines = [",".join(map(str, values[i:i+32])) + "," for i in range(0, len(values), 32)]
    return f"""/* Aegis {name} logo: 8-bit coverage, white over the framebuffer.
 * Generated from assets/aegis.svg by tools/render-logo.py. */
#define LOGO_{name.upper()}_W {width}
#define LOGO_{name.upper()}_H {height}
static const unsigned char logo_{name}_cov[{len(values)}] = {{
{chr(10).join(lines)}
}};
"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    png = svg_to_bytes(svg_path=str(ROOT / "assets/aegis.svg"), zoom=4)
    art = Image.open(io.BytesIO(png)).getchannel("A")
    for name, w, h in (("boot", 437, 112), ("panic", 200, 51)):
        path = ROOT / "kernel/drivers" / f"logo_{name}.h"
        data = header(name, w, h, art)
        if args.check:
            if path.read_text() != data:
                raise SystemExit(f"Stale artwork: {path}")
        else:
            path.write_text(data)
