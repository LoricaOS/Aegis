"""Rasterize just the lettering from LoricaOS v2 docs/website/shared/assets/logo.svg."""

from math import cos, pi, sin
from pathlib import Path
import re
import xml.etree.ElementTree as ET

from PIL import Image, ImageChops, ImageDraw

HERE = Path(__file__).resolve().parent


def contours(d):
    """Absolute commands used in lettering.svg. The two arcs form the dot on i."""
    tokens = iter(re.findall(r"[A-Za-z]|-?[\d.]+", d))

    def point():
        return complex(float(next(tokens)), float(next(tokens)))

    for cmd in tokens:
        if cmd == "M":
            p = point()
            path = [p]
        elif cmd == "Z":
            yield path
        elif cmd == "L":
            path.append(point())
        elif cmd == "H":
            path.append(complex(float(next(tokens)), p.imag))
        elif cmd == "V":
            path.append(complex(p.real, float(next(tokens))))
        elif cmd in ("C", "Q", "S"):
            a = 2*p - b if cmd == "S" else point()
            b = point() if cmd != "Q" else a
            end = point()
            for i in range(1, 97):
                t = i / 96
                s = 1 - t
                if cmd == "Q":
                    path.append(s*s*p + 2*s*t*a + t*t*end)
                else:
                    path.append(s**3*p + 3*s*s*t*a + 3*s*t*t*b + t**3*end)
        elif cmd == "A":
            arc = [float(next(tokens)) for _ in range(5)]
            end = point()
            if arc != [7.15, 7.15, 0, 1, 1] or abs(abs(end-p) - 14.3) > 1e-6:
                raise ValueError("Expected a semicircle on i")
            center = (end + p) / 2
            for i in range(1, 97):
                angle = pi * i / 96
                path.append(center + (p-center) * complex(cos(angle), sin(angle)))
        else:
            raise ValueError(cmd)
        p = path[-1]


def render():
    svg = ET.parse(HERE / "lettering.svg").getroot()
    x, y, w, h = map(float, svg.attrib["viewBox"].split())
    size = (2600, round(2600 * h / w))
    # Eight samples per axis. XOR implements even-odd fill for the counters.
    hi = (size[0]*8, size[1]*8)
    mask = Image.new("1", hi)
    for glyph in svg:
        dx = float(glyph.attrib["transform"].split("(")[1].split()[0])
        for path in contours(glyph.attrib["d"]):
            coords = [((p.real+dx-x)*hi[0]/w, (p.imag-y)*hi[1]/h) for p in path]
            layer = Image.new("1", hi)
            ImageDraw.Draw(layer).polygon(coords, fill=1)
            mask = ImageChops.logical_xor(mask, layer)
    image = Image.new("RGBA", size, "white")
    image.putalpha(mask.convert("L").resize(size, Image.Resampling.BOX))
    return image


if __name__ == "__main__":
    out = HERE.parent / "build" / "wordmark.png"
    out.parent.mkdir(exist_ok=True)
    render().save(out)
