"""Render the silent title sequence from frame zero up to the musical cut."""
from argparse import ArgumentParser
import json
from pathlib import Path
import subprocess

from intro import render

ROOT = Path(__file__).resolve().parents[1]


def main():
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("--width", type=int, default=1920)
    cli.add_argument("--height", type=int, default=1080)
    cli.add_argument("--output", type=Path, default=ROOT / "build/opening.mkv")
    args = cli.parse_args()
    w, h = args.width, args.height
    if w < 320 or h < 180 or w*9 != h*16 or (w|h)&1:
        cli.error("Use an even 16:9 frame at least 320×180.")
    timing = json.loads((ROOT / "timing.json").read_text())
    fps = timing["fps"]
    frames = round(timing["drop"] * fps)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    command = [
        "ffmpeg", "-v", "error", "-y", "-f", "rawvideo", "-pix_fmt", "rgb24",
        "-s", f"{w}x{h}", "-r", str(fps), "-i", "pipe:0", "-an",
        "-vf", "scale=in_range=pc:out_range=tv:out_color_matrix=bt709,format=yuv420p,"
               "setparams=range=tv:color_primaries=bt709:color_trc=bt709:colorspace=bt709",
        "-c:v", "libx264", "-crf", "10", "-preset", "veryfast", "-threads", "5",
        "-pix_fmt", "yuv420p", "-color_primaries", "bt709", "-color_trc", "bt709",
        "-colorspace", "bt709", "-color_range", "tv", str(args.output),
    ]
    with subprocess.Popen(command, stdin=subprocess.PIPE) as process:
        for frame in range(frames):
            process.stdin.write(render(frame/fps, timing, w, h).tobytes())
    if process.returncode:
        raise subprocess.CalledProcessError(process.returncode, command)
    print(f"{args.output} • {frames} frames at {fps} fps")


if __name__ == "__main__":
    main()
