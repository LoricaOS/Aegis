#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
if [[ -z "${PYTHON:-}" ]];then
    PYTHON=python3
    if ! python3 -c 'import PIL,numpy' 2>/dev/null;then
        for p in .venv/bin/python "$HOME/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/bin/python3";do
            if [[ -x "$p" ]];then PYTHON="$p"; break;fi
        done
    fi
fi
for tool in ffmpeg ffprobe clang++; do command -v "$tool" >/dev/null;done
mkdir -p build
song=Leave-the-Light-On.wav
name=LoricaOS-Leave-the-Light-On
"$PYTHON" src/score.py
clang++ -O3 -std=c++17 -fobjc-arc -framework Foundation -framework Metal src/film.mm -o build/film
build/film 1920 3840 0 2160 1 |
    ffmpeg -y -nostdin -v warning -nostats -f rawvideo -pixel_format bgra -video_size 1920x1080 -framerate 30 -i pipe:0 \
        -i "$song" -map 0:v:0 -map 1:a:0 -map_metadata -1 -metadata title="LoricaOS • Leave the Light On" \
        -vf "scale=in_range=pc:out_range=tv:out_color_matrix=bt709,format=yuv420p,setsar=1" \
        -c:v libx264 -threads:v 8 -crf 15 -preset veryfast -r 30 -fps_mode cfr \
        -color_primaries bt709 -color_trc bt709 -colorspace bt709 -color_range tv \
        -c:a aac -b:a 288k -ar 48000 -movflags +faststart "build/$name.part.mp4"
"$PYTHON" src/verify.py "build/$name.part.mp4" "$song"
mv -f "build/$name.part.mp4" "$name.mp4"
ffmpeg -v error -y -ss 40 -i "$name.mp4" -frames:v 1 -q:v 1 poster.jpg
ffmpeg -v error -y -i "$name.mp4" -vf "select='eq(n,87)+eq(n,831)+eq(n,918)+eq(n,1200)',scale=800:450:flags=lanczos,tile=2x2" -frames:v 1 -q:v 2 showcase.jpg
ffmpeg -v error -y -i "$song" -codec:a libmp3lame -q:a 2 Leave-the-Light-On.mp3
