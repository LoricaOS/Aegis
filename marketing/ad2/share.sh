#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
name=LoricaOS-Leave-the-Light-On
PYTHON="${PYTHON:-python3}"
if ! "$PYTHON" -c 'import numpy' 2>/dev/null;then
    for p in .venv/bin/python "$HOME/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/bin/python3";do
        if [[ -x "$p" ]];then PYTHON="$p"; break;fi
    done
fi
ffmpeg -nostdin -v error -y -i "$name.mp4" -map 0:v:0 -map 0:a:0 \
    -vf "hqdn3d=0.8:0.7:1.3:1.1" -c:v libx264 -crf 21 -threads:v 8 -preset fast \
    -maxrate 9M -bufsize 18M -color_range tv -color_primaries bt709 -color_trc bt709 -colorspace bt709 \
    -pix_fmt yuv420p -movflags +faststart -c:a copy "build/$name-web.part.mp4"
"$PYTHON" -B src/verify.py "build/$name-web.part.mp4" Leave-the-Light-On.wav
mv -f "build/$name-web.part.mp4" "$name-web.mp4"
