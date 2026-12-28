#!/bin/bash
# Usage: ./render.sh [path/to/VIFOR99.mp3] [both|preview|concept]
set -euo pipefail
track="${1:-$HOME/Downloads/VIFOR99.mp3}"
case "$track" in /*) ;; *) track="$PWD/$track" ;; esac
cd "$(dirname "$0")"
mode="${2:-both}"
case "$mode" in both|preview|concept) ;; *) echo "Expected both, preview or concept" >&2; exit 2 ;; esac
if [[ -z "${PYTHON:-}" ]];then
    PYTHON=python3
    if ! python3 -c 'import PIL,numpy' 2>/dev/null;then
        for candidate in .venv/bin/python "$HOME/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/bin/python3";do
            if [[ -x "$candidate" ]];then PYTHON="$candidate";break;fi
        done
    fi
fi
export PYTHON PYTHONDONTWRITEBYTECODE=1
for tool in ffmpeg ffprobe clang++; do command -v "$tool" >/dev/null;done
"$PYTHON" -c 'import PIL,numpy'
mkdir -p build
"$PYTHON" src/analyze.py "$track"
"$PYTHON" src/wordmark.py
"$PYTHON" src/opening.py
clang++ -O3 -std=c++17 -fobjc-arc -framework Foundation -framework Metal src/film.mm -o build/film
if [[ "$mode" == both || "$mode" == concept ]]; then bash src/export.sh "$track" concept;fi
if [[ "$mode" == both || "$mode" == preview ]]; then bash src/export.sh "$track" preview;fi
out=LoricaOS-v2.mp4
if [[ "$mode" == concept ]]; then out=LoricaOS-v2-concept.mp4;fi
ffmpeg -v error -ss 13.93 -i "$out" -frames:v 1 -vf scale=1280:-2 -q:v 2 -y poster.jpg
if [[ "$mode" == both ]]; then out=LoricaOS-v2-concept.mp4;fi
bash src/showcase.sh "$out" showcase.jpg
