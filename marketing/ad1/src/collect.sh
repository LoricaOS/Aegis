#!/bin/bash
# Optional re-import from the v2 QA checkout. Already included for normal renders.
set -euo pipefail
cd "$(dirname "$0")/.."
base="${1:?Path to the v2 worktree}/build"
qa="$base/qa-rc1-desktop"
assets="$base/stride-polish/components/lumen/assets"
mkdir -p captures
cp "$assets/"{afterglow,dawn}.png captures/
cp "$assets/wallpaper.png" captures/ridge.png
cp "$base/qa-lantern-browser/wikipedia.png" captures/lantern.png
for path in final-check-glow/{desktop,tabs,workspace} final-check-desktop/{applications,filtered} workspace/{image,thumbnail} bundles-integrated/{settings,calculator-action} mixing-pilot/shutter install/installed-greeter;do
    ffmpeg -nostdin -loglevel error -y -i "$qa/$path.ppm" -pix_fmt rgb24 -frames:v 1 -compression_level 9 "captures/${path##*/}.png"
done
