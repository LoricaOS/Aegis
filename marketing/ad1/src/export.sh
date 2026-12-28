#!/bin/bash
# The source is only read here and in analyze.py. All frames are generated.
set -euo pipefail
cd "$(dirname "$0")/.."
source_mp3="${1:-$HOME/Downloads/VIFOR99.mp3}"
cut="${2:-preview}"
case "$cut" in
    concept) name=LoricaOS-v2-concept; args=(--launch) ;;
    preview) name=LoricaOS-v2; args=(--preview) ;;
    *) echo "Expected concept or preview" >&2; exit 2 ;;
esac
py="${PYTHON:-python3}"
"$py" src/score.py "${args[@]}"
"$py" src/check_focus.py
read -r drop end fps <<< "$("$py" -c 'import json; d=json.load(open("timing.json"));print(round(d["fps"]*d["drop"]),d["frames"],d["fps"])')"
# Render at 4K and integrate four subpixels per 1080p pixel in the Metal compositor.
# Assemble the two pieces in a single CFR clock, in Rec.709, with original track timing.
build/film 1920 3840 "$drop" "$end" 1 |
ffmpeg -nostdin -y -v warning -nostats \
    -i build/opening.mkv \
    -f rawvideo -pix_fmt bgra -video_size 1920x1080 -framerate "$fps" -i pipe:0 \
    -i "$source_mp3" \
    -filter_complex "[0:v]setpts=PTS-STARTPTS,setsar=1,format=yuv420p[head];[1:v]scale=in_range=pc:out_range=tv:out_color_matrix=bt709,format=yuv420p,setsar=1[body];[head][body]concat=n=2:v=1:a=0,settb=1/$fps,setpts=N,setparams=range=tv:color_primaries=bt709:color_trc=bt709:colorspace=bt709[v]" \
    -map '[v]' -map 2:a:0 -map_metadata -1 -metadata title="$name" \
    -c:v libx264 -preset veryfast -threads:v 8 -crf 16 -pix_fmt yuv420p -fps_mode cfr -r "$fps" \
    -color_primaries bt709 -color_trc bt709 -colorspace bt709 -color_range tv \
    -c:a aac -b:a 256k -ar 44100 -movflags +faststart "build/$name.part.mp4"
"$py" src/verify.py "build/$name.part.mp4" "$source_mp3"
mv -f "build/$name.part.mp4" "$name.mp4"
echo "Wrote $PWD/$name.mp4"
