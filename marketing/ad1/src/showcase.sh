#!/bin/bash
# Four stills taken directly from the graded master.
set -euo pipefail
file="${1:?path to film}"
out="${2:-showcase.jpg}"
ffmpeg -v error -y -ss 95.76 -i "$file" -ss 105.47 -i "$file" -ss 108.15 -i "$file" -ss 144.27 -i "$file" \
    -filter_complex "[0:v]scale=800:450[a];[1:v]scale=800:450[b];[2:v]scale=800:450[c];[3:v]scale=800:450[d];[a][b]hstack[x];[c][d]hstack[y];[x][y]vstack[z]" \
    -map '[z]' -frames:v 1 -q:v 2 "$out"

# Share just the two-bar lead-in, Lyra reveal, desktop, flight and model.
# Both master edits stay intact. Ease the music down only in this excerpt.
if [[ "$file" == *-concept.mp4 ]]; then
    ffmpeg -v error -y -ss 90.733333 -i "$file" -t 24.8 \
        -vf 'scale=1280:720:flags=lanczos,fade=in:st=0:d=0.13,fade=out:st=24.3:d=0.5' \
        -af 'afade=in:st=0:d=0.15,afade=out:st=24.0:d=0.8' \
        -c:v libx264 -threads:v 6 -preset veryfast -crf 17 -pix_fmt yuv420p \
        -c:a aac -b:a 224k -movflags +faststart Lyra-reveal.mp4
fi
