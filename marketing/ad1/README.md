# LoricaOS v2 • Meet Lyra

A 2 minute 30.83 second kinetic type film cut to the supplied VIFOR99 recording. All narration is on screen. The video contains quick flashes, accelerating type and fast camera moves.

| Master | Intended use |
| --- | --- |
| [Launch concept](LoricaOS-v2-concept.mp4) | Future-facing creative draft. Introduces Lyra, a proposed LFG-powered agent with a local 35B fine-tune and optional OpenAI API access. Shows seven planned graphics targets and a projection of 1:1 inference speed with Linux. The additional driver coverage, assistant workflow and performance are unverified. |
| [Preview](LoricaOS-v2.mp4) | Shows the RTX 5070, calls the workflow an assistant concept and describes inference parity as a goal. |

[Watch the 24.8-second Lyra sequence](Lyra-reveal.mp4) or [see four frames](showcase.jpg). The short clip comes from the launch concept and has its own sound and picture fades.

Both cuts are 1920 × 1080 at 30 fps, Rec. 709, H.264 and stereo AAC. They share all 4,525 frame times. Confirm the music rights before publishing. The ray-traced scenery is original motion design. The product shots use authentic v2 screen captures animated in 3D. The assistant, its responses and the transition from a photo to a 3D world are staged for the film. The source runs on macOS. The valley is procedurally modeled and ray traced for this production.

## Where to look

| Time | Shot |
| --- | --- |
| 0:20–0:23 | Clean Afterglow desktop |
| 0:29–0:33 | Sign-in screen |
| 0:47–0:53 | Lumen layer breakdown with Settings, Files and Calculator |
| 0:53–1:06 | Applications search, photo preview and two-window tiling |
| 1:10–1:14 | Tunes and the screenshot thumbnail |
| 1:17–1:20 | Lantern displaying Wikipedia |
| 1:22–1:31 | Graphics lineup in the launch concept |
| 1:33–1:38 | Lyra and its orbiting constellation |
| 1:38–1:47 | Search for sunset photos, select Ridge, ask Lyra for a world to fly through |
| 1:47–1:51 | The sun holds position while a wave lights the mesh, water and trees |
| 1:51–2:12 | The local model, memory use, inference target and optional online mode in the concept |
| 2:12–2:20 | One photo. One prompt. A world of your own. |

## Rebuild

Run on macOS with a Metal GPU reporting ray tracing support. The render was tested on an Apple M3 Pro, with the macOS Avenir Next, Avenir Next Condensed, Georgia Bold Italic and Menlo fonts, Apple clang++, FFmpeg 9.0.2 with libx264, Python 3.12.14, NumPy 2.3.5 and Pillow 13.0.0. Allow about 2 GiB of free space. The source track stays outside the repository. Its SHA-256 is checked before rebuilding the cue map.

```sh
cd marketing/ad1
./render.sh "$HOME/Downloads/VIFOR99.mp3" both
```

Choose `concept` or `preview` instead of `both` to export a single version. To select a Python environment set `PYTHON` to its interpreter path. Dependencies are listed in `requirements.txt`. After a build, run `python3 src/check_focus.py LoricaOS-v2-concept.mp4 LoricaOS-v2.mp4` with the same Python environment to check seven pairs of cursor positions in both encoded videos. The build needs no network access. Keep the same fonts, compiler, GPU and codec versions for close reproduction. Different systems can produce slightly different pixels and compression.

## Edit

- [Audio analysis](src/analyze.py) derives the loading pulses, rhythmic grid, transients and lighting controls in [timing.json](timing.json). The loader begins at 5.998 s. The last few pulse gaps approach one video frame. The bitmap letters alternate brightness there. The main attack is at 7.844 s and frame 235 starts at 7.833 s.
- [Opening](src/intro.py) generates the question, answer and pixel letters. [Wordmark](src/wordmark.py) rasterizes just the lettering of the v2 project SVG, extracted from `docs/website/shared/assets/logo.svg`.
- [Score](src/score.py) contains the copy, 37 editorial cues, 17 camera shots and the two copy variants. Each cue has four independently animated masks. [Launch timing](build/launch-cues.txt) and [preview timing](build/cue-sheet.txt) list the cuts. Times mark entrances. The @ symbol identifies the wordmark.
- [Valley](src/valley.h) and [silicon city](src/circuit.h) construct 615,384 triangles using fixed seeds. [Film](src/film.mm) builds the Metal acceleration structure, traces at 3840 × 2160 and composites at delivery resolution. [Lighting](src/light.metal) handles direct visibility, shadows, reflected rays, atmospheric scattering, sky effects, lens effects and kinetic typography.
- [Lumen staging](src/layers.py) sets the camera and the depth of each window, panel and dock. The [desktop compositor](src/desktop.metal) intersects view rays with the planes, then shades the bevels, edges and shadows. It draws the Lyra text field and microphone. [Playback](src/player.py) animates the track name, time and progress bar to match the film while the screenshot stays frozen. [Focus checks](src/check_focus.py) verify the insertion points, key timing, voice transcript and playback states across the timeline. The first request is typed. The second shows a simulated transcription over the unchanged soundtrack.
- [Captures](captures/) holds the original 1280 × 800 v2 framebuffers in PNG and three official LoricaOS wallpapers. The source archive contains everything needed except the external recording and the system dependencies. The optional [importer](src/collect.sh) refreshes the PNGs from a matching QA checkout. The film builds without that checkout.
- [Export](src/export.sh) pairs the picture with the complete supplied recording. [Verification](src/verify.py) decodes every frame, checks the transition and fade, and compares the encoded track to the source in six windows. It runs before the finished master replaces any previous export.

## Claim notes

Referenced files below are in the LoricaOS v2 checkout. These were separate engineering builds. The 41.3 MiB image does not contain the large model or the WebKit port.

| Line | Basis |
| --- | --- |
| 41.3 MiB | `build/v2/stride/preview/loricaos-v2-stride-x86_64.iso` is 43,272,192 bytes. Its hash matches the pressure test. |
| Six apps under 160 MiB | `docs/v2-desktop-pressure.md` records 159,284–160,184 KiB in use across the whole live system. |
| 2.19 seconds | `build/qa-encrypted-boot/README.md` reports a 2.185 s median from VM launch to the sign-in screen for three unencrypted UEFI boots. |
| Desktop actions and browsing | `docs/v2-stride.md`, the desktop tests and `build/qa-lantern-browser/README.md`. Lantern used a separate WebKit development build. |
| Launch graphics lineup | RTX 5060 Ti, 5070, 5070 Ti, 5080, 5090, Radeon 680M and Intel UHD Graphics are the intended coverage. The EQR6 and N100 machines reported those integrated graphics models directly. This inventory does not establish driver support. |
| GPU and offline model | Native Aegis compute on Fishbowl’s passed-through RTX 5070. Qwen4-35B-A3B Q4 weights span VRAM and host RAM. See `build/qa-transformer-gpu/qwen4/chain/comparison.md`. |
| Lyra | LFG is the proposed agent harness. The local 35B fine-tune, creative workflow and optional external API mode are launch ideas. They need implementation and evaluation before use in a release announcement. |
| Inference parity | The 1:1 comparison is a target. The measured 64-token draft run was 14.72 tokens/s versus 258.44 on Linux Basalt, on one machine. No parity result has been measured. |
