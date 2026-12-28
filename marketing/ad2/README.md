# LoricaOS • Leave the Light On

A 72-second vision film to run before the LoricaOS v2 launch film. All storytelling is in the picture and the instrumental. Nothing here needs a remote machine. The source archive includes the score, masks as source, renderer, edit and verification code. It omits the generated videos.

## Releases

- [Master](LoricaOS-Leave-the-Light-On.mp4) for an upload or further editing
- [Web cut](LoricaOS-Leave-the-Light-On-web.mp4) for smaller transfers, with the same audio stream and picture timing
- [Poster](poster.jpg) and [four frames](showcase.jpg)
- [Score](Leave-the-Light-On.wav) and [listening copy](Leave-the-Light-On.mp3)

Both videos are 1920 × 1080, 30 fps, H.264 in Rec. 709 with 48 kHz stereo AAC. There is a bright transition to dawn at 38.4 seconds.

## The idea

A paper boat with a hand-drawn heart needs a way home. Three agents take on the sea, island and light. The three animations on screen represent separate working contexts. Each trace fades as Lyra reviews the result. When the music returns, the three pieces form one place.

This illustrates a proposed LoricaOS experience based on the author's description of LFG. The request, progress, review and finished world are staged. The sequence was produced with a custom renderer on macOS. It is a design goal for Lyra. Hardware support reflects the project's initial priorities.

The observation about four or more agents near 256K tokens each comes from the developer's Linux experiments on a 12 GB RTX 5070. It is an approximate slowdown observed in a particular setup. There is no claim of a fixed cutoff or that LoricaOS already handles that workload.

## Edit and rebuild

Use macOS with a Metal GPU that supports hardware ray tracing, Apple clang++, FFmpeg with libx264 and libmp3lame, ffprobe and the Python packages in [requirements.txt](requirements.txt). Use the system fonts New York, New York Italic and Avenir Next. Choose a Python interpreter with the PYTHON environment variable if needed. Run from an extracted source folder.

```sh
./render.sh
./share.sh
```

The master needs about 400 MiB of free disk space on top of the sources. The source audio is an original Sound instrumental. [Music direction](music-direction.json) records the brief. Rebuild with the supplied WAV for exact cue alignment. Its SHA-256 is `37e608ec3d5d7384fd518a82b82c1d56daf9b96daf66e1f7a723d4624f772020`. A new generation can differ. Pixel values may also vary across Metal, font and codec versions.

Edit [score.py](src/score.py) for text, camera and cue times. [cuts.json](cuts.json) is the exported shot list. The 100 BPM score has 4.8-second phrases. The first percussion enters at 14.4 seconds, the split appears at 24, and the pause at 33.6 gives way to dawn at 38.4. The logo arrives at 62.4. The final notes illuminate an arc of stars.

[Island](src/island.h) and [boat](src/boat.h) build the meshes. [Film](src/film.mm) makes two Metal acceleration structures. [Lighting](src/light.metal) traces the island and five moving instances of the boat, models a moving sea and its reflections, and composites the assistant, typography and light effects. The wave phases are shared with the Python program that sets each hull's orientation. The film uses 3840 × 2160 scene samples before the 1080p title pass. The wordmark and rendering support code come from the v2 launch film.

[Verification](src/verify.py) decodes the entire video, checks stream formats, cuts, fades, motion, the typed request, microphone and wordmark. It compares the audio with the score in 17 four-second windows.

## Suggested release copy

Why start LoricaOS on the newest consumer PCs? We want to see how much a small team of AI agents can build together on a computer you own. In this short film we share the idea behind Lyra, where our early hardware tests slow down, and why we’re tackling that problem on Linux first.
