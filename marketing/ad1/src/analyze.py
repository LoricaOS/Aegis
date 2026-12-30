#!/usr/bin/env python3
"""Measure VIFOR99's loading accelerando, beat grid and 30 fps lighting cues.

Run with Python 3.10+, NumPy and ffmpeg. Only timing data is written to disk.
The edit is tied to the supplied recording. A different master needs new marks.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

import numpy as np


SOURCE_SHA = 'eab54ed67cffdd723434856cf272219f8f0d76ab2dabe26879926e2ab95d36e4'
ROOT = Path(__file__).resolve().parents[1]
SR, FPS = 22050, 30


def decode(source):
    if hashlib.sha256(source.read_bytes()).hexdigest() != SOURCE_SHA:
        raise ValueError('Different recording. Use the original VIFOR99.mp3 for these cuts.')
    pcm = subprocess.check_output([
        'ffmpeg', '-nostdin', '-loglevel', 'error', '-i', str(source),
        '-map', '0:a:0', '-ac', '1', '-ar', str(SR), '-f', 'f32le', '-',
    ])
    return np.frombuffer(pcm, '<f4')


def loading(x):
    # Resolve the two abrupt edges to a 2 ms moving RMS threshold.
    def rise(a, b, threshold):
        offset = round(SR * a)
        y = x[offset:round(SR*b)]
        mean_power = np.convolve(y*y, np.ones(44)/44, mode='valid')
        index = np.flatnonzero(mean_power > threshold**2)[0]
        return int(offset + index + 43)

    start = rise(5.90, 6.05, .075)
    end = rise(7.77, 7.9, .23)
    # The tone repeats at the same pitch and overlaps. Match its first
    # 20 ms, with 8 ms pre-roll. The geometric seed brackets each attack,
    # keeping secondary correlation peaks out of the search.
    attack = start - round(.008 * SR)
    ref = x[attack:attack + round(.020 * SR)].astype(float)
    pulses = []
    for i in range(16):
        delay = round(.33073 * (1 - .83**i) / (1 - .83) * SR)
        lo = attack + delay - 40
        seg = x[lo:lo+len(ref)+80].astype(float)
        norm = np.correlate(seg*seg, np.ones_like(ref)) * (ref @ ref)
        match = np.correlate(seg, ref) / np.sqrt(norm)
        if match.max() < .4:
            raise ValueError(f'Loading attack {i+1} missing')
        pulses.append((start + delay + int(match.argmax()) - 40) / SR)
    if not (np.diff(np.diff(pulses)) < 0).all() or pulses[-1] >= end/SR:
        raise ValueError('Unexpected loading rhythm')
    return pulses, end/SR


def analyze_spectrum(x):
    # 4 ms hops, 46 ms Hann. Process in chunks, preserving three prior
    # spectra for a 12 ms positive spectral flux across chunk boundaries.
    size, hop = 1024, 88
    windows = np.lib.stride_tricks.sliding_window_view(x, size)[::hop]
    t = (np.arange(len(windows))*hop + size/2) / SR
    freq = np.fft.rfftfreq(size, 1/SR)
    amp = np.empty((len(t), 3))
    flux = np.empty(len(t))
    win = np.hanning(size)
    bands = ((25, 160), (160, 2400), (2400, 9000))
    prev = np.zeros((3, len(freq)))
    for i in range(0, len(t), 512):
        y = np.abs(np.fft.rfft(windows[i:i+512] * win))
        for c, (lo, hi) in enumerate(bands):
            amp[i:i+512, c] = np.linalg.norm(y[:, (freq >= lo) & (freq < hi)], axis=1)
        log = np.vstack((prev, np.log1p(y)))
        flux[i:i+512] = np.maximum(0, log[3:] - log[:-3]).mean(axis=1)
        prev = log[-3:]
    flux[:3] = 0
    return t, amp, flux


def beat_grid(t, flux, drop, duration):
    # Locate quarter notes in the two sustained drum sections. Fit a
    # common clock rather than accumulating rounded video frame intervals.
    anchors = []
    for i in [*range(32, 160), *range(192, 256)]:
        center = drop + i * .51804
        lo, hi = np.searchsorted(t, (center-.016, center+.016))
        anchors.append((i, t[lo + flux[lo:hi].argmax()]))
    steps, attacks = np.array(anchors).T
    period, base = np.polyfit(steps, attacks, 1)
    if np.max(np.abs(steps*period + base - attacks)) > .012:
        raise ValueError('Drum sync check failed')
    beats = np.arange(base, duration, period)
    beats[0] = drop
    return period, beats


def dynamics(t, amp, flux, frames):
    # Normalize each band independently. Center the smoothing window
    # so a slow lighting change does not shift a cut or a beat.
    ft = np.arange(frames) / FPS
    scaled = np.minimum(1, amp / np.percentile(amp, 98.5, axis=0))
    smooth = np.hanning(17)
    smooth /= smooth.sum()
    energy = np.zeros((frames, 4))
    for c in range(3):
        values = np.convolve(scaled[:, c], smooth, mode='same')
        energy[:, c] = np.interp(ft, t, values)
    # Compare each onset to its own 0.8 second neighborhood. This keeps
    # the softer wildlife interlude alive without losing the kick contrast.
    noise = np.convolve(flux, np.hanning(201) / 100, mode='same')
    score = np.maximum(0, flux-1.3*noise) / np.maximum(.06, noise)
    peaks = np.flatnonzero((score > .49) & (score >= np.roll(score, 1))
                           & (score > np.roll(score, -1)))
    marked = np.zeros(len(t), dtype=bool)
    hits = []
    for p in peaks[np.argsort(-score[peaks])]:
        if marked[p]:
            continue
        marked[max(0,p-24):p+25] = True
        hits.append(t[p])
        k = min(frames - 1, round(t[p]*FPS))
        impulse = min(1, np.sqrt(score[p] / 3.0))
        energy[k, 3] = max(energy[k, 3], impulse)
    for k in range(1, frames):
        energy[k, 3] = max(energy[k, 3], energy[k-1, 3] * .65)
    return np.sort(hits), energy


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('source', type=Path, nargs='?', default=Path.home()/'Downloads/VIFOR99.mp3')
    cli.add_argument('-o', '--output', type=Path, default=ROOT/'timing.json')
    args = cli.parse_args()
    x = decode(args.source.expanduser())
    duration = len(x) / SR
    frames = int(np.ceil(FPS * duration))
    pulses, drop = loading(x)
    t, amp, flux = analyze_spectrum(x)
    period, beats = beat_grid(t, flux, drop, duration)
    hits, energy = dynamics(t, amp, flux, frames)
    if not np.isfinite(energy).all() or energy.min() < 0 or energy.max() > 1.00001:
        raise ValueError('Invalid lighting curve')
    timing = dict(
        duration=round(duration, 8), fps=FPS, frames=frames,
        load=round(pulses[0], 6), drop=round(drop, 6),
        pulses=np.round(pulses, 6).tolist(), bpm=round(60/period, 6),
        beats=beats.round(6).tolist(), sections=beats[::16].round(6).tolist(),
        hits=hits.round(6).tolist(), energy=energy.round(4).tolist(),
    )
    args.output.write_text(json.dumps(timing, separators=(',', ':'), allow_nan=False) + '\n')
    print(f'{frames} frames, {len(pulses)} loading pulses, {60/period:.4f} BPM, {len(hits)} attacks')


if __name__ == '__main__':
    main()
