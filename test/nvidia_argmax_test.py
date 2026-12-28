#!/usr/bin/env python3
"""Compare the two-stage SM120 greedy reduction with a serial vocabulary scan."""
from hashlib import sha256
from math import inf, isfinite, nan
from random import Random
from struct import pack

from c_source import ROOT


source = (ROOT / "tools/nvidia-argmax.ptx").read_bytes()
assert sha256(source).hexdigest() == "e19c66d7c81244e222ab84aeb12287231d9f5a756a9bbdbab8aa4a3af6a5f544"
INVALID = (0xffffffff, inf)


def choose(a, b):
    if b[1] > a[1] or (b[1] == a[1] and b[0] < a[0]):
        return b
    return a


def block(lanes):
    """Only lane zero of each warp contributes to the shared-memory step."""
    assert len(lanes) == 128
    winners = []
    for start in range(0, 128, 32):
        warp = lanes[start:start+32]
        for delta in (16, 8, 4, 2, 1):
            for i in range(delta):
                warp[i] = choose(warp[i], warp[i+delta])
        winners.append(warp[0])
    best = winners[0]
    for candidate in winners[1:]:
        best = choose(best, candidate)
    return best


def reduce(scores, left=0xffffffff, right=0xffffffff):
    # Adjacent lanes read adjacent logits, striding by the entire grid.
    groups = []
    for cta in range(128):
        lanes = []
        for tid in range(128):
            best = (0xffffffff, -inf)
            bad = (left & right) != 0xffffffff
            for i in range(cta*128+tid, len(scores), 128*128):
                x = scores[i]
                bad |= not isfinite(x)
                if x > best[1]:
                    best = (i, x)
            lanes.append(INVALID if bad else best)
        groups.append(block(lanes))
    return block([p if p[0] < len(scores) and isfinite(p[1]) else INVALID for p in groups])


for size in (32000, 151936):
    rng = Random(size)
    row = [-rng.randrange(1, 65536)/256 for _ in range(size)]
    for winners in ((), (size-1,), (31, 32, 127, 128), (16383, 16384), (20000, 3616)):
        scores = row.copy()
        for index in winners:
            scores[index] = 15.0
        expected = max(range(size), key=scores.__getitem__)
        assert reduce(scores) == (expected, scores[expected])

    # Lower index must win a tie against a later +0 even when an earlier
    # CTA sees the +0. Preserve the selected score's sign bit too.
    scores = row.copy()
    scores[16383], scores[16384] = -0.0, 0.0
    i, x = reduce(scores)
    assert i == 16383 and pack("<f", x) == pack("<f", -0.0)
    assert reduce(scores, left=0) == INVALID and reduce(scores, right=0) == INVALID
    for pos, value in ((0, -inf), (size//2, nan), (size-1, inf)):
        scores = row.copy()
        scores[pos] = value
        assert reduce(scores) == INVALID

print("SM120 greedy reduction checked for both vocabularies, last tokens, ties, signed zero, guards and nonfinite rows")
