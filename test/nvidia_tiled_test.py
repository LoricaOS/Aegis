#!/usr/bin/env python3
"""Check 128-lane tiled GEMM coverage, shared layout and boundary predicates."""
from hashlib import sha256

from c_source import ROOT

# Tie the panel model to the source assembled for the driver. A changed
# thread layout or panel stride requires reviewing both together.
source = (ROOT / "tools/nvidia-tiled.ptx").read_bytes()
assert sha256(source).hexdigest() == "1223f9445084789185857d490e59bab40de2072905dff0d603586e736d19255f"


def check(m, n, k):
    # Signed fractions with exact FP32 products and partial sums.
    a = [((i * 23 + i // 11) % 67 - 33) / 16 for i in range(m * k)]
    b = [((i * 13 + i // 7) % 79 - 39) / 8 for i in range(k * n)]
    out = [None] * (m * n)
    nx, ny = (n + 15) // 16, (m + 15) // 16
    reads_a = reads_b = 0
    for block in range(nx * ny):
        top, left = (block // nx) * 16, (block % nx) * 16
        sums = [[0.0, 0.0] for _ in range(128)]
        for base in range(0, k, 8):
            # Poison reused shared memory. Inactive output threads must
            # still contribute their panel entries before the first barrier.
            shared = [None] * 256
            for tid in range(128):
                row, col = top + (tid >> 3), base + (tid & 7)
                active = row < m and col < k
                shared[tid] = a[row*k + col] if active else 0.0
                reads_a += active
                row, col = base + (tid >> 4), left + (tid & 15)
                active = row < k and col < n
                shared[128 + tid] = b[row*n + col] if active else 0.0
                reads_b += active

            # Read in reverse lane order. Both partial sums must consume
            # the complete panel before any next-panel writes.
            for tid in reversed(range(128)):
                row, col = divmod(tid, 16)
                for d in range(8):
                    y = shared[128 + 16*d + col]
                    sums[tid][0] += shared[8*row + d] * y
                    sums[tid][1] += shared[64 + 8*row + d] * y

        for tid, pair in enumerate(sums):
            for half, value in enumerate(pair):
                row = top + (tid >> 4) + 8 * half
                col = left + (tid & 15)
                if row < m and col < n:
                    index = row*n + col
                    assert out[index] is None, (m, n, k, row, col, "duplicate store")
                    out[index] = value

    assert reads_a == m * k * nx and reads_b == k * n * ny
    # Direct row-by-column products use independent strides and no tiles.
    for row in range(m):
        lhs = a[row*k:(row+1)*k]
        for col in range(n):
            expected = sum(x*y for x, y in zip(lhs, b[col::n]))
            assert out[row*n + col] == expected, (m, n, k, row, col)


for shape in ((1, 1, 1), (1, 33, 7), (35, 1, 9), (7, 15, 8), (8, 8, 16),
              (9, 16, 1), (16, 16, 16), (16, 17, 8), (17, 16, 17),
              (17, 33, 19), (31, 18, 15), (35, 65, 37)):
    check(*shape)
print("SM120 tiled FP32 panel coverage, edge loads, unique stores and matrix products passed")
