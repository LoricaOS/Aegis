#!/usr/bin/env python3
"""Check SM120 packed GEMV lane addressing against independent GGML packers."""
from hashlib import sha256
from random import Random
from struct import pack, unpack_from

from c_source import ROOT

# Review the lane model whenever a program changes.
for name, digest in (
    ("q4_k", "8cb39b76572949b44fe9d008a5b49e1b77193073b4d4c61b76b7fe61d5c8131a"),
    ("q4dot", "46124574a4c46e424a5d5f423f4ebdfc57715c4e2fc52f10fc30c899976f026c"),
    ("q6_k", "093fdbfbdff136a2d980d1d0d43698c7b71aa6cc3d6e5df0dc0c7f524d28253e"),
    ("q8_0", "fab8e5b47e3ac91d3cdd50a7e856cce629439b51abd4adfeae88f9ed780c4c92"),
    ("q8dot", "5334fac435d02f7420a2a9aaff7b1519fb28c81bd32d7cec308fb5fc55d94f06"),
    ("q4_0", "11d732f24b381913d6d1f99b4ef0a3e0c1e5c339beb9349603e8a72941b2bd99"),
    ("batch", "cff181d51f50032668cfbe4f7f1a72e745ac1d9b5bd810ebaac32f176ffd0fe1"),
    ("bias", "c6e58f19cd24755f3e1203d7bd0e3f533bff80ee9b324039c3a9832c2bfcf412"),
):
    assert sha256((ROOT / f"tools/nvidia-{name}.ptx").read_bytes()).hexdigest() == digest


def pack_q4(rng, raw=False):
    d, dmin = 1/16, 1/32
    scale = rng.sample(range(64), 8)
    minimum = rng.sample(range(64), 8)
    q = [rng.randrange(16) for _ in range(256)]
    values = [d * scale[i//32] * x - dmin * minimum[i//32] for i, x in enumerate(q)]
    block = bytearray(pack("<ee", d, dmin))
    for fields in (scale, minimum):
        block.extend(fields[i] | (fields[i+4] // 16) * 64 for i in range(4))
    block.extend(scale[i] % 16 + 16 * (minimum[i] % 16) for i in range(4, 8))
    for i in range(0, 256, 64):
        block.extend(lo + 16 * hi for lo, hi in zip(q[i:i+32], q[i+32:i+64]))
    assert len(block) == 144
    if raw:
        return block, scale, minimum, q
    return block, values


def check_q4dot(k):
    # Compare integer partials before floating scaling, including all
    # four bias lanes. An aggregate check can miss interchanged lanes.
    rng = Random(k)
    blocks = k // 256
    activations, packed = [], bytearray()
    for b in range(blocks):
        x = [rng.randint(-127, 127) for _ in range(256)]
        activations.append(x)
        packed.extend(pack("<f256b16h", (-1)**b * 0.03, *x,
                           *(sum(x[i:i+16]) for i in range(0, 256, 16))))
    assert len(packed) == blocks * 292
    weights, reference = bytearray(), []
    for _ in range(17):  # second CTA has just one active row
        for x in activations:
            block, scale, minimum, q = pack_q4(rng, raw=True)
            weights.extend(block)
            dot, bias = [0]*8, [0]*4
            for i, code in enumerate(x):
                dot[(i//4) % 8] += code * q[i] * scale[i//32]
                bias[i//64] += code * minimum[i//32]
            reference.append((dot, bias))
    for row in range(17):
        for b in range(blocks):
            index = row*blocks + b
            w = memoryview(weights)[144*index:144*(index+1)]
            ls, lm, tail = unpack_from("<III", w, 4)
            hs = ((ls >> 2) & 0x30303030) | (tail & 0x0f0f0f0f)
            hm = ((lm >> 2) & 0x30303030) | ((tail >> 4) & 0x0f0f0f0f)
            for lane in range(8):
                total = 0
                for j in range(4):
                    raw = unpack_from("<4B", w, 16 + 32*j + 4*lane)
                    off = 292*b + 4 + 64*j + 4*lane
                    sc = (ls & 0x3f3f3f3f if j < 2 else hs) >> (16*(j % 2))
                    for side in (0, 1):
                        x = unpack_from("<4b", packed, off + 32*side)
                        dp4a = sum(a*((v >> (side*4)) & 15) for a, v in zip(x, raw))
                        total += dp4a * ((sc >> (side*8)) & 255)
                assert total == reference[index][0][lane]
                i = lane % 4
                m = (lm & 0x3f3f3f3f if i < 2 else hm) >> (16*(i % 2))
                a, b1, c, d = unpack_from("<4h", packed, 292*b + 260 + 8*i)
                assert (a+b1)*(m & 255) + (c+d)*((m >> 8) & 255) == reference[index][1][i]


def pack_q6(rng):
    d = rng.choice((-1/32, 1/32))
    scale = [-128, 127] + rng.sample(range(-127, 127), 14)
    rng.shuffle(scale)
    q = [rng.randrange(64) for _ in range(256)]
    values = [d * scale[i//16] * (x - 32) for i, x in enumerate(q)]
    low, high = bytearray(), bytearray()
    for i in (0, 128):
        low.extend((lo % 16) + 16 * (hi % 16) for lo, hi in zip(q[i:i+64], q[i+64:i+128]))
        for j in range(i, i+32):
            high.append(sum((q[j+32*t] // 16) * 4**t for t in range(4)))
    block = low + high + pack("<16be", *scale, d)
    assert len(block) == 210
    return block, values


def pack_q8(rng):
    d = rng.choice((-1/32, 0, 1/8))
    q = [-128, 127] + rng.sample(range(-127, 127), 30)
    rng.shuffle(q)
    return pack("<e32b", d, *q), [d * v for v in q]


def f32(value):
    return unpack_from("<f", pack("<f", value))[0]


def check_q8dot(k):
    # Each group of eight lanes reads 17 aligned words per 68-byte pair.
    # PRMT 0x5432 joins the first block's codes. Its scale comes from the
    # low half of lane 0, and the next scale from the high half of lane 7.
    def read_pair(data, off):
        assert off % 4 == 0
        lo = unpack_from("<8I", data, off)
        hi = unpack_from("<8I", data, off + 4)
        second = unpack_from("<8I", data, off + 36)
        first = [(a >> 16) | ((b & 65535) << 16) for a, b in zip(lo, hi)]
        scales = unpack_from("<ee", pack("<HH", lo[0] & 65535, hi[7] >> 16))
        return scales, (first, second)

    def blocks(values, scales):
        return b"".join(pack("<e32b", d, *values[32*i:32*i+32]) for i, d in enumerate(scales))

    rng = Random(k)
    x = [rng.randint(-127, 127) for _ in range(k)]
    # Distinct exactly representable scales expose a swapped lane or block.
    sx = [(j+1)/1024 for j in range(k//32)]
    data = blocks(x, sx)
    weights = bytearray()
    for row in range(17):
        w = [rng.randint(-128, 127) for _ in x]
        sw = [(j+1+row)/512 for j in range(k//32)]
        weights.extend(blocks(w, sw))
        for pair in range(k//64):
            dx, left = read_pair(data, 68*pair)
            dw, right = read_pair(weights, 68*pair + row*len(data))
            for side in (0, 1):
                block = pair*2 + side
                assert dx[side] == sx[block] and dw[side] == sw[block]
                for lane in range(8):
                    a = unpack_from("<4b", pack("<I", left[side][lane]))
                    b = unpack_from("<4b", pack("<I", right[side][lane]))
                    i = block*32 + lane*4
                    assert list(a) == x[i:i+4] and list(b) == w[i:i+4]
                    assert sum(u*v for u, v in zip(a, b)) == sum(x[j]*w[j] for j in range(i, i+4))


def check_q8(n, k):
    # Reproduce the former full-warp FP32 accumulation order from
    # unpacked codes, including rounding at each add and each FMA.
    rng = Random(5070+k+n)
    x = [f32(rng.uniform(-4, 4)) for _ in range(k)]
    packed, expected = bytearray(2), []
    blocks = k // 32
    for row in range(n):
        partial = [0.0]*32
        for b in range(blocks):
            block, values = pack_q8(rng)
            packed.extend(block)
            for j, value in enumerate(values):
                partial[j] = f32(partial[j] + value*x[32*b+j])
        for dist in (16, 8, 4, 2, 1):
            partial = [f32(v + partial[j ^ dist]) for j, v in enumerate(partial)]
        expected.append(pack("<f", partial[0]))

    for aligned in (True, False):
        got = []
        for cta in range((n+7)//8):
            for warp in range(4):
                first = cta*8 + warp*2
                active = min(2, max(n-first, 0))*16
                sums = []
                for lane in range(active):
                    row = first + lane//16
                    pair = 2*(lane & 15)
                    offset = 2 + row*blocks*34
                    even = odd = 0.0
                    b = 0
                    while b < blocks:
                        count = 7 if aligned and blocks-b >= 7 else 1
                        for _ in range(count):
                            scale, = unpack_from("<e", packed, offset)
                            word, = unpack_from("<h", packed, offset+2+pair)
                            low = ((word & 255) ^ 128) - 128
                            high = word >> 8
                            pos = b*32 + pair
                            even = f32(even + low*scale*x[pos])
                            odd = f32(odd + high*scale*x[pos+1])
                            b += 1
                            offset += 34
                    assert offset == 2 + (row+1)*blocks*34
                    sums.append((even, odd))
                for mask in (8, 4, 2, 1):
                    sums = [(f32(e + sums[i ^ mask][0]), f32(o + sums[i ^ mask][1]))
                            for i, (e, o) in enumerate(sums)]
                for even, odd in sums[::16]:
                    got.append(pack("<f", even + odd))
        assert got == expected, (n, k, aligned)


def q4_lane(w, g, lane):
    d, dmin = unpack_from("<ee", w)
    idx = g & 3
    scale, minimum, tail = w[idx+4], w[idx+8], w[idx+12]
    if g >= 4:
        scale = ((scale >> 2) & 48) | (tail & 15)
        minimum = ((minimum >> 2) & 48) | (tail >> 4)
    q = (w[16 + 32*(g >> 1) + lane] >> ((g & 1) << 2)) & 15
    return d * (scale & 63) * q - dmin * (minimum & 63)


def q6_lane(w, g, lane):
    d, = unpack_from("<e", w, 208)
    scale, = unpack_from("<b", w, 192 + 2*g + (lane >> 4))
    hi = w[128 + (g >> 2)*32 + lane] >> ((g & 3) << 1)
    lo = w[((g & 4) << 4) + (g & 1)*32 + lane] >> ((g & 2) << 1)
    return d * (scale * (((hi & 3) << 4) + (lo & 15) - 32))


def check_q6_product():
    # The shader now multiplies the signed integers before conversion to
    # FP32. Exercise the full code and scale ranges against the previous
    # tree, with extreme and odd-mantissa finite FP16 multipliers.
    for bits in (0, 1, 0x3ff, 0x3555, 0x7bff, 0xfbff):
        d, = unpack_from("<e", pack("<H", bits))
        for scale in range(-128, 128):
            scaled = f32(d * scale)
            for code in range(-32, 32):
                assert f32(d * (scale * code)) == f32(scaled * code)


def check(n, k, stride, make_block, decode):
    # Exact FP32 products and sums, including the largest signed Q6 scale.
    # Use a two-byte base offset to exercise the allowed halfword alignment.
    rng = Random(5070 + k + n + stride)
    x = [rng.choice((-1/8, 0, 1/8)) for _ in range(k)]
    packed, rows = bytearray(2), []
    for _ in range(n):
        row = []
        for _ in range(k // 256):
            block, values = make_block(rng)
            packed.extend(block)
            row.extend(values)
        rows.append(row)

    out = [None] * n
    for cta in range((n + 3) // 4):
        for warp in range(4):
            row = cta * 4 + warp
            if row >= n:
                continue
            start = 2 + row * (k // 256) * stride
            total = 0.0
            for first in range(0, k, 256):
                partial = [0.0] * 32
                w = memoryview(packed)[start:start+stride]
                for g in range(8):
                    for lane in range(32):
                        j = first + 32*g + lane
                        val = decode(w, g, lane)
                        assert val == rows[row][j], (row, j, val, rows[row][j])
                        partial[lane] += val * x[j]
                start += stride
                for offset in (16, 8, 4, 2, 1):
                    for lane in range(offset):
                        partial[lane] += partial[lane + offset]
                total += partial[0]
            assert out[row] is None
            out[row] = total

    assert out == [sum(a*b for a, b in zip(x, row)) for row in rows]


def check_packed_gemv(k):
    # Compare the quarter-warp layout with the original FP32 reduction
    # tree on nontrivial floats, including tails and the final butterfly.
    rng = Random(5070+k)
    x = [f32(rng.uniform(-4, 4)) for _ in range(k)]
    scales = [unpack_from("<e", pack("<e", rng.uniform(-.125, .125)))[0]
              for _ in range(k//32)]
    codes = [rng.randrange(-8, 8) for _ in x]
    packed = bytearray(2)
    for i, d in enumerate(scales):
        packed.extend(pack("<e", d))
        first = i*32
        packed.extend((codes[j]+8) | ((codes[j+16]+8) << 4) for j in range(first, first+16))
    full = k//128*4
    old = []
    for lane in range(32):
        sums = [0.0]*4
        for b in range(0, full, 4):
            for j in range(4):
                pos = 32*(b+j)+lane
                sums[j] = f32(sums[j]+codes[pos]*scales[b+j]*x[pos])
        old.append(f32(f32(sums[0]+sums[1]) + f32(sums[2]+sums[3])))
        for i in range(full, k//32):
            pos = 32*i+lane
            old[lane] = f32(old[lane] + scales[i]*codes[pos]*x[pos])

    def butterfly(values, masks):
        for mask in masks:
            values = [f32(v + values[i ^ mask]) for i, v in enumerate(values)]
        return pack("<32f", *values)

    for aligned, base in ((True, 0), (True, 2), (False, 0), (False, 2)):
        w = memoryview(packed)[2-base:]
        partial = []
        for lane in range(32):
            group, pair = lane//8, 2*(lane%8)
            sums = [0.0]*4
            b = 0
            while b < full:
                # A wide iteration consumes twelve blocks. All inputs
                # must be pair-aligned and weight rows word-aligned.
                count = 12 if aligned and base == 0 and full-b >= 12 else 4
                for j in range(0, count, 4):
                    offset = base + 18*(b+group+j)
                    if count == 12:
                        def word(l):
                            addr = (18*(b+j+l//8) + 2 + 2*(l%8)) & ~3
                            assert 18*(b+j) <= addr <= 18*(b+j+4)-4
                            return unpack_from("<I", w, addr)[0]

                        source = (lane & 16) + (7 if group & 1 else 0)
                        half = word(source) >> (16*(group & 1))
                        scale, = unpack_from("<e", pack("<H", half & 65535))
                        raw = word(lane)
                        selector = 0x4140 + 0x101*((offset+2+pair) & 2)
                    else:
                        scale, = unpack_from("<e", w, offset)
                        raw, = unpack_from("<H", w, offset+2+pair)
                        selector = 0x4140
                    # PRMT picks the two code bytes and zero-extends each.
                    q = sum((raw >> (8*((selector >> (4*t)) & 15)) & 255) << (8*t)
                            for t in range(4))
                    lo = unpack_from("<ee", pack("<I", (q & 0x000f000f) | 0x64006400))
                    hi = unpack_from("<ee", pack("<I", (q & 0x00f000f0) | 0x64006400))
                    pos = 32*(b+group) + pair + 32*j
                    if count == 12:
                        assert pos % 2 == 0
                    for i in range(2):
                        sums[i] = f32(sums[i] + scale*(lo[i]-1032)*x[pos+i])
                        sums[i+2] = f32(sums[i+2] + scale*(hi[i]/16-72)*x[pos+16+i])
                b += count
            partial.append(sums)
        pairs = []
        for lane in range(32):
            odd = (lane>>3) & 1
            pairs.append([f32(partial[lane][i]+partial[lane ^ 8][i]) for i in (odd, odd+2)])
        result = []
        for lane in range(32):
            high = lane >> 4
            value = f32(pairs[lane][high] + pairs[lane ^ 16][high])
            index = 2*(lane%8) + ((lane>>3)&1)
            logical = index + 16*high
            for i in range(full, k//32):
                offset = 2+18*i
                scale, = unpack_from("<e", packed, offset)
                q = (packed[offset+2+index] >> (4*high)) & 15
                value = f32(value + scale*(q-8)*x[32*i+logical])
            assert pack("<f", value) == pack("<f", old[logical]), (k, lane, value, old[logical])
            result.append(value)
        assert butterfly(result, (16, 4, 2, 1, 8)) == butterfly(old, (16, 8, 4, 2, 1))


def check_q4_0(k, rows=1, pitch=5):
    # Five rows span two CTAs. Scales and products are exactly representable,
    # so any nibble, lane or block offset error can be checked without tolerance.
    rng = Random(k)
    x = [rng.randrange(-8, 8)/8 for _ in range(rows*k)]
    packed, reference = bytearray(2), [None] * (pitch*rows + 1)
    blocks = k // 32
    # Start five columns before the end, as for the final tile of a
    # wider matrix. Untouched gaps and a final guard must remain None.
    for col in range(5):
        row = []
        for _ in range(blocks):
            codes = list(range(16))*2
            rng.shuffle(codes)
            scale = rng.choice((-0.25, 0.125, 0.5))
            row.extend((v-8)*scale for v in codes)
            packed.extend(pack("<e", scale))
            packed.extend(lo | (hi << 4) for lo, hi in zip(codes, codes[16:]))
        for r in range(rows):
            reference[(r+1)*pitch-5+col] = sum(v * x[r*k+i] for i, v in enumerate(row))

    out = [None] * len(reference)
    width = 1 if pitch == 5 else 4
    assert width == 1 or blocks % 4 == 0
    for start in range(0, rows, width):
        for col in range(5):
            warp = [[] for _ in range(width)]
            for lane in range(32):
                offset = 2 + col*blocks*18
                index, shift = lane & 15, (lane & 16) >> 2
                sums = [[0.0]*4 for _ in range(width)]
                base = [(r if r < rows else 0)*k for r in range(start, start+width)]
                pos = lane
                for _ in range(blocks // 4):
                    for i in range(4):
                        d, = unpack_from("<e", packed, offset+18*i)
                        q = (packed[offset + (2, 20, 38, 56)[i] + index] >> shift) & 15
                        for r in range(width):
                            sums[r][i] += (q-8)*d*x[base[r]+pos+32*i]
                    pos += 128
                    offset += 72
                for r, (a, b, c, d) in enumerate(sums):
                    warp[r].append((a+b)+(c+d))
                for _ in range(blocks % 4):
                    d, = unpack_from("<e", packed, offset)
                    q = (packed[offset+2+index] >> shift) & 15
                    warp[0][-1] += (q-8)*d*x[pos]
                    pos += 32
                    offset += 18
                assert pos == k+lane and offset == 2+(col+1)*blocks*18
            for r, partial in enumerate(warp):
                for mask in (16, 8, 4, 2, 1):
                    partial = [v + partial[i ^ mask] for i, v in enumerate(partial)]
                if start+r < rows:
                    out[(start+r)*pitch + pitch-5 + col] = partial[0]
    assert out == reference


for k in (32, 64, 96, 128, 288, 320, 352, 384, 416, 480, 512, 544, 864, 896, 1536, 4864, 8960):
    check_q4_0(k)
    check_packed_gemv(k)
for rows in range(1, 9):
    check_q4_0(896, rows, 1152)
    check_q4_0(896, rows, 4864)
    check_q4_0(4864, rows, 896)
    check_q4_0(1536, rows, 2048)
    check_q4_0(1536, rows, 8960)
    check_q4_0(8960, rows, 1536)
for rows in (9, 35, 63, 64):
    check_q4_0(896, rows, 1152)
    check_q4_0(1536, rows, 8960)

# The two-dimensional broadcast leaves every row's rotation entries untouched.
for n, gap in ((1152, 64), (2048, 128)):
    prompt = list(range(64*n))
    bias = [2*i+1 for i in range(n)]
    out = [-1]*(64*(n+gap))
    for row in range(64):
        for cta in range(n//128):
            for thread in range(128):
                col = cta*128+thread
                index = row*n+col
                out[row*gap+index] = prompt[index] + bias[col]
        assert out[row*(n+gap):(row+1)*(n+gap)] == [n*row+3*i+1 for i in range(n)] + [-1]*gap
check_q6_product()
for k in (256, 2048, 4096, 6144, 8192, 10240):
    check_q8dot(k)
for k in (512, 2048):
    check_q4dot(k)
for shape in ((1, 256), (4, 512), (5, 768), (6, 1536), (7, 2048), (9, 4096)):
    check(*shape, 144, pack_q4, q4_lane)
    check(*shape, 210, pack_q6, q6_lane)
for shape in ((1, 32), (5, 96), (6, 192), (7, 224), (8, 256), (9, 896), (3, 4096)):
    check_q8(*shape)
print("SM120 Q4_0, Q4_K, Q6_K and Q8_0 scales, lane mapping, warp reduction and partial CTAs passed")
