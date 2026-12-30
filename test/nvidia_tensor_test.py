#!/usr/bin/env python3
"""Check FP16 and Q4_0 Tensor Core tiles, fragment ordering and pitches on the host."""
from hashlib import sha256
from itertools import product
from math import fsum, sqrt
from random import Random
from re import findall
from struct import pack, pack_into, unpack, unpack_from

from c_source import ROOT


# Review this lane model whenever the assembled PTX changes.
source = (ROOT / "tools/nvidia-tensor.ptx").read_bytes()
assert sha256(source).hexdigest() == "22a9fb529d798568df3df671495e97b43d52fc076764596872e3952d3885c03e"
source = (ROOT / "tools/nvidia-tmma.ptx").read_bytes()
assert sha256(source).hexdigest() == "7729e3914614343adc262ca4f65625ddff96217e52d53a46e03d93f3badf8798"
assert b"add.u32 %row, %start, 8;" in source and b"@%inactive bra.uni clipped;" in source
source = (ROOT / "tools/nvidia-panel.ptx").read_bytes()
assert sha256(source).hexdigest() == "1c25c2c541af9b8b9f4dbbbb960302f077073916ba7fd9075463ddd6e5c918cc"
assert b"mov.u32 %m0, %ctaid.x;" in source and b"mov.u32 %n0, %ctaid.y;" in source
source = (ROOT / "tools/nvidia-pack.ptx").read_bytes()
assert sha256(source).hexdigest() == "66101736dc1775f7409d1e816d56e654a4cb3c485222c9f8b61d88b993645fd5"


def check_registers(name):
    # PTX permits references to numbered registers by their expanded names.
    # Accidentally reusing %x0 as a shared address and as the first word of
    # %x<16> destroys the address for the second K step, even if it assembles.
    declared = set()
    for line in (ROOT / f"tools/nvidia-{name}.ptx").read_text().splitlines():
        if line.strip().startswith(".reg "):
            for prefix, count in findall(r"%(\w+)(?:<(\d+)>)?", line):
                registers = [prefix+str(i) for i in range(int(count))] if count else [prefix]
                for reg in registers:
                    assert reg not in declared, (name, reg, line)
                    declared.add(reg)


def mma(lhs, rhs, accum):
    # Independent reconstruction from NVIDIA PTX ISA section 9.7.16.5.8,
    # m16n8k16 FP16 fragments. For each coordinate find its owner lane
    # and register. Every accumulator draws data from multiple lanes.
    a = [[lhs[4 * (i % 8) + j % 8 // 2][2 * (j // 8) + i // 8][j % 2]
          for j in range(16)] for i in range(16)]
    b = [[rhs[4 * j + i % 8 // 2][i // 8][i % 2]
          for j in range(8)] for i in range(16)]
    for row in range(16):
        for col in range(8):
            lane = (row % 8) * 4 + col // 2
            reg = (row // 8) * 2 + col % 2
            accum[lane][reg] += sum(a[row][k] * b[k][col] for k in range(16))


def check(m, n, k):
    # Small signed binary fractions are exact in FP16. The dot products
    # stay exact in FP32. Poison every output to detect skipped stores.
    a = [((i * 31 + i // 9) % 103 - 52) / 16 for i in range(m * k)]
    b = [((i * 19 + i // 5) % 71 - 37) / 8 for i in range(k * n)]
    out = [None] * (m * n)
    reads = [0, 0]

    def load(array, index, valid):
        if not valid:
            return 0.0
        assert 0 <= index < len(array)
        reads[array is b] += 1
        return array[index]

    across, down = (n + 15) // 16, (m + 31) // 32
    for block in range(across * down):
        for warp in range(4):
            top = 32 * (block // across) + 16 * (warp >> 1)
            left = 16 * (block % across) + 8 * (warp & 1)
            accum = [[0.0] * 4 for _ in range(32)]
            for base in range(0, k, 16):
                lhs, rhs = [], []
                for lane in range(32):
                    group, pair = lane >> 2, 2 * (lane & 3)
                    row, col = top + group, left + group
                    t = base + pair
                    # The PTX addresses individual halfwords. A register
                    # holds adjacent A columns or a strided pair of B rows.
                    pa = row * k + t
                    pb = t * n + col
                    lhs.append([[load(a, pa + dr*k + dt + h,
                                      row + dr < m and t + dt + h < k)
                                 for h in (0, 1)] for dt in (0, 8) for dr in (0, 8)])
                    rhs.append([[load(b, pb + (dt+h)*n,
                                      col < n and t + dt + h < k)
                                 for h in (0, 1)] for dt in (0, 8)])
                mma(lhs, rhs, accum)

            for lane, values in enumerate(accum):
                row, col = top + (lane >> 2), left + 2 * (lane & 3)
                for value, dr, dc in zip(values, (0, 0, 8, 8), (0, 1, 0, 1)):
                    if row + dr < m and col + dc < n:
                        index = (row + dr) * n + col + dc
                        assert out[index] is None
                        out[index] = value

    # Each distinct tile column pair has two readers for each A element.
    # Each tile row pair likewise reads each B element twice.
    assert reads == [len(a) * 2 * across, len(b) * 2 * down]
    expected = [sum(a[i*k + p] * b[p*n + j] for p in range(k))
                for i in range(m) for j in range(n)]
    assert out == expected, (m, n, k)


def f16(x):
    return unpack("<e", pack("<e", x))[0]


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def decode_pair(raw, high):
    # PRMT 0x4140 inserts a zero above each byte before the packed half op.
    pair = (raw & 255) | ((raw >> 8) << 16)
    mask = 0x00f000f0 if high else 0x000f000f
    halves = unpack("<ee", pack("<I", (pair & mask) | 0x64006400))
    return [v/16-72 if high else v-1032 for v in halves]


def pack_activations(x, mode):
    # Mode 0 retains the FP32 output. Both half formats address
    # 2p, 2p+1, 2p+8 and 2p+9 of each set of 16 input values.
    assert len(x) % 16 == 0
    if not mode:
        return pack(f"<{len(x)}f", *x)
    out = bytearray(b"\xff" * (2*mode*len(x)))
    for i, v in enumerate(x):
        slot = mode*((i & ~15) + (i & 6)*2)
        slot |= (i & 1) | ((i & 8) >> 2)
        h = f16(v)
        pack_into("<e", out, 2*slot, h)
        if mode == 2:
            pack_into("<e", out, 2*slot + 8, (v-h)*2048)
    return out


def check_fragments():
    x = [f32(v*(1+i/16)) for i in range(32)
         for v in (1.0004, 7.9985, -0.00000952, -9.999)]
    assert unpack(f"<{len(x)}f", pack_activations(x, 0)) == tuple(x)
    compact = pack_activations(x, 1)
    full = pack_activations(x, 2)
    assert len(compact)*2 == len(full) == 4*len(x)
    for start in range(0, len(x), 16):
        for lane in range(4):
            pos = start + 4*lane
            words = unpack_from("<8e", full, 4*pos)
            assert unpack_from("<4e", compact, 2*pos) == words[:4]
            for j, off in enumerate((0, 1, 8, 9)):
                v = x[start + 2*lane + off]
                assert words[j] == f16(v) and words[4+j] == f16((v-f16(v))*2048)
                assert abs(words[j]+words[4+j]/2048-v) <= 2e-7*abs(v)+2e-11


def tile_weights(src, n, k):
    # Follow PACK from the original GGML blocks to both resident
    # views. Reject duplicate and missing halfword transfers.
    stride = k//32
    assert k%128 == n%16 == 0 and len(src) == n*stride*18
    compact = bytearray(len(src))
    expanded = bytearray(2*n*k)
    reads = bytearray(len(src)//2)
    writes = [bytearray(len(compact)//2), bytearray(len(expanded)//2)]

    def get(offset):
        assert not offset % 2 and not reads[offset//2]
        reads[offset//2] = 1
        return unpack_from("<H", src, offset)[0]

    def put(which, offset, data):
        dest = compact if which == 0 else expanded
        assert offset % len(data) == 0 and 0 <= offset <= len(dest)-len(data)
        dest[offset:offset+len(data)] = data
        for i in range(offset//2, (offset+len(data))//2):
            assert not writes[which][i]
            writes[which][i] = 1

    for cta in range((n//16)*(k//128)):
        for tid in range(128):
            t, lane = 4*cta + tid//32, tid%32
            group, pair = divmod(lane, 4)
            a = ((15*(t//stride) + group)*stride+t)*18
            b = a + stride*144
            if pair == 0:
                scales = pack("<2H", get(a), get(b))
                put(0, t*288+256+4*group, scales)
                d = unpack("<2e", scales)
            raw = [get(base+2*pair+off) for off in (2,10) for base in (a,b)]
            put(0, t*288+8*lane, pack("<4H", *raw))
            for hi in (0,1):
                out = []
                for r, word in enumerate(raw):
                    out.extend(q*d[r%2] for q in decode_pair(word, hi))
                put(1, t*1024+16*lane+512*hi, pack("<8e", *out))
    assert all(reads) and all(map(all, writes))
    return compact, expanded


def check_tiles():
    # Invert both layouts from a row-major consumer. Check signed
    # zeros, a subnormal scale and products that require FP16 rounding.
    for k in (896, 1536, 4864, 8960):
        rng = Random(120+k)
        src = bytearray()
        for i in range(48*(k//32)):
            scale = (0., -0., 2**-24, -0.1234, 0.314, -0.75, 1.999, -8188.)[i%8]
            src.extend(pack("<e", scale) + rng.randbytes(16))
        compact, expanded = tile_weights(src, 48, k)
        for row, block in product(range(48), range(k//32)):
            t = (row//16)*(k//32)+block
            group, side = row%8, (row//8)%2
            base = 18*(row*(k//32)+block)
            d, = unpack_from("<e", src, base)
            off = t*288+256+4*group+2*side
            assert compact[off:off+2] == src[base:base+2]
            for i, byte in enumerate(src[base+2:base+18]):
                lane = 4*group+(i%8)//2
                offset = 2*side+4*(i//8)+i%2
                assert compact[t*288+8*lane+offset] == byte
                for half, q in enumerate((byte%16, byte//16)):
                    dst = 512*(2*t+half)+16*lane+2*offset
                    assert expanded[dst:dst+2] == pack("<e", (q-8)*d)
        # Joining adjacent handles must preserve both views.
        cut = 16*(k//32)*18
        parts = tile_weights(src[:cut], 16, k), tile_weights(src[cut:], 32, k)
        assert all(a+b == c for a, b, c in zip(*parts, (compact, expanded)))


def short_projection(k, pitch, cols, rows, activations, tiled, out):
    # Four warps split K. The last CTA takes the clipped loop when
    # only the first eight prompt rows are needed.
    guard = pitch-cols
    for start, col in product(range(0, rows, 16), range(0, cols, 16)):
        planes = 1 if start+8 >= rows else 2
        shared = [None] * (4096//8)
        for warp in range(4):
            sums = [[0.0]*8 for _ in range(32)]
            for block in range(warp, k//32, 4):
                lo, hi, scales = [], [], []
                for lane in range(32):
                    base = 288*((col//16)*(k//32) + block)
                    scales.append(unpack_from("<ee", tiled, base + 256 + 4*(lane//4)))
                    raw = unpack_from("<4H", tiled, base + 8*lane)
                    lo.append([decode_pair(v, False) for v in raw])
                    hi.append([decode_pair(v, True) for v in raw])
                for plane in range(planes):
                    frag = [[[0.0]*4 for _ in range(32)] for _ in range(2)]
                    for half, weights in enumerate((lo, hi)):
                        vectors = []
                        for lane in range(32):
                            row = min(start + 8*plane + lane//4, rows-1)
                            a = row*k + 32*block + 4*(lane % 4) + 16*half
                            vectors.append(unpack_from("<8e", activations, 4*a))
                        for pos, acc in zip((0, 4), frag):
                            # The high nibble's MMA accumulates onto the
                            # low nibble's FP32 result for each component.
                            mma(weights, [(v[pos:pos+2], v[pos+2:pos+4]) for v in vectors], acc)
                            for lane in range(32):
                                acc[lane] = [f32(v) for v in acc[lane]]
                    for lane, acc in enumerate(sums):
                        for r in range(4):
                            value = f32(frag[0][lane][r] + frag[1][lane][r]/2048)
                            idx = 4*plane + r
                            acc[idx] = f32(acc[idx] + value*scales[lane][r//2])
            # Each writer publishes four column pairs in distinct slices.
            for lane, acc in enumerate(sums):
                for slice_id, r in enumerate((0, 1, 4, 5)):
                    idx = 32*warp + lane + 128*slice_id
                    assert shared[idx] is None
                    shared[idx] = (acc[r], acc[r+2])

        assert None not in shared
        for thread in range(128):
            warp, lane = divmod(thread, 32)
            row = start + 8*(warp//2) + 2*(lane % 4) + warp % 2
            if row >= rows:
                continue
            pos = guard + col + lane//4 + row*pitch
            read = thread + 768*warp//8
            for r, offset in enumerate((0, 8)):
                a, b, c, d = [shared[read + 32*w][r] for w in range(4)]
                assert out[pos+offset] is None
                out[pos+offset] = f32(f32(a+b) + f32(c+d))


def panel_projection(k, pitch, cols, rows, activations, tiled, out):
    # Three 6144-byte stages. One 16-byte copy per thread for
    # activations, two per thread for weight fragments.
    guard = pitch-cols
    for cta_y, cta_x in product(range((cols+127)//128), range((rows+63)//64)):
        top, left = 64*cta_x, 128*cta_y
        panels = [None] * (18432//16)

        def prefetch(stage, step):
            base = stage*384
            for thread in range(128):
                row = min(top+thread//2, rows-1)
                act = 2*row*k + step*32 + 16*(thread%2)
                assert panels[base+thread] is None
                panels[base+thread] = unpack_from("<8e", activations, act)
                for half in range(2):
                    col = min(left+16*(thread//32)+64*half, cols-16)
                    weight = 2*col*k + step*512 + 16*(thread%32)
                    addr = base + thread + 128*(1+half)
                    assert panels[addr] is None
                    panels[addr] = unpack_from("<8e", tiled, weight)

        # Each warp owns 32 prompt rows and 64 output columns.
        # Keep all copies, then evaluate the 16x8 tiles with live stores.
        products = {}
        for warp, i, j in product(range(4), range(4), range(4)):
            row, col = top+32*(warp//2)+8*j, left+64*(warp%2)+16*i
            if row < rows and col < cols:
                products[warp,i,j] = [[0.0]*4 for lane in range(32)]
        prefetch(0, 0)
        prefetch(1, 1)
        read, write = 0, 2
        for step in range(k//16):
            if step+2 < k//16:
                prefetch(write, step+2)
            for (warp,i,j), acc in products.items():
                x0 = read*384 + 64*(warp//2) + 16*j
                w0 = read*384 + 128 + 128*(warp%2) + 32*i
                lhs = [(v[:2], v[2:4], v[4:6], v[6:]) for v in panels[w0:w0+32]]
                rhs = [(v[pos:pos+2], v[pos+2:pos+4]) for v in panels[x0:x0+16] for pos in (0, 4)]
                mma(lhs, rhs, acc)
                for lane in range(32):
                    acc[lane] = [f32(v) for v in acc[lane]]
            panels[read*384:(read+1)*384] = [None]*384
            read, write = (read+1)%3, read
        assert not any(panels)
        for (warp,i,j), acc in products.items():
            for lane, r in product(range(32), range(4)):
                row = top + 32*(warp//2) + 2*(lane%4) + 8*j + r%2
                col = left + 64*(warp%2) + lane//4 + 16*i + 8*(r//2)
                if row < rows and col < cols:
                    pos = row*pitch + guard + col
                    assert out[pos] is None
                    out[pos] = acc[lane][r]


def check_projection(k, pitch, cols, rows, mode):
    rng = Random(5070 + k)
    x = [f32(rng.uniform(-2, 2)) for _ in range(rows*k)]
    high = [f16(v) for v in x]
    activations = pack_activations(x, mode)
    weights, packed = [], bytearray()
    for _ in range(cols):
        row = []
        for _ in range(k//32):
            scale = f16(rng.uniform(-0.4, 0.4)/sqrt(k))
            q = [rng.randrange(-8, 8) for _ in range(32)]
            packed.extend(pack("<e", scale))
            packed.extend((a+8) | ((b+8) << 4) for a, b in zip(q[:16], q[16:]))
            row.extend(scale*v for v in q)
        weights.append(row)
    compact, expanded = tile_weights(packed, cols, k)
    out = [None]*(rows*pitch + 1)
    if mode == 1:
        panel_projection(k, pitch, cols, rows, activations, expanded, out)
        # The dense path rounds both operands before the matrix product.
        weights = [[f16(v) for v in w] for w in weights]
        x = high
    else:
        short_projection(k, pitch, cols, rows, activations, compact, out)

    # Compare to independent dot products, allowing for FP32 accumulation.
    error, half_only = 0, 0
    guard = pitch-cols
    for i in range(rows):
        assert out[i*pitch:i*pitch+guard] == [None]*guard
        for j, w in enumerate(weights):
            ref = fsum(v*t for v, t in zip(x[i*k:(i+1)*k], w))
            error = max(error, abs(out[i*pitch+guard+j]-ref))
            if mode == 2:
                coarse = fsum(v*t for v, t in zip(high[i*k:(i+1)*k], w))
                half_only = max(half_only, abs(coarse-ref))
    assert out[-1] is None
    # PANEL rounds a running FP32 total up to 560 times, while TMMA
    # splits K across four warps before its final pairwise reduction.
    assert error < (4e-6 if mode == 1 else 2e-6), (k, mode, error)
    if mode == 2:
        assert half_only > 100*error, (k, error, half_only)


for shape in ((1, 1, 1), (7, 9, 15), (16, 8, 16), (17, 15, 17), (31, 16, 7),
              (32, 16, 32), (33, 17, 35), (65, 33, 47), (3, 2, 129)):
    check(*shape)
for program in ("tmma", "panel", "pack"):
    check_registers(program)
check_fragments()
check_tiles()
for shape in ((896, 1152, 32, 9), (896, 4864, 16, 35), (896, 896, 16, 64),
              (1536, 8960, 16, 39), (4864, 896, 16, 8), (8960, 1536, 16, 11)):
    check_projection(*shape, 2)
for shape in ((896, 1152, 144, 9), (896, 4864, 16, 65), (896, 896, 80, 65),
              (1536, 8960, 16, 39), (4864, 896, 16, 8), (8960, 1536, 16, 11)):
    check_projection(*shape, 1)
print("SM120 dual Q4_0/FP16 packing, clipped compensated tiles and dense panel projections passed")
