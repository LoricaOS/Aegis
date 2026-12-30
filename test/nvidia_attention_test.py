#!/usr/bin/env python3
"""Compare the SM120 warp and cache layout with direct causal attention."""
from hashlib import sha256
from math import cos, exp, fsum, isclose, sin, sqrt
from random import Random
from re import findall
from struct import pack, unpack

from c_source import ROOT

# Review warp, cache and record addressing when a shader changes.
for name, digest in (
    ("attention", "9164c4c8ed0bd62da5b7730496bdf8ae970731bbbd005f771a1dd6998ce64c40"),
    ("gqa", "49413b3bb07b9ad1d2568ba69ccc94903e45dd7f21b00a37167e8ba27164499a"),
    ("gqa128", "a26a76e364be8f12776366a078979611c8c7462de05ae6112b3411a982d23dd9"),
    ("split64", "b10b7f491752161595c31be67b993e7af745f8caa8c2f1c6c17886fe0f3a7b74"),
    ("split128", "cb091dff14c80d8ca16c78309d93c22c9922c0babc12933f72f714daf4a93c98"),
    ("merge", "764fffd7717b0004eb7f543a73dc70ca3953611103baf5817798be6aaed65bad"),
    ("prepare", "5c088b008d2fb17a906cff09c9c9ca0d037720ac23fb4b5572f7f6b56d9a264a"),
    ("flash64", "592d4874a53339e8e354f461a223a037ea6830aad470a24cf0f089686952eb43"),
    ("flash128", "ca1237002d4f1b0fa95adcc80131684ed1c483dc03462d7ee73acb1032b80578"),
    ("mha64", "9225dd32dfb7a5d61f7b5286e3f2022db1ce115b4dd4a1e4dfcf0799aa293bc9"),
    ("mha128", "df295e032707784d275d4b130775ec28a3b650dd6b195cf53b9200f94216c026"),
    ("combine", "6ce526a0b245fd8bb2d49f8a1995dc7be58ec7132f30789137426545217f8371"),
):
    assert sha256((ROOT / f"tools/nvidia-{name}.ptx").read_bytes()).hexdigest() == digest


def f32(x):
    return unpack("<f", pack("<f", x))[0]


def factors(score, maximum):
    ratio = f32(2.0 ** f32(-abs(f32(score-maximum)) * f32(1.4426950408889634)))
    return (ratio, 1) if score > maximum else (1, ratio)


def warp(a, cache, out, dim, width, tokens, head, grouped, tile=None):
    # Model each lane's pair(s), including the inactive lanes in a partial
    # head. Every lane participates in the butterfly even when it loads zero.
    lanes = [[i for i in (2*j, 2*j+64) if i < width] for j in range(32)]
    start = head * width
    kv = 2*width if grouped else dim
    group = 7 if width == 64 else 6
    key_start = (width if head >= group else 0) if grouped else start
    last = (tokens-1) * 2*kv + key_start
    if grouped:
        lanes = [list(range(j, width//2, 32)) for j in range(32)]
    delta = width//2 if grouped else 1
    q = [None] * width
    key = [None] * width
    value = a[dim+kv+key_start:dim+kv+key_start+width]
    for pairs in lanes:
        for i in pairs:
            phase = dim + 2*kv + (2*i if grouped else i)
            c, s = a[phase:phase+2]
            for base, dest in ((start, q), (dim+key_start, key)):
                x, y = a[base+i], a[base+i+delta]
                dest[i] = f32(x*c - f32(y*s))
                dest[i+delta] = f32(x*s + f32(y*c))
    if tile in (None, 0) and (not grouped or head in (0, group)):
        assert cache[last:last+width] == [None]*width
        cache[last:last+width] = key
        cache[last+kv:last+kv+width] = value

    first, count = last, tokens
    if tile is not None:
        first -= tile*64*2*kv
        count = min(64, tokens - tile*64)
        assert count > 0 and first - (count-1)*2*kv >= key_start
    maximum, z, acc = attend(q, lanes, delta, cache, kv, first, count, last, key, value)
    if tile is not None:
        offset = (head*((tokens+63)//64) + tile) * (width+2)
        assert out[offset:offset+width+2] == [None]*(width+2)
        out[offset:offset+width+2] = [maximum, z, *acc]
        return
    normalize(out, start, acc, z)


def attend(q, lanes, delta, cache, kv, first, count, last=None, key=None, value=None):
    width = len(q)
    maximum, z, acc = -float("inf"), 0, [0.0] * width
    for base in range(first, first-count*2*kv, -2*kv):
        if base != last:
            key, value = cache[base:base+width], cache[base+kv:base+kv+width]
        partial = [0.0] * 32
        for lane, pairs in enumerate(lanes):
            for i in pairs:
                for j in (i, i+delta):
                    partial[lane] = f32(partial[lane] + q[j]*key[j])
        for mask in (16, 8, 4, 2, 1):
            partial = [f32(x + partial[i ^ mask]) for i, x in enumerate(partial)]
        assert len(set(partial)) == 1
        score = f32(partial[0] * f32(1/sqrt(width)))
        old, cur = factors(score, maximum)
        maximum = max(maximum, score)
        z = f32(z * old + cur)
        for i in range(width):
            acc[i] = f32(f32(acc[i]*old) + value[i] * cur)
    assert 1 <= z <= count
    return maximum, z, acc


def normalize(out, start, acc, z):
    for i, x in enumerate(acc):
        assert out[start+i] is None
        out[start+i] = f32(x * f32(1/z))


def merge(records, out, width, tokens, head, span=64, pitch=None):
    groups = (tokens+span-1)//span
    offset = head * (pitch or groups) * (width+2)
    maximum, z, acc = -float("inf"), 0, [0.0] * width
    for _ in range(groups):
        peak, weight = records[offset:offset+2]
        old, cur = factors(peak, maximum)
        maximum = max(maximum, peak)
        z = f32(f32(z*old) + weight*cur)
        for i in range(width):
            acc[i] = f32(f32(acc[i]*old) + records[offset+2+i]*cur)
        offset += width+2
    assert 1 <= z <= tokens
    normalize(out, head*width, acc, z)


def check(heads, width, tokens, scale, grouped=False):
    rng = Random(5070 + width + heads)
    dim = heads * width
    kv = 2*width if grouped else dim
    phases = [complex(f32(cos(i)), f32(sin(i))) for i in range(1, width//2 + 1)]
    a = [f32(rng.uniform(-1, 1)*scale) for _ in range(dim+kv)]
    a.extend(f32(rng.uniform(-1, 1)) for _ in range(kv))
    a.extend(t for phase in phases for t in (phase.real, phase.imag))
    history = []
    for _ in range(tokens-1):
        history.extend(f32(rng.uniform(-1, 1)*scale) for _ in range(kv))
        history.extend(f32(rng.uniform(-1, 1)) for _ in range(kv))
    cache = history + [None] * (2*kv) + [12345]
    out = [None] * dim + [12345]
    # Run old ranges before the cache append and the two group writers last.
    # Other warps must use their registers for the newest position.
    groups = (tokens+63)//64 if grouped and tokens >= 256 else 0
    records = [None] * (heads * groups * (width+2)) + [12345]
    for tile in reversed(range(groups)) if groups else (None,):
        for cta in reversed(range((heads + 3)//4)):
            for lane_group in reversed(range(4)):
                h = cta*4 + lane_group
                if h < heads:
                    warp(a, cache, records if groups else out, dim, width, tokens, h, grouped, tile)
        if tile:
            assert cache[-2*kv-1:-1] == [None]*(2*kv)
    assert records[-1] == 12345 and None not in records
    if groups:
        for h in range(heads):
            merge(records, out, width, tokens, h)
    assert cache[:len(history)] == history and cache[-1] == out[-1] == 12345
    assert cache[-kv-1:-1] == a[dim+kv:dim+2*kv]

    # Independent complex rotations, forward traversal and two-pass softmax.
    def rotated(vec):
        if grouped:
            result = []
            for start in range(0, len(vec), width):
                half = width//2
                pairs = [complex(vec[start+i], vec[start+i+half]) * phases[i] for i in range(half)]
                result.extend(z.real for z in pairs)
                result.extend(z.imag for z in pairs)
            return result
        pairs = [complex(*vec[i:i+2]) * phases[(i % width)//2] for i in range(0, dim, 2)]
        return [x for pair in pairs for x in (pair.real, pair.imag)]

    q, key = rotated(a[:dim]), rotated(a[dim:dim+kv])
    assert all(isclose(x, y, rel_tol=2e-6, abs_tol=2e-6)
               for x, y in zip(key, cache[len(history):]))
    data = history + key + a[dim+kv:dim+2*kv]
    for offset in range(0, dim, width):
        key_offset = offset // (width * (dim//kv)) * width
        positions = range(key_offset, len(data), 2*kv)
        if tokens == 1:
            assert out[offset:offset+width] == data[kv+key_offset:kv+key_offset+width]
        scores = [fsum(q[offset+i]*data[p+i] for i in range(width))/sqrt(width) for p in positions]
        peak = max(scores)
        weights = [exp(score-peak) for score in scores]
        for i in range(width):
            ref = fsum(w*data[p+kv+i] for p, w in zip(positions, weights)) / fsum(weights)
            assert abs(out[offset+i] - ref) < 2e-5, (heads, width, tokens, offset+i, ref, out[offset+i])


def check_pair_bounds(src, width):
    # Replay both lookahead predicates for every possible partial range.
    # A singleton must never fetch a previous slot or add a second V.
    first, loop = src.split("token:")
    solo = int(findall(r"setp.eq.u32 %solo, %slots, (\d+);", loop)[0])
    done = int(findall(r"setp.le.u32 %done, %slots, (\d+);", loop)[0])
    pair = int(findall(r"setp.gt.u32 %pair, %slots, (\d+);", loop)[0])
    assert f"setp.eq.u32 %solo, %slots, {solo};" in first
    assert "@%solo bra emit;" in loop and "@%done bra emit;" in loop
    assert src.count(f"sub.u64 %older, %cache, {16*width};") == 2
    assert f"sub.u64 %cache, %cache, {32*width};" in loop
    assert "sub.u32 %slots, %slots, 2;" in loop
    for count in range(1, 513):
        # Slot zero comes from registers. Track distinct positions only.
        fetched = [count-1] if count == solo else [count-1, count-2]
        used = []
        for left in range(count, 0, -2):
            if left > done:
                fetched.append(left-3)
            if left > pair:
                fetched.append(left-4)
            used.append(left-1)
            if left != solo:
                used.append(left-2)
            if left <= done:
                break
        assert used == fetched == list(reversed(range(count)))
    return first, loop


def check_decode_pairs(width):
    # The append order defines the component offsets read by *both*
    # buffers in the pipeline. No speculative reads of a short tail.
    for name in ("gqa" if width == 64 else "gqa128", f"split{width}"):
        src = (ROOT / f"tools/nvidia-{name}.ptx").read_text()
        first, loop = check_pair_bounds(src, width)
        stores = findall(r"@%writer st.global.f32 \[%cache(?:\+(\d+))?\], %([kv])(\d+);", first)
        assert len(stores) == 2*width//32
        for offset, kind, i in stores:
            off = int(offset or 0)
            assert f"@!%solo ld.global.f32 %{kind}b{i}, [%older+{off}];" in first
            assert f"@!%done ld.global.f32 %next{kind}{i}, [%cache+{off}];" in loop
            assert f"@%pair ld.global.f32 %next{kind}b{i}, [%older+{off}];" in loop
            assert f"mov.f32 %{kind}{i}, %next{kind}{i};" in loop
            assert f"@%pair mov.f32 %{kind}b{i}, %next{kind}b{i};" in loop
        for suffix in ("", "b"):
            masks = findall(rf"shfl.sync.bfly.b32 %other{suffix}, %score{suffix}, (\d+),", loop)
            assert list(map(int, masks)) == [16, 8, 4, 2, 1]
        newer, older = loop.split("@%solo bra emit;")
        for part, suffix in ((newer, ""), (older, "b")):
            assert part.count("fma.rn.f32 %z, %z, %old, %cur;") == 1
            for i in range(width//32):
                assert f"fma.rn.f32 %acc{i}, %v{suffix}{i}, %cur, %acc{i};" in part


def check_flash_tiles(src, heads, width):
    # Model the union of two adjacent 512-key windows. Their starts
    # differ by one, so a full tile needs 513 reads, not 512 or 1024.
    cap_a, = map(int, findall(r"min.u32 %countA, %countA, (\d+);", src))
    cap_b, = map(int, findall(r"min.u32 %countB, %slots, (\d+);", src))
    stride, = map(int, findall(r"mad.wide.u32 %outB, %ranges, (\d+), %out;", src))
    pitch, = map(int, findall(r"mad.wide.u32 %queryB, %delta, (\d+), %query;", src))
    assert pitch == 4*(heads+5)*width and stride == 4*heads*(width+2)
    assert "shl.b32 %row, %row, 1;" in src and "min.u32 %rowB, %rowB, %off;" in src
    assert "sub.u32 %countA, %slots, %delta;" in src
    assert "add.u32 %limit, %countA, %delta;" in src
    assert "setp.lt.u32 %skipA, %step, %delta;" in src
    assert "setp.ge.u32 %skipB, %step, %countB;" in src
    assert "setp.eq.u32 %noA, %countA, 0;" in src and "@%noA bra emit_b;" in src
    assert "setp.eq.u32 %noB, %delta, 0;" in src and "@%noB ret;" in src
    assert findall(r"@%leader st.global.f32 (.*);", src) == [
        "[%out], %maxval", "[%out+4], %z", "[%outB], %maxb", "[%outB+4], %zb"]

    # Every possible partial length, a singleton tail, a range in
    # which only B is active, and the final slot of a full cache.
    for slots in [*range(1, 514), 8192]:
        for delta in (0, 1):
            count_a, count_b = min(slots-delta, cap_a), min(slots, cap_b)
            reads = list(range(slots-1, slots-1-count_a-delta, -1))
            assert reads[-1] >= 0
            a = reads[delta:] if count_a else []
            b = reads[:count_b] if delta else []
            for actual, end in ((a, slots-delta), (b, slots if delta else 0)):
                assert actual == list(range(end-1, max(0, end-512)-1, -1))
            assert len(reads) == len(set(a) | set(b))
            if slots >= 513 and delta:
                assert len(reads) == 513 and a[:-1] == b[1:]

    # Three queries starting at k=512. Replay one active component per
    # head with distinct query signs and magnitudes, then independently
    # evaluate each record using a direct softmax over its own prefix.
    queries = (1.5, -2.0, 0.5)
    cache = [((i % 31)-15, i+1) for i in range(514)]
    records = [None]*8  # two ranges per row, plus a guarded fourth row
    for row in (0, 2):
        delta = min(row+1, 2)-row
        for tile in (0, 1):
            slots = 512 + row + delta - 512*tile
            states = [(-float("inf"), 0, 0)]*2
            for step in range(min(slots-delta, cap_a)+delta):
                key, value = cache[slots-1-step]
                for side, active in enumerate((step >= delta, step < min(slots, cap_b))):
                    if not active:
                        continue
                    peak, z, acc = states[side]
                    score = f32(queries[row+side*delta]*key*f32(1/sqrt(width)))
                    old, cur = factors(score, peak)
                    states[side] = max(peak, score), f32(z*old+cur), f32(f32(acc*old)+value*cur)
            if slots > delta:
                records[2*row+tile] = states[0]
            if delta:
                records[2*row+tile+2] = states[1]
    assert records[1] is None and records[6:] == [None, None]
    assert records[3][1:] == (1, 1)  # Only B sees key zero in the second range.
    for row, q in enumerate(queries):
        for tile in range(1 + (row > 0)):
            end = 512 + row - tile*512
            window = cache[max(0, end-512):end]
            scores = [q*key/sqrt(width) for key, _ in window]
            peak = max(scores)
            weights = [exp(s-peak) for s in scores]
            ref = peak, fsum(weights), fsum(w*v for w, (_, v) in zip(weights, window))
            assert all(isclose(a, b, rel_tol=3e-6) for a, b in zip(records[2*row+tile], ref))


def check_flash_warps(heads, width):
    # Follow the PTX strip order and shuffle masks. Both queries must
    # consume the same components of one key and one value per step.
    src = (ROOT / f"tools/nvidia-flash{width}.ptx").read_text()
    check_flash_tiles(src, heads, width)
    first, loop = src.split("token:")
    offsets = [int(v)//4 for v in findall(r"ld.global.f32 %q\d+, \[%query\+(\d+)\]", first)]
    assert offsets == [int(v)//4 for v in findall(r"ld.global.f32 %qb\d+, \[%queryB\+(\d+)\]", first)]
    for part, prefix, guard in ((first, "k", ""), (loop, "next", "@!%done ")):
        loads = findall(rf"{guard}ld.global.f32 %{prefix}(\d+), \[%cache\+(\d+)\]", part)
        assert [(int(i), int(v)//4) for i, v in loads] == list(enumerate(offsets))
    assert f"sub.u64 %cache, %cache, {16*width};" in loop
    assert f"sub.u64 %values, %values, {16*width};" in loop
    assert "setp.eq.u32 %done, %step, %limit;" in loop and "@%done bra emit;" in loop
    moves = findall(r"mov.f32 %k(\d+), %next(\d+);", loop)
    assert moves == [(str(i), str(i)) for i in range(8)]
    assert "shl.b32 %skip, %lane, 2;" in src
    vectors = findall(r"ld.global.v4.f32 {([^}]+)}, \[%values\+(\d+)\]", loop)
    assert len(vectors) == 2
    row_a, row_b = loop.split("update_b:")
    assert "@%skipA bra update_b;" in row_a and "@%skipB bra emit;" in row_b
    for part, suffix, ptr in ((row_a, "", "out"), (row_b, "b", "outB")):
        score, peak = ("%second", "%maxb") if suffix else ("%score", "%maxval")
        assert f"max.f32 {peak}, {score}, {peak};" in part
        assert f"fma.rn.f32 %z{suffix}, %z{suffix}, %old, %cur;" in part
        stores = findall(rf"st.global.f32 \[%{ptr}\+(\d+)\], %acc{suffix}(\d+)", src)
        out = {int(i): int(v)-8 for v, i in stores}
        written = []
        for registers, base in vectors:
            assert int(base) % 16 == 0
            indices = findall(r"%v(\d+)", registers)
            assert len(indices) == 4
            for j, i in enumerate(indices):
                assert f"%q{suffix}{i}, %k{i}" in loop
                assert f"fma.rn.f32 %acc{suffix}{i}, %v{i}, %cur, %acc{suffix}{i};" in part
                offset = int(base)-8*width+4*j
                assert out[int(i)] == offset
                written.extend(offset+16*lane for lane in range(width//8))
        assert sorted(written) == list(range(0, width*4, 4))
    masks = [int(m) for m in findall(r"shfl.sync.bfly.b32 %other, %score, (\d+),", src)]
    assert masks == [int(m) for m in findall(r"shfl.sync.bfly.b32 %otherb, %second, (\d+),", src)]
    rng = Random(width)
    q = [f32(rng.uniform(-2, 2)) for _ in range(heads*width)]
    key = [f32(rng.uniform(-2, 2)) for _ in range(2*width)]
    expected = [fsum(q[h*width+i]*key[(h//(heads//2))*width+i] for i in range(width))
                for h in range(heads)]
    seen = [0]*(heads*width)
    for cta in range(width//64):
        for warp_id in range(4):
            if width == 128 and warp_id == 3:
                continue
            scores, writers = [], []
            for thread in range(32*warp_id, 32*(warp_id+1)):
                if width == 64:
                    group, lane = thread//64, thread % 8
                    head = min(13, thread//8-group)
                    padding = thread//8 % 8 == 7
                else:
                    group, lane = cta, thread % 16
                    head, padding = 6*cta + thread//16, False
                partial = []
                for i in range(0, 8, width//32):
                    x = 0
                    for off in offsets[i:i+width//32]:
                        qi, ki = head*width + lane+off, group*width + lane+off
                        if not padding:
                            seen[qi] += 1
                        x = f32(x + q[qi]*key[ki])
                    partial.append(x)
                while len(partial) > 1:
                    partial = [f32(a+b) for a,b in zip(partial[::2], partial[1::2])]
                scores.append(partial[0])
                writers.append(None if padding else head)
            for mask in masks:
                scores = [f32(x+scores[i ^ mask]) for i,x in enumerate(scores)]
            for h, score in zip(writers, scores):
                if h is not None:
                    assert abs(score-expected[h]) < 2e-5
    assert all(x == 1 for x in seen)


def check_mha_layout(heads, width):
    # Replay the shared panel as tagged elements. Q has rows 0..31,
    # then the same storage holds 16 K and 16 V rows.
    src = (ROOT / f"tools/nvidia-mha{width}.ptx").read_text()
    q, kv = src.split("panels:")
    assert "shl.b32 %qbase, %qbase, 5;" in q
    assert "shl.b32 %first, %range, 9;" in q
    assert "mad.lo.u32 %qrow0, %pair, 2, %off;" in q
    assert src.count("bar.sync 0;") == 3
    assert ".shared .align 16 .b8 panel[%d];" % (64*width) in q
    assert f"setp.ge.u32 %outside, %head, {heads//2};" in q
    assert f"selp.u32 %kvhead, {width}, 0, %outside;" in q
    assert q.count(f", {4*(heads+5)*width}, %input;") == 2
    assert f"mad.wide.u32 %ptr0, %off, {16*width}, %cache;" in kv
    assert f"[%ptr0+{8*width}];" in kv
    assert "xor.b32 %off, %off, %row;" in q
    assert "setp.lt.u32 %more, %stop, %end;" in kv
    assert kv.count("@%more ld.global.v4.f32") == 4
    row_mask, = map(int, findall(r"and.b32 %off, %off, (\d+);", q))
    flip = findall(r"and.b32 %flip, %off, (\d+);", q)
    flip = int(flip[0]) if flip else 0
    if flip:
        assert "shl.b32 %flip, %flip, 4;" in q
    assert kv.count("setp.lt.u32 %valid, %keyrow, %index;") == 2
    assert kv.count("setp.lt.u32 %valid, %index8, %index;") == 2
    for i in range(2):
        assert f"max.u32 %index, %limit{i}, %off;" in kv
        for p in (i, i+2):
            assert f"selp.f32 %p{p}, %p{p}, 0fff800000, %valid;" in kv
    panels = []
    for part in (q, kv):
        advance, = map(int, findall(r"add.u32 %write, %write, (\d+);", part))
        step, = map(int, findall(r"add.u32 %source, %source, (\d+);", part))
        assert advance == 16*step and step == 512//width
        pointer = "addr" if flip else "write"
        if flip:
            assert "xor.b32 %addr, %write, %flip;" in part
        stores = findall(rf"st.shared.v2.b32 \[%{pointer}\+(\d+)\], \{{%half(\d+),", part)
        assert len(stores) == 2
        panel = {}
        for thread in range(128):
            first, col = divmod(thread, width//4)
            # Replay the incremental PTX pointer. XOR before a four-row
            # increment can carry row bit 2 into the following slab.
            write = (col//2)*256 + (col%2)*8 + (first ^ ((col//2)&row_mask))*16
            for row in range(first, 16, step):
                addr = write ^ (16*((col//2)&flip))
                write += advance
                for offset, i in stores:
                    for elem in range(4):
                        byte = addr + int(offset) + elem*2
                        assert byte not in panel and byte < 64*width
                        panel[byte] = (row+8*int(i), 4*col+elem)
        assert len(panel) == 32*width
        panels.append(panel)
    assert panels[0] == panels[1]

    # LDMATRIX uses one source address per lane for each 8x8 slab.
    # Each lane receives a pair, transposed for the V^T operand.
    assert kv.count("mad.lo.u32 %index, %index, %ranges, %range;") == 2
    for kind, regs in (("sq", 2), ("sk", 4), ("sv", 4)):
        mode = "x4.trans" if kind == "sv" else f"x{regs}"
        offsets = findall(rf"ldmatrix.*\.{mode}.shared.b16 .*\[%\w+\+(\d+)\]", src)
        swizzles = [int(v) for v in findall(rf"xor.b32 %addr, %{kind}, (\d+);", src)]
        assert swizzles == [32, 64, 96]*(width//64)
        assert len(offsets) == width//16
        for j, offset in enumerate(map(int, offsets)):
            col = j*16
            for warp in range(4 if kind == "sq" else 1):
                for reg in range(regs):
                    for lane in range(32):
                        group, pair = lane//4, 2*(lane%4)
                        for elem in range(2):
                            t = 8*reg + (pair+elem if kind == "sv" else group)
                            if kind == "sq":
                                addr = (warp//2)*32*width + (warp%2)*128 + (t%8)*16 + (t&8)*32
                                expected = (8*warp+group, col+8*reg+pair+elem)
                            elif kind == "sk":
                                addr = t*16
                                expected = (group+8*(reg%2), col+8*(reg//2)+pair+elem)
                            else:
                                addr = (t%8)*16 + (t&8)*32 + (t&16)*8
                                expected = (16+pair+elem+8*(reg//2), col+group+8*(reg%2))
                            # Undo the row permutation for this 16-byte slab.
                            addr ^= (t&16 if kind == "sk" else 2*(t&8)) ^ (32*(j%4))
                            byte = offset+addr+2*(group if kind == "sv" else pair+elem)
                            assert panel[byte] == expected
    assert src.count("mma.sync.aligned.m16n8k16.row.col.f32.f16.f16.f32") == 2*(width//16)
    for i in range(2):
        assert f"movmatrix.sync.aligned.m8n8.trans.b16 %wt{i}, %half{i};" in kv
        assert f"cvt.rn.f16x2.f32 %half{i}, %p{2*i+1}, %p{2*i};" in kv
        assert f"fma.rn.f32 %den{i}, %den{i}, %old{i}, %sum{i};" in kv
        assert f"mad.lo.u32 %index, %qrow{i}, {heads}, %head;" in kv
        assert f"mad.wide.u32 %dst{i}, %index, {4*(width+2)}, %out;" in kv
        for a in range(i, width//4, 2):
            assert f"fma.rn.f32 %acc{a}, %acc{a}, %old{i}, %update{a%4};" in kv
        for name in ("sum", "new"):
            masks = findall(rf"shfl.sync.bfly.b32 %other, %{name}{i}, (\d+),", kv)
            assert masks == ["4", "8", "16"]
        assert f"@%leader st.global.f32 [%dst{i}], %peak{i};" in kv
        assert f"@%leader st.global.f32 [%dst{i}+4], %den{i};" in kv
        stores = findall(rf"st.global.f32 \[%dst{i}\+(\d+)\], %acc(\d+);", kv)
        assert [(int(off), int(reg)) for off, reg in stores] == [
            (8+32*j, 2*j+i) for j in range(width//8)]
        assert f"setp.ge.u32 %outside, %qrow{i}, %last;" in kv
        assert f"setp.le.or.u32 %outside, %limit{i}, %first, %outside;" in kv

    # Check both output ownership and per-key masking across ragged
    # panels, partially visible ranges and the full 8192-position cache.
    for k, rows in ((1, 1), (1, 9), (512, 3), (511, 33), (7681, 512)):
        written = set()
        for block in range(0, rows, 32):
            for first in range(0, k+rows-1, 512):
                end = min(first+512, k+min(rows-1, block+31))
                if first >= end:
                    continue
                for warp in range(4):
                    for pair in range(4):
                        for side in range(2):
                            row = block+8*warp+2*pair+side
                            if row >= rows or k+row <= first:
                                continue
                            assert (row, first) not in written
                            written.add((row, first))
                            keys = [p for start in range(first, end, 16)
                                    for p in range(start, start+16) if p < k+row]
                            assert keys == list(range(first, min(k+row, first+512)))
        assert written == {(r, p) for r in range(rows) for p in range(0, k+r, 512)}

    # Lookahead covers both the next strip and the first strip of
    # the next panel. A short panel clamps to the final available key.
    step = 512//width
    for count in range(1, 513):
        for first in range(step):
            source = first
            reads = [min(first, count-1)]
            for stop in range(16, count+16, 16):
                while source < stop:
                    source += step
                    if source < stop or stop < count:
                        reads.append(min(source, count-1))
            padded = ((count+15)//16)*16
            assert reads == [min(i, count-1) for i in range(first, padded, step)]


def f16(value):
    return unpack("<e", pack("<e", value))[0]


def check_mha_numerics(width):
    # Nonuniform, rising panel maxima test both the numerator and the
    # FP32 denominator. Each key contributes to the first and last K
    # fragments. V varies by both position and component.
    for count in (1, 15, 16, 17, 511, 512):
        query = [0.0]*width
        query[0], query[-1] = 3.0, -2.0
        keys = [((t%13-6)/4, (3-t//16)/16) for t in range(count)]
        scores = [(3*x-2*y)/sqrt(width) for x, y in keys]
        values = [[((7*t+11*i)%37-18)/8 for i in range(width)] for t in range(count)]
        peak, den, acc = -float("inf"), 0, [0.0]*width
        for start in range(0, count, 16):
            panel = []
            for x, y in keys[start:start+16]:
                key = [x]+[0.0]*(width-2)+[y]
                dot = f32(sum(f16(a)*f16(b) for a, b in zip(query, key)))
                panel.append(f32(dot * f32(1/sqrt(width))))
            new = max(peak, max(panel))
            scale = factors(peak, new)[1]
            weights = [factors(s, new)[1] for s in panel]
            # Each lane holds keys i and i+8. Partner lanes are 4,
            # 8 and 16 apart because four lanes span the query axis.
            partial = weights + [0.0]*(16-len(weights))
            partial = [f32(a+b) for a, b in zip(partial[:8], partial[8:])]
            for mask in (1, 2, 4):
                partial = [f32(x+partial[i^mask]) for i, x in enumerate(partial)]
            den = f32(den*scale+partial[0])
            prob = list(map(f16, weights))
            for i, col in enumerate(zip(*values[start:start+16])):
                update = f32(sum(f16(v)*p for v, p in zip(col, prob)))
                acc[i] = f32(acc[i]*scale+update)
            peak = new

        # Direct, nonrecursive reference. Only the probability used by
        # the V product is rounded to half, at the panel's running peak.
        maximum = max(scores)
        assert isclose(peak, maximum, rel_tol=1e-6)
        assert isclose(den, fsum(exp(s-maximum) for s in scores), rel_tol=1e-6)
        maxima = [max(scores[:i+16]) for i in range(0, count, 16)]
        prob = [f16(exp(s-maxima[i//16]))*exp(maxima[i//16]-maximum)
                for i, s in enumerate(scores)]
        for i, col in enumerate(zip(*values)):
            expected = fsum(w*v for w, v in zip(prob, col))
            assert abs(acc[i]-expected) < 2e-5, (width, count, i)


def check_prompt(heads, width, k, rows):
    rng = Random(5070+heads+k)
    dim, kv, half = heads*width, 2*width, width//2
    raw, pitch = dim+2*kv, dim+2*kv+width
    a = [f32(rng.uniform(-1, 1)) for _ in range(rows*raw)]
    bias = [f32(rng.uniform(-1, 1)) for _ in range(raw)]
    # A short repeating prefix bounds memory even at the final context.
    prefix = [f32(rng.uniform(-1, 1)) for _ in range(6*kv)]
    history = (prefix*((k+1)//3))[:(k-1)*2*kv]
    cache = history + [None]*(rows*2*kv) + [12345]
    queries = [None]*(rows*pitch) + [12345]
    ref_q, ref_cache = [], list(history)
    for row in range(rows):
        phases = [complex(f32(cos(i+row)), f32(sin(i+row))) for i in range(half)]
        phases_flat = [v for z in phases for v in (z.real, z.imag)]
        base = row*pitch
        queries[base+raw:base+pitch] = phases_flat
        # PREPARE scatters rotated Q and K, but only adds bias to V.
        for thread in range(((raw+255)//256)*128):
            lane = thread & (half-1)
            i = 2*thread-lane
            if i >= raw:
                continue
            x, y = (f32(a[row*raw+j]+bias[j]) for j in (i, i+half))
            if i < dim+kv:
                phase = base+raw+2*lane
                c, s = queries[phase:phase+2]
                x, y = f32(x*c-f32(y*s)), f32(x*s+f32(y*c))
            dest, pos = ((queries, base+i) if i < dim else
                         (cache, (k-1+row)*2*kv+i-dim))
            assert dest[pos] is None and dest[pos+half] is None
            dest[pos], dest[pos+half] = x, y
        assert queries[base+dim:base+raw] == [None]*(2*kv)
        assert queries[base+raw:base+pitch] == phases_flat
        # Reference uses whole complex vectors and builds the KV sequence
        # in increasing time order independently from the scatter.
        biased = [f32(x+y) for x, y in zip(a[row*raw:(row+1)*raw], bias)]
        for start in range(0, dim+kv, width):
            pairs = [complex(biased[start+i], biased[start+half+i])*phases[i] for i in range(half)]
            target = ref_q if start < dim else ref_cache
            target.extend(z.real for z in pairs)
            target.extend(z.imag for z in pairs)
        ref_cache.extend(biased[dim+kv:])
        assert all(abs(x-y) < 1e-6 for x, y in zip(ref_q[-dim:], queries[base:base+dim]))
    assert cache[:len(history)] == history
    assert all(abs(x-y) < 1e-6 for x, y in zip(ref_cache[len(history):], cache[len(history):]))
    assert queries[-1] == cache[-1] == 12345

    # FLASH sees the entire new KV batch, including future rows. The
    # causal bound and reduction length must depend on the query row.
    groups = (k+rows-1+511)//512
    records = [None]*(rows*heads*groups*(width+2)) + [12345]
    out = [None]*(rows*dim) + [12345]
    lanes = [list(range(j, half, 32)) for j in range(32)]
    # Cover every row and head on small batches. For a full 8192-token
    # history, exercise the last row and last head at the scratch limit.
    cases = [(r, h) for r in range(rows) for h in range(heads)]
    if k > 512:
        cases = cases[-1:]
    elif k > 1:
        cases = [(r, h) for r, h in cases if h in (0, heads//2, heads-1)]
    for row, h in reversed(cases):
        index, tokens = row*heads+h, k+row
        start = row*pitch+h*width
        query = queries[start:start+width]
        group = width if h >= heads//2 else 0
        for tile in range(groups):
            left = tokens-tile*512
            offset = (index*groups+tile)*(width+2)
            assert records[offset:offset+width+2] == [None]*(width+2)
            if left <= 0:
                continue
            first = (left-1)*2*kv+group
            peak, z, acc = attend(query, lanes, half, cache, kv, first, min(512, left))
            records[offset:offset+width+2] = [peak, z, *acc]
        merge(records, out, width, tokens, index, span=512, pitch=groups)
        q = ref_q[index*width:(index+1)*width]
        positions = range(group, tokens*2*kv, 2*kv)
        scores = [fsum(x*ref_cache[p+i] for i, x in enumerate(q))/sqrt(width) for p in positions]
        peak = max(scores)
        weights = [exp(s-peak) for s in scores]
        denom = fsum(weights)
        for i in range(width):
            expected = fsum(w*ref_cache[p+kv+i] for w, p in zip(weights, positions))/denom
            assert abs(out[index*width+i]-expected) < 2e-5, (width, tokens, row, h, i)
    assert records[-1] == out[-1] == 12345


for heads, width in ((14, 64), (12, 128)):
    check_decode_pairs(width)
    check_flash_warps(heads, width)
    check_mha_layout(heads, width)
    check_mha_numerics(width)
    check_prompt(heads, width, 1, 9)
    check_prompt(heads, width, 511, 4)
    check_prompt(heads, width, 512, 3)
    check_prompt(heads, width, 8129, 64)

for case in ((1, 2, 1, 1), (6, 48, 17, 1), (12, 64, 35, 1),
             (5, 66, 31, 0), (8, 128, 9, 32), (1, 64, 2048, 1),
             (14, 64, 1, 1, True), (14, 64, 23, 1, True), (14, 64, 13, 24, True),
             (12, 128, 1, 1, True), (12, 128, 31, 1, True), (12, 128, 19, 24, True),
             (14, 64, 255, 1, True), (14, 64, 256, 1, True), (12, 128, 257, 1, True),
             (14, 64, 319, 8, True), (12, 128, 319, 0, True)):
    check(*case)

# Final position of each Qwen shape. Uniform attention makes every cached
# position's weight exactly 1/8192. A nonzero first, middle and last value
# distinguish a truncated cache or an accidental wrap at the old 2048 limit.
for heads, width in ((14, 64), (12, 128)):
    dim, kv = heads*width, 2*width
    for head in (0, heads//2):
        start = 0 if head == 0 else width
        a = [0.0] * (dim + 2*kv + width)
        a[dim+kv+start] = 8.0
        cache = [0.0] * (8191*2*kv) + [None] * (2*kv) + [12345]
        for pos, value in ((0, 1.0), (2048, 2.0), (4096, 4.0)):
            cache[2*kv*pos+kv+start] = value
        out = [None] * dim
        records = [None] * (heads*128*(width+2)) + [12345]
        for tile in reversed(range(128)):
            warp(a, cache, records, dim, width, 8192, head, True, tile)
        merge(records, out, width, 8192, head)
        assert records[-1] == 12345
        assert out[head*width:(head+1)*width] == [15.0/8192] + [0.0]*(width-1)
        assert cache[-kv-1+start] == 8.0 and cache[-1] == 12345
print("SM120 fused RoPE, KV append, paired and Tensor Core causal attention, split/merge tails and 8192 tokens passed")
