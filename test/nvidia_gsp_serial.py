#!/usr/bin/env python3
"""Check one Fishbowl guest serial log for the native GB205 firmware test."""
import argparse
from collections import deque
from hashlib import sha256
from pathlib import Path
import re
import struct
import sys


CPU_PREFIX = re.compile(r"^\[cpu\d+ t\d+\.\d{2}\] ", re.M)
# Informational events consumed by the resident GSP service. Lengths
# include the 32-byte RPC header, excluding its 48-byte transport prefix.
EVENT_MIN = {"1003": 32, "100c": 40, "100f": 32, "101c": 33, "1020": 1240}


def fold_fp32(output, h=2166136261):
    for value in output:
        word, = struct.unpack("<I", struct.pack("<f", value))
        h = ((h ^ word) * 16777619) & 0xffffffff
    return h


def sample_word(key, index):
    x = (key + index * 0x27d4eb2d) & 0xffffffff
    return ((x ^ (x >> 16)) * 0x7feb352d) & 0xffffffff


def math_hashes(seed, issued):
    """Reconstruct the last eight submissions independently of the driver."""
    def inputs(key, count):
        return [((sample_word(key, i) >> 24) - 128) / 16 for i in range(count)]

    fadd = matmul = 2166136261
    for ticket in range(issued - 7, issued + 1):
        key = seed ^ (ticket * 0x9e3779b9) ^ (ticket >> 32)
        if ticket & 1:
            a, b = inputs(key, 257), inputs(key ^ 0x85ebca6b, 257)
            a[:3] = 1, 1 + 2**-23, -3.5
            b[:3] = 2**-24, 2**-24, 3.5
            # Round the two halfway cases to binary32, ties to even.
            fadd = fold_fp32((x + y for x, y in zip(a, b)), fadd)
        else:
            a, b = inputs(key, 17 * 16), inputs(key ^ 0x85ebca6b, 16 * 16)
            rows = (a[i:i+16] for i in range(0, len(a), 16))
            cols = [b[i::16] for i in range(16)]
            matmul = fold_fp32((sum(x * y for x, y in zip(row, col))
                                for row in rows for col in cols), matmul)
    return fadd, matmul


def unpack_q4(blocks):
    # Each Q4_0 block uses an FP16 scale, then the low nibbles for
    # weights 0..15 and the high nibbles for weights 16..31.
    for scale, packed in struct.iter_unpack("<e16s", blocks):
        for shift in (0, 4):
            for byte in packed:
                yield (((byte >> shift) & 15) - 8) * scale


def model_rows(path):
    # Read the pinned GGUF independently of the driver's generated header.
    # blk.0.attn_q.weight rows 0..15 contain nine Q4_0 blocks per row.
    with Path(path).open("rb") as model:
        data = model.read(19077344 + 1)
    if sha256(data).hexdigest() != "66967fbece6dbe97886593fdbb73589584927e29119ec31f08090732d1861739":
        raise ValueError("expected the pinned stories15M Q4_0 GGUF")
    blocks = data[15704288:15704288 + 2592]
    if sha256(blocks).hexdigest() != "62645ea808f48ae0acac8a5ef810ff58662b43c08d76aacf05e59750ede75273":
        raise ValueError("unexpected stories15M weight slice")
    return [list(unpack_q4(blocks[i:i+162])) for i in range(0, len(blocks), 162)]


def tensor_hashes(seed, weights):
    """Reference products in logical row order, independent of GPU tiling and packing."""
    def samples(key, rows, cols, scale=8, stride=None):
        stride = stride or cols
        return [[((sample_word(key, r * stride + c) >> 28) - 8) / scale
                 for c in range(cols)] for r in range(rows)]

    def product(lhs, columns):
        columns = list(columns)
        return [[sum(x * y for x, y in zip(row, col)) for col in columns] for row in lhs]

    def digest(rows):
        return fold_fp32(x for row in rows for x in row)

    # Both the FP32 and HMMA products have exactly representable inputs
    # and sums. The second dispatch consumes the entire first product.
    first = product(samples(seed, 37, 35), zip(*samples(0x12345678, 35, 29)))
    chain = product(first, zip(*samples(0x12345678, 29, 17)))
    # The final 29 values of each physical 96-element Q4 row are padding.
    quant = product(samples(seed, 3, 67), samples(0xabcddcba, 19, 67, 128, stride=96))
    if weights is None:
        weights = samples(0xabcddcba, 16, 288, 128)
    model = product(samples(seed, 2, 288), weights)
    tiled = digest(first)
    return tiled, digest(chain), tiled, digest(quant), digest(model)


# Independently counted from the pinned GGUF tensor shapes. Each matrix is
# tiled at 2 MiB / 4096 rows, rounded down to 16 rows. Stories expands
# Q5_0 and Q8_0 to FP32. Qwen keeps its Q8_0 or Q6_K vocabulary matrix packed.
# Count the partial 48 KiB CAB5 transfer separately for each tile.
# Layers -> width, (Q4_0, FP32, Q4_K, Q6_K[, Q8_0]) tiles, bytes, transfers.
DECODERS = {
    6:  (288, (42, 18, 0, 0), 40223232, 839),
    8:  (512, (0, 16, 44, 12), 47313920, 994),
    12: (768, (0, 0, 72, 22), 71281152, 1470),
    24: (896, (240, 0, 0, 0, 70), 345920512, 7181),
    28: (1536, (448, 0, 0, 92), 928424448, 19131),
}


def verify_model(take, teardown, layers, batched, selection, code_copies, tmma, video_mib):
    """The decoder and capacity test both finish all stores before computing."""
    def grids(counts, trailer=""):
        q4, fp32, q4k, q6k = counts[:4]
        q8 = f" q8_0={counts[4]}" if len(counts) == 5 else ""
        return f"completed={sum(counts)} q4={q4} fp32={fp32} q4k={q4k} q6k={q6k}{trailer}{q8}"

    def chunks(size):
        return (size + 49151) // 49152

    take("inference ready")
    dual = video_mib in (6240, 6752, 7776)
    chained = code_copies == (5 if dual else 4)
    tiled = dual or video_mib in (2592, 8864)
    joined = (video_mib == 1568 or tiled) and layers in (24, 28)
    if (joined or tiled) and not chained:
        raise ValueError("missing compute program counts for 512-row arena")
    program_count = 25 if dual else 22 if tiled else 21
    programs = f"programs count={program_count} transfers={code_copies}"
    packs = 0
    if layers is None:
        tiles, size = 512, 1 << 30
        take("inference " + grids((0, 1, 0, 0)))
        take(r"\[STORY\] capacity bytes=1073741824 tiles=512 checked=2097152 overflow=ENOSPC stale=ENOENT")
        take(r"\[STORY\] PASS")
        take("live stop requested")
        if chained:
            take(programs)
        totals, auxiliary = (0, tiles, 0, 0), 0
        # Code uploads, 512 weight uploads, then input + guard and
        # readback per cached grid. Each input + guard uses two fences.
        issued = code_copies + tiles * (chunks(2 << 20) + 2)
        fences = issued + tiles
        detail = "1 GiB resident, 2097152 FP32 values checked"
    else:
        dim, counts, size, transfers = DECODERS[layers]
        tiles = sum(counts)
        # Adjacent Qwen uploads collapse into QKV, O, gate, up, down
        # and a single vocabulary grid. Tile counters remain logical.
        body = 5 * layers if joined else counts[0]
        step_grids = body + 1 if joined else tiles
        if joined and layers == 24:
            # Align Q8_0 output rows to the 256-byte resident boundary.
            def head_copies(n):
                full, last = divmod(151936, n)
                return full * chunks(n * 952) + chunks(last * 952)
            transfers += head_copies(2176) - head_copies(2192)
        batches = 0
        sequences = 4 if selection else 2
        picks = 64 if selection else 0
        if layers in (24, 28):
            # The selection benchmark repeats the two prompts with
            # device-side argmax and keeps the original weights resident.
            prompts = (35, 39) * (sequences // 2)
            steps = sequences * 32
            if batched:
                batches = len(prompts) if chained else sum((length + 7) // 8 for length in prompts)
            else:
                steps += sum(prompts)
            head = dim // (14 if layers == 24 else 12)
            biases = 4 * layers * (dim + 2 * 2 * head)
            logits = 151936 * 4
        else:
            steps = 32 + 35  # BOS, then three prefill calls and 32 predictions
            head = dim // layers
            biases = 0
            logits = 32000 * 4
        totals = [n * steps for n in counts]
        # The tiled release folds Qwen's two residual additions into the
        # following norm grid on single-token steps. Prefill is unchanged.
        per_layer = (5 if tiled else 7) if biases else 6
        step_aux = per_layer * layers + 1
        auxiliary = step_aux * steps
        row = 4 * (dim + head)  # embedding plus RoPE pairs
        norms = (dim + 1) * 4 * (2 * layers + 1)  # one epsilon per scale vector
        # Batched prompts omit the vocabulary head and final norm.
        take("inference " + grids((counts[0], 0, 0, 0) if batched else counts))
        take("live stop requested")
        if chained:
            take(programs)
        if tiled and joined:
            packs = counts[0]
            take(f"tiled weights={packs}")
        pre_aux = 0
        if batched:
            rows = sum(prompts)
            # Six elementwise/reduction grids per layer per batch, but
            # one causal attention grid per row, including both tails.
            pre_aux = layers * (8 * batches if chained else 6 * batches + rows)
            projections = counts[0] * batches
            if chained:
                full = batches
                take(f"tmma batches={batches} rows={rows} grids={body*batches}")
                take(f"flash batches={batches} rows={rows} grids={3*layers*batches}")
            elif tmma:
                full = sum(length // 8 for length in prompts)
                take(f"tmma batches={full} rows={8*full} grids={counts[0]*full}")
            take(f"prefill batches={batches} rows={rows} projections={projections} "
                 f"auxiliary={pre_aux} input={rows*row}")
            totals[0] += projections
        if selection:
            take(f"selection steps={picks} grids={2*picks} readback={16*picks}")
        extra_bytes = f" biases={sequences*biases}" if biases else ""
        take(f"decoder steps={steps} sequences={sequences} auxiliary={auxiliary} input={steps*row} "
             f"logits={(steps-picks)*logits} norms={sequences*norms}{extra_bytes}")
        # Upload code, weights and the NaN logit template once. Each sequence
        # uploads its norms and any biases separately. Each step submits one
        # three-fence input batch, then reads guarded logits or one selection.
        outputs = chunks(logits + 8)
        issued = code_copies + transfers + outputs + sequences * (chunks(norms) + chunks(biases))
        issued += steps + (steps - picks) * outputs + picks
        # A full 1.5B batch fills the stage and sends rotations separately.
        # Both forms use two fences and omit score readback.
        fences = issued + 2 * steps
        if batched and chained:
            issued += sum(chunks(length*row) for length in prompts)
            fences += sum(chunks(length*dim*4) + 1 for length in prompts)
        else:
            split = sum(length // 8 for length in prompts) if layers == 28 and batched else 0
            issued += batches + split
            fences += 2 * batches
        auxiliary += pre_aux + 2 * picks
        prefill = f"{batches} prefill batches, {rows} rows, " if batched else ""
        detail = f"{layers}-layer decoder, {prefill}{steps} steps, {auxiliary} auxiliary grids"
        if tmma:
            detail += f", {full} Tensor Core batches"
        if selection:
            detail += f", {picks} GPU selections"

    total = sum(totals)
    cache = f" uploads={tiles} bytes={size} hits={total} releases=1"
    take("inference drained " + grids(totals, cache))
    take(f"live drained bursts=0 issued={issued} retired={issued} fences={fences} bytes=0")
    teardown()
    physical = batches*body + steps*step_grids if joined else total
    # One standalone pack launch per uploaded Q4_0 tile advances the ring,
    # outside the chains measured by compute batches, grids and waits.
    wraps = (3 + packs + physical + auxiliary) // 512
    if chained and layers is not None:
        # Chains drain at every decoder call. A partial final doorbell
        # cannot contain the start of the following request.
        per_step = step_grids + step_aux
        kicks = (steps - picks) * ((per_step + 13)//14) + picks * ((per_step + 15)//14)
        kicks += batches * ((body + layers*8 + 13)//14)
        work = physical + auxiliary
        take(f"compute batches={kicks} grids={work} waits={work-kicks}")
        detail += f", {kicks} compute submissions"
        if packs:
            detail += f", {packs} tiled weights"
    take(f"math drained issued=0 retired=0 wraps={wraps} fadd=00000000 matmul=00000000")
    teardown()
    return (f"CEC0 {detail}, {physical} projection grids, {tiles} uploads, "
            f"{wraps} ring wrap{'s' if wraps != 1 else ''}, "
            f"CAB5 retired {issued} submissions, {fences} fences, ")


def verify_inference(records, take, teardown, expected, extended):
    """Verify one workload against its expected grid counts and payload."""
    resident = len(expected) == 6
    if len(expected) not in (2, 6):
        raise ValueError("expected two grid counts or four counts, tile count and bytes")
    counts = tuple(expected[:4])
    total = sum(counts)
    if min(counts) < 0 or not 0 < total < 1 << 64:
        raise ValueError("expected nonnegative grid counts with at least one grid")
    if resident and not extended:
        raise ValueError("missing resident telemetry")
    if extended and not resident:
        counts += (0, 0)
    names = ("q4", "fp32", "q4k", "q6k")[:len(counts)]
    take("inference ready")
    last = (0,) * len(counts)
    checkpoint = 1
    while checkpoint <= total:
        fields = " ".join(rf"{name}=(\d+)" for name in names)
        now = tuple(map(int, take(f"inference completed={checkpoint} {fields}")))
        if sum(now) != checkpoint or any(not lo <= x <= hi for lo, x, hi in zip(last, now, counts)):
            raise ValueError(f"inconsistent projection counts at grid {checkpoint}")
        # Older builds also logged powers of two in the timed path.
        if checkpoint == 1 and records and records[0] == "live stop requested":
            break
        last = now
        checkpoint *= 2
    take("live stop requested")
    drain = f"inference drained completed={total} " + " ".join(
        f"{name}={count}" for name, count in zip(names, counts))
    uploads = total
    weight_min, weight_max = total, 43 * total
    if extended:
        uploads, size, hits, releases = map(int, take(
            drain + r" uploads=(\d+) bytes=(\d+) hits=(\d+) releases=(\d+)"))
        if resident:
            if (uploads, size) != tuple(expected[4:]) or not 0 < uploads <= 512 or size > 128 << 20:
                raise ValueError("unexpected resident weight payload")
            if releases != 1 or not hits:
                raise ValueError("expected reuse and exactly one model release")
        elif releases or hits:
            raise ValueError("unexpected resident operations in streamed test")
        if hits + uploads != total or not 4 * uploads <= size <= uploads * (2 << 20):
            raise ValueError("invalid upload or hit counts")
        # One to 43 transfers per tile. At most one partial transfer per tile.
        chunk = 48 << 10
        weight_min = max(uploads, (size + chunk - 1) // chunk)
        weight_max = min(43 * uploads, (size - uploads) // chunk + uploads)
    else:
        take(drain)
    # One boot code upload. Every grid needs the activation and guard
    # submission plus result download. Cache hits never send matrix rows.
    issued, retired, fences = map(int, take(
        r"live drained bursts=0 issued=(\d+) retired=(\d+) fences=(\d+) bytes=0"))
    if (not weight_min <= issued - 1 - 2 * total <= weight_max or retired != issued
            or fences != issued + total or fences >= 1 << 64):
        raise ValueError("inconsistent projection copy totals")
    teardown()
    # The three integer grids precede projections on the same CEC0 ring.
    # Periodic math diagnostics are disabled in the inference profile.
    wraps = (3 + total) // 512
    take(f"math drained issued=0 retired=0 wraps={wraps} fadd=00000000 matmul=00000000")
    teardown()
    detail = f"{counts[0]} Q4_0 and {counts[1]} FP32 grids"
    if resident:
        detail += f", {counts[2]} Q4_K and {counts[3]} Q6_K grids, {uploads} uploads, {hits} hits"
    return (f"CEC0 drained {detail}, {wraps} ring wraps, "
            f"CAB5 retired {issued} submissions, {fences} fences, ")


def verify_live(records, take, teardown, math, tensor, weights):
    dock = bool(records and records[0] == "[DOCK] ready")
    if dock:
        records.popleft()
    take("live queued issued=8 retired=0 fences=0")
    if math:
        if not dock and records and records[0] == "[DOCK] ready":
            dock = True
            records.popleft()
        seed, = take(r"math queued issued=8 retired=0 seed=([0-9a-f]{8})")
        seed = int(seed, 16)

    totals = r"bursts=(\d+) issued=(\d+) retired=(\d+) fences=(\d+) bytes=(\d+)"

    def check_totals(bursts, issued, retired, fences, size):
        if (bursts < 1 or issued != bursts * 8 or retired != issued
                or fences != bursts * 40 or size != bursts * 8960):
            raise ValueError("inconsistent persistent copy totals")

    math_totals = r"issued=(\d+) retired=(\d+) wraps=(\d+) fadd=([0-9a-f]{8}) matmul=([0-9a-f]{8})"
    tensor_seeds = set()
    tensor_after_dock = 0
    source = "stories15M" if weights is not None else "fixture"
    rows = model_rows(weights) if weights is not None else None

    def ring_wraps(issued):
        # The boot diagnostic occupies entries 0..2. Each tensor round
        # shares this ring with the separately counted FP32 submissions.
        return (3 + issued + 5 * len(tensor_seeds)) // 512

    def check_math(submitted, completed, wraps, fadd, matmul):
        issued = int(submitted)
        if (not 0 < issued < 1 << 64 or issued % 8 or int(completed) != issued
                or int(wraps) != ring_wraps(issued)):
            raise ValueError("inconsistent persistent compute totals")
        if math_hashes(seed, issued) != (int(fadd, 16), int(matmul, 16)):
            raise ValueError(f"incorrect FP32 result hash at submission {issued}")
        return issued

    elapsed, bursts, after_dock = -1, 0, 0
    math_ms, submitted, math_after_dock = -1, 0, 0
    while records:
        if records[0] == "[DOCK] ready":
            if dock:
                raise ValueError("duplicate dock readiness")
            dock = True
            records.popleft()
            continue
        if tensor and records[0].startswith("tensor round="):
            if bursts < 128 or submitted < 1024:
                raise ValueError("tensor round before both queues wrapped twice")
            index = len(tensor_seeds)
            nonce, *hashes, origin = take(
                rf"tensor round={index+1} seed=([0-9a-f]{{8}}) "
                r"tiled=([0-9a-f]{8}) chain=([0-9a-f]{8}) hmma=([0-9a-f]{8}) "
                r"q4=([0-9a-f]{8}) weights=([0-9a-f]{8}) "
                rf"source=(fixture|stories15M) uploads=1 reuse={index}",
                f"tensor round {index+1} with one resident weight upload")
            if source != origin:
                raise ValueError("stories15M requires --weights and fixtures require no --weights")
            nonce = int(nonce, 16)
            if nonce in tensor_seeds:
                raise ValueError("reused tensor input seed")
            expected = tensor_hashes(nonce, rows)
            for name, actual, reference in zip(("tiled", "chain", "hmma", "q4", "weights"), hashes, expected):
                if int(actual, 16) != reference:
                    raise ValueError(f"incorrect {name} hash in tensor round {index+1}")
            tensor_seeds.add(nonce)
            tensor_after_dock += int(dock)
            continue
        if math and records[0].startswith("math verified"):
            ms, *values = take(r"math verified ms=(\d+) " + math_totals)
            issued = check_math(*values)
            expected = {0: 8, 8: 512, 512: 1024}.get(submitted, issued)
            if int(ms) <= math_ms or issued <= submitted or issued != expected:
                raise ValueError("missing or stalled persistent compute checkpoint")
            math_ms, submitted = int(ms), issued
            if dock:
                math_after_dock += 1
            continue
        if not records[0].startswith("live verified"):
            break
        ms, *values = map(int, take(r"live verified ms=(\d+) " + totals))
        check_totals(*values)
        if ms <= elapsed or values[0] <= bursts:
            raise ValueError("persistent copy checkpoints must advance")
        elapsed, bursts = ms, values[0]
        if dock:
            after_dock += 1
    if after_dock < 2 or bursts < 128 or elapsed <= 5000:
        raise ValueError("need two post-dock checkpoints, 128 bursts and over 5 s of service")
    if math and (math_after_dock < 2 or submitted < 1024 or math_ms <= 5000):
        raise ValueError("need two post-dock compute checkpoints, two wraps and over 5 s of service")
    if tensor and tensor_after_dock < 2:
        raise ValueError("need two verified tensor rounds after dock startup")
    take("live stop requested")
    drained = tuple(map(int, take("live drained " + totals)))
    check_totals(*drained)
    if drained[0] < bursts:
        raise ValueError("persistent drain lost work")
    teardown()
    detail = (f"persistent CAB5 over {elapsed} ms, {after_dock} checkpoints after dock, "
              f"drained {drained[0]} bursts, {drained[2]} submissions, {drained[3]} fences, "
              f"{drained[4]} bytes, ")
    if math:
        completed = check_math(*take("math drained " + math_totals))
        if completed < submitted:
            raise ValueError("persistent drain lost compute work")
        teardown()
        detail += (f"persistent CEC0 FP32 over {math_ms} ms, {math_after_dock} checkpoints after dock, "
                   f"drained {completed // 2} FADD and {completed // 2} MATMUL launches, "
                   f"{ring_wraps(completed)} ring wraps, ")
    if tensor:
        detail += (f"{len(tensor_seeds)} tensor rounds ({tensor_after_dock} after dock), "
                   f"tiled FP32, resident chain, HMMA, Q4_0 and {source} weights verified, ")
    return detail


def verify_vectors(take):
    # Independent check of the guest's uint32_t sums, including wraparound
    # at element zero. Each launch uses a different input pattern and fence.
    seeds = set()
    for launch, count in enumerate((1, 128, 2049), 1):
        seed, digest = (int(v, 16) for v in take(
            rf"vector add launch={launch} count={count} seed=([0-9a-f]{{8}}) "
            rf"fence={0xadda0000 + launch:08x} hash=([0-9a-f]{{8}}) inputs=ok guards=ok"))
        if seed in seeds:
            raise ValueError("repeated vector input seed")
        seeds.add(seed)
        expected = 2166136261
        for j in range(count):
            value = 0 if j == 0 else (seed + j * 0x9e3779b9) + (seed ^ (j * 0x85ebca6b))
            expected = ((expected ^ value) * 16777619) & 0xffffffff
        if expected != digest:
            raise ValueError(f"incorrect result hash for vector launch {launch}")


def verify(log, *, copy=False, persistent=False, compute=False, math=False, tensor=False,
           weights=None, inference=None, decoder=None, capacity=False, batched=False, selection=None,
           tmma=False, flash=False):
    if weights is not None and not tensor:
        raise ValueError("--weights requires --tensor")
    if selection is not None:
        if selection not in (24, 28) or decoder is not None:
            raise ValueError("--selection requires one Qwen model")
        decoder, batched = selection, True
    if batched:
        if decoder not in (None, 24, 28) or persistent or compute:
            raise ValueError("--batched requires a Qwen decoder")
        decoder = decoder or 24
    elif decoder in (24, 28):
        batched = "[NV-GSP] prefill " in log
    chained = "[NV-GSP] programs " in log
    if flash and not (chained and batched):
        raise ValueError("--flash requires a 64- or 512-row Qwen prefill run")
    tmma = tmma or flash or "[NV-GSP] tmma " in log
    if tmma and not batched:
        raise ValueError("--tmma requires batched Qwen prefill")
    if decoder is not None and decoder not in DECODERS:
        raise ValueError("unknown decoder layer count")
    model = capacity or decoder is not None
    workload = model or inference is not None
    if (capacity and decoder is not None) or (model and inference is not None):
        raise ValueError("choose one inference workload")
    if workload and (math or tensor):
        raise ValueError("inference and periodic math diagnostics are separate profiles")
    extended = inference is not None and bool(re.search(r"inference drained [^\n]* q4k=", log))
    math = math or tensor or workload
    compute = compute or math
    persistent = persistent or compute
    if copy and persistent:
        raise ValueError("choose one copy test mode")
    channel = copy or persistent
    if persistent:
        log = CPU_PREFIX.sub("", log)
    if log.count("[BOOT] protocol:") != 1:
        raise ValueError("expected exactly one boot")
    if "[NV-COPY]" in log or "[PCIE] found 1af4:1110" in log:
        raise ValueError("host-assisted copy test or shared-memory device present")

    # Keep all synchronous replies and driver messages in wire order.
    records = deque()
    servicing = False
    for line in log.splitlines():
        if line == "[BOOT] protocol: Limine" or (line == "[DOCK] ready" and not workload) or (
                capacity and line.startswith("[STORY] ")) or (
                persistent and line in ("[AEGIS] System halted.", "[AEGIS] Rebooting...")):
            records.append(line)
        if not line.startswith(("[NVIDIA] ", "[NV-GSP] ")):
            continue
        message = line.split(" ", 1)[1]
        if message.startswith(("journal ", "LibOS ")):
            continue
        if persistent and message == "persistent firmware ready":
            servicing = True
        if servicing and message == "live stop requested":
            servicing = False
        if servicing:
            event = re.fullmatch(r"RX \+\d+ ms function=([0-9a-f]+) result=00000000 bytes=(\d+) pages=(\d+)",
                                 message)
            if event:
                op, length, pages = event.groups()
                if (op not in EVENT_MIN or not 1 <= int(pages) < 63
                        or not EVENT_MIN[op] <= int(length) <= int(pages) * 4096 - 48):
                    raise ValueError("invalid resident firmware event")
                continue
        elif re.fullmatch(r"RX \+\d+ ms function=(101c|100c|1020) result=00000000 bytes=\d+ pages=1", message):
            continue  # Asynchronous notifications can interleave with any RPC.
        records.append(message)

    def take(pattern, expected=None):
        line = records.popleft() if records else "end of log"
        match = re.fullmatch(pattern, line)
        if not match:
            raise ValueError(f"expected {expected or pattern}, got {line}")
        return match.groups()

    def reply(op, *sizes):
        length, = take(rf"RX \+\d+ ms function={op} result=00000000 bytes=(\d+) pages=1",
                       f"successful RPC 0x{op} reply")
        size = int(length) - 32
        if size not in sizes:
            raise ValueError(f"unexpected payload size {size} for RPC {op}")
        return size

    take(r"\[BOOT\] protocol: Limine")
    bus, dev, fn = take(r"([0-9a-f]{2}):([0-9a-f]{2})\.([0-7]) RTX 5070 GB205 10de:2f04 "
                        r"BOOT0=1b5[0-9a-f]{5} subsystem=[0-9a-f]{8}")
    address = f"{int(bus, 16):x}:{int(dev, 16):x}.{fn}"
    if f"[PCIE] found 10de:2f04 class=3 at {address}" not in log.splitlines():
        raise ValueError("GB205 missing from guest PCI enumeration")
    take(r"PTIMER moving ticks=\d+ firmware framebuffer=no")
    take(r"570\.144 FMC=\d+ loader=\d+ GSP=\d+ bytes")
    mib, _, _ = take(r"FSP ready status=000000ff version=\d+\.\d+ VRAM=(\d+) MiB "
                     r"cmd=([0-9a-f]+)/\2 msg=([0-9a-f]+)/\3")
    take(r"radix pages=\d+ queue slots=63 pending=2")
    if channel:
        aperture, = map(int, take(r"native BAR1 bytes=(\d+)"))
        if aperture < int(mib) << 20 or aperture & (aperture - 1):
            raise ValueError("invalid BAR1 size")
    take(r"starting 570\.144 on assigned GB205")
    take("FSP COT task=1 error=00000000")
    reply("1001", 0)
    take("GSP_INIT_DONE")
    reply("41", 1656)
    count, = take(r"static info verified, (\d+) candidate VRAM ranges")
    if not 1 <= int(count) <= 16 or not 1 <= int(mib) <= 12288:
        raise ValueError("expected candidate VRAM")
    ranges = []
    for _ in range(int(count)):
        base, size = map(int, take(r"VRAM base=(\d+) size=(\d+) bytes"))
        if not size or base + size > int(mib) << 20 or any(base < b and a < base + size for a, b in ranges):
            raise ValueError("invalid VRAM range")
        ranges.append((base, base + size))

    for i, (cls, size) in enumerate((("0", 152), ("80", 88), ("2080", 36), ("90f1", 80))):
        n = reply("67", 32, size)
        take(f"RM alloc class={cls} object=cf00000{i} bytes={n} status=00000000 ok")
    pages = 0
    while records and "function=4c " in records[0]:
        reply("4c", 3236)
        pages += 1
    if compute:
        gr, = map(int, take(r"GR0 runlist=(\d+)"))
        if gr > 127:
            raise ValueError("invalid graphics runlist")
    entries, engines = map(int, take(r"FIFO entries=(\d+) copy engines=(\d+)"))
    if not 1 <= engines <= entries <= 256 or engines + compute > entries or pages != (entries + 31) // 32:
        raise ValueError("missing or inconsistent FIFO table")
    runlists = {}
    for _ in range(engines):
        engine, runlist = map(int, take(r"CE(\d+) runlist=(\d+)"))
        if engine >= 20 or engine in runlists or runlist > 127:
            raise ValueError("invalid copy engine")
        runlists[engine] = runlist
    reply("4c", 28)
    method, = take(r"CE fault method buffer bytes=(\d+)")
    if not 0 < int(method) < 0xffffffff or (channel and int(method) != 16384):
        raise ValueError("invalid CE fault method size")
    selected = None
    for engine in sorted(runlists):
        reply("4c", 32)
        code = 9 + engine if engine < 10 else 0x34 + engine - 10
        a, b = take(rf"CE{engine} NV2080={code:x} caps=([0-9a-f]{{2}})/([0-9a-f]{{2}})",
                    f"CE{engine} capabilities")
        if selected is None and int(a, 16) & 0x21 == 0x20 and not int(b, 16) & 8:
            selected = engine
    if selected is None:
        raise ValueError("no asynchronous system-memory copy engine")
    take(f"selected CE{selected} runlist={runlists[selected]} for system memory")

    def memory(kind, obj):
        n = reply("4", 0, 64)
        take(f"{kind} register memory={obj} bytes={n} ok")
        reply("a", 16)
        take(f"{kind} free memory={obj} bytes=16 status=00000000 ok")

    def allocate(cls, *sizes):
        n = reply("67", 32, *sizes)
        take(f"channel alloc class={cls} bytes={n} status=00000000 ok")

    def schedule(expected, runlist):
        reply("4c", 26)  # schedule
        reply("4c", 28)  # work submission token
        engine, raw, token = (int(v, 16) for v in take(
            r"channel ready engine=([0-9a-f]+) raw=([0-9a-f]{8}) token=([0-9a-f]{8})"))
        prefix = (1 << 30) | runlist << 16
        if engine != expected or token != prefix | (raw & 65535) or raw not in (token, token & 65535):
            raise ValueError("channel doesn't match selected engine and runlist")
        return token

    def teardown():
        reply("4c", 26)  # disable
        reply("a", 16)   # engine object
        reply("a", 16)   # channel
        take("channel teardown verified")

    memory("system page", "cf000004")
    pos, = map(int, take(r"reserved 64 KiB VRAM at (\d+)"))
    if not pos or pos % 65536 or not any(a <= pos and pos + 65536 <= b for a, b in ranges):
        raise ValueError("invalid 64 KiB VRAM reservation")
    memory("VRAM", "cf000005")
    detail = ""
    if channel:
        low, = take(r"BAR1 function=([0-9a-f]{8})")
        if low.startswith("badf") or int(low, 16) & 3:
            raise ValueError("unavailable or busy BAR1")
        if compute:
            reply("4c", 1688)
            main, patch, attr = map(int, take(r"GR buffers ready main=(\d+) patch=(\d+) attribute=(\d+)"))
            # MAIN includes 64 header pages. Two sets of MAIN and PATCH
            # and one attribute buffer must fit above the reserved VA range.
            gr_mib = 192 if model else 320 if extended else 448
            if (main <= 64 * 4096 or main % 4096 or not patch or not attr
                    or 2 * (main + patch) + attr > gr_mib << 20):
                raise ValueError("invalid GR buffers")
        ram, video, pt, instance = map(int, take(
            r"native tables ready host=(\d+) video=(\d+) directory=(\d+) instance=(\d+)"))
        host_bytes = (6 if math else 4 if compute else 2) * 65536
        # Identify each 512-row layout by its reservation, independently
        # of the program count reported later.
        wide = model and (selection or decoder == 28 or instance - video == 1488 << 20)
        if model:
            if instance - video in (1568 << 20, 2592 << 20, 6240 << 20, 6752 << 20, 7776 << 20, 8864 << 20):
                video_mib = (instance - video) >> 20
            else:
                video_mib = 1488 if wide else 1296
            # Host memory starts 16 MiB above video, followed by a 32 MiB
            # host region and 192 MiB for GR. One PD0 per 512 MiB, one leaf
            # per 2 MiB, plus four upper levels (4028 pages at 8016 MiB).
            host_mib = video_mib + 16
            window_mib = host_mib + 32 + gr_mib
            table_pages = 4 + (window_mib + 511) // 512 + window_mib // 2
        else:
            video_mib = 144 if extended else 30
            table_pages = 261 if compute else 21
        table_bytes = ((table_pages + 15) // 16) * 65536
        if video_mib in (6752, 7776):
            host_bytes += 9 * 65536  # coherent bulk stage for hybrid inference
        if not ram or ram % 4096 or ram + host_bytes > 1 << 40:
            raise ValueError("invalid coherent RAM extent")
        end = 0
        for pa, size in sorted(((pos, 65536), (video, video_mib << 20), (pt, table_bytes), (instance, 65536))):
            if pa < end:
                raise ValueError("aliased video, tables, channel or reservation")
            end = pa + size
            if not pa or pa % 65536 or not any(a <= pa and end <= b for a, b in ranges):
                raise ValueError("invalid copy backing")
        reply("4c", 56)
        take("MMU set directory bytes=56 status=00000000 ok")
        if compute:
            allocate("ca6f", 400)
            reply("4c", 584)
            take("GR golden promotion ok")
            allocate("ce97")
            reply("a", 16)  # golden object and unscheduled channel
            reply("a", 16)
            allocate("ca6f", 400)
            reply("4c", 28)  # bind GR0
            reply("4c", 584)
            take("GR compute promotion ok")
            allocate("cec0")
            gr_token = schedule(1, gr)
            verify_vectors(take)
            if not math:
                teardown()
            take("SM120 vector add PASS launches=3 elements=2178")
            detail = "CEC0 SM120 vector add verified 3 launches, 2178 elements, "
        allocate("ca6f", 400)
        reply("4c", 28)  # bind
        allocate("cab5", 40)
        ce_token = schedule(9 + selected if selected < 10 else 0x34 + selected - 10, runlists[selected])
        if math and gr_token == ce_token:
            raise ValueError("compute and copy channels share a doorbell token")
        if persistent:
            take("persistent firmware ready")
            take("DMA pages pinned until VM teardown")
            if model:
                copies = (5 if video_mib in (6240, 6752, 7776) else 4) if chained else (3 if wide else 2)
                detail += verify_model(take, teardown, decoder, batched, selection, copies, tmma, video_mib)
            elif inference is not None:
                detail += verify_inference(records, take, teardown, inference, extended)
            else:
                detail += verify_live(records, take, teardown, math, tensor, weights)
        else:
            for i, length in enumerate((4096, 8195, 9920), 1):
                take(f"native copy batch={i} bytes={length} fences=5 source=ok guards=ok")
            take("native frame 2560x1080 pitch=16384 bytes=11059200 source=ok padding=ok")
            take("native CAB5 PASS submissions=1174 fences=1186 wraps=2")
            detail = "CAB5 copied 3 batches and a full frame with 1186 fences, "
            teardown()
        reply("4c", 32)
        take("MMU unset directory bytes=32 status=00000000 ok")
        take("native copy teardown verified")
    if reply("a", 0, 16):
        take("RM free client=c1e00004 bytes=16 status=00000000 ok")
    else:
        take("RM free client=c1e00004 bytes=0 acknowledged")
    take("RM client, device, subdevice, VA space and free passed")
    take("RM cycle verified")
    reply("2f", 0, 8)
    take("unload acknowledged")
    cpu, = take(r"shutdown complete, RISC-V halted CPUCTL=([0-9a-f]{8})")
    if not int(cpu, 16) & 16 or cpu.startswith("badf") or cpu == "ffffffff":
        raise ValueError("unconfirmed RISC-V halt")
    if persistent:
        take(r"\[AEGIS\] (?:System halted\.|Rebooting\.\.\.)")
    else:
        take("DMA pages pinned until VM teardown")
        take(r"\[DOCK\] ready")
    if records:
        raise ValueError(f"unexpected record after test completion: {records[0]}")
    return (f"native GB205 on {address}, {mib} MiB, {engines} copy engines, CE{selected} selected, "
            + detail
            + "system and VRAM registrations released, GSP halted"
            + ("" if workload else ", dock ready"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--copy", action="store_true", help="require native CAB5 completion and teardown")
    mode.add_argument("--persistent", action="store_true", help="require asynchronous copies through desktop shutdown")
    mode.add_argument("--compute", action="store_true", help="require SM120 vector add and persistent copies")
    mode.add_argument("--math", action="store_true", help="require persistent FP32 addition, matrix products and copies")
    mode.add_argument("--tensor", action="store_true", help="require resident tiled, chained, HMMA and Q4_0 products")
    mode.add_argument("--inference", nargs=2, type=int, metavar=("Q4", "FP32"),
                      help="require these Q4_0 and FP32 projection grid counts and clean shutdown")
    mode.add_argument("--resident", nargs=6, type=int, dest="inference",
                      metavar=("Q4", "FP32", "Q4_K", "Q6_K", "TILES", "BYTES"),
                      help="check grid counts, one resident model, weight uploads and release")
    mode.add_argument("--decoder", type=int, choices=DECODERS, metavar="LAYERS",
                      help="check both GPU sequences with a pinned Stories (6, 8, 12) or Qwen (24, 28) model")
    mode.add_argument("--selection", type=int, choices=(24, 28), metavar="LAYERS",
                      help="verify the matched full-logit and GPU-selection Qwen benchmarks")
    mode.add_argument("--capacity", action="store_true",
                      help="check 1 GiB of resident FP32 weights and every result")
    parser.add_argument("--batched", action="store_true",
                        help="require Qwen prompt batches of up to eight rows (implies --decoder 24)")
    parser.add_argument("--tmma", action="store_true",
                        help="require Tensor Core dispatch for every full Qwen prompt batch")
    parser.add_argument("--flash", action="store_true",
                        help="require 64-row Qwen batching, fused attention and chained launches")
    parser.add_argument("--weights", type=Path, help="pinned stories15M Q4_0 GGUF for a --tensor run with real weights")
    parser.add_argument("serial", type=Path)
    try:
        args = parser.parse_args()
        log = args.serial.read_text(errors="replace")
        for entry in re.findall(r"^\[NV-GSP\] journal .+$", CPU_PREFIX.sub("", log), re.M):
            print("UNRESOLVED", entry, file=sys.stderr)
        print("PASS", verify(log, copy=args.copy, persistent=args.persistent, compute=args.compute,
                             math=args.math, tensor=args.tensor, weights=args.weights, inference=args.inference,
                             decoder=args.decoder, capacity=args.capacity, batched=args.batched,
                             selection=args.selection, tmma=args.tmma, flash=args.flash))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"FAIL {exc}\n")
