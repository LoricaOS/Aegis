# Native RTX 5070 compute

The optional x86-64 `configs/nvidia_compute_defconfig` profile runs an SM120
program on a directly assigned GB205. Aegis owns the graphics context,
compute channel, program, argument buffers and submissions. The test ends
by releasing the compute channel and starting the
[persistent copy worker](nvidia-native.md#persistent-operation). The
desktop still renders on the CPU. The separate [inference profile](#userspace-projections)
runs matrix-vector products and complete transformer decoder steps for
userspace.

## Reproduce on hardware

1. Follow the [firmware and image instructions](nvidia-gsp.md#build-a-local-image)
   with `configs/nvidia_compute_defconfig` in place of `configs/nvidia_gsp_defconfig`.
   The included machine code keeps the kernel build independent of CUDA.
2. Use the [secondary GPU configuration](nvidia-native.md#reproduce) with
   firmware 570.144, the full 16 GiB BAR1, standard VGA for the guest display
   and exclusive passthrough of both PCI functions. Capture a fresh serial log.
3. Leave the desktop up for at least 20 seconds. Request normal guest
   shutdown and let Aegis drain the copy queue and stop the firmware.
   Restore the adapter to the host. Check the completed log from Aegis.

```sh
python3 test/nvidia_gsp_serial.py --compute guest.serial
```

The checker requires GR0 discovery, successful context setup, a CEC0
channel token matching the runlist, all three launches, correct result
hashes and channel release. It also checks the copy worker through shutdown.
`/proc/nvidia` shows the resident copy queue. Use the serial log for compute.

## What the GPU executes

Aegis queries R570 for graphics buffer sizes, reserves contiguous VRAM
from the guest's pool and installs the mappings in a private GPU address
window. The compute diagnostic uses 512 MiB of address space. The
inference profile uses 8,016 MiB. A temporary unscheduled channel creates
the firmware's initial graphics context. A second channel gets its own main and patch
buffers, shares the global buffers and binds BLACKWELL_COMPUTE_B.
See [context setup](../kernel/drivers/nvidia/gsp_compute_rm.c),
[channel lifetime](../kernel/drivers/nvidia/gsp_channel.c) and
[Nouveau's GR implementation](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/nvkm/subdev/gsp/rm/r535/gr.c).

The [boot test](../kernel/drivers/nvidia/gsp_compute.c) places the program,
GPFIFO, three distinct [launch descriptors](../kernel/drivers/nvidia/gsp_launch.c),
fences and arrays in 64 KiB of coherent guest RAM. It fills the inputs and
initializes the output to a guard pattern. Each launch uses one GPFIFO
entry. After publishing the descriptor, Aegis updates GPPut and rings the
doorbell. It waits up to three seconds for that launch's completion value
before checking the data or reusing the arrays.

The [program](../tools/nvidia-vector.ptx) assigns one unsigned 32-bit sum
to each in-range thread. Each block has 128 threads. Element zero tests
`UINT32_MAX + 1`, which wraps to zero. Other elements use a per-launch seed.

| Elements | Blocks | What the case exercises |
| ---: | ---: | --- |
| 1 | 1 | Overflow and 127 idle lanes |
| 128 | 1 | A complete block of independent sums |
| 2,049 | 17 | Block indexing and one active thread in the last block |

The CPU regenerates both inputs, checks every sum and checks every word
outside the active output range. The serial verifier recomputes the result
hash for each seed. On failure the boot probe stops issuing work and leaves
the backing reserved through teardown.

## Persistent FP32 compute

Build with `configs/nvidia_math_defconfig` to keep the same compute channel
open after the three integer grids. Use the hardware procedure above with
this profile and check the completed log with the following command.

```sh
python3 test/nvidia_gsp_serial.py --math guest.serial
```

The [firmware worker](../kernel/drivers/nvidia/gsp_worker.c) services
the CEC0 compute queue and CAB5 copy queue independently. The
[compute queue](../kernel/drivers/nvidia/gsp_math.c) starts at entry 3
in the existing 512-entry GPFIFO. Each doorbell publishes eight grids
with separate pushbuffers, launch descriptors, input arrays, outputs and
completion words. A 128 KiB coherent guest memory window holds these
buffers and both immutable programs. Each grid has a 64-bit software
ticket. A slot's hardware completion word is cleared before reuse.

The worker checks every fence, both inputs, every output bit and the guard
words before reusing any slot in a batch. It sleeps between submission
and polling. After two complete ring wraps, diagnostic traffic falls to
about one batch per second. A missing completion times out after three
seconds. A wrong result or fence stops new work. On shutdown the worker
finishes pending work and releases both channels before removing the
shared page directory. Backing remains pinned through VM teardown.

The [SM120 programs](../tools/nvidia-math.ptx) alternate in each batch.

| Program | Work per grid | Checks |
| --- | --- | --- |
| FP32 vector addition | 257 sums | Halfway rounding in both directions, exact cancellation and a partial final block |
| FP32 matrix multiplication | 17×16 times 16×16 | 272 row-major outputs, each with 16 fused multiply-adds |

The matrix program takes a variable row count with fixed width and inner
dimension of 16. Each thread owns one output. It uses ordinary FP32
instructions on the streaming multiprocessors. The separate tensor
profile below adds a second matrix implementation using Tensor Cores.

Most inputs are signed eight-bit values scaled by 1/16. A dot product's
unscaled intermediate magnitude is at most 262,144. The driver can compute
these exactly in integer registers and encode the expected IEEE binary32
bits without touching a task's floating-point state. Three special addition
cases have fixed expected bit patterns. The serial verifier independently
reconstructs both result hashes at each checkpoint with host floating-point
arithmetic. Each hash covers the corresponding four grids in that batch.

Read `/proc/nvidia` twice on the desktop. `compute_issued` and
`compute_retired` count grids after the integer boot test. The latter
advances by eight only after the batch passes. `fp32_add_grids` and
`matmul_grids` split that verified total equally. Use the serial log to
check ring wraps, output hashes, progress after dock startup and shutdown.

## Resident matrix products

Use `configs/nvidia_tensor_defconfig` with the same firmware and secondary
GPU setup above. After 1,024 regular submissions on each queue the
[worker](../kernel/drivers/nvidia/gsp_worker.c) waits for both queues to
be idle. It lends the 48 KiB staging buffer to the
[matrix test](../kernel/drivers/nvidia/gsp_tensor.c) for one round.
It continues servicing firmware events between completions. After a
successful round the worker resumes normal traffic and waits at least
five seconds before the next round. Allow at least 30 seconds on the
desktop, shut down normally and check the complete serial log.

```sh
python3 test/nvidia_gsp_serial.py --tensor guest.serial
```

The copy engine uploads three SM120 programs and a 2,592-byte weight
sample together once. Each round gets a fresh allocation for inputs,
intermediate values and outputs. Aegis clears the host staging area after
upload and submits five grids on the existing CEC0 channel. Each grid
waits for its predecessor's completion. The second consumes the first
output directly at its GPU address. A single copy batch reads back the
workspace and the packed sample after all five grids finish.

| Product | Left operand | Right operand | FP32 values checked |
| --- | --- | --- | ---: |
| Tiled FP32 | 37×35 | 35×29 | 1,073 |
| Chained FP32 | 37×29 from grid 1 | 29×17 | 629 |
| FP16 Tensor Core | 37×35 | 35×29 | 1,073 |
| Q4_0 with a partial block | 3×67 | 19 packed rows of 67 weights | 57 |
| Q4_0 projection | 2×288 | 16 packed rows of 288 weights | 32 |

The [launch functions](../kernel/drivers/nvidia/gsp_launch.c) take M, N
and K at runtime. All dimensions must be positive, each operand's byte
extent must fit in 32 bits and all buffers must fit the mapped GPU memory.
The fixed cases above fit in the diagnostic's staging area. The
[FP32 program](../tools/nvidia-tiled.ptx) loads two shared panels per
eight inner products and writes 16×16 tiles. The
[FP16 program](../tools/nvidia-tensor.ptx) assigns four warps to each
32×16 tile. Each executes `HMMA.16816.F32` with FP32 accumulation. Both
zero-fill out-of-range inputs and suppress stores outside the output.
The [Q4_0 program](../tools/nvidia-quant.ptx) multiplies FP32 activations
by transposed packed weights. Each 18-byte block holds a binary16 scale
and 32 four-bit values. The GPU decodes them during the dot product and
uses FP32 arithmetic. A final short block ignores its unused nibbles.

The kernel checks every input, gap between views, result bit and packed
weight byte before freeing the temporary allocation. It requires the
same GPU address and a new allocation ID on reuse. The test uses signed
eighths and exactly representable scales, so an integer reference can
verify all 2,864 values per round. Equality of the FP32 and FP16 paths
applies to these inputs. General FP16 rounding can produce different
results. The host verifier independently rebuilds all five output hashes
from each seed. It requires at least two rounds after dock startup.

`/proc/nvidia` exposes `tensor_rounds`, `tiled_grids`, `hmma_grids` and
`q4_grids` for completed rounds. The existing math and copy diagnostic
counts exclude this work. The hardware ring position includes every grid.
These are correctness checks with deliberate sleeps between polls.
Use a separate workload for throughput measurements.

### Optional real weights

The default build generates synthetic Q4_0 blocks. For a private test
with [stories15M Q4_0](https://huggingface.co/ggml-org/models-moved/blob/main/tinyllamas/stories15M-q4_0.gguf),
use a fresh scratch kernel tree. The [extractor](../tools/nvidia-weights.py)
checks the exact GGUF digest, tensor descriptor and sample digest. It
copies the first 16 rows of `blk.0.attn_q.weight` unchanged. Keep the
model, generated header and resulting image out of distribution.

```sh
model=/path/to/stories15M-q4_0.gguf
python3 tools/nvidia-weights.py "$model" kernel/drivers/nvidia/gsp_q4_fixture.h
cp configs/nvidia_tensor_defconfig .config
echo CONFIG_NVIDIA_TENSOR_WEIGHTS=y >> .config
python3 tools/gen-config.py .config
make build/aegis-stripped.elf
python3 test/nvidia_weights_test.py "$model"
python3 test/nvidia_gsp_tensor_test.py --weights "$model"
```

Continue the firmware and image procedure with that kernel. Pass
`--weights "$model"` to the `--tensor` serial check. It checks the real
projection using the same model file and rejects synthetic runs. This
exercises 4,608 trained weights with generated activations.

## Userspace projections

Use `configs/nvidia_inference_defconfig` in the isolated VM setup above
for reference comparisons. Use `configs/nvidia_inference_fp16_defconfig`
to enable mixed precision for eligible large Qwen prompt batches. That
profile can change greedy predictions and exceed the CPU score tolerance.
Keep the Q35 standard VGA primary display and the dedicated RTX 5070
secondary. The kernel runs the integer boot check, then dedicates the
persistent copy and compute channels to projection requests. This profile
disables the periodic diagnostic workloads. The kernel embeds neither a
model nor a tokenizer. The service policy for a participating binary must
explicitly grant `service COMPUTE`. The syscall checks COMPUTE write rights.

A single projection takes K FP32 activations and returns N FP32 outputs,
with both dimensions in 1–4096.
Each weight tile can contain up to 2 MiB. Split wider outputs across
separate tiles. For FP32, use the actual width of each tile as the row
stride, including the final partial tile.

| Format | Weight layout | Product |
| --- | --- | --- |
| 0 | Q4_0, N rows of K/32 blocks of 18 bytes | Input × transpose(W) |
| 1 | FP32, K rows of N floats | Input × B |
| 2 | Q4_K, N rows of K/256 blocks of 144 bytes | Input × transpose(W) |
| 3 | Q6_K, N rows of K/256 blocks of 210 bytes | Input × transpose(W) |
| 4 | Q8_0, N rows of K/32 blocks of 34 bytes | Input × transpose(W) |
| 5 | BF16, 1 MiB tile | Store with 527, project with 532 |

Packed rows require whole blocks. The [Q4_0](../tools/nvidia-q4_0.ptx),
[Q4_K](../tools/nvidia-q4_k.ptx) and [Q6_K](../tools/nvidia-q6_k.ptx)
programs assign one warp per output row. The
[Q8_0](../tools/nvidia-q8_0.ptx) program assigns two rows per warp.
All four programs unpack the GGML blocks, apply scales and accumulate
FP32 products on the GPU. Four warps share a thread block.

### Upload and reuse

Use `syscall(527, input, weights, output, n, k, descriptor)`. The low
32 bits of the descriptor select the format. The high 32 bits carry
the tile handle. The caller never supplies GPU addresses or programs.

1. Pass a non-null weight pointer and handle zero. For a store without
   computation, pass null input and output pointers. Supply both vectors
   to compute a projection during upload. Either form returns a positive
   handle on success.
2. For subsequent vectors pass a null weight pointer and the returned
   handle. The dimensions and format must match. Success returns that
   same handle. Reuse is explicit and independent of the user pointer.
3. Release the whole model with
   `syscall(527, 0, 0, 0, 0, 0, (uint64_t)handle << 32)` using any live
   handle. Success returns zero. A subsequent upload overwrites its full
   weight range before execution. Release invalidates all prior handles.

Hybrid inference reserves replaceable Q4_K slots with format `0x102`.
The supported shapes are 512 × 2048 and 2048 × 512. Each 576 KiB slot
holds one matrix from one expert. Use this same format for lookup.
Pass the handle, new weights of exactly
the original shape, and null input and output to replace a slot in place.
The handle remains live after success. If submission is interrupted, discard
the slot because the worker may still be writing it. Regular tiles remain
immutable. Replaceable tiles cannot be bound into a decoder.

For an expert projection with Q8_K activations, use format `0x302`
with N × K of 512 × 2048 or 2048 × 512. The input has 292 bytes per
256 elements. For Q8_0 output weights and Q8_0 activations, use `0x204`
with one of the Q8_0 shapes below and 34 bytes per 32 elements. The `0x200`
flag applies only to the activation in this call and is omitted on stores.
The packed shaders follow the AVX2 integer grouping and reduction order.

### Grouped and fused projections

For a group of resident projections, call
`syscall(532, inputs, handles, outputs, n, k, count)` with a nonempty
list of uint32 handles of matching shape and format.

| N × K | Weight format | Input | Maximum count |
| --- | --- | --- | ---: |
| 512 × 2048 | Replaceable Q4_K | One shared 2,336-byte Q8_K vector | 16 |
| 2048 × 512 | Replaceable Q4_K | One 584-byte Q8_K vector per handle | 8 |
| 960 × 2048 | Q8_0 | One shared 2,176-byte Q8_0 vector | 64 |
| 960 × 256 | Q8_0 | One shared 272-byte Q8_0 vector | 64 |
| 480 × 4096, 320 × 6144, 240 × 8192, 192 × 10240 | Q8_0 | One shared Q8_0 vector of K/32 blocks | 64 |
| 2048 × 256, 64 × 8192 | BF16 | One shared BF16 vector of K values | 64 |

Store BF16 weights using format 5 with null input and output. The group
call infers the format from N and K and checks every handle against it.
Each Q8_0 or BF16 group runs in one grid. Tiles at consecutive GPU addresses
form one larger matrix. For gaps, repeated handles or reordered tiles,
the worker appends one 8-byte GPU address per tile to the shared input
upload. The grid reads the tiles in caller order.

For two to nine Q8_0 or BF16 columns, pass `(columns << 32) | count` as the
last argument using a 64-bit shift. The handle array still has `count`
entries. Supply one packed input per column. The driver repeats the
resolved handles in a routing table with a 40-bit weight address and
a 24-bit input byte offset. The product of the two counts may not
exceed 64. Success returns this product and writes FP32 output in
[column, handle, N] order. The original one-column form keeps the
high word zero. The Q4_K shapes do not take this extension.

Grouped Q4_K tiles with a common input and consecutive GPU addresses
also form one larger matrix. A gap or a separate input starts a new grid.
The shutdown counters distinguish tile counts from actual launches.

For calls 532 and 533, the worker waits for the copy engine to finish
before handing the result to the caller. If the result fits in the bulk
buffer, the caller copies directly from that buffer while holding the
worker slot. The mapping stays live through the last copy even during
shutdown. Larger results use a private snapshot assembled in chunks.

For full expert execution, call
`syscall(533, input, handles, output, count, 0, 0)`. Use one to eight
routes. Supply one packed 2,336-byte Q8_K vector and three consecutive
arrays of uint32 handles, each with `count` entries. The first two
arrays hold the 512 × 2048 gate and up matrices. The third holds the
2048 × 512 down matrices in the same route order.

To verify several tokens in one submission, call
`syscall(533, input, handles, output, count, tokens, token_index)`.
Use 2–9 tokens and provide one packed Q8_K vector per token, in order.
`count` is the number of routes selected for the GPU. The three handle
arrays retain their original layout. `token_index` has one unsigned
byte per route, giving the zero-based input row. Each token can have
zero to eight GPU routes and the total must be 1–72. CPU work can
therefore run in parallel even when some tokens have no resident experts.

The worker appends three eight-byte entries per route to the activation
upload. Each entry packs the resolved 40-bit weight address and a
24-bit activation offset. Gate and up share the selected token's input.
The down projection reads a private packed vector for each route.
One submission runs three ordered grids regardless of the token count,
route count or placement of the matrices.
The first projects all gates and up vectors. The second computes
`SiLU(gate) * up` and packs two Q8_K blocks per route. The third uses
each route's own blocks for its down projection. The intermediates stay
in VRAM. Only the final 2,048 FP32 values per route are downloaded.
The caller still selects the routes and combines their outputs.
The shutdown line `Qwen4 chains` covers both forms of 533.
`Qwen4 verification` counts only multi-token calls. It reports total
calls, selected routes, input rows and the largest route count.

Both calls resolve all handles before dispatch. Success returns the
count with output rows in caller order. Discard the whole result on
error.

### Residency and attention

The regular store-only form also accepts K = 4,864 or 8,960 for the Qwen down projection.
Only a decoder step can consume these wider tiles. Direct projections
with FP32 input still use activation vectors of at most 4,096 elements.

The inference profile reserves 7,776 MiB of contiguous VRAM. The copy
engine uses a 3,104 MiB heap with 32-bit offsets. One owner can store
up to 4,096 immutable tiles, each aligned to 256 bytes. The first
1,024 MiB of model storage accept all formats. Q8_0 and BF16 tiles can
extend into the final 1,536 MiB. The FP32 key/value history uses up to
448 MiB, leaving 96 MiB for programs and scratch space, including
512-row batches.

For Qwen4 attention, call
`syscall(531, lhs, rhs, dst, m, n, ((uint64_t)op << 32) | k)`. This uses
the same COMPUTE write right and worker slot. Success returns zero.
Both programs load on first use, with scratch separate from the decoder.

| Operation | Dimensions | Inputs | Output |
| --- | --- | --- | --- |
| Gated delta net (0) | 32, 1, 128 | 32 FP32 records of Q, K, V (128 each), exp(g), beta and a separate FP32 state [32,128,128] | 4,096 FP32 values followed by the updated state |
| Grouped-query attention (1) | 16, 2, 1–512 | FP32 Q [16,256] and active FP16 cache rows, each containing K [2,256] then V [2,256] | FP32 [16,256] |

For op 1 with `t` queries (1–9), use M = 16 × t and K = the last
query's visible row count (t–512). Q and output are token-major.
With N = 2, upload K shared rows. Earlier queries see one fewer row
for each position before the last. With N = 3, supply each query's
own list of visible KV rows in reduction order. Concatenate the
lists of lengths K−t+1 through K without padding, using at most
1,024 rows in total and at least two queries. Both layouts retain
two KV heads. This second form handles indexed attention where the
same cached rows appear in different orders.

The caller filters masked rows. The [grouped-query attention kernel](../tools/nvidia-q4attn.ptx)
accumulates FP32 queries against FP16 keys, then combines lanes at
distances 8, 16, 4, 2 and 1. This matches the pinned GGML AVX2
`ggml_vec_dot_f16_f32` reduction. The gated delta kernel uses the
different FP32 dot product order. Changing the grouping can affect
which token wins when verification switches between the CPU and GPU.

Operations 2, 3 and 5 use M = 32,
N = layer number (1 through 40), and K = 128. They share the model
lease with resident weights. Each layer has two alternating banks in
the decoder's KV area. The decoder cannot run while these layers are live.

| Operation | Inputs | Output |
| --- | --- | --- |
| Seed and step (2) | Same as op 0 | 4,096 FP32 scores |
| Advance (3) | Same left input as op 0, null right input | 4,096 FP32 scores |
| Clear all layers (4) | All other arguments zero | None, weights stay live |
| Download (5) | Both inputs null | Current FP32 state [32,128,128], no advance |

For batched seed (6) and advance (7), replace the low word of the
descriptor with `fresh | (replay << 8) | (keep << 16)`. Supply 0–9
accepted records to replay first and 1–9 fresh records, each with
32 heads as in op 0. Only fresh rows return scores. Set keep to 1
to save the bank after replay and compute the new candidates
tentatively. Set keep to 0 to save the bank after all rows. This
allows the next step to replay only the accepted prefix without a
state download. Bits above bit 16 in the low word must be zero.

After an interrupted update, seed again from a known state. Before
switching to CPU verification, download every live layer to its host
state cell and clear the GPU layers. Model release drops all layers.
The worker copies each input before dispatch. The GPU never reads a
user pointer. Disk-root Limine guests may supply the pinned NVIDIA bundle
as their only module with `module_cmdline: aegis-nvidia`.

Two views of eligible Q4_0 weights occupy the remaining 4,672 MiB.
The first 1,024 MiB store rearranged blocks for TMMA. The next
3,648 MiB hold FP16 panels for optional mixed-precision prefill.
All three views share the same handle and lifetime. Compute grids use
64-bit addresses for both extra views. The full span is reserved and
eligible tiles get both views even when mixed-precision prefill is off.

The hybrid profile instead uses two 2,304 MiB heaps within that same
4,672 MiB span. Each heap holds 4,096 replaceable expert matrices. The
slot index selects a bank and a 32-bit offset within that bank. The
ordinary model area holds up to 1,285 Q8_0 tiles of 960 × 2048 values
for vocabulary and attention projections. Release the
model before switching between expert slots and packed Q4_0 views.

The private GPU virtual address window spans 8,016 MiB. Four upper
directory pages, 16 PD0 pages and 4,008 leaf tables require 4,028
pages, rounded up to 252 physical 64 KiB extents.

| GPU virtual base | Use | Size |
| --- | --- | ---: |
| `0x1000000000` | Coherent copy queue and staging | 640 KiB |
| `0x10000a0000` | Copy engine heap | 3,104 MiB |
| `0x10c20a0000` | Compact Q4_0 blocks | 1,024 MiB |
| `0x11020a0000` | FP16 panels | 3,648 MiB |
| `0x11e7000000` | Compute host area | 32 MiB window |
| `0x11e9000000` | Graphics contexts | 192 MiB window |

A separate scratch tile supports
`syscall(526, input, weights, output, n, k, format)` for streamed formats
0 and 1. This older call returns zero on success and uploads every time.

The projection slot serializes data transfers through result copyout.
The driver checks the submitting PID, authority epoch and exact tile shape.
A new upload can reclaim an exited owner's model. Unknown or retired
handles return `ENOENT`, a different live owner returns `EBUSY` on upload,
and capacity exhaustion returns `ENOSPC`. The slot may be busy (`EAGAIN`)
while a prior caller's work is still pending. Device errors stop the
worker. The caller receives no valid output on failure.

### Run a decoder step

Stage the projection weights with `syscall(527, 0, weights, 0, n, k, format)`.
Then submit one token with
`syscall(528, embedding, rotation, logits, layout, position, sequence)`.
The input is a vector of `dim` FP32 values. The rotation buffer holds
`dim / heads` FP32 values in cosine/sine pairs. The result is a vector
of FP32 logits, one per vocabulary entry. All three buffers belong to
the caller.

At position zero pass sequence zero and a pointer to one of these
layouts. The kernel reads the first 32 bytes to select the descriptor
size. The original Llama layout keeps its 304-byte size and zero in
the former reserved field.

```c
struct llama_step {
    uint32_t dim, ff, heads, layers, context, count, epsilon, variant; /* 0 */
    uint64_t handles, norms[33];
};

struct qwen_step {
    uint32_t dim, ff, heads, layers, context, count, epsilon, variant; /* 1 */
    uint64_t handles, norms[49], bias[72];
};

struct qwen_large_step {
    uint32_t dim, ff, heads, layers, context, count, epsilon, variant; /* 2 */
    uint64_t handles, norms[57], bias[84];
};
```

`handles` points to `count` 32-bit tile handles in row order. Supply
Q, K, V, output, gate, up and down for each layer, then the vocabulary
projection. Each matrix must cover its entire output exactly. Supply
one pointer to a `dim`-element FP32 scale vector per RMSNorm in execution
order (attention, feed-forward for each layer, then final). Pass a
positive finite FP32 epsilon as raw bits. Llama accepts 1–2,048 positions.
Both Qwen layouts accept 1–8,192 positions.

| Layout | Layers | Hidden width | Feed-forward width | Attention | Logits |
| --- | ---: | ---: | ---: | --- | ---: |
| 0 · Llama | 1–16 | 2–1,024 | 1–4,096 | Equal query and KV head counts, even head width up to 128 | 32,000 |
| 1 · Qwen2.5-0.5B | 24 | 896 | 4,864 | 14 query heads and 2 KV heads, width 64 | 151,936 |
| 2 · Qwen2.5-1.5B | 28 | 1,536 | 8,960 | 12 query heads and 2 KV heads, width 128 | 151,936 |

For either Qwen layout supply three FP32 bias pointers per layer in
Q, K, V order. The vectors have 896, 128 and 128 elements for 0.5B
(1,008-byte layout) or 1,536, 256 and 256 elements for 1.5B (1,168
bytes). Each key and value matrix spans two head widths. The GPU
adds all three biases in one grid per layer before applying split-half
RoPE. Each KV head serves seven consecutive query heads for 0.5B or
six for 1.5B. At 8,192 positions their FP32 caches use 192 MiB and
448 MiB respectively.

The [decoder](../kernel/drivers/nvidia/gsp_projection.c) checks each
tile separately, then groups adjacent packed Qwen tiles with matching
formats and input widths into one grid. A gap, repeated handle or format
change starts a new grid. With contiguous weights the seven layer
matrices take five projection grids per layer. The first projects Q,
K and V together. The other four project the attention output, gate,
up and down. A full step adds one vocabulary projection after the final
RMSNorm. The 2 MiB upload limit still applies to each tile.

For each stored Q4_0 tile with a multiple of 16 output rows and
K of 896, 1,536, 4,864 or 8,960, the GPU builds both extra views once
after upload. The driver waits for that grid before returning the
handle. This adds work at model load and preserves the original GGML
rows for single-token decoding, direct projections and prompt batches
with fewer than eight rows or an irregular tile. All three layouts
permit the same adjacent tiles to be grouped. The vocabulary weights
stay in their original format.

For the 0.5B vocabulary, LoricaOS uses 2,176 rows per full Q8_0 upload.
Each row is 952 bytes, so this 32-row multiple keeps the next tile on
a 256-byte boundary. The previous width of 2,192 left a 128-byte gap
after every full tile. Both layouts use 70 handles. The aligned layout
lets the GPU project all 151,936 rows in one grid. The 1.5B Q6_K
vocabulary already aligns at 1,664 rows per full tile.

Each successful call returns the positive sequence ID. Pass that ID
and a null layout with consecutive positions starting at one. The
driver advances only after returning finite scores to the caller.
A new position-zero bind discards the previous sequence. Releasing the
model also ends the sequence. The decoder keeps the KV history and all
layer intermediates on the device throughout the sequence.

### Prefill a Qwen prompt

Use `syscall(529, embeddings, rotations, rows, layout, position, sequence)`
for groups of 1–512 earlier prompt tokens. The two FP32 arrays are
contiguous and row-major. Each row has 896 embedding and 64 rotation
elements for 0.5B or 1,536 and 128 for 1.5B. Supply the same layout and
tile order as for 528.
All seven projections in each layer must use packed Q4_0 weights. The
vocabulary matrix remains bound for subsequent decoding. Aegis returns
`EINVAL` for a different layout, an unsupported layer format, or a batch
that would exceed the context.

At position zero, pass the layout and sequence zero. On success the
return value is a positive sequence ID and the next position advances
by `rows`. Keep that ID, pass a null layout on all subsequent calls and
use 528 or 530 for the last prompt token and each generated token. A 529 call
finishes the transformer layers and updates the KV cache. It skips final
RMSNorm, the vocabulary projection and logit readback.

A prompt of 36 tokens uses a single 35-row call at position zero. A
528 call at position 35 returns the scores for the first prediction.
A prompt of 2,247 tokens uses four 512-row calls and one 198-row call
before the first prediction at position 2,246.

The [decoder](../kernel/drivers/nvidia/gsp_projection.c) chooses a pair
of projection and attention programs for each 529 call. The threshold
uses the number of rows in that call, regardless of how many tokens
are already in the cache. Every layer tile must qualify for packing,
and activation buffers must have 16-byte alignment. One irregular tile
selects the fallback for the entire batch.

| Rows in this call | Default build | `CONFIG_NVIDIA_FP16_PREFILL=y` |
| --- | --- | --- |
| 1–7, or any batch requiring fallback | BATCH + FLASH | BATCH + FLASH |
| 8–127, eligible | TMMA + FLASH | TMMA + FLASH |
| 128–512, eligible | TMMA + FLASH | PANEL + MHA |

The [build option](../Kconfig) defaults to off. Leave it off for
reference comparisons. PANEL rounds weights and activations to FP16
and MHA rounds attention operands to FP16. These choices can change
scores and greedy predictions. Both builds keep the KV cache in FP32
and use the same single-token programs for calls 528 and 530.

### Select a token on the GPU

Use `syscall(530, embedding, rotation, winner, layout, position, sequence)`
with the same inputs and sequence rules as 528. Supply a writable
`uint32_t` for the winning token ID. Success returns the positive
sequence ID. Full-score and selection steps may alternate within the
same sequence.

The GPU reduces the guarded vocabulary to 128 candidate pairs and then
to one winner. Ties resolve to the lowest token ID. The copy queue
returns a 16-byte record containing a token, an FP32 score and two guard
words. Invalid guards, out-of-range winners or non-finite scores fail the
step. A failed call does not advance the sequence.

### Check a projection run

Capture one boot, the workload and a normal shutdown. Choose the command
that matches the LoricaOS test image. The decoder argument is the number
of layers. Run the capacity test in its own boot.

```sh
python3 test/nvidia_gsp_serial.py --decoder 6 stories15m.serial
python3 test/nvidia_gsp_serial.py --decoder 8 stories42m.serial
python3 test/nvidia_gsp_serial.py --decoder 12 stories110m.serial
python3 test/nvidia_gsp_serial.py --decoder 24 qwen.serial
python3 test/nvidia_gsp_serial.py --batched qwen-prefill.serial
python3 test/nvidia_gsp_serial.py --selection 24 qwen-small.serial
python3 test/nvidia_gsp_serial.py --selection 28 qwen-large.serial
python3 test/nvidia_gsp_serial.py --selection 28 --flash qwen-large-flash.serial
python3 test/nvidia_gsp_serial.py --capacity capacity.serial
```

The decoder test generates 32 tokens for each of two prompts. For
Stories, three prefill steps on the second prompt bring the device
total to 67 steps. For Qwen2.5-0.5B-Instruct, the two chat prompts
add 35 and 39 prefill rows. The single-token run uses 138 full steps.
The batched run uses two prefill calls and 64 full steps. The selection
benchmark runs both prompts twice, once with full scores and once with
GPU selection. The same 310 or 540 tiles stay resident across all four
sequences. Its auxiliary total includes 128 selection grids.

The `inference drained` format totals, `completed` and `hits` count tile
uses. The `prefill` line's `projections` field also counts tile uses.
The `compute` line counts grids in decoder chains, including auxiliary work.
For a contiguous Qwen model, each prefill batch launches 120 projection
grids for 0.5B or 140 for 1.5B. A full step uses 121 or 141 projection
grids respectively. A Qwen step uses five auxiliary grids per layer
for two RMSNorms, SwiGLU, the Q/K/V bias addition and attention.
Folding the two residual additions per layer into the following RMSNorms
saves 48 or 56 launches per step. Split attention adds one merge grid
per layer. The final RMSNorm and the two optional selection grids count
separately.

#### Historical runs before grouping resident tiles

These captures used one grid per weight tile. The Qwen ring wraps,
copy counts and grid totals below describe those earlier builds.

| Model | Tiles | Raw weight bytes | Projection grids | Auxiliary grids | Ring wraps | CAB5 submissions | Fences |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Stories15M | 60 | 40,223,232 | 4,020 | 2,479 | 12 | 1,116 | 1,250 |
| Stories42M | 72 | 47,313,920 | 4,824 | 3,283 | 15 | 1,271 | 1,405 |
| Stories110M | 94 | 71,281,152 | 6,298 | 4,891 | 21 | 1,749 | 1,883 |
| Qwen2.5-0.5B-Instruct | 310 | 345,920,512 | 42,780 | 23,322 | 129 | 9,144 | 9,420 |
| Qwen2.5-0.5B-Instruct with batched prefill | 310 | 345,920,512 | 20,320 | 11,200 | 61 | 8,115 | 8,244 |
| Qwen2.5-0.5B selection benchmark | 310 | 345,920,512 | 40,640 | 22,528 | 123 | 8,264 | 8,522 |
| Qwen2.5-1.5B selection benchmark | 540 | 928,424,448 | 70,912 | 26,240 | 189 | 20,246 | 20,504 |

#### Current queue and transfer accounting

CAB5 uploads 25 decoder programs in five submissions. The queue stages
the weights once in chunks of up to 48 KiB per tile, then uploads a NaN
template with two guard words. Each sequence starts with a fresh set of
normalization scales and epsilons, plus biases for Qwen. Each 0.5B step
uses 240 Q4_0 tiles for the layers and 70 Q8_0 tiles for the vocabulary.
The 1.5B step uses 448 Q4_0 layer tiles and 92 Q6_K vocabulary tiles.
The `tiled weights` record after `programs` counts 240 or 448 standalone
CEC0 launches for these layer tiles. Packing stays in VRAM and adds no
CAB5 submissions or fences. It does not change the model's reported
upload bytes or tile count.

One submission per full step copies the embedding and rotation pairs into
VRAM and resets the guarded logits from the template. These three
copies each signal a fence.
Returning all FP32 logits and both guards takes three more submissions
for Stories and thirteen for Qwen. Returning the guarded winner instead
takes one submission for either vocabulary.

The compute channel groups up to 14 decoder grids per doorbell. The CPU
fills a second bank of launch pages while the first bank runs. Each grid
after the first in a bank uses NVIDIA's
[`NVCEC0_WAIT_FOR_IDLE`](https://raw.githubusercontent.com/NVIDIA/open-gpu-doc/master/classes/compute/clcec0.h)
before launch. The first grid in each bank requests all six cache
invalidations. Later grids keep the same immutable program images,
use no textures and invalidate the shader data and constant caches
([QMD 5.0 fields](https://raw.githubusercontent.com/NVIDIA/open-gpu-doc/master/classes/compute/clcec0qmd.h)).
The worker checks every release before crossing banks or starting readback.
The `compute` line reports retired groups, grids and GPU waits. Diagnostic
math and single projection requests retain their own completion rules.

For the two-prompt selection benchmark, the expected counters below
assume contiguous tiles and four prefill calls. Each call drains its
last chain even when it has fewer than 14 grids. Within a chain there
is one wait per grid after the first. Ring wraps count all decoder
grids, the standalone packing launches and three integer boot launches,
with 512 entries per wrap.

| Model | Decoder auxiliary grids | Compute batches | Compute grids | Waits | Ring wraps | CAB5 submissions | Fences |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.5B | 15,488 | 2,396 | 32,352 | 29,956 | 63 | 8,286 | 8,544 |
| 1.5B | 18,048 | 2,792 | 37,680 | 34,888 | 74 | 20,247 | 20,505 |

The `decoder` auxiliary field counts scored steps only. The compute
total also includes prefill, all physical projections and 128 selection
grids. The verifier recognizes earlier reservations and applies the
corresponding program, grid and table counts to those recordings.

Each prefill batch reads 240 or 448 Q4_0 tiles. Of the eight auxiliary
grids per layer, the first attention grid fuses bias, rotation and KV
insertion. The second processes causal ranges and the third combines
the weighted outputs. The remaining five perform two RMSNorms, two
residual additions and SwiGLU. The `flash` marker counts all three
attention grids per layer with either FLASH or MHA. The
`attention split_rows` marker
counts only single-token predictions with at least 256 visible tokens.
For the 8,192-position test expect five split rows and 120 or 140 merges.

The `tmma` marker counts batches using TMMA or PANEL, the number of
real prompt rows and completed projection grids. These aggregate
counters alone cannot identify which precision ran. The two selection
passes submit 35 and 39 rows each, so four batches cover 148 rows and
480 or 560 Tensor Core grids with contiguous uploads. Require the
current dispatch records with `--flash`.

CAB5 stages the embedding array and rotation pairs in chunks of up to
48 KiB. Each embedding chunk and each pitched rotation copy signals
one fence. The final embedding chunk shares a submission with the
rotations when space permits. Larger rotation arrays travel separately
in groups of up to 192 rows for 0.5B or 96 rows for 1.5B. The
`prefill` line records batches separately from the scored steps in
`decoder`. The final `inference drained` counters include both.
The verifier checks these
totals and requires every projection to reuse a stored tile.
Check the predictions separately against the LoricaOS
full-prefix CPU reference.

The capacity test stores 512 distinct 2 MiB FP32 tiles before computing
any products. It requires the next store to fail with `ENOSPC`, checks
all 2,097,152 results and verifies that release invalidates the handles.
The verifier requires the guest checks, 512 cached grids, one release,
23,045 CAB5 submissions and 23,557 fences.

#### Earlier projection-only runs

For older guest images, give the expected Q4_0, FP32, Q4_K and Q6_K
grid counts, number of tiles and raw weight bytes excluding padding.
These examples check Stories110M with resident and streamed projections.

```sh
python3 test/nvidia_gsp_serial.py --resident 0 0 4824 1474 94 71281152 resident.serial
python3 test/nvidia_gsp_serial.py --inference 0 18492 streamed.serial
```

The verifier checks startup, completion, reuse, copy traffic, both channel
releases and firmware halt. Only the first grid is logged synchronously.
Earlier builds also logged powers of two. The counters advance after
successful hardware readback. Compare model outputs to an independent
CPU reference as a separate check. The verifier reports [firmware journal
entries](nvidia-gsp.md) separately.

Those builds uploaded all four programs together. Each new weight tile takes 1–43
transfers of up to 48 KiB. A cache hit skips those transfers. Every grid
uses a two-fence submission for the input and guarded output, followed by
a readback. Therefore `retired = issued` and `fences = issued + completed`.
The periodic diagnostic counters remain zero. The CEC0 ring wraps include
the three integer boot grids, giving 12 wraps in the resident example.

## Rebuild the programs and run host checks

The checked-in [header](../kernel/drivers/nvidia/gsp_vector.h) contains
512 bytes of instructions assembled with NVIDIA ptxas 12.8.93 for SM120.
Regenerate it with `python3 tools/nvidia-vector.py` using that assembler
and GNU objcopy. Add `--check` to compare without writing. The tool pins
both PTX and cubin digests. A program change requires reviewing the register
count, thread dimensions, parameter layout and launch fields before updating
the pinned values.

Use the same tools with `python3 tools/nvidia-math.py --check` for the
[FP32 images](../kernel/drivers/nvidia/gsp_math_code.h). The addition
program uses 512 bytes and 12 registers per thread. Matrix multiplication
uses 1,280 bytes and 40 registers per thread. Both run 128 threads per block.

`python3 tools/nvidia-gemm.py --check` checks the 33
[tensor programs](../kernel/drivers/nvidia/gsp_gemm_code.h). Use
`--cubins DIR` to read previously assembled `tiled.cubin`, `tensor.cubin`,
`quant.cubin`, `q4_k.cubin`, `q6_k.cubin`, `swiglu.cubin`, `norm.cubin`,
`residual.cubin`, `attention.cubin`, `gqa.cubin`, `q8_0.cubin`,
`q4_0.cubin`, `batch.cubin`, `bias.cubin`, `gqa128.cubin`, `argmax.cubin`,
`split64.cubin`, `split128.cubin`, `merge.cubin`, `tmma.cubin`,
`panel.cubin`, `mha64.cubin`, `mha128.cubin`, `q8dot.cubin`,
`q4dot.cubin`, `q4act.cubin`, `q4gdn.cubin`, `q4attn.cubin`,
`prepare.cubin`, `flash64.cubin`, `flash128.cubin`, `pack.cubin` and
`combine.cubin`.
Each uses 128 threads per block.

The [Q8_0 dot product](../tools/nvidia-q8dot.ptx) uses 2,816 instruction
bytes and 40 registers per thread. Each thread block evaluates 16 rows.
The lanes read pairs of 34-byte blocks with aligned word loads and share
the two scales within each eight-lane row. For multiple input columns,
adjacent blocks on the grid's X axis use the same weight rows. The shader
restores the column-major output index before looking up the tile.

The [BF16 dot product](../tools/nvidia-bf16dot.ptx) uses 1,408 instruction
bytes and 19 registers per thread. It accumulates in FP32 across 32 lanes
per row and evaluates four rows per thread block.

The [expert activation program](../tools/nvidia-q4act.ptx) takes 4,736
instruction bytes and 22 registers per thread. It launches two blocks per route,
each packing 256 SwiGLU results into a Q8_K block of 292 bytes. The
[expert dot product](../tools/nvidia-q4dot.ptx) uses 2,688 instruction
bytes and 39 registers per thread. Each thread block evaluates 16 rows.
In routed mode it fetches the matrix address from the worker's table.
Gate and up use 32 thread blocks per matrix. Down uses 128 and advances
the activation pointer by 584 bytes per route.

The [Q4_K](../tools/nvidia-q4_k.ptx) and [Q6_K](../tools/nvidia-q6_k.ptx)
programs assign one warp to each output row. Its 32 lanes read eight
groups of weights from a 256-element block, multiply by FP32 activations and reduce their
partial sums using five shuffles. The first lane adds the block results
and writes one FP32 value. Whole warps skip rows past the end of the
matrix. Both programs require complete blocks and a single activation row.

Q4_K uses 1,664 instruction bytes and 26 registers per thread. The
unrolled Q6_K loop reuses four low-nibble bytes and two high-bit bytes
per lane across all eight groups. Each lane multiplies the signed scale
by its signed six-bit code before converting to FP32. The product
ranges from −4,064 through 4,096. Multiplication by the block's finite
FP16 scale is exact in FP32. Q6_K uses 2,560 instruction bytes and 38
registers per thread.

The [Q4_0 projection program](../tools/nvidia-q4_0.ptx) uses 3,968
instruction bytes and 40 registers per thread. Each group of eight
lanes handles one block. Each lane unpacks two adjacent bytes into
four exact FP16 integers and scales and accumulates in FP32. The
unrolled loop processes 12 blocks at a time with paired activation
loads and 32-bit reads from the packed weights. A shuffle distributes
the scale to the lanes handling that block. A four-block loop handles
shorter runs and rows missing the required alignment. The groups exchange partial sums and permute the final
butterfly distances to preserve the original FP32 reduction order.
A scalar loop handles the last one to three blocks. The tensor
diagnostic keeps its separate [Q4_0 program](../tools/nvidia-quant.ptx)
for multiple activation rows and partially filled blocks.

The [Q4_0 packer](../tools/nvidia-pack.ptx) assigns one warp to each
16-row by 32-element weight tile. Each group of four lanes reads
corresponding code pairs from two rows eight apart. A single grid
writes two additional layouts.

- The compact view stores 32 eight-byte lane records followed by eight
  pairs of FP16 scales. All 288 original bytes are present. Each tile
  starts at the same relative byte offset as its original Q4_0 data.
- The FP16 view subtracts eight from each four-bit code, multiplies by
  the block scale with FP16 rounding and stores two 16×16 panels of
  512 bytes each. Panels advance along K within each group of 16 rows.
  The view uses 64 bytes per original 18-byte block. A handle at byte
  offset `o` in the raw model starts at `64 × floor(o / 18)` in this view.
  Adjacent whole blocks remain adjacent even after alignment padding.

The packer uses 1,792 instruction bytes and 28 registers per thread.
The [prefill routing rules](#prefill-a-qwen-prompt) select one activation
format for all projections in the batch. Projection results use FP32.

RMSNorm, the prompt attention merge and SwiGLU each pack their outputs
once. Each group of 16 activations becomes four fragments. Fragment zero
covers indices 0, 1, 8 and 9. The next three start at indices 2, 4 and 6.
The [queue](../kernel/drivers/nvidia/gsp_math.c) sets argument word 9
for RMSNorm and SwiGLU or word 10 for Combine. A zero selects FP32.
The KV cache stays in FP32 in all modes.

The default [TMMA program](../tools/nvidia-tmma.ptx) uses the compact
weight view for eligible batches of 8–512 rows. Mode 2 stores four
rounded activations `h = half(x)` and four scaled residuals
`r = half((x - float(h)) * 2048)` in each 16-byte fragment. Four warps
split K into interleaved groups of 32 elements. Each warp decodes the
integer weights `w` and chains two `m16n8k16` operations for each dot
product. It computes `dot(w, h) + dot(w, r) / 2048` in FP32 before
applying the original Q4_0 block scale. A block
projects up to 16 prompt rows onto 16 output columns. When eight or
fewer rows remain it skips the second group of eight. All warps
participate in the reduction through 4 KiB of shared memory. The program
uses 3,584 instruction bytes and 48 registers per thread.

With `CONFIG_NVIDIA_FP16_PREFILL=y`, eligible batches of 128–512 rows
use [PANEL](../tools/nvidia-panel.ptx) with expanded FP16 weights and
FP32 accumulators. Mode 1 stores only the four rounded activations
in each eight-byte fragment. A block projects
64 prompt rows onto 128 output columns. Four warps each own a 32×64
tile. Asynchronous copies rotate through three 6 KiB shared memory
buffers, each holding 16 elements along K for 64 activation rows and
128 weight rows. A partial tile repeats valid inputs at the edges and
masks the corresponding stores. This program uses 6,400 instruction
bytes and 104 registers per thread.

For fewer than eight rows, irregular widths or inputs without 16-byte alignment,
the [FP32 prompt program](../tools/nvidia-batch.ptx) uses 3,840
instruction bytes and 39 registers per thread. Each warp decodes the
weights once for up to four prompt rows and preserves the single-token
reduction order. Grid Y selects groups of four rows across up to 512 rows.
The output pitch in FP32 elements keeps split tiles in their own columns
in each row. The standalone [bias broadcast](../tools/nvidia-bias.ptx) uses 640
instruction bytes and 12 registers per thread. Its second grid dimension
selects a prompt row. Each group of 128 threads adds a slice of the same
bias vector, leaving that row's rotation values intact.

| Qwen2.5 | Packed Q/K/V pitch | Gate and up pitch | Attention output and down pitch | Rotation values |
| --- | ---: | ---: | ---: | ---: |
| 0.5B | 1,152 | 4,864 | 896 | 64 |
| 1.5B | 2,048 | 8,960 | 1,536 | 128 |

The [Q8_0 program](../tools/nvidia-q8_0.ptx) uses 2,816 instruction bytes
and 39 registers per thread. Each half warp computes one output row.
Each lane reads two signed weights and the matching activation pair,
keeping two FP32 sums. The seven-block loop covers 896 columns in
four iterations. A scalar path handles the tail and unaligned pairs.
Each half warp reduces its sums separately before combining them.

The [RMSNorm program](../tools/nvidia-norm.ptx) assigns one block per
row for up to 512 rows. Its four warps accumulate squares in FP64, exchange
partial sums via 32 bytes of shared memory and narrow the mean to FP32.
The scale vector ends with one extra FP32 element for epsilon.
The program uses 4,096 instruction bytes and 28 registers per thread.

For a single Qwen token, the first RMSNorm reads the embedding.
The feed-forward RMSNorm adds the attention output projection to the
running input in place. The next layer's first RMSNorm adds the down
projection in the same way. The final RMSNorm consumes the last down
projection. This order applies each delta once before its buffer is
reused. The add rounds to FP32 before widening for the sum of squares.
A block barrier precedes the read of the updated input for scaling.
The normalized output remains separate from the running input.

The fused launch passes the delta address in argument words 10–11
for a single unpacked row of width 896 or 1,536. Input and normalized
output require 16-byte alignment. Input, delta, scale and output occupy
disjoint ranges. Ordinary RMSNorm leaves the delta address zero.
Prompt batches and Stories retain separate residual grids.

[SwiGLU](../tools/nvidia-swiglu.ptx) computes
`(gate / (1 + exp(-gate))) * up` using a base-two exponential.
[Residual addition](../tools/nvidia-residual.ptx) adds the projected
delta to the layer input. These FP32 programs assign one element per
thread and skip out-of-range lanes in the final block. SwiGLU uses 1,152
instruction bytes and 12 registers per thread. Addition uses 512 bytes
and 12 registers per thread.

The [attention program](../tools/nvidia-attention.ptx) uses one warp per
head. It rotates the current query and key using interleaved cosine and
sine pairs. It appends the rotated key and unmodified value to the layer's
cache, then visits earlier positions in reverse order. A running maximum
keeps the softmax weights bounded without a separate score buffer. Query,
key and value share the same head count. Each head has 2–128 components
in pairs, with up to 1,024 components across heads and 2,048 positions.

The [0.5B grouped-query program](../tools/nvidia-gqa.ptx) uses 2,816
instruction bytes and 37 registers per thread. Each lane rotates components
`i` and `i+32` of a query and its shared key. Only query heads 0 and 7
append the rotated keys and values to the cache.

The [1.5B grouped-query program](../tools/nvidia-gqa128.ptx) uses 3,968
instruction bytes and 55 registers per thread. Each lane rotates two pairs,
(`i`, `i+64`) and (`i+32`, `i+96`). Query heads 0 and 6 append the two KV
heads. Both programs keep the current position in registers and read only
earlier positions from the cache, so the groups need no cross-block
synchronization. Both the single-range and split programs overlap two
key reductions while preserving the order of the softmax updates.

Single-token Qwen attention uses two grids for 256–8,192 visible positions.
The [64-wide](../tools/nvidia-split64.ptx) and
[128-wide](../tools/nvidia-split128.ptx) programs divide the history
along grid Y into ranges of up to 64 tokens, starting at the newest token.
Only range zero appends to the cache. Each warp writes the local maximum,
weight sum and unnormalized value vector to a record indexed by head and
range. The largest scratch buffer holds `12 × 128 × 130` FP32 values
(798,720 bytes). The [merge program](../tools/nvidia-merge.ptx) rescales
the weight sums and vectors to a common maximum, then normalizes once per
head. All records stay in GPU memory. The 64-wide, 128-wide and merge
programs use 2,944, 3,968 and 1,664 instruction bytes and 39, 55 and 28
registers per thread, respectively.

Qwen prompt attention uses three grids for 1–512 rows. The
[first grid](../tools/nvidia-prepare.ptx) adds the biases, rotates Q and
K, and appends all K and V rows to the FP32 cache. The second grid
splits keys into ranges of up to 512 tokens per query along Y. Both
implementations write FP32 records indexed by query row, head and range.

The default [Flash64](../tools/nvidia-flash64.ptx) and
[Flash128](../tools/nvidia-flash128.ptx) programs use FP32 throughout.
Grid Z has `ceil(rows / 2)` blocks for adjacent pairs of queries.
Each lane handles eight components. A group of eight
lanes for 0.5B or sixteen lanes for 1.5B computes one query head's
online softmax. Flash64 handles both KV heads in a single block per
pair and range. Flash128 assigns one block per KV head.

Each group visits the union of the two ranges newest first, loading
each shared key and value once. This trades more registers and fewer
independent blocks for fewer cache reads. Each query keeps its own
FP32 maximum, weight sum and weighted vector. The earlier query skips
the newest key. With two full ranges the later query skips the oldest,
so 513 keys cover two 512-key ranges. At a range boundary only the
later query may have a partial result. An odd final row produces only
its own record. These masks preserve each query's causal prefix and
update order even though the whole batch is already in the cache.

For batches using PANEL, [MHA64](../tools/nvidia-mha64.ptx) or
[MHA128](../tools/nvidia-mha128.ptx) processes one query head per
block along X and up to 32 query rows along Z. Each warp keeps eight
queries in registers. Four warps share successive panels of 16 keys
and values, starting at the oldest key in each fixed 512-token range.
The block reuses the query staging area for these panels, using 4 KiB
of shared memory at width 64 or 8 KiB at width 128.

Tensor Cores multiply FP16 keys and queries with FP32 accumulation.
The program scales the scores by `1 / sqrt(head width)` and masks
future keys before the softmax. It keeps the maximum and weight sum in
FP32. The value product uses FP16 values and rounded softmax weights,
then rescales the running vector in FP32. A partial panel repeats the
last valid input for staging. Masked keys contribute zero, and rows
outside the batch or with no visible keys in a range write no record.

The [last grid](../tools/nvidia-combine.ptx) merges only the visible
ranges, normalizes once and optionally packs the result for the next
projection. The largest batch reuses 51,118,080 bytes of feed-forward
storage for `512 × 12 × 16 × 130` FP32 values.

| Prompt program | Instruction bytes | Registers per thread |
| --- | ---: | ---: |
| Prepare | 1,152 | 25 |
| Flash64 | 3,968 | 72 |
| Flash128 | 3,968 | 72 |
| MHA64 | 5,888 | 72 |
| MHA128 | 7,040 | 128 |
| Combine | 2,560 | 26 |

The [greedy selection program](../tools/nvidia-argmax.ptx) uses 1,536
instruction bytes, 16 registers per thread and 32 bytes of shared memory.
The first grid reads 32,000 or 151,936 logits in 128 blocks. Each thread
scans in ascending token order with a stride of 16,384. Four warp winners
reduce to one token and score per block. A single block in the second grid
reduces all 128 pairs to one. Equal scores favor the lower token ID.
A damaged guard or a nonfinite input yields `UINT32_MAX` and positive
infinity so that an invalid entry propagates through both reductions.

These host checks use a C compiler and Python. They exercise the command
format, memory mappings, partial setup, missing or incorrect completion,
damaged inputs and output guards. Physical execution requires the hardware
procedure above.

```sh
python3 test/nvidia_vector_test.py
python3 test/nvidia_math_test.py
python3 test/nvidia_gemm_code_test.py
python3 test/nvidia_tiled_test.py
python3 test/nvidia_kquant_test.py
python3 test/nvidia_attention_test.py
python3 test/nvidia_argmax_test.py
python3 test/nvidia_tensor_test.py
python3 test/nvidia_weights_test.py
python3 test/nvidia_gsp_fifo_test.py
python3 test/nvidia_gsp_mmu_test.py
python3 test/nvidia_gsp_compute_rm_test.py
python3 test/nvidia_gsp_launch_test.py
python3 test/nvidia_gsp_compute_test.py
python3 test/nvidia_gsp_math_test.py
python3 test/nvidia_gsp_tensor_test.py
python3 test/nvidia_gsp_projection_test.py
python3 test/nvidia_projection_worker_test.py
python3 test/nvidia_gsp_live_test.py
python3 test/nvidia_gsp_native_test.py
python3 test/nvidia_gsp_worker_test.py
python3 test/procfs_test.py
python3 test/nvidia_gsp_serial_test.py
```
