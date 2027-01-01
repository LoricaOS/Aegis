/* The CEC0 worker owns the copy channel, programs and scratch space. The
 * model area has a separate lifetime from the legacy streaming scratch.
 * The syscall layer assigns non-overlapping immutable tile offsets. */
#include "gsp_projection.h"
#include "gsp_math.h"
#include "arch.h"
#include "printk.h"
#include <stddef.h>

/* Program indices 0..4 match nv_projection_format. Other programs are
 * private to the decoder; their code and destinations are never user-set. */
enum { SWIGLU = NV_PROJECTION_Q8 + 1, NORM, ADD, ATTENTION, GQA, BATCH,
       GQA128, ARGMAX, SPLIT64, SPLIT128, MERGE, PREPARE, COMBINE, PACK,
       TMMA, FLASH64, FLASH128, PANEL, MHA64, MHA128, PROGRAMS };
static const enum nv_gsp_program programs[PROGRAMS] = {
    [NV_PROJECTION_Q4] = NV_GSP_Q4_0,
    [NV_PROJECTION_FP32] = NV_GSP_TILED,
    [NV_PROJECTION_Q4_K] = NV_GSP_Q4_K,
    [NV_PROJECTION_Q6_K] = NV_GSP_Q6_K,
    [NV_PROJECTION_Q8] = NV_GSP_Q8_0,
    [SWIGLU] = NV_GSP_SWIGLU, [NORM] = NV_GSP_NORM,
    [ADD] = NV_GSP_RESIDUAL, [ATTENTION] = NV_GSP_ATTENTION, [GQA] = NV_GSP_GQA,
    [BATCH] = NV_GSP_BATCH,
    [GQA128] = NV_GSP_GQA128, [ARGMAX] = NV_GSP_ARGMAX,
    [SPLIT64] = NV_GSP_SPLIT64, [SPLIT128] = NV_GSP_SPLIT128, [MERGE] = NV_GSP_MERGE,
    [TMMA] = NV_GSP_TMMA, [PANEL] = NV_GSP_PANEL,
    [MHA64] = NV_GSP_MHA64, [MHA128] = NV_GSP_MHA128,
    [PREPARE] = NV_GSP_PREPARE, [FLASH64] = NV_GSP_FLASH64,
    [FLASH128] = NV_GSP_FLASH128, [COMBINE] = NV_GSP_COMBINE, [PACK] = NV_GSP_PACK,
};
enum {
    CODE = PANEL * NV_GSP_PROGRAM_BYTES + (PROGRAMS - PANEL) * NV_GSP_LARGE_PROGRAM_BYTES,
    INPUT = CODE,
    RESULT = INPUT + 148 * 1024, /* nine 8192-wide BF16 rows and a routing table */
    WEIGHTS = INPUT + 4 * NV_PROMPT_ROWS * NV_BIG_DIM,
    /* Decoding only reads resident weights in MODEL. Its attention
     * partials can use the whole streaming tile until the merge retires. */
    ATTENTION_PARTIAL = WEIGHTS,
    MODEL = WEIGHTS + NV_PROJECTION_BYTES,
    KV = MODEL + NV_Q8_MODEL_BYTES,
    SCALE = KV + 8 * NV_BIG_LAYERS * NV_QWEN_CONTEXT * NV_BIG_KV,
    VEC = 4 * NV_BIG_DIM * NV_PROMPT_ROWS, WIDE = 4 * NV_BIG_FF * NV_PROMPT_ROWS,
    BIAS = SCALE + sizeof(((struct nv_decoder *)0)->norms),
    /* The scale array includes one epsilon per vector, so restore
     * alignment for the 16-byte activation fragments. */
    NORMAL = (BIAS + sizeof(((struct nv_decoder *)0)->bias) + 15) & ~15,
    RAW_QKV = NORMAL + VEC,
    QKV = RAW_QKV + 4 * NV_BIG_QKV * NV_PROMPT_ROWS,
    CONTEXT = QKV + NV_PROMPT_ROWS * 4 * (NV_BIG_QKV + NV_HEAD),
    DELTA = CONTEXT + VEC,
    RESIDUAL = DELTA + VEC,
    GATE = RESIDUAL + VEC,
    /* The feed-forward tensors are dead throughout attention. COMBINE
     * consumes their scratch before the first gate projection. */
    FLASH_PARTIAL = GATE,
    UP = GATE + WIDE,
    ACTIVATION = UP + WIDE,
    /* The last scratch offsets cross 2 GiB. Keep the addition unsigned. */
    LOGITS = ((uint32_t)ACTIVATION + WIDE + 7u) & ~7u,
    PICK_BYTES = 16, /* two guard words around a token and its score */
    LOGIT_BYTES = 4 * (NV_QWEN_LOGITS + 2) + PICK_BYTES,
    POISON = LOGITS + LOGIT_BYTES,
    PARTIAL = POISON + LOGIT_BYTES,
    /* Keep hybrid scratch separate from any bound decoder. */
    Q4_CODE = (PARTIAL + 128 * 8 + 4095) & ~4095,
    Q4_DOT = Q4_CODE + 2 * NV_GSP_PROGRAM_BYTES,
    Q8_DOT = Q4_DOT + NV_GSP_PROGRAM_BYTES,
    BF16_DOT = Q8_DOT + NV_GSP_PROGRAM_BYTES,
    Q4_ACT = BF16_DOT + NV_GSP_PROGRAM_BYTES,
    Q4_QUERY = Q4_ACT + NV_GSP_LARGE_PROGRAM_BYTES,
    Q4_STATE = Q4_QUERY + sizeof(((struct nv_projection *)0)->query),
    Q4_OUTPUT = Q4_STATE + sizeof(((struct nv_projection *)0)->state),
    TOTAL = Q4_OUTPUT + sizeof(((struct nv_projection *)0)->state),
};
/* A prompt uses the whole streaming input/result scratch range. Its
 * rotations travel in the same staging buffer but land after each QKV. */
_Static_assert(4 * NV_PROJECTION_DIM <= RESULT - INPUT &&
               RESULT + 4 * NV_PROJECTION_DIM + 8 <= WEIGHTS, "streaming scratch");
_Static_assert(NV_GSP_SPLIT_BYTES(NV_QWEN_HEADS, NV_QWEN_DIM / NV_QWEN_HEADS, NV_QWEN_CONTEXT)
               <= MODEL - ATTENTION_PARTIAL, "Qwen 0.5B split attention scratch");
_Static_assert(NV_GSP_SPLIT_BYTES(NV_BIG_HEADS, NV_BIG_DIM / NV_BIG_HEADS, NV_QWEN_CONTEXT)
               <= MODEL - ATTENTION_PARTIAL, "Qwen 1.5B split attention scratch");
_Static_assert(8 * NV_LAYERS * NV_CONTEXT * NV_HIDDEN <= SCALE - KV, "Llama KV cache fits");
_Static_assert(QKV + 4*(3*NV_HIDDEN + NV_HEAD) <= CONTEXT, "Llama QKV and rotations");
_Static_assert(NV_GSP_FLASH_BYTES(NV_BIG_HEADS, 128, NV_QWEN_CONTEXT - NV_PROMPT_ROWS + 1,
                                  NV_PROMPT_ROWS) <= LOGITS - FLASH_PARTIAL, "1.5B prompt partials");
_Static_assert(NV_GSP_FLASH_BYTES(NV_QWEN_HEADS, 64, NV_QWEN_CONTEXT - NV_PROMPT_ROWS + 1,
                                  NV_PROMPT_ROWS) <= LOGITS - FLASH_PARTIAL, "0.5B prompt partials");
_Static_assert(!((KV | NORMAL | CONTEXT | ACTIVATION) & 15), "aligned KV and Tensor Core inputs");
_Static_assert(NV_MODEL_BYTES <= NV_Q8_MODEL_BYTES && NV_MODEL_BYTES <= NV_GSP_PACKED_BYTES &&
               (uint64_t)NV_MODEL_BYTES * 32 <= NV_GSP_EXPANDED_BYTES * 9,
               "raw, packed and expanded Q4 weights fit");
_Static_assert(TOTAL <= NV_GSP_VIDEO_BYTES, "projection and decoder arena");
enum { EXPERT_BANK_SLOTS = NV_EXPERT_SLOTS / 2 };
#define EXPERT_BANK_BYTES (EXPERT_BANK_SLOTS * NV_EXPERT_BYTES)
_Static_assert(2ull * EXPERT_BANK_BYTES <= NV_GSP_PACKED_BYTES + NV_GSP_EXPANDED_BYTES,
               "expert banks fit in the two alternative decoder views");
_Static_assert(2 * NV_GDN_LAYERS * sizeof(((struct nv_projection *)0)->state) <= SCALE - KV,
               "recurrent state pairs fit in the decoder cache");
_Static_assert(sizeof(((struct nv_projection *)0)->group.results) <= NV_CE_BULK_BYTES &&
               NV_EXPERT_BYTES <= NV_CE_BULK_BYTES, "one CE transfer per expert batch");
_Static_assert(sizeof(((struct nv_projection *)0)->group.results) <= WEIGHTS - RESULT,
               "grouped dot result scratch");
_Static_assert(NV_CHAIN_HANDLES >= NV_DOT_BATCH && NV_CHAIN_ROUTES * 2048 >= NV_DOT_BATCH * 2048 &&
               NV_CHAIN_TOKENS * (NV_Q8DOT_MAX_K / 32 * 34) <= sizeof(((struct nv_projection *)0)->group.activations) &&
               NV_CHAIN_ROUTES * 2048 >= NV_Q4DOT_TILES * 512 &&
               NV_CHAIN_TOKENS * NV_CHAIN_INPUT >= NV_EXPERT_ROUTES * 584,
               "all dot groups fit in the chain snapshot");
_Static_assert(NV_CHAIN_TOKENS * NV_CHAIN_INPUT <= sizeof(((struct nv_projection *)0)->group.activations) &&
               sizeof(((struct nv_projection *)0)->group.activations) +
                   NV_CHAIN_HANDLES * sizeof(uint64_t) <= RESULT - INPUT &&
               2 * NV_CHAIN_ROUTES * 512 * 4 <= UP - GATE &&
               NV_CHAIN_ROUTES * 584 <= LOGITS - ACTIVATION &&
               NV_CHAIN_ROUTES * 584 < (1u << 24) && NV_CHAIN_TOKENS * NV_CHAIN_INPUT < (1u << 24),
               "routed addresses, gate/up rows and packed activations fit scratch");
static struct nv_buffer resident;
static struct {
    unsigned long completed, grids[NV_PROJECTION_Q8 + 1], uploads, bytes, hits, releases;
    unsigned long steps, selections, sequences, auxiliary, input_bytes, norm_bytes, bias_bytes, logit_bytes;
    unsigned long batches, rows, projections, prompt_aux, prompt_bytes;
    unsigned long tmma_batches, tmma_rows, tmma_grids, flash_grids;
    unsigned long split_rows, merge_grids, tiled_weights;
    unsigned long gdn, q4attn, q4dot, q8dot, bf16dot, bf16calls;
    unsigned long seeds, advances, downloads, groups[2], grouped_tiles[2], grouped_grids[2];
    unsigned long q8_windows, q8_columns, q8_tiles, q8_peak;
    unsigned long chains, experts;
    unsigned long verification, verification_experts, verification_tokens, verification_max;
    uint32_t poison_bytes, code_copies, q4_ready;
} stats;

static int transfer(struct nv_ce_queue *ce, struct nv_region stage,
                    uint32_t offset, uint32_t bytes, int download)
{
    struct nv_region gpu = {ce->video, resident, offset};
    struct nv_ce_blit copy = { download ? gpu : stage, download ? stage : gpu,
                               bytes, 1, bytes, bytes };
    return nv_ce_submit(ce, &copy, 1);
}

static int wait_grid(void)
{
    /* The compute queue enforces its 3 s deadline. Also bound each wait if
     * the clock stops, just as nv_ce_submit does for the copy engine. */
    uint64_t last = arch_clock_mono_ns();
    unsigned stalled = 0;
    int done;
    while (!(done = nv_gsp_math_gemm_poll())) {
        uint64_t now = arch_clock_mono_ns();
        if (now != last) {
            stalled = 0;
            last = now;
        } else if (++stalled == 1000000)
            return 0;
        arch_pause();
    }
    return done == 1;
}

/* The last three images have a second page of instructions. */
static uint32_t program_offset(unsigned program)
{
    if (program < PANEL)
        return program * NV_GSP_PROGRAM_BYTES;
    return PANEL * NV_GSP_PROGRAM_BYTES + (program-PANEL) * NV_GSP_LARGE_PROGRAM_BYTES;
}

static int install(struct nv_ce_queue *ce, struct nv_heap *video, struct nv_region stage,
                   uint8_t *data)
{
    if (!nv_alloc(video, TOTAL, 4096, &resident))
        return 0;
    for (unsigned i = 0; i < PROGRAMS;) {
        uint32_t start = program_offset(i), used = 0;
        while (i < PROGRAMS) {
            uint32_t bytes = nv_gsp_program_bytes(programs[i]);
            if (bytes > stage.buffer.size - used)
                break;
            if (start + used != program_offset(i) ||
                !nv_gsp_program_load(programs[i], data + used, bytes))
                return 0;
            i++;
            used += bytes;
        }
        if (!used || !transfer(ce, stage, start, used, 0))
            return 0;
        stats.code_copies++;
    }
    return 1;
}

static int upload_region(struct nv_ce_queue *ce, struct nv_region stage, uint8_t *data,
                         struct nv_region dst, const void *src, uint32_t bytes)
{
    uint64_t started = arch_clock_mono_ns();
    for (uint32_t offset = 0; offset < bytes;) {
        uint32_t len = bytes - offset;
        if (len > stage.buffer.size)
            len = stage.buffer.size;
        if (src)
            __builtin_memcpy(data, (const uint8_t *)src + offset, len);
        else
            __builtin_memset(data, 0xff, len);
        struct nv_ce_blit blit = {stage, dst, len, 1, len, len};
        dst.offset += len;
        if (!nv_ce_submit(ce, &blit, 1) ||
            arch_clock_mono_ns() - started >= 3000000000ull)
            return 0;
        offset += len;
    }
    return 1;
}

static int upload(struct nv_ce_queue *ce, struct nv_region stage, uint8_t *data,
                  uint32_t dst, const void *src, uint32_t bytes)
{
    struct nv_region target = {ce->video, resident, dst};
    return upload_region(ce, stage, data, target, src, bytes);
}

static int download(struct nv_ce_queue *ce, struct nv_region stage, uint8_t *data,
                    uint32_t src, void *dst, uint32_t bytes)
{
    for (uint32_t at = 0; at < bytes;) {
        uint32_t len = bytes - at;
        if (len > stage.buffer.size)
            len = stage.buffer.size;
        if (!transfer(ce, stage, src + at, len, 1))
            return 0;
        __builtin_memcpy((uint8_t *)dst + at, data, len);
        at += len;
    }
    return 1;
}

static int grid(uint64_t base, unsigned program, uint32_t a, uint32_t b, uint32_t out,
                uint32_t m, uint32_t n, uint32_t k)
{
    return nv_gsp_math_gemm(programs[program], base + program_offset(program),
                            base + a, base + b, base + out, m, n, k);
}

static int prompt_grid(uint64_t base, const struct nv_decoder *d, unsigned program,
                       uint32_t a, uint32_t b, uint32_t out, uint32_t append)
{
    return nv_gsp_math_prompt(programs[program], base + program_offset(program),
                              base+a, base+b, base+out, d->heads, d->dim/d->heads,
                              d->position+1, d->prompt_rows, append ? base+append : 0);
}

static int packable(uint32_t n, uint32_t k)
{
    return !(n & 15) && (k == NV_QWEN_DIM || k == NV_QWEN_FF ||
                         k == NV_BIG_DIM || k == NV_BIG_FF);
}

/* Every 18-byte Q4_0 block becomes 64 bytes of FP16 weights.
 * Round down to a block boundary at each independent handle. The distance
 * between consecutive handles stays exact even with preceding padding. */
static uint64_t expanded_offset(uint32_t offset)
{
    return (uint64_t)(offset / 18) * 64;
}

struct matrix_count {
    unsigned index, tmma, packed;
    uint64_t expanded;
};

/* The syscall has checked every matrix partition before submission. Recheck
 * the actual slice against the arena before generating a launch address. */
static int matrix(uint64_t base, const struct nv_decoder *d, struct matrix_count *count,
                  uint32_t a, uint32_t out, uint32_t n, uint32_t k, uint32_t pitch)
{
    while (n) {
        if (count->index >= d->count)
            return 0;
        const struct weight_tile *t = &d->tiles[count->index++];
        uint32_t bytes = nv_projection_bytes(t->n, t->k, t->format);
        if (!bytes || t->n > n || t->k != k || t->offset > NV_MODEL_BYTES - bytes)
            return 0;
        /* The 2 MiB limit is for uploads. Once resident, adjacent packed
         * slices of this matrix can share a grid. Stop at a gap, repeated
         * handle or format change. Keep tile accounting independent of the
         * number of grids so that every handle is still validated. */
        uint32_t width = t->n;
        while (d->qwen && width < n && count->index < d->count) {
            const struct weight_tile *next = &d->tiles[count->index];
            if (next->offset != t->offset + bytes || next->format != t->format)
                break;
            uint32_t len = nv_projection_bytes(next->n, next->k, next->format);
            if (!len || next->n > n - width || next->k != k || next->offset > NV_MODEL_BYTES - len)
                return 0;
            width += next->n;
            bytes += len;
            count->index++;
        }
        if (d->prompt_rows) {
            unsigned batch = count->packed == 1 ? PANEL : count->packed ? TMMA : BATCH;
            uint64_t weights = batch == PANEL ?
                count->expanded + NV_GSP_PACKED_BYTES + expanded_offset(t->offset) :
                (batch == TMMA ? count->expanded : base + MODEL) + t->offset;
            if (t->format != NV_PROJECTION_Q4 ||
                !nv_gsp_math_batch(programs[batch], base + program_offset(batch), base + a,
                                   weights,
                                   base + out, d->prompt_rows,
                                   width, k, pitch))
                return 0;
            count->tmma += batch != BATCH;
        } else if (!grid(base, t->format, a, MODEL + t->offset, out, 1, width, k))
            return 0;
        out += width * 4;
        n -= width;
    }
    return 1;
}

#define GRID_FMT "completed=%lu q4=%lu fp32=%lu q4k=%lu q6k=%lu"
#define GRID_ARGS stats.completed, stats.grids[0], stats.grids[1], stats.grids[2], stats.grids[3]
static void report_first(void)
{
    /* Avoid console traffic in the warm decode loop. */
    if (stats.grids[NV_PROJECTION_Q8])
        printk("[NV-GSP] inference " GRID_FMT " q8_0=%lu\n", GRID_ARGS, stats.grids[NV_PROJECTION_Q8]);
    else
        printk("[NV-GSP] inference " GRID_FMT "\n", GRID_ARGS);
}

static int read_scores(struct nv_ce_queue *ce, struct nv_region stage, uint8_t *data,
                       struct nv_projection *job, uint32_t vocab, uint32_t logit_bytes)
{
    for (uint32_t i = 0; i < logit_bytes;) {
        uint32_t bytes = logit_bytes - i;
        if (bytes > stage.buffer.size)
            bytes = stage.buffer.size;
        /* A missed middle read must leave non-finite scores, while a
         * missed first or last read must fail the guard check. */
        __builtin_memset(data, 0xff, bytes);
        if (!i)
            __builtin_memset(data, 0, 4);
        if (i + bytes == logit_bytes)
            __builtin_memset(data + bytes - 4, 0, 4);
        if (!transfer(ce, stage, LOGITS + i, bytes, 1))
            return 0;
        __builtin_memcpy((uint8_t *)job->scores + i, data, bytes);
        i += bytes;
    }
    if (job->scores[0] != UINT32_MAX || job->scores[vocab+1] != UINT32_MAX)
        return 0;
    return 1;
}

static int residual_norm(uint64_t base, uint32_t scale, uint32_t dim)
{
    return nv_gsp_math_fused(base + program_offset(NORM), base + INPUT,
                             base + scale, base + NORMAL, dim, base + DELTA);
}

static int decode(struct nv_ce_queue *ce, struct nv_region stage, uint8_t *data,
                  struct nv_projection *job, uint64_t base)
{
    struct nv_decoder *d = &job->decoder;
    if (d->prompt_rows && (!d->qwen || d->select || d->prompt_rows > NV_PROMPT_ROWS))
        return 0;
    uint32_t rows = d->prompt_rows ? d->prompt_rows : 1;
    if (d->position >= d->context || rows > d->context - d->position)
        return 0;
    uint32_t dim = d->dim, ff = d->ff, head = dim / d->heads;
    uint32_t vec = 4 * dim, stride = vec + 4;
    uint32_t kv = d->qwen ? 2 * head : dim;
    unsigned attention = !d->qwen ? ATTENTION : head == 128 ? GQA128 : GQA;
    uint32_t raw = d->qwen ? RAW_QKV : QKV;
    uint32_t qkv_bytes = vec + 8 * kv;
    uint32_t pitch = qkv_bytes + 4 * head;
    uint32_t vocab = d->qwen ? NV_QWEN_LOGITS : NV_LOGITS;
    uint32_t logit_bytes = 4 * (vocab + 2);
    /* One contiguous poison image initializes the logits and guarded
     * selection output, even when a sequence alternates 528 and 530. */
    uint32_t clear_bytes = logit_bytes + PICK_BYTES;
    if (!d->prompt_rows && stats.poison_bytes < clear_bytes) {
        if (!upload(ce, stage, data, POISON, NULL, clear_bytes))
            return 0;
        stats.poison_bytes = clear_bytes;
    }
    uint32_t norm_bytes = (2*d->layers + 1) * stride;
    uint32_t bias_bytes = d->qwen ? d->layers*qkv_bytes : 0;
    if (!d->position &&
        (!upload(ce, stage, data, SCALE, d->norms, norm_bytes) ||
         (bias_bytes && !upload(ce, stage, data, BIAS, d->bias, bias_bytes))))
        return 0;

    /* For small prompts the last embedding chunk and all rotations
     * fit in one submission. Larger prompts stream rotations in whole
     * rows, leaving the Q/K/V elements of each destination row intact. */
    uint32_t inputs = rows * vec;
    uint32_t rotations = rows * 4 * head;
    uint32_t capacity = stage.buffer.size;
    uint32_t per_copy = capacity / (4 * head);
    if (!per_copy)
        return 0;
    uint32_t prefix = rows > per_copy ? inputs : (inputs + rotations - 1) / capacity * capacity;
    if (prefix > inputs)
        prefix = inputs;
    if (prefix && !upload(ce, stage, data, INPUT, job->prompt, prefix))
        return 0;
    uint32_t tail = inputs - prefix;
    if (tail)
        __builtin_memcpy(data, (uint8_t *)job->prompt + prefix, tail);
    struct nv_region rot = stage;
    rot.offset = tail;
    uint32_t first = rows < per_copy ? rows : per_copy;
    __builtin_memcpy(data + tail, job->rotation, first * 4 * head);
    struct nv_ce_blit initial[] = {
        {stage, {ce->video, resident, INPUT + prefix}, tail, 1, tail, tail},
        {rot, {ce->video, resident, QKV + qkv_bytes}, 4*head, first, 4*head, first > 1 ? pitch : 4*head},
        {{ce->video, resident, POISON}, {ce->video, resident, LOGITS},
         clear_bytes, 1, clear_bytes, clear_bytes},
    };
    if (!nv_ce_submit(ce, initial + !tail, (d->prompt_rows ? 2 : 3) - !tail))
        return 0;
    for (uint32_t i = first; i < rows; i += per_copy) {
        uint32_t count = rows - i < per_copy ? rows - i : per_copy;
        __builtin_memcpy(data, job->rotation + i*head, count * 4 * head);
        struct nv_ce_blit phases = {
            stage, {ce->video, resident, QKV + qkv_bytes + i*pitch},
            4*head, count, 4*head, count > 1 ? pitch : 4*head,
        };
        if (!nv_ce_submit(ce, &phases, 1))
            return 0;
    }

    /* The compute queue orders every dependent grid. Retire the entire
     * job before publishing counts or allowing the copy engine to read. */
    struct matrix_count count = {.expanded = ce->video->end};
    unsigned split_rows = !d->prompt_rows && d->qwen && d->position + 1 >= NV_GSP_SPLIT_MIN;
    /* A producer may feed several weight tiles. Keep every consumer on
     * the same representation, even if only one slice is ragged. */
    if (d->prompt_rows >= 8) {
        if (d->layer_tiles > d->count || d->count > NV_MODEL_TILES)
            return 0;
#ifdef CONFIG_NVIDIA_FP16_PREFILL
        /* Switch to FP16 panels without residuals on large batches. */
        count.packed = rows >= 128 ? 1 : 2;
#else
        count.packed = 2; /* Q4 tiles, FP16 activations plus residuals */
#endif
        for (unsigned i = 0; i < d->layer_tiles; i++)
            if (!nv_gsp_tmma_tile(base + NORMAL, rows, d->tiles[i].n) ||
                !packable(d->tiles[i].n, d->tiles[i].k)) {
                count.packed = 0;
                break;
            }
    }
    /* During Qwen decode the norm grid also applies the previous
     * projection's residual to INPUT. Each row is updated exactly once. */
    int fused = d->qwen && !d->prompt_rows;
    if (!nv_gsp_math_begin(count.packed))
        return 0;
    for (unsigned i = 0; i < d->layers; i++) {
        uint32_t scale = SCALE + 2*i*stride;
        uint32_t cache = KV + i * 8 * kv * d->context;
        if (!(fused && i ? residual_norm(base, scale, dim) :
                          grid(base, NORM, INPUT, scale, NORMAL, rows, dim, 1)) ||
            !matrix(base, d, &count, NORMAL, raw, dim + 2*kv, dim, qkv_bytes/4))
            return 0;
        uint32_t bias = BIAS + i*qkv_bytes;
        if (d->prompt_rows) {
            /* Prepare all cache rows before reading any. FLASH bounds
             * each query to its own causal prefix, including that row. */
            uint32_t append = cache + d->position * 8 * kv;
            unsigned flash = count.packed == 1 ? (head == 128 ? MHA128 : MHA64) :
                                                  (head == 128 ? FLASH128 : FLASH64);
            if (!prompt_grid(base, d, PREPARE, RAW_QKV, bias, QKV, append) ||
                !prompt_grid(base, d, flash,
                             QKV, cache, FLASH_PARTIAL, 0) ||
                !prompt_grid(base, d, COMBINE, FLASH_PARTIAL, NORMAL, CONTEXT, 0))
                return 0;
        } else {
            uint32_t tokens = d->position + 1;
            if (d->qwen && !grid(base, ADD, raw, bias, QKV, 1, qkv_bytes/4, 1))
                return 0;
            if (split_rows) {
                if (!grid(base, head == 128 ? SPLIT128 : SPLIT64, QKV, cache,
                          ATTENTION_PARTIAL, d->heads, head, tokens) ||
                    !grid(base, MERGE, ATTENTION_PARTIAL, NORMAL, CONTEXT, d->heads, head, tokens))
                    return 0;
            } else if (!grid(base, attention, QKV, cache, CONTEXT, d->heads, head, tokens))
                return 0;
        }
        if (!matrix(base, d, &count, CONTEXT, DELTA, dim, dim, dim) ||
            !(fused ? residual_norm(base, scale + stride, dim) :
              (grid(base, ADD, INPUT, DELTA, RESIDUAL, 1, rows*dim, 1) &&
               grid(base, NORM, RESIDUAL, scale + stride, NORMAL, rows, dim, 1))) ||
            !matrix(base, d, &count, NORMAL, GATE, ff, dim, ff) ||
            !matrix(base, d, &count, NORMAL, UP, ff, dim, ff) ||
            !grid(base, SWIGLU, GATE, UP, ACTIVATION, 1, rows*ff, 1) ||
            !matrix(base, d, &count, ACTIVATION, DELTA, dim, ff, dim) ||
            (!fused && !grid(base, ADD, RESIDUAL, DELTA, INPUT, 1, rows*dim, 1)))
            return 0;
    }
    if (d->prompt_rows) {
        if (count.index != d->layer_tiles || !nv_gsp_math_finish())
            return 0;
        if (count.tmma) {
            stats.tmma_batches++;
            stats.tmma_rows += rows;
            stats.tmma_grids += count.tmma;
        }
        stats.flash_grids += 3*d->layers;
        stats.batches++;
        stats.rows += rows;
        stats.projections += count.index;
        stats.prompt_aux += 8*d->layers;
        stats.prompt_bytes += rows*(vec + 4*head);
        goto completed;
    }
    uint32_t final_scale = SCALE + 2*d->layers*stride;
    if (!(fused ? residual_norm(base, final_scale, dim) :
                  grid(base, NORM, INPUT, final_scale, NORMAL, 1, dim, 1)) ||
        !matrix(base, d, &count, NORMAL, LOGITS + 4, vocab, dim, vocab) || count.index != d->count)
        return 0;
    if (d->select) {
        uint32_t pick = LOGITS + logit_bytes;
        /* The first reduction validates the guarded logits. The second
         * resolves the 128 partial winners and writes one (token, score). */
        if (!grid(base, ARGMAX, LOGITS, NORMAL, PARTIAL, 128, vocab, 1) ||
            !grid(base, ARGMAX, PARTIAL, NORMAL, pick + 4, 1, vocab, 1) ||
            !nv_gsp_math_finish())
            return 0;
        uint32_t result[4];
        __builtin_memset(data, 0, PICK_BYTES);
        if (!transfer(ce, stage, pick, PICK_BYTES, 1))
            return 0;
        __builtin_memcpy(result, data, PICK_BYTES);
        if (result[0] != UINT32_MAX || result[3] != UINT32_MAX)
            return 0;
        /* A non-finite value is an invalid model result. The syscall
         * rejects this token without advancing the sequence. */
        job->output[0] = (result[2] & 0x7f800000u) == 0x7f800000u ? UINT32_MAX : result[1];
        stats.selections++;
    } else {
        if (!nv_gsp_math_finish() || !read_scores(ce, stage, data, job, vocab, logit_bytes))
            return 0;
        stats.logit_bytes += 4*vocab;
    }
    stats.auxiliary += ((fused ? 5 : 6) + split_rows)*d->layers + 1;
    stats.steps++;
    stats.input_bytes += vec + 4*head;
completed:
    if (!d->position) {
        stats.norm_bytes += norm_bytes;
        stats.bias_bytes += bias_bytes;
        stats.sequences++;
    }
    stats.split_rows += split_rows;
    stats.merge_grids += split_rows * d->layers;
    for (unsigned i = 0; i < count.index; i++)
        stats.grids[d->tiles[i].format]++;
    stats.completed += count.index;
    stats.hits += count.index;
    if (stats.completed == count.index)
        report_first();
    return 1;
}

static int q4_attention(struct nv_ce_queue *ce, struct nv_region stage,
                        uint8_t *data, struct nv_projection *job, uint64_t base)
{
    enum nv_gsp_program program = job->format;
    uint32_t bytes[3];
    if (!nv_gsp_q4_sizes(program, job->heads, job->n, job->k, bytes) ||
        bytes[0] > sizeof(job->query) || bytes[1] > sizeof(job->state) ||
        bytes[2] > sizeof(job->state))
        return 0;
    uint32_t rhs = Q4_STATE, out = Q4_OUTPUT, result = bytes[2];
    if (job->op != NV_Q4_ATTENTION) {
        if (program != NV_GSP_Q4GDN || job->layer >= NV_GDN_LAYERS || job->bank > 1)
            return 0;
        result = bytes[2] - bytes[1]; /* scores precede the new state */
        uint32_t pair = KV + 2 * job->layer * sizeof(job->state);
        /* Right-align the score prefix. The matrix at the end of the
         * bank must have a fixed address even when window sizes change. */
        uint32_t prefix = sizeof(job->state) - bytes[1];
        out = pair + job->bank * sizeof(job->state) + prefix - result;
        if (job->op == NV_GDN_DOWNLOAD) {
            if (!download(ce, stage, data, out + result, job->state, bytes[1]))
                return 0;
            stats.downloads++;
            return 1;
        }
        if (job->op == NV_GDN_ADVANCE)
            rhs = pair + (1 - job->bank) * sizeof(job->state) + prefix;
    }
    if (!stats.q4_ready) {
        if (!nv_gsp_program_load(NV_GSP_Q4GDN, data, NV_GSP_PROGRAM_BYTES) ||
            !nv_gsp_program_load(NV_GSP_Q4ATTN, data + NV_GSP_PROGRAM_BYTES, NV_GSP_PROGRAM_BYTES) ||
            !transfer(ce, stage, Q4_CODE, 2 * NV_GSP_PROGRAM_BYTES, 0))
            return 0;
        stats.q4_ready = 1;
    }
    uint32_t code = Q4_CODE + (program == NV_GSP_Q4ATTN ? NV_GSP_PROGRAM_BYTES : 0);
    /* The two host snapshots are independent. When the query fits,
     * stage the first piece of KV (or the seed) alongside it, and wait
     * once for both checked blits before reusing their shared buffer. */
    if (rhs == Q4_STATE && bytes[0] < stage.buffer.size) {
        uint32_t part = stage.buffer.size - bytes[0];
        if (part > bytes[1])
            part = bytes[1];
        __builtin_memcpy(data, job->query, bytes[0]);
        __builtin_memcpy(data + bytes[0], job->state, part);
        struct nv_region tail = stage;
        tail.offset = bytes[0];
        struct nv_ce_blit pair[] = {
            {stage, {ce->video, resident, Q4_QUERY}, bytes[0], 1, bytes[0], bytes[0]},
            {tail,  {ce->video, resident, rhs}, part, 1, part, part},
        };
        if (!nv_ce_submit(ce, pair, 2) ||
            !upload(ce, stage, data, rhs + part, job->state + part, bytes[1] - part))
            return 0;
    } else if (!upload(ce, stage, data, Q4_QUERY, job->query, bytes[0]) ||
               (rhs == Q4_STATE && !upload(ce, stage, data, rhs, job->state, bytes[1])))
        return 0;
    if (!nv_gsp_math_gemm(program, base + code, base + Q4_QUERY, base + rhs,
                          base + out, job->heads, job->n, job->k) || !wait_grid() ||
        !download(ce, stage, data, out, job->state, result))
        return 0;
    stats.seeds += job->op == NV_GDN_SEED;
    stats.advances += job->op == NV_GDN_ADVANCE;
    if (program == NV_GSP_Q4GDN)
        stats.gdn++;
    else
        stats.q4attn++;
    return 1;
}

/* Divide the contiguous, already mapped tail into two banks so every
 * copy region fits its 32-bit heap even for slots beyond the 4 GiB mark. */
static int expert_region(struct nv_ce_queue *ce, uint32_t slot, struct nv_region *region,
                         uint64_t *address)
{
    if (slot >= NV_EXPERT_SLOTS)
        return 0;
    unsigned i = slot / EXPERT_BANK_SLOTS;
    struct nv_heap *heap = &ce->experts[i];
    struct nv_buffer *buffer = &ce->expert_buffers[i];
    if (!buffer->id &&
        (!nv_heap_init(heap, ce->video->end + (uint64_t)i * EXPERT_BANK_BYTES, EXPERT_BANK_BYTES) ||
         !nv_alloc(heap, EXPERT_BANK_BYTES, 4096, buffer)))
        return 0;
    uint32_t offset = slot % EXPERT_BANK_SLOTS * NV_EXPERT_BYTES;
    *region = (struct nv_region){heap, *buffer, offset};
    return nv_range(heap, *buffer, offset, NV_EXPERT_BYTES, address);
}

static int dot_ready(struct nv_ce_queue *ce, struct nv_region stage, uint8_t *data,
                     enum nv_gsp_program dot, uint32_t code)
{
    if ((dot == NV_GSP_Q4DOT && stats.q4dot) || (dot == NV_GSP_Q8DOT && stats.q8dot) ||
        (dot == NV_GSP_BF16DOT && stats.bf16dot) ||
        (dot == NV_GSP_Q4ACT && stats.chains))
        return 1;
    uint32_t len = nv_gsp_program_bytes(dot);
    return nv_gsp_program_load(dot, data, len) && transfer(ce, stage, code, len, 0);
}

/* Upload one packed input and its optional driver-resolved address
 * table in a single transfer. Never put addresses in the job payload. */
static int dot_input(struct nv_ce_queue *ce, struct nv_region stage, uint8_t *data,
                     const struct nv_projection *job, uint32_t input,
                     const uint64_t *weights, unsigned entries)
{
    uint32_t addresses = entries * sizeof(*weights);
    if (input + addresses > stage.buffer.size || input + addresses > RESULT - INPUT)
        return 0;
    __builtin_memcpy(data, job->group.activations, input);
    if (entries)
        __builtin_memcpy(data + input, weights, addresses);
    return transfer(ce, stage, INPUT, input + addresses, 0);
}

/* The slot prevents the next submit from reusing the completed CE stage
 * while its caller copies out. Smaller stages still need a contiguous
 * snapshot assembled from several individually fenced transfers. */
static int group_readback(struct nv_ce_queue *ce, struct nv_region stage, uint8_t *data,
                          struct nv_projection *job, uint32_t bytes)
{
    if (bytes <= stage.buffer.size) {
        if (!transfer(ce, stage, RESULT, bytes, 1))
            return 0;
        job->group.readback = data;
    } else {
        if (!download(ce, stage, data, RESULT, job->group.results, bytes))
            return 0;
        job->group.readback = job->group.results;
    }
    return 1;
}

static int dot_group(struct nv_ce_queue *ce, struct nv_region stage, uint8_t *data,
                     struct nv_projection *job, uint64_t base)
{
    unsigned count = job->group.count, n = job->n, k = job->k;
    unsigned format = nv_dot_format(n, k);
    unsigned expert = format == NV_PROJECTION_Q4_K, bf16 = format == NV_PROJECTION_BF16;
    unsigned columns = job->group.tokens ? job->group.tokens : 1;
    uint32_t input = nv_dot_window_bytes(n, k, count, columns), bytes[3];
    enum nv_gsp_program dot = expert ? NV_GSP_Q4DOT : bf16 ? NV_GSP_BF16DOT : NV_GSP_Q8DOT;
    uint32_t code = expert ? Q4_DOT : bf16 ? BF16_DOT : Q8_DOT;
    if (!input || job->expert_slot != expert || job->format != format ||
        !nv_gsp_gemm_sizes(dot, 1, n, k, bytes))
        return 0;
    uint64_t weights[NV_DOT_BATCH];
    int routed = 0;
    for (unsigned i = 0; i < count; i++) {
        uint32_t offset = job->group.offsets[i];
        if (expert) {
            struct nv_region region;
            if (!expert_region(ce, offset, &region, &weights[i]))
                return 0;
        } else {
            if ((offset & 255) || offset > NV_Q8_MODEL_BYTES - bytes[1])
                return 0;
            weights[i] = base + MODEL + offset;
            if (weights[i] > (1ull << 40) - bytes[1])
                return 0;
            if (i && weights[i] != weights[i - 1] + bytes[1])
                routed = 1;
        }
    }
    if (columns > 1) {
        /* Repeat the same resolved tiles for every column. Match the
         * expert routing table's 40-bit address and 24-bit input offset. */
        for (unsigned i = 0; i < count; ++i) {
            for (unsigned c = 1; c < columns; ++c)
                weights[c*count + i] = weights[i] | ((uint64_t)(c * bytes[0]) << 40);
        }
        count *= columns;
        routed = 1;
    }
    if (!dot_ready(ce, stage, data, dot, code) ||
        !dot_input(ce, stage, data, job, input, weights, routed ? count : 0) ||
        !nv_gsp_math_begin(0))
        return 0;
    uint32_t stride = k == 512 ? bytes[0] : 0;
    unsigned grids = 0;
    for (unsigned i = 0; i < count;) {
        /* Dense groups share one input and one grid even across gaps.
         * Direct mode merges only adjacent tiles with a shared input. */
        unsigned end = expert ? i + 1 : count;
        while (!stride && end < count && weights[end] == weights[end - 1] + bytes[1])
            end++;
        if (!nv_gsp_math_gemm(dot, base + code, base + INPUT + i * stride,
                              routed ? base + INPUT + input : weights[i],
                              base + RESULT + i * bytes[2], routed ? NV_DOT_ROUTED + columns - 1 : 1,
                              (end - i) * n, k))
            return 0;
        i = end;
        grids++;
    }
    if (!nv_gsp_math_finish() ||
        !group_readback(ce, stage, data, job, count * bytes[2]))
        return 0;
    if (columns > 1 && !bf16) {
        stats.q8_windows++;
        stats.q8_columns += columns;
        stats.q8_tiles += count;
        if (columns > stats.q8_peak)
            stats.q8_peak = columns;
    }
    stats.groups[expert]++;
    stats.grouped_tiles[expert] += count;
    stats.grouped_grids[expert] += grids;
    if (expert)
        stats.q4dot += count;
    else if (bf16) {
        stats.bf16dot += count;
        stats.bf16calls++;
    } else
        stats.q8dot += count;
    if (!bf16)
        stats.grids[job->format] += count;
    stats.hits += count;
    stats.completed += count;
    if (stats.completed == count)
        report_first();
    return 1;
}

/* The low 40 bits of each entry are a resolved GPU weight address. In
 * the high 24 bits, gate/up point into the input rows by token, and down
 * points into the packed SwiGLU rows by route. Only the final down
 * vectors cross back to system memory, regardless of the draft width. */
static int expert_chain(struct nv_ce_queue *ce, struct nv_region stage, uint8_t *data,
                        struct nv_projection *job, uint64_t base)
{
    unsigned count = job->group.count, tokens = job->group.tokens;
    uint32_t input = nv_chain_input_bytes(tokens, count, job->group.token_index);
    if (!input || job->expert_slot != 1 ||
        job->format != NV_PROJECTION_Q4_K || job->n != 2048 || job->k != 2048)
        return 0;
    uint64_t weights[NV_CHAIN_HANDLES];
    for (unsigned i = 0; i < 3 * count; ++i) {
        struct nv_region region;
        if (!expert_region(ce, job->group.offsets[i], &region, &weights[i]) ||
            weights[i] < ce->video->end || weights[i] > (1ull << 40) - NV_EXPERT_BYTES ||
            (weights[i] & 3))
            return 0;
        uint32_t offset = 0;
        if (i >= 2 * count)
            offset = (i - 2 * count) * 584;
        else if (tokens > 1)
            offset = job->group.token_index[i < count ? i : i - count] * NV_CHAIN_INPUT;
        weights[i] |= (uint64_t)offset << 40;
    }
    uint32_t addresses = count * sizeof(uint64_t);
    if (!dot_ready(ce, stage, data, NV_GSP_Q4DOT, Q4_DOT) ||
        !dot_ready(ce, stage, data, NV_GSP_Q4ACT, Q4_ACT))
        return 0;
    uint64_t table = base + INPUT + input;
    uint32_t rows = count * 512;
    uint32_t stride = 2048 * sizeof(uint32_t);
    unsigned mode = NV_DOT_ROUTED + tokens - 1;
    if (!dot_input(ce, stage, data, job, input, weights, 3 * count) ||
        !nv_gsp_math_begin(0) ||
        !nv_gsp_math_gemm(NV_GSP_Q4DOT, base + Q4_DOT, base + INPUT, table,
                          base + GATE, mode, 2 * rows, 2048) ||
        !nv_gsp_math_gemm(NV_GSP_Q4ACT, base + Q4_ACT, base + GATE, base + GATE + 4 * rows,
                          base + ACTIVATION, 1, rows, 512) ||
        !nv_gsp_math_gemm(NV_GSP_Q4DOT, base + Q4_DOT, base + ACTIVATION, table + 2 * addresses,
                          base + RESULT, mode, count * 2048, 512) ||
        !nv_gsp_math_finish() ||
        !group_readback(ce, stage, data, job, count * stride))
        return 0;
    stats.chains++;
    stats.experts += count;
    if (tokens > 1) {
        stats.verification++;
        stats.verification_experts += count;
        stats.verification_tokens += tokens;
        if (stats.verification_max < count)
            stats.verification_max = count;
    }
    stats.q4dot += 3 * count;
    stats.grids[NV_PROJECTION_Q4_K] += 3 * count;
    stats.hits += 3 * count;
    stats.completed += 3 * count;
    if (stats.completed == 3 * count)
        report_first();
    return 1;
}

int nv_gsp_project(struct nv_ce_queue *ce, struct nv_heap *video,
                   struct nv_region stage, uint8_t *data, struct nv_projection *job)
{
    if (job->op == NV_RELEASE) {
        stats.releases++;
        return 1;
    }
    if (ce->video != video || !data || stage.offset || stage.buffer.size < 48*1024u)
        return 0;
    uint32_t n = job->n, k = job->k, format = job->format;
    uint32_t bytes = job->op == NV_STORE ? nv_store_bytes(n, k, format) : nv_projection_bytes(n, k, format);
    int attention = job->op == NV_Q4_ATTENTION || job->op == NV_GDN_SEED ||
                    job->op == NV_GDN_ADVANCE || job->op == NV_GDN_DOWNLOAD;
    if (job->op != NV_TOKEN && !attention && job->op != NV_DOT_GROUP && job->op != NV_EXPERT_CHAIN) {
        if (!bytes || (job->op != NV_STORE && !job->packed_input && k > NV_PROJECTION_DIM))
            return 0;
        if (job->op != NV_STREAM && job->op != NV_REUSE && job->op != NV_UPLOAD &&
            job->op != NV_STORE)
            return 0;
        if (job->expert_slot) {
            if (job->op == NV_STREAM || format != NV_PROJECTION_Q4_K ||
                bytes != NV_EXPERT_BYTES || !nv_dot_input_bytes(n, k, 1))
                return 0;
        } else if (job->op != NV_STREAM &&
                   (job->offset > nv_model_limit(format) - bytes || (job->offset & 255)))
            return 0;
    }
    if (!resident.id && !install(ce, video, stage, data))
        return 0;
    uint64_t base;
    if (!nv_range(video, resident, 0, TOTAL, &base))
        return 0;
    if (attention)
        return q4_attention(ce, stage, data, job, base);
    if (job->op == NV_TOKEN)
        return decode(ce, stage, data, job, base);
    if (job->op == NV_DOT_GROUP)
        return dot_group(ce, stage, data, job, base);
    if (job->op == NV_EXPERT_CHAIN)
        return expert_chain(ce, stage, data, job, base);
    struct nv_region target = {video, resident, job->op == NV_STREAM ? WEIGHTS : MODEL + job->offset};
    uint64_t weight = base + target.offset;
    if (job->expert_slot && !expert_region(ce, job->offset, &target, &weight))
        return 0;
    if (job->op != NV_REUSE && !upload_region(ce, stage, data, target, job->weights, bytes))
        return 0;
    /* Upload once and expand on the device. Do not return a reusable
     * handle until both views have completed. Scalar decode and ragged
     * prompt batches always use the original GGUF representation. */
    if ((job->op == NV_STORE || job->op == NV_UPLOAD) && format == NV_PROJECTION_Q4 &&
        packable(n, k)) {
        if (!nv_gsp_math_gemm(NV_GSP_PACK, base + program_offset(PACK),
                              weight, video->end + job->offset,
                              video->end + NV_GSP_PACKED_BYTES + expanded_offset(job->offset), 1, n, k) ||
            !wait_grid())
            return 0;
        stats.tiled_weights++;
    }
    if (job->op == NV_STORE) {
        stats.uploads++;
        stats.bytes += bytes;
        return 1;
    }

    /* Put sentinels immediately outside the active output range, overwrite
     * any old result, and wait for both uploads before launching CEC0. */
    uint32_t result_bytes = 4 * n + 8;
    uint32_t input_bytes = 4 * k;
    int expert = format == NV_PROJECTION_Q4_K;
    enum nv_gsp_program dot = expert ? NV_GSP_Q4DOT : NV_GSP_Q8DOT;
    uint32_t code = expert ? Q4_DOT : Q8_DOT;
    unsigned long *dots = expert ? &stats.q4dot : &stats.q8dot;
    if (job->packed_input) {
        uint32_t sizes[3];
        if ((!expert && format != NV_PROJECTION_Q8) || !nv_dot_input_bytes(n, k, 1) ||
            !nv_gsp_gemm_sizes(dot, 1, n, k, sizes) || sizes[1] != bytes)
            return 0;
        input_bytes = sizes[0];
        if (!dot_ready(ce, stage, data, dot, code))
            return 0;
    }
    __builtin_memcpy(data, job->input, input_bytes);
    __builtin_memset(data + input_bytes, 0xff, result_bytes);
    struct nv_region input = {video, resident, INPUT}, output = {video, resident, RESULT};
    struct nv_region initial = stage;
    initial.offset = input_bytes;
    struct nv_ce_blit uploads[] = {
        {stage, input, input_bytes, 1, input_bytes, input_bytes},
        {initial, output, result_bytes, 1, result_bytes, result_bytes},
    };
    if (!nv_ce_submit(ce, uploads, 2))
        return 0;
    int launched = nv_gsp_math_gemm(job->packed_input ? dot : programs[format],
                                     base + (job->packed_input ? code : program_offset(format)),
                                     base + INPUT, weight, base + RESULT + 4, 1, n, k);
    if (!launched || !wait_grid())
        return 0;

    __builtin_memset(data, 0, result_bytes);
    if (!transfer(ce, stage, RESULT, result_bytes, 1))
        return 0;
    uint32_t guards[2];
    __builtin_memcpy(guards, data, 4);
    __builtin_memcpy(guards + 1, data + result_bytes - 4, 4);
    if (guards[0] != UINT32_MAX || guards[1] != UINT32_MAX)
        return 0;
    __builtin_memcpy(job->output, data + 4, 4 * n);
    if (job->op == NV_REUSE) {
        stats.hits++;
    } else {
        stats.uploads++;
        stats.bytes += bytes;
    }
    if (job->packed_input)
        (*dots)++;
    stats.grids[format]++;
    if (++stats.completed == 1)
        report_first();
    return 1;
}

#define DECODE_FMT "[NV-GSP] decoder steps=%lu sequences=%lu auxiliary=%lu input=%lu logits=%lu norms=%lu"
#define DECODE_ARGS stats.steps, stats.sequences, stats.auxiliary, stats.input_bytes, stats.logit_bytes, stats.norm_bytes
#define TOTAL_FMT "[NV-GSP] inference %s " GRID_FMT " uploads=%lu bytes=%lu hits=%lu releases=%lu"
#define TOTAL_ARGS failed ? "incomplete" : "drained", GRID_ARGS, stats.uploads, stats.bytes, stats.hits, stats.releases
int nv_gsp_project_close(struct nv_heap *video, int failed)
{
    if (!failed && resident.id && !nv_free(video, resident))
        failed = 1;
    if (stats.groups[0] || stats.groups[1]) {
        printk("[NV-GSP] Qwen4 batches expert=%lu dense=%lu expert_tiles=%lu dense_tiles=%lu\n",
               stats.groups[1], stats.groups[0], stats.grouped_tiles[1], stats.grouped_tiles[0]);
        printk("[NV-GSP] Qwen4 launches expert=%lu dense=%lu\n",
               stats.grouped_grids[1], stats.grouped_grids[0]);
    }
    if (stats.bf16dot)
        printk("[NV-GSP] Qwen4 BF16 calls=%lu tiles=%lu\n", stats.bf16calls, stats.bf16dot);
    if (stats.q8_windows)
        printk("[NV-GSP] Qwen4 Q8 windows calls=%lu columns=%lu tiles=%lu max=%lu\n",
               stats.q8_windows, stats.q8_columns, stats.q8_tiles, stats.q8_peak);
    if (stats.chains)
        printk("[NV-GSP] Qwen4 chains calls=%lu experts=%lu grids=%lu\n",
               stats.chains, stats.experts, stats.chains * 3);
    if (stats.verification)
        printk("[NV-GSP] Qwen4 verification calls=%lu experts=%lu tokens=%lu max=%lu\n",
               stats.verification, stats.verification_experts,
               stats.verification_tokens, stats.verification_max);
    if (stats.seeds || stats.advances || stats.downloads)
        printk("[NV-GSP] Qwen4 state seeds=%lu advances=%lu downloads=%lu\n",
               stats.seeds, stats.advances, stats.downloads);
    if (stats.q4dot || stats.q8dot)
        printk("[NV-GSP] Qwen4 packed expert=%lu output=%lu\n", stats.q4dot, stats.q8dot);
    if (stats.q4_ready)
        printk("[NV-GSP] Qwen4 gated_delta=%lu attention=%lu\n", stats.gdn, stats.q4attn);
    if (stats.code_copies)
        printk("[NV-GSP] programs count=%u transfers=%u\n", PROGRAMS, stats.code_copies);
    if (stats.tiled_weights)
        printk("[NV-GSP] tiled weights=%lu\n", stats.tiled_weights);
    if (stats.tmma_grids)
        printk("[NV-GSP] tmma batches=%lu rows=%lu grids=%lu\n",
               stats.tmma_batches, stats.tmma_rows, stats.tmma_grids);
    if (stats.batches)
        printk("[NV-GSP] flash batches=%lu rows=%lu grids=%lu\n",
               stats.batches, stats.rows, stats.flash_grids);
    if (stats.split_rows)
        printk("[NV-GSP] attention split_rows=%lu merge_grids=%lu\n",
               stats.split_rows, stats.merge_grids);
    if (stats.batches)
        printk("[NV-GSP] prefill batches=%lu rows=%lu projections=%lu auxiliary=%lu input=%lu\n",
               stats.batches, stats.rows, stats.projections, stats.prompt_aux, stats.prompt_bytes);
    if (stats.selections)
        printk("[NV-GSP] selection steps=%lu grids=%lu readback=%lu\n",
               stats.selections, 2*stats.selections, PICK_BYTES*stats.selections);
    if (stats.steps || stats.batches) {
        if (stats.bias_bytes)
            printk(DECODE_FMT " biases=%lu\n", DECODE_ARGS, stats.bias_bytes);
        else
            printk(DECODE_FMT "\n", DECODE_ARGS);
    }
    if (stats.bf16dot)
        printk(TOTAL_FMT " q8_0=%lu bf16=%lu\n", TOTAL_ARGS, stats.grids[NV_PROJECTION_Q8], stats.bf16dot);
    else if (stats.grids[NV_PROJECTION_Q8])
        printk(TOTAL_FMT " q8_0=%lu\n", TOTAL_ARGS, stats.grids[NV_PROJECTION_Q8]);
    else
        printk(TOTAL_FMT "\n", TOTAL_ARGS);
    if (failed)
        return 0;
    resident = (struct nv_buffer){0};
    __builtin_memset(&stats, 0, sizeof(stats));
    return 1;
}
