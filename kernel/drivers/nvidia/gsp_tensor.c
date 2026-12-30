/* GB205 resident matrix test. CAB5 owns the coherent stage while copying.
 * CEC0 sees only VRAM tensor addresses. The second product consumes the
 * first directly, with no intermediate readback or re-upload. */
#include "gsp_tensor.h"
#include "gsp_math.h"
#include "arch.h"
#include "printk.h"
#include <stddef.h>
#ifdef CONFIG_NVIDIA_TENSOR_WEIGHTS
#include "gsp_q4_fixture.h"
#define SOURCE "stories15M"
#else
#define SOURCE "fixture"
#endif

#define STAGE_BYTES  (48u * 1024)
#define WEIGHT_BYTES (16u * 9 * 18)
#define CODE_BYTES   (3u * NV_GSP_PROGRAM_BYTES)
#define FIXED_BYTES  (CODE_BYTES + WEIGHT_BYTES)
#define CANARY       0xa5u
#define RIGHT_SEED   0x12345678u
#define Q4_SEED      0xabcddcbau

/* Keep the programs and packed weights in one allocation. Recycle the
 * activation and output allocation only after every readback has retired. */
enum matrix {
    A, B, C, D, E, HALF_A, HALF_B, HALF_C, Q_A, Q_B, Q_C, MODEL_A, MODEL_C, MODEL_B
};
struct product {
    enum nv_gsp_program program;
    uint32_t m, n, k;
    enum matrix a, b, c;
};
static const struct product jobs[] = {
    { NV_GSP_TILED,  37, 29,  35, A, B, C },
    { NV_GSP_TILED,  37, 17,  29, C, D, E },
    { NV_GSP_TENSOR, 37, 29,  35, HALF_A, HALF_B, HALF_C },
    { NV_GSP_QUANT,   3, 19,  67, Q_A, Q_B, Q_C },
    { NV_GSP_QUANT,   2, 16, 288, MODEL_A, MODEL_B, MODEL_C },
};
#define JOBS (sizeof(jobs) / sizeof(jobs[0]))

enum phase { IDLE, LOADING, UPLOADING, EXECUTING, DOWNLOADING, FAILED };
static struct {
    struct nv_heap *heap;
    struct nv_buffer fixed, work;
    struct { uint32_t offset, bytes; } view[MODEL_B + 1];
    uint32_t size, seed, job;
    uint64_t ticket, rounds, uploads, reuses;
    enum phase phase;
} run;

static int layout(void)
{
    __builtin_memset(run.view, 0, sizeof(run.view));
    for (unsigned i = 0; i < JOBS; i++) {
        const struct product *j = &jobs[i];
        enum matrix ids[] = {j->a, j->b, j->c};
        uint32_t bytes[3];
        if (!nv_gsp_gemm_sizes(j->program, j->m, j->n, j->k, bytes))
            return 0;
        for (unsigned d = 0; d < 3; d++) {
            enum matrix id = ids[d];
            if (run.view[id].bytes) {
                if (run.view[id].bytes != bytes[d])
                    return 0;
                continue;
            }
            if (bytes[d] > STAGE_BYTES)
                return 0;
            run.view[id].bytes = bytes[d];
        }
    }
    uint32_t next = 64;
    for (unsigned id = A; id <= MODEL_B; id++) {
        if (!run.view[id].bytes)
            return 0;
        run.view[id].offset = next;
        next += ((run.view[id].bytes + 63u) & ~63u) + 64;
    }
    /* The final view occupies the end of staging during readback only. */
    run.size = run.view[MODEL_B].offset;
    return next <= STAGE_BYTES && run.view[MODEL_B].bytes == WEIGHT_BYTES;
}

/* Signed eighths keep all partial dot products exact, including HMMA.
 * No task FPU state is used to construct operands or validate answers. */
static int sample(uint32_t seed, unsigned i)
{
    uint32_t x = seed + i * 0x27d4eb2du;
    x = (x ^ (x >> 16)) * 0x7feb352du;
    return (int)(x >> 28) - 8;
}

/* Compare the actual uploaded source data on readback as well as all
 * output guards. Every unused nibble of a partial Q4 block is populated. */
static int packed(uint8_t *p, unsigned bytes, int model, int verify)
{
#ifdef CONFIG_NVIDIA_TENSOR_WEIGHTS
    if (model) {
        _Static_assert(sizeof(nv_q4_weights) == WEIGHT_BYTES, "GGUF attention sample");
        if (!verify)
            __builtin_memcpy(p, nv_q4_weights, WEIGHT_BYTES);
        return !__builtin_memcmp(p, nv_q4_weights, WEIGHT_BYTES);
    }
#else
    (void)model;
#endif
    for (unsigned i = 0; i < bytes / 18; i++) {
        uint8_t block[18] = {0, 0x20}; /* binary16 scale 1/128 */
        for (unsigned k = 0; k < 16; k++) {
            unsigned low = sample(Q4_SEED, 32 * i + k) + 8;
            unsigned high = sample(Q4_SEED, 32 * i + k + 16) + 8;
            block[k + 2] = low | (high << 4);
        }
        if (!verify)
            __builtin_memcpy(p + i * 18, block, 18);
        else if (__builtin_memcmp(p + i * 18, block, 18))
            return 0;
    }
    return 1;
}

static int inputs(uint8_t *data, int verify)
{
    unsigned last = 0;
    for (unsigned id = A; id < MODEL_B; id++) {
        uint32_t off = run.view[id].offset, len = run.view[id].bytes;
        if (verify)
            for (unsigned i = last; i < off; i++)
                if (data[i] != CANARY)
                    return 0;
        last = off + len;
        if (id == C || id == E || id == HALF_C || id == Q_C || id == MODEL_C)
            continue;
        if (id == Q_B) {
            if (!packed(data + off, len, 0, verify))
                return 0;
            continue;
        }
        uint32_t seed = id == B || id == D || id == HALF_B ? RIGHT_SEED : run.seed;
        int half = id == HALF_A || id == HALF_B;
        for (unsigned i = 0; i < len / (half ? 2 : 4); i++) {
            uint32_t word = nv_gsp_binary32(sample(seed, i), 3);
            if (half) {
                /* The only nonzero exponents here are -3 through 0. */
                uint16_t h = word ? ((word >> 16) & 0x8000) |
                             (((word & 0x7fffffffu) >> 13) - (112u << 10)) : 0;
                uint16_t *p = (uint16_t *)(data + off);
                if (verify && p[i] != h) return 0;
                if (!verify) p[i] = h;
            } else {
                uint32_t *p = (uint32_t *)(data + off);
                if (verify && p[i] != word) return 0;
                if (!verify) p[i] = word;
            }
        }
    }
    if (verify)
        for (unsigned i = last; i < run.size; i++)
            if (data[i] != CANARY)
                return 0;
    return 1;
}

static int first_dot(unsigned row, unsigned col)
{
    int v = 0;
    for (unsigned k = 0; k < 35; k++)
        v += sample(run.seed, row * 35 + k) * sample(RIGHT_SEED, k * 29 + col);
    return v;
}

/* This oracle handles the fixture and pinned model's exactly representable
 * binary16 scales in units of 2^-17. The GPU accepts general Q4_0 blocks. */
static int q4_dot(const struct product *j, const uint8_t *rhs, unsigned row,
                  unsigned col, int *out)
{
    int sum = 0;
    unsigned blocks = (j->k + 31) / 32;
    for (unsigned k = 0; k < j->k; k++) {
        const uint8_t *p = rhs + (col * blocks + k / 32) * 18;
        unsigned h = p[0] | (p[1] << 8), exp = (h >> 10) & 31;
        if (exp < 7 || exp > 9)
            return 0;
        int scale = (1024 + (h & 1023)) << (exp - 7);
        if (scale & 1)
            return 0;
        scale = (h & 0x8000 ? -scale : scale) / 2;
        int q = (p[2 + k % 16] >> ((k & 16) ? 4 : 0)) & 15;
        sum += sample(run.seed, row * j->k + k) * (q - 8) * scale;
        if (sum <= -(1 << 24) || sum >= (1 << 24))
            return 0;
    }
    *out = sum;
    return 1;
}

static int verify(uint8_t *data)
{
    if (!inputs(data, 1) || !packed(data + run.size, WEIGHT_BYTES, 1, 1))
        return 0;
    uint32_t hashes[JOBS];
    for (unsigned i = 0; i < JOBS; i++) {
        const struct product *j = &jobs[i];
        const uint32_t *out = (const uint32_t *)(data + run.view[j->c].offset);
        uint32_t hash = 2166136261u;
        for (unsigned pos = 0; pos < j->m * j->n; pos++) {
            unsigned r = pos / j->n, c = pos % j->n;
            uint32_t expected;
            if (j->program == NV_GSP_QUANT) {
                int v;
                if (!q4_dot(j, data + run.view[j->b].offset, r, c, &v))
                    return 0;
                expected = nv_gsp_binary32(v, 20);
            } else if (j->a == C) {
                int sum = 0;
                for (unsigned k = 0; k < j->k; k++)
                    sum += first_dot(r, k) * sample(RIGHT_SEED, k * j->n + c);
                expected = nv_gsp_binary32(sum, 9);
            } else {
                expected = nv_gsp_binary32(first_dot(r, c), 6);
            }
            if (out[pos] != expected) {
                printk("[NV-GSP] tensor mismatch job=%u index=%u got=%08x expected=%08x\n",
                       i, pos, out[pos], expected);
                return 0;
            }
            hash = (hash ^ out[pos]) * 16777619u;
        }
        hashes[i] = hash;
    }
    if (!nv_free(run.heap, run.work))
        return 0;
    run.rounds++;
    printk("[NV-GSP] tensor round=%lu seed=%08x tiled=%08x chain=%08x hmma=%08x q4=%08x weights=%08x source=%s uploads=%lu reuse=%lu\n",
           (unsigned long)run.rounds, run.seed, hashes[0], hashes[1], hashes[2], hashes[3],
           hashes[4], SOURCE, (unsigned long)run.uploads, (unsigned long)run.reuses);
    return 1;
}

static int dispatch(void)
{
    const struct product *j = &jobs[run.job];
    uint64_t code, va[3];
    unsigned ids[] = {j->a, j->b, j->c};
    unsigned image = j->program == NV_GSP_TILED ? 0 : j->program == NV_GSP_TENSOR ? 1 : 2;
    if (!nv_range(run.heap, run.fixed, image * NV_GSP_PROGRAM_BYTES, NV_GSP_PROGRAM_BYTES, &code))
        return 0;
    for (unsigned i = 0; i < 3; i++) {
        unsigned id = ids[i];
        int model = id == MODEL_B;
        if (!nv_range(run.heap, model ? run.fixed : run.work,
                      model ? CODE_BYTES : run.view[id].offset, run.view[id].bytes, &va[i]))
            return 0;
    }
    return nv_gsp_math_gemm(j->program, code, va[0], va[1], va[2], j->m, j->n, j->k);
}

static int copy(struct nv_ce_queue *ce, struct nv_region stage, enum phase phase)
{
    struct nv_region resident = {run.heap, run.fixed, 0}, work = {run.heap, run.work, 0};
    uint32_t len = phase == LOADING ? FIXED_BYTES : run.size;
    struct nv_ce_blit batch[2] = {{
        phase == DOWNLOADING ? work : stage,
        phase == DOWNLOADING ? stage : phase == LOADING ? resident : work,
        len, 1, len, len
    }};
    if (phase == DOWNLOADING) {
        resident.offset = CODE_BYTES;
        stage.offset += len;
        batch[1] = (struct nv_ce_blit){resident, stage, WEIGHT_BYTES, 1, WEIGHT_BYTES, WEIGHT_BYTES};
    }
    run.phase = phase;
    return nv_ce_enqueue(ce, batch, phase == DOWNLOADING ? 2 : 1, &run.ticket) == 1;
}

static int advance(struct nv_ce_queue *ce, struct nv_heap *video,
                   struct nv_region stage, uint8_t *data)
{
    if (run.phase == FAILED || !data || stage.offset || stage.buffer.size < STAGE_BYTES)
        return -1;
    if (run.phase == IDLE && !run.heap) {
        run.rounds = run.uploads = run.reuses = 0;
        run.heap = video;
        if (!layout() || !nv_alloc(video, FIXED_BYTES, 4096, &run.fixed) ||
            !nv_gsp_program_load(NV_GSP_TILED, data, NV_GSP_PROGRAM_BYTES) ||
            !nv_gsp_program_load(NV_GSP_TENSOR, data + NV_GSP_PROGRAM_BYTES, NV_GSP_PROGRAM_BYTES) ||
            !nv_gsp_program_load(NV_GSP_QUANT, data + 2 * NV_GSP_PROGRAM_BYTES, NV_GSP_PROGRAM_BYTES) ||
            !packed(data + CODE_BYTES, WEIGHT_BYTES, 1, 0))
            return -1;
        run.seed = (uint32_t)arch_clock_mono_ns();
        return copy(ce, stage, LOADING) ? 1 : -1;
    }
    if (run.heap != video)
        return -1;
    if (run.phase != IDLE) {
        int done = run.phase == EXECUTING ? nv_gsp_math_gemm_poll() : nv_ce_poll(ce, run.ticket);
        if (done != 1)
            return done ? -1 : 1;
        if (run.phase == LOADING)
            run.uploads++;
    }
    if (run.phase == IDLE || run.phase == LOADING) {
        struct nv_buffer old = run.work;
        if (!nv_alloc(video, run.size, 256, &run.work))
            return -1;
        if (run.rounds) {
            if (run.work.va != old.va || run.work.id == old.id)
                return -1;
            run.reuses++;
        }
        run.seed += 0x9e3779b9u;
        __builtin_memset(data, CANARY, run.size);
        if (!inputs(data, 0))
            return -1;
        return copy(ce, stage, UPLOADING) ? 1 : -1;
    }
    if (run.phase == DOWNLOADING) {
        if (!verify(data))
            return -1;
        run.phase = IDLE;
        return 0;
    }
    if (run.phase == UPLOADING) {
        __builtin_memset(data, 0, STAGE_BYTES); /* force readback of guards and weights */
        run.job = 0;
        run.phase = EXECUTING;
    } else {
        run.job++;
    }
    if (run.job == JOBS)
        return copy(ce, stage, DOWNLOADING) ? 1 : -1;
    return dispatch() ? 1 : -1;
}

int nv_gsp_tensor_step(struct nv_ce_queue *ce, struct nv_heap *video,
                       struct nv_region stage, uint8_t *data)
{
    int rc = advance(ce, video, stage, data);
    if (rc < 0 && run.phase != FAILED) {
        printk("[NV-GSP] tensor failed phase=%u job=%u\n", (unsigned)run.phase, run.job);
        run.phase = FAILED;
    }
    return rc;
}

uint64_t nv_gsp_tensor_rounds(void)
{
    return run.rounds;
}

int nv_gsp_tensor_close(void)
{
    if (run.phase != IDLE || (run.heap && !nv_free(run.heap, run.fixed)))
        return 0;
    run.heap = NULL;
    return 1;
}
