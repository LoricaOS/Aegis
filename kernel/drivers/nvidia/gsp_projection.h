#ifndef AEGIS_NV_GSP_PROJECTION_H
#define AEGIS_NV_GSP_PROJECTION_H

#include "gsp_submit.h"
#include "gsp_launch.h"

/* One bounded matrix-vector operation. GPU virtual addresses and executable
 * code never appear in this interface. The worker reads kernel storage only. */
#define NV_PROJECTION_DIM    4096u
#define NV_PROJECTION_BYTES  (2u << 20)
#define NV_MODEL_BYTES       (1024u << 20)
#define NV_Q8_MODEL_BYTES    (2560u << 20)
/* The Q4_K expert pool borrows the decoder's two packed Q4_0 views.
 * A tile in this pool carries a slot index, never a truncated byte offset. */
#define NV_EXPERT_SLOTS 8192u
#define NV_EXPERT_BYTES (576u * 1024u)
#define NV_DOT_BATCH NV_Q8DOT_TILES
#define NV_CHAIN_INPUT (8u * 292u)
#define NV_CHAIN_HANDLES (3u * NV_CHAIN_ROUTES)
#define NV_GDN_LAYERS 40u
enum nv_projection_format {
    NV_PROJECTION_Q4, NV_PROJECTION_FP32, NV_PROJECTION_Q4_K, NV_PROJECTION_Q6_K,
    NV_PROJECTION_Q8, NV_PROJECTION_BF16, /* BF16 is store + dot group only */
};

/* Dense hybrid weights can extend beyond the original decoder arena. Q4_0 offsets
 * must also fit the compact and expanded views after the copy heap. */
static inline uint32_t nv_model_limit(uint32_t format)
{
    return format == NV_PROJECTION_Q8 || format == NV_PROJECTION_BF16 ?
           NV_Q8_MODEL_BYTES : NV_MODEL_BYTES;
}
enum nv_projection_op { NV_STREAM, NV_UPLOAD, NV_REUSE, NV_RELEASE, NV_STORE, NV_TOKEN, NV_Q4_ATTENTION,
                        NV_GDN_SEED, NV_GDN_ADVANCE, NV_GDN_DOWNLOAD, NV_DOT_GROUP, NV_EXPERT_CHAIN };

enum {
    NV_MODEL_TILES = 4096, NV_HIDDEN = 1024, NV_LAYERS = 16, NV_HEAD = 128,
    NV_CONTEXT = 2048, NV_LOGITS = 32000, NV_NORMS = 2 * NV_LAYERS + 1,
    NV_QWEN_DIM = 896, NV_QWEN_FF = 4864, NV_QWEN_LAYERS = 24, NV_QWEN_HEADS = 14,
    NV_BIG_DIM = 1536, NV_BIG_FF = 8960, NV_BIG_LAYERS = 28, NV_BIG_HEADS = 12,
    NV_QWEN_LOGITS = 151936, NV_QWEN_CONTEXT = 8192,
    /* Both Qwen variants have two KV heads. Size for the larger variant. */
    NV_BIG_KV = 2 * (NV_BIG_DIM / NV_BIG_HEADS), NV_BIG_QKV = NV_BIG_DIM + 2 * NV_BIG_KV,
    NV_BIG_NORMS = 2 * NV_BIG_LAYERS + 1,
};
struct weight_tile {
    uint32_t n, k, format, offset;
};

/* Kernel-only snapshot in layer order. The token worker has no dependency
 * on the submitting process or its address space after publication. */
struct nv_decoder {
    uint32_t dim, ff, heads, layers, context, count, position, qwen;
    uint32_t layer_tiles, prompt_rows, select; /* 529 supplies rows, 530 selects a token */
    struct weight_tile tiles[NV_MODEL_TILES];
    uint32_t norms[NV_BIG_NORMS * (NV_BIG_DIM + 1)];
    uint32_t bias[NV_BIG_LAYERS * NV_BIG_QKV];
};
_Static_assert(NV_NORMS * (NV_HIDDEN + 1) <= NV_BIG_NORMS * (NV_BIG_DIM + 1),
               "scale storage accommodates both decoder layouts");

struct nv_projection {
    uint32_t n, k, format;
    uint32_t expert_slot; /* Boolean. Interpret offset as an expert index. */
    uint32_t packed_input; /* Q8_K expert or Q8_0 output activation. */
    enum nv_projection_op op;
    union { uint32_t offset; uint32_t heads; }; /* Model offset or packed head count. */
    uint32_t layer, bank;
    uint32_t input[NV_PROJECTION_DIM], output[NV_PROJECTION_DIM];
    /* Token steps use resident tiles. Their embeddings and rotations
     * are staged before the first grid and dead by the score download. */
    union {
        uint8_t weights[NV_PROJECTION_BYTES];
        struct {
            uint32_t count, tokens, offsets[NV_CHAIN_HANDLES];
            uint8_t token_index[NV_CHAIN_ROUTES];
            uint8_t activations[NV_CHAIN_TOKENS * 8192 * 2]; /* largest BF16 window */
            uint32_t results[NV_CHAIN_ROUTES * 2048];
            const void *readback; /* Kernel copy source until slot release. */
        } group;
        struct {
            /* A verification can replay one accepted window before stepping the next. */
            uint8_t query[2 * NV_Q4_WINDOW * 32 * (3 * 128 + 2) * 4];
            /* Upload the old state before overwriting it with the result. */
            uint8_t state[32 * 128 * (128 + NV_Q4_WINDOW) * 4];
        };
        struct {
            uint32_t prompt[NV_PROMPT_ROWS * NV_BIG_DIM];
            uint32_t rotation[NV_PROMPT_ROWS * NV_HEAD];
        };
        uint32_t scores[NV_QWEN_LOGITS + 2];
    };
    struct nv_decoder decoder;
};

static inline uint32_t nv_projection_bytes(uint64_t n, uint64_t k, uint64_t format)
{
    if (!n || n > NV_PROJECTION_DIM || !k ||
        (k > NV_PROJECTION_DIM && k != NV_QWEN_FF && k != NV_BIG_FF &&
         !(format == NV_PROJECTION_Q8 && n == nv_q8dot_rows(k))) ||
        format > NV_PROJECTION_Q8 ||
        ((format == NV_PROJECTION_Q4 || format == NV_PROJECTION_Q8) && k % 32) ||
        ((format == NV_PROJECTION_Q4_K || format == NV_PROJECTION_Q6_K) && k % 256))
        return 0;
    uint64_t row = format == NV_PROJECTION_Q4 ? (k / 32) * 18 :
                   format == NV_PROJECTION_Q8 ? (k / 32) * 34 :
                   format == NV_PROJECTION_FP32 ? k * 4 :
                   (k / 256) * (format == NV_PROJECTION_Q4_K ? 144 : 210);
    uint64_t bytes = n * row;
    return bytes <= NV_PROJECTION_BYTES ? (uint32_t)bytes : 0;
}

/* Only fully packed BF16 tiles can be stored. They are never valid
 * decoder pieces or operands of the FP32-input projection operation. */
static inline uint32_t nv_store_bytes(uint64_t n, uint64_t k, uint64_t format)
{
    if (format == NV_PROJECTION_BF16)
        return n && n == nv_bf16dot_rows(k) ? 1u << 20 : 0;
    return nv_projection_bytes(n, k, format);
}

/* These exact shapes do not overlap. Use after nv_dot_window_bytes. */
static inline uint32_t nv_dot_format(uint64_t n, uint64_t k)
{
    return n == nv_bf16dot_rows(k) ? NV_PROJECTION_BF16 :
           n == nv_q8dot_rows(k) ? NV_PROJECTION_Q8 : NV_PROJECTION_Q4_K;
}

/* Q4_K gate/up and vocabulary tiles share one packed input. Down
 * projections receive a distinct Q8_K input for each selected expert. */
static inline uint32_t nv_dot_input_bytes(uint64_t n, uint64_t k, uint64_t count)
{
    if (!count || count > NV_DOT_BATCH)
        return 0;
    if (n == 512 && k == 2048 && count <= NV_Q4DOT_TILES)
        return 8 * 292;
    if (n == 2048 && k == 512 && count <= NV_EXPERT_ROUTES)
        return count * 2 * 292;
    if (n && n == nv_q8dot_rows(k))
        return k / 32 * 34;
    if (n && n == nv_bf16dot_rows(k))
        return k * 2;
    return 0;
}

/* A dense window applies the same handle list to each Q8_0 or BF16 column.
 * Both the table and the packed results have one entry per pair. */
static inline uint32_t nv_dot_window_bytes(uint64_t n, uint64_t k, uint64_t count, unsigned columns)
{
    if (!columns || columns > NV_CHAIN_TOKENS ||
        (columns != 1 && nv_dot_format(n, k) == NV_PROJECTION_Q4_K) ||
        count > NV_DOT_BATCH / columns)
        return 0;
    return nv_dot_input_bytes(n, k, count) * columns;
}

/* One row of eight Q8_K blocks per token. The compact list can omit
 * routes and even whole tokens when the CPU owns those projections. */
static inline uint32_t nv_chain_input_bytes(unsigned tokens, unsigned count,
                                             const uint8_t *index)
{
    if (!tokens || tokens > NV_CHAIN_TOKENS || !count || count > tokens * NV_EXPERT_ROUTES)
        return 0;
    if (tokens > 1) {
        uint8_t routes[NV_CHAIN_TOKENS] = {0};
        for (unsigned i = 0; i < count; ++i)
            if (index[i] >= tokens || ++routes[index[i]] > NV_EXPERT_ROUTES)
                return 0;
    }
    return tokens * NV_CHAIN_INPUT;
}

/* A successful acquire must be paired with release, even after errors. */
int nvidia_projection_acquire(struct nv_projection **out);
int nvidia_projection_submit(void);
void nvidia_projection_release(void);

/* Solely for the firmware worker. A failed submission poisons the channels. */
int nv_gsp_live_project(struct nv_projection *job);
int nv_gsp_project(struct nv_ce_queue *ce, struct nv_heap *video,
                   struct nv_region stage, uint8_t *data, struct nv_projection *job);
int nv_gsp_project_close(struct nv_heap *video, int failed);

#endif
