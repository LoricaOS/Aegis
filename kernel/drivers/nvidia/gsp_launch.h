#ifndef AEGIS_NV_GSP_LAUNCH_H
#define AEGIS_NV_GSP_LAUNCH_H

#include <stdint.h>

enum nv_gsp_program {
    NV_GSP_UADD,
    NV_GSP_FADD,
    NV_GSP_MATMUL,
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    NV_GSP_TILED,
    NV_GSP_TENSOR,
    NV_GSP_QUANT,
    NV_GSP_Q4_K,
    NV_GSP_Q6_K,
    NV_GSP_SWIGLU,
    NV_GSP_NORM,
    NV_GSP_RESIDUAL,
    NV_GSP_ATTENTION,
    NV_GSP_GQA,
    NV_GSP_Q8_0,
    NV_GSP_Q4_0,
    NV_GSP_BATCH,
    NV_GSP_BIAS,
    NV_GSP_GQA128,
    NV_GSP_ARGMAX,
    NV_GSP_SPLIT64,
    NV_GSP_SPLIT128,
    NV_GSP_MERGE,
    NV_GSP_TMMA,
    NV_GSP_PREPARE,
    NV_GSP_FLASH64,
    NV_GSP_FLASH128,
    NV_GSP_COMBINE,
    NV_GSP_PACK,
    NV_GSP_PANEL,
    NV_GSP_MHA64,
    NV_GSP_MHA128,
    NV_GSP_Q4GDN,
    NV_GSP_Q4ATTN,
    NV_GSP_Q4DOT,
    NV_GSP_Q8DOT,
    NV_GSP_Q4ACT,
    NV_GSP_BF16DOT,
#endif
    NV_GSP_PROGRAM_COUNT,
};

/* One or two pages of instructions followed by a zeroed prefetch page.
 * Install once before submitting grids. Keep the image immutable until
 * every grid using it retires. */
#define NV_GSP_PROGRAM_BYTES 8192u
#define NV_GSP_LARGE_PROGRAM_BYTES 12288u
static inline uint32_t nv_gsp_program_bytes(enum nv_gsp_program program)
{
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    if (program == NV_GSP_PANEL || program == NV_GSP_MHA64 || program == NV_GSP_MHA128 ||
        program == NV_GSP_Q4ACT)
        return NV_GSP_LARGE_PROGRAM_BYTES;
#else
    (void)program;
#endif
    return NV_GSP_PROGRAM_BYTES;
}
#define NV_PROMPT_ROWS 512u
#define NV_Q8DOT_TILES 64u
#define NV_Q4DOT_TILES 16u
#define NV_EXPERT_ROUTES 8u
#define NV_CHAIN_TOKENS 9u
#define NV_CHAIN_ROUTES (NV_EXPERT_ROUTES * NV_CHAIN_TOKENS)
#define NV_DOT_ROUTED 2u

/* The 256-wide hyperconnection up projection uses 960 rows per tile.
 * Other Q8 dot tiles span 60 units of 16 rows by 2048 weights. */
#define NV_Q8DOT_MAX_K 10240u
static inline uint32_t nv_q8dot_rows(uint64_t k)
{
    if (k == 256)
        return 960;
    if (!k || k > NV_Q8DOT_MAX_K || k % 2048)
        return 0;
    return 960 / (k / 2048);
}

/* Hyperconnection projections use 1 MiB BF16 tiles. The shader routes
 * exactly 2^19 elements per handle, with four whole rows per CTA. */
static inline uint32_t nv_bf16dot_rows(uint64_t k)
{
    return k == 8192 ? 64 : k == 256 ? 2048 : 0;
}

#define NV_Q4_WINDOW 9u
#ifdef CONFIG_NVIDIA_TENSOR_TEST
/* The GDN state is FP32, and the attention
 * KV pairs are FP16. The same extents govern staging and the launch. */
static inline int nv_gsp_q4_sizes(enum nv_gsp_program program, uint32_t m,
                                  uint32_t n, uint32_t k, uint32_t bytes[3])
{
    if (program == NV_GSP_Q4GDN && m == 32 && k == 128) {
        /* n encodes the number of fresh rows, accepted rows to replay,
         * and whether to commit only the replay. A plain step has n=1. */
        uint32_t fresh = n & 255, replay = (n >> 8) & 255;
        if (!fresh || fresh > NV_Q4_WINDOW || replay > NV_Q4_WINDOW || n >> 17)
            return 0;
        bytes[0] = (fresh + replay) * 4 * m * (3*k + 2);
        bytes[1] = 4 * m * k * k;
        bytes[2] = fresh * 4 * m * k + bytes[1];
    } else if (program == NV_GSP_Q4ATTN && m && m % 16 == 0 && m <= NV_Q4_WINDOW * 16 &&
               (n == 2 || n == 3) && k >= m / 16 && k <= 512) {
        /* Two KV heads per query. n=2 shares one causal prefix. With
         * indexed attention (n=3), preserve each query's reduction
         * order by concatenating the prefixes of lengths k-t+1..k. */
        uint32_t tokens = m / 16, rows = k;
        if (n == 3) {
            rows = tokens * k - tokens * (tokens - 1) / 2;
            if (tokens < 2 || rows > 1024)
                return 0;
        }
        bytes[0] = bytes[2] = 4 * m * 256;
        bytes[1] = rows * 2 * 2 * 256 * 2;
    } else {
        return 0;
    }
    return 1;
}
#endif
int nv_gsp_program_load(enum nv_gsp_program program, uint8_t *dst, uint32_t bytes);

/* One private, CPU-visible page per in-flight BLACKWELL_COMPUTE_B grid. */
struct nv_gsp_launch_page {
    uint32_t push[64];
    uint32_t qmd[128]; /* V05_00 occupies 384 bytes, padded to a 256-byte boundary */
    uint32_t pad[64];
    uint32_t cbuf[256];
    volatile uint64_t fence;
    uint8_t reserved[0x7f8];
};

/* Count is the number of 32-bit outputs and A elements. B has count
 * elements for addition. Row-major FP32 multiplication uses A[M,16],
 * B[16,16] and out[M,16] with count = M * 16. The caller maps a page,
 * the corresponding program image and disjoint buffers. Publish the
 * returned GPFIFO entry and keep all mappings live until fence == signal.
 * Failure leaves both outputs unchanged. */
int nv_gsp_launch_program(enum nv_gsp_program program, struct nv_gsp_launch_page *page,
                          uint64_t page_va, uint64_t code_va, uint64_t a, uint64_t b,
                          uint64_t out, uint32_t count, uint32_t signal, uint64_t *entry);

#ifdef CONFIG_NVIDIA_TENSOR_TEST
#define NV_GSP_SPLIT_MIN 256u
#define NV_GSP_SPLIT_GROUPS(k) (((k) + 63u) / 64u)
#define NV_GSP_SPLIT_BYTES(m, n, k) (4u * (m) * NV_GSP_SPLIT_GROUPS(k) * ((n) + 2u))
#define NV_GSP_FLASH_GROUPS(k, rows) (((k) + (rows) - 2u) / 512u + 1u)
#define NV_GSP_FLASH_BYTES(m, n, k, rows) \
    (4u * (rows) * (m) * NV_GSP_FLASH_GROUPS(k, rows) * ((n) + 2u))

/* Tensor extents in bytes for A[M,K], B[K,N], FP32 out[M,N]. TILED
 * takes FP32 inputs, TENSOR takes FP16. QUANT takes FP32 A and N rows
 * of ceil(K/32) packed Q4_0 blocks in B, one row per output column.
 * Q4_K and Q6_K take one FP32 row (M=1) and N packed weight rows,
 * each with K/256 complete blocks of 144 and 210 bytes respectively.
 * Q8_0 and Q4_0 also take M=1, with K/32 complete 34-byte and 18-byte
 * blocks per row, respectively.
 * Q8DOT and Q4DOT can project a run of contiguous weight tiles from
 * one shared packed row. Each down projection needs its own input.
 * With M=NV_DOT_ROUTED, B is a driver-built GPU address table.
 * Q4DOT and Q8DOT use M=NV_DOT_ROUTED+(tokens-1). Each entry contains the
 * low 40 bits of the address and a 24-bit activation byte offset.
 * N counts all rows, including both halves of a Q4 gate/up projection
 * or one to 64 tile-column pairs for Q8. A routed Q8 table is in
 * column-major order, with one to nine packed input rows.
 * Q4ACT takes parallel gate and up vectors and packs two Q8_K blocks
 * per 512-element expert.
 * SWIGLU (gate, up), NORM (input, scales), and RESIDUAL (input, delta)
 * take K=1 and N FP32 values per vector. M=1 except NORM, which can
 * process up to NV_PROMPT_ROWS rows sharing scales and epsilon from B[N]. BIAS adds
 * one row of 1152 or 2048 biases to M rows, preserving 64 or 128
 * rotations after each.
 * ATTENTION takes M heads, N components per head, K tokens including
 * this one. A holds FP32 Q, key, value and N interleaved cosine/sine
 * values. B holds K writable [rotated key,value] pairs of M*N floats
 * each. Only the last slot is modified. Output contains M*N floats.
 * GQA and GQA128 use the Qwen2.5 0.5B (M=14, N=64) and 1.5B (M=12,
 * N=128) layouts with two KV heads, up to 8192 tokens per sequence.
 * SPLIT64 and SPLIT128 use the same inputs but write one maximum,
 * denominator and N weighted sums per head per group of 64 tokens.
 * MERGE reads those partials in A and produces the usual M*N output.
 * B is an unused disjoint word for MERGE.
 * ARGMAX takes N=32000 or 151936, K=1. With M=128, A holds N logits
 * bracketed by UINT32_MAX and output holds 128 (index, score) pairs.
 * M=1 reduces those pairs to one pair. B is an unused disjoint word.
 * A nonfinite score or invalid guard yields an index of UINT32_MAX.
 * All dimensions are nonzero. Failure leaves caller storage unchanged. */
int nv_gsp_gemm_sizes(enum nv_gsp_program program, uint32_t m, uint32_t n,
                      uint32_t k, uint32_t bytes[3]);
int nv_gsp_launch_gemm(enum nv_gsp_program program, struct nv_gsp_launch_page *page,
                       uint64_t page_va, uint64_t code_va, uint64_t a, uint64_t b,
                       uint64_t out, uint32_t m, uint32_t n, uint32_t k,
                       uint32_t signal, uint64_t *entry);
/* In-place residual addition and RMSNorm for a single Qwen row.
 * The delta, scale, normalized result and writable input do not alias. */
int nv_gsp_launch_fused(struct nv_gsp_launch_page *page, uint64_t page_va, uint64_t code_va,
                        uint64_t a, uint64_t b, uint64_t out, uint32_t n, uint64_t delta,
                        uint32_t signal, uint64_t *entry);
/* TMMA uses 16x16 tiles with FP16 activations and scaled FP16 residuals.
 * PANEL uses 64x128 tiles with a single FP16 value per activation.
 * Use BATCH for fewer than eight rows
 * or for output widths that do not fill a tile. */
static inline int nv_gsp_tmma_tile(uint64_t a, uint32_t m, uint32_t n)
{
    return m >= 8 && m <= NV_PROMPT_ROWS && n && !(n & 15) && !(a & 15);
}

/* Batched Q4_0 Qwen tile. TMMA consumes the 8-byte aligned PACK
 * layout. PANEL reads expanded FP16 weights. BATCH reads the original rows. Output pitch is in FP32 elements. */
int nv_gsp_launch_batch(enum nv_gsp_program program, struct nv_gsp_launch_page *page,
                        uint64_t page_va, uint64_t code_va,
                        uint64_t a, uint64_t b, uint64_t out, uint32_t m, uint32_t n,
                        uint32_t k, uint32_t pitch, uint32_t signal, uint64_t *entry);
/* Causal Qwen prompt. M/N are query heads and width, K the first
 * visible token count. PREPARE appends keys/values at cache, the
 * first writable slot. FLASH and MHA read 16-byte aligned B from slot zero.
 * COMBINE reads partials from A. Only PREPARE takes a nonzero cache. */
int nv_gsp_launch_prompt(enum nv_gsp_program program, struct nv_gsp_launch_page *page,
                         uint64_t page_va, uint64_t code_va, uint64_t a, uint64_t b,
                         uint64_t out, uint32_t m, uint32_t n, uint32_t k, uint32_t rows,
                         uint64_t cache, uint32_t signal, uint64_t *entry);
#endif

/* Original boot probe for unsigned vector addition. */
int nv_gsp_launch(struct nv_gsp_launch_page *page, uint64_t page_va, uint64_t code_va,
                  uint64_t a, uint64_t b, uint64_t out, uint32_t count,
                  uint32_t signal, uint64_t *entry);

#endif
