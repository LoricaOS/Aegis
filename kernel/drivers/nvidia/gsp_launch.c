/* GB205 compute launch. Method and bit assignments from NVIDIA clca6f.h,
 * clcec0.h and clcec0qmd.h. SM120 driver parameters follow tinygrad 0.15. */
#include "gsp_launch.h"
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
#include "gsp_math_code.h"
#endif
#ifdef CONFIG_NVIDIA_TENSOR_TEST
#include "gsp_gemm_code.h"
#endif
#include "gsp_vector.h"
#include <stddef.h>

#define LOCAL_WINDOW_HI  0x7293u
#define SHARED_WINDOW_HI 0x7294u

_Static_assert(sizeof(struct nv_gsp_launch_page) == 4096, "launch page");
_Static_assert(offsetof(struct nv_gsp_launch_page, qmd) == 0x100, "PCAS alignment");
_Static_assert(offsetof(struct nv_gsp_launch_page, cbuf) == 0x400, "constant buffer");
_Static_assert(offsetof(struct nv_gsp_launch_page, fence) == 0x800, "semaphore");
_Static_assert(sizeof(nv_vector_code) <= 4096, "program must fit before prefetch page");
_Static_assert(NV_VECTOR_CBUF_BYTES == 1024 && NV_VECTOR_ARGS_OFFSET == 0x380,
               "SM120 parameter layout");
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
_Static_assert(sizeof(nv_fadd_code) <= 4096 && sizeof(nv_matmul_code) <= 4096,
               "math program must fit before prefetch page");
_Static_assert(NV_MATH_THREADS == NV_VECTOR_THREADS && NV_MATH_CBUF_BYTES == NV_VECTOR_CBUF_BYTES &&
               NV_MATH_ARGS_OFFSET == NV_VECTOR_ARGS_OFFSET && NV_MATMUL_WIDTH == 16,
               "SM120 math launch ABI");
#endif
#ifdef CONFIG_NVIDIA_TENSOR_TEST
_Static_assert(sizeof(nv_tiled_code) <= 4096 && sizeof(nv_tensor_code) <= 4096 &&
               sizeof(nv_pack_code) <= 4096 && sizeof(nv_quant_code) <= 4096 && sizeof(nv_q4_k_code) <= 4096 &&
               sizeof(nv_q6_k_code) <= 4096, "GEMM instructions fit before prefetch page");
_Static_assert(sizeof(nv_swiglu_code) <= 4096 && sizeof(nv_norm_code) <= 4096 &&
               sizeof(nv_residual_code) <= 4096, "vector instructions fit before prefetch page");
_Static_assert(sizeof(nv_attention_code) <= 4096 && sizeof(nv_gqa_code) <= 4096 &&
               sizeof(nv_q8_0_code) <= 4096 && sizeof(nv_q4_0_code) <= 4096,
               "decoder instructions fit before prefetch page");
_Static_assert(NV_VECTOR_THREADS == 128, "four warps per K-quant, RMSNorm and attention CTA");
_Static_assert(sizeof(nv_batch_code) <= 4096 && sizeof(nv_bias_code) <= 4096 &&
               sizeof(nv_tmma_code) <= 4096,
               "prompt programs fit before prefetch page");
_Static_assert(sizeof(nv_gqa128_code) <= 4096 && sizeof(nv_argmax_code) <= 4096,
               "large-head attention and selection fit before prefetch page");
_Static_assert(sizeof(nv_split64_code) <= 4096 && sizeof(nv_split128_code) <= 4096 &&
               sizeof(nv_merge_code) <= 4096, "split attention fits before prefetch page");
_Static_assert(sizeof(nv_prepare_code) <= 4096 && sizeof(nv_flash64_code) <= 4096 &&
               sizeof(nv_flash128_code) <= 4096 && sizeof(nv_combine_code) <= 4096,
               "prompt attention fits before prefetch page");

_Static_assert(sizeof(nv_panel_code) <= 8192 && sizeof(nv_mha64_code) <= 8192 &&
               sizeof(nv_q4act_code) <= 8192 &&
               sizeof(nv_mha128_code) <= 8192, "large programs fit before prefetch page");

static int split_attention(enum nv_gsp_program program)
{
    return program == NV_GSP_SPLIT64 || program == NV_GSP_SPLIT128;
}
#endif

static const struct {
    const uint32_t *code;
    uint32_t bytes, registers;
} programs[] = {
    [NV_GSP_UADD]   = {nv_vector_code, sizeof(nv_vector_code), NV_VECTOR_REGISTERS},
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    [NV_GSP_FADD]   = {nv_fadd_code, sizeof(nv_fadd_code), NV_FADD_REGISTERS},
    [NV_GSP_MATMUL] = {nv_matmul_code, sizeof(nv_matmul_code), NV_MATMUL_REGISTERS},
#endif
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    [NV_GSP_TILED]  = {nv_tiled_code, sizeof(nv_tiled_code), NV_TILED_REGISTERS},
    [NV_GSP_TENSOR] = {nv_tensor_code, sizeof(nv_tensor_code), NV_TENSOR_REGISTERS},
    [NV_GSP_QUANT]  = {nv_quant_code, sizeof(nv_quant_code), NV_QUANT_REGISTERS},
    [NV_GSP_Q4_K]   = {nv_q4_k_code, sizeof(nv_q4_k_code), NV_Q4_K_REGISTERS},
    [NV_GSP_Q6_K]   = {nv_q6_k_code, sizeof(nv_q6_k_code), NV_Q6_K_REGISTERS},
    [NV_GSP_SWIGLU] = {nv_swiglu_code, sizeof(nv_swiglu_code), NV_SWIGLU_REGISTERS},
    [NV_GSP_NORM]   = {nv_norm_code, sizeof(nv_norm_code), NV_NORM_REGISTERS},
    [NV_GSP_RESIDUAL] = {nv_residual_code, sizeof(nv_residual_code), NV_RESIDUAL_REGISTERS},
    [NV_GSP_ATTENTION] = {nv_attention_code, sizeof(nv_attention_code), NV_ATTENTION_REGISTERS},
    [NV_GSP_GQA] = {nv_gqa_code, sizeof(nv_gqa_code), NV_GQA_REGISTERS},
    [NV_GSP_Q8_0] = {nv_q8_0_code, sizeof(nv_q8_0_code), NV_Q8_0_REGISTERS},
    [NV_GSP_Q4_0] = {nv_q4_0_code, sizeof(nv_q4_0_code), NV_Q4_0_REGISTERS},
    [NV_GSP_BATCH] = {nv_batch_code, sizeof(nv_batch_code), NV_BATCH_REGISTERS},
    [NV_GSP_BIAS] = {nv_bias_code, sizeof(nv_bias_code), NV_BIAS_REGISTERS},
    [NV_GSP_GQA128] = {nv_gqa128_code, sizeof(nv_gqa128_code), NV_GQA128_REGISTERS},
    [NV_GSP_ARGMAX] = {nv_argmax_code, sizeof(nv_argmax_code), NV_ARGMAX_REGISTERS},
    [NV_GSP_SPLIT64] = {nv_split64_code, sizeof(nv_split64_code), NV_SPLIT64_REGISTERS},
    [NV_GSP_SPLIT128] = {nv_split128_code, sizeof(nv_split128_code), NV_SPLIT128_REGISTERS},
    [NV_GSP_MERGE] = {nv_merge_code, sizeof(nv_merge_code), NV_MERGE_REGISTERS},
    [NV_GSP_TMMA] = {nv_tmma_code, sizeof(nv_tmma_code), NV_TMMA_REGISTERS},
    [NV_GSP_PREPARE] = {nv_prepare_code, sizeof(nv_prepare_code), NV_PREPARE_REGISTERS},
    [NV_GSP_FLASH64] = {nv_flash64_code, sizeof(nv_flash64_code), NV_FLASH64_REGISTERS},
    [NV_GSP_FLASH128] = {nv_flash128_code, sizeof(nv_flash128_code), NV_FLASH128_REGISTERS},
    [NV_GSP_PACK] = {nv_pack_code, sizeof(nv_pack_code), NV_PACK_REGISTERS},
    [NV_GSP_PANEL] = {nv_panel_code, sizeof(nv_panel_code), NV_PANEL_REGISTERS},
    [NV_GSP_Q8DOT] = {nv_q8dot_code, sizeof(nv_q8dot_code), NV_Q8DOT_REGISTERS},
    [NV_GSP_BF16DOT] = {nv_bf16dot_code, sizeof(nv_bf16dot_code), NV_BF16DOT_REGISTERS},
    [NV_GSP_Q4DOT] = {nv_q4dot_code, sizeof(nv_q4dot_code), NV_Q4DOT_REGISTERS},
    [NV_GSP_Q4ACT] = {nv_q4act_code, sizeof(nv_q4act_code), NV_Q4ACT_REGISTERS},
    [NV_GSP_Q4GDN] = {nv_q4gdn_code, sizeof(nv_q4gdn_code), NV_Q4GDN_REGISTERS},
    [NV_GSP_Q4ATTN] = {nv_q4attn_code, sizeof(nv_q4attn_code), NV_Q4ATTN_REGISTERS},
    [NV_GSP_MHA64] = {nv_mha64_code, sizeof(nv_mha64_code), NV_MHA64_REGISTERS},
    [NV_GSP_MHA128] = {nv_mha128_code, sizeof(nv_mha128_code), NV_MHA128_REGISTERS},
    [NV_GSP_COMBINE] = {nv_combine_code, sizeof(nv_combine_code), NV_COMBINE_REGISTERS},
#endif
};
#define PROGRAM_COUNT (sizeof(programs) / sizeof(programs[0]))

int nv_gsp_program_load(enum nv_gsp_program program, uint8_t *dst, uint32_t bytes)
{
    if (!dst || bytes < nv_gsp_program_bytes(program) || (unsigned)program >= PROGRAM_COUNT)
        return 0;
    uint32_t size = programs[program].bytes;
    __builtin_memcpy(dst, programs[program].code, size);
    __builtin_memset(dst + size, 0, nv_gsp_program_bytes(program) - size);
    return 1;
}

static int valid_layout(enum nv_gsp_program program, uint64_t page, uint64_t code, uint64_t a, uint64_t b, uint64_t out,
                        uint64_t a_bytes, uint64_t b_bytes, uint64_t out_bytes,
                        uint64_t cache, uint64_t cache_bytes)
{
    const uint64_t start[] = { page, code, a, b, out, cache };
    const uint64_t size[] = { 4096, nv_gsp_program_bytes(program), a_bytes, b_bytes, out_bytes, cache_bytes };
    if (((page | code) & 4095) || (out & 3))
        return 0;
    for (unsigned i = 0; i < (cache_bytes ? 6u : 5u); i++) {
        if (!start[i] || start[i] > (1ull << 40) - size[i])
            return 0;
        for (unsigned j = 0; j < i; j++)
            if (start[i] < start[j] + size[j] && start[j] < start[i] + size[i])
                return 0;
    }
    return 1;
}

/* CA6F incrementing method packet on subchannel 1. */
static uint32_t method(unsigned offset, unsigned words)
{
    return 0x20002000u | (words << 16) | (offset >> 2);
}

static int launch(enum nv_gsp_program program, struct nv_gsp_launch_page *page,
                  uint64_t page_va, uint64_t code_va, uint64_t a, uint64_t b,
                  uint64_t out, uint32_t m, uint32_t n, uint32_t k, uint32_t blocks,
                  uint32_t signal, uint64_t *entry)
{
    if (!page || !entry || !signal || (((uintptr_t)page | (uintptr_t)entry) & 7) ||
        (uintptr_t)entry - (uintptr_t)page < sizeof(*page))
        return 0;

    __builtin_memset(page, 0, sizeof(*page));
    uint64_t desc = page_va + offsetof(struct nv_gsp_launch_page, qmd);
    uint64_t cbuf = page_va + offsetof(struct nv_gsp_launch_page, cbuf);
    uint64_t fence = page_va + offsetof(struct nv_gsp_launch_page, fence);

    /* Generic pointer windows are outside the channel's 40-bit data range.
     * The leaf program has no local-memory accesses or register spills. */
    page->cbuf[189] = SHARED_WINDOW_HI;
    page->cbuf[191] = LOCAL_WINDOW_HI;
    page->cbuf[223] = 0xfffdc0; /* initial stack pointer */
    uint32_t *args = page->cbuf + NV_VECTOR_ARGS_OFFSET / 4;
    __builtin_memcpy(args, &a, 8);
    __builtin_memcpy(args + 2, &b, 8);
    __builtin_memcpy(args + 4, &out, 8);
    args[6] = m;
    args[7] = n;
    args[8] = k;

    uint32_t *q = page->qmd;
    q[4] = (0x3fu << 16) | (2u << 23); /* group 63, GRID_CTA */
    q[9] = 1u | (2u << 1) | (1u << 3); /* release 0, two words, FE_SYSMEMBAR */
    /* GB205 reports RM SM version 0x0a04 for the CUDA sm_120 target.
     * QMD takes packed SASS 0xa4. No API call limit, sampler via header,
     * QMD 5.0, invalidate texture, shader data, instruction and constant caches. */
    q[14] = 0xa4u | (1u << 8) | (1u << 9) | (5u << 20) | (0x3fu << 24);
    q[15] = (uint32_t)fence;
    q[16] = fence >> 32;
    q[17] = signal;
    q[19] = 1u << 16; /* CWD_MEMBAR_TYPE_L1_SYSMEMBAR */
    q[32] = (uint32_t)(code_va >> 4);
    /* PROGRAM_PREFETCH_SIZE counts full 256-byte units. */
    q[33] = (code_va >> 36) | ((programs[program].bytes >> 8) << 21);
    q[34] = NV_VECTOR_THREADS | (1u << 16); /* thread dimensions X, Y */
    q[35] = 1u | (programs[program].registers << 8) | (1u << 17); /* Z, registers, barriers */
    /* 1 KiB per CTA, minimum/maximum/target SM shared partition 32/100/32 KiB. */
    q[36] = 8u | (9u << 11) | (26u << 17) | (9u << 23);
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    if (program == NV_GSP_TILED || program == NV_GSP_Q4ATTN)
        q[36] += 2048 / 128; /* tiled inputs */
    if (program == NV_GSP_TMMA)
        q[36] += 4096 / 128;
    if (program == NV_GSP_PANEL)
        q[36] += 18432 / 128;
    if (program == NV_GSP_MHA64 || program == NV_GSP_MHA128)
        q[36] += (program == NV_GSP_MHA64 ? 4096 : 8192) / 128;
    if (program == NV_GSP_NORM || program == NV_GSP_ARGMAX || program == NV_GSP_Q4ACT)
        q[36] += 1024 / 128; /* four 8-byte warp results after the reserved area */
#endif
    q[39] = blocks;
    q[40] = q[41] = 1; /* grid height and depth */
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    if (program == NV_GSP_Q8DOT) {
        /* Run the same 16 weight rows across adjacent columns while
         * they are hot. The checked tiles divide evenly by column. */
        if (m > NV_DOT_ROUTED) {
            q[39] = m - NV_DOT_ROUTED + 1;
            q[40] = blocks / q[39];
        }
        args[9] = q[40]; /* column stride in CTAs */
    }
    if (program == NV_GSP_BIAS)
        q[40] = m;
    if (program == NV_GSP_BATCH)
        q[40] = (m + 3) / 4; /* each warp handles four prompt rows */
    if (program == NV_GSP_TMMA)
        q[40] = (m + 15) / 16;
    if (program == NV_GSP_PANEL)
        q[40] = (n + 127) / 128; /* X walks prompts sharing the same weights */
    if (split_attention(program))
        q[40] = NV_GSP_SPLIT_GROUPS(k);
#endif
    q[42] = (uint32_t)(cbuf >> 6);
    q[43] = (cbuf >> 38) | ((NV_VECTOR_CBUF_BYTES >> 4) << 19);
    q[58] = 1u | (1u << 3); /* constant buffer 0 valid, invalidate */
    q[59] = code_va >> 8; /* prefetch address */

    const uint32_t push[] = {
        method(0x000, 1), 0xcec0,                /* SET_OBJECT */
        method(0x7b0, 2), LOCAL_WINDOW_HI, 0,     /* SET_SHADER_LOCAL_MEMORY_WINDOW */
        method(0x2a0, 2), SHARED_WINDOW_HI, 0,    /* SET_SHADER_SHARED_MEMORY_WINDOW */
        method(0x2b4, 1), (uint32_t)(desc >> 8), /* SEND_PCAS_A */
        method(0x2c0, 1), 9,                     /* SEND_SIGNALING_PCAS2_B PREFETCH_SCHEDULE */
    };
    _Static_assert(sizeof(push) <= sizeof(page->push), "compute pushbuffer");
    __builtin_memcpy(page->push, push, sizeof(push));
    *entry = page_va | (1ull << 41) | ((uint64_t)(sizeof(push) / 4) << 42);
    return 1;
}

int nv_gsp_launch_program(enum nv_gsp_program program, struct nv_gsp_launch_page *page,
                          uint64_t page_va, uint64_t code_va, uint64_t a, uint64_t b,
                          uint64_t out, uint32_t count, uint32_t signal, uint64_t *entry)
{
    if ((unsigned)program >= PROGRAM_COUNT || program > NV_GSP_MATMUL || !count ||
        ((a | b) & 3))
        return 0;
    uint64_t bytes = 4ull * count, rhs = bytes;
#ifdef CONFIG_NVIDIA_COMPUTE_LIVE
    if (program == NV_GSP_MATMUL) {
        if (count % NV_MATMUL_WIDTH)
            return 0;
        rhs = 4 * NV_MATMUL_WIDTH * NV_MATMUL_WIDTH;
    }
#endif
    if (!valid_layout(program, page_va, code_va, a, b, out, bytes, rhs, bytes, 0, 0))
        return 0;
    return launch(program, page, page_va, code_va, a, b, out, count, 0, 0,
                  1 + (count - 1) / NV_VECTOR_THREADS, signal, entry);
}

#ifdef CONFIG_NVIDIA_TENSOR_TEST
int nv_gsp_gemm_sizes(enum nv_gsp_program program, uint32_t m, uint32_t n,
                      uint32_t k, uint32_t bytes[3])
{
    if (!bytes || !m || !n || !k)
        return 0;
    /* Compute element or block counts first. Multiplying by the stride
     * before the range check could wrap even a 64-bit intermediate. */
    uint32_t lhs = 4, rhs = 4, pitch = k;
    switch (program) {
    case NV_GSP_Q4ACT:
        if (m != 1 || n % 512 || n > NV_CHAIN_ROUTES * 512 || k != 512)
            return 0;
        bytes[0] = bytes[1] = n * 4;
        bytes[2] = (n / 256) * 292;
        return 1;
    case NV_GSP_BF16DOT:
    case NV_GSP_Q8DOT: {
        int bf16 = program == NV_GSP_BF16DOT;
        uint32_t rows = bf16 ? nv_bf16dot_rows(k) : nv_q8dot_rows(k);
        if (!rows || n % rows || n > NV_Q8DOT_TILES * rows)
            return 0;
        bytes[0] = bf16 ? k * 2 : k / 32 * 34;
        if (m == 1) {
            bytes[1] = n * bytes[0];
        } else {
            unsigned columns = m - NV_DOT_ROUTED + 1;
            if (columns > NV_CHAIN_TOKENS || n < 2 * rows || (n/rows) % columns)
                return 0;
            bytes[0] *= columns;
            bytes[1] = (n / rows) * sizeof(uint64_t);
        }
        bytes[2] = n * 4;
        return 1;
    }
    case NV_GSP_Q4DOT:
        if (m >= NV_DOT_ROUTED && m < NV_DOT_ROUTED + NV_CHAIN_TOKENS) {
            unsigned tokens = m - NV_DOT_ROUTED + 1;
            if (k == 2048 && !(n % 1024) && n <= tokens * NV_EXPERT_ROUTES * 1024) {
                bytes[0] = tokens * 8 * 292;
                bytes[1] = (n / 512) * sizeof(uint64_t);
            } else if (k == 512 && !(n % 2048) && n <= tokens * NV_EXPERT_ROUTES * 2048) {
                bytes[0] = (n / 2048) * 2 * 292;
                bytes[1] = (n / 2048) * sizeof(uint64_t);
            } else {
                return 0;
            }
            bytes[2] = n * 4;
            return 1;
        }
        if (m != 1 || !((n % 512 == 0 && n <= NV_Q4DOT_TILES * 512 && k == 2048) ||
                        (n == 2048 && k == 512)))
            return 0;
        bytes[0] = k / 256 * 292;
        bytes[1] = n * (k / 256) * 144;
        bytes[2] = n * 4;
        return 1;
    case NV_GSP_Q4GDN:
    case NV_GSP_Q4ATTN:
        return nv_gsp_q4_sizes(program, m, n, k, bytes);
    case NV_GSP_PACK:
        /* Four warps per CTA. One 288-byte tile per warp, with one
         * 32-element Q4 block from each of 16 output rows. */
        if (m != 1 || (n & 15) || (k != 896 && k != 1536 && k != 4864 && k != 8960) ||
            n > (2u << 20) / (k / 32 * 18))
            return 0;
        bytes[0] = n * (k / 32) * 18;
        bytes[1] = bytes[0]; /* same-size compact Q4 view */
        bytes[2] = 2 * n * k; /* FP16 panels */
        return 1;
    case NV_GSP_TILED:
        break;
    case NV_GSP_TENSOR:
        lhs = rhs = 2;
        break;
    case NV_GSP_QUANT:
        rhs = 18;
        pitch = 1 + (k - 1) / 32;
        break;
    case NV_GSP_Q8_0:
    case NV_GSP_Q4_0:
        if (m != 1 || k % 32)
            return 0;
        rhs = program == NV_GSP_Q8_0 ? 34 : 18;
        pitch = k / 32;
        break;
    case NV_GSP_Q4_K:
    case NV_GSP_Q6_K:
        if (m != 1 || k % 256)
            return 0;
        rhs = program == NV_GSP_Q4_K ? 144 : 210;
        pitch = k / 256;
        break;
    case NV_GSP_SWIGLU:
    case NV_GSP_NORM:
    case NV_GSP_RESIDUAL:
        if (m > (program == NV_GSP_NORM ? NV_PROMPT_ROWS : 1u) || k != 1 ||
            n > UINT32_MAX / 4 - (program == NV_GSP_NORM) || n > UINT32_MAX / 4 / m)
            return 0;
        bytes[0] = bytes[2] = m * n * 4;
        bytes[1] = (n + (program == NV_GSP_NORM)) * 4;
        return 1;
    case NV_GSP_BIAS:
        if (m > NV_PROMPT_ROWS || (n != 1152 && n != 2048) || k != 1)
            return 0;
        bytes[0] = m * n * 4;
        bytes[1] = n * 4;
        bytes[2] = (m * n + (m - 1) * (n == 1152 ? 64 : 128)) * 4;
        return 1;
    case NV_GSP_ATTENTION:
        if ((n & 1) || n > 128 || m > 1024 / n || k > 2048)
            return 0;
        bytes[0] = 4 * (3 * m * n + n);
        bytes[1] = 8 * m * n * k;
        bytes[2] = 4 * m * n;
        return 1;
    case NV_GSP_GQA:
    case NV_GSP_GQA128:
    case NV_GSP_SPLIT64:
    case NV_GSP_SPLIT128:
    case NV_GSP_MERGE:
        if (k > 8192 || !((m == 14 && n == 64) || (m == 12 && n == 128)) ||
            ((split_attention(program) || program == NV_GSP_MERGE) && k < NV_GSP_SPLIT_MIN))
            return 0;
        if (program == NV_GSP_MERGE) {
            bytes[0] = NV_GSP_SPLIT_BYTES(m, n, k);
            bytes[1] = 4;
            bytes[2] = 4 * m * n;
            return 1;
        }
        if ((program == NV_GSP_GQA || program == NV_GSP_SPLIT64) != (n == 64))
            return 0;
        bytes[0] = 4 * (m + 5) * n; /* query, two K heads, two V heads, phases */
        bytes[1] = 4 * 4 * n * k;
        bytes[2] = split_attention(program) ? NV_GSP_SPLIT_BYTES(m, n, k) : 4 * m * n;
        return 1;
    case NV_GSP_ARGMAX:
        if ((m != 128 && m != 1) || (n != 32000 && n != 151936) || k != 1)
            return 0;
        bytes[0] = m == 128 ? (n + 2) * 4 : 128 * 8;
        bytes[1] = 4;
        bytes[2] = m * 8;
        return 1;
    default:
        return 0;
    }
    if ((uint64_t)m * k > UINT32_MAX / lhs || (uint64_t)n * pitch > UINT32_MAX / rhs ||
        (uint64_t)m * n > UINT32_MAX / 4)
        return 0;
    bytes[0] = m * k * lhs;
    bytes[1] = n * pitch * rhs;
    bytes[2] = m * n * 4;
    return 1;
}

int nv_gsp_launch_gemm(enum nv_gsp_program program, struct nv_gsp_launch_page *page,
                       uint64_t page_va, uint64_t code_va, uint64_t a, uint64_t b,
                       uint64_t out, uint32_t m, uint32_t n, uint32_t k,
                       uint32_t signal, uint64_t *entry)
{
    uint32_t bytes[3];
    if (!nv_gsp_gemm_sizes(program, m, n, k, bytes) ||
        (program == NV_GSP_PACK && ((out & 15) || (b & 7))) ||
        (program == NV_GSP_Q4ATTN && ((a & 15) || ((b | out) & 7))) ||
        (program == NV_GSP_Q4ACT && ((a | b) & 7)) || /* paired FP32 loads */
        ((program == NV_GSP_Q4DOT || program == NV_GSP_Q8DOT || program == NV_GSP_BF16DOT) &&
         m >= NV_DOT_ROUTED && (b & 7)) ||
        (a & (program == NV_GSP_TENSOR ? 1u : 3u)) ||
        (b & (program == NV_GSP_TENSOR || program == NV_GSP_QUANT ||
              program == NV_GSP_Q8_0 || program == NV_GSP_Q4_0 ||
              program == NV_GSP_Q4_K || program == NV_GSP_Q6_K ? 1u : 3u)) ||
        !valid_layout(program, page_va, code_va, a, b, out, bytes[0], bytes[1], bytes[2], 0, 0))
        return 0;
    /* The checked FP32 output extent bounds both grid products by M*N. */
    uint32_t blocks;
    if (program == NV_GSP_Q4DOT || program == NV_GSP_Q8DOT)
        blocks = n / 16;
    else if (program == NV_GSP_BF16DOT)
        blocks = n / 4;
    else if (program == NV_GSP_Q4ACT)
        blocks = n / 256; /* one block per Q8_K activation */
    else if (program == NV_GSP_Q4GDN)
        blocks = m * 32; /* four state columns per block */
    else if (program == NV_GSP_Q4ATTN)
        blocks = m;
    else if (program == NV_GSP_PACK)
        blocks = (n / 16) * (k / 128);
    else if (program == NV_GSP_Q8_0)
        blocks = 1 + (n - 1) / 8; /* one half warp per Q8 row */
    else if (program == NV_GSP_Q4_K || program == NV_GSP_Q6_K || program == NV_GSP_Q4_0)
        blocks = 1 + (n - 1) / 4; /* one warp per weight row */
    else if (program == NV_GSP_ATTENTION || program == NV_GSP_GQA || program == NV_GSP_GQA128 ||
             split_attention(program) || program == NV_GSP_MERGE)
        blocks = 1 + (m - 1) / 4; /* one warp per head */
    else if (program == NV_GSP_NORM || program == NV_GSP_ARGMAX)
        blocks = m; /* one independent reduction per row */
    else if (program == NV_GSP_BIAS)
        blocks = n / NV_VECTOR_THREADS;
    else if (program == NV_GSP_QUANT || program == NV_GSP_SWIGLU || program == NV_GSP_RESIDUAL)
        blocks = 1 + (m * n - 1) / NV_VECTOR_THREADS;
    else {
        uint32_t height = program == NV_GSP_TENSOR ? 32 : 16;
        blocks = (1 + (m - 1) / height) * (1 + (n - 1) / 16);
    }
    return launch(program, page, page_va, code_va, a, b, out, m, n, k, blocks, signal, entry);
}

int nv_gsp_launch_fused(struct nv_gsp_launch_page *page, uint64_t page_va, uint64_t code_va,
                        uint64_t a, uint64_t b, uint64_t out, uint32_t n, uint64_t delta,
                        uint32_t signal, uint64_t *entry)
{
    if ((n != 896 && n != 1536) || ((a | out) & 15) || ((b | delta) & 3) ||
        !valid_layout(NV_GSP_NORM, page_va, code_va, a, b, out, 4*n, 4*(n+1), 4*n, delta, 4*n) ||
        !launch(NV_GSP_NORM, page, page_va, code_va, a, b, out, 1, n, 1, 1, signal, entry))
        return 0;
    uint32_t *args = page->cbuf + NV_VECTOR_ARGS_OFFSET / 4;
    __builtin_memcpy(args + 10, &delta, 8);
    return 1;
}

int nv_gsp_launch_batch(enum nv_gsp_program program, struct nv_gsp_launch_page *page,
                        uint64_t page_va, uint64_t code_va,
                        uint64_t a, uint64_t b, uint64_t out, uint32_t m, uint32_t n,
                        uint32_t k, uint32_t pitch, uint32_t signal, uint64_t *entry)
{
    /* QKV components and split feed-forward tiles share the stride of the
     * full destination matrix. Include the gaps in the overlap check. */
    int dense = program == NV_GSP_PANEL;
    if ((program != NV_GSP_BATCH && program != NV_GSP_TMMA && !dense) ||
        (program != NV_GSP_BATCH && ((b & (dense ? 15 : 7)) || !nv_gsp_tmma_tile(a, m, n))) ||
        !m || m > NV_PROMPT_ROWS || !n || n > pitch || (a & 3) || (b & 1) ||
        !((k == 896 && (pitch == 896 || pitch == 1152 || pitch == 4864)) ||
          (k == 1536 && (pitch == 1536 || pitch == 2048 || pitch == 8960)) ||
          (k == 4864 && pitch == 896) || (k == 8960 && pitch == 1536)) ||
        !valid_layout(program, page_va, code_va, a, b, out, (dense ? 2 : 4)*m*k,
                      dense ? 2*n*k : n*(k/32)*18, 4*((m-1)*pitch+n), 0, 0) ||
        !launch(program, page, page_va, code_va, a, b, out, m, n, k,
                dense ? (m+63)/64 : program == NV_GSP_TMMA ? n/16 : (n+3)/4, signal, entry))
        return 0;
    page->cbuf[NV_VECTOR_ARGS_OFFSET/4 + 9] = pitch;
    return 1;
}

int nv_gsp_launch_prompt(enum nv_gsp_program program, struct nv_gsp_launch_page *page,
                         uint64_t page_va, uint64_t code_va, uint64_t a, uint64_t b,
                         uint64_t out, uint32_t m, uint32_t n, uint32_t k, uint32_t rows,
                         uint64_t cache, uint32_t signal, uint64_t *entry)
{
    if (!rows || rows > NV_PROMPT_ROWS || !k || k > 8193 - rows || ((a | b | cache) & 3) ||
        !((m == 14 && n == 64) || (m == 12 && n == 128)) ||
        ((program == NV_GSP_PREPARE) != !!cache))
        return 0;
    uint32_t x = (m + 3)/4, y = 1, z = rows;
    uint32_t lhs, rhs, output, append = 0;
    uint32_t pitched = rows * (m + 5) * n * 4;
    uint32_t partial = NV_GSP_FLASH_BYTES(m, n, k, rows);
    switch (program) {
    case NV_GSP_PREPARE:
        /* One CTA processes up to 128 component pairs. C contains
         * the phase pairs at the end of every strided QKV row. */
        x = ((m + 4)*n + 255)/256;
        y = rows;
        z = 1;
        rhs = (m + 4)*n*4;
        lhs = rows*rhs;
        output = pitched;
        append = rows*16*n;
        break;
    case NV_GSP_FLASH64:
    case NV_GSP_FLASH128:
    case NV_GSP_MHA64:
    case NV_GSP_MHA128:
        if ((b & 15) || ((program == NV_GSP_FLASH64 || program == NV_GSP_MHA64) != (n == 64)))
            return 0;
        if (program == NV_GSP_MHA64 || program == NV_GSP_MHA128) {
            if (a & 15)
                return 0;
            x = m;
            z = (rows + 31) / 32;
        } else {
            x = n / 64;
            z = (rows + 1) / 2;
        }
        y = NV_GSP_FLASH_GROUPS(k, rows);
        lhs = pitched;
        rhs = (k + rows - 1)*16*n;
        output = partial;
        break;
    case NV_GSP_COMBINE:
        lhs = partial;
        rhs = 4;
        output = rows*m*n*4;
        break;
    default:
        return 0;
    }
    if (!valid_layout(program, page_va, code_va, a, b, out, lhs, rhs, output, cache, append) ||
        !launch(program, page, page_va, code_va, a, b, out, m, n, k, x, signal, entry))
        return 0;
    page->qmd[40] = y;
    page->qmd[41] = z;
    uint32_t *args = page->cbuf + NV_VECTOR_ARGS_OFFSET / 4;
    args[9] = rows;
    __builtin_memcpy(args + 10, &cache, sizeof(cache));
    return 1;
}
#endif

int nv_gsp_launch(struct nv_gsp_launch_page *page, uint64_t page_va, uint64_t code_va,
                  uint64_t a, uint64_t b, uint64_t out, uint32_t count,
                  uint32_t signal, uint64_t *entry)
{
    return nv_gsp_launch_program(NV_GSP_UADD, page, page_va, code_va, a, b, out, count, signal, entry);
}
