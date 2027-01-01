#!/usr/bin/env python3
"""Decode a CA6F entry and Blackwell V05_00 QMD without a GPU."""
from c_source import ROOT, run_host_c

HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "gsp_launch.h"
#include "gsp_math_code.h"
#include "gsp_vector.h"
#ifdef CONFIG_NVIDIA_TENSOR_TEST
#include "gsp_gemm_code.h"
#endif

/* Exercise upper address fields, including CBUF0's split at bit 38. */
static const uint64_t page_va = 0xd89abc0000, code = 0x95789ab000;
static const uint64_t a = 0x1423456000, b = 0x2600457004, out = 0x3f20148010;
static struct nv_gsp_launch_page page;

/* NVIDIA clcec0qmd.h uses inclusive msb:lsb offsets from the QMD base. */
static uint64_t field(unsigned msb, unsigned lsb)
{
    uint64_t value = 0;
    assert(msb >= lsb && msb - lsb < 64 && msb < 0x180 * 8);
    for (unsigned bit = lsb; bit <= msb; bit++)
        value |= (uint64_t)((page.qmd[bit / 32] >> (bit % 32)) & 1) << (bit - lsb);
    return value;
}

static void check_image(enum nv_gsp_program program, const uint32_t *src, uint32_t bytes)
{
    uint8_t image[NV_GSP_LARGE_PROGRAM_BYTES+2];
    unsigned span = nv_gsp_program_bytes(program);
    memset(image, 0xa5, sizeof(image));
    assert(span == (bytes > 4096 ? 12288 : 8192));
    assert(!nv_gsp_program_load(program, image + 1, span - 1));
    for (unsigned i = 0; i < sizeof(image); i++) assert(image[i] == 0xa5);
    assert(nv_gsp_program_load(program, image + 1, span));
    assert(!memcmp(image + 1, src, bytes));
    for (unsigned i = bytes; i < span; i++)
        assert(image[i + 1] == 0);
    assert(image[0] == 0xa5 && image[span+1] == 0xa5);
}

static void check(enum nv_gsp_program program, uint32_t n, uint32_t blocks,
                  uint32_t bytes, uint32_t registers)
{
    uint64_t entry = 0;
    uint32_t signal = 0xf1223311;
    memset(&page, 0xa5, sizeof(page));
    assert(nv_gsp_launch_program(program, &page, page_va, code, a, b, out, n, signal, &entry));
    if (program == NV_GSP_UADD) {
        struct nv_gsp_launch_page boot;
        uint64_t boot_entry;
        assert(nv_gsp_launch(&boot, page_va, code, a, b, out, n, signal, &boot_entry));
        assert(!memcmp(&page, &boot, sizeof(boot)) && entry == boot_entry);
    }
    assert((entry & 0xffffffffffull) == page_va && (entry >> 40) == (12 * 4 + 2));
    const uint32_t expected[64] = {
        0x20012000, 0xcec0,
        0x200221ec, 0x7293, 0,
        0x200220a8, 0x7294, 0,
        0x200120ad, 0xd89abc01,
        0x200120b0, 9,
    };
    assert(!memcmp(page.push, expected, sizeof(expected)));
    assert(field(149,144) == 63 && field(153,151) == 2);
    assert(field(288,288) && field(290,289) == 2 && field(291,291));
    assert(field(303,292) == 0 && field(335,304) == 0);
    assert(field(455,448) == 0xa4 && field(471,464) == 0x50);
    assert(field(477,472) == 63);
    assert(field(536,480) == page_va + 0x800 && field(607,544) == signal);
    assert(field(625,624) == 1 && !page.fence);
    assert(field(1076,1024) * 16 == code && field(1085,1077) == bytes / 256);
    assert(field(1103,1088) == 128 && field(1119,1104) == 1 && field(1127,1120) == 1);
    assert(field(1136,1128) == registers && field(1141,1137) == 1);
    assert(field(1162,1152) * 128 == 1024 && field(1215,1184) == 0);
    assert(field(1279,1248) == blocks && field(1295,1280) == 1 && field(1327,1312) == 1);
    assert(field(1394,1344) * 64 == page_va + 0x400 && field(1407,1395) * 16 == 1024);
    assert(field(1887,1856) == 9 && field(1936,1888) * 256 == code);

    uint32_t cbuf[256] = { [189] = 0x7294, [191] = 0x7293, [223] = 0xfffdc0 };
    memcpy(cbuf + 224, &a, 8);
    memcpy(cbuf + 226, &b, 8);
    memcpy(cbuf + 228, &out, 8);
    cbuf[230] = n;
    assert(!memcmp(page.cbuf, cbuf, sizeof(cbuf)));
}

#ifdef CONFIG_NVIDIA_TENSOR_TEST
static void gemm(enum nv_gsp_program op, uint32_t m, uint32_t n, uint32_t k, uint32_t blocks,
                 uint32_t lhs, uint32_t rhs, uint32_t bytes, uint32_t regs)
{
    uint64_t entry = 0;
    uint32_t sizes[3];
    assert(nv_gsp_gemm_sizes(op, m, n, k, sizes));
    unsigned gaps = op == NV_GSP_BIAS ? (m - 1)*(n == 1152 ? 64 : 128) : 0;
    unsigned result = op == NV_GSP_ARGMAX ? m*8 : (m*n+gaps)*4;
    if (op == NV_GSP_PACK) result = 2*n*k;
    if (op == NV_GSP_Q4GDN) result = 32*128*(128+(n&255))*4;
    if (op == NV_GSP_Q4ATTN) result = m*256*4;
    if (op == NV_GSP_Q4ACT) result = (n/512)*2*292;
    int routed = (op == NV_GSP_Q4DOT || op == NV_GSP_Q8DOT || op == NV_GSP_BF16DOT) &&
                 m >= NV_DOT_ROUTED;
    if (routed) result = n*4;
    unsigned height = op == NV_GSP_BIAS ? m : 1;
    if (op == NV_GSP_SPLIT64 || op == NV_GSP_SPLIT128) {
        height = 1 + (k-1)/64;
        result = m*height*(n+2)*4;
    }
    assert(sizes[0] == lhs && sizes[1] == rhs && sizes[2] == result);
    memset(&page, 0xa5, sizeof(page));
    uint64_t second = (op == NV_GSP_PACK || op == NV_GSP_Q4ATTN || op == NV_GSP_Q4ACT || routed) ? b+4 : b;
    assert(nv_gsp_launch_gemm(op, &page, page_va, code, a, second, out, m, n, k, 19, &entry));
    assert((entry & 0xffffffffffull) == page_va && entry >> 42 == 12);
    assert(page.push[1] == 0xcec0 && page.push[9] == (page_va + 0x100) / 256);
    assert(field(536,480) == page_va + 0x800 && field(607,544) == 19 && !page.fence);
    assert(field(1076,1024) * 16 == code && field(1085,1077) == bytes / 256);
    assert(field(1103,1088) == 128 && field(1119,1104) == 1 && field(1127,1120) == 1);
    assert(field(1136,1128) == regs && field(1141,1137) == 1);
    unsigned shared = (op == NV_GSP_NORM || op == NV_GSP_ARGMAX || op == NV_GSP_Q4ACT) ? 2048 : 1024;
    if (op == NV_GSP_TILED || op == NV_GSP_Q4ATTN) shared = 3072;
    assert(field(1162,1152) * 128 == shared);
    if (op == NV_GSP_Q8DOT && m > NV_DOT_ROUTED) {
        unsigned columns = m - NV_DOT_ROUTED + 1;
        height = blocks / columns;
        blocks = columns;
    }
    assert(field(1279,1248) == blocks && field(1295,1280) == height);
    assert(field(1327,1312) == 1);
    assert(field(1394,1344) * 64 == page_va + 0x400 && field(1407,1395) * 16 == 1024);
    uint32_t args[9];
    memcpy(args, &a, 8);
    memcpy(args + 2, &second, 8);
    memcpy(args + 4, &out, 8);
    args[6] = m;
    args[7] = n;
    args[8] = k;
    assert(!memcmp(page.cbuf + 224, args, sizeof(args)));
    assert(page.cbuf[233] == (op == NV_GSP_Q8DOT ? height : 0));
    assert(!page.cbuf[234] && !page.cbuf[235]);
}

static void check_q4_attention(void)
{
    check_image(NV_GSP_Q4GDN, nv_q4gdn_code, sizeof(nv_q4gdn_code));
    check_image(NV_GSP_Q4ATTN, nv_q4attn_code, sizeof(nv_q4attn_code));
    gemm(NV_GSP_Q4GDN, 32, 1, 128, 1024, 32*386*4, 32*128*128*4,
         sizeof(nv_q4gdn_code), NV_Q4GDN_REGISTERS);
    for (unsigned k = 1; k <= 512; k *= 2)
        gemm(NV_GSP_Q4ATTN, 16, 2, k, 16, 16*256*4, 2048*k,
             sizeof(nv_q4attn_code), NV_Q4ATTN_REGISTERS);

    for (unsigned i = 1; i <= 9; ++i) {
        gemm(NV_GSP_Q4GDN, 32, i | 9u<<8 | 1u<<16, 128, 1024,
             (9+i)*32*386*4, 32*128*128*4, sizeof(nv_q4gdn_code), NV_Q4GDN_REGISTERS);
        gemm(NV_GSP_Q4ATTN, 16*i, 2, i, 16*i, i*16*256*4, 2048*i,
             sizeof(nv_q4attn_code), NV_Q4ATTN_REGISTERS);
    }
    /* Independent KV prefixes start at k - tokens + 1. Check the
     * shortest window and the last one that fits for every width. */
    const unsigned last[] = {512, 342, 257, 206, 173, 149, 131, 117};
    for (unsigned tokens = 2; tokens <= 9; ++tokens) {
        unsigned k = last[tokens-2], rows = 0;
        for (unsigned i = 0; i < tokens; ++i)
            rows += k - i;
        assert(rows <= 1024 && rows+tokens > 1024);
        gemm(NV_GSP_Q4ATTN, 16*tokens, 3, tokens, 16*tokens, tokens*16384,
             2048*tokens*(tokens+1)/2, sizeof(nv_q4attn_code), NV_Q4ATTN_REGISTERS);
        gemm(NV_GSP_Q4ATTN, 16*tokens, 3, k, 16*tokens, tokens*16384,
             2048*rows, sizeof(nv_q4attn_code), NV_Q4ATTN_REGISTERS);
        uint32_t rejected[3];
        assert(!nv_gsp_gemm_sizes(NV_GSP_Q4ATTN, 16*tokens, 3, k+1, rejected));
        assert(!nv_gsp_gemm_sizes(NV_GSP_Q4ATTN, 16*tokens, 3, tokens-1, rejected));
    }
    uint32_t sizes[3] = {19, 20, 21};
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4GDN, 31, 1, 128, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4GDN, 32, 10, 128, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4GDN, 32, 1u<<16, 128, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4GDN, 32, (10u<<8)|1, 128, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4GDN, 32, (1u<<17)|9, 128, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4ATTN, 160, 2, 512, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4ATTN, 144, 2, 8, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4ATTN, 16, 3, 1, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4ATTN, 33, 3, 32, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4ATTN, 160, 3, 10, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4GDN, 32, 1, 127, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4ATTN, 8, 2, 512, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4ATTN, 16, 4, 512, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4ATTN, 16, 2, 0, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4ATTN, 16, 2, 513, sizes));
    assert(sizes[0] == 19 && sizes[1] == 20 && sizes[2] == 21);

    uint64_t entry = 42;
    struct nv_gsp_launch_page before = page;
#define GDN(pa, pb, pc) nv_gsp_launch_gemm(NV_GSP_Q4GDN, &page, page_va, code, pa, pb, pc, 32, 1, 128, 9, &entry)
#define QSA(pa, pb, pc) nv_gsp_launch_gemm(NV_GSP_Q4ATTN, &page, page_va, code, pa, pb, pc, 16, 2, 512, 9, &entry)
#define INDEXED(pc) nv_gsp_launch_gemm(NV_GSP_Q4ATTN, &page, page_va, code, a, b+4, pc, 32, 3, 512, 9, &entry)
    /* GDN returns both scores and the next state. QSA uses aligned
     * query and cache buffers and writes FP32 component pairs. */
    assert(!GDN(a, b, b+32*128*128*4-4));
    assert(!GDN(a, b, a-32*128*129*4+4));
    assert(!GDN(a, a+32*386*4-4, out));
    assert(!QSA(a+8, b+4, out));
    assert(!QSA(a, b, out));
    assert(!QSA(a, b+4, out+4));
    assert(!QSA(a, b+4, b+4+512*2048-8));
    assert(!QSA(a, b+4, a-16*256*4+8));
    assert(!INDEXED(b+4+(511+512)*2048-8));
    assert(entry == 42 && !memcmp(&page, &before, sizeof(page)));
    assert(GDN(a, a+32*386*4, a-32*128*129*4));
    assert(QSA(a, b+4, b+4+512*2048));
    assert(QSA(a, b+4, a-16*256*4));
    assert(INDEXED(b+4+(511+512)*2048));
#undef INDEXED
#undef GDN
#undef QSA
}

static void check_packed_dot(void)
{
    check_image(NV_GSP_Q8DOT, nv_q8dot_code, sizeof(nv_q8dot_code));
    gemm(NV_GSP_Q8DOT, 1, 960, 2048, 60, 34*64, 960*64*34,
         sizeof(nv_q8dot_code), NV_Q8DOT_REGISTERS);
    gemm(NV_GSP_Q8DOT, 1, 64*960, 2048, 64*60, 34*64, 64*960*64*34,
         sizeof(nv_q8dot_code), NV_Q8DOT_REGISTERS);
    for (unsigned count = 2; count <= 64; ++count)
        gemm(NV_GSP_Q8DOT, NV_DOT_ROUTED, count*960, 2048, count*60, 34*64, count*8,
             sizeof(nv_q8dot_code), NV_Q8DOT_REGISTERS);
    for (unsigned c = 2; c <= 9; ++c)
        for (unsigned count = c; count <= 64; count += c)
            gemm(NV_GSP_Q8DOT, 1+c, count*960, 2048, count*60, 34*64*c, count*8,
                 sizeof(nv_q8dot_code), NV_Q8DOT_REGISTERS);
    for (unsigned u = 2; u <= 5; ++u) {
        unsigned rows = 960 / u;
        gemm(NV_GSP_Q8DOT, 1, rows, u*2048, 60/u, u*2176, 960*2176,
             sizeof(nv_q8dot_code), NV_Q8DOT_REGISTERS);
        for (unsigned c = 2; c <= 9; ++c) {
            unsigned pairs = (64/c)*c;
            gemm(NV_GSP_Q8DOT, 1+c, pairs*rows, u*2048, pairs*60/u, u*2176*c, pairs*8,
                 sizeof(nv_q8dot_code), NV_Q8DOT_REGISTERS);
        }
        uint32_t sizes[3];
        assert(!nv_gsp_gemm_sizes(NV_GSP_Q8DOT, 1, rows-1, u*2048, sizes));
        assert(!nv_gsp_gemm_sizes(NV_GSP_Q8DOT, 1, rows, u*2048-1, sizes));
        assert(!nv_gsp_gemm_sizes(NV_GSP_Q8DOT, 1, 65*rows, u*2048, sizes));
    }
    gemm(NV_GSP_Q8DOT, 1, 960, 256, 60, 272, 960*272,
         sizeof(nv_q8dot_code), NV_Q8DOT_REGISTERS);
    gemm(NV_GSP_Q8DOT, 9, 64*960, 256, 64*60, 272*8, 64*8,
         sizeof(nv_q8dot_code), NV_Q8DOT_REGISTERS);
    {
        uint32_t sizes[3];
        assert(!nv_gsp_gemm_sizes(NV_GSP_Q8DOT, 1, 959, 256, sizes));
        assert(!nv_gsp_gemm_sizes(NV_GSP_Q8DOT, 1, 960, 257, sizes));
    }
    check_image(NV_GSP_BF16DOT, nv_bf16dot_code, sizeof(nv_bf16dot_code));
    for (unsigned k = 256; k <= 8192; k *= 32) {
        unsigned rows = 524288 / k;
        gemm(NV_GSP_BF16DOT, 1, rows, k, rows/4, k*2, 1<<20,
             sizeof(nv_bf16dot_code), NV_BF16DOT_REGISTERS);
        for (unsigned c = 1; c <= 9; ++c) {
            unsigned pairs = (64/c)*c;
            gemm(NV_GSP_BF16DOT, 1+c, pairs*rows, k, pairs*rows/4, k*2*c, pairs*8,
                 sizeof(nv_bf16dot_code), NV_BF16DOT_REGISTERS);
        }
        uint32_t sizes[3];
        assert(!nv_gsp_gemm_sizes(NV_GSP_BF16DOT, 1, rows-1, k, sizes));
        assert(!nv_gsp_gemm_sizes(NV_GSP_BF16DOT, 1, rows, k+1, sizes));
        assert(!nv_gsp_gemm_sizes(NV_GSP_BF16DOT, 1, 65*rows, k, sizes));
        assert(!nv_gsp_gemm_sizes(NV_GSP_BF16DOT, 10, 35*rows, k, sizes));
        assert(!nv_gsp_gemm_sizes(NV_GSP_BF16DOT, 11, 40*rows, k, sizes));
    }
    check_image(NV_GSP_Q4DOT, nv_q4dot_code, sizeof(nv_q4dot_code));
    gemm(NV_GSP_Q4DOT, 1, 512, 2048, 32, 292*8, 512*8*144,
         sizeof(nv_q4dot_code), NV_Q4DOT_REGISTERS);
    gemm(NV_GSP_Q4DOT, 1, 2048, 512, 128, 292*2, 2048*2*144,
         sizeof(nv_q4dot_code), NV_Q4DOT_REGISTERS);
    gemm(NV_GSP_Q4DOT, 1, 16*512, 2048, 16*32, 292*8, 16*512*8*144,
         sizeof(nv_q4dot_code), NV_Q4DOT_REGISTERS);
    check_image(NV_GSP_Q4ACT, nv_q4act_code, sizeof(nv_q4act_code));
    gemm(NV_GSP_Q4ACT, 1, 512, 512, 2, 512*4, 512*4,
         sizeof(nv_q4act_code), NV_Q4ACT_REGISTERS);
    uint32_t sizes[3];
    for (unsigned tokens = 1; tokens <= 9; ++tokens) {
        unsigned mode = 1 + tokens, limit = 8*tokens;
        for (unsigned count = 1; count <= limit; ++count) {
            gemm(NV_GSP_Q4DOT, mode, count*1024, 2048, count*64, tokens*8*292, 16*count,
                 sizeof(nv_q4dot_code), NV_Q4DOT_REGISTERS);
            gemm(NV_GSP_Q4ACT, 1, count*512, 512, count*2, count*2048, count*2048,
                 sizeof(nv_q4act_code), NV_Q4ACT_REGISTERS);
            gemm(NV_GSP_Q4DOT, mode, count*2048, 512, count*128, count*584, 8*count,
                 sizeof(nv_q4dot_code), NV_Q4DOT_REGISTERS);
        }
        assert(!nv_gsp_gemm_sizes(NV_GSP_Q4DOT, mode, (limit+1)*1024, 2048, sizes));
        assert(!nv_gsp_gemm_sizes(NV_GSP_Q4DOT, mode, (limit+1)*2048, 512, sizes));
    }
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4ACT, 2, 512, 512, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4ACT, 1, 256, 512, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4ACT, 1, 512, 2048, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4ACT, 1, 73*512, 512, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4DOT, NV_DOT_ROUTED, 9*1024, 2048, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4DOT, NV_DOT_ROUTED, 9*2048, 512, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4DOT, NV_DOT_ROUTED, 1024, 512, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4DOT, 11, 2048, 512, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q8DOT, 2, 960, 2048, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q8DOT, 3, 2880, 2048, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q8DOT, 11, 9600, 2048, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q8DOT, NV_DOT_ROUTED, 1921, 2048, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q8DOT, NV_DOT_ROUTED, 65*960, 2048, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q8DOT, 1, 959, 2048, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q8DOT, 1, 65*960, 2048, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q8DOT, 1, 960, 1024, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4DOT, 2, 512, 2048, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4DOT, 1, 512, 512, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4DOT, 1, 17*512, 2048, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4DOT, 1, 4096, 512, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4DOT, 1, 256, 2048, sizes));
    uint64_t entry = 42;
    struct nv_gsp_launch_page before = page;
#define DOT(pa, pb, pc) nv_gsp_launch_gemm(NV_GSP_Q4DOT, &page, page_va, code, pa, pb, pc, 1, 512, 2048, 9, &entry)
    /* All sixteen signed block sums after the final activation count. */
    assert(!DOT(a+2, b, out));
    assert(!DOT(a, b+2, out));
    assert(!DOT(a, b, a+8*292-4));
    assert(!DOT(a, b, b+512*8*144-4));
    assert(!DOT(a, b, b-512*4+4));
#define DOT8(pa, pb, pc) nv_gsp_launch_gemm(NV_GSP_Q8DOT, &page, page_va, code, pa, pb, pc, 1, 960, 2048, 9, &entry)
    assert(!DOT8(a+2, b, out));
    assert(!DOT8(a, b+2, out));
    assert(!DOT8(a, b, a+64*34-4));
    assert(!DOT8(a, b, b+960*64*34-4));
#define ROUTE8(pa, pb, pc) nv_gsp_launch_gemm(NV_GSP_Q8DOT, &page, page_va, code, pa, pb, pc, NV_DOT_ROUTED, 64*960, 2048, 9, &entry)
    assert(!ROUTE8(a, b, out));
    assert(!ROUTE8(a, b+4, b+4+64*8-4));
    assert(!ROUTE8(a, b+4, b+4-64*960*4+4));
#define ACT(pa, pb, pc) nv_gsp_launch_gemm(NV_GSP_Q4ACT, &page, page_va, code, pa, pb, pc, 1, 512, 512, 9, &entry)
#define DOWN(pa, pb, pc) nv_gsp_launch_gemm(NV_GSP_Q4DOT, &page, page_va, code, pa, pb, pc, NV_DOT_ROUTED, 8*2048, 512, 9, &entry)
#define VERIFY(pa, pb, pc) nv_gsp_launch_gemm(NV_GSP_Q4DOT, &page, page_va, code, pa, pb, pc, 10, 72*1024, 2048, 9, &entry)
    assert(!VERIFY(a, b, out));
    assert(!VERIFY(a, b+4, a+9*2336-4));
    assert(!VERIFY(a, b+4, b+4+144*8-4));
    assert(!VERIFY(a, b+4, b+4-72*4096+4));
    assert(!DOWN(a, b, out));                     /* misaligned address table */
    assert(!DOWN(a, b+4, b+4+8*8-4));            /* table tail */
    assert(!DOWN(a, b+4, a+8*584-4));             /* final packed vector */
    assert(!DOWN(a, b+4, b+4-8*8192+4));         /* final down row */
    assert(!ACT(a+4, b+4, out));
    assert(!ACT(a, b, out));
    assert(!ACT(a, a+2040, out));
    assert(!ACT(a, b+4, b+4+2044));
    assert(!ACT(a, b+4, b+4-580));
    assert(entry == 42 && !memcmp(&page, &before, sizeof(page)));
    assert(VERIFY(a, b+4, a+9*2336));
    assert(VERIFY(a, b+4, b+4+144*8));
#undef VERIFY
    assert(ACT(a, a+2048, a-584));
    assert(ROUTE8(a, b+4, b+4+64*8));
    assert(ROUTE8(a, b+4, b+4-64*960*4));
#undef ROUTE8
    assert(DOWN(a, b+4, b+4+8*8));
    assert(DOWN(a, b+4, a+8*584));
    assert(DOWN(a, b+4, b+4-8*8192));
#undef DOWN
    assert(DOT8(a, b, a+64*34));
    assert(DOT8(a, b, b+960*64*34));
    assert(DOT(a, b, a+8*292));
    assert(DOT(a, b, b+512*8*144));
    assert(DOT(a, b, b-512*4));
#undef DOT
#undef DOT8
#undef ACT
}

static void check_pack(void)
{
    /* Last complete 16-row group under the 2 MiB upload limit for
     * each Q4_0 stride. Four 288-byte tiles fill one CTA. */
    static const unsigned cases[][3] = {
        {896, 504, 4160}, {1536, 864, 2416}, {4864, 2736, 752}, {8960, 5040, 416},
    };
    uint32_t sizes[] = {19, 20, 21};
    for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); i++) {
        unsigned k = cases[i][0], stride = cases[i][1], n = cases[i][2];
        gemm(NV_GSP_PACK, 1, 16, k, 16*stride/1152, 16*stride, 16*stride, sizeof(nv_pack_code), NV_PACK_REGISTERS);
        gemm(NV_GSP_PACK, 1, n, k, n*stride/1152, n*stride, n*stride, sizeof(nv_pack_code), NV_PACK_REGISTERS);
        assert(!nv_gsp_gemm_sizes(NV_GSP_PACK, 1, n+16, k, sizes));
        assert(!nv_gsp_gemm_sizes(NV_GSP_PACK, 1, n-1, k, sizes));
    }
    assert(!nv_gsp_gemm_sizes(NV_GSP_PACK, 1, 0, 896, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_PACK, 1, 0xfffffff0, 896, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_PACK, 2, 16, 896, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_PACK, 1, 16, 1024, sizes));
    assert(sizes[0] == 19 && sizes[1] == 20 && sizes[2] == 21);

    uint64_t entry = 42;
    struct nv_gsp_launch_page before = page;
#define PACK(pa, pb, pc) nv_gsp_launch_gemm(NV_GSP_PACK, &page, page_va, code, pa, pb, pc, 1, 16, 896, 9, &entry)
    /* One set of sixteen rows produces both an 8064-byte quantized
     * view and a 28672-byte dense view. Check all three boundaries. */
    uint64_t compact = b+4, top = 1ull<<40;
    assert(!PACK(a+2, compact, out));
    assert(!PACK(a, compact+4, out));
    assert(!PACK(a, compact, out+8));
    assert(!PACK(a, compact, a+8064-16));
    assert(!PACK(a, compact, a-28672+16));
    assert(!PACK(a, a+8064-8, out));
    assert(!PACK(a, a-8064+8, out));
    assert(!PACK(a, out+28672-8, out));
    assert(!PACK(a, out-8064+8, out));
    assert(!PACK(a, compact, top-28672+16));
    assert(!PACK(a, top-8064+8, out));
    assert(entry == 42 && !memcmp(&page, &before, sizeof(page)));
    assert(PACK(a+4, compact, top-28672));
    assert(PACK(a, top-8064, a+8064));
    assert(PACK(a, a+8064, a-28672));
    assert(PACK(a, out-8064, out));
    assert(PACK(a, out+28672, out));
#undef PACK
}

static void check_fused(void)
{
    uint64_t entry = 42, dst = out;
    struct nv_gsp_launch_page before = page;
#define FUSED(pa, pb, pc, n, delta) \
    nv_gsp_launch_fused(&page, page_va, code, pa, pb, pc, n, delta, 31, &entry)
    /* A and output use vector accesses. Scales and delta stay scalar.
     * The last word of the scale array contains epsilon. */
    uint64_t delta = (1ull<<40)-4*896;
    const uint64_t bad[] = {0, delta+4, delta-2, a+4*896-4, b+4*896, dst+4*896-4,
                            page_va+4096-4, code+8192-4, a-4*896+4};
    for (unsigned i = 0; i < sizeof(bad)/sizeof(bad[0]); i++)
        assert(!FUSED(a, b, dst, 896, bad[i]));
    assert(!FUSED(a+8, b, dst, 896, delta));
    assert(!FUSED(a, b, out+8, 896, delta));
    assert(!FUSED(a, b+2, dst, 896, delta));
    assert(!FUSED(a, b, a+4*896-16, 896, delta));
    assert(!FUSED(a, b, dst, 768, delta));
    assert(!FUSED(a, b, dst, 895, delta));
    assert(!FUSED(a, b, dst, 1536, delta));
    assert(entry == 42 && !memcmp(&page, &before, sizeof(page)));
    for (unsigned i = 0; i < 2; i++) {
        unsigned n = i ? 1536 : 896;
        if (i) delta = a+4*n+4;
        assert(FUSED(a, b, dst, n, delta));
        assert(!memcmp(page.cbuf+234, &delta, 8) && !page.cbuf[233]);
        /* The addend is the only difference from a plain single-row
         * RMSNorm. Reuse the same page to check that it gets cleared. */
        before = page;
        before.cbuf[234] = before.cbuf[235] = 0;
        uint64_t plain;
        assert(nv_gsp_launch_gemm(NV_GSP_NORM, &page, page_va, code, a, b, dst, 1, n, 1, 31, &plain));
        assert(entry == plain && !memcmp(&page, &before, sizeof(page)));
    }
#undef FUSED
}

static void check_prompt(void)
{
    /* Last complete batch exactly fills the 1.5B KV cache, scratch and
     * pitched QKV buffers. Include the final word of every region. */
    uint64_t entry = 42, cache = (1ull<<40) - 64*2048;
    struct nv_gsp_launch_page before = page;
#define PROMPT(op, pa, pb, pc, m, n, k, rows, kv) \
    nv_gsp_launch_prompt(op, &page, page_va, code, pa, pb, pc, m, n, k, rows, kv, 31, &entry)
    assert(!PROMPT(NV_GSP_GQA, a, b, out, 14, 64, 1, 8, 0));
    uint64_t bad_cache[] = {0, cache+4, cache-2, a+64*8192-4, b+8192-4, out+64*8704-4,
                            code+8192-4, page_va+4096-4};
    for (unsigned i = 0; i < sizeof(bad_cache)/sizeof(bad_cache[0]); i++)
        assert(!PROMPT(NV_GSP_PREPARE, a, b, out, 12, 128, 8129, 64, bad_cache[i]));
    const uint64_t aligned = b - 4;
    const struct {
        enum nv_gsp_program op;
        unsigned m, n, x, rows_per_plane, shared, regs, bytes;
    } attention[] = {
        {NV_GSP_FLASH64,  14,  64,  1,  2, 1024, NV_FLASH64_REGISTERS,  sizeof(nv_flash64_code)},
        {NV_GSP_FLASH128, 12, 128,  2,  2, 1024, NV_FLASH128_REGISTERS, sizeof(nv_flash128_code)},
        {NV_GSP_MHA64,    14,  64, 14, 32, 5120, NV_MHA64_REGISTERS,    sizeof(nv_mha64_code)},
        {NV_GSP_MHA128,   12, 128, 12, 32, 9216, NV_MHA128_REGISTERS,   sizeof(nv_mha128_code)},
    };
    for (unsigned i = 0; i < sizeof(attention)/sizeof(attention[0]); i++) {
        enum nv_gsp_program op = attention[i].op;
        unsigned m = attention[i].m, n = attention[i].n;
        unsigned partial = 64*16*m*(n+2)*4;
        unsigned span = attention[i].rows_per_plane == 32 ? 12288 : 8192;
        if (span == 12288)
            assert(!PROMPT(op, a+8, aligned, out, m, n, 8129, 64, 0));
        assert(!PROMPT(op, a, aligned+8, out, m, n, 8129, 64, 0));
        assert(!PROMPT(op, a, aligned, out, n == 64 ? 12 : 14, n == 64 ? 128 : 64, 8129, 64, 0));
        assert(!PROMPT(op, a, aligned, out, m, n, 8129, 64, cache));
        assert(!PROMPT(op, a, aligned, code+span-4, m, n, 8129, 64, 0));
        assert(!PROMPT(op, a, aligned, aligned+8192*16*n-4, m, n, 8129, 64, 0));
        assert(!PROMPT(op, a, aligned, a+64*(m+5)*n*4-4, m, n, 8129, 64, 0));
        assert(!PROMPT(op, a, aligned, a-partial+4, m, n, 8129, 64, 0));
    }
    assert(!PROMPT(NV_GSP_COMBINE, a, b, a+6389760-4, 12, 128, 8129, 64, 0));
    assert(!PROMPT(NV_GSP_COMBINE, a, b, a-64*6144+4, 12, 128, 8129, 64, 0));
    assert(!PROMPT(NV_GSP_COMBINE, a, b, out, 14, 128, 8129, 64, 0));
    const unsigned prompts[] = {NV_GSP_PREPARE, NV_GSP_FLASH64, NV_GSP_FLASH128,
                                NV_GSP_MHA64, NV_GSP_MHA128, NV_GSP_COMBINE};
    for (unsigned i = 0; i < sizeof(prompts)/sizeof(prompts[0]); i++) {
        unsigned op = prompts[i];
        unsigned m = op == NV_GSP_FLASH64 || op == NV_GSP_MHA64 ? 14 : 12;
        unsigned n = m == 14 ? 64 : 128;
        uint64_t kv = op == NV_GSP_PREPARE ? cache : 0;
        assert(!PROMPT(op, a, aligned, out, m, n, 0, 1, kv));
        assert(!PROMPT(op, a, aligned, out, m, n, 1, 0, kv));
        assert(!PROMPT(op, a, aligned, out, m, n, 1, NV_PROMPT_ROWS + 1, kv));
        assert(!PROMPT(op, a, aligned, out, m, n, UINT32_MAX, 1, kv));
        assert(!PROMPT(op, a, aligned, out, m, n, 8130, 64, kv));
        assert(!PROMPT(op, a+2, aligned, out, m, n, 8129, 64, kv));
        assert(!PROMPT(op, a, aligned, out+2, m, n, 8129, 64, kv));
    }
    assert(entry == 42 && !memcmp(&page, &before, sizeof(page)));
    assert(PROMPT(NV_GSP_PREPARE, a, b, out, 12, 128, 8129, 64, cache));
    assert(field(1136,1128) == NV_PREPARE_REGISTERS && field(1279,1248) == 8);
    assert(field(1295,1280) == 64 && field(1327,1312) == 1);
    assert(page.cbuf[232] == 8129 && page.cbuf[233] == 64 && !memcmp(page.cbuf+234, &cache, 8));
    assert(PROMPT(NV_GSP_COMBINE, a, b, a+6389760, 12, 128, 8129, 64, 0));
    assert(field(1136,1128) == NV_COMBINE_REGISTERS && field(1279,1248) == 3);
    assert(field(1295,1280) == 1 && field(1327,1312) == 64);
    /* Narrow FLASH grids share two queries, MHA grids share 32. Keep
     * the exact row count in CBUF even when the last plane is partial. */
    for (unsigned i = 0; i < sizeof(attention)/sizeof(attention[0]); i++) {
        enum nv_gsp_program op = attention[i].op;
        unsigned m = attention[i].m, n = attention[i].n, step = attention[i].rows_per_plane;
        assert(PROMPT(op, a, aligned, code+(step == 32 ? 12288 : 8192), m, n, 449, 64, 0));
        assert(field(1295,1280) == 1 && field(1327,1312) == 64/step);
        assert(PROMPT(op, a, aligned, out, m, n, 450, 64, 0));
        assert(field(1295,1280) == 2 && field(1327,1312) == 64/step);
        assert(field(1136,1128) == attention[i].regs && field(1085,1077) == attention[i].bytes/256);
        assert(field(1162,1152)*128 == attention[i].shared && field(1103,1088) == 128);
        for (unsigned rows = 1; rows <= NV_PROMPT_ROWS; rows++) {
            unsigned partial = rows*16*m*(n+2)*4;
            assert(PROMPT(op, a, aligned, a-partial, m, n, 8193-rows, rows, 0));
            assert(field(1279,1248) == attention[i].x && field(1295,1280) == 16);
            assert(field(1327,1312) == 1+(rows-1)/step);
            assert(page.cbuf[230] == m && page.cbuf[231] == n);
            assert(page.cbuf[232] == 8193-rows && page.cbuf[233] == rows);
            assert(!page.cbuf[234] && !page.cbuf[235]);
        }
    }
#undef PROMPT
}

static void check_gemm(void)
{
    check_image(NV_GSP_TILED, nv_tiled_code, sizeof(nv_tiled_code));
    check_image(NV_GSP_TENSOR, nv_tensor_code, sizeof(nv_tensor_code));
    check_image(NV_GSP_QUANT, nv_quant_code, sizeof(nv_quant_code));
    check_image(NV_GSP_Q4_K, nv_q4_k_code, sizeof(nv_q4_k_code));
    check_image(NV_GSP_Q6_K, nv_q6_k_code, sizeof(nv_q6_k_code));
    check_image(NV_GSP_SWIGLU, nv_swiglu_code, sizeof(nv_swiglu_code));
    check_image(NV_GSP_NORM, nv_norm_code, sizeof(nv_norm_code));
    check_image(NV_GSP_RESIDUAL, nv_residual_code, sizeof(nv_residual_code));
    check_image(NV_GSP_ATTENTION, nv_attention_code, sizeof(nv_attention_code));
    check_image(NV_GSP_GQA, nv_gqa_code, sizeof(nv_gqa_code));
    check_image(NV_GSP_Q8_0, nv_q8_0_code, sizeof(nv_q8_0_code));
    check_image(NV_GSP_Q4_0, nv_q4_0_code, sizeof(nv_q4_0_code));
    check_image(NV_GSP_BATCH, nv_batch_code, sizeof(nv_batch_code));
    check_image(NV_GSP_BIAS, nv_bias_code, sizeof(nv_bias_code));
    check_image(NV_GSP_GQA128, nv_gqa128_code, sizeof(nv_gqa128_code));
    check_image(NV_GSP_ARGMAX, nv_argmax_code, sizeof(nv_argmax_code));
    check_image(NV_GSP_SPLIT64, nv_split64_code, sizeof(nv_split64_code));
    check_image(NV_GSP_SPLIT128, nv_split128_code, sizeof(nv_split128_code));
    check_image(NV_GSP_MERGE, nv_merge_code, sizeof(nv_merge_code));
    check_image(NV_GSP_TMMA, nv_tmma_code, sizeof(nv_tmma_code));
    check_image(NV_GSP_PANEL, nv_panel_code, sizeof(nv_panel_code));
    check_image(NV_GSP_MHA64, nv_mha64_code, sizeof(nv_mha64_code));
    check_image(NV_GSP_MHA128, nv_mha128_code, sizeof(nv_mha128_code));
    check_image(NV_GSP_PACK, nv_pack_code, sizeof(nv_pack_code));
    check_image(NV_GSP_PREPARE, nv_prepare_code, sizeof(nv_prepare_code));
    check_image(NV_GSP_FLASH64, nv_flash64_code, sizeof(nv_flash64_code));
    check_image(NV_GSP_FLASH128, nv_flash128_code, sizeof(nv_flash128_code));
    check_image(NV_GSP_COMBINE, nv_combine_code, sizeof(nv_combine_code));
    gemm(NV_GSP_TILED, 33, 17, 35, 6, 4620, 2380, sizeof(nv_tiled_code), NV_TILED_REGISTERS);
    gemm(NV_GSP_TENSOR, 33, 17, 35, 4, 2310, 1190, sizeof(nv_tensor_code), 37);
    gemm(NV_GSP_QUANT, 33, 17, 35, 5, 4620, 612, sizeof(nv_quant_code), NV_QUANT_REGISTERS);
    gemm(NV_GSP_QUANT, 1, 128, 32, 1, 128, 2304, sizeof(nv_quant_code), NV_QUANT_REGISTERS);
    gemm(NV_GSP_Q4_K, 1, 4, 256, 1, 1024, 576, sizeof(nv_q4_k_code), NV_Q4_K_REGISTERS);
    gemm(NV_GSP_Q4_K, 1, 5, 768, 2, 3072, 2160, sizeof(nv_q4_k_code), NV_Q4_K_REGISTERS);
    gemm(NV_GSP_Q6_K, 1, 1, 256, 1, 1024, 210, sizeof(nv_q6_k_code), NV_Q6_K_REGISTERS);
    gemm(NV_GSP_Q6_K, 1, 768, 2048, 192, 8192, 1290240, sizeof(nv_q6_k_code), NV_Q6_K_REGISTERS);
    gemm(NV_GSP_SWIGLU, 1, 1376, 1, 11, 5504, 5504, sizeof(nv_swiglu_code), NV_SWIGLU_REGISTERS);
    gemm(NV_GSP_SWIGLU, 1, 2048, 1, 16, 8192, 8192, sizeof(nv_swiglu_code), NV_SWIGLU_REGISTERS);
    gemm(NV_GSP_NORM, 1, 1, 1, 1, 4, 8, sizeof(nv_norm_code), NV_NORM_REGISTERS);
    gemm(NV_GSP_NORM, 1, 768, 1, 1, 3072, 3076, sizeof(nv_norm_code), NV_NORM_REGISTERS);
    gemm(NV_GSP_NORM, 8, 896, 1, 8, 28672, 3588, sizeof(nv_norm_code), NV_NORM_REGISTERS);
    gemm(NV_GSP_BIAS, 8, 1152, 1, 9, 36864, 4608, sizeof(nv_bias_code), NV_BIAS_REGISTERS);
    gemm(NV_GSP_BIAS, 8, 2048, 1, 16, 65536, 8192, sizeof(nv_bias_code), NV_BIAS_REGISTERS);
    gemm(NV_GSP_NORM, 64, 1536, 1, 64, 393216, 6148, sizeof(nv_norm_code), NV_NORM_REGISTERS);
    gemm(NV_GSP_SWIGLU, 1, 8*8960, 1, 560, 286720, 286720, sizeof(nv_swiglu_code), NV_SWIGLU_REGISTERS);
    gemm(NV_GSP_Q4_0, 1, 416, 8960, 104, 35840, 416*5040, sizeof(nv_q4_0_code), NV_Q4_0_REGISTERS);
    gemm(NV_GSP_Q6_K, 1, 1664, 1536, 416, 6144, 1664*1260, sizeof(nv_q6_k_code), NV_Q6_K_REGISTERS);
    gemm(NV_GSP_RESIDUAL, 1, 129, 1, 2, 516, 516, sizeof(nv_residual_code), NV_RESIDUAL_REGISTERS);
    gemm(NV_GSP_ATTENTION, 6, 48, 1, 2, 3648, 2304, sizeof(nv_attention_code), NV_ATTENTION_REGISTERS);
    gemm(NV_GSP_ATTENTION, 12, 64, 35, 3, 9472, 215040, sizeof(nv_attention_code), NV_ATTENTION_REGISTERS);
    gemm(NV_GSP_ATTENTION, 8, 128, 2048, 2, 12800, 16777216, sizeof(nv_attention_code), NV_ATTENTION_REGISTERS);
    gemm(NV_GSP_GQA, 14, 64, 1, 4, 4864, 1024, sizeof(nv_gqa_code), NV_GQA_REGISTERS);
    gemm(NV_GSP_GQA, 14, 64, 2048, 4, 4864, 2097152, sizeof(nv_gqa_code), NV_GQA_REGISTERS);
    gemm(NV_GSP_GQA, 14, 64, 8192, 4, 4864, 8388608, sizeof(nv_gqa_code), NV_GQA_REGISTERS);
    gemm(NV_GSP_GQA128, 12, 128, 1, 3, 8704, 2048, sizeof(nv_gqa128_code), NV_GQA128_REGISTERS);
    gemm(NV_GSP_GQA128, 12, 128, 8192, 3, 8704, 16777216, sizeof(nv_gqa128_code), NV_GQA128_REGISTERS);
    /* One extra token requires a fifth chunk, including its two scalars.
     * At the full context all 128 chunks must be included. */
    gemm(NV_GSP_SPLIT64, 14, 64, 256, 4, 4864, 262144, sizeof(nv_split64_code), NV_SPLIT64_REGISTERS);
    gemm(NV_GSP_MERGE, 14, 64, 256, 4, 14784, 4, sizeof(nv_merge_code), NV_MERGE_REGISTERS);
    gemm(NV_GSP_SPLIT128, 12, 128, 257, 3, 8704, 526336, sizeof(nv_split128_code), NV_SPLIT128_REGISTERS);
    gemm(NV_GSP_MERGE, 12, 128, 257, 3, 31200, 4, sizeof(nv_merge_code), NV_MERGE_REGISTERS);
    gemm(NV_GSP_SPLIT64, 14, 64, 8192, 4, 4864, 8388608, sizeof(nv_split64_code), NV_SPLIT64_REGISTERS);
    gemm(NV_GSP_MERGE, 14, 64, 8192, 4, 473088, 4, sizeof(nv_merge_code), NV_MERGE_REGISTERS);
    gemm(NV_GSP_SPLIT128, 12, 128, 8192, 3, 8704, 16777216, sizeof(nv_split128_code), NV_SPLIT128_REGISTERS);
    gemm(NV_GSP_MERGE, 12, 128, 8192, 3, 798720, 4, sizeof(nv_merge_code), NV_MERGE_REGISTERS);
    gemm(NV_GSP_ARGMAX, 128, 32000, 1, 128, 128008, 4, sizeof(nv_argmax_code), NV_ARGMAX_REGISTERS);
    gemm(NV_GSP_ARGMAX, 128, 151936, 1, 128, 607752, 4, sizeof(nv_argmax_code), NV_ARGMAX_REGISTERS);
    gemm(NV_GSP_ARGMAX, 1, 151936, 1, 1, 1024, 4, sizeof(nv_argmax_code), NV_ARGMAX_REGISTERS);
    gemm(NV_GSP_Q8_0, 1, 2192, 896, 274, 3584, 2192*952, sizeof(nv_q8_0_code), NV_Q8_0_REGISTERS);
    gemm(NV_GSP_Q8_0, 1, 9, 32, 2, 128, 306, sizeof(nv_q8_0_code), NV_Q8_0_REGISTERS);
    gemm(NV_GSP_Q8_0, 1, 5, 32, 1, 128, 170, sizeof(nv_q8_0_code), NV_Q8_0_REGISTERS);
    gemm(NV_GSP_Q4_0, 1, 5, 288, 2, 1152, 810, sizeof(nv_q4_0_code), NV_Q4_0_REGISTERS);
    gemm(NV_GSP_Q4_0, 1, 4096, 896, 1024, 3584, 4096*504, sizeof(nv_q4_0_code), NV_Q4_0_REGISTERS);
    gemm(NV_GSP_Q4_0, 1, 752, 4864, 188, 19456, 752*2736, sizeof(nv_q4_0_code), NV_Q4_0_REGISTERS);
    gemm(NV_GSP_TENSOR, 32, 16, 1, 1, 64, 32, sizeof(nv_tensor_code), 37);
    gemm(NV_GSP_TILED, 1, 1, 1, 1, 4, 4, sizeof(nv_tiled_code), NV_TILED_REGISTERS);

    uint64_t entry = 42;
    struct nv_gsp_launch_page before = page;
    uint32_t sizes[] = {19,20,21};
    assert(!nv_gsp_gemm_sizes(NV_GSP_TENSOR, 1, 1, 1, NULL));
    assert(!nv_gsp_gemm_sizes(NV_GSP_MATMUL, 1, 1, 1, sizes));
    assert(!nv_gsp_gemm_sizes((enum nv_gsp_program)-1, 1, 1, 1, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_TENSOR, 1, 1, 1u<<31, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_TILED, 1, 2, 1u<<29, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_QUANT, 1, UINT32_MAX / 18 + 1, 1, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_QUANT, 1, 4, 1u<<30, sizes));
    for (unsigned op = NV_GSP_Q4_K; op <= NV_GSP_Q6_K; op++) {
        unsigned stride = op == NV_GSP_Q4_K ? 144 : 210;
        assert(!nv_gsp_gemm_sizes(op, 2, 4, 256, sizes));
        assert(!nv_gsp_gemm_sizes(op, 1, 4, 255, sizes));
        assert(!nv_gsp_gemm_sizes(op, 1, 4, 257, sizes));
        assert(!nv_gsp_gemm_sizes(op, 1, UINT32_MAX / stride + 1, 256, sizes));
        assert(!nv_gsp_launch_gemm(op, &page, page_va, code, a, b+1, out, 1, 4, 256, 1, &entry));
        assert(!nv_gsp_launch_gemm(op, &page, page_va, code, a+2, b, out, 1, 4, 256, 1, &entry));
        assert(!nv_gsp_launch_gemm(op, &page, page_va, code, a, b, b+2*stride-4, 1, 2, 256, 1, &entry));
        assert(!nv_gsp_launch_program(op, &page, page_va, code, a, b, out, 128, 1, &entry));
    }
    for (unsigned op = NV_GSP_SWIGLU; op <= NV_GSP_RESIDUAL; op++) {
        assert(!nv_gsp_gemm_sizes(op, 1, 0, 1, sizes));
        assert(!nv_gsp_gemm_sizes(op, op == NV_GSP_NORM ? NV_PROMPT_ROWS + 1 : 2, 128, 1, sizes));
        assert(!nv_gsp_gemm_sizes(op, 1, 128, 2, sizes));
        assert(!nv_gsp_gemm_sizes(op, 1, (1u<<30) - (op == NV_GSP_NORM), 1, sizes));
        assert(!nv_gsp_launch_gemm(op, &page, page_va, code, a, b+2, out, 1, 128, 1, 1, &entry));
        assert(!nv_gsp_launch_gemm(op, &page, page_va, code, a+2, b, out, 1, 128, 1, 1, &entry));
        assert(!nv_gsp_launch_gemm(op, &page, page_va, code, a, b, a+508, 1, 128, 1, 1, &entry));
        assert(!nv_gsp_launch_gemm(op, &page, page_va, code, a, b, b+508, 1, 128, 1, 1, &entry));
        assert(!nv_gsp_launch_program(op, &page, page_va, code, a, b, out, 128, 1, &entry));
    }
    /* B[N] contains epsilon and may not overlap the first output word. */
    assert(!nv_gsp_launch_gemm(NV_GSP_NORM, &page, page_va, code, a, b, b+512, 1, 128, 1, 1, &entry));
    assert(!nv_gsp_gemm_sizes(NV_GSP_ATTENTION, 1, 3, 1, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_ATTENTION, 1, 130, 1, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_ATTENTION, 9, 128, 1, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_ATTENTION, UINT32_MAX, 2, 1, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_ATTENTION, 1, 2, 2049, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_GQA, 13, 64, 1, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_GQA, 14, 48, 1, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_GQA, 14, 64, 8193, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_GQA128, 14, 128, 8192, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_GQA128, 12, 64, 8192, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_GQA128, 12, 128, 8193, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_SPLIT64, 12, 128, 256, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_SPLIT128, 14, 64, 256, sizes));
    for (unsigned op = NV_GSP_SPLIT64; op <= NV_GSP_MERGE; op++) {
        unsigned m = op == NV_GSP_SPLIT64 ? 14 : 12, n = m == 14 ? 64 : 128;
        assert(!nv_gsp_gemm_sizes(op, m, n, 255, sizes));
        assert(!nv_gsp_gemm_sizes(op, m, n, 8193, sizes));
        assert(!nv_gsp_gemm_sizes(op, m, n, UINT32_MAX, sizes));
        assert(!nv_gsp_gemm_sizes(op, m-1, n, 256, sizes));
        assert(!nv_gsp_gemm_sizes(op, m, n/2, 256, sizes));
    }
    assert(!nv_gsp_launch_gemm(NV_GSP_SPLIT64, &page, page_va, code, a, b, b+8388604, 14, 64, 8192, 1, &entry));
    assert(!nv_gsp_launch_gemm(NV_GSP_SPLIT128, &page, page_va, code, a, b, a-798716, 12, 128, 8192, 1, &entry));
    assert(!nv_gsp_launch_gemm(NV_GSP_MERGE, &page, page_va, code, a, b, a+798716, 12, 128, 8192, 1, &entry));
    assert(!nv_gsp_gemm_sizes(NV_GSP_ARGMAX, 127, 151936, 1, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_ARGMAX, 128, 151935, 1, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_ARGMAX, 1, 32000, 2, sizes));
    assert(!nv_gsp_launch_gemm(NV_GSP_ARGMAX, &page, page_va, code, a, b, a+607748, 128, 151936, 1, 1, &entry));
    assert(!nv_gsp_launch_gemm(NV_GSP_ARGMAX, &page, page_va, code, a, b, a+1020, 1, 32000, 1, 1, &entry));
    assert(!nv_gsp_launch_gemm(NV_GSP_GQA128, &page, page_va, code, a, b, b+16777212, 12, 128, 8192, 1, &entry));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q8_0, 2, 1, 32, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q8_0, 1, 1, 33, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q8_0, 1, UINT32_MAX/32, 32, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4_0, 2, 1, 32, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_Q4_0, 1, 4, 33, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_NORM, 8, 1u<<27, 1, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_BIAS, NV_PROMPT_ROWS + 1, 1152, 1, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_BIAS, 1, 1151, 1, sizes));
    assert(!nv_gsp_gemm_sizes(NV_GSP_BIAS, 1, 1152, 2, sizes));
    assert(!nv_gsp_launch_gemm(NV_GSP_BATCH, &page, page_va, code, a, b, out, 8, 128, 896, 1, &entry));
    assert(!nv_gsp_launch_batch(NV_GSP_BATCH, &page, page_va, code, a, b, out, 0, 128, 896, 1152, 1, &entry));
    assert(!nv_gsp_launch_batch(NV_GSP_BATCH, &page, page_va, code, a, b, out, NV_PROMPT_ROWS + 1, 128, 896, 1152, 1, &entry));
    assert(!nv_gsp_launch_batch(NV_GSP_BATCH, &page, page_va, code, a, b, out, 8, 897, 896, 896, 1, &entry));
    assert(!nv_gsp_launch_batch(NV_GSP_BATCH, &page, page_va, code, a, b, out, 8, 128, 896, 128, 1, &entry));
    assert(!nv_gsp_launch_batch(NV_GSP_BATCH, &page, page_va, code, a, b, out, 8, 128, 928, 1152, 1, &entry));
    assert(!nv_gsp_launch_batch(NV_GSP_BATCH, &page, page_va, code, a, b, out, 8, 128, 4864, 1152, 1, &entry));
    assert(!nv_gsp_launch_batch(NV_GSP_BATCH, &page, page_va, code, a, b, out, 8, 4865, 896, 4864, 1, &entry));
    assert(!nv_gsp_launch_batch(NV_GSP_BATCH, &page, page_va, code, a, b, out, 8, 256, 1536, 1152, 1, &entry));
    assert(!nv_gsp_launch_batch(NV_GSP_BATCH, &page, page_va, code, a, b, out, 8, 256, 8960, 2048, 1, &entry));
    /* Final row of the strided output overlaps the activation by four bytes. */
    uint64_t end = a - 4*(7*1152 + 128);
    assert(!nv_gsp_launch_batch(NV_GSP_BATCH, &page, page_va, code, a, b, end+4, 8, 128, 896, 1152, 1, &entry));
    /* Both tiled launches mask trailing rows and accept 16-column
     * multiples. TMMA uses 8-byte Q4 records and 16-byte X fragments,
     * PANEL uses 16-byte vector reads from both compact FP16 planes. */
    const uint64_t packed = b+12;
    assert(!nv_gsp_launch_batch(NV_GSP_TENSOR, &page, page_va, code, a, packed, out, 8, 128, 896, 1152, 1, &entry));
    for (unsigned dense = 0; dense < 2; dense++) {
        enum nv_gsp_program op = dense ? NV_GSP_PANEL : NV_GSP_TMMA;
        unsigned weight = dense ? 128*896*2 : 128*504, activation = 8*896*(dense ? 2 : 4);
#define TILE(pa, pb, pc, m, n, k, pitch) \
        nv_gsp_launch_batch(op, &page, page_va, code, pa, pb, pc, m, n, k, pitch, 1, &entry)
        assert(!nv_gsp_launch_gemm(op, &page, page_va, code, a, packed, out, 8, 128, 896, 1, &entry));
        assert(!TILE(a, packed, out, 7, 128, 896, 1152));
        assert(!TILE(a, packed, out, NV_PROMPT_ROWS+1, 128, 896, 1152));
        assert(!TILE(a, packed, out, 8, 127, 896, 1152));
        assert(!TILE(a, packed, out, 8, 0, 896, 1152));
        assert(!TILE(a, packed, out, 8, 128, 928, 1152));
        assert(!TILE(a, packed, out, 8, 128, 896, 2048));
        assert(!TILE(a, packed, out, 8, 1168, 896, 1152));
        assert(!TILE(a+8, packed, out, 8, 128, 896, 1152));
        assert(!TILE(a+4, packed, out, 8, 128, 896, 1152));
        for (unsigned offset = 1; offset < (dense ? 16u : 8u); offset++)
            assert(!TILE(a, packed+offset, out, 8, 128, 896, 1152));
        assert(!TILE(a, packed, end+4, 8, 128, 896, 1152));
        assert(!TILE(a, packed, packed+weight-4, 8, 128, 896, 1152));
        assert(!TILE(a, packed, a+activation-4, 8, 128, 896, 1152));
        assert(!TILE(a, packed, code+(dense ? 12288 : 8192)-4, 8, 128, 896, 1152));
#undef TILE
    }
    assert(!nv_gsp_launch_gemm(NV_GSP_Q4_0, &page, page_va, code, a, b+1, out, 1, 1, 32, 1, &entry));
    assert(!nv_gsp_launch_gemm(NV_GSP_GQA, &page, page_va, code, a, b, a+4860, 14, 64, 1, 1, &entry));
    assert(!nv_gsp_launch_gemm(NV_GSP_GQA, &page, page_va, code, a, b, b+2044, 14, 64, 2, 1, &entry));
    assert(!nv_gsp_launch_gemm(NV_GSP_Q8_0, &page, page_va, code, a, b+1, out, 1, 1, 32, 1, &entry));
    assert(!nv_gsp_launch_gemm(NV_GSP_ATTENTION, &page, page_va, code, a, b+2, out, 6, 48, 1, 1, &entry));
    /* Include all rotary phases and the last writable KV slot in overlap checks. */
    assert(!nv_gsp_launch_gemm(NV_GSP_ATTENTION, &page, page_va, code, a, b, a+3644, 6, 48, 1, 1, &entry));
    assert(!nv_gsp_launch_gemm(NV_GSP_ATTENTION, &page, page_va, code, a, b, b+4604, 6, 48, 2, 1, &entry));
    for (unsigned op = NV_GSP_TILED; op <= NV_GSP_QUANT; op++) {
        assert(!nv_gsp_gemm_sizes(op, 0, 1, 1, sizes));
        assert(!nv_gsp_gemm_sizes(op, 1, 0, 1, sizes));
        assert(!nv_gsp_gemm_sizes(op, 1, 1, 0, sizes));
        assert(!nv_gsp_gemm_sizes(op, 32768, 32768, 1, sizes));
        assert(!nv_gsp_gemm_sizes(op, UINT32_MAX, UINT32_MAX, UINT32_MAX, sizes));
        assert(!nv_gsp_launch_program(op, &page, page_va, code, a, b, out, 128, 1, &entry));
        assert(!nv_gsp_launch_gemm(op, &page, page_va, code, a, b, out, 3, 4, 5, 0, &entry));
        assert(!nv_gsp_launch_gemm(op, &page, page_va, code, a, b, out+2, 3, 4, 5, 1, &entry));
        assert(!nv_gsp_launch_gemm(op, &page, page_va, code, a, b+1, out, 3, 4, 5, 1, &entry));
        assert(!nv_gsp_launch_gemm(op, &page, page_va, code, a, b, a+28, 3, 4, 5, 1, &entry));
        assert(!nv_gsp_launch_gemm(op, &page, page_va, code, a, b, code+4096, 3, 4, 5, 1, &entry));
        assert(!nv_gsp_launch_gemm(op, &page, page_va, code, a, b, out, 1, 2, UINT32_MAX, 1, &entry));
    }
    uint64_t edge = (1ull<<40) - 18;
    assert(!nv_gsp_launch_gemm(NV_GSP_QUANT, &page, page_va, code, a, edge, out, 1, 1, 33, 1, &entry));
    assert(!nv_gsp_launch_gemm(NV_GSP_QUANT, &page, page_va, code, a+2, b, out, 1, 1, 1, 1, &entry));
    assert(!nv_gsp_launch_gemm(NV_GSP_TILED, &page, page_va, code, a, b+2, out, 1, 1, 1, 1, &entry));
    assert(sizes[0] == 19 && sizes[1] == 20 && sizes[2] == 21);
    assert(entry == 42 && !memcmp(&page, &before, sizeof(page)));
    assert(nv_gsp_launch_batch(NV_GSP_BATCH, &page, page_va, code, a+4, b, out, 8, 127, 896, 1152, 9, &entry));
    static const unsigned tiles[][3] = {
        {16,896,896}, {1152,896,1152}, {4096,896,4864}, {752,4864,896}, {256,1536,2048},
        {1536,1536,1536}, {2416,1536,8960}, {416,8960,1536}, {288,8960,1536}
    };
    for (unsigned dense = 0; dense < 2; dense++) {
        enum nv_gsp_program op = dense ? NV_GSP_PANEL : NV_GSP_TMMA;
        uint64_t w = dense ? packed : packed+8;
        assert(nv_gsp_launch_batch(op, &page, page_va, code, a, w, end, 8, 128, 896, 1152, 9, &entry));
        assert(nv_gsp_launch_batch(op, &page, page_va, code, a, w, a+8*896*(dense ? 2 : 4),
                                   8, 128, 896, 1152, 9, &entry));
        assert(nv_gsp_launch_batch(op, &page, page_va, code, a, w, w+128*(dense ? 1792 : 504),
                                   8, 128, 896, 1152, 9, &entry));
        for (unsigned i = 0; i < sizeof(tiles)/sizeof(tiles[0]); i++) {
            unsigned n = tiles[i][0], k = tiles[i][1], pitch = tiles[i][2];
            for (unsigned rows = 8; rows <= NV_PROMPT_ROWS; rows++) {
                assert(nv_gsp_launch_batch(op, &page, page_va, code, a+16, w, out+4,
                                           rows, n, k, pitch, 19, &entry));
                assert(field(1103,1088) == 128 && field(1141,1137) == 1);
                assert(field(1136,1128) == (dense ? NV_PANEL_REGISTERS : NV_TMMA_REGISTERS));
                assert(field(1085,1077) == (dense ? sizeof(nv_panel_code) : sizeof(nv_tmma_code))/256);
                assert(field(1162,1152) * 128 == (dense ? 19456 : 5120));
                assert(field(1279,1248) == (dense ? (rows+63)/64 : n/16));
                assert(field(1295,1280) == (dense ? (n+127)/128 : (rows+15)/16));
                assert(field(1327,1312) == 1 && page.cbuf[230] == rows && page.cbuf[231] == n);
                assert(page.cbuf[232] == k && page.cbuf[233] == pitch);
                assert(field(607,544) == 19 && !page.fence);
            }
        }
    }
    for (unsigned rows = 1; rows <= NV_PROMPT_ROWS; rows++) {
        assert(nv_gsp_launch_batch(NV_GSP_BATCH, &page, page_va, code, a, b, out, rows, 128, 896, 1152, 9, &entry));
        assert(field(1279,1248) == 32 && field(1295,1280) == (rows+3)/4 && field(1327,1312) == 1);
        assert(field(1136,1128) == 39 && field(1085,1077) == 15);
        assert(page.cbuf[230] == rows && page.cbuf[231] == 128);
        assert(page.cbuf[232] == 896 && page.cbuf[233] == 1152);
        assert(nv_gsp_launch_batch(NV_GSP_BATCH, &page, page_va, code, a, b, out, rows, 256, 1536, 2048, 9, &entry));
        assert(field(1279,1248) == 64 && field(1295,1280) == (rows+3)/4);
        assert(page.cbuf[232] == 1536 && page.cbuf[233] == 2048);
        assert(nv_gsp_launch_batch(NV_GSP_BATCH, &page, page_va, code, a, b, out, rows, 2416, 1536, 8960, 9, &entry));
        assert(nv_gsp_launch_batch(NV_GSP_BATCH, &page, page_va, code, a, b, out, rows, 416, 8960, 1536, 9, &entry));
    }
    assert(nv_gsp_launch_gemm(NV_GSP_ARGMAX, &page, page_va, code, a, b, out+4, 1, 32000, 1, 1, &entry));
    assert(nv_gsp_launch_gemm(NV_GSP_SPLIT128, &page, page_va, code, a, b, a-798720, 12, 128, 8192, 1, &entry));
    assert(nv_gsp_launch_gemm(NV_GSP_MERGE, &page, page_va, code, a, b, a+798720, 12, 128, 8192, 1, &entry));
    assert(nv_gsp_launch_gemm(NV_GSP_NORM, &page, page_va, code, a, b, b+516, 1, 128, 1, 1, &entry));
    assert(nv_gsp_launch_gemm(NV_GSP_Q6_K, &page, page_va, code, a, b+2, out, 1, 3, 256, 1, &entry));
    assert(nv_gsp_launch_gemm(NV_GSP_QUANT, &page, page_va, code, a, edge, out, 1, 1, 31, 1, &entry));
    assert(nv_gsp_launch_gemm(NV_GSP_TENSOR, &page, page_va, code, a+2, edge, out, 1, 3, 3, 1, &entry));
}
#endif

int main(void)
{
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    check_gemm();
    check_q4_attention();
    check_packed_dot();
    check_pack();
    check_fused();
    check_prompt();
#endif
    check_image(NV_GSP_UADD, nv_vector_code, sizeof(nv_vector_code));
    check_image(NV_GSP_FADD, nv_fadd_code, sizeof(nv_fadd_code));
    check_image(NV_GSP_MATMUL, nv_matmul_code, sizeof(nv_matmul_code));
    uint8_t dst[8192];
    memset(dst, 0xa5, sizeof(dst));
    assert(!nv_gsp_program_load(NV_GSP_MATMUL, NULL, sizeof(dst)));
    assert(!nv_gsp_program_load(NV_GSP_FADD, dst, 8191));
    assert(!nv_gsp_program_load((enum nv_gsp_program)-1, dst, 8192));
    assert(!nv_gsp_program_load(NV_GSP_PROGRAM_COUNT, dst, 8192));
    for (unsigned i = 0; i < sizeof(dst); i++) assert(dst[i] == 0xa5);

    const uint32_t vectors[][2] = {{1,1}, {127,1}, {128,1}, {129,2}, {1025,9}, {UINT32_MAX,33554432}};
    for (unsigned i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        uint32_t n = vectors[i][0], blocks = vectors[i][1];
        check(NV_GSP_UADD, n, blocks, sizeof(nv_vector_code), NV_VECTOR_REGISTERS);
        check(NV_GSP_FADD, n, blocks, sizeof(nv_fadd_code), NV_FADD_REGISTERS);
    }
    check(NV_GSP_MATMUL, 16, 1, sizeof(nv_matmul_code), NV_MATMUL_REGISTERS);
    check(NV_GSP_MATMUL, 256, 2, sizeof(nv_matmul_code), NV_MATMUL_REGISTERS);
    check(NV_GSP_MATMUL, 528, 5, sizeof(nv_matmul_code), NV_MATMUL_REGISTERS);

    struct nv_gsp_launch_page before = page;
    uint64_t entry = 23;
    assert(!nv_gsp_launch(NULL, page_va, code, a, b, out, 128, 1, &entry));
    assert(!nv_gsp_launch(&page, page_va, code, a, b, out, 128, 1, NULL));
    assert(!nv_gsp_launch(&page, page_va, code, a, b, out, 128, 0, &entry));
    assert(!nv_gsp_launch(&page, page_va, code, a, b, out, 0, 1, &entry));
    assert(!nv_gsp_launch(&page, page_va+256, code, a, b, out, 128, 1, &entry));
    assert(!nv_gsp_launch(&page, page_va, code+128, a, b, out, 128, 1, &entry));
    assert(!nv_gsp_launch(&page, page_va, code, 0, b, out, 128, 1, &entry));
    assert(!nv_gsp_launch(&page, page_va, code, a, b+1, out, 128, 1, &entry));
    assert(!nv_gsp_launch(&page, page_va, code, a, b, a+508, 128, 1, &entry));
    assert(!nv_gsp_launch(&page, page_va, code, a, b, page_va-4, 128, 1, &entry));
    assert(!nv_gsp_launch(&page, page_va, code, a, b, code+4096, 128, 1, &entry));
    assert(!nv_gsp_launch(&page, page_va, page_va-4096, a, b, out, 128, 1, &entry));
    assert(!nv_gsp_launch(&page, 1ull<<40, code, a, b, out, 128, 1, &entry));
    assert(!nv_gsp_launch(&page, page_va, code, a, b, (1ull<<40)-4, 128, 1, &entry));
    assert(!nv_gsp_launch(&page, page_va, code, a, b, UINT64_MAX-3, 128, 1, &entry));
    assert(!nv_gsp_launch_program((enum nv_gsp_program)-1, &page, page_va, code, a, b, out, 128, 1, &entry));
    assert(!nv_gsp_launch_program((enum nv_gsp_program)3, &page, page_va, code, a, b, out, 128, 1, &entry));
    assert(!nv_gsp_launch_program(NV_GSP_MATMUL, &page, page_va, code, a, b, out, 0, 1, &entry));
    assert(!nv_gsp_launch_program(NV_GSP_MATMUL, &page, page_va, code, a, b, out, 17, 1, &entry));
    /* M=1 needs 16 outputs but still reads all 256 entries of B. */
    assert(!nv_gsp_launch_program(NV_GSP_MATMUL, &page, page_va, code, a, b, b+1020, 16, 1, &entry));
    assert(!nv_gsp_launch_program(NV_GSP_MATMUL, &page, page_va, code, a, (1ull<<40)-1020, out, 16, 1, &entry));
    /* With M=32, A and out expand to 512 values. B stays at 256. */
    assert(!nv_gsp_launch_program(NV_GSP_MATMUL, &page, page_va, code, a, b, a+2044, 512, 1, &entry));
    assert(!nv_gsp_launch_program(NV_GSP_FADD, &page, page_va, code, a, b, b+1024, 512, 1, &entry));
    assert(entry == 23 && !memcmp(&page, &before, sizeof(page)));
    assert(nv_gsp_launch_program(NV_GSP_FADD, &page, page_va, code, a, b, b+64, 16, 1, &entry));
    assert(nv_gsp_launch_program(NV_GSP_MATMUL, &page, page_va, code, a, b, b+1024, 512, 1, &entry));
    assert(nv_gsp_launch_program(NV_GSP_MATMUL, &page, page_va, code, a, (1ull<<40)-1024, out, 16, 1, &entry));
    assert(nv_gsp_launch(&page, page_va, code, a, a+512, (1ull<<40)-512, 128, 1, &entry));
}
"""

nv = ROOT / "kernel/drivers/nvidia"
flags = ("-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
         "-DCONFIG_NVIDIA_COMPUTE_TEST=1", f"-I{nv}", str(nv / "gsp_launch.c"))
run_host_c(HARNESS, "-DCONFIG_NVIDIA_COMPUTE_LIVE=1", *flags)
run_host_c(HARNESS, "-DCONFIG_NVIDIA_COMPUTE_LIVE=1", "-DCONFIG_NVIDIA_TENSOR_TEST=1", *flags)
run_host_c(r"""
#include <assert.h>
#include "gsp_launch.h"
int main(void)
{
    uint8_t image[NV_GSP_PROGRAM_BYTES];
    struct nv_gsp_launch_page page;
    uint64_t entry;
    for (unsigned i = NV_GSP_UADD; i <= NV_GSP_MATMUL; i++) {
        assert(nv_gsp_program_load(i, image, sizeof(image)) == (i == NV_GSP_UADD));
        assert(nv_gsp_launch_program(i, &page, 4096, 8192, 16384, 17408, 18432,
                                     256, 1, &entry) == (i == NV_GSP_UADD));
    }
}
""", *flags)
print("GB205 integer, FP32 and matrix program images, pushbuffer, QMD, arguments, fence and range checks passed")
