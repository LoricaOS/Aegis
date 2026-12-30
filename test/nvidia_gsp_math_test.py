#!/usr/bin/env python3
"""Exercise the resident CEC0 ring using a host FP32 consumer and fake MMIO."""
from c_source import ROOT, run_host_c

HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#define ARCH_H
void arch_wmb(void);
void arch_pause(void);
uint64_t arch_clock_mono_ns(void);
#include "nvidia/gsp_math.c"
#include "nvidia/gsp_math_code.h"

static const uint64_t base = 0x1002100000ull;
static const uint32_t token = 0x40000010;
static _Alignas(4096) uint8_t host[131072];
static _Alignas(4096) uint64_t ring[512];
static uint32_t userd[1024], mmio[1024];
static uint64_t now, previous, extra;
static unsigned barriers, spins, reports, passed, posting;
static int bad_put, pause_complete;
#ifdef CONFIG_NVIDIA_TENSOR_TEST
static void (*compute_pause)(void);
#endif

void printk(const char *fmt, ...)
{
    char line[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (strstr(line, "math verified")) {
        ++reports;
        if (reports == 1)
            assert(strstr(line, "issued=8 retired=8 wraps=0 fadd=6e217685 matmul=598ea545"));
        if (reports == 2)
            assert(strstr(line, "issued=512 retired=512 wraps=1 fadd=e4947685 matmul=97c414c5"));
        if (reports == 3)
            assert(strstr(line, "issued=1024 retired=1024 wraps=2 fadd=8e887685 matmul=97070445"));
    }
    passed += !!strstr(line, "math drained");
}

uint64_t arch_clock_mono_ns(void) { return now; }
void arch_wmb(void)
{
    assert(!mmio[0x90/4]);
    assert(userd[0x8c/4] == ((previous + 3 + extra + (barriers % 2) * posting) & 511));
    if (++barriers % 2 == 0 && bad_put) userd[0x8c/4]--;
}

static void *at(uint64_t addr, size_t n)
{
    assert(addr >= base && addr - base <= sizeof(host) - n && !(addr & 3));
    return host + (addr - base);
}

static uint64_t word64(void *p)
{
    uint64_t n;
    memcpy(&n, p, sizeof(n));
    return n;
}

static float value(const uint32_t *p)
{
    float x;
    memcpy(&x, p, 4);
    return x;
}

enum damage { VALID, NO_OUTPUT, BAD_ROUND, BAD_PRODUCT, BAD_A, BAD_B,
              HEAD, TAIL, STALE, MISSING };

/* Decode the descriptor from the published entry. The consumer uses
 * actual host float operations, independent of the kernel's integer oracle.
 * Signal the final grid first to catch retirement based on the tail alone. */
static void execute(enum damage fault)
{
    assert(mmio[0x90/4] == token && !(barriers & 1));
    assert(userd[0x8c/4] == (previous + extra + 11) % 512);
    mmio[0x90/4] = 0;
    for (int i = 7; i >= 0; i--) {
        uint64_t entry = ring[(previous + extra + 3 + i) % 512];
        assert(entry >> 42 == 12);
        uint32_t *push = at(entry & 0xffffffffffull, 48);
        assert(push[1] == 0xcec0 && push[11] == 9);
        uint32_t *q = at((uint64_t)push[9] << 8, 384);
        uint64_t pc = (word64(q+32) & ((1ull << 53) - 1)) << 4;
        int matrix = i & 1;
        assert(!memcmp(at(pc, 4096), matrix ? nv_matmul_code : nv_fadd_code,
                       matrix ? sizeof(nv_matmul_code) : sizeof(nv_fadd_code)));
        uint64_t cb = (word64(q+42) & ((1ull << 51) - 1)) << 6;
        uint32_t *args = at(cb + 0x380, 28);
        unsigned n = args[6];
        assert(n == (matrix ? 272u : 257u) && q[39] == 3);
        uint32_t *a = at(word64(args), n*4);
        uint32_t *b = at(word64(args+2), matrix ? 1024 : n*4);
        uint32_t *out = at(word64(args+4), n*4);
        uint64_t *fence = at(word64(q+15), 8);
        assert(!*fence && q[17] == (0x80000000u | (uint32_t)(previous+i+1)));
        if (fault != NO_OUTPUT) {
            for (unsigned j = 0; j < n; j++) {
                float answer = 0;
                if (matrix) {
                    for (unsigned k = 0; k < 16; k++)
                        answer += value(&a[(j/16)*16+k]) * value(&b[16*k+j%16]);
                } else {
                    answer = value(a+j) + value(b+j);
                }
                memcpy(out+j, &answer, 4);
            }
        }
        if (i == 2 && fault == BAD_ROUND) out[1]--;
        if (i == 3 && fault == BAD_PRODUCT) out[271]++;
        if (i == 4 && fault == BAD_A) a[256]++;
        if (i == 5 && fault == BAD_B) b[255]++;
        if (i == 6 && fault == HEAD) out[-1]++;
        if (i == 7 && fault == TAIL) out[n]++;
        if (i == 1 && fault == MISSING) continue;
        *fence = q[17] - (i == 1 && fault == STALE);
    }
    previous += 8;
}

void arch_pause(void)
{
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    if (compute_pause) {
        compute_pause();
        return;
    }
#endif
    assert(++spins < 8);
    if (pause_complete) execute(VALID);
    now += 1000000000ull;
}

static void counts(uint64_t expected, uint64_t completed)
{
    uint64_t sent, done;
    nv_gsp_math_counts(&sent, &done);
    assert(sent == expected && done == completed);
}

static void begin(void)
{
    bad_put = pause_complete = spins = barriers = previous = reports = passed = 0;
    extra = 0;
    posting = 8;
    now = 0x967ffe5b;
    memset(ring, 0, sizeof(ring));
    memset(host, 0x5a, sizeof(host));
    userd[0x8c/4] = 0;
    assert(!nv_gsp_math_open(host, base, ring, userd, mmio, token));
    userd[0x8c/4] = 3;
    assert(!nv_gsp_math_open(host, base, ring, userd, mmio, 0));
    assert(!nv_gsp_math_open(host+1, base, ring, userd, mmio, token));
    assert(!nv_gsp_math_open(host, (1ull<<40)-4096, ring, userd, mmio, token));
    assert(nv_gsp_math_open(host, base, ring, userd, mmio, token));
    assert(!nv_gsp_math_open(host, base, ring, userd, mmio, token));
    counts(0, 0);
}

#ifdef CONFIG_NVIDIA_TENSOR_TEST
static const uint64_t pc = 0x1000010000ull, lhs = 0x1000020000ull;
static const uint64_t rhs = 0x1000130000ull, dst = 0x1002140000ull;

static int submit(enum nv_gsp_program op)
{
    posting = 1;
    int ok = nv_gsp_math_gemm(op, pc, lhs, rhs, dst, 33, 17, 35);
    posting = 8;
    return ok;
}

/* Follow the published descriptor to its semaphore. GEMM submissions use
 * the same ring as the eight-grid bursts but a separate fence sequence. */
static uint64_t *consume_io(unsigned blocks, unsigned m, unsigned n, unsigned k,
                            uint64_t input, uint64_t output)
{
    uint64_t old = 3 + previous + extra;
    assert(producer() == old + 1 && userd[0x8c/4] == (old + 1) % 512);
    assert(mmio[0x90/4] == token && !(barriers & 1));
    mmio[0x90/4] = 0;
    uint64_t entry = ring[old % 512];
    assert(entry >> 42 == 12 && (entry & 0xffffffffffull) == base + 0x4000);
    uint32_t *push = at(entry & 0xffffffffffull, 48);
    uint32_t *q = at((uint64_t)push[9] << 8, 384);
    assert(push[1] == 0xcec0 && push[11] == 9 && q[39] == blocks);
    assert(((word64(q+32) & ((1ull << 53) - 1)) << 4) == pc);
    uint32_t *args = at(((word64(q+42) & ((1ull << 51) - 1)) << 6) + 0x380, 36);
    assert(word64(args) == input && word64(args+2) == rhs && word64(args+4) == output);
    assert(args[6] == m && args[7] == n && args[8] == k);
    uint64_t *fence = at(word64(q+15), 8);
    assert(!*fence && word64(q+17) == (0x40000000u | (extra & 0x3fffffffu)));
    ++extra;
    return fence;
}

static uint64_t *consume(unsigned blocks, unsigned m, unsigned n, unsigned k)
{
    return consume_io(blocks, m, n, k, lhs, dst);
}

/* Read from the published GPU addresses. The host may already have filled
 * another bank when we do this, so a premature reuse corrupts the ticket. */
static int chain_damage;
static void consume_chain(void)
{
    assert(mmio[0x90/4] == token);
    mmio[0x90/4] = 0;
    uint64_t old = 3 + extra;
    unsigned count = (userd[0x8c/4] - old) & 511;
    assert(count && count <= 14 && producer() == old + count);
    for (unsigned i = 0; i < count; i++) {
        uint64_t entry = ring[(old+i) % 512];
        unsigned len = entry >> 42;
        assert(len == (i ? 14 : 12));
        uint32_t *push = at(entry & 0xffffffffffull, 4*len);
        assert(push[0] == 0x20012000 && push[1] == 0xcec0);
        if (i)
            assert(push[2] == 0x20012044 && !push[3]);
        assert(push[len-4] == 0x200120ad && push[len-1] == 9);
        uint32_t *q = at((uint64_t)push[len-3] << 8, 384);
        /* After each bank boundary the first grid must perform every
         * invalidation, even when the ring or ticket number wraps. */
        assert((q[14] >> 24 & 63) == (i ? 0x28 : 0x3f));
        assert(q[58] == 9 && q[19] == (1u << 16) && q[9] == 13);
        uint64_t *f = at(word64(q+15), 8);
        assert(!*f && word64(q+17) == (0x40000000u | ((extra+i) & 0x3fffffffu)));
        if (i != 3 || !chain_damage)
            *f = q[17];
        else if (chain_damage == STALE)
            *f = q[17]-1;
    }
    extra += count;
    if (chain_damage == MISSING)
        now += 3000000000ull;
}

static void check_chains(void)
{
    begin();
    const uint64_t delta = 0x1100000004ull;
    assert(!nv_gsp_math_fused(pc, lhs, rhs, dst, 896, delta));
    assert(!barriers && producer() == 3);
    /* All three producers must agree on representation. Their mode
     * words occupy different argument slots. Reuse the same pages in
     * plain mode to catch stale flags on the next request. */
    compute_pause = consume_chain;
    posting = 3;
    assert(!nv_gsp_math_begin(-1) && !nv_gsp_math_begin(3));
    assert(!queue.packed && !queue.chaining && !queue.failed);
    for (unsigned round = 0; round < 6; round++) {
        unsigned packed = round < 2 ? round + 1 : 0;
        unsigned fused = round == 2 || round == 3;
        assert(nv_gsp_math_begin(packed));
        if (packed) {
            assert(!nv_gsp_math_gemm(NV_GSP_NORM, pc, lhs, rhs, dst, 8, 894, 1));
            assert(!nv_gsp_math_gemm(NV_GSP_SWIGLU, pc, lhs, rhs, dst, 1, 4862, 1));
            assert(!nv_gsp_math_fused(pc, lhs, rhs, dst, 896, delta));
        }
        assert(!nv_gsp_math_fused(pc, lhs, rhs, dst, 896, 0));
        assert(!queue.staged && !queue.failed);
        struct nv_gsp_launch_page *p = queue.host->pages[queue.bank];
        if (fused) {
            unsigned width = round == 2 ? 896 : 1536;
            assert(nv_gsp_math_fused(pc, lhs, rhs, dst, width, delta));
            assert(p[0].qmd[39] == 1 && p[0].cbuf[230] == 1 && p[0].cbuf[231] == width);
            assert(p[0].cbuf[232] == 1 && word64(p[0].cbuf+224) == lhs);
            assert(word64(p[0].cbuf+226) == rhs && word64(p[0].cbuf+228) == dst);
        } else {
            assert(nv_gsp_math_gemm(NV_GSP_NORM, pc, lhs, rhs, dst, 8, 896, 1));
            assert(p[0].qmd[39] == 8);
        }
        assert(word64(p[0].cbuf+234) == (fused ? delta : 0));
        assert(nv_gsp_math_gemm(NV_GSP_SWIGLU, pc, lhs, rhs, dst, 1, 8*4864, 1));
        assert(nv_gsp_math_prompt(NV_GSP_COMBINE, pc, lhs, rhs, dst, 14, 64, 1, 8, 0));
        assert(p[0].cbuf[233] == packed && p[1].cbuf[233] == packed);
        assert(p[2].cbuf[233] == 8 && p[2].cbuf[234] == packed);
        assert(nv_gsp_math_finish() && !queue.packed);
    }
    assert(queue.grids == 18 && queue.batches == 6);
    /* Reuse both banks with narrow and dense attention/projection pairs.
     * Only COMBINE gets the representation flag. Other grids retain
     * their own pitch, row count and zeroed extension arguments. */
    const struct {
        enum nv_gsp_program attention;
        unsigned m, n, x, z, mode;
    } chains[] = {
        {NV_GSP_FLASH64,  14,  64,  1, 17, 2},
        {NV_GSP_FLASH128, 12, 128,  2, 17, 2},
        {NV_GSP_MHA64,    14,  64, 14,  2, 1},
        {NV_GSP_MHA128,   12, 128, 12,  2, 1},
    };
    for (unsigned i = 0; i < sizeof(chains)/sizeof(chains[0]); i++) {
        unsigned m = chains[i].m, n = chains[i].n, mode = chains[i].mode;
        unsigned width = m*n;
        assert(nv_gsp_math_begin(mode));
        struct nv_gsp_launch_page *p = queue.host->pages[queue.bank];
        assert(nv_gsp_math_prompt(chains[i].attention, pc, lhs, rhs, dst, m, n, 481, 33, 0));
        assert(nv_gsp_math_prompt(NV_GSP_COMBINE, pc, dst, rhs, lhs, m, n, 481, 33, 0));
        assert(nv_gsp_math_batch(mode == 1 ? NV_GSP_PANEL : NV_GSP_TMMA,
                                 pc, lhs, rhs, dst, 33, 144, width, width));
        assert(p[0].qmd[39] == chains[i].x && p[0].qmd[40] == 2 && p[0].qmd[41] == chains[i].z);
        assert(p[0].cbuf[233] == 33 && !word64(p[0].cbuf+234));
        assert(p[1].cbuf[233] == 33 && word64(p[1].cbuf+234) == mode);
        assert(p[2].qmd[39] == (mode == 1 ? 1 : 9) && p[2].qmd[40] == (mode == 1 ? 2 : 3));
        assert(p[2].cbuf[233] == width && !word64(p[2].cbuf+234));
        assert(nv_gsp_math_finish() && !queue.packed);
    }
    assert(queue.grids == 30 && queue.batches == 10);
    assert(nv_gsp_math_close());
    /* An invalid fused layout must prevent the staged prefix from
     * being published, even if the caller tries to finish the chain. */
    begin();
    assert(nv_gsp_math_begin(0));
    assert(nv_gsp_math_gemm(NV_GSP_NORM, pc, lhs, rhs, dst, 1, 896, 1));
    assert(!nv_gsp_math_fused(pc, lhs, rhs, dst, 896, lhs));
    assert(!nv_gsp_math_finish() && !barriers && producer() == 3);
    assert(!nv_gsp_math_close());
    begin();
    assert(!nv_gsp_math_finish() && nv_gsp_math_begin(0) && !nv_gsp_math_begin(0));
    assert(nv_gsp_math_step(now, now) < 0);
    posting = 14;
    compute_pause = consume_chain;
    queue.gemms = extra = (1ull<<30) - 9;
    userd[0x8c/4] = (3 + extra) & 511;
    for (unsigned i = 0; i < 14*40+5; i++) {
        assert(nv_gsp_math_gemm(NV_GSP_Q4_K, pc, lhs, rhs, dst, 1, 5, 768));
        if (i < 13)
            assert(!barriers && !mmio[0x90/4]);
        if (i == 26)
            assert(queue.active == 14 && queue.staged == 13 && !queue.grids);
    }
    posting = 5;
    assert(nv_gsp_math_finish());
    assert(queue.grids == 565 && queue.batches == 41 && barriers == 82);
    assert(!queue.active && !queue.staged && nv_gsp_math_close());
    for (int fault = 0; fault < 2; fault++) {
        begin();
        assert(nv_gsp_math_begin(0));
        chain_damage = fault ? MISSING : STALE;
        for (unsigned i = 0; i < 7; i++)
            assert(submit(NV_GSP_QUANT));
        posting = 7;
        assert(!nv_gsp_math_finish() && !queue.grids && !queue.batches);
        assert(!nv_gsp_math_begin(0) && !nv_gsp_math_close());
    }
    compute_pause = NULL;
    chain_damage = 0;
    begin();
    assert(nv_gsp_math_begin(0) && submit(NV_GSP_TILED));
    assert(!nv_gsp_math_close() && !barriers); /* never submit from close */
}

static void check_gemm_queue(void)
{
    assert(!submit(NV_GSP_TENSOR) && nv_gsp_math_gemm_poll() < 0);
    begin();
    assert(producer() == 3 && !submit(NV_GSP_FADD));
    assert(!nv_gsp_math_gemm(NV_GSP_TENSOR, pc, lhs, rhs, lhs, 33, 17, 35));
    assert(!nv_gsp_math_gemm(NV_GSP_TILED, pc, lhs, rhs, dst, 1, 0, 1));
    assert(!barriers && !ring[3] && !mmio[0x90/4] && producer() == 3);

    /* A batch owns slot zero before and after GPU completion until
     * the consumer verifies it. Both attempted reuses must fail. */
    for (unsigned i = 0; i < 63; i++) {
        assert(!nv_gsp_math_step(now, now));
        assert(!submit(NV_GSP_QUANT) && nv_gsp_math_gemm_poll() < 0);
        execute(VALID);
        assert(!submit(NV_GSP_TILED));
        assert(!nv_gsp_math_step(now, now));
    }
    assert(producer() == 507 && userd[0x8c/4] == 507);
    const enum nv_gsp_program ops[] = {NV_GSP_TILED, NV_GSP_TENSOR, NV_GSP_QUANT};
    const unsigned blocks[] = {6,4,5};
    for (unsigned i = 0; i < 6; i++) {
        unsigned before = barriers;
        assert(submit(ops[i%3]));
        uint64_t *fence = consume(blocks[i%3], 33, 17, 35);
        assert(!nv_gsp_math_gemm_poll());
        assert(!submit(NV_GSP_TENSOR) && nv_gsp_math_step(now, now) < 0);
        *fence = 0x40000000u + i;
        assert(!submit(NV_GSP_TILED) && barriers == before + 2);
        assert(nv_gsp_math_gemm_poll() == 1 && nv_gsp_math_gemm_poll() < 0);
        counts(504, 504);
    }
    assert(producer() == 513 && userd[0x8c/4] == 1);
    assert(!nv_gsp_math_step(now, now));
    execute(VALID);
    assert(!nv_gsp_math_step(now, now));
    counts(512, 512);
    assert(producer() == 521 && userd[0x8c/4] == 9 && nv_gsp_math_close());

    /* Decode the same launch path used for serially dependent layer math.
     * A second launch cannot reuse the descriptor until the poll retires it. */
    begin();
    const enum nv_gsp_program vector_ops[] = {NV_GSP_NORM, NV_GSP_SWIGLU, NV_GSP_RESIDUAL};
    const unsigned widths[] = {768, 1376, 512};
    const unsigned ctas[] = {1, 11, 4};
    posting = 1;
    for (unsigned i = 0; i < 3; i++) {
        assert(nv_gsp_math_gemm(vector_ops[i], pc, lhs, rhs, dst, 1, widths[i], 1));
        uint64_t *fence = consume(ctas[i], 1, widths[i], 1);
        assert(!nv_gsp_math_gemm_poll());
        assert(!nv_gsp_math_gemm(NV_GSP_RESIDUAL, pc, lhs, rhs, dst, 1, 512, 1));
        *fence = 0x40000000u + i;
        assert(nv_gsp_math_gemm_poll() == 1);
    }
    assert(producer() == 6 && nv_gsp_math_close());

    /* The batched path uses the same ordered semaphore stream, with a
     * non-unit grid height and one extra pitch argument. */
    begin();
    posting = 1;
    assert(!nv_gsp_math_batch(NV_GSP_BATCH, pc, lhs, rhs, dst, 8, 16, 896, 0));
    assert(!nv_gsp_math_batch(NV_GSP_TMMA, pc, lhs, rhs, dst, 7, 16, 896, 1152));
    assert(!nv_gsp_math_batch(NV_GSP_TMMA, pc, lhs, rhs, dst, 8, 15, 896, 1152));
    assert(!nv_gsp_math_batch(NV_GSP_TMMA, pc, lhs+4, rhs, dst, 8, 16, 896, 1152));
    assert(!nv_gsp_math_batch(NV_GSP_TMMA, pc, lhs, rhs+4, dst, 8, 16, 896, 1152));
    assert(!nv_gsp_math_batch(NV_GSP_PANEL, pc, lhs, rhs+8, dst, 8, 16, 896, 1152));
    assert(!nv_gsp_math_batch(NV_GSP_PANEL, pc, lhs, rhs, dst, 8, 16, 896, 2048));
    assert(!nv_gsp_math_batch(NV_GSP_Q4_0, pc, lhs, rhs, dst, 8, 16, 896, 1152));
    assert(!nv_gsp_math_gemm(NV_GSP_TMMA, pc, lhs, rhs, dst, 8, 16, 896));
    assert(producer() == 3 && !barriers);
    for (unsigned rows = 1; rows <= 8; rows++) {
        enum nv_gsp_program op = rows == 8 ? NV_GSP_TMMA : NV_GSP_BATCH;
        assert(nv_gsp_math_batch(op, pc, lhs, rhs, dst, rows, 16, 896, 1152));
        uint64_t *fence = consume(rows == 8 ? 1 : 4, rows, 16, 896);
        assert(queue.host->slots[0].page.qmd[40] == (rows == 8 ? 1 : (rows+3)/4));
        assert((queue.host->slots[0].page.qmd[36] & 2047) == (rows == 8 ? 40 : 8));
        assert(queue.host->slots[0].page.cbuf[233] == 1152);
        assert(!nv_gsp_math_batch(NV_GSP_BATCH, pc, lhs, rhs, dst, 1, 16, 896, 1152));
        assert(!nv_gsp_math_batch(NV_GSP_TMMA, pc, lhs, rhs, dst, 8, 16, 896, 1152));
        assert(!nv_gsp_math_gemm(NV_GSP_GQA, pc, lhs, rhs, dst, 14, 64, 1));
        *fence = 0x40000000u + rows-1;
        assert(nv_gsp_math_gemm_poll() == 1);
    }
    assert(producer() == 11);
    assert(nv_gsp_math_batch(NV_GSP_PANEL, pc, lhs, rhs, dst, 65, 272, 1536, 2048));
    uint64_t *panel_fence = consume(2, 65, 272, 1536);
    assert(queue.host->slots[0].page.qmd[40] == 3);
    assert((queue.host->slots[0].page.qmd[36] & 2047) == 152);
    assert(queue.host->slots[0].page.cbuf[233] == 2048);
    assert(!nv_gsp_math_batch(NV_GSP_PANEL, pc, lhs, rhs, dst, 65, 272, 1536, 2048));
    *panel_fence = 0x40000008u;
    assert(nv_gsp_math_gemm_poll() == 1 && producer() == 12 && nv_gsp_math_close());

    /* Weight uploads pack 16 rows with four Q4_0 tiles per CTA.
     * A second upload must wait for both packed views to retire. */
    begin();
    posting = 1;
    assert(!nv_gsp_math_gemm(NV_GSP_PACK, pc, lhs, rhs, dst, 1, 15, 896));
    assert(!nv_gsp_math_gemm(NV_GSP_PACK, pc, lhs, rhs, dst+4, 1, 16, 896));
    assert(!nv_gsp_math_gemm(NV_GSP_PACK, pc, lhs, rhs+4, dst, 1, 16, 896));
    assert(!nv_gsp_math_gemm(NV_GSP_PACK, pc, lhs, dst-8056, dst, 1, 16, 896));
    const uint64_t large = 0x1100200000ull;
    assert(!nv_gsp_math_gemm(NV_GSP_PACK, pc, large, rhs, dst, 1, 432, 8960));
    assert(producer() == 3 && !barriers);
    assert(nv_gsp_math_gemm(NV_GSP_PACK, pc, lhs, rhs, dst, 1, 16, 896));
    uint64_t *packed_fence = consume(7, 1, 16, 896);
    assert(!nv_gsp_math_gemm_poll());
    assert(!nv_gsp_math_gemm(NV_GSP_PACK, pc, lhs, rhs, dst, 1, 16, 896));
    *packed_fence = 0x40000000u;
    assert(nv_gsp_math_gemm_poll() == 1);
    assert(nv_gsp_math_gemm(NV_GSP_PACK, pc, large, rhs, dst, 1, 416, 8960));
    packed_fence = consume_io(1820, 1, 416, 8960, large, dst);
    *packed_fence = 0x40000001u;
    assert(nv_gsp_math_gemm_poll() == 1 && nv_gsp_math_close());

    /* The 128 partial winners must be visible before the second grid can
     * reuse its descriptor. Check both passes across a ring wrap. */
    begin();
    posting = 1;
    queue.gemms = extra = 508;
    userd[0x8c/4] = 511;
    for (unsigned i = 0; i < 2; i++) {
        uint32_t groups = i ? 1 : 128;
        assert(nv_gsp_math_gemm(NV_GSP_ARGMAX, pc, i ? dst : lhs, rhs,
                                i ? lhs + 4*(151936+3) : dst, groups, 151936, 1));
        uint64_t *fence = consume_io(groups, groups, 151936, 1,
                                     i ? dst : lhs, i ? lhs + 4*(151936+3) : dst);
        assert(!nv_gsp_math_gemm_poll());
        assert(!nv_gsp_math_gemm(NV_GSP_ARGMAX, pc, lhs, rhs, dst, 1, 151936, 1));
        *fence = 0x40000000u + 508 + i;
        assert(nv_gsp_math_gemm_poll() == 1);
    }
    assert(producer() == 513 && userd[0x8c/4] == 1 && nv_gsp_math_close());

    /* Three full 1.5B attention batches: the first split lands in slot
     * 511 and its merge in slot zero. No descriptor or partial can be
     * reused until its own semaphore retires, even after further wraps. */
    begin();
    posting = 1;
    queue.gemms = extra = 508;
    userd[0x8c/4] = 511;
    for (unsigned i = 0; i < 3*28*8; i++) {
        unsigned k = 8169 + (i/(28*8))*8 + i%8;
        assert(nv_gsp_math_gemm(NV_GSP_SPLIT128, pc, lhs, rhs, dst, 12, 128, k));
        uint64_t *fence = consume(3, 12, 128, k);
        assert(queue.host->slots[0].page.qmd[40] == 128);
        assert(!nv_gsp_math_gemm_poll());
        assert(!nv_gsp_math_gemm(NV_GSP_MERGE, pc, dst, rhs, lhs, 12, 128, k));
        *fence = 0x40000000u + 508 + 2*i;
        assert(nv_gsp_math_gemm_poll() == 1);
        assert(nv_gsp_math_gemm(NV_GSP_MERGE, pc, dst, rhs, lhs, 12, 128, k));
        fence = consume_io(3, 12, 128, k, dst, lhs);
        assert(queue.host->slots[0].page.qmd[40] == 1);
        assert(!nv_gsp_math_gemm_poll());
        assert(!nv_gsp_math_gemm(NV_GSP_SPLIT128, pc, lhs, rhs, dst, 12, 128, k));
        *fence = 0x40000000u + 509 + 2*i;
        assert(nv_gsp_math_gemm_poll() == 1);
    }
    assert(producer() == 1855 && userd[0x8c/4] == 319 && nv_gsp_math_close());

    /* A sustained projection-only workload, starting one complete ring
     * before the hardware fence sequence rolls over. The software ticket
     * continues across the rollover. Skip the last three warps of CTA 2. */
    begin();
    queue.gemms = extra = (1ull << 30) - 512;
    posting = 1;
    for (unsigned i = 0; i < 18492; ++i) {
        enum nv_gsp_program op = i & 1 ? NV_GSP_Q6_K : NV_GSP_Q4_K;
        assert(nv_gsp_math_gemm(op, pc, lhs, rhs, dst, 1, 5, 768));
        uint64_t *fence = consume(2, 1, 5, 768);
        assert(!nv_gsp_math_gemm_poll());
        *fence = 0x40000000u | ((i - 512u) & 0x3fffffffu);
        assert(nv_gsp_math_gemm_poll() == 1);
    }
    counts(0, 0);
    assert(userd[0x8c/4] == 63 && nv_gsp_math_close() && passed == 1);

    for (unsigned stale = 0; stale <= 1; stale++) {
        begin();
        assert(submit(NV_GSP_TENSOR));
        uint64_t *fence = consume(4, 33, 17, 35);
        if (stale) {
            *fence = 0x40000001u;
        } else {
            now += 2999999999ull;
            assert(!nv_gsp_math_gemm_poll());
            ++now;
        }
        assert(nv_gsp_math_gemm_poll() < 0);
        *fence = 0x40000000u;
        assert(nv_gsp_math_gemm_poll() < 0 && !submit(NV_GSP_QUANT));
        assert(nv_gsp_math_step(now, now) < 0 && barriers == 2);
        assert(!nv_gsp_math_close() && !passed);
    }
    begin();
    bad_put = 1;
    assert(!submit(NV_GSP_TILED) && !mmio[0x90/4] && producer() == 3);
    assert(!submit(NV_GSP_TILED) && barriers == 2 && nv_gsp_math_gemm_poll() < 0);
    assert(!nv_gsp_math_close() && !passed);
    begin();
    assert(submit(NV_GSP_QUANT));
    consume(5, 33, 17, 35);
    assert(!nv_gsp_math_close() && !passed); /* outstanding, unpolled GEMM */

    begin();
    queue.gemms = UINT64_MAX - 3;
    assert(producer() == UINT64_MAX && !submit(NV_GSP_TENSOR));
    assert(nv_gsp_math_step(now, now) < 0 && !barriers && !mmio[0x90/4]);
    assert(!nv_gsp_math_close());
}
#endif

int main(void)
{
#ifdef CONFIG_NVIDIA_TENSOR_TEST
    check_gemm_queue();
    check_chains();
#endif
    begin();
    uint64_t start = now;
    for (unsigned i = 0; i < 128; i++) {
        assert(!nv_gsp_math_step(now, start));
        counts(i*8 + 8, i*8);
        assert(!nv_gsp_math_step(now, start) && barriers == 2*(i+1));
        counts(i*8 + 8, i*8);
        execute(VALID);
        now += 10000000;
        assert(nv_gsp_math_step(now, start) == (i == 127));
        counts(i*8 + 8, i*8 + 8);
    }
    assert(reports == 3 && userd[0x8c/4] == 3);
    assert(nv_gsp_math_step(now + 999999999, start) == 1);
    counts(1024, 1024);
    now += 1000000000;
    assert(!nv_gsp_math_step(now, start));
    pause_complete = 1;
    assert(nv_gsp_math_close() && passed == 1 && spins == 1);
    counts(1032, 1032);
    assert(nv_gsp_math_step(now, start) < 0 && !nv_gsp_math_close());

    for (enum damage f = NO_OUTPUT; f <= MISSING; f++) {
        begin();
        assert(!nv_gsp_math_step(now, now));
        execute(f);
        if (f == MISSING) {
            assert(!nv_gsp_math_step(now + 2999999999ull, now));
            now += 3000000000ull;
        }
        assert(nv_gsp_math_step(now, now) < 0);
        assert(nv_gsp_math_step(now, now) < 0 && barriers == 2);
        assert(!nv_gsp_math_close() && !passed);
        counts(8, 0);
    }
    begin();
    bad_put = 1;
    assert(nv_gsp_math_step(now, now) < 0 && !mmio[0x90/4]);
    assert(!nv_gsp_math_close() && !passed);
    counts(0, 0);
    begin();
    assert(!nv_gsp_math_step(now, now));
    assert(!nv_gsp_math_close() && !passed && spins == 3);
    counts(8, 0);

    /* Rebase an empty test queue just before a 32-bit ticket rollover. */
    mmio[0x90/4] = 0;
    begin();
    previous = queue.issued = queue.retired = (1ull << 32) - 8;
    userd[0x8c/4] = 507;
    reports = 3;
    assert(!nv_gsp_math_step(now, now));
    execute(VALID);
    assert(nv_gsp_math_step(now, now) == 1);
    counts(1ull<<32, 1ull<<32);
    assert(nv_gsp_math_close() && passed);
    return 0;
}
"""
k = ROOT / "kernel"
for flags in ([], ["-DCONFIG_NVIDIA_TENSOR_TEST=1"]):
    run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
               "-DCONFIG_NVIDIA_COMPUTE_LIVE=1", *flags, f"-I{k / 'drivers'}", f"-I{k / 'core'}",
               f"-I{k / 'arch/x86_64'}", str(k / "drivers/nvidia/gsp_launch.c"))
print("GB205 mixed FP32 and GEMM queue, ring wraps, matrix values, failure and drain checks passed")
