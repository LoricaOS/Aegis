#!/usr/bin/env python3
"""Exercise the resident GPU projection path with byte-exact CAB5 and delayed grids."""
import platform

from c_source import ROOT, run_host_c

HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#define ARCH_H
static uint64_t now;
static uint64_t arch_clock_mono_ns(void) { return now; }
static void arch_pause(void) { now++; }
#include "nvidia/gsp_projection.c"
static char report[2048];
void printk(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    size_t left = sizeof(report) - strlen(report);
    int n = vsnprintf(report + strlen(report), left, fmt, ap);
    va_end(ap);
    assert(n >= 0 && (size_t)n < left);
}

static struct nv_projection job;
static struct nv_heap cpu, video;
static struct nv_ce_queue ce;
static struct nv_region stage;
static _Alignas(4096) uint8_t ram[576*1024], vram[NV_GSP_VIDEO_BYTES];
static uint8_t original[3][NV_PROJECTION_BYTES];
static enum { OK, COPY_FAIL, GRID_FAIL, POLL_FAIL, DROP_DOWNLOAD, BAD_GUARD, SLOW } fault;
static unsigned transfers, fences, busy, launches, code_loads, downloads;
static enum { VALID, EMPTY, NONFINITE, LEFT, RIGHT, NO_COPY } pick_fault;
static unsigned token_grids[NV_GSP_PROGRAM_COUNT], token_logits, pending_merge, fail_tmma, chain;
static unsigned scattered, gapped;
/* Back only the expert slots under test, including both sides of the
 * 2304 MiB boundary and the final slot above the 32-bit offset range. */
static const unsigned slots[] = {
    0, 4095, 4096, 8191, 73, 7290, 7, 8101,
    420, 421, 422, 423, 424, 425, 426, 427,
    228, 229, 230, 231, 232, 233, 234, 235,
};
static uint8_t experts[24][576*1024];
static unsigned group_tiles, readback, operand_bytes, expert_grids, fail_chain;
static unsigned dense_order;

static uint8_t *expert_ptr(uint64_t va, uint32_t bytes)
{
    assert(va >= video.end);
    uint64_t rel = va - video.end;
    unsigned off = rel % sizeof(experts[0]);
    assert(bytes <= sizeof(experts[0]) - off);
    for (unsigned i = 0; i < 24; ++i)
        if (rel / sizeof(experts[0]) == slots[i])
            return experts[i] + off;
    assert(0 && "unrequested expert slot");
    return NULL;
}

static uint8_t *ptr(struct nv_region r, uint32_t bytes)
{
    uint64_t va;
    assert(nv_range(r.heap, r.buffer, r.offset, bytes, &va));
    if (r.heap == &cpu) return ram + (va - cpu.base);
    if (va >= video.end) {
        unsigned bank = va >= video.end + (2304ull << 20);
        assert(r.heap == &ce.experts[bank]);
        return expert_ptr(va, bytes);
    }
    assert(r.heap == &video);
    return vram + (va - video.base);
}

int nv_ce_submit(struct nv_ce_queue *q, const struct nv_ce_blit *blits, unsigned count)
{
    assert(q == &ce && !busy && !chain && count && count <= (job.op == NV_TOKEN ? 3 : 2));
    fences += count;
    if (++transfers == 2 && fault == COPY_FAIL) return 0;
    for (unsigned i = 0; i < count; i++) {
        const struct nv_ce_blit *x = &blits[i];
        if (job.op == NV_TOKEN && job.decoder.prompt_rows && x->dst.heap == &video &&
            x->dst.offset >= QKV && x->dst.offset < CONTEXT) {
            int big = job.decoder.dim == 1536;
            unsigned pitch = big ? 8704 : 4864, width = big ? 512 : 256;
            unsigned rows = job.decoder.prompt_rows;
            unsigned tail = (rows * (big ? 6144 : 3584)) % stage.buffer.size;
            if (tail + width*rows > stage.buffer.size) tail = 0;
            unsigned first = (x->dst.offset - (QKV + pitch - width))/pitch;
            unsigned limit = stage.buffer.size / width;
            assert(first == scattered && first < rows && first % limit == 0);
            assert(i == !!tail && count == 1u + !!tail && x->lines == (rows-first > limit ? limit : rows-first));
            assert(x->width == width && x->src_pitch == width);
            assert(x->dst_pitch == (x->lines == 1 ? width : pitch));
            assert(x->dst.offset == QKV + pitch - width + first*pitch);
            assert(x->src.heap == &cpu && x->src.offset == tail);
            uint8_t *dst = ptr(x->dst, (x->lines-1)*pitch+width);
            uint8_t *src = ptr(x->src, x->lines*width);
            assert(!memcmp(src, job.rotation + first*(width/4), x->lines*width));
            for (unsigned r = 0; r < x->lines; r++)
                memcpy(dst+r*pitch, src+r*width, width);
            scattered += x->lines;
            continue;
        }
        assert(x->lines == 1 && x->src_pitch == x->width && x->dst_pitch == x->width);
        uint8_t *dst = ptr(x->dst, x->width);
        uint8_t *src = ptr(x->src, x->width);
        if (x->dst.heap == &cpu) {
            assert(!busy && (job.op == NV_TOKEN || job.op == NV_Q4_ATTENTION ||
                             job.op == NV_GDN_SEED || job.op == NV_GDN_ADVANCE ||
                             job.op == NV_GDN_DOWNLOAD || job.op == NV_DOT_GROUP ||
                             job.op == NV_EXPERT_CHAIN ||
                             launches == downloads+1));
            downloads++;
            readback += x->width;
            if (job.op == NV_TOKEN && job.decoder.select) {
                assert(x->width == 16 && x->src.offset == LOGITS + 607752 && !x->dst.offset);
                if (pick_fault == NO_COPY) continue;
            }
            if (fault == DROP_DOWNLOAD) continue;
        } else if ((job.op == NV_DOT_GROUP || job.op == NV_EXPERT_CHAIN) && x->dst.offset == INPUT) {
            operand_bytes += x->width;
        } else if ((job.op == NV_Q4_ATTENTION || job.op == NV_GDN_SEED || job.op == NV_GDN_ADVANCE ||
                    job.op == NV_GDN_DOWNLOAD) && x->dst.offset >= Q4_QUERY) {
            operand_bytes += x->width;
        } else if (x->dst.heap == &video && x->dst.offset < CODE && stage.buffer.size == sizeof ram) {
            assert(!code_loads && !x->dst.offset && x->width == 212*1024);
            code_loads++;
        } else if (x->dst.heap == &video && x->dst.offset < CODE) {
            static const unsigned offsets[] = {0, 48, 96, 144, 188, 212};
            assert(code_loads < 5 && x->dst.offset == 1024 * offsets[code_loads]);
            assert(x->width == 1024*(offsets[code_loads+1]-offsets[code_loads]));
            code_loads++;
        }
        memcpy(dst, src, x->width);
    }
    if (fault == SLOW) now += 2000000000ull;
    return 1;
}

/* The large layout has 16 resident slices but just five matrices per
 * layer. A gap after Q and halfway through the gate adds two grids.
 * Keep these expectations independent of the driver's merge algorithm. */
static void qwen_grid(enum nv_gsp_program op, unsigned index, uint32_t a, uint64_t b, uint32_t out,
                      uint32_t n, uint32_t k, uint32_t pitch)
{
    struct nv_decoder *d = &job.decoder;
    unsigned tile, part, start, width, stride, down;
    if (d->dim == 1536) {
        static const struct { unsigned first, width, dst; } layouts[][7] = {
            {{0,2048,RAW_QKV}, {3,1536,DELTA}, {4,8960,GATE},
             {8,8960,UP}, {12,1536,DELTA}},
            {{0,1536,RAW_QKV}, {1,512,RAW_QKV+6144}, {3,1536,DELTA},
             {4,4832,GATE}, {6,4128,GATE+4*4832}, {8,8960,UP}, {12,1536,DELTA}}
        };
        unsigned per_layer = gapped ? 7 : 5;
        unsigned slot = index % per_layer;
        part = layouts[gapped][slot].first;
        tile = index/per_layer * 16 + part;
        width = layouts[gapped][slot].width;
        start = layouts[gapped][slot].dst;
        down = 12;
    } else {
        /* All small-model handles have the same offset. Each must
         * launch independently, including the two ragged gate tiles. */
        static const unsigned starts[] = {RAW_QKV, RAW_QKV+3584, RAW_QKV+4096, DELTA,
            GATE, GATE+16384, UP, UP+16384, DELTA, DELTA+752*4};
        part = index % 10;
        tile = index;
        width = d->tiles[tile].n;
        start = index == 5 ? GATE + 4*d->tiles[4].n : starts[part];
        down = 8;
    }
    assert(tile < d->layer_tiles && b == (op == NV_GSP_PANEL ?
           NV_GSP_VIDEO_BYTES + (1ull<<30) + ((uint64_t)d->tiles[tile].offset/18)*64 :
           (op == NV_GSP_TMMA ? NV_GSP_VIDEO_BYTES : MODEL) + d->tiles[tile].offset));
    assert(out == start && n == width && k == (part >= down ? d->ff : d->dim));
    assert(a == (part == 3 ? CONTEXT : part >= down ? ACTIVATION : NORMAL));
    stride = part < 3 ? (d->dim == 1536 ? 2048 : 1152) :
             (part >= 4 && part < down) ? d->ff : d->dim;
    assert(pitch == (d->prompt_rows ? stride : 0));
    if (part == 3 && d->prompt_rows)
        assert(token_grids[NV_GSP_COMBINE] == token_grids[NV_GSP_PREPARE]);
}

/* Exercise the real launch builder for every grid in the decoder. Track
 * destinations independently of the driver and emulate only score stores. */
static void token_grid(enum nv_gsp_program op, uint32_t a, uint64_t b, uint32_t out,
                       uint32_t m, uint32_t n, uint32_t k, uint32_t pitch)
{
    struct nv_decoder *d = &job.decoder;
    unsigned index = token_grids[op]++;
    unsigned rows = d->prompt_rows ? d->prompt_rows : 1;
    int big = d->dim == 1536;
    unsigned qkv = big ? 2048 : 1152;
    assert((op == NV_GSP_MERGE) == !!pending_merge);
    if (op == NV_GSP_ARGMAX) {
        assert(d->select && index < 2 && k == 1 && n == token_logits && b == NORMAL);
        if (!index) {
            assert(a == LOGITS && out == PARTIAL && m == 128);
            uint32_t guard;
            memcpy(&guard, vram+a, 4);
            assert(guard == UINT32_MAX);
            memcpy(&guard, vram+a+4*(n+1), 4);
            assert(guard == UINT32_MAX);
        } else {
            assert(a == PARTIAL && out == LOGITS+4*(n+3) && m == 1);
            uint32_t result[4];
            memcpy(result, vram + out - 4, sizeof(result));
            for (unsigned i = 0; i < 4; i++) assert(result[i] == UINT32_MAX);
            if (pick_fault == EMPTY) return;
            result[1] = n-1;
            result[2] = pick_fault == NONFINITE ? 0x7f800000 : 0x3f800000;
            if (pick_fault == LEFT) result[0] = 0;
            if (pick_fault == RIGHT) result[3] = 0;
            memcpy(vram + out - 4, result, sizeof(result));
        }
    } else if (op == NV_GSP_GQA || op == NV_GSP_GQA128 || op == NV_GSP_SPLIT64 ||
               op == NV_GSP_SPLIT128 || op == NV_GSP_MERGE) {
        unsigned serial = big ? NV_GSP_GQA128 : NV_GSP_GQA;
        unsigned split = big ? NV_GSP_SPLIT128 : NV_GSP_SPLIT64;
        unsigned row = token_grids[serial] + token_grids[split] - 1;
        unsigned r = row % rows, layer = row / rows;
        unsigned ctx = CONTEXT + r * (big ? 6144 : 3584);
        unsigned cache_stride = big ? 2048 : 1024;
        assert(!d->prompt_rows && d->qwen && m == (big ? 12 : 14) && n == (big ? 128 : 64));
        assert(k == d->position+r+1 && k <= 8192 && layer < d->layers);
        unsigned partial = 4*m*(1+(k-1)/64)*(n+2);
        if (op == NV_GSP_MERGE) {
            assert(a == WEIGHTS && b == NORMAL && out == ctx);
            assert(pending_merge == k && token_grids[op] == token_grids[split]);
            assert(vram[a] == (uint8_t)row && vram[a+partial-1] == (uint8_t)~row);
            pending_merge = 0;
            return;
        }
        assert(op == (k >= 256 ? split : serial));
        assert(a == QKV+r*(big ? 8704 : 4864) && b == KV + layer*8192*cache_stride);
        assert(!memcmp(vram + a + qkv*4, job.rotation + r*n, 4*n));
        assert(b + k*cache_stride <= SCALE);
        if (big && k == 8192 && layer == 27) assert(b + k*2048 == SCALE);
        assert(token_grids[NV_GSP_RESIDUAL] == layer+1);
        assert(token_grids[NV_GSP_NORM] == layer*2+1);
        if (k < 256) {
            assert(out == ctx);
        } else {
            assert(out == WEIGHTS && out >= INPUT + 393216 && out + partial <= MODEL);
            vram[out] = (uint8_t)row;
            vram[out+partial-1] = (uint8_t)~row;
            pending_merge = k;
        }
    } else if (op == NV_GSP_ATTENTION) {
        assert(!d->qwen && m == 2 && n == 16 && k == d->position+1);
        assert(a == QKV && b == KV && out == CONTEXT);
        assert(!memcmp(vram + QKV + 384, job.rotation, 64));
    } else if (op == NV_GSP_RESIDUAL && d->prompt_rows) {
        assert(n == rows*d->dim && m == 1 && b == DELTA);
        assert(index%2 ? (a == RESIDUAL && out == INPUT) : (a == INPUT && out == RESIDUAL));
    } else if (op == NV_GSP_RESIDUAL && d->qwen) {
        assert(index < d->layers);
        assert(a == RAW_QKV && b == BIAS + index*4*qkv && out == QKV && n == qkv);
        assert(!memcmp(vram + b, d->bias + index*qkv, 4*qkv));
    } else if (op == NV_GSP_NORM) {
        assert(m == rows);
        if (!index) assert(!memcmp(vram + INPUT, job.prompt, m*n*4));
        assert(b == SCALE + index*4*(d->dim+1) && n == d->dim && out == NORMAL);
        assert(!memcmp(vram + b, d->norms + index*(n+1), 4*(n+1)));
    } else if (op == NV_GSP_SWIGLU) {
        assert(a == GATE && b == UP && out == ACTIVATION && n == rows*d->ff);
    } else if ((op == NV_GSP_Q4_0 || op == NV_GSP_BATCH || op == NV_GSP_TMMA || op == NV_GSP_PANEL) && d->qwen) {
        assert((op != NV_GSP_Q4_0) == !!d->prompt_rows);
        if (d->prompt_rows) index = token_grids[NV_GSP_PANEL] + token_grids[NV_GSP_TMMA] + token_grids[NV_GSP_BATCH] - 1;
        assert(m == rows);
        qwen_grid(op, index, a, b, out, n, k, pitch);
    } else if (out >= LOGITS) {
        assert(op == (big ? NV_GSP_Q6_K : d->qwen ? NV_GSP_Q8_0 : NV_GSP_Q4_0));
        assert(out == LOGITS + 4*(token_logits + 1) && a == NORMAL && k == d->dim);
        if (big) {
            assert(index <= gapped && b == MODEL + d->tiles[448+index].offset);
            assert(n == (gapped ? (index ? 150272 : 1664) : 151936));
        }
        for (unsigned i = 0; i < n; i++) {
            uint32_t word;
            memcpy(&word, vram + out + 4*i, 4);
            assert(word == UINT32_MAX);
            word = d->position + token_logits++;
            memcpy(vram + out + 4*i, &word, 4);
        }
    }
}

static int packed_chain;
#ifdef CONFIG_NVIDIA_FP16_PREFILL
#define USE_PANEL(rows) ((rows) >= 128)
#else
#define USE_PANEL(rows) 0
#endif
int nv_gsp_math_begin(int packed)
{
    if (job.op == NV_DOT_GROUP || job.op == NV_EXPERT_CHAIN) {
        assert(!chain && !busy && !packed && !group_tiles && !expert_grids);
        chain = 1;
        return 1;
    }
    assert(job.op == NV_TOKEN && !chain && !busy && !pending_merge);
    assert(scattered == job.decoder.prompt_rows);
    scattered = 0;
    int expected = USE_PANEL(job.decoder.prompt_rows) ? 1 : job.decoder.prompt_rows >= 8 ? 2 : 0;
    for (unsigned i = 0; i < job.decoder.layer_tiles; i++)
        if (job.decoder.tiles[i].n % 16) expected = 0;
    assert(packed == expected);
    packed_chain = packed;
    chain = 1;
    return 1;
}

int nv_gsp_math_finish(void)
{
    assert(chain && !busy && !pending_merge);
    chain = 0;
    if (job.op == NV_DOT_GROUP) {
        assert(group_tiles == job.group.count * (job.group.tokens ? job.group.tokens : 1));
        return !fail_chain;
    }
    if (job.op == NV_EXPERT_CHAIN) {
        assert(expert_grids == 3);
        return !fail_chain;
    }
    if (fail_tmma && token_grids[NV_GSP_TMMA]) {
        busy = 1;
        return 0;
    }
    return 1;
}

int nv_gsp_math_prompt(enum nv_gsp_program op, uint64_t code, uint64_t a, uint64_t b, uint64_t out,
                       uint32_t m, uint32_t n, uint32_t k, uint32_t rows, uint64_t cache)
{
    struct nv_decoder *d = &job.decoder;
    int big = d->dim == 1536;
    enum nv_gsp_program flash = packed_chain == 1 ? (big ? NV_GSP_MHA128 : NV_GSP_MHA64) : big ? NV_GSP_FLASH128 : NV_GSP_FLASH64;
    unsigned index = token_grids[op]++;
    unsigned stride = big ? 2048 : 1024, qkv = big ? 8192 : 4608;
    unsigned groups = (k + rows + 510) / 512, partial = 4*rows*m*groups*(n+2);
    uint64_t start = video.base + KV + index * stride * 8192;
    assert(chain && !busy && job.op == NV_TOKEN && index < d->layers && code_loads == 5);
    assert(rows == d->prompt_rows && k == d->position+1 && k+rows-1 <= 8192);
    assert(m == (big ? 12 : 14) && n == (big ? 128 : 64));
    struct nv_gsp_launch_page page;
    uint64_t entry, embedded;
    assert(nv_gsp_launch_prompt(op, &page, 0x1300000000ull, code, a, b, out,
                                m, n, k, rows, cache, 0x40000000u + launches, &entry));
    uint8_t expected[NV_GSP_LARGE_PROGRAM_BYTES];
    assert(nv_gsp_program_load(op, expected, nv_gsp_program_bytes(op)));
    assert(!memcmp(vram + (code-video.base), expected, nv_gsp_program_bytes(op)));
    assert(page.cbuf[230] == m && page.cbuf[231] == n && page.cbuf[232] == k);
    memcpy(&embedded, page.cbuf + 234, 8);
    assert(page.cbuf[233] == rows && embedded == cache);
    assert(page.qmd[39] == (op == NV_GSP_PREPARE ? (big ? 8 : 5) : op == flash ? (packed_chain == 1 ? m : n/64) : (big ? 3 : 4)));
    assert(page.qmd[40] == (op == NV_GSP_PREPARE ? rows : op == flash ? groups : 1));
    assert(page.qmd[41] == (op == NV_GSP_PREPARE ? 1 :
            op == flash ? (packed_chain == 1 ? (rows+31)/32 : (rows+1)/2) : rows));
    if (op == NV_GSP_PREPARE) {
        assert(token_grids[NV_GSP_COMBINE] == index && token_grids[flash] == index);
        assert(a == video.base + RAW_QKV && out == video.base + QKV);
        assert(b == video.base + BIAS + index*qkv);
        assert(!memcmp(vram + (b-video.base), d->bias + index*qkv/4, qkv));
        assert(cache == start + d->position*stride && cache + rows*stride <= video.base + SCALE);
        if (big && index == 27 && d->position+rows == 8192)
            assert(cache + rows*stride == video.base + SCALE);
        for (unsigned r = 0; r < rows; r++)
            assert(!memcmp(vram + QKV + qkv + r*(qkv+4*n), job.rotation + r*n, 4*n));
    } else if (op == flash) {
        assert(token_grids[NV_GSP_PREPARE] == index+1 && token_grids[NV_GSP_COMBINE] == index);
        assert(a == video.base + QKV && b == start && !cache);
        assert(out == video.base + GATE && GATE + partial <= LOGITS);
        vram[GATE] = index;
        vram[GATE+partial-1] = ~index;
    } else {
        assert(op == NV_GSP_COMBINE && token_grids[flash] == index+1);
        assert(a == video.base + GATE && b == video.base + NORMAL && !cache);
        assert(out == video.base + CONTEXT && out + 4*rows*m*n <= video.base + DELTA);
        assert(vram[GATE] == index && vram[GATE+partial-1] == (uint8_t)~index);
    }
    launches++;
    return 1;
}

int nv_gsp_math_batch(enum nv_gsp_program op, uint64_t code, uint64_t a, uint64_t b, uint64_t out,
                      uint32_t m, uint32_t n, uint32_t k, uint32_t pitch)
{
    struct nv_gsp_launch_page page;
    uint64_t entry;
    assert(job.op == NV_TOKEN && chain && !busy && m == job.decoder.prompt_rows && code_loads == 5);
    int tensor = packed_chain;
    if (tensor) assert(m >= 8 && n % 16 == 0);
    assert(op == (tensor == 1 ? NV_GSP_PANEL : tensor ? NV_GSP_TMMA : NV_GSP_BATCH));
    assert(nv_gsp_launch_batch(op, &page, 0x1300000000ull, code, a, b, out, m, n, k, pitch,
                               0x40000000u + launches, &entry));
    assert(page.qmd[39] == (tensor == 1 ? (m+63)/64 : tensor ? n/16 : (n+3)/4));
    assert(page.qmd[40] == (tensor == 1 ? (n+127)/128 : tensor ? (m+15)/16 : (m+3)/4) && page.qmd[41] == 1);
    assert((page.qmd[36] & 2047) == (tensor == 1 ? 152 : tensor ? 40 : 8));
    assert(page.cbuf[233] == pitch && page.cbuf[230] == m && page.cbuf[231] == n && page.cbuf[232] == k);
    uint8_t expected[NV_GSP_LARGE_PROGRAM_BYTES];
    assert(nv_gsp_program_load(op, expected, nv_gsp_program_bytes(op)));
    assert(!memcmp(vram + (code - video.base), expected, nv_gsp_program_bytes(op)));
    token_grid(op, a-video.base, b-video.base, out-video.base, m, n, k, pitch);
    launches++;
    return 1;
}

int nv_gsp_math_fused(uint64_t code, uint64_t a, uint64_t b, uint64_t out,
                      uint32_t n, uint64_t delta)
{
    struct nv_decoder *d = &job.decoder;
    assert(chain && !busy && job.op == NV_TOKEN && d->qwen && !d->prompt_rows && !packed_chain);
    unsigned index = token_grids[NV_GSP_NORM];
    assert(index && index <= 2*d->layers && token_grids[NV_GSP_SWIGLU] == index/2);
    /* Odd norms consume the attention output, even norms the down
     * projection. DELTA must already include the final tile of each. */
    unsigned layer_grids = d->dim == 896 ? 10 : gapped ? 7 : 5;
    unsigned through_attention = d->dim == 896 ? 4 : gapped ? 3 : 2;
    assert(token_grids[NV_GSP_Q4_0] == (index/2)*layer_grids +
           (index%2 ? through_attention : 0));
    assert(a == video.base+INPUT && delta == video.base+DELTA && out == video.base+NORMAL);
    assert(b == video.base+SCALE+index*4*(d->dim+1) && n == d->dim);
    struct nv_gsp_launch_page page;
    uint64_t entry, encoded;
    assert(nv_gsp_launch_fused(&page, 0x1300000000ull, code, a, b, out, n, delta,
                               0x40000000u + launches, &entry));
    memcpy(&encoded, page.cbuf+234, 8);
    assert(encoded == delta && !page.cbuf[233]);
    assert(page.qmd[39] == 1 && page.cbuf[230] == 1 && page.cbuf[231] == n && page.cbuf[232] == 1);
    uint8_t expected[NV_GSP_LARGE_PROGRAM_BYTES];
    assert(nv_gsp_program_load(NV_GSP_NORM, expected, NV_GSP_PROGRAM_BYTES));
    assert(!memcmp(vram + (code-video.base), expected, NV_GSP_PROGRAM_BYTES));
    token_grid(NV_GSP_NORM, a-video.base, b-video.base, out-video.base, 1, n, 1, 0);
    launches++;
    return 1;
}

enum { GDN_SCORES = 4*32*128, GDN_MATRIX = GDN_SCORES*128 };
static uint64_t matrix_va[40][2];
static unsigned matrix_tag[40][2];

static uint8_t state_byte(unsigned tag, unsigned i)
{
    return (uint8_t)(tag + i*13 + (i >> 9));
}

static void recurrent_grid(uint64_t a, uint64_t b, uint64_t out)
{
    unsigned scores = (job.n & 255) * GDN_SCORES;
    unsigned layer = job.layer, bank = job.bank, tag = job.query[0];
    assert(layer < 40 && bank < 2 && tag);
    assert(a == video.base + Q4_QUERY);
    assert(!memcmp(vram + Q4_QUERY, job.query, 49408*((job.n&255)+((job.n>>8)&255))));
    assert(b >= video.base && b + GDN_MATRIX <= video.end);
    assert(out >= video.base && out + scores + GDN_MATRIX <= video.end);
    assert(b + GDN_MATRIX <= out || out + scores + GDN_MATRIX <= b);
    uint8_t *input = vram + (b-video.base), *output = vram + (out-video.base);
    if (job.op == NV_GDN_SEED) {
        assert(!memcmp(input, job.state, GDN_MATRIX));
    } else {
        assert(job.op == NV_GDN_ADVANCE && b == matrix_va[layer][bank^1]);
        unsigned before = matrix_tag[layer][bank^1];
        assert(before && before != tag);
        for (unsigned i = 0; i < GDN_MATRIX; ++i)
            assert(input[i] == state_byte(before, i));
    }
    if (matrix_va[layer][bank])
        assert(out + scores == matrix_va[layer][bank]);
    matrix_va[layer][bank] = out + scores;
    matrix_tag[layer][bank] = tag;
    memset(output, tag, scores);
    for (unsigned i = 0; i < GDN_MATRIX; ++i)
        output[scores+i] = state_byte(tag, i);
}

static unsigned tile_offset(int expert, unsigned i)
{
    /* Make the last contiguous vocabulary tile end at the 2.5 GiB bound. */
    unsigned bytes = job.format == NV_PROJECTION_BF16 ? (1u << 20) : job.k == 256 ? 960*8*34 : 960*64*34;
    return expert ? slots[i] : (2560u << 20) - (64-i) * bytes;
}

static unsigned group_index(unsigned i)
{
    if (dense_order == 1) return 2-i;
    if (dense_order == 2) return (13*i)%32;
    return i;
}

static void group_launch(enum nv_gsp_program op, uint64_t a, uint64_t b, uint64_t out, uint32_t n)
{
    int expert = job.format == NV_PROJECTION_Q4_K;
    unsigned columns = job.group.tokens ? job.group.tokens : 1;
    unsigned pairs = job.group.count * columns;
    assert(n && n % job.n == 0 && group_tiles + n/job.n <= pairs);
    assert(op == (expert ? NV_GSP_Q4DOT : job.format == NV_PROJECTION_BF16 ?
                  NV_GSP_BF16DOT : NV_GSP_Q8DOT));
    uint32_t bytes[3];
    assert(nv_gsp_gemm_sizes(op, 1, job.n, job.k, bytes));
    if (job.k == 512) assert(n == job.n);
    unsigned pos = job.k == 512 ? group_tiles*584 : 0;
    assert(a >= video.base && a + bytes[0] <= video.end);
    assert(!memcmp(vram + (a-video.base), job.group.activations + pos, bytes[0]));
    assert(out == video.base + RESULT + group_tiles*bytes[2]);
    if (dense_order || columns > 1) {
        assert(!expert && a == video.base + INPUT && b == a+bytes[0]*columns && n == pairs*job.n);
        assert(!memcmp(vram + INPUT, job.group.activations, bytes[0]*columns));
    }
    for (unsigned t = 0; t < n/job.n; ++t) {
        unsigned index = group_tiles++;
        unsigned source = group_index(index % job.group.count);
        unsigned tile = tile_offset(expert, source);
        uint64_t expected = expert ? video.end + tile*589824ull : video.base + MODEL + tile;
        uint64_t addr = b + t*bytes[1];
        if (dense_order || columns > 1) {
            memcpy(&addr, vram + (b - video.base) + 8*t, sizeof(addr));
            assert((addr >> 40) == (index / job.group.count)*bytes[0]);
            addr &= (1ull << 40) - 1;
        }
        assert(addr == expected);
        const uint8_t *w = expert ? expert_ptr(addr, bytes[1]) : vram + (addr-video.base);
        memset(original[0], 0x21 + source + job.n/32, bytes[1]);
        assert(!memcmp(w, original[0], bytes[1]));
        for (unsigned i = 0; i < job.n; ++i) {
            uint32_t word = 0x47000000u + index*4096 + i;
            memcpy(vram + (out-video.base) + t*bytes[2] + 4*i, &word, 4);
        }
    }
}

static void expert_launch(enum nv_gsp_program op, uint64_t a, uint64_t b, uint64_t out,
                          uint32_t n, uint32_t k)
{
    unsigned count = job.group.count, phase = expert_grids++;
    assert(phase < 3);
    if (phase == 1) {
        assert(op == NV_GSP_Q4ACT && n == 512*count && k == 512);
        assert(a == video.base + GATE && b == a + 2048*count && out == video.base + ACTIVATION);
        for (unsigned r = 0; r < count; ++r) {
            for (unsigned i = 0; i < 2048; ++i) {
                assert(vram[GATE+r*2048+i] == 0x20 + r);
                assert(vram[GATE+(count+r)*2048+i] == 0x40 + r);
            }
            memset(vram + ACTIVATION + r*584, 0x60 + r, 584);
        }
        return;
    }
    int down = phase == 2;
    assert(op == NV_GSP_Q4DOT && n == count*(down ? 2048 : 1024) && k == (down ? 512u : 2048u));
    assert(a == video.base + (down ? ACTIVATION : INPUT));
    unsigned inputs = 2336 * job.group.tokens;
    assert(b == video.base + INPUT + inputs + (down ? 16*count : 0));
    assert(out == video.base + (down ? RESULT : GATE));
    assert(!memcmp(vram + INPUT, job.group.activations, inputs));
    for (unsigned t = 0; t < (down ? count : 2*count); ++t) {
        unsigned r = t % count, slot = r%8 + (down ? 16 : (t/count)*8);
        uint64_t matrix;
        memcpy(&matrix, vram + (b - video.base) + 8*t, sizeof matrix);
        unsigned token = (5*r + 1) % job.group.tokens;
        unsigned offset = matrix >> 40;
        assert(offset == (down ? r*584 : token*2336));
        matrix &= 0xffffffffffull;
        assert(matrix == video.end + slots[slot]*589824ull);
        memset(original[0], 0x81 + slot, 589824);
        assert(!memcmp(expert_ptr(matrix, 589824), original[0], 589824));
        if (down) {
            for (unsigned i = 0; i < 584; ++i) assert(vram[ACTIVATION+offset+i] == 0x60 + r);
            memset(vram + RESULT + r*8192, 0xa0 + r, 8192);
        } else {
            for (unsigned i = 0; i < 2336; ++i) assert(vram[INPUT+offset+i] == 0x34 + token);
            memset(vram + GATE + t*2048, (t < count ? 0x20 : 0x40) + r, 2048);
        }
    }
}

int nv_gsp_math_gemm(enum nv_gsp_program op, uint64_t code, uint64_t a,
                     uint64_t b, uint64_t out, uint32_t m, uint32_t n, uint32_t k)
{
    assert(!busy && code_loads == (stage.buffer.size == sizeof ram ? 1 : 5) &&
           !!chain == (job.op == NV_TOKEN || job.op == NV_DOT_GROUP || job.op == NV_EXPERT_CHAIN));
    struct nv_gsp_launch_page page;
    uint64_t entry;
    assert(nv_gsp_launch_gemm(op, &page, 0x1300000000ull, code, a, b, out, m, n, k,
                              0x40000000u + launches, &entry));
    uint8_t expected[NV_GSP_LARGE_PROGRAM_BYTES];
    assert(nv_gsp_program_load(op, expected, nv_gsp_program_bytes(op)));
    assert(!memcmp(vram + (code - video.base), expected, nv_gsp_program_bytes(op)));
    if (job.op == NV_TOKEN) {
        if (op == NV_GSP_NORM && job.decoder.qwen && !job.decoder.prompt_rows)
            assert(!token_grids[NV_GSP_NORM] && a == video.base+INPUT);
        token_grid(op, a - video.base, b - video.base, out - video.base, m, n, k, 0);
        launches++;
        return 1;
    }
    if (job.op == NV_GDN_SEED || job.op == NV_GDN_ADVANCE) {
        assert(op == NV_GSP_Q4GDN && m == 32 && n == job.n && k == 128);
        recurrent_grid(a, b, out);
        busy = 3;
        launches++;
        return 1;
    }
    if (job.op == NV_Q4_ATTENTION) {
        uint32_t bytes[3];
        assert(op == job.format && nv_gsp_q4_sizes(op, m, n, k, bytes));
        assert(m == job.heads && n == job.n && k == job.k);
        if (op == NV_GSP_Q4ATTN)
            assert(page.qmd[39] == job.heads);
        assert(a == video.base + Q4_QUERY && b == video.base + Q4_STATE && out == video.base + Q4_OUTPUT);
        assert(!memcmp(vram + Q4_QUERY, job.query, bytes[0]));
        assert(!memcmp(vram + Q4_STATE, job.state, bytes[1]));
        for (unsigned i = 0; i < bytes[2]; ++i)
            vram[Q4_OUTPUT+i] = (i/173 + op) & 255;
        busy = 3;
        launches++;
        return 1;
    }
    if (job.op == NV_EXPERT_CHAIN) {
        assert(m == (op == NV_GSP_Q4ACT ? 1 : 1 + job.group.tokens));
        assert(page.qmd[39] == (op == NV_GSP_Q4ACT ? n/256 : n/16));
        expert_launch(op, a, b, out, n, k);
        launches++;
        return 1;
    }
    if (job.op == NV_DOT_GROUP) {
        unsigned mode = job.group.tokens > 1 ? 1 + job.group.tokens : dense_order ? NV_DOT_ROUTED : 1;
        unsigned blocks = n/(op == NV_GSP_BF16DOT ? 4 : 16);
        unsigned x = op == NV_GSP_Q8DOT && job.group.tokens > 1 ? job.group.tokens : blocks;
        assert(m == mode && k == job.k && page.qmd[39] == x && page.qmd[40] == blocks/x);
        if (op == NV_GSP_Q8DOT)
            assert(page.cbuf[233] == blocks/x);
        group_launch(op, a, b, out, n);
        launches++;
        return 1;
    }
    assert(m == 1 && n == job.n && k == job.k);
    if (op == NV_GSP_Q4DOT || op == NV_GSP_Q8DOT) {
        uint32_t bytes[3];
        assert(job.packed_input && nv_gsp_gemm_sizes(op,m,n,k,bytes));
        assert(a == video.base + INPUT && b == video.base + MODEL + job.offset);
        assert(!memcmp(vram + INPUT, job.input, bytes[0]));
        assert(!memcmp(vram + MODEL + job.offset, job.weights, bytes[1]));
        assert(out == video.base + RESULT + 4);
        memset(vram + RESULT + 4, 0x48, bytes[2]);
        busy = 3;
        launches++;
        return 1;
    }
    if (op == NV_GSP_PACK) {
        assert(job.op == NV_STORE || job.op == NV_UPLOAD);
        assert(job.format == NV_PROJECTION_Q4 && !(n % 16));
        assert(a == video.base + MODEL + job.offset && b == video.end + job.offset);
        assert(out == video.end + (1ull<<30) + (job.offset/18)*64ull);
        assert(page.qmd[39] == (n/16)*(k/128));
        assert(!memcmp(vram + (a-video.base), job.weights, n*(k/32)*18));
        if (fault == GRID_FAIL) return 0;
        busy = 3;
        return 1;
    }
    enum nv_gsp_program expected_op[] = {NV_GSP_Q4_0, NV_GSP_TILED, NV_GSP_Q4_K, NV_GSP_Q6_K};
    assert(op == expected_op[job.format] && launches == downloads);
    assert(!memcmp(vram + (a - video.base), job.input, 4*k));
    uint32_t size[3];
    assert(nv_gsp_gemm_sizes(op, 1, n, k, size));
    const uint8_t *source = job.op == NV_REUSE ? original[job.format == NV_PROJECTION_Q4 ? 2 : job.format - NV_PROJECTION_Q4_K] : job.weights;
    assert(!memcmp(vram + (b - video.base), source, size[1]));
    if (fault == GRID_FAIL) return 0;
    /* Distinguish the sentinels, first and last outputs, and successive calls. */
    uint8_t *result = vram + (out - video.base);
    for (unsigned i = 0; i < n; i++) {
        uint32_t word = 0x40000000u + launches*4096 + i;
        memcpy(result + i*4, &word, 4);
    }
    if (fault == BAD_GUARD) result[-1] = 42;
    launches++;
    busy = 3;
    return 1;
}

static void token(unsigned qwen, unsigned position, unsigned copies)
{
    struct nv_decoder *d = &job.decoder;
    job.op = NV_TOKEN;
    d->position = position;
    d->qwen = qwen;
    d->dim = qwen ? 896 : 32;
    d->ff = qwen ? 4864 : 32;
    d->heads = qwen ? 14 : 2;
    d->layers = qwen ? 24 : 1;
    d->context = qwen ? 8192 : 2048;
    d->count = 0;
    unsigned vocab = qwen ? 151936 : 32000;
    if (qwen) {
        static const unsigned rows[] = {896, 128, 128, 896, 4096, 768, 4096, 768, 752, 144};
        for (unsigned i = 0; i < 240; i++)
            d->tiles[d->count++] = (struct weight_tile){rows[i%10], i%10 >= 8 ? 4864 : 896, 0, 0};
        d->layer_tiles = 240;
        for (unsigned i = 0; i < 70; i++)
            d->tiles[d->count++] = (struct weight_tile){i == 69 ? 688 : 2192, 896, 4, 0};
    } else {
        for (unsigned i = 0; i < 15; i++)
            d->tiles[d->count++] = (struct weight_tile){i < 7 ? 32 : 4000, 32, 0, 0};
    }
    for (unsigned i = 0; i < 49*897; i++) d->norms[i] = i+1;
    for (unsigned i = 0; i < 24*1152; i++) d->bias[i] = 10000-i;
    unsigned rows = d->prompt_rows ? d->prompt_rows : 1;
    for (unsigned i = 0; i < rows*64; i++) job.rotation[i] = i+position+1;
    for (unsigned i = 0; i < rows*896; i++) job.prompt[i] = 2*i+position+1;
    memset(token_grids, 0, sizeof(token_grids));
    token_logits = 0;
    unsigned old = launches, start = transfers, reads = downloads;
    assert(nv_gsp_project(&ce, &video, stage, ram, &job));
    assert(!chain && !busy);
    if (d->prompt_rows) {
        assert(launches == old + 432 && transfers == start + copies);
        assert(token_grids[USE_PANEL(d->prompt_rows) ? NV_GSP_PANEL : d->prompt_rows >= 8 ? NV_GSP_TMMA : NV_GSP_BATCH] == 240);
        assert(token_grids[NV_GSP_PREPARE] == 24 && token_grids[USE_PANEL(d->prompt_rows) ? NV_GSP_MHA64 : NV_GSP_FLASH64] == 24);
        assert(token_grids[NV_GSP_COMBINE] == 24 && token_grids[NV_GSP_NORM] == 48);
        assert(!token_logits && !token_grids[NV_GSP_Q8_0] && downloads == reads);
        return;
    }
    unsigned extra = qwen && position >= 255 ? 24 : 0;
    assert(!pending_merge && token_grids[NV_GSP_MERGE] == extra && token_grids[NV_GSP_SPLIT64] == extra);
    assert(token_grids[NV_GSP_GQA] == (qwen ? 24-extra : 0));
    if (qwen) assert(token_grids[NV_GSP_NORM] == 49 && token_grids[NV_GSP_RESIDUAL] == 24);
    assert(launches == old + (qwen ? 431 : 22) + extra && transfers == start + copies);
    assert(token_logits == vocab && token_grids[NV_GSP_Q8_0] == (qwen ? 70 : 0));
    for (unsigned i = 0; i < vocab; i++) assert(job.scores[i+1] == position+i);
}

static void large(void)
{
    struct nv_decoder *d = &job.decoder;
    job.op = NV_TOKEN;
    *d = (struct nv_decoder){.qwen=1, .dim=1536, .ff=8960, .heads=12, .layers=28, .context=8192};
    unsigned offset = 0;
    const unsigned rows[] = {1536,256,256,1536, 2416,2416,2416,1712,
                             2416,2416,2416,1712, 416,416,416,288};
    for (unsigned i = 0; i < 540; i++) {
        unsigned n = i < 448 ? rows[i%16] : i == 539 ? 512 : 1664;
        unsigned k = i < 448 && i%16 >= 12 ? 8960 : 1536;
        d->tiles[i] = (struct weight_tile){n, k, i < 448 ? 0 : 3, offset};
        offset += n * (i < 448 ? k/32*18 : 1260);
    }
    assert(offset == 928424448);
    d->count = 540;
    d->layer_tiles = 448;
    for (unsigned i = 0; i < 57*1537; i++) d->norms[i] = i+1;
    for (unsigned i = 0; i < 28*2048; i++) d->bias[i] = 10000-i;
    for (unsigned i = 0; i < 64*128; i++) job.rotation[i] = i+1;
    for (unsigned i = 0; i < 64*1536; i++) job.prompt[i] = 2*i+1;
    code_loads = transfers = fences = launches = downloads = 0;
    /* A 64-row batch uses eight embedding transfers plus a scatter.
     * Cross a 512-token boundary, exercise the final byte of layer 27,
     * then check that the seven-row tail shares its rotation upload. */
    for (unsigned p = 0; p < 6; p++) {
        d->prompt_rows = (unsigned[]){64,35,64,7,0,0}[p];
        d->position = (unsigned[]){0,501,8128,8183,8190,8191}[p];
        d->select = p == 5;
        memset(token_grids, 0, sizeof(token_grids));
        token_logits = 0;
        unsigned before = transfers, old = launches;
        assert(nv_gsp_project(&ce, &video, stage, ram, &job));
        unsigned extra = p < 4 ? 0 : 28;
        assert(!chain && token_grids[NV_GSP_FLASH128] == (p < 4 ? 28 : 0));
        assert(token_grids[NV_GSP_PREPARE] == token_grids[NV_GSP_FLASH128]);
        assert(token_grids[NV_GSP_COMBINE] == token_grids[NV_GSP_FLASH128]);
        assert(!pending_merge && token_grids[NV_GSP_MERGE] == extra && token_grids[NV_GSP_SPLIT128] == extra);
        assert(!token_grids[NV_GSP_GQA128]);
        assert(token_grids[NV_GSP_Q6_K] == (p < 4 ? 0 : 1));
        assert(token_grids[NV_GSP_ARGMAX] == (p == 5 ? 2 : 0));
        assert(token_grids[p < 3 ? NV_GSP_TMMA : p == 3 ? NV_GSP_BATCH : NV_GSP_Q4_0] == 140);
        assert(transfers - before == ((unsigned[]){5+8+5+9,5,9,1,27,2})[p]);
        if (p >= 4) assert(token_grids[NV_GSP_NORM] == 57 && token_grids[NV_GSP_RESIDUAL] == 28);
        assert(launches - old == ((unsigned[]){364,364,364,364,310,312})[p]);
        if (p == 4) assert(job.scores[151936] == 151935 + 8190);
        if (p == 5) assert(job.output[0] == 151935);
    }
    assert(stats.bias_bytes == 229376 && stats.norm_bytes == 350436);
    assert(stats.steps == 2 && stats.selections == 1 && stats.logit_bytes == 607744);
    assert(stats.batches == 4 && stats.rows == 170 && stats.prompt_bytes == 1131520);
    assert(stats.tmma_batches == 3 && stats.tmma_grids == 420);
    assert(stats.projections == 4*448 && stats.completed == 4*448 + 2*540);
    assert(stats.grids[NV_PROJECTION_Q4] == 6*448 && stats.grids[NV_PROJECTION_Q6_K] == 2*92);
    assert(stats.split_rows == 2 && stats.merge_grids == 56);
    assert(stats.prompt_aux == 896 && stats.auxiliary == 338);
    assert(downloads == 14 && transfers == 71 && fences == 77);
    /* A previous winner must not survive a skipped shader or readback.
     * Bad guards are transport errors, non-finite scores propagate as an
     * invalid token and are rejected by the syscall without a KV commit. */
    for (pick_fault = EMPTY; pick_fault <= NO_COPY; pick_fault++) {
        memset(token_grids, 0, sizeof(token_grids));
        token_logits = 0;
        job.output[0] = 123;
        int ok = nv_gsp_project(&ce, &video, stage, ram, &job);
        assert(ok == (pick_fault == EMPTY || pick_fault == NONFINITE));
        assert(job.output[0] == (ok ? UINT32_MAX : 123));
    }
    assert(nv_gsp_project_close(&video, 0) && !video.count);
    assert(strstr(report, "[NV-GSP] tmma batches=3 rows=163 grids=420\n[NV-GSP] flash batches=4 rows=170 grids=336\n[NV-GSP] attention "));
}

/* Split the first two projections mentioned above and the first Q6
 * vocabulary slice. No matrix is allowed to absorb a gap or the start
 * of the next one, even when their strides and formats are identical. */
static void gaps(void)
{
    struct nv_decoder *d = &job.decoder;
    assert(d->count == 540 && d->layer_tiles == 448);
    unsigned pad = 0;
    for (unsigned i = 0; i < d->count; i++) {
        if ((i < 448 && (i%16 == 1 || i%16 == 6)) || i == 449)
            pad += 256;
        d->tiles[i].offset += pad;
    }
    gapped = 1;
    report[0] = 0;
    code_loads = transfers = fences = launches = downloads = 0;
    d->select = 0;
    d->position = 0;
    d->prompt_rows = 97;
    memset(token_grids, 0, sizeof(token_grids));
    assert(nv_gsp_project(&ce, &video, stage, ram, &job));
    assert(token_grids[NV_GSP_TMMA] == 196 && launches == 196 + 224);
    assert(stats.projections == 448 && stats.tmma_grids == 196);
    d->position = 97;
    d->prompt_rows = 0;
    memset(token_grids, 0, sizeof(token_grids));
    token_logits = 0;
    assert(nv_gsp_project(&ce, &video, stage, ram, &job));
    assert(token_grids[NV_GSP_Q4_0] == 196 && token_grids[NV_GSP_Q6_K] == 2);
    assert(launches == 196 + 224 + 196 + 2 + 141);
    assert(stats.completed == 448 + 540 && token_logits == 151936);
    for (unsigned i = 0; i < 151936; i++) assert(job.scores[i+1] == 97+i);
    assert(nv_gsp_project_close(&video, 0) && !video.count);
    gapped = 0;
}

/* At 96 or 192 rows the phase buffer fills exactly. The following
 * case requires a single-row final copy with a different pitch. */
static void sweep_rows(int big)
{
    struct nv_decoder *d = &job.decoder;
    report[0] = 0;
    code_loads = transfers = fences = launches = downloads = 0;
    d->select = 0;
    unsigned pos = 0;
    static const unsigned extra[] = {96, 97, 127, 128, 129, 192, 193, 511, 512};
    for (unsigned i = 0; i < 64 + sizeof(extra)/sizeof(extra[0]); i++) {
        unsigned rows = i < 64 ? i+1 : extra[i-64];
        if (rows == 512) pos = 8192-rows;
        d->prompt_rows = rows;
        unsigned setup = pos ? 0 : big ? 18 : 12;
        unsigned input = rows*(big ? 6144 : 3584);
        unsigned rotations = rows*(big ? 512 : 256);
        unsigned blits = setup + (input+49151)/49152 + (rotations+49151)/49152;
        unsigned copies = rotations > 49152 ? blits : setup + (input+rotations+49151)/49152;
        unsigned sent = transfers, before = fences, old = launches;
        if (big) {
            d->position = pos;
            for (unsigned i = 0; i < rows*1536; i++) job.prompt[i] = i+pos+1;
            for (unsigned i = 0; i < rows*128; i++) job.rotation[i] = 3*i+pos+1;
            memset(token_grids, 0, sizeof(token_grids));
            assert(nv_gsp_project(&ce, &video, stage, ram, &job));
            assert(token_grids[USE_PANEL(rows) ? NV_GSP_PANEL : rows >= 8 ? NV_GSP_TMMA : NV_GSP_BATCH] == 140);
            assert(token_grids[USE_PANEL(rows) ? NV_GSP_MHA128 : NV_GSP_FLASH128] == 28 && token_grids[NV_GSP_COMBINE] == 28);
        } else {
            token(1, pos, copies);
        }
        assert(transfers - sent == copies && fences - before == blits);
        assert(launches - old == (big ? 364 : 432));
        assert(!chain && !busy && !downloads);
        pos += rows;
    }
    assert(pos == 8192 && stats.batches == 73 && stats.rows == 4065 && stats.tmma_rows == 4037);
    assert(stats.tmma_batches == 66 && stats.tmma_grids == 66*(big ? 140 : 240));
    assert(stats.projections == 73*(big ? 448 : 240));
    assert(stats.prompt_bytes == 4065*(big ? 6656 : 3840));
    assert(stats.flash_grids == 73*3*(big ? 28 : 24) && !stats.split_rows);
    unsigned sent = transfers, old = launches;
    d->position++;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    d->position = 0;
    d->prompt_rows = 513;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    assert(transfers == sent && launches == old && stats.batches == 73);
    assert(nv_gsp_project_close(&video, 0) && !video.count);
}

int nv_gsp_math_gemm_poll(void)
{
    assert(busy);
    assert(!chain);
    if (fault == POLL_FAIL) return -1;
    return --busy == 0;
}

static int project(unsigned n, unsigned k, unsigned fmt)
{
    job.n = n; job.k = k; job.format = fmt;
    for (unsigned i = 0; i < k && i < NV_PROJECTION_DIM; ++i) job.input[i] = i+launches;
    for (uint32_t i = 0; i < nv_projection_bytes(n,k,fmt); ++i)
        job.weights[i] = (uint8_t)(i*7 + (i>>10) + launches*23);
    memset(job.output, 0x5a, sizeof(job.output));
    unsigned previous = launches;
    int rc = nv_gsp_project(&ce, &video, stage, ram, &job);
    for (unsigned i = 0; i < NV_PROJECTION_DIM; i++)
        assert(job.output[i] == (rc && i < n ? 0x40000000u + previous*4096 + i : 0x5a5a5a5au));
    return rc;
}

static void check_pack(void)
{
    job.op = NV_STORE;
    job.n = 16;
    job.k = 896;
    job.format = NV_PROJECTION_Q4;
    job.offset = 1024u << 20;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    job.offset -= 256;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    job.offset = NV_MODEL_BYTES - 8192;
    memset(job.weights, 0x29, 8192);
    int ok = nv_gsp_project(&ce, &video, stage, ram, &job);
    if (fault) {
        assert(!ok && !stats.uploads && !stats.tiled_weights);
        assert(busy == (fault == POLL_FAIL ? 3u : 0u));
        assert(!nv_gsp_project_close(&video, 1));
        return;
    }
    assert(ok && stats.uploads == 1 && stats.tiled_weights == 1 && !busy);
    memcpy(original[2], job.weights, 8192);
    job.op = NV_REUSE;
    assert(project(16, 896, NV_PROJECTION_Q4));
    assert(stats.hits == 1 && stats.tiled_weights == 1);
    job.op = NV_UPLOAD;
    assert(project(15, 896, NV_PROJECTION_Q4));
    assert(stats.uploads == 2 && stats.tiled_weights == 1);
    assert(project(16, 896, NV_PROJECTION_Q4));
    assert(stats.uploads == 3 && stats.tiled_weights == 2 && !busy);
    assert(nv_gsp_project_close(&video, 0) && !video.count);
    assert(strstr(report, "[NV-GSP] tiled weights=2\n"));
}

static void hybrid(void)
{
    report[0] = 0;
    code_loads = transfers = fences = launches = downloads = 0;
    memset(&job, 0, sizeof job);
    job.op = NV_Q4_ATTENTION;
    /* Two representations of a causal window. The indexed cases
     * concatenate the visible rows of each token in query order. */
    const struct { unsigned heads, n, k, rows; } cases[] = {
        {32, 1, 128, 0}, /* GDN */
        {16, 2, 7, 7}, {16, 2, 512, 512}, {144, 2, 512, 512},
        {32, 3, 512, 511+512}, {144, 3, 9, 45}, {144, 3, 117, 1017}
    };
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        job.format = i ? NV_GSP_Q4ATTN : NV_GSP_Q4GDN;
        job.heads = cases[i].heads;
        job.n = cases[i].n;
        job.k = cases[i].k;
        for (unsigned j = 0; j < sizeof job.query; ++j)
            job.query[j] = 5+i+j/16384;
        for (unsigned j = 0; j < sizeof job.state; ++j)
            job.state[j] = (j/877 + i) & 255;
        operand_bytes = readback = 0;
        unsigned copies = transfers, submitted = fences;
        assert(nv_gsp_project(&ce, &video, stage, ram, &job));
        unsigned size = i ? job.heads*1024 : 2113536;
        assert(operand_bytes == (i ? size + 2048*cases[i].rows : 49408 + 2097152));
        assert(readback == size && launches == i+1 && !busy);
        if (stage.buffer.size == sizeof ram) {
            /* The first submission carries Q and the leading KV slice
             * with distinct fences. Count startup program copies once. */
            unsigned chunks = (operand_bytes + sizeof ram - 1) / sizeof ram +
                              (size + sizeof ram - 1) / sizeof ram + (i ? 0 : 2);
            assert(transfers-copies == chunks && fences-submitted == chunks+1);
        }
        for (unsigned j = 0; j < size; ++j)
            assert(job.state[j] == ((j/173 + job.format) & 255));
        assert(job.state[size] == ((size/877 + i) & 255));
    }
    job.k++; /* nine prefixes ending at 118 exceed the 2 MiB limit */
    unsigned before = transfers;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    job.heads = 16;
    job.n = 2;
    job.k = 513;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    assert(transfers == before && launches == 7 && stats.gdn == 1 && stats.q4attn == 6);
    launches = downloads = 0;
    job.packed_input = 1;
    job.offset = 0;
    for (int i = 0; i < 3; ++i) {
        job.format = i < 2 ? NV_PROJECTION_Q4_K : NV_PROJECTION_Q8;
        job.n = i == 2 ? 960 : i ? 2048 : 512;
        job.k = i == 1 ? 512 : 2048;
        for (unsigned j = 0; j < sizeof job.weights; ++j)
            job.weights[j] = (j/71 + i) & 255;
        for (int r = 0; r < 2; r++) {
            job.op = r ? NV_REUSE : NV_UPLOAD;
            memset(job.input, 0x59+r, sizeof job.input);
            memset(job.output, 0, sizeof job.output);
            assert(nv_gsp_project(&ce, &video, stage, ram, &job));
            assert(job.output[0] == 0x48484848 && job.output[job.n-1] == 0x48484848 &&
                   !job.output[job.n]);
        }
    }
    assert(stats.q4dot == 4 && stats.q8dot == 2 && stats.hits == 3);
    job.packed_input = 0;
    assert(nv_gsp_project_close(&video, 0) && !video.count);
    assert(strstr(report, "Qwen4 gated_delta=1 attention=6"));
    job.op = NV_TOKEN;
}

/* Losing the final compute fence poisons a hardware session. Finish the
 * failed run in a child and never reuse that queue for another job. */
static void failed_chain(void)
{
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        unsigned before = launches, previous = downloads;
        unsigned long completed = stats.completed, hits = stats.hits, chains = stats.chains;
        unsigned long groups = stats.groups[job.expert_slot];
        group_tiles = expert_grids = 0;
        fail_chain = 1;
        memset(job.group.results, 0xc5, sizeof job.group.results);
        job.group.readback = NULL;
        assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
        assert(!job.group.readback);
        assert(launches > before && downloads == previous && !chain);
        assert(stats.hits == hits && stats.completed == completed && stats.chains == chains);
        assert(stats.groups[job.expert_slot] == groups);
        for (unsigned i = 0; i < sizeof job.group.results / 4; ++i)
            assert(job.group.results[i] == 0xc5c5c5c5u);
        assert(!nv_gsp_project_close(&video, 1));
        _exit(0);
    }
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
}

static void check_group_readback(unsigned rows)
{
    int loan = readback <= stage.buffer.size;
    assert(job.group.readback == (loan ? (void *)ram : (void *)job.group.results));
    const uint8_t *src = job.group.readback;
    for (unsigned i = 0; i < readback; i += 4) {
        uint32_t word;
        memcpy(&word, src + i, sizeof(word));
        uint32_t expected = rows ? 0x47000000u + (i/4/rows)*4096 + (i/4)%rows
                                 : 0x01010101u * (0xa0 + i/8192);
        assert(word == expected);
    }
    for (unsigned i = loan ? 0 : readback/4; i < sizeof job.group.results / 4; ++i)
        assert(job.group.results[i] == 0x5a5a5a5au);
}

static void grouped(unsigned n, unsigned k)
{
    job.op = NV_STORE;
    job.n = n;
    job.k = k;
    int bf16 = n*k == 524288;
    job.expert_slot = !bf16 && (n == 512 || n == 2048);
    job.format = job.expert_slot ? NV_PROJECTION_Q4_K : bf16 ? NV_PROJECTION_BF16 : NV_PROJECTION_Q8;
    job.packed_input = 0;
    /* Direct and routed dense runs must each fit one grid. Exercise
     * reversed, repeated and scattered handles in addition to direct runs.
     * The expert list contains one adjacent pair and a final run of eight. */
    unsigned limit = !job.expert_slot ? 64 : n == 512 ? 16 : 8;
    for (unsigned i = 0; i < limit; ++i) {
        job.offset = tile_offset(job.expert_slot, i);
        memset(job.weights, 0x21+i+n/32, bf16 ? 1048576 : nv_projection_bytes(n, k, job.format));
        assert(nv_gsp_project(&ce, &video, stage, ram, &job));
    }
    job.op = NV_DOT_GROUP;
    job.packed_input = 1;
    job.group.tokens = 0; /* NV_STORE used the same union for its weights. */
    const unsigned counts[] = {1, 3, 8, limit, 64};
    const unsigned gate_grids[] = {1, 2, 7, 8};
    for (unsigned t = 0; t < (limit == 8 ? 3 : limit == 16 ? 4 : 5); ++t) {
        unsigned count = counts[t], before = launches;
        job.group.count = count;
        dense_order = !job.expert_slot ? (t == 1 ? 1 : t == 4 ? 2 : 0) : 0;
        for (unsigned i = 0; i < count; ++i)
            job.group.offsets[i] = tile_offset(job.expert_slot, group_index(i));
        for (unsigned i = 0; i < sizeof job.group.activations; ++i)
            job.group.activations[i] = (uint8_t)(i*3 + i/584 + count);
        memset(job.group.results, 0x5a, sizeof job.group.results);
        group_tiles = readback = operand_bytes = 0;
        unsigned expected_grids = !bf16 && n == 2048 ? count : n == 512 ? gate_grids[t] : 1;
        unsigned copies = transfers;
        assert(nv_gsp_project(&ce, &video, stage, ram, &job));
        assert(!chain && !busy && group_tiles == count && launches-before == expected_grids);
        if (t) assert(transfers-copies == 1 + (count*n*4 + stage.buffer.size-1)/stage.buffer.size);
        assert(operand_bytes == (bf16 ? k*2 : n == 2048 ? count*584 : n == 512 ? 2336 : k/32*34)
                                + (dense_order ? count*8 : 0));
        assert(readback == count*n*4);
        check_group_readback(n);
    }
    failed_chain();
    dense_order = 0;
    unsigned before = launches;
    job.group.count = 0;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    job.group.count = limit+1;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    job.group.count = 1;
    job.group.offsets[0] = job.expert_slot ? 8192 : NV_Q8_MODEL_BYTES;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    assert(launches == before && !busy && !chain);
}

/* Reuse the 64 resident dense tiles from grouped(). Contiguous handles
 * also require routing when each column uses a different activation. */
static void q8_windows(void)
{
    unsigned rows = job.n, pitch = job.format == NV_PROJECTION_BF16 ? job.k*2 : job.k/32*34;
    const unsigned counts[] = {32, 3, 16, 12, 10, 1, 8, 7};
    for (unsigned columns = 2; columns <= 9; ++columns) {
        unsigned count = counts[columns-2], pairs = columns*count;
        job.group.count = count;
        job.group.tokens = columns;
        dense_order = columns == 3 ? 1 : columns % 2 ? 2 : 0;
        for (unsigned i = 0; i < count; ++i)
            job.group.offsets[i] = tile_offset(0, group_index(i));
        for (unsigned i = 0; i < columns; ++i)
            memset(job.group.activations + i*pitch, 0x31 + 9*columns + i, pitch);
        memset(job.group.results, 0x5a, sizeof job.group.results);
        group_tiles = readback = operand_bytes = 0;
        unsigned before = launches, copies = transfers;
        assert(nv_gsp_project(&ce, &video, stage, ram, &job));
        assert(!chain && !busy && group_tiles == pairs && launches == before+1);
        assert(operand_bytes == columns*pitch + pairs*8 && readback == pairs*rows*4);
        assert(transfers-copies == 1 + (readback + stage.buffer.size - 1)/stage.buffer.size);
        check_group_readback(rows);
    }
    failed_chain();
    group_tiles = dense_order = 0;
    unsigned before = launches;
    job.group.count = 8;
    job.group.offsets[7] = tile_offset(0, 7);
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job)); /* 72 pairs */
    job.group.count = 1;
    job.group.tokens = 10;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    assert(launches == before && !busy && !chain);
    job.group.tokens = 0;
}

static void chained(void)
{
    job.op = NV_STORE;
    job.format = NV_PROJECTION_Q4_K;
    job.expert_slot = 1;
    job.packed_input = 0;
    for (unsigned i = 0; i < 24; ++i) {
        job.n = i < 16 ? 512 : 2048;
        job.k = i < 16 ? 2048 : 512;
        job.offset = slots[i];
        memset(job.weights, 0x81+i, 589824);
        assert(nv_gsp_project(&ce, &video, stage, ram, &job));
    }
    job.op = NV_EXPERT_CHAIN;
    job.packed_input = 1;
    job.n = job.k = 2048;
    group_tiles = 0;
    const unsigned counts[] = {1, 3, 8, 1, 11, 72};
    const unsigned tokens[] = {1, 1, 1, 2, 4, 9};
    for (unsigned t = 0; t < 6; ++t) {
        unsigned count = counts[t], before = launches, copies = transfers;
        job.group.count = count;
        job.group.tokens = tokens[t];
        for (unsigned i = 0; i < count; ++i)
            job.group.token_index[i] = (5*i + 1) % tokens[t];
        for (unsigned i = 0; i < 3*count; ++i)
            job.group.offsets[i] = slots[(i/count)*8 + i%count%8];
        for (unsigned i = 0; i < tokens[t]; ++i)
            memset(job.group.activations + 2336*i, 0x34 + i, 2336);
        memset(job.group.results, 0x5a, sizeof job.group.results);
        expert_grids = readback = operand_bytes = 0;
        assert(nv_gsp_project(&ce, &video, stage, ram, &job));
        assert(!chain && !busy && expert_grids == 3 && launches-before == 3);
        /* One input per token, three descriptors per route and only final outputs. */
        assert(operand_bytes == 2336*tokens[t] + 24*count && readback == count*8192);
        assert(transfers-copies == 1 + !t + (readback + stage.buffer.size-1)/stage.buffer.size);
        check_group_readback(0);
    }
    failed_chain();
    unsigned before = launches, copies = transfers;
    job.group.token_index[71] = 9;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    job.group.token_index[71] = 1; /* ninth selection for token 1 */
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    job.group.token_index[71] = (5*71 + 1) % 9;
    job.group.offsets[215] = 8192;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    job.group.tokens = 10;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    job.group.tokens = 0;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    job.group.tokens = 1;
    job.group.count = 0;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    job.group.count = 9;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    job.group.count = 8;
    job.group.offsets[23] = 8192;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    assert(launches == before && transfers == copies && !chain);
}

static void recurrent(enum nv_projection_op op, unsigned layer, unsigned bank, uint8_t tag, unsigned window)
{
    job.op = op;
    job.format = NV_GSP_Q4GDN;
    job.heads = 32;
    job.n = window;
    job.k = 128;
    job.layer = layer;
    job.bank = bank;
    memset(job.query, tag, sizeof job.query);
    memset(job.state, 0xce, sizeof job.state);
    if (op == NV_GDN_SEED)
        for (unsigned i = 0; i < GDN_MATRIX; ++i)
            job.state[i] = state_byte(tag+1, i);
    unsigned before = launches, copies = transfers;
    readback = operand_bytes = 0;
    assert(nv_gsp_project(&ce, &video, stage, ram, &job));
    assert(!busy && !chain);
    if (op == NV_GDN_DOWNLOAD) {
        assert(launches == before && !operand_bytes && readback == GDN_MATRIX);
        for (unsigned i = 0; i < GDN_MATRIX; ++i)
            assert(job.state[i] == state_byte(tag, i));
        assert(job.state[GDN_MATRIX] == 0xce);
    } else {
        unsigned scores = (window&255)*GDN_SCORES;
        unsigned rows = (window&255)+((window>>8)&255);
        assert(launches == before+1 && readback == scores);
        assert(operand_bytes == 49408*rows + (op == NV_GDN_SEED ? GDN_MATRIX : 0));
        if (stage.buffer.size == sizeof ram && op == NV_GDN_ADVANCE)
            assert(transfers-copies == 1 + (49408*rows + sizeof ram - 1)/sizeof ram);
        for (unsigned i = 0; i < scores; ++i)
            assert(job.state[i] == tag);
    }
}

static void qwen4_cache(void)
{
    report[0] = 0;
    code_loads = transfers = fences = launches = downloads = 0;
    group_tiles = expert_grids = 0;
    memset(&job, 0, sizeof job);
    grouped(512, 2048);
    grouped(2048, 512);
    grouped(960, 2048);
    assert(launches == 35 && stats.hits == 180 && stats.completed == 180);
    assert(stats.groups[1] == 7 && stats.grouped_grids[1] == 30 && stats.q4dot == 40);
    assert(stats.groups[0] == 5 && stats.grouped_grids[0] == 5 && stats.q8dot == 140);
    q8_windows();
    assert(launches == 43 && stats.q8dot == 531 && stats.q8_tiles == 391);
    chained();
    assert(launches == 61 && stats.hits == 859 && stats.completed == 859);
    assert(stats.chains == 6 && stats.experts == 96 && stats.q4dot == 328);
    /* Interleave the outermost layers. An advance must read the opposite
     * bank, keep the previous image intact and download only the scores. */
    recurrent(NV_GDN_SEED, 0, 0, 10, 1);
    recurrent(NV_GDN_SEED, 39, 0, 20, 0x10003);
    recurrent(NV_GDN_ADVANCE, 0, 1, 11, 0x10909);
    recurrent(NV_GDN_ADVANCE, 39, 1, 21, 1);
    recurrent(NV_GDN_DOWNLOAD, 0, 1, 11, 1);
    recurrent(NV_GDN_ADVANCE, 0, 0, 12, 0x301);
    recurrent(NV_GDN_DOWNLOAD, 0, 0, 12, 1);
    recurrent(NV_GDN_DOWNLOAD, 39, 1, 21, 1);
    job.layer = 40;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    job.layer = 39;
    job.bank = 2;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    assert(launches == 66 && stats.seeds == 2 && stats.advances == 3 && stats.downloads == 3);
    assert(nv_gsp_project_close(&video, 0) && !video.count);
    assert(strstr(report, "Qwen4 batches expert=7 dense=13 expert_tiles=40 dense_tiles=531\n"));
    assert(strstr(report, "Qwen4 launches expert=30 dense=13\n"));
    assert(strstr(report, "Qwen4 Q8 windows calls=8 columns=44 tiles=391 max=9\n"));
    assert(strstr(report, "Qwen4 chains calls=6 experts=96 grids=18\n"));
    assert(strstr(report, "Qwen4 verification calls=3 experts=84 tokens=15 max=72\n"));
    assert(strstr(report, "Qwen4 state seeds=2 advances=3 downloads=3\n"));
}

static void run(int packing)
{
    assert(nv_heap_init(&cpu, 0x1000000000ull, sizeof ram));
    assert(nv_heap_init(&video, 0x10000a0000ull, sizeof(vram)));
    ce.video = &video;
    stage.heap = &cpu;
    assert(nv_alloc(&cpu, 48*1024, 4096, &stage.buffer));
    if (packing) { check_pack(); return; }
    assert(!project(0, 288, 0) && !project(1, 31, 0) && !project(1, 32, 2));
    assert(!project(4097, 32, 0) && !project(1, 4097, 1) && !project(513, 1024, 1));
    assert(!nv_projection_bytes(1ull << 32, 32, 0));
    assert(!nv_projection_bytes(1, 32, 1ull << 32));
    assert(!video.count && !transfers);
    if (fault) {
        assert(!project(384, 768, NV_PROJECTION_FP32));
        assert(!stats.completed);
        assert(!nv_gsp_project_close(&video, 1) && video.count == 1);
        return;
    }
    assert(project(288, 288, NV_PROJECTION_Q4));
    assert(project(384, 768, NV_PROJECTION_FP32));
    assert(project(512, 1024, NV_PROJECTION_FP32)); /* exact weight limit */
    assert(project(4096, 32, NV_PROJECTION_Q4));
    assert(project(1, 4096, NV_PROJECTION_Q4));
    assert(project(1, 1, NV_PROJECTION_FP32));
    assert(project(1, 32, NV_PROJECTION_Q4)); /* one 18-byte block */
    assert(stats.grids[0] == 4 && stats.grids[1] == 3);
    assert(code_loads == 5 && launches == 7 && downloads == 7);
    assert(!nv_projection_bytes(1, 255, NV_PROJECTION_Q4_K));
    assert(!nv_projection_bytes(1, 257, NV_PROJECTION_Q6_K));
    assert(nv_projection_bytes(768, 2048, NV_PROJECTION_Q4_K) == 768 * 8 * 144);
    assert(nv_projection_bytes(1, 768, NV_PROJECTION_Q6_K) == 630);
    job.op = NV_UPLOAD;
    assert(project(768, 2048, NV_PROJECTION_Q4_K));
    memcpy(original[0], job.weights, sizeof job.weights);
    job.offset = NV_MODEL_BYTES - 256;
    assert(!project(512, 768, NV_PROJECTION_Q6_K));
    job.offset = 1 << 20;
    assert(project(512, 768, NV_PROJECTION_Q6_K));
    memcpy(original[1], job.weights, sizeof job.weights);
    job.op = NV_STREAM;
    assert(project(512, 1024, NV_PROJECTION_FP32));
    /* New vectors and poisoned syscall weight bytes cannot alter either
     * resident tile. Only the activation upload and result download remain. */
    unsigned before = transfers;
    job.op = NV_REUSE;
    job.offset = 0;
    assert(project(768, 2048, NV_PROJECTION_Q4_K));
    job.offset = 1 << 20;
    assert(project(512, 768, NV_PROJECTION_Q6_K));
    assert(transfers == before + 4 && stats.hits == 2 && stats.uploads == 10);
    assert(stats.grids[2] == 2 && stats.grids[3] == 2);
    job.op = NV_RELEASE;
    assert(nv_gsp_project(&ce, &video, stage, ram, &job));
    assert(stats.releases == 1 && stats.completed == 12 && transfers == before + 4);
    /* The first larger decode must grow the guard image. A later Llama
     * sequence can reuse its prefix and still download only 32k scores. */
    token(0, 0, 3+1+4);
    token(1, 0, 13+4+3+14);
    token(1, 1, 14);
    token(0, 0, 1+4);
    assert(stats.steps == 4 && stats.sequences == 3 && stats.auxiliary == 256);
    assert(stats.norm_bytes == 2*396+175812 && stats.bias_bytes == 110592);
    assert(stats.logit_bytes == 2*(128000+607744) && stats.input_bytes == 2*(192+3840));
    assert(stats.grids[4] == 140 && stats.hits == 652);
    assert(nv_gsp_project_close(&video, 0) && !video.count);
    assert(!strstr(report, "[NV-GSP] tmma "));
    report[0] = 0;
    /* The two real chat prompt lengths, with no synthetic weight uploads.
     * Only the first decode needs the guarded score template. */
    code_loads = transfers = fences = launches = downloads = 0;
    for (unsigned len = 35; len <= 39; len += 4) {
        job.decoder.prompt_rows = len;
        token(1, 0, len == 35 ? 15 : 11);
        job.decoder.prompt_rows = 0;
        for (unsigned i = 0; i < 32; i++)
            token(1, len+i, len == 35 && !i ? 27 : 14);
    }
    assert(stats.batches == 2 && stats.rows == 74 && stats.projections == 480);
    assert(stats.tmma_batches == 2 && stats.tmma_grids == 480);
    assert(stats.prompt_aux == 384 && stats.prompt_bytes == 284160);
    assert(stats.steps == 64 && stats.sequences == 2 && stats.auxiliary == 7744);
    assert(stats.completed == 20320 && stats.hits == 20320 && stats.grids[4] == 4480);
    assert(stats.input_bytes == 245760 && stats.logit_bytes == 38895616);
    assert(launches == 28448 && transfers == 935 && fences == 1064);
    assert(!stats.split_rows && !stats.merge_grids);
    job.decoder.prompt_rows = 64;
    token(1, 8128, 5); /* full 64 rows at the end of the 8K cache */
    job.decoder.prompt_rows = 0;
    token(1, 254, 14);
    token(1, 255, 14);
    token(1, 256, 14);
    token(1, 8191, 14);
    assert(stats.split_rows == 3 && stats.merge_grids == 72);
    assert(stats.prompt_aux == 384+192 && stats.auxiliary == 7744+4*121+72);
    /* Move one column between the first two gate tiles. The two
     * ragged tiles require FP32 producers throughout the shared batch. */
    job.decoder.prompt_rows = 8;
    job.decoder.position = 8;
    job.decoder.tiles[4].n = 4095;
    job.decoder.tiles[5].n = 769;
    memset(token_grids, 0, sizeof(token_grids));
    assert(nv_gsp_project(&ce, &video, stage, ram, &job));
    assert(token_grids[NV_GSP_TMMA] == 0 && token_grids[NV_GSP_BATCH] == 240);
    assert(stats.tmma_batches == 3 && stats.tmma_grids == 720);
    job.decoder.prompt_rows = 0;
    token(0, 0, 1+4);
    token(0, 2047, 4);
    assert(stats.split_rows == 3 && stats.merge_grids == 72);
    assert(nv_gsp_project_close(&video, 0) && !video.count);
    assert(strstr(report, "[NV-GSP] programs count=25 transfers=5\n[NV-GSP] tmma batches=3 rows=138 grids=720\n[NV-GSP] flash batches=4 rows=146 grids=288\n[NV-GSP] attention "));
    report[0] = 0;
    large();
    sweep_rows(1);
    gaps();
    sweep_rows(0);
    hybrid();
    qwen4_cache();
    /* Repeat the exact same byte and fence checks with the live
     * hybrid stage. Decoder-only cases continue on their original stage. */
    assert(nv_free(&cpu, stage.buffer));
    assert(nv_alloc(&cpu, sizeof ram, 4096, &stage.buffer));
    hybrid();
    qwen4_cache();
    /* The largest routed input no longer fits the legacy 48 KiB stage.
     * Exercise each new width through upload, one grid and all windows. */
    code_loads = transfers = fences = launches = downloads = 0;
    group_tiles = expert_grids = 0;
    memset(&job, 0, sizeof job);
    for (unsigned i = 2; i <= 5; ++i) {
        grouped(960/i, 2048*i);
        q8_windows();
        assert(launches == 13*(i-1) && stats.q8dot == 531*(i-1));
    }
    grouped(960, 256);
    q8_windows();
    grouped(64, 8192);
    q8_windows();
    grouped(2048, 256);
    q8_windows();
    assert(launches == 91 && stats.q8dot == 2655 && stats.bf16dot == 1062 && stats.bf16calls == 26);
    assert(nv_gsp_project_close(&video, 0) && !video.count);
    assert(strstr(report, "Qwen4 BF16 calls=26 tiles=1062\n"));
    assert(nv_free(&cpu, stage.buffer));
    assert(nv_alloc(&cpu, 48*1024, 4096, &stage.buffer));
    /* Fail the second batch at the final fence. Its descriptors were
     * submitted, but none may count as completed. */
    report[0] = 0;
    code_loads = transfers = fences = launches = downloads = 0;
    job.decoder.prompt_rows = 8;
    job.decoder.select = 0;
    token(1, 0, 13);
    memset(token_grids, 0, sizeof(token_grids));
    job.decoder.position = 8;
    fail_tmma = 1;
    assert(!nv_gsp_project(&ce, &video, stage, ram, &job));
    assert(token_grids[NV_GSP_TMMA] == 240 && busy);
    assert(stats.tmma_grids == 240 && stats.tmma_batches == 1);
    assert(!nv_gsp_project_close(&video, 1) && video.count == 1);
    assert(strstr(report, "[NV-GSP] tmma batches=1 rows=8 grids=240\n[NV-GSP] flash batches=1 rows=8 grids=72\n[NV-GSP] prefill "));
}

int main(void)
{
    for (int packing = 0; packing <= 1; packing++)
    for (fault = OK; fault <= SLOW; fault++) {
        if (packing && fault != OK && fault != GRID_FAIL && fault != POLL_FAIL) continue;
        pid_t child = fork();
        assert(child != -1);
        if (!child) { run(packing); _exit(0); }
        int status;
        assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    }
}
"""

k = ROOT / "kernel"
nv = k / "drivers/nvidia"
flags = ["-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
         "-DCONFIG_NVIDIA_COMPUTE_LIVE", "-DCONFIG_NVIDIA_TENSOR_TEST",
         "-DCONFIG_NVIDIA_INFERENCE", "-DCONFIG_NVIDIA_PERSISTENT",
         *(f"-I{k / d}" for d in ("drivers", "core", "arch/x86_64", "sched", "mm"))]
# The simulated 3104 MiB VRAM alone exceeds the small code model's
# RIP-relative range. Keep the full device size under Linux PIE builds.
if platform.machine() == "x86_64" and platform.system() == "Linux":
    flags.append("-mcmodel=medium")
for profile in ([], ["-DCONFIG_NVIDIA_FP16_PREFILL"]):
    run_host_c(HARNESS, *flags, *profile, str(nv / "memory.c"), str(nv / "gsp_launch.c"))
print("GB205 projection staging, program selection, delayed grids and error retirement passed")
