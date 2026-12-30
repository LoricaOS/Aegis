#!/usr/bin/env python3
"""Drive the resident tensor state machine with delayed copy and GR completions."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

from c_source import ROOT, run_host_c


HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#define ARCH_H
uint64_t arch_clock_mono_ns(void) { return 0x20304050ull; }
#include "nvidia/gsp_tensor.c"
#include "nvidia/gsp_math.h"

static _Alignas(4096) uint8_t ram[65536], vram[1 << 20];
static struct nv_heap system_heap, gpu_heap;
static struct nv_region staging;
static struct nv_ce_queue mock_ce;
static unsigned ce_busy, gr_busy, delayed, launches, downloads, uploads;
static struct nv_ce_blit work[7];
static struct nv_gsp_launch_page page;
static enum nv_gsp_program program;
static uint64_t intermediate, weight_va;
static struct nv_buffer previous_work;
static unsigned bad_grid;
static enum mode { GOOD, SUBMIT_CE, POLL_CE, DROP_DOWNLOAD, DROP_WEIGHTS,
                   STALE_UPLOAD, SUBMIT_GR, POLL_GR, WRONG_OUTPUT, SKIP_OUTPUT,
                   OVERWRITE_GUARD, CHANGE_INPUT, SMALL_HEAP } fault;

void printk(const char *fmt, ...) { (void)fmt; }

/* Require live GPU allocations, even on the final consumer read. */
static uint8_t *device_ptr(uint64_t va, uint32_t length)
{
    for (unsigned i = 0; i < gpu_heap.count; i++) {
        struct nv_buffer buf = gpu_heap.live[i];
        if (va >= buf.va && va - buf.va <= buf.size && length <= buf.size - (va - buf.va))
            return vram + (va - gpu_heap.base);
    }
    assert(0 && "GEMM accessed unallocated VRAM");
    return NULL;
}

static uint8_t *resolve(struct nv_region r, uint32_t pitch, uint32_t width, uint32_t lines)
{
    uint64_t va, n = (uint64_t)pitch * (lines - 1) + width;
    assert(n <= UINT32_MAX && nv_range(r.heap, r.buffer, r.offset, n, &va));
    if (r.heap == &gpu_heap)
        return device_ptr(va, n);
    assert(r.heap == &system_heap && r.buffer.id == staging.buffer.id);
    return ram + (va - system_heap.base);
}

int nv_ce_enqueue(struct nv_ce_queue *ce, const struct nv_ce_blit *blits,
                  unsigned count, uint64_t *ticket)
{
    assert(ce == &mock_ce && !ce_busy && !gr_busy && count && count <= 7);
    if (fault == SUBMIT_CE)
        return -1;
    for (unsigned j = 0; j < count; j++) {
        struct nv_copy push;
        const struct nv_ce_blit *b = &blits[j];
        assert(nv_copy_2d_encode(&push, b->dst, b->dst_pitch, b->src, b->src_pitch,
                                 b->width, b->lines, ce->ring, j+1));
    }
    memcpy(work, blits, count * sizeof(*blits));
    ce_busy = count;
    delayed = 1;
    *ticket = ++ce->issued;
    return 1;
}

int nv_ce_poll(struct nv_ce_queue *ce, uint64_t ticket)
{
    assert(ce == &mock_ce && ce_busy && !gr_busy && ticket == ce->issued);
    if (delayed) { delayed = 0; return 0; }
    if (fault == POLL_CE)
        return -1;
    for (unsigned j = 0; j < ce_busy; j++) {
        const struct nv_ce_blit *b = &work[j];
        uint8_t *src = resolve(b->src, b->src_pitch, b->width, b->lines);
        uint8_t *dst = resolve(b->dst, b->dst_pitch, b->width, b->lines);
        if (b->src.heap == &system_heap) {
            assert(b->dst.heap == &gpu_heap);
            uploads++;
            if (uploads == 2)
                previous_work = b->dst.buffer;
            if (uploads == 3) {
                uint64_t va;
                assert(b->dst.buffer.va == previous_work.va);
                assert(!nv_range(&gpu_heap, previous_work, 0, 1, &va));
                if (fault == STALE_UPLOAD)
                    continue;
            }
        } else {
            assert(b->src.heap == &gpu_heap && b->dst.heap == &system_heap);
            downloads++;
            if ((fault == DROP_DOWNLOAD && j == 0) || (fault == DROP_WEIGHTS && j == 1))
                continue;
        }
        for (unsigned i = 0; i < b->lines; i++)
            memcpy(dst + i*b->dst_pitch, src + i*b->src_pitch, b->width);
    }
    ce->submissions++;
    ce->fences += ce_busy;
    ce_busy = 0;
    return 1;
}

int nv_gsp_math_gemm(enum nv_gsp_program op, uint64_t code, uint64_t a,
                     uint64_t b, uint64_t out, uint32_t m, uint32_t n, uint32_t k)
{
    assert(!ce_busy && !gr_busy);
    if (fault == SUBMIT_GR)
        return 0;
    /* The first two GEMMs form a chain. No CE transfer may intervene. */
    unsigned grid = launches % 5;
    assert(uploads == 2 + launches/5 && downloads == 2 * (launches/5));
    if (grid == 0) {
        assert(op == NV_GSP_TILED && m == 37 && n == 29 && k == 35);
        intermediate = out;
    } else if (grid == 1) {
        assert(op == NV_GSP_TILED && m == 37 && n == 17 && k == 29 && a == intermediate);
    } else if (grid == 2) {
        assert(op == NV_GSP_TENSOR && m == 37 && n == 29 && k == 35);
    } else if (grid == 3) {
        assert(op == NV_GSP_QUANT && m == 3 && n == 19 && k == 67);
    } else {
        assert(op == NV_GSP_QUANT && m == 2 && n == 16 && k == 288);
        assert(!weight_va || weight_va == b);
        weight_va = b;
    }
    uint64_t entry;
    assert(nv_gsp_launch_gemm(op, &page, 0x1002104000ull, code, a, b, out, m, n, k,
                              0x40000000u + launches, &entry));
    uint8_t expected[NV_GSP_PROGRAM_BYTES];
    assert(nv_gsp_program_load(op, expected, sizeof(expected)));
    assert(!memcmp(device_ptr(code, sizeof(expected)), expected, sizeof(expected)));
    program = op;
    launches++;
    delayed = gr_busy = 1;
    return 1;
}

static float fp16(const uint8_t *address)
{
    _Float16 x;
    memcpy(&x, address, 2);
    return x;
}

static float fp32(const uint8_t *address)
{
    float x;
    memcpy(&x, address, 4);
    return x;
}

/* Execute from the actual constant-buffer layout. The reference consumes
 * packed weights directly and does all products in host floating point. */
int nv_gsp_math_gemm_poll(void)
{
    assert(gr_busy && !ce_busy);
    if (delayed) { delayed = 0; return 0; }
    if (fault == POLL_GR)
        return -1;
    uint32_t *args = page.cbuf + 0x380/4;
    uint64_t pointers[3];
    memcpy(pointers, args, sizeof(pointers));
    unsigned m = args[6], n = args[7], k = args[8];
    uint32_t bytes[3];
    assert(nv_gsp_gemm_sizes(program, m, n, k, bytes));
    const uint8_t *a = device_ptr(pointers[0], bytes[0]);
    const uint8_t *b = device_ptr(pointers[1], bytes[1]);
    uint8_t *out = device_ptr(pointers[2], bytes[2]);
    for (unsigned r = 0; r < m; r++) {
        for (unsigned c = 0; c < n; c++) {
            float sum = 0;
            for (unsigned i = 0; i < k; i++) {
                unsigned x = r*k+i, y = i*n+c;
                if (program == NV_GSP_TILED) {
                    sum += fp32(a+4*x) * fp32(b+4*y);
                } else if (program == NV_GSP_TENSOR) {
                    sum += fp16(a+2*x) * fp16(b+2*y);
                } else {
                    assert(program == NV_GSP_QUANT);
                    const uint8_t *block = b + 18*(c*((k+31)/32) + i/32);
                    int q = (block[2+i%16] >> (4*(i/16%2))) & 15;
                    sum += fp32(a+4*x) * ((q-8) * fp16(block));
                }
            }
            if (fault != SKIP_OUTPUT || launches != bad_grid)
                memcpy(out + 4*(r*n+c), &sum, sizeof(sum));
        }
    }
    if (fault == WRONG_OUTPUT && launches == bad_grid)
        out[bytes[2]-4] ^= 1;
    if (fault == OVERWRITE_GUARD && launches == bad_grid)
        *device_ptr(pointers[2] + bytes[2], 1) ^= 1;
    if (fault == CHANGE_INPUT && launches == bad_grid)
        *device_ptr(pointers[1], 1) ^= 1;
    gr_busy = 0;
    return 1;
}

static int drive(void)
{
    for (unsigned i = 0; i < 128; i++) {
        uint64_t before = nv_gsp_tensor_rounds();
        int rc = nv_gsp_tensor_step(&mock_ce, &gpu_heap, staging, ram + NV_CE_RING_BYTES);
        assert(nv_gsp_tensor_rounds() == before + (rc == 0));
        if (rc <= 0)
            return rc;
        assert((ce_busy || gr_busy) && !nv_gsp_tensor_close());
    }
    assert(0 && "tensor round stalled");
    return -1;
}

static void exercise(enum mode which, unsigned grid)
{
    fault = which;
    bad_grid = grid;
    assert(nv_heap_init(&system_heap, 0x1000000000ull, sizeof(ram)));
    assert(nv_heap_init(&gpu_heap, 0x1000010000ull,
                        which == SMALL_HEAP ? 4096 : sizeof(vram)));
    mock_ce.ring.heap = staging.heap = &system_heap;
    mock_ce.video = &gpu_heap;
    mock_ce.token = 0x400d0008;
    assert(nv_alloc(&system_heap, NV_CE_RING_BYTES, 4096, &mock_ce.ring.buffer));
    assert(nv_alloc(&system_heap, 49152, 4096, &staging.buffer));
    /* Preserve an allocation from a different engine across both rounds. */
    struct nv_buffer other;
    assert(nv_alloc(&gpu_heap, 4096, 4096, &other));
    memset(vram, 0x5a, sizeof(vram));
    assert(!nv_gsp_tensor_rounds());
    if (which != GOOD) {
        if (which == STALE_UPLOAD)
            assert(drive() == 0);
        assert(drive() == -1 && nv_gsp_tensor_rounds() == (which == STALE_UPLOAD));
        unsigned live = gpu_heap.count;
        assert(!nv_gsp_tensor_close() && gpu_heap.count == live);
        assert(drive() == -1 && gpu_heap.count == live);
        if (which == SMALL_HEAP)
            assert(!mock_ce.issued && !launches);
        if (which == STALE_UPLOAD)
            assert(launches == 10 && uploads == 3);
        return;
    }
    assert(drive() == 0);
    assert(nv_gsp_tensor_rounds() == 1 && launches == 5);
    assert(run.uploads == 1 && run.reuses == 0);
    assert(!ce_busy && !gr_busy && uploads == 2 && downloads == 2);
    struct nv_heap resident = gpu_heap;
    assert(resident.count == 2);
    memset(ram + NV_CE_RING_BYTES, 0x9d, 49152);
    assert(drive() == 0);
    assert(nv_gsp_tensor_rounds() == 2 && launches == 10);
    assert(run.uploads == 1 && run.reuses == 1);
    assert(!ce_busy && !gr_busy && uploads == 3 && downloads == 4);
    assert(mock_ce.issued == mock_ce.submissions);
    assert(gpu_heap.count == resident.count);
    for (unsigned i = 0; i < resident.count; i++) {
        uint64_t va;
        assert(nv_range(&gpu_heap, resident.live[i], 0, resident.live[i].size, &va));
    }
    assert(nv_gsp_tensor_close() && gpu_heap.count == 1);
    for (unsigned j = 0; j < other.size; j++)
        assert(vram[j] == 0x5a);
    assert(nv_free(&gpu_heap, other));
}

/* Each failed operation terminates the session. Give every scenario a
 * fresh boot state without resetting any private driver variables. */
static void scenario(enum mode mode, unsigned grid)
{
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        exercise(mode, grid);
        _exit(0);
    }
    int status;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(void)
{
    scenario(GOOD, 0);
    scenario(SMALL_HEAP, 0);
    scenario(SUBMIT_CE, 0);
    scenario(POLL_CE, 0);
    scenario(DROP_DOWNLOAD, 0);
    scenario(DROP_WEIGHTS, 0);
    scenario(STALE_UPLOAD, 0);
    scenario(SUBMIT_GR, 0);
    scenario(POLL_GR, 0);
    for (unsigned i = 1; i <= 5; i++) {
        scenario(WRONG_OUTPUT, i);
        scenario(SKIP_OUTPUT, i);
        scenario(OVERWRITE_GUARD, i);
        scenario(CHANGE_INPUT, i);
    }
    return 0;
}
"""

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--weights", type=Path, help="also test real Stories15M Q4_0 weights from GGUF")
args = parser.parse_args()
kernel = ROOT / "kernel"
nv = kernel / "drivers/nvidia"
flags = ["-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
         "-DCONFIG_NVIDIA_COMPUTE_LIVE", "-DCONFIG_NVIDIA_TENSOR_TEST",
         f"-I{kernel / 'drivers'}", f"-I{kernel / 'core'}", f"-I{kernel / 'arch/x86_64'}",
         str(nv / "memory.c"), str(nv / "copy.c"), str(nv / "gsp_launch.c")]
run_host_c(HARNESS, *flags)
print("GB205 GEMM VRAM lifetime, FP32/FP16/Q4_0 results, delayed polls and failures passed")
if args.weights:
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([sys.executable, ROOT / "tools/nvidia-weights.py", args.weights,
                        Path(tmp) / "gsp_q4_fixture.h"], check=True)
        run_host_c(HARNESS, *flags, "-DCONFIG_NVIDIA_TENSOR_WEIGHTS", f"-I{tmp}")
    print("GB205 resident attention projection with real Q4_0 weights passed")
