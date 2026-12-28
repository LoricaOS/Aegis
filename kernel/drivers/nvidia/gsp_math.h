#ifndef AEGIS_NV_GSP_MATH_H
#define AEGIS_NV_GSP_MATH_H

#include <stdint.h>

#define NV_GSP_MATH_BYTES (128u * 1024)

/* Exact n / 2^shift for bounded diagnostic inputs with |n| < 2^24
 * and 0 <= shift <= 20. Keep floating-point registers out of the kernel. */
static inline uint32_t nv_gsp_binary32(int n, unsigned shift)
{
    if (!n)
        return 0;
    uint32_t mag = n < 0 ? -n : n;
    unsigned top = 31 - __builtin_clz(mag);
    return (n < 0 ? 0x80000000u : 0) | ((127u + top - shift) << 23) |
           ((mag ^ (1u << top)) << (23 - top));
}

/* Continue the CEC0 ring after the three synchronous boot launches. The
 * caller supplies a separate coherent NV_GSP_MATH_BYTES mapping. Keep both
 * it and the ring exclusively owned by the firmware worker until close. */
int nv_gsp_math_open(uint8_t *host, uint64_t host_va, volatile uint64_t *ring,
                     volatile uint32_t *userd, volatile uint32_t *mmio, uint32_t token);
/* One nonblocking step. Negative on failure, zero for active, one for idle. */
int nv_gsp_math_step(uint64_t now, uint64_t start);
void nv_gsp_math_counts(uint64_t *issued, uint64_t *retired);
int nv_gsp_math_close(void);

#ifdef CONFIG_NVIDIA_TENSOR_TEST
#include "gsp_launch.h"
/* A decoder chain has a single producer. Between begin and finish, acceptance
 * means queued, not complete. Finish before reusing inputs or submitting
 * readback on a different engine. Standalone calls still use gemm_poll. */
/* Activation layout shared by the three producers and their consumers.
 * 0 = FP32, 1 = FP16 (PANEL), 2 = FP16 plus scaled residual (TMMA). */
int nv_gsp_math_begin(int packed);
int nv_gsp_math_finish(void);
int nv_gsp_math_gemm(enum nv_gsp_program program, uint64_t code, uint64_t a,
                     uint64_t b, uint64_t out, uint32_t m, uint32_t n, uint32_t k);
int nv_gsp_math_fused(uint64_t code, uint64_t a, uint64_t b, uint64_t out,
                      uint32_t n, uint64_t delta);
int nv_gsp_math_batch(enum nv_gsp_program program, uint64_t code, uint64_t a, uint64_t b, uint64_t out,
                      uint32_t m, uint32_t n, uint32_t k, uint32_t pitch);
int nv_gsp_math_prompt(enum nv_gsp_program program, uint64_t code, uint64_t a, uint64_t b, uint64_t out,
                       uint32_t m, uint32_t n, uint32_t k, uint32_t rows, uint64_t cache);
int nv_gsp_math_gemm_poll(void);
#endif

#endif
