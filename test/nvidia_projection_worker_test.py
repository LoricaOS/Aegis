#!/usr/bin/env python3
"""Exercise the syscall and resident worker together, including caller cancellation."""
from c_source import ROOT, run_host_c

HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <setjmp.h>
#include <string.h>
#define ARCH_H
#define AEGIS_WAIT_EVENT_H
typedef unsigned spinlock_t, irqflags_t, waitq_t;
#define SPINLOCK_INIT 0
#define WAITQ_INIT 0
#define BLOCK_OK 0
static int irq;
static uint64_t arch_get_ticks(void) { return 0; }
static void arch_enable_irq(void) { irq = 1; }
static void arch_disable_irq(void) { irq = 0; }
static irqflags_t spin_lock_irqsave(spinlock_t *lock) { assert(!*lock); *lock = 1; return irq; }
static void spin_unlock_irqrestore(spinlock_t *lock, irqflags_t f) {
    assert(*lock && (unsigned)irq == f); *lock = 0;
}
static int sched_spawn(void (*fn)(void));
static void sched_exit(void);
static void waitq_wake_all(waitq_t *wq);
static int pause_task(waitq_t *wq, uint64_t deadline);
#define wait_event_timeout(wq, cond, deadline, rc) do { \
    (rc) = (cond) ? BLOCK_OK : pause_task(wq, deadline); \
    assert((rc) || (cond)); \
} while (0)
#include "nvidia/gsp_worker.c"
#include "cap.h"
static _Alignas(4096) uint8_t snapshot[JOB_PAGES * 4096];
static int allocated, fail_alloc, fail_spawn, fail_service, stop_during_copyout;
static unsigned allocations, frees, spawns, unmaps;
void *kva_alloc_pages(uint64_t pages) {
    assert(pages == (sizeof(struct nv_projection)+4095u)/4096u);
    assert(!allocated && !slot_lock && !running && !projection);
    if (fail_alloc) return NULL;
    memset(snapshot, 0xa5, sizeof(snapshot));
    allocations++;
    allocated = 1;
    return snapshot;
}
void kva_free_pages(void *ptr, uint64_t pages) {
    assert(ptr == snapshot && pages == JOB_PAGES && allocated && !claimed && !running);
    assert(!pending && !slot_lock && !projection);
    memset(snapshot, 0x5a, sizeof(snapshot));
    frees++;
    allocated = 0;
}

typedef struct { cap_slot_t caps[CAP_TABLE_SIZE]; uint32_t pid; uint64_t authority_epoch; } aegis_process_t;
static aegis_process_t proc = {.pid = 11};
static spinlock_t sched_lock;
static int alive = 1;
static int proc_pid_exists(uint32_t pid) { assert(pid == 11); return alive; }
#define current_proc() (&proc)
#define sc_ret(v) ((uint64_t)(int64_t)(v))
static int user_ptr_readable(uint64_t ptr, uint64_t size) { return ptr && size; }
static int user_ptr_writable(uint64_t ptr, uint64_t size) { return ptr && size; }
static int fault_in, fault_out, interrupted, failed;
static unsigned processed, closed;
static uint32_t x[32], w[3*32], y[3];
static uint32_t bulk[NV_CHAIN_ROUTES * 2048];
static int decoding, bad_score;
static uint8_t query[18*49408], state_out[2113536];
static uint8_t bank_data[NV_GDN_LAYERS][2];
static uint32_t expected_offsets[216], expected_count, expected_tokens = 1;
static const void *dense_handles;
static unsigned state_jobs, group_jobs, indexed_rows;
static const void *fault_read;
static uint32_t matrix[512*1024], logits[NV_QWEN_LOGITS], vec[1536], biases[84][1536], winner;
static uint32_t prompt[512*1536], phases[512*128];
static unsigned prompt_calls;
static uintptr_t descriptor;
static size_t descriptor_size;
static int copy_from_user(void *dst, const void *src, size_t len) {
    if (dense_handles && src == dense_handles)
        assert(len == expected_count * sizeof(uint32_t));
    if (src == w && fault_in) return 1;
    if (fault_read && src == fault_read) return 1;
    if (indexed_rows) {
        assert(projection && projection->op == NV_Q4_ATTENTION &&
               projection->format == NV_GSP_Q4ATTN && projection->n == 3);
        if (src == query)
            assert(dst == projection->query && len == projection->heads*1024);
        else
            assert(src == matrix && dst == projection->state && len == indexed_rows*2048);
    }
    if (projection && (projection->op == NV_DOT_GROUP || projection->op == NV_EXPERT_CHAIN) &&
        dst == projection->group.activations) {
        unsigned bytes = projection->op == NV_EXPERT_CHAIN ? 2336*expected_tokens :
                         projection->format == NV_PROJECTION_BF16 ? projection->k*2*expected_tokens :
                         !projection->expert_slot ? projection->k/32*34*expected_tokens :
                         projection->n == 512 ? 2336 : 584*expected_count;
        assert(src == query && len == bytes);
    }
    if (src == (const void *)descriptor) {
        assert(len == 32);
    } else if ((uintptr_t)src == descriptor + 32) {
        if (len + 32 > descriptor_size) return 1;
        assert(len + 32 == descriptor_size);
    }
    assert(decoding || (src == x && len == sizeof(x)) || (src == w && len == sizeof(w)));
    memcpy(dst, src, len);
    return 0;
}
static int copy_to_user(void *dst, const void *src, size_t len) {
    if (fault_out) return 1;
    if (stop_during_copyout) {
        assert(dst == y && src == projection->output && claimed && !pending);
        assert(nvidia_worker_stop() && !running);
        assert(allocated && projection && claimed && src == projection->output);
        stop_during_copyout = 0;
    }
    if (dst == state_out && (projection->op == NV_DOT_GROUP || projection->op == NV_EXPERT_CHAIN)) {
        unsigned columns = projection->op == NV_DOT_GROUP ? expected_tokens : 1;
        assert(src == (projection->op == NV_DOT_GROUP ? bulk : projection->group.results));
        assert(len == 4*expected_count*projection->n*columns && claimed && !pending);
        memcpy(dst, src, len);
        return 0;
    }
    if (dst == state_out && projection->packed_input && projection->op == NV_REUSE) {
        assert(len == 4*512);
        memcpy(dst, src, len);
        return 0;
    }
    if (dst == state_out) {
        assert(src == projection->state);
        size_t expected = projection->op == NV_GDN_DOWNLOAD ? sizeof(matrix) :
                          projection->op == NV_Q4_ATTENTION && projection->format == NV_GSP_Q4GDN ?
                          sizeof(state_out) : projection->op == NV_Q4_ATTENTION ?
                          projection->heads * 1024 : 16384*(projection->n & 255);
        assert(len == expected);
        memcpy(dst, src, len);
        return 0;
    }
    if (dst == &winner) {
        assert(decoding && len == sizeof(winner));
        memcpy(dst, src, len);
        return 0;
    }
    assert(decoding ? (dst == logits && len == (decoding >= 2 ? sizeof(logits) : NV_LOGITS*4))
                    : (dst == y && len == sizeof(y)));
    memcpy(dst, src, len);
    return 0;
}
void serial_write_string(const char *s) { (void)s; }
void printk(const char *fmt, ...) { (void)fmt; }
static jmp_buf resume;
static void (*entry)(void);
static int sched_spawn(void (*fn)(void)) {
    assert(allocated && projection == (void *)snapshot && running);
    assert(!snapshot[0] && !snapshot[sizeof(*projection)-1]);
    assert(!slot_lock && !stop_requested && !pending && !claimed);
    spawns++;
    entry = fail_spawn ? NULL : fn;
    return !fail_spawn;
}
static void sched_exit(void) { assert(!irq && !running); longjmp(resume, 1); }
static void waitq_wake_all(waitq_t *wq) { assert(wq == &control && !slot_lock); }
static void cycle(void) {
    if (!setjmp(resume)) entry();
}
static int pause_task(waitq_t *wq, uint64_t deadline) {
    assert(!irq && wq == &control);
    if (deadline == 5) longjmp(resume, 1);  /* worker reached its idle wait */
    assert(deadline == 1500 || deadline == 4500);
    if (interrupted) return interrupted;
    cycle();
    return 0;
}
int nv_gsp_service(void) { assert(irq); return !fail_service; }
int nv_gsp_native_active(void) { return 1; }
int nv_gsp_shutdown(void) {
    struct nv_projection *other = NULL;
    assert(irq || fail_spawn || fail_alloc);
    assert(nvidia_projection_acquire(&other) == -ENODEV && !other);
    closed++;
    return 1;
}
void nv_gsp_unmap_module(void) {
    assert(!claimed && !pending && !slot_lock && unmaps < closed);
    memset(bulk, 0xdd, sizeof bulk);
    unmaps++;
}
uint64_t nv_gsp_tensor_rounds(void) { return 0; }
void nv_gsp_math_counts(uint64_t *a, uint64_t *b) { *a = *b = 0; }
void nv_gsp_live_counts(uint64_t *a, uint64_t *b, uint64_t *c, uint64_t *d) {
    *a = *b = *c = *d = 0;
}
int nv_gsp_live_project(struct nv_projection *job) {
    assert(allocated && job == projection && running && pending);
    if (job->op == NV_RELEASE) return 1;
    if (job->op == NV_STORE) {
        assert(decoding && job->weights[0] == 0x4a);
        return 1;
    }
    if (job->op == NV_REUSE && job->packed_input) {
        assert(job->format == NV_PROJECTION_Q4_K && job->n == 512 && job->k == 2048);
        assert(!memcmp(job->input, query, 8*292));
        memset(job->output, 0x67, 4*512);
        return 1;
    }
    if (job->op == NV_Q4_ATTENTION) {
        uint32_t bytes[3];
        assert(nv_gsp_q4_sizes(job->format, job->heads, job->n, job->k, bytes));
        assert(!memcmp(job->query, query, bytes[0]) && !memcmp(job->state, matrix, bytes[1]));
        memset(job->state, 0x7e, bytes[2]);
        return 1;
    }
    if (job->op == NV_GDN_SEED || job->op == NV_GDN_ADVANCE || job->op == NV_GDN_DOWNLOAD) {
        assert(job->format == NV_GSP_Q4GDN && job->heads == 32 && job->n && job->k == 128);
        assert(job->layer < NV_GDN_LAYERS && job->bank < 2);
        uint8_t *banks = bank_data[job->layer];
        state_jobs++;
        if (job->op == NV_GDN_DOWNLOAD) {
            memset(job->state, banks[job->bank], sizeof(matrix));
        } else {
            unsigned rows = (job->n & 255) + ((job->n >> 8) & 255);
            assert(!memcmp(job->query, query, 49408*rows));
            if (job->op == NV_GDN_SEED) {
                assert(!memcmp(job->state, matrix, sizeof(matrix)));
                banks[job->bank] = job->state[0];
            } else {
                banks[job->bank] = banks[1-job->bank] + 1;
            }
            memset(job->state, banks[job->bank], 16384*(job->n & 255));
        }
        return 1;
    }
    if (job->op == NV_EXPERT_CHAIN) {
        assert(job->n == 2048 && job->k == 2048 && job->group.count == expected_count);
        assert(job->expert_slot && job->format == NV_PROJECTION_Q4_K && job->packed_input);
        assert(job->group.tokens == expected_tokens);
        assert(!memcmp(job->group.activations, query, 2336*expected_tokens));
        if (expected_tokens > 1)
            for (unsigned i = 0; i < expected_count; ++i)
                assert(job->group.token_index[i] == (7*i+1)%expected_tokens);
        for (unsigned i = 0; i < 3 * expected_count; i++)
            assert(job->group.offsets[i] == expected_offsets[i]);
        for (unsigned i = 0; i < expected_count; i++)
            memset(job->group.results + i * 2048, 0x40+i, 8192);
        assert(!job->group.readback);
        job->group.readback = job->group.results;
        ++group_jobs;
        return 1;
    }
    if (job->op == NV_DOT_GROUP) {
        assert(job->group.count == expected_count && expected_count <= NV_DOT_BATCH);
        assert(job->group.tokens == expected_tokens && expected_count*expected_tokens <= NV_DOT_BATCH);
        int bf16 = job->n*job->k == 524288;
        int dense = bf16 || job->n*job->k == 960*2048 || (job->n == 960 && job->k == 256);
        assert(job->packed_input && job->expert_slot == !dense);
        assert(job->format == (bf16 ? NV_PROJECTION_BF16 : dense ? NV_PROJECTION_Q8 : NV_PROJECTION_Q4_K));
        unsigned stride = bf16 ? job->k*2 : dense ? job->k/32*34 : 292*(job->k/256);
        unsigned rows = !dense && job->n == 2048 ? expected_count : expected_tokens;
        assert(!memcmp(job->group.activations, query, stride*rows));
        for (unsigned i = 0; i < expected_count; ++i) {
            assert(job->group.offsets[i] == expected_offsets[i]);
            for (unsigned t = 0; t < expected_tokens; ++t)
                for (unsigned j = 0; j < job->n; ++j)
                    bulk[(t*expected_count+i)*job->n+j] = expected_offsets[i] + j + job->n*t;
        }
        assert(!job->group.readback);
        job->group.readback = bulk;
        ++group_jobs;
        return 1;
    }
    if (job->op == NV_TOKEN) {
        struct nv_decoder *d = &job->decoder;
        assert(decoding && d->qwen == (decoding >= 2));
        if (decoding == 3) {
            assert(d->count == 540 && d->dim == 1536 && d->heads == 12 && d->layers == 28);
            assert(d->tiles[15].k == 8960 && d->tiles[448].format == NV_PROJECTION_Q6_K);
            assert(d->norms[57*1537-1] == 0x3727c5ac);
            for (unsigned i = 0; i < 28; i++) {
                assert(d->bias[2048*i+1535] == 3*i+1);
                assert(d->bias[2048*i+1791] == 3*i+2);
                assert(d->bias[2048*i+2047] == 3*i+3);
            }
        } else if (d->qwen) {
            assert(d->count == 3563 && d->dim == 896 && d->heads == 14);
            assert(d->tiles[98].k == 4864 && d->tiles[2376].format == NV_PROJECTION_Q8);
            assert(d->norms[896] == 0x3727c5ac && d->norms[49*897-1] == 0x3727c5ac);
            for (unsigned i = 0; i < 24; i++) {
                assert(d->bias[1152*i+895] == 3*i+1);
                assert(d->bias[1152*i+1023] == 3*i+2);
                assert(d->bias[1152*i+1151] == 3*i+3);
            }
        } else {
            assert(d->count == 15 && d->dim == 32 && d->heads == 2);
            assert(d->tiles[0].n == 32 && d->tiles[14].n == 4000);
            assert(d->tiles[14].offset == 32*32*4);
            assert(d->norms[32] == 0x3727c5ac && d->norms[98] == 0x3727c5ac);
        }
        if (d->prompt_rows) {
            unsigned rows = d->prompt_rows;
            assert(rows <= 512 && d->qwen && !d->select && d->layer_tiles == (decoding == 3 ? 448 : 2376));
            for (unsigned i = 0; i < rows*d->dim; i++) assert(job->prompt[i] == i+1);
            for (unsigned i = 0; i < rows*(d->dim/d->heads); i++) assert(job->rotation[i] == 5*i+1);
            prompt_calls++;
            return 1;
        }
        assert(job->prompt[4] == 111 && job->rotation[4] == 111);
        unsigned n = d->qwen ? NV_QWEN_LOGITS : NV_LOGITS;
        if (d->select) {
            job->output[0] = bad_score ? n : n-1;
            return 1;
        }
        for (unsigned i = 0; i < n; i++) job->scores[1+i] = i + d->position;
        if (bad_score) job->scores[d->qwen ? n : 16001] = UINT32_MAX;
        return 1;
    }
    assert(irq && pending && job->n == 3 && job->k == 32 && job->format == NV_PROJECTION_FP32);
    assert(job->weights != (uint8_t *)w && job->input != x);
    assert((job->op == NV_REUSE || !memcmp(job->weights, w, sizeof(w))) && job->input[4] == 111);
    struct nv_projection *other;
    assert(nvidia_projection_acquire(&other) == -EAGAIN);
    for (unsigned i = 0; i < 3; i++) job->output[i] = 1000*processed+i;
    processed++;
    return !failed;
}
""" + (ROOT / "kernel/syscall/sys_projection.c").read_text().split('#include "nvidia/gsp_projection.h"')[1] + r"""

static uint64_t call(void) {
    return sys_projection((uintptr_t)x, (uintptr_t)w, (uintptr_t)y, 3, 32, NV_PROJECTION_FP32, 0);
}
static uint64_t cached(uint64_t handle) {
    return sys_projection((uintptr_t)x, handle ? 0 : (uintptr_t)w, (uintptr_t)y,
                          3, 32, handle << 32 | NV_PROJECTION_FP32, 1);
}
static uint64_t release(uint64_t handle) {
    return sys_projection(0, 0, 0, 0, 0, handle << 32, 1);
}

static uint64_t step(void *s, unsigned pos, unsigned id) {
    descriptor = (uintptr_t)s;
    uintptr_t input = decoding >= 2 ? (uintptr_t)vec : (uintptr_t)x;
    return sys_gpu_step(input, input, (uintptr_t)logits, descriptor, pos, id);
}

static uint64_t prefill(void *s, uint64_t rows, unsigned pos, unsigned id) {
    descriptor = (uintptr_t)s;
    return sys_gpu_prefill((uintptr_t)prompt, (uintptr_t)phases, rows, descriptor, pos, id);
}

static uint64_t pick(unsigned pos, unsigned id) {
    uintptr_t input = decoding >= 2 ? (uintptr_t)vec : (uintptr_t)x;
    return sys_gpu_select(input, input, (uintptr_t)&winner, 0, pos, id);
}

static void sequence_test(void) {
    decoding = 1;
    matrix[0] = 0x4a;
    uint32_t handles[15];
    uint64_t h = sys_projection(0, (uintptr_t)matrix, 0, 32, 32, 1, 1);
    uint64_t out = sys_projection(0, (uintptr_t)matrix, 0, 4000, 32, 1, 1);
    assert(h && out == h + 1 && out <= INT32_MAX);
    for (unsigned i = 0; i < 15; i++) handles[i] = i < 7 ? h : out;
    struct { uint32_t dim, ff, heads, layers, context, count, epsilon, reserved;
             uint64_t handles, norms[33]; } s =
        {32, 32, 2, 1, 3, 15, 0x3727c5ac, 0, (uintptr_t)handles,
         {(uintptr_t)x, (uintptr_t)x, (uintptr_t)x}};
    descriptor_size = sizeof(s);
    s.count--;
    assert(step(&s, 0, 0) == SYS_ERR(EINVAL));
    s.count++;
    handles[2] = out;
    assert(step(&s, 0, 0) == SYS_ERR(EINVAL));
    handles[2] = h;
    handles[14] = h - 1;
    assert(step(&s, 0, 0) == SYS_ERR(ENOENT));
    handles[14] = out;
    s.heads = 3;
    assert(step(&s, 0, 0) == SYS_ERR(EINVAL));
    s.heads = 2;
    uint64_t id = step(&s, 0, 0);
    assert(id == 1 && logits[NV_LOGITS-1] == NV_LOGITS-1);
    assert(prefill(NULL, 1, 1, id) == SYS_ERR(EINVAL));
    assert(step(NULL, 2, id) == SYS_ERR(EINVAL));
    assert(step(NULL, 1, id+1) == SYS_ERR(ENOENT));
    bad_score = 1;
    assert(step(NULL, 1, id) == SYS_ERR(EIO) && logits[0] == 0);
    bad_score = 0;
    fault_out = 1;
    assert(step(NULL, 1, id) == SYS_ERR(EFAULT));
    fault_out = 0;
    assert(step(NULL, 1, id) == id && logits[NV_LOGITS-1] == NV_LOGITS);
    interrupted = -EINTR;
    assert(step(NULL, 2, id) == SYS_ERR(EINTR) && pending);
    assert(step(NULL, 2, id) == SYS_ERR(EAGAIN));
    interrupted = 0;
    cycle();
    assert(step(NULL, 2, id) == id && logits[0] == 2);
    assert(step(NULL, 3, id) == SYS_ERR(EINVAL));
    assert(step(&s, 0, 0) == id+1 && logits[0] == 0);
    assert(step(NULL, 1, id) == SYS_ERR(ENOENT));
    assert(pick(1, id+1) == id+1 && winner == 31999);
    assert(!release(h));
    assert(step(NULL, 1, id+1) == SYS_ERR(ENOENT));
    decoding = 0;
}

static void qwen_test(void) {
    decoding = 2;
    vec[4] = 111;
    /* Reuse 128-row tiles so every partition, including the output's final
     * 128 logits, must be consumed correctly without a model fixture. */
    assert(sys_projection(1, (uintptr_t)matrix, 1, 128, 896, 4, 0) == SYS_ERR(EINVAL));
    assert(sys_projection(1, (uintptr_t)matrix, 1, 128, 4864, 0, 1) == SYS_ERR(EINVAL));
    assert(sys_projection(0, (uintptr_t)matrix, 0, 128, 895, 4, 1) == SYS_ERR(EINVAL));
    uint64_t h = sys_projection(0, (uintptr_t)matrix, 0, 128, 896, 0, 1);
    uint64_t down = sys_projection(0, (uintptr_t)matrix, 0, 128, 4864, 0, 1);
    uint64_t head = sys_projection(0, (uintptr_t)matrix, 0, 128, 896, 4, 1);
    assert(h && down == h + 1 && head == h + 2 && head <= INT32_MAX);
    assert(sys_projection(1, 0, 1, 128, 4864, down << 32, 1) == SYS_ERR(EINVAL));
    uint32_t handles[3563];
    for (unsigned i = 0; i < 3563; i++)
        handles[i] = i >= 2376 ? head : i % 99 >= 92 ? down : h;
    struct { uint32_t dim, ff, heads, layers, context, count, epsilon, variant;
             uint64_t handles, norms[49], bias[72]; } s = {896, 4864, 14, 24, 2048, 3563, 0x3727c5ac, 1,
                            (uintptr_t)handles, {0}, {0}};
    for (unsigned i = 0; i < 49; i++) s.norms[i] = (uintptr_t)vec;
    for (unsigned i = 0; i < 72; i++) {
        s.bias[i] = (uintptr_t)biases[i];
        biases[i][i%3 ? 127 : 895] = i+1;
    }
    descriptor_size = 1007;
    assert(step(&s, 0, 0) == SYS_ERR(EFAULT));
    descriptor_size = 1008;
    s.heads = 7;
    assert(step(&s, 0, 0) == SYS_ERR(EINVAL));
    s.heads = 14;
    s.variant = 2;
    assert(step(&s, 0, 0) == SYS_ERR(EINVAL));
    s.variant = 1;
    s.bias[71] = 0;
    assert(step(&s, 0, 0) == SYS_ERR(EFAULT));
    s.bias[71] = (uintptr_t)biases[71];
    s.count--;
    assert(step(&s, 0, 0) == SYS_ERR(EINVAL));
    s.count++;
    uint64_t id = step(&s, 0, 0);
    assert(id == 3 && logits[151935] == 151935);
    assert(prefill(NULL, 0, 1, id) == SYS_ERR(EINVAL));
    assert(prefill(NULL, 513, 1, id) == SYS_ERR(EINVAL));
    assert(prefill(NULL, (1ull << 32) + 2, 1, id) == SYS_ERR(EINVAL));
    assert(prefill(NULL, 1, 1, id+1) == SYS_ERR(ENOENT));
    assert(prefill(&s, 2, 1, id) == SYS_ERR(EINVAL));
    assert(prefill(NULL, 1, 2, id) == SYS_ERR(EINVAL));
    assert(sys_gpu_prefill((uintptr_t)prompt, 0, 2, 0, 1, id) == SYS_ERR(EFAULT));
    assert(!prompt_calls);
    /* This Q8_0 tile has the same dimensions as a Q4_0 tile but is only
     * allowed in the unexecuted vocabulary matrix during prefill. */
    handles[0] = head;
    assert(prefill(&s, 8, 0, 0) == SYS_ERR(EINVAL));
    handles[0] = h;
    for (unsigned i = 0; i < 8*896; i++) prompt[i] = i+1;
    for (unsigned i = 0; i < 8*64; i++) phases[i] = 5*i+1;
    s.context = 13;
    fault_out = 1;
    id = prefill(&s, 8, 0, 0);
    assert(id == 4 && prompt_calls == 1 && model.next_position == 8);
    memset(biases, 0, sizeof(biases)); /* later steps must use the snapshot */
    assert(prefill(NULL, 6, 8, id) == SYS_ERR(EINVAL)); /* past context */
    assert(prefill(NULL, 1, 8, id) == id);
    interrupted = -EINTR;
    assert(prefill(NULL, 3, 9, id) == SYS_ERR(EINTR) && pending);
    assert(prefill(NULL, 3, 9, id) == SYS_ERR(EAGAIN));
    interrupted = 0;
    prompt[896] = 0;
    phases[128] = 0;
    cycle(); /* late worker must use its snapshot and leave position unchanged */
    prompt[896] = 897;
    phases[128] = 641;
    assert(model.next_position == 9 && prefill(NULL, 3, 9, id) == id);
    assert(prompt_calls == 4 && logits[151935] == 151935);
    fault_out = 0;
    bad_score = 1;
    assert(step(NULL, 12, id) == SYS_ERR(EIO) && logits[151935] == 151935);
    bad_score = 0;
    assert(step(NULL, 12, id) == id && logits[151935] == 151947);
    assert(prefill(NULL, 1, 13, id) == SYS_ERR(EINVAL));
    assert(!release(head));
    decoding = 0;
}

static void large_test(void) {
    decoding = 3;
    static const unsigned rows[] = {1536,256,256,1536,2416,2416,2416,1712,
                                    2416,2416,2416,1712,416,416,416,288,1664,512};
    uint32_t tiles[18], handles[540];
    for (unsigned i = 0; i < 18; i++) {
        uint64_t h = sys_projection(0, (uintptr_t)matrix, 0, rows[i],
                                    i >= 12 && i < 16 ? 8960 : 1536, i >= 16 ? 3 : 0, 1);
        assert(h && h <= INT32_MAX);
        tiles[i] = h;
    }
    for (unsigned i = 0; i < 540; i++) handles[i] = tiles[i < 448 ? i%16 : i == 539 ? 17 : 16];
    struct step_layout s = {1536,8960,12,28,8192,540,0x3727c5ac,2,(uintptr_t)handles,{0}};
    for (unsigned i = 0; i < 57; i++) s.params[i] = (uintptr_t)vec;
    for (unsigned i = 0; i < 84; i++) {
        s.params[57+i] = (uintptr_t)biases[i];
        biases[i][i%3 ? 255 : 1535] = i+1;
    }
    for (unsigned i = 0; i < 512*1536; i++) prompt[i] = i+1;
    for (unsigned i = 0; i < 512*128; i++) phases[i] = 5*i+1;
    descriptor_size = 1008;
    assert(prefill(&s, 8, 0, 0) == SYS_ERR(EFAULT));
    descriptor_size = 1168;
    s.context++;
    assert(prefill(&s, 8, 0, 0) == SYS_ERR(EINVAL));
    s.context--;
    s.ff--;
    assert(prefill(&s, 8, 0, 0) == SYS_ERR(EINVAL));
    s.ff++;
    s.layers--;
    assert(prefill(&s, 8, 0, 0) == SYS_ERR(EINVAL));
    s.layers++;
    assert(prefill(&s, 513, 0, 0) == SYS_ERR(EINVAL));
    uint64_t id = prefill(&s, 64, 0, 0);
    assert(id && id <= INT32_MAX && model.next_position == 64);
    assert(prefill(NULL, 513, 64, id) == SYS_ERR(EINVAL));
    for (unsigned i = 64; i < 7744; i += 512) assert(prefill(NULL, 512, i, id) == id);
    assert(prefill(NULL, 384, 7744, id) == id);
    assert(model.next_position == 8128);
    assert(prefill(NULL, 39, 8128, id) == id);
    assert(prefill(NULL, 26, 8167, id) == SYS_ERR(EINVAL));
    assert(prefill(NULL, 23, 8167, id) == id);
    assert(step(NULL, 8190, id) == id && logits[151935] == 8190+151935);
    assert(pick(8191, id-1) == SYS_ERR(ENOENT));
    assert(pick(8190, id) == SYS_ERR(EINVAL));
    assert(prefill(NULL, 2, 8191, id) == SYS_ERR(EINVAL));
    bad_score = 1;
    winner = UINT32_MAX;
    assert(pick(8191, id) == SYS_ERR(EIO) && winner == UINT32_MAX);
    bad_score = 0;
    fault_out = 1;
    assert(pick(8191, id) == SYS_ERR(EFAULT) && winner == UINT32_MAX);
    fault_out = 0;
    interrupted = -EINTR;
    assert(pick(8191, id) == SYS_ERR(EINTR) && winner == UINT32_MAX);
    interrupted = 0;
    cycle();
    assert(pick(8191, id) == id && winner == 151935);
    assert(pick(8192, id) == SYS_ERR(EINVAL));
    assert(!release(tiles[0]));
    decoding = 0;
}

static void lifetime_test(void)
{
    /* The initial worker exited after a failed projection. Each new
     * start here simulates a fresh native initialization. */
    assert(allocations == 1 && frees == 1 && spawns == 1 && unmaps == 1);
    nvidia_worker_start();
    nvidia_worker_start();
    struct nv_projection *late;
    assert(!nvidia_projection_acquire(&late) && late == projection);
    late->group.readback = bulk;
    bulk[0] = 37;
    assert(nvidia_worker_stop() && closed == 2 && !running && allocated);
    assert(unmaps == 1 && *(const uint32_t *)late->group.readback == 37);
    nvidia_worker_start(); /* still owned by the late caller */
    assert(spawns == 2 && late == projection && frees == 1);
    assert(nvidia_projection_submit() == -ENODEV && !pending);
    nvidia_projection_release();
    assert(frees == 2 && !allocated && !projection && unmaps == 2 && bulk[0] == 0xddddddddu);

    /* Fail before and after allocation. Neither path may leak the
     * firmware mappings or leave an acquirable job behind. */
    struct nvidia_progress progress;
    fail_alloc = 1;
    nvidia_worker_start();
    nvidia_progress_read(&progress);
    assert(progress.failed && !progress.running && !allocated && !projection);
    assert(allocations == 2 && frees == 2 && spawns == 2 && closed == 3);
    assert(call() == SYS_ERR(ENODEV));
    fail_alloc = 0;
    fail_spawn = 1;
    nvidia_worker_start();
    assert(!entry && !running && !allocated && !projection);
    assert(allocations == 3 && frees == 3 && spawns == 3 && closed == 4);
    assert(call() == SYS_ERR(ENODEV));
    fail_spawn = 0;

    /* Stop after the worker has finished computing but before the
     * caller has read its result. The copyout must still succeed. */
    nvidia_worker_start();
    unsigned before = processed;
    stop_during_copyout = 1;
    assert(call() == 0 && !stop_during_copyout && processed == before+1);
    assert(y[0] == 1000*before && y[2] == 1000*before+2);
    assert(!running && !allocated && !projection && frees == 4);

    /* Interrupt both the submitter and the first attempt to join.
     * The worker alone owns the queued snapshot until the second join. */
    nvidia_worker_start();
    interrupted = -EINTR;
    assert(call() == SYS_ERR(EINTR) && pending && !claimed);
    assert(!nvidia_worker_stop() && running && allocated && pending);
    assert(call() == SYS_ERR(ENODEV) && frees == 4);
    interrupted = 0;
    assert(nvidia_worker_stop() && !running && !allocated && !pending);
    assert(frees == 5 && !projection && processed == before+1);

    /* Service failure before dequeue must not return the previous
     * job's success. The submitter is still waiting in this case. */
    nvidia_worker_start();
    assert(call() == 0 && processed == before+2);
    fail_service = 1;
    y[0] = 1234;
    assert(call() == SYS_ERR(EIO) && y[0] == 1234 && processed == before+2);
    assert(!running && !allocated && !pending && !claimed && !projection);
    assert(nvidia_worker_stop() && frees == 6 && allocations == frees);
    assert(closed == 7 && unmaps == closed);
}

static void indexed_attention(unsigned tokens, unsigned k)
{
    /* Consecutive queries can see the same KV rows in different orders.
     * Give every prefix distinct bytes to detect reuse of the last one. */
    indexed_rows = 0;
    for (unsigned t = 0; t < tokens; ++t) {
        memset(query + 16384*t, 0x10 + t, 16384);
        for (unsigned r = 0; r < k-tokens+1+t; ++r) {
            assert(indexed_rows < 1024);
            memset((uint8_t *)matrix + 2048*indexed_rows++, 37*t + r, 2048);
        }
    }
    memset(state_out, 0x55, sizeof state_out);
    assert(sys_gpu_attention((uintptr_t)query, (uintptr_t)matrix, (uintptr_t)state_out,
                             16*tokens, 3, 1ull<<32 | k) == 0);
    assert(!claimed && !pending && projection->heads == 16*tokens && projection->k == k);
    assert(state_out[0] == 0x7e && state_out[16384*tokens-1] == 0x7e &&
           state_out[16384*tokens] == 0x55);
    indexed_rows = 0;
}

static void hybrid_test(void)
{
    decoding = 1;
    descriptor = descriptor_size = 0;
    matrix[0] = 0x4a;
    uint64_t wptr = (uintptr_t)matrix;
    uint64_t slot = EXPERT_SLOT | NV_PROJECTION_Q4_K;
    uint64_t regular = sys_projection(0, wptr, 0, 512, 2048, NV_PROJECTION_Q4_K, 1);
    uint64_t h = sys_projection(0, wptr, 0, 512, 2048, slot, 1);
    assert(regular && h == regular+1 && model.count == 2);
    assert(sys_projection(0, wptr, 0, 512, 2048, regular<<32 | slot, 1) == SYS_ERR(EINVAL));
    assert(sys_projection(0, wptr, 0, 512, 2048, h<<32 | NV_PROJECTION_Q4_K, 1) == SYS_ERR(EINVAL));
    assert(sys_projection(0, wptr, 0, 2048, 512, h<<32 | slot, 1) == SYS_ERR(EINVAL));
    matrix[100] = 789;
    assert(sys_projection(0, wptr, 0, 512, 2048, h<<32 | slot, 1) == h);
    assert(model.count == 2 && model.used == 589824 && model.experts == 1 && !projection->offset);
    assert(!memcmp(projection->weights, matrix, 589824));
    uint64_t packed = h<<32 | slot | PACKED_INPUT;
    memset(query, 0x6a, 8*292);
    assert(sys_projection((uintptr_t)query, 0, (uintptr_t)state_out, 512, 2048, packed, 1) == h);
    assert(state_out[0] == 0x67 && state_out[2047] == 0x67 && !state_out[2048]);
    assert(sys_projection(0,wptr,0,512,2048,packed,1) == SYS_ERR(EINVAL));
    assert(sys_projection(1,0,1,512,1024,packed,1) == SYS_ERR(EINVAL));
    interrupted = -EINTR;
    assert(sys_projection(0, wptr, 0, 512, 2048, h<<32 | slot, 1) == SYS_ERR(EINTR));
    interrupted = 0;
    cycle();
    assert(sys_projection(0, wptr, 0, 512, 2048, h<<32 | slot, 1) == SYS_ERR(EINVAL));
    assert(release(regular) == 0);
    uint64_t q = (uintptr_t)query, dst = (uintptr_t)state_out;
    memset(query, 0x4b, sizeof query);
    memset(matrix, 0x6b, sizeof matrix);
    assert(sys_gpu_attention(q,wptr,dst,32,1,128) == 0);
    assert(state_out[0] == 0x7e && state_out[sizeof state_out-1] == 0x7e);
    memset(state_out, 0, sizeof state_out);
    assert(sys_gpu_attention(q,wptr,dst,16,2,1ull<<32 | 512) == 0);
    assert(state_out[16383] == 0x7e && !state_out[16384]);
    assert(sys_gpu_attention(q,wptr,dst,144,2,1ull<<32 | 512) == 0);
    assert(state_out[9*16384-1] == 0x7e && !state_out[9*16384]);
    indexed_attention(2, 512); /* 511 + 512 rows */
    indexed_attention(9, 9);
    indexed_attention(9, 117); /* 109 .. 117 rows */
    assert(sys_gpu_attention(q,wptr,dst,144,3,1ull<<32 | 118) == SYS_ERR(EINVAL)); /* 1026 rows */
    assert(sys_gpu_attention(q,wptr,dst,144,3,1ull<<32 | 8) == SYS_ERR(EINVAL));
    assert(sys_gpu_attention(q,wptr,dst,16,3,1ull<<32 | 7) == SYS_ERR(EINVAL));
    assert(sys_gpu_attention(q,wptr,dst,160,3,1ull<<32 | 10) == SYS_ERR(EINVAL));
    assert(!claimed && !pending);
    assert(sys_gpu_attention(q,wptr,dst,144,2,1ull<<32 | 8) == SYS_ERR(EINVAL));
    assert(sys_gpu_attention(q,wptr,dst,32,9,128) == SYS_ERR(EINVAL));
    assert(sys_gpu_attention(q,wptr,dst,16,2,1ull<<32 | 513) == SYS_ERR(EINVAL));
    assert(sys_gpu_attention(q,wptr,dst,32,1,6ull<<32 | 128) == SYS_ERR(EINVAL));
    assert(sys_gpu_attention(q,wptr,dst,1ull<<32 | 32,1,128) == SYS_ERR(EINVAL));
    assert(sys_gpu_attention(q,wptr,0,32,1,128) == SYS_ERR(EFAULT));
    fault_out = 1;
    assert(sys_gpu_attention(q,wptr,dst,32,1,128) == SYS_ERR(EFAULT) && !claimed);
    fault_out = 0;
    decoding = 0;
}

static void recurrent_test(void)
{
    decoding = 1;
    proc.pid = 11;
    alive = 1;
    uintptr_t q = (uintptr_t)query, s = (uintptr_t)matrix, out = (uintptr_t)state_out;
    const uint64_t first = 1, last = 1ull << 39;
#define SEED(layer) sys_gpu_attention(q,s,out,32,layer,2ull<<32 | 128)
#define ADVANCE(layer) sys_gpu_attention(q,0,out,32,layer,3ull<<32 | 128)
#define CLEAR_STATE() sys_gpu_attention(0,0,0,0,0,4ull<<32)
#define DOWNLOAD(layer) sys_gpu_attention(0,0,out,32,layer,5ull<<32 | 128)
    assert(CLEAR_STATE() == 0);
    assert(ADVANCE(1) == SYS_ERR(ENOENT) && DOWNLOAD(40) == SYS_ERR(ENOENT));
    assert(SEED(0) == SYS_ERR(EINVAL) && SEED(41) == SYS_ERR(EINVAL));
    assert(ADVANCE(1ull<<32 | 1) == SYS_ERR(EINVAL));
    assert(sys_gpu_attention(0,s,out,32,1,2ull<<32 | 128) == SYS_ERR(EFAULT));
    assert(sys_gpu_attention(q,s,out,32,1,3ull<<32 | 128) == SYS_ERR(EINVAL));
    assert(sys_gpu_attention(q,0,0,0,0,4ull<<32) == SYS_ERR(EINVAL));
    assert(sys_gpu_attention(q,0,out,32,1,5ull<<32 | 128) == SYS_ERR(EINVAL));
    assert(!state_jobs && !claimed && !model.layers);

    memset(query, 0x55, sizeof(query));
    assert(sys_gpu_attention(q,0,out,32,40,7ull<<32 | 0x10909) == SYS_ERR(ENOENT));
    assert(sys_gpu_attention(q,s,out,32,40,6ull<<32 | 0x10a09) == SYS_ERR(EINVAL));
    memset(state_out, 0, sizeof(state_out));
    memset(matrix, 0x19, sizeof(matrix));
    assert(sys_gpu_attention(q,s,out,32,40,6ull<<32 | 0x10909) == 0);
    assert(state_out[9*16384-1] == 0x19 && !state_out[9*16384] && !projection->bank);
    assert(sys_gpu_attention(q,0,out,32,40,7ull<<32 | 0x301) == 0);
    assert(state_out[16383] == 0x1a && state_out[16384] == 0x19 && projection->bank);
    assert(DOWNLOAD(40)==0 && state_out[sizeof(matrix)-1]==0x1a);
    assert(CLEAR_STATE() == 0);
    memset(matrix, 0x23, sizeof(matrix));
    memset(state_out, 0, sizeof(state_out));
    assert(SEED(1) == 0 && !projection->layer && !projection->bank);
    assert(model.layers == first && !model.banks);
    assert(state_out[0] == 0x23 && state_out[16383] == 0x23 && !state_out[16384]);
    memset(matrix, 0x39, sizeof(matrix));
    assert(SEED(40) == 0 && projection->layer == 39 && !projection->bank);
    assert(ADVANCE(40) == 0 && projection->bank == 1 && state_out[0] == 0x3a);
    assert(model.layers == (first | last) && model.banks == last);
    assert(DOWNLOAD(40) == 0 && projection->bank == 1);
    assert(state_out[0] == 0x3a && state_out[sizeof(matrix)-1] == 0x3a && !state_out[sizeof(matrix)]);
    assert(DOWNLOAD(1) == 0 && projection->bank == 0 && state_out[0] == 0x23);
    assert(DOWNLOAD(40) == 0 && state_out[0] == 0x3a && model.banks == last);
    fault_out = 1;
    assert(DOWNLOAD(40) == SYS_ERR(EFAULT) && !claimed);
    fault_out = 0;
    assert(ADVANCE(40) == 0 && !projection->bank && state_out[0] == 0x3b);
    assert(!model.banks && model.layers == (first | last));

    unsigned prior = state_jobs;
    proc.pid = 12;
    assert(ADVANCE(1) == SYS_ERR(ENOENT) && DOWNLOAD(1) == SYS_ERR(ENOENT));
    assert(SEED(1) == SYS_ERR(EBUSY) && CLEAR_STATE() == SYS_ERR(EBUSY));
    proc.pid = 11;
    fault_read = query;
    assert(ADVANCE(1) == SYS_ERR(EFAULT) && !claimed);
    fault_read = NULL;
    assert(state_jobs == prior && model.layers == (first | last));

    /* A failed copy after publication invalidates only that layer.
     * A late completion after interruption must not resurrect it. */
    fault_out = 1;
    assert(ADVANCE(1) == SYS_ERR(EFAULT) && !claimed && model.layers == last);
    fault_out = 0;
    assert(DOWNLOAD(1) == SYS_ERR(ENOENT) && ADVANCE(1) == SYS_ERR(ENOENT));
    interrupted = -EINTR;
    assert(ADVANCE(40) == SYS_ERR(EINTR) && pending && !claimed && !model.layers);
    interrupted = 0;
    assert(CLEAR_STATE() == SYS_ERR(EAGAIN));
    cycle();
    assert(!pending && DOWNLOAD(40) == SYS_ERR(ENOENT));
    assert(SEED(40) == 0 && ADVANCE(40) == 0 && model.banks == last);
    ++proc.authority_epoch;
    assert(DOWNLOAD(40) == SYS_ERR(ENOENT));
    assert(SEED(1) == 0 && model.layers == first && !model.banks);
    assert(CLEAR_STATE() == 0 && !model.pid && !model.layers && !model.banks);
    assert(ADVANCE(1) == SYS_ERR(ENOENT) && CLEAR_STATE() == 0);
#undef SEED
#undef ADVANCE
#undef CLEAR_STATE
#undef DOWNLOAD
    decoding = 0;
}

static void group_test(void)
{
    decoding = 1;
    matrix[0] = 0x4a;
    uintptr_t act = (uintptr_t)query, out = (uintptr_t)state_out, src = (uintptr_t)matrix;
    uint32_t ids[216] = {0};
    uintptr_t handles = (uintptr_t)ids;
    uint32_t fmt = EXPERT_SLOT | NV_PROJECTION_Q4_K;
    uint32_t regular = sys_projection(0,src,0,512,2048,NV_PROJECTION_Q4_K,1);
    uint32_t up = sys_projection(0,src,0,512,2048,fmt,1);
    uint32_t down = sys_projection(0,src,0,2048,512,fmt,1);
    uint32_t second = sys_projection(0,src,0,512,2048,fmt,1);
    uint32_t dense = sys_projection(0,src,0,960,2048,NV_PROJECTION_Q8,1);
    assert(regular && up == regular+1 && down == up+1 && second == down+1 && dense == second+1);
    assert(model.count == 5 && model.experts == 3 && model.used == 589824 + 960*64*34);
    assert(sys_projection(0,src,0,512,2048,NV_PROJECTION_Q4,1) == SYS_ERR(EBUSY));
    assert(sys_gpu_attention(act,src,out,32,1,2ull<<32 | 128) == 0);
    assert(sys_gpu_attention(0,0,0,0,0,4ull<<32) == 0 && !model.layers && model.count == 5);
    for (unsigned i = 0; i < sizeof(query); ++i) query[i] = (uint8_t)(i*13 + i/584);
#define GROUP(n,k,c) sys_gpu_dot_group(act,handles,out,n,k,c)
    assert(GROUP(512,2048,0) == SYS_ERR(EINVAL) && GROUP(512,2048,17) == SYS_ERR(EINVAL));
    assert(GROUP(512,2048,1ull<<32 | 1) == SYS_ERR(EINVAL));
    assert(GROUP(512,512,2) == SYS_ERR(EINVAL));
    assert(GROUP(1ull<<32 | 512,2048,2) == SYS_ERR(EINVAL));
    assert(sys_gpu_dot_group(0,handles,out,512,2048,2) == SYS_ERR(EFAULT));
    assert(sys_gpu_dot_group(act,0,out,512,2048,2) == SYS_ERR(EFAULT));
    assert(sys_gpu_dot_group(act,handles,0,512,2048,2) == SYS_ERR(EFAULT));
    ids[0] = up;
    /* Resolving only a prefix must never publish a partial group. */
    assert(GROUP(512,2048,2) == SYS_ERR(ENOENT));
    ids[1] = dense+1;
    assert(GROUP(512,2048,2) == SYS_ERR(ENOENT));
    ids[1] = regular;
    assert(GROUP(512,2048,2) == SYS_ERR(EINVAL));
    ids[1] = down;
    assert(GROUP(512,2048,2) == SYS_ERR(EINVAL));
    ids[1] = second;
    proc.pid = 12;
    assert(GROUP(512,2048,2) == SYS_ERR(ENOENT));
    proc.pid = 11;
    fault_read = ids;
    assert(GROUP(512,2048,2) == SYS_ERR(EFAULT));
    fault_read = query;
    assert(GROUP(512,2048,2) == SYS_ERR(EFAULT));
    fault_read = NULL;
    assert(!group_jobs && !claimed && !pending);

    /* Keep the caller's order, including repeated handles, independent
     * of the expert pool's physical slot numbers. */
    ids[0] = second; ids[1] = up; ids[2] = second;
    expected_count = 3;
    expected_offsets[0] = expected_offsets[2] = 2;
    expected_offsets[1] = 0;
    memset(state_out, 0xa5, sizeof(state_out));
    assert(GROUP(512,2048,3) == 3 && group_jobs == 1);
    uint32_t result[3*512];
    memcpy(result, state_out, sizeof(result));
    for (unsigned i = 0; i < 3*512; ++i)
        assert(result[i] == expected_offsets[i/512] + i%512);
    assert(state_out[sizeof(result)] == 0xa5);
    for (unsigned i = 0; i < NV_DOT_BATCH; ++i) {
        ids[i] = down;
        expected_offsets[i] = 1;
    }
    assert(GROUP(2048,512,9) == SYS_ERR(EINVAL));
    expected_count = 8;
    assert(GROUP(2048,512,8) == 8 && group_jobs == 2);
    expected_count = 1;
    expected_offsets[0] = 589824;
    ids[0] = dense;
    fault_out = 1;
    assert(GROUP(960,2048,1) == SYS_ERR(EFAULT) && !claimed && group_jobs == 3);
    fault_out = 0;
    assert(GROUP(960,2048,1) == 1 && group_jobs == 4);
    for (unsigned i = 0; i < 64; ++i) {
        ids[i] = dense;
        expected_offsets[i] = 589824;
    }
    expected_count = 64;
    assert(GROUP(960,2048,65) == SYS_ERR(EINVAL));
    assert(GROUP(960,2048,64) == 64);
    for (unsigned i = 0; i < 24; ++i) {
        ids[i] = i < 8 ? up : i < 16 ? second : down;
        expected_offsets[i] = i < 8 ? 0 : i < 16 ? 2 : 1;
    }
    expected_count = 16;
    assert(GROUP(512,2048,16) == 16);
    expected_count = 8;
#define CHAIN(c) sys_gpu_expert_chain(act,handles,out,c,0,0)
    assert(CHAIN(0) == SYS_ERR(EINVAL) && CHAIN(9) == SYS_ERR(EINVAL));
    assert(CHAIN((1ull<<32)+1) == SYS_ERR(EINVAL));
    assert(sys_gpu_expert_chain(act,handles,out,8,0,1) == SYS_ERR(EINVAL));
    assert(sys_gpu_expert_chain(0,handles,out,8,0,0) == SYS_ERR(EFAULT));
    ids[23] = up;
    assert(CHAIN(8) == SYS_ERR(EINVAL) && group_jobs == 6);
    ids[23] = down;
    ids[1] = regular;
    assert(CHAIN(8) == SYS_ERR(EINVAL) && group_jobs == 6);
    ids[1] = up;
    memset(state_out, 0, sizeof(state_out));
    assert(CHAIN(8) == 8 && group_jobs == 7);
    for (unsigned i = 0; i < 65536; i++)
        assert(state_out[i] == 0x40+i/8192);
    assert(!state_out[65536]);

    uint8_t route[72];
#define VERIFY(c,t) sys_gpu_expert_chain(act, handles, out, c, t, (uintptr_t)route)
    assert(VERIFY(1, 1) == SYS_ERR(EINVAL));
    assert(VERIFY(1, 10) == SYS_ERR(EINVAL));
    assert(VERIFY(1, (1ull<<32)+2) == SYS_ERR(EINVAL));
    assert(VERIFY(17, 2) == SYS_ERR(EINVAL));
    assert(VERIFY(73, 9) == SYS_ERR(EINVAL));
    assert(VERIFY((1ull<<32)+1, 9) == SYS_ERR(EINVAL));
    assert(sys_gpu_expert_chain(act, handles, out, 1, 2, 0) == SYS_ERR(EFAULT));
    fault_read = route;
    assert(VERIFY(8, 2) == SYS_ERR(EFAULT));
    fault_read = NULL;
    for (unsigned i = 0; i < 216; ++i) {
        ids[i] = i < 72 ? up : i < 144 ? second : down;
        expected_offsets[i] = i < 72 ? 0 : i < 144 ? 2 : 1;
    }
    for (unsigned i = 0; i < 72; i++)
        route[i] = (7*i + 1) % 9;
    route[71] = 9;
    assert(VERIFY(72, 9) == SYS_ERR(EINVAL));
    route[71] = 1; /* ninth route on token 1 */
    assert(VERIFY(72, 9) == SYS_ERR(EINVAL));
    route[71] = (7*71 + 1) % 9;
    ids[215] = up;
    assert(VERIFY(72, 9) == SYS_ERR(EINVAL));
    assert(!claimed && !pending && group_jobs == 7);
    ids[215] = down;
    expected_count = 72;
    expected_tokens = 9;
    assert(VERIFY(72, 9) == 72 && group_jobs == 8);
    for (unsigned i = 0; i < 72*8192; ++i)
        assert(state_out[i] == 0x40+i/8192);
    assert(!state_out[72*8192]);
    ++proc.authority_epoch;
    assert(VERIFY(72, 9) == SYS_ERR(ENOENT) && group_jobs == 8);
    assert(CHAIN(8) == SYS_ERR(ENOENT) && group_jobs == 8);
#undef VERIFY
#undef CHAIN
    expected_tokens = 1;
    ids[0] = dense;
    assert(GROUP(960,2048,1) == SYS_ERR(ENOENT) && group_jobs == 8);
    --proc.authority_epoch;
    assert(release(regular) == 0 && !model.count && !model.experts && !model.used);
    assert(GROUP(960,2048,1) == SYS_ERR(ENOENT));
    uint64_t packed = sys_projection(0,src,0,512,2048,NV_PROJECTION_Q4,1);
    assert(packed && packed <= INT32_MAX && model.packed);
    assert(sys_projection(0,src,0,512,2048,fmt,1) == SYS_ERR(EBUSY));
    assert(release(packed) == 0 && !model.packed);

    /* Fill both banks through the real reservation path. A full expert
     * pool still permits replacements and ordinary immutable uploads. */
    uint64_t first = last_handle + 1;
    for (unsigned i = 0; i < 8192; i++) {
        assert(sys_projection(0,src,0,512,2048,fmt,1) == first + i);
        assert(projection->expert_slot && projection->offset == i);
    }
    assert(sys_projection(0,src,0,512,2048,fmt,1) == SYS_ERR(ENOSPC));
    assert(sys_projection(0,src,0,512,2048,((first+8191)<<32)|fmt,1) == first+8191);
    assert(model.experts == 8192 && !model.used);
    assert(sys_projection(0,src,0,960,2048,NV_PROJECTION_Q8,1) == first+8192);
    assert(!projection->expert_slot && !projection->offset);
    expected_count = 4;
    for (unsigned i = 0; i < expected_count; i++) {
        expected_offsets[i] = (uint32_t[]){8191,4096,4095,0}[i];
        ids[i] = first + expected_offsets[i];
    }
    assert(GROUP(512,2048,4) == 4);
    assert(release(first) == 0 && !model.count && !model.experts && !model.used);

    /* 1285 real dense tiles leave 40 KiB. Crossing the old 1 GiB bound
     * must not wrap a later packed or FP32 reservation's free space. */
    first = last_handle + 1;
    for (unsigned i = 0; i < 1285; ++i) {
        assert(sys_projection(0,src,0,960,2048,NV_PROJECTION_Q8,1) == first+i);
        assert(projection->offset == i*960*64*34);
    }
    assert(model.used == (2560u<<20) - 40960);
    assert(sys_projection(0,src,0,16,896,NV_PROJECTION_Q4,1) == SYS_ERR(ENOSPC));
    assert(sys_projection(0,src,0,1,32,NV_PROJECTION_FP32,1) == SYS_ERR(ENOSPC));
    assert(sys_projection(0,src,0,960,2048,NV_PROJECTION_Q8,1) == SYS_ERR(ENOSPC));
    assert(sys_projection(0,src,0,1204,32,NV_PROJECTION_Q8,1) == first+1285);
    assert(model.used == 2560u<<20 && model.count == 1286);
    assert(sys_projection(0,src,0,1,32,NV_PROJECTION_Q8,1) == SYS_ERR(ENOSPC));
    ids[0] = first+1284;
    expected_count = 1;
    expected_offsets[0] = 1284u*960*64*34;
    assert(GROUP(960,2048,1) == 1);

    /* Dense windows resolve one handle list for all columns. Both
     * the launch and the copyout span all pairs, in column order. */
#define DENSE(c,t) GROUP(960,2048,((uint64_t)(t)<<32)|(c))
    unsigned before = group_jobs;
    assert(DENSE(1,1) == SYS_ERR(EINVAL));
    assert(DENSE(0,2) == SYS_ERR(EINVAL));
    assert(DENSE(33,2) == SYS_ERR(EINVAL));
    assert(DENSE(8,9) == SYS_ERR(EINVAL));
    assert(DENSE(1,10) == SYS_ERR(EINVAL));
    assert(GROUP(512,2048,(2ull<<32)|2) == SYS_ERR(EINVAL));
    assert(GROUP(2048,512,(2ull<<32)|2) == SYS_ERR(EINVAL));
    assert(group_jobs == before && !claimed && !pending);
    dense_handles = ids;
    for (unsigned cols = 2; cols <= 9; ++cols) {
        expected_tokens = cols;
        expected_count = 64/cols;
        for (unsigned i = 0; i < expected_count; ++i) {
            unsigned tile = (i % 3 == 0) ? 1284 : i;
            ids[i] = first + tile;
            expected_offsets[i] = tile*960*2176;
        }
        uint32_t last = ids[expected_count-1];
        ids[expected_count-1] = first + 1285; /* wrong shape on final handle */
        assert(DENSE(expected_count,cols) == SYS_ERR(EINVAL));
        ids[expected_count-1] = last;
        fault_read = query;
        assert(DENSE(expected_count,cols) == SYS_ERR(EFAULT));
        fault_read = NULL;
        assert(group_jobs == before && !claimed && !pending);
        memset(state_out, 0xa5, sizeof(state_out));
        unsigned pairs = expected_count * cols;
        assert(DENSE(expected_count,cols) == pairs);
        ++before;
        assert(group_jobs == before && !claimed && !pending);
        for (unsigned pair = 0; pair < pairs; ++pair)
            for (unsigned j = 0; j < 960; ++j) {
                uint32_t value, tile = expected_offsets[pair % expected_count];
                memcpy(&value, state_out + 4*(960*pair+j), sizeof(value));
                assert(value == tile + j + 960*(pair / expected_count));
            }
        assert(state_out[4*pairs*960] == 0xa5);
    }
    dense_handles = NULL;
#undef DENSE
    assert(release(first) == 0 && !model.count && !model.used);
    for (unsigned u = 1; u <= 7; ++u) {
        unsigned width = u == 1 || u == 6 ? 256 : u <= 5 ? u*2048 : 8192;
        unsigned rows = u <= 5 ? 960/u : 524288/width;
        unsigned fmt = u <= 5 ? NV_PROJECTION_Q8 : NV_PROJECTION_BF16;
        first = last_handle + 1;
        if (fmt == NV_PROJECTION_BF16) {
            assert(sys_projection(0, src, 0, rows-1, width, fmt, 1) == SYS_ERR(EINVAL));
            assert(sys_projection(src, src, src, rows, width, fmt, 1) == SYS_ERR(EINVAL));
            assert(sys_projection(src, src, src, rows, width, fmt | 0x200, 1) == SYS_ERR(EINVAL));
        }
        assert(sys_projection(0, src, 0, rows, width, fmt, 1) == first);
        assert(model.used == (u == 1 ? 261120u : u <= 5 ? 2088960u : 1048576u));
        expected_count = 1;
        expected_tokens = 9;
        expected_offsets[0] = 0;
        ids[0] = first;
        memset(state_out, 0xba, sizeof state_out);
        assert(GROUP(rows, width, (9ull << 32) | 1) == 9);
        for (unsigned j = 0; j < 9*rows; ++j) {
            uint32_t x;
            memcpy(&x, state_out + j*4, sizeof x);
            assert(x == j);
        }
        assert(state_out[9*rows*4] == 0xba);
        assert(GROUP(960, 2048, 1) == SYS_ERR(EINVAL));
        assert(GROUP(rows, (1ull << 32) + width, 1) == SYS_ERR(EINVAL));
        assert(release(first) == 0);
    }
#undef GROUP
    decoding = 0;
}

int main(void)
{
    assert(sys_gpu_attention(0,0,0,32,1,128) == SYS_ERR(ENOCAP));
    assert(sys_gpu_attention(0,0,0,0,0,4ull<<32) == SYS_ERR(ENOCAP));
    assert(sys_gpu_expert_chain(0,0,0,1,0,0) == SYS_ERR(ENOCAP));
    assert(sys_gpu_dot_group(0,0,0,512,2048,1) == SYS_ERR(ENOCAP));
    assert(call() == SYS_ERR(ENOCAP));
    assert(pick(1, 1) == SYS_ERR(ENOCAP));
    assert(cached(0) == SYS_ERR(ENOCAP));
    assert(prefill(NULL, 1, 0, 0) == SYS_ERR(ENOCAP));
    assert(cap_grant(proc.caps, CAP_TABLE_SIZE, CAP_KIND_COMPUTE, CAP_RIGHTS_WRITE) >= 0);
    assert(call() == SYS_ERR(ENODEV));
    nvidia_worker_start();
    assert(running && !irq && allocated && projection);
    x[4] = 111; w[12] = 222;
    fault_in = 1;
    assert(call() == SYS_ERR(EFAULT) && !claimed && !pending && !processed);
    fault_in = 0;
    assert(call() == 0 && y[0] == 0 && y[2] == 2 && !claimed && !pending);
    for (unsigned i = 0; i < 2; i++) {
        interrupted = i ? -ETIMEDOUT : -EINTR;
        assert(call() == sc_ret(interrupted) && pending && !claimed);
        x[4] = 999;   /* the worker must still see its snapshot */
        assert(call() == SYS_ERR(EAGAIN));
        interrupted = 0;
        cycle();
        assert(!pending && y[2] == 2);
        x[4] = 111;
    }
    fault_out = 1;
    assert(call() == SYS_ERR(EFAULT) && !claimed && !pending);
    fault_out = 0;
    assert(call() == 0 && y[0] == 4000 && y[2] == 4002 && !pending);
    fault_out = 1;
    assert(cached(0) == SYS_ERR(EFAULT) && !model.count);
    fault_out = 0;
    assert(cached(0) == 1 && projection->op == NV_UPLOAD && !projection->offset);
    assert(cached(0) == 2 && projection->offset == 512);
    fault_in = 1;
    assert(cached(1) == 1 && projection->op == NV_REUSE && !projection->offset);
    assert(cached(2) == 2 && projection->offset == 512);
    assert(cached(3) == SYS_ERR(ENOENT));
    assert(sys_projection((uintptr_t)x, 0, (uintptr_t)y, 2, 32,
                          (1ull << 32) | NV_PROJECTION_FP32, 1) == SYS_ERR(EINVAL));
    assert(release(1) == 0 && !model.count && !model.used);
    assert(release(1) == SYS_ERR(ENOENT) && cached(2) == SYS_ERR(ENOENT));
    fault_in = 0;
    assert(cached(0) == 3 && !projection->offset);
    proc.authority_epoch++;
    assert(cached(3) == SYS_ERR(ENOENT));
    assert(cached(0) == 4 && !projection->offset);
    proc.pid = 12;
    assert(cached(4) == SYS_ERR(ENOENT) && release(4) == SYS_ERR(ENOENT));
    assert(cached(0) == SYS_ERR(EBUSY));
    alive = 0;
    assert(cached(0) == 5 && !projection->offset);
    for (unsigned i = 1; i < 4096; i++) assert(cached(0) == 5 + i);
    assert(cached(0) == SYS_ERR(ENOSPC) && cached(5) == 5);
    assert(release(5) == 0);
    sequence_test();
    qwen_test();
    large_test();
    hybrid_test();
    recurrent_test();
    group_test();
    uint32_t prior = y[2];
    failed = 1;
    assert(call() == SYS_ERR(EIO) && y[2] == prior && !claimed && !running);
    assert(closed == 1 && nvidia_worker_stop() && !allocated && !projection);
    assert(call() == SYS_ERR(ENODEV));
    failed = 0;
    lifetime_test();
}
"""

k = ROOT / "kernel"
run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
           "-DCONFIG_NVIDIA_GSP_TEST", "-DCONFIG_NVIDIA_PERSISTENT",
           "-DCONFIG_NVIDIA_COMPUTE_LIVE", "-DCONFIG_NVIDIA_TENSOR_TEST",
           "-DCONFIG_NVIDIA_INFERENCE", str(k / "cap/cap.c"),
           *(f"-I{k / d}" for d in ("drivers", "core", "arch/x86_64", "sched", "cap", "mm")))
print("GB205 projection, recurrent state, grouped dots, Q8 windows, snapshot lifetime, interrupted submit, startup failure and stop passed")
