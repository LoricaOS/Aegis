/* Aegis 526 streams one matrix. 527 uploads and uses an immutable tile, or
 * reuses it by number. Neither interface takes device addresses. */
#include "sys_impl.h"
#include "sched.h"
#include "proc.h"
#include "cap.h"
#include "nvidia/gsp_projection.h"

/* Like the projection slot, the model has a single owner. A single acquire
 * covers reservation through copyout, even when the caller sleeps. Failed
 * uploads never publish a handle. A late worker completion still holds the
 * slot pending, so nobody can reuse its range prematurely. */
static struct {
    uint32_t pid, used, count, sequence, next_position;
    uint32_t experts, packed;
    uint64_t epoch, layers, banks;
    struct weight_tile tiles[NV_MODEL_TILES + NV_EXPERT_SLOTS];
} model;
static uint32_t last_handle, last_sequence;
/* Explicitly mutable expert slots cannot enter a bound decoder. */
#define EXPERT_SLOT 0x100u
#define PACKED_INPUT 0x200u

static void forget_model(void)
{
    model.pid = model.count = model.used = model.sequence = model.next_position = 0;
    model.experts = model.packed = 0;
    model.layers = model.banks = 0;
}

/* Under the projection slot, before publishing an upload or a GDN seed. */
static int model_available(uint32_t pid, uint64_t epoch)
{
    if (model.pid == pid && model.epoch == epoch)
        return 1;
    if (model.pid && model.pid != pid && proc_pid_exists(model.pid))
        return 0;
    forget_model();
    return 1;
}

/* Handles increase across model releases. Within one model they form a
 * contiguous interval ending at last_handle, so lookup needs no search. */
static int select_tile(struct nv_projection *job, uint32_t pid, uint64_t epoch,
                       uint32_t handle, uint32_t bytes, uint32_t format)
{
    if (handle) {
        if (model.pid != pid || model.epoch != epoch || last_handle - handle >= model.count)
            return -ENOENT;
        if (job->op == NV_RELEASE)
            return 0;
        struct weight_tile *t = &model.tiles[model.count - 1 - (last_handle - handle)];
        if (job->n != t->n || job->k != t->k || format != t->format)
            return -EINVAL;
        job->offset = t->offset;
        return 0;
    }
    if (!model_available(pid, epoch))
        return -EBUSY;
    if (last_handle == INT32_MAX)
        return -ENOSPC;
    /* Expert slots occupy the packed and expanded decoder views. */
    if (job->expert_slot) {
        if (model.packed || model.sequence)
            return -EBUSY;
        if (model.experts == NV_EXPERT_SLOTS)
            return -ENOSPC;
        job->offset = model.experts;
    } else {
        if (model.experts && format == NV_PROJECTION_Q4)
            return -EBUSY;
        /* Q8_0 can already have advanced used past the smaller Q4 limit. */
        if (model.count - model.experts == NV_MODEL_TILES ||
            model.used > nv_model_limit(format) - bytes)
            return -ENOSPC;
        job->offset = model.used;
    }
    return 0;
}

uint64_t sys_projection(uint64_t input, uint64_t weights, uint64_t output,
                        uint64_t n, uint64_t k, uint64_t descriptor, int resident)
{
    aegis_process_t *p = current_proc();
    irqflags_t flags = spin_lock_irqsave(&sched_lock);
    int denied = cap_check(p->caps, CAP_TABLE_SIZE, CAP_KIND_COMPUTE, CAP_RIGHTS_WRITE);
    uint64_t epoch = p->authority_epoch;
    spin_unlock_irqrestore(&sched_lock, flags);
    if (denied)
        return SYS_ERR(ENOCAP);
    uint32_t handle = descriptor >> 32, format = (uint32_t)descriptor;
    int release = resident && handle && !(input | weights | output | n | k | format);
    /* Activation format applies only to this call. The resident weights
     * have the same layout and handle regardless of activation format. */
    int packed = resident && (format & PACKED_INPUT);
    uint64_t input_bytes = k * 4;
    if (packed) {
        format &= ~PACKED_INPUT;
        if (!input || !output)
            return SYS_ERR(EINVAL);
        if (format == (EXPERT_SLOT | NV_PROJECTION_Q4_K) &&
            ((n == 512 && k == 2048) || (n == 2048 && k == 512)))
            input_bytes = k / 256 * 292;
        else if (format == NV_PROJECTION_Q8 && n && n == nv_q8dot_rows(k))
            input_bytes = k / 32 * 34;
        else
            return SYS_ERR(EINVAL);
    }
    int expert = resident && format == (EXPERT_SLOT | NV_PROJECTION_Q4_K);
    if (expert && !((n == 512 && k == 2048) || (n == 2048 && k == 512)))
        return SYS_ERR(EINVAL);
    int store = resident && weights && !input && !output && (!handle || expert);
    uint32_t type = expert ? NV_PROJECTION_Q4_K : format;
    uint32_t bytes = store ? nv_store_bytes(n, k, type) : nv_projection_bytes(n, k, type);
    if (!release) {
        if (!bytes || (!store && !packed && k > NV_PROJECTION_DIM) ||
            (!resident && (handle || format > NV_PROJECTION_FP32)) ||
            (resident && !store && (!!handle == !!weights)))
            return SYS_ERR(EINVAL);
        if ((weights && !user_ptr_readable(weights, bytes)) ||
            (!store && (!user_ptr_readable(input, input_bytes) || !user_ptr_writable(output, n * 4))))
            return SYS_ERR(EFAULT);
    }

    struct nv_projection *job;
    int rc = nvidia_projection_acquire(&job);
    if (rc)
        return sc_ret(rc);
    job->n = n;
    job->k = k;
    job->format = type;
    job->expert_slot = expert;
    job->packed_input = packed;
    job->op = !resident ? NV_STREAM : release ? NV_RELEASE : store ? NV_STORE :
              handle ? NV_REUSE : NV_UPLOAD;
    if (resident && (rc = select_tile(job, p->pid, epoch, handle, bytes, format)))
        goto done;
    if (!release && ((!store && copy_from_user(job->input, (const void *)input, input_bytes)) ||
                     (weights && copy_from_user(job->weights, (const void *)weights, bytes)))) {
        rc = -EFAULT;
        goto done;
    }
    rc = nvidia_projection_submit();
    if (rc) {
        /* An interrupted replacement may still finish on the worker. */
        if (store && handle)
            model.tiles[model.count - 1 - (last_handle - handle)].n = 0;
        goto done;
    }
    if (release) {
        forget_model();
    } else if (!store && copy_to_user((void *)output, job->output, n * 4)) {
        rc = -EFAULT;
    } else if (resident) {
        if (!handle) {
            model.tiles[model.count++] = (struct weight_tile){n, k, format, job->offset};
            if (expert)
                model.experts++;
            else {
                model.used += (bytes + 255u) & ~255u;
                model.packed |= format == NV_PROJECTION_Q4;
            }
            model.pid = p->pid;
            model.epoch = epoch;
            handle = ++last_handle;
        }
        rc = (int)handle;
    }
done:
    nvidia_projection_release();
    return sc_ret(rc);
}

/* 532 accepts a list of handles in output order. Snapshot the inputs and
 * resolve every tile before submitting a single chain to the worker. */
static uint64_t project_group(uint64_t activations, uint64_t handles, uint64_t dst,
                              uint64_t n, uint64_t k, uint64_t count, int chain)
{
    aegis_process_t *p = current_proc();
    irqflags_t flags = spin_lock_irqsave(&sched_lock);
    int denied = cap_check(p->caps, CAP_TABLE_SIZE, CAP_KIND_COMPUTE, CAP_RIGHTS_WRITE);
    uint64_t epoch = p->authority_epoch;
    spin_unlock_irqrestore(&sched_lock, flags);
    if (denied)
        return SYS_ERR(ENOCAP);
    uint32_t ids[NV_CHAIN_HANDLES];
    unsigned tokens = 1;
    uint64_t token_index = 0;
    if (chain) {
        /* The two shape arguments of 532 are tokens and token_index in
         * 533. Both zero denotes the original broadcast operation. */
        if ((!n && k) || n == 1 || n > NV_CHAIN_TOKENS)
            return SYS_ERR(EINVAL);
        if (n) {
            tokens = n;
            token_index = k;
        }
        if (!count || count > tokens * NV_EXPERT_ROUTES)
            return SYS_ERR(EINVAL);
        n = k = 2048;
    } else if (count >> 32) {
        /* Optional 532 dense window. The low word counts handles, and
         * the high word counts contiguous input vectors. */
        tokens = count >> 32;
        count = (uint32_t)count;
        if (tokens < 2)
            return SYS_ERR(EINVAL);
    }
    uint32_t bytes = chain ? tokens * NV_CHAIN_INPUT : nv_dot_window_bytes(n, k, count, tokens);
    if (!bytes)
        return SYS_ERR(EINVAL);
    unsigned tiles = chain ? 3 * count : count;
    unsigned results = chain ? count : count * tokens;
    if (!user_ptr_readable(activations, bytes) || !user_ptr_readable(handles, tiles * 4) ||
        !user_ptr_writable(dst, results * n * 4) ||
        copy_from_user(ids, (const void *)handles, tiles * 4))
        return SYS_ERR(EFAULT);
    struct nv_projection *job;
    int rc = nvidia_projection_acquire(&job);
    if (rc)
        return sc_ret(rc);
    job->op = chain ? NV_EXPERT_CHAIN : NV_DOT_GROUP;
    job->n = n;
    job->k = k;
    job->format = chain ? NV_PROJECTION_Q4_K : nv_dot_format(n, k);
    job->expert_slot = job->format == NV_PROJECTION_Q4_K;
    job->packed_input = 1;
    job->group.count = count;
    job->group.tokens = tokens;
    job->group.readback = NULL;
    if (chain && tokens > 1) {
        if (!user_ptr_readable(token_index, count) ||
            copy_from_user(job->group.token_index, (const void *)token_index, count)) {
            rc = -EFAULT;
            goto done;
        }
        if (!nv_chain_input_bytes(tokens, count, job->group.token_index)) {
            rc = -EINVAL;
            goto done;
        }
    }
    for (unsigned i = 0; i < tiles; i++) {
        if (chain) {
            /* Gate and up consume the selected token. The down matrix
             * consumes one private 512-element intermediate per route. */
            job->n = i < 2 * count ? 512 : 2048;
            job->k = i < 2 * count ? 2048 : 512;
        }
        uint32_t fmt = job->format | (job->expert_slot ? EXPERT_SLOT : 0);
        rc = ids[i] ? select_tile(job, p->pid, epoch, ids[i], 0, fmt) : -ENOENT;
        if (rc)
            goto done;
        job->group.offsets[i] = job->offset;
    }
    job->n = n;
    job->k = k;
    if (copy_from_user(job->group.activations, (const void *)activations, bytes))
        rc = -EFAULT;
    else if (!(rc = nvidia_projection_submit())) {
        rc = !job->group.readback ? -EIO :
             copy_to_user((void *)dst, job->group.readback, results * n * 4) ? -EFAULT : (int)results;
    }
done:
    nvidia_projection_release();
    return sc_ret(rc);
}

uint64_t sys_gpu_dot_group(uint64_t activations, uint64_t handles, uint64_t dst,
                           uint64_t n, uint64_t k, uint64_t count)
{
    return project_group(activations, handles, dst, n, k, count, 0);
}

/* 533 consumes gate[count], up[count], down[count]. For 2..9 input
 * tokens, token_index points to one byte per selected route. Only the
 * final output rows come back to the caller, in route order. */
uint64_t sys_gpu_expert_chain(uint64_t activations, uint64_t handles, uint64_t dst,
                              uint64_t count, uint64_t tokens, uint64_t token_index)
{
    return project_group(activations, handles, dst, tokens, token_index, count, 1);
}

/* 531 operations 0/1 are stateless. 2 seeds and steps, 3 advances, 4
 * forgets recurrent state, and 5 reads the committed bank without mutation.
 * 6/7 are seed/advance with the verification descriptor in place of k.
 * For resident operations n is a one-based layer number. Op 1 uses 16
 * heads per query. KV prefixes are shared (n=2) or, for indexed
 * attention, packed separately in each query's reduction order (n=3). */
uint64_t sys_gpu_attention(uint64_t lhs, uint64_t rhs, uint64_t dst,
                           uint64_t m, uint64_t n, uint64_t descriptor)
{
    aegis_process_t *p = current_proc();
    irqflags_t flags = spin_lock_irqsave(&sched_lock);
    int denied = cap_check(p->caps, CAP_TABLE_SIZE, CAP_KIND_COMPUTE, CAP_RIGHTS_WRITE);
    uint64_t epoch = p->authority_epoch;
    spin_unlock_irqrestore(&sched_lock, flags);
    if (denied)
        return SYS_ERR(ENOCAP);
    uint32_t op = descriptor >> 32, k = descriptor, bytes[3];
    enum nv_gsp_program program = op == 1 ? NV_GSP_Q4ATTN : NV_GSP_Q4GDN;
    struct nv_projection *job;
    int resident = op >= 2, clear = op == 4;
    uint32_t window = 1;
    if (op == 6 || op == 7) {
        window = k;
        k = 128;
        op -= 4; /* apply exactly the same ownership and bank rules */
    }
    if (op > 5 || (!op && n != 1) || (clear && (lhs | rhs | dst | m | n | k)))
        return SYS_ERR(EINVAL);
    if (!clear) {
        if (m > UINT32_MAX || n > UINT32_MAX ||
            (resident && (m != 32 || !n || n > NV_GDN_LAYERS || k != 128)) ||
            (op == 3 && rhs) || (op == 5 && (lhs || rhs)) ||
            !nv_gsp_q4_sizes(program, m, resident ? window : n, k, bytes) ||
            bytes[0] > sizeof(job->query) || bytes[1] > sizeof(job->state) ||
            bytes[2] > sizeof(job->state))
            return SYS_ERR(EINVAL);
        if (op == 5)
            bytes[0] = 0;
        if (resident)
            bytes[2] = op == 5 ? bytes[1] : bytes[2] - bytes[1];
        if (op > 2)
            bytes[1] = 0;
        if ((bytes[0] && !user_ptr_readable(lhs, bytes[0])) ||
            (bytes[1] && !user_ptr_readable(rhs, bytes[1])) || !user_ptr_writable(dst, bytes[2]))
            return SYS_ERR(EFAULT);
    }
    int rc = nvidia_projection_acquire(&job);
    if (rc)
        return sc_ret(rc);
    uint64_t bit = resident && !clear ? 1ull << (n - 1) : 0;
    if (clear) {
        if (!model_available(p->pid, epoch))
            rc = -EBUSY;
        else {
            model.layers = model.banks = 0;
            if (!model.count)
                forget_model();
        }
        goto done;
    }
    if (op == 2 && (!model_available(p->pid, epoch) || model.sequence)) {
        rc = -EBUSY;
        goto done;
    }
    if (op > 2 && (model.pid != p->pid || model.epoch != epoch || !(model.layers & bit))) {
        rc = -ENOENT;
        goto done;
    }
    job->op = !resident ? NV_Q4_ATTENTION : op == 2 ? NV_GDN_SEED :
              op == 3 ? NV_GDN_ADVANCE : NV_GDN_DOWNLOAD;
    job->format = program;
    job->heads = m;
    job->n = resident ? window : n;
    job->k = k;
    job->layer = resident ? n - 1 : 0;
    job->bank = op == 2 ? 0 : !!(model.banks & bit) ^ (op == 3);
    if ((bytes[0] && copy_from_user(job->query, (const void *)lhs, bytes[0])) ||
        (bytes[1] && copy_from_user(job->state, (const void *)rhs, bytes[1]))) {
        rc = -EFAULT;
        goto done;
    }
    if (resident && op != 5)
        model.layers &= ~bit;
    rc = nvidia_projection_submit();
    if (!rc && copy_to_user((void *)dst, job->state, bytes[2]))
        rc = -EFAULT;
    if (!rc && resident && op != 5) {
        model.pid = p->pid;
        model.epoch = epoch;
        model.layers |= bit;
        model.banks = (model.banks & ~bit) | (job->bank ? bit : 0);
    }
done:
    nvidia_projection_release();
    return sc_ret(rc);
}

/* The descriptor ends with norm pointers followed by Q/K/V bias triples.
 * Layout 0 is Llama (33 norms), 1 is Qwen 0.5B (49 + 72) and 2 is Qwen
 * 1.5B (57 + 84). Read only the pointers included in the selected ABI. */
struct step_layout {
    uint32_t dim, ff, heads, layers, context, count, epsilon, variant;
    uint64_t handles, params[NV_BIG_NORMS + 3 * NV_BIG_LAYERS];
};
enum {
    STEP_HEADER = __builtin_offsetof(struct step_layout, handles),
    STEP_LLAMA = __builtin_offsetof(struct step_layout, params) + NV_NORMS * 8,
    STEP_QWEN = __builtin_offsetof(struct step_layout, params) + (5 * NV_QWEN_LAYERS + 1) * 8,
};
_Static_assert(STEP_HEADER == 32 && STEP_LLAMA == 304 && STEP_QWEN == 1008 &&
               sizeof(struct step_layout) == 1168,
               "GPU step ABI");

static int bind_decoder(struct nv_projection *job, uint64_t address)
{
    struct step_layout s;
    if (!user_ptr_readable(address, STEP_HEADER) ||
        copy_from_user(&s, (const void *)address, STEP_HEADER))
        return -EFAULT;
    if (!s.context || s.context > (s.variant ? NV_QWEN_CONTEXT : NV_CONTEXT) || !s.count || s.count > NV_MODEL_TILES ||
        !s.epsilon || s.epsilon >= 0x7f800000u)
        return -EINVAL;
    if (s.variant == 1) {
        if (s.dim != NV_QWEN_DIM || s.ff != NV_QWEN_FF || s.heads != NV_QWEN_HEADS ||
            s.layers != NV_QWEN_LAYERS)
            return -EINVAL;
    } else if (s.variant == 2) {
        if (s.dim != NV_BIG_DIM || s.ff != NV_BIG_FF || s.heads != NV_BIG_HEADS ||
            s.layers != NV_BIG_LAYERS)
            return -EINVAL;
    } else if (s.variant || !s.dim || s.dim > NV_HIDDEN || !s.ff || s.ff > NV_PROJECTION_DIM ||
               !s.heads || s.dim % s.heads || s.dim / s.heads > NV_HEAD ||
               (s.dim / s.heads) % 2 || !s.layers || s.layers > NV_LAYERS) {
        return -EINVAL;
    }
    unsigned bytes = s.variant == 2 ? sizeof(s) : s.variant == 1 ? STEP_QWEN : STEP_LLAMA;
    if (!user_ptr_readable(address, bytes) ||
        copy_from_user((uint8_t *)&s + STEP_HEADER, (const void *)(address + STEP_HEADER),
                       bytes - STEP_HEADER))
        return -EFAULT;
    /* The ordinary upload buffer is idle while a decoder is being bound. */
    if (!user_ptr_readable(s.handles, 4 * s.count) ||
        copy_from_user(job->weights, (const void *)s.handles, 4 * s.count))
        return -EFAULT;
    struct nv_decoder *d = &job->decoder;
    d->dim = s.dim;
    d->ff = s.ff;
    d->heads = s.heads;
    d->layers = s.layers;
    d->context = s.context;
    d->count = s.count;
    d->qwen = s.variant != 0;
    uint32_t kv = d->qwen ? 2 * (s.dim / s.heads) : s.dim;
    /* Require a complete, ordered partition for every output, including
     * the last vocabulary tile. No user-specified VA, stride or offset. */
    uint32_t next = 0;
    for (unsigned i = 0; i <= 7 * s.layers; i++) {
        if (i == 7 * s.layers)
            d->layer_tiles = next;
        unsigned part = i % 7;
        uint32_t k = part == 6 ? s.ff : s.dim;
        uint32_t remaining = i == 7 * s.layers ? (d->qwen ? NV_QWEN_LOGITS : NV_LOGITS) :
                             (part == 1 || part == 2) ? kv :
                             (part == 4 || part == 5) ? s.ff : s.dim;
        while (remaining) {
            if (next == s.count)
                return -EINVAL;
            uint32_t handle;
            __builtin_memcpy(&handle, job->weights + 4 * next, 4);
            if (!handle || last_handle - handle >= model.count)
                return -ENOENT;
            struct weight_tile t = model.tiles[model.count - 1 - (last_handle - handle)];
            if (t.k != k || !t.n || t.n > remaining || t.format > NV_PROJECTION_Q8)
                return -EINVAL;
            d->tiles[next++] = t;
            remaining -= t.n;
        }
    }
    if (next != s.count)
        return -EINVAL;
    for (unsigned i = 0; i <= 2 * s.layers; i++) {
        uint32_t *scale = &d->norms[i * (s.dim + 1)];
        if (!user_ptr_readable(s.params[i], s.dim * 4) ||
            copy_from_user(scale, (const void *)s.params[i], s.dim * 4))
            return -EFAULT;
        scale[s.dim] = s.epsilon;
    }
    if (d->qwen) {
        uint64_t *ptrs = s.params + (2 * s.layers + 1);
        uint32_t *bias = d->bias;
        for (unsigned i = 0; i < 3 * s.layers; i++) {
            uint32_t len = i % 3 ? kv : s.dim;
            if (!user_ptr_readable(ptrs[i], len * 4) ||
                copy_from_user(bias, (const void *)ptrs[i], len * 4))
                return -EFAULT;
            bias += len;
        }
    }
    return 0;
}

enum decode_op { GPU_SCORES, GPU_PREFILL, GPU_SELECT };

static uint64_t gpu_decode(uint64_t input, uint64_t rotation, uint64_t result,
                           uint64_t layout, uint64_t position, uint64_t sequence, enum decode_op op)
{
    aegis_process_t *p = current_proc();
    irqflags_t flags = spin_lock_irqsave(&sched_lock);
    int denied = cap_check(p->caps, CAP_TABLE_SIZE, CAP_KIND_COMPUTE, CAP_RIGHTS_WRITE);
    uint64_t epoch = p->authority_epoch;
    spin_unlock_irqrestore(&sched_lock, flags);
    if (denied)
        return SYS_ERR(ENOCAP);
    /* Argument three is a logits pointer (528), row count (529) or winner pointer (530). */
    int prefill = op == GPU_PREFILL;
    uint64_t rows = prefill ? result : 1;
    if (!rows || rows > NV_PROMPT_ROWS)
        return SYS_ERR(EINVAL);
    if ((!position && (!layout || sequence)) || (position && (layout || !sequence)))
        return SYS_ERR(EINVAL);
    struct nv_projection *job;
    int rc = nvidia_projection_acquire(&job);
    if (rc)
        return sc_ret(rc);
    struct nv_decoder *d = &job->decoder;
    if (model.pid != p->pid || model.epoch != epoch || (position && sequence != model.sequence)) {
        rc = -ENOENT;
        goto done;
    }
    if (model.experts || model.layers) {
        rc = -EBUSY;
        goto done;
    }
    if (!position) {
        /* Starting a new sequence invalidates the previous KV history even
         * if validation, submission or copyout subsequently fails. */
        model.sequence = model.next_position = 0;
        if (last_sequence == INT32_MAX) {
            rc = -ENOSPC;
            goto done;
        }
        rc = bind_decoder(job, layout);
        if (rc)
            goto done;
    }
    if (position != model.next_position || position >= d->context || rows > d->context - position ||
        (prefill && !d->qwen)) {
        rc = -EINVAL;
        goto done;
    }
    if (prefill) {
        /* The vocabulary projection is skipped. Only the transformer
         * layers need to match the packed batched kernel. */
        for (unsigned i = 0; i < d->layer_tiles; i++) {
            if (d->tiles[i].format != NV_PROJECTION_Q4) {
                rc = -EINVAL;
                goto done;
            }
        }
    }
    uint32_t head = d->dim / d->heads;
    uint32_t vocab = d->qwen ? NV_QWEN_LOGITS : NV_LOGITS;
    uint32_t output_bytes = op == GPU_SELECT ? 4 : 4 * vocab;
    uint32_t inputs = 4 * d->dim * rows, rotations = 4 * head * rows;
    if (!user_ptr_readable(input, inputs) || !user_ptr_readable(rotation, rotations) ||
        (!prefill && !user_ptr_writable(result, output_bytes)) ||
        copy_from_user(job->prompt, (const void *)input, inputs) ||
        copy_from_user(job->rotation, (const void *)rotation, rotations)) {
        rc = -EFAULT;
        goto done;
    }
    d->position = position;
    d->select = op == GPU_SELECT;
    d->prompt_rows = prefill ? rows : 0;
    job->op = NV_TOKEN;
    rc = nvidia_projection_submit();
    if (rc)
        goto done;
    if (op == GPU_SELECT) {
        if (job->output[0] >= vocab) {
            rc = -EIO;
            goto done;
        }
        if (copy_to_user((void *)result, job->output, output_bytes)) {
            rc = -EFAULT;
            goto done;
        }
    } else if (op == GPU_SCORES) {
        /* Inspect binary32 exponents without using the kernel FPU. */
        for (unsigned i = 1; i <= vocab; i++) {
            if ((job->scores[i] & 0x7f800000u) == 0x7f800000u) {
                rc = -EIO;
                goto done;
            }
        }
        if (copy_to_user((void *)result, job->scores + 1, output_bytes)) {
            rc = -EFAULT;
            goto done;
        }
    }
    /* A retry overwrites these KV slots without touching their prefix. */
    if (!position)
        model.sequence = ++last_sequence;
    model.next_position += rows;
    rc = (int)model.sequence;
done:
    nvidia_projection_release();
    return sc_ret(rc);
}

uint64_t sys_gpu_step(uint64_t input, uint64_t rotation, uint64_t logits,
                      uint64_t layout, uint64_t position, uint64_t sequence)
{
    return gpu_decode(input, rotation, logits, layout, position, sequence, GPU_SCORES);
}

uint64_t sys_gpu_prefill(uint64_t input, uint64_t rotation, uint64_t rows,
                         uint64_t layout, uint64_t position, uint64_t sequence)
{
    return gpu_decode(input, rotation, rows, layout, position, sequence, GPU_PREFILL);
}

uint64_t sys_gpu_select(uint64_t input, uint64_t rotation, uint64_t winner,
                        uint64_t layout, uint64_t position, uint64_t sequence)
{
    return gpu_decode(input, rotation, winner, layout, position, sequence, GPU_SELECT);
}
