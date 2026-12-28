#ifndef AEGIS_NVIDIA_MEMORY_H
#define AEGIS_NVIDIA_MEMORY_H

#include <stdint.h>

/* The driver supplies a live GPU mapping and serializes access to each heap.
 * Keep the heap in place and wait for GPU completion before releasing a
 * buffer, resetting the heap or returning the mapping to its provider. */
struct nv_buffer {
    uint64_t va;
    uint32_t size;
    uint64_t id;
};

#define NV_MAX_BUFFERS 64u

struct nv_heap {
    const struct nv_heap *owner;
    uint64_t base, end;
    unsigned count;
    struct nv_buffer live[NV_MAX_BUFFERS];
};

/* Initialize a nonzero, page-aligned range of whole 4 KiB pages below 2^48.
 * A new initialization invalidates all previous buffers. */
int nv_heap_init(struct nv_heap *h, uint64_t va, uint32_t bytes);
/* Byte-sized suballocations with power-of-two alignment. */
int nv_alloc(struct nv_heap *h, uint32_t bytes, uint32_t alignment, struct nv_buffer *out);
int nv_free(struct nv_heap *h, struct nv_buffer b);
/* Resolve a nonempty range in a live allocation. Outputs change on success only. */
int nv_range(const struct nv_heap *h, struct nv_buffer b, uint32_t offset,
             uint32_t length, uint64_t *va);

#endif
