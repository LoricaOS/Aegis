/* Suballocate one already mapped GPU virtual address range. All bookkeeping
 * stays in kernel memory. Sorted live buffers make every gap reusable,
 * including alignment padding and space from adjacent frees. */
#include "memory.h"

#define NV_VA_LIMIT (1ULL << 48)
#define NV_PAGE_SIZE 4096u

/* Unique across heaps and resets, even when a mapping is recreated at the
 * same address. Stop issuing IDs at exhaustion rather than recycling one. */
static uint64_t last_id;

static uint64_t new_id(void)
{
    uint64_t id = __atomic_load_n(&last_id, __ATOMIC_RELAXED);
    do {
        if (id == UINT64_MAX)
            return 0;
    } while (!__atomic_compare_exchange_n(&last_id, &id, id + 1, 0,
                                           __ATOMIC_RELAXED, __ATOMIC_RELAXED));
    return id + 1;
}

int nv_heap_init(struct nv_heap *h, uint64_t va, uint32_t bytes)
{
    if (!h || !va || !bytes || ((va | bytes) & (NV_PAGE_SIZE - 1)) ||
        va >= NV_VA_LIMIT || bytes > NV_VA_LIMIT - va)
        return 0;
    h->owner = h;
    h->base = va;
    h->end = va + bytes;
    h->count = 0;
    return 1;
}

int nv_alloc(struct nv_heap *h, uint32_t bytes, uint32_t alignment, struct nv_buffer *out)
{
    if (!h || h->owner != h || !out || !bytes || !alignment ||
        (alignment & (alignment - 1)) || h->count >= NV_MAX_BUFFERS)
        return 0;

    /* Addresses are 48 bits and alignment and size are 32 bits, so both
     * additions fit in uint64_t even for a request beyond the last page. */
    uint64_t mask = alignment - 1;
    uint64_t va = h->base;
    unsigned i;
    for (i = 0; ; ++i) {
        va = (va + mask) & ~mask;
        uint64_t end = i == h->count ? h->end : h->live[i].va;
        if (va + bytes <= end)
            break;
        if (i == h->count)
            return 0;
        va = h->live[i].va + h->live[i].size;
    }

    uint64_t id = new_id();
    if (!id)
        return 0;
    for (unsigned j = h->count; j > i; --j)
        h->live[j] = h->live[j - 1];
    h->live[i] = (struct nv_buffer){ .va = va, .size = bytes, .id = id };
    h->count++;
    *out = h->live[i];
    return 1;
}

static int find_buffer(const struct nv_heap *h, struct nv_buffer b)
{
    if (h && h->owner == h) {
        for (unsigned i = 0; i < h->count; ++i) {
            const struct nv_buffer *p = &h->live[i];
            if (p->id == b.id && p->va == b.va && p->size == b.size)
                return (int)i;
        }
    }
    return -1;
}

int nv_free(struct nv_heap *h, struct nv_buffer b)
{
    int i = find_buffer(h, b);
    if (i < 0)
        return 0;
    h->count--;
    for (unsigned j = (unsigned)i; j < h->count; ++j)
        h->live[j] = h->live[j + 1];
    return 1;
}

int nv_range(const struct nv_heap *h, struct nv_buffer b, uint32_t offset,
             uint32_t length, uint64_t *va)
{
    if (!va || !length || offset > b.size || length > b.size - offset ||
        find_buffer(h, b) < 0)
        return 0;
    *va = b.va + offset;
    return 1;
}
