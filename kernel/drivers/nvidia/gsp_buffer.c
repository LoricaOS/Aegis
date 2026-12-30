/* R570 memory registration only. No GPU mapping or work submission. */
#include "gsp_buffer.h"
#include "gsp.h"
#include "gsp_rm.h"
#include "printk.h"
#include <stddef.h>

#define ALLOC_MEMORY             0x04u
#define FREE_MEMORY              0x0au
#define NV01_MEMORY_LIST_SYSTEM  0x81u
#define NV01_MEMORY_LIST_FBMEM   0x82u
#define TEST_MEMORY              0xcf000004u
#define TEST_VRAM                0xcf000005u
#define NVOS02_NONCONTIGUOUS     (1u << 4)
#define NVOS02_VIDMEM            (2u << 8)
#define NVOS02_NO_MAP            (1u << 30)

/* R570 rpcAllocMemory_v13_01 sends the actual PTE count to GSP. A
 * contiguous allocation has one base PTE regardless of its byte length. */
struct page_list {
    uint32_t client, device, memory, class_id;
    uint32_t flags, pte_adjust, format, pad0;
    uint64_t length;
    uint32_t page_count, pad1, pte_desc, pad2;
    uint64_t pte;
};
_Static_assert(offsetof(struct page_list, pte) == 56, "R570 inline PTE");
_Static_assert(sizeof(struct page_list) == 64, "R570 single-PTE ALLOC_MEMORY");

static int buffer_cycle(struct nv_gsp_boot *b, volatile uint32_t *regs,
                        uint32_t client, uint32_t device, uint64_t physical, int vram)
{
    const uint32_t length = vram ? 65536 : NV_GSP_PAGE;
    const uint32_t memory = vram ? TEST_VRAM : TEST_MEMORY;
    const char *name = vram ? "VRAM" : "system page";
    if (!b || !regs || client != NV_GSP_TEST_CLIENT || !device || device == UINT32_MAX ||
        device == client || device == TEST_MEMORY || device == TEST_VRAM ||
        !physical || (physical & (length - 1)) || physical > (1ULL << 40) - length ||
        (vram && physical + length > ((uint64_t)b->vram_mib << 20)))
        return 0;

    const struct page_list request = {
        .client = client, .device = device, .memory = memory,
        .class_id = vram ? NV01_MEMORY_LIST_FBMEM : NV01_MEMORY_LIST_SYSTEM,
        .flags = NVOS02_NO_MAP | (vram ? NVOS02_VIDMEM : NVOS02_NONCONTIGUOUS),
        .format = 6, .length = length, .page_count = 1,
        .pte_desc = 1u << 16, /* IDR_NONE, one inline PTE */
        .pte = physical >> 12,
    };
    struct page_list reply = request;
    uint32_t bytes = 0;
    /* On GB205 570.144, ALLOC_MEMORY responds with the successful RPC
     * header alone. If a descriptor is echoed, require an exact match.
     * The subsequent FREE must identify the registered object. */
    int registered = nv_gsp_call(b, regs, ALLOC_MEMORY, &reply, sizeof(reply), &bytes) &&
                     (!bytes || (bytes == sizeof(reply) &&
                                 !__builtin_memcmp(&reply, &request, sizeof(reply))));
    printk("[NV-GSP] %s register memory=%08x bytes=%u %s\n",
           name, memory, bytes, registered ? "ok" : "failed");
    if (!registered)
        return 0;

    /* rpc_free_v03_00 carries hRoot, hObjectParent, hObjectOld and status. */
    uint32_t f[] = {client, device, memory, 0};
    bytes = 0;
    int ack = nv_gsp_call(b, regs, FREE_MEMORY, f, sizeof(f), &bytes);
    int released = ack && bytes == sizeof(f) && f[0] == client && f[1] == device &&
                   f[2] == memory && !f[3];
    printk("[NV-GSP] %s free memory=%08x bytes=%u status=%08x %s\n",
           name, memory, bytes, ack && bytes == sizeof(f) ? f[3] : UINT32_MAX,
           released ? "ok" : "failed");
    return released;
}

int nv_gsp_buffer_test(struct nv_gsp_boot *b, volatile uint32_t *regs,
                       uint32_t client, uint32_t device)
{
    return b && buffer_cycle(b, regs, client, device, b->scratch_pa, 0);
}

int nv_gsp_vram_test(struct nv_gsp_boot *b, volatile uint32_t *regs,
                     uint32_t client, uint32_t device, uint64_t physical)
{
    return buffer_cycle(b, regs, client, device, physical, 1);
}
