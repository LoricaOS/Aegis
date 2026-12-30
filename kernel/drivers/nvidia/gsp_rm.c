/* Development-only R570 GSP-RM object lifetime test. Use a private client
 * and the handle sequence from tinygrad's PCI driver. */
#include "gsp_rm.h"
#include "gsp_fifo.h"
#include "gsp_buffer.h"
#ifdef CONFIG_NVIDIA_NATIVE_COPY_TEST
#include "gsp_native.h"
#endif
#include "gsp.h"
#include "printk.h"
#include <stddef.h>

#define GSP_RM_ALLOC      0x67u
#define GSP_FREE          0x0au
#define NV01_ROOT         0x0000u
#define NV01_DEVICE_0     0x0080u
#define NV20_SUBDEVICE_0  0x2080u
#define FERMI_VASPACE_A   0x90f1u
#define ROOT_OBJECT       0xcf000000u
#define DEVICE            0xcf000001u
#define SUBDEVICE         NV_GSP_TEST_SUBDEVICE
#define VASPACE           0xcf000003u

/* rpc_gsp_rm_alloc_v03_00 followed by class-specific allocation parameters.
 * NV0000_ALLOC_PARAMETERS is the largest of the three at 120 bytes. */
struct rm_alloc {
    uint32_t client, parent, object, class_id;
    uint32_t status, params_size, flags, reserved;
    uint32_t params[30];
};
struct rm_free {
    uint32_t root, parent, object, status;
};
_Static_assert(offsetof(struct rm_alloc, params) == 32, "GSP RM allocation header");
_Static_assert(sizeof(struct rm_free) == 16, "GSP rpc_free_v03_00");

static int allocate(struct nv_gsp_boot *b, volatile uint32_t *regs, uint32_t parent,
                    uint32_t object, uint32_t class_id, uint32_t params_size)
{
    struct rm_alloc a = {
        .client = NV_GSP_TEST_CLIENT, .parent = parent, .object = object,
        .class_id = class_id, .params_size = params_size,
    };
    if (class_id == NV01_DEVICE_0)
        a.params[1] = NV_GSP_TEST_CLIENT; /* NV0080_ALLOC_PARAMETERS.hClientShare */
#ifdef CONFIG_NVIDIA_NATIVE_COPY_TEST
    if (class_id == FERMI_VASPACE_A)
        a.params[1] = 1u << 3; /* NV_VASPACE_ALLOCATION_FLAGS_IS_EXTERNALLY_OWNED */
#endif

    const uint32_t header = offsetof(struct rm_alloc, params);
    uint32_t bytes = 0;
    int ack = nv_gsp_call(b, regs, GSP_RM_ALLOC, &a, header + params_size, &bytes);
    int valid = ack && (bytes == header || bytes == header + params_size) &&
                a.client == NV_GSP_TEST_CLIENT && a.parent == parent &&
                a.object == object && a.class_id == class_id && !a.status;
    printk("[NV-GSP] RM alloc class=%x object=%08x bytes=%u status=%08x %s\n",
           class_id, object, bytes, ack && bytes >= header ? a.status : UINT32_MAX,
           valid ? "ok" : "failed");
    return valid;
}

static int free_client(struct nv_gsp_boot *b, volatile uint32_t *regs)
{
    /* FREE of the client releases all its children. Nouveau treats this as
     * a synchronous write. If RM echoes NVOS00_PARAMETERS, verify it too. */
    struct rm_free f = {NV_GSP_TEST_CLIENT, NV_GSP_TEST_CLIENT, NV_GSP_TEST_CLIENT, 0};
    uint32_t bytes = 0;
    int ack = nv_gsp_call(b, regs, GSP_FREE, &f, sizeof(f), &bytes);
    int valid = ack && (!bytes || (bytes == sizeof(f) && f.root == NV_GSP_TEST_CLIENT &&
                f.parent == NV_GSP_TEST_CLIENT && f.object == NV_GSP_TEST_CLIENT && !f.status));
    if (ack && !bytes)
        printk("[NV-GSP] RM free client=%08x bytes=0 acknowledged\n", NV_GSP_TEST_CLIENT);
    else
        printk("[NV-GSP] RM free client=%08x bytes=%u status=%08x %s\n", NV_GSP_TEST_CLIENT,
               bytes, ack && bytes == sizeof(f) ? f.status : UINT32_MAX, valid ? "ok" : "failed");
    return valid;
}

static int finish(struct nv_gsp_boot *b, volatile uint32_t *regs, int ok)
{
    if (!free_client(b, regs) || !ok)
        return 0;
    printk("[NV-GSP] RM client, device, subdevice, VA space and free passed\n");
    return 1;
}

#ifdef CONFIG_NVIDIA_PERSISTENT
int nv_gsp_rm_close(struct nv_gsp_boot *b, volatile uint32_t *regs)
{
    return finish(b, regs, nv_gsp_native_close(b, regs));
}
#endif

int nv_gsp_rm_test(struct nv_gsp_boot *b, volatile uint32_t *regs)
{
    if (!allocate(b, regs, 0, ROOT_OBJECT, NV01_ROOT, 120))
        return 0;
    int created = allocate(b, regs, NV_GSP_TEST_CLIENT, DEVICE, NV01_DEVICE_0, 56) &&
                  allocate(b, regs, DEVICE, SUBDEVICE, NV20_SUBDEVICE_0, 4);
    /* Only the native-copy profile installs a private page directory. */
    int space = created && allocate(b, regs, DEVICE, VASPACE, FERMI_VASPACE_A, 48);
    int fifo = created && nv_gsp_fifo_test(b, regs, NV_GSP_TEST_CLIENT, SUBDEVICE);
    int memory = created && nv_gsp_buffer_test(b, regs, NV_GSP_TEST_CLIENT, DEVICE);
    int vram = 0;
    if (memory) {
        uint64_t physical = nv_gsp_reserve_64k(&b->info);
        if (physical) {
            printk("[NV-GSP] reserved 64 KiB VRAM at %lu\n", (unsigned long)physical);
            vram = nv_gsp_vram_test(b, regs, NV_GSP_TEST_CLIENT, DEVICE, physical);
        }
    }
#ifdef CONFIG_NVIDIA_NATIVE_COPY_TEST
    int ok = space && fifo && vram &&
             nv_gsp_native_copy(b, regs, NV_GSP_TEST_CLIENT, DEVICE, VASPACE);
#ifdef CONFIG_NVIDIA_PERSISTENT
    if (ok)
        return 1;  /* Worker owns the client until nv_gsp_rm_close. */
#endif
#else
    int ok = space && fifo && vram;
#endif
    return finish(b, regs, ok);
}
