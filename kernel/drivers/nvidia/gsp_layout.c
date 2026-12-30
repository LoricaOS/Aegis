/* GB205 cold-boot descriptors for the stock 570.144 firmware. The Limine
 * module owns a contiguous, reserved physical range. Its last 2 MiB are
 * writable scratch. Firmware payloads are never patched or relocated. */
#include "gsp.h"
#include "gsp_submit.h"
#include <stddef.h>

enum {
    COMMANDS = NV_GSP_PAGE, STATUS = COMMANDS + NV_GSP_QUEUE,
    LIBOS = STATUS + NV_GSP_QUEUE, RM_ARGS = LIBOS + NV_GSP_PAGE,
    WPR = RM_ARGS + NV_GSP_PAGE, FMC_ARGS = WPR + NV_GSP_PAGE,
    SIGNATURE = FMC_ARGS + NV_GSP_PAGE, RADIX = SIGNATURE + NV_GSP_PAGE,
    LOGS = 0xb0000, LOG_BYTES = 0x10000, COPY_HOST = LOGS + 5 * LOG_BYTES
};
_Static_assert(COPY_HOST + NV_CE_HOST_BYTES + 5 * 65536 + NV_GSP_PAGE <= NV_FIRMWARE_WORKSPACE_BYTES,
               "GSP logs, CE/GR host buffers and registration page must be disjoint");
_Static_assert(sizeof(struct nv_gsp_rpc) == 80, "GSP RPC envelope");
_Static_assert(offsetof(struct nv_gsp_queue, read) == 32, "GSP rx cursor");

/* Fixed R570 wire offsets. Some NVDM fields are unaligned. */
static void put32(uint8_t *p, uint32_t v) { __builtin_memcpy(p, &v, 4); }
static void put64(uint8_t *p, uint64_t v) { __builtin_memcpy(p, &v, 8); }

static void region(uint8_t *entry, const char *name, uint64_t pa, uint32_t size)
{
    uint64_t id = 0;
    while (*name)
        id = (id << 8) | (uint8_t)*name++;
    put64(entry, id);
    put64(entry + 8, pa);
    put64(entry + 16, size);
    entry[24] = 1; /* contiguous */
    entry[25] = 1; /* system memory */
}

/* The GSP boot ROM walks three levels of 512 little-endian page pointers.
 * Even a small image needs a root and an intermediate page. */
static int radix3(uint8_t *table, uint64_t pa, uint64_t image, uint32_t bytes)
{
    if (!bytes || (bytes & 4095) || (image & 4095))
        return 0;
    uint32_t pages = bytes / NV_GSP_PAGE;
    uint32_t leaves = (pages + 511) / 512;
    if (leaves + 2 > (LOGS - RADIX) / NV_GSP_PAGE)
        return 0;
    put64(table, pa + NV_GSP_PAGE);
    for (uint32_t i = 0; i < leaves; i++)
        put64(table + NV_GSP_PAGE + i * 8, pa + (i + 2) * NV_GSP_PAGE);
    for (uint32_t i = 0; i < pages; i++)
        put64(table + 2 * NV_GSP_PAGE + i * 8, image + (uint64_t)i * NV_GSP_PAGE);
    return 1;
}

void nv_gsp_record(uint8_t *slot, uint32_t seq, uint32_t function, uint32_t bytes)
{
    struct nv_gsp_rpc *r = (void *)slot;
    r->seq = seq;
    r->pages = 1;
    r->version = 3u << 24;
    r->signature = NV_GSP_VALID;
    r->length = 32 + bytes;
    r->function = function;
    r->result = r->private_result = UINT32_MAX;
    uint32_t check = 0;
    for (uint32_t i = 0; i < sizeof(*r) + bytes; i += 4) {
        uint32_t word;
        __builtin_memcpy(&word, slot + i, 4);
        check ^= word;
    }
    r->checksum = check;
}

static void first_commands(uint8_t *cmd, const pcie_device_t *gpu,
                           uint32_t subsystem, uint8_t revision)
{
    /* GSP_SET_SYSTEM_INFO. Segment zero, guest PCI resources. */
    uint8_t *slot = cmd + NV_GSP_PAGE;
    uint8_t *info = slot + sizeof(struct nv_gsp_rpc);
    put64(info, gpu->bar[0]);
    put64(info + 8, gpu->bar[1]);
    put64(info + 16, gpu->bar[3]);
    put32(info + 32, (gpu->bus << 8) | (gpu->dev << 3) | gpu->fn);
    put64(info + 72, 0x7ffffffff000ULL);
    put32(info + 80, 0x92000); /* GB20x PCI config mirror */
    put32(info + 84, 4096);
    put32(info + 88, ((uint32_t)gpu->device_id << 16) | gpu->vendor_id);
    put32(info + 92, subsystem);
    put32(info + 96, revision);
    info[840] = 1; /* bIsPassthru */
    nv_gsp_record(slot, 0, 0x48, 928);

    /* SET_REGISTRY. The VM owns one passthrough device. */
    static const char a[] = "RMForcePcieConfigSave";
    static const char b[] = "RMSecBusResetEnable";
    slot += NV_GSP_PAGE;
    uint8_t *table = slot + sizeof(struct nv_gsp_rpc);
    uint32_t bytes = 40 + sizeof(a) + sizeof(b);
    put32(table, bytes);
    put32(table + 4, 2);
    for (int i = 0; i < 2; i++) {
        uint8_t *entry = table + 8 + 16 * i;
        put32(entry, i ? 40 + sizeof(a) : 40);
        put32(entry + 4, 1); /* DWORD */
        put32(entry + 8, 1);
        put32(entry + 12, 4);
    }
    __builtin_memcpy(table + 40, a, sizeof(a));
    __builtin_memcpy(table + 40 + sizeof(a), b, sizeof(b));
    nv_gsp_record(slot, 1, 0x49, bytes);
}

int nv_gsp_prepare(struct nv_gsp_boot *boot, const pcie_device_t *gpu,
                   uint32_t subsystem, uint8_t revision, void *module, uint64_t pa,
                   const struct nv_firmware *fw)
{
    if (!boot || !gpu || !module || !fw || !pa || (pa & 4095) ||
        pa > (1ULL << 40) - NV_FIRMWARE_BYTES ||
        fw->workspace.size != NV_FIRMWARE_WORKSPACE_BYTES ||
        fw->workspace.data != (uint8_t *)module + NV_FIRMWARE_BYTES - NV_FIRMWARE_WORKSPACE_BYTES ||
        fw->gsp_signature.size != NV_GSP_PAGE || fw->hash.size != 48 ||
        fw->public_key.size != 97 || fw->signature.size != 96)
        return 0;

    /* The parser has checked each slice against the exact module layout. */
    uint8_t *ws = (uint8_t *)module + NV_FIRMWARE_BYTES - NV_FIRMWARE_WORKSPACE_BYTES;
    uint64_t base = pa + (ws - (uint8_t *)module);
    uint64_t image = pa + (fw->gsp.data - (uint8_t *)module);
    uint64_t loader = pa + (fw->bootloader.data - (uint8_t *)module);
    uint64_t fmc = pa + (fw->fmc.data - (uint8_t *)module);
    if ((loader | fmc) & 4095)
        return 0;
    __builtin_memset(ws, 0, NV_FIRMWARE_WORKSPACE_BYTES);
    if (!radix3(ws + RADIX, base + RADIX, image, fw->gsp.size))
        return 0;

    __builtin_memset(boot, 0, sizeof(*boot));
    boot->commands = (void *)(ws + COMMANDS);
    boot->status = (void *)(ws + STATUS);
    *boot->commands = (struct nv_gsp_queue){
        .size = NV_GSP_QUEUE, .msg_size = NV_GSP_PAGE, .count = NV_GSP_SLOTS,
        .flags = 1, .rx_offset = 32, .entry_offset = NV_GSP_PAGE,
    };
    first_commands(ws + COMMANDS, gpu, subsystem, revision);
    boot->commands->write = 2;
    for (uint32_t i = 0; i < LIBOS / NV_GSP_PAGE; ++i)
        put64(ws + i * 8, base + i * NV_GSP_PAGE);
    put64(ws + RM_ARGS, base);
    put64(ws + RM_ARGS + 8, LIBOS / NV_GSP_PAGE);
    put64(ws + RM_ARGS + 16, COMMANDS);
    put64(ws + RM_ARGS + 24, STATUS);
    ws[RM_ARGS + 48] = 1;
    static const char *const names[] = {"LOGINIT", "LOGINTR", "LOGRM", "LOGMNOC", "LOGKRNL"};
    for (uint32_t i = 0; i < 5; i++) {
        uint32_t offset = LOGS + i * LOG_BYTES;
        region(ws + LIBOS + 32 * i, names[i], base + offset, LOG_BYTES);
        /* Each log starts with a zero put cursor, then its own 4 KiB page list. */
        for (uint32_t j = 0; j < LOG_BYTES / NV_GSP_PAGE; j++)
            put64(ws + offset + 8 + j * 8, base + offset + j * NV_GSP_PAGE);
    }
    region(ws + LIBOS + 160, "RMARGS", base + RM_ARGS, NV_GSP_PAGE);

    /* R570 GspFwWprMeta. GB20x firmware selects the VRAM offsets itself. */
    __builtin_memcpy(ws + SIGNATURE, fw->gsp_signature.data, NV_GSP_PAGE);
    uint8_t *meta = ws + WPR;
    put64(meta, 0xdc3aae21371a60b3ULL);
    put64(meta + 8, 1);
    put64(meta + 16, base + RADIX);
    put64(meta + 24, fw->gsp.size);
    put64(meta + 32, loader);
    put64(meta + 40, fw->bootloader.size);
    put64(meta + 48, fw->code_offset);
    put64(meta + 56, fw->data_offset);
    put64(meta + 64, fw->manifest_offset);
    put64(meta + 72, base + SIGNATURE);
    put64(meta + 80, NV_GSP_PAGE);
    put64(meta + 104, 0x230000);  /* non-WPR heap */
    put64(meta + 128, 0x8700000); /* GSP heap */
    put64(meta + 160, 0x100000);  /* FRTS */
    put64(meta + 192, 0x20000);   /* VGA workspace */
    put32(meta + 244, 0x1820000); /* PMU */

    uint8_t *args = ws + FMC_ARGS;
    put32(args + 8, 1); /* coherent system memory */
    put32(args + 12, 256);
    put64(args + 16, base + WPR);
    args[36] = 1;
    put32(args + 40, 1);
    put64(args + 48, base + LIBOS);
    boot->fmc_args = base + FMC_ARGS;
    boot->scratch_pa = base + NV_FIRMWARE_WORKSPACE_BYTES - NV_GSP_PAGE;
#ifdef CONFIG_NVIDIA_NATIVE_COPY_TEST
    /* NV_CE_HOST_BYTES covers the ring, push buffers, fences and staging,
     * including the separate bulk stage in inference builds. The next
     * 64 KiB holds CE fault methods outside the GPU VA. Compute uses
     * two more extents, followed by 128 KiB for persistent launches. */
    boot->host = ws + COPY_HOST;
    boot->host_pa = base + COPY_HOST;
#endif

    /* The FSP consumes the original NVIDIA authentication fields verbatim. */
    uint8_t *packet = (uint8_t *)boot->packet;
    put32(packet, 0xc0000000);
    put32(packet + 4, 0x1410de7e);
    put32(packet + 8, (860u << 16) | 2u);
    put64(packet + 12, fmc);
    put64(packet + 32, 0x1c00000);
    put32(packet + 40, 0x100000);
    __builtin_memcpy(packet + 44, fw->hash.data, fw->hash.size);
    __builtin_memcpy(packet + 92, fw->public_key.data, fw->public_key.size);
    __builtin_memcpy(packet + 476, fw->signature.data, fw->signature.size);
    put64(packet + 860, boot->fmc_args);
    return 1;
}
