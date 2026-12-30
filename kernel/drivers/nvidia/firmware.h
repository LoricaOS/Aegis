#ifndef AEGIS_NVIDIA_FIRMWARE_H
#define AEGIS_NVIDIA_FIRMWARE_H

#include <stdint.h>

#define NV_FIRMWARE_BYTES           0x3f07000u
#define NV_FIRMWARE_WORKSPACE_BYTES (2u << 20)

struct nv_blob {
    const uint8_t *data;
    uint32_t size;
};

struct nv_firmware {
    struct nv_blob fmc, hash, signature, public_key;
    struct nv_blob bootloader, gsp, gsp_signature;
    uint32_t code_offset, data_offset, manifest_offset;
    struct nv_blob workspace;
};

/* Views borrow the caller's page-aligned mapping. Keep it live for all
 * consumers, including DMA. Only the final workspace may be changed.
 * Returns 1 on success. Failure leaves out untouched. */
int nv_firmware_parse(const void *data, uint64_t bytes, struct nv_firmware *out);

#endif
