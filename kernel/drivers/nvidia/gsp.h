#ifndef AEGIS_NV_GSP_H
#define AEGIS_NV_GSP_H

#include "firmware.h"
#include "gsp_info.h"
#include "pcie.h"

#define NV_GSP_PAGE       4096u
#define NV_GSP_QUEUE      0x40000u
#define NV_GSP_SLOTS      (NV_GSP_QUEUE / NV_GSP_PAGE - 1)
#define NV_GSP_COT_WORDS  217u
#define NV_GSP_VALID      0x43505256u

/* R570 message queue. The reader's cursor for one direction is in the
 * opposite queue's header. Firmware produces status, the CPU commands. */
struct nv_gsp_queue {
    uint32_t version, size, msg_size, count;
    volatile uint32_t write;
    uint32_t flags, rx_offset, entry_offset;
    volatile uint32_t read;
};

struct nv_gsp_rpc {
    uint8_t reserved[32];
    uint32_t checksum, seq, pages, pad;
    uint32_t version, signature, length, function;
    uint32_t result, private_result, sequence, union_word;
};

struct nv_gsp_boot {
    struct nv_gsp_queue *commands, *status;
    uint64_t fmc_args, scratch_pa;
    uint32_t packet[NV_GSP_COT_WORDS];
    uint32_t vram_mib;
    struct nv_gsp_info info;
    uint32_t engine, runlist, method_bytes;
#ifdef CONFIG_NVIDIA_COMPUTE_TEST
    uint32_t gr_runlist;
#endif
#ifdef CONFIG_NVIDIA_NATIVE_COPY_TEST
    uint64_t bar0, bar1, bar1_bytes;
    uint8_t *host;
    uint64_t host_pa;
#endif
};

void nv_gsp_record(uint8_t *slot, uint32_t seq, uint32_t function, uint32_t bytes);
void nv_gsp_init(const pcie_device_t *gpu, int framebuffer);
int nv_gsp_prepare(struct nv_gsp_boot *boot, const pcie_device_t *gpu,
                   uint32_t subsystem, uint8_t revision, void *module, uint64_t pa,
                   const struct nv_firmware *fw);
#ifdef CONFIG_NVIDIA_GSP_TEST
/* One synchronous, single-slot R570 command. The response replaces the
 * request on success. A reply larger than the input buffer is rejected. */
int nv_gsp_call(struct nv_gsp_boot *b, volatile uint32_t *regs, uint32_t function,
                void *payload, uint32_t bytes, uint32_t *reply_bytes);
/* Returns nonzero once DMA may be active, including on a late failure. */
int nv_gsp_boot_test(const pcie_device_t *gpu, struct nv_gsp_boot *boot);
#ifdef CONFIG_NVIDIA_PERSISTENT
/* After boot the worker owns the firmware transport. Serialize service
 * and shutdown. Drain without waiting, returning zero if offline/faulted. */
int nv_gsp_service(void);
/* Confirm RM release, unload and RISC-V halt. Repeat calls return the
 * same result without device access. Zero if never brought online. */
int nv_gsp_shutdown(void);
#endif
#endif

#endif
