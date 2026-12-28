#!/usr/bin/env python3
"""Check GB205 boot descriptors in host memory without starting a device."""
from nvidia_firmware_test import run_check


HARNESS = r"""
#include "gsp.h"

static const pcie_device_t gpu = {
    .vendor_id = 0x10de, .device_id = 0x2f04, .bus = 0x27, .dev = 3, .fn = 1,
    .bar = {0xc0000000, 0x2000000000ull, 0, 0x2110000000ull}
};
static uint32_t get32(const uint8_t *p) { uint32_t x; memcpy(&x, p, 4); return x; }
static uint64_t get64(const uint8_t *p) { uint64_t x; memcpy(&x, p, 8); return x; }

/* Check allocations in ascending physical order, including the firmware
 * pages referenced directly by the FSP, bootloader and radix walker. */
static uint64_t next, limit;
static void range(uint64_t address, uint32_t length)
{
    assert(!(address & 4095) && address >= next && address < limit);
    assert(length && length <= limit - address);
    next = address + length;
}

static void command(const uint8_t *s, uint32_t seq, uint32_t op, uint32_t length)
{
    assert(get32(s + 36) == seq && get32(s + 40) == 1);
    assert(get32(s + 48) == 0x03000000 && get32(s + 52) == 0x43505256);
    assert(get32(s + 56) == length + 32 && get32(s + 60) == op);
    assert(get32(s + 64) == UINT32_MAX && get32(s + 68) == UINT32_MAX);
    uint32_t sum = 0;
    for (unsigned i = 0; i < 4096; i += 4) sum ^= get32(s + i);
    assert(get32(s + 32) && !sum);
}

static void queues(const struct nv_gsp_boot *boot, const uint8_t *ws, uint64_t base)
{
    const uint8_t *rm = ws + 0x82000;
    assert(get64(rm) == base && get64(rm + 8) == 129 && rm[48] == 1);
    assert(get64(rm + 16) == 0x1000 && get64(rm + 24) == 0x41000);
    for (unsigned i = 0; i < 512; i++)
        assert(get64(ws + i * 8) == (i < 129 ? base + i * 4096 : 0));
    range(base, 4096);
    range(base + get64(rm + 16), 0x40000);
    range(base + get64(rm + 24), 0x40000);
    assert((const void *)boot->commands == ws + 0x1000);
    assert((const void *)boot->status == ws + 0x41000);
    const uint32_t header[] = {0, 0x40000, 4096, 63, 2, 1, 32, 4096, 0};
    assert(!memcmp(boot->commands, header, sizeof(header)));
    for (unsigned i = 0x41000; i < 0x81000; i++) assert(!ws[i]);

    command(ws + 0x2000, 0, 0x48, 928);
    const uint8_t *info = ws + 0x2000 + 80;
    assert(get64(info) == gpu.bar[0] && get64(info + 8) == gpu.bar[1]);
    assert(get64(info + 16) == gpu.bar[3] && get32(info + 32) == 0x2719);
    assert(get32(info + 80) == 0x92000 && get32(info + 84) == 4096);
    assert(get32(info + 88) == 0x2f0410de && get32(info + 92) == 0x89f21043);
    assert(get32(info + 96) == 0xa1 && info[840] == 1);
    command(ws + 0x3000, 1, 0x49, 82);
    const uint8_t *registry = ws + 0x3000 + 80;
    const uint32_t fields[] = {82, 2, 40, 1, 1, 4, 62, 1, 1, 4};
    assert(!memcmp(registry, fields, sizeof(fields)));
    assert(!memcmp(registry + 40, "RMForcePcieConfigSave\0RMSecBusResetEnable", 42));
}

static void radix(const uint8_t *ws, uint64_t base, uint64_t image)
{
    const uint8_t *root = ws + 0x86000;
    assert(get64(root) == base + 0x87000);
    for (unsigned i = 1; i < 512; i++) assert(!get64(root + i * 8));
    const uint8_t *middle = ws + (get64(root) - base);
    for (unsigned i = 0; i < 512; i++) {
        uint64_t leaf = get64(middle + i * 8);
        if (i >= 31) { assert(!leaf); continue; }
        assert(leaf == base + 0x88000 + i * 4096);
        const uint8_t *table = ws + (leaf - base);
        for (unsigned j = 0; j < 512; j++) {
            unsigned page = 512 * i + j;
            assert(get64(table + j * 8) == (page < 15513 ? image + page * 4096 : 0));
        }
    }
}

static void check(uint64_t pa, const struct nv_firmware *fw)
{
    struct nv_gsp_boot boot;
    uint8_t *ws = module + 0x3d07000;
    uint64_t base = pa + 0x3d07000;
    memset(ws, 0xa5, 0x200000);
    memset(&boot, 0xa5, sizeof(boot));
    assert(nv_gsp_prepare(&boot, &gpu, 0x89f21043, 0xa1, module, pa, fw));

    const uint8_t *pkt = (const uint8_t *)boot.packet;
    assert(sizeof(boot.packet) == 868 && get32(pkt) == 0xc0000000);
    assert(boot.scratch_pa == pa + 0x3f06000);
#ifdef CONFIG_NVIDIA_NATIVE_COPY_TEST
    assert(boot.host == ws + 0x100000 && boot.host_pa == base + 0x100000);
    assert(boot.host_pa + 15 * 65536 <= boot.scratch_pa);
#endif
    assert(get32(pkt + 4) == 0x1410de7e && get32(pkt + 8) == (860u << 16 | 2u));
    assert(get64(pkt + 12) == pa + 0x1000 && get64(pkt + 32) == 0x1c00000);
    assert(get32(pkt + 40) == 0x100000);
    assert(!memcmp(pkt + 44, fw->hash.data, 48));
    assert(!memcmp(pkt + 92, fw->public_key.data, 97));
    assert(!memcmp(pkt + 476, fw->signature.data, 96));
    for (unsigned i = 189; i < 476; i++) assert(!pkt[i]);
    for (unsigned i = 572; i < 860; i++) assert(!pkt[i]);
    assert(get64(pkt + 860) == boot.fmc_args && boot.fmc_args == base + 0x84000);
    const uint8_t *args = ws + 0x84000, *meta = ws + 0x83000;
    assert(get32(args + 8) == 1 && get32(args + 12) == 256);
    assert(get64(args + 16) == base + 0x83000 && args[36] == 1);
    assert(get32(args + 40) == 1 && get64(args + 48) == base + 0x81000);
    const uint64_t wpr[] = {0xdc3aae21371a60b3ull, 1, base + 0x86000, 63541248,
                            pa + 0x32000, 200704, 45568, 2560, 0, base + 0x85000, 4096};
    assert(!memcmp(meta, wpr, sizeof(wpr)));
    assert(!memcmp(ws + 0x85000, fw->gsp_signature.data, 4096));

    next = pa;
    limit = pa + sizeof(module);
    range(get64(pkt + 12), fw->fmc.size);
    range(get64(meta + 32), fw->bootloader.size);
    range(pa + 0x64000, fw->gsp.size);
    queues(&boot, ws, base);
    range(get64(args + 48), 4096);
    const uint8_t *regions = ws + 0x81000;
    range(get64(regions + 5 * 32 + 8), 4096);
    range(get64(args + 16), 4096);
    range(boot.fmc_args, 4096);
    range(get64(meta + 72), 4096);
    range(get64(meta + 16), 33 * 4096);
    radix(ws, base, pa + 0x64000);
    const char *names[] = {"LOGINIT", "LOGINTR", "LOGRM", "LOGMNOC", "LOGKRNL", "RMARGS"};
    for (unsigned i = 0; i < 6; i++) {
        const uint8_t *entry = regions + i * 32;
        uint64_t id = 0;
        for (const char *p = names[i]; *p; ++p) id = id * 256 + *p;
        assert(get64(entry) == id && entry[24] == 1 && entry[25] == 1);
        assert(get64(entry + 8) == base + (i < 5 ? 0xb0000 + i * 65536 : 0x82000));
        assert(get64(entry + 16) == (i < 5 ? 65536 : 4096));
        if (i < 5) {
            uint64_t address = get64(entry + 8);
            range(address, 65536);
            const uint8_t *log = ws + (address - base);
            assert(get64(log) == 0);
            for (unsigned j = 0; j < 16; j++)
                assert(get64(log + (j + 1) * 8) == address + j * 4096);
            for (unsigned j = 17 * 8; j < 65536; j++) assert(!log[j]);
        }
    }
    for (unsigned i = 0x100000; i < 0x200000; i++) assert(!ws[i]);
}

int main(void)
{
    load_module();
    struct nv_firmware fw;
    struct nv_gsp_boot boot;
    assert(nv_firmware_parse(module, sizeof(module), &fw));
    uint64_t highest = (1ull << 40) - sizeof(module);
    const uint64_t invalid[] = {0, 0x1234500001ull, highest + 4096, UINT64_MAX - 4095};
    for (unsigned i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
        assert(!nv_gsp_prepare(&boot, &gpu, 0, 0, module, invalid[i], &fw));
    struct nv_firmware bad = fw;
    bad.gsp.size--;
    assert(!nv_gsp_prepare(&boot, &gpu, 0, 0, module, highest, &bad));
    bad = fw;
    bad.fmc.data++;
    assert(!nv_gsp_prepare(&boot, &gpu, 0, 0, module, highest, &bad));
    bad = fw;
    bad.workspace.size--;
    assert(!nv_gsp_prepare(&boot, &gpu, 0, 0, module, highest, &bad));
    check(0x1234500000ull, &fw);
    check(highest, &fw);

    /* Compare original bytes through the end of the licence and padding. */
    FILE *f = fopen(MODULE_PATH, "rb");
    assert(f);
    for (unsigned off = 0; off < 0x3d07000; off += 4096) {
        uint8_t page[4096];
        assert(fread(page, 1, sizeof(page), f) == sizeof(page));
        assert(!memcmp(page, module + off, sizeof(page)));
    }
    fclose(f);
}
"""

run_check(HARNESS, "gsp_layout.c")
run_check(HARNESS, "gsp_layout.c", flags=("-DCONFIG_NVIDIA_NATIVE_COPY_TEST",))
run_check(HARNESS, "gsp_layout.c", flags=("-DCONFIG_NVIDIA_NATIVE_COPY_TEST", "-DCONFIG_NVIDIA_INFERENCE"))
print("GB205 R570 firmware, physical ranges, radix pages, LibOS logs, queues, RPCs and boot packet passed")
