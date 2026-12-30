/* GB205 development module from tools/nvidia-firmware.py. The packer
 * verifies the complete files. Here we check only their 570.144 layout,
 * leaving their contents and the device's firmware checks untouched.
 *
 * The boot descriptor follows NVIDIA's nouveau/extract-firmware-nouveau.py.
 * See Nouveau nvkm/subdev/gsp/{gh100.c,gb202.c,rm/r535/gsp.c} for the
 * ELF sections used by the GB20x loader. */
#include "firmware.h"

enum { FMC, BOOT, GSP, LICENCE, SCRATCH };
static const struct { uint32_t start, size; } files[] = {
    [FMC]     = { 0x0000dbc, 199820 },
    [BOOT]    = { 0x0031f94, 200812 },
    [GSP]     = { 0x0063fc0, 63571696 },
    [LICENCE] = { 0x3d05000, 6212 },
    [SCRATCH] = { NV_FIRMWARE_BYTES - NV_FIRMWARE_WORKSPACE_BYTES,
                  NV_FIRMWARE_WORKSPACE_BYTES },
};

static uint32_t u32(const uint8_t *p)
{
    uint32_t word;
    __builtin_memcpy(&word, p, sizeof(word));
    return word;
}

static uint64_t field(const uint8_t *p, int wide)
{
    return u32(p) | (wide ? (uint64_t)u32(p + 4) << 32 : 0);
}

/* Check the ELF section table and its string table at their pinned offsets.
 * No position from a file is used as a pointer before it has been checked. */
struct layout {
    unsigned file, wide, table, count, strings, strings_offset, strings_size;
};
static const struct layout fmc = { FMC, 0, 52, 6, 1, 292, 42 };
static const struct layout gsp = { GSP, 1, 63570800, 14, 13, 63570594, 205 };

static int elf_ok(const uint8_t *p, const struct layout *e)
{
    unsigned w = e->wide, stride = w ? 64 : 40;
    const uint8_t *names = p + e->table + stride * e->strings;
    return !__builtin_memcmp(p, "\177ELF", 4) &&
           p[4] == 1 + w && p[5] == 1 && p[6] == 1 &&
           field(p + (w ? 40 : 32), w) == e->table &&
           u32(p + (w ? 58 : 46)) == (stride | (e->count << 16)) &&
           p[w ? 62 : 50] == e->strings && !p[w ? 63 : 51] &&
           u32(names + 4) == 3 &&
           field(names + (w ? 24 : 16), w) == e->strings_offset &&
           field(names + (w ? 32 : 20), w) == e->strings_size;
}

static int section(const uint8_t *p, const struct layout *e, unsigned index,
                   const char *name, uint32_t start, uint32_t size, struct nv_blob *out)
{
    unsigned w = e->wide;
    const uint8_t *s = p + e->table + index * (w ? 64 : 40);
    uint32_t n = u32(s);
    if (n >= e->strings_size || __builtin_strlen(name) + 1 > e->strings_size - n ||
        __builtin_memcmp(p + e->strings_offset + n, name, __builtin_strlen(name) + 1) ||
        u32(s + 4) != 1 || field(s + (w ? 24 : 16), w) != start ||
        field(s + (w ? 32 : 20), w) != size ||
        (uint64_t)start + size > files[e->file].size)
        return 0;
    *out = (struct nv_blob){ p + start, size };
    return 1;
}

int nv_firmware_parse(const void *data, uint64_t bytes, struct nv_firmware *out)
{
    const uint8_t *p = data;
    if (!p || !out || ((uintptr_t)p & 4095) || bytes != NV_FIRMWARE_BYTES ||
        __builtin_memcmp(p, "AEGISNV-570.144", 16) ||
        __builtin_memcmp(p + 16, files, sizeof(files)))
        return 0;

    const uint8_t *f = p + files[FMC].start, *g = p + files[GSP].start;
    struct nv_firmware result = {0};
    if (!elf_ok(f, &fmc) || !elf_ok(g, &gsp) ||
        !section(f, &fmc, 2, "hash", 336, 48, &result.hash) ||
        !section(f, &fmc, 3, "signature", 384, 96, &result.signature) ||
        !section(f, &fmc, 4, "publickey", 480, 97, &result.public_key) ||
        !section(f, &fmc, 5, "image", 580, 199240, &result.fmc) ||
        !section(g, &gsp, 1, ".fwimage", 64, 63541248, &result.gsp) ||
        !section(g, &gsp, 4, ".fwsignature_gb20x", 63541356, 4096, &result.gsp_signature))
        return 0;

    /* nvfw_bin_hdr.bin_size includes 256-byte alignment padding absent
     * from the file. The image occupies exactly the bytes after the header
     * and the 84-byte RM_RISCV_UCODE_DESC. */
    const uint8_t *b = p + files[BOOT].start, *desc = b + 24;
    static const uint32_t header[] = { 0x10de, 1, 200960, 24, 108, 200704 };
    static const uint32_t ranges[] = { 0, 2560, 2560, 43008, 45568, 153600 };
    if (__builtin_memcmp(b, header, sizeof(header)) || u32(desc) != 5 ||
        __builtin_memcmp(desc + 32, ranges, sizeof(ranges)))
        return 0;
    result.bootloader = (struct nv_blob){ b + 108, files[BOOT].size - 108 };
    result.manifest_offset = u32(desc + 32);
    result.data_offset = u32(desc + 40);
    result.code_offset = u32(desc + 48);
    result.workspace = (struct nv_blob){ p + files[SCRATCH].start, files[SCRATCH].size };
    *out = result;
    return 1;
}
