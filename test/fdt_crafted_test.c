/* Crafted-DTB probe for the FDT_PROP length overflow (audit A3-I1).
 *
 * Builds a minimal but structurally valid DTB whose single FDT_PROP declares a
 * length chosen so that, in uint32:
 *     val + len            wraps to a SMALL value -> the bound test passes
 *     (val + len + 3) & ~3 wraps too               -> `off` fails to advance
 *
 * Pre-fix that meant a read far out of range and a walk that never terminated.
 * Post-fix the 64-bit check rejects it and the walker returns.
 *
 * Run with sh tools/test-fdt.sh against the real fdt.c.
 */
#include "fdt.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern uint32_t fdt_ingest(const uint8_t *blob, uint32_t max);

#define FDT_MAGIC       0xd00dfeedu
#define FDT_BEGIN_NODE  1u
#define FDT_PROP        3u
#define FDT_END_NODE    2u
#define FDT_END         9u

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

int main(void)
{
    static uint8_t blob[4096];
    memset(blob, 0, sizeof blob);

    const uint32_t struct_off = 64;
    uint8_t *st = blob + struct_off;
    uint32_t o  = 0;

    put32(st + o, FDT_BEGIN_NODE); o += 4;      /* root node, empty name */
    memset(st + o, 0, 4);          o += 4;

    /* The value starts after the token, length and name offset. */
    uint32_t val = struct_off + o + 12;
    uint32_t len = (uint32_t)(0x100000000ull - (uint64_t)val + 8ull);
    put32(st + o, FDT_PROP); o += 4;
    uint8_t *length = st + o;
    put32(length, 4);        o += 4;
    put32(st + o, 0);        o += 4;            /* nameoff -> "compatible" */
    memcpy(st + o, "dev", 4); o += 4;

    put32(st + o, FDT_END_NODE); o += 4;
    put32(st + o, FDT_END);      o += 4;

    uint32_t struct_size  = o;
    uint32_t strings_off  = struct_off + struct_size;
    memcpy(blob + struct_off + struct_size, "compatible", 11);
    uint32_t strings_size = 11;
    uint32_t total        = strings_off + strings_size;

    put32(blob + 0,  FDT_MAGIC);
    put32(blob + 4,  total);
    put32(blob + 8,  struct_off);
    put32(blob + 12, strings_off);
    put32(blob + 16, 40);           /* off_mem_rsvmap */
    put32(blob + 20, 17);           /* version */
    put32(blob + 24, 16);           /* last_comp_version */
    put32(blob + 28, 0);
    put32(blob + 32, strings_size);
    put32(blob + 36, struct_size);

    /* Prove the lookup reaches this property with the correct length.
     * Both headers must be accepted so both calls exercise the walker. */
    alarm(5);
    assert(fdt_ingest(blob, total) == total);
    assert(fdt_compat_exists("dev") == 1);

    put32(length, len);
    assert(fdt_ingest(blob, total) == total);
    assert(fdt_compat_exists("dev") == 0);
    assert(fdt_compat_exists("nonexistent,device") == 0);
    alarm(0);
    puts("FDT-CRAFTED PASS");
    return 0;
}
