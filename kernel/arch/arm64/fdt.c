/*
 * fdt.c — minimal read-only flattened-device-tree reader.
 *
 * Just enough of the DTB (Devicetree Specification v0.4) format to answer
 * "what physical base did this platform put device X at?" — no libfdt, no
 * mutation, no path lookups. Matches nodes by their "compatible" string
 * and decodes "reg" using the parent scope's #address-cells/#size-cells,
 * which is all the GIC / PCIe drivers need to run on both QEMU virt and
 * Apple Virtualization.framework.
 *
 * The blob is copied into a static buffer at fdt_init() time (while the
 * bootloader HHDM is still mapped) so later queries survive the pmm
 * bootloader-memory reclaim without any MMIO mapping dance.
 */
#include "fdt.h"
#include <stdint.h>
#include <stddef.h>
#ifndef FDT_HOSTTEST
#include "arch.h"
#include "printk.h"
#endif

/* DTB tokens (big-endian in the blob). */
#define FDT_MAGIC       0xd00dfeedu
#define FDT_BEGIN_NODE  0x1u
#define FDT_END_NODE    0x2u
#define FDT_PROP        0x3u
#define FDT_NOP         0x4u
#define FDT_END         0x9u

/* QEMU virt is a few KiB, but the observed J514s loader-expanded boot tree
 * has 211269 meaningful bytes (versus 91529 in its staged DTB). Keep bounded
 * headroom for firmware nodes; reject larger trees rather than truncate. */
#define FDT_BUF_SIZE    (512u * 1024u)
#define FDT_MAX_DEPTH   32

static uint8_t  s_buf[FDT_BUF_SIZE];
static int      s_ok;
static uint32_t s_struct_off, s_struct_end, s_strings_off, s_strings_size;
static int s_seed_taken;

/* The blob is big-endian; arm64 runs little-endian. */
static inline uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

/* fdt_ingest — validate a blob's header and copy it into the static
 * buffer. Pure (no arch/printk deps) so it is host-unit-testable. Returns
 * the captured size in bytes, or 0 if the blob is not a usable DTB. */
uint32_t
fdt_ingest(const uint8_t *src, uint32_t avail)
{
    s_ok = 0;
    s_seed_taken = 0;
    if (!src || avail < 40 || be32(src) != FDT_MAGIC)
        return 0;

    /* Copy only the struct + strings blocks, not the header's totalsize:
     * QEMU's dumpdtb inflates totalsize to the whole 1 MiB FDT region
     * (real content is a few KiB), and a bootloader-provided blob may be
     * padded too. The meaningful extent is the end of the later block. */
    uint32_t off_struct  = be32(src + 8);
    uint32_t off_strings = be32(src + 12);
    uint32_t sz_strings  = be32(src + 32);
    uint32_t sz_struct   = be32(src + 36);

    uint64_t struct_end  = (uint64_t)off_struct + sz_struct;
    uint64_t strings_end = (uint64_t)off_strings + sz_strings;
    uint64_t need = struct_end > strings_end ? struct_end : strings_end;

    if ((off_struct & 3) || need < 40 || need > avail || need > FDT_BUF_SIZE)
        return 0;

    for (uint32_t i = 0; i < (uint32_t)need; i++)
        s_buf[i] = src[i];

    s_struct_off   = off_struct;
    s_strings_off  = off_strings;
    s_strings_size = sz_strings;
    s_struct_end   = off_struct + sz_struct;
    s_ok = 1;
    return (uint32_t)need;
}

int fdt_available(void) { return s_ok; }

#ifndef FDT_HOSTTEST
void
fdt_init(void)
{
    uint64_t phys = arch_get_dtb_phys();
    if (!phys)
        return;
    /* HHDM VA of the blob (bootloader tables still live). We don't know the
     * blob's length up front; the header's totalsize (checked inside
     * fdt_ingest) bounds the copy — pass FDT_BUF_SIZE as the readable cap. */
    const uint8_t *src = (const uint8_t *)(uintptr_t)(phys + arch_early_pv_off());
    uint32_t n = fdt_ingest(src, FDT_BUF_SIZE);
    if (n)
        printk("[FDT] OK: device tree captured (%u bytes)\n", (unsigned)n);
}
#endif

/* A prop name is an offset into the strings block; compare against a C str. */
static int
str_at_is(uint32_t nameoff, const char *want)
{
    if (nameoff >= s_strings_size)
        return 0;
    const char *s = (const char *)(s_buf + s_strings_off + nameoff);
    uint32_t max = s_strings_size - nameoff;
    for (uint32_t i = 0; ; i++) {
        if (i >= max) return 0;                 /* unterminated */
        if (want[i] == '\0') return s[i] == '\0';
        if (s[i] != want[i]) return 0;
    }
}

uint32_t
fdt_take_boot_seed(uint8_t *out, uint32_t capacity)
{
    if (!s_ok || s_seed_taken || !out || s_struct_off < 40 ||
        s_struct_off >= s_struct_end || s_strings_off < 40 ||
        !((uint64_t)s_struct_end <= s_strings_off ||
          (uint64_t)s_strings_off + s_strings_size <= s_struct_off))
        return 0;
    uint32_t off = s_struct_off, depth = 0, chosen = 0, nodes = 0;
    uint32_t found = 0, seed_off = 0, seed_len = 0;
    int root_seen = 0, root_closed = 0;
    uint8_t child[FDT_MAX_DEPTH] = {0};
    while (off <= s_struct_end - 4) {
        uint32_t tok = be32(s_buf + off);
        off += 4;
        if (tok == FDT_BEGIN_NODE) {
            if (root_closed || depth == FDT_MAX_DEPTH) return 0;
            uint32_t begin = off, end = begin;
            while (end < s_struct_end && s_buf[end]) end++;
            if (end == s_struct_end) return 0;
            if (!depth) {
                if (root_seen || end != begin) return 0;
                root_seen = 1;
            } else {
                child[depth - 1] = 1;
            }
            if (depth == 1 && end - begin == 6 &&
                s_buf[begin] == 'c' && s_buf[begin + 1] == 'h' &&
                s_buf[begin + 2] == 'o' && s_buf[begin + 3] == 's' &&
                s_buf[begin + 4] == 'e' && s_buf[begin + 5] == 'n') {
                if (++nodes != 1) return 0;
                chosen = depth + 1;
            }
            child[depth++] = 0;
            off = (end + 4) & ~3u;
            if (off > s_struct_end) return 0;
        } else if (tok == FDT_END_NODE) {
            if (!depth) return 0;
            if (depth == chosen) chosen = 0;
            if (!--depth) root_closed = 1;
        } else if (tok == FDT_PROP) {
            if (!depth || child[depth - 1] || s_struct_end - off < 8) return 0;
            uint32_t len = be32(s_buf + off), name = be32(s_buf + off + 4);
            off += 8;
            uint64_t end = (uint64_t)off + len, next = (end + 3) & ~3ULL;
            if (next > s_struct_end || name >= s_strings_size) return 0;
            uint32_t p = name;
            while (p < s_strings_size && s_buf[s_strings_off + p]) p++;
            if (p == s_strings_size) return 0;
            if (depth == chosen && str_at_is(name, "rng-seed")) {
                if (++found != 1) return 0;
                seed_off = off; seed_len = len;
            }
            off = (uint32_t)next;
        } else if (tok == FDT_NOP) {
            continue;
        } else if (tok == FDT_END) {
            if (!root_seen || !root_closed || depth || off != s_struct_end ||
                nodes != 1 || found != 1 || (seed_len != 64 && seed_len != 128) ||
                seed_len > capacity) return 0;
            uint8_t any = 0, different = 0;
            for (uint32_t i = 0; i < seed_len; i++) {
                any |= s_buf[seed_off + i];
                different |= s_buf[seed_off + i] ^ s_buf[seed_off];
            }
            if (!any || !different) return 0; /* obvious placeholder, not entropy test */
            for (uint32_t i = 0; i < seed_len; i++)
                out[i] = s_buf[seed_off + i];
            volatile uint8_t *wipe = s_buf + seed_off;
            for (uint32_t i = 0; i < seed_len; i++) wipe[i] = 0;
            s_seed_taken = 1;
            return seed_len;
        } else return 0;
    }
    return 0;
}

/* "compatible" is a list of NUL-terminated strings; does one equal want? */
static int
compat_list_has(const uint8_t *val, uint32_t len, const char *want)
{
    uint32_t i = 0;
    while (i < len) {
        const char *s = (const char *)(val + i);
        uint32_t start = i;
        while (i < len && val[i]) i++;
        if (i >= len) break;                    /* unterminated final entry */
        /* s is [start..i), NUL at i */
        int eq = 1;
        for (uint32_t k = 0; ; k++) {
            char w = want[k];
            char c = (start + k < i) ? s[k] : '\0';
            if (w != c) { eq = 0; break; }
            if (w == '\0') break;
        }
        if (eq) return 1;
        i++;                                    /* past the NUL */
    }
    return 0;
}

/* Walk the structure block. For each node track parent-scope address/size
 * cells so a matched node's reg decodes correctly. If want_reg, fill
 * addr/size from the reg entry at reg_index of the first compatible match;
 * otherwise just report existence. Returns 1 on the wanted outcome. */
static int
walk(const char *compat, int want_reg, int reg_index,
     uint64_t *addr_out, uint64_t *size_out)
{
    if (!s_ok)
        return 0;

    /* cells[d] = #address/#size-cells governing children at depth d, i.e.
     * the cells used to decode the reg of a node opened at depth d+1.
     * Devicetree defaults before any override: 2 address, 1 size. */
    uint32_t ac[FDT_MAX_DEPTH], sc[FDT_MAX_DEPTH];
    int depth = 0;
    ac[0] = 2; sc[0] = 1;

    /* Per current-node state. "compatible" and "reg" can appear in either
     * order within a node, so stash reg and resolve once both are known. */
    int      matched = 0, reg_seen = 0;
    uint32_t reg_val = 0, reg_len = 0;

    uint32_t off = s_struct_off;
    while (off + 4 <= s_struct_end) {
        uint32_t tok = be32(s_buf + off);
        off += 4;

        if (tok == FDT_BEGIN_NODE) {
            /* Node name: NUL-terminated, padded to 4 bytes. */
            uint32_t n = off;
            while (n < s_struct_end && s_buf[n]) n++;
            off = (n + 4) & ~3u;                /* skip NUL + pad */
            if (depth + 1 >= FDT_MAX_DEPTH)
                return 0;                       /* pathological nesting */
            depth++;
            ac[depth] = 2; sc[depth] = 1;       /* defaults until overridden */
            matched = 0; reg_seen = 0;
        } else if (tok == FDT_END_NODE) {
            if (depth == 0) break;
            depth--;
            matched = 0; reg_seen = 0;
        } else if (tok == FDT_PROP) {
            if (off + 8 > s_struct_end) break;
            uint32_t len     = be32(s_buf + off);
            uint32_t nameoff = be32(s_buf + off + 4);
            uint32_t val     = off + 8;
            /* 64-bit, and CHECK BEFORE USE. `val + len` and the +3 round-up
             * are both uint32 here and `len` comes straight out of the DTB, so
             * a crafted length wrapped the sum: the bound test below passed
             * because it overflowed too, and `off` was left not advancing —
             * a 4 GiB out-of-range read plus a non-terminating walk. Built
             * against the real fdt.c with -DFDT_HOSTTEST and a crafted blob,
             * this faulted (SIGBUS). (audit 2026-08-01, A3-I1 / A6-H4.) */
            uint64_t end64 = (uint64_t)val + (uint64_t)len;
            if (end64 > (uint64_t)s_struct_end)
                break;
            uint32_t next = (uint32_t)((end64 + 3ull) & ~3ull);
            if (next <= off)        /* refuse to spin if it did not advance */
                break;
            off = next;

            if (str_at_is(nameoff, "#address-cells") && len >= 4)
                ac[depth] = be32(s_buf + val);
            else if (str_at_is(nameoff, "#size-cells") && len >= 4)
                sc[depth] = be32(s_buf + val);
            else if (str_at_is(nameoff, "compatible")) {
                if (compat_list_has(s_buf + val, len, compat)) {
                    if (!want_reg)
                        return 1;               /* existence query done */
                    matched = 1;
                }
            } else if (str_at_is(nameoff, "reg")) {
                reg_seen = 1; reg_val = val; reg_len = len;
            }

            /* Resolve as soon as this node has both a matching compatible
             * and a reg, regardless of which came first. */
            if (want_reg && matched && reg_seen) {
                uint32_t pac = ac[depth - 1], psc = sc[depth - 1];
                if (pac == 0 || pac > 2 || psc > 2)
                    return 0;                   /* unsupported cell width */
                uint32_t stride = (pac + psc) * 4;
                uint32_t base = (uint32_t)reg_index * stride;
                if (base + stride > reg_len)
                    return 0;                   /* index out of range */
                uint64_t a = 0, s = 0;
                for (uint32_t c = 0; c < pac; c++)
                    a = (a << 32) | be32(s_buf + reg_val + base + c * 4);
                for (uint32_t c = 0; c < psc; c++)
                    s = (s << 32) | be32(s_buf + reg_val + base + (pac + c) * 4);
                if (addr_out) *addr_out = a;
                if (size_out) *size_out = s;
                return 1;
            }
        } else if (tok == FDT_NOP) {
            /* nothing */
        } else if (tok == FDT_END) {
            break;
        } else {
            return 0;                           /* corrupt stream */
        }
    }
    return 0;
}

int
fdt_reg_by_compat(const char *compat, int index,
                  uint64_t *addr_out, uint64_t *size_out)
{
    return walk(compat, 1, index, addr_out, size_out);
}

int
fdt_compat_exists(const char *compat)
{
    return walk(compat, 0, 0, NULL, NULL);
}

/* Platform identity is the root's string list, never a peripheral's.
 * Root properties precede child nodes in an FDT. Stay inside that prefix;
 * later device queries remain responsible for validating their own data. */
int
fdt_root_compatible(const char *compat)
{
    if (!s_ok || !compat || !compat[0] ||
        s_struct_off < 40 || s_struct_end - s_struct_off < 8)
        return 0;
    uint32_t off = s_struct_off;
    if (be32(s_buf + off) != FDT_BEGIN_NODE || s_buf[off + 4] != 0)
        return 0;                       /* root name must be empty */
    off += 8;                           /* token + empty name/padding */
    int seen = 0, found = 0;
    while ((uint64_t)off + 4 <= s_struct_end) {
        uint32_t tok = be32(s_buf + off);
        off += 4;
        if (tok == FDT_NOP)
            continue;
        if (tok == FDT_BEGIN_NODE || tok == FDT_END_NODE)
            return seen && found;       /* end of root property prefix */
        if (tok != FDT_PROP || (uint64_t)off + 8 > s_struct_end)
            return 0;
        uint32_t len = be32(s_buf + off);
        uint32_t name = be32(s_buf + off + 4);
        uint32_t val = off + 8;
        uint64_t next = ((uint64_t)val + len + 3) & ~3ULL;
        if (next > s_struct_end || name >= s_strings_size)
            return 0;
        uint32_t n = name;
        while (n < s_strings_size && s_buf[s_strings_off + n])
            n++;
        if (n == s_strings_size)
            return 0;                   /* unterminated property name */
        if (str_at_is(name, "compatible")) {
            if (seen || !len || s_buf[val + len - 1] != 0)
                return 0;
            /* Validate the whole list, even after an early matching entry. */
            for (uint32_t i = 0; i < len; i++)
                if (!s_buf[val + i] && (!i || !s_buf[val + i - 1]))
                    return 0;           /* empty list member */
            seen = 1;
            found = compat_list_has(s_buf + val, len, compat);
        }
        off = (uint32_t)next;
    }
    return 0;
}

/* Same node-walking shape as walk() above, but counts NODE matches instead
 * of returning on the first one -- needed for BCM2712's three identically-
 * compatible PCIe root complexes (pcie0/pcie1/pcie2), which walk() cannot
 * tell apart. */
int
fdt_reg_by_compat_nth(const char *compat, int node_index,
                      uint64_t *addr_out, uint64_t *size_out)
{
    if (!s_ok || node_index < 0)
        return 0;

    uint32_t ac[FDT_MAX_DEPTH], sc[FDT_MAX_DEPTH];
    int depth = 0;
    ac[0] = 2; sc[0] = 1;

    int      matched = 0, reg_seen = 0;
    uint32_t reg_val = 0, reg_len = 0;
    int      seen_nodes = 0;

    uint32_t off = s_struct_off;
    while (off + 4 <= s_struct_end) {
        uint32_t tok = be32(s_buf + off);
        off += 4;

        if (tok == FDT_BEGIN_NODE) {
            uint32_t n = off;
            while (n < s_struct_end && s_buf[n]) n++;
            off = (n + 4) & ~3u;
            if (depth + 1 >= FDT_MAX_DEPTH)
                return 0;
            depth++;
            ac[depth] = 2; sc[depth] = 1;
            matched = 0; reg_seen = 0;
        } else if (tok == FDT_END_NODE) {
            if (depth == 0) break;
            depth--;
            matched = 0; reg_seen = 0;
        } else if (tok == FDT_PROP) {
            if (off + 8 > s_struct_end) break;
            uint32_t len     = be32(s_buf + off);
            uint32_t nameoff = be32(s_buf + off + 4);
            uint32_t val     = off + 8;
            /* 64-bit, and CHECK BEFORE USE. `val + len` and the +3 round-up
             * are both uint32 here and `len` comes straight out of the DTB, so
             * a crafted length wrapped the sum: the bound test below passed
             * because it overflowed too, and `off` was left not advancing —
             * a 4 GiB out-of-range read plus a non-terminating walk. Built
             * against the real fdt.c with -DFDT_HOSTTEST and a crafted blob,
             * this faulted (SIGBUS). (audit 2026-08-01, A3-I1 / A6-H4.) */
            uint64_t end64 = (uint64_t)val + (uint64_t)len;
            if (end64 > (uint64_t)s_struct_end)
                break;
            uint32_t next = (uint32_t)((end64 + 3ull) & ~3ull);
            if (next <= off)        /* refuse to spin if it did not advance */
                break;
            off = next;

            if (str_at_is(nameoff, "#address-cells") && len >= 4)
                ac[depth] = be32(s_buf + val);
            else if (str_at_is(nameoff, "#size-cells") && len >= 4)
                sc[depth] = be32(s_buf + val);
            else if (str_at_is(nameoff, "compatible")) {
                if (compat_list_has(s_buf + val, len, compat))
                    matched = 1;
            } else if (str_at_is(nameoff, "reg")) {
                reg_seen = 1; reg_val = val; reg_len = len;
            }

            if (matched && reg_seen) {
                if (seen_nodes != node_index) {
                    seen_nodes++;
                    matched = 0; reg_seen = 0;   /* keep walking past this node */
                    continue;
                }
                uint32_t pac = ac[depth - 1], psc = sc[depth - 1];
                if (pac == 0 || pac > 2 || psc > 2)
                    return 0;
                uint32_t stride = (pac + psc) * 4;
                if (stride > reg_len)
                    return 0;
                uint64_t a = 0, s = 0;
                for (uint32_t c = 0; c < pac; c++)
                    a = (a << 32) | be32(s_buf + reg_val + c * 4);
                for (uint32_t c = 0; c < psc; c++)
                    s = (s << 32) | be32(s_buf + reg_val + (pac + c) * 4);
                if (addr_out) *addr_out = a;
                if (size_out) *size_out = s;
                return 1;
            }
        } else if (tok == FDT_NOP) {
            /* nothing */
        } else if (tok == FDT_END) {
            break;
        } else {
            return 0;
        }
    }
    return 0;
}

/* Bytes at s_buf[val..val+len) equal the C string `want` (NUL included)? */
static int
val_str_is(uint32_t val, uint32_t len, const char *want)
{
    for (uint32_t k = 0; ; k++) {
        char w = want[k];
        char c = (k < len) ? (char)s_buf[val + k] : '\0';
        if (w != c) return 0;
        if (w == '\0') return 1;
    }
}

/* Find the node_index-th node matching EITHER `compat` (in its "compatible"
 * list, when compat != NULL) OR `devtype` (its "device_type" value, when
 * devtype != NULL), and hand back its `propname` property bytes + length,
 * plus the parent's #address-cells (for callers decoding a reg). Match and
 * target property may appear in any order within the node, so both are
 * stashed and resolved once seen. Returns 1 on success, 0 otherwise. */
static int
prop_by_match(const char *compat, const char *devtype, const char *propname,
              int node_index, uint32_t *val_out, uint32_t *len_out,
              uint32_t *pac_out)
{
    if (!s_ok || node_index < 0)
        return 0;

    uint32_t ac[FDT_MAX_DEPTH];
    int depth = 0;
    ac[0] = 2;

    int      matched = 0, prop_seen = 0, seen_nodes = 0;
    uint32_t pv = 0, pl = 0;

    uint32_t off = s_struct_off;
    while (off + 4 <= s_struct_end) {
        uint32_t tok = be32(s_buf + off);
        off += 4;

        if (tok == FDT_BEGIN_NODE) {
            uint32_t n = off;
            while (n < s_struct_end && s_buf[n]) n++;
            off = (n + 4) & ~3u;
            if (depth + 1 >= FDT_MAX_DEPTH)
                return 0;
            depth++;
            ac[depth] = 2;
            matched = 0; prop_seen = 0;
        } else if (tok == FDT_END_NODE) {
            if (depth == 0) break;
            depth--;
            matched = 0; prop_seen = 0;
        } else if (tok == FDT_PROP) {
            if (off + 8 > s_struct_end) break;
            uint32_t len     = be32(s_buf + off);
            uint32_t nameoff = be32(s_buf + off + 4);
            uint32_t val     = off + 8;
            /* 64-bit, and CHECK BEFORE USE. `val + len` and the +3 round-up
             * are both uint32 here and `len` comes straight out of the DTB, so
             * a crafted length wrapped the sum: the bound test below passed
             * because it overflowed too, and `off` was left not advancing —
             * a 4 GiB out-of-range read plus a non-terminating walk. Built
             * against the real fdt.c with -DFDT_HOSTTEST and a crafted blob,
             * this faulted (SIGBUS). (audit 2026-08-01, A3-I1 / A6-H4.) */
            uint64_t end64 = (uint64_t)val + (uint64_t)len;
            if (end64 > (uint64_t)s_struct_end)
                break;
            uint32_t next = (uint32_t)((end64 + 3ull) & ~3ull);
            if (next <= off)        /* refuse to spin if it did not advance */
                break;
            off = next;

            if (str_at_is(nameoff, "#address-cells") && len >= 4)
                ac[depth] = be32(s_buf + val);
            else if (compat && str_at_is(nameoff, "compatible")) {
                if (compat_list_has(s_buf + val, len, compat)) matched = 1;
            } else if (devtype && str_at_is(nameoff, "device_type")) {
                if (val_str_is(val, len, devtype)) matched = 1;
            } else if (str_at_is(nameoff, propname)) {
                prop_seen = 1; pv = val; pl = len;
            }

            if (matched && prop_seen) {
                if (seen_nodes != node_index) {
                    seen_nodes++;
                    matched = 0; prop_seen = 0;
                    continue;
                }
                if (val_out) *val_out = pv;
                if (len_out) *len_out = pl;
                if (pac_out) *pac_out = ac[depth - 1];
                return 1;
            }
        } else if (tok == FDT_NOP) {
            /* nothing */
        } else if (tok == FDT_END) {
            break;
        } else {
            return 0;
        }
    }
    return 0;
}

/* Exact-width simplefb properties; do not silently truncate malformed input. */
static int
bootfb_u32(const char *name, uint32_t *out)
{
    uint32_t val, len;
    if (!prop_by_match("simple-framebuffer", 0, name, 0, &val, &len, 0) ||
        len != 4)
        return 0;
    *out = be32(s_buf + val);
    return 1;
}

int
fdt_boot_framebuffer(struct fdt_bootfb *out)
{
    struct fdt_bootfb fb;
    uint64_t other_base, other_size;
    uint32_t val, len;
    if (!out ||
        !fdt_reg_by_compat("simple-framebuffer", 0, &fb.base, &fb.size) ||
        fdt_reg_by_compat_nth("simple-framebuffer", 1, &other_base, &other_size) ||
        !bootfb_u32("width", &fb.width) || !bootfb_u32("height", &fb.height) ||
        !bootfb_u32("stride", &fb.stride))
        return 0;
    if (!fb.base || (fb.base & 3) || !fb.size ||
        fb.size > UINT64_MAX - fb.base ||
        !fb.width || fb.width > 8192 || !fb.height || fb.height > 8192 ||
        (fb.stride & 3) || fb.stride < (uint64_t)fb.width * 4 ||
        fb.stride > 65536 || (uint64_t)fb.stride * fb.height > fb.size ||
        fb.size > 64ULL * 1024 * 1024)
        return 0;
    if (prop_by_match("simple-framebuffer", 0, "status", 0, &val, &len, 0) &&
        !((len == sizeof("okay") && val_str_is(val, len, "okay")) ||
          (len == sizeof("ok") && val_str_is(val, len, "ok"))))
        return 0;
    if (!prop_by_match("simple-framebuffer", 0, "format", 0, &val, &len, 0))
        return 0;
    if (len == sizeof("x2r10g10b10") && val_str_is(val, len, "x2r10g10b10"))
        fb.format = FDT_FB_XRGB2101010;
    else if (len == sizeof("x8r8g8b8") && val_str_is(val, len, "x8r8g8b8"))
        fb.format = FDT_FB_XRGB8888;
    else
        return 0;
    *out = fb;
    return 1;
}

/* PSCI conduit from the /psci node's "method": 1 = SMC, 0 = HVC, -1 = no
 * /psci node (caller falls back to its builtin default). QEMU virt says
 * "hvc"; the Raspberry Pi 5 (TF-A PSCI at EL3) says "smc". */
int
fdt_psci_conduit(void)
{
    static const char *const cc[] = { "arm,psci-1.0", "arm,psci-0.2",
                                      "arm,psci", 0 };
    for (int i = 0; cc[i]; i++) {
        uint32_t val, len;
        if (prop_by_match(cc[i], 0, "method", 0, &val, &len, 0)) {
            if (val_str_is(val, len, "smc")) return 1;
            if (val_str_is(val, len, "hvc")) return 0;
            return -1;
        }
    }
    return -1;
}

/* MPIDR affinity of the index-th /cpus/cpu@* node (matched by device_type
 * == "cpu"), decoded from its single-cell "reg". Returns 1 + *mpidr_out, or
 * 0 when there is no such node (i.e. index >= core count). QEMU virt reports
 * a flat 0,1,2,3; the Pi 5 reports 0,0x100,0x200,0x300 (core index in
 * Affinity 1) — reading reg gets the right target for both. */
int
fdt_cpu_mpidr(int index, uint64_t *mpidr_out)
{
    uint32_t val, len, pac = 1;
    if (!prop_by_match(0, "cpu", "reg", index, &val, &len, &pac))
        return 0;
    if (pac == 0 || pac > 2 || len < pac * 4)
        return 0;
    uint64_t m = 0;
    for (uint32_t c = 0; c < pac; c++)
        m = (m << 32) | be32(s_buf + val + c * 4);
    if (mpidr_out) *mpidr_out = m;
    return 1;
}

/* "memory" nodes are identified by device_type, not compatible -- a
 * separate walk from the compat-matching one above. Also different from
 * walk()'s single-match/single-reg-index contract: collects every reg
 * pair from every matching node (a node's own reg property emits all its
 * pairs at FDT_END_NODE, once #address-cells/#size-cells for that node
 * are known). */
int
fdt_memory_regions(uint64_t *addr_out, uint64_t *size_out, int max)
{
    if (!s_ok)
        return 0;

    uint32_t ac[FDT_MAX_DEPTH], sc[FDT_MAX_DEPTH];
    int depth = 0;
    ac[0] = 2; sc[0] = 1;

    int      is_memory = 0, reg_seen = 0;
    uint32_t reg_val = 0, reg_len = 0;
    int      n = 0;

    uint32_t off = s_struct_off;
    while (off + 4 <= s_struct_end) {
        uint32_t tok = be32(s_buf + off);
        off += 4;

        if (tok == FDT_BEGIN_NODE) {
            uint32_t p = off;
            while (p < s_struct_end && s_buf[p]) p++;
            off = (p + 4) & ~3u;
            if (depth + 1 >= FDT_MAX_DEPTH)
                return n;
            depth++;
            ac[depth] = 2; sc[depth] = 1;
            is_memory = 0; reg_seen = 0;
        } else if (tok == FDT_END_NODE) {
            if (depth == 0) break;
            if (is_memory && reg_seen && n < max) {
                uint32_t pac = ac[depth - 1], psc = sc[depth - 1];
                if (pac >= 1 && pac <= 2 && psc <= 2) {
                    uint32_t stride = (pac + psc) * 4;
                    uint32_t count = stride ? reg_len / stride : 0;
                    for (uint32_t k = 0; k < count && n < max; k++) {
                        uint32_t base = k * stride;
                        uint64_t a = 0, s = 0;
                        for (uint32_t c = 0; c < pac; c++)
                            a = (a << 32) | be32(s_buf + reg_val + base + c * 4);
                        for (uint32_t c = 0; c < psc; c++)
                            s = (s << 32) | be32(s_buf + reg_val + base + (pac + c) * 4);
                        addr_out[n] = a;
                        size_out[n] = s;
                        n++;
                    }
                }
            }
            depth--;
            is_memory = 0; reg_seen = 0;
        } else if (tok == FDT_PROP) {
            if (off + 8 > s_struct_end) break;
            uint32_t len     = be32(s_buf + off);
            uint32_t nameoff = be32(s_buf + off + 4);
            uint32_t val     = off + 8;
            /* 64-bit, and CHECK BEFORE USE. `val + len` and the +3 round-up
             * are both uint32 here and `len` comes straight out of the DTB, so
             * a crafted length wrapped the sum: the bound test below passed
             * because it overflowed too, and `off` was left not advancing —
             * a 4 GiB out-of-range read plus a non-terminating walk. Built
             * against the real fdt.c with -DFDT_HOSTTEST and a crafted blob,
             * this faulted (SIGBUS). (audit 2026-08-01, A3-I1 / A6-H4.) */
            uint64_t end64 = (uint64_t)val + (uint64_t)len;
            if (end64 > (uint64_t)s_struct_end)
                break;
            uint32_t next = (uint32_t)((end64 + 3ull) & ~3ull);
            if (next <= off)        /* refuse to spin if it did not advance */
                break;
            off = next;

            if (str_at_is(nameoff, "#address-cells") && len >= 4)
                ac[depth] = be32(s_buf + val);
            else if (str_at_is(nameoff, "#size-cells") && len >= 4)
                sc[depth] = be32(s_buf + val);
            else if (str_at_is(nameoff, "device_type")) {
                static const char want[] = "memory";
                int eq = (len >= sizeof(want));
                for (uint32_t k = 0; eq && k < sizeof(want) - 1; k++)
                    if (s_buf[val + k] != want[k]) eq = 0;
                if (eq) is_memory = 1;
            } else if (str_at_is(nameoff, "reg")) {
                reg_seen = 1; reg_val = val; reg_len = len;
            }
        } else if (tok == FDT_NOP) {
            /* nothing */
        } else if (tok == FDT_END) {
            break;
        } else {
            return n;                           /* corrupt stream */
        }
    }
    return n;
}

/* fdt_initrd — read the firmware-provided initramfs range from /chosen
 * (linux,initrd-start / linux,initrd-end, each u32 or u64). The Pi 5
 * EEPROM firmware sets these when config.txt carries an `initramfs <file>`
 * directive: it loads the file into RAM and records the range here. Returns
 * 1 with [*start_out, *end_out) on success, 0 if absent/invalid. */
int
fdt_initrd(uint64_t *start_out, uint64_t *end_out)
{
    if (!s_ok)
        return 0;

    int      depth = 0;
    int      in_chosen = 0;
    uint64_t start = 0, end = 0;
    int      got_start = 0, got_end = 0;

    uint32_t off = s_struct_off;
    while (off + 4 <= s_struct_end) {
        uint32_t tok = be32(s_buf + off);
        off += 4;

        if (tok == FDT_BEGIN_NODE) {
            const char *name = (const char *)(s_buf + off);
            uint32_t n = off;
            while (n < s_struct_end && s_buf[n]) n++;
            off = (n + 4) & ~3u;
            depth++;
            /* /chosen is a direct child of the root node (depth 2 here:
             * root opens at depth 1, its children at depth 2). */
            if (depth == 2) {
                const char *w = "chosen";
                int eq = 1;
                for (uint32_t k = 0; ; k++) {
                    if (w[k] == '\0') { eq = (name[k] == '\0'); break; }
                    if (name[k] != w[k]) { eq = 0; break; }
                }
                if (eq) in_chosen = 1;
            }
        } else if (tok == FDT_END_NODE) {
            if (depth == 2) in_chosen = 0;
            if (depth == 0) break;
            depth--;
        } else if (tok == FDT_PROP) {
            if (off + 8 > s_struct_end) break;
            uint32_t len     = be32(s_buf + off);
            uint32_t nameoff = be32(s_buf + off + 4);
            uint32_t val     = off + 8;
            /* 64-bit, and CHECK BEFORE USE. `val + len` and the +3 round-up
             * are both uint32 here and `len` comes straight out of the DTB, so
             * a crafted length wrapped the sum: the bound test below passed
             * because it overflowed too, and `off` was left not advancing —
             * a 4 GiB out-of-range read plus a non-terminating walk. Built
             * against the real fdt.c with -DFDT_HOSTTEST and a crafted blob,
             * this faulted (SIGBUS). (audit 2026-08-01, A3-I1 / A6-H4.) */
            uint64_t end64 = (uint64_t)val + (uint64_t)len;
            if (end64 > (uint64_t)s_struct_end)
                break;
            uint32_t next = (uint32_t)((end64 + 3ull) & ~3ull);
            if (next <= off)        /* refuse to spin if it did not advance */
                break;
            off = next;
            if (in_chosen && (len == 4 || len == 8)) {
                uint64_t v = (len == 4)
                    ? (uint64_t)be32(s_buf + val)
                    : (((uint64_t)be32(s_buf + val) << 32) | be32(s_buf + val + 4));
                if (str_at_is(nameoff, "linux,initrd-start")) { start = v; got_start = 1; }
                else if (str_at_is(nameoff, "linux,initrd-end")) { end = v; got_end = 1; }
            }
        } else if (tok == FDT_NOP) {
            /* nothing */
        } else if (tok == FDT_END) {
            break;
        } else {
            break;
        }
    }

    if (got_start && got_end && end > start) {
        *start_out = start;
        *end_out   = end;
        return 1;
    }
    return 0;
}
