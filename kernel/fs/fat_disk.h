/* FAT disk fields shared by the root and data-volume drivers.
 * Device offsets, entry IDs, allocation and locking belong to each driver. */
#pragma once
#include <stdint.h>

#define FAT_MASK       0x0fffffffu
#define FAT_EOC        0x0ffffff8u
#define FAT_ATTR_RO    0x01
#define FAT_ATTR_VOLUME 0x08
#define FAT_ATTR_DIR   0x10
#define FAT_ATTR_LFN   0x0f

/* The BPB and directory entries contain unaligned little-endian fields. */
static inline uint16_t fat_get16(const uint8_t *p)
{
    return p[0] | (uint16_t)p[1] << 8;
}

static inline uint32_t fat_get32(const uint8_t *p)
{
    return fat_get16(p) | (uint32_t)fat_get16(p+2) << 16;
}

static inline void fat_put16(uint8_t *p, uint16_t x)
{
    p[0] = x;
    p[1] = x >> 8;
}

static inline void fat_put32(uint8_t *p, uint32_t x)
{
    fat_put16(p, x);
    fat_put16(p+2, x >> 16);
}

static inline uint32_t fat_entry_cluster(const uint8_t *e)
{
    return ((uint32_t)fat_get16(e+20) << 16 | fat_get16(e+26)) & FAT_MASK;
}

static inline void fat_set_entry_data(uint8_t *e, uint32_t cluster, uint32_t size)
{
    fat_put16(e+20, cluster >> 16);
    fat_put16(e+26, cluster);
    fat_put32(e+28, size);
}

/* DOS date/time to inode seconds. Apply exFAT's odd second and offset
 * before clamping, since a local timestamp can exceed the UTC limit. */
static inline uint32_t fat_time_unix(uint16_t date, uint16_t time, int adjustment)
{
    if (date == 0) return 0;
    int y = 1980 + (date >> 9), mo = (date >> 5) & 15, d = date & 31;
    int h = time >> 11, mi = (time >> 5) & 63, s = (time & 31) * 2;
    /* The four-bit month must be bounded before indexing cum[]. */
    if (mo < 1)  mo = 1;
    if (mo > 12) mo = 12;
    if (d < 1)  d = 1;
    static const int cum[] = { 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };
    /* From 1970 through the last DOS year (2107), only 2100 skips a leap day. */
    int leaps = (y - 1969) / 4 - (y > 2100);
    if (mo > 2 && y % 4 == 0 && y != 2100) leaps++;
    int64_t days = (y - 1970) * 365 + leaps + cum[mo - 1] + (d - 1);
    int64_t seconds = days * 86400 + h * 3600 + mi * 60 + s + adjustment;
    /* Inode seconds end at 2106-02-07 06:28:15 UTC. Clamp instead of wrapping. */
    return seconds > UINT32_MAX ? UINT32_MAX : (uint32_t)seconds;
}

static inline uint8_t fat_upper(uint8_t c)
{
    return c >= 'a' && c <= 'z' ? c - 32 : c;
}

static inline int fat_streq(const char *a, const char *b)
{
    while (*a && fat_upper(*a) == fat_upper(*b)) { a++; b++; }
    return fat_upper(*a) == fat_upper(*b);
}

/* VFAT stores up to 20 fragments in descending order, 13 UCS-2 units each. */
#define FAT_LFN_LAST 0x40
#define FAT_LFN_UNITS 13
#define FAT_LFN_BUFFER (20 * FAT_LFN_UNITS)
static const uint8_t fat_lfn_offsets[FAT_LFN_UNITS] = {
    1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30
};

static inline uint8_t fat_lfn_checksum(const uint8_t raw[11])
{
    uint8_t sum = 0;
    for (int i = 0; i < 11; i++)
        sum = ((sum >> 1) | (sum << 7)) + raw[i];
    return sum;
}

static inline unsigned fat_lfn_count(unsigned len)
{
    return (len + FAT_LFN_UNITS - 1) / FAT_LFN_UNITS;
}

static inline void fat_lfn_encode(uint8_t e[32], const char *name, unsigned len,
                                  unsigned seq, uint8_t checksum)
{
    __builtin_memset(e, 0, 32);
    e[0] = seq | (seq == fat_lfn_count(len) ? FAT_LFN_LAST : 0);
    e[11] = FAT_ATTR_LFN;
    e[13] = checksum;
    unsigned base = (seq - 1) * FAT_LFN_UNITS;
    for (unsigned k = 0; k < FAT_LFN_UNITS; k++) {
        unsigned i = base + k;
        fat_put16(e + fat_lfn_offsets[k], i < len ? (uint8_t)name[i] : i == len ? 0 : 0xffff);
    }
}

/* The root keeps the low byte of UCS-2 units. Data mounts accept only
 * printable ASCII components and validate sequence and checksum separately. */
enum fat_lfn_charset { FAT_LFN_LOW_BYTE, FAT_LFN_ASCII };

static inline int fat_lfn_decode(char name[FAT_LFN_BUFFER], const uint8_t e[32],
                                 enum fat_lfn_charset charset)
{
    unsigned seq = e[0] & 0x1f;
    if (seq < 1 || seq > 20) return -1;
    if (e[0] & FAT_LFN_LAST) __builtin_memset(name, 0, FAT_LFN_BUFFER);
    unsigned i = (seq - 1) * FAT_LFN_UNITS;
    for (unsigned k = 0; k < FAT_LFN_UNITS && i < FAT_LFN_BUFFER - 1; k++, i++) {
        uint16_t ch = fat_get16(e + fat_lfn_offsets[k]);
        if (charset == FAT_LFN_ASCII) {
            if (!ch || ch == 0xffff) break;
            if (ch < 32 || ch > 126 || ch == '/' || ch == '\\' || i >= 255) return -1;
        }
        name[i] = ch == 0xffff ? 0 : (uint8_t)ch;
    }
    return 0;
}
