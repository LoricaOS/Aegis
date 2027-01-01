/* AEGISRD1 — two independent writable block devices over immutable boot
 * modules. The loader authenticates the complete on-media representation.
 * No filesystem, decompressor state or writable data is shared between
 * disks. The second directory may refer directly to first-module payloads.
 *
 * Little-endian: magic[8], byte size (u32), block size (u32), one u32 per
 * block, then concatenated payloads. A short block, if any, comes FIRST so
 * a sector header can precede aligned data. Entries are 0 (zero fill),
 * plain size (literal), smaller (independent LZ4 block), or bit 31 plus
 * a block number in disk 0. See docs/packed-disks.md.
 */
#include "ramdisk.h"
#include "blkdev.h"
#include "kva.h"
#include "pmm.h"
#include "vmm.h"
#include "printk.h"
#include "spinlock.h"
#include <stdint.h>

#define CHUNK 65536u
#define LIMIT (256u * 1024 * 1024)
#define REFERENCE 0x80000000u
#define SLOTS 8u

/* An image builder can detect support even in the stripped artifact.
 * Existing kernels and other architectures continue to get raw disks. */
#ifdef __ELF__
__attribute__((used, section(".aegis.boot")))
static const char format[] = "Aegis:boot:AEGISRD1";
#endif

struct block {
    const uint8_t *source;
    uint32_t stored, length;
    uint8_t *private[CHUNK / PAGE_SIZE];
};

struct disk {
    blkdev_t dev;
    spinlock_t lock;
    struct block *blocks;
    uint32_t count, pad;
    uint8_t *cache;
    struct block *cached[SLOTS];
};

static struct disk disks[2];

/* A length nibble of 15 is followed by extension bytes. Input and output
 * are bounded to one 64 KiB block, so even all-255 runs fit uint32_t. */
static uint32_t
length(const uint8_t **p, const uint8_t *end, uint32_t n)
{
    if (n == 15) {
        uint8_t b;
        do {
            if (*p == end) return UINT32_MAX;
            b = *(*p)++;
            n += b;
        } while (b == 255);
    }
    return n;
}

static int
unpack(const struct block *block, uint8_t *buf)
{
    const uint8_t *p = block->source, *end = p + block->stored;
    uint32_t size = block->length;
    if (!block->stored) {
        __builtin_memset(buf, 0, size);
        return 0;
    }
    if (block->stored == size) {
        __builtin_memcpy(buf, p, size);
        return 0;
    }

    uint32_t written = 0;
    while (p < end) {
        unsigned token = *p++;
        uint32_t n = length(&p, end, token >> 4);
        if (n > size - written || n > (uint32_t)(end - p)) return -1;
        /* A short literal and its match are the common case. Constant
         * sizes compile to unaligned word moves. Stay within the exact
         * source and destination ranges, including the last sequence. */
        uint8_t *lit = buf + written;
        if (n >= 16) __builtin_memcpy(lit, p, n);
        else if (n >= 8) {
            __builtin_memcpy(lit, p, 8);
            __builtin_memcpy(lit + n - 8, p + n - 8, 8);
        } else if (n >= 4) {
            __builtin_memcpy(lit, p, 4);
            __builtin_memcpy(lit + n - 4, p + n - 4, 4);
        } else if (n) {
            lit[0] = p[0];
            lit[n >> 1] = p[n >> 1];
            lit[n - 1] = p[n - 1];
        }
        written += n;
        p += n;
        if (p == end) return written == size ? 0 : -1;
        if (end - p < 2) return -1;
        unsigned distance = p[0] | ((unsigned)p[1] << 8);
        p += 2;
        if (!distance || distance > written) return -1;
        n = length(&p, end, token & 15);
        if (size - written < 4 || n > size - written - 4) return -1;
        n += 4;
        /* LZ4 matches may extend past the bytes just decoded. Repeated
         * patterns grow forward, unlike memmove. No wild reads/writes. */
        uint8_t *dst = buf + written, *src = dst - distance;
        written += n;
        if (distance >= 4 && n <= 8) {
            __builtin_memcpy(dst, src, 4);
            __builtin_memcpy(dst + n - 4, src + n - 4, 4);
        } else if (distance >= 8 && n <= 16) {
            __builtin_memcpy(dst, src, 8);
            __builtin_memcpy(dst + n - 8, src + n - 8, 8);
        } else if (distance == 1) {
            __builtin_memset(dst, *src, n);
        } else {
            while (n > distance) {
                __builtin_memcpy(dst, src, distance);
                dst += distance;
                n -= distance;
                distance *= 2;
            }
            __builtin_memcpy(dst, src, n);
        }
    }
    return -1;
}

static int
transfer(blkdev_t *dev, uint64_t lba, uint32_t sectors, void *buffer, int write)
{
    if (lba > dev->block_count || sectors > dev->block_count - lba)
        return -1;
    struct disk *disk = dev->priv;
    uint32_t pos = (uint32_t)lba * 512 + disk->pad;
    uint32_t remaining = sectors * 512;
    uint8_t *buf = buffer;
    while (remaining) {
        unsigned i = pos / CHUNK, slot = i % SLOTS;
        unsigned off = pos % CHUNK;
        unsigned n = CHUNK - off;
        if (n > remaining) n = remaining;
        if (i == 0) off -= disk->pad;
        struct block *b = &disk->blocks[i];
        irqflags_t flags = spin_lock_irqsave(&disk->lock);
        const uint8_t *original = b->stored ? b->source : 0;
        unsigned first = off / PAGE_SIZE, last = (off + n - 1) / PAGE_SIZE;
        /* Decode at most once per chunk, and only if some of the requested
         * bytes still come from the module. The cache never holds writes. */
        for (unsigned page = first; page <= last; ++page) {
            if (b->private[page]) continue;
            if (b->stored && b->stored != b->length) {
                uint8_t *decoded = disk->cache + slot * CHUNK;
                if (disk->cached[slot] != b) {
                    disk->cached[slot] = 0;
                    if (unpack(b, decoded)) {
                        spin_unlock_irqrestore(&disk->lock, flags);
                        return -1;
                    }
                    disk->cached[slot] = b;
                }
                original = decoded;
            }
            break;
        }
        /* Prepare all pages before modifying this chunk. ext2 can call us
         * with interrupts masked and its lock held. Use permanent direct
         * mappings, avoiding page-table changes and remote TLB waits here.
         * Private frames live as long as the boot device. */
        for (unsigned page = first; write && page <= last; ++page) {
            if (b->private[page]) continue;
            uint64_t phys = pmm_alloc_page();
            if (!phys) {
                spin_unlock_irqrestore(&disk->lock, flags);
                return -1;
            }
            uint8_t *fresh = vmm_window_map(phys);
            unsigned start = page * PAGE_SIZE;
            unsigned copy = b->length - start;
            if (copy > PAGE_SIZE) copy = PAGE_SIZE;
            if (!original) copy = 0;
            if (copy) __builtin_memcpy(fresh, original + start, copy);
            if (copy < PAGE_SIZE) __builtin_memset(fresh + copy, 0, PAGE_SIZE - copy);
            b->private[page] = fresh;
        }
        for (unsigned done = 0; done < n;) {
            unsigned at = off + done, within = at % PAGE_SIZE;
            unsigned part = PAGE_SIZE - within;
            if (part > n - done) part = n - done;
            uint8_t *data = b->private[at / PAGE_SIZE];
            if (write) __builtin_memcpy(data + within, buf + done, part);
            else if (data) __builtin_memcpy(buf + done, data + within, part);
            else if (original) __builtin_memcpy(buf + done, original + at, part);
            else __builtin_memset(buf + done, 0, part);
            done += part;
        }
        spin_unlock_irqrestore(&disk->lock, flags);
        pos += n;
        buf += n;
        remaining -= n;
    }
    return 0;
}

static int
packed_read(blkdev_t *dev, uint64_t lba, uint32_t count, void *buf)
{
    return transfer(dev, lba, count, buf, 0);
}

static int
packed_write(blkdev_t *dev, uint64_t lba, uint32_t count, const void *buf)
{
    return transfer(dev, lba, count, (void *)buf, 1);
}

int
ramdisk_try_packed(unsigned slot, uint64_t phys, uint64_t size)
{
    /* Page-aligned Limine modules have exclusive frames. Leave other
     * boot protocols and arbitrarily large uncompressed images alone. */
    if (slot >= 2 || !phys || (phys & 4095) || size < 8)
        return 0;
    if (disks[slot].blocks || size > UINT64_MAX - phys ||
        phys + size > UINT64_MAX - 4095)
        return -1;
    const uint32_t *header = kva_map_phys_pages(phys, 1);
    if (!header) return -1;
    int matches = !__builtin_memcmp(header, "AEGISRD1", 8);
    kva_unmap_keep_frames((void *)header, 1);
    if (!matches) return 0;
    if (size < 16 || size > LIMIT + 16 + 4 * (LIMIT / CHUNK))
        return -1;
    uint32_t pages = (size + 4095) / 4096;
    header = kva_map_phys_pages(phys, pages);
    if (!header) return -1;
    struct disk *d = &disks[slot];
    uint32_t bytes = header[2], entries = 0;
    if (!bytes || bytes > LIMIT || bytes % 512 || header[3] != CHUNK)
        goto fail;
    d->count = (bytes + CHUNK - 1) / CHUNK;
    d->pad = d->count * CHUNK - bytes;
    uint32_t offset = 16 + 4 * d->count;
    if (offset > size) goto fail;
    entries = (d->count * sizeof(struct block) + 4095) / 4096;
    d->blocks = kva_alloc_pages(entries);
    if (!d->blocks) goto fail;
    for (unsigned i = 0; i < d->count; ++i) {
        struct block *b = &d->blocks[i];
        uint32_t n = header[4 + i];
        __builtin_memset(b->private, 0, sizeof(b->private));
        b->length = i ? CHUNK : CHUNK - d->pad;
        if (n & REFERENCE) {
            unsigned index = n & ~REFERENCE;
            if (!slot || !disks[0].blocks || index >= disks[0].count)
                goto fail;
            const struct block *orig = &disks[0].blocks[index];
            if (orig->length != b->length) goto fail;
            b->source = orig->source;
            b->stored = orig->stored;
        } else {
            if (n > b->length || n > size - offset) goto fail;
            b->stored = n;
            b->source = (const uint8_t *)header + offset;
            offset += n;
        }
    }
    if (offset != size) goto fail;
    d->cache = kva_alloc_pages(SLOTS * CHUNK / 4096);
    if (!d->cache) goto fail;
    d->dev = (blkdev_t){
        .name = "ramdisk0", .block_count = bytes / 512, .block_size = 512,
        .read = packed_read, .write = packed_write, .priv = d,
    };
    d->dev.name[7] += slot;
    if (blkdev_register(&d->dev) < 0) goto fail;
    printk("[RAMDISK] OK: %s %u KB from %u KB indexed module\n",
           d->dev.name, bytes / 1024, (unsigned)(size / 1024));
    return 1;

fail:
    if (d->cache) kva_free_pages(d->cache, SLOTS * CHUNK / 4096);
    if (d->blocks) kva_free_pages(d->blocks, entries);
    *d = (struct disk){0};
    kva_unmap_keep_frames((void *)header, pages);
    return -1;
}
