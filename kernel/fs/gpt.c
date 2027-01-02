#include "gpt.h"
#include "blkdev.h"
#include "printk.h"
#include "spinlock.h"
#include "smp.h"
#include <stdint.h>
#include <stddef.h>

#define GPT_MAX_PARTS (BLKDEV_MAX - 1)

static spinlock_t s_gpt_lock = SPINLOCK_INIT;
static int s_gpt_owner = -1, s_gpt_depth;
static irqflags_t gpt_lock(void)
{
    irqflags_t fl = arch_irq_save();
    int cpu = (int)percpu_self()->cpu_id;
    if (__atomic_load_n(&s_gpt_owner, __ATOMIC_RELAXED) != cpu) {
        spin_lock(&s_gpt_lock);
        __atomic_store_n(&s_gpt_owner, cpu, __ATOMIC_RELAXED);
    }
    s_gpt_depth++;
    return fl;
}
static void gpt_unlock(irqflags_t fl)
{
    if (--s_gpt_depth == 0) {
        __atomic_store_n(&s_gpt_owner, -1, __ATOMIC_RELAXED);
        spin_unlock(&s_gpt_lock);
    }
    arch_irq_restore(fl);
}

/* ── CRC32 (polynomial 0xEDB88320, reflected) ─────────────────────────────
 * Standard CRC32 used by GPT tools (sgdisk, gdisk, parted).
 * Table is computed on first call and cached in s_crc_table[]. */

static uint32_t s_crc_table[256];
static int      s_crc_ready = 0;

static void crc32_init(void)
{
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int j = 0; j < 8; j++)
            c = (c >> 1) ^ (c & 1 ? 0xEDB88320U : 0U);
        s_crc_table[i] = c;
    }
    s_crc_ready = 1;
}

static uint32_t crc32_compute(const uint8_t *buf, uint32_t len)
{
    if (!s_crc_ready) crc32_init();
    uint32_t crc = 0xFFFFFFFFU;
    for (uint32_t i = 0; i < len; i++)
        crc = (crc >> 8) ^ s_crc_table[(crc ^ buf[i]) & 0xFF];
    return crc ^ 0xFFFFFFFFU;
}

/* ── GPT on-disk types (packed, no padding) ───────────────────────────────
 * Structs are used only as overlays on 512-byte sector buffers; they are
 * never stack-allocated directly (header is copied with memcpy). */

typedef struct __attribute__((packed)) {
    uint8_t  signature[8];          /* "EFI PART" */
    uint32_t revision;              /* 0x00010000 */
    uint32_t header_size;           /* typically 92 */
    uint32_t header_crc32;          /* CRC32 with this field zeroed */
    uint32_t reserved;
    uint64_t my_lba;                /* LBA of this header */
    uint64_t alternate_lba;
    uint64_t first_usable_lba;
    uint64_t last_usable_lba;
    uint8_t  disk_guid[16];
    uint64_t partition_entry_lba;   /* LBA of partition array */
    uint32_t num_partition_entries;
    uint32_t partition_entry_size;
    uint32_t partition_array_crc32;
} gpt_header_t;

typedef struct __attribute__((packed)) {
    uint8_t  type_guid[16];   /* all-zeros = unused entry */
    uint8_t  part_guid[16];
    uint64_t start_lba;
    uint64_t end_lba;         /* inclusive */
    uint64_t attributes;
    uint16_t name[36];        /* UTF-16LE */
} gpt_entry_t;

/* ── Partition blkdev callbacks ───────────────────────────────────────────
 * Each partition blkdev delegates to its parent, adding lba_offset.
 * lba_offset is stored in gpt_part_priv_t (not blkdev_t.lba_offset)
 * so that the blkdev interface stays zero-based for callers. */

typedef struct {
    blkdev_t *parent;
    uint64_t  lba_offset;  /* partition start LBA on parent */
} gpt_part_priv_t;

/* MUST be static: blkdev_register stores a pointer, not a copy.
 * Local variables would produce dangling pointers after gpt_scan() returns. */
static gpt_part_priv_t s_parts[GPT_MAX_PARTS];
static blkdev_t        s_devs[GPT_MAX_PARTS];
static uint8_t         s_registered[GPT_MAX_PARTS];

/* Aegis partition type GUID prefix (first 8 bytes).
 * Full GUID: A3618F24-0C76-4B3D-{role}-000000000000
 * Only partitions with this prefix receive boot-candidate names (pN).
 * See CLAUDE.md "Aegis GPT Partition Type GUIDs" for the full scheme.
 *
 * IMPORTANT: GPT stores GUIDs in mixed-endian format per UEFI spec.
 * UUID A3618F24-0C76-4B3D is stored on disk as:
 *   24 8F 61 A3  76 0C  3D 4B
 * (first 3 groups little-endian, last 2 big-endian) */
static const uint8_t k_aegis_guid_prefix[8] = {
    0x24, 0x8F, 0x61, 0xA3, 0x76, 0x0C, 0x3D, 0x4B
};

/* Linux filesystem and Microsoft basic data GUIDs, in GPT byte order.
 * Never register an ESP, recovery or arbitrary unknown type as data. */
static const uint8_t linux_data[16] = {
    0xaf,0x3d,0xc6,0x0f,0x83,0x84,0x72,0x47,0x8e,0x79,0x3d,0x69,0xd8,0x47,0x7d,0xe4
};
static const uint8_t basic_data[16] = {
    0xa2,0xa0,0xd0,0xeb,0xe5,0xb9,0x33,0x44,0x87,0xc0,0x68,0xb6,0xb7,0x26,0x99,0xc7
};

/* A system may opt into independent boot file maintenance by naming
 * its EFI partition "Aegis Boot". Standard ESPs stay invisible. This
 * sibling is never a root candidate, nor a mountable data volume. */
#if defined(__ELF__) && defined(__x86_64__)
/* Let image builders reject incompatible installation media before the
 * first boot. This identifies the generic EFI maintenance ABI only. */
__attribute__((used, section(".aegis.boot")))
static const char boot_files_abi[] = "Aegis:boot:EFI_FILES_V1";
#endif

static int managed_esp(const gpt_entry_t *e)
{
    static const uint8_t guid[16] = {
        0x28,0x73,0x2a,0xc1,0x1f,0xf8,0xd2,0x11,0xba,0x4b,0x00,0xa0,0xc9,0x3e,0xc9,0x3b
    };
    static const uint16_t name[36] = {'A','e','g','i','s',' ','B','o','o','t'};
    return !__builtin_memcmp(e->type_guid, guid, sizeof(guid)) &&
           !__builtin_memcmp(e->name, name, sizeof(name));
}

/*
 * 512e emulation: partition devices always present 512-byte logical sectors.
 * This keeps ext2_cache and all other kernel consumers unchanged.
 *
 * lba/count in the callbacks are in 512B logical units.
 * p->lba_offset is in parent-native LBAs.
 *
 * For 4K-native drives, callers (ext2_cache) issue reads like lba=2, count=2
 * (two 512B sectors = 1024 bytes) which do NOT align to a 4K boundary.  We
 * use a static bounce buffer (one native sector = 4096 bytes max) to handle
 * partial sectors. Forward runs of complete sectors directly, in at most
 * 64 KiB requests like the raw disk path.
 *
 * This used to assume "at most one native sector is ever needed per call,
 * because ext2 block sizes (1024/2048/4096B) are always ≤ native block size"
 * and memcpy the whole request through the bounce buffer in one go.  That was
 * an unenforced assumption about callers, and sys_blkdev_io violates it: it
 * chunks at sizeof(s_bounce)/512 = 128 sectors, so count arrived as high as
 * 128 → a 64 KiB memcpy into this 4096-byte buffer, i.e. 60 KiB off the end
 * into adjacent .bss — which holds s_devs[]/s_parts[], blkdev_t structs with
 * read/write FUNCTION POINTERS.  On the write side those overflow bytes came
 * straight from userspace (DISK_ADMIN → ring-0); on the read side the same
 * span of kernel .bss was copied back out to the caller.  The loop below
 * cannot overrun regardless of what any caller asks for.
 */
static uint8_t s_part_bounce[4096];  /* sized for one 4K native sector */

static int gpt_part_read_impl(blkdev_t *dev, uint64_t lba, uint32_t count, void *buf)
{
    gpt_part_priv_t *p = (gpt_part_priv_t *)dev->priv;
    if (lba > dev->block_count || count > dev->block_count - lba)
        return -1;
    uint32_t native_bs = p->parent->block_size;
    if (native_bs == 512)
        return p->parent->read(p->parent, lba + p->lba_offset, count, buf);
    if (native_bs != 4096 || lba > UINT64_MAX/512)
        return -1;

    /* The registered partition size is in logical sectors. */
    uint64_t byte_start = lba * 512ULL;
    uint64_t remaining  = (uint64_t)count * 512ULL;
    if (remaining > UINT64_MAX-byte_start) return -1;
    uint8_t *out        = (uint8_t *)buf;
    while (remaining) {
        uint64_t nat_lba = byte_start / native_bs;
        uint32_t sub_off = (uint32_t)(byte_start % native_bs);
        if (!sub_off && remaining>=native_bs) {
            uint32_t blocks=remaining>65536 ? 65536/native_bs : remaining/native_bs;
            if (p->parent->read(p->parent,p->lba_offset+nat_lba,blocks,out)) return -1;
            uint32_t bytes=blocks*native_bs;
            out+=bytes; byte_start+=bytes; remaining-=bytes;
            continue;
        }
        uint32_t chunk   = native_bs - sub_off;      /* to end of this sector */
        if ((uint64_t)chunk > remaining)
            chunk = (uint32_t)remaining;
        if (p->parent->read(p->parent, p->lba_offset + nat_lba, 1,
                            s_part_bounce) < 0)
            return -1;
        __builtin_memcpy(out, s_part_bounce + sub_off, chunk);
        out += chunk; byte_start += chunk; remaining -= chunk;
    }
    return 0;
}

static int gpt_part_write_impl(blkdev_t *dev, uint64_t lba, uint32_t count,
                          const void *buf)
{
    gpt_part_priv_t *p = (gpt_part_priv_t *)dev->priv;
    if (lba > dev->block_count || count > dev->block_count - lba)
        return -1;
    uint32_t native_bs = p->parent->block_size;
    if (native_bs == 512)
        return p->parent->write(p->parent, lba + p->lba_offset, count, buf);
    if (native_bs != 4096 || lba > UINT64_MAX/512)
        return -1;

    uint64_t byte_start = lba * 512ULL;
    uint64_t remaining  = (uint64_t)count * 512ULL;
    if (remaining > UINT64_MAX-byte_start) return -1;
    const uint8_t *in   = (const uint8_t *)buf;
    while (remaining) {
        uint64_t nat_lba = byte_start / native_bs;
        uint32_t sub_off = (uint32_t)(byte_start % native_bs);
        if (!sub_off && remaining>=native_bs) {
            uint32_t blocks=remaining>65536 ? 65536/native_bs : remaining/native_bs;
            if (p->parent->write(p->parent,p->lba_offset+nat_lba,blocks,in)) return -1;
            uint32_t bytes=blocks*native_bs;
            in+=bytes; byte_start+=bytes; remaining-=bytes;
            continue;
        }
        uint32_t chunk   = native_bs - sub_off;
        if ((uint64_t)chunk > remaining)
            chunk = (uint32_t)remaining;
        /* Only the partial first and last sectors need read-modify-write. */
        if (p->parent->read(p->parent, p->lba_offset + nat_lba, 1,
                            s_part_bounce) < 0)
            return -1;
        __builtin_memcpy(s_part_bounce + sub_off, in, chunk);
        if (p->parent->write(p->parent, p->lba_offset + nat_lba, 1,
                             s_part_bounce) < 0)
            return -1;
        in += chunk; byte_start += chunk; remaining -= chunk;
    }
    return 0;
}

static int gpt_part_read(blkdev_t *dev, uint64_t lba, uint32_t count, void *buf)
{
    irqflags_t fl = gpt_lock();
    int rc = gpt_part_read_impl(dev, lba, count, buf);
    gpt_unlock(fl);
    return rc;
}
static int gpt_part_write(blkdev_t *dev, uint64_t lba, uint32_t count, const void *buf)
{
    irqflags_t fl = gpt_lock();
    int rc = gpt_part_write_impl(dev, lba, count, buf);
    gpt_unlock(fl);
    return rc;
}

/* ── Header validation ────────────────────────────────────────────────────
 * sector_buf: 512-byte buffer containing the raw sector read from disk.
 * expected_lba: the LBA at which this header was found (1 for primary,
 *               block_count-1 for backup). Checked against hdr.my_lba. */

static const uint8_t k_gpt_sig[8] = { 'E','F','I',' ','P','A','R','T' };

static int header_valid(const uint8_t *sector_buf, uint64_t expected_lba)
{
    const gpt_header_t *h = (const gpt_header_t *)sector_buf;

    /* Signature */
    for (int i = 0; i < 8; i++)
        if (h->signature[i] != k_gpt_sig[i]) return 0;

    /* Header size: 92 (UEFI minimum) to 512 (one full sector).
     * Upper bound prevents CRC from reading past the sector buffer. */
    if (h->header_size < 92 || h->header_size > 512) return 0;

    /* my_lba must equal the LBA we actually read from */
    if (h->my_lba != expected_lba) return 0;

    /* CRC32 over first header_size bytes with header_crc32 field zeroed.
     * header_crc32 is at byte offset 16 (signature[8]+revision[4]+header_size[4]). */
    static uint8_t copy[512];
    __builtin_memcpy(copy, sector_buf, h->header_size);
    copy[16] = copy[17] = copy[18] = copy[19] = 0;   /* zero header_crc32 */
    if (crc32_compute(copy, h->header_size) != h->header_crc32) return 0;

    return 1;
}

/* ── gpt_scan ─────────────────────────────────────────────────────────────
 * Scans devname for a valid GPT, registers partitions as child blkdevs. */

static int gpt_scan_impl(const char *devname)
{
    /* All large buffers are static to avoid stack overflow.
     * gpt_scan is called once at boot from a single-threaded context. */
    static uint8_t s_sector[4096];          /* one sector (header read, max 4K native) */
    static uint8_t s_entry_chunk[4096];     /* per-LBA read buffer */
    static uint8_t s_entries[128 * 128];    /* full partition array (16 KB!) */

    blkdev_t *dev = blkdev_get(devname);
    if (!dev || dev->parent || !dev->read || dev->block_count < 3 ||
        (dev->block_size != 512 && dev->block_size != 4096)) return 0;

    /* ── Read + validate primary GPT header (LBA 1) ── */
    if (dev->read(dev, 1, 1, s_sector) < 0) {
        printk("[GPT] WARN: cannot read GPT header on %s\n", devname);
        return 0;
    }

    gpt_header_t hdr;
    __builtin_memcpy(&hdr, s_sector, sizeof(hdr));

    if (!header_valid(s_sector, 1)) {
        /* Primary invalid — try backup header at last LBA */
        uint64_t last_lba = dev->block_count - 1;
        if (dev->read(dev, last_lba, 1, s_sector) < 0 ||
            !header_valid(s_sector, last_lba)) {
            printk("[GPT] WARN: no valid GPT on %s\n", devname);
            return 0;
        }
        __builtin_memcpy(&hdr, s_sector, sizeof(hdr));
    }

    /* ── Validate entry table parameters BEFORE reading the array ──────────
     * Must check here: if num_partition_entries > 128, the 4-chunk loop
     * would cover more than 16 KB, overflowing s_entries[].
     * We only support the standard 128-entry × 128-byte layout. */
    if (!hdr.num_partition_entries || hdr.num_partition_entries > 128 ||
        hdr.partition_entry_size != 128) {
        printk("[GPT] WARN: unsupported GPT layout on %s\n", devname);
        return 0;
    }

    /* ── Read partition entry array one native LBA at a time ────────────────
     * 512-byte drives: entry_lbas = 32 (128*128 / 512).
     * 4K-native drives: entry_lbas = 4  (128*128 / 4096).
     * Use hdr.partition_entry_lba (not 2) so the backup header's entry
     * array is read correctly on fallback. */
    uint32_t bs = dev->block_size;
    if (bs == 0) return 0;
    uint32_t entry_lbas = (hdr.num_partition_entries * 128u + bs - 1u) / bs;
    if (dev->block_count < 2 * entry_lbas + 3 ||
        hdr.first_usable_lba < 2 + entry_lbas ||
        (hdr.my_lba == 1 ? hdr.partition_entry_lba != 2 :
         hdr.partition_entry_lba != dev->block_count-1-entry_lbas) ||
        hdr.last_usable_lba >= dev->block_count - 1 - entry_lbas ||
        hdr.last_usable_lba < hdr.first_usable_lba) return 0;
    /* partition_entry_lba is on-disk data too — bound the whole array read to
     * the device before issuing it. */
    if (dev->block_count &&
        (hdr.partition_entry_lba >= dev->block_count ||
         entry_lbas > dev->block_count - hdr.partition_entry_lba)) {
        printk("[GPT] WARN: partition entry array out of range on %s\n", devname);
        return 0;
    }
    for (uint32_t ei = 0; ei < entry_lbas; ei++) {
        if (dev->read(dev, hdr.partition_entry_lba + ei, 1, s_entry_chunk) < 0) {
            printk("[GPT] WARN: cannot read partition entries on %s\n", devname);
            return 0;
        }
        __builtin_memcpy(s_entries + ei * bs, s_entry_chunk, bs);
    }

    /* ── Validate partition array CRC ──────────────────────────────────────
     * GPT spec: CRC covers num_partition_entries * partition_entry_size bytes,
     * not the full s_entries[] buffer. The guard above ensured entry_size == 128
     * and num_entries <= 128, so the byte count is safe. */
    if (crc32_compute(s_entries, hdr.num_partition_entries * 128) !=
        hdr.partition_array_crc32) {
        printk("[GPT] WARN: partition array CRC mismatch on %s\n", devname);
        return 0;
    }

    /* Claims are independent only for disjoint partitions. Check the whole
     * map first, including entries we won't expose and entries after holes. */
    const gpt_entry_t *entries = (const gpt_entry_t *)s_entries;
    const uint8_t unused[16] = {0};
    for (unsigned i = 0; i < hdr.num_partition_entries; i++) {
        const gpt_entry_t *e = &entries[i];
        if (!__builtin_memcmp(e->type_guid, unused, 16)) continue;
        if (e->start_lba < hdr.first_usable_lba || e->end_lba > hdr.last_usable_lba ||
            e->start_lba > e->end_lba ||
            e->end_lba - e->start_lba >= UINT64_MAX / (bs / 512)) return 0;
        for (unsigned j = 0; j < i; j++)
            if (__builtin_memcmp(entries[j].type_guid, unused, 16) &&
                entries[j].start_lba <= e->end_lba && e->start_lba <= entries[j].end_lba)
                return 0;
    }
    int count = 0;
    unsigned roots = 0;
    /* A removed USB drive can retire its registry entries from interrupt
     * context. Reuse the backing slots only here, under the GPT lock. */
    for (int j = 0; j < GPT_MAX_PARTS; j++)
        if (s_registered[j] && blkdev_get(s_devs[j].name) != &s_devs[j])
            s_registered[j] = 0;
    /* Preserve the p1 boot, recovery and installer ABI, even on a disk
     * full of data partitions. dN is the actual one-based GPT slot. */
    for (int pass = 0; pass < 2; pass++)
    for (unsigned i = 0; i < hdr.num_partition_entries; i++) {
        const gpt_entry_t *e = &entries[i];

        if (e->start_lba >= e->end_lba) continue;

        /* First register boot candidates, then data-only partitions. */
        int aegis = 1;
        for (int j = 0; j < 8; j++) {
            if (e->type_guid[j] != k_aegis_guid_prefix[j]) { aegis = 0; break; }
        }
        if (aegis != (pass == 0)) continue;
        int boot = roots && managed_esp(e);
        if (!aegis && !boot && __builtin_memcmp(e->type_guid, linux_data, 16) &&
            __builtin_memcmp(e->type_guid, basic_data, 16)) continue;

        int idx;
        for (idx = 0; idx < GPT_MAX_PARTS && s_registered[idx]; idx++) { }
        if (idx == GPT_MAX_PARTS) break;

        /* Private data: parent device + partition start LBA */
        s_parts[idx].parent     = dev;
        s_parts[idx].lba_offset = e->start_lba;

        /* blkdev_t: always 512B logical sectors (512e) so ext2/VFS work unchanged.
         * block_count is expressed in 512B units. */
        uint64_t native_count = e->end_lba - e->start_lba + 1;
        s_devs[idx].block_count = native_count * (dev->block_size / 512u);
        s_devs[idx].block_size  = 512;
        s_devs[idx].lba_offset  = 0;
        s_devs[idx].read        = gpt_part_read;
        s_devs[idx].write       = dev->write && !(e->attributes & (1ULL << 60))
                               ? gpt_part_write : NULL;
        s_devs[idx].start       = e->start_lba;
        s_devs[idx].system      = boot ? BLK_BOOT_FILES : aegis;
        s_devs[idx].parent      = dev;
        s_devs[idx].priv        = &s_parts[idx];

        unsigned part_num = aegis ? ++roots : i + 1;
        int ni = 0;
        for (; devname[ni] != '\0' && ni < 11; ni++)
            s_devs[idx].name[ni] = devname[ni];
        if (devname[ni]) return count;
        s_devs[idx].name[ni++] = aegis ? 'p' : boot ? 'b' : 'd';
        if (part_num >= 100) s_devs[idx].name[ni++] = '0' + part_num / 100;
        if (part_num >= 10) s_devs[idx].name[ni++] = '0' + part_num / 10 % 10;
        s_devs[idx].name[ni++] = '0' + part_num % 10;
        s_devs[idx].name[ni]   = '\0';

        if (blkdev_register(&s_devs[idx]) < 0) {
            printk("[GPT] WARN: blkdev table full, %u partition(s) registered\n",
                   (unsigned)count);
            break;
        }
        s_registered[idx] = 1;
        count++;
    }

    if (count == 0) {
        printk("[GPT] WARN: no valid GPT on %s\n", devname);
        return 0;
    }

    printk("[GPT] OK: %u partition(s) found on %s\n", (unsigned)count, devname);
    return count;
}

int gpt_scan(const char *devname)
{
    irqflags_t fl = gpt_lock();
    int rc = gpt_scan_impl(devname);
    gpt_unlock(fl);
    return rc;
}

int gpt_rescan(const char *devname)
{
    irqflags_t fl = gpt_lock();
    blkdev_t *parent = blkdev_get(devname);
    blkdev_unregister_children(devname);
    for (int i = 0; i < GPT_MAX_PARTS; i++)
        if (s_parts[i].parent == parent) s_registered[i] = 0;
    int rc = gpt_scan_impl(devname);
    gpt_unlock(fl);
    return rc;
}
