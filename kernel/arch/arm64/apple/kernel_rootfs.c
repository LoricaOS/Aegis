/* Real ramdisk/ext2/VFS gate on a reserved, loader-owned rootfs module.
 * No NVMe, firmware reclaim, processes, device probes or target-disk writes. */
#include "kernel_rootfs.h"
#include "kernel_memory.h"
#include "rootfs_layout.h"
#include "probe_console.h"
#include "qr_report.h"
#include "arch.h"
#include "pmm.h"
#include "ramdisk.h"
#include "vfs.h"
#include "ext2.h"
#include "ext2_vfs.h"
#include "cryptroot_crypto.h"
#ifdef APPLE_RUNTIME_CHECKPOINT
#include "kernel_runtime.h"
#endif

extern volatile uint64_t apple_kernel_atomic_report[4];
volatile struct apple_rootfs_report apple_rootfs_report;
static const uint8_t expected[32] = APPLE_ROOTFS_HASH_BYTES;

static void report(const char *phase)
{
    apple_qr_rootfs[0] = apple_rootfs_report.module;
    apple_qr_rootfs[1] = apple_rootfs_report.bytes;
    apple_qr_rootfs[2] = apple_rootfs_report.copied;
    apple_qr_rootfs[3] = apple_rootfs_report.mounted;
    apple_qr_rootfs[4] = apple_rootfs_report.vigil;
    apple_qr_rootfs[5] = apple_rootfs_report.version;
    apple_qr_rootfs[6] = apple_rootfs_report.ram_write;
    apple_qr_rootfs[7] = apple_rootfs_report.source_ro;
    apple_qr_rootfs[8] = pmm_free_pages();
    apple_qr_rootfs[9] = apple_rootfs_report.reason;
    apple_qr_progress(phase, apple_kernel_atomic_report);
}

static __attribute__((noreturn)) void stop(uint64_t reason)
{
    arch_disable_irq();
    apple_rootfs_report.reason = reason;
    apple_rootfs_report.free_after = pmm_free_pages();
    probe_puts(reason ? "AEGIS - RAM ROOTFS CHECKPOINT FAILED\n" :
                        "AEGIS - RAM ROOTFS CHECKPOINT PASSED\n");
    probe_puts("NO INIT OR DEVICE PROBES - RAM WRITES ONLY\n");
    report(reason ? "rootfs-failed" : "rootfs-complete");
    apple_rootfs_report.stage = reason ? 255 : 3;
#ifdef APPLE_VIGIL_CHECKPOINT
    if (!reason) {
        extern void apple_vigil_run(void) __attribute__((noreturn));
        apple_vigil_run();
    }
#endif
    for (;;) __asm__ volatile("wfe");
}

static int hash_matches(const uint8_t *data)
{
    uint8_t got[32];
    cryptroot_sha256(data, APPLE_ROOTFS_BYTES, got);
    for (unsigned i = 0; i < sizeof(got); i++)
        if (got[i] != expected[i]) return 0;
    return 1;
}

static int read_file(const char *name, void *bytes, uint64_t count)
{
    vfs_file_t file;
    if (vfs_open(name, VFS_O_RDONLY, 0, &file)) return 0;
    int n = file.ops->read(file.priv, bytes, 0, count);
    if (file.ops->close) file.ops->close(file.priv);
    return n == (int)count;
}

void apple_rootfs_run(void)
{
    arch_disable_irq();
    probe_console_reset();
    probe_puts("AEGIS - LOADER-OWNED RAM ROOTFS TEST\n");
    apple_rootfs_report.stage = 1;
    uint64_t pa, size;
    apple_memory_rootfs(&pa, &size);
    apple_rootfs_report.module = pa;
    apple_rootfs_report.bytes = size;
    apple_rootfs_report.free_before = pmm_free_pages();
    if (apple_memory_report.stage != 5 || size != APPLE_ROOTFS_BYTES ||
        apple_memory_report.arena_size != 128ULL * 1024 * 1024 ||
        !apple_qr_init[1] || !apple_qr_init[2]) stop(1);
    const uint8_t *source = arch_dmap(pa);
    uint64_t par;
    __asm__ volatile("at s1e1w, %1\nisb\nmrs %0, par_el1"
                     : "=r"(par) : "r"((uintptr_t)source));
    if (!(par & 1)) stop(2);
    apple_rootfs_report.source_ro = 1;
    report("rootfs-before-hash");
    /* The low NC alias was retired with TTBR0. Synchronize only this owned
     * module before its first WB read, just as ramdisk_init does for modules. */
#ifdef APPLE_RUNTIME_CHECKPOINT
    uint64_t began = apple_runtime_counter();
#endif
    arch_dcache_civac_range(source, size);
#ifdef APPLE_RUNTIME_CHECKPOINT
    apple_runtime_report.cache += apple_runtime_counter() - began;
    began = apple_runtime_counter();
#endif
    if (!hash_matches(source)) stop(3);
#ifdef APPLE_RUNTIME_CHECKPOINT
    apple_runtime_report.hash += apple_runtime_counter() - began;
#endif
    report("rootfs-before-copy");
#ifdef APPLE_RUNTIME_CHECKPOINT
    began = apple_runtime_counter();
#endif
    ramdisk_init(pa, size);
    const uint8_t *copy;
    uint64_t copied;
    if (ramdisk_get_blob(&copy, &copied) || copied != size) stop(4);
    apple_rootfs_report.copy_va = (uintptr_t)copy;
    /* Every byte, not just an ext2 magic or a sample of file contents. */
    for (uint64_t i = 0; i < size; i++)
        if (copy[i] != source[i]) stop(5);
    apple_rootfs_report.copied = 1;
#ifdef APPLE_RUNTIME_CHECKPOINT
    apple_runtime_report.copy = apple_runtime_counter() - began;
#endif
    apple_rootfs_report.stage = 2;
    report("rootfs-before-mount");
#ifdef APPLE_RUNTIME_CHECKPOINT
    began = apple_runtime_counter();
#endif
    vfs_init();
    if (ext2_mount("ramdisk0")) stop(6);
#ifdef APPLE_RUNTIME_CHECKPOINT
    apple_runtime_report.mount = apple_runtime_counter() - began;
#endif
    apple_rootfs_report.mounted = 1;
    uint8_t elf[20];
    if (!read_file("/bin/vigil", elf, sizeof(elf)) ||
        elf[0] != 0x7f || elf[1] != 'E' || elf[2] != 'L' || elf[3] != 'F' ||
        elf[4] != 2 || elf[5] != 1 || elf[18] != 183 || elf[19]) stop(7);
    apple_rootfs_report.vigil = 1;
    char version[5];
    if (!read_file("/etc/lorica-version", version, sizeof(version)) ||
        version[0] != '1' || version[1] != '.' || version[2] != '7' ||
        version[3] != '.' || version[4] != '0') stop(8);
    apple_rootfs_report.version = 1;
    report("rootfs-before-write");
    static const char text[] = "Aegis RAM-only rootfs checkpoint\n";
    vfs_file_t file;
    if (vfs_open("/home/live/.aegis-rootfs-check", VFS_O_RDWR | VFS_O_CREAT, 0600, &file))
        stop(9);
    uint32_t ino = ext2_vfs_ino_of(file.ops, file.priv);
    /* The VFS write callback consumes a user buffer. This is trusted boot
     * code with a kernel buffer, so use the existing kernel ext2 interface. */
    int n = ino ? ext2_write(ino, text, 0, sizeof(text)) : -1;
    if (file.ops->close) file.ops->close(file.priv);
    if (n != (int)sizeof(text) || ext2_sync()) stop(10);
    char back[sizeof(text)];
    if (!read_file("/home/live/.aegis-rootfs-check", back, sizeof(back))) stop(11);
    for (unsigned i = 0; i < sizeof(back); i++)
        if (back[i] != text[i]) stop(11);
    apple_rootfs_report.ram_write = 1;
    report("rootfs-source-check");
#ifdef APPLE_RUNTIME_CHECKPOINT
    began = apple_runtime_counter();
#endif
    if (!hash_matches(source)) stop(12); /* RAM writes never altered original module */
#ifdef APPLE_RUNTIME_CHECKPOINT
    apple_runtime_report.hash += apple_runtime_counter() - began;
#endif
    if (pmm_free_pages() >= apple_rootfs_report.free_before ||
        pmm_free_pages() < (32ULL * 1024 * 1024) / 4096) stop(13);
    stop(0);
}
