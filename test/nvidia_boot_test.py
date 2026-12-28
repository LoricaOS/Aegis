#!/usr/bin/env python3
"""Check the optional Limine module against the x86 boot map and PMM."""
from c_source import ROOT, run_host_c

HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Supply the architecture types without compiling x86 port I/O on the host. */
#define ARCH_H
typedef struct { uint64_t base, len; } aegis_mem_region_t;
typedef struct { uint64_t addr; uint32_t pitch, width, height; uint8_t bpp, type; } arch_fb_info_t;
int g_boot_limine = 1;
#define AEGIS_PRINTK_H
void printk(const char *fmt, ...) { (void)fmt; }
#include "arch_mm.c"

#define AEGIS_SPINLOCK_H
typedef int spinlock_t, irqflags_t;
#define SPINLOCK_INIT 0
#define lockrank_register(...) ((void)0)
static int spin_lock_irqsave(int *lock) { assert(!*lock); *lock = 1; return 0; }
static void spin_unlock_irqrestore(int *lock, int flags) { assert(*lock && !flags); *lock = 0; }
char _kernel_end[1];
#define ARCH_KERNEL_PHYS_BASE 0
#define ARCH_KERNEL_VIRT_BASE ((uintptr_t)_kernel_end)
void panic_halt(const char *msg) { (void)msg; abort(); }
void print_backtrace_from(uint64_t fp, int max) { (void)fp; (void)max; }
void *kva_alloc_pages(uint64_t n) { return calloc(n, 4096); }
#include "pmm.c"

#ifdef CONFIG_NVIDIA_FIRMWARE
static void ignored(uint64_t addr, uint64_t length)
{
    aegis_bootinfo_t bi = {0};
    bi.module[3].phys = addr;
    bi.module[3].size = length;
    arch_mm_ingest(&bi);
    uint64_t phys = 1, bytes = 1;
    arch_get_module4(&phys, &bytes);
    assert(!phys && !bytes && !arch_mm_region_count());
}
#endif

int main(void)
{
    aegis_bootinfo_t bi = {0};
    const uint64_t boundary = 1ULL << 32;
#ifdef CONFIG_NVIDIA_FIRMWARE
    assert(BOOTINFO_MAX_MODULES == 4);
    ignored(0, 0);
    ignored(0x3000001, 4096);
    ignored(0x3000000, 4097);
    ignored(UINT64_MAX - 4095, 4096);
    g_boot_limine = 0;
    ignored(0x3000000, 4096);  /* PVH */
    g_boot_limine = 1;
    bi.module[3].phys = boundary + 4 * PAGE_SIZE;
    bi.module[3].size = 3 * PAGE_SIZE;
#else
    assert(BOOTINFO_MAX_MODULES == 3);
#endif
    /* A full x86 RAM map must still leave room to reclaim all boot modules. */
    bi.usable_count = MAX_REGIONS;
    for (unsigned i = 0; i < bi.usable_count; ++i)
        bi.usable[i] = (bootinfo_region_t){0x400000 + 2 * i * PAGE_SIZE, PAGE_SIZE};
    /* Straddle the bootstrap bitmap. Free pages on either side of the
     * fourth module must remain allocatable after bitmap expansion. */
    bi.usable[0].base = boundary + 3 * PAGE_SIZE;
    bi.usable[1].base = boundary + 7 * PAGE_SIZE;
    unsigned free_pages = bi.usable_count;
#ifdef CONFIG_NVIDIA_FIRMWARE
    /* An overlapping firmware RAM range must not change either count. */
    bi.usable[2] = (bootinfo_region_t){boundary + 2 * PAGE_SIZE, 6 * PAGE_SIZE};
    free_pages--;
#endif
    bi.module[0].phys = boundary - PAGE_SIZE;
    bi.module[0].size = 2 * PAGE_SIZE;
    bi.module[1].phys = boundary + PAGE_SIZE;
    bi.module[2].phys = boundary + 2 * PAGE_SIZE;
    bi.module[1].size = bi.module[2].size = PAGE_SIZE;
    strcpy(bi.cmdline, "boot=graphical quiet splash=sunrise aegis_live=1");
    arch_mm_ingest(&bi);
    assert(!strcmp(arch_get_cmdline(), bi.cmdline));
    assert(arch_mm_reserved_region_count() == 2 + BOOTINFO_MAX_MODULES);
    assert(arch_mm_region_count() == bi.usable_count + BOOTINFO_MAX_MODULES);
    pmm_init();
    pmm_init_late();
    assert(pmm_free_pages() == free_pages);
    pmm_set_alloc_high_pref(1);
    uint64_t a = pmm_alloc_page(), b = pmm_alloc_page();
    assert((a == bi.usable[0].base && b == bi.usable[1].base) ||
           (a == bi.usable[1].base && b == bi.usable[0].base));
    pmm_free_page(a);
    pmm_free_page(b);
    uint64_t phys, bytes;
    assert(arch_get_module(&phys, &bytes) && phys == bi.module[0].phys && bytes == 2 * PAGE_SIZE);
    assert(pmm_unreserve_region(phys, bytes) == 2);
    assert(arch_get_module2(&phys, &bytes) && phys == bi.module[1].phys && bytes == PAGE_SIZE);
    assert(pmm_unreserve_region(phys, bytes) == 1);
    assert(arch_get_module3(&phys, &bytes) && phys == bi.module[2].phys && bytes == PAGE_SIZE);
    assert(pmm_unreserve_region(phys, bytes) == 1);
#ifdef CONFIG_NVIDIA_FIRMWARE
    arch_get_module4(&phys, &bytes);
    assert(phys == bi.module[3].phys && bytes == 3 * PAGE_SIZE);
    assert(pmm_unreserve_region(phys, bytes) == 3);
    assert(pmm_unreserve_region(phys, bytes) == 0);
#endif
    assert(pmm_free_pages() == pmm_total_pages());
}
"""

kernel = ROOT / "kernel"
for profile in ([], ["-DCONFIG_NVIDIA_FIRMWARE"]):
    run_host_c(HARNESS, "-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
               f"-I{kernel}/arch/x86_64", f"-I{kernel}/mm", f"-I{kernel}/core",
               f"-I{kernel}/drivers", *profile)
print("NVIDIA boot module order, command line, reservation and reclamation passed")
