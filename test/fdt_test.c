/* Host check for the arm64 FDT reader. Run with sh tools/test-fdt.sh. */
#include "fdt.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

extern uint32_t fdt_ingest(const uint8_t *src, uint32_t avail);

static void
check_reg(const char *compat, int index, uint64_t base, uint64_t size)
{
    uint64_t a = UINT64_MAX, s = UINT64_MAX;
    assert(fdt_reg_by_compat(compat, index, &a, &s) == 1);
    assert(a == base && s == size);
}

static void
load_tree(const char *path)
{
    /* dumpdtb pads the file. Only the structure and strings must fit. */
    static uint8_t buf[256 * 1024];
    FILE *f = fopen(path, "rb");
    assert(f);
    size_t n = fread(buf, 1, sizeof buf, f);
    assert(!ferror(f));
    fclose(f);

    uint32_t cap = fdt_ingest(buf, (uint32_t)n);
    assert(cap > 0 && cap <= n && fdt_available() == 1);
    memset(buf, 0, n);  /* queries must use the kernel's captured copy */
}

static void
check_tree(const char *path, int cpus, uint64_t ram, int smc)
{
    load_tree(path);
    check_reg("arm,gic-v3", 0, 0x8000000, 0x10000);
    check_reg("arm,gic-v3", 1, 0x80a0000, 0xf60000);
    check_reg("arm,pl011", 0, 0x9000000, 0x1000);
    assert(fdt_compat_exists("arm,pl011") == 1);
    assert(fdt_compat_exists("arm,psci-0.2") == 1); /* second list entry */
    assert(fdt_compat_exists("acme,does-not-exist") == 0);
    assert(fdt_reg_by_compat("pci-host-ecam-generic", 1, NULL, NULL) == 0);

    uint64_t addr[2] = {0}, size[2] = {0};
    assert(fdt_memory_regions(addr, size, 2) == 1);
    assert(addr[0] == 0x40000000 && size[0] == ram);
    assert(fdt_psci_conduit() == smc);
    for (int i = 0; i < cpus; i++) {
        uint64_t mpidr = UINT64_MAX, a = UINT64_MAX, s = UINT64_MAX;
        assert(fdt_cpu_mpidr(i, &mpidr) == 1 && mpidr == (uint64_t)i);
        /* Each CPU has its own reg, with one address cell and no size. */
        assert(fdt_reg_by_compat_nth("arm,cortex-a72", i, &a, &s) == 1);
        assert(a == mpidr && s == 0);
    }
    assert(fdt_cpu_mpidr(cpus, NULL) == 0);
    assert(fdt_reg_by_compat_nth("arm,cortex-a72", cpus, NULL, NULL) == 0);
}

static void
check_dual_uart(const char *path)
{
    load_tree(path);
    /* QEMU lists an inactive UART first. Keep the physical node numbers
     * for callers like the Pi 5 PCIe driver, but select the active UART. */
    uint64_t a, s;
    assert(fdt_reg_by_compat_nth("arm,pl011", 0, &a, &s) == 1);
    assert(a == 0x9040000 && s == 0x1000);
    check_reg("arm,pl011", 0, 0x9000000, 0x1000);
    assert(!fdt_compat_exists("gpio-poweroff"));

    /* Only the bank at 1 GiB is enabled in this configuration. */
    uint64_t addr[2], size[2];
    assert(fdt_memory_regions(addr, size, 2) == 1);
    assert(addr[0] == 0x40000000 && size[0] == 256ULL << 20);
}

int
main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: %s <virt.dtb> <low.dtb> <dual-uart.dtb>\n", argv[0]);
        return 2;
    }
    check_tree(argv[1], 4, 256ULL << 20, 0);
    check_reg("pci-host-ecam-generic", 0, 0x4010000000ULL, 0x10000000);

    /* Reload in the same process. No values from the first tree may leak. */
    check_tree(argv[2], 2, 512ULL << 20, 1);
    check_reg("pci-host-ecam-generic", 0, 0x3f000000, 0x1000000);
    check_dual_uart(argv[3]);

    assert(fdt_ingest(NULL, 0) == 0 && fdt_available() == 0);
    assert(fdt_compat_exists("arm,pl011") == 0);
    assert(fdt_psci_conduit() == -1);
    puts("FDT-TEST PASS");
    return 0;
}
