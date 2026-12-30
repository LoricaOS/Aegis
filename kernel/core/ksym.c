#include "ksym.h"
#include "arch.h"
#include "printk.h"
#include "stackshot.h"

/* tools/gen-ksyms.sh supplies these tables on the second link. Use weak
 * references for the first pass. Defining a const zero count here lets GCC
 * fold away the lookup even when the linker replaces the weak definition. */
extern const uint32_t    ksym_count   __attribute__((weak));
extern const uint64_t    ksym_addrs[] __attribute__((weak));
extern const char *const ksym_names[] __attribute__((weak));

const char *
ksym_lookup(uint64_t addr, uint64_t *off)
{
    if (!&ksym_count || !ksym_addrs || !ksym_names)
        return (const char *)0;

    /* Binary search for the greatest table address <= addr. */
    uint32_t lo = 0, hi = ksym_count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (ksym_addrs[mid] <= addr)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo == 0)
        return (const char *)0;   /* addr below the first symbol */

    uint32_t idx = lo - 1;
    if (off)
        *off = addr - ksym_addrs[idx];
    return ksym_names[idx];
}

/* x86-64 RBP and AAPCS64 X29 point at the same two-word frame record:
 * the previous frame pointer followed by the return address. */
void
print_backtrace_in_stack(uint64_t fp, int max, uint64_t base, uint64_t top)
{
    if (base < ARCH_KERNEL_VIRT_BASE)
        return;
    for (int i = 0; i < max; i++) {
        /* Both aligned words must fit, even if a saved pointer is corrupt. */
        if (fp < base || (fp & 7) || fp >= top || top - fp < 16)
            break;
        const uint64_t *frame = (const uint64_t *)fp;
        uint64_t retaddr = frame[1];
        if (retaddr < ARCH_KERNEL_VIRT_BASE)
            break;
        uint64_t off;
        const char *sym = ksym_lookup(retaddr, &off);
        if (sym)
            printk("    [%u] 0x%lx %s+0x%lx\n", i, retaddr, sym, off);
        else
            printk("    [%u] 0x%lx\n", i, retaddr);
        fp = frame[0];
    }
}

void
print_backtrace_from(uint64_t fp, int max)
{
    print_backtrace_in_stack(fp, max, ARCH_KERNEL_VIRT_BASE, UINT64_MAX);
}
