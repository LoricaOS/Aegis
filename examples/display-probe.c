/* First built-in driver. Copy to kernel/drivers/local.c and build with
 * LOCAL_DRIVER=1. Start with the read-only PCI inventory. This example
 * leaves the display controller and its firmware mode untouched. */
#include "pcie.h"
#include "printk.h"

void local_driver_init(void)
{
    const pcie_device_t *devices = pcie_get_devices();
    int count = pcie_device_count(), found = 0;
    for (int i = 0; i < count; ++i) {
        const pcie_device_t *d = &devices[i];
        if (d->class_code != 0x03) continue;
        printk("[DISPLAY] PCI %u:%u.%u  vendor=0x%x device=0x%x\n",
               (unsigned)d->bus, (unsigned)d->dev, (unsigned)d->fn,
               (unsigned)d->vendor_id, (unsigned)d->device_id);
        ++found;
    }
    if (!found) printk("[DISPLAY] No PCI display controller found\n");
}
