#ifndef GPT_H
#define GPT_H

#include <stdint.h>

/* gpt_scan — scan the GPT on blkdev `devname` and register each valid
 * supported partition. Aegis partitions retain pN boot names in Aegis
 * order. Linux filesystem and basic-data volumes use dN by GPT slot.
 * Explicitly managed EFI siblings on an Aegis disk use bN by GPT slot.
 *
 * Returns 0 silently when no blkdev named devname exists (consistent
 * with nvme_init, pcie_init, xhci_init behavior on absent hardware).
 *
 * Prints [GPT] OK: <n> partition(s) found on <devname>
 *     or [GPT] WARN: <reason> on failure after the device is found.
 *
 * Returns the number of partitions registered (0 on failure). */
int gpt_scan(const char *devname);

/* gpt_rescan — unregister old partitions on devname, then scan again.
 * Returns number of new partitions found, or 0 on failure. */
int gpt_rescan(const char *devname);

#endif /* GPT_H */
