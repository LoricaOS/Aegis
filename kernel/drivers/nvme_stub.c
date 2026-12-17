/* nvme_stub.c — compiled only when CONFIG_NVME is off (see Makefile).
 *
 * procfs reads NVMe SMART health for /proc/smart. */
#include "nvme.h"

int  nvme_smart_info(nvme_smart_t *out) { (void)out; return -1; }
