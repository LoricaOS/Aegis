#!/usr/bin/env python3
"""Verify USB storage connection sequence and /proc row framing."""
from c_source import kernel_function, run_host_c

source = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
#define XHCI_MSC_MAX 8
static uint32_t s_storage_events[XHCI_MSC_MAX];
"""
for name in ("xhci_storage_event", "storage_arrived", "storage_removed"):
    source += kernel_function("kernel/drivers/xhci.c", name)
for name in ("pfs_end","pfs_finish","pfs_bput","pfs_bnum","pfs_bdec","gen_usb_events"):
    source += kernel_function("kernel/fs/procfs.c", name)
source += r"""
int main(void)
{
    char buf[100];
    assert(!xhci_storage_event(8));
    storage_arrived(1);
    storage_arrived(5);
    uint32_t old=xhci_storage_event(5);
    assert(old==5);
    storage_removed(5,old,0);
    assert(xhci_storage_event(5)==4);
    storage_arrived(5);
    storage_removed(5,old,1); /* delayed eject after a swap */
    assert(xhci_storage_event(5)==9);
    storage_removed(1,xhci_storage_event(1),1);
    storage_removed(1,xhci_storage_event(1),0); /* unplug after success */
    const char *rows="0 0\n1 6\n2 0\n3 0\n4 0\n5 9\n6 0\n7 0\n";
    assert(gen_usb_events(buf,sizeof(buf))==strlen(rows));
    assert(!strcmp(buf,rows));
    for (unsigned n=1; n<=sizeof(buf); n++) {
        unsigned used=gen_usb_events(buf,n);
        assert(used<n && !buf[used] && (!used || buf[used-1]=='\n'));
        assert(!strncmp(buf,rows,used));
    }
    return 0;
}
"""
run_host_c(source)
print("USB slots, reconnect, delayed eject, unsafe removal and /proc framing PASS")
