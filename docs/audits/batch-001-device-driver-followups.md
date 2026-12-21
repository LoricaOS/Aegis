# Batch 001 device driver follow-ups

This repair batch covers AEG-0007 through AEG-0010 on `5e0d385`. The following findings are deferred for review.

| Potential issue | Evidence and next check |
|---|---|
| StorVSC can reuse its bounce buffer after a timeout | A completion wait can expire while the host may still be processing the request. The next operation reuses the same buffer. Check how a reset or cancellation can establish that the old I/O has finished before allowing another request. [StorVSC](../../kernel/drivers/storvsc.c) · [VMBus](../../kernel/drivers/vmbus.c) |
| StorVSC can continue after a failed initialization query | The version and property queries check for a received response and continue without checking its returned status. Check how initialization should handle an unsupported protocol version or rejected property query. [StorVSC initialization](../../kernel/drivers/storvsc.c) |
| StorVSC only discovers and addresses disks within the 32-bit SCSI LBA range | The driver uses READ CAPACITY(10) and READ/WRITE(10). Review how to handle the capacity sentinel and larger disks before adding the corresponding 16-byte commands. [StorVSC capacity and I/O](../../kernel/drivers/storvsc.c) |
| VirtIO PCI can map less than its notification capability covers | PCI discovery maps only the initial notification page and does not use the capability length. Review the range needed by supported queues and check offsets against that range when setting them up. [VirtIO PCI discovery](../../kernel/drivers/virtio_pci.c) · [Queue notifications](../../kernel/drivers/virtqueue.c) |
| Synchronous xHCI waits can consume HID and port-change events | The shared Event Ring reader now preserves Ethernet completions. Synchronous callers still bypass the polling logic that handles input and hotplug. Check how those events should be retained while a command or storage transfer owns the ring. [xHCI event handling](../../kernel/drivers/xhci.c) |
| A delayed xHCI completion can be mistaken for a later command or transfer | Command and storage waits can time out and then accept a completion with the same command type or slot and endpoint. Review TRB identity matching and controller or endpoint recovery after timeout. [xHCI synchronous waits](../../kernel/drivers/xhci.c) |
