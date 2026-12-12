# Batch 001 timing and I/O follow-ups

These observations came from work on AEG-0023 through AEG-0032 based on `871e996`. They are deferred for review.

| Potential issue | Evidence and next check |
|---|---|
| Nonblocking vector writes can still wait | `sys_write` sets the task's `write_nonblock` flag for the backend. `sys_writev` calls the same backend without setting it. Compare both calls against a full nonblocking pipe. [I/O syscalls](../../kernel/syscall/sys_io.c) |
| Raw reads can return before a multi-byte minimum | The raw line discipline returns one byte for any positive `VMIN`. Check a read with a larger minimum, including the interbyte timeout when `VTIME` is positive. [TTY reads](../../kernel/tty/tty.c) |
| The keyboard console ignores first-byte timeouts | With `VMIN=0`, the console backend still polls the keyboard immediately. Check the behavior expected by console users before changing it. [Console input](../../kernel/fs/kbd_vfs.c) |
| Relative sleeps can end early | `sys_nanosleep` drops the fractional part of a 10 ms tick and only rounds up requests shorter than one tick. Compare 15 ms and 25 ms requests with the monotonic clock at different tick phases. [Time syscalls](../../kernel/syscall/sys_time.c) |
| Pi 5 housekeeping counts interrupts | The fan governor and boot watchdog count delivered interrupts. Measure their actual cadence during delayed timer delivery. [Timer](../../kernel/arch/arm64/timer.c) · [Watchdog](../../kernel/arch/arm64/main.c) |
| RP1 Ethernet may miss a late link or speed change | The probe samples link state only at boot and relies on the existing GEM speed and duplex settings. Check late cable insertion and renegotiation at different speeds. [RP1 Ethernet](../../kernel/arch/arm64/native/rp1.c) |
| RP1 setup can retain resources after failure | A partial ring allocation leaves earlier allocations in place. GEM setup also enables DMA and logs success without checking the result of `netdev_register`. Check cleanup after each failed allocation and when the device table is full. [GEM setup](../../kernel/arch/arm64/native/rp1.c) · [Registration](../../kernel/net/netdev.c) |
| MAC mailbox requests retain a page | `vc_get_mac` allocates a request page with no release on completion. Establish when VideoCore has finished accessing the buffer, including after a timeout. [VideoCore mailbox](../../kernel/arch/arm64/native/vc_mailbox_fb.c) |
| VirtIO completion ordering needs review on ARM64 | The shared used-ring reader uses a compiler barrier with an x86 ordering rationale. Check the DMA mapping attributes and read ordering on ARM64 before changing the common queue code. [Virtqueue](../../kernel/drivers/virtqueue.c) |
| Boot metadata assumes complete records | The Multiboot2 parser advances using supplied tag and memory-map lengths. The ramdisk loader probes the ext2 superblock even for a very short first module. Check the inputs supported by each bootloader before changing early-boot error handling. [Multiboot2](../../kernel/arch/x86_64/arch_mm.c) · [Ramdisk](../../kernel/drivers/ramdisk.c) |
