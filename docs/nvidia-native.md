# Native RTX 5070 copy queue

The x86-64 `configs/nvidia_native_defconfig` profile runs a hardware copy
test at boot on a directly assigned GB205. Aegis loads the original
NVIDIA 570.144 firmware, owns the address space and copy channel, builds
the command stream and submits it through the card's doorbell. The host
provides PCI passthrough. This build excludes the older shared-memory
runner. No Linux NVIDIA driver or submission helper runs in the guest.

## Reproduce

1. Use the [firmware inputs and build steps](nvidia-gsp.md#build-a-local-image)
   with `configs/nvidia_native_defconfig` in place of
   `configs/nvidia_gsp_defconfig`. Build in a fresh directory.
2. Use the [secondary GPU setup](nvidia-gsp.md#exercise-and-interpret-the-test)
   with a full-sized, prefetchable 64-bit BAR1. The test machine had a 16 GiB
   aperture. Its OVMF command line included
   `-fw_cfg name=opt/ovmf/X-PciMmio64Mb,string=65536`. Standard VGA must
   drive the guest desktop. Assign both PCI functions exclusively to the
   VM, leave the GPU option ROM disabled and capture a fresh serial log.
3. After the dock appears, stop the VM and return the adapter to the host.
   Run the following checker from the Aegis source tree.

```sh
python3 test/nvidia_gsp_serial.py --copy guest.serial
```

The verifier requires a single boot, the private RM object sequence,
physical engine selection, valid memory ranges, every data check,
channel retirement, page directory removal, GSP halt and a working
desktop. A PCI identity, a firmware response or a fence alone cannot
establish a successful transfer. The verifier rejects host-assisted
copy logs. It prints asynchronous firmware journal reports separately.

## What runs on the card

* [Memory setup](../kernel/drivers/nvidia/gsp_native.c) reserves contiguous
  64 KiB multiples from the eligible pool. A 128 KiB reservation holds 21
  pages of [page tables](../kernel/drivers/nvidia/gsp_mmu.c), another 64 KiB
  holds the channel instance and USERD, and 30 MiB holds the test surfaces.
  Only tables and control pages get CPU mappings through BAR1. Aegis
  temporarily selects physical addressing with the per-function BAR1
  control and verifies restoration before reporting successful teardown.
* The GPU sees a 64 KiB coherent guest RAM range followed by the VRAM
  data range within a 32 MiB window. Each small-page leaf covers 2 MiB.
  Command storage and staging occupy disjoint allocations. The fault
  method buffer has separate physical backing outside this window.
* [Channel setup](../kernel/drivers/nvidia/gsp_channel.c) creates a CA6F
  GPFIFO, binds the selected engine and creates a CAB5 object. Aegis
  schedules the channel and uses the returned work token and runlist.
* [Submission](../kernel/drivers/nvidia/gsp_submit.c) accepts live buffers
  from the two mapped heaps. One synchronous submission contains one to
  seven checked blits. Each has a distinct, flushed completion value.
  The CPU publishes the commands and descriptor before writing GPPut,
  reads GPPut back, then rings the doorbell. Completion permits reuse of
  the pushbuffer and fence slots. A timeout, incorrect completion or failed
  GPPut readback retires the queue. The backing stays pinned through VM
  teardown even on failure.

## Expected hardware results

The [diagnostic](../kernel/drivers/nvidia/gsp_copy_test.c) starts with three
five-command batches. It uploads source and guard bytes, executes a
VRAM-to-VRAM copy and downloads both buffers. Sizes are 4,096 bytes,
8,195 bytes and 31 rows of 320 bytes at a destination pitch of 512 bytes.
The CPU regenerates the reference and checks both buffers and all guards.

The last case recreates the dimensions and pitch of Fishbowl's firmware
framebuffer in offscreen VRAM. The source has 10,240 bytes per row and
the destination has 16,384. Streaming both surfaces into VRAM takes 585
uploads of 48 KiB each. One pitched command copies the 2560×1080 image.
Another 585 transfers read both surfaces back. The comparison covers
11,059,200 bytes of source, 11,059,200 destination image bytes and
6,635,520 bytes of untouched destination padding.

```text
[NV-GSP] native frame 2560x1080 pitch=16384 bytes=11059200 source=ok padding=ok
[NV-GSP] native CAB5 PASS submissions=1174 fences=1186 wraps=2
```

Two independent Q35 boots of the same image on Fishbowl's ASUS RTX 5070
passed these checks. Both used CE4 on runlist 13. Both also reported
the same unresolved firmware assertion at `0x0132d3b2` and Display Engine
entries `0x27` and `0x28` as the earlier firmware-only experiment.

## Persistent operation

Use `configs/nvidia_persistent_defconfig` with the same firmware and Q35
setup above. This profile starts firmware and opens its private channel
after the kernel loads `/bin/vigil`, before userspace starts running. A
missing or invalid init image can halt boot without leaving the assigned
GPU running firmware. After the scheduler starts, a single [worker](../kernel/drivers/nvidia/gsp_worker.c)
services the GSP receive queue and runs [offscreen transfers](../kernel/drivers/nvidia/gsp_live.c).
The boot-only profile remains available for the full-size synchronous test.
Both profiles are disabled by default.

1. Wait for Lumen and the dock to appear. Open Quick Terminal with
   Ctrl+Alt+T. Run `cat /proc/nvidia` twice several seconds apart. Check
   that `copy_engine active` and the issued, retired, fence and verified
   burst counts agree with the serial log. A virtual primary screen should
   report `firmware_fb no` for the 5070.
2. Let the desktop run for at least 20 seconds. Request a normal shutdown
   through the desktop or the QEMU monitor's `system_powerdown`. Let
   the guest finish. Killing QEMU skips the shutdown evidence.
3. Run `python3 test/nvidia_gsp_serial.py --persistent guest.serial`.
   The verifier requires eight queued submissions before retirement,
   progress after dock readiness, two ring wraps, consistent byte and
   fence totals, confirmed release and a guest halt or reboot.

### Queue contract

The kernel caller serializes a channel. `nv_ce_enqueue` accepts up to seven
blits in one batch and immediately returns a 64-bit ticket. A full queue
returns zero without publishing anything. Each of the eight outstanding
batches owns a separate pushbuffer and completion words. Keep all data
buffers live and unchanged until retirement. `nv_ce_poll` checks every
completion through the requested ticket in issue order. It returns zero
while pending and one on completion. Both functions return a negative
value on error. A timeout, incorrect fence or failed GPPut readback
disables further submission on the affected queue. The blocking
`nv_ce_submit` wrapper serves the boot diagnostic.

The 32-bit hardware values can cycle independently of the software ticket.
Retirement and clearing the slot precede reuse. The host fixtures cross
both the hardware value rollover and the 32-bit software count boundary.

Each burst submits eight independent batches before the first poll. Each
batch uploads two 2,048-byte surfaces, copies seven rows of 160 bytes at
a destination pitch of 256 bytes and downloads both surfaces. The worker
checks the original data, returned source, destination and guards. One
verified burst accounts for 40 fences and 8,960 bytes of VRAM-to-VRAM
payload. It sleeps between enqueue and poll. After the first 128 bursts,
the worker reduces diagnostic traffic to about one burst per second,
continuing to service firmware events between copies.

The normal power path requests a drain after the filesystem sync and
outside the filesystem lock. The worker completes outstanding reads,
retires the channel, detaches its page directory, restores BAR1, releases
the RM client, unloads firmware and checks for GSP halt. CPU views are
removed while DMA backing stays reserved until VM teardown. Unsupported
events and failed transfers stop the service. Automatic recovery and
resubmission require future work.

### Scope

The physical GPU performs offscreen copies. Virtual VGA drives the guest
desktop and Lumen still renders on the CPU. The tests establish no primary
display handoff, compute dispatch, bare-metal support or throughput figure.

## References

* NVIDIA R570 [BAR1 controls](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/570.144/src/common/inc/swref/published/hopper/gh100/dev_vm.h#L66-L82),
  [CA6F channel layout](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/570.144/src/common/sdk/nvidia/inc/class/clca6f.h)
  and [tracking semaphore retirement](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/570.144/kernel-open/nvidia-uvm/uvm_channel.c#L160-L202).
* [NVIDIA CAB5 methods](https://github.com/NVIDIA/open-gpu-doc/blob/master/classes/dma-copy/clcab5.h),
  [Nouveau page directory controls](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/nvkm/subdev/gsp/rm/r535/vmm.c)
  and [R570 channel parameters](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/nvkm/subdev/gsp/rm/r570/fifo.c).
