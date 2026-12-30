# GeForce RTX 5070 development driver

The x86-64 driver can follow a display that UEFI has already configured.
Limine passes the framebuffer to Aegis. The CPU draws into that framebuffer
and the GPU scans it out to the monitor. The driver reads the GPU timer and
display registers so the compositor can pace animations using the display
clock. It leaves the firmware mode and the software cursor in place.

## Build and check

Use the [kernel configuration instructions](../README.md) with the
`configs/nvidia_defconfig` profile, or enable `CONFIG_NVIDIA=y` with PCI and
the framebuffer console enabled. The normal profiles omit this driver.

```sh
python3 tools/gen-config.py configs/nvidia_defconfig
make
python3 test/nvidia_test.py
python3 test/procfs_test.py
```

Boot a LoricaOS development image built with that kernel. In a terminal run
`cat /proc/nvidia` twice. On a supported card the PTIMER value should advance.
With one matching progressive display, check that the previous blank timestamp
advances and the mode agrees with the desktop. A scanline can repeat between
individual reads. Check `cat /proc/display` for matching timing fields.
`backend framebuffer` and `cursor software` are expected.

A passthrough test used OVMF, Q35, two vCPUs and a physical ASUS RTX 5070
(`10de:2f04`, subsystem `1043:89f2`, BOOT0 `1b5000a1`) with its audio function.
With no emulated video adapter, a DisplayPort screen showed the desktop at
2560×1080. Firmware used a pitch of 16384 bytes, so pixel readers must skip
6144 bytes after each visible row. The programmed refresh was 59978 mHz.
This exercises the firmware handoff, display timing and interactive desktop.
It does not test a bare-metal boot or GPU rendering.

## Interfaces

* `device.c` owns PCI selection, BOOT0, MMIO mappings for chip identity and
  PTIMER, and serialization of register samples. Selection prefers a supported
  card containing the complete framebuffer in the first 256 MiB of BAR1.
  A secondary card can supply identity and timer diagnostics. A different
  primary display keeps its own timing.
* `display.c` owns GB205 head discovery and raster sampling. The four heads
  are checked at boot. Exactly one moving progressive raster must match the
  visible dimensions. Sampling reads Y before X to latch a coherent pair and
  rechecks the selected mode. The code never waits for a whole refresh.
* `/proc/nvidia` describes the detected device. `ptimer` is a raw counter.
  `scanline` counts from the start of the hardware raster, including blanking.
  The file reports `device none` when the probe finds no supported hardware.
* `/proc/display` adds two optional lines for the active screen.
  `refresh_millihz` is derived from the programmed pixel clock and frame
  totals. `vblank_ns` estimates the previous blank start using the current
  scan position and the kernel monotonic clock. These values can disappear
  on any read. Consumers should use a software timer when either value is
  missing or stale. This is a timing estimate, with no tear-free guarantee.

## Offscreen copy engine test

The separate `nvidia_copy_defconfig` profile runs a boot diagnostic under
QEMU. It needs a physical RTX 5070 on the **host**. Linux and NVIDIA's
resource manager provision a private copy channel, a 4 MiB VRAM mapping
with no CPU view, and 4 MiB of CPU-visible staging memory. Aegis receives
the two GPU virtual address ranges through a 2 MiB shared-memory PCI
device. This run uses virtual VGA and keeps the host driver attached.
The firmware display test above uses PCI passthrough in a separate VM.

* `memory.c` manages live ranges within each mapping. A heap has 64 slots.
  It reuses aligned gaps and rejects out-of-bounds slices and stale handles.
  The caller keeps heaps at stable addresses, serializes access, and retains
  live buffers until completion.
* `copy.c` encodes Blackwell CAB5 linear and rectangular copies. It checks
  the full span of both surfaces, including inter-row padding, and emits a
  flushed completion token for each transfer. The fence must be word-aligned
  and addressable with 40 bits.
* `copy_test.c` allocates the buffers, generates the test data and all 85
  command words per batch, requests submission, checks the returned fences
  and data, then frees the buffers. A timeout ends the test without reusing
  outstanding allocations. A missing mailbox skips the diagnostic.
* [The host runner](../test/nvidia_copy_qemu.py) accepts only the exact
  four test transactions against its own mappings. It checks an immutable
  snapshot of each guest packet and submits those same words on the physical
  GPU. It checks the device timeline, five completion tokens, the unchanged
  source and the destination against a CPU reference. No CPU pointer to the
  VRAM heap exists in this test.

Each batch uploads both the source and the initial guard pattern, copies
between GPU buffers and reads both buffers back. The three linear sizes are
4096, 65539 and 1048576 bytes. The fourth copies 64 rows of 2560 BGRX
pixels from 10240-byte rows to the observed 16384-byte firmware pitch.
Every byte of row padding and both outer guards must remain unchanged.

### Reproduce on a Linux KVM host

Build the Aegis kernel as above with `configs/nvidia_copy_defconfig` and
use the stripped ELF to build a LoricaOS v2 desktop live ISO with live
autologin. For the host runner use an x86-64 Linux machine with Python
3.11 or newer, QEMU, access to KVM, the NVIDIA driver and its UVM module,
and the RTX 5070 as device zero. The runner uses the pinned tinygrad
release's private channel API. It refuses other hardware or a simulated
interface. The host dependency stays outside the kernel and the ISO.

```sh
python3 -m venv /tmp/aegis-copy-env
/tmp/aegis-copy-env/bin/python -m pip install tinygrad==0.15.0
timeout 60 /tmp/aegis-copy-env/bin/python -u test/nvidia_copy_qemu.py \
    /path/to/loricaos-desktop.iso --ovmf /usr/share/OVMF --log copy.serial
```

Omit `--ovmf` for legacy BIOS. Success requires a host PASS, the
`[NV-COPY] PASS` record with 20 fences, and `[DOCK] ready` in a fresh serial
log. The host runner stops the VM after verification. For the offline tests
run `test/nvidia_memory_test.py`, `test/nvidia_copy_test.py`,
`test/nvidia_copy_guest_test.py` and `test/nvidia_copy_host_test.py` with
Python 3. They require a host C compiler and no GPU or tinygrad installation.

## Direct GPU assignment

The [GB205 firmware experiment](nvidia-gsp.md) runs on an RTX 5070
assigned exclusively to the guest. Aegis supplies the original firmware,
builds the page lists and exchanges messages directly with the GPU.
This path has no shared copy mailbox or host submission process.

The [native copy profile](nvidia-native.md) extends the same boot sequence.
Aegis creates its own page tables and channel, submits CAB5 commands to the
assigned card, and verifies a 2560×1080 image and its row padding by DMA.
The [persistent profile](nvidia-native.md#persistent-operation) keeps a
copy channel and firmware service alive alongside Lumen. Read
`/proc/nvidia` to follow submissions, completions and verified bursts.
The [compute profile](nvidia-compute.md) creates a CEC0 channel on GR0
and checks three SM120 integer vector additions. The optional
[math profile](nvidia-compute.md#persistent-fp32-compute) keeps that channel
open through the desktop session alongside the copy queue. The worker checks
both FP32 sums and matrix products and exposes completion counts in
`/proc/nvidia`.
The [tensor profile](nvidia-compute.md#resident-matrix-products) uses both
queues to run tiled FP32, FP16 Tensor Core and weight-only Q4_0 products
in VRAM. It can exercise an attention projection from a local GGUF sample.

## Native driver work remaining

The framebuffer still belongs to firmware. Its padding and adjacent VRAM
are unavailable for general allocations. The resident worker owns the
offscreen queues. Desktop use still needs a display handoff, a compositor
submission interface and recovery after channel faults. The compositor
draws on the CPU. Keep the test mailbox out of the desktop path.

## Register references

* [NVIDIA CA7D display class](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/main/src/common/sdk/nvidia/inc/class/clca7d.h) defines the pixel clock and raster fields.
* [Nouveau GB20x display state](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/nvkm/engine/disp/gb202.c#L78-L153) describes the armed state mirror and head stride.
* [Nouveau raster sampling](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/nvkm/engine/disp/gv100.c#L257-L263) gives the vertical and horizontal read order.
* [Nouveau timer registers](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/nvkm/subdev/timer/regsnv04.h) and the [chipset table](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/nvkm/engine/device/base.c) cover PTIMER and the chip ID.
* [NVIDIA CAB5 methods](https://github.com/NVIDIA/open-gpu-doc/blob/master/classes/dma-copy/clcab5.h) define the copy engine packet fields.
* [Nouveau GB20x classes](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/nvkm/subdev/gsp/rm/gb20x.c) and [channel setup](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/nvkm/subdev/gsp/rm/r570/fifo.c) describe the native resource-manager path.
* [tinygrad 0.15.0](https://pypi.org/project/tinygrad/0.15.0/) supplies the test host's NVIDIA RM and queue interface.
