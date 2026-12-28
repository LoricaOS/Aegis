# Native RTX 5070 firmware experiment

This x86-64 development profile exercises an assigned GB205 (10de:2f04)
in a diskless Q35 VM. Aegis loads the card's stock firmware, exchanges
messages with its GPU System Processor (GSP), and shuts it down. The host
provides PCI passthrough. No host NVIDIA driver, shared copy mailbox or
userspace graphics library participates in the guest's firmware calls.

The guest keeps a separate standard VGA display throughout. The compositor
still renders on the CPU. For the existing firmware display and the
Linux-assisted copy experiment, see [the display driver](nvidia.md).
For hardware submission directly from Aegis, see the separate
[native copy profile](nvidia-native.md).

## Build a local image

Use a fresh Aegis build directory and the [usual toolchain](../README.md).
Prepare an input directory containing the following uncompressed files.
The [linux-firmware manifest](https://kernel.googlesource.com/pub/scm/linux/kernel/git/firmware/linux-firmware.git/+/refs/tags/20251125/WHENCE#5885)
lists the GB205 aliases. Keep the [firmware license](https://kernel.googlesource.com/pub/scm/linux/kernel/git/firmware/linux-firmware.git/+/refs/tags/20251125/LICENCE.nvidia)
with the original images.

| Input basename | Source in linux-firmware |
| --- | --- |
| `fmc-570.144.bin` | `nvidia/gb202/gsp/` |
| `bootloader-570.144.bin` | `nvidia/gb202/gsp/` |
| `gsp-570.144.bin` | `nvidia/ga102/gsp/` |
| `LICENCE.nvidia` | repository root |

```sh
python3 tools/gen-config.py configs/nvidia_gsp_defconfig
make build/aegis-stripped.elf
python3 tools/nvidia-firmware.py /path/to/inputs build/nvidia.fw
export NVIDIA_FW="$PWD/build/nvidia.fw"
export LOCAL_KERNEL="$PWD/build/aegis-stripped.elf"
export LOCAL_KERNEL_SHA256="$(shasum -a 256 "$LOCAL_KERNEL" | cut -d' ' -f1)"
cd /path/to/LoricaOS-v2
make desktop-nvidia-iso NVIDIA_FW="$NVIDIA_FW"
```

The packer checks the pinned hashes, preserves every file and reserves 2 MiB
of scratch space. LoricaOS loads the resulting 66,088,960-byte file as the
fourth Limine module after the root filesystem, install image and Wi-Fi
firmware. The module stays out of the kernel, installed filesystem and
ordinary release images. No firmware is flashed.

## Exercise and interpret the test

1. Boot the image without an assigned card. Expect `no GB205`, followed
   by `released 16135 module pages`, and a working desktop. The same
   build accepts an ordinary image with no fourth module.
2. Use a dedicated QEMU Q35 guest with OVMF, standard VGA as the primary
   display and the idle GPU and its audio function assigned together on a
   PCIe root port. Keep the GPU option ROM disabled for this secondary
   device. Give the VM its own copy of OVMF variables and capture serial
   output. The development machine used 2 vCPUs, 3 GiB RAM, no disk and
   no network. The host cannot use the assigned card while the VM owns it.
3. Check the stages below independently. A boot to the desktop alone says
   nothing about the GPU outcome. Stop the VM before returning the device
   to the host.

| Serial evidence | What it proves |
| --- | --- |
| `FSP ready` | The firmware service processor reports ready with idle queues. |
| `FSP COT` with zero error | The card accepted the cold-boot request. |
| `GSP_INIT_DONE` | The GSP sent the initialization event over its DMA queue. |
| `static info verified` | The firmware returned a valid framebuffer region table. Treat ranges as candidates until allocation and mapping. |
| `RM alloc` | A private resource manager object was acknowledged. Check the class and returned status. |
| `FIFO entries` | The firmware supplied a complete engine table. Only listed host-driven copy engines have a discovered runlist. |
| `selected CE` | The physical capabilities identify an asynchronous engine eligible for system memory transfers. |
| `system page register` and `system page free` | GSP accepted and released a reserved 4 KiB guest RAM page. |
| `VRAM register` and `VRAM free` | Aegis reserved one aligned 64 KiB page from an eligible physical region. GSP accepted the starting page and byte length and confirmed release of the memory object. |
| `RM cycle verified` | The probe completed and the private client was released. |
| `unload acknowledged` | The GSP consumed and acknowledged the shutdown request. |
| `RISC-V halted` | The shutdown mailbox and processor halt bit both confirmed shutdown. |

Run `python3 test/nvidia_gsp_serial.py guest.serial` on one complete
guest log. It checks the ordered transactions and reports firmware journal
events separately. A registration ACK can have an empty payload. Each
memory object requires an explicit matching FREE with zero status.
The two registrations use the no-map flag. The test never writes a pattern
to the VRAM range or submits a copy. The firmware-created GPU virtual
address space remains empty.

The test uses a single pass through fresh command slots. There is no
background queue service. Timeouts, malformed replies and unsupported CPU
sequencer events stop the affected transaction. The driver restores the
PCI command register and keeps all DMA memory reserved until VM teardown
once a request could have reached the card, including on failure.

Set `CONFIG_NVIDIA_FIRMWARE=y` and leave `CONFIG_NVIDIA_GSP_TEST` off to
inspect the boot images and prepare the layout without starting GSP. Even
the test profile skips firmware startup on the adapter driving the boot
framebuffer. Both options default off.

## GB205 hardware results

Two boots of the same image on an ASUS 10de:2f04 (subsystem 1043:89f2)
passed the serial check, with the Linux host taking back the GPU between
boots. The GSP sent its ready event after 1,300 and 1,299 ms of polling.
The card reported 12,227 MiB usable capacity, one eligible 12,479,234,048-byte
region and a 16,384-byte fault method buffer requirement. It confirmed
both memory registrations and both explicit releases. The shutdown mailbox
reached `0x80000000` and CPUCTL reached `0x410`.

| Copy engine | Runlist | Physical capability bytes |
| --- | ---: | --- |
| CE0 | 0 | e3/03 |
| CE1 | 1 | e1/03 |
| CE4 | 13 | e2/03 |
| CE5 | 14 | e0/03 |
| CE7 | 16 | e0/03 |

The probe selected CE4 on this adapter. The native copy profile uses
the discovered capabilities and runlist each boot. The firmware journal
also reported an assertion at `0x0132d3b2` and Display Engine entries
`0x27` and `0x28` in both runs. Their effect on display operation remains
unknown. This experiment left display ownership with the virtual adapter.

## References

* Nouveau's [GB20x firmware selection](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/nvkm/subdev/gsp/gb202.c),
  [FSP transport](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/nvkm/subdev/fsp/gh100.c)
  and [GSP boot sequence](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/nvkm/subdev/gsp/gh100.c).
* NVIDIA 570.144 [RPC structures](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/570.144/src/nvidia/generated/g_rpc-structures.h),
  [static configuration](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/570.144/src/nvidia/inc/kernel/gpu/gsp/gsp_static_config.h)
  and [FIFO control definitions](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/570.144/src/common/sdk/nvidia/inc/ctrl/ctrl2080/ctrl2080fifo.h).
* The [tinygrad PCI implementation](https://github.com/tinygrad/tinygrad/blob/v0.15.0/tinygrad/runtime/support/nv/ip.py)
  provided a second R570 layout reference. It uses a different firmware build.
* Nouveau's [physical VRAM pool](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/nvkm/subdev/fb/r535.c)
  and NVIDIA's [GSP page list encoding](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/570.144/src/nvidia/src/kernel/vgpu/rpc.c#L2960-L2999)
  and [physical copy engine capabilities](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/570.144/src/nvidia/src/kernel/gpu/ce/kernel_ce.c#L545-L565).
