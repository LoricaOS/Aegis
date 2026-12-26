# Native Raspberry Pi 5 boot

Stock Pi 5 firmware loads the kernel image. `boot_probe.S` enters EL1,
enables the MMU and calls `kernel_main_native()` in `native_entry.c`.
The native and Limine paths then use `kernel_main_arm64()` in
[`../main.c`](../main.c). Both builds use the source list and Kconfig
filters in [`tools/arm64.mk`](../../../../tools/arm64.mk).

## Build and stage the kernel

Run these commands from the repository root with GNU Make, Python 3,
the AArch64 GNU toolchain and the same Kconfig setup as the main build.

```sh
make -f Makefile.pi5native kernel
make -f Makefile.pi5native sdcard
```

The first command creates `build/pi5native/pi5-kernel.img`. The second
stages `kernel_2712.img` and `config.txt` in `build/pi5native/sdcard/`.
It leaves the SD card untouched. For a bare-metal cross toolchain, pass
`CC=aarch64-elf-gcc LD=aarch64-elf-ld NM=aarch64-elf-nm OBJCOPY=aarch64-elf-objcopy`
to either command. Use `BUILD=build/pi5-debug` to keep a separate image.

Copy the staged files and a matching `bcm2712-rpi-5-b.dtb` to the FAT32
boot partition. Keep `pciex4_reset=0` so the firmware leaves the RP1 link
up. With only the kernel and device tree, expect the **no init found**
panic. Read boot messages on the debug UART at 115200 8N1.

For a full boot, provide an AArch64 ext2 image containing `/bin/vigil`
as `rootfs.ext2` alongside the kernel. Use `CONFIG_FS_EXT2=y` and add
this line to the boot partition's `config.txt` after staging.

```ini
initramfs rootfs.ext2 followkernel
```

The firmware records the image range in the device tree. Aegis exposes
the image as `ramdisk0` and mounts it as root. The native command line
defaults to `boot=graphical`.

## Optional NVMe and diagnostics

**The default boot skips the external PCIe slot because NVMe initialization
can hang.** RP1 on pcie2 remains available for the fan, Ethernet and USB.
To try the external slot, keep `dtparam=pciex1` in `config.txt`, use
`CONFIG_NVME=y`, and build with the storage option.

```sh
make -f Makefile.pi5native sdcard NATIVE_STORAGE=1
```

This probes pcie1, configures DMA for the Broadcom controller and calls
the shared NVMe driver. Success registers `nvme0`. Boot continues with
the usual root selection and no automatic watchdog. NVMe is not a root
candidate. A firmware module takes priority, followed by virtio-blk when
there is no module. Repeat the same build options when staging an image.
Omitting them rebuilds the default kernel.

For serial diagnostics, use `NATIVE_TEST_STOP=N`. The kernel prints a
marker and waits at the selected stage. For example, to inspect PCIe
enumeration with verbose driver output, run

```sh
make -f Makefile.pi5native sdcard NATIVE_TEST_STOP=6 EXTRA_CFLAGS=-DAEGIS_DEBUG
```

| N | Last step before waiting |
| --- | --- |
| 1 | Device tree and memory region discovery |
| 2 | Physical memory initialization and region dump |
| 3 | Virtual memory initialization and UART remapping |
| 4 | Kernel VA allocator, late PMM and user access self-test |
| 5 | GIC and timer initialization |
| 6 | Broadcom pcie1 probe, before NVMe driver initialization |
| 7 | NVMe probe, LBA 0 and 1 reads, and GPT scan if a disk was found |

Stage 7 implies `NATIVE_STORAGE=1`. Legacy values above 7 continue to
boot with storage enabled unless explicitly set to `NATIVE_STORAGE=0`.
These legacy boots disarm the watchdog before starting init. For a
normal storage-enabled boot, use `NATIVE_STORAGE=1` alone.

Diagnostic stops arm the watchdog after virtual memory initialization,
so stops 1 and 2 wait indefinitely. A stalled board after that point
resets in about 16 seconds. During a running boot, timer ticks refresh
the watchdog for about three minutes. `NATIVE_WATCHDOG=1` enables this
reset loop separately. `NATIVE_KVATEST=1` runs the allocator self-test.
Reserve `NATIVE_REPRO=1` for a test root filesystem because it starts
`/bin/sh` as init, injects commands and enables the watchdog.

## Earlier PCIe investigation

The external PCIe link trained and an NVMe SSD enumerated on a real
Pi 5 on 2026-07-17. That milestone established discovery only.

For a long stretch this looked like a Broadcom PCIe bring-up problem: every
MMIO register read (rescal STATUS, RC vendor/device ID, MISC_CTRL, …) came
back as a fixed garbage value, and the link never trained. Six
register-sequencing hypotheses and a U-Boot-chainload research detour all
came up empty.

The actual root cause was in `../vmm.c`'s `map_page_in()`: it installed a
fresh leaf PTE with only `dsb ishst` and **no `TLBI` + `ISB`**. That's fine
for a genuine first-ever mapping, but not when a VA previously held a live
translation torn down without its own TLBI (early-boot idmaps, VA reuse via
the kva freelist), and it never synchronized the walker for the caller's
next load. So every `kva_map_mmio()`'d MMIO page was read through a stale
cached translation — a bit-perfect-correct PTE still returned garbage. The
native RPi5 path was simply the first code in the tree to heavily use
`kva_map_mmio()`, so the latent bug surfaced here first. Fixed in commit
`d88ba23` with the full `STR → DSB ISHST → TLBI VAAE1IS → DSB ISH → ISB`
sequence.

## Open GIC readback issue

`GICD_IIDR` at phys `0x7fff9008` reads `0xffffffff` (real-Linux devmem:
`0xEB010042`), through both `arch_dmap` and `kva_map_mmio`, even though the
GIC works for interrupts. Leading theory: `vmm_init()`'s "map all reported
RAM as Normal-cacheable" pass sweeps the GIC's device page into a cacheable
alias because the DTB `memory` node doesn't strictly exclude MMIO holes.
Fix would be to build the cacheable-RAM map from DRAM banks only and treat
all `0x10_xxxx_xxxx` SoC/AXI ranges as Device. Does not currently block
anything.
