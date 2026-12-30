#!/usr/bin/env bash
# Boot test-init from either the ISO module or a virtio-blk root disk.
set -eu
ISO="${1:?usage: captest-arm64.sh <kernel.iso> [disk.img]}"
source "$(dirname "$0")/qemu_boot.sh"
FW=$(arm64_firmware)
name=captest-arm64
machine=virt,gic-version=3
disk="${2:-}"
set --
if [[ -n $disk ]]; then
    name=vblktest-arm64
    # PCI enumeration needs the device tree. Some UEFI builds otherwise
    # expose only ACPI tables, leaving the virtio-blk PCI device invisible.
    machine=$machine,acpi=off
    set -- -drive "file=$disk,if=none,id=d0,format=raw,snapshot=on" -device virtio-blk-pci,drive=d0
fi

cap_test "$name" 150 \
    qemu-system-aarch64 -M "$machine" -cpu cortex-a72 -smp 4 -m 2048M \
    -bios "$FW" -cdrom "$ISO" "$@" \
    -object rng-random,id=rng0,filename=/dev/urandom \
    -global virtio-mmio.force-legacy=false \
    -device virtio-rng-device,rng=rng0 \
    -display none -nodefaults -serial stdio -no-reboot
