#!/usr/bin/env bash
# PVH direct boot with a virtio-mmio root disk, no ACPI or PCI.
set -eu
ELF="${1:?usage: captest-microvm.sh <aegis.elf> <rootfs.img>}"
IMG="${2:?usage: captest-microvm.sh <aegis.elf> <rootfs.img>}"
source "$(dirname "$0")/qemu_boot.sh"

cap_test captest-microvm 120 \
    qemu-system-x86_64 -machine microvm \
    -global virtio-mmio.force-legacy=false \
    -kernel "$ELF" -append "boot=text" \
    -drive id=root,file="$IMG",format=raw,if=none,snapshot=on \
    -device virtio-blk-device,drive=root \
    -object rng-random,id=rng0,filename=/dev/urandom \
    -device virtio-rng-device,rng=rng0 \
    -display none -nodefaults -serial stdio -no-reboot -m 512M
