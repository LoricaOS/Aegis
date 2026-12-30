#!/usr/bin/env bash
# Boot the kernel-only ISO through init-spawn with no root filesystem.
set -eu
ISO="${1:?usage: ktest.sh <kernel.iso> [Limine|Multiboot2]}"
source "$(dirname "$0")/qemu_boot.sh"

smoke_test ktest 30 "${2:-Limine}" \
    qemu-system-x86_64 -machine pc -smp 4 -cdrom "$ISO" -boot order=d \
    -display none -vga std -nodefaults -serial stdio -no-reboot -m 2048M \
    -device virtio-net-pci -device virtio-rng-pci -device virtio-gpu-pci
