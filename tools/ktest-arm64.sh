#!/usr/bin/env bash
# Boot the kernel-only UEFI/Limine ISO on QEMU virt.
set -eu
ISO="${1:?usage: ktest-arm64.sh <aegis-arm64.iso>}"
source "$(dirname "$0")/qemu_boot.sh"
FW=$(arm64_firmware)

smoke_test ktest-arm64 120 GICv3 \
    qemu-system-aarch64 -M virt,gic-version=3 -cpu cortex-a72 -smp 4 -m 2048M \
    -bios "$FW" -cdrom "$ISO" \
    -display none -nodefaults -serial stdio -no-reboot
