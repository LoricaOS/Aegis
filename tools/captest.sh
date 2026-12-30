#!/usr/bin/env bash
# Boot the kernel with test-init as /bin/vigil and check the ring-3 suite.
set -eu
ISO="${1:?usage: captest.sh <aegis-test.iso>}"
source "$(dirname "$0")/qemu_boot.sh"

cap_test captest 40 \
    qemu-system-x86_64 -machine pc -smp 4 -cdrom "$ISO" -boot order=d \
    -display none -vga std -nodefaults -serial stdio -no-reboot -m 2048M \
    -device virtio-net-pci -device virtio-rng-pci -device virtio-gpu-pci
