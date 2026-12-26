#!/bin/sh
# Exercise the real arm64 FDT reader against three QEMU virt hardware layouts
# and a malformed-property fixture. The Limine+edk2 boot path uses ACPI.
set -eu

tmp=$(mktemp -d "${TMPDIR:-/tmp}/aegis-fdt.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

for test in fdt_test fdt_crafted_test; do
    "${HOSTCC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -UNDEBUG \
        -DFDT_HOSTTEST -Ikernel/arch/arm64 \
        "test/$test.c" kernel/arch/arm64/fdt.c -o "$tmp/$test"
done

qemu-system-aarch64 -display none -nodefaults -cpu cortex-a72 -smp 4 -m 256M \
    -machine "virt,gic-version=3,dumpdtb=$tmp/virt.dtb"
qemu-system-aarch64 -display none -nodefaults -cpu cortex-a72 -smp 2 -m 512M \
    -machine "virt,gic-version=3,virtualization=on,highmem=off,dumpdtb=$tmp/low.dtb"
qemu-system-aarch64 -display none -nodefaults -cpu cortex-a72 -smp 4 -m 256M \
    -machine "virt,gic-version=3,secure=on,dumpdtb=$tmp/dual-uart.dtb"

"$tmp/fdt_test" "$tmp/virt.dtb" "$tmp/low.dtb" "$tmp/dual-uart.dtb"
"$tmp/fdt_crafted_test"
