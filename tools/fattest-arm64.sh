#!/usr/bin/env bash
# An empty FAT32 disk and a missing root both reach "no init". Require the
# selected backend to mount the disk and leave its test file readable.
set -euo pipefail
iso="${1:?usage: fattest-arm64.sh <aegis-arm64.iso>}"
source "$(dirname "$0")/qemu_boot.sh"
fw=$(arm64_firmware)
disk=$(mktemp)
trap 'cleanup; rm -f -- "$disk"' EXIT
truncate -s 48M "$disk"
mformat -i "$disk" -F -c 1 ::
mmd -i "$disk" ::bin

boot_test fattest-arm64 120 '[INIT] no init at /bin/vigil on root filesystem' \
    qemu-system-aarch64 -M virt,gic-version=3,acpi=off -cpu cortex-a72 -smp 4 -m 2048M \
    -bios "$fw" -cdrom "$iso" -drive "file=$disk,if=none,id=d0,format=raw" \
    -device virtio-blk-pci,drive=d0 -display none -nodefaults -serial stdio -no-reboot

if ! grep -aqF '[FAT] OK: mounted vblk0,' "$test_log" ||
   ! grep -aqF '[FAT] TEST mkdir/rmdir PASS' "$test_log" ||
   grep -aqE '\[FAT\] TEST .* FAIL|\[PANIC\]' "$test_log"; then
    tail -30 "$test_log"
    exit 1
fi
printf 'AEGIS FAT WRITE OK\n' | cmp - <(mtype -i "$disk" ::RENAMED.TXT)
echo '[fattest-arm64] PASS: mounted FAT32 root and read back the renamed file from disk'
