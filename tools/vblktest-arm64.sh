#!/usr/bin/env bash
# Boot the same test-init as captest, this time from a virtio-blk disk.
set -u
ISO="${1:?usage: vblktest-arm64.sh <aegis-arm64.iso> <disk.img>}"
DISK="${2:?usage: vblktest-arm64.sh <aegis-arm64.iso> <disk.img>}"
exec bash "$(dirname "$0")/captest-arm64.sh" "$ISO" "$DISK"
