#!/usr/bin/env bash
set -eu
iso=${1:?expected a cryptroot test ISO}
source "$(dirname "$0")/../tools/qemu_boot.sh"

test_log=$(mktemp)
check_cpu() {
    local cpu=$1 expected=$2
    if ! qemu_boot "$test_log" "[XTS] PASS $expected" 20 -- \
        qemu-system-x86_64 -accel tcg -machine q35 -cpu "$cpu" -m 256M \
        -display none -nic none -serial stdio -monitor none -no-reboot -cdrom "$iso"; then
        tail -20 "$test_log"
        exit 1
    fi
    echo "cryptroot: $cpu $(grep -F '[XTS] PASS' "$test_log")"
}
check_cpu qemu64,-aes 'aes=0 avx=0 calls=0 sha=0'
check_cpu qemu64,+aes 'aes=1 avx=0 calls=132 sha=0'
check_cpu max,-sha-ni 'aes=1 avx=1 calls=132 sha=0'
check_cpu max,-avx 'aes=1 avx=0 calls=132'
check_cpu max,-ssse3 'aes=1 avx=1 calls=132 sha=0'
check_cpu max 'aes=1 avx=1 calls=132'
