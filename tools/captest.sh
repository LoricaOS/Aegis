#!/usr/bin/env bash
# Aegis kernel capability/syscall test.
#
# Boots the test ISO (kernel + a minimal rootfs whose /bin/vigil is the
# freestanding test-init). The init prints "[KTEST]" result lines to serial.
# Pass = it reaches "[KTEST] DONE all-pass" and no "[KTEST] FAIL" appears —
# proving the kernel boots a user process and enforces the capability model
# (bootstrap POWER works, while independent children get no ambient authority).
set -u
ISO="${1:?usage: captest.sh <aegis-test.iso>}"
LOG="$(mktemp)"
HERE="$(cd "$(dirname "$0")" && pwd)"

# `[AEGIS] System halted.` is the last line the guest prints; the suite then
# idles until the ceiling, so stop QEMU as soon as the halt line lands.
bash "$HERE/qemu_boot.sh" "$LOG" "System halted" "${QEMU_TIMEOUT:-40}" -- \
    qemu-system-x86_64 -machine pc -smp 4 -cdrom "$ISO" -boot order=d \
    -display none -vga std -nodefaults -serial stdio -no-reboot -m 2048M \
    -device virtio-net-pci -device virtio-rng-pci -device virtio-gpu-pci || true

fails=$(grep -c "\[KTEST\] FAIL" "$LOG" || true)

# The service-tier laundering guards must be OBSERVED firing, not merely not
# crashing. test/exectest.caps declares `service DISK_ADMIN ADMIN_AUTH`; both are
# admin-gated, so cap_policy must refuse both and say so. Without this assertion
# a test fixture without the laundering policy could pass for the wrong reason.
guards=0
grep -q "refusing service-tier DISK_ADMIN for /bin/exectest" "$LOG" && guards=$((guards+1))
grep -q "refusing service-tier ADMIN_AUTH for /bin/exectest" "$LOG" && guards=$((guards+1))
if [ "$guards" != 2 ]; then
    echo "[captest] FAIL: service-tier laundering guards did not fire ($guards/2)"
    # Dump the serial log, not just CAP_POLICY lines: when the guest never gets
    # far enough to load policy, the useful evidence is everything before that
    # (and an empty log means it never booted at all).
    echo "----- CAP_POLICY lines -----"
    grep -a "CAP_POLICY" "$LOG" | sed 's/^/  /'
    echo "----- serial head -----"
    head -40 "$LOG" | sed 's/^/  /'
    echo "----- serial tail -----"
    tail -30 "$LOG" | sed 's/^/  /'
    rm -f "$LOG"
    exit 1
fi

# Require the actual ring-3 authority and lifecycle regressions to run, not just
# an all-pass line from an older or accidentally truncated test-init.
for marker in \
    "anonymous shared/private fork and protection" \
    "independent child empty and admin-drop cannot regrant" \
    "admin SELF denied + invalid legacy selectors preserve caller/parent authority" \
    "vfork shared VM control and empty authority" \
    "fresh exec policy and persistent spawn ceilings + AT_SECURE" \
    "exit_group-blocked-sibling (unwound)" \
    "exit_group-from-thread (parent woken)" \
    "thread-zombie reap (slots returned)" \
    "login scope adoption, escalation and isolation"
do
    if ! grep -Fq "[KTEST] PASS $marker" "$LOG"; then
        echo "[captest] FAIL: missing ring-3 regression: $marker"
        grep "\[KTEST\]" "$LOG" | sed 's/^/  /'
        echo "----- serial tail -----"
        tail -30 "$LOG" | sed 's/^/  /'
        rm -f "$LOG"
        exit 1
    fi
done

if grep -q "\[KTEST\] DONE all-pass" "$LOG" &&
   grep -q "\[NET6\] OK" "$LOG" && [ "$fails" = 0 ]; then
    echo "[captest] PASS: kernel booted test-init; capability model enforced"
    grep "\[KTEST\]" "$LOG" | sed 's/^/  /'
    rm -f "$LOG"
    exit 0
fi

echo "[captest] FAIL: test-init did not all-pass (FAIL lines: $fails)"
echo "----- [KTEST] lines + last 30 serial lines -----"
grep "\[KTEST\]" "$LOG" | sed 's/^/  /'
tail -30 "$LOG"
rm -f "$LOG"
exit 1
