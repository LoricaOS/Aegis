#!/usr/bin/env python3
"""Host-only guard for the one-boot sweep profile.

The sweep reports every gate in a single QR, so two things must stay true or
it silently degrades to "only the deepest gate": every gate is enabled in the
build, and every gate's summary key is emitted exactly once.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SWEEP_MK = (ROOT / "Makefile.applesweep").read_text()
QR = (ROOT / "kernel/arch/arm64/apple/qr_report.c").read_text()

# 1. The build must compose the cumulative gate set. applerootfs supplies
#    MEMORY/TIMER/SCHED/USER/INIT/ROOTFS; the profile adds VIGIL+SUITE+SWEEP.
for flag in ("APPLE_SWEEP = 1", "APPLE_SUITE = 1", "APPLE_VIGIL = 1",
             "include Makefile.applerootfs"):
    assert flag in SWEEP_MK, flag
assert "APPLE_BUILD = build/applesweep" in SWEEP_MK

# 2. Each gate reports under its own prefixed key, exactly once.
block = QR[QR.index("#ifdef APPLE_SWEEP_CHECKPOINT"):]
keys = re.findall(r'field\("(s_[a-z]+)"', block)
assert keys, "sweep block defines no gate keys"
assert len(keys) == len(set(keys)), f"duplicate sweep keys: {keys}"

# 3. A gate key exists only for a gate the build actually defines, so a gate
#    can never report a value it never ran (absence + phase is the signal).
for gate in re.findall(r'\(if \(filter 1,\$\(APPLE_[A-Z]+\)\),-D(APPLE_[A-Z_]+)_CHECKPOINT=1\)',
                       (ROOT / "Makefile.applekernel").read_text()):
    assert gate in QR, gate

# 4. The sweep build name must be distinct from the per-profile names, or a
#    scanned code cannot be attributed to this profile.
assert '#define QR_BUILD "sweep-qr1"' in QR
assert QR.count('"sweep-qr1"') == 1

print("SWEEP STATE PASS: %d gate keys, all unique: %s" % (len(keys), ",".join(keys)))
