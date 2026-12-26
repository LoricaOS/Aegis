#!/usr/bin/env python3
"""Check the boot harnesses reject missing evidence without running QEMU."""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from c_source import ROOT

# Construct the simulation from guest output statements, not the list
# maintained by the checker. Either side dropping a test must be visible.
GUEST = "\n".join((ROOT / "test" / f).read_text() for f in ("init.c", "exectgt.c"))
MARKERS = re.findall(r'"\[KTEST\] PASS ([^"\\]+)\\n"', GUEST)
X86_ONLY = "interrupt user DF preserved"
ARM_ONLY = "fp-survives-switch"
if len(set(MARKERS)) != len(MARKERS) or not {X86_ONLY, ARM_ONLY} <= set(MARKERS):
    raise AssertionError("duplicate or missing architecture-specific guest results")
GUARDS = (
    "[CAP_POLICY] WARN: refusing service-tier DISK_ADMIN for /bin/exectest — admin-gated",
    "[CAP_POLICY] WARN: refusing service-tier ADMIN_AUTH for /bin/exectest — login only",
)
START = "[KTEST] init running"
DONE = "[KTEST] DONE all-pass"
EXIT = "[INIT] PID 1 exited with status 0 — halting"
LIMINE = "[BOOT] protocol: Limine"
GIC = "[GIC] OK: GICv3 dist@8000000 redist@80a0000 (builtin)"
SMP = "[SMP] OK: 4 CPUs online"
EMPTY = "[VFS] WARN: no root filesystem found"
ARM_EMPTY = "[VFS] WARN: no ramdisk or virtio-blk root found"
HALT = "[cpu2 t12.34] [AEGIS] System halted."
NO_INIT = "[cpu0 t0.09] [INIT] no init at /bin/vigil on root filesystem"


with tempfile.TemporaryDirectory(prefix="aegis-captest-harness-") as tmp:
    tmp = Path(tmp)
    logs = tmp / "boot logs"
    logs.mkdir()
    for emulator in ("qemu-system-x86_64", "qemu-system-aarch64"):
        shim = tmp / emulator
        shim.write_text("""#!/bin/sh
if [ -n "$WAIT_PID" ]; then
    echo $$ > "$WAIT_PID"
    exec sleep 10
fi
exec cat "$CAPTEST_FIXTURE"
""")
        shim.chmod(0o755)
    firmware = tmp / "firmware.fd"
    firmware.touch()
    fixture = tmp / "serial.log"
    env = dict(os.environ, PATH=f"{tmp}{os.pathsep}{os.environ['PATH']}",
               TMPDIR=str(logs), QEMU_EFI=str(firmware), QEMU_TIMEOUT="3",
               CAPTEST_FIXTURE=str(fixture), WAIT_PID="")
    cases = 0

    def check(script, args, label, lines, success, *, direct=None):
        global cases
        fixture.write_bytes(("\r\n".join(lines) + "\r\n").encode())
        if direct:
            cmd = ["bash", ROOT / "tools/check-captest.sh", direct, fixture]
        else:
            cmd = ["bash", ROOT / "tools" / script, "unused-test.iso", *args]
        result = subprocess.run(cmd, env=env, cwd=tmp, capture_output=True, text=True, timeout=6)
        verdict = "] PASS:" if success else "] FAIL:"
        if result.returncode != (0 if success else 1) or verdict not in result.stdout:
            raise AssertionError(
                f"{script}: {label}: exit {result.returncode}\n"
                f"{result.stdout}{result.stderr}"
            )
        cases += 1

    for script, args, platform in (
        ("captest.sh", [], LIMINE),
        ("captest-arm64.sh", [], GIC),
        ("captest-microvm.sh", ["unused.img"], "[BOOT] protocol: PVH"),
        ("vblktest-arm64.sh", ["unused.img"], GIC),
    ):
        name = Path(script).stem
        other = X86_ONLY if platform == GIC else ARM_ONLY
        device = "vblk0" if args else "ramdisk0"
        readiness = [
            platform, "[SMP] OK: 1 CPUs online" if name == "captest-microvm" else SMP,
            "[RNG] OK: virtio-rng mixed 64 bytes",
            f"[EXT2] OK: mounted {device}, 1024 blocks, 1024 inodes",
            "[CAP_POLICY] OK: anchor/protected-tree invariant holds (3 anchors)",
        ]
        if name == "captest":
            readiness.append("[NET6] OK: link-local NDP/ICMPv6 + UDP loopback")
        results = [f"[KTEST] PASS {m}" for m in MARKERS if m != other]
        evidence = [*readiness, START, "ok", *GUARDS, "[KTEST] exec-target running", *results]
        lines = [*evidence, DONE, EXIT, HALT]
        check(script, args, "complete evidence", lines, True)
        check(script, args, "failed test", [*lines, "[KTEST] FAIL example"], False)
        check(script, args, "empty suite", [*readiness, START, DONE, EXIT, HALT], False)
        # Run all individual omissions directly to avoid an emulator startup
        # and serial polling delay for every one of the hundreds of cases.
        for i, line in enumerate(lines):
            check(script, args, f"missing {line}", lines[:i] + lines[i+1:], False, direct=name)
        for label, content in (
            ("duplicate result", [*evidence, results[0], DONE, EXIT, HALT]),
            ("wrong architecture", [*evidence, f"[KTEST] PASS {other}", DONE, EXIT, HALT]),
            ("late pass", [*evidence[:-1], DONE, evidence[-1], EXIT, HALT]),
            ("early pass", [results[0], *lines]),
            ("conflicting verdict", [*evidence, "[KTEST] DONE FAIL", DONE, EXIT, HALT]),
            ("truncated verdict", [*evidence, DONE + "ed", EXIT, HALT]),
            ("failed PID 1", [*evidence, DONE, EXIT.replace("status 0", "status 1"), HALT]),
            ("truncated exit", [*evidence, DONE, EXIT.split("—")[0], HALT]),
            ("failed flush", [*evidence, DONE, EXIT, "[VFS] FAIL: root filesystem sync on exit", HALT]),
            ("early halt", [*evidence, HALT, DONE, EXIT]),
            ("invalid readiness", [platform + " skipped" if platform != GIC else "GIC", *lines[1:]]),
            ("malformed pass", [*evidence[:-1], evidence[-1] + " skipped", DONE, EXIT, HALT]),
            ("panic after verdict", [*evidence, DONE, "[PANIC] guest", EXIT, HALT]),
            ("anchor warning", ["[CAP_POLICY] WARN: granting anchor /apps is NOT install-protected", *lines]),
        ):
            check(script, args, label, content, False, direct=name)

    for script, args, platform, root in (
        ("ktest.sh", [], LIMINE, EMPTY),
        ("ktest.sh", ["Multiboot2"], "[BOOT] protocol: Multiboot2", EMPTY),
        ("ktest-arm64.sh", [], GIC, ARM_EMPTY),
    ):
        smoke = [platform, root, SMP, NO_INIT]
        check(script, args, "empty root", smoke, True)
        for line in smoke:
            check(script, args, f"missing {line}", [s for s in smoke if s != line], False)
        check(script, args, "malformed init-spawn", [*smoke[:-1], NO_INIT + " ignored"], False)
        check(script, args, "prior panic", ["[PANIC] guest", *smoke], False)
        check(script, args, "late boot", [NO_INIT, *smoke[:-1]], False)

    # A concurrent boot must not supply evidence for the waiting VM. Killing
    # just its wrapper must also reap the VM and remove its private serial log.
    pid_path = tmp / "waiting.pid"
    with subprocess.Popen(["bash", ROOT / "tools/ktest.sh", "unused.iso"],
                          env=dict(env, WAIT_PID=str(pid_path)), cwd=tmp) as waiting:
        try:
            for _ in range(100):
                if pid_path.exists() and pid_path.stat().st_size:
                    break
                time.sleep(0.01)
            pid = int(pid_path.read_text())
            check("ktest.sh", [], "overlapping boot", [LIMINE, EMPTY, SMP, NO_INIT], True)
            assert waiting.poll() is None
        finally:
            waiting.terminate()
            status = waiting.wait(timeout=3)
            assert status != 0
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        pass
    else:
        raise AssertionError("interrupted boot left the emulator running")
    assert not list(logs.iterdir()), "temporary serial log leaked"

    # Exercise the public runner used outside the wrappers, reusing a stale log.
    runner = ["bash", ROOT / "tools/qemu_boot.sh", fixture, "System halted", "1", "--"]
    for command, status in [
        (["echo", HALT], 0),
        (["true"], 1),
        (["sh", "-c", "echo System halted; exit 7"], 1),
        (["sh", "-c", "echo System halted >&2"], 1),
        (["sleep", "10"], 124),
    ]:
        result = subprocess.run([*runner, *command], cwd=tmp, env=env,
                                capture_output=True, timeout=4)
        assert result.returncode == status, (command, result)

    print(f"boot harness: {cases} evidence checks plus isolation, interrupt and runner checks passed")
