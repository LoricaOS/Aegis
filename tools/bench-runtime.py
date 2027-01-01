#!/usr/bin/env python3
"""Run Aegis's opt-in x86 runtime ISO. Alternate order when comparing two images."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import statistics
import subprocess
import tempfile

BOOT = Path(__file__).with_name("qemu_boot.sh")


def image_info(iso):
    # Two separately built ext2 images can differ even with the same programs.
    # Hash the actual files Limine sees, before starting any timed boots.
    with tempfile.TemporaryDirectory() as tmp:
        kernel, guest = Path(tmp, "kernel"), Path(tmp, "rootfs")
        result = subprocess.run(
            ["xorriso", "-indev", str(iso.resolve()), "-osirrox", "on",
             "-extract", "/boot/aegis.elf", str(kernel),
             "-extract", "/boot/rootfs.img", str(guest)],
            capture_output=True, text=True)
        if result.returncode or not kernel.is_file() or not guest.is_file():
            raise SystemExit(f"Cannot inspect {iso}\n{result.stderr}")
        return dict(iso=str(iso), sha256=hashlib.sha256(iso.read_bytes()).hexdigest(),
                    kernel_sha256=hashlib.sha256(kernel.read_bytes()).hexdigest(),
                    guest_sha256=hashlib.sha256(guest.read_bytes()).hexdigest(),
                    tsc_mhz=[], batches_ns=[])


def run(iso, qemu, serial, smp):
    cmd = ["bash", str(BOOT), str(serial), "[AEGIS] System halted.", "90",
           "--", *qemu, "-cdrom", str(iso)]
    result = subprocess.run(cmd, check=False)
    log = serial.read_text(errors="replace")
    if result.returncode:
        raise SystemExit(f"{iso}: QEMU boot failed\n{log[-1800:]}")
    return parse(log, iso, smp)


def parse(log, iso, smp):
    clock = re.findall(r"\[TSC\] OK: monotonic clock TSC-based, ([1-9]\d*) MHz", log)
    cmdline = re.findall(r"\[CMDLINE\] OK: ([^\r\n]+)", log)
    scheduler = re.findall(r"\[SCHED\] OK: (\w+) scheduler started,", log)
    online = re.findall(r"\[SMP\] OK: (\d+) CPUs online", log)
    features = {}
    for field in ("SMAP", "SMEP"):
        result = re.findall(rf"\[{field}\] (OK|WARN):", log)
        if len(result) != 1:
            raise SystemExit(f"{iso}: missing or inconsistent {field} status")
        features[field] = result[0] == "OK"
    passed = log.find("[BENCH] PASS ")
    exited = log.find("[INIT] PID 1 exited with status 0 ")
    halted = log.find("[AEGIS] System halted.")
    if (len(clock) != 1 or re.search(r"\[PANIC\]|EARLY FAULT|\] FAIL", log)
            or online != [str(smp)] or len(scheduler) != 1 or len(cmdline) != 1
            or "[CAP_POLICY] OK: anchor/protected-tree invariant holds" not in log
            or log.count("[INIT] PID 1 exited") != 1 or log.count("[AEGIS] System halted.") != 1
            or not 0 <= passed < exited < halted):
        raise SystemExit(f"{iso}: benchmark boot or clock failed\n{log[-1800:]}")
    rows = {}
    for line in log.splitlines():
        if "[BENCH]" not in line:
            continue
        match = re.fullmatch(r"\[BENCH\] ([\w-]+) ([0-9]+) ([0-9]+)", line)
        if not match:
            raise SystemExit(f"Bad result: {line}")
        name, count, elapsed = match.groups()
        if name in rows or name == "FAIL" or "PASS" in rows:
            raise SystemExit(f"Unexpected result: {line}")
        rows[name] = (int(count), int(elapsed))
    finish = rows.pop("PASS", None)
    if finish != (len(rows), 0) or not rows or not all(min(v) > 0 for v in rows.values()):
        raise SystemExit(f"{iso}: incomplete results\n{log[-1800:]}")
    return rows, int(clock[0]), features, dict(cmdline=cmdline[0], scheduler=scheduler[0])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("iso", type=Path, nargs="?", default=Path("build/aegis-runtime.iso"))
    parser.add_argument("--compare", type=Path, help="second ISO with the same benchmark")
    parser.add_argument("--runs", type=int, default=8, help="fresh boots per image")
    parser.add_argument("--smp", type=int, default=2)
    parser.add_argument("--cpu", default="qemu64")
    parser.add_argument("--json", type=Path, help="save raw batch times in nanoseconds")
    args = parser.parse_args()
    if args.runs < 1 or args.smp < 1:
        parser.error("runs and smp must be positive")
    qemu = ["qemu-system-x86_64", "-accel", "tcg", "-machine", "q35", "-cpu", args.cpu,
            "-smp", str(args.smp), "-m", "1536M", "-boot", "order=d", "-display", "none",
            "-vga", "std", "-nodefaults", "-serial", "stdio", "-no-reboot",
            "-device", "virtio-rng-pci"]
    images = [args.iso] + ([args.compare] if args.compare else [])
    records = [image_info(p) for p in images]
    if len({r["guest_sha256"] for r in records}) != 1:
        parser.error("different guest filesystems, build both runtime ISOs together (docs/runtime.md)")
    counts = {}
    protections = settings = None
    with tempfile.TemporaryDirectory() as tmp:
        for trial in range(args.runs):
            for i in (range(len(images)) if trial % 2 == 0 else reversed(range(len(images)))):
                rows, mhz, features, boot = run(images[i], qemu, Path(tmp) / "serial", args.smp)
                if settings is not None and settings != boot:
                    raise SystemExit("Kernel command line or scheduler changed between boots")
                settings = boot
                if protections is not None and protections != features:
                    raise SystemExit("SMAP or SMEP state changed between boots")
                if args.cpu in ("max", "max,-erms") and not all(features.values()):
                    raise SystemExit(f"Expected SMAP and SMEP with --cpu {args.cpu}")
                protections = features
                records[i]["tsc_mhz"].append(mhz)
                batch = {name: n for name, (n, _) in rows.items()}
                if counts and list(counts.items()) != list(batch.items()):
                    raise SystemExit("Workload or iteration counts changed between boots")
                counts = batch
                records[i]["batches_ns"].append({k: t for k, (_, t) in rows.items()})

    if args.json:
        version = subprocess.check_output([qemu[0], "--version"], text=True).splitlines()[0]
        data = dict(qemu=version, command=qemu, boot=settings, protections=protections,
                    iterations=counts, images=records,
                    order="alternate, first image starts", runs=args.runs)
        args.json.write_text(json.dumps(data, indent=2) + "\n")
    print(f"Median ns/operation over {args.runs} boots per image")
    print(f"{'operation':22} {'count':>8} {'first':>12}" +
          (f" {'second':>12} {'speedup':>9} {'paired':>9} {'wins':>7}" if args.compare else ""))
    for name, n in counts.items():
        times = [[s[name] for s in r["batches_ns"]] for r in records]
        med = [statistics.median(samples) / n for samples in times]
        row = f"{name:22} {n:8}" + "".join(f" {x:12.1f}" for x in med)
        if args.compare:
            wins = sum(b < a for a, b in zip(*times))
            paired = statistics.median(a / b for a, b in zip(*times))
            row += f" {med[0]/med[1]:8.2f}x {paired:8.2f}x {wins:4}/{args.runs}"
        print(row)


if __name__ == "__main__":
    main()
