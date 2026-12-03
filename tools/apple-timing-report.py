#!/usr/bin/env python3
"""Normalize a checked bring-up timing QR; never query a device or compare TCG to hardware."""
import argparse
import json
from pathlib import Path


def number(value):
    if not isinstance(value, str):
        raise ValueError("timing integers must be lossless strings")
    result = int(value, 0)
    if not 0 <= result < 1 << 64:
        raise ValueError("counter outside uint64")
    return result


def render(timing, environment, label, results=None):
    if (timing.get("schema"), timing.get("unit")) != (
            "aegis.apple.timing1", "counter-ticks") or timing.get("build") not in (
            "runtime-qr1", "icache-qr1", "shell-qr1", "interactive-qr1"):
        raise ValueError("unsupported timing schema/build/unit")
    if timing["build"] in ("icache-qr1", "shell-qr1", "interactive-qr1") and not number(timing["sctlr"]) & (1 << 12):
        raise ValueError("I-cache qualification report does not have SCTLR.I set")
    frequency = number(timing["freq"])
    if not frequency:
        raise ValueError("counter frequency unavailable; cannot normalize")
    status = "UNVERIFIED (no correctness QR supplied)"
    if results is not None:
        if results.get("build") != timing["build"]:
            raise ValueError("correctness and timing builds differ")
        if number(results["run"]) != number(timing["run"]):
            raise ValueError("timing and correctness QRs are from different runs")
        if number(results["sctlr"]) != number(timing["sctlr"]):
            raise ValueError("correctness and timing cache/CPU states differ")
        expected_mask = 0x7fff if timing["build"] == "interactive-qr1" else 0x3fff if timing["build"] == "shell-qr1" else 0xfff
        passed = all(number(results[k]) == v for k, v in (
            ("passed", expected_mask), ("failed", 0), ("not_run", 0), ("reason", 0)))
        status = "PASS" if passed and results.get("phase") == "suite-complete" else "PARTIAL/FAILED"
    us = lambda ticks: ticks * 1_000_000 / frequency
    lines = [
        f"{label} — {environment} — {status}",
        f"Counter: {frequency} Hz (not CPU clock/cycles); tick rate: {number(timing['hz'])} Hz",
        f"MIDR: {timing['midr']}; SCTLR: {timing['sctlr']}",
        "Checked single-CPU bring-up build, not an uninstrumented production benchmark.",
    ]
    ctr = number(timing["ctr"])
    iline, dline = 4 << (ctr & 15), 4 << ((ctr >> 16) & 15)
    lines.append(f"CTR reported minimum I/D line sizes: {iline}/{dline} bytes; shared maintenance stride: 64 bytes.")
    if iline != 64 or dline != 64:
        lines.append("NOTE: reported line minima differ from the 64-byte maintenance stride; measure before changing shared cache safety logic.")
    if not number(timing["sctlr"]) & (1 << 12):
        lines.append("WARNING: instruction cache is OFF; do not infer production costs or cross-target regressions.")
    if environment == "qemu":
        lines.append("WARNING: QEMU/TCG timings validate accounting only; do not compare them to native performance.")
    if timing.get("panic"):
        lines.append(f"Fatal context: {timing['panic']}")
    lines += ["", "Operation        count       total us        mean us         min us         max us"]
    for name in ("getpid", "fork", "exec", "wait", "sleep", "io", "other", "exit_reap"):
        count, total, minimum, maximum = map(number, timing["ops"][name])
        if (not count and (total or minimum or maximum)) or (
                count and (minimum > maximum or total < count * minimum or total > count * maximum)):
            raise ValueError(f"inconsistent operation samples: {name}")
        lines.append(f"{name:16} {count:5} {us(total):14.3f} "
                     f"{us(total)/count if count else 0:14.3f} {us(minimum):14.3f} {us(maximum):14.3f}")
    count, elapsed = map(number, timing["batch"])
    if (not count and elapsed) or count not in (0,256):
        raise ValueError("invalid full-roundtrip batch")
    lines += ["", f"Full EL0 getpid batch: {count} calls, {us(elapsed):.3f} us total, "
              f"{us(elapsed)/count if count else 0:.3f} us/call.",
              "This batch includes trap entry/return, checked observers and any preemption; dispatch rows do not."]
    lines += ["", "Stage/overhead (wall microseconds; not additive CPU utilization):"]
    descriptions = (
        ("boot", "first high-kernel report to timer stop"),
        ("wall", "timer-active interval including intended sleeps"),
        ("init", "EL0 init entry through first fork admission"),
        ("spawn", "normal initial ELF/process/stack construction"),
        ("hash", "three full source integrity hashes, 64 MiB each"),
        ("copy", "RAM allocation/copy plus complete comparison"),
        ("mount", "VFS initialization and ext2 mount"),
        ("cache", "both source clean/invalidate passes; partly nested in copy"),
        ("fault", "ordinary EL0 fault handling"),
        ("observer", "checked syscall entry/result observer work"),
        ("qr", "high-kernel status QR encode/draw; excludes timing QR itself"),
        ("counter_min", "minimum of 64 empty timestamp pairs (measurement floor)"),
        ("late_max", "maximum timer delivery lateness"),
    )
    for key, description in descriptions:
        lines.append(f"  {key:12} {us(number(timing[key])):14.3f}  {description}")
    lines.append(f"FIQs: {number(timing['ticks'])}; user={number(timing['user_fiq'])}, idle={number(timing['idle_fiq'])}")
    lines += [
        "", "Dispatch intervals exclude observer validation; they include blocking/descheduling.",
        "wait/sleep/exit_reap overlap other work. io mixes different file/console operations.",
        "No percentile, CPU-frequency, thermal, multicore or x86/Pi 5 performance claim is made.",
        "Compare repeat runs of the same workload/build/cache state on actual targets before optimizing.",
    ]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("timing", type=Path)
    parser.add_argument("--results", type=Path)
    parser.add_argument("--environment", required=True, choices=("native", "qemu"))
    parser.add_argument("--label", required=True)
    args = parser.parse_args()
    try:
        timing = json.loads(args.timing.read_text())
        results = json.loads(args.results.read_text()) if args.results else None
        print(render(timing, args.environment, args.label, results))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"Timing report refused: {error}\n")


if __name__ == "__main__":
    main()
