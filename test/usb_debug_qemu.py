#!/usr/bin/env python3
"""Offline end-to-end USB log tests with LoricaOS v2 live desktop images.

QEMU usb-serial exercises the FTDI variant through xHCI. Its ordinary
qemu-xhci controller has no native DbC, so the native test checks fallback.
"""
import argparse
from contextlib import ExitStack
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

COLLECTOR = Path(__file__).resolve().parents[1] / "tools" / "usb-debug.py"


def spawn(stack, cmd, directory, log):
    output = stack.enter_context((directory / log).open("wb"))
    process = subprocess.Popen(cmd, stdout=output, stderr=subprocess.STDOUT,
                               stdin=subprocess.DEVNULL, cwd=directory)

    def stop():
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    stack.callback(stop)
    return process


def run(args, stack):
    out = args.directory.resolve()
    out.mkdir(parents=True, exist_ok=False)
    clients = []
    collector = [sys.executable, "-Bu", str(COLLECTOR), "--out", "logs"]
    for i in range(args.machines):
        name = f"box{i+1}"
        machine = out / name
        machine.mkdir()
        # Different RAM sizes distinguish the logs even when machines boot
        # the same image at the same time. The keyboard occupies xHC #1.
        cmd = ["qemu-system-x86_64", "-machine", "q35", "-cpu", "max", "-smp", "2",
               "-m", str(768 + 32*i), "-nic", "none", "-vga", "std", "-display", "none",
               "-boot", "order=d", "-cdrom", str(args.iso.resolve()), "-no-reboot",
               "-serial", "file:guest.log", "-monitor", "none",
               "-object", "rng-random,id=rng0,filename=/dev/urandom",
               "-device", "virtio-rng-pci,rng=rng0",
               "-device", "qemu-xhci,id=first", "-device", "usb-kbd,bus=first.0",
               "-device", "qemu-xhci,id=second"]
        if args.mode in ("connected", "silent"):
            cmd += ["-chardev", "pty,id=receiver", "-device",
                    "usb-serial,bus=second.0,chardev=receiver,always-plugged=on"]
        process = spawn(stack, cmd, machine, "qemu.log")
        clients.append((name, machine, process))
        if args.mode == "connected":
            until = time.monotonic() + 5
            while True:
                banner = (machine / "qemu.log").read_text()
                pty = re.search(r"redirected to (/dev/\S+)", banner)
                if pty:
                    collector.extend(["--serial", f"{name}={pty[1]}"])
                    break
                if process.poll() is not None or time.monotonic() > until:
                    raise RuntimeError(f"Missing QEMU PTY: {banner}")
                time.sleep(.02)

    receiver = None
    if args.mode == "connected":
        receiver = spawn(stack, collector, out, "collector.log")
    until = time.monotonic() + 60
    memory = set()
    for name, machine, process in clients:
        while True:
            path = machine / "guest.log"
            guest = path.read_bytes().replace(b"\r", b"") if path.exists() else b""
            if process.poll() is not None or b"PANIC" in guest or time.monotonic() > until:
                raise RuntimeError(f"{name} boot failed, see {machine}")
            if receiver and receiver.poll() is not None:
                raise RuntimeError("Collector exited early")
            logs = list((out / "logs").glob(name + "-*.log"))
            data = logs[0].read_bytes() if len(logs) == 1 else b""
            if b"[DOCK] ready" in guest and (not receiver or b"[SCHED] OK:" in data):
                break
            time.sleep(.05)
        if args.mode == "default":
            assert b"[USBDBG]" not in guest
            print(name, "PASS normal desktop, no debug wait")
        elif receiver:
            assert b"[USBDBG] timeout" not in guest
            duration = int(re.search(rb"receiver connected in (\d+) ms", guest)[1])
            assert duration < 10000 and len(logs) == 1
            marker = re.search(rb"\[PMM\] OK: \d+MB usable", guest)[0]
            assert marker not in memory
            memory.add(marker)
            assert data.startswith(b"[BOOT] protocol: Limine\n") and marker in data
            assert b"[USBDBG] receiver connected" in data and b"[SMP] OK:" in data
            assert b"[DOCK]" not in data and b"AEGIS-USB-DEBUG" not in data
            print(name, f"PASS {duration} ms, isolated early and runtime log, desktop ready")
        else:
            if args.mode == "native":
                assert b"native DbC controllers armed: 0" in guest
            else:
                assert b"[XHCI] USB debug FTDI" in guest
            assert b"receiver connected" not in guest
            duration = int(re.search(rb"timeout after (\d+) ms", guest)[1])
            assert 10000 <= duration < 10250
            print(name, f"PASS {duration} ms timeout, desktop ready")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("connected", "silent", "native", "default"))
    parser.add_argument("iso", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--machines", type=int, choices=range(1, 5), default=1)
    args = parser.parse_args()
    with ExitStack() as stack:
        run(args, stack)
