#!/usr/bin/env python3
"""Boot both real images. No debug command line option in the kernel."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

BUILD = Path(sys.argv[1] if len(sys.argv) > 1 else "build").resolve()
NORMAL = BUILD / "aegis-stripped.elf"
DEV = BUILD / "development/aegis-stripped.elf"
WAITING = "[DEVELOPMENT] Waiting for local Enter or Esc"
CONFIRMED = "[DEVELOPMENT] Confirmed"
MISSING = "[INIT] no init found on root filesystem"


def make_iso(tmp, kernel):
    tree = tmp / "cd"
    shutil.copytree(BUILD / "isodir", tree, dirs_exist_ok=True)
    shutil.copyfile(kernel, tree / "boot/aegis.elf")
    (tree / "boot/limine/limine.conf").write_text(
        "timeout: 0\n\n/Aegis\n    protocol: limine\n"
        "    resolution: 1280x800x32\n    path: boot():/boot/aegis.elf\n"
        "    module_path: boot():/boot/empty.img\n"
        "    cmdline: boot=graphical quiet splash=sunrise development devmode kfm\n")
    subprocess.run(["mke2fs", "-q", "-F", "-t", "ext2", "-b", "4096",
                    tree / "boot/empty.img", "1024"], check=True, stdout=subprocess.DEVNULL)
    iso = tmp / (kernel.parent.name + ".iso")
    subprocess.run(["xorriso", "-as", "mkisofs", "-quiet", "-R", "-r", "-J",
                    "-b", "boot/limine/limine-bios-cd.bin", "-no-emul-boot",
                    "-boot-load-size", "4", "-boot-info-table", tree, "-o", iso],
                   check=True)
    subprocess.run([BUILD / "limine", "bios-install", iso], check=True,
                   stderr=subprocess.DEVNULL)
    return iso


def boot(iso, case, extra=()):
    serial = iso.with_suffix(".log")
    serial.write_text("")
    proc = subprocess.Popen([os.getenv("QEMU", "qemu-system-x86_64"), "-cpu", "max",
                             "-m", "1024", "-smp", "2", "-display", "none",
                             "-serial", "file:" + str(serial), "-nic", "none",
                             "-qmp", "stdio", "-cdrom", iso, "-boot", "d", *extra],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def log():
        return serial.read_text(errors="replace")

    def wait_for(marker, count=1):
        start = time.monotonic()
        while log().count(marker) < count:
            if proc.poll() is not None or time.monotonic() - start > int(os.getenv("QEMU_TIMEOUT", "45")):
                raise RuntimeError(f"{case} waiting for {marker}\n{log()[-1000:]}")
            time.sleep(.025)

    def send(cmd, **args):
        proc.stdin.write(json.dumps({"execute": cmd, "arguments": args}) + "\n")
        proc.stdin.flush()
        while True:
            response = json.loads(proc.stdout.readline())
            if "error" in response:
                raise RuntimeError(response)
            if "return" in response:
                break

    def key(name, down):
        send("input-send-event", events=[{"type": "key", "data": {
            "down": down, "key": {"type": "qcode", "data": name}}}])

    try:
        send("qmp_capabilities")
        if case == "ordinary":
            wait_for(MISSING)
            assert "[DEVELOPMENT]" not in log()
        else:
            wait_for("Development Mode. One boot only")
            if case == "held":
                key("ret", True)
            wait_for(WAITING)
            if case == "held":
                key("ret", False)
            time.sleep(.2)
            assert CONFIRMED not in log() and "[EXT2] OK: mounted" not in log()
            if case == "cancel":
                key("esc", True)
                wait_for("[DEVELOPMENT] Cancelled")
                wait_for("[BOOT] protocol: Limine", 2)
                assert CONFIRMED not in log() and MISSING not in log()
            else:
                key("ret", True)
                time.sleep(.2)
                assert CONFIRMED not in log()
                key("ret", False)
                wait_for(MISSING)
                assert log().count(CONFIRMED) == 1 and "[BOOTPROF] confirmation " in log()
                assert log().index(CONFIRMED) < log().index("[EXT2] OK: mounted")
        print(f"Horizon {case} passed", flush=True)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def main():
    normal, development = NORMAL.read_bytes(), DEV.read_bytes()
    for image in (normal, development):
        assert b"Aegis:boot:EFI_FILES_V1\x00" in image
    for text in (b"AEGIS:DEVELOPMENT:1\x00", b"[DEVELOPMENT]", b"kernel-profile\x00",
                 b"KFM\x00", b"Continue once"):
        assert text in development and text not in normal, text
    with tempfile.TemporaryDirectory(dir=BUILD) as scratch:
        normal = make_iso(Path(scratch), NORMAL)
        dev = make_iso(Path(scratch), DEV)
        boot(normal, "ordinary")
        boot(dev, "held")
        boot(dev, "cancel")
        boot(dev, "usb", ["-device", "qemu-xhci", "-device", "usb-kbd"])
        boot(dev, "virtio", ["-device", "virtio-keyboard-pci"])


if __name__ == "__main__":
    main()
