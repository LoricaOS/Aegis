#!/usr/bin/env python3
"""Exercise mmap in ring 3 on a disposable GPT/ext2 NVMe namespace."""
import argparse
import csv
import hashlib
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import uuid
import zlib

ROOT = Path(__file__).resolve().parents[1]
CASES = ["forward", "reverse", "chunks", "interleaved", "sparse",
         "sparse-offset", "shared", "ends"]
EXPECTED = [(name, n) for n in (1, 11) for name in CASES] + [
    ("pressure", 1), ("pressure", 11)]


def make_disk(binary, disk, sector):
    """Use ordinary primary and backup GPTs without requiring a loop device."""
    with tempfile.TemporaryDirectory() as tmp:
        root, image = Path(tmp, "root"), Path(tmp, "fs")
        for d in ("bin", "sbin", "apps", "etc/aegis/caps.d"):
            (root / d).mkdir(parents=True)
        shutil.copy(binary, root / "bin/vigil")
        # Deliberately unaligned file offset and short final page.
        with (root / "sample").open("wb") as f:
            pages = [bytes((1 + (i * 67) % 251 + j) % 256 for j in range(256)) * 16
                     for i in range(251)]
            for i in range(8192 + 3):
                f.write(pages[i % 251])
            f.write(pages[(8192 + 3) % 251][:137])
        subprocess.run([os.getenv("MKE2FS", "mke2fs"), "-q", "-F", "-t", "ext2",
                        "-b", "4096", "-L", "aegis-fault", "-d", root,
                        "-U", "a8f71141-654e-4428-b262-755de46b18a2", image, "16384"],
                       check=True)
        first = (1 << 20) // sector
        last = first + image.stat().st_size // sector - 1
        end = last + first
        entries = bytearray(128 * 128)
        blocks = len(entries) // sector
        kind = uuid.UUID("a3618f24-0c76-4b3d-0001-000000000000").bytes_le
        struct.pack_into("<16s16sQQ", entries, 0, kind, b"\x42" * 16, first, last)

        def header(lba, alt, table):
            h = bytearray(sector)
            struct.pack_into("<8sIIIIQQQQ16sQIII", h, 0, b"EFI PART", 65536, 92, 0, 0,
                             lba, alt, 2 + blocks, end - 1 - blocks, b"\x43" * 16, table,
                             128, 128, zlib.crc32(entries))
            struct.pack_into("<I", h, 16, zlib.crc32(h[:92]))
            return h

        with disk.open("xb") as out:
            mbr = bytearray(sector)
            struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\0\2\0", 0xee, b"\xff" * 3, 1, end)
            mbr[510:512] = b"\x55\xaa"
            out.write(mbr + header(1, end, 2) + entries)
            out.seek(first * sector)
            with image.open("rb") as part:
                shutil.copyfileobj(part, out)
            out.seek((end - blocks) * sector)
            out.write(entries + header(end, 1, end - blocks))


def parse(log, cpus, sector):
    rows = re.findall(r"^\[FAULT\] ([a-z-]+) (\d+) (\d+) (\d+) (\d+)\r?$", log, re.M)
    rows = [(name, int(n), int(ns), int(start), int(stop)) for name, n, ns, start, stop in rows]
    if ([(r[0], r[1]) for r in rows] != EXPECTED or
            any(ns <= 0 or (name == "pressure" and start >= 4096)
                for name, n, ns, start, stop in rows) or
            f"[SMP] OK: {cpus} CPUs online" not in log or
            "[TSC] OK: monotonic clock TSC-based" not in log or
            "[CAP_POLICY] OK: anchor/protected-tree invariant holds" not in log or
            "[EXT2] OK: mounted nvme0p1," not in log or
            "[SMAP] OK:" not in log or "[SMEP] OK:" not in log or
            not re.search(rf"\[NVME\] OK: nvme0 \d+ sectors x {sector} bytes", log) or
            re.search(r"\[PANIC\]|EARLY FAULT|\] FAIL|\[(?:KASAN|UBSAN)\] (?!OK:)", log) or
            not 0 < log.find("[FAULT] PASS 18 ") < log.find("[INIT] PID 1 exited with status 0 ")
            < log.find("[AEGIS] System halted.")):
        raise SystemExit("Invalid file fault run\n" + log[-1800:])
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("iso", type=Path, nargs="*")
    parser.add_argument("--guest", type=Path, default=ROOT / "build/test-file_fault_guest")
    parser.add_argument("--disk", type=Path, help="reuse an existing test image in snapshot mode")
    parser.add_argument("--out", type=Path, required=True, help="new output directory")
    parser.add_argument("--smp", type=int, default=4)
    parser.add_argument("--memory", type=int, default=256, help="guest MiB")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--accel", choices=("tcg", "kvm"), default="tcg")
    parser.add_argument("--sector-size", type=int, choices=(512, 4096), default=512)
    parser.add_argument("--mdts", type=int, choices=range(0, 8), default=7,
                        help="NVMe maximum transfer in powers of 4 KiB (0 means unlimited)")
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args()
    if (args.repeat < 1 or args.smp < 2 or args.timeout < 1 or
            not 128 <= args.memory <= 1024 or (args.disk and not args.iso)):
        parser.error("require >=2 CPUs, 128-1024 MiB, positive repeats and timeout")
    args.out.mkdir(parents=True, exist_ok=False)
    disk = args.disk or args.out / "nvme.img"
    if not args.disk:
        make_disk(args.guest, disk, args.sector_size)
    digest = hashlib.sha256()
    with disk.open("rb") as src:
        for chunk in iter(lambda: src.read(1024 * 1024), b""):
            digest.update(chunk)
    print("Disk", disk, digest.hexdigest(), flush=True)
    if not args.iso:
        return
    cmd = ["qemu-system-x86_64", "-accel", args.accel, "-machine", "q35",
           "-cpu", "host" if args.accel == "kvm" else "max", "-smp", str(args.smp),
           "-m", str(args.memory), "-boot", "order=d", "-display", "none", "-vga", "std",
           "-nodefaults", "-serial", "stdio", "-no-reboot", "-device", "virtio-rng-pci",
           "-drive", f"file={str(disk).replace(',', ',,')},format=raw,if=none,id=d,snapshot=on",
           "-device", f"nvme,drive=d,serial=AEGISFAULT,mdts={args.mdts}"]
    if args.sector_size == 4096:
        cmd[-1] += ",logical_block_size=4096,physical_block_size=4096"
    with (args.out / "guest.csv").open("w", newline="") as output:
        rows = csv.writer(output)
        rows.writerow(("round", "image", "case", "readers", "ns", "before_free_pages", "after_free_pages"))
        for i in range(args.repeat):
            for j, iso in enumerate(args.iso[::1 if i % 2 == 0 else -1]):
                log = args.out / f"{i:02}-{j:02}-{iso.stem}.serial"
                print(log, flush=True)
                rc = subprocess.run(["bash", ROOT / "tools/qemu_boot.sh", log, "[AEGIS] System halted.",
                                     str(args.timeout), "--", *cmd, "-cdrom", iso]).returncode
                serial = log.read_text(errors="replace")
                if rc:
                    raise SystemExit(f"{iso}: boot failed ({rc})\n{serial[-1600:]}")
                rows.writerows((i, str(iso), *row) for row in parse(serial, args.smp, args.sector_size))
                output.flush()
    print("PASS", len(args.iso) * args.repeat, "boots")


if __name__ == "__main__":
    main()
