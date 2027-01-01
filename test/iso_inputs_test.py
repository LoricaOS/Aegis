#!/usr/bin/env python3
"""Check incremental ISO packaging offline, without a kernel toolchain."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def check(tmp, arm64):
    makefile = "Makefile.arm64" if arm64 else "Makefile"
    name = "aegis-arm64" if arm64 else "aegis"
    build = Path("build/arm64" if arm64 else "build")
    images = [build / f"{name}{suffix}.iso" for suffix in ("", "-test")]
    if not arm64:
        images.extend((build / "aegis-mb2.iso", build / "aegis-runtime.iso",
                       build / "aegis-runtime-rr.iso", build / "aegis-runtime-base.iso",
                       build / "aegis-runtime-base-rr.iso"))

    for directory in (build, "tools/limine", "kernel/drivers", "cache"):
        (tmp / directory).mkdir(parents=True)
    for src in [ROOT / makefile, ROOT / "VERSION", *(ROOT / "tools").glob("*.mk")]:
        shutil.copyfile(src, tmp / src.relative_to(ROOT))
    for path in ("Kconfig", ".config", "build/auto.conf", "tools/limine/VERSION"):
        (tmp / path).touch()
    for asset in ("BOOTX64.EFI", "BOOTIA32.EFI", "BOOTAA64.EFI", "limine-bios.sys",
                  "limine-bios-cd.bin", "limine-uefi-cd.bin", "limine.c", "limine-bios-hdd.h"):
        (tmp / "cache" / asset).write_text(asset + "\n")
    (tmp / "tools/fetch-limine.sh").write_text("cp cache/* tools/limine/\n")
    shutil.copytree(tmp / "cache", tmp / "tools/limine", dirs_exist_ok=True)
    (tmp / "tools/limine/.fetched").touch()
    # The packer records the staged contents. Keep make, cp and the generated
    # configuration real, but skip compiling the kernels, host tool and rootfs.
    packer = tmp / "xorriso"
    packer.write_text("""#!/bin/sh
while [ "$#" -gt 3 ]; do shift; done
echo "$3" >> packed
cat "$1"/boot/limine/* "$1"/EFI/BOOT/* "$1"/boot/*.* > "$3"
""")
    packer.chmod(0o755)
    cmd = [os.getenv("MAKE", "make"), "-j3", "-s", "-f", makefile, "CC=true"]
    if not arm64:
        (tmp / build / "runtime-base.elf").write_text("reference kernel\n")
    (tmp / "test").mkdir()
    for src in ("test-init", "test-exectgt", "test-runtime"):
        cmd.extend(["-o", build / src])
    for kind in (["test"] if arm64 else ["test", "runtime"]):
        (tmp / "test" / ("exectest.caps" if kind == "test" else "runtime.caps")).touch()
        image = build / f"{kind}-rootfs.img"
        (tmp / image).write_text(f"{kind} guest\n")

    for path in (build / f"{name}-stripped.elf", build / "limine"):
        (tmp / path).write_text("#!/bin/sh\nexit 0\n")
        (tmp / path).chmod(0o755)
        cmd.extend(["-o", path])

    def package(expected):
        log = tmp / "packed"
        log.write_text("")
        subprocess.run([*cmd, *images], cwd=tmp, check=True, timeout=10,
                       env=dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}"))
        actual = sorted(log.read_text().splitlines())
        assert actual == sorted(map(str, expected)), (makefile, actual, expected)
        # Keep existing inputs older than the outputs even with second-resolution make.
        for file in tmp.rglob("*"):
            if file.is_file():
                stamp = 2 if file.relative_to(tmp) in images else 1
                os.utime(file, (stamp, stamp))
        return [(tmp / iso).read_text() for iso in images]

    outputs = package(images)
    assert "test guest" in outputs[1] and "runtime guest" not in outputs[1]
    if not arm64:
        assert all("runtime guest" in out and "test guest" not in out for out in outputs[-4:])
        for path, out in zip(images, outputs):
            assert ("reference kernel" in out) == ("runtime-base" in path.name)
            assert ("sched=rr" in out) == path.name.endswith("-rr.iso")
        (tmp / build / "runtime-rootfs.img").write_text("updated guest\n")
        assert all("updated guest" in out for out in package(images[-4:])[-4:])
        (tmp / build / "runtime-base.elf").write_text("updated reference\n")
        assert all("updated reference" in out for out in package(images[-2:])[-2:])
    package([])
    limine = tmp / "tools/limine"
    for asset in ("BOOTAA64.EFI" if arm64 else "BOOTIA32.EFI", "limine-uefi-cd.bin"):
        (limine / asset).write_text("new-" + asset + "\n")
        outputs = package(images)
        assert all("new-" + asset in output for output in outputs)
    (limine / "limine-uefi-cd.bin").unlink()
    outputs = package(images)
    assert all("limine-uefi-cd.bin" in output.splitlines() for output in outputs)
    (tmp / "cache/limine-uefi-cd.bin").write_text("new release\n")
    (limine / "VERSION").touch()
    outputs = package(images)
    assert all("new release" in output for output in outputs)

    if not arm64:
        fw = tmp / "kernel/drivers/iwlwifi-cc-a0-59.ucode"
        fw.write_text("firmware-1\n")
        os.utime(fw, (1, 1))  # A newly staged file can have an old mtime.
        smoke = package(images[:1])[0]
        assert "firmware-1" in smoke and "module_path: boot():/boot/iwlwifi.ucode" in smoke
        package([])
        fw.write_text("firmware-2\n")
        smoke = package(images[:1])[0]
        assert "firmware-2" in smoke
        fw.unlink()
        smoke = package(images[:1])[0]
        assert "firmware-2" not in smoke and "iwlwifi.ucode" not in smoke
        package([])


for arm64 in (False, True):
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp), arm64)
print("Incremental Limine media and optional firmware: ok")
