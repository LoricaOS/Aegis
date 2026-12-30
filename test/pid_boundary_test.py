#!/usr/bin/env python3
"""Boot a private near-exhaustion kernel using an existing test build.

Pass the source root of a completed `make test` or `make -f Makefile.arm64
test` tree. Copy only build inputs into a temporary directory. No backdoor,
test syscall or runtime switch in the production kernel.
"""
import argparse
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile


PROBE = r'''
    const long last = 0x7fffffffL;
    int ok = sys3(SYS_getpid, 0, 0, 0) == 1;
    int status = -1;
    long child = k_clone(SIGCHLD, 0, 0, 0, 0);
    if (!child) sys3(SYS_exit, 41, 0, 0);
    ok &= child == last - 1;
    long packed = sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_FORK, 0, 0);
    if (!packed) sys3(SYS_exit, 42, 0, 0);
    ok &= packed == ((1L << 32) | last);
    char *args[] = { "/bin/exectest", 0 };
    int tid = 71;
    for (int n = 0; n < 2; ++n) {
        ok &= k_clone(SIGCHLD, 0, 0, 0, 0) == -28;
        ok &= k_clone(0x100 | 0x4000 | SIGCHLD, 0, 0, 0, 0) == -28;
        ok &= k_clone(0x100 | 0x800 | 0x10000 | 0x100000, 0, (long)&tid, 0, 0) == -28;
        ok &= tid == 71;
        ok &= sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_FORK, 0, 0) == -28;
        ok &= sys6(SYS_spawn, (long)args[0], (long)args, 0, -1, 0, 0) == -28;
        if (!n) {
            ok &= sys3(SYS_wait4, last, (long)&status, 0) == last && status == 42 << 8;
            ok &= sys3(SYS_wait4, last-1, (long)&status, 0) == last-1 && status == 41 << 8;
        }
        ok &= sys3(SYS_wait4, -1, 0, 1) == -10;
        ok &= sys3(AEGIS_SYS_LOGIN_SCOPE, AEGIS_SCOPE_TERM, 1, 0) == 0;
    }
    out(ok ? "[PID] PASS exact waits and ENOSPC\n" : "[PID] FAIL\n");
    sys3(SYS_exit, !ok, 0, 0);
    for (;;) {}
'''


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("tree", type=Path)
    cli.add_argument("--arm64", action="store_true")
    args = cli.parse_args()
    source = args.tree.resolve()
    makefile = "Makefile.arm64" if args.arm64 else "Makefile"
    build = Path("build/arm64" if args.arm64 else "build")
    iso = build / ("aegis-arm64-test.iso" if args.arm64 else "aegis-test.iso")
    if not (source / iso).is_file() or not (source / "tools/limine").is_dir():
        cli.error("need a complete offline kernel test tree")
    with tempfile.TemporaryDirectory(prefix="aegis-pid-") as tmp:
        root = Path(tmp)
        for item in (makefile, "VERSION", "Kconfig", ".config", "build/auto.conf", "build/generated/autoconf.h"):
            (root / item).parent.mkdir(exist_ok=True, parents=True)
            shutil.copy2(source / item, root / item)
        if (source / "PRERELEASE").is_file():
            shutil.copy2(source / "PRERELEASE", root / "PRERELEASE")
        for item in ("kernel", "tools", "configs", "test"):
            shutil.copytree(source / item, root / item)
        # Init still gets 1. Only the next cursor changes; run the real
        # allocator, publication paths and return ABI at both endpoints.
        path = root / "kernel/proc/proc.c"
        code = path.read_text()
        marker = "spin_unlock_irqrestore(&pid_lock, fl);"
        if code.count(marker) != 1:
            raise RuntimeError("unexpected allocator lock boundary")
        path.write_text(code.replace(marker, "if (pid == 1) s_next_pid = INT32_MAX - 1;\n    " + marker))
        path = root / "test/init.c"
        prefix, marker, _ = path.read_text().partition("static void test_main(const unsigned long *stack)\n{")
        if not marker:
            raise RuntimeError("unexpected test-init entry")
        path.write_text(prefix + marker + PROBE + "}\n")
        make = [os.environ.get("MAKE", "make"), "-s", "-j4", "-f", makefile]
        if args.arm64:
            cross = os.environ.get("CROSS_COMPILE", "aarch64-linux-gnu-")
            make += [name + "=" + cross + tool for name, tool in
                     (("CC", "gcc"), ("LD", "ld"), ("NM", "nm"), ("OBJCOPY", "objcopy"))]
            vm = ["qemu-system-aarch64", "-M", "virt,gic-version=3", "-cpu", "cortex-a72",
                  "-bios", os.environ.get("QEMU_EFI", "/usr/share/AAVMF/AAVMF_CODE.fd"),
                  "-global", "virtio-mmio.force-legacy=false", "-device", "virtio-rng-device,rng=rng0"]
        else:
            vm = ["qemu-system-x86_64", "-machine", "pc", "-vga", "std", "-boot", "order=d",
                  "-device", "virtio-rng-pci,rng=rng0"]
        subprocess.run([*make, iso], cwd=root, check=True)
        vm_result = subprocess.run(["bash", "tools/qemu_boot.sh", "serial.log", "[AEGIS] System halted.", "60", "--",
                        *vm, "-object", "rng-random,id=rng0,filename=/dev/urandom",
                        "-smp", "4", "-m", "2048M", "-cdrom", iso, "-display", "none",
                        "-nodefaults", "-serial", "stdio", "-no-reboot"], cwd=root, check=False)
        log = (root / "serial.log").read_text(errors="replace")
        # A partial match or a VM crash after the pass line is still a failure.
        lines = [re.sub(r"^\[cpu\d+ t\d+\.\d+\] ", "", line) for line in log.splitlines()]
        records = [line for line in lines if line.startswith(("[PID]", "[INIT] PID", "[AEGIS] System halted"))]
        if (vm_result.returncode or "PANIC" in log or "] FAIL" in log or
                records != ["[PID] PASS exact waits and ENOSPC",
                            "[INIT] PID 1 exited with status 0 — halting",
                            "[AEGIS] System halted."]):
            raise RuntimeError(f"Boot command exited {vm_result.returncode}\n{log[-1800:]}")
        print(f"{makefile}: exact waits and ENOSPC before/after reap: PASS")


if __name__ == "__main__":
    main()
