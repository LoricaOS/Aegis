# Aegis

A clean-slate, capability-based kernel with a POSIX-style API for **x86-64 and
arm64**. Written entirely in C. On arm64 it runs on QEMU virt and boots
natively on the Raspberry Pi 5.

Aegis enforces a security model with **no ambient authority** — no process,
including root, holds power it was not explicitly granted. `uid=0` is cosmetic;
authority comes only from unforgeable capability tokens validated at the syscall
boundary.

Aegis is **just the kernel**. At boot it mounts the OS-provided root filesystem
and starts `/bin/vigil` as PID 1. The OS supplies the boot image, userland and
all of `/etc`, including capability policies in `/etc/aegis/caps.d/` and Vigil
service files in `/etc/vigil/services/`. The kernel provides no fallback files
for `/etc`. See [LoricaOS](https://github.com/LoricaOS/LoricaOS) for the
reference OS.

## Build

Use GNU Make (`make` or `gmake` on macOS) for the commands below. For x86-64,
install an `x86_64-elf` cross toolchain (gcc/ld/objcopy/nm) and `nasm`.
For arm64, use an `aarch64-linux-gnu-*` toolchain.

ISO builds need `xorriso` and a host C compiler on x86-64. The build runs
[`tools/fetch-limine.sh`](tools/fetch-limine.sh) to fetch the pinned Limine
release with Git on first use and caches it under `vendor/`. Tests also need
QEMU and `mke2fs` from e2fsprogs.

### Configure

With `kconf` installed, `make` selects `configs/full_defconfig` on a fresh
checkout. To build without `kconf`, run the same configuration helper as
[CI](.github/workflows/build.yml) from the repository root before building.

```sh
python3 -m venv "$HOME/.venvs/aegis"
. "$HOME/.venvs/aegis/bin/activate"
python -m pip install kconfiglib==14.1.0
python tools/gen-config.py configs/full_defconfig
```

Selecting a [profile](configs/) replaces `.config` and generates
`build/auto.conf` and `build/generated/autoconf.h`. To switch profiles, run
`make clean` and repeat the last command with `configs/microvm_defconfig`,
`configs/workstation_defconfig`, `configs/tiny_defconfig` or
`configs/nano_defconfig`. Pico 2 is a planned port and cannot yet build.

To keep your settings after `make clean` or edits to `Kconfig` or `.config`,
run `python tools/gen-config.py .config` in the same Python environment.

### Build and test

```
make                     # build/aegis.elf  (x86-64)
make iso                 # build/aegis.iso  (kernel-only, bootable via Limine)
make test                # capability/syscall suite and two kernel-only smoke boots
make test-cryptroot-crypto  # host known-answer tests for PBKDF2 and AES-256-XTS
make test-cryptroot-qemu    # x86 sector I/O with and without AES-NI and AVX
make dist                # stripped, versioned kernel in build/dist/
make version             # print the kernel version, including any prerelease suffix

make -f Makefile.arm64        # build/arm64/aegis-arm64.elf (QEMU virt / UEFI)
make -f Makefile.arm64 test test-disk  # RAM disk, empty root and virtio-blk
python3 test/captest_harness_test.py   # check the boot verdicts without QEMU
make -f Makefile.pi5native    # the firmware-direct image for a real Raspberry Pi 5
make clean                    # remove build/ and keep .config
```

On x86-64, `make test` first boots a minimal ext2 image with
[`test/init.c`](test/init.c) installed as `/bin/vigil`. Each test image must
report every result in [the host checklist](tools/check-captest.sh) exactly
once, then report `[KTEST] DONE all-pass`, a successful PID 1 exit and a
halt. When adding a guest check, update the checklist too. The harness test
removes each expected line in turn and verifies that the run fails.

The two x86-64 kernel-only boots check Limine and Multiboot2 separately.
Each must bring up four CPUs and reach the missing-init diagnostic with
no root filesystem. ARM64 also runs this smoke test on QEMU virt.

The build reads `VERSION` and appends `-` plus `PRERELEASE` when present.
`make version`, `uname -r` and `/proc/version` use this value even outside
a Git checkout. Use a clean build when switching between prerelease and
stable source trees.

## Compatibility notes for user space

Check syscall results before relying on a feature. Some Linux interfaces
are only partially available on Aegis.

- Private anonymous mappings support `MADV_DONTNEED` and immediate reclamation
  on `MADV_FREE`. Both preserve the mapping and its protections. Shared and
  file-backed mappings reject those requests with `EOPNOTSUPP`.
- `fcntl` record locks, including open-file-description locks, return
  `EOPNOTSUPP`. Applications such as SQLite need a working locking strategy
  before using shared database files.
- `getrusage`, `set_robust_list`, `prctl`, `get_mempolicy`, `mlock` and
  `mlockall` return `ENOSYS`. Pass a null usage pointer to `wait4`.
  The supplementary group list is empty. Setting a nonempty list fails.
- `memfd_create` accepts names up to 31 bytes and supports `MFD_CLOEXEC`.
  Sealing is unavailable. Polling with a temporary signal mask returns
  `ENOSYS` because Aegis cannot yet change the mask and wait atomically.
- Epoll reports level readiness even when `EPOLLET` is set. A descriptor
  that stays ready can appear in successive waits without a new transition.
  Use `EPOLLONESHOT` and rearm with `EPOLL_CTL_MOD` for explicit rearming.
- FAT roots cannot persist Unix permissions, ownership or timestamps.
  Use ext2 for installations that depend on these operations. In-memory
  mounts accept the default writable configuration only.

## Scheduler

Aegis uses the same equal-weight, virtual-runtime fair scheduler on x86-64 and
arm64. It balances runnable work across per-CPU queues while preferring a task's
last CPU for cache locality. The previous round-robin scheduler remains
available for comparison and recovery with the `sched=rr` kernel command-line
option; the active policy is reported by `/proc/scheduler`.

## Supervised logins

An OS can put a console or desktop login in a [kernel-owned lifetime](docs/design/login-scopes.md).
This restriction follows work across exec and adoption by init. It is not a
POSIX session or an authentication grant. Ordinary boot services are unaffected.

## Releases

**`v2.0.0-alpha.2` is a development snapshot.** The tag points to
`0a38d6f`, whose `PRERELEASE` file still says `alpha.1`. The `v2` branch
subsequently backported audit fixes from `main` in `439e26c` and
`284f2cc`. The tag excludes both backports. Check the commit when
comparing builds. Do not use alpha snapshots in production.

Stable version tags publish a stripped `aegis.elf`. An OS targeting Aegis
fetches the kernel image for the version it wants; kernel and OS versions are
independent by design.

## Architecture

- `kernel/arch/x86_64` — boot, IDT/GDT/TSS, LAPIC/IOAPIC, SMP, paging
- `kernel/arch/arm64` — EL2→EL1 boot (Limine + native Pi 5), GICv2/v3, timer,
  PSCI SMP, device-tree reader, Pi 5 drivers (RP1, Broadcom PCIe, VideoCore)
- `kernel/core`, `kernel/mm`, `kernel/sched`, `kernel/proc`, `kernel/signal`
- `kernel/cap` — capability tables, rights checks and policy loading
- `kernel/syscall` — POSIX-ish syscall dispatch
- `kernel/fs` — VFS, [ext2 and disk mounts](docs/storage.md), ramfs, procfs, pipes, memfd
- [`kernel/fs/dev_table.c`](kernel/fs/dev_table.c) — built-in `/dev` entries
- `kernel/tty`, `kernel/drivers`, `kernel/net`
