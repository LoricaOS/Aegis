# Measuring Aegis runtime costs

The x86-64 runtime ISO boots the full kernel into a small test program as
PID 1. It exercises ordinary user requests through the syscall interface.
The test program and its capability policy live only on the test filesystem.
The release kernel has no benchmark mode or timing probes.

For large read-only mappings backed by NVMe, use the separate
[file first-touch benchmark](file-faults.md).

## Run one kernel

Use the [normal build environment](../README.md#build-and-test) with the full
configuration, Python 3, QEMU, xorriso and mke2fs. On a Linux x86-64 host with
the native GNU toolchain, run the following from the repository root.

```sh
python3 tools/gen-config.py configs/full_defconfig
make -j8 CC=gcc LD=ld OBJCOPY=objcopy NM=nm build/aegis-runtime.iso
python3 tools/bench-runtime.py --cpu max --runs 8 --json build/runtime.json
```

For the x86_64-elf cross toolchain, omit the four tool overrides.
A single boot is useful for checking correctness. Use multiple boots to
estimate performance.

## Compare two kernels

Build the reference kernel in a separate checkout with the same configuration,
compiler, linker and build flags. Copy its stripped ELF into the candidate
tree, then package **both images together**. The base target takes its kernel
from the file you supply. The other target builds the kernel in this checkout.

```sh
mkdir -p build
cp ../reference/build/aegis-stripped.elf build/runtime-base.elf
make -j8 CC=gcc LD=ld OBJCOPY=objcopy NM=nm \
    build/aegis-runtime-base.iso build/aegis-runtime.iso
python3 tools/bench-runtime.py build/aegis-runtime-base.iso \
    --compare build/aegis-runtime.iso --cpu max --smp 2 --runs 16 \
    --json build/comparison.json
```

To compare the optional round-robin scheduler, substitute
`aegis-runtime-base-rr.iso` and `aegis-runtime-rr.iso` in both commands.
This adds `sched=rr` to both boot entries. Some older kernels take a timer
tick per blocking handoff, so allow extra time for these runs.

Both images use the same `build/runtime-rootfs.img`. Even two fresh ext2
images populated from identical programs can have different metadata. The
runner extracts the embedded files with xorriso, records SHA-256 digests of
both ISOs, both kernels and the guest filesystems, and rejects different
guest bytes. Each trial boots a fresh VM for each image, alternating which
image goes first. Boot and media preparation time are outside the samples.

QEMU runs Q35 with TCG, 1536 MiB and two CPUs by default. Use `--cpu max`
to exercise SMAP and SMEP, `--cpu max,-erms` for the non-ERMS copy path,
or the default `--cpu qemu64` for the conservative CPU model. Repeat
with `--smp 1` and `--smp 4` to distinguish local work from cross-CPU
synchronization. Keep host load, core placement and QEMU version comparable.
TCG timings include emulation costs, especially for repeated string
instructions and TLB invalidation. Hardware results can differ substantially.

## Read the results

Each operation runs a warm-up of `count / 16 + 1` iterations before two
monotonic clock reads bracket the measured batch. The runner checks the
guest's TSC clock, online CPU count, protections, capability policy, final
workload count, PID 1 exit and halt. It also requires the same kernel
command line and scheduler throughout. A failed operation, invalid record or
change in operation order or counts invalidates the run. Output goes to the
serial port after each batch.

- **first** and **second** give median nanoseconds per operation.
- **speedup** divides the first median by the second. **paired** is the
  median of the first/second ratios from corresponding trials.
- **wins** counts the pairs where the second image finished faster.
  Values near half suggest a small difference may be noise.
- The JSON includes the QEMU command, protection state and calibration
  frequencies. Divide each raw `batches_ns` value by its `iterations`
  count for one boot's mean time per operation. Keep the full distribution,
  including slow boots. Batch means cannot measure individual tail latency.

## What a timed operation includes

| Group | Work |
| --- | --- |
| Controls | One getpid, voluntary yield or monotonic clock read, including a separate case with 512 mappings |
| Futex | Wait with an already changed value and wake with an empty wait queue |
| Files | Successful and missing path lookups, open/read/close, fstat, aligned and offset reads, writes and a read across two memfd pages |
| IPC | Round trips for a pipe, Unix socket or eventfd, plus a separate Unix socket exchange with a second process. A stream trial includes creation, a separate producer, 1 MiB transferred and verified, EOF and wait |
| Readiness | Zero-timeout poll of 1 or 32 descriptors, a ready descriptor at the end, empty and ready 32-descriptor epoll sets, and a sparse 1024-bit select set |
| VM | Map, touch and unmap, sparse or populated regions, 128 mappings, and alternating protections in a 256-page reservation |
| Protection | Revoke and restore access to 64 populated pages, preserving the contents |
| Processes | Fork and wait, fork with a 4 MiB mapping and four private writes, ELF or script exec, spawn with small or 56 KiB arguments and environment, and child status verification |

See [the guest](../test/runtime.c) for exact iteration counts and checks.
The regular `make test` suite covers the capability and syscall contract
separately. CI runs one extra protected boot for workload correctness.
