# Measuring first touch on a read-only file mapping

The x86-64 guest reads a 32 MiB file region through the ordinary mmap and page
fault paths. A fresh VM boots each kernel against a snapshot of the same GPT
disk. The disk contains an ext2 root, a deterministic data pattern and a
small test process installed as `/bin/vigil`. The kernel ISO has no test code
or timing hooks.

## Run the checks

Use the [normal build environment](../README.md#build-and-test), Python 3,
QEMU, xorriso and mke2fs. The host checks use a C11 compiler with AddressSanitizer
and UndefinedBehaviorSanitizer. Omit the four tool overrides when using the
x86_64-elf cross toolchain. Use GNU make on macOS.

```sh
python3 -B test/file_fault_test.py --san
python3 -B test/nvme_transfer_test.py --san
python3 -B test/ext2_filesize_test.py
python3 tools/gen-config.py configs/full_defconfig
make -j8 CC=gcc LD=ld OBJCOPY=objcopy NM=nm iso build/test-file_fault_guest
python3 -B tools/bench-file-faults.py --out build/fault-check build/aegis.iso
```

The last command defaults to TCG with four CPUs. It writes a new directory
containing the test disk, serial logs and `guest.csv`. Set `MKE2FS` to the
absolute path of mke2fs if needed. Pass no ISO to prepare only the disk.

## Compare kernels

Use the same compiler, configuration and build flags in two trees. On a Linux
host with KVM access and enough cores, supply both ISOs to alternate the order
each round. Reuse the disk from the first test to keep the guest and filesystem
bytes identical. Use a fresh output directory each time.

```sh
python3 -B tools/bench-file-faults.py --accel kvm --smp 11 --repeat 12 \
    --disk build/fault-check/nvme.img --out build/fault-pairs \
    ../reference/build/aegis.iso build/aegis.iso
python3 -B tools/bench-file-faults.py --sector-size 4096 --mdts 4 \
    --memory 128 --out build/fault-4kn build/aegis.iso
```

The second command creates a different disk with native 4 KiB sectors. Match
`--sector-size` to the original value when reusing a disk. The default
namespace has 512-byte sectors. The NVMe maximum data transfer size (MDTS)
is expressed as a power of two in 4 KiB units, so `--mdts 4` caps each
command at 64 KiB. Zero selects the controller's unlimited setting.

## Read the results

Each row gives a guest monotonic time in nanoseconds for the complete access
pattern. The timer includes releasing the readers, touching and checking the
data, and waiting for them to finish. It excludes thread creation, mmap, file
open and close, teardown and munmap. Compare medians from repeated boots.
TCG is useful for checking correctness. Timing under KVM still depends on
CPU placement, host load and storage caching.

Each case starts with a fresh mapping at a nonzero file offset. The guest
filesystem cache persists between cases in one boot. The free-page counts
bracket the accesses and include page tables and scratch space. Their
difference measures net allocation, not peak usage.

- One reader and eleven readers in one address space run forward, reverse,
  contiguous per-reader chunks, interleaved 16-page chunks, two sparse scans,
  overlapping reads and partial ends. The shared case touches page 23 first
  in every 32-page window, then a per-reader offset. With one reader that
  second offset is zero.
- Data checks include a partial file page, two pages past EOF, surrounding
  sentinel mappings and a private replacement in a split file mapping. A
  second process reads independent offsets at the same virtual address after
  the timed cases. It checks that fork alone grants no file access.
- Two additional pressure cases touch anonymous memory until less than
  16 MiB remains free, then fault on 16 separated file pages. The host tests
  force a one-frame budget at every position of the widest window, failed
  page-table installation, a stale generation and short reads.

The harness rejects missing samples, invalid timings, guest failures, missing
CPU or capability protections, a wrong storage path, and incomplete shutdown.
A run of this benchmark measures file faults. Measuring time to the first
generated token also requires running the model.
