# Loader-owned RAM rootfs checkpoint

## Status and scope

Profile 12 (`Makefile.applerootfs`) is **native passed on J514s/T6030**,
as well as host/QEMU tested. Native-passed Image SHA256:

`568102476ec8ef2c5a76231d5b6f13040efe3f9e4615738ccefed42fc1f2fb78`

This gate mounts the already-built LoricaOS ARM64 server filesystem through
the real ramdisk/ext2/VFS stack and tests RAM-only writes. It does not start
vigil, create processes, initialize storage/USB/network drivers or change
target disks or installed boot policy.

## Why a larger explicit image, not firmware reclaim

The input rootfs is exactly 64 MiB:

`25d8f742a9f8ff96f7e2ecf8f5f8088d8b102dcfd86b5d155685a4b7cfe0374f`

`tools/apple-rootfs-layout.py` rejects changed inputs instead of silently
packaging a different filesystem. This development artifact contains
`/bin/vigil` as ELF64/AArch64 and `/etc/lorica-version` as `1.7.0`.
It is an ignored local build artifact, not a newly published release.

The existing ramdisk driver copies its module into writable KVA pages.
Rather than add a second zero-copy ownership/lifetime model, this profile
preserves that driver and makes both source and destination explicit:

- a reserved, RO/XN 64 MiB module embedded in the loader Image, outside
  the real kernel ELF and outside usable PMM memory;
- a 128 MiB image-owned allocator arena, including the writable ramdisk
  copy, page tables, refcounts and remaining free pages;
- no other DRAM admitted or reclaimed.

The complete padded loader footprint is 206,741,504 bytes, below this
profile's 256 MiB limit. Other profiles retain their 24 MiB loader bound
and 8 MiB allocator arena. The loader uses 160 bounded bootstrap table pages
for this image; other profiles retain 48. The real kernel ELF retains its
16 MiB cap. No block mappings, generic MMIO windows or user permissions
are introduced.

The handoff rejects foreign/wrapped/unaligned modules, wrong sizes, kernel
overlap, arena overlap and excessive image footprints. Module contents are
not allocator authority: PMM sees only the arena. The normal kernel-image
W^X mappings, Device framebuffer and empty TTBR0 are retained. The low NC
module alias is retired before the new WB mapping is consumed. Cache
maintenance is confined to the owned module/arena and existing metadata.

## Transfer budget

m1n1's pinned gzip path decompresses into its heapblock allocation and reserves
the full result, with a 1 GiB decompression cap. No Stage-1 live-heap guard is
changed. Explicitly padded BSS stays in the compressed payload, so its zeroes
cost ownership/RAM, not a 128 MiB USB transfer.

Measured for this candidate:

- encoded Aegis Image: 2,818,686 bytes;
- complete Stage-1 payload: 7,235,654 bytes;
- aligned chainload copy including terminator: 7,241,728 bytes;
- conservative observed Stage-1 window floor: 7,864,320 bytes;
- headroom against that floor: 622,592 bytes.

Offline preparation enforces the floor as an additional filter. The unchanged
chainloader still checks the **actual** connected target's heap and protected
memory and may refuse a different layout. That refusal is not authorization
to disable the guard or retry automatically.

## Runtime proof

The native-tested memory/timer/boot-seed prerequisites run first. The rootfs
gate then:

1. Checks the module's canonical mapping rejects a write.
2. Hashes the entire source with the existing shared SHA-256 implementation
   and compares it with the pinned filesystem digest.
3. Runs the existing `ramdisk_init` copy, comparing every byte of the result.
4. Initializes VFS and mounts `ramdisk0` with the existing ext2 driver.
5. Reads the vigil ELF identity and version file through VFS.
6. Creates `/home/live/.aegis-rootfs-check` in the RAM copy, writes a fixed
   public string through the kernel ext2 interface, syncs, reopens and verifies it.
7. Rehashes the entire original module, requiring that it remains unchanged.
8. Requires at least 32 MiB of allocator memory still free, then halts.

The VFS user-buffer write callback is not misused for a kernel buffer; the
existing kernel ext2 write API is used after VFS resolves/creates the file.
There is no new syscall shortcut or capability grant. No user process runs,
and ordinary user capability/DAC policy is unchanged.

Expected final QR:

- `build=rootfs-qr1`, `phase=rootfs-complete`, `reason=0`;
- `arena_bytes=0x8000000`, `module_bytes=0x4000000`;
- `copied=1`, `mounted=1`, `vigil=1`, `version=1`, `ram_write=1`, `source_ro=1`;
- `seeded=1`, `wiped=1`; the earlier owned-copy erasure limit still applies.

`vigil=1` means its file was read and its ELF identity verified—not that init
executed. `source_ro=1` describes the canonical mapping; the trusted kernel can
temporarily map the same owned module for copying. Full-source hashes prove
those operations did not alter it.

## Validation

Build with an explicit existing artifact path when checkouts are not siblings:

```sh
ROOTFS_IMAGE=/path/to/loricaos/build/arm64-server/rootfs.ext2 \
    make -f Makefile.applerootfs check
```

Checks cover:

- inherited memory host tests;
- eight actual ownership/refusal cases and SHA-256 vectors/full-image comparison
  against host hashlib;
- low and high physical QEMU boots, including native-size framebuffer;
- every rootfs source/copy PTE, permitted physical ranges, allocator budget,
  original module digest and reconstructed RAM-copy filesystem;
- independent debugfs readback of the synced file from the reconstructed copy;
- independent QR matrix and actual native-size framebuffer decoding;
- a corrupted source module, rejected with reason 3 before filesystem mount.

Positive runs leave 16,059/16,185 free pages (low/high geometry), approximately
63 MiB. Exact native metadata consumption may differ. The tests use public,
explicit fixture seeds and do not read native entropy or target RAM.
Normal ARM64 capability/no-init, x86 capability/Limine/Multiboot2 smoke,
and previous init-ABI regression suites pass. Their logs are
`build/evidence/apple-rootfs-{arm64-regression,x86-regression,init-regression}.log`.

## Native result

The owner's scanned report from
`build/applerootfs/loader/usb-20261113T180823Z-16070` confirmed:

| Field | Value |
| --- | --- |
| Build / phase / reason | `rootfs-qr1` / `rootfs-complete` / `0` |
| Copied / mounted / vigil / version | `1` / `1` / `1` / `1` |
| RAM write / canonical source RO | `1` / `1` |
| Allocator arena / bytes | `0x000001000cb0f000` / `0x8000000` |
| Reserved module / bytes | `0x00000100089eb000` / `0x4000000` |
| Kernel root | `0x000001000cb0f000` |
| Free pages before / after | `0x7f78` / `0x3f38` |
| Seed bytes / seeded / wiped | `0x40` / `1` / `1` |
| Reporter EL / SCTLR | `1` / `0x0000100030550985` |
| PC / SP | `0xffffffff802086d4` / `0xffffffff80286d90` |
| ESR / FAR / ELR | `0x96000004` / `0x50000000` / `0xffffffff8020189c` |
| Atomic attempts / status / value / lock | `1` / `0` / `1` / `0` |

The copy/filesystem work retained 16,448 pages: 16,384 for the ramdisk and
64 net metadata pages. 16,184 pages (63.21875 MiB) remain free. Success
requires both full-source SHA-256 checks, complete copy comparison and the
synced RAM-file readback. The target's actual Stage-1 overlap guard accepted
the aligned `0x6e8000` copy without relaxation.

ESR/FAR retain the earlier deliberate uaccess fault; the timer wait owns the
retained ELR. No process ran in this checkpoint. The exact Image and matching
loader/kernel ELFs are frozen under ignored `build/applerootfs/rootfs-passed/`;
the helper now selects that snapshot.

## Native operation and next gate

`tools/apple-probe-usb.sh --check-rootfs LINUX PYTHON` packages the pinned
candidate without target requests. `--arm-rootfs` still requires explicit
owner authorization after a fresh power-off. Use the existing Fedora USB-debug
entry and one RAM chainload, with no next-stage proxy probe. USB disconnect
after vectoring is expected and does not report the result. Wait for the
**final** QR: hashing/copying the larger image adds visible progress phases.

Profiles 5–11 continue to select their frozen native-passed snapshots. This
candidate and local rootfs/artifacts are not pushed or published by this work.
After a native filesystem pass, prepare the real vigil process-entry gate
using the existing init policy and startup machinery. Console/input, user
preemption, process lifecycle and services still need explicit qualification;
a mounted rootfs alone is not an interactive OS boot.
