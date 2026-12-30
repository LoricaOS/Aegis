# Storage contract

## Writable root

The ext2 backend accepts classic direct, single-, double- and triple-indirect
inodes with 1, 2 or 4 KiB blocks. The device must present 512-byte sectors;
GPT children translate native 4 KiB sectors. Do not pass a raw 4Kn disk as
an ext2 volume. The complete primary descriptor table is loaded and checked
before the first write. The limit is 16,384 groups, or **2 TiB** with 32,768
4 KiB blocks per group. A single group uses embedded storage; the maximum
writable table plus bitmap search hints takes 576 KiB. The data cache does
not scale with disk capacity.

VirtIO SCSI and VMware PVSCSI use the logical block size reported by
`READ CAPACITY(10)` for both capacity and transfers. They accept 512-byte
and 4 KiB blocks. They skip devices with other sizes or a saturated last
LBA (`0xffffffff`), which requires `READ CAPACITY(16)`. A timeout or a
completion for the wrong request takes the device offline until reboot.
The driver retains its transfer buffers because the adapter may still
access them. An ordinary completed command error affects only that request.

Only regular files interpret `i_dir_acl` as high size bits. Sizes beyond
`INT32_MAX` require dynamic revision and `large_file`. The block tree,
32-bit sector counter and indirect-block overhead all constrain dense files.
A sparse seek does not allocate the gap. The tested large offset is **1 TiB**
on 4 KiB blocks, not a claim that a TiB of data was transferred.
`O_TRUNC` releases the complete tree; general disk-file `ftruncate` is not
implemented. Directory positions are still bounded independently.

Supported superblock bits: `ext_attr`, `resize_inode`, `dir_index`,
`filetype`, `sparse_super` and `large_file`. These are layout checks, not
full xattr/ACL or indexed-directory support. Use ordinary linear directories
without external attributes. A shared magic number is not an invitation
to write an ext3 or ext4 image. Journaled, extent, `meta_bg`, 64-bit and
checksummed layouts are rejected by explicit `ext2` mounts.

### Experimental ext3 system root (14.1D)

The default remains ext2. For **new installations** Setup can additionally
reserve 1,025 blocks in group zero: 1,024 journal blocks and one indirect
map. The opt-in `lorica-journal` profile uses a 4 KiB classic ext3 filesystem
on a system partition or its unlocked XTS view. `ext3_system_load` checks
the geometry, inode 8, its backup and bit reservations, layout and physical
flush before boot uses the journal. It does not convert an old installation.
The label identifies a layout, not a trust mechanism. Arbitrary ext3 and
ext4 data disks are not boot profiles.

Replay and orphan cleanup precede root publication and policy lookup.
The outer root mutation owns a transaction across nested directory and inode
updates. An abort invalidates parsed inodes as well as cached blocks. The
root retains its existing permission, protected-path and executable checks.
`/proc/mounts` shows `ext3` on this profile. No other mount grants access to
an active system device. Use the matching Recovery image and kernel.

## Secondary volumes

In an ext2-root build, `mount("vblk0d1", "/mnt/data", "ext2", MS_RDONLY, NULL)`
mounts a clean data filesystem privately by **registered name**, not a
`/dev/...` string. `fat32` and `vfat` select FAT32. Omit `MS_RDONLY` for
writes, which require a working device flush. The target must be an existing
directory strictly below `/mnt`; no nested mounts, whitespace or dot
components. `nosuid`, `nodev` and `noexec` always apply. No symlink traversal,
device nodes, executable loading or file mappings from these volumes.

Attach requires `MOUNT` write and `DISK_ADMIN` read; writing or publishing
also requires `DISK_ADMIN` write. By default disk access is rechecked on
every use. The optional `disk_options_t` in `mount.h` names the expected
nonzero media generation; `publish=1` additionally grants access to **one
UID** with explicit `VOLUME` and ordinary VFS rights. This is not a session
token: the grant lasts until detach. Aegis GPT and decrypted system volumes
cannot be published. Normal ext2 ownership and mode bits still apply. FAT
has synthetic owner-only permissions. No raw disk or mount capability follows
from a `VOLUME` grant.

`disk_mount.c` holds one lock, up to 64 open descriptions and one filesystem
instance per mount. Root inode caches, protected anchors and policy lookup
never switch devices. ext2 shares allocation, mapping, reclamation,
directory updates and writeback with the root. FAT data mounts use a
separate 64-bit slot implementation rather than the legacy, compile-time
FAT root's global geometry. They support 512-byte sectors, mirrored FATs,
ASCII long filenames, short-name fallback, and files through 4 GiB minus
one byte. FSInfo free space is a hint; zero may mean unknown. This is not
exFAT, full Unicode VFAT, ACL or timestamp support. Both support creation,
positioned I/O, append, `O_TRUNC`, unlink, directory creation/removal,
file replacement and same-parent directory rename. Cross-volume rename
returns `EXDEV`. Open FAT entries cannot move or be deleted; ext2 unlinked
files live until final close. Indexed directories, external attributes,
special modes and unsupported inode flags are not writable on data mounts.

### Journaled volumes (14.1C–E)

Use `ext3`, `ext4` or `exfat` to request a specific format. `auto` detects
the format **after** checking the generation and claiming the volume.
It does not retry failed journal validation as another type. All of the
existing mount restrictions apply. A read-only request never replays a
journal; `EUCLEAN` (117) means an ext journal needs recovery. Check a copy
offline, request explicit offline replay, or request a writable mount.
A writable mount may recover the disk before the target is published.
Mounting does not format a partition, create a journal or migrate a root.

`journal.c` supports one outstanding transaction in the existing internal
inode-8 journal. The unit is one namespace mutation, truncate, chmod or VFS
write chunk, **not** an entire multi-write save. `write`, individual
`writev` elements and `pwrite64` can stage up to 64 KiB on the journaled
system root and 32 KiB on journaled data mounts. Short transfers are
possible. Other filesystems retain single-page staging.
All file data and metadata, including cache evictions, pass through the
same per-volume overlay. Payload pages are acquired on demand, up to 128
distinct blocks or one descriptor's actual tag capacity, whichever is smaller.
Overflow aborts with `E2BIG` and reloads the committed state. Each successful
mutation is synchronously checkpointed:

1. Prepare a complete descriptor, escaped payloads, checksummed commit and
   zero tail in the **inactive** journal window (starts 1 and 132). Preserve
   any previously published log intact. Set `needs_recovery` if necessary
   and flush this epoch.
2. Publish the sequence and start together in one sector and flush. This
   is the commit boundary. Before this switch, replay still sees the last
   checkpointed state, not the newly prepared descriptor.
3. Sort home blocks and write adjacent sectors together (up to 64 KiB).
   Flush before returning success. **No asynchronous home writes.**
4. After a successful data write, leave its idempotent redo log published
   until the next commit supersedes it or `fsync`, `sync`, detach or orderly
   shutdown retires it. Namespace changes and replay retire immediately.
   Retirement flushes the advanced sequence and zero start before clearing
   and flushing `needs_recovery`. Keep the bit set for outstanding orphans.
   An abrupt stop can therefore leave a pending log despite durable homes.

The writer enables native journal checksums on first publication if absent:
JBD CRC32 or, with metadata checksums, JBD2 v3 CRC32C. Recovery accepts a
bounded ring history (4,096 tags/revokes, 128 winning payloads). It checks
sequence, tags, targets, identity, checksums and commits before applying the
latest surviving version of each block. It handles wrap, revoke records
and an empty commit at an incomplete tail. A failed commit invalidates the cache and blocks further
I/O and clean detach. A failed call does not prove that the transaction was
not durable. Do not pull live media; arrange a controlled shutdown and check
an offline copy. No external journals, fast commits, checksum v2,
asynchronous commits or orphan-file replay. Open regular files can be
unlinked or replaced. Their classic `s_last_orphan`/`i_dtime` chain is
reclaimed on last close or writable recovery (up to 256 entries). Unsupported or
damaged logs require offline tools. The internal journal must have
1,024–65,536 blocks and fit the supported mapping and reservation limits.

- **ext3:** classic ext2 geometry plus the internal journal. Plain ext2
  continues to use its own clean/dirty protocol.
- **ext4:** 1/2/4 KiB blocks, 32/64-byte descriptors with low 32-bit
  addresses, bounded flex groups, linear directories, CRC32C superblock,
  descriptors, allocation bitmaps on writable attach, inodes, external
  extent nodes and directory tails. Read-only mounts can follow extent
  trees up to depth five; holes and unwritten extents read as zero.
  Writes require a journal and supported flags. Extent path updates can
  propagate splits to the root, bounded at depth five (tested through two).
  A write into preallocation initializes only its own block. The internal
  journal inode itself must retain an initialized inline extent tree.
  Checksummed lazy block and inode bitmaps are synthesized on first
  allocation from validated group geometry, including flex-group metadata,
  backup superblocks, reserved GDT and padding. This does not eagerly zero
  inode tables. Indexed directories with checksummed half-MD4 hashes support
  index-preserving edits, leaf splits and one internal index level. Other
  shallow hash layouts can fall back to transactional linearization on
  insertion. No deeper directory index updates, bigalloc, inline data,
  encryption, external attribute editing or general ext4 compatibility.
- **exFAT:** clean revision 1.0 volumes, one FAT, 512-byte sectors,
  consecutive bitmap/upcase system files in the first root cluster's
  directory listing. Names use UTF-8 at the VFS and UTF-16 on disk, with
  case matching and hashing from the disk's upcase table. A component is
  limited to 255 UTF-8 bytes. Both boot regions, upcase table and
  entry-set checksums are verified. Valid-data length is distinct from
  stream length. Supports 64-bit positioned I/O, FAT chains and contiguous
  streams. Growth converts blocked contiguous runs to FAT chains and
  extends directories. At most 1 MiB of gap fill per request. Like FAT32,
  **not journaled**: use clean detach and check offline after interruption.

### Media and reservations

- GPT validates **all** entries for overlap before exposing any. Aegis
  partitions keep their `p1`, `p2`, … boot names. Linux filesystem and
  Microsoft basic data use `dN` by one-based slot. EFI and unknown types
  are not published. Disjoint siblings may be claimed together; claims
  exclude ancestors, descendants, raw writes, whole-drive scans and eject.
  Raw reads pin the backing slots while in flight. The registry holds 16
  devices including views. There is no MBR partition scanner.
- Syscall 522 takes `(op, pointer, value)`. With `DISK_ADMIN` read, op 0
  fills up to `value` bytes with 64-byte `blkdev_snapshot_t` records and
  returns the count. With write, ops 1 and 2 eject or rescan a **drive**
  named by the pointer, with `value` its required registration generation.
  Op 4 performs an exclusive generation-checked flush before journaled
  Setup. Op 3 requires both disk rights and an idle system partition. It
  replays the installed profile using the same engine as boot, without
  mounting it. Offline Recovery supplies the device name, encryption flag
  and, only for an unlocked root, the verified key in memory. Temporary
  crypto state is cleared and the view is never registered.
  Generations are per boot and change on replacement, not stable serials.
  Inventory can change between records; revalidate on action. Syscalls
  510–512 keep their legacy layout.
- With the ext filesystem build, op 5 checks an idle **data** volume by
  name and mandatory generation with disk read authority. It uses the
  mount loader and checks supported metadata (including ext4 allocation
  maps), not a recursive fsck. It writes nothing. Op 6 requires both disk
  rights and a pending ext3/4 journal or orphan list; it replays and syncs.
  Neither publishes a mount. Success returns `enum disk_format`; negative
  results are errors. Check again after replay.
- Ops 7 and 8 require **both** `DISK_ADMIN` rights at each call. Op 7
  accepts the selected generation and name, and issues a close-on-exec
  claim fd on the entire idle, writable, flushable 512-byte removable
  drive. No system or sibling partition may be registered. Op 8 takes the
  fd as `value` and a pointer to `{u64 drive_generation, lba, buf; u32 count,
  write;}`. Transfers address physical sectors, up to 128 at a time. Use
  `write=1` with zero count, LBA and buffer for a barrier. Ordinary VFS
  reads/writes cannot use the fd. Final close rescans after a write attempt
  before releasing the drive. This prevents interleaving with mounts,
  rescans and ejection; it does **not** make the layout change atomic.
  Disk Utility additionally verifies the exact supported GPT profile.
- `/proc/mounts` retains its five fields. `/proc/volumes` lists data
  mounts as `device target type generation ro|rw|offline total_KiB free_KiB`.
  `umount2(target, 0)` remains available. For generation-checked removal
  use the raw syscall with `generation << 8` in its 64-bit flags argument.
  Only after physical disconnection, bit 7 additionally permits **discard**
  of pending writes. It is not a force-unmount option for live media.
- Detach needs `MOUNT` write and the applicable disk rights. Open files,
  directories, duplicates and in-flight operations block detach. The
  namespace stays reserved while draining. A failed flush retains the
  mapping and claim. A failed metadata mutation can require offline
  checking rather than a retry. `fsync` drains the descriptor's own
  filesystem and drive; `sync` covers all mounted volumes.
- xHCI supports up to **eight** direct-attached bulk-only mass-storage
  transports (`usb0`–`usb7`), LUN 0, READ CAPACITY(10), within registry
  and controller limits. Transfers are serialized, not parallel queues.
  x86-64 scans all boot-attached sticks but only `usb0` remains in the
  automatic USB root selection order. Scan newly inserted GPT media explicitly.
  Eject requires an idle drive, SYNCHRONIZE CACHE and successful START
  STOP UNIT. Disconnect invalidates cached access. Close stale handles
  and explicitly forget lost mounts. A replacement can use another free
  name while the old one remains pinned. No UAS, USB hub,
  physical power control or real-device qualification is implied.

## Durability and tests

`sync`/`fsync` write back dirty slots and changed primary descriptor blocks,
then request physical cache flushes. NVMe, AHCI and negotiated VirtIO block
flushes report errors; unsupported transports cannot promise persistence.
Backups are offline snapshots, not live mirrors. Failed dirty eviction
retains the slot for retry. The clean marker follows successful sync on
orderly reboot. None of this makes ext2 transactional. After interruption,
check an offline copy with `e2fsck`; never repair a mounted filesystem.

```sh
python3 test/ext2_filesize_test.py --images   # host cc + e2fsprogs
python3 test/ext2_filesize_test.py --large-image   # requires sparse files
python3 test/ext2_filesize_test.py --volumes      # mtools, fsck.fat or fsck_msdos
python3 test/ext2_filesize_test.py --journal      # e2fsprogs including debugfs journal_write
python3 test/ext2_filesize_test.py --journal-bench --no-sanitize  # CPU time, not physical latency
python3 test/ext2_filesize_test.py --exfat        # mkfs.exfat + fsck.exfat; sparse 5 GiB host image
python3 test/ext2_parent_type_test.py
python3 test/fs_security_test.py
python3 test/scsi_geometry_test.py     # both SCSI drivers, 512-byte and 4 KiB blocks
make test
make -f Makefile.arm64 test
```

The image suite uses disposable files, cold reopens and forced `e2fsck -fn`.
It covers descriptor blocks after the first, file and directory indirection,
disk-full rollback, failed descriptor writeback, clean-marker failure,
secondary handles and refusal of other formats. `--volumes` runs four
host writers on two sibling views, checks replacement and stale identities,
injects failed barriers and disconnection, and verifies a cold reopen with
independent host tools. The GPT fixture checks exclusive layout claims,
overlap, encrypted aliases and concurrent 4Kn translation. Aligned transfers
pass through to the parent in runs; only partial native sectors require a
bounce buffer. XTS still uses 512-byte data units. Both boot suites also
exercise seek, positioned I/O, append, fsync and unlink above 4 GiB.

`test/journal_images.py` drives the real VFS and file-backed block device
in fresh processes. It cuts execution after completed writes and barriers,
interrupts replay, injects failed I/O, rejects damaged logs and checks
interoperability in both directions with `debugfs` and `e2fsck`. The same
`--journal` option invokes `test/ext4_images.py` for bitmap initialization,
HTree splits, and cold mutation/reclaim of depth-two trees. The ext3
root fixture also reorders writes within barrier epochs and cuts at each
512-byte sector prefix. It assumes atomic sectors and honest barriers;
it does not model intra-sector tearing, lost acknowledged flushes or
physical loss of power. The exFAT large-file
test preallocates a contiguous stream in a sparse host file and appends
above 4 GiB; it does not transfer 4 GiB of payload.
