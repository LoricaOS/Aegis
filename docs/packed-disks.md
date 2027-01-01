# Indexed x86-64 boot modules

A kernel with the NUL-terminated string `Aegis:boot:AEGISRD1` in its
stripped ELF accepts the following optional format for the first two
page-aligned boot modules. Image builders should use raw modules with
older kernels. Existing raw ext2, FAT and firmware inputs keep their
original interfaces. An installed disk needs no special encoding.

The bootloader must verify the **complete stored module** against the
trusted configuration before handing it over. Packing adds no trust.
Verify both modules even when one has no data payload of its own.

## On-disk representation

All integers are unsigned little-endian. The directory immediately
follows the 16-byte header. There is no alignment padding or trailer.

| Offset | Bytes | Meaning |
| --- | --- | --- |
| 0 | 8 | ASCII `AEGISRD1` |
| 8 | 4 | Logical size, a positive multiple of 512 up to 256 MiB |
| 12 | 4 | Chunk size, always 65,536 |
| 16 | 4 per chunk | Directory in ascending logical order |
| After directory | Variable | Payloads in directory order |

The chunk count is the logical size divided by 65,536, rounded up.
If the division has a remainder, the **first** chunk has that length.
All other chunks have the full length. This lets a sector-sized installation
descriptor precede aligned ESP and filesystem data without splitting every
shared block across two chunks.

| Directory value | Meaning |
| --- | --- |
| 0 | All zeroes, no payload |
| Equal to the chunk length | That many literal bytes |
| Positive and smaller than the chunk length | That many bytes of an independent LZ4 block with no frame, dictionary or checksum |
| Bit 31 set | No payload. The lower 31 bits index a same-length chunk of module 0, starting at 0. Only module 1 may use this form. |

The driver bounds the directory, references and payload before publishing
the device. Recognized invalid geometry or an unavailable backing store
stops the live boot. Decoding is lazy. A malformed block fails the I/O,
and the cache never publishes a partial decode. No decoder reads across
a chunk boundary. An image builder should round-trip every chunk before
publishing the image.

## Lifetime and writes

The PMM keeps each indexed module's frames reserved. Both devices expose
512-byte sectors through the normal block layer with the same capability
checks as raw disks. Each has its own eight-slot decode cache and lock.
A first write copies only the affected 4 KiB pages into private frames.
The driver uses the permanent direct map and never changes kernel page
tables while handling a filesystem write. References point
only to the original immutable bytes, including when disk 0 has changed
before disk 1 is first read. Neither live writes nor installation can
change the other device's contents.

Run `python3 test/packed_disk_test.py` to check short and overlapping
matches, malformed inputs, cross-chunk I/O, concurrent writes, allocation
failures and isolation between the writable views.
