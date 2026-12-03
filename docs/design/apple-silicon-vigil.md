# Real vigil main-entry checkpoint

## Status and scope

Profile 13 (`Makefile.applevigil`) is **native passed on J514s/T6030**,
as well as host/QEMU tested. Native-passed Image SHA256:

`32b2bf77050da0cdb42745b102670af33408ec7b238515e13c60d495d0ce6143`

This gate loads the actual static-musl `/bin/vigil` from the pinned LoricaOS
RAM rootfs through **normal `proc_spawn_init`/`proc_spawn`**, not the tiny
diagnostic ELF constructor. The normal ELF loader, shared startup ABI,
fd/TTY setup, scheduler first entry, trampoline, SVC dispatcher, uaccess and
console write path run. No vigil source or rootfs input is changed.

Success requires its real first-main profiler line:

`[PROF] <milliseconds> ms vigil-enter`

The kernel stops immediately after the normal write completes. The write's
SVC has not yet ERETed at the halt, but preceding libc-startup calls returned
normally and actual execution reached vigil's `main`.

## Authority and asynchronous boundary

The usual init bootstrap grants exactly seven existing capabilities:
VFS_OPEN R, VFS_WRITE W, VFS_READ R, IPC R, PROC_READ R|W,
THREAD_CREATE R and POWER R|W. This is not the earlier capless fixture.
The observer requires exactly that set, with no duplicates, surplus rights
or additional token kinds before/after each call. No new grant, admin/session
privilege, UID bypass or inheritance rule is introduced.

Policy/anchor loading uses the existing boot path. No idle/AP threads or
services are started. Timer conversion is initialized without enabling a
timer. Only this diagnostic process's initial frame has DAIF fully masked.
Normal production process entry is not changed to mask asynchronous sources.

The explicit diagnostic observer allows bounded, harmless libc startup calls:
tid/robust-list setup, identity queries, clock query, brk, private anonymous
non-executable/non-fixed mmap, and the one stdout marker write. It rejects
fork, exec, exit, reboot, input, network and unknown calls **before dispatch**.
All allowed calls still pass the normal syscall dispatcher and capability
checks; no return is synthesized.

There is no diagnostic fault recovery in this profile. Unexpected EL0 faults
fail and halt instead of using the tiny fixture's permission-test fixups.
Frames must belong to PID 1's guarded kernel stack, with the private user
root, EL0 mode/masks, executable RO user PC and writable NX user SP.
The 64-call budget is not a watchdog for an arbitrary pure userspace loop.

## User-stack rule

Normal init/exec/spawn user stacks previously omitted NX despite their
read/write VMAs. All three creation paths now request RW/NX consistently.
Fork/clone inherit their source mappings. This is a general W^X correction,
not a per-diagnostic permission override. Existing code remains RO/X.

## Proof and expected QR

Expected final report:

- `build=vigil-qr1`, `phase=vigil-complete`, `reason=0`;
- `pid=1`, `entered=1`, `main=1`, `console=1`, `caps=7`;
- `mounted=1`, `seeded=1`, private `ttbr0` and real user SP;
- final raw syscall `nr=0x40` (write), with its actual byte-count return.

QEMU observed the three raw aarch64 calls `(96, 113, 64)`:
set_tid_address, clock_gettime and write. The marker is copied and validated
before dispatch, then accepted only after a successful full normal write.
This ends before vigil's next sethostname call, service discovery, first-boot
setup, child creation or input. It is not a login/shell or full init boot.

The memory/module/seed/rootfs gates remain prerequisites: 128 MiB usable
loader-owned arena plus a separate reserved 64 MiB source module, with no
firmware-memory reclaim or device-driver admission. Profiles 5–13 retain
their frozen native-passed snapshots.

## Validation

```sh
ROOTFS_IMAGE=/path/to/loricaos/build/arm64-server/rootfs.ext2 \
    make -f Makefile.applevigil check
```

The suite runs inherited PMM/handoff/rootfs/SHA checks, 28 host executions of
the actual startup observer and capability guard, and low/high physical QEMU
boots with the real vigil. It independently checks syscall trace, actual
console text, root/copy integrity, frame allocation bitmap, user page-table
ownership and W^X (including all 256 stack pages), and QR matrix/native pixels.
Normal ARM64/x86 capability and no-init smoke suites pass after the NX change;
the existing memory/COW/refcount/authority/VMA/waitq host suite also passes.

Logs: `build/evidence/apple-vigil-{check-final,arm64-regression,x86-regression}.log`.

## Native result

The owner's scanned report from
`build/applevigil/loader/usb-20261113T183139Z-19020` confirmed:

| Field | Value |
| --- | --- |
| Build / phase / reason | `vigil-qr1` / `vigil-complete` / `0` |
| PID / entered / main / console | `1` / `1` / `1` / `1` |
| Completed SVCs / final raw nr / return | `3` / `0x40` / `0x1c` (28 bytes) |
| Exact normal bootstrap capabilities | `7` |
| Rootfs mounted / RNG seeded | `1` / `1` |
| Arena / bytes | `0x000001000c311000` / `0x8000000` |
| Kernel root / private user TTBR0 | `0x000001000c311000` / `0x00000100103ec000` |
| User SP | `0x000007ffffffec40` |
| Free pages before rootfs / final | `0x7f78` / `0x3df3` |
| Reporter EL / SCTLR | `1` / `0x0000100030550985` |
| Reporter PC / SP | `0xffffffff802086b4` / `0xffffffff84027e50` |
| ESR / FAR / ELR | `0x56000000` / `0x50000000` / `0x403d40` |
| Atomic attempts / status / value / lock | `1` / `0` / `1` / `0` |

The real static-musl vigil completed startup and reached its first main-entry
write. Its 28-byte profiler line was accepted only after normal sys_write
completed in the ordinary console path. The report captures the write SVC
(ESR class 0x15); FAR retains the prior intentional uaccess test address, not
a new fault. 15,859 pages (61.94921875 MiB) remain free.

The native QR records three completed calls and the last call, not the full
per-call trace; `(96, 113, 64)` remains the independently inspected QEMU
sequence. No child/service, input, general user preemption or full init loop
is qualified by this result.

The exact Image and matching loader/kernel ELFs are frozen under ignored
`build/applevigil/vigil-passed/`. Profile 13 selects that snapshot. The source
implementation is local commit `6e5df5bc15f4226e7f205aef85e70b4cd8c4795b`;
the native-result record follows it. Nothing was pushed or landed on main.

## One-shot hardware run

`--check-vigil` prepares offline; `--arm-vigil` uses the existing owner-approved
Fedora USB-debug entry and one RAM chainload. The first-stage live-heap guard
and conservative transfer filter remain intact. No target disks, installed
boot policy, SEP mailbox, hardware input, child services or network are touched.

Wait through the larger image's rootfs hash/copy phases and send the **final**
`vigil-complete` QR, not a transient `rootfs-complete` phase. The expected
USB disconnect/SerialException after vectoring is not a checkpoint result.
The next gate can extend real init progress
with explicit timer/process-lifecycle/input boundaries rather than enabling
all services blindly.
