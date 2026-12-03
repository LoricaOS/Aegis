# Apple Silicon: bounded init boot-mode discovery

## Status and stop point

Profile 14 (`Makefile.applebootstrap`) extends the real-vigil checkpoint.
It is **native passed on J514s/T6030**, as well as host/QEMU tested.
Native-passed Image SHA256:

`862702a127b45314871aa9ccf331c07a796ddcc1291f51b88d4aeb8a8924e79d`

The unmodified static-musl `/bin/vigil` runs through normal init creation,
its first main-entry profiler write, hostname setup, command-line snapshot
read/close, and the two startup log lines. Success is `bootstrap-qr1` /
`bootstrap-complete` / `reason=0`, immediately after the final newline of
`boot mode: text`. The last write completes normally; this last SVC does
not return to EL0 after the checkpoint publishes its result.

It stops **before diagnostics, account setup, signal handlers, service
discovery, child creation, input or the init loop**. This is a small bootstrap
gate, not a qualification of process lifecycle or an interactive OS.

## Authority and admission

The profile retains exactly the seven existing init bootstrap capabilities,
the normal ELF loader, shared initial stack, seeded RNG, private user root,
NX stack, and RAM-only mounted root filesystem. All asynchronous sources
remain masked. Profiles 5–13 keep their frozen native-passed snapshots.

After the main-entry marker the observer admits only an ordered continuation:

1. Raw ARM64 `sethostname(161)` with the exact six bytes `lorica`.
2. Read-only `openat(56)` of exactly `/proc/cmdline`, `AT_FDCWD`, accepting
   musl's ARM64 `O_LARGEFILE` but no write/create/device flags.
3. One bounded `read(63)` of at most the requested 255 bytes on that new fd,
   followed by `close(57)` of that same fd. Stdin is never admitted.
4. The optional executable-presence probe of exactly `/bin/bastion`, which
   must report `ENOENT` for this pinned server rootfs.
5. Monotonic clock reads and the exact bounded stdout log sequence: numeric
   timestamp prefix, `starting`, newline, timestamp, `boot mode: text`, newline.

No synthetic syscall results, capability bypasses, general filesystem access,
fork/clone, exec, waits, signals, sleeps, network or hardware input are added.
The inherited observer also checks the current task/root/frame, user W^X,
DAIF, exact capability set and 64-call budget at every boundary. Unexpected
continuation calls/arguments stop with reason 16; unexpected results with 17.
The six-word `apple_bootstrap_report` records state, fd, log step, successful
hostname call, successful command-line read and its byte count. The QR retains
the existing bounded vigil fields; completion implies all ordered gates passed.

The Apple checkpoint currently exposes an **empty kernel command line** in
`/proc/cmdline` (one newline byte), so vigil selects its normal text fallback
after finding no compositor. This does not qualify propagation of firmware
boot arguments, graphical selection or quiet-mode handling.

## General syscall fix

The audit found that ARM64 syscall 161 had no translation to the existing
internal `sys_sethostname(170)` handler. The dispatcher now translates it;
the existing `CAP_KIND_POWER` / write-right check is unchanged. The handler
also now checks `copy_from_user`'s result before committing hostname state,
so a failed/partial copy returns `EFAULT` and leaves the old name intact.
No uid-based authority or new init grant was introduced.

A separate pre-existing ARM64 mapping of 261 to kill was noticed during
the audit. This gate never admits 261; a full syscall-number audit remains
a follow-up rather than changing unrelated process-lifecycle behavior here.

## Evidence

`make -f Makefile.applebootstrap check` exercises:

- The PMM and handoff checks, eight rootfs ownership/refusal cases and the
  shared SHA-256 vectors/full pinned image.
- The 28 actual main-entry observer cases and 17 actual ordered continuation
  cases, including fork/exec/input, arbitrary/device/writable paths, wrong fd,
  oversized/empty reads, denied hostname, unexpected output and graphical mode.
- The actual hostname setter's capability, length, invalid-pointer and
  failed-copy atomicity behavior, plus its ARM64 dispatcher mapping.
- Low and sparse-high physical RAM boots with the real init. Both complete
  this actual syscall sequence:

  `(96, 113, 64, 161, 56, 63, 57, 48, 113, 64, 64, 64, 113, 64, 64, 64)`

The QEMU checks inspect the real kernel hostname (`lorica`), command-line
bytes returned into vigil's buffer, all six continuation state fields,
stdout, exact caps, user/kernel PTE ownership and W^X, PMM occupancy, source
rootfs immutability, RAM-copy filesystem write, and decoded/rendered QR.
The high-memory run uses native framebuffer geometry. No native target RAM
or actual boot entropy is captured by these fixture checks.

Logs are under ignored `build/evidence/apple-bootstrap-*`.
The prior `make -f Makefile.applevigil check` gate also passes unchanged.
Normal `make -f Makefile.arm64 test` passes its capability and no-init smoke
boots. `make CC=gcc LD=ld NM=nm OBJCOPY=objcopy test` passes the x86 capability
boot and both no-init smoke boots. These use the existing local host-tool/
firmware cache; the x86 command explicitly substitutes native GNU tools for
the otherwise configured `x86_64-elf-*` tools.

## Native result

The owner's scanned QR from the one-shot run
`build/applebootstrap/loader/usb-20261113T185645Z-24707` confirmed:

| Field | Value |
| --- | --- |
| Build / phase / reason | `bootstrap-qr1` / `bootstrap-complete` / `0` |
| PID / entered / main / console | `1` / `1` / `1` / `1` |
| Completed SVCs / final raw nr / return | `16` / `0x40` / `1` |
| Exact normal bootstrap capabilities | `7` |
| Rootfs mounted / RNG seeded | `1` / `1` |
| Arena / bytes | `0x000001000cd11000` / `0x8000000` |
| Kernel root / private user TTBR0 | `0x000001000cd11000` / `0x0000010010dec000` |
| User SP | `0x000007ffffffec80` |
| Free pages before rootfs / final | `0x7f78` / `0x3df3` |
| Reporter EL / SCTLR | `1` / `0x0000100030550985` |
| Reporter PC / SP | `0xffffffff802086b4` / `0xffffffff84027d30` |
| ESR / FAR / ELR | `0x56000000` / `0x50000000` / `0x403d40` |
| Atomic attempts / status / value / lock | `1` / `0` / `1` / `0` |

Completion requires the ordered hostname, command-line read/close and two
log-line gates described above. The last successful one-byte write is the
newline after `boot mode: text`; the checkpoint halts before returning from
that SVC. ESR is the lower-EL SVC64 class, not a fault; FAR retains the earlier
intentional uaccess test address. 15,859 pages (61.94921875 MiB) remain free.

The QR records the call count and last call, not a native per-call trace or
a dump of hostname/command-line memory. The full sequence and independent
memory inspection above are QEMU evidence. This result does not qualify
diagnostics, children, services, account setup, user preemption or input.

The exact passing Image and matching loader/kernel ELFs are frozen under
ignored `build/applebootstrap/bootstrap-passed/`; profile 14 selects that
snapshot. The implementation is local commit
`db8be214ac1b29171b1f95f6477fc4c3615050a8`; this native-result record follows
it. No target requests followed the one RAM chainload, and no retry was armed.
Nothing was pushed or landed on main.

## Hardware preparation

`tools/apple-probe-usb.sh --check-bootstrap` prepares offline and sends no
target requests. `--arm-bootstrap` is the separately authorized one-shot
RAM chainload, using the same pinned m1n1/DTB and unchanged Stage-1 live-memory
overlap checks. The large rootfs profile keeps the existing 256 MiB footprint
limit, reserved 64 MiB module and 128 MiB owned allocator pool.

No target disk, ESP, installed boot selector, SEP mailbox or boot policy is
changed. Do not treat the expected host USB disconnect after vectoring as
either success or failure; require the final `bootstrap-complete` QR.
