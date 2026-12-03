# Apple software-terminal and shell batch

Profile 18 **passed natively on J514s/T6030**, as well as in QEMU. It extends
the native-passed I-cache/runtime batch without changing shared scheduler,
capability, PTY, shell, cache-maintenance or VM policy.

This is not an interactive Mac terminal. There is no physical keyboard,
USB-input driver, native UART input, login, authenticated session, account
setup or service startup in this profile. The normal rootfs `stsh` and commands
run through their actual syscall implementations, with software-only streams.

## Workload

The previous twelve runtime cases remain, with two additional cases before
final cleanup:

- **Case 11: PTYs.** Three allocate/unlock/open/close/reuse cycles using
  `/dev/ptmx` and `/dev/pts/0`, actual termios ioctls, and exact byte comparison
  in both directions. A slave name alone must not confer possession; opening
  it before owning an endpoint, while locked, and after closing the endpoints
  must fail. This tests raw software byte flow, not interactive job control.
- **Case 12: real shell.** Fork/exec the pinned rootfs `/bin/stsh -c`, run
  `/bin/echo`, `/bin/uname -m`, `/bin/cat /etc/lorica-version`, an echo-to-cat
  pipeline, RAM-file output redirection and readback. Require normal shell exit
  status and the complete exact captured output:

  ```text
  SHELL_BEGIN
  aarch64
  1.7.0
  PIPE_OK
  FILE_OK
  SHELL_END
  ```

  Stdin is an EOF software pipe; stdout and stderr share a capture pipe. No
  inherited console input descriptor is read, polled or duplicated.
- **Case 13: cleanup.** All seventeen children, including the shell and its
  eight command processes, must be reaped. Only PID1 and the bounded runtime
  idle task remain; the original 64 MiB source rootfs must still hash exactly.

The shell and command ELFs are unmodified public artifacts already in the
pinned rootfs. The diagnostic configure replacement is still installed only
in its disposable mounted RAM copy, with `service` policy. No authentication,
admin-session or first-boot installer authority is granted. Fork remains
capless; successful approved exec receives only the ordinary five baseline
capabilities. PID1 retains its exact seven.

## Scope and timing

The observer tracks software descriptor provenance across open, pipe, fork,
dup, close and exec/CLOEXEC. This bookkeeping restricts diagnostic scope; it
is not a substitute for descriptor lifetime, capability or uaccess checks.
Ordinary handlers provide all syscall results. Only fixed public executable
paths are admitted, and successful exec must reach the corresponding actual
ELF entry. Libc's nonblocking startup poll is limited to software descriptors;
read-only terminal-size queries on pipes/redirection files retain their
ordinary results. Anonymous private mappings remain non-executable and bounded;
libc's fixed PROT_NONE heap guard mapping is now admitted in this profile.
No executable mmap or new executable-page publication path is admitted.

The budgets are 32 PID slots, 8192 syscall entries and the existing 120-second
syscall-boundary deadline. These are finite test budgets, not a watchdog able
to recover a deadlocked kernel. The last 256 syscall entries form a ring.
Contained test failures aggregate; authority/frame/scope violations still
stop immediately.

Both final QR reports use build `shell-qr1`. Full success is
`passed=0x3fff`, `failed=0`, `not_run=0`, fourteen success nibbles, and equal
created/reaped counts of seventeen. Runtime timer source/frame/resume checks
and the old no-SVC workers remain active. Timings include the new shell work
in the existing operation rows. They are **not** directly comparable with the
smaller profile 16/17 workload; QEMU validates accounting, not native speed.
This does not establish x86 or Pi 5 performance.

## Native result and baseline

The owner's scanned reports from the single RAM chainload
`usb-20261113T213908Z-47906` are archived verbatim in
`shell-20261113T213908Z-results.json` and
`shell-20261113T213908Z-timing.json`. Both identify run `0x53d87d887`, build
`shell-qr1`, and SCTLR `0x100030551985` (instruction and data caches on).

All fourteen cases passed: mask `0x3fff`, no failed or skipped cases, 613
syscall entries, seventeen children created and reaped, and 121 ordinary EL0
data faults handled. The timer delivered fourteen FIQs (eleven user, three
idle). The mounted RAM rootfs and boot entropy checks passed; 15,851 pages
(61.91796875 MiB) remained free in the bounded arena.

These reports qualify the software terminal/shell path, not physical input or
interactive job control. The host USB read exception after vectoring is not
the result; the matched final reports are.

Selected single-run timing baseline (1 GHz counter, not CPU-cycle counts):

| Measurement | Native result |
| --- | --- |
| Full 256-call EL0 getpid batch | 93.886 us total, 0.367 us/call |
| Fork dispatch interval, mean of 17 | 99.737 us |
| Exec dispatch interval, mean of 12 mixed images | 291.240 us |
| Exit/reap interval, mean of 17 | 27.485 us |
| Timer-active workload, including deliberate sleeps | 144.590 ms |
| Maximum observed timer delivery lateness | 1.081 us |
| Three full 64 MiB integrity hashes | 1567.204 ms |
| RAM allocation/copy/full comparison | 202.611 ms |
| Status QR generation/drawing | 311.848 ms |

Intervals overlap and have different endpoints; they must not be summed.
In particular, the integrity-hash and QR totals include work outside the
timer-active interval. The dominant measured bulk costs remain diagnostic
integrity hashing and display work, not evidence of a shell scheduling stall.
This is one instrumented bring-up run, not a latency distribution or a
cross-target optimization conclusion.

To normalize the native timing baseline:

```sh
python3 -B tools/apple-timing-report.py \
    docs/design/shell-20261113T213908Z-timing.json \
    --results docs/design/shell-20261113T213908Z-results.json \
    --environment native --label 'J514s software PTY and real shell baseline'
```

## Reproduction and frozen artifacts

```sh
ROOTFS_IMAGE=/path/to/LoricaOS/build/arm64-server/rootfs.ext2 \
    make -f Makefile.appleshell check
```

The exact target runs host checks, actual low/high-memory QEMU boots, and a
QEMU-only early contained-failure injection. That injected RAM-file failure
must still reach the PTY and shell cases and reap all children.

Recorded QEMU results:

- Low/high: all fourteen cases pass, 613 syscall entries, seventeen children
  reaped, 121 ordinary EL0 data faults handled; both no-SVC workers resume.
- Injected run: `passed=0x3ffb`, `failed=0x4`; all later cases still run.
- Previous profile 17 regression: same native-baseline workload ELF hash,
  all twelve cases pass low/high.
- Normal ARM64 and x86 capability/smoke boots pass. These are kernel-only
  regression boots, not new native hardware qualifications.

Frozen native-passed snapshot: `build/appleshell/shell-passed/`.
The original `build/appleshell/candidate-d89699f7a762/` is retained unchanged.

| Artifact | SHA-256 |
| --- | --- |
| Image | `d89699f7a762c72c9c4eeb6cc01170e5bf5f67319aca0b6b8b4e3315537d2eab` |
| Diagnostic workload ELF | `3b4b05ca7a9c0852c1f0ae39bcf5cfeea6b88c3e284e5c5de700ebe6921a158c` |
| Original source rootfs | `25d8f742a9f8ff96f7e2ecf8f5f8088d8b102dcfd86b5d155685a4b7cfe0374f` |

`tools/apple-probe-usb.sh --check-shell` performs offline pinned-payload checks
only. `--arm-shell` is reserved for an explicitly requested, fresh power-off,
single RAM chainload through the existing Fedora USB-debug entry. It must not
be used to retry automatically. The existing Stage-1 overlap and packed-size
guards remain intact. No ESP, installed boot selector or physical disk is
written. Existing native-passed profile snapshots remain unchanged.

The next separate gate is a supported input/transport
backend. This batch alone does not eliminate the need for QR reporting.
