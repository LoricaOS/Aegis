# RAM-fed interactive shell qualification

Profile 19 extends the native-passed software-PTY/shell batch with a real
interactive `stsh` session. It remains **RAM-fed, not physical keyboard input**.
No USB-input driver, installed boot path, disk, login, authenticated session
or service is added. **All fifteen cases passed natively on J514s/T6030.**

## What the new case requires

The diagnostic process allocates an owned PTY, unlocks and opens its slave,
and forks a child. That child creates its own session, claims the PTY through
the ordinary `TIOCSCTTY` handler, attaches all three standard descriptors to
the slave, closes the master, and execs the unmodified rootfs `/bin/stsh`.
The parent retains only its software endpoints for driving and observing.

The fifteenth-case batch includes the prior fourteen cases and one new case
before final cleanup:

1. Wait for the real `[STSH] ready` marker and first editor prompt.
2. Type `echo EDIT_OX`, backspace, type `K`, and Enter. Require the actual
   output line `EDIT_OK`, not the editor's echo/redraw text.
3. Run `echo PTY_PIPE | /bin/cat` interactively and require its output.
4. Launch foreground `/bin/cat`. Observe its process group taking ownership
   of the PTY with the real read-only `TIOCGPGRP` ioctl before injecting input.
   Require its output and canonical EOF handling.
5. Require the shell to regain foreground ownership and draw another prompt.
6. Send Ctrl-D on the empty editor line. Require shell exit status zero,
   ordinary reaping, and exact restoration of the original termios structure.

Final cleanup must reap all twenty-two children and leave only PID1 and the
bounded runtime idle task. Full success is `passed=0x7fff`, `failed=0`,
`not_run=0`, fifteen success nibbles and `reason=0`. Both final QRs identify
build `interactive-qr1`; their run identifier and cache state must match.

The driver uses nonblocking master reads, bounded transcript storage and
monotonic deadlines for receive, foreground ownership and shell exit waits.
It waits on actual output/state rather than assuming a fixed startup delay.
A timeout is not silently accepted or repaired: the case fails and surviving
children invalidate final cleanup. It never retries a native chainload.

This tests backspace editing, canonical/raw EOF, a foreground command and
ownership restoration. It does **not** qualify Ctrl-C delivery, stopped jobs,
background job lifecycle, terminal resizing, all editing keys or physical
input.

## Shared fix and diagnostic scope

ARM64 syscall 157 (`setsid`) previously fell through to the internal x86-numbered
dispatch table's `prctl` stub. It now maps to internal 112, the existing
`sys_setsid` implementation. That handler creates only the caller's session
and process-group identity, rejects an existing group leader, and changes
neither capability slots nor authentication/admin state. Its authority-epoch
update remains unchanged. x86's dispatch and the other ARM64 mappings are
unchanged.

The observer additionally admits the finite software-terminal operations used
by this workload: termios and controlling/foreground-PTY ioctls, process-group
and session calls, `getcwd`, libc's bounded `munmap`, `/etc/motd`, RAM history
output, and default/ignore actions for SIGCHLD and SIGTTOU. Arbitrary signal
handlers, other signal numbers, physical input and unlisted devices remain
outside scope. Actual syscall, descriptor, session, uaccess and capability
checks still supply the results; no test observer grants authority.

The TTY authority regression exercises same-session IPC-based handoff as well
as no-capability, wrong-rights, unrelated-session, uid-zero and invalid-pointer
refusals. Its host fixture was missing `SIGWINCH`; only that test constant was
restored, without changing production signal or TTY policy.

## Native result

The owner's two scanned reports from the single RAM chainload
`usb-20261113T215418Z-54000` are archived verbatim in
`interactive-20261113T215418Z-results.json` and
`interactive-20261113T215418Z-timing.json`. Both identify run `0x53fe78f28`,
build `interactive-qr1`, and SCTLR `0x100030551985` (I/D caches on).

All fifteen cases passed, with mask `0x7fff`, no failures or skipped cases,
1100 syscall entries, twenty-two children created and reaped, and 187 ordinary
EL0 data faults handled. Twenty-one timer FIQs were observed (eleven user,
ten idle). The mounted RAM rootfs and entropy checks passed; 15,851 pages
(61.91796875 MiB) remained free in the bounded arena.

This includes the new interactive case's backspace edit, pipeline, foreground
cat input, canonical EOF, foreground restoration, editor Ctrl-D exit and
exact termios restoration. It is still a RAM-fed session, not physical input
or complete job-control qualification.

The host USB read exception after vectoring is not the result. The matched
final correctness/timing reports above are the evidence.

Selected native baseline:

| Measurement | Result |
| --- | --- |
| Full 256-call EL0 getpid batch | 95.302 us total, 0.372 us/call |
| Fork dispatch interval, mean of 22 | 103.345 us |
| Exec dispatch interval, mean of 17 mixed images | 291.933 us |
| Timer-active workload, including driver and deliberate sleeps | 210.155 ms |
| Maximum observed timer delivery lateness | 0.516 us |
| Three full 64 MiB integrity hashes | 1566.995 ms |
| RAM allocation/copy/full comparison | 202.228 ms |
| Status QR generation/drawing | 311.803 ms |

Intervals overlap and are not additive CPU costs. I/O and exit/reap intervals
include blocking/descheduling; their roughly 10 ms maxima in this run do not
by themselves establish 10 ms of CPU work or a cross-target regression.
Keep the full archived report rather than comparing mixed-operation means
against the smaller noninteractive workload as if they were identical.

```sh
python3 -B tools/apple-timing-report.py \
    docs/design/interactive-20261113T215418Z-timing.json \
    --results docs/design/interactive-20261113T215418Z-results.json \
    --environment native --label 'J514s RAM-fed interactive PTY baseline'
```

## Validation and timing

```sh
ROOTFS_IMAGE=/path/to/LoricaOS/build/arm64-server/rootfs.ext2 \
    make -f Makefile.appleinteractive check
```

That exact target runs actual low/high-memory QEMU boots plus the existing
runtime, cache-publication, software-fd scope and startup checks. Added host
checks execute the actual session-creation handler and ARM64 translation and
the interactive-only signal/software-terminal observer branches.

The qualified candidate passed all fifteen cases in both low- and high-memory
QEMU runs: 1108 syscall entries, twenty-two children reaped, 187 ordinary EL0
data faults handled, terminal state restored, and both no-SVC workers resumed.
Syscall/tick counts can vary with driver polling and scheduling; these are
observed values, not required native timing constants.

The previous shell batch also passed low/high and its contained-failure
injection. Normal ARM64 and x86 capability/smoke boots passed after the syscall
mapping fix. Offline pinned-payload and shell-syntax checks passed; no native
execution is inferred from those checks.

Frozen native-passed snapshot: `build/appleinteractive/interactive-passed/`.
The original candidate `build/appleinteractive/candidate-7feda67a3cbb/` is
retained unchanged.

| Artifact | SHA-256 |
| --- | --- |
| Image | `7feda67a3cbb911f355381a922d9e39dc1727ed6ed2fbc51c481fe4dfd4e3a7d` |
| Diagnostic workload ELF | `8ed91f89ec2c57d4ebcddf6f9e1c5fb8f3354c422bb8e126b2409f420d353450` |

The previous shell batch retains the exact native-passed workload ELF hash
`3b4b05ca7a9c0852c1f0ae39bcf5cfeea6b88c3e284e5c5de700ebe6921a158c`.
All native-passed artifacts remain frozen separately.

Timing rows include driver polling/sleeps, editor redraws, shell history and
interactive command work. They are not directly comparable with the smaller
profile 18 workload. QEMU validates accounting only; the archived matched
native reports are a single instrumented baseline, not a latency distribution.
No x86 or Pi 5 performance conclusion is implied.

`tools/apple-probe-usb.sh --check-interactive` prepares and checks the pinned
payload offline. `--arm-interactive` is a fresh, explicitly authorized one-shot
RAM chainload only, with the existing Stage-1 overlap/packed-size checks.
Neither path changes the installed boot selector, ESP or target disk.

The next gate after this qualification is a supported input/transport backend.
RAM-fed interactive operation does not by itself remove the need for QR
reports or make this a usable keyboard-backed native OS.
