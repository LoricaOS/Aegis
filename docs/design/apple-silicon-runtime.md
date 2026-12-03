# Apple Silicon: timed blocking, user preemption and baseline timings

## Status and purpose

Profile 16 (`Makefile.appleruntime`) extends the native-passed process suite.
All twelve cases **passed natively on J514s/T6030**, with a matched native
timing baseline, as well as the host/QEMU checks below.
No performance optimization or cross-target performance claim is implied.

Pinned native-passed Image SHA256:

`57509b16831e51f1a5a4d57293bbae638276271b2e65431394e9c22c171fae1b`

The exact Image and matching loader/kernel/fixture ELFs are frozen under
ignored `build/appleruntime/runtime-passed/`, promoted byte-for-byte from
`build/appleruntime/candidate-57509b16831e/`. The one-shot helper
selects that snapshot (`--check-runtime` offline, `--arm-runtime` only with
separate authorization), not a later rebuild. The original transport guards,
pinned m1n1/DTB and packed-payload budget are unchanged.

The same pinned module, RAM-only configure substitute and minimal service
policy are used. No target disk, ESP, boot selector, SEP mailbox, device
input, networking, account configurator, service supervisor or SMP is admitted.
The earlier native-passed Image remains frozen and is not rebuilt in place.

## Combined runtime batch

The first nine cases from the process suite remain: diagnostics, baseline
authority, RAM files, empty fork authority, COW, successful/missing exec,
nonblocking wait, ECHILD and bad user pointers. Two further fixture cases
exercise runtime behavior, followed by cleanup:

| Bit | Case |
| --- | --- |
| 0–8 | Existing diagnostic/process cases, unchanged |
| 9 | Two no-SVC EL0 workers plus a sleeping parent |
| 10 | 256-call getpid batch, absolute monotonic sleep and expired deadline |
| 11 | Reap every child, preserve original source hash, bounded idle-only remainder |

The workers spin for 100 ms of architectural-counter wall time, without any
syscall or voluntary yield in the assembly window. They verify integer
markers, all 32 FP/SIMD registers, FPSR/FPCR and distinct TPIDR_EL0 values.
The kernel independently requires delivered **and resumed** user FIQs in
both recorded worker PIDs. The parent checks its TLS survived too.

The parent blocks SIGCHLD around the timed interval so a legitimate child
exit cannot be mistaken for an early-sleep bug on a slower target, then
restores its prior mask. Child wait/reaping remains normal. It performs a
30 ms relative nanosleep while those workers run. A
later 20 ms absolute monotonic sleep runs after they exit, exercising timer
wakeup from the bounded idle loop. An already-expired absolute deadline must
return. No single elapsed-time upper bound is a performance target; the
five-second fixture ceiling is a starvation/runaway check.

All-pass is build `runtime-qr1`, phase `suite-complete`,
`passed=0xfff`, `failed=0`, `not_run=0`, `results=0x111111111111`.
The batch enters 376 syscalls and creates/reaps eight children.
Tick/fault counts need not be identical between runs; scheduling is live.

## Interrupt and authority boundaries

The physical timer runs at 100 Hz. IRQs remain masked. FIQ is enabled only
in EL0 and the small assembly idle wait window; the shared kernel runs with
FIQ masked. The handler validates the pending physical-timer source, stack
frame, task identity, CPU, mode and masks, then rearms before scheduling.
An FIQ in an arbitrary kernel/half-switch window is fatal, not a reason to
attempt unsafe kernel preemption.

The handler uses shared tick accounting and `sched_tick` (including sleeping
task wakeups), but does not call device pollers or the normal hardware timer
initialization path. Native code contains no GIC/AIC mapping or acknowledge.
QEMU alone adds its GIC IAR/EOI adapter to temporary Images, as with the older
kernel-thread preemption test; that adaptation is not in the native candidate.

Read-only EL0 physical-counter access is enabled for the no-SVC windows.
EL0 timer-control access is explicitly disabled. CNTKCTL is restored and the
physical timer is disabled before final integrity checks and report rendering.
Exactly one bounded kernel idle task remains alongside PID 1; all user
children must have exited and been reaped. Existing capability checks,
empty-fork authority and fresh-exec baseline admission are unchanged.

## Timing report and capture

At the native display size, two independent QR codes remain visible:

- **Right:** correctness results, `runtime-qr1`.
- **Left:** timings, schema `aegis.apple.timing1`, unit `counter-ticks`.

Scan both from the same boot. Their `run` fields are the same counter-start
correlation tag (not a cryptographic identifier). Neither encodes native
RAM, seeds, AT_RANDOM, credentials or an upload URL.

The timing QR records counter frequency, timer rate, MIDR, SCTLR, CTR, delivered
user/idle FIQs, maximum delivery lateness, and these baseline intervals:

| Metric | Measured boundary / interpretation |
| --- | --- |
| `boot` | First high-kernel status report to timer stop; excludes firmware/USB/loader and final checks |
| `wall` | Timer-active interval; includes intentional sleeps and user work |
| `init` | User init entry to first fork admission |
| `spawn` | Normal init ELF/process/stack construction |
| `hash` | Three complete 64 MiB integrity hashes, including final post-stop verification |
| `copy` | RAM allocation/mapping, module copy and complete byte comparison, not pure memcpy throughput |
| `cache` | Both source clean/invalidate passes; the ramdisk pass is nested inside `copy` |
| `mount` | VFS initialization and ext2 mount |
| `fault` | Ordinary EL0 fault handling, including COW |
| `observer` | Checked syscall entry/result observer work |
| `qr` | High-kernel status/correctness QR encoding and drawing, excluding the timing QR itself |
| `counter_min` | Minimum of 64 back-to-back serialized timestamp pairs; measurement floor, not a universal subtraction |
| `late_max` | Maximum delivery lateness relative to the armed timer deadline |

Each operation row (`getpid`, `fork`, `exec`, `wait`, `sleep`, `io`, `other`,
`exit_reap`) holds `[count, total, min, max]`. The dispatch windows exclude
most entry/result validation but include the small timestamp/bookkeeping
floor. Blocking/descheduling stays inside a call's elapsed interval.
`exit_reap` measures entry to the child's exit until its parent's successful
wait result. Exits do not have an ordinary syscall result callback.

`batch=[256,ticks]` separately measures a complete getpid batch from EL0,
including trap entry/return, the checked observers and any preemption. The
fixture reports those public counter ticks through its normal stdout write;
the observer accepts the bounded record only from the fixture PID at that
case and only after the write succeeds. This is not the same quantity as the
dispatch-only `getpid` row, and is not an uninstrumented syscall latency.

Rows and stages **overlap**: waits include child execution; sleeps include
deliberate delays; final hash and reporting occur after timer stop. Do not
sum them as CPU utilization or subtract all overhead rows from `boot`.
`io` mixes console, filesystem and entropy-device calls; error-return exec
and very short expired sleeps share their respective rows with successful
or blocking calls. Counts/min/max make that mixture visible; this is not a
percentile benchmark.

Runtime milestone bits update without rendering a QR while the timer is
active. This avoids making per-case framebuffer drawing the main source of
timer jitter. Normal user log writes still use the real console path and
are included in their dispatch intervals. Panic/fatal paths quiesce the
timer before rendering; fatal data is partial, and may use a cached free count.

Normalize saved QR JSONs offline:

```sh
python3 -B tools/apple-timing-report.py timing.json \
  --results runtime.json --environment native --label 'M3 Pro J514s baseline'
```

The tool requires an explicit environment/label, rejects mismatched run tags
and malformed sample arithmetic, retains partial-run/cache warnings, and
reports microseconds. `freq` is the architectural counter frequency:
**it is not the CPU frequency, and the samples are not CPU cycles.**

## What the baseline can and cannot tell us

The bring-up build still has **instruction caching disabled**. SCTLR records
that fact and the analyzer warns about it. Data mappings and cache maintenance
remain the previously qualified ones. Do not interpret this as production
Apple performance or compare its raw cost to a cache-enabled x86/Pi kernel.
A cache-enabled Apple qualification is a separate future gate, not a silent
profiling configuration change.

QEMU/TCG numbers validate accounting, positive intervals, timer behavior and
report encoding only. They are not predictions of Mac or Pi speed. No Pi 5
hardware timing, native x86 timing, thermal/DVFS characterization, PMU cycles,
multicore scaling, throughput percentile or optimization-effort estimate is
claimed. Before optimizing, repeat the same workload/build/cache mode on real
targets and keep each target's timer frequency and configuration with the data.

A concrete cross-target sensitivity is retained deliberately: the bring-up
integrity gate cleans the source before hashing, and normal `ramdisk_init`
cleans it again before copying. The latter protects the Pi's non-coherent
VideoCore-staged image and is a no-op on x86. `cache` exposes that cost without
deleting a safety step that another port relies on. Likewise, `hash` and
complete-copy verification are bring-up checks, not all normal OS boot work.
CTR also records the architectural minimum I/D line sizes: the shared ARM64
maintenance loops currently use a 64-byte stride chosen for the A76. A
different reported minimum may identify repeated work worth measuring on
Apple, not permission to remove barriers or assume the Pi's requirements.

## Shared sleep correctness fix

The old relative nanosleep waited on a rounded tick count, while
clock_nanosleep already used elapsed monotonic time. Entering at 9.9 ms and
requesting 20 ms could return at tick 2 (20 ms), after only 10.1 ms elapsed.

Both APIs now share the existing monotonic-deadline loop: ticks arrange
wakeups, elapsed monotonic time decides completion. This may add up to a tick
relative to the old under-sleep; that is an ABI correctness fix, not an Apple
optimization. Existing interruptible/return and remainder behavior is retained.
Overflowing duration/deadline arithmetic is rejected before blocking.

Host execution covers imminent ticks, faster tick accounting than elapsed
time, early/raced wakes, delayed ticks, past deadlines, zero sleeps, signals,
invalid pointers and overflow. Shared normal ARM64/x86 regression boots are
required; no Pi-specific cache/timer optimization is altered.

## Evidence and limits

The runtime check runs:

- Shared PMM/rootfs ownership/SHA checks and the existing 40 process observer cases.
- Actual fair first-entry and shared stack-entry tests.
- Actual sleep API deadline/refusal tests.
- Fifteen actual runtime FIQ source/frame/mode/identity/resume-state cases.
- Timing analyzer normalization/cache/TCG/partial/mismatched-run tests.
- Low and sparse-high QEMU runtime boots, requiring both no-SVC workers'
  preemption/resume, idle wakeups, eight reaps, source immutability, PMM/PTE W^X,
  and decoded correctness **and timing** QR matrices.
- Native-size pixel decoding of both QR codes, their non-overlap, format and
  framebuffer guard/padding preservation. Other profiles retain the font check.

Further hardware runs require separate owner arming.
No automatic retry, target probing after handoff, push or merge is implied.

Regression checks also pass for the previous process suite (including its
failure-aggregation control), kernel-thread preemption, normal ARM64/x86
capability/smoke boots, and a normal ARM64 LoricaOS server boot through
account setup, authenticated stsh login, architecture/version reads and
`/bin` listing. x86 validation explicitly uses
`make CC=gcc LD=ld NM=nm OBJCOPY=objcopy test`. No Pi 5 hardware boot or
physical cross-target performance measurement was run.

## Native result and first baseline

The owner's two scanned QRs from
`build/appleruntime/candidate-57509b16831e/usb-20261113T202701Z-38601`
have the same counter-start tag, `0x53e220b90`. Raw reports are retained as:

- [Correctness JSON](runtime-20261113T202701Z-results.json)
- [Timing JSON](runtime-20261113T202701Z-timing.json)

The native correctness result is `suite-complete`, `passed=0xfff`, `failed=0`,
`not_run=0`, `results=0x111111111111`, `first=0`, `reason=0`: all twelve cases
passed. It entered 376 syscalls, created/reaped all eight children, completed
diagnostics, and retained the mounted filesystem and seeded RNG. There were
14 physical-timer deliveries (11 user, 3 idle) and 15 ordinary data faults.
The worker-state and delivery/resume predicates, elapsed sleep assertions,
final task/authority checks and original-module hash all passed.

The arena is `0x000001000d137000`, size `0x8000000`, with `0x3dec` free pages
(61.921875 MiB) remaining. As in the process gate, the last entered syscall is
the child's exit (93); final completion happens when vigil's earlier wait
resumes and reaps it. ESR `0x56000000` is SVC64, not a fatal abort; FAR retains
the prior user-stack fault address. These are aggregate native reports, not
a native per-call trace or target-memory dump.

Reproduce the normalization:

```sh
python3 -B tools/apple-timing-report.py \
  docs/design/runtime-20261113T202701Z-timing.json \
  --results docs/design/runtime-20261113T202701Z-results.json \
  --environment native --label 'M3 Pro J514s cache-off baseline 20261113T202701Z'
```

Selected normalized measurements, at the reported 1 GHz **counter** frequency:

| Measurement | Native value | Interpretation |
| --- | --- | --- |
| Full EL0 getpid batch | 92.595 µs / 256 = 0.362 µs per call | Includes trap roundtrip, checked observer and possible preemption |
| Fork dispatch | 80.521 µs mean, 77.594–84.452 µs, n=8 | Small diagnostic processes, not a large application workload |
| Exec dispatch | 41.119–395.521 µs, n=3 | Mix of successful replacement and missing-exec control; mean is not successful-exec latency |
| Exit-to-reap interval | 27.300 µs mean, n=8 | Includes normal teardown/wakeup/reap |
| Initial ELF/process/stack construction | 0.690 ms | Normal initial vigil construction |
| User init entry to first fork admission | 1.261 ms | Diagnostic init path |
| Timer-active interval | 140.127 ms | Includes the deliberate spin/sleep workload; not overhead |
| Maximum observed timer lateness | 0.225 µs | Short checked run, not a worst-case latency guarantee or sleep precision |
| Three full 64 MiB integrity hashes | 1.567498 s total | Verification work; final hash occurs after timer stop |
| RAM allocation/copy/full comparison | 203.277 ms | Not a pure memcpy bandwidth measurement |
| High-kernel status QR encode/draw | 311.859 ms | Includes post-stop reporting, excludes timing QR |
| Both source cache clean/invalidate passes | 4.828 ms | Partly nested inside copy; Pi safety steps preserved |
| First high-kernel report to timer stop | 1.787294 s | Not end-to-end cold boot, USB/loader time or final-display time |

Individual dispatch and empty-timestamp minima include zero. That is below
this measurement's effective resolution, **not a free operation**. Prefer
the batch average over claims based on the smallest individual sample.
SCTLR confirms instruction caching is off. CTR reports 64/64-byte minimum
I/D line sizes; this report does not demonstrate a mismatch with the current
64-byte maintenance stride.

### Initial interpretation

No gross delay is evident in these small-process fork/exec/reap samples.
The conspicuous measured costs are deliberate integrity checks, checked RAM
copy/setup, and status rendering. Do not turn the overlapping table into a
percentage-of-boot calculation: one hash and some QR work happen after the
`boot` interval ends.

The three sleep samples total 76.359 ms; the longest is 46.655 ms. The
100 Hz wakeup quantization and runnable-worker scheduling matter here even
though observed FIQ delivery lateness was small. This is not yet a
high-resolution sleeping/timer facility.

The next controlled performance comparison should be a separately qualified
I-cache-on build with the same workload and measurements. Only then should
we attribute a cost to a shared algorithm or consider further optimization.
The 4.828 ms cache-maintenance measurement is not a reason to remove the
Pi's non-coherent boot safety. These data do not yet estimate production
throughput, other-port performance, or remaining optimization effort.

Implementation commits are `baddb73` (shared deadline fix) and
`c5ead0a23bc5da94419f8da600605c23a22a02d4` (runtime/timing gate); this native
record follows them. The listener made one RAM handoff, then disconnected
as expected. No retry was armed, and nothing was pushed or landed on main.
