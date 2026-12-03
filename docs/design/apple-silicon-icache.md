# Apple Silicon: controlled instruction-cache qualification

## Status and controlled variable

Profile 17 (`Makefile.appleicache`) **passed all twelve cases natively on
J514s/T6030**, as well as the host/QEMU checks below.
It uses the already native-passed runtime batch and timing definitions, with
instruction caching enabled at the owned higher-half entry. This is not a
general optimization pass or admission of additional devices/services.

Native-passed Image SHA256:

`8e9a212d33cdeb1059cfebe3f3c64b4d0a3936525444548615283d711231c2d8`

The runtime workload ELF must remain byte-identical to the native cache-off
baseline, SHA256:

`778775527f1b0ef069998f04baca426fa05415fe98d48977cc61efcb1e587fa5`

The check refuses a changed fixture instead of presenting an uncontrolled
comparison. Compiler settings, rootfs module, authority model, test cases,
timer rate, counters and timing boundaries are unchanged. Necessary changes
to cache-state admission, startup instructions and report labels mean the
kernel binaries themselves are not byte-identical.

The native-passed cache-off Image remains frozen under
`build/appleruntime/runtime-passed/`. Do not overwrite it or compare QEMU
elapsed times to its native baseline.

## Transition and executable-page audit

The low loader still requires caches off on its original mapping. The bridge
retires the low NC kernel-blob alias, installs high WB/RO/X text mappings,
completes owned-span DC CIVAC plus barriers, and enables D-cache exactly as
before. It does **not** enable I-cache while still running on the loader stack.

At `apple_kernel_start`, with all async sources masked:

1. Select SP_EL1 and install the image-owned high stack.
2. Complete prior accesses (`DSB SY`).
3. Invalidate this PE's stale instruction-cache contents (`IC IALLU`).
4. Complete invalidation (`DSB SY; ISB`).
5. Preserve SCTLR's other bits while setting only `I` (bit 12).
6. Execute `ISB` before entering C.

This is a local instruction-cache invalidation, not a data-cache set/way
operation or a read/write of firmware memory. Other CPUs remain parked.
The high entry and post-VMM checks require `(SCTLR & 0x1005) == 0x1005`;
the cache-off profile still requires exactly `5`. Neither accepts either
state indiscriminately. PAN setup preserves the cache bits.

Existing executable ELF loading already:

- Zeros the entire allocated segment, then copies file bytes.
- For PF_X, cleans D-cache to PoU, completes that clean, invalidates I-cache
  for the range and completes synchronization with barriers/ISB.
- Publishes user executable mappings only afterward, with W^X enforced.
- Retires the temporary kernel mapping without freeing the user's frames.

The active fork route is default-on COW. It shares existing read-only
executable frames; writable data faults copy NX pages. It does not introduce
new unsynchronized instruction copies in this workload. No production ELF,
VM, crypto or shared cache-maintenance algorithm was changed for this gate.

### Limits and follow-ups

Host execution verifies that the real ELF loader calls synchronization after
new bytes/zeroed tails are present and before executable publication, including
three different payloads in the same dirty simulated frame. It is **not** a
hardware stale-cache model. QEMU likewise does not faithfully model native
instruction-cache coherency; the Mac run is still mandatory.

This qualification covers the fixed COW/ELF runtime workload, not arbitrary
self-modifying code, executable mmap/mprotect transitions, eager-copy fork
(`nocow`), or SMP instruction-cache synchronization. The audit found that the
eager-copy ARM64 fork path currently copies fresh pages without an explicit
executable-cache sync; that is a separate correctness follow-up before that
path is admitted. It is not enabled here, and no fallback or permission
relaxation is used to mask a failure. Diverse/recycled executable workloads
need further native coverage before broader execution features are qualified.

The shared 64-byte maintenance stride, Pi non-coherent source protection,
barriers, memory ownership, capability checks and user W^X remain unchanged.

## Result format and comparison

The same twelve cases must complete: `passed=0xfff`, `failed=0`, `not_run=0`,
376 syscall entries and eight child reaps in the tested workload. Both
no-SVC workers must receive and resume FIQs with integer/FP/TLS state intact;
relative and absolute timed blocking and idle wakeups remain required.

The final right-hand correctness QR and left-hand timing QR use build
`icache-qr1`. The timing schema remains `aegis.apple.timing1`, with matching
counter-start run tags. Both reports must agree on SCTLR, with I-cache on.
The analyzer rejects a cache-on report with SCTLR.I clear, or mismatched
build/cache/run pairs. It still accepts the archived `runtime-qr1` baseline.

```sh
python3 -B tools/apple-timing-report.py timing-on.json \
  --results results-on.json --environment native --label 'J514s I-cache-on pilot'
```

Compare against the raw cache-off reports linked from
`apple-silicon-runtime.md`, not a QEMU run. Preserve counter frequency, MIDR,
CTR, SCTLR, fixture/image hashes, environment and run conditions. A single
before/after pilot cannot control DVFS, thermals or all cache warmth.

The 100 ms worker spins, sleeps, blocking waits and overlapping rows retain
their original meanings. The active interval is not CPU overhead; diagnostic
hashing/copy verification and QR output are not ordinary production boot work.
Zero minima remain resolution-limited. No gain, cross-target performance
ratio, or optimization-effort estimate is claimed before native measurements.

## Evidence

`make -f Makefile.appleicache check` passes:

- Shared ownership/SHA, process observer, stack, scheduler and deadline tests.
- Runtime FIQ source/frame/mode/resume checks and timing-analyzer validation.
- The same low and sparse-high actual-kernel runtime boots, all twelve cases,
  both no-SVC workers, eight reaps, retained source hash and user/kernel PTE W^X.
- Both correctness and timing QR decoding, native-size pixel decoding and
  non-overlap/guard checks, with the required I bit checked after VMM and at halt.
- Cache transition order in preprocessed assembly, unchanged cache-off entry,
  actual ELF sync-before-publication with dirty-frame reuse, data NX and W+X refusal.
- Actual ARM64/x86 COW checks that read-only executable pages stay shared/nonwritable.
- Byte-identical workload ELF compared to the frozen native cache-off fixture.

The linked high-entry disassembly also shows the expected invalidate/barrier/
SCTLR sequence. Loader and kernel ELFs have no remaining relocations.
The cache-off runtime gate is checked separately as a regression. These
changes do not alter normal x86/Pi production code; no physical x86/Pi boot
or new cross-target performance measurement is claimed.

## Native result and pilot comparison

The owner's paired scans from
`build/appleicache/candidate-8e9a212d33cd/usb-20261113T211130Z-41723`
have matching run tag `0x53b880b19`:

- [Correctness JSON](icache-20261113T211130Z-results.json)
- [Timing JSON](icache-20261113T211130Z-timing.json)

SCTLR is `0x0000100030551985`, with I set. All twelve cases passed:
`passed=0xfff`, `failed=0`, `not_run=0`, `results=0x111111111111`,
`reason=0`. The run entered 376 syscalls, created/reaped eight children,
completed diagnostics and retained the mounted filesystem and seeded RNG.
There were 14 timer deliveries (11 user, 3 idle), 15 ordinary data faults,
and `0x3dec` free pages (61.921875 MiB). The workload ELF is the same
byte-for-byte fixture as the preceding native cache-off run.

| Checked interval | Cache off | I bit set |
| --- | ---: | ---: |
| First high-kernel report to timer stop | 1787.294 ms | 1785.442 ms |
| Three 64 MiB hashes, including post-stop check | 1567.498 ms | 1567.085 ms |
| Allocation/copy/full comparison | 203.277 ms | 201.881 ms |
| Status QR encode/draw | 311.859 ms | 311.884 ms |
| Both source cache-maintenance passes | 4.827818 ms | 4.827819 ms |
| Full getpid batch, 256 calls | 92.595 µs | 91.969 µs |
| Fork dispatch mean, n=8 | 80.521 µs | 80.547 µs |

The intervals overlap and must not be summed. This pilot shows **no material
speedup**: the longest intervals are nearly unchanged. It proves the requested
register state and this workload's correctness, not an effective hardware-cache
hit rate or a causal performance gain. Implementation/cache behavior, other
bottlenecks and uncontrolled run conditions remain possible explanations.
Do not infer that I-cache is useless or rewrite shared VM/crypto/cache logic
from this pair. Deeper performance investigation is deferred while building
toward the console/shell.

The exact native-passed bundle is under `build/appleicache/icache-passed/`,
copied without modification from the candidate. Implementation commit:
`b480a1680638bf8e7cf61add732e71f0217f6511`. This result record follows it.
The listener made one RAM handoff and then disconnected as expected. Nothing
was retried, pushed or landed on main.

## Hardware preparation

The exact candidate Image and matching loader/kernel/fixture ELFs are kept
under ignored `build/appleicache/icache-passed/`, selected by
`--check-icache` / `--arm-icache`.
Offline preparation must pass before a separately authorized one-shot run.
The original pinned m1n1/DTB, RAM-only transport and live-memory overlap guard
remain unchanged. There is no automatic retry, post-handoff proxy request,
disk/ESP/boot-selector write, push or merge.

Wait for the final two QRs. An expected host USB disconnect is not a result.
