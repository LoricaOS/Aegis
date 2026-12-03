# Apple Silicon: batched real-init and process suite

## Scope

`Makefile.applesuite` is an explicit RAM-only diagnostic build, not a default
kernel artifact or an interactive OS. All ten cases **passed natively on
J514s/T6030**, as well as in the host/QEMU checks below.
It replaces many tiny stop points with one bounded test batch.
The one-shot helper names this profile 15 (`--check-suite` / `--arm-suite`).
Native-passed Image SHA256:

`85ceb183860ab59d6aa1db1c4d13cb4de1e7eeccf8b74299430391a9d5507e82`

The exact Image and matching loader/kernel/fixture ELFs are frozen under
ignored `build/applesuite/process-passed/`, promoted byte-for-byte from
`build/applesuite/candidate-85ceb183860a/`. The one-shot helper selects
the native-passed snapshot, not a subsequently rebuilt loader. Earlier native-passed
profiles remain frozen separately. No native run of profile 15 is armed by
building or checking it.

The original pinned 64 MiB LoricaOS module stays read-only. Before policy and
anchor loading, only its mounted RAM copy receives:

- A freestanding diagnostic ELF at `/bin/configure`, standing in for the
  interactive configurator.
- A replacement `/etc/aegis/caps.d/configure` containing only `service`.
  It does **not** carry configure's first-boot AUTH/INSTALL grants.

Unmodified real vigil runs as PID 1 through normal diagnostics and its first
first-boot fork/exec/wait path. That path executes the fixture, which runs
independent cases, exits, and is reaped by real vigil. The observer stops
before vigil can proceed to service discovery or another child. No target
disk, ESP, installed selector, SEP mailbox, device input or network is touched.
This does not run or qualify the actual account configurator.

## Batch and report

Each completed case contributes one bit and one result nibble:

| Bit / nibble | Case | Failure code |
| --- | --- | --- |
| 0 | Real vigil diagnostics log and PID file | 2 |
| 1 | Exec'd fixture has only five service-baseline caps; privileged calls denied | 2 |
| 2 | RAM file create/write/close/reopen/read | 3 |
| 3 | Independent fork inherits zero authority | 4 |
| 4 | Real COW write, isolated parent data, exit status and reap | 5 |
| 5 | Child execs a new address space; fresh baseline caps, exit 42, reap | 6 |
| 6 | Missing exec returns ENOENT without destroying the child | 6 |
| 7 | WNOHANG followed by ordinary child exit/reap | 7 |
| 8 | ECHILD after all children; bad write pointer returns EFAULT | 8 |
| 9 | Vigil reaps fixture; no children remain; original module hash unchanged | 9 |

The final build/phase is `process-qr1` / `suite-complete`.
`passed`, `failed` and `not_run` are ten-bit masks. `results` holds one hex
nibble per case, least-significant nibble = case 0: zero means not run,
one means pass, and 2–9 identify a contained failure. `first` packs the first
failed case as `(case << 8) | code`. A completed run with contained failures
still says `suite-complete`: inspect `failed`, not just the phase.

All-pass is `passed=0x3ff`, `failed=0`, `not_run=0`,
`results=0x1111111111`, `first=0`. Milestone QRs update without stopping.
Six children must be reaped (fixture plus five lifecycle children). `calls`
counts entered SVCs, `last` is the last entered syscall, and `faults` counts
ordinary observed lower-EL data faults, including COW.

Contained syscall/file/status failures are reported by the fixture and do
not suppress later independent cases. No syscall result is synthesized.
The fixture's seven-byte public `[S]N:C` write protocol is parsed only after
the normal write completes, from the designated fixture PID in case order.
Exit and wait remain normal syscalls, not observer-driven task deletion.

## Fatal boundaries

Kernel/task/root/frame or capability corruption, unknown syscalls, attempts
to read stdin, unapproved paths, executable/fixed mmap, unexpected children,
or a failed prerequisite halt immediately as `suite-fatal` with a nonzero
`reason`. Untested bits remain visible in `not_run`; they are not passes.

The observer permits exactly PID 1's original seven capabilities, empty
independent-fork tables, or the five ordinary exec-baseline capabilities.
The baseline transition is admitted only after observing a successful exec
to the fixture's verified entry point. Normal exec replaces the user pages
but may retain its root table. An inherited baseline in a fresh fork,
extra privilege, or a successful operation in a required-denial test is a
fatal security regression, not a contained failure to continue past.
No authenticated/admin/firstboot-elevated session is admitted. All async
sources stay masked; scheduling here is ordinary cooperative blocking,
exit/wake and yield, not qualified user preemption.

The ordinary EL0 fault handler resolves COW/demand faults and terminates
faulting children normally. No faulting instruction is skipped. PID 1 may
continue only for a genuine COW write fault, not an arbitrary fatal init
fault. A boundary deadline (120 counter seconds) and a 2048-SVC budget bound
the known fixture paths, but **do not recover a kernel deadlock or an
infinite EL0 loop with no syscall**. A stalled run retains its last report;
the hardware run must never be retried automatically.

Path admission is limited to vigil's diagnostics/first-boot files and the
fixture's RAM file, executable and deliberately missing executable. The
only `/dev` read is seeded `/dev/urandom` for vigil's normal boot identifier.
Musl fork's bounded signal-mask bookkeeping is admitted, not user signal
handlers or an unrestricted service supervisor.

| Fatal reason | Meaning |
| --- | --- |
| 1 | Duplicate/out-of-range result |
| 2–3 | RAM overlay or counter prerequisite |
| 4–5 | Path, frame, task, root or authority boundary |
| 6–7 | Budget/deadline or unexpected exception |
| 8–9 | Syscall argument, fd or result-protocol boundary |
| 10–11 | Lifecycle scope or unadmitted syscall |
| 12 | Initial child prerequisite / invalid child result |
| 13–14 | Incomplete result write or final exit/reap invariant |
| 15 | Original module hash or free-pool invariant |
| 16 | Kernel panic; no attempt to resume |
| 17 | Successful operation despite required capability denial |

The suite build routes the normal framebuffer-backed kernel panic path to
the lock-free QR reporter. It does not query the PMM or acquire printk locks
from panic context, so `free_now` on such a fatal report is the last safe
snapshot rather than a fresh count. The report retains completed results and
marks downstream cases not run. This hook is absent from normal builds.

## General stack-entry rule

The lifecycle audit found that execve and spawn still used the x86 initial
SP convention on ARM64. `proc_stack_pointer` now supplies one architecture
rule to init, exec and spawn: ARM64 SP is 16-byte aligned, while the existing
x86 convention is preserved. This is a normal-path ABI fix, not a fixture
workaround.

## First-task scheduler transition

The batched no-idle wait exposed an actual fair-policy bug: `sched_start`
claimed the first task without removing it from its fairness queue. On that
task's first blocking wait, the picker could select the now-blocked task
itself before its runnable child. With no idle task this panicked; a normal
idle/timer boot masked the error by falling back until the next tick.

First entry now uses `sched_take_locked` under the scheduler lock, like later
direct admissions. Fair executing tasks are dequeued; round-robin keeps its
existing circular queue. The actual host-executed first-entry/pick functions
verify both policies, and the suite exercises the blocking parent/child path
without a timer or idle fallback.

## Validation strategy

`make -f Makefile.applesuite check` runs the shared PMM/module ownership checks,
actual observer/collector host cases, and low/high-memory real-kernel boots.
The QEMU suite also patches only a public datum inside a temporary copy of
the fixture ELF to make the RAM-file case report failure. Every later case
must still run, report and reap: this checks aggregation, not just the happy
path. It never patches the native Image or syscall return values.

QEMU inspections retain the rootfs test's module hash, RAM-copy ownership,
PMM bitmap and PTE W^X checks, plus real process counts and decoded/rendered
QR verification. Native evidence must come from the final scanned QR, not
the expected host USB disconnect. Public fixture traces are QEMU evidence;
no native RAM, seed or AT_RANDOM bytes are collected.

The all-pass low/high runs complete 101 entered syscalls, six child reaps,
12 ordinary data faults and all ten cases. The injected run completes the
same batch with `passed=0x3fb`, `failed=0x4`, `results=0x1111111311`,
`first=0x203`, and no unrun cases. Thus one contained error does not conceal
later outcomes.

Other checks run for the general fixes:

- `test/apple_suite_state_test.py`: 40 actual collector/authority/frame/scope
  execution, including panic without PMM access and fatal capability bypasses.
- `test/scheduler_first_entry_test.py` and `test/proc_startup_test.py`.
- `test/memory_security_test.py` and the existing preemption/bootstrap gates.
- `make -f Makefile.arm64 test`: capability boot and kernel-only smoke.
- `make CC=gcc LD=ld NM=nm OBJCOPY=objcopy test`: x86 capability and both smoke
  boots, explicitly using native GNU tools in place of the configured cross tools.
- A normal ARM64 server ISO assembled with the rebuilt normal kernel and the
  unmodified LoricaOS rootfs: first-boot account setup, authenticated stsh login,
  `uname -m`, version read and `/bin` listing all pass.

Build/test evidence is ignored under `build/evidence/apple-suite-*`. No source
or policy change was needed in LoricaOS, and its input rootfs is unchanged.

Before a hardware run, `--check-suite` must pass against the pinned snapshot.
It prepares the payload offline and sends no target requests. `--arm-suite`
requires separate owner authorization and a fresh powered-off target. The
existing stage-1 live-memory overlap guard and conservative packed-payload
budget remain unchanged. Do not interpret the expected USB disconnect after
vectoring as a result; read the final QR's pass/fail/not-run masks.

## Native result

The owner's scanned QR from the one-shot run
`build/applesuite/candidate-85ceb183860a/usb-20261113T193434Z-32334`
confirmed all ten cases:

| Field | Value |
| --- | --- |
| Build / phase / reason | `process-qr1` / `suite-complete` / `0` |
| Passed / failed / not run | `0x3ff` / `0` / `0` |
| Results / first failure | `0x1111111111` / `0` |
| Entered SVCs / last entered raw nr | `101` / `0x5d` (exit) |
| Children / reaped / diagnostics | `6` / `6` / `1` |
| Ordinary lower-EL data faults | `12` |
| Rootfs mounted / RNG seeded | `1` / `1` |
| Arena / bytes | `0x000001000cf34000` / `0x8000000` |
| Kernel root | `0x000001000cf34000` |
| Free pages before rootfs / final | `0x7f78` / `0x3df1` |
| Reporter EL / SCTLR | `1` / `0x0000100030550985` |
| Checkpoint PC / reporting kernel SP | `0xffffffff802086b4` / `0xffffffff84027dd0` |
| ESR / FAR / ELR | `0x56000000` / `0x000007ffffffef30` / `0x400028` |
| Atomic attempts / status / value / lock | `1` / `0` / `1` / `0` |

15,857 pages (61.94140625 MiB) remain free. The twelve data faults match
the QEMU count and are ordinary faults handled along the tested paths,
including real COW writes. The current ESR is SVC64, not a fatal abort.
FAR retains a prior user-stack fault address.

`last` deliberately means last **entered** syscall: the fixture's exit (93).
The final completion hook executes after vigil's already-entered wait (260)
resumes and successfully reaps that fixture, before returning to EL0. Across
the context switch, the architectural ESR/ELR can still describe the child's
last exception; they are not a claim that PID 1 executed the fixture's exit.

Completion also requires the original module SHA-256 to remain unchanged,
all children to be absent from the task list, and the authority boundaries
described above to hold. The native QR contains aggregate results, not a
native per-call trace or target-memory dump; the fuller inspections remain
QEMU evidence.

The implementation is local commit `6c5553beca58a117fba05076e14838cf3b21d28d`,
following the shared stack/scheduler fixes `145456b` and `50ed97d`. This
native-result record follows those commits. The host listener disconnected
after its single RAM handoff as expected; no second request or retry was sent.
Nothing was pushed or landed on main.

This qualifies the bounded real-init/fixture lifecycle batch, **not** the
actual account configurator, service startup, hardware input, user preemption,
SMP or an interactive native OS.
