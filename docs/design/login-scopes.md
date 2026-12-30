# Supervised login lifetimes

The supervisor must be able to end **one launch** even after the login
process and intermediate launchers have exited. Session leaders, process
groups, parent PIDs and accounts cannot identify that set. In particular,
`spawn` starts a new POSIX session, and adoption changes the parent.

## Interface

The private LP64 ABI is [syscall 523](../../kernel/include/login_scope.h),
`login_scope(operation, generation)`. A generation is a selector, not a
capability. Except for the boolean self-query, every operation requires the
unscoped init leader (PID and TGID 1) **and** a live `PROC_READ` slot with
`WRITE`. Being root, holding a process-management grant alone, being a
thread of init or belonging to a login is insufficient.

| Operation | Argument | Result |
| --- | --- | --- |
| `MEMBER` (0) | 0 | 1 for a scoped caller, 0 otherwise. No other task or generation is disclosed. |
| `FORK` (1) | 0 | Child returns 0. Parent receives a positive `generation << 32 \| pid` in the syscall result. |
| `TERM` (2) | Issued generation | Request termination once for each live member. Return the number of member tasks still linked, including zombies. |
| `KILL` (3) | Issued generation | Queue fatal teardown and wake live members, including stopped tasks. Return the same count. Repeating `TERM` cannot undo escalation. |

Errors are negative errno. Zero is never a target. Reject unknown
operations, future generations and out-of-range arguments before narrowing.
The 31-bit generation counter never wraps: at exhaustion `FORK` fails with
`ENOSPC`. Failed forks can consume numbers. An old, empty generation always
returns zero; it cannot select a later login, even with a reused PID.
There is no attach, detach, next-fork flag or signal-of-choice operation.

The low word is also bounded: init gets 1, and the common PID allocator
issues at most `INT32_MAX` once per boot. Fork, scoped fork, clone, vfork
and spawn return `ENOSPC` on PID exhaustion, before publication. This is
distinct from the transient live-task limit (`EAGAIN`). Neither a failed
creation nor a reap recycles an ID. Existing wait targets stay positive
and usable; new creation requires a reboot once the range is exhausted.

## Lifetime and waits

`FORK` is the ordinary [independent fork](process-authority-inheritance.md)
with a generation already installed before publication. No usable capability,
authentication flag or administrator authorization is inherited as a result.
Fork, clone (including threads and vfork) and spawn all publish through
`sched_add`. The creator and any racing stop are observed under the same
`sched_lock` as the stop scan. Once a stop is recorded, new creation calls
are rejected. In-flight creations inherit both the generation and pending
stop at publication. Exec retains the scope and requeues the stop when it
resets delivery state. Credentials, terminal changes and reparenting never
change membership.

Each stop call makes one bounded pass over the scheduler task list. It
doesn't wait, allocate, free, or retain task pointers after unlocking.
Signal delivery and wait unwinding remain on the affected task. A wake or
even a zombie is **not** completion. Parents still call `waitpid`; init
reaps adopted processes and the ordinary leader reap collects thread zombies.
The count is tasks, not wait statuses or windows. No new scope table or
release operation is needed: once no member is linked, there is no creator
left that can publish another member.

The supervisor must retain its generation, continue reaping, and forbid a
replacement until both the root wait and a zero count. It owns the timeout
and escalation policy. On error or a stalled kernel wait, report unresolved
cleanup, not successful isolation. This is not a deadline guarantee, a
cross-account access policy, or a way to undo earlier I/O. An older kernel
returns `ENOSYS`; do not retry a supervised login with an ordinary fork.

## Checks

After a successful kernel test build, run
`python3 -B test/pid_boundary_test.py .` (or add `--arm64` for a tree
built with `Makefile.arm64`). The test compiles an isolated temporary copy,
advancing only the cursor after init to skip the first two billion IDs.
It boots a freestanding PID 1, checks the final ordinary and scoped PIDs
with exact waits, and rejects creation before and after those waits.
`MAKE`, `CROSS_COMPILE` (arm64 prefix) and `QEMU_EFI` can override the
defaults. Neither the test ELF nor a runtime knob goes in normal builds.

`python3 -B test/process_lifecycle_test.py` exercises the production locked
scan, publication after cancellation, signal priority, denial cases, adoption
and final removal with a deterministic scheduler. `make test` and
`make -f Makefile.arm64 test` require the guest marker
`login scope adoption, escalation and isolation`. The test runs a scoped
fork, re-exec, vfork, independent spawn, fork and thread, a second login
and an ordinary unscoped child, all under the same UID. It waits for
readiness, checks that a `TERM` handler cannot start new work, escalates
past ignored `TERM`, checks signal wait statuses, verifies zero after
reaping, then releases the unaffected controls through a pipe.
