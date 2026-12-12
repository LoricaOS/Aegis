# Coverage & methodology — Aegis red-team audit, 2026-11-07

## Target

- Source: this worktree, commit `dfefee9` (kernel v1.5.1 + 2 commits incl.
  `da7c5a4` "complete audit fixes and platform support").
- Prior context found on disk: `~/Developer/aegis-redteam/` (agents A–E,
  crash/net agents — LoricaOS 1.2.0-era exercises), `tools/fuzz/` (continuous
  host fuzzing of net/disk parsers), and in-tree audit comments (L/M/S/H/T/A
  series). This pass therefore focused on (a) a fresh end-to-end sweep and
  (b) regression-checking that every previously-reported break is closed in the
  current tree.

## Method

1. **Full read of the trust boundary:** every file in `kernel/syscall/` (all
   `sys_*.c`, `futex.c`, `fd_waitq.c`, `uaccess_check.c`), the capability core
   (`kernel/cap/`), and `kernel/proc/elf.c`.
2. **Subsystem reads:** `kernel/net/` (eth/ip/icmp/tcp/udp/socket/unix/epoll),
   `kernel/tty/` + `kernel/tty/pty.c`, `kernel/fs/procfs.c`, `kernel/fs/vfs.c`
   auth gates, `kernel/mm/` syscall-facing parts (sys_memory.c), signal
   delivery (`kernel/signal/`), sched/fork/wait paths.
3. **Mechanical sweeps:**
   - every `copy_from_user`/`copy_to_user` call site cross-checked against a
     `user_ptr_valid`/range-check (files without any: console/ramfs/pipe/
     socket/unix_socket/pty/tty/sched — all receive kernel staging buffers);
   - per-syscall capability-gate inventory (scripted function-body scan for
     `cap_check`/gate helpers) — every ungated entry point manually triaged as
     self-address-space (mmap/brk/futex/…), query-only, or gated via helper.
4. **Dynamic:** booted the shipped `loricaos-server-1.6.0.iso` in QEMU (text
   mode, serial) to a live `live@loricaos` shell; observed the capability-policy
   and anchor-audit log lines firing. (The ISO bundles a 1.5.0-era kernel —
   see findings AE-04; treat dynamic results as environment validation only.)
   The remote red-team build box (`10.0.0.246`) was unreachable (publickey
   auth) and no local cross-toolchain exists on this Mac, so the current source
   could not be rebuilt/booted locally.

## Coverage matrix

| Area | Examined | Notes |
|---|---|---|
| Capability core + policy | full | kinds/rights/tiers, delegation ceiling, firstboot exception, ADMIN_AUTH binding, anchor audit |
| Syscall boundary | full | all files in kernel/syscall/ |
| uaccess | full | exception-table fixups + range validation everywhere it matters |
| ELF loader / exec / spawn | full | bounds, W^X, interp trust, shebang, argv/env, cap re-derivation |
| Memory syscalls | full | mmap/mremap/mprotect/munmap/brk/memfd ceilings + race discipline |
| Signals | full | delivery, sigreturn sanitization, altstack |
| TTY/PTY/job control | full | TIOCSPGRP/TIOCSCTTY gates, ptmx lock enforcement |
| Sockets / SCM_RIGHTS | full | fd passing allowlist, ancillary length arithmetic |
| epoll/poll/eventfd/futex | full | refcount/pin discipline; see AE-02/AE-03 |
| Process lifecycle | full | fork/clone/vfork/waitpid/exit teardown ordering |
| Net stack ingress | full | RFC 5961, smurf guards, rpfilter, frag drop; also fuzzed continuously |
| procfs | full | PROC_READ gating, PID saturation |
| ext2/fat/gpt parsers | spot | mostly fuzz-covered per tools/fuzz; mutator gates audited at the syscall layer (meta gates, sensitive-inode, install-tree) |
| Drivers (NVMe/xHCI/HDA/iwl) | not read | out of this pass — recommend a driver-focused round |
| SMP/scheduler internals | spot | lock-order discipline reviewed at each touched site; no dedicated concurrency stress run |
| aarch64 build | not audited | primary target is the x86_64 artifact LoricaOS consumes |

## What a clean pass does and does not mean

No new High-severity break was found. That is consistent with the tree's
history: at least five prior named audit series plus continuous fuzzing have
combed the syscall boundary. The residual risk concentrates in the areas a
static read cannot reach — SMP races (single-core QEMU in all test paths),
driver device-response parsing, and the userland trust boundary in LoricaOS
itself (login/herald/installer), which is outside this kernel audit.

## Recommended follow-ups

1. Boot the current source (rebuild `aegis.elf`; or rebuild LoricaOS media
   with the local `~/Developer/aegis/build/aegis-stripped.elf`) and rerun the
   `>>> PWNED:` harness — the shipped ISO lags the tree by two audit rounds.
2. Add `-cpu haswell` (SMAP+SMEP) to `captest.sh`/`ktest.sh` and the red-team
   harness so the uaccess defenses are actually exercised (AE-05).
3. Driver-focused round: NVMe completion handling, xHCI descriptors/trb rings,
   HDA codecs, iwl WiFi firmware paths — none were audited here or by the
   fuzzers.
4. Concurrency stress under `smp_sched`: the code's SMP discipline is
   comment-verified but not race-tested in this pass.
5. Consider closing AE-01 (ARP) if on-LAN attackers are in the OS's threat
   model; document the acceptance otherwise.
