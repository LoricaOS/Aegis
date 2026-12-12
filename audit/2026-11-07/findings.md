# Findings — Aegis kernel red-team audit, 2026-11-07

Auditor: Delta agent (abliterated-model-large-v2), first full adversarial pass
over this tree at commit `dfefee9` (v1.5.1 + `da7c5a4` "complete audit fixes").

Severity scale: **High** = exploitable privilege escalation / kernel memory
corruption; **Medium** = DoS or authority bypass needing unusual conditions;
**Low** = contained correctness/robustness issue with security flavor;
**Info** = observation, residual risk, or hardening opportunity.

---

## AE-2026-11-07-01 — ARP pending-entry poisoning race (Low; on-LAN MITM)

**Where:** `kernel/net/eth.c` — `arp_rx_pkt()` (REQUEST path) and `arp_resolve()`.

The S5 anti-poisoning guard rejects *unsolicited* replies: the cache is only
updated for entries with a pending request. But a pending entry exists exactly
while `arp_resolve()` is blocked waiting for the gateway/peer, and during that
window `arp_rx_pkt()` accepts a spoofed **REQUEST** (or a racing reply) with
`spa` = the IP being resolved and `sha` = the attacker's MAC, overwriting the
pending entry (`arp_insert_pending` → `resolved=1, mac=attacker`). Every
outbound connection to a freshly-resolved peer can thus be redirected by an
on-LAN attacker: session hijack for plaintext protocols, or black-hole DoS.

This is the classic unauthenticated-ARP residual risk (stock Linux has the same
exposure); it is documented here as a threat-model acceptance rather than a
code defect. Mitigations if the threat is in scope: static ARP for the gateway,
`arp_announce`-style validation of reply source against the request target, or
tying `e->resolved` transitions to the specific request nonce/time window.

**Fix direction:** optional, image-dependent (gateway MAC pinning in
`/etc/aegis` for fixed-network deployments).

---

## AE-2026-11-07-02 — epoll instance logical UAF across a sibling close (Low)

**Where:** `kernel/net/epoll.c` — `epoll_wait_impl()`.

`epoll_wait_impl()` holds a raw pointer `ep` into the static `s_epoll[]` pool
across a blocking wait. The watched fds are pinned (`fd_waitq_pin`), but the
**epoll fd itself is not**: a `CLONE_FILES` sibling closing the last epoll fd
while this thread is parked drops the refcount, `epoll_free()` clears
`in_use`, and a concurrent `epoll_create1` can reallocate the same slot. The
blocked waiter then re-snapshots the *new owner's* watches and can deliver the
new owner's event cookies to the old waiter (and evaluate the new owner's fd
numbers against its own fd table).

Memory-safe (the pool is static; no free of the slot itself) and confined to
threads sharing one fd table, so this is a correctness wart rather than an
exploitable primitive — but it violates the pin-across-block discipline the file
otherwise enforces.

**Fix direction:** pin the epoll fd for the duration of the wait — either a
refcount acquire on `epoll_get` released at wait exit, or `fd_table_pin` on the
caller's epoll fd mirroring `fd_waitq_pin`.

---

## AE-2026-11-07-03 — futex value re-read ignores copy-fault residual (Info)

**Where:** `kernel/syscall/futex.c` — `FUTEX_WAIT` value re-check.

After registering a waiter, the code re-loads `*uaddr` via `copy_from_user`
but discards the residual byte count (line ~166). If a `CLONE_VM` sibling
munmaps the futex page in that window, `uval` keeps stale kernel-stack bytes:
the comparison then returns spurious `EAGAIN` (or a phantom match, which merely
blocks a waiter that a waker will wake). No memory unsafety; the impact is a
wrong errno class. The neighbouring code audits this exact pattern as a leak
source (`sys_write`, `sys_sendmsg`), so bring it in line:

```c
if (copy_from_user(&uval, (const void *)(uintptr_t)addr, sizeof(u32)) != 0)
    /* treat as mismatch: deregister + EAGAIN, or return EFAULT */
```

---

## AE-2026-11-07-04 — released ISO lags the audited source by two audit rounds (Info; release hygiene)

The shipped `loricaos-server-1.6.0.iso` (built 2026-08-15) bundles a kernel
identifying as `1.5.0` — i.e. it predates the v1.5.1 tag *and* the `da7c5a4`
"complete audit fixes" commit that this audit targets. Dynamic tests against
the shipped ISO therefore exercise an older kernel than the source reviewed
here. Before relying on any dynamic result, rebuild LoricaOS media against a
fresh `aegis.elf` built from `dfefee9` (the locally built
`~/Developer/aegis/build/aegis.elf`, 2026-09-07, is newer than HEAD and
should correspond to this tree).

---

## AE-2026-11-07-05 — test environment never enables SMAP/SMEP (Info; test-coverage gap)

Every shipped dynamic test path (`tools/captest.sh`, `tools/ktest.sh`, and the
red-team harness) boots QEMU with `-machine pc` and no `-cpu`, which presents
a CPU without SMAP/SMEP — the boot log confirms `[SMAP] WARN: not supported by
CPU`. The kernel's uaccess defenses (`arch_smap.c`, exception-table fixups) are
therefore *never active* in any current test. Running the same tests with, e.g.,
`-cpu haswell` (adds SMAP+SMEP) would exercise the exact primitives that
protect against a bad user pointer in the copy paths, and would have caught the
classes the audits had to find by reading.

---

## AE-2026-11-07-06 — granting-anchor WARN fires on the server rootfs (Info)

Booting the shipped server ISO prints:

```
[CAP_POLICY] WARN: granting anchor /apps is NOT install-protected — path-based authority is forgeable
```

`cap_anchor_audit()` correctly detects that `/apps` resolves to nothing on this
image layout (server rootfs has no `/apps`), so the `/apps/` *string* anchor
grants while nothing under it is protected. No shipped server binary lives
under `/apps`, so nothing derives caps from it — benign on this image, but it
shows the trusted==protected invariant depends on image layout, and the WARN is
only a WARN. Consider refusing policy-derived caps from an anchor whose
`path_under_protected()` check fails at grant time in `cap_policy_lookup()`
(which the inode check at the end already does — so this is belt-and-braces),
or demoting the missing-anchor case to silent on images that legitimately lack
the directory.

---

## Verified non-findings (checked and closed)

For the record, classes probed and found sound in this pass:

- **`copy_*_user` without `user_ptr_valid`:** every syscall entry point
  validates pointer ranges (or uses `COPY_*_USER`); the VFS-layer callbacks
  that call `copy_from_user` (`console.c`, `ramfs.c`, `pipe.c`, `socket.c`,
  `unix_socket.c`, `pty.c`, `tty.c`) receive kernel staging buffers copied by
  `sys_read`/`sys_write` — redundant but harmless. `console_write_fn` is the
  clearest example.
- **SCM_RIGHTS authority laundering:** `scm_fd_passable()` refuses
  filesystem/device fds; AUTH/INSTALL re-checked on use (`sys_read`, `sys_write`,
  `mmap`, `sys_open` post-resolution inode gate in `vfs.c`).
- **ELF loader:** program-header bounds, PT_INTERP length + trust gate
  (`elf_interp_trusted`: root-owned, not g/w-writable, protected when the main
  binary is policy-privileged), W^X, per-segment 4 GiB cap, USER_ADDR_MAX
  checks, double-map rejection, full-allocation zeroing, entry-point bounding.
- **Signals:** sigreturn sanitization (RIP canonical, RFLAGS mask, SPSR on
  arm64), altstack validation, TIOCSPGRP authority gate (cap + controlling tty
  + pgrp-in-session), TIOCSCTTY steal protection.
- **TTY/PTY:** PTY lock enforced at `pts_open`; ctty acquisition can't steal a
  claimed tty.
- **Memory syscalls:** `brk`/`mmap`/`munmap`/`mprotect`/`mremap` all share the
  `MM_MAX_RANGE_PAGES` ceiling and overflow-safe range checks; W^X enforced at
  mmap, mprotect, and ELF load; MAP_FIXED reservation ordering closes the
  CLONE_VM sibling races.
- **Futex:** per-address-space quota; waiter-slot ownership discipline.
- **waitpid/exit:** zombie reaping under `sched_lock`, `on_cpu` park before
  stack free, group-leader reap deferral while siblings live.
- **Procfs:** cross-pid reads gated on `PROC_READ`; `dmesg`/`stackshot`/`trace`
  gated; PID parse saturates.
- **Net ingress:** checksums verified, fragments dropped, rpfilter, ICMP smurf
  guards both directions, TCP blind-RST/FIN window validation (RFC 5961),
  per-listener SYN backlog, option parsers bounds-checked. (Additionally fuzzed
  for hundreds of millions of executions per `tools/fuzz/README.md`.)
- **ELF interp / shebang / exec paths:** shebang depth-bounded, argv copy
  bounded, `cap_apply_policy` single source of truth, cap ceiling persists
  across exec, ADMIN_AUTH bound to `/bin/login` at every tier.
- **Prior red-team findings (regression check against current source):**
  - `sys_adminconf` POWER confused-deputy (agents A/B): **fixed** — `admin_root()`
    now requires `admin_session`.
  - `sys_fchmod`/`sys_fchown` missing `sensitive_write_gate` (agent E): **fixed** —
    both call it via the fd's resolved inode.
  - PMM refcount-hash full panic (crash-agent-B): **fixed** — replaced by a
    dynamic per-frame array (`pmm.c` comment cites the finding).
  - Global SYN-backlog starvation (net-agent-B): **fixed** — per-listener
    half-open counting with `TCP_SYN_BACKLOG_MAX`.
  - FAT month `.rodata` leak (fuzz finding): **fixed** — upper-bound clamp,
    regression seed kept.

## By-design observations (no action needed)

- Socket operations (`connect`, `sendto`, …) are gated at **fd creation**
  (`sys_socket` requires NET_SOCKET), not on each use; AF_INET fds cannot
  cross processes via SCM_RIGHTS, so an fd acts as a capability — the intended
  model.
- `sys_sync` is unprivileged (matches POSIX/Linux); worst case is I/O stall.
- `fork`/`clone` inherit the full cap table (including `admin_session`), and
  only `exec` re-derives from policy — the documented sudo-style session model.
- `sys_getrandom` caps at 256 B/call (matches Linux `getrandom` shape).
- `epoll` reports `EPOLLET` as level-triggered (documented in-tree).
- ARP request-path cache fill (see AE-01) matches RFC 826.
