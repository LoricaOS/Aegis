# Security audit — 2026-11-07

First full adversarial (red-team) pass over the Aegis kernel at commit
`dfefee9` (v1.5.1 + audit-fixes), covering the syscall trust boundary and the
capability system end to end.

## Contents

- `findings.md` — numbered findings (`AE-2026-11-07-NN`), severity-rated, with
  code locations and fix directions; plus the verified non-findings and the
  regression check of every previously-reported break.
- `coverage.md` — methodology, the coverage matrix (what was read, swept
  mechanically, and dynamically booted), and recommended follow-ups.

## Summary

No new High-severity break. One Low network residual (ARP pending-entry
poisoning — AE-01), one Low epoll lifetime wart (AE-02), and four Info items
(AE-03…06), the most actionable being that every shipped dynamic test runs on a
QEMU CPU without SMAP/SMEP, so the kernel's uaccess defenses are never
exercised in CI, and that the released ISO lags this source by two audit
rounds. All five previously-reported red-team breaks (POWER confused-deputy,
fd-mutator gate miss, PMM refcount panic, SYN-backlog DoS, FAT month leak)
verify as fixed in this tree.