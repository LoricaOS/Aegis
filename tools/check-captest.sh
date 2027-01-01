#!/usr/bin/env bash
# Both architectures boot the same test-init. Require evidence from each
# critical test so an old or truncated image cannot pass on DONE alone.
set -eu
export LC_ALL=C
name=${1:?missing test name}
log=${2:?missing serial log}

# This is the independent list of promised results. Never infer success
# from a count printed by the guest or from the current guest source.
case "$name" in
    captest|captest-arm64|vblktest-arm64|captest-microvm) ;;
    *) echo "unknown test platform: $name" >&2; exit 1 ;;
esac
awk -v name="$name" '
    function fail(reason) { print "[" name "] FAIL: " reason; failed = 1 }
    BEGIN {
        arm = name ~ /-arm64$/
        micro = name == "captest-microvm"
        device = (micro || name == "vblktest-arm64") ? "vblk0" : "ramdisk0"
        cpus = micro ? 1 : 4
        need["getpid==1"] = 1
        need["init executable path"] = 1
        need["write"] = 1
        need["sysinfo layout and live counts"] = 1
        need["PTY first-byte timeout and data"] = 1
        need["PTY line readiness and nonblocking retry"] = 1
        need["PTY backpressure and newline retry"] = 1
        need["getrandom ready + flags validated"] = 1
        need["local connect deadline + IPC_BIND gate"] = 1
        need["unsupported syscall semantics fail honestly"] = 1
        need["process controls and unsupported accounting"] = 1
        need["loader file reads across pages and metadata"] = 1
        need["record locks refused and append applied"] = 1
        need["wait masks and creation flags"] = 1
        need["nonblocking pipe and descriptor probes"] = 1
        need["private discard and fork isolation"] = 1
        need["query results require writable output"] = 1
        need["memfd names and close-on-exec"] = 1
        need["power-held"] = 1
        need["diskadmin-denied"] = 1
        need["mount-denied"] = 1
        need["unsafe vfs-confine retired"] = 1
        need["admin SELF denied + invalid legacy selectors preserve caller/parent authority"] = 1
        need["epoll event layout"] = 1
        need["dup allocates a descriptor"] = 1
        need["open retry preserves files at descriptor limit"] = 1
        need["process group lifecycle"] = 1
        need["fork+cow (child isolated)"] = 1
        need["independent child empty and admin-drop cannot regrant"] = 1
        need["mmap hints and fixed replacement"] = 1
        need["fragmented mmap reuse and coalescing"] = 1
        need["anonymous shared/private fork and protection"] = 1
        need["mprotect COW isolation and write revocation"] = 1
        need["incremental anonymous arena growth"] = 1
        need["clear-tid respects readonly COW"] = 1
        need["mmap fd read/write authority"] = 1
        need["clone VM TLS stack and TID boundaries"] = 1
        need["vfork shared VM control and empty authority"] = 1
        need["signal+sigreturn"] = 1
        need["deep stack, signals, zero fill and fork"] = 1
        need["large exec and spawn startup stacks"] = 1
        need["SIGWINCH default and handler"] = 1
        need["sigaltstack (handler on alt stack)"] = 1
        need["job-control stop and continue"] = 1
        need["fresh exec policy and persistent spawn ceilings + AT_SECURE"] = 1
        need["exec (+procfs cap gate)"] = 1
        need["static ELF auxv for init, exec and spawn"] = 1
        need["mremap (grow-in-place + shrink)"] = 1
        need["mmap ceiling (huge len refused)"] = 1
        need["readlink/mremap underflow guards"] = 1
        need["brk (grow/shrink + heap VMA)"] = 1
        need["ppoll timeout and pipe readiness (40 cycles)"] = 1
        need["keyboard stdin is never writable"] = 1
        need["ptmx slot release (48 cycles)"] = 1
        need["directory short buffer and seek cookies"] = 1
        need["getdents64 cap is transparent (600 entries)"] = 1
        need["smp-fork (4 concurrent)"] = 1
        need["rmdir (empty vs non-empty)"] = 1
        need["symlink (lstat/stat/unlink)"] = 1
        need["ext2 block accounting"] = 1
        need["ext2 sparse 64-bit I/O"] = 1
        need["confined directory openat"] = 1
        need["ramfs mkdir/rmdir (/tmp)"] = 1
        need["ramfs positioned writes and append"] = 1
        need["ramfs directory stat and fstat"] = 1
        need["writev partial vector count and offset"] = 1
        need["clock_nanosleep (ABSTIME honored)"] = 1
        need["tgkill (thread-directed)"] = 1
        need["sched_yield"] = 1
        need["uaccess-stat-dest (kernel ptr refused)"] = 1
        need["exit_group-blocked-sibling (unwound)"] = 1
        need["exit_group-from-thread (parent woken)"] = 1
        need["thread-zombie reap (slots returned)"] = 1
        need["thread joins reuse slots in a live process"] = 1
        need["futex wait, wake and compare-requeue"] = 1
        need["floating-point and SIMD state across fork, yield and signals"] = 1
        need["login scope adoption, escalation and isolation"] = 1
        need["hostile-syscall battery (kernel survived)"] = 1
        need["per-parent fork cap (bounded fill + recovery)"] = 1
        need["fchown ownership validation"] = 1
        need["mprotect rejects unknown protection bits"] = 1
        need["syscall user buffer permissions"] = 1
        need["mremap shrink releases tail"] = 1
        need["sigaltstack validates whole range"] = 1
        need["per-parent spawn cap (bounded fill + recovery)"] = 1
        need["openat paths and pts index validation"] = 1
        need["eventfd duplicates deliver value after close"] = 1
        need[arm ? "fp-survives-switch" : "interrupt user DF preserved"] = 1
    }
    {
        sub(/\r$/, "")
        sub(/^\[cpu[0-9]+ t[0-9]+\.[0-9]+\] /, "")
    }
    /\[PANIC\]|EARLY FAULT|\] FAIL|\[CAP_POLICY\] WARN: (granting|dynamic) anchor/ { fail($0) }
    /^\[BOOT\] protocol: / { platform = ($0 == "[BOOT] protocol: " (micro ? "PVH" : "Limine")) }
    arm && /^\[GIC\] OK: GICv3 / { platform = 1 }
    $0 == "[SMP] OK: " cpus " CPUs online" { smp = 1 }
    /^\[EXT2\] OK: mounted / {
        if ($4 != device "," || $5 !~ /^[1-9][0-9]*$/ || $6 != "blocks,") fail($0)
        else disk = 1
    }
    $0 == "[CAP_POLICY] OK: anchor/protected-tree invariant holds (3 anchors)" { anchors = 1 }
    /^\[RNG\] OK: virtio-rng mixed [1-9][0-9]* bytes$/ { entropy = 1 }
    $0 == "[NET6] OK: link-local NDP/ICMPv6 + UDP loopback" { net = 1 }
    $0 == "[KTEST] init running" {
        if (started++ || !platform || !smp || !disk || !anchors || !entropy || (name == "captest" && !net))
            fail("invalid start or missing platform, CPUs, root, protected directories, entropy or IPv6")
        next
    }
    started && !done {
        if ($0 == "ok") wrote = 1
        if ($0 == "[KTEST] exec-target running") execed = 1
        if (/^\[CAP_POLICY\] WARN: refusing service-tier (DISK_ADMIN|ADMIN_AUTH) for \/bin\/exectest /)
            refused[$5] = 1
    }
    $0 == "[KTEST] DONE all-pass" {
        if (!started || done++) fail("invalid test-init verdict")
        next
    }
    /^\[INIT\] PID 1 exited/ {
        if (!done || exited++ || $0 != "[INIT] PID 1 exited with status 0 — halting") fail($0)
    }
    $0 == "[AEGIS] System halted." {
        if (!exited || halted++) fail("unexpected halt")
    }
    /\[KTEST\] (PASS|DONE|FAIL)/ {
        if (!started || done || !sub(/^\[KTEST\] PASS /, "") || !($0 in need))
            fail("unexpected, duplicate or out-of-order result: " $0)
        else delete need[$0]
    }
    END {
        if (!wrote || !execed) fail("missing console write or exec target")
        if (!refused["DISK_ADMIN"] || !refused["ADMIN_AUTH"]) fail("missing service-tier refusal")
        for (test in need) fail("missing ring-3 regression: " test)
        if (!done || !exited || !halted) fail("incomplete boot")
        exit failed
    }
' "$log" || { tail -40 "$log"; exit 1; }

echo "[$name] PASS: boot, complete ring-3 suite, PID 1 exit and halt"
grep -aF '[KTEST]' "$log" | sed 's/^/  /'
