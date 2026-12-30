#!/usr/bin/env bash
# qemu_boot.sh <logfile> <sentinel> <timeout-seconds> -- <qemu> [args...]
# The boot tests source this file so interrupting a wrapper also stops its VM.
set -eu
export LC_ALL=C

qpid=
test_log=
cleanup() {
    if [[ -n $qpid ]]; then
        kill -KILL "$qpid" 2>/dev/null || true
        wait "$qpid" 2>/dev/null || true
    fi
    if [[ -n $test_log ]]; then rm -f -- "$test_log"; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

qemu_boot() {
    local log=${1:?missing serial log} sentinel=${2:?missing sentinel} timeout=${3:?missing timeout}
    shift 3
    if [[ ${1:-} == -- ]]; then shift; fi
    if [[ ! $timeout =~ ^[0-9]+$ || $# == 0 ]]; then
        echo "usage: qemu_boot.sh <logfile> <sentinel> <timeout-seconds> -- <qemu> [args...]" >&2
        return 1
    fi

    # Truncate before starting the monitor. Keep QEMU diagnostics off serial.
    local deadline=$((SECONDS + 10#$timeout)) stopped=0 status=0
    : > "$log" || return 1
    "$@" </dev/null >> "$log" &
    qpid=$!
    while kill -0 "$qpid" 2>/dev/null; do
        if grep -aqF -- "$sentinel" "$log"; then
            # A halted guest can leave QEMU idle forever.
            if kill -KILL "$qpid" 2>/dev/null; then stopped=1; fi
            break
        fi
        if (( SECONDS >= deadline )); then return 124; fi
        sleep 0.1
    done

    # A guest can power off between the last poll and kill -0. Check the
    # finished log, accepting only a clean exit or our own SIGKILL.
    wait "$qpid" 2>/dev/null || status=$?
    qpid=
    if (( status != 0 && !(stopped && status == 137) )); then return 1; fi
    grep -aqF -- "$sentinel" "$log"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    qemu_boot "$@"
    exit
fi

arm64_firmware() {
    local fw=${QEMU_EFI:-} candidate
    if [[ -z $fw ]]; then
        for candidate in /usr/share/AAVMF/AAVMF_CODE.fd /usr/share/qemu-efi-aarch64/QEMU_EFI.fd; do
            if [[ -f $candidate ]]; then fw=$candidate; break; fi
        done
    fi
    if [[ ! -f $fw ]]; then
        echo "Set QEMU_EFI to an AAVMF/QEMU_EFI firmware image" >&2
        return 1
    fi
    echo "$fw"
}

boot_test() {
    local name=$1 timeout=${QEMU_TIMEOUT:-$2} sentinel=$3
    shift 3
    test_log=$(mktemp)
    if ! qemu_boot "$test_log" "$sentinel" "$timeout" -- "$@"; then
        echo "[$name] FAIL: boot did not finish cleanly (expected '$sentinel')"
        tail -40 "$test_log"
        exit 1
    fi
}

smoke_test() {
    local name=$1 timeout=$2 platform=$3
    shift 3
    case "$name/$platform" in
        ktest/Limine|ktest/Multiboot2|ktest-arm64/GICv3) ;;
        *) echo "unknown boot platform: $platform" >&2; exit 1 ;;
    esac
    boot_test "$name" "$timeout" '[INIT] no init at /bin/vigil on root filesystem' "$@"
    if ! awk -v platform="$platform" '
        {
            sub(/\r$/, "")
            sub(/^\[cpu[0-9]+ t[0-9]+\.[0-9]+\] /, "")
        }
        /\[PANIC\]|EARLY FAULT|\] FAIL|\[KTEST\]|\[EXT2\] OK: mounted/ { bad = 1 }
        /^\[BOOT\] protocol: / { boot = ($0 == "[BOOT] protocol: " platform) }
        platform == "GICv3" && /^\[GIC\] OK: GICv3 / { boot = 1 }
        $0 == "[VFS] WARN: no root filesystem found" && platform != "GICv3" { empty = 1 }
        $0 == "[VFS] WARN: no ramdisk or virtio-blk root found" && platform == "GICv3" { empty = 1 }
        $0 == "[SMP] OK: 4 CPUs online" { smp = 1 }
        $0 == "[INIT] no init at /bin/vigil on root filesystem" {
            if (!boot || !empty || !smp || init++) bad = 1
        }
        END { exit (bad || !init) }
    ' "$test_log"; then
        echo "[$name] FAIL: expected $platform, empty root and init-spawn on four CPUs"
        tail -40 "$test_log"
        exit 1
    fi
    echo "[$name] PASS: $platform reached init-spawn with no userland"
}

cap_test() {
    local name=$1 timeout=$2
    shift 2
    boot_test "$name" "$timeout" '[AEGIS] System halted.' "$@"
    bash "$(dirname "${BASH_SOURCE[0]}")/check-captest.sh" "$name" "$test_log"
}
