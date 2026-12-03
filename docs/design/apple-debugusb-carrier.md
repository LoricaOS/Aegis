# Carrier-only RAM experiment

Status: **corrected monitor switched to same-port DebugUSB natively;
receive-marker proof is still pending**.
The user approved preparing a low-cost DebugUSB experiment. Nothing is armed
automatically. Profile 19 remains the last native-passed Aegis checkpoint.

## First native result and offline diagnosis

The single attempt `native-20261113T223209Z` admitted J514s/T6030 over CDC on
bus 3, port path 1, address 23. The original chainloader issued one RAM vector
with the intended arguments and nonce `451ae99774233ff0`. No DebugUSB device
was admitted within 60 seconds, so no host KIS portal setup or typed input
was sent. The launcher stopped without resetting or retrying.

A subsequent read of host sysfs showed normal m1n1 CDC (`1209:316d`) at
address 24 on the same bus/path. The owner reported `No more payloads at
0x100025fc000`, `No valid payload found`, normal USB initialization, and
`Running proxy...`. Empty-payload/proxy fallback is intentional in this probe;
those lines do not themselves indicate a crash. The unintended normal USB
initialization is consistent with the debug option remaining off.

Offline reproduction found a cross-language ABI mismatch:

| Revision | Monitor C command-line offset | Proxy wire offset | Flags/memory offsets |
| --- | --- | --- | --- |
| r1 | `0x70` | `0x6c` | agree |
| r2 | `0x70` | `0x6c` | agree |
| r3 | `0x70` | `0x6c` | agree |

The C union in `src/xnuboot.h` aligns the command-line start to eight bytes.
The Python `BootArgs_r*` schemas put the command line immediately after the
32-bit device-tree length, with padding afterward. Disassembly of the exact
matched raw ELF confirms startup passes `cur_boot_args + 0x70` to the parser.
Building the actual r3 wire structure with this run's arguments demonstrates
that the receiver sees `1n1-debug ...`, having dropped the first four bytes
`-v m`. The pure parser tests passed because they supplied a direct string
pointer; they did not test the serialized handoff's intake offset.

`test/apple_bootargs_abi_test.py` now compares the actual C declarations with
the proxy serializer for command line, boot flags and actual memory size in
all three revisions. It currently **refuses** the dependency, as expected.
The launcher also explicitly blocks the known-incompatible compiled monitor
hash, even if an external header were edited without rebuilding the binary.
Neither `--check` nor `--arm` can admit that carrier candidate now.

The next fix is the monitor's shared ABI declaration and its serialization/
startup regression coverage, preserving flags/memory fields and all revisions.
Do not paper over it with leading spaces, shift a single caller's string or
relax the carrier/marker guards. This does not call for an Aegis kernel, USB
or DART change. The original monitor and passed Aegis snapshots are unchanged.

## Corrected fork candidate

The owner authorized an official fork, now
[LoricaOS/m1n1](https://github.com/LoricaOS/m1n1), based on the MIT-based
`omacom/m1n1` lineage already used here. Current AsahiLinux `main` reports
GPL-2.0, so that is not a license claim about newer upstream code. Original
notices, third-party licenses, history and artwork terms are retained.

The source is published on `lorica/bootargs-abi`, revision
`ecc07ffb3a5e92fd505b0aa245269f946f74ed5e`. It is not merged into the fork's
default branch and no binary release was published. Inherited GitHub Actions
are disabled pending review.

The monitor C declaration now explicitly puts each reserved word after the
command-line array, packing both per-revision views and their union. Compile
assertions protect command-line, boot-flag, actual-memory and total-size
offsets. The proxy wire schemas and carrier arguments are unchanged: no
caller-specific leading-padding workaround was used.

Qualification evidence:

- 61 host wire/parser cases pass under GCC and under Clang, including all
  three revisions, dirty reserved padding, flags/memory sentinels, exact and
  near-miss options, capacity boundaries and byte-identical roundtrips.
- Selected boot/chainload/payload regressions: 87 passed, one native-ARM64
  execution test skipped on the x86 host.
- A QEMU-only test executes the actual compiled relocation/startup path
  through serialized BootArgs intake, branching out before platform/ADT
  initialization. The old monitor fails the first carrier case; the final
  corrected binary passes all 18 cases. The native binary is not patched.
- All C/assembly was rebuilt with Clang 23.1.4 and the original
  `RELEASE=1 CHAINLOADING=1 ESP_STAGE2=1` profile/default logo.
- The cached Rust archive was retained, not rebuilt. Its SHA-256 is
  `ebbf36e002c6504ab932933b22a0f4df0cfa4d98ded27a7ec727bd669d6529cf`.
  First, a fresh isolated C/assembly rebuild of unchanged base `ba130ff` with
  this archive reproduced the old native-used raw binary **byte for byte**.
  This controls the bootstrap dependency; it is not a fully fresh/hermetic
  Rust build or a general release qualification.

The carrier now requires an explicit `--monitor` worktree, separately pinned
from the unchanged proxy/chainloader checkout. It checks the corrected raw
binary and raw ELF hashes, source revision/cleanliness and the C/wire ABI
before preparing a new run. The old compiled hash remains explicitly blocked.

## Corrected native attempt: mode transition, not a marker pass

The single corrected attempt `lorica-native-20261113T230423Z` used the exact
corrected binary/ELF/source pins below. CDC identity admission was J514s/T6030
on bus 3, port path 1, address 26. The launcher subsequently admitted DebugUSB
(`05ac:1881`, protocol `0x0400`) at address 27 on that same bus/path. Host
sysfs still showed that DebugUSB device after the attempt ended.

The current public nonce was `c97d29c6460d63f5`. The original chainloader log
records the intended temporary arguments and one RAM vector. The receive
window ended at its deadline without a complete marker proof. No typed bytes,
reset, reconnect or second handoff was attempted.

This confirms the mode transition and is consistent with the repaired debug
option intake. It does **not** qualify console byte flow, Aegis input or a
bidirectional UART pair. The old failure result did not preserve receive
phase/byte/channel counters, so it cannot distinguish acquisition/setup delay,
zero incoming bytes, filtering of another channel, or an incomplete marker
pair. Do not claim a specific receive failure cause from that record.

The receiver has been corrected to retain diagnostics on every exit:
setup-ack count and phase, data packet/portal counts, USB byte total, and
per-channel payload counts plus public-marker booleans. Exceptions and the
host chainloader exit status are also recorded. No channel contents are saved.

The reference setup already requests the eight-channel receive stream. The
receive-only carrier now checks bounded marker state separately for channels
0–7 instead of assuming channel 0 carries monitor output. The current nonce
and later proxy marker must both be observed **on the same channel**; markers
cannot be combined across channels or reordered. A raw proxy-text presence
bit is diagnostic only and cannot pass the test without the current nonce.

This is tagged-stream discovery, not a sequence of guessed register reads,
channel setup requests or FIFO writes. It does not select or qualify a TX
address/channel pair. The standalone interactive host bridge remains pinned
to its explicit channel profile; typed input remains zero in this probe.
The monitor/source/binary pins are unchanged by this receiver update. Nineteen
carrier tests and nineteen host tests cover failure-phase retention, same-
channel versus cross-channel marker proof, bounded discovery and zero-TX
setup. Offline preparation passed; no native requests were sent to validate
this update.

## What this probe does

`tools/apple-debugusb-carrier.py` snapshots the **separately qualified pinned
monitor** plus a 64-byte zero terminator. It does not rebuild or patch it at
launch.
There is no DTB, OS kernel, initrd, appended storage target or Aegis payload.
The terminator covers the payload scanner's complete `0x38+4` lookahead, so
uninitialized staging bytes cannot masquerade as an ARM64 Image header.

| Input/output | SHA-256 |
| --- | --- |
| Corrected monitor prefix | `6f61ad4a32e3d26b746a5c06e8686ba1eacc22b9b6a45f07aa8bcfcefcc8371d` |
| Corrected raw ELF | `eac8ae16eb62f74ad6e6872aa7865d6785bae09614051ca49b501d06ac699a17` |
| Monitor plus 64 zero bytes | `d934e08169f7b76d2f8d76d025cc8ab056173bccdc549c508bc8275a3c34e232` |
| Existing chainloader script | `502c8a96a780c9551474fc35cb111007d0e07144c645bd31cceb25b5037ec996` |

The monitor revision is the corrected fork revision above; the unchanged
proxy/chainloader reference remains `ba130ffbeeadaa35215ed88b07ebcee3199d0be7`.
The original chainloader's allocation,
live-memory overlap, firmware-block preservation and relocation checks remain
unchanged. No `--no-sepfw`, XNU, call-mode or post-vector proxy probe is used.

The only new boot operands are a temporary RAM BootArgs command line:

```text
-v m1n1-debug aegis-carrier=<16 public hexadecimal digits>
```

The nonce is a public run identifier, not a credential. The installed boot
arguments, NVRAM, ESP, selectors and existing passed artifacts are untouched.
In this monitor's stage-2 build, `m1n1-proxy` is deliberately not relied on as
a payload-skip option. There is no appended `boot=` or `chainload=` setting;
the empty payload follows the ordinary proxy fallback.

## Once-only admission and handoff

The explicit `--arm` path:

1. Requires root and `--acknowledge-mode-switch`, a new workspace run directory,
   and no existing `/dev/m1n1` alias. It takes the same existing boot-test lock
   as other native helpers, then prints `ARMED`.
2. Waits at most 600 seconds for the owner to boot the existing Fedora
   USB-debug entry. It does not power-cycle or reboot the Mac.
3. Resolves the actual CDC tty through sysfs, requiring VID:PID `1209:316d`.
   It records only bus, address and physical port path, not serial numbers.
4. Checks J514s/T6030 through the existing proxy protocol, closes that identity
   connection, and rechecks the CDC route. It refuses preexisting DebugUSB on
   that same path. This is a normal proxy identity/ADT intake, not a promise
   of hardware-read-only behavior.
5. Rechecks prepared input hashes and starts **one** invocation of the pinned
   original chainloader with `--raw --vector-only` and the fixed RAM operands.
6. Waits up to 60 seconds for `05ac:1881`, protocol `0x0400`, on the **same
   bus and physical port path**. Other Apple devices are ignored. A companion
   USB2/USB3 bus change is a refusal, not guessed device selection. The USB
   adapter rechecks physical ports again before configuration/claim.
7. Enables only the reference receive setup, with a maximum 30-second receive
   window, 64 KiB USB-byte budget and a combined 16 KiB console budget across
   the eight admitted receive channels.
   No typed input or FIFO-transmit request is sent.
8. Requires the current nonce, **then** a later `Running proxy...` marker on
   one and the same receive channel. An old stage-1 proxy marker preceding the nonce
   does not pass. The original chainloader must also exit successfully.

The fixed same-port binding is intentionally conservative. If firmware changes
USB topology, we stop and inspect the result rather than broadening selection
or attaching to another device.

The experiment temporarily selects firmware KIS/DebugUSB through the monitor.
It is not read-only: controller/portal setup writes occur. It does not install
a daemon, overwrite `/dev/m1n1`, change udev, use arbitrary-address debug
commands, reinitialize Aegis USB/DART/AIC, or authenticate a userland session.

## Evidence and failure handling

A new private workspace run directory contains:

- `manifest.json`: exact hashes, public nonce, temporary arguments and limits.
- `monitor.bin`: the pinned monitor with zero terminator.
- `admission.json`, only after identity/route admission.
- `chainload.log`: the original one-shot loader's normal public diagnostic
  output; no post-vector console capture is enabled.
- `result.json`, once a handoff was attempted: outcome/phase, whether a child
  was started, setup acknowledgements, per-channel marker/byte/packet counts,
  failure type/reason and the chainloader exit code when available.

Admitted-channel DebugUSB console contents are inspected in bounded memory and are
not saved. Only marker booleans/counts are recorded. No raw ADT, seed,
firmware-memory dump, other-channel contents or typed text is persisted.

`carrier-marker-pass` proves only this receive/carrier gate. It is not an
Aegis boot, bidirectional transport, physical keyboard or terminal pass.
The stock monitor remains running afterward; closing the host interface does
not promise to restore the port mode.

Any identity, route, framing, deadline or loader error ends the attempt.
If necessary the launcher terminates only its own host chainloader child.
It never resets the Mac, retries the handoff, changes base/channel guesses
or falls back to sending commands over a disconnected proxy. The owner may
need to power off manually after the result.

## Offline checks actually run

```sh
python3 -B test/apple_monitor_artifact_test.py /path/to/read-only/m1n1-source
python3 -B test/apple_debugusb_host_test.py
python3 -B test/apple_debugusb_carrier_test.py
python3 -B test/apple_debugusb_carrier_test.py --chainloader /path/to/proxyclient/tools/chainload.py
```

These check the exact raw ELF/binary and actual optimized option parser in
synthetic QEMU RAM, bounded host framing/private PTYs, topology/nonce handling,
consent and preflight refusals, once-only handoff logic, mocked receive
failures, child cleanup and the **original script's actual argparse prefix**.
The latter confirms `-v` remains a BootArgs operand and that no call/XNU/
firmware-dropping/capture mode is accidentally enabled.

The post-attempt checks also ran:

```sh
/path/to/proxy-venv/bin/python -B test/apple_bootargs_abi_test.py \
    /path/to/read-only/m1n1-source /path/to/proxyclient
```

It returned the intended refusal for the current r1/r2/r3 mismatch. The
carrier's real offline preparation command likewise refused the compiled
monitor hash before creating a run directory. Fifteen carrier unit tests and
nineteen host tests passed. This is a successful safety regression check,
**not** a newly qualified carrier candidate.

Default launcher preparation is offline:

```sh
build/debugusb-host/venv/bin/python -B tools/apple-debugusb-carrier.py --check \
    --linux /path/to/attached/linux \
    --monitor /path/to/attached/m1n1 \
    --proxy-python /path/to/existing/proxy-venv/bin/python \
    --run-dir build/appledebugusb-carrier/new-offline-run
```

It checks the corrected pinned inputs, imports only offline proxy dependency/assembler
modules, snapshots the guarded payload and records a manifest. It does not
import/enumerate USB, open a serial port, contact the target or arm a listener.
The proxy Python path preserves its venv symlink semantics.

The corrected development monitor was built only in the attached m1n1
worktree. No installed/cached source checkout, native-passed monitor, Aegis
kernel source or installed boot file was modified. No native carrier test is
inferred from these offline checks.
