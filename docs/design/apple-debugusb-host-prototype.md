# Bounded DebugUSB host prototype

Status: **offline-tested host prototype only**. No actual DebugUSB connection,
port-mode transition, target request or Aegis FIFO access has been attempted.
Profile 19 remains the last native-passed checkpoint.

## Cost and isolation

`tools/apple-debugusb-host.py` is a standalone POSIX/Python host experiment.
Its wire reference is AsahiLinux/kisd commit
`28608c038bc994a672fb45d3aac38a4008bafbd9` (MIT), but it is not a patched
daemon or an installation of kisd.

The only added runtime dependency is the 58 kB pure-Python PyUSB 1.3.1 wheel,
SHA-256 pinned in `tools/apple-debugusb-host-requirements.txt`. It was installed
only in `build/debugusb-host/venv`, with a workspace-local pip cache. The
existing proxy venv, `/dev/m1n1` rule, system Python and services were not
changed. The kernel has no new code, driver or dependency.

Offline checks require only the Python standard library:

```sh
python3 -B tools/apple-debugusb-host.py --check
python3 -B test/apple_debugusb_host_test.py
```

To reproduce the isolated optional dependency setup:

```sh
python3 -m venv build/debugusb-host/venv
PIP_CACHE_DIR="$PWD/build/debugusb-host/pip-cache" \
    build/debugusb-host/venv/bin/python -m pip install \
    --disable-pip-version-check --no-deps --only-binary=:all: --require-hashes \
    -r tools/apple-debugusb-host-requirements.txt
```

Do not overwrite an existing environment or install into the proxy venv.

## Deliberately restricted behavior

- Default operation and `--check` do not import PyUSB, enumerate devices,
  allocate a PTY or issue target requests.
- `--connect` requires explicit bus/address selection, an operator's prior
  T6030 identity acknowledgement, a portal-write acknowledgement and a new
  session directory under this worktree's `build/`.
- Admit only VID:PID `05ac:1881`, protocol version `0x0400`, configuration 1
  and the expected bulk endpoints. Descriptors do **not** identify the SoC;
  they cannot replace the separate pinned-loader T6030 check.
- Host portal base/channel are fixed to the documented T6030 profile,
  `0x364000000` / 0. No address guessing, generic physical-memory API or
  user-supplied target address is exposed. This is **not** the CPU-visible
  Aegis UART base.
- Refuse an interface with a kernel owner rather than detaching it.
- Allocate one raw private `/dev/pts/N` and print its path. Never remove or
  create `/dev/m1n1`, install a symlink, launch a shell, reset a device, switch
  port mode or reconnect automatically.
- Session deadline: 1–60 seconds, checked between bounded USB operations.
  This is not a watchdog capable of recovering a stuck host kernel/library.
- Typed input defaults to **zero bytes**; an explicitly selected TX limit may
  be at most 4096 bytes. The total received USB byte budget, including control
  and discarded packets, is at most 65536 bytes.
- Queues and USB transfers are bounded. Output backpressure, malformed
  frames, short writes, uncorrelated replies and request timeouts stop the
  experiment rather than silently accepting or retrying them.
- No raw transcript or typed input is saved. A private session manifest and
  result contain route/limit/PTY metadata and byte counts only.
- A deadline or disconnect is a **transport outcome, not an Aegis PASS**.
  Closing releases the host interface/PTY; it does not undo portal setup or
  promise to restore a port's physical mode.

Even receive-only operation sends KIS portal configuration writes. It must
not be called a hardware-read-only probe.

## Wire-format limitations

The prototype reproduces the reference portal setup, FIFO-capacity query and
aligned one-to-four-byte / multiword TX requests. It bounds PPM word spans,
byte counts and padding before slicing data, accepts at most one opaque
trailing status word and correlates request/reply sequence/version/portal/
command fields. Unknown reply status and header `args_len` semantics are not
claimed to be fully understood.

The reference receive setup uses `0xff`; this prototype retains that request
instead of inventing undocumented mask semantics. Only selected-channel PPM
payload is delivered to the PTY; other channels/control notices are discarded
and never logged. Use a controlled public-marker experiment, not a system
handling secrets.

These are conservative, offline-tested assumptions, **not a claim that live
DebugUSB framing or USB transfer/message boundaries have been validated**.
An unexpected native reply stops the run; do not automatically relax parsing,
guess a new base or send unrelated debug commands to make it continue.

## Evidence

Both standard Python and the workspace venv passed the offline check and the
19-test suite. Tests cover:

- Exact reference request bytes, fixed FIFO addresses, padding and TX limits.
- Truncated/oversized/mismatched RX envelopes and malicious word/byte counts.
- Channel filtering and invalid capacity replies.
- Byte/deadline budgets, receive-only refusal and acknowledgement gating.
- A subprocess import trap proving `--check` cannot import the USB library.
- Mocked device selection, descriptor/owner refusals, reply correlation,
  timeout/short-write failure, physical-port recheck and interface cleanup.
- A real private PTY replay in both directions, with mocked USB traffic,
  deadline/disconnect behavior and manifest/PTY lifetime cleanup.

No hardware tests or kernel builds were run for this host-only change.
Existing native artifacts and the normal CDC helpers remain unchanged.

## Artifact check corrected: no monitor rebuild required by this check

The frozen RAM-stage binary remains SHA-256
`59550fd89d026b27926ce785ca2390f01381a9aa2f480cd765ff3ce307bec2a0`.
The earlier suspected ELF mismatch was a format-selection mistake:
`m1n1.elf` generates the separate Mach-O-format output; **`m1n1-raw.elf`**
generates `m1n1.bin`. Converting the raw ELF with the exact Makefile command
(`objcopy -O binary --strip-debug`) reproduces the frozen binary byte for byte.
The different hash from converting `m1n1.elf` is not evidence of stale code.

Likewise, absence of a contiguous `m1n1-debug` string is not absence of the
option: the actual parser compares its characters as immediate constants.
Disassembly shows those comparisons in the matched raw ELF.

`test/apple_monitor_artifact_test.py` now verifies the exact raw ELF/binary
pair and runs the **actual pinned binary's option functions** in synthetic
QEMU RAM. Sixteen cases cover exact/whitespace/combined options, near misses,
unterminated/truncated input, null input and debug retention after selecting
stage 2. It does not run monitor startup, switch port mode, use a peripheral
or contact the Mac.

```sh
python3 -B test/apple_monitor_artifact_test.py \
    /path/to/read-only/m1n1-source
```

That exact check passed using the existing pinned monitor. No source checkout
or known-passed artifact was rebuilt or changed. This resolves the offline
option-parser question, **not native DebugUSB operation or carrier survival**.

## Native gate: not ready to boot yet

The next gate is a carrier-only RAM experiment using that same pinned binary,
temporary RAM boot arguments, no Aegis payload, no `boot=`/`chainload=` storage
target, and a finite public marker receive window. It must admit the J514s/
T6030 identity over the existing CDC path before switching, and bind the
new DebugUSB device to the same physical USB topology rather than selecting
an arbitrary Apple debug device.

Do not blindly patch a call address, change NVRAM, replace the installed
monitor or keep using its CDC connection after handoff. The installed entry,
normal CDC helpers and current native-passed images must remain unchanged.
The carrier-only launcher now passes offline checks; see
`apple-debugusb-carrier.md` for its exact limits, topology binding, marker
ordering and zero-input policy. The first native attempt exposed a separate
C/proxy BootArgs ABI mismatch; that monitor hash is now blocked for carrier
retries. The host framing prototype remains offline-tested, not native-passed.
Nothing is armed.

The corrected ABI source is now in the owner-authorized LoricaOS m1n1 fork.
Its rebuilt binary passes serialized-wire checks through actual ARM64 startup.
The carrier launcher admits that separately pinned candidate via an explicit
`--monitor` path while preserving the original failed-artifact block. See
`apple-debugusb-carrier.md` for its hashes and build/validation provenance.
Native carrier operation still requires a fresh, explicitly armed experiment.

The corrected native monitor has since enumerated as same-port DebugUSB,
but its first receive attempt timed out without marker proof. The carrier's
failure diagnostics now preserve counts and phases, and its separate
receive-only diagnostic checks ordered public markers per channel in the
already-subscribed eight-channel stream. That does not change this standalone
bridge's fixed interactive channel or qualify any TX pairing. No received
channel contents are persisted.

Only after that carrier test should this host connector be used against a
freshly admitted bus/address and a bounded Aegis TX/RX checkpoint. Nothing is
armed by creating or testing this prototype.
