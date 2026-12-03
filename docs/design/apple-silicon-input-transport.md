# J514s input/transport investigation

Status: **source/host-configuration investigation only**. Profile 19 remains
the last native-passed checkpoint. No target commands, MMIO probes, cable-mode
switches, firmware requests, host installs or new boot attempts were made for
this investigation.

## Recommendation

Investigate **firmware-backed DebugUSB + DockChannel UART** first, with a
private host PTY and a bounded polled Aegis FIFO backend. If carrier survival
across a RAM-only handoff is demonstrated, this can supply a host-keyboard
terminal and machine-readable reports without first implementing Aegis USB
DMA or the Mac's internal keyboard stack.

This is a recommendation for the next experiment, **not a working transport**.
The existing CDC connection is not that transport, and neither the current
boot entry's name nor a DT stdout alias proves DebugUSB is active.

## Evidence

### The current cable transport is m1n1 USB-CDC

The inspected host udev rule `/etc/udev/rules.d/80-m1n1.rules` matches
VID:PID `1209:316d`, interface 00, `ttyACM*`, to `/dev/m1n1`. The corresponding
second interface is `/dev/m1n1-sec`. No `kisd` executable was found on PATH,
and no running `kisd` process was identified. That is a bounded observation,
not proof that no installation exists elsewhere.

The cached m1n1 reference at commit
`ba130ffbeeadaa35215ed88b07ebcee3199d0be7` shows:

- `src/proxy.c`, `P_VECTOR`: flush console, set next-stage entry, leave proxy.
- `src/main.c`, next-stage path: clean up CDC and shut down USB iodevs before
  shutting down the MMU and transferring control.
- `src/usb.c`, `usb_iodev_shutdown`: unregister USB devices, shut down DWC3.
- `src/usb.c`, `usb_init`/`usb_iodev_init`: skip normal USB initialization when
  `m1n1_debug_enabled()` is true, explicitly to preserve a debug carrier.
- `src/boot_options.c`: recognize a bounded `m1n1-debug` command-line token.
- `src/main.c`/`src/tps6598x.c`: debug mode selects the DFU-port HPM and enters
  KIS/DebugUSB. This is a PD/controller interaction, not merely a UART read.

This is consistent with the observed host disconnect after every successful
handoff. It is **not** evidence of a kernel crash. Keeping the existing
m1n1 USB rings alive, or continuing to send proxy commands after vectoring,
is not an acceptable substitute for a transport ownership contract.

Reference source revision and frozen binary hashes are separate evidence.
A new experiment must verify the exact RAM-loaded artifact and its behavior;
it must not assume a rebuild is byte-identical to an existing snapshot.

### DockChannel UART is not DockChannel HID

The reference `src/dockchannel_uart.c` uses the ADT node
`/arm-io/dockchannel-uart`, obtains its range through `adt_get_reg`, selects a
channel, and accesses a small FIFO register set:

| Register relative to selected channel base | Access in reference |
| --- | --- |
| `0x4004`, TX8 | write one byte |
| `0x4014`, TX free | read capacity |
| `0x401c`, RX8 | read, byte extracted from bits 15:8 |
| `0x402c`, RX count | read availability |

The reference defaults to target channel 1 except for a separate T8140 case.
Our J514s boot logs have reported a DockChannel UART being initialized, but
those sample addresses must **not** become compiled-in Aegis MMIO constants.
The current Linux-style FDT `serial0` alias instead names an
`apple,s5l-uart`; it is not sufficient discovery metadata for this FIFO.

The host-side open-source
[kisd reference](https://github.com/AsahiLinux/kisd/tree/28608c038bc994a672fb45d3aac38a4008bafbd9)
describes DebugUSB UART support, explicitly lists T6030 as verified, and
matches DebugUSB VID:PID `05ac:1881`, not the CDC IDs above. Its source uses
USB bulk transfers and a host PTY. Its dependencies are host-side Rust;
this does not require adding Rust to the Aegis kernel.

Important prototype constraints from the inspected `src/main.rs`:

- Without `--base`, it tries several candidate base addresses. Do **not**
  use that probing mode for our bounded first experiment.
- Host portal addressing and target CPU-visible FIFO addressing are not
  interchangeable. Its default host UART channel is 0, whereas the m1n1
  target reference defaults to 1. Validate the actual direction/pairing;
  do not derive one from an unrelated DT alias or blindly copy a base table.
- It removes/recreates `/dev/m1n1` and runs an automatic reconnect loop.
  Do **not** run it unmodified against our existing CDC/udev workflow.
  A workspace-built prototype needs a private PTY path, selected-device
  admission, bounded lifetime and no automatic target resets or mode changes.
- Receiving is not necessarily a hardware-read-only operation: portal setup
  sends configuration requests. Enabling this transport needs its own
  explicitly authorized test, even before accepting typed input.

No host daemon was installed or run. Host USB/library compatibility, explicit
base/channel selection, target mode transition, and survival after handoff
are all still unverified.

### The internal keyboard is a larger independent backend

The attached Linux reference at commit
`f6487a636f87bd4250f67f728b85077390811636` provides concrete dependencies:

- `arch/arm64/boot/dts/apple/t603x-j514-j516.dtsi` enables MTP, its mailbox,
  its DART and DockChannel, and defines the keyboard under `mtp_hid`.
- `arch/arm64/boot/dts/apple/t6030.dtsi` describes the MTP ASC/SRAM, mailbox,
  DART and DockChannel-HID registers/interrupts.
- `drivers/hid/dockchannel-hid/Kconfig` explicitly identifies M2-and-later
  laptop keyboards/touchpads as DockChannel HID devices.
- `dockchannel-hid.c` waits for the MTP helper to be bound, uses DMA, and
  checks GPIO-provider availability. Multi-touch firmware loading/reset is
  a further interface-specific operation, not a prerequisite to assume for
  every keyboard packet.
- `drivers/soc/apple/rtkit-helper.c` brings up the helper through RTKit,
  with coherent shared memory or validated SRAM requests.

This is not a generic PS/2, simple SPI-keyboard or ordinary USB-HID shortcut.
It belongs after explicit ASC/RTKit, DMA isolation and platform interrupt
contracts, not in a quick extension to the proven PTY fixture. Do not mix it
with SEP or copy raw firmware/calibration/private inventory into a checkpoint.

### Aegis-owned USB remains a fallback, not a free reuse

The T6030 DT's DWC3 nodes have Apple PHY/role/power dependencies and distinct
DART stream descriptions. Aegis's existing xHCI path is **host mode** (including
RP1's DWC3-host initialization); it is not a USB gadget/CDC implementation.

- An external USB keyboard could eventually reuse shared xHCI/HID logic, but
  still needs the Apple platform/DMA/role setup and a suitable connection.
- Aegis USB-device CDC would need owned DWC3 rings/event buffers, endpoint-zero
  control handling, descriptors and transport lifecycle, plus Apple-specific
  DMA/PHY/role admission.
- Neither may reuse freed loader allocations, bypass DART, map all RAM for a
  controller, or change global CPU page size/cache policy as a shortcut.

## Proposed bounded next experiment

1. **Offline artifacts first.** Build a reviewed, pinned host DebugUSB bridge
   inside the workspace, with private PTY naming and no probing/reconnect/reset
   behavior. Keep all existing CDC helpers and native-passed snapshots intact.
   No system service or udev installation is needed for the prototype; any
   required privileged USB access must be approved explicitly.
2. **RAM-only carrier selection.** Establish how a temporary RAM-loaded
   m1n1 stage can enable/preserve DebugUSB on the selected port without changing
   NVRAM, ESP, installed selectors or an on-disk boot configuration. Prove host
   enumeration and a finite loader marker before attempting Aegis handoff.
   A failing mode switch ends that attempt; no automated reset/retry.
3. **Validate discovery metadata.** Pass only the selected public FIFO range,
   channel/layout identity and bounds to Aegis through an explicit handoff.
   Reject missing/duplicate/wrong-platform/overflowing/overlapping metadata.
   A copied physical address from a previous run is not discovery.
4. **Finite kernel TX test.** Map only admitted register pages as Device,
   kernel-only and non-executable. No AIC unmasking, DART programming, CPU
   firmware messages or raw MMIO mapping to userspace. Emit one finite marker,
   with TX budget/deadline and framebuffer/QR fallback if the peer stalls.
5. **Finite RX challenge.** Receive an exact bounded public test frame, with
   byte/time limits. Never interpret received bytes as proxy opcodes, memory
   addresses or kernel commands. Missing/extra/malformed input is a failure.
6. **Then the proven PTY path.** Feed admitted serial bytes to an owned PTY
   and bridge its output, retaining ordinary FD/capability/session checks.
   Start with scripted input and explicit deadlines before human typing.
   Keep debug access a deliberate diagnostic mode, not ambient production
   authority or an automatic authenticated/admin session.

The existing `uart_pl011.c` `kbd_poll` drains its PL011 FIFO unconditionally;
it is not an Apple input backend and must not be invoked with an absent UART.
Integrate through an explicit platform-selected backend (or an isolated
diagnostic PTY bridge), rather than weakening the current input refusal guard.
No shared QEMU/Pi/x86 input implementation has been modified in this investigation.

Initially, bounded polling may add latency on the order of the existing
100 Hz scheduling cadence. That is an explicit bring-up tradeoff, not a reason
to enable arbitrary kernel preemption or change other targets' timer policy.
Record transport throughput, polling work, drops and end-to-end latency before
deciding whether an interrupt-driven implementation is warranted.

## Decision required

The owner approved a low-cost experiment. A **workspace-only host prototype**
now exists; see `apple-debugusb-host-prototype.md` for the exact offline checks,
isolation, protocol limitations and remaining native gate. It has not contacted
the Mac or switched the port mode.

Actual native use still requires a qualified RAM-only carrier candidate.
The follow-up artifact check resolved the suspected mismatch: the matching
`m1n1-raw.elf` exactly generates the frozen binary, and its optimized option
parser passes sixteen actual-binary QEMU cases. A missing contiguous option
string was not evidence of a missing implementation. Carrier selection and
survival still require a separately admitted native experiment; keep the
current native profile 19 and QR fallback available throughout.

The subsequent carrier-only launcher is offline-qualified; see
`apple-debugusb-carrier.md`. It uses the existing monitor, temporary RAM
arguments and ordered nonce/proxy markers, with one same-port handoff and no
typed input. Native carrier operation is still unqualified.
The first native attempt returned to normal CDC/proxy operation. An offline
ABI check subsequently found that the monitor C command-line field starts
four bytes after the proxy wire field, truncating the debug token. Carrier
retries are blocked until that shared BootArgs contract is repaired; this is
not evidence that the DebugUSB hardware path itself is unsupported.
The shared ABI declaration has since been repaired on the LoricaOS m1n1
debug branch, with all-revision serialized-wire and actual ARM64 startup
regressions. A corrected monitor is now pinned for a separate native attempt;
the old artifact remains blocked for this carrier test.
The corrected monitor subsequently switched to same-port DebugUSB natively,
but receive-marker proof timed out. Mode selection is now evidenced; console
byte flow is not. The receiver now retains failure counters/phases and checks
ordered public marker pairs separately within the already-requested stream's
eight channel tags, without choosing new TX addresses or sending typed input.
