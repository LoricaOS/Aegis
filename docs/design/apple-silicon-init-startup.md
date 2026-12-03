# Apple boot entropy and init startup ABI checkpoint

## Status and scope

Profile 11 (`Makefile.appleinit`) is **native passed on J514s/T6030**,
as well as host/QEMU tested. Native-passed Image SHA256:

`662ca96c171b639b0f00cf24f38346a1b9656a1784a100bbde1a8d72877da83c`

This extends the fixed capless EL0 fixture with legitimate boot-seed intake
and the startup-stack builder used by normal PID 1. It does not boot vigil,
mount a rootfs, enable user timer preemption or admit additional DRAM.
The allocator still owns only the explicit 8 MiB arena. Native-passed
profiles 5–11 remain frozen and selectable independently.

## Trust and secret handling

The pinned m1n1 revision
`ba130ffbeeadaa35215ed88b07ebcee3199d0be7`, `src/kboot.c`,
passes `/chosen/rng-seed` from firmware. On M2 and later, including T6030,
it preserves SEP warm registration and uses iBoot's ADT random seed rather
than querying the SEP mailbox. Aegis does not add SEP/firmware calls.
The pinned loader and owner-authorized boot chain are the trust boundary;
a DTB property name alone cannot authenticate arbitrary input.

`fdt_take_boot_seed` validates the complete captured structure and accepts
only one direct `/chosen` with one 64- or 128-byte `rng-seed`. Missing,
duplicate, nested-only, undersized, oversized, malformed and obvious uniform
placeholder inputs fail closed. This is structural/placeholder validation,
not an entropy-quality measurement.

Successful intake wipes the seed in the loader's cached DTB. The kernel
copies and wipes the handoff seed **before** other consumers copy the handoff
structure. After the existing memory/timer prerequisites, it initializes the
CSPRNG, absorbs the full seed into its 256-bit key, then wipes and verifies
its private raw-seed buffer. No seed bytes, hashes, keys or AT_RANDOM values
are printed, placed in QR, saved to host artifacts or included in a native
payload. Generated RNG state necessarily remains private inside the kernel.

The new `random_seed_boot` API accepts trusted 64..128-byte input once after
initialization. It mixes each input block across the full key and rekeys;
it does not reduce the seed through the existing 64-bit timing accumulator.
It discards pre-seed buffered output and only then marks the RNG ready.
There is no deterministic fallback or timing-only readiness bypass.

**Erasure limit:** the original firmware-owned DTB/ADT seed is not written
through the current read-only mappings. Those source regions remain excluded
from the admitted arena and inaccessible to EL0. `wiped=1` covers the owned
cached/handoff/private copies, not original firmware memory. Before any
future reclaim of those source regions, establish a safe writable mapping
and explicit sanitization/ownership policy.

## Shared PID-1 startup stack

`proc_initial_stack` is now called by normal `proc_spawn` and this diagnostic.
It requires writable user mappings and a ready CSPRNG before publishing stack
bytes. It builds argc=1, argv[0]="-init", empty envp, and ELF64 auxv entries:
PHDR, PHENT, PHNUM, PAGESZ, BASE, ENTRY, UID/EUID/GID/EGID, SECURE, RANDOM and
NULL. Static executables get PHENT and BASE=0 as well.

ARM64 entry SP is corrected to 16-byte alignment; the existing x86 initial-SP
convention is retained. The prior PID-1 builder used the x86 alignment rule
on ARM64 and omitted static PHENT. This change does not consolidate execve's
separate argument/auxv builder or claim a complete dynamic-linker qualification.

The EL0 fixture consumes and validates its initial stack, including actual
AT_RANDOM memory, before repeating the five real syscalls and kernel/RX/NX/
capability/bad-pointer denials from profile 10. It still receives no capabilities,
no open device handles and no production init bootstrap grants.

Expected native QR:

- `build=init-qr1`, `phase=init-complete`, `reason=0`;
- `seed_bytes=0x40` or `0x80`, `seeded=1`, `wiped=1`, `abi=1`;
- `entered=1`, `svcs=5`, with all five denial fields equal to 1.

If firmware seed intake is unavailable, expect `init-failed`, reason 11;
do not replace it with public fixture bytes or weaken RNG readiness.

## Validation

`make -f Makefile.appleinit check` exercises:

- inherited memory ownership checks;
- 21 FDT seed path/size/duplicate/structure/refusal/replay cases, including
  cached-copy erasure and preservation of the original source blob;
- the actual CSPRNG, checking unseeded/invalid/replayed refusal and that all
  128 supplied input bytes affect output;
- the actual ARM64/x86 startup builder, static/interpreted metadata, alignment,
  AT_RANDOM, and no-write refusal for missing entropy/permissions;
- four real EL0 QEMU executions: EL2, direct EL1, high physical placement with
  native-size framebuffer, and a PAN-capable CPU;
- missing/short/zero seed refusals and existing missing-fault/W+X ELF mutations.

QEMU uses an explicitly public test vector in a temporary DTB to exercise the
algorithm and handoff. It does not prove native entropy availability or quality;
that vector is absent from the native Image. Tests inspect live user auxv,
RX/NX permissions, unchanged ELF bytes, owned-seed erasure (including the
memory consumer's handoff copy), and independently decode QR matrix/pixels.

Evidence: `build/evidence/apple-init-check-final.log`.
`make -f Makefile.arm64 test` passes capability and no-init smoke boots.
`make CC=gcc LD=ld NM=nm OBJCOPY=objcopy test` passes the x86 capability
suite and Limine/Multiboot2 smoke boots. Their first attempts were blocked by
the reattached checkout's missing Limine cache; the previously used public
cache was restored and hash-checked before rerunning successfully.

An additional UEFI ISO pairs the newly built normal ARM64 kernel with the
existing LoricaOS 64 MiB server rootfs. The exact
`tools/test-arm64-server.py` workflow passes account setup, authenticated stsh,
`uname -m`, version-file reading and `/bin` listing. This validates real static
musl/init startup on QEMU with the shared builder, not native Mac rootfs support.
No LoricaOS source or original rootfs image is changed by that regression.

Logs: `build/evidence/apple-init-{arm64-regression,x86-regression,server-boot}.log`.

## Native result

The owner's scanned QR from
`build/appleinit/loader/usb-20261113T173828Z-11882` confirmed:

| Field | Value |
| --- | --- |
| Build / phase / reason | `init-qr1` / `init-complete` / `0` |
| Seed bytes / seeded / wiped / ABI | `0x40` (64) / `1` / `1` / `1` |
| Entered / PID / UID / normal SVCs | `1` / `1` / `0` / `5` |
| Kernel / RX write / NX execute denials | `1` / `1` / `1` |
| Capability / bad-pointer denials | `1` / `1` |
| Reporter EL / SCTLR | `1` / `0x0000100030550985` |
| Reporter PC / SP | `0xffffffff802086d4` / `0xffffffff84029e40` |
| ESR / FAR / ELR | `0xf200005a` / `0x000007ffffffeee0` / `0x400318` |
| Arena / kernel root | `0x0000010008e9f000` / same |
| Arena bytes / pre-test free pages | `0x800000` / `0x7e4` |
| Private user TTBR0 / user SP | `0x0000010008ebd000` / `0x000007ffffffecf0` |
| Atomic attempts / status / value / lock | `1` / `0` / `1` / `0` |

The report validates seed transport/consumption and owned-copy erasure under
the pinned-loader trust assumption; it is not an independent statistical or
cryptographic audit of iBoot's entropy source. No seed bytes or AT_RANDOM
values were captured. ESR/ELR describe the expected final BRK at `user_done`;
FAR retains the prior NX target.

The exact Image, loader/kernel ELFs and user ELF are frozen under ignored
`build/appleinit/init-passed/`. The source implementation is local commit
`913676c98b8016a0d22df2986dd895ce70502fc1`; the native-result record follows
that commit. The helper now selects the frozen snapshot, not a rebuilt
candidate. This does not qualify native vigil/libc, rootfs, SMP, user timer
preemption or original firmware-memory erasure.

## Native operation and next gate

Use `tools/apple-probe-usb.sh --check-init LINUX PYTHON` for offline preparation.
Only explicit owner authorization permits `--arm-init` after a fresh power-off.
It sends one RAM chainload through the existing Fedora USB-debug entry, with
no target-disk/boot-policy edits, retries or automatic reboot. No listener is
started by building/checking this profile. Root transport runs preserve the
invoking user's ownership of generated run artifacts and avoid Python bytecode
writes, preventing the root-private-directory mount problem from recurring.

After a native pass, the next gate is explicit rootfs ownership/budget. The
current LoricaOS server image is 64 MiB and the ramdisk driver copies/expands it;
it cannot fit in the admitted 8 MiB arena. Neither broad firmware-memory reclaim
nor accidental identity-map access is an acceptable shortcut. Real init/libc,
process teardown, full exec ABI, user preemption and input remain separate gates.
