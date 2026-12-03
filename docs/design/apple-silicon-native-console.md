# Native framebuffer console

Status: **native passed** on J514s/T6030 (M3 Pro), boot CPU only, RAM-only
chainload. This is the kernel's own console, not the diagnostic panel.

## Result

The kernel renders text on the panel: `printk()` output and every process's
`/dev/console` writes, in the driver's 8x16 font at 4x, white on black,
lowercase, wrapped to a 94x29 grid and scrolling.

That is the difference between reporting and using:

- before: the gates' own `probe_puts()` lines showed on the diagnostic panel,
  but the kernel log and every process's stdout were dropped, so the real
  `/bin/vigil` ran invisibly;
- after: both go to the same surface, so a login banner and a shell prompt
  have somewhere to land.

## Why it was not on before

`kernel_main_arm64()` halts at `apple_kernel_checkpoint()`, so the `fb_init()`
call further down in that function is never reached. Nothing published the
simplefb the bridge had already validated, `fb_available` stayed 0, and
`printk()`'s framebuffer sink was skipped for the whole boot. Only the panel
rendered, and only what the checkpoint code itself printed.

## What the change does

- The memory gate publishes `handoff.fb` through `arch_native_set_fb()` and
  calls `fb_init()` once KVA exists, then hands the panel's text to
  `fb_putchar()` so a single renderer owns the screen.
- It is scoped to profiles that continue past the memory gate. That gate
  exists to prove an exact enumerated layout and its test walks every mapping,
  so it keeps its own reported numbers and the panel as its only renderer.
- The panel's pixel pointer is rebased onto `fb_pixels()` afterwards. The DMAP
  maps physical addresses above 1 GiB Normal-WB while `fb.c` maps the same
  pages Device; two live aliases of one frame with different attributes is
  unpredictable on arm64. The panel's dirty lines are flushed before
  `fb_init()` clears the frame.
- `clear_panel()` no-ops once a console is live, or each gate's
  `probe_console_reset()` would punch a 1400x1100 hole in printed text. The
  fatal path takes the surface back so a crash report still starts at the
  top-left, where every earlier fault capture was read.

## Native evidence

Four boots, each a full sweep. `free_now` is the post-suite free-page count,
the field that shows what the console itself cost.

| Image | Change | Native result |
| --- | --- | --- |
| `bfb76d08…` | sweep, panel only | `suite-complete`, `free_now 0x3df1` |
| `d756972f…` | console, 1x cells | `suite-complete`, `free_now 0x280e`; text blue and too small |
| `2450901d…` | 4x cells, per-format white | `suite-complete`, `free_now 0x280e`; every glyph drawn twice |
| `05a8243c…` | one draw per byte | `suite-complete`, `free_now 0x280e`; correct |

Every console boot reports the same suite verdicts as the panel-only one:
`passed=0x3ff failed=0x0 not_run=0x0`, 101 calls, 6 children, 6 reaped,
12 ordinary faults, `s_mem=0x7f78`. `s_mem` is unchanged because it is
captured before the console comes up.

The `free_now` drop is the load-bearing measurement: 15857 -> 10254 pages,
**5603 pages (21.9 MiB)**. The framebuffer's Device mapping costs only its
page tables; the rest is the shadow buffer that makes scrolling a DRAM shift
plus one sequential blit. A misconfigured bring-up would have shown no drop at
all (no framebuffer) or a drop without a working screen.

The arithmetic also pins the panel's mode. A 5582-page shadow means
`pitch * height` of 22.86 MB, i.e. **3024x1890** at a 12096-byte stride, and
the remaining ~21 pages are the mapping's page tables. The harness's "native"
case uses 3024x1964, which is why it reports a 94x30 grid while the Mac runs
94x29 -- the same 32x64-pixel cells, one row fewer.

Transport, for completeness: 7.38 MiB in 1.785-1.794 s across three boots
(4.3 MB/s, 35 Mbit/s), within 9 ms run to run. The link negotiates high speed
(480 Mbit/s); the ceiling is the proxy's bounded write windows and their round
trips, not the cable.

## Three defects only hardware showed

1. **Blue text.** `FB_FG` was `0x00FFFFFF`, correct for 32-bit BGRA and wrong
   for this panel's `x2r10g10b10`: blue and green saturate, red lands at
   15/1023. The diagnostic panel had always handled this; the console driver
   never learned the format.
2. **Text too small.** 8x16 cells gave 378 columns on a 3024-pixel panel.
3. **Every glyph drawn twice.** `printk()` writes to two sinks,
   `serial_write_string()` and `fb_write_string()`. This build has no PL011,
   so the serial sink is routed to the panel -- which is how kernel log lines
   reach the screen at all. Once the panel forwarded text to `fb_putchar()`,
   both sinks drew, so the cursor advanced twice per byte.

Defect 3 is the instructive one. QEMU could not catch it: the panel transcript
caps at 8192 bytes and keeps the *first* bytes, so every line from the console
bring-up onward is absent from what the tests can read, and the pixel checks
were reading a small-geometry case rather than the native one. What found it
was reading the driver's own state (scale 4, 94x30) and then measuring glyph
run widths -- 28 px per cell, where a double draw reads ~56.

## Limits

- Boot CPU only; RAM-only chainload, no installed boot path.
- The 94x29 grid depends on a width/height heuristic (4x at >=1600x900), not
  on a measurement of the panel; 4x is a readable choice, not a derived one.
- `apple_probe_console_text` still caps at 8192 bytes from the start of the
  boot, so console-era output is not observable through the panel transcript.
- The QR is drawn last, opaquely, over console text at the top right. Anything
  printed after it would scroll the shadow over it, which is why the suite
  prints its halt line before painting.
- No input, so the console is output-only: text arrives, keystrokes do not.

## Next gate

The same boot already mounts the real 64 MiB LoricaOS arm64 server rootfs and
runs real `/bin/vigil`, so its output now has a surface. The next milestone is
input (a DebugUSB UART to a private PTY) and then an installed boot path, at
which point "text mode end to end" stops depending on a host feeding RAM.
