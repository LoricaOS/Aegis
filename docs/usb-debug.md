# USB boot logs for driver development

Run the receiver on a Mac or Linux machine before booting the development
image. One process can collect up to four targets at once. Each target gets
a separate file for each boot. The receiver needs Python 3.9 or later and
the libusb 1.0 runtime. On macOS, Homebrew's `libusb` works. The script
uses the Python standard library to load it.

```sh
python3 tools/usb-debug.py
```

Logs go to `build/usb-logs/` by default. Use `--out DIR` to change the
directory. Match the live output prefix to the log's filename. For example,
`usb-2-3.1` identifies USB bus 2 and the path through ports 3 and 1.
Keep the same port assignments when comparing machines. Moving a cable can
change the name. Ctrl-C closes all captures.

## Connecting the target

The development kernel uses the optional [xHCI Debug Capability
(DbC), section 7.6](https://www.intel.ie/content/dam/www/public/us/en/documents/technical-specifications/extensible-host-controler-interface-usb-xhci.pdf#page=533).
It needs a SuperSpeed path from a debug-capable port to a host. An ordinary
USB-C cable can only work if it carries USB 3 data and the platform routes
that port correctly. Many USB-C charging cables carry only USB 2 data.
The [X13 Gen 1 AMD specifications](https://psref.lenovo.com/syspool/Sys/PDF/ThinkPad/ThinkPad_X13_Gen_1_AMD/ThinkPad_X13_Gen_1_AMD_Spec.html)
list two USB-C 3.2 Gen 2 ports. DbC support on those ports is unconfirmed.

1. Start the receiver, then boot the target. Use the live desktop for a
   first test. Installing a development image also installs its debug kernel.
2. At **USB debug  SuperSpeed**, connect the data cable directly. If it
   was already attached, unplug and reconnect it during the countdown.
   A pre-attached port may have gone inactive before DbC was enabled.
3. A successful reply ends the wait early. Check for **Receiver connected**
   on the target and a new log on the receiver. Look for `[BOOT] protocol`,
   PCI devices and the driver's messages. Later messages continue to arrive
   while the session stays connected.
4. **No usable DbC** means the kernel could not arm a native controller.
   A cable swap alone cannot add a missing capability. **SuperSpeed** followed
   by a timeout means a controller was available but the handshake did not
   finish. Try another port, check the cable's data rating and inspect any
   receiver errors. Boot again to start a new connection window.

Only a short versioned greeting travels back from the host. The target sends
kernel log text only. There is no command prompt, keyboard forwarding or
userspace console mirror. A disconnect ends that boot's stream. Powering
the target back on starts a fresh session while the receiver keeps watching.

## Build a private development image

Use a separate Aegis build tree with the [usual build prerequisites](../README.md).
Selecting a profile replaces that tree's `.config`. The normal desktop and
server kernel profiles omit the feature and the delay. The native driver
uses the nonunique [private test ID 1209:0001](https://pid.codes/1209/0001/)
and the product string `Aegis USB Debug`. Keep these builds in-house.
Never distribute, manufacture or sell hardware using this test ID.

```sh
# In Aegis, with kconfiglib available
python3 tools/gen-config.py configs/usbdebug_defconfig
make build/aegis-stripped.elf
export LOCAL_KERNEL="$PWD/build/aegis-stripped.elf"
export LOCAL_KERNEL_SHA256="$(shasum -a 256 "$LOCAL_KERNEL" | awk '{print $1}')"

# In a prepared LoricaOS v2 worktree
cd /path/to/LoricaOS
make desktop-iso
unset LOCAL_KERNEL LOCAL_KERNEL_SHA256
```

Use GNU Make (`gmake` on macOS). The quiet graphical boot shows a countdown
over the sunrise. The same kernel works with `desktop-dev-iso` for a verbose
boot. Release pins stay unchanged. Keep the unstripped `build/aegis.elf`
alongside the logs for the kernel revision that produced them.

## How the wait works

The bootstrap CPU initializes USB after PCI discovery, ahead of storage,
network and audio. A single ten-second deadline covers every controller,
even when no controller supports DbC. An uncalibrated clock skips the wait
so the kernel cannot hang waiting for timer interrupts that are still masked.
The first configured DbC controller provides the data path. Enumeration
alone never releases the wait. The target sends `AEGIS-USB-DEBUG 1 READY`,
the host answers `AEGIS-USB-DEBUG 1 START` and the target confirms with
`AEGIS-USB-DEBUG 1 CONNECTED`. Each line ends in LF.

The reader starts at the oldest retained kernel message, then follows
`printk` on USB polls. A slow receiver can lose data when the log ring wraps.
An overrun marker announces the gap. Native DbC also gets bounded drains
during boot and a best-effort drain at the panic screen. Faults before USB
startup, controller failure and hard freezes can prevent delivery.

## Alternative cable and tests

For QEMU or a dedicated [FTDI USB null-modem cable](https://ftdichip.com/products/usb-nmc-2-5m/),
make a separate kernel using the following configuration. This substitutes
an FT232R-style bridge for native DbC and claims the first matching
`0403:6001` adapter. Use a purpose-built bridge only. Never connect two USB
host ports using a passive USB-A to USB-A cable.

```sh
cp configs/usbdebug_defconfig .config
echo CONFIG_USB_DEBUG_FTDI=y >> .config
python3 tools/gen-config.py .config
make build/aegis-stripped.elf
python3 tools/usb-debug.py --serial x13=/dev/ttyUSB0
```

Supply the receiver's serial path, such as `/dev/cu.usbserial-...` on macOS.
Repeat `--serial name=path` for additional machines. The bridge uses 115200
baud, 8N1. Serial mode needs no libusb.

Run the host checks from Aegis. Each QEMU output directory must be new.
The QEMU tests use live LoricaOS v2 desktop images with automatic login.

```sh
python3 test/printk_test.py
python3 test/usb_dbc_test.py
python3 test/usb_debug_host_test.py
python3 test/usb_debug_qemu.py connected ftdi.iso build/four --machines 4
python3 test/usb_debug_qemu.py silent ftdi.iso build/silent
python3 test/usb_debug_qemu.py native native.iso build/timeout
python3 test/usb_debug_qemu.py default regular.iso build/regular
```

QEMU's USB serial adapter exercises the host collector and the real xHCI
driver together. The native test checks the no-DbC timeout. The simulated
register and DMA tests exercise native DbC transfers. Physical USB-C link
training and port routing require a hardware test.
