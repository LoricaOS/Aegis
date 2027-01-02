# Aegis Development Mode

Run `make development` after configuring a full x86-64 build. This builds
`build/development/aegis-stripped.elf`. Keep the regular kernel as the boot
default. Distribution targets never select the development image. Changing
the command line of a regular kernel cannot enable Development Mode.

An OS can offer a single-use startup. Its boot manager must consume the
choice **before** transferring control, even if the user cancels or startup
fails. Booting a development ELF directly from a test ISO will show the
warning on every boot of that ISO. The kernel cannot change its boot medium.

Aegis displays its warning before mounting the root or starting userland.
Wait for the Enter action and then press and release Enter on a local
keyboard. Esc restarts immediately. A held key, a repeat or a serial byte
cannot confirm. Without a usable display the kernel restarts. Provision a
normal fallback before testing.

## Start a driver

In your private source checkout, keep your changes under version control.
For the sample, use a tree without an existing local driver.

```sh
cp examples/display-probe.c kernel/drivers/local.c
make LOCAL_DRIVER=1 development
```

The sample reports the PCI display controllers through `printk`. Look for
`[DISPLAY]` in the kernel log. The entry point runs once after device discovery
and confirmation, before mounting the root. This is a compiled-in driver
with full kernel privilege. Only boot code you trust. No runtime module
loader is involved. Omit `LOCAL_DRIVER=1` to build without the local driver.

## Read the profile

A confirmed boot exposes its status at `/proc/development`. The protected
`/proc/kernel-profile` reports elapsed microseconds (cycles if uncalibrated)
and free page counts at each boot milestone. The confirmation row includes
the user's decision time. Exclude it when comparing startup work.

To grant a trusted inspector read access, put `development KFM` in its
protected `/etc/aegis/caps.d/<executable>` policy. Only this directive may
grant KFM. It cannot grant any other authority. The regular kernel ignores
the line. KFM grants no access to raw memory, process contents or disks.

## Boot file maintenance

The regular and development x86-64 images advertise the boot file ABI
with the NUL-terminated string `Aegis:boot:EFI_FILES_V1`. A media builder
should check for it before offering a managed boot partition. The separate
`AEGIS:DEVELOPMENT:1` marker identifies a development build. Neither marker
is proof of the origin or integrity of an image.

An OS may opt in by giving an EFI System Partition on an Aegis GPT disk
the exact GPT name `Aegis Boot`. Its block name ends in `bN` where N is
the one-based GPT slot. Other ESPs remain invisible. The kernel checks the
full partition map before exposing disjoint siblings. The marked partition
cannot be published as a data volume or treated as a system root.

An installer with read and write DISK_ADMIN can obtain an exclusive file
descriptor with media operation 9 and a name and generation from operation
0. Use operation 8 for transfers in 512-byte units, up to 128 sectors per
call. A zero-length write with offset and buffer zero requests a device
flush. Closing the descriptor releases only the sibling. A mounted root
continues to exclude whole-drive writes. Neither operation grants KFM.

## Horizon

The shield, landscapes and type are compiled into the image. Ordinary
builds need no host graphics packages. To edit the artwork, install Pillow
12.2.0 and resvg-py 0.2.6 in a disposable Python environment, run
`python tools/render-horizon.py`, then check the committed outputs with
`python tools/render-horizon.py --check`.

`make test-horizon` checks guarded framebuffer memory and diagnostic text,
then boots the two targets in QEMU. It exercises held keys, cancellation,
USB and VirtIO keyboards and verifies the normal binary omits development
markers. The boot test needs QEMU, mke2fs, xorriso and the pinned Limine
files used by `make iso`.
