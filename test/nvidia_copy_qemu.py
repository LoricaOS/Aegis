#!/usr/bin/env python3
"""Run the Aegis CAB5 self-test on a Linux host with a physical RTX 5070.

The guest supplies every copy and release command. The test host owns one
NVIDIA RM channel, an unmapped VRAM heap and CPU-visible staging memory.
Only the four exact test transactions below can reach the GPU.
"""
import argparse
import ctypes
import importlib.metadata
import mmap
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time


# One strip at the original RTX 5070 firmware mode. Its pitch includes
# 6144 bytes of padding per row, unlike a tightly packed BGRX image.
RECT = 3
WIDTH, PITCH, LINES = 2560 * 4, 16384, 64
SIZES = (4096, 65539, 1048576, WIDTH * LINES)
HEAP = 4 << 20
SHARED = 2 << 20
MAGIC, FAILED = 0x32564E41, 0xFFFFFFFF
PACKETS = struct.Struct("<85I")
FENCES = struct.Struct("<5I")
FENCE_OFFSET = 24 + PACKETS.size
DATA = 4096


def state(box):
    # The x86 guest spins on one aligned 32-bit word. struct.pack_into may
    # clear the field before writing, exposing a transient zero to the guest.
    return ctypes.c_uint32.from_buffer(box, 4)


def validate(words, index, video, host):
    """Reject any change to a method, address, size or release payload."""
    size = SIZES[index]
    row = PITCH * LINES + 128 if index == RECT else (size + 128 + 3) & ~3
    step = (row + 4095) & ~4095
    fence = host + 3 * step
    transfers = (
        (host, video, row),
        (host + step, video + step, row),
        (video + 64, video + step + 64, size),
        (video + step, host + 2 * step, row),
        (video, host + step, row),
    )
    tokens = tuple(0xA5010001 + index * 16 + j for j in range(5))
    expected = []
    for j, (src, dst, length) in enumerate(transfers):
        addr = fence + 4 * j
        shape = (WIDTH, PITCH, WIDTH, LINES) if index == RECT and j == 2 else (length, length, length, 1)
        expected.extend((
            0x20088100, src >> 32, src & 0xFFFFFFFF, dst >> 32, dst & 0xFFFFFFFF,
            *shape, 0x200180C0, 0x382 if shape[-1] > 1 else 0x182,
            0x20038090, addr >> 32, addr & 0xFFFFFFFF, tokens[j], 0x200180C0, 0x0C,
        ))
    if tuple(expected) != words:
        raise ValueError("unexpected CAB5 command list")
    return row, step, tokens


def wait_for(box, wanted, process, seconds=10):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        actual = state(box).value
        if actual == wanted:
            return
        if actual != wanted - 1 or process.poll() is not None:
            raise RuntimeError(f"guest stopped before state {wanted}, saw {actual:#x}")
        time.sleep(.001)
    raise TimeoutError(f"waiting for guest state {wanted}")


def transfer(box, index, dev, video, staging):
    from tinygrad.runtime.support.system import System

    # Take a private, immutable snapshot before validation. The guest cannot
    # change words or substitute another mapping while submission is in flight.
    words = PACKETS.unpack_from(box, 24)
    row, step, tokens = validate(words, index, video.buf, staging.buf)
    source = bytes(box[DATA:DATA + row])
    size = SIZES[index]
    expected = bytearray(b'\xa5') * row
    if index == RECT:
        for y in range(LINES):
            start = 64 + y * PITCH
            off = 64 + y * WIDTH
            expected[start:start + WIDTH] = source[off:off + WIDTH]
    else:
        expected[64:64 + size] = source[64:64 + size]
    if source[64:64 + size].count(0xA5) == size:
        raise ValueError("no difference between source and initial destination")

    cpu = staging.host.mv
    cpu[:row] = source
    cpu[step:step + row] = b'\xa5' * row
    cpu[2 * step:2 * step + row] = b'\x5a' * row
    cpu[3 * step:3 * step + FENCES.size] = bytes(FENCES.size)
    System.memory_barrier()
    timeline = dev.timeline.host.view(fmt="Q")
    before = timeline[0]
    dev._submit_cmds("COPY:0", *words)
    dev.synchronize()
    System.memory_barrier()
    after = timeline[0]
    observed = FENCES.unpack_from(cpu, 3 * step)
    result = bytes(cpu[2 * step:2 * step + row])
    if observed != tokens or after <= before:
        raise RuntimeError(f"CAB5 release failed, timeline {before}->{after}, fences {observed}")
    if cpu[step:step + row] != source:
        raise RuntimeError("GPU source readback differs from guest input")
    if result != expected:
        first = next(j for j, (a, b) in enumerate(zip(result, expected)) if a != b)
        raise RuntimeError(f"destination or guard mismatch at byte {first}")
    if state(box).value != 2 * index + 1:
        raise RuntimeError("guest stopped waiting for the GPU result")
    box[DATA:DATA + row] = result
    FENCES.pack_into(box, FENCE_OFFSET, *observed)
    System.memory_barrier()
    state(box).value = 2 * index + 2
    kind = f"2560x64 BGRX pitch {WIDTH}->{PITCH}" if index == RECT else f"{size} bytes"
    print(f"CAB5 {kind} VRAM to VRAM, timeline {before}->{after}, "
          f"5 GPU fences, source, destination and {row - size} guard bytes verified", flush=True)


def hardware():
    # Never fall back to mock hardware or a direct PCI driver.
    os.environ["DEV"] = "NVK+NV"
    if importlib.metadata.version("tinygrad") != "0.15.0":
        raise RuntimeError("this diagnostic requires tinygrad 0.15.0")
    from tinygrad import Device
    from tinygrad.runtime.ops_nv import NVKIface

    dev = Device["NV"]
    iface = dev.iface
    if type(iface) is not NVKIface or iface.dma_class != 0xCAB5:
        raise RuntimeError("expected a physical NVIDIA RM CAB5 channel")
    pci = iface.gpus_info[iface.device_id].pci_info
    if (pci.vendor_id, pci.device_id) != (0x10DE, 0x2F04):
        raise RuntimeError("the selected card is not an RTX 5070")
    channel = dev.fifos["COPY:0"]
    print(f"RTX 5070 10de:2f04 {dev.arch}, CAB5, FIFO entries {channel.entries}", flush=True)
    return dev


def exercise(args, tmp, box, dev, video, staging):
    if (video.host is not None or staging.host is None or staging.host.nbytes != HEAP
            or video.meta.length != HEAP or staging.meta.length != HEAP
            or video.buf % 4096 or staging.buf % 4096
            or abs(video.buf - staging.buf) < HEAP):
        raise RuntimeError("unexpected RM memory layout")
    print("4 MiB unmapped VRAM and 4 MiB CPU-visible staging allocated", flush=True)
    struct.pack_into("<IIQQ", box, 0, MAGIC, 0, video.buf, staging.buf)
    cmd = [args.qemu, "-machine", "q35,accel=kvm", "-cpu", "host", "-smp", "2", "-m", "3072",
           "-nic", "none", "-no-reboot", "-display", "none", "-monitor", "none", "-vga", "std",
           "-serial", "file:" + str(args.log), "-cdrom", str(args.iso), "-boot", "order=d",
           "-object", "rng-random,id=rng0,filename=/dev/urandom", "-device", "virtio-rng-pci,rng=rng0",
           "-object", f"memory-backend-file,id=test,mem-path={tmp}/mailbox,size={SHARED},share=on",
           "-device", "ivshmem-plain,memdev=test"]
    if args.ovmf:
        shutil.copyfile(args.ovmf / "OVMF_VARS_4M.fd", tmp / "vars.fd")
        cmd += ["-drive", f"if=pflash,format=raw,readonly=on,file={args.ovmf}/OVMF_CODE_4M.fd",
                "-drive", f"if=pflash,format=raw,file={tmp}/vars.fd"]
    args.log.write_bytes(b"")
    with subprocess.Popen(cmd) as process:
        try:
            for i in range(len(SIZES)):
                wait_for(box, 2 * i + 1, process, 20 if i == 0 else 5)
                transfer(box, i, dev, video, staging)
            wait_for(box, 2 * len(SIZES) + 1, process)
            end = time.monotonic() + 15
            while time.monotonic() < end:
                log = args.log.read_bytes()
                if b"PANIC" in log or process.poll() is not None:
                    break
                if b"[NV-COPY] PASS" in log and b"[DOCK] ready" in log:
                    print("PASS guest checked all readbacks, released buffers and reached the desktop")
                    return
                time.sleep(.1)
            raise RuntimeError("missing guest PASS or desktop readiness")
        except BaseException:
            state(box).value = FAILED
            # Give the serial port time to finish the guest failure record.
            time.sleep(.2)
            raise
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("iso", type=Path, help="LoricaOS live ISO built with nvidia_copy_defconfig")
    parser.add_argument("--log", type=Path, default=Path("nvidia-copy.serial"))
    parser.add_argument("--ovmf", type=Path, help="directory with OVMF_CODE_4M.fd and OVMF_VARS_4M.fd")
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    args = parser.parse_args()
    dev = hardware()
    with tempfile.TemporaryDirectory(prefix="aegis-copy-") as directory:
        tmp = Path(directory)
        with (tmp / "mailbox").open("x+b") as f:
            f.truncate(SHARED)
            with mmap.mmap(f.fileno(), SHARED) as box:
                video = dev.iface.alloc(HEAP)
                staging = dev.iface.alloc(HEAP, cpu_access=True, uncached=True)
                exercise(args, tmp, box, dev, video, staging)
                # Only release manually on confirmed completion. If the device
                # fails, leave teardown of any in-flight work to RM on exit.
                dev.iface.free(staging)
                dev.iface.free(video)


if __name__ == "__main__":
    main()
