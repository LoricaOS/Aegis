#!/usr/bin/env python3
"""Bounded T6030 DebugUSB host experiment. Default --check never opens USB.

Wire reference: AsahiLinux/kisd 28608c038bc994a672fb45d3aac38a4008bafbd9
(MIT). This is an independent, deliberately restricted prototype, not kisd.
No /dev/m1n1 changes, address guessing, mode switching, reset or reconnect.
"""
import argparse
import json
import os
from pathlib import Path
import select
import struct
import time
import tty

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = "28608c038bc994a672fb45d3aac38a4008bafbd9"
VID, PID, DEVICE_VERSION = 0x05AC, 0x1881, 0x0400
BASE, CHANNEL = 0x364000000, 0
HEADER = struct.Struct("<H6BI")
MAX_PACKET = 16384
MAX_QUEUE = 16384


class SessionExpired(TimeoutError):
    pass


def header(sequence, portal, command, offset, size):
    return HEADER.pack(sequence, 0xA0, portal, command,
                       offset & 255, offset >> 8, 0, size)


def portal_enable():
    return header(0xFF02, 1, 1, 0x0416, 4) + struct.pack("<I", 0x30000)


def receive_enable():
    # Reference subscribes all eight channels. Only CHANNEL is delivered.
    return header(0x1300, 0x13, 1, 0x0403, 4) + struct.pack("<I", 255)


def fifo_address(offset):
    # Host portal address, NOT the CPU-visible target UART base.
    return BASE + 0x130000 + (CHANNEL << 16) + offset


def capacity_request():
    return header(0x1155, 0x11, 2, 0, 12) + struct.pack("<QI", fifo_address(0x4014), 4)


def transmit_request(data):
    if not 1 <= len(data) <= 480 or (len(data) > 4 and len(data) % 4):
        raise ValueError("invalid bounded FIFO transfer")
    offset = {1: 0x4004, 2: 0x4008, 3: 0x400C}.get(len(data), 0x4010)
    padded = (len(data) + 3) & ~3
    return (header(0x1160, 0x11, 3, 0, 12 + padded) +
            struct.pack("<QI", fifo_address(offset), padded) +
            data + bytes(padded - len(data)))


def packet_header(packet):
    if not HEADER.size <= len(packet) <= MAX_PACKET:
        raise ValueError("short or oversized KIS packet")
    return HEADER.unpack_from(packet)


def decode_receive(packet):
    fields = packet_header(packet)
    if fields[2] != 0x13:
        return None, b""
    channel = fields[4] >> 4
    if channel > 7:
        raise ValueError("PPM channel outside the admitted eight-channel receive setup")
    if len(packet) < HEADER.size + 8:
        raise ValueError("short PPM envelope")
    words, = struct.unpack_from("<I", packet, HEADER.size)
    if words > (MAX_PACKET - HEADER.size - 8) // 4:
        raise ValueError("oversized PPM word count")
    end = HEADER.size + 4 + words * 4
    # Upstream consumes a byte count after the words, and ignores trailing
    # status. Admit no more than one opaque status word; never interpret it
    # as console data. Header args_len semantics are not established here.
    if len(packet) not in (end + 4, end + 8):
        raise ValueError("PPM word span/trailer mismatch")
    count, = struct.unpack_from("<I", packet, end)
    if count > words * 4 or words * 4 - count > 3:
        raise ValueError("PPM byte count/padding mismatch")
    return channel, packet[HEADER.size + 4:HEADER.size + 4 + count]


def receive_payload(packet):
    # The interactive host bridge remains pinned to CHANNEL; only the
    # receive-only carrier diagnostic inspects marker pairs on other channels.
    channel, payload = decode_receive(packet)
    return payload if channel == CHANNEL else b""


def capacity_reply(packet):
    fields = packet_header(packet)
    if fields[2] != 0x11 or len(packet) != HEADER.size + 12:
        raise ValueError("unexpected capacity response")
    free, valid, _status = struct.unpack_from("<3I", packet, HEADER.size)
    if not valid or free > 65536:
        raise ValueError("invalid or implausible FIFO capacity")
    return free


class Budget:
    def __init__(self, seconds, tx_limit, rx_limit, clock=time.monotonic):
        if not 1 <= seconds <= 60 or not 0 <= tx_limit <= 4096 or not 1 <= rx_limit <= 65536:
            raise ValueError("session limits outside prototype bounds")
        self.clock = clock
        self.deadline = clock() + seconds
        self.tx_limit, self.rx_limit = tx_limit, rx_limit
        self.tx = self.rx = 0

    def timeout(self, maximum=250):
        remaining = self.deadline - self.clock()
        if remaining <= 0:
            raise SessionExpired("session deadline reached")
        return max(1, min(maximum, int(remaining * 1000)))

    def account_rx(self, count):
        if count < 0 or count > self.rx_limit - self.rx:
            raise ValueError("USB receive byte budget exceeded")
        self.rx += count  # includes discarded/control packet bytes

    def account_tx(self, count):
        if count < 0 or count > self.tx_limit - self.tx:
            raise ValueError("typed-input byte budget exceeded")
        self.tx += count


class Usb:
    """Lazy optional PyUSB adapter; no import or enumeration during --check."""
    def __init__(self, bus, address, budget, ports=None):
        import usb.core
        import usb.util
        self.core, self.util, self.budget = usb.core, usb.util, budget
        self.device = None
        self.claimed = False
        matches = [d for d in usb.core.find(find_all=True, idVendor=VID, idProduct=PID)
                   if d.bus == bus and d.address == address]
        if len(matches) != 1:
            raise ValueError("selected DebugUSB bus/address is absent or ambiguous; no retry")
        device = matches[0]
        self.device = device
        try:
            device.default_timeout = budget.timeout()
            if ports is not None and tuple(device.port_numbers or ()) != tuple(ports):
                raise ValueError("selected DebugUSB device moved from admitted physical topology")
            if device.bcdDevice != DEVICE_VERSION:
                raise ValueError("selected device is not the admitted DebugUSB protocol version")
            # USB descriptors do not prove T6030 identity. The operator must have
            # established it separately through the pinned loader identity check.
            config = device[0]
            interface = config[(0, 0)]
            endpoints = {ep.bEndpointAddress for ep in interface if ep.bmAttributes & 3 == 2}
            if config.bConfigurationValue != 1 or not {1, 0x81, 3, 0x83, 0x84} <= endpoints:
                raise ValueError("unexpected DebugUSB configuration/endpoints")
            if device.is_kernel_driver_active(0):
                raise ValueError("interface has a kernel owner; refusing to detach it")
            self.budget.timeout()
            device.set_configuration(1)
            usb.util.claim_interface(device, 0)
            self.claimed = True
        except BaseException:
            self.close()
            raise

    def request(self, endpoint, packet):
        self.write(endpoint, packet)
        reply = self.read(endpoint | 0x80, 250)
        if reply is None:
            raise TimeoutError("KIS request timed out; no retry")
        if packet_header(reply)[:4] != packet_header(packet)[:4]:
            raise ValueError("uncorrelated KIS reply; no retry")
        return reply

    def write(self, endpoint, packet):
        if self.device.write(endpoint, packet, timeout=self.budget.timeout()) != len(packet):
            raise ValueError("short USB write; no retry")

    def read(self, endpoint, maximum=10):
        try:
            packet = bytes(self.device.read(endpoint, MAX_PACKET,
                                            timeout=self.budget.timeout(maximum)))
        except self.core.USBTimeoutError:
            self.budget.timeout()
            return None
        self.budget.account_rx(len(packet))
        return packet

    def close(self):
        if self.device is not None:
            try:
                if self.claimed:
                    self.util.release_interface(self.device, 0)
            finally:
                self.util.dispose_resources(self.device)
                self.device = None
                self.claimed = False


def bridge(usb, master, budget):
    """Bounded queues; backpressure never silently drops console bytes."""
    output = bytearray()
    incoming = bytearray()
    capacity = 0
    while True:
        budget.timeout()
        readable, writable, _ = select.select(
            [master] if len(incoming) < MAX_QUEUE else [],
            [master] if output else [], [], 0)
        if writable:
            try:
                count = os.write(master, output)
                del output[:count]
            except BlockingIOError:
                pass
        if readable:
            data = os.read(master, min(512, MAX_QUEUE - len(incoming)))
            if not data:
                return "pty-closed"
            # Zero TX limit is receive-only, not a promise of hardware-read-only
            # operation: enabling KIS portals itself sends configuration writes.
            budget.account_tx(len(data))
            incoming.extend(data)
        if incoming:
            if not capacity:
                capacity = capacity_reply(usb.request(3, capacity_request()))
            if capacity:
                count = min(len(incoming), capacity, 480)
                if count > 4:
                    count &= ~3
                usb.request(3, transmit_request(incoming[:count]))
                del incoming[:count]
                capacity -= count
        packet = usb.read(0x84)
        if packet is not None:
            payload = receive_payload(packet)
            if len(payload) > MAX_QUEUE - len(output):
                raise ValueError("private PTY output backpressure limit exceeded")
            output.extend(payload)


def offline_check():
    assert len(portal_enable()) == len(receive_enable()) == 16
    assert len(capacity_request()) == 24
    for count in (1, 2, 3, 4, 8, 480):
        data = bytes([0x41]) * count
        packet = transmit_request(data)
        assert len(packet) <= 504
        assert packet[24:24+count] == data
    print("Offline DebugUSB framing checks passed; no USB import, enumeration or target requests.")


def run(args):
    if not args.connect:
        offline_check()
        return
    if not args.acknowledge_t6030 or not args.acknowledge_portal_writes:
        raise ValueError("--connect requires prior T6030 identity and portal-write acknowledgements")
    if not args.bus or not args.address or args.session_dir is None:
        raise ValueError("--connect requires explicit bus, address and new workspace session directory")
    if not 1 <= args.bus <= 255 or not 1 <= args.address <= 127:
        raise ValueError("invalid USB bus/address")
    directory = args.session_dir.resolve()
    if not directory.is_relative_to(ROOT / "build"):
        raise ValueError("session directory must be inside this worktree's build directory")
    budget = Budget(args.seconds, args.tx_limit, args.rx_limit)
    # Fail before allocating a PTY or touching USB if optional dependency absent.
    try:
        import usb.core  # noqa: F401
    except ImportError as error:
        raise ValueError("PyUSB is absent; use a workspace-only venv, not the proxy venv") from error
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    master = slave = None
    usb = None
    outcome = "failed"
    try:
        master, slave = os.openpty()
        tty.setraw(slave)
        os.set_blocking(master, False)
        manifest = {
            "schema": "aegis.debugusb-host1", "reference": REFERENCE,
            "bus": args.bus, "address": args.address, "vid": hex(VID), "pid": hex(PID),
            "device_version": hex(DEVICE_VERSION), "operator_asserted_soc": "t6030",
            "host_portal_base": hex(BASE), "host_channel": CHANNEL,
            "pty": os.ttyname(slave), "seconds": args.seconds,
            "tx_limit": args.tx_limit, "rx_limit": args.rx_limit,
            "capture": "none", "automatic_reconnect": False,
        }
        (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        usb = Usb(args.bus, args.address, budget)
        usb.request(1, portal_enable())
        usb.request(3, receive_enable())
        print(f"CONNECTED finite DebugUSB experiment; private PTY: {os.ttyname(slave)}", flush=True)
        print("No shared tty alias, mode switch, reset, arbitrary-address interface or transcript capture.", flush=True)
        outcome = bridge(usb, master, budget)
    except SessionExpired:
        outcome = "deadline"
    except KeyboardInterrupt:
        outcome = "interrupted"
    finally:
        try:
            if usb is not None:
                usb.close()
        finally:
            for fd in (master, slave):
                if fd is not None:
                    os.close(fd)
            (directory / "result.json").write_text(json.dumps({
                "outcome": outcome, "usb_rx_bytes": budget.rx, "typed_tx_bytes": budget.tx,
                "note": "transport outcome only; not an Aegis correctness result",
            }, indent=2) + "\n")
    print(f"Stopped: {outcome}; no reconnect or reset.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="offline only (default)")
    mode.add_argument("--connect", action="store_true", help="explicit finite USB experiment")
    parser.add_argument("--bus", type=int)
    parser.add_argument("--address", type=int)
    parser.add_argument("--acknowledge-t6030", action="store_true")
    parser.add_argument("--acknowledge-portal-writes", action="store_true")
    parser.add_argument("--session-dir", type=Path)
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--tx-limit", type=int, default=0)
    parser.add_argument("--rx-limit", type=int, default=65536)
    args = parser.parse_args()
    try:
        run(args)
    except Exception as error:
        parser.exit(1, f"DebugUSB experiment refused/stopped: {error}\n")


if __name__ == "__main__":
    main()
