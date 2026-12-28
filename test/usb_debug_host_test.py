#!/usr/bin/env python3
"""Drive the host collector with four PTYs and a simulated libusb debug device."""
import ctypes as c
import os
from pathlib import Path
import pty
import runpy
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

TOOL = Path(__file__).resolve().parents[1] / "tools" / "usb-debug.py"
host = runpy.run_path(str(TOOL))
READY = b"AEGIS-USB-DEBUG 1 READY\n"
START = b"AEGIS-USB-DEBUG 1 START\n"
CONNECTED = b"AEGIS-USB-DEBUG 1 CONNECTED\n"


def wait_for(condition):
    until = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < until, "collector did not make progress"
        time.sleep(.01)


def live_serial(out):
    pairs = [pty.openpty() for _ in range(4)]
    originals = [termios.tcgetattr(s) for _, s in pairs]
    cmd = [sys.executable, "-B", str(TOOL), "--out", str(out)]
    for i, (_, slave) in enumerate(pairs):
        link = out / f"port{i}"
        link.symlink_to(os.ttyname(slave))
        cmd.extend(["--serial", f"pc{i}={link}"])
    status = out / "status"
    with status.open("wb") as err:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err)
    try:
        wait_for(lambda: status.read_bytes().count(b"listening for Aegis") == 4)
        for master, slave in pairs:
            assert termios.tcgetattr(slave)[4:6] == [termios.B115200] * 2
            os.write(master, CONNECTED + b"junk\nAEGIS-USB-DEBUG 0 READY\nnot-a-prompt ")
        assert not select.select([m for m, _ in pairs], [], [], .1)[0]
        for master, _ in pairs:
            os.write(master, READY + READY[:10])
        assert not select.select([m for m, _ in pairs], [], [], .1)[0]
        assert not list(out.glob("*.log"))
        for master, _ in pairs:
            os.write(master, READY[10:])
        for master, _ in pairs:
            assert select.select([master], [], [], 2)[0]
            assert os.read(master, 128) == START
            os.write(master, CONNECTED[:8])
        assert not list(out.glob("*.log"))
        bodies = [f"first boot {i}\r\n".encode() + b"\0partial \xff" for i in range(4)]
        for i, (master, _) in enumerate(pairs):
            os.write(master, CONNECTED[8:] + bodies[i])
        wait_for(lambda: sum(p.stat().st_size for p in out.glob("*.log")) >= sum(map(len, bodies)))
        # Reboot on the same serial link. Host sends START again, writes a new log.
        master = pairs[1][0]
        os.write(master, b"\n" + READY)
        bodies[1] += b"\n"
        assert select.select([master], [], [], 2)[0]
        assert os.read(master, 128) == START
        os.write(master, CONNECTED + b"second boot\n")
        wait_for(lambda: b"second boot\n" in [p.read_bytes() for p in out.glob("pc1-*.log")])

        # A physical disconnect replaces the tty. Other collectors keep running.
        link = out / "port3"
        link.unlink()
        old_master, old_slave = pairs[3]
        pairs[3] = pty.openpty()
        os.close(old_master)
        os.close(old_slave)
        master, slave = pairs[3]
        originals[3] = termios.tcgetattr(slave)
        link.symlink_to(os.ttyname(slave))
        wait_for(lambda: status.read_bytes().count(b"[pc3] listening for Aegis") == 2)
        os.write(master, READY)
        assert select.select([master], [], [], 2)[0]
        assert os.read(master, 128) == START
        os.write(master, CONNECTED + b"replugged\n")
        wait_for(lambda: b"replugged\n" in [p.read_bytes() for p in out.glob("pc3-*.log")])
        proc.send_signal(signal.SIGINT)
        stdout, _ = proc.communicate(timeout=5)
        assert proc.returncode == 0, status.read_text()
        assert len(list(out.glob("*.log"))) == 6
        for i, (_, slave) in enumerate(pairs):
            logs = sorted(out.glob(f"pc{i}-*.log"))
            assert logs[0].read_bytes() == bodies[i]
            assert f"[pc{i}] first boot {i}\n".encode() in stdout
            restored = termios.tcgetattr(slave)
            # macOS sets PENDIN itself when canonical mode is restored.
            restored[3] &= ~getattr(termios, "PENDIN", 0)
            assert restored == originals[i]
        assert b"[pc1] second boot\n" in stdout
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        for master, slave in pairs:
            os.close(master)
            os.close(slave)


class FakeUSB:
    """Three devices. Only the third has the shared test ID and the right string."""
    def __init__(self):
        self.claimed, self.closed, self.writes = [], [], []
        self.devices = (c.c_void_p * 3)(1, 2, 3)
        Endpoint, Setting, Interface, Config = (host[n] for n in ("Endpoint", "Setting", "Interface", "Config"))
        interrupt = (Endpoint * 1)(Endpoint(address=0x81, attrs=3))
        bulk = (Endpoint * 2)(Endpoint(address=5, attrs=2), Endpoint(address=0x83, attrs=2))
        a = (Setting * 1)(Setting(number=0, count=1, endpoints=interrupt))
        b = (Setting * 1)(Setting(number=4, count=2, endpoints=bulk))
        self.config = Config(count=2, interfaces=(Interface * 2)(Interface(a, 1), Interface(b, 1)))

    def get_device_list(self, ctx, devices):
        c.cast(devices, c.POINTER(c.POINTER(c.c_void_p)))[0] = self.devices
        return 3

    def free_device_list(self, devices, unref):
        assert unref == 1

    def get_device_descriptor(self, dev, desc):
        struct.pack_into("=HH", desc, 8, 0x1209, 0x1234 if dev == 1 else 1)
        desc[15] = 2
        return 0

    def get_port_numbers(self, dev, ports, size):
        ports[0], ports[1] = 7, dev
        return 2

    def get_bus_number(self, dev):
        return 6

    def open(self, dev, handle):
        c.cast(handle, c.POINTER(c.c_void_p))[0] = dev
        return 0

    def get_string_descriptor_ascii(self, handle, index, buf, size):
        assert index == 2
        buf.value = b"Aegis USB Debug" if handle.value == 3 else b"Aegis USB Debug Other"
        return len(buf.value)

    def get_active_config_descriptor(self, dev, conf):
        c.cast(conf, c.POINTER(c.POINTER(host["Config"])))[0] = c.pointer(self.config)
        return 0

    def free_config_descriptor(self, conf):
        assert conf.contents.count == 2

    def claim_interface(self, handle, interface):
        self.claimed.append((handle.value, interface))
        return 0

    def bulk_transfer(self, handle, ep, data, size, count, timeout):
        assert handle.value == 3 and 0 < timeout <= 500
        if ep == 0x83:
            assert size >= 1024
            data.value = READY
            c.cast(count, c.POINTER(c.c_int))[0] = len(READY)
            return -7  # libusb timeouts preserve any transferred bytes.
        assert ep == 5
        self.writes.append(data[:size])
        c.cast(count, c.POINTER(c.c_int))[0] = size
        return 0

    def release_interface(self, handle, interface):
        self.claimed.remove((handle.value, interface))
        return 0

    def close(self, handle):
        self.closed.append(handle.value)


def usb_test():
    usb = FakeUSB()
    seen = []

    def attach(name, open_port):
        seen.append(name)
        if name == "usb-6-7.2":
            try:
                open_port()
            except OSError:
                return
            raise AssertionError("matched wrong product")
        port = open_port()
        assert usb.claimed == [(3, 4)]
        assert port.read() == READY
        port.start()
        port.close()

    host["discover"](usb, None, attach)
    assert seen == ["usb-6-7.2", "usb-6-7.3"]
    assert usb.closed == [2, 3] and not usb.claimed and usb.writes == [START]


if __name__ == "__main__":
    usb_test()
    with tempfile.TemporaryDirectory() as path:
        live_serial(Path(path))
    print("USB debug host: PASS (four parallel PTYs, fragmented protocol, reboot, raw logs, simulated DbC)")
