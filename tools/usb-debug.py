#!/usr/bin/env python3
"""Collect Aegis dev-boot logs from up to four machines. Run before powering on.

By default watch xHCI debug devices using libusb-1.0. Requires a SuperSpeed
data path and compatible target hardware. With --serial use only the named
115200 8N1 ports (FTDI null modem or QEMU PTY). Ctrl-C stops all captures.
"""
import argparse
import ctypes as c
from ctypes.util import find_library
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import select
import struct
import sys
import termios
import threading
import tty


# https://pid.codes/1209/0001/ is a shared test ID. Private testing only.
# Never ship hardware with this ID. Always match the product string too.
TEST_ID = (0x1209, 0x0001)
PRODUCT = b"Aegis USB Debug"
READY = b"AEGIS-USB-DEBUG 1 READY\n"
START = b"AEGIS-USB-DEBUG 1 START\n"
CONNECTED = b"AEGIS-USB-DEBUG 1 CONNECTED\n"
MAX_MACHINES = 4
output_lock = threading.Lock()


def status(name, message):
    with output_lock:
        print(f"[{name}] {message}", file=sys.stderr, flush=True)


def capture(name, port, out, stop):
    """Keep a serial connection open over reboots, with a new log per greeting."""
    log = None
    pending = b""
    started = False
    boundary = True
    display = b""

    def record(data, final=False):
        nonlocal display
        if log is None:
            return
        log.write(data)  # Keep exact bytes, even for an interrupted final line.
        display += data
        while display:
            end = display.find(b"\n") + 1
            if not end and not final and len(display) < 4096:
                break
            end = end or len(display)
            line, display = display[:end], display[end:]
            text = line.rstrip(b"\r\n").decode("utf-8", "replace")
            with output_lock:
                print(f"[{name}] {text}", flush=True)

    try:
        while not stop.is_set():
            pending += port.read()
            while pending:
                line, nl, rest = pending.partition(b"\n")
                if boundary and not nl and (READY.startswith(line) or (started and CONNECTED.startswith(line))):
                    break  # A protocol line can span any number of transfers.
                pending = rest
                if boundary and line + nl == READY:
                    record(b"", final=True)
                    if log is not None:
                        log.close()
                        log = None
                    port.start()
                    started = True
                elif boundary and started and line + nl == CONNECTED:
                    started = False
                    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
                    path = out / f"{name}-{stamp}.log"
                    log = path.open("xb", buffering=0)
                    status(name, f"connected, recording {path}")
                else:
                    record(line + nl)
                boundary = bool(nl)
    finally:
        if log is not None:
            record(pending, final=True)
            log.close()


class Serial:
    def __init__(self, path):
        self.fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        self.saved = None
        try:
            self.saved = termios.tcgetattr(self.fd)
            tty.setraw(self.fd, termios.TCSANOW)
            attrs = termios.tcgetattr(self.fd)
            attrs[2] &= ~(termios.CSTOPB | getattr(termios, "CRTSCTS", 0))
            attrs[2] |= termios.CLOCAL | termios.CREAD
            attrs[4] = attrs[5] = termios.B115200
            termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        except BaseException:
            self.close()
            raise

    def read(self):
        if not select.select([self.fd], [], [], .1)[0]:
            return b""
        data = os.read(self.fd, 4096)
        if not data:
            raise OSError("serial disconnected")
        return data

    def start(self):
        if os.write(self.fd, START) != len(START):
            raise OSError("short serial write")

    def close(self):
        try:
            if self.saved is not None:
                termios.tcsetattr(self.fd, termios.TCSANOW, self.saved)
        except termios.error:
            pass  # Device already unplugged.
        os.close(self.fd)


# Layouts match libusb-1.0/libusb.h. libusb supplies host-endian descriptors.
class Endpoint(c.Structure):
    _fields_ = [("header", c.c_uint8 * 2), ("address", c.c_uint8), ("attrs", c.c_uint8),
                ("size", c.c_uint16), ("intervals", c.c_uint8 * 3),
                ("extra", c.c_void_p), ("extra_length", c.c_int)]


class Setting(c.Structure):
    _fields_ = [("header", c.c_uint8 * 2), ("number", c.c_uint8), ("alt", c.c_uint8),
                ("count", c.c_uint8), ("details", c.c_uint8 * 4),
                ("endpoints", c.POINTER(Endpoint)), ("extra", c.c_void_p), ("extra_length", c.c_int)]


class Interface(c.Structure):
    _fields_ = [("settings", c.POINTER(Setting)), ("count", c.c_int)]


class Config(c.Structure):
    _fields_ = [("header", c.c_uint8 * 4), ("count", c.c_uint8), ("details", c.c_uint8 * 4),
                ("interfaces", c.POINTER(Interface))]


def endpoints(config):
    for interface in config.interfaces[:config.count]:
        for setting in interface.settings[:interface.count]:
            if setting.alt:
                continue
            bulk = [ep.address for ep in setting.endpoints[:setting.count] if ep.attrs & 3 == 2]
            incoming = [ep for ep in bulk if ep & 0x80]
            outgoing = [ep for ep in bulk if not ep & 0x80]
            if len(incoming) == len(outgoing) == 1:
                return setting.number, incoming[0], outgoing[0]
    raise OSError("missing bulk IN/OUT pair")


def load_usb():
    library = find_library("usb-1.0")
    if not library:
        library = next((p for p in ("/opt/homebrew/lib/libusb-1.0.dylib",
                                     "/usr/local/lib/libusb-1.0.dylib") if os.path.exists(p)), None)
    if not library:
        raise OSError("Install libusb-1.0 (brew install libusb on macOS), or use --serial.")
    usb = c.CDLL(library)
    ptr, byte, count = c.c_void_p, c.c_uint8, c.c_int
    for name, result, *args in (
        ("init", count, ptr), ("exit", None, ptr),
        ("get_device_list", c.c_ssize_t, ptr, ptr), ("free_device_list", None, ptr, count),
        ("get_device_descriptor", count, ptr, ptr), ("get_bus_number", byte, ptr),
        ("get_port_numbers", count, ptr, ptr, count), ("open", count, ptr, ptr),
        ("get_string_descriptor_ascii", count, ptr, byte, ptr, count),
        ("get_active_config_descriptor", count, ptr, ptr), ("free_config_descriptor", None, ptr),
        ("claim_interface", count, ptr, count), ("release_interface", count, ptr, count),
        ("bulk_transfer", count, ptr, byte, ptr, count, ptr, c.c_uint),
        ("close", None, ptr), ("error_name", c.c_char_p, count),
    ):
        fn = getattr(usb, "libusb_" + name)
        fn.restype, fn.argtypes = result, args
        setattr(usb, name, fn)
    return usb


def checked(usb, code):
    if code < 0:
        raise OSError(usb.error_name(code).decode())
    return code


class DbC:
    def __init__(self, usb, dev, product):
        self.usb = usb
        self.handle = c.c_void_p()
        checked(usb, usb.open(dev, c.byref(self.handle)))
        try:
            text = c.create_string_buffer(256)
            length = checked(usb, usb.get_string_descriptor_ascii(self.handle, product, text, len(text)))
            if text.raw[:length] != PRODUCT:
                raise OSError("shared test ID belongs to another product, skipping")
            config = c.POINTER(Config)()
            checked(usb, usb.get_active_config_descriptor(dev, c.byref(config)))
            try:
                self.interface, self.rx, self.tx = endpoints(config.contents)
            finally:
                usb.free_config_descriptor(config)
            checked(usb, usb.claim_interface(self.handle, self.interface))
        except BaseException:
            usb.close(self.handle)
            raise

    def read(self):
        data = c.create_string_buffer(1024)
        n = c.c_int()
        rc = self.usb.bulk_transfer(self.handle, self.rx, data, len(data), c.byref(n), 100)
        if rc != -7:  # LIBUSB_ERROR_TIMEOUT can still return data.
            checked(self.usb, rc)
        return data.raw[:n.value]

    def start(self):
        n = c.c_int()
        checked(self.usb, self.usb.bulk_transfer(self.handle, self.tx, START, len(START), c.byref(n), 500))
        if n.value != len(START):
            raise OSError("short USB write")

    def close(self):
        self.usb.release_interface(self.handle, self.interface)
        self.usb.close(self.handle)


def discover(usb, ctx, attach):
    devices = c.POINTER(c.c_void_p)()
    count = checked(usb, usb.get_device_list(ctx, c.byref(devices)))
    try:
        for dev in devices[:count]:
            descriptor = c.create_string_buffer(18)
            if usb.get_device_descriptor(dev, descriptor) != 0:
                continue
            if struct.unpack_from("=HH", descriptor, 8) != TEST_ID or not descriptor.raw[15]:
                continue
            ports = (c.c_uint8 * 8)()
            n = usb.get_port_numbers(dev, ports, len(ports))
            if n < 1:
                continue
            path = ".".join(map(str, ports[:n]))
            name = f"usb-{usb.get_bus_number(dev)}-{path}"
            # Open synchronously while the list owns a device reference.
            attach(name, lambda: DbC(usb, dev, descriptor.raw[15]))
    finally:
        usb.free_device_list(devices, 1)


def watch(out, serial):
    out.mkdir(parents=True, exist_ok=True)
    stop = threading.Event()
    active = {}
    errors = {}
    ctx = c.c_void_p()
    usb = None if serial else load_usb()
    if usb:
        checked(usb, usb.init(c.byref(ctx)))

    def worker(name, port):
        try:
            capture(name, port, out, stop)
        except OSError as exc:
            status(name, f"{exc}, waiting for reconnect")
        finally:
            port.close()

    def attach(name, open_port):
        if name in active or len(active) >= MAX_MACHINES:
            return
        try:
            port = open_port()
        except (OSError, termios.error) as exc:
            if errors.get(name) != str(exc):
                status(name, f"{exc}, retrying")
                errors[name] = str(exc)
            return
        errors.pop(name, None)
        status(name, "listening for Aegis")
        task = threading.Thread(target=worker, args=(name, port))
        active[name] = task
        task.start()

    try:
        status("host", f"watching {'serial ports' if serial else 'USB debug ports'}, logs in {out}")
        while True:
            active = {name: task for name, task in active.items() if task.is_alive()}
            if serial:
                for name, path in serial.items():
                    attach(name, lambda: Serial(path))
            else:
                discover(usb, ctx, attach)
            stop.wait(.25)
    finally:
        stop.set()
        for task in active.values():
            task.join()
        if usb:
            usb.exit(ctx)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", action="append", default=[], metavar="NAME=PORT",
                        help="use a dedicated serial port, e.g. x13=/dev/ttyUSB0 (repeatable)")
    parser.add_argument("--out", type=Path, default=Path("build/usb-logs"), help="log directory")
    args = parser.parse_args()
    serial = {}
    for item in args.serial:
        name, _, path = item.partition("=")
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", name) or not path:
            parser.error("use --serial NAME=PORT with a short alphanumeric name")
        if name in serial or path in serial.values() or len(serial) >= MAX_MACHINES:
            parser.error("specify up to four distinct names and serial ports")
        serial[name] = path
    try:
        watch(args.out, serial)
    except KeyboardInterrupt:
        return
    except OSError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
