#!/usr/bin/env python3
"""Offline wire/refusal tests and real private-PTY replay. Never enumerate USB."""
import importlib.util
import contextlib
import io
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import types
import tty
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/apple-debugusb-host.py"
spec = importlib.util.spec_from_file_location("debugusb_host", TOOL)
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)


def ppm(data, channel=0, status=True):
    padded = (len(data) + 3) & ~3
    return (host.header(0x1300, 0x13, 1, channel << 4, 0) +
            struct.pack("<I", padded // 4) + data + bytes(padded - len(data)) +
            struct.pack("<I", len(data)) + (struct.pack("<I", 4) if status else b""))


def free_reply(count=32, valid=4):
    return host.header(0x1155, 0x11, 2, 0, 12) + struct.pack("<3I", count, valid, 4)


class Framing(unittest.TestCase):
    def test_reference_requests(self):
        self.assertEqual(host.portal_enable().hex(), "02ffa001011604000400000000000300")
        self.assertEqual(host.receive_enable().hex(), "0013a0130103040004000000ff000000")
        self.assertEqual(host.capacity_request().hex(),
                         "5511a011020000000c000000144013640300000004000000")

    def test_fixed_fifo_and_transfer_sizes(self):
        for count, offset in ((1, 0x4004), (2, 0x4008), (3, 0x400c), (4, 0x4010),
                              (8, 0x4010), (480, 0x4010)):
            with self.subTest(count=count):
                data = b"x" * count
                packet = host.transmit_request(data)
                address, size = struct.unpack_from("<QI", packet, 12)
                self.assertEqual(address, 0x364130000 + offset)
                self.assertEqual(size, (count + 3) & ~3)
                self.assertEqual(packet[24:24+count], data)
                self.assertEqual(packet[24+count:], bytes(size-count))
                self.assertLessEqual(len(packet), 504)
        for count in (0, 5, 479, 481, 4096):
            with self.assertRaises(ValueError):
                host.transmit_request(b"x" * count)

    def test_rx_padding_and_optional_status(self):
        for count in range(33):
            for status in (False, True):
                data = bytes(range(count))
                self.assertEqual(host.receive_payload(ppm(data, status=status)), data)

    def test_rx_truncated_or_excess_envelope(self):
        packet = ppm(b"hello")
        for size in range(len(packet)):
            if size == len(packet) - 4:  # optional status absent
                continue
            with self.subTest(size=size), self.assertRaises(ValueError):
                host.receive_payload(packet[:size])
        for extra in (b"x", bytes(8)):
            with self.assertRaises(ValueError):
                host.receive_payload(packet + extra)

    def test_malicious_counts_do_not_allocate(self):
        packet = bytearray(ppm(b"hello"))
        for words in (4096, 0xffffffff):
            struct.pack_into("<I", packet, 12, words)
            with self.assertRaises(ValueError):
                host.receive_payload(packet)
        for count in (0, 4, 9, 0xffffffff):
            packet = bytearray(ppm(b"hello"))
            struct.pack_into("<I", packet, 24, count)
            with self.assertRaises(ValueError):
                host.receive_payload(packet)
        with self.assertRaises(ValueError):
            host.receive_payload(bytes(host.MAX_PACKET + 1))

    def test_unselected_channels_and_control_notices_never_escape(self):
        self.assertEqual(host.receive_payload(ppm(b"private-other-channel", channel=1)), b"")
        self.assertEqual(host.receive_payload(host.portal_enable()), b"")
        self.assertEqual(host.decode_receive(ppm(b"public",channel=7)),(7,b"public"))
        self.assertEqual(host.receive_payload(ppm(b"public",channel=7)),b"")
        with self.assertRaises(ValueError):
            host.decode_receive(ppm(b"x",channel=8))
        with self.assertRaises(ValueError):
            host.receive_payload(ppm(b"x",channel=1)[:-1])

    def test_capacity_refusals(self):
        self.assertEqual(host.capacity_reply(free_reply()), 32)
        self.assertEqual(host.capacity_reply(free_reply(0)), 0)
        for packet in (free_reply(valid=0), free_reply(65537),
                       free_reply()[:-1], free_reply()+bytes(4), ppm(b"x")):
            with self.assertRaises(ValueError):
                host.capacity_reply(packet)


class Limits(unittest.TestCase):
    def test_budget_deadline_and_counters(self):
        clock = [0.0]
        budget = host.Budget(1, 4, 8, lambda: clock[0])
        self.assertEqual(budget.timeout(), 250)
        budget.account_tx(4)
        budget.account_rx(8)
        for operation in (budget.account_tx, budget.account_rx):
            with self.assertRaises(ValueError):
                operation(1)
            with self.assertRaises(ValueError):
                operation(-1)
        self.assertEqual((budget.tx, budget.rx), (4, 8))
        clock[0] = 1
        with self.assertRaises(host.SessionExpired):
            budget.timeout()

    def test_receive_only_and_invalid_limits(self):
        with self.assertRaises(ValueError):
            host.Budget(1, 0, 8).account_tx(1)
        for values in ((0,0,1), (61,0,1), (1,-1,1), (1,4097,1), (1,0,0), (1,0,65537)):
            with self.assertRaises(ValueError):
                host.Budget(*values)

    def test_offline_cli_cannot_import_usb(self):
        code = r'''
import importlib.abc, runpy, sys
class NoUsb(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "usb" or fullname.startswith("usb."):
            raise AssertionError("offline path attempted USB import")
sys.meta_path.insert(0, NoUsb())
tool=sys.argv[1]; sys.argv=[tool, "--check"]
runpy.run_path(tool,run_name="__main__")
'''
        subprocess.run([sys.executable, "-B", "-c", code, str(TOOL)], check=True, timeout=5)

    def test_connect_requires_acknowledgements_before_usb_import(self):
        completed = subprocess.run([sys.executable, "-B", str(TOOL), "--connect"],
                                   capture_output=True, timeout=5)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn(b"acknowledgements", completed.stderr)


class FakeDevice:
    bus, address, bcdDevice = 1, 2, host.DEVICE_VERSION

    def __init__(self):
        self.events = []
        self.replies = []
        self.owner = False
        endpoints = [types.SimpleNamespace(bEndpointAddress=n, bmAttributes=2)
                     for n in (1,0x81,3,0x83,0x84)]
        class Config:
            bConfigurationValue = 1
            def __getitem__(self, key):
                assert key == (0,0)
                return endpoints
        self.config = Config()

    def __getitem__(self, index):
        assert index == 0
        return self.config

    def is_kernel_driver_active(self, interface):
        return self.owner

    def set_configuration(self, value):
        self.events.append(("configure", value))

    def write(self, endpoint, packet, timeout):
        self.events.append(("write", endpoint, bytes(packet), timeout))
        return len(packet)

    def read(self, endpoint, size, timeout):
        self.events.append(("read", endpoint, size, timeout))
        return self.replies.pop(0)


class Adapter(unittest.TestCase):
    def setUp(self):
        self.device = FakeDevice()
        class UsbTimeout(Exception):
            pass
        self.core = types.ModuleType("usb.core")
        self.core.USBTimeoutError = UsbTimeout
        def find(**kwargs):
            self.assertEqual(kwargs, {"find_all":True, "idVendor":host.VID, "idProduct":host.PID})
            return [self.device]
        self.core.find = find
        self.util = types.ModuleType("usb.util")
        self.util.claim_interface = lambda device, n: device.events.append(("claim", n))
        self.util.release_interface = lambda device, n: device.events.append(("release", n))
        self.util.dispose_resources = lambda device: device.events.append(("dispose",))
        package = types.ModuleType("usb")
        package.core, package.util = self.core, self.util
        self.modules = patch.dict(sys.modules, {"usb":package, "usb.core":self.core, "usb.util":self.util})
        self.modules.start()
        self.addCleanup(self.modules.stop)
        self.budget = host.Budget(1, 4, 65536)

    def test_selected_device_and_cleanup(self):
        usb = host.Usb(1, 2, self.budget)
        self.device.replies = [host.portal_enable()]
        self.assertEqual(usb.request(1,host.portal_enable()), host.portal_enable())
        usb.close()
        self.assertEqual(self.device.events[0:2], [("configure",1),("claim",0)])
        self.assertEqual(self.device.events[-2:], [("release",0),("dispose",)])
        self.assertIsNone(usb.device)

    def test_wrong_address_version_owner_or_endpoints_never_configure(self):
        for kind in ("address", "version", "owner", "endpoints"):
            self.device = FakeDevice()
            if kind == "version": self.device.bcdDevice = 0x300
            if kind == "owner": self.device.owner = True
            if kind == "endpoints": self.device.config.bConfigurationValue = 2
            with self.assertRaises(ValueError):
                host.Usb(1, 3 if kind == "address" else 2, self.budget)
            self.assertEqual(self.device.events, [] if kind=="address" else [("dispose",)])

    def test_uncorrelated_or_short_reply_no_retry(self):
        for reply in (host.receive_enable(), b"x"):
            self.device.events = []
            usb = host.Usb(1,2,self.budget)
            self.device.replies = [reply]
            with self.assertRaises(ValueError):
                usb.request(1,host.portal_enable())
            self.assertEqual(sum(e[0]=="write" for e in self.device.events),1)
            usb.close()

    def test_reacquisition_checks_physical_ports_before_configuration(self):
        self.device.port_numbers=(2,3)
        with self.assertRaisesRegex(ValueError,"physical topology"):
            host.Usb(1,2,self.budget,ports=(2,4))
        self.assertEqual(self.device.events,[("dispose",)])

    def test_request_timeout_and_short_write_are_failures(self):
        usb = host.Usb(1,2,self.budget)
        with patch.object(usb,"read",return_value=None):
            with self.assertRaises(TimeoutError) as error:
                usb.request(1,host.portal_enable())
            self.assertNotIsInstance(error.exception,host.SessionExpired)
        with patch.object(self.device,"write",return_value=1):
            with self.assertRaisesRegex(ValueError,"short USB write"):
                usb.request(1,host.portal_enable())
        usb.close()

    def test_run_private_pty_manifest_and_resource_cleanup(self):
        with tempfile.TemporaryDirectory(prefix="debugusb-host-",dir=ROOT/"build") as parent:
            directory=Path(parent)/"session"
            args=types.SimpleNamespace(
                connect=True, acknowledge_t6030=True, acknowledge_portal_writes=True,
                bus=1,address=2,session_dir=directory,seconds=1,tx_limit=0,rx_limit=65536)
            self.device.replies=[host.portal_enable(),host.receive_enable()]
            output=io.StringIO()
            with patch.object(host,"bridge",side_effect=host.SessionExpired("end")), \
                 patch.object(host.os,"symlink",side_effect=AssertionError("must not alias a tty")), \
                 contextlib.redirect_stdout(output):
                host.run(args)
            self.assertIn("CONNECTED finite",output.getvalue())
            import json
            manifest=json.loads((directory/"manifest.json").read_text())
            result=json.loads((directory/"result.json").read_text())
            self.assertTrue(manifest["pty"].startswith("/dev/pts/"))
            self.assertFalse(Path(manifest["pty"]).exists())
            self.assertEqual(manifest["capture"],"none")
            self.assertFalse(manifest["automatic_reconnect"])
            self.assertEqual(result["outcome"],"deadline")
            self.assertEqual(self.device.events[-2:],[("release",0),("dispose",)])
            self.assertEqual(directory.stat().st_mode & 0o777,0o700)


class PtyReplay(unittest.TestCase):
    def test_real_private_pty_both_directions_and_deadline(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        tty.setraw(slave)
        os.set_blocking(master, False)
        os.set_blocking(slave, False)
        os.write(slave, b"ping")
        clock = [0.0]
        budget = host.Budget(1, 4, 65536, lambda: clock[0])
        requests, received = [], bytearray()
        class Replay:
            def request(self, endpoint, packet):
                requests.append((endpoint, packet))
                if packet == host.capacity_request():
                    return free_reply(4)
                return packet[:12]
            def read(self, endpoint):
                assert endpoint == 0x84
                clock[0] += 0.1
                try:
                    received.extend(os.read(slave,1024))
                except BlockingIOError:
                    pass
                return ppm(b"pong\n") if clock[0] < 0.15 else None
        with self.assertRaises(host.SessionExpired):
            host.bridge(Replay(), master, budget)
        self.assertEqual(received, b"pong\n")
        self.assertEqual(requests, [(3,host.capacity_request()),(3,host.transmit_request(b"ping"))])
        self.assertEqual(budget.tx,4)
        self.assertLess(clock[0],1.2)

    def test_disconnect_is_terminal(self):
        master, slave = os.openpty()
        self.addCleanup(os.close,master)
        self.addCleanup(os.close,slave)
        tty.setraw(slave)
        os.set_blocking(master,False)
        class Disconnected:
            def read(self, endpoint):
                raise OSError("disconnected")
        with self.assertRaisesRegex(OSError,"disconnected"):
            host.bridge(Disconnected(),master,host.Budget(1,0,65536))


if __name__ == "__main__":
    unittest.main()
