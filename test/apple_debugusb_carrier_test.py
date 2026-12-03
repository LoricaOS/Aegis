#!/usr/bin/env python3
"""Offline carrier orchestration, parser and refusal tests. No USB devices."""
import argparse
import ast
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("carrier", ROOT/"tools/apple-debugusb-carrier.py")
carrier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(carrier)
NONCE = "0123456789abcdef"


def debug_device(bus=1, ports=(2,3), version=0x400):
    return types.SimpleNamespace(idVendor=0x05ac,idProduct=0x1881,bus=bus,
                                 port_numbers=ports,address=7,bcdDevice=version)


def ppm(data,channel=0):
    padded=(len(data)+3)&~3
    return (carrier.host.header(0x1300,0x13,1,channel<<4,0)+struct.pack("<I",padded//4)+
            data+bytes(padded-len(data))+struct.pack("<I",len(data)))


class Pure(unittest.TestCase):
    def test_boot_operands_are_fixed_and_nonce_checked(self):
        self.assertEqual(carrier.boot_arguments(NONCE),
                         ["-v","m1n1-debug","aegis-carrier="+NONCE])
        for bad in ("", "0"*15, "0"*17, "g"*16, "0"*15+"\n", "boot=evil"):
            with self.assertRaises(ValueError):
                carrier.boot_arguments(bad)
        command=carrier.launch_command(Path("/venv/python"),Path("/proxy/chainload.py"),
                                       Path("/run/monitor.bin"),NONCE)
        self.assertEqual(command[2:6],["--raw","--vector-only","/run/monitor.bin","--"])
        self.assertNotIn("--no-sepfw",command)
        self.assertNotIn("--call",command)

    def test_topology_is_not_generic_apple_device_selection(self):
        route={"bus":1,"ports":(2,3)}
        right=debug_device()
        self.assertIs(carrier.matching_debug_device([debug_device(bus=2),right],route),right)
        self.assertIsNone(carrier.matching_debug_device([debug_device(ports=(2,4))],route))
        with self.assertRaises(ValueError):
            carrier.matching_debug_device([right,right],route)
        with self.assertRaises(ValueError):
            carrier.matching_debug_device([debug_device(version=0x300)],route)

    def test_marker_requires_current_nonce_then_proxy(self):
        marker=carrier.Marker(NONCE)
        self.assertFalse(marker.feed(b"Running proxy...\naegis-carrier="+NONCE.encode()))
        self.assertFalse(marker.saw_proxy)
        self.assertTrue(marker.feed(b"\r\nRunning proxy..."))
        marker=carrier.Marker(NONCE)
        self.assertFalse(marker.feed(b"aegis-carrier=ffffffffffffffff\nRunning proxy..."))

    def test_marker_handles_splits_and_is_bounded(self):
        marker=carrier.Marker(NONCE)
        data=b"boot args: aegis-carrier="+NONCE.encode()+b"\r\nRunning proxy..."
        for byte in data:
            result=marker.feed(bytes([byte]))
            self.assertLessEqual(len(marker.buffer),128)
        self.assertTrue(result)
        with self.assertRaises(ValueError):
            marker.feed(bytes(16385))

    def test_workspace_path_refusals(self):
        for path in (ROOT, ROOT/"build", Path("/dev/m1n1")):
            with self.assertRaises(ValueError):
                carrier.workspace_directory(path)

    def test_arm_cli_requires_consent_before_preparing_or_contacting(self):
        directory=ROOT/"build"/"must-not-create-carrier-consent-test"
        completed=subprocess.run([
            sys.executable,"-B",str(ROOT/"tools/apple-debugusb-carrier.py"),"--arm",
            "--linux","/nonexistent-monitor-fixture","--proxy-python",sys.executable,
            "--monitor","/nonexistent-lorica-monitor-fixture",
            "--run-dir",str(directory),
        ],capture_output=True,timeout=5)
        self.assertNotEqual(completed.returncode,0)
        self.assertIn(b"mode-switch acknowledgement",completed.stderr)
        self.assertFalse(directory.exists())

    def test_cdc_sysfs_ancestor_admission(self):
        with tempfile.TemporaryDirectory(dir=ROOT/"build",prefix="carrier-route-") as tmp:
            tmp=Path(tmp)
            tty=tmp/"ttyACM8"
            tty.touch()
            alias=tmp/"m1n1"
            alias.symlink_to(tty)
            usb=tmp/"usb-device"
            interface=usb/"interface"
            interface.mkdir(parents=True)
            for name,value in {"idVendor":"1209","idProduct":"316d",
                               "busnum":"1","devnum":"5","devpath":"2.3"}.items():
                (usb/name).write_text(value)
            sys_class=tmp/"class"
            (sys_class/"ttyACM8").mkdir(parents=True)
            (sys_class/"ttyACM8/device").symlink_to(interface,target_is_directory=True)
            self.assertEqual(carrier.cdc_route(alias,sys_class),
                             {"bus":1,"ports":(2,3),"cdc_address":5})
            (usb/"idProduct").write_text("1881")
            with self.assertRaises(ValueError):
                carrier.cdc_route(alias,sys_class)


class Prepared(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=ROOT/"build",prefix="carrier-unit-")
        self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)
        self.linux=self.base/"linux"
        monitor=self.base/"lorica-monitor"
        self.monitor=monitor
        proxy=self.linux/".build/aurora/m1n1"
        (monitor/"build").mkdir(parents=True)
        (proxy/"proxyclient/tools").mkdir(parents=True)
        self.image=monitor/"build/m1n1.bin"
        self.image.write_bytes(b"public fixed monitor fixture")
        self.elf=monitor/"build/m1n1-raw.elf"
        self.elf.write_bytes(b"public fixed ELF fixture")
        self.chainloader=proxy/"proxyclient/tools/chainload.py"
        self.chainloader.write_bytes(b"public fixed script fixture")
        self.args=types.SimpleNamespace(linux=self.linux,monitor=monitor,proxy_python=Path(sys.executable),
                                       run_dir=self.base/"run",wait=1,receive_seconds=1)
        self.pins=patch.multiple(carrier,MONITOR_SHA=carrier.digest(self.image),
                                MONITOR_ELF_SHA=carrier.digest(self.elf),
                                CHAINLOAD_SHA=carrier.digest(self.chainloader))
        self.pins.start()
        self.addCleanup(self.pins.stop)

    def prepare(self):
        def revision(command, **kwargs):
            return (carrier.MONITOR_REVISION if Path(command[3])==self.monitor else
                    carrier.PROXY_REVISION)+"\n"
        with patch.object(carrier.subprocess,"check_output",side_effect=revision), \
             patch.object(carrier.subprocess,"run",return_value=None):
            return carrier.prepare(self.args)

    def test_preparation_snapshots_only_monitor_and_no_storage_boot(self):
        prepared=self.prepare()
        self.assertEqual(prepared[1].read_bytes(),self.image.read_bytes()+bytes(64))
        manifest=json.loads((self.args.run_dir/"manifest.json").read_text())
        self.assertEqual(manifest["handoff_limit"],1)
        self.assertEqual(manifest["typed_input_limit"],0)
        self.assertFalse(manifest["post_vector_proxy_requests"])
        self.assertEqual(manifest["zero_terminator_bytes"],64)
        self.assertEqual(manifest["monitor_revision"],carrier.MONITOR_REVISION)
        self.assertEqual(manifest["proxy_revision"],carrier.PROXY_REVISION)
        self.assertEqual(set(p.name for p in self.args.run_dir.iterdir()),{"monitor.bin","manifest.json"})
        with self.assertRaises(FileExistsError):
            self.prepare()

    def test_wrong_pin_refuses_without_run_directory(self):
        for path in (self.image,self.elf,self.chainloader):
            original=path.read_bytes()
            path.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                self.prepare()
            self.assertFalse(self.args.run_dir.exists())
            path.write_bytes(original)

    def test_wrong_revision_refuses(self):
        with patch.object(carrier.subprocess,"check_output",return_value="wrong\n"):
            with self.assertRaises(ValueError):
                carrier.prepare(self.args)
        self.assertFalse(self.args.run_dir.exists())

    def test_known_incompatible_artifact_is_blocked_even_if_header_changes(self):
        with patch.object(carrier,"BLOCKED_CARRIER_MONITOR_SHA",carrier.MONITOR_SHA):
            with self.assertRaisesRegex(ValueError,"carrier retry blocked"):
                self.prepare()
        self.assertFalse(self.args.run_dir.exists())

    def test_arm_freshness_refuses_before_identity_or_usb_enumeration(self):
        prepared=self.prepare()
        package=types.ModuleType("usb")
        core=types.ModuleType("usb.core")
        package.core=core
        with patch.dict(sys.modules,{"usb":package,"usb.core":core}), \
             patch.object(carrier.os.path,"lexists",return_value=True), \
             patch.object(carrier.subprocess,"run",side_effect=AssertionError("identity must not run")):
            with self.assertRaises(ValueError):
                carrier.arm(self.args,prepared)

    def test_mocked_success_and_fail_closed_one_shot(self):
        original_exists=Path.exists
        def exists(path):
            return True if str(path)=="/dev/m1n1" else original_exists(path)
        for kind in ("success","identity","topology","preexisting-debug","loader-failure",
                     "receive-failure","loader-exit-failure"):
            with self.subTest(kind=kind):
                self.args.run_dir=self.base/kind
                prepared=self.prepare()
                package=types.ModuleType("usb")
                core=types.ModuleType("usb.core")
                package.core=core
                core.find=lambda **kwargs:[debug_device()]
                route={"bus":1,"ports":(2,3),"cdc_address":5}
                routes=[route,dict(route,bus=2) if kind=="topology" else route]
                process=types.SimpleNamespace(returncode=1 if kind=="loader-failure" else None)
                def wait(timeout):
                    if process.returncode is None:
                        process.returncode=1 if kind=="loader-exit-failure" else 0
                    return process.returncode
                process.wait=wait
                process.poll=lambda: process.returncode
                def terminate():
                    process.returncode=-15
                process.terminate=terminate
                identity=subprocess.CompletedProcess(
                    [],1 if kind=="identity" else 0,b"AEGIS-CARRIER-IDENTITY: J514s/T6030\n")
                matching=([debug_device()] if kind=="preexisting-debug" else
                          [None,None] if kind=="loader-failure" else [None,debug_device()])
                with patch.dict(sys.modules,{"usb":package,"usb.core":core}), \
                     patch.object(carrier.os.path,"lexists",return_value=False), \
                     patch.object(Path,"exists",exists), \
                     patch.object(carrier,"cdc_route",side_effect=routes), \
                     patch.object(carrier.subprocess,"run",return_value=identity), \
                     patch.object(carrier,"matching_debug_device",side_effect=matching), \
                     patch.object(carrier.subprocess,"Popen",return_value=process) as popen, \
                     patch.object(carrier,"receive_marker",
                                  side_effect=ValueError("malformed") if kind=="receive-failure" else None,
                                  return_value={"nonce_seen":True,"proxy_marker_seen":True}) as receive, \
                     contextlib.redirect_stdout(io.StringIO()):
                    if kind=="success":
                        carrier.arm(self.args,prepared)
                    else:
                        with self.assertRaises(ValueError):
                            carrier.arm(self.args,prepared)
                before_handoff=kind in ("identity","topology","preexisting-debug")
                self.assertEqual(popen.call_count,0 if before_handoff else 1)
                self.assertLessEqual(receive.call_count,1)
                if before_handoff:
                    self.assertFalse((self.args.run_dir/"result.json").exists())
                else:
                    result=json.loads((self.args.run_dir/"result.json").read_text())
                    self.assertEqual(result["outcome"],"carrier-marker-pass" if kind=="success" else "failed")
                    self.assertEqual(result["typed_bytes"],0)
                    self.assertEqual(result["handoffs_started"],1)
                    self.assertEqual(result["chainloader_exit"],process.returncode)
                    if kind!="success":
                        self.assertIn("error_type",result)
                        self.assertIn("reason",result)


class Receive(unittest.TestCase):
    def test_public_marker_receive_uses_only_setup_requests_and_closes(self):
        requests=[]
        closed=[]
        packets=iter([ppm(b"old Running proxy..."),ppm(b"aegis-carrier="+NONCE[:8].encode()),
                      ppm(NONCE[8:].encode()+b"\nRunning proxy...")])
        class Replay:
            def request(self,endpoint,packet):
                requests.append((endpoint,packet))
                return packet
            def read(self,endpoint):
                assert endpoint==0x84
                return next(packets)
            def close(self):
                closed.append(True)
        with patch.object(carrier.host,"Usb",return_value=Replay()) as usb:
            result=carrier.receive_marker(debug_device(),carrier.host.Budget(1,0,65536),NONCE)
        self.assertEqual(usb.call_args.kwargs,{"ports":(2,3)})
        self.assertEqual(requests,[(1,carrier.host.portal_enable()),(3,carrier.host.receive_enable())])
        self.assertTrue(result["nonce_seen"] and result["proxy_marker_seen"])
        self.assertEqual(closed,[True])

    def test_nondefault_rx_channel_discovery_never_selects_a_tx_address(self):
        requests=[]
        packets=iter([ppm(b"aegis-carrier="+NONCE[:8].encode(),channel=1),
                      ppm(NONCE[8:].encode()+b"\nRunning proxy...",channel=1)])
        class Replay:
            def request(self,endpoint,packet):
                requests.append((endpoint,packet))
            def read(self,endpoint):
                return next(packets)
            def close(self): pass
        with patch.object(carrier.host,"Usb",return_value=Replay()):
            stats=carrier.receive_marker(debug_device(),carrier.host.Budget(1,0,65536),NONCE)
        self.assertEqual(stats["marker_channel"],1)
        self.assertEqual(stats["setup_acks"],2)
        self.assertEqual(stats["channels"]["1"]["packets"],2)
        self.assertTrue(stats["channels"]["1"]["proxy_marker_seen"])
        self.assertEqual(requests,[(1,carrier.host.portal_enable()),(3,carrier.host.receive_enable())])

    def test_failure_preserves_channel_counts_without_cross_channel_match_or_contents(self):
        packets=iter([ppm(b"aegis-carrier="+NONCE.encode(),channel=0),
                      ppm(b"Running proxy...",channel=1),
                      ppm(b"never-save-this-fixture-text",channel=2)])
        budget=carrier.host.Budget(1,0,65536)
        class Replay:
            def request(self,*args): pass
            def read(self,endpoint):
                try:
                    packet=next(packets)
                except StopIteration:
                    raise carrier.host.SessionExpired("fixture deadline")
                budget.account_rx(len(packet))
                return packet
            def close(self): pass
        stats={}
        with patch.object(carrier.host,"Usb",return_value=Replay()):
            with self.assertRaises(carrier.host.SessionExpired):
                carrier.receive_marker(debug_device(),budget,NONCE,stats=stats)
        self.assertEqual(stats["setup_acks"],2)
        self.assertEqual(stats["phase"],"receiving")
        self.assertEqual(stats["data_packets"],3)
        self.assertTrue(stats["channels"]["0"]["nonce_seen"])
        self.assertTrue(stats["channels"]["1"]["proxy_text_seen"])
        self.assertFalse(stats["channels"]["1"]["proxy_marker_seen"])
        self.assertIsNone(stats["marker_channel"])
        self.assertFalse(stats["proxy_marker_seen"])
        self.assertEqual(stats["usb_rx_bytes"],budget.rx)
        self.assertGreater(budget.rx,0)
        self.assertNotIn("never-save-this-fixture-text",json.dumps(stats))
        self.assertNotIn(NONCE,json.dumps(stats))

    def test_setup_and_receive_failure_phases_are_retained(self):
        for phase,acks in (("usb-acquisition",0),("portal-enable",0),
                           ("receive-enable",1),("receiving",2)):
            with self.subTest(phase=phase):
                closed=[]
                class Failure:
                    calls=0
                    def request(self,*args):
                        self.calls+=1
                        if (phase=="portal-enable" and self.calls==1 or
                                phase=="receive-enable" and self.calls==2):
                            raise TimeoutError("setup timeout")
                    def read(self,*args):
                        raise carrier.host.SessionExpired("fixture deadline")
                    def close(self): closed.append(True)
                stats={}
                with patch.object(carrier.host,"Usb",return_value=Failure(),
                                  side_effect=ValueError("acquisition") if phase=="usb-acquisition" else None):
                    with self.assertRaises((TimeoutError,ValueError)):
                        carrier.receive_marker(debug_device(),carrier.host.Budget(1,0,65536),NONCE,stats=stats)
                self.assertEqual(stats["phase"],phase)
                self.assertEqual(stats["setup_acks"],acks)
                self.assertEqual(closed,[] if phase=="usb-acquisition" else [True])

    def test_discovery_console_budget_is_global_across_channels(self):
        packets=iter([ppm(b"x"*16000,channel=0),ppm(b"y"*400,channel=1)])
        class Replay:
            def request(self,*args): pass
            def read(self,*args): return next(packets)
            def close(self): pass
        stats={}
        with patch.object(carrier.host,"Usb",return_value=Replay()):
            with self.assertRaisesRegex(ValueError,"receive-discovery console"):
                carrier.receive_marker(debug_device(),carrier.host.Budget(1,0,65536),NONCE,stats=stats)
        self.assertEqual(stats["console_bytes"],16000)
        self.assertEqual(stats["data_packets"],2)
        self.assertIsNone(stats["marker_channel"])

    def test_malformed_receive_closes_without_input(self):
        closed=[]
        class Malformed:
            def request(self,*args): pass
            def read(self,*args): return b"x"
            def close(self): closed.append(True)
        with patch.object(carrier.host,"Usb",return_value=Malformed()):
            with self.assertRaises(ValueError):
                carrier.receive_marker(debug_device(),carrier.host.Budget(1,0,65536),NONCE)
        self.assertEqual(closed,[True])


def check_real_chainloader_parser(script):
    """Parse only the original argparse prefix, never its proxy setup/imports."""
    tree=ast.parse(script.read_text())
    nodes=[]
    taking=False
    for node in tree.body:
        if isinstance(node,ast.Assign) and any(isinstance(n,ast.Name) and n.id=="parser" for n in node.targets):
            taking=True
        if taking:
            if isinstance(node,ast.ImportFrom) and node.module=="m1n1.setup":
                break
            nodes.append(node)
    import pathlib
    command=carrier.launch_command(Path("/venv/python"),script,Path("/run/monitor.bin"),NONCE)
    with patch.object(sys,"argv",command[1:]):
        scope={"argparse":argparse,"pathlib":pathlib}
        exec(compile(ast.Module(body=nodes,type_ignores=[]),str(script),"exec"),scope)
    args=scope["args"]
    assert args.raw and args.vector_only and not args.call and not args.no_sepfw and not args.xnu
    assert args.capture is None and args.payload==Path("/run/monitor.bin")
    assert args.boot_args==carrier.boot_arguments(NONCE)
    print("PASS: exact original chainloader argparse keeps RAM boot operands and no post-vector capture/probe")


if __name__ == "__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--chainloader":
        check_real_chainloader_parser(Path(sys.argv[2]))
    else:
        unittest.main()
