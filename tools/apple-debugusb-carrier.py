#!/usr/bin/env python3
"""One-shot RAM-only DebugUSB carrier probe. Default --check is offline.

No Aegis payload, storage boot specification, post-vector proxy request,
typed input, persistent configuration change, reconnect or automatic reset.
"""
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
PROXY_REVISION = "ba130ffbeeadaa35215ed88b07ebcee3199d0be7"
MONITOR_REVISION = "ecc07ffb3a5e92fd505b0aa245269f946f74ed5e"
MONITOR_SHA = "6f61ad4a32e3d26b746a5c06e8686ba1eacc22b9b6a45f07aa8bcfcefcc8371d"
MONITOR_ELF_SHA = "eac8ae16eb62f74ad6e6872aa7865d6785bae09614051ca49b501d06ac699a17"
BOOTSTRAP_RUST_SHA = "ebbf36e002c6504ab932933b22a0f4df0cfa4d98ded27a7ec727bd669d6529cf"
# Previously qualified for the recorded OS handoffs, but not this new BootArgs
# option experiment: its compiled startup reads cmdline at 0x70, not wire 0x6c.
# Keep this block even if somebody edits the external header without rebuilding.
BLOCKED_CARRIER_MONITOR_SHA = "59550fd89d026b27926ce785ca2390f01381a9aa2f480cd765ff3ce307bec2a0"
CHAINLOAD_SHA = "502c8a96a780c9551474fc35cb111007d0e07144c645bd31cceb25b5037ec996"
spec = importlib.util.spec_from_file_location("carrier_host", ROOT / "tools/apple-debugusb-host.py")
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)

IDENTITY = r'''
from m1n1.proxy import M1N1Proxy, UartInterface
from m1n1.proxyutils import ProxyUtils, bootstrap_port
iface = UartInterface()
try:
    p = M1N1Proxy(iface)
    bootstrap_port(iface, p)
    if p.get_chipid() != 0x6030:
        raise ValueError("not T6030")
    u = ProxyUtils(p)
    target = u.adt.target_type
    if isinstance(target, bytes):
        target = target.rstrip(b"\0").decode("ascii")
    if target.lower() != "j514s":
        raise ValueError("not J514s")
    print("AEGIS-CARRIER-IDENTITY: J514s/T6030", flush=True)
finally:
    iface.dev.close()
'''
OFFLINE = r'''
import asn1, construct, serial
from m1n1.asm import ARMAsm
if ARMAsm("ret", 0x10000).data != bytes.fromhex("c0035fd6"):
    raise ValueError("assembler mismatch")
print("Offline proxy dependency/assembler check passed.")
'''


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def boot_arguments(nonce):
    if re.fullmatch("[0-9a-f]{16}", nonce) is None:
        raise ValueError("invalid public session nonce")
    return ["-v", "m1n1-debug", f"aegis-carrier={nonce}"]


def launch_command(python, chainloader, payload, nonce):
    # '--' keeps '-v' a temporary BootArgs operand, not a chainloader option.
    return [str(python), str(chainloader), "--raw", "--vector-only",
            str(payload), "--", *boot_arguments(nonce)]


def cdc_route(device=Path("/dev/m1n1"), sys_class=Path("/sys/class/tty")):
    tty_name = device.resolve(strict=True).name
    if re.fullmatch(r"ttyACM[0-9]+", tty_name) is None:
        raise ValueError("existing transport is not the admitted CDC tty")
    leaf = (sys_class / tty_name / "device").resolve(strict=True)
    for parent in (leaf, *leaf.parents):
        if not (parent / "idVendor").is_file():
            continue
        vendor = int((parent / "idVendor").read_text().strip(), 16)
        product = int((parent / "idProduct").read_text().strip(), 16)
        if (vendor, product) != (0x1209, 0x316D):
            raise ValueError("tty USB ancestor is not m1n1 CDC")
        ports = tuple(map(int, (parent / "devpath").read_text().strip().split(".")))
        bus = int((parent / "busnum").read_text().strip())
        address = int((parent / "devnum").read_text().strip())
        if not ports or any(not 1 <= p <= 255 for p in ports) or not 1 <= bus <= 255:
            raise ValueError("invalid CDC physical topology")
        if not 1 <= address <= 127:
            raise ValueError("invalid CDC address")
        return {"bus": bus, "ports": ports, "cdc_address": address}
    raise ValueError("no USB device ancestor for CDC tty")


def matching_debug_device(devices, route):
    matches = [d for d in devices
               if d.idVendor == host.VID and d.idProduct == host.PID and
               d.bus == route["bus"] and tuple(d.port_numbers or ()) == tuple(route["ports"])]
    if len(matches) > 1:
        raise ValueError("ambiguous DebugUSB device on admitted topology")
    if matches and matches[0].bcdDevice != host.DEVICE_VERSION:
        raise ValueError("DebugUSB on admitted topology has wrong protocol version")
    return matches[0] if matches else None


class Marker:
    def __init__(self, nonce):
        self.nonce = boot_arguments(nonce)[2].encode()
        self.buffer = bytearray()
        self.total = 0
        self.saw_nonce = self.saw_proxy = False
        self.observed_proxy = False

    def feed(self, data):
        if len(data) > 16384 - self.total:
            raise ValueError("public console byte budget exceeded")
        self.total += len(data)
        self.buffer.extend(data)
        self.observed_proxy |= b"Running proxy..." in self.buffer
        if not self.saw_nonce:
            position = self.buffer.find(self.nonce)
            if position >= 0:
                self.saw_nonce = True
                del self.buffer[:position + len(self.nonce)]
        # An old stage-1 "Running proxy..." before the new nonce is not proof
        # that the newly loaded monitor reached its own proxy.
        if self.saw_nonce:
            self.saw_proxy |= b"Running proxy..." in self.buffer
        # Retain only enough overlap to match split markers; never save logs.
        del self.buffer[:-128]
        return self.saw_nonce and self.saw_proxy


def workspace_directory(path):
    path = path.resolve()
    if not path.is_relative_to(ROOT / "build") or path == ROOT / "build":
        raise ValueError("new run directory must be inside this worktree's build directory")
    return path


def owner(path):
    if os.geteuid() == 0 and os.environ.get("SUDO_UID", "").isdigit() and os.environ.get("SUDO_GID", "").isdigit():
        os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))


def save(directory, name, value):
    path = directory / name
    path.write_text(json.dumps(value, indent=2) + "\n")
    owner(path)


def proxy_environment(proxy):
    env = os.environ.copy()
    env.update(M1N1DEVICE="/dev/m1n1", PYTHONPATH=str(proxy / "proxyclient"),
               PYTHONDONTWRITEBYTECODE="1", PYTHONUNBUFFERED="1",
               USE_CLANG="1", ARCH="aarch64-linux-gnu")
    return env


def prepare(args):
    linux = args.linux.resolve()
    monitor = args.monitor.resolve()
    proxy = linux / ".build/aurora/m1n1"
    # Do not resolve the Python symlink: that would lose venv selection.
    python = args.proxy_python.absolute()
    if not python.is_file() or not os.access(python, os.X_OK):
        raise ValueError("proxy venv Python is not executable")
    for repo, expected in ((monitor, MONITOR_REVISION), (proxy, PROXY_REVISION)):
        revision = subprocess.check_output(
            ["git", "--no-optional-locks", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        if revision != expected:
            raise ValueError("unqualified monitor/proxy source revision")
    subprocess.run(["git", "--no-optional-locks", "-C", str(proxy),
                    "diff", "--exit-code", "HEAD", "--", "proxyclient"],
                   check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["git", "--no-optional-locks", "-C", str(monitor),
                    "diff", "--exit-code", "HEAD", "--", "src"],
                   check=True, stdout=subprocess.DEVNULL)
    image = monitor / "build/m1n1.bin"
    chainloader = proxy / "proxyclient/tools/chainload.py"
    image_bytes = image.read_bytes()
    if (hashlib.sha256(image_bytes).hexdigest() != MONITOR_SHA or
            digest(monitor / "build/m1n1-raw.elf") != MONITOR_ELF_SHA or
            digest(chainloader) != CHAINLOAD_SHA):
        raise ValueError("pinned monitor/chainloader changed")
    if MONITOR_SHA == BLOCKED_CARRIER_MONITOR_SHA:
        raise ValueError("this monitor's compiled BootArgs intake is incompatible; carrier retry blocked")
    # Pure parser tests do not cover how startup finds that string in the wire
    # structure. Refuse before any run directory, serial intake or handoff if
    # the monitor's C struct disagrees with the proxy serialization.
    subprocess.run([str(python), "-B", str(ROOT / "test/apple_bootargs_abi_test.py"),
                    str(monitor), str(proxy / "proxyclient")], check=True, timeout=15)
    # Import dependency/assembler modules only, never m1n1.setup or a serial
    # interface. Preserve the original proxy venv without installing into it.
    subprocess.run([str(python), "-c", OFFLINE],
                   env=proxy_environment(proxy), check=True, timeout=15)
    directory = workspace_directory(args.run_dir)
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    owner(directory)
    # No DTB, kernel, initrd, appended config, boot= or chainload= operand.
    # Cover the payload scanner's full 0x38+4 lookahead, not just its empty
    # four-byte sentinel. Do not let stale staging bytes look like an Image.
    payload = directory / "monitor.bin"
    payload_bytes = image_bytes + bytes(64)
    payload_hash = hashlib.sha256(payload_bytes).hexdigest()
    payload.write_bytes(payload_bytes)
    owner(payload)
    if digest(payload) != payload_hash:
        raise ValueError("monitor snapshot mismatch")
    nonce = secrets.token_hex(8)
    manifest = {
        "schema": "aegis.debugusb-carrier1", "monitor_sha256": MONITOR_SHA,
        "monitor_repository": "https://github.com/LoricaOS/m1n1",
        "payload_sha256": payload_hash, "zero_terminator_bytes": 64,
        "monitor_elf_sha256": MONITOR_ELF_SHA,
        "monitor_revision": MONITOR_REVISION, "proxy_revision": PROXY_REVISION,
        "bootstrap_rust_archive_sha256": BOOTSTRAP_RUST_SHA,
        "chainloader_sha256": CHAINLOAD_SHA,
        "boot_arguments": boot_arguments(nonce), "public_nonce": nonce,
        "payload": "pinned monitor plus zero terminator; no appended OS/storage boot config",
        "handoff_limit": 1, "post_vector_proxy_requests": False,
        "typed_input_limit": 0, "port_mode": "temporary DebugUSB/KIS",
        "wait_seconds": args.wait, "receive_seconds": args.receive_seconds,
    }
    save(directory, "manifest.json", manifest)
    return directory, payload, proxy, python, chainloader, nonce, payload_hash


def receive_marker(device, budget, nonce, stats=None):
    if stats is None:
        stats = {}
    stats.update(phase="usb-acquisition", setup_acks=0, data_packets=0,
                 console_bytes=0, channels={}, portals={},
                 nonce_seen=False, proxy_marker_seen=False, marker_channel=None)
    usb = None
    markers = {}
    try:
        usb = host.Usb(device.bus, device.address, budget, ports=tuple(device.port_numbers))
        stats["phase"] = "portal-enable"
        usb.request(1, host.portal_enable())
        stats["setup_acks"] = 1
        stats["phase"] = "receive-enable"
        usb.request(3, host.receive_enable())
        stats["setup_acks"] = 2
        stats["phase"] = "receiving"
        while True:
            packet = usb.read(0x84)
            if packet is None:
                continue
            stats["data_packets"] += 1
            portal = hex(host.packet_header(packet)[2])
            stats["portals"][portal] = stats["portals"].get(portal, 0) + 1
            channel, payload = host.decode_receive(packet)
            if channel is None:
                continue
            # RX setup already subscribes all eight channels. Observe that
            # existing stream, not a sequence of channel/address probes.
            # Both markers must occur in order on ONE channel. This does not
            # qualify a TX address/channel pair, and never sends typed bytes.
            if len(payload) > 16384 - stats["console_bytes"]:
                raise ValueError("receive-discovery console byte budget exceeded")
            stats["console_bytes"] += len(payload)
            key = str(channel)
            if channel not in markers:
                markers[channel] = Marker(nonce)
                stats["channels"][key] = dict(
                    packets=0, bytes=0, nonce_seen=False,
                    proxy_text_seen=False, proxy_marker_seen=False)
            detail = stats["channels"][key]
            detail["packets"] += 1
            detail["bytes"] += len(payload)
            marker = markers[channel]
            matched = marker.feed(payload)
            detail.update(nonce_seen=marker.saw_nonce, proxy_marker_seen=marker.saw_proxy)
            detail["proxy_text_seen"] = marker.observed_proxy
            stats["nonce_seen"] |= marker.saw_nonce
            if matched:
                stats.update(phase="marker-complete", nonce_seen=True,
                             proxy_marker_seen=True, marker_channel=channel)
                return stats
    finally:
        # Preserve diagnostics even on deadline, bad framing or disconnect.
        # Only counts/marker booleans persist, never channel contents.
        stats["usb_rx_bytes"] = budget.rx
        if usb is not None:
            usb.close()


def arm(args, prepared):
    directory, payload, proxy, python, chainloader, nonce, payload_hash = prepared
    import usb.core  # explicit --arm only
    if os.path.lexists("/dev/m1n1"):
        raise ValueError("debug tty already present; power off before a fresh attempt")
    with (args.linux.resolve() / ".build/aurora/boot-test.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        print(f"ARMED carrier-only RAM probe: waiting {args.wait}s for Fedora USB-debug. "
              "One handoff; zero typed bytes; no reset/retry.", flush=True)
        deadline = time.monotonic() + args.wait
        while not Path("/dev/m1n1").exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("no CDC device; no target request sent")
            time.sleep(0.1)
        route = cdc_route()
        env = proxy_environment(proxy)
        checked = subprocess.run([str(python), "-c", IDENTITY], env=env,
                                 capture_output=True, timeout=30)
        if checked.returncode or b"AEGIS-CARRIER-IDENTITY: J514s/T6030" not in checked.stdout:
            raise ValueError("CDC identity check failed; no chainload sent")
        if cdc_route() != route:
            raise ValueError("CDC topology/address changed during admission")
        if matching_debug_device(usb.core.find(find_all=True), route) is not None:
            raise ValueError("DebugUSB already present on admitted topology before handoff")
        save(directory, "admission.json", {"identity": "J514s/T6030", **route})
        if digest(payload) != payload_hash or digest(chainloader) != CHAINLOAD_SHA:
            raise ValueError("prepared input changed after admission")
        command = launch_command(python, chainloader, payload, nonce)
        process = None
        result = {"outcome": "failed", "phase": "admitted-cdc",
                  "handoffs_started": 0, "typed_bytes": 0}
        log = directory / "chainload.log"
        try:
            with log.open("wb") as output:
                owner(log)
                process = subprocess.Popen(command, env=env, stdout=output, stderr=subprocess.STDOUT)
                result["handoffs_started"] = 1
                result["phase"] = "acquiring-debugusb"
                # Once-only device acquisition, same bus+port path only. A USB2/
                # USB3 companion-bus change is a refusal, not guessed routing.
                deadline = time.monotonic() + 60
                device = None
                while device is None:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("same-topology DebugUSB did not appear; no retry")
                    device = matching_debug_device(usb.core.find(find_all=True), route)
                    if device is None:
                        code = process.poll()
                        if code is not None and code != 0:
                            raise ValueError("chainloader failed before carrier admission")
                        time.sleep(0.05)
                print("Admitted same-topology DebugUSB; checking finite public markers.", flush=True)
                result["debug_address"] = device.address
                result["phase"] = "receiving-markers"
                result["receive"] = {}
                details = receive_marker(device, host.Budget(args.receive_seconds, 0, 65536),
                                         nonce, stats=result["receive"])
                result["receive"].update(details)
                if not details["nonce_seen"] or not details["proxy_marker_seen"]:
                    raise ValueError("carrier did not return a complete marker pair")
                result["phase"] = "waiting-chainloader-exit"
                code = process.wait(timeout=5)
                result["chainloader_exit"] = code
                if code:
                    raise ValueError("marker seen but original chainloader exited unsuccessfully")
                result["outcome"] = "carrier-marker-pass"
                result["phase"] = "complete"
                print("CARRIER MARKER PASS: current nonce and proxy marker received; "
                      "not an Aegis/keyboard pass.", flush=True)
        except BaseException as error:
            result["error_type"] = type(error).__name__
            result["reason"] = str(error)[:256]
            raise
        finally:
            if process is not None and process.poll() is None:
                process.terminate()  # own host child only; never reset the Mac
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            if process is not None:
                result["chainloader_exit"] = process.poll()
            save(directory, "result.json", result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="offline preparation (default)")
    mode.add_argument("--arm", action="store_true", help="explicit one-shot native probe")
    parser.add_argument("--acknowledge-mode-switch", action="store_true")
    parser.add_argument("--linux", type=Path, required=True)
    parser.add_argument("--monitor", type=Path, required=True,
                        help="attached LoricaOS m1n1 source/build worktree, separate from the proxy")
    parser.add_argument("--proxy-python", type=Path, required=True)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--wait", type=int, default=600)
    parser.add_argument("--receive-seconds", type=int, default=20)
    args = parser.parse_args()
    try:
        if not 1 <= args.wait <= 600 or not 1 <= args.receive_seconds <= 30:
            raise ValueError("wait/receive limits outside prototype bounds")
        if args.arm and (not args.acknowledge_mode_switch or os.geteuid() != 0):
            raise ValueError("--arm requires root and explicit temporary mode-switch acknowledgement")
        os.umask(0o077)
        prepared = prepare(args)
        print(f"Prepared pinned carrier-only monitor: {prepared[0]}", flush=True)
        if args.arm:
            arm(args, prepared)
        else:
            host.offline_check()
            print("Offline preparation only: no USB import/enumeration, target requests or arming.")
    except Exception as error:
        parser.exit(1, f"Carrier experiment refused/stopped: {error}; no automatic retry/reset\n")


if __name__ == "__main__":
    main()
