#!/usr/bin/env python3
"""Exercise the manual serial verifier without requiring a physical card."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from nvidia_gsp_serial import unpack_q4, verify


def rx(op, length):
    return f"[NV-GSP] RX +1 ms function={op} result=00000000 bytes={length} pages=1"


log = f"""[BOOT] protocol: Limine
[PCIE] found 10de:2f04 class=3 at 1:0.0
[NVIDIA] 01:00.0 RTX 5070 GB205 10de:2f04 BOOT0=1b5000a1 subsystem=89f21043
[NVIDIA] PTIMER moving ticks=123 firmware framebuffer=no
[NV-GSP] 570.144 FMC=199240 loader=200704 GSP=63541248 bytes
[NVIDIA] FSP ready status=000000ff version=4.76 VRAM=12227 MiB cmd=0/0 msg=0/0
[NV-GSP] radix pages=15513 queue slots=63 pending=2
[NV-GSP] starting 570.144 on assigned GB205
[NVIDIA] FSP COT task=1 error=00000000
{rx("1020", 1244)}
[NV-GSP] journal type=5 source=ASSERT engine= code=000000000132d3b2 check=0
{rx("1001", 32)}
[NV-GSP] GSP_INIT_DONE
{rx("41", 1688)}
[NV-GSP] static info verified, 1 candidate VRAM ranges
[NV-GSP] VRAM base=0 size=12479234048 bytes
{rx("67", 184)}
[NV-GSP] RM alloc class=0 object=cf000000 bytes=152 status=00000000 ok
{rx("67", 120)}
[NV-GSP] RM alloc class=80 object=cf000001 bytes=88 status=00000000 ok
{rx("67", 68)}
[NV-GSP] RM alloc class=2080 object=cf000002 bytes=36 status=00000000 ok
{rx("67", 112)}
[NV-GSP] RM alloc class=90f1 object=cf000003 bytes=80 status=00000000 ok
{rx("4c", 3268)}
[NV-GSP] FIFO entries=12 copy engines=2
[NV-GSP] CE0 runlist=0
[NV-GSP] CE7 runlist=16
{rx("4c", 60)}
[NV-GSP] CE fault method buffer bytes=4096
{rx("4c", 64)}
[NV-GSP] CE0 NV2080=9 caps=21/00
{rx("4c", 64)}
[NV-GSP] CE7 NV2080=10 caps=20/00
[NV-GSP] selected CE7 runlist=16 for system memory
{rx("4", 32)}
[NV-GSP] system page register memory=cf000004 bytes=0 ok
{rx("a", 48)}
[NV-GSP] system page free memory=cf000004 bytes=16 status=00000000 ok
[NV-GSP] reserved 64 KiB VRAM at 12479168512
{rx("4", 32)}
[NV-GSP] VRAM register memory=cf000005 bytes=0 ok
{rx("a", 48)}
[NV-GSP] VRAM free memory=cf000005 bytes=16 status=00000000 ok
{rx("a", 48)}
[NV-GSP] RM free client=c1e00004 bytes=16 status=00000000 ok
[NV-GSP] RM client, device, subdevice, VA space and free passed
[NV-GSP] RM cycle verified
{rx("101c", 33)}
{rx("2f", 32)}
[NV-GSP] unload acknowledged
[NV-GSP] shutdown complete, RISC-V halted CPUCTL=00000410
[NV-GSP] DMA pages pinned until VM teardown
[DOCK] ready
"""

# Pack the reservations against the top of the candidate range. The
# initial 64 KiB, directory, channel and framebuffer just touch.
unit = 65536
directory = 12479168512 - 2 * unit
instance = directory - unit
video = instance - (30 << 20)
copy_records = f"""[NV-GSP] BAR1 function=00000000
[NV-GSP] native tables ready host=268435456 video={video} directory={directory} instance={instance}
{rx("4c", 88)}
[NV-GSP] MMU set directory bytes=56 status=00000000 ok
{rx("67", 432)}
[NV-GSP] channel alloc class=ca6f bytes=400 status=00000000 ok
{rx("4c", 60)}
{rx("67", 72)}
[NV-GSP] channel alloc class=cab5 bytes=40 status=00000000 ok
{rx("4c", 58)}
{rx("4c", 60)}
[NV-GSP] channel ready engine=10 raw=00000031 token=40100031
[NV-GSP] native copy batch=1 bytes=4096 fences=5 source=ok guards=ok
[NV-GSP] native copy batch=2 bytes=8195 fences=5 source=ok guards=ok
[NV-GSP] native copy batch=3 bytes=9920 fences=5 source=ok guards=ok
[NV-GSP] native frame 2560x1080 pitch=16384 bytes=11059200 source=ok padding=ok
[NV-GSP] native CAB5 PASS submissions=1174 fences=1186 wraps=2
{rx("4c", 58)}
{rx("a", 48)}
{rx("a", 48)}
[NV-GSP] channel teardown verified
{rx("4c", 64)}
[NV-GSP] MMU unset directory bytes=32 status=00000000 ok
[NV-GSP] native copy teardown verified
"""
free_client = f'{rx("a", 48)}\n[NV-GSP] RM free client='
copy_log = (log.replace("[NV-GSP] starting", "[NV-GSP] native BAR1 bytes=17179869184\n[NV-GSP] starting")
            .replace("method buffer bytes=4096", "method buffer bytes=16384")
            .replace(free_client, copy_records + free_client))


def totals(bursts):
    return (f"bursts={bursts} issued={bursts*8} retired={bursts*8} "
            f"fences={bursts*40} bytes={bursts*8960}")


start = copy_log.index("[NV-GSP] native copy batch=1")
stop = copy_log.index(rx("4c", 58), start)
shutdown = copy_log[stop:copy_log.index("[NV-GSP] DMA pages pinned")]
dock = "[DOCK] ready\n"
queued = "[NV-GSP] live queued issued=8 retired=0 fences=0\n"
first = f"[NV-GSP] live verified ms=1001 {totals(64)}\n"
last = f"[NV-GSP] live verified ms=5001 {totals(128)}\n"
drained = f"[NV-GSP] live drained {totals(128)}\n"
live_log = (copy_log[:start] + "[NV-GSP] persistent firmware ready\n"
            + "[NV-GSP] DMA pages pinned until VM teardown\n" + queued + dock
            + first + last + "[NV-GSP] live stop requested\n" + drained
            + shutdown + "[AEGIS] System halted.\n")
prefix = "[cpu0 t1.91] "
decorated = (live_log[:start] + "".join(prefix + line for line in live_log[start:].splitlines(True)))
decorated = decorated.replace(prefix + dock, dock + "[cpu1 t3.00] [NV-GSP] journal type=2 source=Display\n")

# Start from the same guest run with an extra GR0 and the expanded MMU.
# The hashes are fixed reference values, independent of verifier code.
compute_records = f"""{rx("67", 432)}
[NV-GSP] channel alloc class=ca6f bytes=400 status=00000000 ok
{rx("4c", 616)}
[NV-GSP] GR golden promotion ok
{rx("67", 64)}
[NV-GSP] channel alloc class=ce97 bytes=32 status=00000000 ok
{rx("a", 48)}
{rx("a", 48)}
{rx("67", 432)}
[NV-GSP] channel alloc class=ca6f bytes=400 status=00000000 ok
{rx("4c", 60)}
{rx("4c", 616)}
[NV-GSP] GR compute promotion ok
{rx("67", 64)}
[NV-GSP] channel alloc class=cec0 bytes=32 status=00000000 ok
{rx("4c", 58)}
{rx("4c", 60)}
[NV-GSP] channel ready engine=1 raw=00000020 token=40030020
[NV-GSP] vector add launch=1 count=1 seed=12345678 fence=adda0001 hash=050c5d1f inputs=ok guards=ok
[NV-GSP] vector add launch=2 count=128 seed=80264598 fence=adda0002 hash=e7afc5f5 inputs=ok guards=ok
[NV-GSP] vector add launch=3 count=2049 seed=deadcafe fence=adda0003 hash=c2745d1f inputs=ok guards=ok
{rx("4c", 58)}
{rx("a", 48)}
{rx("a", 48)}
[NV-GSP] channel teardown verified
[NV-GSP] SM120 vector add PASS launches=3 elements=2178
"""
gr_buffers = f"""{rx("4c", 1720)}
[NV-GSP] GR buffers ready main=524288 patch=16384 attribute=33554432
"""
compute_dir = directory - 15 * unit
compute_log = (live_log.replace("[NV-GSP] FIFO entries", "[NV-GSP] GR0 runlist=3\n[NV-GSP] FIFO entries")
               .replace("[NV-GSP] native tables", gr_buffers + "[NV-GSP] native tables")
               .replace(f"directory={directory}", f"directory={compute_dir}")
               .replace(f"instance={instance}", f"instance={instance - 15 * unit}")
               .replace(f"video={video}", f"video={video - 15 * unit}")
               .replace(rx("67", 432), compute_records + rx("67", 432)))

# Retain CEC0 through the copy worker's lifetime. Expected FP32 words for
# these hashes were computed independently with scaled integer arithmetic.
teardown = shutdown[:shutdown.index(rx("4c", 64))]
math_queued = "[NV-GSP] math queued issued=8 retired=0 seed=967ffe5b\n"
at8 = "[NV-GSP] math verified ms=12 issued=8 retired=8 wraps=0 fadd=6e217685 matmul=598ea545\n"
at512 = "[NV-GSP] math verified ms=1001 issued=512 retired=512 wraps=1 fadd=e4947685 matmul=97c414c5\n"
at1024 = "[NV-GSP] math verified ms=5001 issued=1024 retired=1024 wraps=2 fadd=8e887685 matmul=97070445\n"
math_drained = "[NV-GSP] math drained issued=1056 retired=1056 wraps=2 fadd=4b187685 matmul=0511afc5\n"
math_log = (compute_log.replace(teardown, "", 1)
            .replace(queued + dock + first + last, queued + math_queued + at8 + dock + first + at512 + last + at1024)
            .replace(drained + teardown, drained + teardown + math_drained + teardown))

# A standalone host float implementation produced these hashes. The first
# five tensor launches push the physical ring over 1536 entries at the next
# checkpoint even though the persistent FP32 count is still below 1536.
round1 = ("[NV-GSP] tensor round=1 seed=71afce28 tiled=b0542e5f chain=8d42944f "
          "hmma=b0542e5f q4=414ccb3f weights=18e1c445 source=fixture uploads=1 reuse=0\n")
round2 = ("[NV-GSP] tensor round=2 seed=6fdff175 tiled=5ef82e5f chain=79e06c4f "
          "hmma=5ef82e5f q4=ccf44b3f weights=a5aba445 source=fixture uploads=1 reuse=1\n")
wrap3 = "[NV-GSP] math verified ms=70011 issued=1528 retired=1528 wraps=3 fadd=52637685 matmul=4af9fc45\n"
tensor_drain = "[NV-GSP] math drained issued=1528 retired=1528 wraps=3 fadd=52637685 matmul=4af9fc45\n"
tensor_log = (math_log.replace(at1024, at1024 + round1 + wrap3 + round2)
              .replace(math_drained, tensor_drain))

# A text-mode workload uses both layouts, one weight transfer per grid.
# Three boot grids plus 509 projections just fill the first compute ring.
checkpoints = "".join(
    f"[NV-GSP] inference completed={n} q4={(n+1)//2} fp32={n//2}\n"
    for n in (1, 2, 4, 8, 16, 32, 64, 128, 256))
inference_drain = """[NV-GSP] inference drained completed=509 q4=255 fp32=254
[NV-GSP] live drained bursts=0 issued=1528 retired=1528 fences=2037 bytes=0
"""
inference_math = "[NV-GSP] math drained issued=0 retired=0 wraps=1 fadd=00000000 matmul=00000000\n"
inference_log = (math_log.replace(queued + math_queued + at8 + dock + first + at512 + last + at1024,
                                  "[NV-GSP] inference ready\n" + checkpoints)
                 .replace(drained, inference_drain).replace(math_drained, inference_math))
counts = (255, 254)
# Two uploaded tiles, one Q4_K and one Q6_K row of 256 columns. Later
# grids reuse them. Only grid 1 and the final counters are synchronous.
resident_counts = (0, 0, 255, 254, 2, 354)
old_video = video - 15 * unit
new_video = old_video - (114 << 20)
resident_log = (inference_log.replace(f"video={old_video}", f"video={new_video}")
                .replace(checkpoints, "[NV-GSP] inference completed=1 q4=0 fp32=0 q4k=1 q6k=0\n")
                .replace(inference_drain,
                         "[NV-GSP] inference drained completed=509 q4=0 fp32=0 q4k=255 q6k=254 "
                         "uploads=2 bytes=354 hits=507 releases=1\n"
                         "[NV-GSP] live drained bursts=0 issued=1021 retired=1021 fences=1530 bytes=0\n"))

# An expanded 1536 MiB window needs 49 physical 64 KiB extents for tables.
# All three allocations are adjacent so that an overrun by one extent fails.
large_dir = 12479168512 - 49 * unit
large_instance = large_dir - unit
large_video = large_instance - (1296 << 20)
large_log = (inference_log.replace(f"video={old_video}", f"video={large_video}")
             .replace(f"instance={compute_dir-unit}", f"instance={large_instance}")
             .replace(f"directory={compute_dir}", f"directory={large_dir}"))


def model_log(first, end, issued, fences, wraps):
    drain = (end + f"[NV-GSP] live drained bursts=0 issued={issued} retired={issued} "
                   f"fences={fences} bytes=0\n")
    return (large_log.replace(checkpoints, first).replace(inference_drain, drain)
            .replace("wraps=1 ", f"wraps={wraps} "))


capacity_log = model_log(
    "[NV-GSP] inference completed=1 q4=0 fp32=1 q4k=0 q6k=0\n"
    "[STORY] capacity bytes=1073741824 tiles=512 checked=2097152 overflow=ENOSPC stale=ENOENT\n"
    "[STORY] PASS\n",
    "[NV-GSP] inference drained completed=512 q4=0 fp32=512 q4k=0 q6k=0 "
    "uploads=512 bytes=1073741824 hits=512 releases=1\n", 23042, 23554, 1)
decoder_logs = {
    6: model_log(
        "[NV-GSP] inference completed=60 q4=42 fp32=18 q4k=0 q6k=0\n",
        "[NV-GSP] decoder steps=67 sequences=2 auxiliary=2479 input=90048 logits=8576000 norms=30056\n"
        "[NV-GSP] inference drained completed=4020 q4=2814 fp32=1206 q4k=0 q6k=0 "
        "uploads=60 bytes=40223232 hits=4020 releases=1\n", 1114, 1248, 12),
    8: model_log(
        "[NV-GSP] inference completed=72 q4=0 fp32=16 q4k=44 q6k=12\n",
        "[NV-GSP] decoder steps=67 sequences=2 auxiliary=3283 input=154368 logits=8576000 norms=69768\n"
        "[NV-GSP] inference drained completed=4824 q4=0 fp32=1072 q4k=2948 q6k=804 "
        "uploads=72 bytes=47313920 hits=4824 releases=1\n", 1269, 1403, 15),
    12: model_log(
        "[NV-GSP] inference completed=94 q4=0 fp32=0 q4k=72 q6k=22\n",
        "[NV-GSP] decoder steps=67 sequences=2 auxiliary=4891 input=222976 logits=8576000 norms=153800\n"
        "[NV-GSP] inference drained completed=6298 q4=0 fp32=0 q4k=4824 q6k=1474 "
        "uploads=94 bytes=71281152 hits=6298 releases=1\n", 1747, 1881, 21),
    24: model_log(
        "[NV-GSP] inference completed=310 q4=240 fp32=0 q4k=0 q6k=0 q8_0=70\n",
        "[NV-GSP] decoder steps=138 sequences=2 auxiliary=23322 input=529920 logits=83868672 "
        "norms=351624 biases=221184\n"
        "[NV-GSP] inference drained completed=42780 q4=33120 fp32=0 q4k=0 q6k=0 "
        "uploads=310 bytes=345920512 hits=42780 releases=1 q8_0=9660\n", 9142, 9418, 129),
}
batched_log = model_log(
    "[NV-GSP] inference completed=240 q4=240 fp32=0 q4k=0 q6k=0\n",
    "[NV-GSP] prefill batches=10 rows=74 projections=2400 auxiliary=3216 input=284160\n"
    "[NV-GSP] decoder steps=64 sequences=2 auxiliary=10816 input=245760 logits=38895616 "
    "norms=351624 biases=221184\n"
    "[NV-GSP] inference drained completed=22240 q4=17760 fp32=0 q4k=0 q6k=0 "
    "uploads=310 bytes=345920512 hits=22240 releases=1 q8_0=4480\n", 8116, 8254, 70)

def selection_log(*args):
    text = model_log(*args)
    pt = 12479168512 - 55 * unit
    instance = pt - unit
    video = instance - (1488 << 20)
    return (text.replace(f"video={large_video}", f"video={video}")
            .replace(f"instance={large_instance}", f"instance={instance}")
            .replace(f"directory={large_dir}", f"directory={pt}"))


selected = {
    24: selection_log(
        "[NV-GSP] inference completed=240 q4=240 fp32=0 q4k=0 q6k=0\n",
        "[NV-GSP] prefill batches=20 rows=148 projections=4800 auxiliary=6432 input=568320\n"
        "[NV-GSP] selection steps=64 grids=128 readback=1024\n"
        "[NV-GSP] decoder steps=128 sequences=4 auxiliary=21632 input=491520 logits=38895616 "
        "norms=703248 biases=442368\n"
        "[NV-GSP] inference drained completed=44480 q4=35520 fp32=0 q4k=0 q6k=0 "
        "uploads=310 bytes=345920512 hits=44480 releases=1 q8_0=8960\n", 8269, 8545, 141),
    28: selection_log(
        "[NV-GSP] inference completed=448 q4=448 fp32=0 q4k=0 q6k=0\n",
        "[NV-GSP] prefill batches=20 rows=148 projections=8960 auxiliary=7504 input=985088\n"
        "[NV-GSP] selection steps=64 grids=128 readback=1024\n"
        "[NV-GSP] decoder steps=128 sequences=4 auxiliary=25216 input=851968 logits=38895616 "
        "norms=1401744 biases=917504\n"
        "[NV-GSP] inference drained completed=78080 q4=66304 fp32=0 q4k=0 q6k=11776 "
        "uploads=540 bytes=928424448 hits=78080 releases=1\n", 20259, 20519, 216),
}

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / "guest.serial"
    cli = [sys.executable, Path(__file__).with_name("nvidia_gsp_serial.py")]
    path.write_bytes(log.replace("\n", "\r\n").encode())
    run = subprocess.run([*cli, path], capture_output=True, text=True, check=True)
    if "PASS native GB205" not in run.stdout or "source=ASSERT" not in run.stderr:
        raise AssertionError(run)
    run = subprocess.run([*cli, "--copy", path], capture_output=True, text=True)
    if run.returncode != 1 or "FAIL " not in run.stderr or "PASS" in run.stdout:
        raise AssertionError(run)
    path.write_bytes(copy_log.replace("\n", "\r\n").encode())
    run = subprocess.run([*cli, "--copy", path], capture_output=True, text=True, check=True)
    if ("PASS native GB205" not in run.stdout or "CAB5" not in run.stdout
            or "full frame" not in run.stdout or "1186 fences" not in run.stdout):
        raise AssertionError(run)
    path.write_bytes(decorated.replace("\n", "\r\n").encode())
    run = subprocess.run([*cli, "--persistent", path], capture_output=True, text=True, check=True)
    if ("persistent CAB5" not in run.stdout or "2 checkpoints after dock" not in run.stdout
            or "1024 submissions, 5120 fences, 1146880 bytes" not in run.stdout
            or "source=Display" not in run.stderr):
        raise AssertionError(run)
    run = subprocess.run([*cli, "--persistent", "--copy", path], capture_output=True, text=True)
    if run.returncode != 2 or "PASS" in run.stdout:
        raise AssertionError(run)
    path.write_text("".join(prefix + line for line in compute_log.splitlines(True)))
    run = subprocess.run([*cli, "--compute", path], capture_output=True, text=True, check=True)
    if ("CEC0 SM120 vector add verified 3 launches, 2178 elements" not in run.stdout
            or "persistent CAB5" not in run.stdout or "GSP halted" not in run.stdout):
        raise AssertionError(run)
    path.write_text(compute_log.replace("c2745d1f", "c2745d1e"))
    run = subprocess.run([*cli, "--compute", path], capture_output=True, text=True)
    if run.returncode != 1 or "incorrect result hash" not in run.stderr or "PASS" in run.stdout:
        raise AssertionError(run)
    path.write_bytes("".join(prefix + line + "\r\n" for line in math_log.splitlines()).encode())
    run = subprocess.run([*cli, "--math", path], capture_output=True, text=True, check=True)
    if ("528 FADD and 528 MATMUL launches, 2 ring wraps" not in run.stdout
            or "persistent CAB5" not in run.stdout or "GSP halted" not in run.stdout):
        raise AssertionError(run)
    path.write_text(math_log.replace("0511afc5", "0511afc4"))
    run = subprocess.run([*cli, "--math", path], capture_output=True, text=True)
    if run.returncode != 1 or "incorrect FP32 result hash" not in run.stderr or "PASS" in run.stdout:
        raise AssertionError(run)
    path.write_bytes("".join(prefix + line + "\r\n" for line in tensor_log.splitlines()).encode())
    run = subprocess.run([*cli, "--tensor", path], capture_output=True, text=True, check=True)
    assert "2 tensor rounds (2 after dock)" in run.stdout and "fixture weights verified" in run.stdout
    assert "3 ring wraps" in run.stdout
    run = subprocess.run([*cli, "--tensor", "--weights", path, path], capture_output=True, text=True)
    assert run.returncode == 1 and "pinned stories15M" in run.stderr and "PASS" not in run.stdout
    path.write_bytes("".join(prefix + line + "\r\n" for line in inference_log.splitlines()).encode())
    run = subprocess.run([*cli, "--inference", "255", "254", path], capture_output=True, text=True, check=True)
    assert "255 Q4_0 and 254 FP32 grids" in run.stdout and "GSP halted" in run.stdout
    assert "1528 submissions, 2037 fences" in run.stdout and "dock ready" not in run.stdout
    run = subprocess.run([*cli, "--inference", "254", "255", path], capture_output=True, text=True)
    assert run.returncode == 1 and "inference drained" in run.stderr and "PASS" not in run.stdout
    path.write_text(decoder_logs[12])
    run = subprocess.run([*cli, "--decoder", "12", path], capture_output=True, text=True, check=True)
    assert "4891 auxiliary grids, 6298 projection grids, 94 uploads, 21 ring wraps" in run.stdout
    path.write_text(decoder_logs[24])
    run = subprocess.run([*cli, "--decoder", "24", path], capture_output=True, text=True, check=True)
    assert "23322 auxiliary grids, 42780 projection grids, 310 uploads, 129 ring wraps" in run.stdout
    assert "9142 submissions, 9418 fences" in run.stdout
    run = subprocess.run([*cli, "--batched", path], capture_output=True, text=True)
    assert run.returncode == 1 and "PASS" not in run.stdout
    path.write_bytes("".join(prefix + line + "\r\n" for line in batched_log.splitlines()).encode())
    for flags in (["--decoder", "24"], ["--batched"], ["--decoder", "24", "--batched"]):
        run = subprocess.run([*cli, *flags, path], capture_output=True, text=True, check=True)
        assert "10 prefill batches, 74 rows, 64 steps" in run.stdout
        assert "14032 auxiliary grids, 22240 projection grids, 310 uploads, 70 ring wraps" in run.stdout
        assert "8116 submissions, 8254 fences" in run.stdout
    for layers, text in selected.items():
        path.write_text(text)
        run = subprocess.run([*cli, "--selection", str(layers), path], capture_output=True, text=True, check=True)
        assert "64 GPU selections" in run.stdout
    path.write_text(capacity_log)
    run = subprocess.run([*cli, "--capacity", path], capture_output=True, text=True, check=True)
    assert "1 GiB resident" in run.stdout and "23042 submissions, 23554 fences" in run.stdout

# Also allow an exact 64-byte descriptor echo for each memory registration.
verify(log.replace(rx("4", 32), rx("4", 96)).replace("bytes=0 ok", "bytes=64 ok"))
# Physical RM may include the runlist and enable bit in the token.
verify(copy_log.replace("raw=00000031", "raw=40100031"), copy=True)
# CE10 and later use noncontiguous NV2080 identifiers.
verify(copy_log.replace("CE7 ", "CE11 ").replace("NV2080=10", "NV2080=35")
       .replace("engine=10 raw=", "engine=35 raw="), copy=True)
# Header-only acknowledgements must agree with the logged allocation lengths.
verify(copy_log.replace(rx("67", 432), rx("67", 64)).replace("ca6f bytes=400", "ca6f bytes=32")
       .replace(rx("67", 72), rx("67", 64)).replace("cab5 bytes=40", "cab5 bytes=32"), copy=True)


def reject(candidate, why, **options):
    try:
        verify(candidate, **options)
    except ValueError:
        return
    raise AssertionError(f"accepted {why} with {options}")


def check_joined_grids(video_mib, extents):
    # One packing grid per tile, including when it writes both views.
    # The dual-view driver needs one more CE transfer for its programs.
    tiled = video_mib != 1568
    dual = video_mib in (6240, 6752, 7776)
    for layers, head, pre, body, total, issued, fences, old, new in (
            (24, 240, 768, 31680, 40640, 8285, 8543,
             (21632, 75, 2780, 38496), (15488, 63, 2396, 32352)),
            (28, 448, 896, 59136, 70912, 20246, 20504,
             (25216, 87, 3304, 44848), (18048, 74, 2792, 37680))):
        aux, wraps, kicks, work = new if tiled else old
        pt = 12479168512 - extents * unit
        instance = pt - unit
        video = instance - (video_mib << 20)
        programs = "[NV-GSP] programs count=21 transfers=4\n"
        if tiled:
            pack = f"[NV-GSP] tiled weights={head}\n"
            program_count, copies = (25, 5) if dual else (22, 4)
            programs = f"[NV-GSP] programs count={program_count} transfers={copies}\n" + pack
            if dual:
                issued += 1
                fences += 1
        decoder = re.search(r"\[NV-GSP\] decoder steps=.*", selected[layers])[0]
        decoder = re.sub(r"auxiliary=\d+", f"auxiliary={aux}", decoder)
        drained_line = re.search(r"\[NV-GSP\] inference drained completed=.*", selected[layers])[0]
        drained_line = re.sub(r"completed=\d+ q4=\d+", f"completed={total} q4={body}", drained_line)
        drained_line = re.sub(r"hits=\d+", f"hits={total}", drained_line)
        joined = model_log(
            f"[NV-GSP] inference completed={head} q4={head} fp32=0 q4k=0 q6k=0\n",
            programs +
            f"[NV-GSP] tmma batches=4 rows=148 grids={480 if layers == 24 else 560}\n"
            f"[NV-GSP] flash batches=4 rows=148 grids={288 if layers == 24 else 336}\n"
            f"[NV-GSP] prefill batches=4 rows=148 projections={4*head} auxiliary={pre} "
            f"input={568320 if layers == 24 else 985088}\n"
            "[NV-GSP] selection steps=64 grids=128 readback=1024\n"
            f"{decoder}\n{drained_line}\n", issued, fences, wraps)
        joined = (joined.replace(f"video={large_video}", f"video={video}")
                  .replace(f"instance={large_instance}", f"instance={instance}")
                  .replace(f"directory={large_dir}", f"directory={pt}")
                  .replace("[NV-GSP] math drained",
                           f"[NV-GSP] compute batches={kicks} grids={work} waits={work-kicks}\n"
                           "[NV-GSP] math drained"))
        summary = verify(joined, selection=layers, flash=True)
        if video_mib in (6752, 7776):
            # The live inference mapping needs 10 extents for CE and
            # another five for methods, compute and the math workspace.
            last = (1 << 40) - 15 * 65536
            assert "host=268435456" in joined
            verify(joined.replace("host=268435456", f"host={last}"), selection=layers, flash=True)
            reject(joined.replace("host=268435456", f"host={last+4096}"),
                   "truncated coherent mapping", selection=layers, flash=True)
        if tiled:
            assert f"{head} tiled weights" in summary
            for source, replacement in (
                    (pack, ""), (pack, pack * 2), (pack, f"[NV-GSP] tiled weights={head-1}\n"),
                    (f"programs count={program_count}", "programs count=21"),
                    (f"transfers={copies}", f"transfers={copies-1}"),
                    (f"fences={fences}", f"fences={fences-1}"),
                    (f"auxiliary={aux}", f"auxiliary={old[0]}"),
                    (f"grids={work}", f"grids={work+head}"),
                    (f"batches={kicks}", f"batches={old[2]}"),
                    (f"wraps={wraps}", f"wraps={wraps-1}"),
                    (f"video={video}", f"video={video+unit}"),
                    (f"directory={pt}", f"directory={pt+unit}")):
                assert source in joined
                reject(joined.replace(source, replacement, 1), source, selection=layers, flash=True)
        else:
            reject(joined.replace(programs, programs + f"[NV-GSP] tiled weights={head}\n"),
                   "packed weights in a raw-only arena", selection=layers, flash=True)
        for field in (f"projections={4*head}", f"grids={work}", f"waits={work-kicks}",
                      f"issued={issued}", f"fences={fences}", f"wraps={wraps}"):
            assert field in joined
            reject(joined.replace(field, field + "0"), field, selection=layers, flash=True)

check_joined_grids(1568, 57)
check_joined_grids(2592, 90)
check_joined_grids(6240, 204)
check_joined_grids(6752, 220)
check_joined_grids(7776, 252)
check_joined_grids(8864, 286)

# Asynchronous events and additional periodic samples may be absent.
# Check that every remaining record in each minimal run is required.
modes = ((log, {}), (copy_log, {"copy": True}), (live_log, {"persistent": True}),
         (compute_log, {"compute": True}), (math_log, {"math": True}),
         (tensor_log.replace(wrap3, ""), {"tensor": True}), (inference_log, {"inference": counts}),
         (capacity_log, {"capacity": True}), (decoder_logs[12], {"decoder": 12}),
         (decoder_logs[24], {"decoder": 24}), (batched_log, {"decoder": 24}))
for sample, options in modes:
    verify(sample, **options)
    lines = sample.splitlines()
    for i, line in enumerate(lines):
        if "journal" in line or "function=101c" in line or "function=1020" in line:
            continue
        reject("\n".join(lines[:i] + lines[i+1:]), f"missing {line!r}", **options)

for old, new in (
    ("[BOOT]", "[BOOT] protocol: Limine\n[BOOT]"),
    ("[PCIE]", "[NV-COPY] PASS\n[PCIE]"), ("[PCIE]", "[PCIE] found 1af4:1110\n[PCIE]"),
    ("at 1:0.0", "at 2:0.0"), ("framebuffer=no", "framebuffer=yes"),
    ("error=00000000", "error=00000001"), ("size=12479234048", "size=0"),
    (rx("41", 1688), rx("41", 1684)), (rx("67", 120), rx("67", 68)),
    ("function=67 result=00000000", "function=67 result=00000001"),
    ("status=00000000 ok", "status=00000001 ok"), ("copy engines=2", "copy engines=0"),
    ("CE7", "CE0"), (rx("4c", 60), rx("4c", 64)),
    ("CE0 NV2080=9 caps=21/00", "FIFO query=20802a03 arg=9 ack=1 bytes=32 status=00000056 failed"),
    ("20/00", "20/08"), ("selected CE7 runlist=16", "selected CE7 runlist=0"),
    ("12479168512", "0"), ("12479168512", "12479168511"), ("12479168512", "12479234048"),
    ("bytes=0 ok", "bytes=0 failed"), (rx("4", 32), rx("4", 96)),
    ("function=4 result=00000000", "function=4 result=0000001f"),
    (rx("a", 48), rx("a", 32)), ("VRAM free memory=cf000005", "VRAM free memory=cf000004"),
    ("client=c1e00004", "client=cf000004"), ("RM cycle verified", "RM cycle unconfirmed"),
    ("CPUCTL=00000410", "CPUCTL=badf0010"),
):
    for sample, options in modes:
        reject(sample.replace(old, new, 1), f"{old!r} replaced with {new!r}", **options)

for old, new in (
    ("17179869184", "8589934592"), ("17179869184", "17179869185"),
    ("method buffer bytes=16384", "method buffer bytes=4096"),
    ("BAR1 function=00000000", "BAR1 function=ffffffff"),
    ("BAR1 function=00000000", "BAR1 function=badf0010"),
    ("BAR1 function=00000000", "BAR1 function=00000001"),
    ("BAR1 function=00000000", "BAR1 function=00000002"),
    ("host=268435456", "host=0"), ("host=268435456", "host=268435457"),
    ("host=268435456", "host=1099511562240"),  # second 64 KiB exceeds the DMA limit
    (f"video={video}", f"video={video - 1}"),
    (f"video={video}", f"video={video + unit}"),  # last 64 KiB overlaps channel
    (f"directory={directory}", f"directory={directory + unit}"),  # overlaps first reservation
    (f"instance={instance}", f"instance={directory}"), (f"instance={instance}", f"instance={instance + 1}"),
    (f"instance={instance}", "instance=12479234048"),
    (rx("4c", 88), rx("4c", 64)), ("MMU set directory bytes=56", "MMU set directory bytes=32"),
    (rx("67", 432), rx("67", 64)), ("class=ca6f", "class=c96f"), ("class=cab5", "class=ca6f"),
    ("cab5 bytes=40 status=00000000", "cab5 bytes=40 status=00000001"),
    (rx("4c", 58), rx("4c", 60)), ("engine=10 raw=", "engine=9 raw="),
    ("raw=00000031", "raw=40110031"), ("token=40100031", "token=40100032"),
    ("token=40100031", "token=00100031"), ("token=40100031", "token=40000031"),
    ("batch=2", "batch=1"), ("bytes=8195", "bytes=8192"), ("fences=5", "fences=4"),
    ("source=ok", "source=changed"), ("guards=ok", "guards=changed"),
    ("2560x1080", "1920x1080"), ("pitch=16384", "pitch=10240"),
    ("bytes=11059200", "bytes=11059199"), ("source=ok padding=ok", "source=changed padding=ok"),
    ("padding=ok", "padding=changed"), ("submissions=1174", "submissions=1173"),
    ("fences=1186", "fences=1185"), ("wraps=2", "wraps=1"),
    ("channel teardown verified", "channel teardown unconfirmed"),
    ("MMU unset directory bytes=32 status=00000000", "MMU unset directory bytes=32 status=00000001"),
    ("native copy teardown verified", "native copy teardown unconfirmed"),
):
    reject(copy_log.replace(old, new, 1), f"{old!r} replaced with {new!r}", copy=True)
    if old in live_log:
        reject(live_log.replace(old, new, 1), f"{old!r} replaced with {new!r}", persistent=True)

# An isolated 64 KiB range fits the instance exactly. The other two
# allocations would extend beyond it without aliasing another object.
split = (copy_log.replace("1 candidate VRAM ranges", "2 candidate VRAM ranges")
         .replace("VRAM base=0", "VRAM base=12582912000 size=65536 bytes\n[NV-GSP] VRAM base=0"))
verify(split.replace(f"instance={instance}", "instance=12582912000"), copy=True)
for name, addr in (("directory", directory), ("video", video)):
    reject(split.replace(f"{name}={addr}", f"{name}=12582912000"), f"out-of-range {name}", copy=True)

# Startup can race the dock. Only verified checkpoints after the dock count
# toward proof of live service, and the drain may finish additional work.
verify(live_log.replace(queued + dock, dock + queued), persistent=True)
for op, size in (("1003", 32), ("100c", 40), ("100f", 32), ("101c", 33), ("1020", 1240)):
    event = rx(op, size)
    verify(live_log.replace(first, prefix + event + "\n" + first), persistent=True)
    for invalid in (rx(op, size - 1), rx(op, 4049), event.replace("pages=1", "pages=63"),
                    event.replace("result=00000000", "result=00000001")):
        reject(live_log.replace(first, prefix + invalid + "\n" + first), invalid, persistent=True)
verify(live_log.replace(last, rx("100c", 4050).replace("pages=1", "pages=2") + "\n" + last),
       persistent=True)
for unexpected in (rx("1001", 32), rx("1002", 32), rx("4c", 58)):
    reject(live_log.replace(last, unexpected + "\n" + last), unexpected, persistent=True)
verify(live_log.replace(dock, f"[NV-GSP] live verified ms=1 {totals(1)}\n" + dock)
       .replace("System halted.", "Rebooting...")
       .replace(drained, drained.replace(totals(128), totals(129))), persistent=True)
reject(log, "firmware only", persistent=True)
reject(copy_log, "copy only", persistent=True)
reject(live_log, "live run in copy mode", copy=True)
reject(live_log, "both modes", copy=True, persistent=True)
for old, new in (
    (queued, queued + queued), ("issued=8 retired=0", "issued=8 retired=8"),
    ("issued=8 retired=0", "issued=7 retired=0"), ("fences=0", "fences=40"),
    (dock, dock + dock), (dock + first, first + dock), (queued, "[cpu0 t1] " + queued),
    ("ms=5001", "ms=5000"), ("ms=5001", "ms=1001"),
    (first, first.replace("1001", "6000")), (last, last.replace(totals(128), totals(127))),
    (first, first.replace(totals(64), totals(128))), (first, first.replace(totals(64), totals(129))),
    (first, first + first), (first, first + prefix + "[NV-GSP] live mismatch\n"),
    ("live stop requested", "live stop unconfirmed"), (drained, drained.replace(totals(128), totals(127))),
    ("System halted.", "Shutdown requested"), ("System halted.", "Rebooting..!"),
    ("System halted.", "System halted.\n" + prefix + "[NV-GSP] DMA pages pinned until VM teardown"),
    ("System halted.", "System halted.\n" + dock),
):
    reject(live_log.replace(old, new, 1), f"{old!r} replaced with {new!r}", persistent=True)
for line in (last, drained):
    for old, new in (("bursts=128", "bursts=129"), ("issued=1024", "issued=1032"),
                     ("retired=1024", "retired=1023"), ("fences=5120", "fences=5119"),
                     ("bytes=1146880", "bytes=1146881")):
        reject(live_log.replace(line, line.replace(old, new)), f"wrong {old} in {line}", persistent=True)

# A persistent copy run alone cannot attest to the compute channel. The
# converse must still verify the copy worker through shutdown.
reject(live_log, "no compute run", compute=True)
reject(compute_log, "unexpected compute run", persistent=True)
reject(compute_log, "copy and compute modes", copy=True, compute=True)
verify(compute_log.replace("raw=00000020", "raw=40030020"), compute=True)
verify(compute_log.replace("12345678", "ffffffff").replace("80264598", "12345678")
       .replace("e7afc5f5", "2e87e935"), compute=True)
reject(compute_log.replace("80264598", "12345678").replace("e7afc5f5", "2e87e935"),
       "repeated seed even with a valid hash", compute=True)
for old, new in (
    ("GR0 runlist=3", "GR0 runlist=128"), ("GR0 runlist=3", "GR0 runlist=4"),
    ("FIFO entries=12", "FIFO entries=2"), (rx("4c", 1720), rx("4c", 1688)),
    ("main=524288", "main=262144"), ("main=524288", "main=524287"),
    ("patch=16384", "patch=0"), ("attribute=33554432", "attribute=536870912"),
    ("host=268435456", "host=1099511496704"),  # old two-extent backing only
    (f"directory={compute_dir}", f"directory={compute_dir + unit}"),
    (rx("4c", 616), rx("4c", 608)), ("class=ce97", "class=cec0"),
    ("GR golden promotion ok", "GR golden promotion failed"),
    ("GR compute promotion ok", "GR golden promotion ok"), ("class=cec0", "class=cab5"),
    ("cec0 bytes=32", "cec0 bytes=40"), ("engine=1 raw=", "engine=10 raw="),
    ("raw=00000020", "raw=40040020"), ("token=40030020", "token=40030021"),
    ("launch=2", "launch=1"), ("count=2049", "count=2048"), ("fence=adda0002", "fence=adda0001"),
    ("hash=050c5d1f", "hash=050c5d1e"), ("hash=e7afc5f5", "hash=00000000"),
    ("hash=c2745d1f", "hash=050c5d1f"), ("seed=deadcafe", "seed=deadcaff"),
    ("inputs=ok", "inputs=changed"), ("guards=ok", "guards=changed"),
    ("channel teardown verified", "channel teardown unconfirmed"),
    ("vector add PASS", "vector add FAILED"), ("elements=2178", "elements=2177"),
    ("ms=5001", "ms=5000"), ("live drained", "live failed"),
):
    reject(compute_log.replace(old, new, 1), f"{old!r} replaced with {new!r}", compute=True)

# Reuse of the boot channel, progress on both queues and two separate
# teardowns are mandatory. The dock can appear between startup messages.
reject(compute_log, "boot-only compute", math=True)
reject(math_log, "resident math in boot-only mode", compute=True)
for marker in (queued, math_queued, at8):
    verify(math_log.replace(dock, "").replace(marker, dock + marker), math=True)
later = "[NV-GSP] math verified ms=10004 issued=1032 retired=1032 wraps=2 fadd=d8697685 matmul=0d80a4c5\n"
verify(math_log.replace(at1024, at1024 + rx("100c", 40) + "\n" + later), math=True)
verify(math_log.replace(math_drained, at1024.replace("verified ms=5001", "drained")), math=True)
same_token = (math_log.replace("GR0 runlist=3", "GR0 runlist=16")
              .replace("raw=00000020 token=40030020", "raw=00000031 token=40100031"))
reject(same_token, "resident channels share a token", math=True)
for old, new in (
    (math_queued, math_queued + math_queued), ("seed=967ffe5b", "seed=967ffe5a"),
    ("math queued issued=8", "math queued issued=7"), ("retired=0 seed=", "retired=8 seed="),
    ("host=268435456", "host=1099511365632"),  # room for only four extents
    ("vector add PASS", "vector add FAILED"), (at512, at512 + at512),
    (dock + first + at512, first + at512 + dock),
    (at512, at512.replace("ms=1001", "ms=12")), (at1024, at1024.replace("ms=5001", "ms=5000")),
    (at512, "[NV-GSP] math verified ms=1001 issued=504 retired=504 wraps=0 fadd=88297685 matmul=5fda48c5\n"),
    (at1024, later), (at1024, at1024 + at512), (at1024, at1024 + "[NV-GSP] math mismatch\n"),
    (math_drained, at512.replace("verified ms=1001", "drained")),
    (math_drained, math_drained.replace("drained", "incomplete")),
    (teardown + math_drained, math_drained + teardown), (at8, at8 + teardown),
    ("live drained", "live failed"), ("MMU unset", "MMU set"),
):
    assert old in math_log
    reject(math_log.replace(old, new, 1), f"{old!r} replaced with {new!r}", math=True)
for line in (at8, at512, at1024, math_drained):
    for key in ("issued", "retired", "wraps", "fadd", "matmul"):
        pos = line.index(key + "=") + len(key) + 1
        changed = line[:pos] + ("1" if line[pos] != "1" else "2") + line[pos+1:]
        reject(math_log.replace(line, changed), f"wrong {key} in {line}", math=True)
# Two FP16 scales of opposite signs, with distinct low and high nibbles.
packed = bytes((0x00, 0x38)) + bytes(range(0xf0, 0x100))
packed += bytes((0x00, 0xbc)) + bytes(range(16))
assert list(unpack_q4(packed)) == ([i / 2 for i in range(-8, 8)] + [3.5]*16
                                   + list(range(8, -8, -1)) + [8]*16)
reject(math_log, "missing tensor rounds", tensor=True)
reject(tensor_log, "tensor in math-only mode", math=True)
reject(math_log, "weights without --tensor", math=True, weights=Path("unused"))
reject(tensor_log.replace("source=fixture", "source=stories15M"), "missing GGUF", tensor=True)
repeat = round1.replace("round=1", "round=2").replace("reuse=0", "reuse=1")
for old, new in (
    (round2, repeat), (round1, round1 + round1), (round1, round1.replace("round=1", "round=0")),
    ("reuse=1", "reuse=0"), ("uploads=1", "uploads=2"), ("seed=71afce28", "seed=71afce29"),
    (wrap3, wrap3.replace("wraps=3", "wraps=2")),
    (tensor_drain, tensor_drain.replace("wraps=3", "wraps=2")),
    (at1024 + round1, round1 + at1024), (last + at1024 + round1, at1024 + round1 + last),
    (round2 + "[NV-GSP] live stop requested\n", "[NV-GSP] live stop requested\n" + round2),
    (round2, round2.replace("source=fixture", "source=stories15M")),
):
    assert old in tensor_log
    reject(tensor_log.replace(old, new, 1), f"tensor mutation {old!r}", tensor=True)
for line in (round1, round2):
    for key in ("tiled", "chain", "hmma", "q4", "weights"):
        pos = line.index(key + "=") + len(key) + 1
        changed = line[:pos] + "00000000" + line[pos+8:]
        reject(tensor_log.replace(line, changed), f"incorrect {key} hash", tensor=True)
reject(math_log, "diagnostics instead of projections", inference=counts)
reject(inference_log, "projections instead of diagnostics", math=True)
idle_log = (inference_log.replace(checkpoints, "")
            .replace(inference_drain, "[NV-GSP] inference drained completed=0 q4=0 fp32=0\n"
                                      "[NV-GSP] live drained bursts=0 issued=0 retired=0 fences=0 bytes=0\n")
            .replace("wraps=1", "wraps=0"))
reject(idle_log, "no projections", inference=(0, 0))
full_tile = (inference_log.replace(checkpoints, "[NV-GSP] inference completed=1 q4=0 fp32=1\n")
             .replace(inference_drain, "[NV-GSP] inference drained completed=1 q4=0 fp32=1\n"
                                       "[NV-GSP] live drained bursts=0 issued=46 retired=46 fences=47 bytes=0\n")
             .replace("wraps=1", "wraps=0"))
verify(full_tile, inference=(0, 1))
verify(resident_log, inference=resident_counts)
reject(inference_log, "no resident telemetry", inference=resident_counts)
reject(resident_log, "expected legacy stream", inference=counts)
for old, new in (
        ("q4k=255 q6k=254", "q4k=254 q6k=255"),
        ("uploads=2", "uploads=1"), ("bytes=354", "bytes=355"),
        ("hits=507", "hits=506"), ("releases=1", "releases=0"),
        (f"video={new_video}", f"video={old_video}"),
        ("issued=1021 retired=1021 fences=1530", "issued=1022 retired=1022 fences=1531")):
    assert old in resident_log
    reject(resident_log.replace(old, new, 1), f"resident mutation {old!r}", inference=resident_counts)
reject(full_tile, "negative projection count", inference=(-1, 2))
verify(inference_log.replace(checkpoints, dock + rx("100c", 40) + "\n" + checkpoints), inference=counts)
for old, new in (
    ("inference ready", "live queued"), (checkpoints, checkpoints + checkpoints),
    ("completed=4 q4=2 fp32=2", "completed=4 q4=0 fp32=4"),  # Q4 regressed
    ("completed=8 q4=4 fp32=4", "completed=8 q4=7 fp32=1"),  # FP32 regressed
    ("completed=2 q4=1 fp32=1", "completed=2 q4=1 fp32=0"),
    ("inference drained", "inference incomplete"), ("completed=509", "completed=510"),
    ("bursts=0", "bursts=1"), ("fences=2037", "fences=2036"), ("retired=1528", "retired=1527"),
    ("fences=2037 bytes=0", "fences=2037 bytes=1"),
    ("issued=1528 retired=1528 fences=2037", "issued=1527 retired=1527 fences=2036"),
    ("issued=1528 retired=1528 fences=2037", "issued=22907 retired=22907 fences=23416"),
    ("math drained issued=0", "math drained issued=8"), ("wraps=1", "wraps=0"),
    (teardown + inference_math, inference_math + teardown),
):
    assert old in inference_log
    reject(inference_log.replace(old, new, 1), f"inference mutation {old!r}", inference=counts)
for layers, text in selected.items():
    verify(text, selection=layers)
    reject(text, "expected flash dispatch", selection=layers, flash=True)
    # Captured on GB205. These totals include the score pass and its replay.
    if layers == 24:
        body, aux, flash, total, hits = 960, 768, 288, 40640, 31680
        issued, fences, wraps, kicks, grids = 8264, 8522, 123, 4604, 63168
    else:
        body, aux, flash, total, hits = 1792, 896, 336, 70912, 59136
        issued, fences, wraps, kicks, grids = 20246, 20504, 189, 6976, 97152
    chain = (f"[NV-GSP] compute batches={kicks} grids={grids} waits={grids-kicks}\n")
    wide = re.sub(r"\[NV-GSP\] prefill .*? input=",
                  "[NV-GSP] programs count=21 transfers=4\n"
                  f"[NV-GSP] tmma batches=4 rows=148 grids={body}\n"
                  f"[NV-GSP] flash batches=4 rows=148 grids={flash}\n"
                  f"[NV-GSP] prefill batches=4 rows=148 projections={body} auxiliary={aux} input=", text)
    wide = re.sub(r"drained completed=\d+ q4=\d+", f"drained completed={total} q4={hits}", wide)
    wide = re.sub(r"hits=\d+ releases=1", f"hits={total} releases=1", wide)
    wide = re.sub(r"bursts=0 issued=\d+ retired=\d+ fences=\d+",
                  f"bursts=0 issued={issued} retired={issued} fences={fences}", wide)
    wide = re.sub(r"\[NV-GSP\] math drained issued=0 retired=0 wraps=\d+",
                  chain + f"[NV-GSP] math drained issued=0 retired=0 wraps={wraps}", wide)
    assert f"{kicks} compute submissions" in verify(wide, selection=layers, flash=True)
    for old, new in ((chain, ""), (chain, chain*2), ("waits=", "waits=1"),
                     ("flash batches=4", "flash batches=3"), ("transfers=4", "transfers=3"),
                     ("tmma batches=4 rows=148", "tmma batches=4 rows=128")):
        assert old in wide
        reject(wide.replace(old, new, 1), "broken compute or flash record", selection=layers)
    reject(text, "no Tensor Core dispatch", selection=layers, tmma=True)
    marker = f"[NV-GSP] tmma batches=16 rows=128 grids={3840 if layers == 24 else 7168}\n"
    accelerated = text.replace("[NV-GSP] prefill ", marker + "[NV-GSP] prefill ")
    assert "16 Tensor Core batches" in verify(accelerated, selection=layers, tmma=True)
    for bad in (marker * 2, marker.replace("=16", "=20"), marker.replace("=128", "=148"),
                marker.replace("grids=", "grids=1")):
        reject(accelerated.replace(marker, bad), "wrong Tensor Core counts", selection=layers)
    reject(text, "wrong selection shape", selection=52-layers)
    reject(batched_log, "no GPU selection", selection=layers)
    for old, new in (
        ("selection steps=64", "selection steps=63"), ("grids=128", "grids=64"),
        ("readback=1024", "readback=38895616"), ("sequences=4", "sequences=2"),
        ("steps=128", "steps=64"), ("logits=38895616", "logits=77791232"),
        ("rows=148", "rows=74"), ("releases=1", "releases=2"),
    ):
        assert old in text
        reject(text.replace(old, new, 1), f"selection mutation {old!r}", selection=layers)
for old, new in (
    ("q6k=11776", "q6k=11775"), ("uploads=540", "uploads=539"),
    ("bytes=928424448", "bytes=928424447"), ("fences=20519", "fences=20535"),
    ("issued=20259 retired=20259", "issued=20243 retired=20243"), ("wraps=216", "wraps=215"),
):
    assert old in selected[28]
    reject(selected[28].replace(old, new, 1), f"large Qwen mutation {old!r}", selection=28)
reject(decoder_logs[12], "unknown layer count", decoder=10)
reject(decoder_logs[12], "mixed workload", decoder=12, capacity=True)
reject(capacity_log, "capacity instead of decoder", decoder=12)
reject(resident_log, "projection-only instead of decoder", decoder=12)
for layers, text in decoder_logs.items():
    verify(text, decoder=layers)
    reject(text, "wrong model", decoder=8 if layers != 8 else 6)
    reject(text, "decoder instead of capacity", capacity=True)
for old, new in (
    ("completed=94", "completed=1"), ("q4k=72 q6k=22", "q4k=71 q6k=23"),
    ("steps=67", "steps=64"), ("sequences=2", "sequences=1"), ("auxiliary=4891", "auxiliary=4824"),
    ("input=222976", "input=205824"), ("logits=8576000", "logits=8576536"), ("norms=153800", "norms=153600"),
    ("completed=6298", "completed=6297"), ("q4k=4824 q6k=1474", "q4k=4825 q6k=1473"),
    ("uploads=94", "uploads=95"), ("bytes=71281152", "bytes=71281153"), ("hits=6298", "hits=6204"),
    ("releases=1", "releases=0"), ("wraps=21", "wraps=12"), ("fences=1881", "fences=1814"),
    ("issued=1747 retired=1747 fences=1881", "issued=1746 retired=1746 fences=1880"),
    (f"video={large_video}", f"video={large_video+unit}"),
    (f"directory={large_dir}", f"directory={large_dir+unit}"), ("attribute=33554432", "attribute=201326592"),
):
    assert old in decoder_logs[12]
    reject(decoder_logs[12].replace(old, new, 1), f"decoder mutation {old!r}", decoder=12)
for old, new in (
    ("completed=310", "completed=240"), ("q4=240 fp32=0", "q4=239 fp32=1"),
    (" q8_0=70", ""), ("q8_0=70", "q8_0=69"), ("steps=138", "steps=64"),
    ("auxiliary=23322", "auxiliary=20010"), ("input=529920", "input=494592"),
    ("logits=83868672", "logits=83869776"), ("norms=351624", "norms=351232"),
    (" biases=221184", ""), ("biases=221184", "biases=110592"),
    ("completed=42780", "completed=33120"), ("q4=33120", "q4=33119"),
    (" q8_0=9660", ""), ("q8_0=9660", "q8_0=9659"),
    ("uploads=310", "uploads=240"), ("bytes=345920512", "bytes=201277440"),
    ("hits=42780", "hits=42470"), ("wraps=129", "wraps=83"),
    ("issued=9142 retired=9142 fences=9418", "issued=9136 retired=9136 fences=9412"),
    ("fences=9418", "fences=9280"),
):
    assert old in decoder_logs[24]
    reject(decoder_logs[24].replace(old, new, 1), f"Qwen mutation {old!r}", decoder=24)
reject(decoder_logs[24], "single-row prompt", batched=True)
reject(batched_log, "Stories with batches", batched=True, decoder=12)
reject(batched_log, "mixed profiles", batched=True, capacity=True)
for old, new in (
    ("completed=240 q4=240", "completed=310 q4=240"), ("q6k=0\n", "q6k=0 q8_0=0\n"),
    ("batches=10", "batches=9"), ("rows=74", "rows=80"), ("projections=2400", "projections=3100"),
    ("auxiliary=3216", "auxiliary=3360"), ("input=284160", "input=307200"),
    ("steps=64", "steps=138"), ("auxiliary=10816", "auxiliary=14032"),
    ("input=245760", "input=529920"), ("logits=38895616", "logits=83868672"),
    ("completed=22240", "completed=19840"), ("q4=17760", "q4=15360"),
    ("hits=22240", "hits=19840"), ("q8_0=4480", "q8_0=5180"),
    ("issued=8116 retired=8116 fences=8254", "issued=8106 retired=8106 fences=8234"),
    ("fences=8254", "fences=8244"), ("wraps=70", "wraps=64"),
):
    assert old in batched_log
    reject(batched_log.replace(old, new, 1), f"batched Qwen mutation {old!r}", decoder=24)
for old, new in (
    ("tiles=512", "tiles=511"), ("checked=2097152", "checked=2097151"), ("overflow=ENOSPC", "overflow=ok"),
    ("stale=ENOENT", "stale=ok"), ("[STORY] PASS", "[STORY] FAIL"), ("fp32=512", "fp32=0"),
    ("uploads=512", "uploads=511"), ("bytes=1073741824 hits=512", "bytes=1073741823 hits=512"),
    ("hits=512", "hits=511"), ("releases=1", "releases=2"), ("retired=23042", "retired=23041"),
    ("issued=23042 retired=23042 fences=23554", "issued=23041 retired=23041 fences=23553"),
):
    assert old in capacity_log
    reject(capacity_log.replace(old, new, 1), f"capacity mutation {old!r}", capacity=True)
print("Native NVIDIA firmware, CAB5, SM120, persistent FP32, tensor, projection, decoder and capacity checks passed")
