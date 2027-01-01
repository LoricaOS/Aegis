#!/usr/bin/env python3
"""A timing result requires a complete successful guest run and comparable inputs."""
import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "bench", Path(__file__).resolve().parents[1] / "tools/bench-runtime.py")
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)

LOG = """[CMDLINE] OK: boot=text
[cpu0 t0.02] [SCHED] OK: fair scheduler started, 3 tasks
[SMAP] OK: supervisor access prevention active
[SMEP] OK: supervisor mode execution prevention active
[TSC] OK: monotonic clock TSC-based, 4700 MHz (invariant=0)
[SMP] OK: 2 CPUs online
[CAP_POLICY] OK: anchor/protected-tree invariant holds (3 anchors)
[BENCH] getpid 120000 19200000
[BENCH] stat 2500 21500000
[BENCH] PASS 2 0
[cpu1 t1.18] [INIT] PID 1 exited with status 0 — halting
[cpu1 t1.18] [AEGIS] System halted.
"""


class RuntimeTests(unittest.TestCase):
    def test_verdict(self):
        rows, mhz, features, boot = bench.parse(LOG, "a", 2)
        self.assertEqual(boot, {"cmdline": "boot=text", "scheduler": "fair"})
        self.assertEqual(rows, {"getpid": (120000, 19200000), "stat": (2500, 21500000)})
        self.assertEqual((mhz, features), (4700, {"SMAP": True, "SMEP": True}))
        for line in LOG.splitlines(keepends=True):
            with self.subTest(missing=line), self.assertRaises(SystemExit):
                bench.parse(LOG.replace(line, ""), "a", 2)
        for bad in ("[PANIC]", "EARLY FAULT", "[PMM] FAIL", "[BENCH] FAIL 9 0",
                    "[BENCH] extra 1 1", "[BENCH] stat 2500 42", "[BENCH] ???"):
            with self.subTest(extra=bad), self.assertRaises(SystemExit):
                bench.parse(LOG + bad, "a", 2)
        for old, new in (("2 CPUs", "1 CPUs"), ("status 0", "status 1"), ("PASS 2", "PASS 1"),
                         ("2500", "0"), ("21500000", "0"), ("stat", "getpid")):
            with self.subTest(old=old), self.assertRaises(SystemExit):
                bench.parse(LOG.replace(old, new), "a", 2)

    def compare(self, boots, guests=("x", "x")):
        images = [dict(guest_sha256=h, tsc_mhz=[], batches_ns=[]) for h in guests]
        args = ["bench", "a", "--compare", "b", "--runs", "2"]
        with patch.object(sys, "argv", args), patch.object(bench, "image_info", side_effect=images), \
                patch.object(bench, "run", side_effect=boots) as run, \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            bench.main()
        return [str(call.args[0]) for call in run.call_args_list]

    def test_comparisons(self):
        sample = bench.parse(LOG, "a", 2)
        self.assertEqual(self.compare([sample] * 4), ["a", "b", "b", "a"])
        with self.assertRaisesRegex(SystemExit, "2"):
            self.compare([], guests=("x", "y"))
        for change in (LOG.replace("2500", "2501"), LOG.replace("SMAP] OK", "SMAP] WARN"),
                       LOG.replace("fair scheduler", "rr scheduler"),
                       LOG.replace("boot=text", "boot=text nocow")):
            with self.assertRaises(SystemExit):
                self.compare([sample, bench.parse(change, "b", 2)])


if __name__ == "__main__":
    unittest.main()
