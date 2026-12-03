#!/usr/bin/env python3
"""Same runtime workload/timing definitions, with explicit I-cache-on admission."""
import hashlib
import os
from pathlib import Path
os.environ["APPLE_ROOTFS_TEST_BUILD"] = "build/appleicache"
from apple_runtime_kernel_test import run

expected = "778775527f1b0ef069998f04baca426fa05415fe98d48977cc61efcb1e587fa5"
actual = hashlib.sha256(Path("build/appleicache/suite.elf").read_bytes()).hexdigest()
assert actual == expected, "Fixture differs from native cache-off baseline; comparison is not controlled"
print("PASS: workload ELF byte-identical to the native cache-off baseline")
run()
