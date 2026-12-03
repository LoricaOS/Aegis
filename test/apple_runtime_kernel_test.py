#!/usr/bin/env python3
"""Real EL0 preemption + blocking/lifecycle, and independent timing QR."""
import os
import tempfile
from pathlib import Path
os.environ.setdefault("APPLE_ROOTFS_TEST_BUILD", "build/appleruntime")
from apple_rootfs_kernel_test import case, BUILD, SYMS
from apple_preempt_fixture import adapt

def run():
    for high in (False, True):
        with tempfile.TemporaryDirectory(prefix="aegis-runtime-gic-") as directory:
            build = Path(directory)
            adapt(BUILD, build, SYMS, interrupt="apple_runtime_interrupt",
                  schedule="apple_runtime_schedule")
            case(high=high, native=high, build=build)

if __name__ == "__main__":
    run()
