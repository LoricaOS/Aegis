#!/usr/bin/env python3
"""Real vigil boot-mode discovery; no diagnostics, children or input."""
import os
os.environ["APPLE_ROOTFS_TEST_BUILD"] = "build/applebootstrap"
from apple_rootfs_kernel_test import case
case()
case(high=True, native=True)
