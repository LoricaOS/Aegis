#!/usr/bin/env python3
"""Normal real-vigil process, musl startup, exact bootstrap caps and main log."""
import os
os.environ["APPLE_ROOTFS_TEST_BUILD"]="build/applevigil"
from apple_rootfs_kernel_test import case
case()
case(high=True,native=True)
