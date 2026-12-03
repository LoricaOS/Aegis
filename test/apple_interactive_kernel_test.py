#!/usr/bin/env python3
"""RAM-fed real interactive stsh over an owned software PTY."""
import os
os.environ["APPLE_ROOTFS_TEST_BUILD"] = "build/appleinteractive"
from apple_rootfs_kernel_test import case

case()
case(high=True, native=True)
