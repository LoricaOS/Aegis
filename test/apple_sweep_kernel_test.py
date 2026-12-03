# One boot, every gate. Reuses the rootfs/suite harness, which additionally
# asserts the per-gate s_* fields when the build is applesweep.
import os
os.environ["APPLE_ROOTFS_TEST_BUILD"] = "build/applesweep"
from apple_rootfs_kernel_test import case
case()
case(high=True, native=True)
print("SWEEP PASS: every gate reported in one boot")
