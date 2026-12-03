#!/usr/bin/env python3
"""Public-vector DTB seed, real shared startup stack and EL0 ABI validation."""
import os
os.environ["APPLE_USER_TEST_BUILD"] = "build/appleinit"
from apple_user_kernel_test import case, mutate

case()
case(el2=False)
case(high=True, native=True)
case(pan=True)
case(seed="missing", failure=11)
case(seed="short", failure=11)
case(seed="zero", failure=11)
mutate("missing-fault")
mutate("wx-elf")
