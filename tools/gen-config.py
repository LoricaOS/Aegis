#!/usr/bin/env python3
"""Generate the kernel's Make and C configuration with kconfiglib."""

import argparse
from pathlib import Path

import kconfiglib


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", help="configs/<tier>_defconfig or an existing .config")
    args = parser.parse_args()

    kc = kconfiglib.Kconfig("Kconfig")
    kc.load_config(args.config)
    Path("build/generated").mkdir(parents=True, exist_ok=True)
    kc.write_config(".config")
    kc.write_autoconf("build/generated/autoconf.h")
    auto = Path("build/auto.conf")
    kc.write_config(str(auto), save_old=False)

    # kconfiglib skips unchanged files. A comment-only edit can leave
    # auto.conf stale and trigger kconf. Unity builds also depend on it.
    newest_input = max(Path(p).stat().st_mtime_ns for p in ("Kconfig", ".config"))
    if auto.stat().st_mtime_ns < newest_input:
        auto.touch()
