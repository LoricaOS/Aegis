"""Extract kernel C and run host fixtures with privileged operations stubbed."""

import os
from pathlib import Path
import re
import subprocess
import tempfile


# Many host checks use assert, sometimes around the actual test operation.
if not __debug__:
    raise SystemExit("Aegis host tests require assertions. Remove -O and PYTHONOPTIMIZE.")

ROOT = Path(__file__).resolve().parents[1]
_NON_CODE = re.compile(r"""/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'""", re.S)
_BRACE = re.compile("[{}]")


def _code(source):
    # Keep byte positions aligned with the original text.
    return _NON_CODE.sub(lambda m: " " * len(m[0]), source)


def _end(code, opening):
    depth = 0
    for brace in _BRACE.finditer(code, opening):
        depth += 1 if brace[0] == "{" else -1
        if depth == 0:
            return brace.end()
    raise ValueError(f"unterminated C block at offset {opening}")


def function(source, name):
    """Return a definition, ignoring braces and signatures in comments or strings."""
    code = _code(source)
    match = re.search(rf"(?m)^\w[\w *]*?\s*\b{re.escape(name)}\s*\([^;{{}}]*\)\s*\{{", code)
    if not match:
        raise ValueError(f"missing C function {name}")
    return source[match.start():_end(code, match.end() - 1)] + "\n"


def enclosing_block(source, anchor):
    """Return the innermost block containing one unambiguous statement."""
    code = _code(source)
    if code.count(anchor) != 1:
        raise ValueError(f"expected one occurrence of {anchor!r}")
    stack = []
    for brace in _BRACE.finditer(code, 0, code.index(anchor)):
        if brace[0] == "{":
            stack.append(brace.start())
        else:
            stack.pop()
    if not stack:
        raise ValueError(f"no enclosing block for {anchor!r}")
    return source[stack[-1]:_end(code, stack[-1])]


def kernel_function(path, name):
    return function((ROOT / path).read_text(), name)


def run_host_c(source, *flags):
    """Build an isolated fixture with assertions enabled and return its output."""
    with tempfile.TemporaryDirectory(prefix="aegis-host-") as tmp:
        exe = Path(tmp) / "check"
        subprocess.run([os.getenv("HOSTCC", "cc"), "-std=c11", "-Wall", "-Wextra",
                        "-Werror", *flags, "-UNDEBUG", "-x", "c", "-", "-o", exe],
                       input=source, text=True, check=True, timeout=30)
        return subprocess.check_output([exe], text=True, timeout=10)
