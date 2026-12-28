#!/usr/bin/env python3
"""Check the compiled-in SM 12.0 program against known ptxas 12.8.93 output."""
from hashlib import sha256

from c_source import ROOT, run_host_c


# Keep this test runnable without CUDA. For a fresh assembly and full cubin
# metadata check, also run python3 tools/nvidia-vector.py --check.
source = (ROOT / "tools/nvidia-vector.ptx").read_bytes()
assert sha256(source).hexdigest() == "4f0d6e5a043e3806f6dccc900f7de4d1613db6f39be864e8bf35e97573ecd0fe"
code = run_host_c(r"""
#include <stdio.h>
#include "gsp_vector.h"
_Static_assert(NV_VECTOR_THREADS == 128, "EIATTR_REQNTID");
_Static_assert(NV_VECTOR_REGISTERS == 12, "EIATTR_REGCOUNT");
_Static_assert(NV_VECTOR_ARGS_OFFSET == 0x380, "EIATTR_PARAM_CBANK");
_Static_assert(NV_VECTOR_CBUF_BYTES == 1024, "924 bytes rounded up to 256");
_Static_assert(sizeof(nv_vector_code) == 512, ".text.aegis_add");

int main(void) {
    const unsigned char *code = (const unsigned char *)nv_vector_code;
    for (size_t i = 0; i < sizeof(nv_vector_code); i++)
        printf("%02x", code[i]);
    return 0;
}
""", "-I", str(ROOT / "kernel/drivers/nvidia"))
assert sha256(bytes.fromhex(code)).hexdigest() == "476d4a9616543ce0ad6b50876475fcda43aa793f074e37596212bf08fd90591c"
print("NVIDIA SM120 vector source, executable bytes and launch constants verified")
