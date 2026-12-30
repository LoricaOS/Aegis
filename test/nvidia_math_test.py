#!/usr/bin/env python3
"""Check the SM120 FP32 code and launch metadata without requiring CUDA."""
from hashlib import sha256
import struct

from c_source import ROOT, run_host_c


source = (ROOT / "tools/nvidia-math.ptx").read_bytes()
assert sha256(source).hexdigest() == "d5bb579bc34e8c9665b67a859c90bc3b237951f61f856cedb5e372c63bb47679"
programs = run_host_c(r"""
#include <stdio.h>
#include "gsp_math_code.h"
_Static_assert(NV_MATH_THREADS == 128, "EIATTR_REQNTID");
_Static_assert(NV_MATH_ARGS_OFFSET == 0x380, "EIATTR_PARAM_CBANK");
_Static_assert(NV_MATH_CBUF_BYTES == 1024, "924 bytes rounded up to 256");
_Static_assert(NV_FADD_REGISTERS == 12 && NV_MATMUL_REGISTERS == 40, "EIATTR_REGCOUNT");
_Static_assert(NV_MATMUL_WIDTH == 16, "row stride in floats");
_Static_assert(sizeof(nv_fadd_code) == 512, ".text.aegis_fadd");
_Static_assert(sizeof(nv_matmul_code) == 1280, ".text.aegis_matmul");

static void dump(const uint32_t *words, size_t n)
{
    const unsigned char *code = (const unsigned char *)words;
    for (size_t i = 0; i < n; ++i)
        printf("%02x", code[i]);
    putchar('\n');
}

int main(void)
{
    dump(nv_fadd_code, sizeof(nv_fadd_code));
    dump(nv_matmul_code, sizeof(nv_matmul_code));
}
""", "-I", str(ROOT / "kernel/drivers/nvidia"))
add, product = map(bytes.fromhex, programs.splitlines())
assert sha256(add).hexdigest() == "7f76fa45a7c325b8afcf9a197fe3ba6e344a272d4ad435cc6d0237e148470d7a"
assert sha256(product).hexdigest() == "7980a059736b27b33063cc6df5933a571ca8ad966fe639ae77b941d23f1245ff"

# nvdisasm on ptxas 12.8.93 output shows one FADD and a fully unrolled
# dot product of sixteen FFMA instructions in separate entry points.
for code, fadd, ffma in ((add, 1, 0), (product, 0, 16)):
    ops = [op for op, in struct.iter_unpack("<H14x", code)]
    assert ops.count(0x7221) == fadd and ops.count(0x7223) == ffma
print("SM120 FP32 vector add and matrix program bytes, arithmetic and launch metadata verified")
