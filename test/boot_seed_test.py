#!/usr/bin/env python3
"""FDT seed boundary and full-input CSPRNG absorption; public test vectors only."""
import ctypes as C
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
def w(n): return struct.pack(">I", n)
def node(name, contents):
    text = name.encode() + b"\0"
    return w(1) + text + bytes(-len(text) % 4) + contents + w(2)
def prop(data): return w(3) + w(len(data)) + w(0) + data + bytes(-len(data) % 4)
def tree(contents, suffix=b""):
    data = node("", contents) + suffix + w(9)
    names = b"rng-seed\0"
    return struct.pack(">10I", 0xd00dfeed, 56 + len(data) + len(names), 56,
                       56 + len(data), 40, 17, 16, 0, len(names), len(data)) + bytes(16) + data + names

with tempfile.TemporaryDirectory(prefix="aegis-boot-seed-") as directory:
    lib = Path(directory) / "fdt.so"
    wrapper = Path(directory) / "fdt_check.c"
    wrapper.write_text('#include "' + str(ROOT / "kernel/arch/arm64/fdt.c") + '''"
int test_seed_cached(const uint8_t *seed, uint32_t len) {
    if (!len || len > sizeof(s_buf)) return -1;
    for (uint32_t i = 0; i <= sizeof(s_buf) - len; i++) {
        uint32_t j = 0;
        while (j < len && s_buf[i + j] == seed[j]) j++;
        if (j == len) return 1;
    }
    return 0;
}
''')
    subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                    "-DFDT_HOSTTEST", str(wrapper), "-o", str(lib)], check=True)
    f = C.CDLL(str(lib))
    f.fdt_ingest.argtypes = [C.c_void_p, C.c_uint32]
    f.fdt_take_boot_seed.argtypes = [C.c_void_p, C.c_uint32]
    f.test_seed_cached.argtypes = [C.c_void_p, C.c_uint32]
    tests = 0
    def check(blob, expected=None, capacity=128):
        global tests
        tests += 1
        source = C.create_string_buffer(blob)
        f.fdt_ingest(source, len(blob))
        output = C.create_string_buffer(bytes([0xa5]) * 128)
        n = f.fdt_take_boot_seed(output, capacity)
        assert n == (len(expected) if expected is not None else 0)
        assert output.raw[:128] == (expected + bytes([0xa5]) * (128 - len(expected))
                                   if expected is not None else bytes([0xa5]) * 128)
        assert source.raw[:len(blob)] == blob, "source firmware blob was modified"
        if expected is not None:
            assert f.test_seed_cached(C.create_string_buffer(expected), len(expected)) == 0
        assert f.fdt_take_boot_seed(output, capacity) == 0, "seed must not replay"
    for length in (64, 128):
        seed = bytes(range(length))
        check(tree(node("chosen", prop(seed))), seed)
    for length in (0, 1, 32, 63, 65, 127, 129):
        check(tree(node("chosen", prop(bytes(range(length))))))
    seed = bytes(range(64))
    for blob in (
        tree(node("chosen", b"")), tree(prop(seed)),
        tree(node("other", node("chosen", prop(seed)))),
        tree(node("chosen", node("nested", prop(seed)))),
        tree(node("chosen", prop(seed) * 2)),
        tree(node("chosen", prop(seed)) * 2),
        tree(node("chosen", prop(bytes(64)))),
        tree(node("chosen", prop(bytes([0xff]) * 64))),
        tree(node("chosen", prop(seed)), suffix=w(123)),
        tree(node("chosen", prop(seed)) + node("bad", w(3) + w(0xfffffff0) + w(0))),
        tree(node("chosen", node("child", b"") + prop(seed))),
    ):
        check(blob)
    check(tree(node("chosen", prop(seed))), capacity=63)
    print(f"PASS: {tests} seed path/size/duplicate/structure/refusal/replay cases")

    # Compile the actual RNG with only arch/printk/spinlock and hardware probes
    # mocked. Exercise public fixed inputs, not production-generated secrets.
    text = (ROOT / "kernel/core/random.c").read_text()
    for header in ('#include "random.h"', '#include "printk.h"', '#include "arch.h"', '#include "spinlock.h"'):
        text = text.replace(header, "")
    begin = text.index("#if defined(__x86_64__)")
    end = text.index("\n#endif", begin) + len("\n#endif")
    text = text[:begin] + """
static int hw_rng_supported(void) { return 0; }
static int hw_rng_read(uint64_t *p) { (void)p; return 0; }
""" + text[end:]
    prefix = r'''
#include <stdint.h>
#include <stddef.h>
#include <assert.h>
#include <string.h>
typedef int spinlock_t;
typedef unsigned long irqflags_t;
#define SPINLOCK_INIT 0
#define printk(...) ((void)0)
static uint64_t arch_get_cycles(void) { return 7; }
static uint64_t arch_get_ticks(void) { return 0; }
static irqflags_t spin_lock_irqsave(spinlock_t *p) { (void)p; return 0; }
static void spin_unlock_irqrestore(spinlock_t *p, irqflags_t f) { (void)p; (void)f; }
'''
    main = r'''
int main(void) {
    uint8_t seed[128], baseline[32], output[32], guard[32];
    for (unsigned i=0;i<128;i++) seed[i]=(uint8_t)i;
    memset(output,0xa5,sizeof(output)); memcpy(guard,output,sizeof(output));
    assert(random_seed_boot(seed,64)==-11);
    random_init();
    assert(random_get_bytes(output,sizeof(output))==-11 && !memcmp(output,guard,32));
    assert(random_seed_boot(NULL,64)==-22);
    assert(random_seed_boot(seed,63)==-22 && random_seed_boot(seed,129)==-22);
    assert(random_seed_boot(seed,64)==0 && random_is_ready());
    assert(random_get_bytes(baseline,32)==0);
    assert(random_seed_boot(seed,64)==-11);
    for (unsigned i=0;i<128;i++) {
        /* Test harness resets static state to model distinct cold boots. */
        s_rng_ready=0; s_initialized=0; s_boot_seeded=0;
        random_init(); seed[i]^=1;
        assert(random_seed_boot(seed,128)==0);
        assert(random_get_bytes(output,32)==0);
        seed[i]^=1;
        s_rng_ready=0; s_initialized=0; s_boot_seeded=0;
        random_init();
        assert(random_seed_boot(seed,128)==0);
        uint8_t same[32]; assert(random_get_bytes(same,32)==0);
        assert(memcmp(output,same,32)); /* every supplied seed byte influences key */
    }
}
'''
    source = Path(directory) / "rng.c"
    source.write_text(prefix + text + main)
    binary = source.with_suffix("")
    subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    str(source), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
    print("PASS: actual CSPRNG refuses unseeded/replayed inputs; all 128 input bytes affect output")
