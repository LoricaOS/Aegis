#!/usr/bin/env python3
"""Actual rootfs ownership validator plus shared SHA-256 against hashlib."""
import ctypes as C
import hashlib
from pathlib import Path
import subprocess
import tempfile
import sys
from apple_memory_handoff_test import ROOT, PREFIX, function

main = r'''
int main(int argc, char **argv) {
    assert(argc == 2);
    uint64_t high = 1ULL << 40;
    struct apple_kernel_handoff h = {
        .magic=APPLE_KERNEL_HANDOFF_MAGIC,
        .loader_phys=high, .loader_size=208ULL*1024*1024,
        .kernel_phys=high+2ULL*1024*1024, .kernel_size=4ULL*1024*1024,
        .arena=high+80ULL*1024*1024, .arena_size=APPLE_BOOT_ARENA_SIZE,
        .rootfs_phys=high+8ULL*1024*1024, .rootfs_size=64ULL*1024*1024,
        .fb={high+256ULL*1024*1024,640*480*4,640,480,640*4,FDT_FB_XRGB8888},
    };
    const char *n=argv[1];
    if(!strcmp(n,"foreign-module")) h.rootfs_phys=high+h.loader_size;
    else if(!strcmp(n,"wrapped-module")) h.rootfs_phys=UINT64_MAX-4095;
    else if(!strcmp(n,"unaligned-module")) h.rootfs_phys++;
    else if(!strcmp(n,"short-module")) h.rootfs_size-=4096;
    else if(!strcmp(n,"kernel-overlap")) h.rootfs_phys=h.kernel_phys;
    else if(!strcmp(n,"arena-overlap")) h.rootfs_phys=h.arena;
    else if(!strcmp(n,"oversized-image")) h.loader_size=257ULL*1024*1024;
    else assert(!strcmp(n,"valid"));
    apple_memory_prepare(&h);
    assert(!strcmp(n,"valid") && admitted==1 && mapping_count==6);
    assert(mappings[3].pa==h.arena && mappings[3].size==128ULL*1024*1024);
    assert(mappings[5].pa==h.rootfs_phys && mappings[5].size==h.rootfs_size);
    assert(mappings[5].flags==VMM_FLAG_NX); /* reserved RO/NX, never usable PMM */
}
'''
with tempfile.TemporaryDirectory(prefix="aegis-rootfs-host-") as directory:
    source=(ROOT/"kernel/arch/arm64/apple/kernel_memory.c").read_text()
    body="\n".join(function(source,n) for n in ("inside","mapping","apple_memory_prepare"))
    prefix="#define APPLE_ROOTFS_CHECKPOINT 1\n"+PREFIX.replace("mappings[5]","mappings[6]")
    path=Path(directory)/"check.c"; binary=path.with_suffix("")
    path.write_text(prefix+body+main)
    subprocess.run(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-I",str(ROOT),
                    str(path),"-o",str(binary)],check=True)
    for case in ("valid","foreign-module","wrapped-module","unaligned-module","short-module",
                 "kernel-overlap","arena-overlap","oversized-image"):
        result=subprocess.run([str(binary),case],capture_output=True,text=True)
        assert result.returncode==(0 if case=="valid" else 77),(case,result.stderr)
    lib=Path(directory)/"sha.so"
    subprocess.run(["cc","-O2","-shared","-fPIC",str(ROOT/"kernel/fs/cryptroot_crypto.c"),
                    "-o",str(lib)],check=True)
    sha=C.CDLL(str(lib)).cryptroot_sha256
    sha.argtypes=[C.c_void_p,C.c_uint32,C.c_void_p]
    for data in (b"",b"abc",bytes(range(256)),b"a"*1000000,
                 (Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/"build/applerootfs/rootfs.bin").read_bytes()):
        output=C.create_string_buffer(32)
        sha(C.create_string_buffer(data),len(data),output)
        assert output.raw==hashlib.sha256(data).digest()
print("PASS: 8 rootfs ownership/refusal cases and shared SHA-256 vectors/full image")
