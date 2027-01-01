#!/usr/bin/env python3
"""Regenerate GB205 tensor programs using ptxas 12.8.93 and GNU objcopy.

Use --check to compare with the checked-in header. Supply --cubins DIR
to read each PROGRAMS entry's <name>.cubin assembled on another host.
"""
import argparse
from hashlib import sha256
from pathlib import Path
from shutil import which
import struct
import subprocess
import tempfile

TOOLS = Path(__file__).resolve().parent
HEADER = TOOLS.parent / "kernel/drivers/nvidia/gsp_gemm_code.h"
# Pin each source and the complete cubin, including launch metadata. Changes
# require reviewing the constant bank, register count, shared memory and spills.
PROGRAMS = {
    "tiled": (39, "1223f9445084789185857d490e59bab40de2072905dff0d603586e736d19255f",
              "8dffd08bed5a5f9dcf8d9ea99f1d778c80522a3027dfc19b921e07856fef5dd2"),
    "tensor": (37, "22a9fb529d798568df3df671495e97b43d52fc076764596872e3952d3885c03e",
               "a1ddefec6e65a0492441aa36359d25c4e0967bf210926b76649a0630a0f494f3"),
    "quant": (30, "598f96deb49c4928fcb6b51992cb79fa458f1dcac74761d6c36d167397906314",
              "ff727d5ec14de1a991dc093c2eb7eca30b515cdc3d57a894b7eefc5029c97bb7"),
    "q4_k": (26, "8cb39b76572949b44fe9d008a5b49e1b77193073b4d4c61b76b7fe61d5c8131a",
             "6b5f6b091d83594ea48eb1a37b311269d497d95e4bac0de2ac8d151414d3e6df"),
    "q6_k": (38, "093fdbfbdff136a2d980d1d0d43698c7b71aa6cc3d6e5df0dc0c7f524d28253e",
             "895e95eac5fe608b04e7c80f6121e71985b296dc92fd93a1546f63259df56ba5"),
    "swiglu": (12, "dd07e40022e0ee2e55a85237c8e13fd0639e65de963fb8bc9a6488f54e511533",
               "c8671b3bfef41af7fbc88214ea694d308fe2390598c4585ececbaf4bf1fccd8b"),
    "norm": (28, "61922b0d32d44b947fd3f2499fa23d8abcbb1e19f916665666c5d577b84d9fb7",
             "b754cd3514aaea1689a2351dbc7abf3744f12a76b478f0de45f3dac3f180ae37"),
    "residual": (12, "1fc3699c47dd0fc0cc80590d0b618fb799ecbed897c244eff23d028ccb854c60",
                 "1bd29cc460d5163917e9eca00c3ce00f11ff0daa32471f415ac0634b61dec660"),
    "attention": (40, "9164c4c8ed0bd62da5b7730496bdf8ae970731bbbd005f771a1dd6998ce64c40",
                  "1c332d13b2261cae689b7fbc93e71caa1a653445759c96dba0300bab4cec00d6"),
    "gqa": (37, "49413b3bb07b9ad1d2568ba69ccc94903e45dd7f21b00a37167e8ba27164499a",
            "5bf96d4c62b6cb4152865a6752e546e7597b5a3b86b9c34814b46ae2a86f0102"),
    "q8_0": (39, "fab8e5b47e3ac91d3cdd50a7e856cce629439b51abd4adfeae88f9ed780c4c92",
             "90f6b376154e224f491e7458ddedbcffcf1e722383026a02020bb88ae9fdd007"),
    "q4_0": (40, "11d732f24b381913d6d1f99b4ef0a3e0c1e5c339beb9349603e8a72941b2bd99",
                 "a6bfa4cf4ff1add35d95cac7ad30cc0284c85f049f856927c20e68d77b4bfa04"),
    "batch": (39, "cff181d51f50032668cfbe4f7f1a72e745ac1d9b5bd810ebaac32f176ffd0fe1",
              "6a6ff8cdbbbfcc0c189907f1da74303b0dc4327df61a434aad2dab8f7de4d298"),
    "bias": (12, "c6e58f19cd24755f3e1203d7bd0e3f533bff80ee9b324039c3a9832c2bfcf412",
             "5ee7dd07333a220016d5ec3ccfe77f454eb8772d03a29d01f32a8ae51b11c2f7"),
    "gqa128": (55, "a26a76e364be8f12776366a078979611c8c7462de05ae6112b3411a982d23dd9",
                   "ce88edad7999c370ac378a31be5c4625b833a3fc97831603b1b59efc42ca5528"),
    "argmax": (16, "e19c66d7c81244e222ab84aeb12287231d9f5a756a9bbdbab8aa4a3af6a5f544",
                   "5ddd77e26b49936359d0efcec40e3103bf1592198ed8e157a77801d62e877b51"),
    "split64": (39, "b10b7f491752161595c31be67b993e7af745f8caa8c2f1c6c17886fe0f3a7b74",
                    "207146ad68e6fbe8e8ecf798278ec593ebc04c2b5c400550f653c978a0e2dbda"),
    "split128": (55, "cb091dff14c80d8ca16c78309d93c22c9922c0babc12933f72f714daf4a93c98",
                     "29b55432b77db62e46ee9f7dbf0c5a3cef6374cafdcc7e75d6aeb9d2636c9016"),
    "merge": (28, "764fffd7717b0004eb7f543a73dc70ca3953611103baf5817798be6aaed65bad",
                  "c8c9ebb851385521b3c85c2e2dcf95e0efc38a61ab92b9b0df38af717b4f31c4"),
    "tmma": (48, "7729e3914614343adc262ca4f65625ddff96217e52d53a46e03d93f3badf8798",
                 "cf655b033e375e184c2a246bd4f14d9e22ac3971a1cbb037515b91120ce6a362"),
    "panel": (104, "1c25c2c541af9b8b9f4dbbbb960302f077073916ba7fd9075463ddd6e5c918cc",
                 "663847bb4d58d0c1c7deed7c1685cb56c6133fc81741f72339924f93dbe2fe71"),
    "mha64": (72, "9225dd32dfb7a5d61f7b5286e3f2022db1ce115b4dd4a1e4dfcf0799aa293bc9",
                 "97a02ea84a80f5cf2fdc112621d30f4b01c3be8fbc79f18c570f524024187b95"),
    "mha128": (128, "df295e032707784d275d4b130775ec28a3b650dd6b195cf53b9200f94216c026",
                 "1ddfb7aafe2be96b7d1855031b10022dbf13dff65b5766bb038cf6a3b6f1ec41"),
    "q8dot": (40, "5334fac435d02f7420a2a9aaff7b1519fb28c81bd32d7cec308fb5fc55d94f06",
                  "4f6a8feffb41888e5d2b3b9a5aa65ace7a34a1a8b540789bd81d5db83434ec90"),
    "q4dot": (39, "46124574a4c46e424a5d5f423f4ebdfc57715c4e2fc52f10fc30c899976f026c",
                  "4cd4b3b7898e6ff95ed453ceebee520436fdf80f6ca81539d7176edd2717f117"),
    "bf16dot": (19, "5d8285083ebbdddebba79027e79c1e07186f1f625079076a05f082bf9e16b720",
                  "1902e0634997368ea00b27adccd6859d284e235361deb4c646c65fb73fa80ce7"),
    "q4act": (22, "0d68f5dcd711fc184b582071584657e83ff512d8a8a5e29ad6056c2d7f56df3b",
                  "28f7bfe427a236abc45152de9d7b5b51ca05bade132a26605e8be9916cf00213"),
    "q4gdn": (31, "ef969c515edc294c8ab5380507a7006925f05d736d32c7102259f7fef2ca7196",
                  "8370076f7528dad443f9e6e6704775405cd450448ea50d094a5b9fce30c8bb42"),
    "q4attn": (30, "9853c2f3b6621bf7da070f51544f5f8ae8299443620034780b8cc4ec45e19766",
                   "3dad6961e04aca925fd6935f8d9566c93c301d09bd11eaaccb08064fb8e9492d"),
    "prepare": (25, "5c088b008d2fb17a906cff09c9c9ca0d037720ac23fb4b5572f7f6b56d9a264a",
                    "1a274249623165a46193d173bf031653c7261ee4b783972e52f7307c629d38fe"),
    "flash64": (72, "592d4874a53339e8e354f461a223a037ea6830aad470a24cf0f089686952eb43",
                    "db4d44d5ce1b4be66ae33ecec1d2b2bc99a16158cd3fc0d16245db18660870fb"),
    "flash128": (72, "ca1237002d4f1b0fa95adcc80131684ed1c483dc03462d7ee73acb1032b80578",
                     "24ac8f045bdcbf699629463fe41858ac1515aa7597d3aa36d18ac1a42b543e85"),
    "pack": (28, "66101736dc1775f7409d1e816d56e654a4cb3c485222c9f8b61d88b993645fd5",
                 "ad3801f6899ebd0b93984740c23ffbaaf1232a0e791bf5c724d13c308b6d6f07"),
    "combine": (26, "6ce526a0b245fd8bb2d49f8a1995dc7be58ec7132f30789137426545217f8371",
                    "7c6fbc034e734c459bf4129d34676a17da8f2de1f747bc70c442d0c0c59b50a4"),
}


def render(tmp, cubins):
    lines = ["/* Generated by tools/nvidia-gemm.py from SM120 PTX with ptxas 12.8.93. */",
             "#pragma once", "#include <stdint.h>"]
    for name, (regs, source_hash, image_hash) in PROGRAMS.items():
        source = TOOLS / f"nvidia-{name}.ptx"
        if sha256(source.read_bytes()).hexdigest() != source_hash:
            raise SystemExit(f"review updated PTX and launch metadata for {source}")
        cubin = (cubins or tmp) / (name + ".cubin")
        if not cubins:
            subprocess.run(["ptxas", "-arch=sm_120", "-O3", "-v", "-o", cubin, source], check=True)
        if sha256(cubin.read_bytes()).hexdigest() != image_hash:
            raise SystemExit(f"unexpected {cubin}, use ptxas 12.8.93 for SM120")
        binary = tmp / (name + ".bin")
        subprocess.run([which("x86_64-elf-objcopy") or "objcopy", "-I", "elf64-little", "-O", "binary",
                        "--only-section=.text.aegis_" + name, cubin, binary], check=True)
        code = binary.read_bytes()
        capacity = 8192 if name in ("panel", "mha64", "mha128", "q4act") else 4096
        if not 0 < len(code) <= capacity or len(code) % 16:
            raise SystemExit(f"invalid instruction size for {name}")
        lines.extend(["", f"#define NV_{name.upper()}_REGISTERS {regs}u",
                      f"static const uint32_t nv_{name}_code[] = {{"])
        for words in struct.iter_unpack("<4I", code):
            lines.append("    " + ", ".join(f"0x{word:08x}u" for word in words) + ",")
        lines.append("};")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cubins", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as path:
        text = render(Path(path), args.cubins)
    if args.check:
        if HEADER.read_text() != text:
            raise SystemExit(f"stale {HEADER}")
    else:
        HEADER.write_text(text)
