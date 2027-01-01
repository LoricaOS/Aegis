#!/usr/bin/env python3
"""Check SM120 matrix program images and launch metadata without CUDA."""
from collections import Counter
from hashlib import sha256
from random import Random
import struct

from c_source import ROOT, run_host_c


# Pinned ptxas 12.8.93 sources and .text sections. Run tools/nvidia-gemm.py
# --check to compare freshly assembled cubins including their metadata.
digests = {
    "tiled": ("1223f9445084789185857d490e59bab40de2072905dff0d603586e736d19255f",
              "16b28b5cf88c2a814be7a5c47e8deb9470087aa4d20556adce8197d86bc38b48"),
    "tensor": ("22a9fb529d798568df3df671495e97b43d52fc076764596872e3952d3885c03e",
               "52da011a6393d192ee655a92eedd46e291d08ec862e15e53fd839d8f24c4e827"),
    "quant": ("598f96deb49c4928fcb6b51992cb79fa458f1dcac74761d6c36d167397906314",
              "b77a799e0e715bea413a849f4d1c8c3cd25a9e0195c0b28fb5c5763d4121f558"),
    "q4_k": ("8cb39b76572949b44fe9d008a5b49e1b77193073b4d4c61b76b7fe61d5c8131a",
             "bfc9a0cfab13f1b6f66fda159c9253b8b97a731c700bc9268edcea61eb048326"),
    "q6_k": ("093fdbfbdff136a2d980d1d0d43698c7b71aa6cc3d6e5df0dc0c7f524d28253e",
             "7d815bb7e8434840152b206755a8a6433211e1426283df1b3d6310c61d2153e9"),
    "swiglu": ("dd07e40022e0ee2e55a85237c8e13fd0639e65de963fb8bc9a6488f54e511533",
               "995d933fdcba3001b824bc29e0a0f8c2f974a6ba4e488cd142e03ab62138f90e"),
    "norm": ("61922b0d32d44b947fd3f2499fa23d8abcbb1e19f916665666c5d577b84d9fb7",
             "5f895fa40dde7747d8658951f9165f49534b9398a4fa74c6b2c83c6eb8639308"),
    "residual": ("1fc3699c47dd0fc0cc80590d0b618fb799ecbed897c244eff23d028ccb854c60",
                 "406b553d675599537f92b319c353b11816712fcd4438d02dc735fe180e74ea3d"),
    "attention": ("9164c4c8ed0bd62da5b7730496bdf8ae970731bbbd005f771a1dd6998ce64c40",
                  "c68aa6a2da632d153e2e4cf995074a9f02cd6115f18232766070bab3f5bd3f4d"),
    "gqa": ("49413b3bb07b9ad1d2568ba69ccc94903e45dd7f21b00a37167e8ba27164499a",
            "f56ffc6781f80dc7b2a8b72b5c850254cfa62e400985f9d509ba9f9b41b78c4d"),
    "q8_0": ("fab8e5b47e3ac91d3cdd50a7e856cce629439b51abd4adfeae88f9ed780c4c92",
             "30a81bccb9a62b11a09f6304e4eb0cfbf83a3cd1605b755615650c5c1f529e03"),
    "q4_0": ("11d732f24b381913d6d1f99b4ef0a3e0c1e5c339beb9349603e8a72941b2bd99",
             "253fedbc6d4573bced34fec75e46c92eea36d197c349497481b2d126d2ad33c3"),
    "batch": ("cff181d51f50032668cfbe4f7f1a72e745ac1d9b5bd810ebaac32f176ffd0fe1",
              "cd1cfa3401e966a0db11b873f257077342d0a17a2577c7c729855ef6120a5625"),
    "bias": ("c6e58f19cd24755f3e1203d7bd0e3f533bff80ee9b324039c3a9832c2bfcf412",
             "314430e9317783d21493de63c4861de873b85993ad791b774f3f84fa78383697"),
    "gqa128": ("a26a76e364be8f12776366a078979611c8c7462de05ae6112b3411a982d23dd9",
               "bd6c00bb00b1b7906875c84cc6dddb05793b71d5df0e683124b3defeb3ec1b29"),
    "argmax": ("e19c66d7c81244e222ab84aeb12287231d9f5a756a9bbdbab8aa4a3af6a5f544",
               "c6ba7d7239cd35c9743c02bc86bdf7cf2fabcaeaa3e978e4efbe5e3295a37434"),
    "split64": ("b10b7f491752161595c31be67b993e7af745f8caa8c2f1c6c17886fe0f3a7b74",
                "14814980b4426d7db52483eeb33788349cddc6024ce8f71902b1c25b784df80f"),
    "split128": ("cb091dff14c80d8ca16c78309d93c22c9922c0babc12933f72f714daf4a93c98",
                 "e7881333da84bed42e7a75c56eee38251bab2245cf88489775aebb4cf5da18dd"),
    "merge": ("764fffd7717b0004eb7f543a73dc70ca3953611103baf5817798be6aaed65bad",
              "9862133b1e18e5487e88a3331945c0afdb20c67e476249e4a9e862a0c13ae66b"),
    "tmma": ("7729e3914614343adc262ca4f65625ddff96217e52d53a46e03d93f3badf8798",
             "7b09e9ae269d34057a826def6ecf51adf224c1de89bea964b6d5703b88356e5a"),
    "panel": ("1c25c2c541af9b8b9f4dbbbb960302f077073916ba7fd9075463ddd6e5c918cc",
             "18c87d7f482feadb1bd06e724f0869c4c49a91a255f7bee7bb3f8780a3d39aae"),
    "mha64": ("9225dd32dfb7a5d61f7b5286e3f2022db1ce115b4dd4a1e4dfcf0799aa293bc9",
             "6ca3244172eb6617e58d2aae201cba1cca5b5d4d80c663e089be4ed8e35b384d"),
    "mha128": ("df295e032707784d275d4b130775ec28a3b650dd6b195cf53b9200f94216c026",
             "8c296cb7029b9de54d75db30b98f62d4f6216faf9943aaf93223f0c6f74e3543"),
    "prepare": ("5c088b008d2fb17a906cff09c9c9ca0d037720ac23fb4b5572f7f6b56d9a264a",
                "59f760d52a971885e8098eec863b9c429d9c063e4fe6640eb24f5bb937b5941a"),
    "flash64": ("592d4874a53339e8e354f461a223a037ea6830aad470a24cf0f089686952eb43",
                "16d158b6cbbf73cacff76fce811e101a91dd74469dc8fe492aef3a96158f1cff"),
    "flash128": ("ca1237002d4f1b0fa95adcc80131684ed1c483dc03462d7ee73acb1032b80578",
                 "5288d65e2a2068010d935523567dd1ea2fcb1b15069b417c5fd2178a29f1ed03"),
    "pack": ("66101736dc1775f7409d1e816d56e654a4cb3c485222c9f8b61d88b993645fd5",
             "ea5cca5c1b454ef2d9da84664dffef45929f5e1235f7eb04bc545da21cc9fa2a"),
    "combine": ("6ce526a0b245fd8bb2d49f8a1995dc7be58ec7132f30789137426545217f8371",
                "5fb3439ea8dbc0f15f87e55e9a35150599dc3c76c70a9990b2b26ae0379237a5"),
    "q8dot": ("5334fac435d02f7420a2a9aaff7b1519fb28c81bd32d7cec308fb5fc55d94f06",
              "14213b4a19c3797e5ff2a59aac8bbcc1290fab4bb5f4192f592e48c84060ac6c"),
    "bf16dot": ("5d8285083ebbdddebba79027e79c1e07186f1f625079076a05f082bf9e16b720",
                "2d5bbffb816510bff1e5306d6a993caeb1e09d6177c8d50cd00397ddb7fe2fd8"),
    "q4dot": ("46124574a4c46e424a5d5f423f4ebdfc57715c4e2fc52f10fc30c899976f026c",
              "1d17c278a5440aecdb136494b94909af71248108728deab4e3569be529e5d238"),
    "q4act": ("0d68f5dcd711fc184b582071584657e83ff512d8a8a5e29ad6056c2d7f56df3b",
              "4f92d425381ae17777640b51632c9a85d6c2999e56ff921d6a117a4ed4c9aeed"),
    "q4gdn": ("ef969c515edc294c8ab5380507a7006925f05d736d32c7102259f7fef2ca7196",
              "d21fb6bd84bacac0930bd73b2866050105d0b1d136c913ed76392228412fb0c9"),
    "q4attn": ("9853c2f3b6621bf7da070f51544f5f8ae8299443620034780b8cc4ec45e19766",
               "650eb37d51b24c450135e46c069606b97d4e86a8a9a7e2f2cade36a184d4a6de"),
}

images = run_host_c(r"""
#include <stdio.h>
#include "gsp_gemm_code.h"
_Static_assert(NV_TILED_REGISTERS == 39 && sizeof(nv_tiled_code) == 2176, "tiled");
_Static_assert(NV_TENSOR_REGISTERS == 37 && sizeof(nv_tensor_code) == 2176, "tensor");
_Static_assert(NV_QUANT_REGISTERS == 30 && sizeof(nv_quant_code) == 3712, "quant");
_Static_assert(NV_Q4_K_REGISTERS == 26 && sizeof(nv_q4_k_code) == 1664, "Q4_K");
_Static_assert(NV_Q6_K_REGISTERS == 38 && sizeof(nv_q6_k_code) == 2560, "Q6_K");
_Static_assert(NV_SWIGLU_REGISTERS == 12 && sizeof(nv_swiglu_code) == 1152, "SwiGLU");
_Static_assert(NV_NORM_REGISTERS == 28 && sizeof(nv_norm_code) == 4096, "RMSNorm");
_Static_assert(NV_RESIDUAL_REGISTERS == 12 && sizeof(nv_residual_code) == 512, "residual");
_Static_assert(NV_ATTENTION_REGISTERS == 40 && sizeof(nv_attention_code) == 3840, "attention");
_Static_assert(NV_GQA_REGISTERS == 37 && sizeof(nv_gqa_code) == 2816, "GQA");
_Static_assert(NV_Q8_0_REGISTERS == 39 && sizeof(nv_q8_0_code) == 2816, "Q8_0");
_Static_assert(NV_Q4_0_REGISTERS == 40 && sizeof(nv_q4_0_code) == 3968, "q4_0");
_Static_assert(NV_BATCH_REGISTERS == 39 && sizeof(nv_batch_code) == 3840, "Q4_0 prompt tile");
_Static_assert(NV_BIAS_REGISTERS == 12 && sizeof(nv_bias_code) == 640, "QKV bias broadcast");
_Static_assert(NV_GQA128_REGISTERS == 55 && sizeof(nv_gqa128_code) == 3968, "128-wide GQA");
_Static_assert(NV_ARGMAX_REGISTERS == 16 && sizeof(nv_argmax_code) == 1536, "greedy reduction");
_Static_assert(NV_SPLIT64_REGISTERS == 39 && sizeof(nv_split64_code) == 2944, "split64");
_Static_assert(NV_SPLIT128_REGISTERS == 55 && sizeof(nv_split128_code) == 3968, "split128");
_Static_assert(NV_MERGE_REGISTERS == 28 && sizeof(nv_merge_code) == 1664, "merge");
_Static_assert(NV_TMMA_REGISTERS == 48 && sizeof(nv_tmma_code) == 3584, "tmma");
_Static_assert(NV_PANEL_REGISTERS == 104 && sizeof(nv_panel_code) == 6400, "panel");
_Static_assert(NV_MHA64_REGISTERS == 72 && sizeof(nv_mha64_code) == 5888, "mha64");
_Static_assert(NV_MHA128_REGISTERS == 128 && sizeof(nv_mha128_code) == 7040, "mha128");
_Static_assert(NV_PREPARE_REGISTERS == 25 && sizeof(nv_prepare_code) == 1152, "prepare");
_Static_assert(NV_FLASH64_REGISTERS == 72 && sizeof(nv_flash64_code) == 3968, "flash64");
_Static_assert(NV_FLASH128_REGISTERS == 72 && sizeof(nv_flash128_code) == 3968, "flash128");
_Static_assert(NV_PACK_REGISTERS == 28 && sizeof(nv_pack_code) == 1792, "pack");
_Static_assert(NV_COMBINE_REGISTERS == 26 && sizeof(nv_combine_code) == 2560, "combine");
_Static_assert(NV_Q8DOT_REGISTERS == 40 && sizeof(nv_q8dot_code) == 2816, "q8dot");
_Static_assert(NV_BF16DOT_REGISTERS == 19 && sizeof(nv_bf16dot_code) == 1408, "bf16dot");
_Static_assert(NV_Q4DOT_REGISTERS == 39 && sizeof(nv_q4dot_code) == 2688, "q4dot");
_Static_assert(NV_Q4ACT_REGISTERS == 22 && sizeof(nv_q4act_code) == 4736, "q4act");
_Static_assert(NV_Q4GDN_REGISTERS == 31 && sizeof(nv_q4gdn_code) == 1920, "q4gdn");
_Static_assert(NV_Q4ATTN_REGISTERS == 30 && sizeof(nv_q4attn_code) == 4096, "q4attn");

static void dump(const uint32_t *words, size_t bytes) {
    const unsigned char *code = (const unsigned char *)words;
    for (size_t i = 0; i < bytes; i++)
        printf("%02x", code[i]);
    putchar('\n');
}

int main(void) {
    dump(nv_tiled_code, sizeof(nv_tiled_code));
    dump(nv_tensor_code, sizeof(nv_tensor_code));
    dump(nv_quant_code, sizeof(nv_quant_code));
    dump(nv_q4_k_code, sizeof(nv_q4_k_code));
    dump(nv_q6_k_code, sizeof(nv_q6_k_code));
    dump(nv_swiglu_code, sizeof(nv_swiglu_code));
    dump(nv_norm_code, sizeof(nv_norm_code));
    dump(nv_residual_code, sizeof(nv_residual_code));
    dump(nv_attention_code, sizeof(nv_attention_code));
    dump(nv_gqa_code, sizeof(nv_gqa_code));
    dump(nv_q8_0_code, sizeof(nv_q8_0_code));
    dump(nv_q4_0_code, sizeof(nv_q4_0_code));
    dump(nv_batch_code, sizeof(nv_batch_code));
    dump(nv_bias_code, sizeof(nv_bias_code));
    dump(nv_gqa128_code, sizeof(nv_gqa128_code));
    dump(nv_argmax_code, sizeof(nv_argmax_code));
    dump(nv_split64_code, sizeof(nv_split64_code));
    dump(nv_split128_code, sizeof(nv_split128_code));
    dump(nv_merge_code, sizeof(nv_merge_code));
    dump(nv_tmma_code, sizeof(nv_tmma_code));
    dump(nv_panel_code, sizeof(nv_panel_code));
    dump(nv_mha64_code, sizeof(nv_mha64_code));
    dump(nv_mha128_code, sizeof(nv_mha128_code));
    dump(nv_prepare_code, sizeof(nv_prepare_code));
    dump(nv_flash64_code, sizeof(nv_flash64_code));
    dump(nv_flash128_code, sizeof(nv_flash128_code));
    dump(nv_pack_code, sizeof(nv_pack_code));
    dump(nv_combine_code, sizeof(nv_combine_code));
    dump(nv_q8dot_code, sizeof(nv_q8dot_code));
    dump(nv_bf16dot_code, sizeof(nv_bf16dot_code));
    dump(nv_q4dot_code, sizeof(nv_q4dot_code));
    dump(nv_q4act_code, sizeof(nv_q4act_code));
    dump(nv_q4gdn_code, sizeof(nv_q4gdn_code));
    dump(nv_q4attn_code, sizeof(nv_q4attn_code));
    return 0;
}
""", "-I", str(ROOT / "kernel/drivers/nvidia")).splitlines()


def check_fused_rows(squares, apply):
    """Follow the SM120 register operands in the two new per-lane loops."""
    def f32(x):
        return struct.unpack("<f", struct.pack("<f", x))[0]

    # R8 and R10 advance by the same number of bytes in the residual
    # loop. The vector pass increments R24 in elements.
    steps = [arg for op, arg, _ in squares if op & 0xfff == 0x835]
    stride, = [arg for op, arg, _ in apply if op == 0x18187810]
    assert steps == [4*stride, 4*stride] and stride == 512
    assert (0x00187824, 4, 0x078e00ff) in apply  # first element = 4 * thread
    for width in (896, 1536):
        rng = Random(width)
        x, delta, weight = ([f32(rng.uniform(-4, 4)) for _ in range(width)] for _ in range(3))
        # Cancellation and halfway additions in the last strip. The FP64
        # square must see the already rounded FP32 value in each case.
        x[-3:], delta[-3:] = [3, 1, 1+2**-23], [-3, 2**-24, 2**-24]
        residual = [f32(a+b) for a, b in zip(x, delta)]
        assert residual[-3:] == [0, 1, 1+2**-22]
        updated, result = [None]*width, [None]*width
        inputs = {8: x, 10: delta}
        # LDG and STG encode the byte displacement above the low byte
        # of the second word. Shift by ten to index floats directly.
        for lane in range(128):
            total = expected = 0.0
            for i in range(lane, width, 128):
                expected += residual[i]*residual[i]
            for base in range(0, width, stride):
                full = width-base >= stride
                reg = {6: total}
                for op, arg, flags in squares:
                    if op >> 12 & 15 == 4 and not full:
                        continue
                    kind, dst, src = op & 0xfff, op >> 16 & 255, op >> 24
                    i = base + lane + (arg >> 10)
                    if kind == 0x981:  # LDG
                        reg[dst] = inputs[src][i]
                    elif kind == 0x221:  # FADD
                        reg[dst] = f32(reg[src] + reg[arg])
                    elif kind == 0x986:  # STG
                        assert src == 8 and updated[i] is None
                        updated[i] = reg[arg & 255]
                    elif kind == 0x310:  # F2F.F64.F32, no fourth input in a short strip
                        reg[dst] = reg.get(arg, float("nan"))
                    elif kind == 0x22b:  # DFMA, FP32 squares fit exactly in FP64
                        reg[dst] = reg[src]*reg[arg] + reg[flags]
                    elif kind == 0x208 and dst % 2 == 0:  # FSEL, one host double per register pair
                        reg[dst] = reg[src] if full else reg.get(arg, float("nan"))
                total = reg[6]
            assert total == expected
        assert updated == residual

        # The shared reduction is unchanged. Feed both paths the same
        # non-power-of-two scale and compare each FP32 result exactly.
        scale = f32(0.73)
        inputs = {14: updated, 16: weight}
        for lane in range(128):
            for base in range(4*lane, width, stride):
                reg = {6: scale}
                for op, arg, flags in apply:
                    kind, dst, src = op & 0xfff, op >> 16 & 255, op >> 24
                    i = base + (arg >> 10)
                    if kind == 0x981:
                        for j in range(4 if flags & 0x1f00 == 0x1d00 else 1):
                            reg[dst+j] = inputs[src][i+j]
                    elif kind == 0x220:  # FMUL
                        reg[dst] = f32(reg[src]*reg[arg])
                    elif kind == 0x986:
                        assert src == 10 and result[i:i+4] == [None]*4
                        result[i:i+4] = [reg[(arg & 255)+j] for j in range(4)]
        assert result == [f32(f32(v*scale)*w) for v, w in zip(residual, weight)]


def check_attention_prefix(words):
    # Interpret the address arithmetic before the first global load.
    # R7 is the query head, R4:R5 hold m:n, R3 holds k. Compare with
    # an independently accumulated cursor, including both KV heads.
    assert (0x00077919, 0, 0x2500) in words
    assert (0xff047b82, 0x398 << 6, 0xa00) in words
    assert (0xff037b82, 0x3a0 << 6, 0x800) in words
    assert words[9] == (0x0500780c, 3, 0x03f05070)  # P0 = n != 3
    for tokens in range(1, 10):
        for mode in (2, 3):
            for k in (tokens, 512 if mode == 2 else min(512, 1024//tokens + (tokens-1)//2)):
                cursor = 0
                for token in range(tokens):
                    length = k - tokens + 1 + token
                    for h in (0, 7, 8, 15):
                        reg = {7: token*16+h, 4: 16*tokens, 3: k, 255: 0}
                        for op, arg, flags in words[10:27]:
                            kind, dst, a = op & 0xfff, op >> 16 & 255, op >> 24
                            if dst not in (0, 2, 3, 4, 5) or kind in (0x291, 0x20c):
                                continue
                            if kind in (0x810, 0x210):  # IADD3
                                b = arg - ((arg >> 31) << 32) if kind == 0x810 else reg[arg]
                                reg[dst] = (-reg[a] if flags & 0x100 else reg[a]) + b + reg[flags & 255]
                            elif kind == 0x819:  # SHF.R.U32.HI
                                reg[dst] = reg[flags & 255] >> arg
                            elif kind == 0x812:  # LOP3.LUT AND
                                reg[dst] = reg[a] & arg
                            elif kind == 0x207:  # SEL !P0
                                reg[dst] = reg[a] if mode == 3 else reg[arg]
                            else:  # IMAD or IMAD.HI
                                assert kind in (0x224, 0x824, 0x827)
                                product = reg[a] * (reg[arg] if kind == 0x224 else arg)
                                reg[dst] = product >> 32 if kind == 0x827 else product & 0xffffffff
                        assert reg[0] == length
                        assert reg[3] == 0
                        assert reg[2] + reg[4] == 2048*cursor + 512*(h//8)
                    if mode == 3:
                        cursor += length
                assert cursor <= 1024


def check_attention_score(words):
    """Replay the mixed F16 x F32 dot reduction on two cancellation cases."""
    shuffles = [i for i, (op, _, _) in enumerate(words) if op & 0xfff == 0xf89]
    assert len(shuffles) == 5
    # With a unit key and 224 trailing zeroes, Q[0:32] gives the warp's
    # partials exactly. 2**24 + 1 rounds back to 2**24 before subtraction.
    # The first case tests combining adjacent YMM vectors, the second
    # tests MOVHLPS before MOVSHDUP within the remaining four lanes.
    for stride, expected in ((8, 0.0), (1, 1/16)):
        lanes = [0.0]*32
        lanes[0], lanes[stride], lanes[2*stride] = 2**24, 1, -2**24
        accum = words[shuffles[0]][0] >> 24
        for i in shuffles:
            op, arg, _ = words[i]
            assert op >> 24 == accum and arg & 0x0c001f00 == 0x0c001f00  # full-warp BFLY
            add, rhs, _ = words[i+1]
            assert add & 0xfff == 0x221 and (add >> 24, rhs) == (accum, op >> 16 & 255)
            accum = add >> 16 & 255
            distance = arg >> 21 & 31
            lanes = [struct.unpack("<f", struct.pack("<f", v + lanes[j ^ distance]))[0]
                     for j, v in enumerate(lanes)]
        mul, scale, _ = words[shuffles[-1]+2]
        assert mul & 0xfff == 0x820 and mul >> 24 == accum and scale == 0x3d800000
        assert lanes[0]/16 == expected
    assert [words[i][1] >> 21 & 31 for i in shuffles] == [8, 16, 4, 2, 1]


def check_q8_words(words):
    # Trace the assembled loop with (input, byte offset) tags in one
    # eight-lane row. Every FFMA must use the scale and four signed
    # codes of its original GGML block, in order, on both inputs.
    reg, inputs, count, acc = {}, set(), 0, None
    for op, arg, flags in words:
        kind, dst, src = op & 0xfff, op >> 16 & 255, op >> 24
        if kind == 0x981 and flags == 0x0c1e1900:  # LDG.E
            inputs.add(src)
            reg[dst] = [(src, (arg >> 8) + 4*i) for i in range(8)]
        elif kind == 0x816:  # PRMT selects bytes 2..5 of adjacent words
            assert arg == 0x5432 and reg[flags] == [(s, j+4) for s, j in reg[src]]
            reg[dst] = [(s, j+2) for s, j in reg[src]]
        elif kind == 0x589 or (kind == 0xf89 and arg >> 26 == 0):  # SHFL.IDX
            lane = {(0x589, 0x181fff): 0, (0xf89, 0xf81f00): 7}[kind, arg]
            reg[dst] = [reg[src][lane]]*8
        elif kind == 0x230:  # HADD2.F32 converts scale from selected half
            assert src == 255 and flags == 0x4100
            offset = {2: 0, 3: 2}[arg >> 28]
            reg[dst] = [(s, j+offset) for s, j in reg[arg & 255]]
        elif kind in (0x220, 0x226):  # FMUL or signed DP4A
            assert flags == (0x400000 if kind == 0x220 else 0x6ff)
            reg[dst] = [sorted(pair) for pair in zip(reg[src], reg[arg])]
        elif kind == 0x245:  # I2FP.F32.S32
            assert flags == 0x201400
            reg[dst] = reg[arg]
        elif kind == 0x223:  # FFMA
            assert len(inputs) == 2 and (acc is None or flags == acc)
            for i in range(8):
                scale = [(s, count*34) for s in sorted(inputs)]
                codes = [(s, j+2+4*i) for s, j in scale]
                assert sorted((reg[src][i], reg[arg][i])) == [scale, codes]
            acc, count = dst, count+1
    assert count == 8


def check_producer(name, words):
    # The compact path emits one 8-byte record per four components.
    # The paired path adds four residuals. FP32 skips conversion entirely.
    combine = name == "combine"
    mode = (0x3a8 if combine else 0x3a4) << 6
    register, = [op >> 16 & 255 for op, arg, flags in words
                 if op & 0xfff == 0xb82 and arg == mode and flags == 0x800]
    not_compact = int(combine)
    packed = 1 if name == "norm" else 2
    # ISETP.NE mode,1 then ISETP.EQ.OR mode,2,!not_compact
    assert (register << 24 | 0x780c, 1, 0x03f05070 | not_compact << 17) in words
    assert (register << 24 | 0x780c, 2, 0x04702470 | not_compact << 23 | packed << 17) in words
    branch, = [i for i, (op, arg, _) in enumerate(words)
               if op & 0xffff == (packed << 12 | 0x8947) and arg == 0]
    # Replay each output path up to EXIT or NORM's next iteration.
    # NORM's predicated FP32 store is just before the branch.
    for strips in ((2, 4) if combine else (1,)):
        for mode in (0, 1, 2):
            predicates = {7: True, not_compact: mode != 1, packed: mode != 0}
            if combine:
                assert (0x0800780c, 128, 0x03f05070) in words  # P0 = narrow
                predicates[0] = strips == 2
            pc = branch - int(name == "norm")
            stores, conversions, scales, permutes = [], 0, 0, []
            while True:
                op, arg, flags = words[pc]
                pc += 1
                kind = op & 0xfff
                if kind == 0x947 and arg:  # NORM's backward loop branch
                    assert name == "norm" and arg == 0xfffffffc
                    break
                if kind not in (0x947, 0x94d, 0x986, 0x23e, 0x820, 0x816):
                    continue
                if predicates[op >> 12 & 7] == bool(op & 0x8000):
                    continue
                if kind == 0x947:
                    pc += op >> 18  # forward branch, distance in instructions
                elif kind == 0x94d:
                    break
                elif kind == 0x986:
                    stores.append((flags & 0x1f00, arg >> 8))
                elif kind == 0x23e:
                    conversions += 1
                elif kind == 0x820 and arg == 0x45000000:
                    scales += 1
                elif kind == 0x816:
                    permutes.append(arg)
            step = 64 if mode == 1 else 128
            assert sorted(stores) == [(0x1500 if mode else 0x1900, step*i + extra)
                                      for i in range(strips) for extra in ((0, 8) if mode == 2 else (0,))]
            assert conversions == mode*(strips//2 if combine else 1)
            assert scales == (strips if mode == 2 else 0)
            assert permutes == ([0x7632]*conversions if combine else [])
    return branch


# Match static instruction counts against nvdisasm for this SM120 build.
# The low 12 bits exclude the predicate. The third word distinguishes
# 8-bit, 16-bit and 32-bit LDG.E accesses in these programs.
assert len(images) == len(digests)
for name, text in zip(digests, images):
    source = (ROOT / f"tools/nvidia-{name}.ptx").read_bytes()
    code = bytes.fromhex(text)
    assert (sha256(source).hexdigest(), sha256(code).hexdigest()) == digests[name], name
    instructions = [(op & 0xfff, flags) for op, flags in struct.iter_unpack("<I4xI4x", code)]
    ops = Counter(op for op, _ in instructions)
    loads = Counter(flags for op, flags in instructions if op == 0x981)
    if name in ("norm", "swiglu", "combine"):
        words = list(struct.iter_unpack("<III4x", code))
        branch = check_producer(name, words)
    if name in ("flash64", "flash128", "mha64", "mha128", "combine"):
        assert (0x919, 0x2700) in instructions or (0x9c3, 0x2700) in instructions  # CTAID.Z
    if name in ("tmma", "panel", "batch", "prepare", "flash64", "flash128", "mha64", "mha128", "q8dot"):
        assert (0x919, 0x2600) in instructions or (0x9c3, 0x2600) in instructions  # CTAID.Y
    if name == "tiled":
        assert (ops[0x388], ops[0x984], ops[0xb1d]) == (2, 12, 2)  # STS, LDS, BAR.SYNC
        assert ops[0x223] == 16 and ops[0x986] == 2  # FFMA, STG
    elif name == "tensor":
        assert loads == {0x0c1e1500: 12}
        assert instructions.count((0x23c, 0x00001804)) == 1  # HMMA.16816.F32
        assert ops[0x223] == 0 and ops[0x986] == 4
    elif name == "q8dot":
        words = list(struct.iter_unpack("<III4x", code))
        assert (0xb82, 0xe900) in [(op & 0xfff, arg) for op, arg, _ in words]  # cbuf[233]
        assert loads == {0x0c1e1900: 24, 0x0c1e1b00: 1}
        assert sorted(arg >> 8 for op, arg, _ in words if op & 0xfff == 0x981) == [0] + [
            i*68+j for i in range(4) for j in (0, 0, 4, 4, 36, 36)]
        check_q8_words(words)
        # Read the routed index multiplier from IMAD.HI in the assembled
        # image and check all CTAs, including both sides of every boundary.
        multiplier, stride = [arg for op, arg, _ in words if op & 0xfff == 0x827 and arg != 4]
        assert stride == 8
        compact, regular = sorted((1<<32)-arg for op, arg, _ in words if op & 0xfff == 0x825)
        assert compact == 960*272 and regular == 960*2176
        for width in (256, 2048, 4096, 6144, 8192, 10240):
            pitch = width//32*34
            units, tile_bytes = (1, compact) if width == 256 else (width//2048, regular)
            for cta in range(64*60//units):
                tile = cta * units * multiplier >> 32
                assert tile == cta // (60//units)
                local = cta*16*pitch - tile*tile_bytes
                assert 0 <= local <= tile_bytes-16*pitch
        assert [arg for op, arg, _ in words if op & 0xfff == 0x835] == [272]*2
        assert [arg >> 21 & 31 for op, arg, _ in words
                if op & 0xfff == 0xf89 and arg >> 26 == 3] == [4, 2, 1]
        assert ops[0x226] == ops[0x223] == 8 and ops[0x986] == 1  # IDP.4A and FFMA
    elif name == "bf16dot":
        words = list(struct.iter_unpack("<III4x", code))
        assert loads == {0x0c1e1500: 8, 0x0c1e1b00: 1}
        assert sorted(arg >> 8 for op, arg, flags in words
                      if op & 0xfff == 0x981 and flags == 0x0c1e1500) == [0, 0, 64, 64, 128, 128, 192, 192]
        # Preserve all 32 accumulator lanes through the four sequential
        # products, then merge the same pairs as the pinned AVX2 kernel.
        assert [arg >> 21 & 31 for op, arg, _ in words if op & 0xfff == 0xf89] == [16, 8, 4, 2, 1]
        assert ops[0x223] == 4 and ops[0x221] == 5 and ops[0x986] == 1
    elif name == "q4dot":
        words = list(struct.iter_unpack("<III4x", code))
        # Each warp handles four independent 8-lane reductions, plus
        # the four-lane correction from the signed Q8_K block sums.
        # The high word of the single routed LDG.64 is split into the
        # matrix address high byte and the activation byte displacement.
        assert loads == {0x0c1e1900: 17, 0x0c1e1700: 4, 0x0c1e1b00: 1}
        high, = [(op >> 16 & 255)+1 for op, _, flags in words
                 if op & 0xffff == 0x9981 and flags == 0x0c1e1b00]
        mask, = [arg for op, arg, _ in words if op & 0xffff == 0x9812 and op >> 24 == high]
        (offset, shift), = [(op >> 16 & 255, arg) for op, arg, flags in words
                            if op & 0xffff == 0x9819 and flags == 0x11600 | high]
        assert (mask, shift) == (255, 8)
        assert any(op & 0xffff == 0x9235 and op >> 24 == offset for op, _, _ in words)
        assert [arg >> 8 for op, arg, flags in words
                if op & 0xfff == 0x981 and flags == 0x0c1e1700] == [260, 262, 264, 266]
        assert sorted(arg >> 8 for op, arg, flags in words if op & 0xfff == 0x981 and flags == 0x0c1e1900) == [
            0, 0, 4, 4, 8, 12, 16, 36, 48, 68, 80, 100, 112, 132, 164, 196, 228]
        assert ops[0x226] == 8 and ops[0x223] == 2
        assert [arg for op, arg, _ in words if op & 0xfff == 0x835] == [292, 292, 144]
        assert [arg >> 21 & 31 for op, arg, _ in words if op & 0xfff == 0xf89] == [4, 2, 2, 1, 1]
        assert ops[0x986] == 1
    elif name == "q4act":
        words = list(struct.iter_unpack("<III4x", code))
        # Two adjacent float loads per operand, warp maxima, common
        # block scale, then three more shuffles per signed partial sum.
        assert loads == {0x0c1e1b00: 2}
        assert ops[0x388] == ops[0xb1d] == ops[0x984] == 1
        assert [arg >> 21 & 31 for op, arg, _ in words if op & 0xfff == 0xf89] == [1,2,4,8,16,4,2,1]
        assert [arg >> 8 for op, arg, _ in words if op & 0xfff == 0x986] == [0,4,5,260]
    elif name == "q4gdn":
        words = list(struct.iter_unpack("<III4x", code))
        # The decay and beta follow three 128-wide vectors. Both the
        # prediction and readout reduce all 32 lanes of a state row.
        assert loads == {0x0c1e1900: 15}
        assert sorted(arg >> 8 for op, arg, _ in words if op & 0xfff == 0x981)[-2:] == [1536, 1540]
        assert [arg >> 21 & 31 for op, arg, _ in words if op & 0xfff == 0xf89] == [16, 8, 4, 1, 2]*2
        # Four updated state words per lane, then one score from lane zero.
        assert [arg >> 8 for op, arg, _ in words if op & 0xfff == 0x986] == [0, 128, 256, 384, 0]
    elif name == "q4attn":
        words = list(struct.iter_unpack("<III4x", code))
        # Match ggml_vec_dot_f16_f32, whose reduction differs from GDN's FP32 dot.
        # Warps advance four KV records for K and one for V.
        assert loads == {0x0c1e1900: 9, 0x0c1e1500: 8}
        assert [arg for op, arg, _ in words if op & 0xfff == 0x835] == [8192, 2048]
        assert [arg >> 8 for op, arg, _ in words if op & 0xfff == 0x981] == [
            *range(0, 1024, 128), *range(0, 512, 64), 1024]
        check_attention_prefix(words)
        check_attention_score(words)
        assert [op for op, _ in instructions if op in (0x388, 0xb1d, 0x984)] == [0x388, 0xb1d, 0x984]
        # The only hardware approximation is the seed for the refined
        # reciprocal. The exponential now uses double range reduction.
        assert [flags for op, flags in instructions if op == 0x308] == [0x1000]
        assert ops[0x228] + ops[0xc28] == 11  # DMUL
        assert [flags & 0x1f00 for op, flags in instructions if op == 0x986] == [0x1b00]
    elif name == "pack":
        words = list(struct.iter_unpack("<III4x", code))
        # Reuse each raw halfword for both layouts. Two scale loads
        # and one store per group leader, then one broadcast.
        assert loads == {0x0c1e1500: 6}
        assert [(op >> 12 & 15, arg >> 8) for op, arg, _ in words if op & 0xfff == 0x981] == [
            (8, 0), (8, 0), (7, 10), (7, 10), (7, 2), (7, 2)]
        assert [(arg, flags) for op, arg, flags in words if op & 0xfff == 0x589] == [(0x1f05, 0xe0000)]
        assert [(op >> 12 & 15, arg >> 8, flags & 0x1f00) for op, arg, flags in words
                if op & 0xfff == 0x986] == [
            (7, 0, 0x1b00), (8, 256, 0x1900), (7, 0, 0x1d00), (7, 512, 0x1d00)]
        assert Counter(arg for op, arg, _ in words if op & 0xfff == 0x816) == {
            0x5410: 3, 0x4140: 2, 0x4342: 2, 0x1010: 1, 0x3232: 1}
        # HADD2 and HFMA2 recover the low and high nibbles. HMUL2 and
        # HFMA2 with a -0 addend apply alternating scales to R4..R11.
        assert sum(op & 0xfff == 0x430 and arg == 0xe408e408 for op, arg, _ in words) == 4
        assert sum(op & 0xfff == 0x431 and arg == 0xd480d480 for op, arg, _ in words) == 4
        assert sorted((op >> 16 & 255, arg) for op, arg, _ in words if op & 0xfff in (0x231, 0x232)) == [
            (dst, 10 if dst % 2 == 0 else 0) for dst in range(4, 12)]
    elif name == "tmma":
        words = list(struct.iter_unpack("<III4x", code))
        # The full and clipped K loops converge at a single reduction.
        # Follow the relative BRA destinations, including negative offsets.
        jumps = [(i, i + 1 + (op >> 18) + 16*(arg if arg < 2**31 else arg-2**32))
                 for i, (op, arg, _) in enumerate(words) if op & 0xfff == 0x947]
        (choose, tail), (repeat, full), (publish, join), (last, back) = jumps[:4]
        assert choose < full < repeat < publish < tail == back < last < join
        assert loads == {0x0c1e1b00: 2, 0x0c1e1900: 2, 0x0c1e1d00: 6}
        for loop, groups in ((words[full:repeat], 2), (words[tail:last], 1)):
            assert sum(op & 0xfff == 0x810 and arg == 1152 for op, arg, _ in loop) == 2
            assert sum(op & 0xfff == 0x835 and arg == 512 for op, arg, _ in loop) == groups
            fragments = [(op >> 16 & 255, arg >> 8) for op, arg, flags in loop
                         if op & 0xfff == 0x981 and flags == 0x0c1e1d00]
            assert sorted(off for _, off in fragments) == [0]*groups + [64]*groups
            assert Counter(arg for op, arg, _ in loop if op & 0xfff == 0x816) == {0x4140: 2, 0x4342: 2}
            # Each group chains its second high and error products
            # onto the first. Follow both accumulator register numbers.
            hmma = [(op >> 16 & 255, arg, flags) for op, arg, flags in loop if op & 0xfff == 0x23c]
            assert Counter(arg for _, arg, _ in hmma) == Counter(
                reg+offset for reg, _ in fragments for offset in (0, 2))
            for g in range(groups):
                a, b, c, d = hmma[g*4:g*4+4]
                assert a[2] == b[2] == 0x18ff
                assert c[2] == 0x1800 | a[0] and d[2] == 0x1800 | b[0]
        assert ops[0x823] == ops[0x223] == 12  # residual correction and weight scale
        assert (ops[0x388], ops[0x984], ops[0xb1d]) == (4, 4, 1)
        assert [arg >> 8 for op, arg, _ in words[join:] if op & 0xfff == 0x984] == [0, 256, 512, 768]
        assert ops[0x221] == 6 and [arg >> 8 for op, arg, _ in words if op & 0xfff == 0x986] == [0, 32]
    elif name == "panel":
        words = list(struct.iter_unpack("<III4x", code))
        # Each of three stages copies one vector from X and two from W.
        # Empty commits let the last two steps drain without extra reads.
        copies = [(op >> 12 & 15, arg >> 12, arg & 4095) for op, arg, flags in words
                  if op & 0xfff == 0xfae and flags & 0x1f00 == 0x1800]
        assert copies == [(7 if stage < 2 else 0, 6144*(stage%2) + 2048*i,
                           stage * (32 if i == 0 else 512)) for stage in range(3) for i in range(3)]
        assert [op & 0xfff for op, _, _ in words if op & 0xfff in (0x9af, 0x91a, 0xb1d)] == [
            0x9af, 0x9af, 0x91a, 0xb1d, 0x9af]
        assert (0x791a, 0x8040, 0) in words  # DEPBAR.LE SB0, 1
        # Each LDS.64 activation register pair meets all four LDS.128
        # weight fragments in independent, persistent HMMA accumulators.
        shared = [(arg >> 8, flags & 0x1f00, op >> 16 & 255) for op, arg, flags in words
                  if op & 0xfff == 0x984 and op >> 12 & 15 == 7]
        x = {off: reg for off, width, reg in shared if width == 0xa00}
        w = {off: reg for off, width, reg in shared if width == 0xc00}
        assert sorted(x) == [0, 256, 512, 768] and sorted(w) == [2048, 2560, 3072, 3584]
        products = {(op >> 24, arg): op >> 16 & 255 for op, arg, flags in words
                    if op & 0xfff == 0x23c and flags == 0x1800 | (op >> 16 & 255)}
        assert len(products) == ops[0x23c] == 16
        assert len(set(products.values())) == 16
        stores = [(arg >> 8, arg & 255) for op, arg, _ in words if op & 0xfff == 0x986]
        assert stores == [(64*i+32*t, products[w[2048+512*i], x[256*j]]+2*t+h)
                          for j in range(4) for h in range(2) for i in range(4) for t in range(2)]
    elif name == "quant":
        assert loads == {0x0c1e1500: 1, 0x0c1e1100: 8, 0x0c1e1900: 8}
        assert ops[0x245] == ops[0x220] == ops[0x223] == 8  # I2FP, FMUL, FFMA
        assert ops[0x986] == 1
    elif name in ("swiglu", "residual", "bias"):
        assert loads == {0x0c1e1900: 2} and ops[0x986] == (3 if name == "swiglu" else 1)
        if name == "swiglu":
            # MUFU.EX2 and MUFU.RCP, then the two final FP32 multiplies.
            assert [flags for op, flags in instructions if op == 0x308] == [0x800, 0x1000]
            assert ops[0x220] == 3 and ops[0x421] == 1
        else:
            assert ops[0x221] == 1 and not ops[0x308]  # FADD
    elif name == "batch":
        # Decode the four scales and four packed bytes just once for
        # sixteen activation loads, with a separate sum per prompt row.
        assert loads == {0x0c1e1500: 4, 0x0c1e1100: 4, 0x0c1e1900: 16}
        assert ops[0x223] == 16 and ops[0x986] == 4
        assert [arg >> 21 & 31 for op, arg in struct.iter_unpack("<II8x", code)
                if op & 0xfff == 0xf89] == [mask for mask in (16, 8, 4, 2, 1) for _ in range(4)]
    elif name == "norm":
        # The 64-bit residual addend at argument word 10 selects the
        # in-place update and vectorized application on either side of
        # the CTA barrier. Ordinary RMSNorm must bypass both paths.
        assert (0xff0a77ac, 0x3a8 << 5, 0x08000a00) in words  # LDCU.64 UR10
        assert (0xff007c0c, 10, 0x0bf55070) in words  # ISETP.NE.U64.AND P2
        start, = [i + 1 + (op >> 18) for i, (op, arg, _) in enumerate(words)
                  if op & 0xffff == 0x2947 and arg == 0]
        skip, = [i for i, (op, arg, _) in enumerate(words) if op & 0xffff == 0xa947 and arg == 0]
        resume = skip + 1 + (words[skip][0] >> 18)
        barrier, = [i for i, (op, _) in enumerate(instructions) if op == 0xb1d]
        assert start < barrier < skip < resume < branch
        # Both inputs, the addition and the in-place store for strip 3
        # use P4. Width 896 has just three strips on its final iteration.
        fused = words[start:barrier]
        assert (0x0e00780c, 512, 0x03f86070) in fused  # ISETP.GE.U32 P4, R14, 512
        assert (0x0e00780c, 512, 0x03f64070) in fused  # ISETP.GT.U32 P3, R14, 512
        strips = [(7, 0), (7, 512), (7, 1024), (4, 1536)]
        assert Counter((op >> 12 & 15, arg >> 8) for op, arg, _ in fused
                       if op & 0xfff == 0x981) == Counter(strips * 2)
        assert [(op >> 12 & 15, arg >> 8) for op, arg, _ in fused
                if op & 0xfff == 0x986] == strips
        assert [op >> 12 & 15 for op, _, _ in fused if op & 0xfff == 0x221] == [7, 7, 7, 4]
        # P4 selects both halves of the fourth input and of the fourth DFMA result.
        assert [arg for op, arg, flags in fused
                if op & 0xfff == 0x208 and flags == 4 << 23] == [15, 16, 18, 19]
        assert [(op & 0xfff, flags & 0x1f00, arg >> 8) for op, arg, flags in words[skip:resume]
                if op & 0xfff in (0x981, 0x986)] == (
            [(0x981, 0x1d00, 0)] + [(0x981, 0x1900, i) for i in range(0, 16, 4)] +
            [(0x986, 0x1d00, 0)])
        assert loads == {0x0c1e1900: 16, 0x0c1e1d00: 1} and ops[0x986] == 8
        assert (ops[0x388], ops[0x984], ops[0xb1d]) == (1, 2, 1)  # STS.64, LDS.128, BAR
        assert ops[0x589] == 2 and ops[0x229] == 4  # paired shuffles, DADD
        assert (ops[0x22b], ops[0x42b]) == (7, 2)  # FP64 accumulation and reciprocal refinement
        assert [flags for op, flags in instructions if op == 0x308] == [0x1800, 0x1400]
        check_fused_rows(fused, words[skip:resume])
    elif name == "argmax":
        # First and last guard, logit and two-word partial result. Warp
        # reductions publish one pair to shared memory before the CTA barrier.
        assert loads == {0x0c1e1900: 5} and ops[0x986] == 2
        assert (ops[0x589], ops[0x388], ops[0x984], ops[0xb1d]) == (2, 2, 1, 1)
        # Both input paths use FSETP.GEU.OR with +INF to include NaNs.
        # At each reduction level FSETP.NEU and ISETP.LT.U32 implement
        # the tie rule before FSETP.GT.OR takes a strictly greater value.
        assert [val for op, val, flags in struct.iter_unpack("<III4x", code)
                if op & 0xfff == 0x80b and flags == 0x0070e600] == [0x7f800000] * 2
        assert instructions.count((0x20b, 0x03f0d000)) == 2
        assert instructions.count((0x20c, 0x04701070)) == 2
        assert instructions.count((0x20b, 0x00704400)) == 2
    elif name == "prepare":
        # Two projection values, their biases, and a phase pair. Value
        # components skip the rotation but follow the same store path.
        assert loads == {0x0c1e1900: 6} and ops[0x986] == 2
        assert ops[0x221] == ops[0x220] == ops[0x223] == 2
    elif name in ("split64", "split128", "merge", "flash64", "flash128", "mha64", "mha128", "combine"):
        # STG/LDG displacement in bytes. Each split writes a max, sum and
        # component strips. Merge must read that exact layout.
        def offsets(opcode):
            return [arg >> 8 for op, arg in struct.iter_unpack("<II8x", code)
                    if op & 0xfff == opcode]

        if not name.startswith("mha"):
            assert ops[0xb1d] == ops[0x388] == ops[0x984] == 0  # no block barriers or shared memory
        math = [flags for op, flags in instructions if op == 0x308]
        if name in ("merge", "combine"):
            assert loads == {0x0c1e1900: 6} and offsets(0x981) == [0, 4, 8, 136, 264, 392]
            if name == "merge":  # COMBINE's three output formats are checked above.
                assert offsets(0x986) == [0, 128, 256, 384]
            assert math == [0x800, 0x1000]  # rescale each range, normalize once
        else:
            width = 64 if name.endswith("64") else 128
            stores = offsets(0x986)
            if name.startswith("split"):
                strips = width // 32
                kv = [128*i for i in range(strips)]
                # First warp of each group appends one KV head in range zero.
                assert loads == {0x0c1e1900: 12 * strips}
                assert sorted(stores[:2*strips]) == kv + [x + 256*strips for x in kv]
                stores = stores[2*strips:]
                assert sorted(stores) == [0, 4] + [x + 8 for x in kv]
                masks = ([16, 8, 4, 16, 2, 8, 1, 4, 2, 1] if width == 128 else
                         [16, 8, 16, 4, 8, 2, 4, 1, 2, 1])
            elif name.startswith("flash"):
                lanes = width // 8
                # Two queries, one key and one guarded lookahead. A single
                # pair of LDG.128 instructions supplies V to both rows.
                words = list(struct.iter_unpack("<III4x", code))
                assert loads == {0x0c1e1900: 32, 0x0c1e1d00: 2}
                reads = [(op >> 12 & 15, op >> 24, arg >> 8)
                         for op, arg, f in words if op & 0xfff == 0x981 and f == 0x0c1e1900]
                for base, pred in ((20, 7), (22, 7), (40, 7), (40, 3 if width == 64 else 2)):
                    assert [off for p, reg, off in reads if (reg, p) == (base, pred)] == [
                        i * width // 2 for i in (0, 4, 2, 6, 1, 5, 3, 7)]
                assert [arg >> 8 for op, arg, f in words
                        if op & 0xfff == 0x981 and f == 0x0c1e1d00] == [8*width, 10*width]
                # IMAD.WIDE computes the second row address from the
                # group count and the record stride for all heads.
                pitch = 4 * (width+2) * (14 if width == 64 else 12)
                assert (0x41407825, pitch, 0x078e0042) in words
                for base in (66, 64):
                    record = [arg >> 8 for op, arg, f in words
                              if op & 0xfff == 0x986 and op >> 24 == base]
                    assert sorted(record) == [0, 4, 8, 12, 16, 20] + [
                        2*width+i for i in (8, 12, 16, 20)]
                masks = [i for i in (8, 4, 2, 1) if i < lanes for _ in range(2)]
            else:
                # Q is staged once. Each following panel shares one K
                # and one V load across the four query warps.
                words = list(struct.iter_unpack("<III4x", code))
                assert loads == {0x0c1e1d00: 8}
                reads = [(op >> 12 & 15, arg >> 8) for op, arg, _ in words if op & 0xfff == 0x981]
                assert reads[:4] == [(7, 0)]*3 + [(7, 8*width)]
                # Each lookahead is predicated, one within the panel
                # and one for the first strip of the next panel.
                assert reads[4:] == [(8, 0), (8, 8*width)]*2
                assert ops[0xb1d] == 3 and ops[0x23e] == 10  # CTA barriers, F2FP
                assert sorted(offsets(0x388)) == [0, 0, 32*width, 32*width]
                # LDSM.16.M88.2 for Q, .4 for K and .MT88.4 for V^T.
                for mode, base in ((0x100, 0), (0x200, 0), (0x4200, 32*width)):
                    assert sorted(arg >> 8 for op, arg, flags in words
                                  if op & 0xfff == 0x83b and flags == mode) == [
                        base + 512*i for i in range(width//16)]
                # K Q^T and V^T P. MOVM transposes the two probability
                # fragments. FP32 FFMA rescales the output and denominator.
                assert ops[0x23c] == 2*(width//16) and ops[0x23a] == 2
                assert ops[0x223] == width//4 + 2
                assert stores == ([0, 4] + [8+32*i for i in range(width//8)]) * 2
                masks = [4, 4, 8, 8, 16, 16]
                masks += masks if width == 128 else [4, 8, 4, 8, 16, 16]
            assert math == [0x800] * (6 if name.startswith("mha") else 2)
            assert [arg >> 21 & 31 for op, arg in struct.iter_unpack("<II8x", code)
                    if op & 0xfff == 0xf89] == masks
    elif name in ("attention", "gqa", "gqa128"):
        # The Qwen path overlaps the two 32-lane reductions. The plain
        # decoder processes its live token and then walks the cache.
        size = 1 if name == "gqa" else 2
        reads = 12 if name == "attention" else 20
        assert loads == {0x0c1e1900: reads * size} and ops[0x986] == 6 * size
        # Both GQA programs use their known reciprocal square root.
        math = ([0x1400] if name == "attention" else []) + [0x800, 0x800, 0x1000]
        assert [flags for op, flags in instructions if op == 0x308] == math
        masks = [16, 8, 4, 2, 1] * 2 if name == "attention" else [16, 8, 16, 4, 8, 2, 4, 1, 2, 1]
        assert [arg >> 21 & 31 for op, arg in struct.iter_unpack("<II8x", code)
                if op & 0xfff == 0xf89] == masks
    else:
        if name == "q4_k":
            assert loads == {0x0c1e1500: 2, 0x0c1e1100: 4, 0x0c1e1900: 1}
        elif name == "q8_0":
            assert loads == {0x0c1e1700: 8, 0x0c1e1500: 8, 0x0c1e1b00: 7, 0x0c1e1900: 2}
        elif name == "q4_0":
            # Six pairs of inputs, three scale broadcasts and a scalar tail.
            assert loads == {0x0c1e1900: 8, 0x0c1e1b00: 6, 0x0c1e1500: 3, 0x0c1e1100: 1}
            assert instructions.count((0x430, 0)) == 4 and ops[0x589] == 3
            assert instructions.count((0x431, 0x4000c)) == 3 and (0x431, 0x60008) in instructions
        else:
            # Eight unrolled Q6_K groups share four low and two high banks.
            assert loads == {0x0c1e1500: 1, 0x0c1e1100: 6, 0x0c1e1300: 8, 0x0c1e1900: 8}
            assert ops[0x224] == ops[0x245] == ops[0x220] == 8  # IMAD, I2FP, FMUL
        assert ops[0x223] == {"q8_0": 16, "q4_0": 17, "q6_k": 8}.get(name, 1) and ops[0x986] == 1
        shuffles = [(arg >> 21) & 31 for op, arg in struct.iter_unpack("<II8x", code)
                    if op & 0xfff == 0xf89]
        assert shuffles == {"q4_0": [8]*4+[16]*3+[4, 2, 1, 8],
                            "q8_0": [8, 8, 4, 4, 2, 2, 1, 1]}.get(name, [16, 8, 4, 2, 1])
print("SM120 tensor program images and launch metadata verified", ", ".join(digests))
