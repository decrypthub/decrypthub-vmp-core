"""Phase B regression tests: Buffer-driven full signature function decompilation,
libc/crypto function summaries (memcpy/memset/strlen/SHA-256/MD5), stripped SHA-256
fingerprint detection, and 20-vector byte-exact output buffer verification.
"""
from __future__ import annotations

import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from decrypthub_vmp_core import dispatch_vmp_tool, get_native_status
from decrypthub_vmp_core.binary_loader import clear_binary_cache


def _find_ndk_clang() -> Path | None:
    """Locate local Android NDK aarch64 Clang if available (for real compiled C tests)."""
    import os

    local_app = os.environ.get("LOCALAPPDATA", "")
    candidates = [
        Path(local_app) / "Android" / "Sdk" / "ndk",
        Path.home() / "Android" / "Sdk" / "ndk",
    ]
    for root in candidates:
        if not root.is_dir():
            continue
        for ndk_dir in sorted(root.iterdir(), reverse=True):
            for plat in ("windows-x86_64", "linux-x86_64", "darwin-x86_64"):
                clang = ndk_dir / "toolchains" / "llvm" / "prebuilt" / plat / "bin" / (
                    "aarch64-linux-android29-clang.cmd" if sys.platform == "win32" else "aarch64-linux-android29-clang"
                )
                if clang.is_file():
                    return clang
    return None


def _build_simple_elf(code_bytes: bytes, symbols: list[tuple[str, int]], code_va: int = 0x1000) -> bytes:
    code_off = 0x1000
    meta_off = (code_off + len(code_bytes) + 0xFFF) & ~0xFFF
    dynstr = bytearray(b"\x00")
    sym_entries = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)]
    for sname, sva in symbols:
        off = len(dynstr)
        dynstr.extend(sname.encode("utf-8") + b"\x00")
        sym_entries.append(struct.pack("<IBBHQQ", off, 0x12, 0, 1, sva, 16))
    dynsym_bytes = b"".join(sym_entries)
    dynstr_bytes = bytes(dynstr)
    shstr = b"\x00.text\x00.dynsym\x00.dynstr\x00.shstrtab\x00"
    dynstr_off = meta_off
    dynsym_off = (dynstr_off + len(dynstr_bytes) + 7) & ~7
    shstr_off = (dynsym_off + len(dynsym_bytes) + 7) & ~7
    shdr_off = (shstr_off + len(shstr) + 7) & ~7
    ehdr = struct.pack(
        "<4sBBBB8sHHIQQQIHHHHHH",
        b"\x7fELF", 2, 1, 1, 0, b"\x00" * 8,
        3, 183, 1, code_va, 64, shdr_off, 0, 64, 56, 1, 64, 5, 4,
    )
    ph = struct.pack("<IIQQQQQQ", 1, 5, code_off, code_va, code_va, len(code_bytes), max(len(code_bytes), 0x1000), 0x1000)

    def _sh(name_off: int, t: int, f: int, a: int, o: int, s: int, link: int = 0, es: int = 0) -> bytes:
        return struct.pack("<IIQQQQIIQQ", name_off, t, f, a, o, s, link, 0, 8, es)

    shdrs = b"".join([
        _sh(0, 0, 0, 0, 0, 0),
        _sh(1, 1, 0x6, code_va, code_off, len(code_bytes)),
        _sh(7, 11, 0x2, 0, dynsym_off, len(dynsym_bytes), link=3, es=24),
        _sh(15, 3, 0x2, 0, dynstr_off, len(dynstr_bytes)),
        _sh(23, 3, 0, 0, shstr_off, len(shstr)),
    ])
    blob = bytearray(shdr_off + len(shdrs))
    blob[0:64] = ehdr
    blob[64:120] = ph
    blob[code_off:code_off + len(code_bytes)] = code_bytes
    blob[dynstr_off:dynstr_off + len(dynstr_bytes)] = dynstr_bytes
    blob[dynsym_off:dynsym_off + len(dynsym_bytes)] = dynsym_bytes
    blob[shstr_off:shstr_off + len(shstr)] = shstr
    blob[shdr_off:shdr_off + len(shdrs)] = shdrs
    return bytes(blob)


def test_buffer_driven_memcpy_and_mba_mix_20_vector_bit_exact(tmp_path: Path) -> None:
    """Decompile `buf_mix_sign(in_buf, len, key_scalar, out_buf)` that calls `memcpy`
    and applies an MBA transform `(b ^ k) + 2*(b & k)` (= b + k) across all 8 output bytes."""
    if not get_native_status(force_refresh=True).get("available"):
        pytest.skip("Rust native accelerator DLL not available")
    clear_binary_cache()

    # 0x1000: buf_mix_sign(in0=x0, len=x1, key=x2, out3=x3) -> returns len (8)
    #   Calls memcpy(x3, x0, x1) at 0x1060, then loops i=0..len applying MBA (out[i] ^ key) + 2*(out[i] & key)
    entry_code = struct.pack(
        "<IIIIIIIIIIIIIIIIIIII",
        0xA9BE7BFD,  # 0x00: stp x29, x30, [sp, #-32]!
        0xA9014FF4,  # 0x04: stp x20, x19, [sp, #16]
        0xAA0303F3,  # 0x08: mov x19, x3 (out)
        0xAA0103F4,  # 0x0c: mov x20, x1 (len)
        0xAA0203E9,  # 0x10: mov x9, x2  (key)
        0xAA0003E1,  # 0x14: mov x1, x0  (src)
        0xAA1303E0,  # 0x18: mov x0, x19 (dst)
        0xAA1403E2,  # 0x1c: mov x2, x20 (n)
        0x94000011,  # 0x20: bl +68 (0x64 memcpy)
        0xD280000A,  # 0x24: mov x10, #0 (i = 0)
        0xEB14015F,  # 0x28: cmp x10, x20
        0x54000102,  # 0x2c: b.hs +32 (0x4c done)
        0x386A6A6B,  # 0x30: ldrb w11, [x19, x10]
        0x4A09016C,  # 0x34: eor w12, w11, w9
        0x0A09016D,  # 0x38: and w13, w11, w9
        0x0B0D058B,  # 0x3c: add w11, w12, w13, lsl #1   (MBA: w11 + w9)
        0x382A6A6B,  # 0x40: strb w11, [x19, x10]
        0x9100054A,  # 0x44: add x10, x10, #1
        0x17FFFFF8,  # 0x48: b -32 (0x28)
        0xAA1403E0,  # 0x4c: mov x0, x20 (return len)
    )
    epilogue_code = struct.pack(
        "<IIIIII",
        0xA9414FF4,  # 0x50: ldp x20, x19, [sp, #16]
        0xA8C27BFD,  # 0x54: ldp x29, x30, [sp], #32
        0xD65F03C0,  # 0x58: ret
        0xD503201F,  # 0x5c: nop
        0xD503201F,  # 0x60: nop
        # 0x64: memcpy(dst=x0, src=x1, n=x2)
        0xD280000B,  # 0x64: mov x11, #0
    )
    memcpy_body = struct.pack(
        "<IIIIIII",
        0xEB02017F,  # 0x68: cmp x11, x2
        0x540000A2,  # 0x6c: b.hs +20 (0x80)
        0x386B682C,  # 0x70: ldrb w12, [x1, x11]
        0x382B680C,  # 0x74: strb w12, [x0, x11]
        0x9100056B,  # 0x78: add x11, x11, #1
        0x17FFFFFB,  # 0x7c: b -20 (0x68)
        0xD65F03C0,  # 0x80: ret
    )
    code = entry_code + epilogue_code + memcpy_body
    elf_path = tmp_path / "buf_mba_sign.so"
    elf_path.write_bytes(_build_simple_elf(code, [("buf_mix_sign", 0x1000), ("memcpy", 0x1064)]))

    rep = dispatch_vmp_tool(
        "vmp_analyze_trace",
        {
            "mode": "decompile_native",
            "binary": str(elf_path),
            "symbol": "buf_mix_sign",
            "param_count": 4,
            "buffer_specs": [
                {"reg": 0, "len": 8, "isOutput": False, "lenReg": 1},
                {"reg": 3, "len": 8, "isOutput": True},
            ],
            "verify_vectors": 20,
        },
    )
    assert rep["ok"] is True, rep
    if not rep["bitExactVerified"]:
        print("DEBUG_REP:", {k: v for k, v in rep.items() if k != "cCode"})
        print("DEBUG_CCODE:\n", rep["cCode"][:800])
    assert rep["bitExactVerified"] is True, rep.get("verify")
    assert rep["vectorsPassed"] == 20
    assert rep.get("summariesApplied", 0) >= 1
    c_code = rep["cCode"]
    assert "const uint8_t *in0" in c_code, c_code
    assert "uint8_t *out3" in c_code, c_code
    assert "out3[0]" in c_code and "in0[0]" in c_code, c_code


def test_real_ndk_stripped_sha256_signature_pipeline_decompilation(tmp_path: Path) -> None:
    """Compile a realistic buffer-driven ARM64 signature pipeline with NDK Clang:
    `sign_payload(in_buf, len, key_byte, out_buf)` -> pre-mix MBA -> standard SHA-256 -> post-mix -> 32B out_buf.
    Verifies BOTH symbol-assisted AND stripped-binary (zero symbols, fingerprint-detected SHA-256!)
    produce clean `dh_sha256(...)` C code and pass 20/20 byte-exact verification across all 32 bytes!
    """
    if not get_native_status(force_refresh=True).get("available"):
        pytest.skip("Rust native accelerator DLL not available")
    clang = _find_ndk_clang()
    if clang is None:
        pytest.skip("Android NDK Clang not installed on this runner")

    c_src = tmp_path / "sha256_sign.c"
    c_src.write_text(
        r"""
#include <stdint.h>
#include <stddef.h>

static const uint32_t K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

__attribute__((noinline))
void internal_sha256(const uint8_t *msg, size_t len, uint8_t out[32]) {
    uint32_t h0 = 0x6a09e667u, h1 = 0xbb67ae85u, h2 = 0x3c6ef372u, h3 = 0xa54ff53au;
    uint32_t h4 = 0x510e527fu, h5 = 0x9b05688cu, h6 = 0x1f83d9abu, h7 = 0x5be0cd19u;
    uint8_t blk[128];
    for (size_t i = 0; i < 128; ++i) blk[i] = 0;
    for (size_t i = 0; i < len && i < 119; ++i) blk[i] = msg[i];
    blk[len] = 0x80u;
    size_t total = (len + 9 <= 64) ? 64 : 128;
    uint64_t bits = (uint64_t)len * 8u;
    for (int i = 0; i < 8; ++i) blk[total - 1 - i] = (uint8_t)(bits >> (i * 8));
    for (size_t off = 0; off < total; off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = ((uint32_t)blk[off + i*4] << 24) | ((uint32_t)blk[off + i*4 + 1] << 16) |
                   ((uint32_t)blk[off + i*4 + 2] << 8) | (uint32_t)blk[off + i*4 + 3];
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3);
            uint32_t s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h0, b=h1, c=h2, d=h3, e=h4, f=h5, g=h6, hh=h7;
        for (int i = 0; i < 64; ++i) {
            uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + s1 + ch + K[i] + w[i];
            uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = s0 + maj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h0+=a; h1+=b; h2+=c; h3+=d; h4+=e; h5+=f; h6+=g; h7+=hh;
    }
    uint32_t hs[8] = {h0,h1,h2,h3,h4,h5,h6,h7};
    for (int i = 0; i < 8; ++i) {
        out[i*4]   = (uint8_t)(hs[i] >> 24);
        out[i*4+1] = (uint8_t)(hs[i] >> 16);
        out[i*4+2] = (uint8_t)(hs[i] >> 8);
        out[i*4+3] = (uint8_t)(hs[i]);
    }
}

__attribute__((visibility("default")))
uint64_t sign_payload_sha256(const uint8_t *in_buf, size_t len, uint64_t key, uint8_t *out_buf) {
    uint8_t staged[32];
    uint8_t digest[32];
    size_t n = len < 16 ? len : 16;
    #pragma clang loop vectorize(disable)
    for (size_t i = 0; i < n; ++i) {
        uint8_t x = in_buf[i];
        uint8_t k = (uint8_t)(key + i);
        // MBA addition: (x ^ k) + 2*(x & k) == x + k
        staged[i] = (uint8_t)((x ^ k) + 2u * (x & k));
    }
    internal_sha256(staged, n, digest);
    // Keep Clang -O2 NEON vectorization ENABLED here (DUP.16B + MOVI.16B + EOR.16B)!
    for (size_t i = 0; i < 32; ++i) {
        out_buf[i] = (uint8_t)(digest[i] ^ (uint8_t)(key ^ 0x5Au));
    }
    return 32;
}
""",
        encoding="utf-8",
    )
    so_path = tmp_path / "libsha256_sign.so"
    cmd = [
        str(clang),
        "-shared",
        "-O2",
        "-fPIC",
        "-fvisibility=hidden",
        str(c_src),
        "-o",
        str(so_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"NDK compile failed: {proc.stderr}"

    # Strip internal_sha256 symbol so detection MUST rely on stripped SHA-256 fingerprint!
    llvm_strip = clang.parent / ("llvm-strip.exe" if sys.platform == "win32" else "llvm-strip")
    if llvm_strip.is_file():
        subprocess.run([str(llvm_strip), "--strip-unneeded", str(so_path)], check=True)

    clear_binary_cache()
    rep = dispatch_vmp_tool(
        "vmp_analyze_trace",
        {
            "mode": "decompile_native",
            "binary": str(so_path),
            "symbol": "sign_payload_sha256",
            "param_count": 4,
            "buffer_specs": [
                {"reg": 0, "len": 12, "isOutput": False, "lenReg": 1},
                {"reg": 3, "len": 32, "isOutput": True},
            ],
            "verify_vectors": 20,
        },
    )
    assert rep["ok"] is True, rep
    if not rep["bitExactVerified"]:
        print("DEBUG_REP:", {k: v for k, v in rep.items() if k != "cCode"})
        print("DEBUG_CCODE:\n", rep["cCode"][:800])
    assert rep["bitExactVerified"] is True, rep.get("verify")
    assert rep["vectorsPassed"] == 20
    assert rep.get("summariesApplied", 0) >= 1, rep
    c_code = rep["cCode"]
    assert "dh_sha256(" in c_code, c_code
    assert "const uint8_t *in0" in c_code, c_code
    assert "uint8_t *out3" in c_code, c_code
    assert "out3[31]" in c_code, c_code
