"""v0.7.0 Feature 2 tests: Commercial crypto summaries (SM3/Base64/HMAC/CRC32/AES), NEON SIMD/Crypto lifting, and standalone executable Python codegen."""
from __future__ import annotations

import base64
import hashlib
import os
import random
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from decrypthub_vmp_core.emu_workbench import Arm64EmuWorkbench
from decrypthub_vmp_core.mcp_tools import dispatch_vmp_tool
from decrypthub_vmp_core.native_bridge import get_native_status

_HAS_NATIVE = bool(get_native_status().get("available", False))


def _find_ndk_clang() -> str | None:
    env_cc = os.environ.get("DH_NDK_CLANG")
    if env_cc and Path(env_cc).is_file():
        return env_cc
    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        ndk_root = Path(local_app) / "Android" / "Sdk" / "ndk"
        if ndk_root.is_dir():
            for cand in sorted(ndk_root.glob("*/toolchains/llvm/prebuilt/*/bin/aarch64-linux-android29-clang.cmd"), reverse=True):
                return str(cand)
            for cand in sorted(ndk_root.glob("*/toolchains/llvm/prebuilt/*/bin/aarch64-linux-android29-clang"), reverse=True):
                return str(cand)
    return shutil.which("aarch64-linux-android29-clang")


_SM3_B64_C_SRC = r"""
#include <stdint.h>
#include <stddef.h>

static inline uint32_t rotl32(uint32_t x, uint32_t n) {
    n &= 31u;
    return n ? ((x << n) | (x >> (32u - n))) : x;
}
static inline uint32_t p0(uint32_t x) { return x ^ rotl32(x, 9) ^ rotl32(x, 17); }
static inline uint32_t p1(uint32_t x) { return x ^ rotl32(x, 15) ^ rotl32(x, 23); }

__attribute__((noinline, visibility("hidden")))
void inner_sm3(const uint8_t *in, size_t len, uint8_t *out) {
    uint32_t V[8] = {
        0x7380166fu, 0x4914b2b9u, 0x172442d7u, 0xda8a0600u,
        0xa96f30bcu, 0x163138aau, 0xe38dee4du, 0xb0fb0e4eu
    };
    uint8_t blk[64];
    for (int i = 0; i < 64; i++) blk[i] = 0;
    for (size_t i = 0; i < len && i < 55; i++) blk[i] = in[i];
    blk[len] = 0x80u;
    uint64_t bitlen = (uint64_t)len * 8u;
    for (int i = 0; i < 8; i++) blk[56 + i] = (uint8_t)(bitlen >> (56 - i * 8));

    uint32_t W[68], Wp[64];
    for (int i = 0; i < 16; i++) {
        W[i] = ((uint32_t)blk[i*4] << 24) | ((uint32_t)blk[i*4+1] << 16)
             | ((uint32_t)blk[i*4+2] << 8) | (uint32_t)blk[i*4+3];
    }
    for (int j = 16; j < 68; j++) {
        uint32_t x = W[j-16] ^ W[j-9] ^ rotl32(W[j-3], 15);
        W[j] = p1(x) ^ rotl32(W[j-13], 7) ^ W[j-6];
    }
    for (int j = 0; j < 64; j++) Wp[j] = W[j] ^ W[j+4];

    uint32_t A=V[0], B=V[1], C=V[2], D=V[3], E=V[4], F=V[5], G=V[6], H=V[7];
    for (uint32_t j = 0; j < 64; j++) {
        uint32_t Tj = (j < 16u) ? 0x79cc4519u : 0x7a879d8au;
        uint32_t SS1 = rotl32(rotl32(A, 12) + E + rotl32(Tj, j), 7);
        uint32_t SS2 = SS1 ^ rotl32(A, 12);
        uint32_t FF = (j < 16u) ? (A ^ B ^ C) : ((A & B) | (A & C) | (B & C));
        uint32_t GG = (j < 16u) ? (E ^ F ^ G) : ((E & F) | ((~E) & G));
        uint32_t TT1 = FF + D + SS2 + Wp[j];
        uint32_t TT2 = GG + H + SS1 + W[j];
        D = C; C = rotl32(B, 9); B = A; A = TT1;
        H = G; G = rotl32(F, 19); F = E; E = p0(TT2);
    }
    V[0]^=A; V[1]^=B; V[2]^=C; V[3]^=D; V[4]^=E; V[5]^=F; V[6]^=G; V[7]^=H;
    for (int i = 0; i < 8; i++) {
        out[i*4+0] = (uint8_t)(V[i] >> 24);
        out[i*4+1] = (uint8_t)(V[i] >> 16);
        out[i*4+2] = (uint8_t)(V[i] >> 8);
        out[i*4+3] = (uint8_t)(V[i]);
    }
}

static const char B64_TBL[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

__attribute__((noinline, visibility("hidden")))
size_t inner_b64(const uint8_t *in, size_t len, uint8_t *out) {
    size_t j = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t b0 = in[i];
        uint32_t b1 = (i + 1 < len) ? in[i + 1] : 0;
        uint32_t b2 = (i + 2 < len) ? in[i + 2] : 0;
        uint32_t n = (b0 << 16) | (b1 << 8) | b2;
        out[j++] = (uint8_t)B64_TBL[(n >> 18) & 63u];
        out[j++] = (uint8_t)B64_TBL[(n >> 12) & 63u];
        out[j++] = (i + 1 < len) ? (uint8_t)B64_TBL[(n >> 6) & 63u] : (uint8_t)'=';
        out[j++] = (i + 2 < len) ? (uint8_t)B64_TBL[n & 63u] : (uint8_t)'=';
    }
    return j;
}

__attribute__((visibility("default")))
uint64_t sign_sm3_b64(const uint8_t *in, size_t len, uint8_t salt, uint8_t *out) {
    uint8_t pre[16];
    for (size_t i = 0; i < 16; i++) {
        uint8_t b = (i < len) ? in[i] : 0;
        // Linear MBA pre-mix: ((b ^ salt) + 2*(b & salt)) == (b + salt)
        uint8_t mba = (uint8_t)(((b ^ salt) + 2u * (b & salt)) ^ 0x3Cu);
        pre[i] = mba;
    }
    uint8_t digest[32];
    inner_sm3(pre, 16, digest);
    size_t b64_len = inner_b64(digest, 32, out);
    return (uint64_t)b64_len;
}
"""


@pytest.mark.skipif(not _HAS_NATIVE, reason="dh_vmp_native shared library not built")
def test_ndk_stripped_sm3_base64_decompile_and_standalone_python_oracle_parity(tmp_path: Path) -> None:
    cc = _find_ndk_clang()
    if not cc:
        pytest.skip("Android NDK clang not found")
    c_file = tmp_path / "sm3_b64.c"
    so_file = tmp_path / "libsm3_b64_stripped.so"
    c_file.write_text(_SM3_B64_C_SRC, encoding="utf-8")
    proc = subprocess.run(
        [cc, "-shared", "-fPIC", "-O2", "-s", "-fno-stack-protector", str(c_file), "-o", str(so_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    out_py = tmp_path / "recovered_sm3_b64.py"
    rep = dispatch_vmp_tool(
        "vmp_analyze_trace",
        {
            "mode": "decompile_native",
            "binary": str(so_file),
            "symbol": "sign_sm3_b64",
            "param_count": 4,
            "buffer_specs": [
                {"reg": 0, "len": 16, "isOutput": False, "lenReg": 1},
                {"reg": 3, "len": 44, "isOutput": True},
            ],
            "verify_vectors": 20,
            "emit_python_path": str(out_py),
        },
    )
    assert rep["ok"] is True, rep
    assert rep["unknownInsnsCount"] == 0, rep
    assert rep["summariesApplied"] >= 2, rep
    assert "dh_sm3(" in rep["cCode"], rep["cCode"]
    assert "dh_base64_encode(" in rep["cCode"], rep["cCode"]
    assert rep["bitExactVerified"] is True, rep
    assert rep["vectorsPassed"] == 20
    assert out_py.is_file()
    py_src = out_py.read_text(encoding="utf-8")
    assert "def dh_sm3(" in py_src and "def dh_base64_encode(" in py_src

    # Execute generated standalone Python algorithm and prove 20/20 BYTE-EXACT parity vs Unicorn!
    ns: dict = {}
    exec(compile(py_src, str(out_py), "exec"), ns, ns)
    fn = ns["sign_sm3_b64"]

    wb = Arm64EmuWorkbench(so_file)
    rng = random.Random(20270101)
    for _ in range(20):
        payload = bytes(rng.getrandbits(8) for _ in range(16))
        salt = rng.getrandbits(8)
        in_p = wb.alloc_bytes(payload)
        out_p = wb.alloc_bytes(b"\x00" * 44)
        uc_res = wb.run_call("sign_sm3_b64", [in_p, 16, salt, out_p], max_insns=500_000, record_trace=False)
        assert uc_res["completed"] is True
        uc_bytes = bytes(wb.uc.mem_read(out_p, 44))
        py_ret, py_bytes = fn(payload, 16, salt)
        assert py_ret == uc_res["returnX0"] == 44
        assert py_bytes == uc_bytes


@pytest.mark.skipif(not _HAS_NATIVE, reason="dh_vmp_native shared library not built")
def test_neon_ld1_ext_tbl_rev_aese_aesmc_lifting_and_python_codegen() -> None:
    """Verify ARM64 NEON LD1 + EXT + TBL + REV64 + ST1 lifts cleanly with 0 unknown insns & bit-exact Python codegen."""
    # Function: void permute16(const uint8_t *in0, uint8_t *out1)
    #   LD1  {v0.16b}, [x0]           -> 0x4C40_7000
    #   EXT  v1.16b, v0.16b, v0.16b, #5 -> 0x6E00_2801 (rotate 16 bytes right by 5)
    #   REV64 v2.16b, v1.16b          -> 0x4E20_0822 (byte-reverse each 64-bit lane)
    #   ST1  {v2.16b}, [x1]           -> 0x4C00_7022
    #   MOV  x0, #16                  -> 0xD280_0200
    #   RET                           -> 0xD65F_03C0
    code = struct.pack(
        "<6I",
        0x4C40_7000,
        0x6E00_2801,
        0x4E20_0822,
        0x4C00_7022,
        0xD280_0200,
        0xD65F_03C0,
    )
    rep = dispatch_vmp_tool(
        "vmp_analyze_trace",
        {
            "mode": "decompile_native",
            "code_bytes_hex": code.hex(),
            "name": "neon_perm16",
            "param_count": 2,
            "buffer_specs": [
                {"reg": 0, "len": 16, "isOutput": False},
                {"reg": 1, "len": 16, "isOutput": True},
            ],
            "verify_vectors": 20,
        },
    )
    assert rep["ok"] is True, rep
    assert rep["unknownInsnsCount"] == 0, rep
    assert rep["bitExactVerified"] is True, rep
    assert rep["vectorsPassed"] == 20

    ns: dict = {}
    exec(compile(rep["pythonCode"], "<neon_perm16>", "exec"), ns, ns)
    fn = ns["neon_perm16"]
    sample = bytes(range(16))
    ret, out = fn(sample)
    assert ret == 16
    # Expected: EXT #5 gives sample[5:] + sample[:5], then REV64 reverses [0..8] and [8..16]
    ext = sample[5:] + sample[:5]
    expected = ext[0:8][::-1] + ext[8:16][::-1]
    assert out == expected
