"""Commercial-grade real-compiler (NDK Clang ARM64 -O2 RELR stripped) E2E tests and
deterministic regression tests for OLLVM CFF/BCF, rolling-key Register-VM, variable-length
Stack-VM, SiMBA, companion SO/.init_array/JNI_OnLoad, and 11-arg Apple CommonCrypto ABI.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from decrypthub_vmp_core import (
    Arm64EmuWorkbench,
    analyze_binary_vmp,
    deflatten_cff_function,
    detect_modified_crypto_tables,
    generate_test_vectors,
    lift_trace_slice,
    probe_pipeline_stages,
    profile_vm_architecture,
    verify_oracle_parity,
)
from decrypthub_vmp_core.aes_scanner import _AES_SBOX
from decrypthub_vmp_core.cff_deflatten import _is_opaque_parity_fork
from decrypthub_vmp_core.emu_stubs import _aes_crypt_pure
from decrypthub_vmp_core.ssa_expr import _bin_e, _const_e, _sym_e
from decrypthub_vmp_core.vm_devirt import (
    build_virtual_disasm_and_pseudo_c,
    reconstruct_virtual_cfg_and_format,
)
from decrypthub_vmp_core.vm_handler_lifter import (
    _detect_vm_storage_layout,
    _is_always_even_expr,
    _lift_vm_handler_body,
)

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "commercial_vmp"


# =============================================================================
# PART 1: Deterministic CI-Always-On Regression Tests (no NDK required)
# =============================================================================


def test_bcf_parity_prover_recognizes_madd_and_mul_patterns() -> None:
    x = _sym_e("x12")
    # madd w13, w12, w12, w12 -> x + (x * x) === x*(x+1), always even
    assert _is_always_even_expr(_bin_e("+", x, _bin_e("*", x, x, [0]), [0])) is True
    # x * (x + 1) and x * (x - 1)
    assert _is_always_even_expr(_bin_e("*", x, _bin_e("+", x, _const_e(1), [0]), [0])) is True
    assert _is_always_even_expr(_bin_e("*", _bin_e("-", x, _const_e(1), [0]), x, [0])) is True
    # (x << 1) and even constants
    assert _is_always_even_expr(_bin_e("<<", x, _const_e(1), [0])) is True
    assert _is_always_even_expr(_const_e(42)) is True
    # Odd constant or arbitrary symbol must NOT be proven even
    assert _is_always_even_expr(_const_e(7)) is False
    assert _is_always_even_expr(x) is False
    assert _is_always_even_expr(_bin_e("+", x, _const_e(1), [0])) is False


def test_cff_opaque_parity_fork_detection() -> None:
    blk_csel = {
        "insns": [
            (0x1960, "ldr", "w23, [sp, #0xc]"),
            (0x1964, "mul", "w13, w13, w15"),
            (0x1968, "ldr", "w24, [sp, #0xc]"),
            (0x1970, "madd", "w23, w23, w24, w23"),
            (0x1974, "tst", "w23, #1"),
            (0x1978, "csel", "w23, w17, w16, eq"),
        ]
    }
    assert _is_opaque_parity_fork(blk_csel, 0x1978, "csel", "w23, w17, w16, eq") is True
    assert _is_opaque_parity_fork(blk_csel, 0x1978, "csel", "w23, w17, w16, ne") is False

    # Clang-19 lowers `(v * (v + 1)) & 1` to `mvn w24, w24; mul w23, w23, w24; tst w23, #1`
    blk_clang19 = {
        "insns": [
            (0x49d4, "ldr", "w23, [sp, #0xc]"),
            (0x49d8, "ldr", "w24, [sp, #0xc]"),
            (0x49e0, "mvn", "w24, w24"),
            (0x49e4, "mul", "w23, w23, w24"),
            (0x49ec, "tst", "w23, #1"),
            (0x49f0, "csel", "w23, w2, w17, eq"),
        ]
    }
    assert _is_opaque_parity_fork(blk_clang19, 0x49f0, "csel", "w23, w2, w17, eq") is True
    assert _is_opaque_parity_fork(blk_clang19, 0x49f0, "csel", "w23, w2, w17, ne") is False

    # Genuine non-opaque branch must return None
    blk_real = {
        "insns": [
            (0x20d0, "add", "w8, w8, #1"),
            (0x20d4, "cmp", "w8, #3"),
            (0x20d8, "csel", "w23, w19, w7, lo"),
        ]
    }
    assert _is_opaque_parity_fork(blk_real, 0x20d8, "csel", "w23, w19, w7, lo") is None


def test_stack_allocated_vrf_detection_does_not_hijack_scratch_reg() -> None:
    """Clang emits `mov x10, sp; str w8, [x10, w27, uxtw #2]` and `mov x8, sp; ldr w9, [x8, w9, uxtw #2]`.
    Storage layout detection must report `vrf == 'sp'` (4-byte slots), never hijacking `x10` or `x8`!
    """
    handlers = [
        [
            "0x2914: mov x10, sp",
            "0x2920: str w8, [x10, w27, uxtw #2]",
            "0x2948: br x11",
        ],
        [
            "0x2a64: mov x8, sp",
            "0x2a68: neg w10, w10",
            "0x2a70: ldr w9, [x8, w9, uxtw #2]",
            "0x2a78: ror w9, w9, w10",
            "0x2a80: str w9, [x8, w27, uxtw #2]",
            "0x2aac: br x11",
        ],
    ]
    vrf_reg, vrf_shift, vsp_reg, _ = _detect_vm_storage_layout(handlers, "x26")
    assert vrf_reg == "sp"
    assert vrf_shift == 2
    assert vsp_reg is None

    lifted = _lift_vm_handler_body(
        handlers[1],
        vpc_reg="x26",
        vpc_delta=0,
        decoded_fields={},
        vm_ctx_regs=set(),
        stride_bytes=4,
        vrf_base_reg=vrf_reg,
        vrf_shift=vrf_shift,
    )
    assert lifted["liftedSemantics"] == "VR[x27] = rol32(VR[x9], x10)"


def test_stack_vm_narrow_32bit_vsp_and_indirect_dup_lifting() -> None:
    """Clang optimizes `(uint32_t)(*--vsp)` on `uint64_t *vsp` to narrow 32-bit `ldr w12, [x8, #-8]!`
    + `ldur w13, [x8, #-8]` + `stur x12, [x8, #-8]`, and lowers DUP to `add x13, x8, #8; mov x8, x13`.
    """
    add_mba_handler = [
        "0x1b0c: ldrb w11, [x10], #1",
        "0x1b10: ldr w12, [x8, #-8]!",
        "0x1b14: ldur w13, [x8, #-8]",
        "0x1b20: and w14, w13, w12",
        "0x1b24: eor w12, w13, w12",
        "0x1b2c: add w12, w12, w14, lsl #1",
        "0x1b30: stur x12, [x8, #-8]",
        "0x1b34: br x11",
    ]
    dup_handler = [
        "0x1b88: ldrb w11, [x10], #1",
        "0x1b8c: ldur x12, [x8, #-8]",
        "0x1b90: add x13, x8, #8",
        "0x1b9c: str x12, [x8]",
        "0x1ba0: mov x8, x13",
        "0x1ba8: br x11",
    ]
    lifted_add = _lift_vm_handler_body(
        add_mba_handler,
        vpc_reg="x10",
        vpc_delta=1,
        decoded_fields={},
        vm_ctx_regs=set(),
        stride_bytes=2,
        vsp_base_reg="x8",
        vsp_elem_bytes=8,
    )
    assert lifted_add["liftedSemantics"] == "vsp[-2] = vsp[-1] + vsp[-2]; vsp -= 1"

    lifted_dup = _lift_vm_handler_body(
        dup_handler,
        vpc_reg="x10",
        vpc_delta=1,
        decoded_fields={},
        vm_ctx_regs=set(),
        stride_bytes=2,
        vsp_base_reg="x8",
        vsp_elem_bytes=8,
    )
    assert lifted_dup["liftedSemantics"] == "vsp[0] = vsp[-1]; vsp += 1"


def test_handler_lifter_cset_ubfiz_adrp_bl_csel_vpc_and_tbz_opaque_skip() -> None:
    # 1. `tbz (x*(x+1)), #0, .Lreal` must skip dead bogus 0xdeadbeef block and simplify MBA add
    mba_bcf_handler = [
        "0x2990: mov x10, sp",
        "0x2994: mov w11, w27",
        "0x2998: ldr w12, [x10, w9, uxtw #2]",
        "0x299c: madd w13, w12, w12, w12",
        "0x29a0: tbz w13, #0, #0x29c4",
        "0x29a4: lsl x12, x11, #2",
        "0x29a8: mov w14, #0xbeef",
        "0x29ac: movk w14, #0xdead, lsl #16",
        "0x29b4: ldr w13, [x10, x12]",
        "0x29b8: eor w13, w13, w14",
        "0x29bc: str w13, [x10, x12]",
        "0x29c4: ldr w8, [x10, w8, uxtw #2]",
        "0x29d0: and w9, w8, w12",
        "0x29d4: eor w8, w8, w12",
        "0x29dc: add w8, w8, w9, lsl #1",
        "0x29e4: str w8, [x10, x11, lsl #2]",
        "0x2a10: br x11",
    ]
    res_mba = _lift_vm_handler_body(
        mba_bcf_handler,
        vpc_reg="x26",
        vpc_delta=0,
        decoded_fields={},
        vm_ctx_regs=set(),
        stride_bytes=4,
        vrf_base_reg="sp",
        vrf_shift=2,
    )
    assert "0xbeef" not in (res_mba["liftedSemantics"] or "")
    assert "0xdead" not in (res_mba["liftedSemantics"] or "")
    assert res_mba["liftedSemantics"] == "VR[x27] = VR[x8] + VR[x9]"

    # 2. `cset` must write comparison AST (not leave stale register value!)
    cset_handler = [
        "0x2c10: mov x10, sp",
        "0x2c18: ldr w9, [x10, w9, uxtw #2]",
        "0x2c1c: ldr w8, [x10, w8, uxtw #2]",
        "0x2c20: cmp w9, w8",
        "0x2c28: cset w9, lo",
        "0x2c34: str w9, [x10, w27, uxtw #2]",
        "0x2c5c: br x11",
    ]
    res_cset = _lift_vm_handler_body(
        cset_handler,
        vpc_reg="x26",
        vpc_delta=0,
        decoded_fields={},
        vm_ctx_regs=set(),
        stride_bytes=4,
        vrf_base_reg="sp",
        vrf_shift=2,
    )
    assert res_cset["liftedSemantics"] == "VR[x27] = VR[x9] < VR[x8]"

    # 3. `bl` must clobber `x0` to `call_<target>_ret` and `ubfiz` must recognize shifted VRF index
    call_handler = [
        "0x2cb8: mov x28, sp",
        "0x2cbc: mov x0, x21",
        "0x2cc0: mov x1, x20",
        "0x2cc4: ldr w2, [x28, w9, uxtw #2]",
        "0x2cc8: bl #0x2ec0",
        "0x2ccc: ubfiz x8, x27, #2, #0x20",
        "0x2cd8: ldr w9, [x28, x8]",
        "0x2ce0: eor w9, w9, w0",
        "0x2ce4: str w9, [x28, x8]",
        "0x2d10: br x11",
    ]
    res_call = _lift_vm_handler_body(
        call_handler,
        vpc_reg="x26",
        vpc_delta=0,
        decoded_fields={},
        vm_ctx_regs={"x21", "x20"},
        stride_bytes=4,
        vrf_base_reg="sp",
        vrf_shift=2,
    )
    assert "vm_host_call_0x2ec0(ctx_x21, ctx_x20, VR[x9])" in (res_call["liftedSemantics"] or "")
    assert "call_0x2ec0_ret ^ VR[x27]" in (res_call["liftedSemantics"] or "")

    # 4. Indirect `csel` feeding `vpc` (`csel w8, wzr, w8, eq; add x9, x26, w8; add x26, x9, #4`)
    jnz_handler = [
        "0x2c60: mov x10, sp",
        "0x2c6c: ldr w9, [x10, w9, uxtw #2]",
        "0x2c70: cmp w9, #0",
        "0x2c74: csel w8, wzr, w8, eq",
        "0x2c78: add x9, x26, w8, sxtw #2",
        "0x2c80: add x26, x9, #4",
        "0x2cb4: br x11",
    ]
    res_jnz = _lift_vm_handler_body(
        jnz_handler,
        vpc_reg="x26",
        vpc_delta=0,
        decoded_fields={},
        vm_ctx_regs=set(),
        stride_bytes=4,
        vrf_base_reg="sp",
        vrf_shift=2,
    )
    assert (res_jnz["liftedSemantics"] or "").startswith("if (VR[x9] != 0) goto ")


def test_vm_devirt_overfit_encrypted_vs_width1_tiebreaker_and_expr_to_reg() -> None:
    # A. Rolling-key encrypted bytecode: 20 unique encrypted 4-byte instructions over 5 handlers -> overfit_encrypted!
    enc_events = []
    for i in range(20):
        h_pc = hex(0x100002000 + (i % 5) * 0x40)
        vpc_va = 0x400000000 + i * 4
        regs = [0] * 29
        regs[26] = vpc_va + 4
        regs[8] = (i % 4) << 24  # decrypted word holding src2 in bits 24..27
        regs[27] = i % 8         # dst
        regs[9] = (i + 1) % 8    # src1
        # Every encrypted byte is unique across all 20 instructions (naive purity == 1.0!)
        enc_word = struct.pack("<I", ((i * 73 + 17) & 0xFF) | (((i * 37 + 91) & 0xFF) << 8) | (i << 16))
        enc_events.append((h_pc, regs, vpc_va, enc_word.hex(), 4))
    _deltas, vcfg, fmt = reconstruct_virtual_cfg_and_format(
        enc_events, top_vpc_reg="x26", top_vpc_idx=26, top_vpc_stride=4
    )
    assert fmt is not None
    assert fmt["encryptedOrRollingKey"] is True
    assert vcfg is not None

    # Verify `expr_to_reg` substitutes decrypted composite prelude expression `(VM_OP_U32(0) ^ x8)` from `regs[8]`
    dec_expr = _bin_e("^", ("field", 4, 0, 0, None), _sym_e("x8"), [0])
    src2_idx = _bin_e("&", _bin_e(">>", dec_expr, _const_e(24), [0]), _const_e(15), [0])
    effects = {"0x100002000": [{"kind": "vr_store", "dstIdx": _sym_e("x27"), "valExpr": _bin_e("^", ("vr", src2_idx), ("vr", _sym_e("x9")), [0])}]}
    handler_table = [{"handlerId": f"H0{k}", "handlerPc": hex(0x100002000 + k * 0x40), "vmOpHint": "vm_xor"} for k in range(5)]
    vdis, vpseudoc = build_virtual_disasm_and_pseudo_c(
        primary_pc="0x100002a60",
        primary_events=enc_events,
        top_vpc_idx=26,
        virtual_cfg=vcfg,
        bytecode_format=fmt,
        handler_isa_table=handler_table,
        handler_lifted_effects=effects,
        prelude_decoded_fields={"x8": dec_expr},
        detected_vrf_reg="sp",
        detected_vrf_shift=2,
    )
    assert any(d.get("liftedStmt") == "vr[0] = vr[0] ^ vr[1]" for d in vdis)
    assert "VM_OP_U32" not in "\n".join(vpseudoc)


# =============================================================================
# PART 2: Real Android NDK Clang ARM64 -O2 RELR Stripped Commercial E2E Tests
# =============================================================================


def _find_ndk_clang_and_strip() -> tuple[Path, Path] | None:
    """Locate an Android NDK ARM64 Clang + llvm-strip toolchain on the host (if installed)."""
    roots: list[Path] = []
    for env_key in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "NDK_HOME"):
        v = os.environ.get(env_key)
        if v:
            roots.append(Path(v))
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        ndk_parent = Path(local_app) / "Android" / "Sdk" / "ndk"
        if ndk_parent.is_dir():
            roots.extend(sorted(ndk_parent.iterdir(), reverse=True))
    home = Path.home()
    for cand_parent in (home / "Android" / "Sdk" / "ndk", home / "Library" / "Android" / "sdk" / "ndk"):
        if cand_parent.is_dir():
            roots.extend(sorted(cand_parent.iterdir(), reverse=True))

    is_win = sys.platform == "win32"
    host_tag = "windows-x86_64" if is_win else ("darwin-x86_64" if sys.platform == "darwin" else "linux-x86_64")
    clang_suffix = ".cmd" if is_win else ""
    strip_name = "llvm-strip.exe" if is_win else "llvm-strip"

    for root in roots:
        bin_dir = root / "toolchains" / "llvm" / "prebuilt" / host_tag / "bin"
        if not bin_dir.is_dir():
            continue
        strip_bin = bin_dir / strip_name
        if not strip_bin.is_file():
            continue
        for api in (29, 30, 31, 33, 34, 28, 26, 24):
            clang_bin = bin_dir / f"aarch64-linux-android{api}-clang{clang_suffix}"
            if clang_bin.is_file():
                return clang_bin, strip_bin
    return None


def _compile_stripped_arm64_so(
    clang: Path,
    strip: Path,
    c_src: Path,
    out_so: Path,
    extra_ldflags: list[str] | None = None,
) -> Path:
    unstripped = out_so.with_name(out_so.stem + "_unstripped.so")
    cmd = [
        str(clang),
        "-O2",
        "-fPIC",
        "-shared",
        "-Wl,--pack-dyn-relocs=android+relr",
        *(extra_ldflags or []),
        str(c_src),
        "-o",
        str(unstripped),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"NDK clang failed ({res.returncode}): {res.stderr or res.stdout}")
    shutil.copy2(unstripped, out_so)
    res_s = subprocess.run([str(strip), "--strip-all", str(out_so)], capture_output=True, text=True, check=False)
    if res_s.returncode != 0:
        raise RuntimeError(f"llvm-strip failed ({res_s.returncode}): {res_s.stderr or res_s.stdout}")
    return out_so


@pytest.fixture(scope="module")
def commercial_ndk_binaries(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    tc = _find_ndk_clang_and_strip()
    if tc is None:
        pytest.skip("Android NDK ARM64 Clang not installed on this runner; skipping real-compiler E2E tests.")
    clang, strip = tc
    out_dir = tmp_path_factory.mktemp("commercial_vmp_ndk")
    helper_so = _compile_stripped_arm64_so(
        clang, strip, FIXTURE_DIR / "companion_helper.c", out_dir / "libcompanion_helper.so"
    )
    main_so = _compile_stripped_arm64_so(
        clang,
        strip,
        FIXTURE_DIR / "commercial_vmp_stress.c",
        out_dir / "libcommercial_vmp_stripped.so",
        extra_ldflags=["-Wl,--allow-shlib-undefined"],
    )
    adv_so = _compile_stripped_arm64_so(
        clang,
        strip,
        FIXTURE_DIR / "adversarial_vmp_stress.c",
        out_dir / "libadversarial_vmp_stripped.so",
        extra_ldflags=["-Wl,--allow-shlib-undefined"],
    )
    return {"helper": helper_so, "main": main_so, "adversarial": adv_so}


# ---- Independent Pure-Python Ground-Truth Oracle for libcommercial_vmp ----
def _rotl32(v: int, n: int) -> int:
    n &= 31
    v &= 0xFFFFFFFF
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF if n else v


def _rotr32(v: int, n: int) -> int:
    n &= 31
    v &= 0xFFFFFFFF
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF if n else v


def _companion_fold_tag_py(buf: bytes, seed: int) -> int:
    h = (seed ^ 0x811C9DC5) & 0xFFFFFFFF
    for b in buf:
        h = (h ^ b) & 0xFFFFFFFF
        h = (h * 0x01000193) & 0xFFFFFFFF
        h = _rotl32(h, 13)
        h = (h + 0x9E3779B9) & 0xFFFFFFFF
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h & 0xFFFFFFFF


def _cff_mix_py(x: int, y: int, mode_flag: int) -> int:
    x &= 0xFFFFFFFF
    y &= 0xFFFFFFFF
    acc = (x + 0x1337) & 0xFFFFFFFF
    if mode_flag > 5:
        acc = (acc ^ y) & 0xFFFFFFFF
        acc = (acc + 3 * y) & 0xFFFFFFFF
    else:
        acc = (acc + _rotl32(y, 5)) & 0xFFFFFFFF
        if y & 1:
            acc = ((5 * (acc ^ 0x5A5A)) ^ 0x11223344) & 0xFFFFFFFF
    for r in (1, 2):
        acc = _rotl32(acc ^ 0xA5A55A5A, 3)
        if r < 2:
            acc = (acc + (x ^ r)) & 0xFFFFFFFF
    return acc


def _ref_commercial_sign(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes:
    sbox = bytearray(_AES_SBOX)
    sbox[0], sbox[17] = sbox[17], sbox[0]
    sbox[128], sbox[255] = sbox[255], sbox[128]
    b64 = "Dkdpgh4ZKsQB80/Mfvw36XI1R25+WUAlEi7NLboqYTOPuzmFjJnryx9HVGcaStCe"
    iv = [0x6A09E667, 0xBB67AE85, 0x13572468, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0xCAFE1234]

    plain = f"v=3&dev={device_id}&ts={ts}&n={nonce & 0xFFFFFFFF:08x}&p={payload[:96].hex()}".encode("ascii")
    vr = list(iv) + [0] * 8
    cff_salt = _cff_mix_py(len(plain), nonce & 0xFFFFFFFF, ts & 0xF)
    vr[0] ^= _companion_fold_tag_py(plain, vr[1])
    vr[7] ^= cff_salt

    def sub4(v: int) -> int:
        return (
            sbox[v & 0xFF]
            | (sbox[(v >> 8) & 0xFF] << 8)
            | (sbox[(v >> 16) & 0xFF] << 16)
            | (sbox[(v >> 24) & 0xFF] << 24)
        )

    for b in plain:
        vr[0] = (vr[0] + b) & 0xFFFFFFFF
        v9 = sub4(vr[0])
        vr[1] = (vr[1] ^ _rotl32(v9, 7)) & 0xFFFFFFFF
        vr[2] = (vr[2] + vr[1]) & 0xFFFFFFFF
        vr[3] = _rotr32(vr[2], 11)
        vr[4] = (vr[4] ^ vr[3]) & 0xFFFFFFFF
        vr[5] = (vr[5] + vr[4]) & 0xFFFFFFFF
        vr[6] = sub4(vr[5])
        vr[7] = (vr[7] ^ vr[6]) & 0xFFFFFFFF
        vr[0] = (vr[0] ^ vr[7]) & 0xFFFFFFFF

    dig = b"".join(struct.pack("<I", w) for w in vr[:8])
    out = []
    for i in range(0, 32, 3):
        a = dig[i]
        b = dig[i + 1] if i + 1 < 32 else 0
        c = dig[i + 2] if i + 2 < 32 else 0
        tr = (a << 16) | (b << 8) | c
        out.append(b64[(tr >> 18) & 63])
        out.append(b64[(tr >> 12) & 63])
        out.append(b64[(tr >> 6) & 63] if i + 1 < 32 else "=")
        out.append(b64[tr & 63] if i + 2 < 32 else "=")
    return "".join(out).encode("ascii")


def _boot_commercial_wb(bins: dict[str, Path]) -> tuple[Arm64EmuWorkbench, Any]:
    wb = Arm64EmuWorkbench(bins["main"])
    ex = wb.load_extra_image(bins["helper"])
    assert ex["reboundMainImports"] >= 1
    ia = wb.run_init_arrays()
    assert ia["executed"] >= 2 and ia["succeeded"] == ia["executed"]
    jo = wb.run_jni_onload()
    assert jo["found"] is True and jo["completed"] is True
    assert any(n["name"] == "signVmp" for n in jo["registeredNatives"])
    return wb, wb.capture_clean_state()


def test_real_ndk_commercial_init_array_jni_onload_100_vector_oracle_and_antitamper(
    commercial_ndk_binaries: dict[str, Path],
) -> None:
    st = analyze_binary_vmp(commercial_ndk_binaries["main"], use_cache=False)
    assert st["format"] == "elf"
    assert len(st["indirectBranches"]) >= 10
    assert any(s.get("syscallName") == "openat" for s in st["directSyscalls"])

    wb, clean = _boot_commercial_wb(commercial_ndk_binaries)
    # Ephemeral AES bootstrap key must be captured right before explicit_bzero wipes it in .init_array!
    assert any(
        k["keyHex"] == "00112233445566778899aabbccddeeff" and k["source"] == "pre-bzero"
        for k in wb.aes_schedules_captured
    )

    vectors = generate_test_vectors(100, seed=20261230)

    def _emu_oracle(payload: bytes, ts: int, nonce: int, dev: str) -> bytes:
        wb.restore_clean_state(clean)
        wb.tracer_pid = 0
        p_ptr = wb.alloc_bytes(payload)
        d_ptr = wb.alloc_cstr(dev)
        o_ptr = wb.alloc_bytes(b"\x00" * 44)
        r = wb.run_call("signVmp", [p_ptr, len(payload), ts, nonce, d_ptr, o_ptr], max_insns=2_000_000, scan_aes_schedules=False)
        assert r["completed"] is True
        return bytes(wb.uc.mem_read(o_ptr, 44))

    parity = verify_oracle_parity(_ref_commercial_sign, _emu_oracle, vectors)
    assert parity["ok"] is True and parity["passed"] == 100

    # Silent anti-tamper: TracerPid != 0 must poison output via direct raw Linux `svc #0` openat/read/close
    wb.restore_clean_state(clean)
    wb.tracer_pid = 4242
    p0 = wb.alloc_bytes(b"test1234")
    d0 = wb.alloc_cstr("dev0")
    o0 = wb.alloc_bytes(b"\x00" * 44)
    wb.run_call("signVmp", [p0, 8, 1798300000, 0x11223344, d0, o0], scan_aes_schedules=False)
    assert bytes(wb.uc.mem_read(o0, 44)) != _ref_commercial_sign(b"test1234", 1798300000, 0x11223344, "dev0")


def test_real_ndk_commercial_stage_locator_and_runtime_decrypted_crypto_tables(
    commercial_ndk_binaries: dict[str, Path],
) -> None:
    wb, clean = _boot_commercial_wb(commercial_ndk_binaries)
    wb.restore_clean_state(clean)
    wb.tracer_pid = 0

    def _mk(pl: bytes, ts_v: int, nc_v: int, dv_v: str):
        def _f(w: Arm64EmuWorkbench):
            pp = w.alloc_bytes(pl)
            dp = w.alloc_cstr(dv_v)
            op = w.alloc_bytes(b"\x00" * 44)
            return [pp, len(pl), ts_v, nc_v, dp, op], (lambda ww, o=op: bytes(ww.uc.mem_read(o, 44)))
        return _f

    rep = probe_pipeline_stages(
        wb,
        "signVmp",
        _mk(b"secret_payload_99", 1798300000, 0x11223344, "probe_dev"),
        {
            "payload_0": _mk(b"tecret_payload_99", 1798300000, 0x11223344, "probe_dev"),
            "ts_plus_1": _mk(b"secret_payload_99", 1798300001, 0x11223344, "probe_dev"),
            "nonce_xor_1": _mk(b"secret_payload_99", 1798300000, 0x11223345, "probe_dev"),
            "device_id_flip": _mk(b"secret_payload_99", 1798300000, 0x11223344, "Xrobe_dev"),
        },
        include_modified_tables=True,
    )
    assert rep["stageCount"] >= 3
    assert any(
        s["kindHint"] == "ascii-plaintext" and "v=3&dev=probe_dev&ts=1798300000" in s.get("basePreviewAscii", "")
        for s in rep["stages"]
    )
    assert any(s["size"] == 32 and s["kindHint"] == "high-entropy-crypto-or-hash" for s in rep["stages"])
    assert any(s["size"] == 44 and s["kindHint"] == "base64-or-hex-encoded" for s in rep["stages"])

    ct = rep["cryptoTables"]
    assert any(
        b["kind"] == "modified-base64-alphabet"
        and b["alphabet"] == "Dkdpgh4ZKsQB80/Mfvw36XI1R25+WUAlEi7NLboqYTOPuzmFjJnryx9HVGcaStCe"
        for b in ct["base64Alphabets"]
    )
    assert any(s["kind"] == "modified-aes-sbox" and s["diffCount"] == 4 for s in ct["sboxTables"])
    assert any(
        h["kind"] == "modified-sha256-iv" and h["matchedWords"] == 6 and len(h["modifiedWords"]) == 2
        for h in ct["hashIvs"]
    )


def test_real_ndk_commercial_compare_tree_and_jump_table_cff_deflattening(
    commercial_ndk_binaries: dict[str, Path],
) -> None:
    # 1. Compare-tree OLLVM CFF with LICM-hoisted prologue `csel`s & opaque predicates
    wb, clean = _boot_commercial_wb(commercial_ndk_binaries)
    wb.restore_clean_state(clean)
    rep_cmp = deflatten_cff_function(wb, "ollvm_cff_classify_and_mix")
    assert rep_cmp["cffDetected"] is True
    assert rep_cmp["realBlockCount"] == 7
    assert rep_cmp["cfgEdgeCount"] == 9
    assert rep_cmp["opaquePredicatesCollapsed"] >= 1
    assert rep_cmp["deadOrSwitchBlocksRemoved"] >= 10

    # 2. Dense 14-state Jump-Table OLLVM CFF (`adr/ldrb/add/br x24`) + in-block BCF opaque predicate
    wb_jt = Arm64EmuWorkbench(commercial_ndk_binaries["adversarial"])
    rep_jt = deflatten_cff_function(wb_jt, "jt_cff_complex")
    assert rep_jt["cffDetected"] is True
    assert rep_jt["realBlockCount"] == 13
    assert rep_jt["cfgEdgeCount"] == 16
    assert rep_jt["opaquePredicatesCollapsed"] >= 1
    assert rep_jt["deadOrSwitchBlocksRemoved"] >= 4
    # Confirm the BCF opaque predicate edge was collapsed (so dead bogus cases 11/12 were pruned: 13 real blocks, not 15)
    assert any("opaque-predicate collapsed" in e.get("condition", "") for e in rep_jt["cfgEdges"])
    non_entry_lines = [
        ln.strip().lower() for b in rep_jt["realBlocks"] if not b["isEntry"] for ln in b["disasm"]
    ]
    assert not any(ln.endswith(", #0xc") for ln in non_entry_lines)


def test_real_ndk_commercial_rolling_key_register_vm_devirt(
    commercial_ndk_binaries: dict[str, Path],
) -> None:
    wb, clean = _boot_commercial_wb(commercial_ndk_binaries)
    wb.restore_clean_state(clean)
    wb.tracer_pid = 0
    pp = wb.alloc_bytes(b"hello_vmp_world!")
    dp = wb.alloc_cstr("dev_trace")
    op = wb.alloc_bytes(b"\x00" * 44)
    r_tr = wb.run_call("signVmp", [pp, 16, 1798300000, 0x11223344, dp, op], trace_mode="dispatcher", max_insns=2_000_000)
    assert r_tr["completed"] is True and len(r_tr["traceRows"]) >= 500

    prof = profile_vm_architecture(r_tr["traceRows"], binary_path=commercial_ndk_binaries["main"], image_base=wb.image_slide)
    assert prof["primaryDispatcher"]["kind"] == "threaded-multi-dispatcher"
    assert prof["bytecodeFormat"]["strideBytes"] == 4
    assert prof["bytecodeFormat"]["encryptedOrRollingKey"] is True
    assert prof["virtualCfg"]["loopBackEdges"] >= 1

    pc = prof["virtualPseudoC"]
    assert "vrf=sp" in pc
    assert "lifted=12/12" in pc
    assert "rol32(vr[9], 7)" in pc
    assert "ror32(vr[2], 11)" in pc
    assert "vr[2] = vr[1] + vr[2];" in pc
    assert "vr[13] = vr[13] + 1;" in pc
    assert "vr[11] = vr[13] < vr[12];" in pc
    assert "if (vr[11] != 0) goto " in pc
    assert "0xbeef" not in pc
    assert "VM_OP_U32" not in pc


def test_real_ndk_commercial_varlen_stack_vm_mba_devirt(
    commercial_ndk_binaries: dict[str, Path],
) -> None:
    wb = Arm64EmuWorkbench(commercial_ndk_binaries["adversarial"])
    r = wb.run_call("varlen_stack_vm_mac", [0x12345678, 6], trace_mode="dispatcher", max_insns=500_000)
    assert r["completed"] is True
    acc = (0x12345678 ^ 0x9E3779B9) & 0xFFFFFFFF
    for _ in range(6):
        acc = _rotl32(((acc + 0x12345678) & 0xFFFFFFFF) ^ 0x12345678, 7)
    assert (r["returnX0"] & 0xFFFFFFFF) == acc

    prof = profile_vm_architecture(r["traceRows"], binary_path=commercial_ndk_binaries["adversarial"], image_base=wb.image_slide)
    assert prof["bytecodeFormat"]["encryptedOrRollingKey"] is False
    assert prof["bytecodeFormat"]["opcodeField"]["purity"] == 1.0
    assert prof["bytecodeFormat"]["opcodeField"]["distinctOpcodeValues"] == 10
    assert prof["virtualCfg"]["variableLength"] is True
    assert set(prof["virtualCfg"]["perHandlerStride"].values()) >= {1, 2, 5}

    pc = prof["virtualPseudoC"]
    assert "lifted=10/10" in pc
    assert "0x9e3779b9ULL" in pc
    assert "0x12345678ULL" in pc
    assert "vsp[-2] = vsp[-1] + vsp[-2]; vsp -= 1;" in pc
    assert "rol32(vsp[-1], 7)" in pc
    assert "if (vsp[-1] != 0) goto " in pc
    assert "return vsp[-1];" in pc


def test_real_ndk_ios_style_11arg_cccrypt_cchmac_dispatch_once_f_and_simba(
    commercial_ndk_binaries: dict[str, Path],
) -> None:
    # 1. Real Clang-17 -O2 11-arg CCCrypt + CCHmac + dispatch_once_f + bzero parity & key capture
    wb = Arm64EmuWorkbench(commercial_ndk_binaries["adversarial"])
    plain = b"hello_commercial_ios_crypto_chain!"
    iv = bytes(range(16))
    p_pl = wb.alloc_bytes(plain)
    p_iv = wb.alloc_bytes(iv)
    p_ct = wb.alloc_bytes(b"\x00" * 128)
    p_cl = wb.alloc_bytes(b"\x00" * 8)
    p_mc = wb.alloc_bytes(b"\x00" * 32)
    r = wb.run_call("ios_style_encrypt_then_mac", [p_pl, len(plain), p_iv, p_ct, 128, p_cl, p_mc])
    assert r["completed"] is True and r["returnX0"] == 0

    ct_len = struct.unpack("<Q", bytes(wb.uc.mem_read(p_cl, 8)))[0]
    ct_got = bytes(wb.uc.mem_read(p_ct, ct_len))
    mac_got = bytes(wb.uc.mem_read(p_mc, 32))
    aes_key = bytes((0x10 + i) ^ 0x5A for i in range(16))
    hmac_key = bytes((0xA0 + i) ^ 0x5A for i in range(16))
    ct_ref = _aes_crypt_pure(plain, aes_key, iv, decrypt=False, ecb=False, pkcs7=True)
    mac_ref = hmac.new(hmac_key, ct_ref, hashlib.sha256).digest()
    assert ct_got == ct_ref
    assert mac_got == mac_ref
    assert any(k["keyHex"] == aes_key.hex() and k["source"] == "CCCrypt-stub" for k in wb.aes_schedules_captured)

    # 2. Real Clang-17 -O2 3-var (reordered/interleaved) & 4-var SiMBA trace lifting
    wb3 = Arm64EmuWorkbench(commercial_ndk_binaries["adversarial"])
    r3 = wb3.run_call("mba_3var_add", [0x111, 0x222, 0x333], record_trace=True, trace_mode="full", max_insns=5000)
    s3 = lift_trace_slice(r3["traceRows"], register="x0")
    assert s3["finalExpr"] == "(x0 + x1) + x2" and s3["mbaSimplifications"] >= 1

    wb4 = Arm64EmuWorkbench(commercial_ndk_binaries["adversarial"])
    r4 = wb4.run_call("mba_4var_mix", [0x11, 0x22, 0x33, 0x44], record_trace=True, trace_mode="full", max_insns=5000)
    s4 = lift_trace_slice(r4["traceRows"], register="x0")
    assert s4["finalExpr"] == "(x0 + x1) ^ (x2 + x3)" and s4["mbaSimplifications"] >= 1
