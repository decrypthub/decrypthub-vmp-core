"""Comprehensive regression tests for decrypthub-vmp-core 0.3.0 upgrades:
- Init bootstrapping (.init_array / __init_offsets / JNI_OnLoad) & thin crypto/runtime stubs
- True algebraic SiMBA Möbius-inversion MBA simplifier
- Encrypted rolling-key & variable-length bytecode Virtual Pseudo-C
- Zero-full-trace differential dataflow stage locator & modified crypto table differ
- Hybrid static + force-branch micro-emulation OLLVM CFF deflattener
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from pathlib import Path

from decrypthub_vmp_core import (
    Arm64EmuWorkbench,
    VMP_TOOL_NAMES,
    __version__,
    deflatten_cff_function,
    detect_modified_crypto_tables,
    probe_pipeline_stages,
    vmp_tool_definitions,
)
from decrypthub_vmp_core.aes_scanner import _AES_RCON, _AES_SBOX, _rotword, _subword
from decrypthub_vmp_core.binary_loader import LoadedImage, Section, Segment, load_binary
from decrypthub_vmp_core.ssa_expr import _bin_e, _const_e, _sym_e, _try_simba_simplify
from decrypthub_vmp_core.vm_devirt import build_virtual_disasm_and_pseudo_c, reconstruct_virtual_cfg_and_format


def _b(src_pc: int, dst_pc: int) -> int:
    imm26 = ((dst_pc - src_pc) >> 2) & 0x3FFFFFF
    return 0x14000000 | imm26


def _b_cond(src_pc: int, dst_pc: int, cond_code: int) -> int:
    imm19 = ((dst_pc - src_pc) >> 2) & 0x7FFFF
    return 0x54000000 | (imm19 << 5) | (cond_code & 0xF)


def _movz_w(rd: int, imm16: int) -> int:
    return 0x52800000 | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def _cmp_w_imm(rn: int, imm12: int) -> int:
    return 0x7100001F | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5)


def _csel_w(rd: int, rn: int, rm: int, cond_code: int) -> int:
    return 0x1A800000 | ((rm & 0x1F) << 16) | ((cond_code & 0xF) << 12) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def test_v030_version_and_9_mcp_tools_zero_breakage_schema() -> None:
    assert tuple(int(p) for p in __version__.split(".")[:3]) >= (0, 3, 0)
    assert len(VMP_TOOL_NAMES) == 9

    for plat in (None, "android", "ios"):
        defs = {t["name"]: t for t in vmp_tool_definitions(platform=plat)}
        assert set(defs) == set(VMP_TOOL_NAMES)
        emu_props = defs["vmp_emu_run"]["inputSchema"]["properties"]
        assert "run_init_arrays" in emu_props
        assert "run_jni_onload" in emu_props
        assert "extra_binaries" in emu_props
        disp_props = defs["vmp_emu_dispatch"]["inputSchema"]["properties"]
        assert disp_props["mode"]["enum"] == ["dispatch", "deflatten"]
        assert "out_dir" in disp_props
        probe_props = defs["vmp_probe_crypto"]["inputSchema"]["properties"]
        assert "probe_stages" in probe_props
        assert "detect_modified_tables" in probe_props


def test_macho_init_offsets_and_run_init_arrays(tmp_path: Path) -> None:
    # Build minimal Mach-O 64 with __TEXT,__text + __DATA_CONST,__init_offsets (S_INIT_FUNC_OFFSETS = 0x16)
    # Constructor at __TEXT+0x1000 writes 0x1337 to __DATA+0x0 (0x2000) via adrp x9, #0x2000; mov w8, #0x1337; str w8, [x9]; ret
    # Target at __TEXT+0x1020 loads __DATA+0x0 into w0 and returns.
    ncmds = 2
    sizeofcmds = (72 + 80) + (72 + 80)
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, ncmds, sizeofcmds, 0x100085, 0)
    lc_txt = struct.pack("<II16sQQQQIIII", 0x19, 72 + 80, b"__TEXT".ljust(16, b"\x00"), 0, 0x2000, 0, 0x2000, 5, 5, 1, 0)
    sec_txt = struct.pack("<16s16sQQIIIIIIII", b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"), 0x1000, 0x100, 0x1000, 2, 0, 0, 0x80000400, 0, 0, 0)
    lc_dat = struct.pack("<II16sQQQQIIII", 0x19, 72 + 80, b"__DATA".ljust(16, b"\x00"), 0x2000, 0x1000, 0x2000, 0x1000, 3, 3, 1, 0)
    sec_io = struct.pack("<16s16sQQIIIIIIII", b"__init_offsets".ljust(16, b"\x00"), b"__DATA".ljust(16, b"\x00"), 0x2100, 4, 0x2100, 2, 0, 0, 0x16, 0, 0, 0)

    blob = bytearray(0x3000)
    head = hdr + lc_txt + sec_txt + lc_dat + sec_io
    blob[:len(head)] = head
    # Ctor @ 0x1000: adrp x9, +1 page (0x2000) = 0xB0000009; mov w8, #0x1337; str w8, [x9] = 0xB9000128; ret
    blob[0x1000:0x1010] = struct.pack("<IIII", 0xB0000009, _movz_w(8, 0x1337), 0xB9000128, 0xD65F03C0)
    # Target @ 0x1020: adrp x9, +1 page (0x2000) = 0xB0000009; ldr w0, [x9] = 0xB9400120; ret
    blob[0x1020:0x102C] = struct.pack("<III", 0xB0000009, 0xB9400120, 0xD65F03C0)
    # __init_offsets @ 0x2100: uint32 offset 0x1000 relative to __TEXT (0)
    blob[0x2100:0x2104] = struct.pack("<I", 0x1000)

    p = tmp_path / "ios16_init.dylib"
    p.write_bytes(bytes(blob))

    img = load_binary(p)
    assert img.init_array == [0x1000]

    wb = Arm64EmuWorkbench(p)
    # Before init_arrays: __DATA[0] is 0
    assert wb.run_call(wb.image_slide + 0x1020, [])["returnX0"] == 0
    # After run_init_arrays: constructor populates __DATA[0] = 0x1337
    init_rep = wb.run_init_arrays()
    assert init_rep["executed"] == 1 and init_rep["succeeded"] == 1
    assert wb.run_call(wb.image_slide + 0x1020, [])["returnX0"] == 0x1337


def test_cccrypt_cchmac_dispatch_once_and_bzero_key_capture() -> None:
    wb = Arm64EmuWorkbench()

    # 1. CCCrypt AES-128-ECB (NIST FIPS-197 Appendix B test vector)
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    pt = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    expected_ct = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")

    k_p = wb.alloc_bytes(key)
    in_p = wb.alloc_bytes(pt)
    out_p = wb.alloc_bytes(b"\x00" * 32)
    moved_p = wb.alloc_bytes(b"\x00" * 8)

    # op=0 (encrypt), alg=0 (AES), opts=2 (ECB, no PKCS7)
    r_enc = wb.run_call(wb._stub_by_name["CCCrypt"], [0, 0, 2, k_p, 16, 0, in_p, 16, out_p, 32, moved_p])
    assert r_enc["returnX0"] == 0
    assert struct.unpack("<Q", bytes(wb.uc.mem_read(moved_p, 8)))[0] == 16
    assert bytes(wb.uc.mem_read(out_p, 16)) == expected_ct
    assert any(k["keyHex"] == key.hex() and k["source"] == "CCCrypt-stub" for k in wb.aes_schedules_captured)

    # AES-128-CBC + PKCS7 round-trip
    iv = bytes(range(16))
    msg = b"hello-decrypthub-v030"
    iv_p = wb.alloc_bytes(iv)
    m_p = wb.alloc_bytes(msg)
    ct_p = wb.alloc_bytes(b"\x00" * 64)
    dec_p = wb.alloc_bytes(b"\x00" * 64)
    r_cbc_e = wb.run_call(wb._stub_by_name["CCCrypt"], [0, 0, 1, k_p, 16, iv_p, m_p, len(msg), ct_p, 64, moved_p])
    assert r_cbc_e["returnX0"] == 0
    ct_len = struct.unpack("<Q", bytes(wb.uc.mem_read(moved_p, 8)))[0]
    assert ct_len == 32
    r_cbc_d = wb.run_call(wb._stub_by_name["CCCrypt"], [1, 0, 1, k_p, 16, iv_p, ct_p, ct_len, dec_p, 64, moved_p])
    assert r_cbc_d["returnX0"] == 0
    dec_len = struct.unpack("<Q", bytes(wb.uc.mem_read(moved_p, 8)))[0]
    assert bytes(wb.uc.mem_read(dec_p, dec_len)) == msg

    # 2. CCHmac SHA-256
    mac_out = wb.alloc_bytes(b"\x00" * 32)
    wb.run_call(wb._stub_by_name["CCHmac"], [2, k_p, 16, m_p, len(msg), mac_out])
    assert bytes(wb.uc.mem_read(mac_out, 32)) == hmac.new(key, msg, hashlib.sha256).digest()

    # 3. dispatch_once_f runs initializer exactly once
    code_va = 0x22000000
    wb.uc.mem_map(code_va, 0x1000)
    # fn(ctx): ldr w8, [x0]; add w8, w8, #1; str w8, [x0]; ret
    wb.uc.mem_write(code_va, struct.pack("<IIII", 0xB9400008, 0x11000508, 0xB9000008, 0xD65F03C0))
    pred_p = wb.alloc_bytes(b"\x00" * 8)
    cnt_p = wb.alloc_bytes(b"\x00" * 4)
    wb.run_call(wb._stub_by_name["dispatch_once_f"], [pred_p, cnt_p, code_va])
    wb.run_call(wb._stub_by_name["dispatch_once_f"], [pred_p, cnt_p, code_va])
    assert struct.unpack("<I", bytes(wb.uc.mem_read(cnt_p, 4)))[0] == 1

    # 4. explicit_bzero captures transient AES-128 key schedule before wiping
    key2 = bytes(range(0x10, 0x20))
    w = list(struct.unpack(">4I", key2))
    for i in range(4, 44):
        prev = w[i - 1]
        if i % 4 == 0:
            prev = _subword(_rotword(prev)) ^ _AES_RCON[i // 4 - 1]
        w.append(w[i - 4] ^ prev)
    sched_p = wb.alloc_bytes(struct.pack("<44I", *w))
    wb.run_call(wb._stub_by_name["explicit_bzero"], [sched_p, 176])
    assert bytes(wb.uc.mem_read(sched_p, 16)) == b"\x00" * 16
    assert any(k["keyHex"] == key2.hex() and k["source"] == "pre-bzero" for k in wb.aes_schedules_captured)


def test_true_simba_algebraic_mba_and_non_linear_guard() -> None:
    a, b, c = _sym_e("a"), _sym_e("b"), _sym_e("c")
    mba = [0]

    # 1. Arbitrary coefficient linear MBA: 3*(a ^ b) + 6*(a & b) - 3*a == 3*b
    e1 = ("bin", "-", ("bin", "+", ("bin", "*", _const_e(3), ("bin", "^", a, b)), ("bin", "*", _const_e(6), ("bin", "&", a, b))), ("bin", "*", _const_e(3), a))
    r1 = _try_simba_simplify(e1, mba)
    assert r1 == ("bin", "*", b, _const_e(3))

    # 2. 5*(a | b) - 5*(a & b) == 5*(a ^ b)
    e2 = ("bin", "-", ("bin", "*", _const_e(5), ("bin", "|", a, b)), ("bin", "*", _const_e(5), ("bin", "&", a, b)))
    r2 = _try_simba_simplify(e2, mba)
    assert r2 == ("bin", "*", ("bin", "^", a, b), _const_e(5))

    # 3. 3-var linear MBA: ((a ^ b) + 2*(a & b)) + c == a + b + c
    e3 = ("bin", "+", ("bin", "+", ("bin", "^", a, b), ("bin", "*", _const_e(2), ("bin", "&", a, b))), c)
    r3 = _try_simba_simplify(e3, mba)
    assert r3 == ("bin", "+", ("bin", "+", a, b), c)

    # 4. Non-linear expression (a * b) + (a * c) + b must NOT be mis-simplified
    e_nl = ("bin", "+", ("bin", "+", ("bin", "*", a, b), ("bin", "*", a, c)), b)
    assert _try_simba_simplify(e_nl, mba) == e_nl


def test_encrypted_rolling_key_and_varlen_bytecode_pseudo_c() -> None:
    # Two handlers, 4-byte rolling-key encrypted bytecode (different raw bytes at every VPC -> purity < 0.85)
    # but runtime dispatch registers x1/x2 carry the already-decrypted operand indices!
    h1, h2 = "0x20100", "0x20200"
    events = []
    vpc = 0x600000
    plan = [
        (h1, bytes([0xA1, 0x7F, 0x10, 0x20]).hex(), 1, 2),
        (h2, bytes([0xA1, 0x7F, 0x10, 0x20]).hex(), 2, 3),
        (h1, bytes([0xB2, 0x8E, 0x30, 0x40]).hex(), 3, 4),
        (h2, bytes([0xB2, 0x8E, 0x30, 0x40]).hex(), 4, 5),
        (h1, bytes([0xC3, 0x9D, 0x50, 0x60]).hex(), 5, 6),
        (h2, bytes([0xC3, 0x9D, 0x50, 0x60]).hex(), 6, 7),
    ]
    for h_pc, hex_w, dst_r, src_r in plan:
        regs = [0] * 31
        regs[20] = vpc
        regs[1] = dst_r
        regs[2] = src_r
        events.append((h_pc, regs, vpc, hex_w, 0))
        vpc += 4

    _deltas, vcfg, bc_fmt = reconstruct_virtual_cfg_and_format(
        events, top_vpc_reg="x20", top_vpc_idx=20, top_vpc_stride=4
    )
    assert bc_fmt is not None and bc_fmt["encryptedOrRollingKey"] is True
    assert vcfg is not None and len(vcfg["blocks"][0]["vpcs"]) == 6

    isa = [
        {"handlerId": "H0", "handlerPc": h1, "inferredSemantic": "alu", "vmOpHint": "vm_xor"},
        {"handlerId": "H1", "handlerPc": h2, "inferredSemantic": "alu", "vmOpHint": "vm_add"},
    ]
    effects = {
        h1: [{"kind": "vr_store", "dstIdx": ("field", 4, 0, 8, 0xFF), "valExpr": ("bin", "^", ("vr", ("field", 4, 0, 16, 0xFF)), _const_e(0x5A))}],
        h2: [{"kind": "vr_store", "dstIdx": ("field", 4, 0, 8, 0xFF), "valExpr": ("bin", "+", ("vr", ("field", 4, 0, 16, 0xFF)), _const_e(1))}],
    }
    prelude_fields = {
        "x1": ("field", 4, 0, 8, 0xFF),
        "x2": ("field", 4, 0, 16, 0xFF),
    }
    vdis, pseudo_c = build_virtual_disasm_and_pseudo_c(
        primary_pc="0x20010",
        primary_events=events,
        top_vpc_idx=20,
        virtual_cfg=vcfg,
        bytecode_format=bc_fmt,
        handler_isa_table=isa,
        handler_lifted_effects=effects,
        prelude_decoded_fields=prelude_fields,
        detected_vrf_reg="x22",
        detected_vrf_shift=3,
    )
    assert all(d.get("decryptedFromRegs") is True for d in vdis)
    joined_c = "\n".join(pseudo_c)
    assert "[decrypted-regs]" in joined_c
    # Must reflect decrypted regs (vr[1] = vr[2] ^ 0x5a), NOT encrypted raw byte 0x7f!
    assert "vr[1] = vr[2] ^ 0x5a" in joined_c


def test_pipeline_stage_locator_and_modified_crypto_tables() -> None:
    wb = Arm64EmuWorkbench()
    code_va = 0x24000000
    data_va = 0x24001000
    wb.uc.mem_map(code_va, 0x2000)

    # Place a modified Base64 alphabet, modified AES S-Box (2 bytes swapped), and modified SHA-256 IV (1 word tweaked)
    mod_b64 = b"ZYXWVUTSRQPONMLKJIHGFEDCBAabcdefghijklmnopqrstuvwxyz0123456789+/"
    mod_sbox = bytearray(_AES_SBOX)
    mod_sbox[0], mod_sbox[1] = mod_sbox[1], mod_sbox[0]
    mod_sha256_iv = struct.pack(
        "<8I",
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0xDEADBEEF,  # 8th word modified!
    )
    wb.uc.mem_write(data_va + 0x000, mod_b64)
    wb.uc.mem_write(data_va + 0x100, bytes(mod_sbox))
    wb.uc.mem_write(data_va + 0x300, mod_sha256_iv)

    # Synthetic 2-stage ARM64 function f(in_ptr=x0, stage1_buf=x1, out_buf=x2):
    # Stage 1: writes ASCII prefix "uid=" + first 8 bytes of in_ptr into stage1_buf (12 bytes)
    # Stage 2: XORs each byte of stage1_buf with 0xA5 and writes 12 bytes to out_buf
    # mov w8, #0x75 ('u'); strb w8, [x1, #0]; ... (compactly: load 8 bytes from [x0], store "uid=" + 8B, then xor with 0xA5 into [x2])
    # Better: use x3 = 0x3d646975 ("uid=") in w3 via movz/movk, str w3, [x1]; ldr x4, [x0]; str x4, [x1, #4];
    # eor x5, x4, x6 (where x6 has repeating 0xA5); str x5, [x2]; ret
    insns = [
        _movz_w(3, 0x6975),                  # mov w3, #0x6975 ('ui')
        0x72A7AC83,                          # movk w3, #0x3d64, lsl #16 ('d=') -> "uid="
        0xB9000023,                          # str w3, [x1]
        0xF9400004,                          # ldr x4, [x0]
        0xF8004024,                          # stur x4, [x1, #4]
        0xCA030085,                          # eor x5, x4, x3
        0xF9000045,                          # str x5, [x2]
        0xD65F03C0,                          # ret
    ]
    wb.uc.mem_write(code_va, b"".join(struct.pack("<I", w) for w in insns))

    def _make(payload: bytes):
        def _fn(w: Arm64EmuWorkbench):
            p_in = w.alloc_bytes(payload)
            p_s1 = w.alloc_bytes(b"\x00" * 32)
            p_out = w.alloc_bytes(b"\x00" * 32)
            return [p_in, p_s1, p_out], (lambda ww, o=p_out: bytes(ww.uc.mem_read(o, 8)))
        return _fn

    rep = probe_pipeline_stages(
        wb,
        code_va,
        _make(b"alice123"),
        {"payload_0": _make(b"blice123")},
        include_modified_tables=False,
    )
    assert rep["completed"] is True
    assert rep["stageCount"] >= 2
    assert rep["stages"][0]["kindHint"] == "ascii-plaintext"
    assert "uid=alice123" in rep["stages"][0].get("basePreviewAscii", "")
    assert "payload_0" in rep["stages"][0]["affectedBy"]
    assert rep["stages"][1]["firstWriteOrder"] > rep["stages"][0]["firstWriteOrder"]

    # Check modified table detection directly against our data buffer
    tbls = detect_modified_crypto_tables(
        wb, extra_buffers=[(data_va, bytes(wb.uc.mem_read(data_va, 0x400)), "test-rodata")]
    )
    assert tbls["modifiedCount"] >= 3
    assert any(x["kind"] == "modified-base64-alphabet" and x["alphabet"].startswith("ZYX") for x in tbls["base64Alphabets"])
    assert any(x["kind"] == "modified-aes-sbox" and x["diffCount"] == 2 for x in tbls["sboxTables"])
    assert any(x["kind"] == "modified-sha256-iv" and x["matchedWords"] == 7 for x in tbls["hashIvs"])


def test_micro_emu_ollvm_cff_deflatten_csel_and_opaque_predicate(tmp_path: Path) -> None:
    wb = Arm64EmuWorkbench()
    base = 0x26000000
    wb.uc.mem_map(base, 0x2000)

    # Layout of a real ARM64 OLLVM CFF function:
    # entry (0x00):  mov w8, #0x111; b disp (0x10)
    # disp  (0x10):  cmp w8, #0x111; b.eq realA (0x40); cmp w8, #0x222; b.eq realB (0x60)
    #                cmp w8, #0x333; b.eq realC (0x80); cmp w8, #0x444; b.eq realRet (0xA0); b realRet
    # realA (0x40):  cmp w0, #5; mov w9, #0x222; mov w10, #0x333; csel w8, w9, w10, gt (cond=0xC); b disp
    # realB (0x60):  add w0, w0, #1; mov w9, #0x444; mov w10, #0x444; csel w8, w9, w10, eq (cond=0x0); b disp  [OPAQUE!]
    # realC (0x80):  sub w0, w0, #1; mov w8, #0x444; b disp
    # realRet (0xA0): ret
    entry_va = base + 0x00
    disp_va = base + 0x10
    real_a = base + 0x40
    real_b = base + 0x60
    real_c = base + 0x80
    real_ret = base + 0xA0

    def _put(va: int, words: list[int]) -> None:
        wb.uc.mem_write(va, b"".join(struct.pack("<I", w) for w in words))

    _put(entry_va, [
        _movz_w(8, 0x111),
        _b(entry_va + 4, disp_va),
    ])
    _put(disp_va, [
        _cmp_w_imm(8, 0x111),
        _b_cond(disp_va + 4, real_a, 0x0),     # b.eq realA
        _cmp_w_imm(8, 0x222),
        _b_cond(disp_va + 12, real_b, 0x0),    # b.eq realB
        _cmp_w_imm(8, 0x333),
        _b_cond(disp_va + 20, real_c, 0x0),    # b.eq realC
        _cmp_w_imm(8, 0x444),
        _b_cond(disp_va + 28, real_ret, 0x0),  # b.eq realRet
        _b(disp_va + 32, real_ret),
    ])
    _put(real_a, [
        _cmp_w_imm(0, 5),
        _movz_w(9, 0x222),
        _movz_w(10, 0x333),
        _csel_w(8, 9, 10, 0xC),                # csel w8, w9, w10, gt
        _b(real_a + 16, disp_va),
    ])
    _put(real_b, [
        0x11000400,                            # add w0, w0, #1
        _movz_w(9, 0x444),
        _movz_w(10, 0x444),
        _csel_w(8, 9, 10, 0x0),                # opaque predicate: both arms -> 0x444!
        _b(real_b + 16, disp_va),
    ])
    _put(real_c, [
        0x51000400,                            # sub w0, w0, #1
        _movz_w(8, 0x444),
        _b(real_c + 8, disp_va),
    ])
    _put(real_ret, [0xD65F03C0])               # ret

    out_dir = tmp_path / "deflatten_out"
    rep = deflatten_cff_function(wb, entry_va, out_dir=out_dir)
    assert rep["cffDetected"] is True
    assert rep["dispatcherVa"] == hex(disp_va)
    assert rep["opaquePredicatesCollapsed"] == 1
    assert (out_dir / "apply_deflatten_ida.py").is_file()
    assert (out_dir / "deflatten_report.json").is_file()

    edge_triples = {(e["fromVa"], e["toVa"], e["condition"]) for e in rep["cfgEdges"]}
    assert (hex(entry_va), hex(real_a), "entry") in edge_triples
    assert (hex(real_a), hex(real_b), "true:gt") in edge_triples
    assert (hex(real_a), hex(real_c), "false:!gt") in edge_triples
    assert (hex(real_b), hex(real_ret), "unconditional (opaque-predicate collapsed)") in edge_triples
    assert (hex(real_c), hex(real_ret), "unconditional") in edge_triples


def test_run_jni_onload_captures_register_natives_and_resolves_symbol() -> None:
    wb = Arm64EmuWorkbench()
    code_va = 0x28000000
    data_va = 0x28001000
    wb.uc.mem_map(code_va, 0x2000)

    # Native target function at code_va + 0x100: mov x0, #0x42; ret
    native_fn_va = code_va + 0x100
    wb.uc.mem_write(native_fn_va, struct.pack("<II", 0xD2800840, 0xD65F03C0))

    # Build JNINativeMethod struct in data_va: {name_ptr, sig_ptr, fn_ptr}
    cls_str_va = data_va + 0x00
    name_str_va = data_va + 0x40
    sig_str_va = data_va + 0x80
    methods_va = data_va + 0xC0
    wb.uc.mem_write(cls_str_va, b"com/example/Signer\x00")
    wb.uc.mem_write(name_str_va, b"nativeSign\x00")
    wb.uc.mem_write(sig_str_va, b"([B)[B\x00")
    wb.uc.mem_write(methods_va, struct.pack("<QQQ", name_str_va, sig_str_va, native_fn_va))

    # Write a realistic ARM64 JNI_OnLoad(JavaVM *vm, void *reserved):
    #   stp x29, x30, [sp, #-32]!
    #   ldr x9, [x0]            ; vm->functions
    #   ldr x9, [x9, #48]       ; slot 6 = GetEnv
    #   add x1, sp, #16         ; &env
    #   mov w2, #0x10006        ; JNI_VERSION_1_6 (actually 0x10006, ok any val)
    #   blr x9
    #   ldr x19, [sp, #16]      ; x19 = env
    #   ldr x9, [x19]           ; env->functions
    #   ldr x9, [x9, #48]       ; slot 6 = FindClass
    #   mov x0, x19
    #   adrp x1, data_va        ; +1 page = data_va (cls_str_va)
    #   blr x9                  ; x0 = jclass
    #   mov x1, x0              ; cls
    #   mov x0, x19             ; env
    #   adrp x2, data_va
    #   add x2, x2, #0xc0       ; methods_va
    #   mov w3, #1              ; nMethods = 1
    #   ldr x9, [x19]
    #   ldr x9, [x9, #1720]     ; slot 215 * 8 = 1720 = RegisterNatives
    #   blr x9
    #   mov w0, #0x0006
    #   ldp x29, x30, [sp], #32
    #   ret
    insns = [
        0xA9BE7BFD,  # stp x29, x30, [sp, #-32]!
        0xF9400009,  # ldr x9, [x0]
        0xF9401929,  # ldr x9, [x9, #48]
        0x910043E1,  # add x1, sp, #16
        0xD28000C2,  # mov x2, #6
        0xD63F0120,  # blr x9
        0xF9400BF3,  # ldr x19, [sp, #16]
        0xF9400269,  # ldr x9, [x19]
        0xF9401929,  # ldr x9, [x9, #48]
        0xAA1303E0,  # mov x0, x19
        0xB0000001,  # adrp x1, +1 page (0x28001000)
        0xD63F0120,  # blr x9
        0xAA0003E1,  # mov x1, x0
        0xAA1303E0,  # mov x0, x19
        0xB0000002,  # adrp x2, +1 page
        0x91030042,  # add x2, x2, #0xc0
        0x52800023,  # mov w3, #1
        0xF9400269,  # ldr x9, [x19]
        0xF9435D29,  # ldr x9, [x9, #1720]
        0xD63F0120,  # blr x9
        0x528000C0,  # mov w0, #6
        0xA8C27BFD,  # ldp x29, x30, [sp], #32
        0xD65F03C0,  # ret
    ]
    wb.uc.mem_write(code_va, b"".join(struct.pack("<I", w) for w in insns))
    wb.img = LoadedImage(
        path="mem_jni.so",
        fmt="elf",
        data=b"",
        segments=[Segment("PT_LOAD", code_va, 0x2000, 0, 0x2000, True, True, True)],
        symbols={"JNI_OnLoad": code_va},
    )
    wb.image_slide = 0

    rep = wb.run_jni_onload()
    assert rep["found"] is True and rep["completed"] is True
    assert len(rep["registeredNatives"]) == 1
    assert rep["registeredNatives"][0]["name"] == "nativeSign"
    assert wb.resolve_symbol("nativeSign") == native_fn_va
    assert wb.run_call("nativeSign", [])["returnX0"] == 0x42

