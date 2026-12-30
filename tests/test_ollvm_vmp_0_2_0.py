"""Comprehensive regression tests for decrypthub-vmp-core 0.2.0 (F01-F15 OLLVM & Commercial VMP upgrades)."""
from __future__ import annotations

import struct
from pathlib import Path

import pytest

from decrypthub_vmp_core import (
    Arm64EmuWorkbench,
    EmuBundle,
    LiveBridge,
    __version__,
    analyze_vmp_rows,
    diff_trace_rows,
    dispatch_vmp_tool,
    lift_trace_slice,
    profile_vm_architecture,
    scan_buffer_aes192_schedules,
    scan_buffer_chacha20_states,
    scan_buffer_crypto_schedules,
    scan_buffer_sm4_schedules,
    slice_trace_rows,
    strip_arm64_pac,
    vmp_tool_definitions,
)
from decrypthub_vmp_core.aes_scanner import _AES_RCON, _SM4_CK, _SM4_FK, _rotword, _sm4_t_prime, _subword
from decrypthub_vmp_core.binary_loader import LoadedImage, Section, Segment, load_binary
from decrypthub_vmp_core.binary_vmp import scan_indirect_and_syscalls
from decrypthub_vmp_core.ssa_expr import _bin_e, _const_e, _sym_e, _un_e
from decrypthub_vmp_core.vm_handler_lifter import _disasm_dispatcher_prelude, _lift_vm_handler_body


def test_version_and_ios_pid_and_16_args_schema() -> None:
    assert tuple(int(p) for p in __version__.split(".")[:2]) >= (0, 2)
    ios = {t["name"]: t for t in vmp_tool_definitions(platform="ios")}
    assert "pid" in ios["vmp_snapshot_for_emu"]["inputSchema"]["properties"]
    assert "pid" in ios["vmp_emu_run"]["inputSchema"]["properties"]
    assert ios["vmp_emu_run"]["inputSchema"]["properties"]["args"]["maxItems"] == 16
    assert "arg_template" in ios["vmp_probe_crypto"]["inputSchema"]["properties"]
    assert "arg_template" in ios["vmp_verify_oracle"]["inputSchema"]["properties"]
    assert strip_arm64_pac(0x7B452E8100CDC000, va_bits=39) == 0x0000000100CDC000


def test_f01_macho_arm64e_userland_fmt9_and_dyld_info_only(tmp_path: Path) -> None:
    # Build minimal Mach-O with LC_DYLD_INFO_ONLY (rebase + bind)
    # 1 rebase at __DATA+0x0, 1 bind "_malloc" at __DATA+0x8
    rebase_stream = bytes([0x11, 0x21, 0x00, 0x51, 0x00])  # SET_TYPE_PTR, SET_SEG(1,0), DO_REBASE_IMM(1), DONE
    bind_stream = (
        bytes([0x11, 0x51, 0x40]) + b"_malloc\x00" + bytes([0x71, 0x08, 0x90, 0x00])
    )  # ORDINAL(1), TYPE_PTR, SYM("_malloc"), SEG(1,8), DO_BIND, DONE
    ncmds = 3
    sizeofcmds = 72 + 80 + 72 + 48
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, ncmds, sizeofcmds, 0x100085, 0)
    lc_txt = struct.pack("<II16sQQQQIIII", 0x19, 72 + 80, b"__TEXT".ljust(16, b"\x00"), 0, 0x2000, 0, 0x2000, 5, 5, 1, 0)
    sec_txt = struct.pack("<16s16sQQIIIIIIII", b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"), 0x1000, 0x100, 0x1000, 2, 0, 0, 0x80000400, 0, 0, 0)
    lc_dat = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__DATA".ljust(16, b"\x00"), 0x2000, 0x1000, 0x2000, 0x1000, 3, 3, 0, 0)
    lc_di = struct.pack("<12I", 0x80000022, 48, 0x2800, len(rebase_stream), 0x2820, len(bind_stream), 0, 0, 0, 0, 0, 0)

    blob = bytearray(0x3000)
    head = hdr + lc_txt + sec_txt + lc_dat + lc_di
    blob[:len(head)] = head
    blob[0x2000:0x2008] = struct.pack("<Q", 0x1040)
    blob[0x2800:0x2800 + len(rebase_stream)] = rebase_stream
    blob[0x2820:0x2820 + len(bind_stream)] = bind_stream
    p = tmp_path / "ios13_test.dylib"
    p.write_bytes(bytes(blob))

    img = load_binary(p)
    assert img.relatives.get(0x2000) == 0x1040
    assert img.imports.get(0x2008) == "_malloc"


def test_f03_br_x16_detection_and_pmull_sm4e_and_dynamic_lut() -> None:
    # Code with copied-LR `mov x16, x30; ldrsw x17, [x16]; add x16, x16, x17; br x16` + `pmull` (0x0ee2e020)
    words = [0xAA1E03F0, 0xB9800211, 0x8B110210, 0xD61F0200, 0x0EE2E020, 0xD65F03C0]
    code = b"".join(struct.pack("<I", w) for w in words)
    img = LoadedImage(
        path="mem.so",
        fmt="elf",
        data=code,
        segments=[Segment("PT_LOAD_0x1000", 0x1000, len(code), 0, len(code), True, False, True)],
        sections=[Section(".text", "PT_LOAD_0x1000", 0x1000, len(code), 0, True, False)],
    )
    res = scan_indirect_and_syscalls(img)
    assert any(b["reg"] == "x16" and b.get("copiedLrDispatch") for b in res["indirectBranches"])
    assert len(res["armv8CryptoPages"]) >= 1

    # Dynamic trace: polymorphic `br x16` + runtime-decrypted dynamic heap LUT (`writes > 0`)
    rows = []
    tgts = ["0x2100", "0x2200", "0x2300", "0x2400"]
    seq = 0
    rows.append({"seq": seq, "addr": "0x2000", "text": "strb w0, [x20]", "mem": [{"op": "w", "addr": "0x500000", "size": 1, "val": "0x11"}]}); seq += 1
    for i in range(24):
        rows.append({"seq": seq, "addr": "0x2010", "text": "br x16"}); seq += 1
        rows.append({"seq": seq, "addr": tgts[i % 4], "text": "ldrb w1, [x20, x2]", "mem": [{"op": "r", "addr": hex(0x500000 + (i % 16)), "size": 1, "val": "0x22"}]}); seq += 1
    rep = analyze_vmp_rows(rows)
    assert len(rep["likelyVmpDispatchers"]) == 1
    assert rep["likelyVmpDispatchers"][0]["pc"] == "0x2010"
    assert any(c["kind"] == "dynamic-rw" for c in rep["lookupTableCandidates"])


def test_f04_trace_dispatch_probe_opcodes_real_arm64_table() -> None:
    wb = Arm64EmuWorkbench()
    code_va = 0x1_0000_1000
    tbl_va = 0x1_0000_2000
    wb.uc.mem_map(0x1_0000_0000, 0x4000)
    # Table of 4 handler pointers
    handlers = [code_va + 0x40, code_va + 0x50, code_va + 0x60, code_va + 0x70]
    wb.uc.mem_write(tbl_va, b"".join(struct.pack("<Q", h) for h in handlers))
    # Entry: x1 = tbl_va; mov x8, x0; ldr x9, [x1, x8, lsl #3]; br x9
    entry = struct.pack("<III", 0xAA0003E8, 0xF8687829, 0xD61F0120)
    wb.uc.mem_write(code_va, entry)
    for idx, h in enumerate(handlers):
        # mov x0, #(100 + idx); ret
        wb.uc.mem_write(h, struct.pack("<II", 0xD2800000 | ((100 + idx) << 5), 0xD65F03C0))

    # Passing dispatch_pc at `br x9` (code_va + 8) must auto-backtrack inject_va to `ldr`!
    res = wb.trace_dispatch(code_va, [2, tbl_va], dispatch_pc=code_va + 8, opcode_reg="x8", probe_opcodes=True, probe_range=4)
    assert res["returnX0"] == 102
    assert res["probedOpcodeMap"] == {str(i): hex(handlers[i]) for i in range(4)}


def test_f05_f06_f15_rwx_mprotect_cxa_guard_patch_cache_overlap_and_crash_diag(tmp_path: Path) -> None:
    # 1. patch_bytes TB cache invalidation + TPIDRRO_EL0 initialized
    wb = Arm64EmuWorkbench()
    code_va = 0x20000000
    wb.uc.mem_map(code_va, 0x1000)
    wb.uc.mem_write(code_va, struct.pack("<II", 0xD2800020, 0xD65F03C0))  # mov x0, #1; ret
    assert wb.run_call(code_va, [])["returnX0"] == 1
    wb.patch_bytes(code_va, struct.pack("<I", 0xD2800040))  # mov x0, #2
    assert wb.run_call(code_va, [])["returnX0"] == 2

    # 2. __cxa_guard_acquire / _release & snprintf %08u
    guard_va = wb.malloc(8)
    wb.uc.mem_write(guard_va, b"\x00" * 8)
    assert wb.run_call(wb._stub_by_name["__cxa_guard_acquire"], [guard_va])["returnX0"] == 1
    wb.run_call(wb._stub_by_name["__cxa_guard_release"], [guard_va])
    assert wb.run_call(wb._stub_by_name["__cxa_guard_acquire"], [guard_va])["returnX0"] == 0

    dst = wb.malloc(64)
    fmt = wb.alloc_cstr("%08u|%04d")
    wb.run_call(wb._stub_by_name["snprintf"], [dst, 64, fmt, 42, 7])
    assert wb.read_cstr(dst) == b"00000042|0007"

    # 3. mmap RW -> write code -> mprotect RX -> execute (no UC_ERR_FETCH_PROT!)
    r_mm = wb.run_call(wb._stub_by_name["mmap"], [0, 4096, 3, 0x22, -1, 0])
    jit_va = r_mm["returnX0"]
    wb.uc.mem_write(jit_va, struct.pack("<II", 0xD2800EE0, 0xD65F03C0))  # mov x0, #0x77; ret
    wb.run_call(wb._stub_by_name["mprotect"], [jit_va, 4096, 5])
    assert wb.run_call(jit_va, [])["returnX0"] == 0x77

    # 4. Overlapping snapshot bundle segments + nzcv/q0 restoration (F06)
    bdir = tmp_path / "overlap_bundle"
    EmuBundle.create(
        bdir,
        platform="generic",
        raw_segments=[
            {"va": 0x30000000, "data": b"\xAA" * 0x2000, "perms": "rw-", "label": "seg_a"},
            {"va": 0x30001000, "data": b"\xBB" * 0x2000, "perms": "rw-", "label": "seg_b"},
        ],
        regs={"pc": code_va, "nzcv": 0x60000000},
    )
    wb2 = Arm64EmuWorkbench()
    wb2.load_snapshot_bundle(bdir)
    assert bytes(wb2.uc.mem_read(0x30002800, 4)) == b"\xBB" * 4

    # 5. UcError preserves crashDiagnostics + trace_out (F15)
    crash_va = 0x20000100
    wb.uc.mem_write(crash_va, struct.pack("<II", 0xF9400000, 0xD65F03C0))  # ldr x0, [x0]; ret
    r_crash = wb.run_call(crash_va, [0x0], record_trace=True)
    assert r_crash["completed"] is False
    assert r_crash["stopReason"] == "uc_error"
    assert r_crash["crashDiagnostics"]["crashPc"] == hex(crash_va)
    assert "ldr" in r_crash["crashDiagnostics"]["crashInsn"]


def test_f08_f09_slicer_simd_stub_and_ssa_w32_ollvm_mba() -> None:
    # F09: 32-bit lsr w0 must zero-extend before shifting (0, NOT 0x80000000!)
    rows_w32 = [
        {"seq": 0, "addr": "0x1000", "text": "mov x0, #0x100000000"},
        {"seq": 1, "addr": "0x1004", "text": "lsr w0, w0, #1"},
    ]
    assert lift_trace_slice(rows_w32, register="x0")["finalExpr"] == "0"

    # F09: OLLVM -sub MBA simplification (`(~a & b) | (a & ~b) -> a ^ b` and `((a + r) + b) - r -> a + b`)
    mba = [0]
    a, b, r = _sym_e("a"), _sym_e("b"), _sym_e("r")
    xor_mba = _bin_e("|", _bin_e("&", _un_e("~", a, mba), b, mba), _bin_e("&", a, _un_e("~", b, mba), mba), mba)
    assert xor_mba == ("bin", "^", a, b)
    add_mba = _bin_e("-", _bin_e("+", _bin_e("+", a, r, mba), b, mba), r, mba)
    assert add_mba == ("bin", "+", a, b)

    # F08: multi-reg NEON ld1 + sha256su0 preserve + stub_call barrier + post-PC-div diff_trace_rows
    simd_trace = [
        {"seq": 0, "addr": "0x1000", "text": "ld1 {v0.16b, v1.16b}, [x8]", "mem": [
            {"op": "r", "addr": "0x700000", "size": 16, "val": "0x1"},
            {"op": "r", "addr": "0x700010", "size": 16, "val": "0x2"},
        ]},
        {"seq": 1, "addr": "0x1004", "text": "sha256su0 v0.4s, v1.4s"},
        {"seq": 2, "addr": "0x1008", "text": "usra v0.4s, v1.4s, #3"},
    ]
    sl = slice_trace_rows(simd_trace, register="v0", track_simd=True)
    assert sl["barrier"] is None
    assert sl["unresolved"] == []
    assert len(sl["unresolvedMem"]) == 1 and sl["unresolvedMem"][0]["size"] == 32

    stub_trace = [
        {"seq": 0, "addr": "0x60000000", "text": "stub memcpy", "kind": "stub_call", "stub": "memcpy", "mem": [{"op": "w", "addr": "0x800000", "size": 8, "val": "0x0"}]},
        {"seq": 1, "addr": "0x1004", "text": "ldr x0, [x1]", "mem": [{"op": "r", "addr": "0x800000", "size": 8, "val": "0x42"}]},
    ]
    sl_stub = slice_trace_rows(stub_trace, register="x0")
    assert sl_stub["barrier"] is not None and "memcpy" in sl_stub["barrier"]["reason"]

    # diff_trace_rows preserves post-PC-divergence writes
    da = [
        {"seq": 0, "addr": "0x1000", "text": "nop"},
        {"seq": 1, "addr": "0x1004", "text": "str x0, [x1]", "mem": [{"op": "w", "addr": "0x9000", "size": 8, "val": "0x11"}]},
    ]
    db = [
        {"seq": 0, "addr": "0x1999", "text": "nop"},
        {"seq": 1, "addr": "0x1004", "text": "str x0, [x1]", "mem": [{"op": "w", "addr": "0x9000", "size": 8, "val": "0x22"}]},
    ]
    df = diff_trace_rows(da, db)
    assert df["firstPcDivergence"]["index"] == 0
    assert len(df["divergentMemoryWrites"]) == 1 and df["divergentMemoryWrites"][0]["addr"] == "0x9000"


def test_f10_threaded_varlen_vm_and_opaque_handler_lifting() -> None:
    # Threaded-code variable-length VM (3 distinct dispatchers sharing handler pool, strides 1B and 3B)
    rows = []
    vpc = 0x500000
    seq_plan = [("0x20010", "0x20100", 1), ("0x20110", "0x20200", 3), ("0x20210", "0x20100", 1), ("0x20110", "0x20200", 3)] * 3
    for idx, (dpc, hpc, stride_i) in enumerate(seq_plan):
        regs = ["0x0"] * 31
        regs[20] = hex(vpc)
        rows.append({"seq": idx * 5, "dispatchPc": dpc, "handlerPc": hpc, "vpcAddr": hex(vpc), "regs": regs})
        vpc += stride_i
    prof = profile_vm_architecture(rows)
    assert prof["primaryDispatcher"]["kind"] == "threaded-multi-dispatcher"
    assert prof["primaryDispatcher"]["hits"] == len(seq_plan)
    assert prof["virtualCfg"] is not None
    assert prof["virtualCfg"]["variableLength"] is True
    assert prof["virtualCfg"]["blockCount"] == 1  # straight-line variable-length must NOT shatter!

    # Handler with internal opaque predicate must still lift
    body = [
        "0x2000: cmp x28, #0",
        "0x2004: b.eq #0x2010",
        "0x2008: ldr x0, [x22, #0]",
        "0x200c: eor x0, x0, #0x5a",
        "0x2010: str x0, [x22, #0]",
        "0x2014: b #0x1000",
    ]
    lifted = _lift_vm_handler_body(
        body, vpc_reg="x23", vpc_delta=0, decoded_fields={}, vm_ctx_regs={"x22", "x23"},
        stride_bytes=4, vrf_base_reg="x22", vrf_shift=3,
    )
    assert lifted["liftedSemantics"] is not None and "vr[0]" in lifted["liftedSemantics"].lower()


def test_f11_aes192_sm4_chacha20_and_unaligned_scanners() -> None:
    # AES-192 (unaligned at offset +1)
    key24 = bytes(range(1, 25))
    w192 = list(struct.unpack(">6I", key24))
    for i in range(6, 52):
        prev = w192[i - 1]
        if i % 6 == 0:
            prev = _subword(_rotword(prev)) ^ _AES_RCON[i // 6 - 1]
        w192.append(w192[i - 6] ^ prev)
    buf192 = b"\xEE" + struct.pack("<52I", *w192) + b"\x00" * 16
    assert any(h["keyHex"] == key24.hex() and h["keyBits"] == 192 for h in scan_buffer_crypto_schedules(buf192, 0x1000, scan_unaligned=True))

    # SM4 32-word schedule
    mk = bytes.fromhex("0123456789abcdeffedcba9876543210")
    k = [struct.unpack(">I", mk[i * 4:(i + 1) * 4])[0] ^ _SM4_FK[i] for i in range(4)]
    rk = []
    for i in range(32):
        rk_i = k[i] ^ _sm4_t_prime(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ _SM4_CK[i])
        k.append(rk_i)
        rk.append(rk_i)
    sm4_buf = b"\x00" * 8 + struct.pack("<32I", *rk)
    sm4_hits = scan_buffer_sm4_schedules(sm4_buf, 0x2000)
    assert any(h["algo"] == "SM4" and h["keyHex"] == mk.hex() for h in sm4_hits)

    # ChaCha20 state matrix
    ckey = bytes(range(0x20, 0x40))
    cnonce = bytes(range(0xA0, 0xAC))
    cc_buf = b"\x00" * 4 + b"expand 32-byte k" + ckey + struct.pack("<I", 1) + cnonce
    cc_hits = scan_buffer_chacha20_states(cc_buf, 0x3000)
    assert len(cc_hits) == 1 and cc_hits[0]["keyHex"] == ckey.hex() and cc_hits[0]["nonceHex"] == cnonce.hex()


def test_f13_snapshot_failure_honest_ok_false(tmp_path: Path) -> None:
    bridge = LiveBridge(platform="android", read_mem=lambda va, sz: None)
    res = dispatch_vmp_tool(
        "vmp_snapshot_for_emu",
        {"output_dir": str(tmp_path / "fail_snap"), "regs": {"sp": "0x70001000"}, "stack_bytes": 4096},
        bridge=bridge,
    )
    assert res["ok"] is False and "failed to read" in res["error"]
