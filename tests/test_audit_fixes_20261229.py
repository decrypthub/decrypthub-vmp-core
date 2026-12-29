"""Combined ADH + IDH pre-release audit regression tests for `decrypthub_vmp_core` (2026-12-29)."""
from __future__ import annotations

import struct
import time
from pathlib import Path

import pytest

from decrypthub_vmp_core.aes_scanner import _AES_RCON, _rotword, _subword
from decrypthub_vmp_core.binary_loader import (
    LoadedImage,
    Section,
    Segment,
    index_macho_cfstrings,
    load_binary,
)
from decrypthub_vmp_core.binary_vmp import detect_x30_dispatchers
from decrypthub_vmp_core.emu_bundle import BundleSegment, EmuBundle
from decrypthub_vmp_core.emu_workbench import Arm64EmuWorkbench
from decrypthub_vmp_core.mcp_tools import vmp_tool_definitions
from decrypthub_vmp_core.ssa_expr import _bin_e, _const_e, lift_trace_slice
from decrypthub_vmp_core.tracedb import (
    _write_tracedb_disasm_scripts,
    export_tracedb,
    merge_tracedbs,
)
from decrypthub_vmp_core.vm_handler_lifter import _lift_vm_handler_body, _vm_expr_fmt


def _expand_aes128_schedule(key16: bytes) -> bytes:
    w = [struct.unpack(">I", key16[i * 4:(i + 1) * 4])[0] for i in range(4)]
    for i in range(4, 44):
        temp = w[i - 1]
        if i % 4 == 0:
            temp = _subword(_rotword(temp)) ^ _AES_RCON[i // 4 - 1]
        w.append((w[i - 4] ^ temp) & 0xFFFFFFFF)
    return b"".join(struct.pack(">I", x) for x in w)


def test_pre_free_and_pre_zeroize_aes128_capture() -> None:
    wb = Arm64EmuWorkbench()
    key_free = bytes(range(0x10, 0x20))
    key_zero = bytes(range(0x30, 0x40))
    sched_free = _expand_aes128_schedule(key_free)
    sched_zero = _expand_aes128_schedule(key_zero)

    ptr1 = wb.alloc_bytes(sched_free)
    ptr2 = wb.alloc_bytes(sched_zero)

    free_va = wb._stub_by_name["free"]
    memset_va = wb._stub_by_name["memset"]
    wb.run_call(free_va, [ptr1], scan_aes_schedules=False)
    wb.run_call(memset_va, [ptr2, 0, len(sched_zero)], scan_aes_schedules=False)

    by_key = {item["keyHex"]: item["source"] for item in wb.aes_schedules_captured}
    assert by_key.get(key_free.hex()) == "pre-free-scan"
    assert by_key.get(key_zero.hex()) == "pre-zeroize-scan"


def test_unmapped_write_recorded_as_write() -> None:
    pages: dict[int, bytes] = {0x0000_0002_0000_0000: b"\x00" * 0x1000}
    wb = Arm64EmuWorkbench(page_fetcher=lambda va, sz: pages.get(va))
    code_va = 0x0000_0001_0000_0000
    wb.uc.mem_map(code_va, 0x1000)
    wb.uc.mem_write(code_va, struct.pack("<II", 0xF9000020, 0xD65F03C0))
    res = wb.run_call(code_va, [0x11223344, 0x0000_0002_0000_0000], scan_aes_schedules=False)
    assert res["completed"] is True
    assert wb.lazy_pages_fetched
    assert wb.lazy_pages_fetched[0]["op"] == "write"


def test_vm_handler_lifter_no_exponential_blowup() -> None:
    body: list[str] = []
    for i in range(18):
        addr_a = 0x1000 + i * 8
        addr_b = addr_a + 4
        body.append(f"0x{addr_a:x}: add x0, x0, x1")
        body.append(f"0x{addr_b:x}: eor x1, x1, x0")
    t0 = time.perf_counter()
    res = _lift_vm_handler_body(
        body,
        vpc_reg="x23",
        vpc_delta=0,
        decoded_fields={},
        vm_ctx_regs=set(),
        stride_bytes=4,
        vrf_base_reg="x22",
    )
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.5, f"handler lifting blew up: {elapsed:.3f}s"
    assert res["liftedSemantics"] is not None


def test_ssa_expr_sdiv_w32_zero_extend_and_bad_imm() -> None:
    q = _bin_e("sdiv", _const_e(-2), _const_e(2), [0])
    assert q == _const_e(-1)
    assert ">>" in _vm_expr_fmt(("bin", "asr", ("sym", "a"), ("const", 3)))

    rows = [
        {"seq": 0, "addr": "0x1000", "text": "mov w0, #0xffffffff"},
        {"seq": 1, "addr": "0x1004", "text": "add w0, w0, #1"},
    ]
    lifted = lift_trace_slice(rows, register="x0")
    assert lifted["finalExpr"] == "0"

    bad_rows = [{"seq": 0, "addr": "0x1000", "text": "mov x0, #1.0"}]
    lifted_bad = lift_trace_slice(bad_rows, register="x0")
    assert lifted_bad["target"] == "x0"


def test_emu_bundle_rejects_path_traversal(tmp_path: Path) -> None:
    secret = tmp_path / "secret.bin"
    secret.write_bytes(b"SECRET")
    bdir = tmp_path / "bundle"
    bdir.mkdir()
    bundle = EmuBundle(root=bdir, platform="android", arch="arm64", image_path=None, image_base=0x1_0000_0000)
    with pytest.raises(ValueError, match="escapes bundle root"):
        bundle.read_segment_bytes(BundleSegment(va=0x2000, size=6, file="../secret.bin"))


def test_tracedb_merge_preserves_weight_rebased_and_neutral_branding(tmp_path: Path) -> None:
    rows1 = [
        {"seq": i, "from": "0x101000", "to": f"0x10200{(i % 3) * 4:x}"}
        for i in range(12)
    ]
    d1 = tmp_path / "db1"
    d2 = tmp_path / "db2"
    m1 = tmp_path / "merged1"
    m2 = tmp_path / "merged2"
    export_tracedb(rows1, d1, module_base=0x100000, module_end=0x200000)
    export_tracedb(rows1, d2, module_base=0x100000, module_end=0x200000)
    r1 = merge_tracedbs([d1, d2], m1)
    assert r1["rebased"] is True
    assert r1["topDispatchers"][0]["hits"] == 24
    r2 = merge_tracedbs([m1, d1], m2)
    assert r2["topDispatchers"][0]["hits"] == 36

    brand_dir = tmp_path / "brand"
    brand_dir.mkdir()
    scripts = _write_tracedb_disasm_scripts(brand_dir)
    ida_txt = Path(scripts["idaScript"]).read_text(encoding="utf-8")
    ghidra_txt = Path(scripts["ghidraScript"]).read_text(encoding="utf-8")
    assert "[DecryptHub TraceDB]" in ida_txt and "[ADH TraceDB]" not in ida_txt
    assert "[DecryptHub TraceDB]" in ghidra_txt and "[ADH TraceDB]" not in ghidra_txt


def test_mcp_tool_schemas_platform_isolation_and_readonly_hint() -> None:
    android_defs = {d["name"]: d for d in vmp_tool_definitions(platform="android")}
    ios_defs = {d["name"]: d for d in vmp_tool_definitions(platform="ios")}
    generic_defs = {d["name"]: d for d in vmp_tool_definitions()}

    assert "session" in android_defs["vmp_emu_run"]["inputSchema"]["properties"]
    assert "bundleId" not in android_defs["vmp_emu_run"]["inputSchema"]["properties"]
    assert "bundleId" in ios_defs["vmp_emu_run"]["inputSchema"]["properties"]
    assert "session" not in ios_defs["vmp_emu_run"]["inputSchema"]["properties"]
    assert "session" not in generic_defs["vmp_emu_run"]["inputSchema"]["properties"]
    assert generic_defs["vmp_analyze_trace"]["annotations"]["readOnlyHint"] is False


def test_macho_execute_pagezero_and_darwin_svc_emulation(tmp_path: Path) -> None:
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 2, 72 + 72 + 80 * 3, 0x200085, 0)
    lc_pz = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__PAGEZERO".ljust(16, b"\x00"), 0, 0x100000000, 0, 0, 0, 0, 0, 0)
    lc_txt = struct.pack("<II16sQQQQIIII", 0x19, 72 + 80 * 3, b"__TEXT".ljust(16, b"\x00"), 0x100000000, 0x4000, 0, 0x4000, 5, 5, 3, 0)
    sec_text = struct.pack("<16s16sQQIIIIIIII", b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"), 0x100001000, 0x100, 0x1000, 2, 0, 0, 0x80000400, 0, 0, 0)
    sec_ustring = struct.pack("<16s16sQQIIIIIIII", b"__ustring".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"), 0x100002000, 0x40, 0x2000, 1, 0, 0, 0, 0, 0, 0)
    sec_cfstr = struct.pack("<16s16sQQIIIIIIII", b"__cfstring".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"), 0x100002100, 0x20, 0x2100, 3, 0, 0, 0, 0, 0, 0)
    blob = bytearray(0x4000)
    header_bytes = hdr + lc_pz + lc_txt + sec_text + sec_ustring + sec_cfstr
    blob[:len(header_bytes)] = header_bytes
    blob[0x1000:0x100C] = struct.pack("<III", 0xD2800290, 0xD4001001, 0xD65F03C0)
    blob[0x1020:0x1030] = struct.pack("<IIII", 0xD2800350, 0xD28003E0, 0xD4001001, 0xD65F03C0)
    u16_bytes = "中文AB".encode("utf-16-le")
    blob[0x2000:0x2000 + len(u16_bytes)] = u16_bytes
    blob[0x2100:0x2120] = struct.pack("<QQQQ", 0, 0x7D0, 0x100002000, 4)

    p = tmp_path / "ios_main_exec"
    p.write_bytes(bytes(blob))

    img = load_binary(p)
    assert all(s.name != "__PAGEZERO" for s in img.segments)
    cfstrings = index_macho_cfstrings(img)
    assert len(cfstrings) == 1 and cfstrings[0]["text"] == "中文AB"

    wb = Arm64EmuWorkbench(p)
    assert wb.image_slide == 0
    r_pid = wb.run_call(0x100001000, [])
    assert r_pid["completed"] is True
    assert r_pid["returnX0"] == 12345
    assert r_pid["syscalls"][-1]["abi"] == "darwin"
    assert r_pid["syscalls"][-1]["name"] == "getpid"

    r_pt = wb.run_call(0x100001020, [])
    assert r_pt["completed"] is True
    assert r_pt["returnX0"] == 0
    assert r_pt["syscalls"][-1]["name"] == "ptrace"

    assert wb._get_or_create_stub("_memcpy") == wb._stub_by_name["memcpy"]
    assert wb._get_or_create_stub("_CC_SHA256") == wb._stub_by_name["CC_SHA256"]


def test_x30_sxtw_and_stack_vm_ldp_stp() -> None:
    code = struct.pack("<IIII", 0xD503201F, 0xB8A05BC8, 0x8B0803DE, 0xD65F03C0)
    img = LoadedImage(
        path="mem.bin",
        fmt="macho",
        data=code,
        segments=[Segment("__TEXT", 0x1000, len(code), 0, len(code), True, False, True)],
        sections=[Section("__text", "__TEXT", 0x1000, len(code), 0, True, False)],
    )
    disps = detect_x30_dispatchers(img)
    assert len(disps) == 1
    assert disps[0]["dispatcherVa"] == "0x1004"

    lifted = _lift_vm_handler_body(
        [
            "0x2000: ldp x0, x1, [x22, #-16]!",
            "0x2004: eor x0, x0, x1",
            "0x2008: str x0, [x22], #8",
            "0x200c: b 0x1000",
        ],
        vpc_reg="x23",
        vpc_delta=0,
        decoded_fields={},
        vm_ctx_regs={"x22", "x23"},
        stride_bytes=4,
        vsp_base_reg="x22",
        vsp_elem_bytes=8,
    )
    assert lifted["liftedSemantics"] is not None
    assert "vsp[-2]" in lifted["liftedSemantics"]
    assert "vsp[-1]" in lifted["liftedSemantics"]
    assert "vsp -= 1" in lifted["liftedSemantics"]


def test_macho_chained_fixups_lse_darwin_varargs_and_non_svc_trap(tmp_path: Path) -> None:
    ncmds = 4
    sizeofcmds = 72 + 80 + 72 + 72 + 16
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, ncmds, sizeofcmds, 0x100085, 0)
    lc_txt = struct.pack("<II16sQQQQIIII", 0x19, 72 + 80, b"__TEXT".ljust(16, b"\x00"), 0, 0x2000, 0, 0x2000, 5, 5, 1, 0)
    sec_txt = struct.pack("<16s16sQQIIIIIIII", b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"), 0x1000, 0x200, 0x1000, 2, 0, 0, 0x80000400, 0, 0, 0)
    lc_dc = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__DATA_CONST".ljust(16, b"\x00"), 0x2000, 0x1000, 0x2000, 0x1000, 3, 1, 0, 0)
    lc_le = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__LINKEDIT".ljust(16, b"\x00"), 0x3000, 0x1000, 0x3000, 0x1000, 1, 1, 0, 0)

    syms_blob = b"\x00___stack_chk_guard\x00_snprintf\x00"
    off_guard = 1
    off_snprintf = syms_blob.index(b"_snprintf")
    starts_in_seg = struct.pack("<IHHQIH", 24, 0x1000, 6, 0x2000, 0, 1) + struct.pack("<H", 0)
    starts_in_img = struct.pack("<IIII", 3, 0, 16, 0) + starts_in_seg
    starts_off = 0x20
    imports_off = 0x50
    symbols_off = 0x60
    fixups_hdr = struct.pack("<7I", 0, starts_off, imports_off, symbols_off, 2, 1, 0)
    imp_tbl = struct.pack("<II", (off_guard << 9) | 1, (off_snprintf << 9) | 1)
    fixups_blob = bytearray(0x100)
    fixups_blob[0:len(fixups_hdr)] = fixups_hdr
    fixups_blob[starts_off:starts_off + len(starts_in_img)] = starts_in_img
    fixups_blob[imports_off:imports_off + len(imp_tbl)] = imp_tbl
    fixups_blob[symbols_off:symbols_off + len(syms_blob)] = syms_blob

    lc_fixups = struct.pack("<IIII", 0x80000034, 16, 0x3000, len(fixups_blob))
    blob = bytearray(0x4000)
    head = hdr + lc_txt + sec_txt + lc_dc + lc_le + lc_fixups
    blob[:len(head)] = head

    p0 = (2 << 51) | 0x1040
    p1 = (1 << 63) | (2 << 51) | 0
    p2 = (1 << 63) | (0 << 51) | 1
    blob[0x2000:0x2018] = struct.pack("<QQQ", p0, p1, p2)
    blob[0x3000:0x3000 + len(fixups_blob)] = fixups_blob

    blob[0x1000:0x1010] = struct.pack("<IIII", 0xB0000008, 0xF9400509, 0xF9400120, 0xD65F03C0)
    blob[0x1020:0x102C] = struct.pack("<III", 0xB0000008, 0xF9400109, 0xD61F0120)
    blob[0x1040:0x1048] = struct.pack("<II", 0xD2800840, 0xD65F03C0)
    blob[0x1060:0x1084] = struct.pack(
        "<IIIIIIIII",
        0xD10083FF, 0xA9017BFD, 0xA90013E3,
        0xB0000008, 0xF9400909, 0xD63F0120,
        0xA9417BFD, 0x910083FF, 0xD65F03C0,
    )
    blob[0x10A0:0x10A8] = struct.pack("<II", 0xF8E10000, 0xD65F03C0)
    blob[0x10C0:0x10C8] = struct.pack("<II", 0xD4200000, 0xD65F03C0)

    p = tmp_path / "chained_fixup.dylib"
    p.write_bytes(bytes(blob))

    img = load_binary(p)
    assert img.relatives[0x2000] == 0x1040
    assert img.imports[0x2008] == "___stack_chk_guard"
    assert img.imports[0x2010] == "_snprintf"

    wb = Arm64EmuWorkbench(p)
    r_guard = wb.run_call(wb.image_slide + 0x1000, [])
    assert r_guard["completed"] is True
    assert r_guard["returnX0"] == 0x5A5A_CAFE_BABE_1337

    r_rebase = wb.run_call(wb.image_slide + 0x1020, [])
    assert r_rebase["completed"] is True
    assert r_rebase["returnX0"] == 0x42

    dst = wb.malloc(64)
    fmt = wb.alloc_cstr("%02x:%s")
    tag = wb.alloc_cstr("ok")
    r_sn = wb.run_call(wb.image_slide + 0x1060, [dst, 64, fmt, 0xAB, tag])
    assert r_sn["completed"] is True
    assert wb.read_cstr(dst) == b"ab:ok"

    ctr = wb.malloc(16)
    wb.uc.mem_write(ctr, struct.pack("<Q", 41))
    r_lse = wb.run_call(wb.image_slide + 0x10A0, [ctr, 1])
    assert r_lse["completed"] is True
    assert r_lse["returnX0"] == 41
    assert struct.unpack("<Q", bytes(wb.uc.mem_read(ctr, 8)))[0] == 42

    r_brk = wb.run_call(wb.image_slide + 0x10C0, [], max_insns=1000)
    assert r_brk["completed"] is False
    assert len(r_brk["syscalls"]) == 1 and r_brk["syscalls"][0]["abi"] == "fault"


def test_elf64_relr_and_android_aps2_decoders():
    """Regression (0.1.1): ELF64 SHT_RELR / DT_RELR and Android APS2 SHT_ANDROID_RELA decoding."""
    from decrypthub_vmp_core.binary_loader import decode_android_rela_aps2, decode_elf64_relr

    # RELR: base 0x2000 (emits 0x2000, where=0x2008), then bitmap with bits 0 and 2 set (emits 0x2008 and 0x2018)
    raw_relr = struct.pack("<QQ", 0x2000, 1 | (1 << 1) | (1 << 3))
    assert decode_elf64_relr(raw_relr) == [0x2000, 0x2008, 0x2018]

    # APS2: 2 relocs, base offset 0x3000, group_size=2, flags=(grouped_by_info=1 | grouped_by_offset_delta=2 | group_has_addend=8)
    def _enc_sleb(v: int) -> bytes:
        out = bytearray()
        while True:
            b = v & 0x7F
            v >>= 7
            if (v == 0 and (b & 0x40) == 0) or (v == -1 and (b & 0x40) != 0):
                out.append(b)
                return bytes(out)
            out.append(b | 0x80)

    aps2 = b"APS2" + b"".join([
        _enc_sleb(2),          # num_relocs
        _enc_sleb(0x3000),     # initial r_offset
        _enc_sleb(2),          # group_size
        _enc_sleb(1 | 2 | 8),  # grouped_by_info | grouped_by_offset_delta | group_has_addend
        _enc_sleb(8),          # group_offset_delta
        _enc_sleb(1027),       # r_info = R_AARCH64_RELATIVE
        _enc_sleb(0x1000),     # addend delta #1 -> 0x1000
        _enc_sleb(0x40),       # addend delta #2 -> 0x1040
    ])
    assert decode_android_rela_aps2(aps2) == [
        (0x3008, 1027, 0x1000),
        (0x3010, 1027, 0x1040),
    ]

    # Page-boundary read_cstr regression: string sitting at end of a mapped page before an unmapped gap
    wb = Arm64EmuWorkbench()
    page_base = 0x2000_0000
    wb.uc.mem_map(page_base, 0x1000)
    s_addr = page_base + 0x1000 - 18
    wb.uc.mem_write(s_addr, b"/proc/self/status\x00")
    assert wb.read_cstr(s_addr) == b"/proc/self/status"
