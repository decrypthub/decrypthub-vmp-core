"""Comprehensive test suite for Phase 1 (Hackable Python Platform Layer + Core Fixes)
and Phase 2 (User-Side AI Agent Self-Heal, Sandboxed Hot-Patch Overlay & Sanitized GitHub Issues).
"""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any

import pytest
from unicorn import UC_PROT_ALL, arm64_const as A

import decrypthub_vmp_core as vmp_core
from decrypthub_vmp_core import (
    Arm64EmuWorkbench,
    DhBox,
    EmuBundle,
    LiveBridge,
    PatchOverlayManager,
    SessionManager,
    VMP_TOOL_NAMES,
    __version__,
    build_sanitized_issue_report,
    collect_runtime_diagnostics,
    detect_cli_install_method,
    dispatch_vmp_tool,
    get_native_status,
    load_binary,
    profile_vm_architecture,
    run_dual_upgrade,
    should_allow_auto_upgrade,
    vmp_tool_definitions,
)
from decrypthub_vmp_core.binary_loader import clear_binary_cache
from decrypthub_vmp_core.cli import main as dh_vmp_main
from decrypthub_vmp_core.emu_stubs import _HEAP_BASE, _HEAP_SIZE, _MMAP_BASE, _MMAP_LIMIT
from decrypthub_vmp_core.os.android.linker import AndroidSysrootLinker
from decrypthub_vmp_core.self_heal import check_attachment_allowed, sanitize_text
from decrypthub_vmp_core.stdio_server import handle_mcp_request


def _make_minimal_arm64_elf(
    code_va: int,
    code_bytes: bytes,
    *,
    data_va: int = 0x20000,
    data_bytes: bytes = b"\x00" * 0x100,
    symbols: dict[str, int] | None = None,
) -> bytes:
    """Build a minimal valid ARM64 ELF64 shared object with optional .dynsym symbols."""
    # Layout:
    # 0x0000: ELF header (64) + 2 PHDRs (112)
    # 0x1000: PT_LOAD RX code (code_va)
    # 0x2000: PT_LOAD RW data (data_va)
    # 0x3000: .dynstr + .dynsym + .shstrtab + section headers
    code_off = 0x1000
    data_off = 0x2000
    meta_off = 0x3000

    # Build .dynstr & .dynsym
    dynstr = bytearray(b"\x00")
    sym_entries = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)]
    for sname, sva in (symbols or {}).items():
        name_off = len(dynstr)
        dynstr.extend(sname.encode("utf-8") + b"\x00")
        # STB_GLOBAL=1, STT_FUNC=2 -> st_info = 0x12, shndx = 1 (.text)
        sym_entries.append(struct.pack("<IBBHQQ", name_off, 0x12, 0, 1, sva, 16))
    dynsym_bytes = b"".join(sym_entries)
    dynstr_bytes = bytes(dynstr)

    shstrtab = b"\x00.text\x00.data\x00.dynsym\x00.dynstr\x00.shstrtab\x00"
    dynstr_off = meta_off
    dynsym_off = (dynstr_off + len(dynstr_bytes) + 7) & ~7
    shstr_off = (dynsym_off + len(dynsym_bytes) + 7) & ~7
    shdr_off = (shstr_off + len(shstrtab) + 7) & ~7

    ehdr = struct.pack(
        "<4sBBBB8sHHIQQQIHHHHHH",
        b"\x7fELF", 2, 1, 1, 0, b"\x00" * 8,
        3, 183, 1, code_va, 64, shdr_off, 0, 64, 56, 2, 64, 6, 5,
    )
    ph_code = struct.pack("<IIQQQQQQ", 1, 5, code_off, code_va, code_va, len(code_bytes), max(len(code_bytes), 0x1000), 0x1000)
    ph_data = struct.pack("<IIQQQQQQ", 1, 6, data_off, data_va, data_va, len(data_bytes), max(len(data_bytes), 0x1000), 0x1000)

    def _shdr(name_o: int, stype: int, flags: int, addr: int, off: int, sz: int, link: int = 0, info: int = 0, align: int = 8, entsz: int = 0) -> bytes:
        return struct.pack("<IIQQQQIIQQ", name_o, stype, flags, addr, off, sz, link, info, align, entsz)

    shdrs = b"".join([
        _shdr(0, 0, 0, 0, 0, 0),  # NULL
        _shdr(shstrtab.index(b".text"), 1, 6, code_va, code_off, len(code_bytes), align=4),
        _shdr(shstrtab.index(b".data"), 1, 3, data_va, data_off, len(data_bytes), align=8),
        _shdr(shstrtab.index(b".dynsym"), 11, 2, 0, dynsym_off, len(dynsym_bytes), link=4, info=1, align=8, entsz=24),
        _shdr(shstrtab.index(b".dynstr"), 3, 2, 0, dynstr_off, len(dynstr_bytes), align=1),
        _shdr(shstrtab.index(b".shstrtab"), 3, 0, 0, shstr_off, len(shstrtab), align=1),
    ])

    blob = bytearray(shdr_off + len(shdrs))
    blob[0:64] = ehdr
    blob[64:120] = ph_code
    blob[120:176] = ph_data
    blob[code_off:code_off + len(code_bytes)] = code_bytes
    blob[data_off:data_off + len(data_bytes)] = data_bytes
    blob[dynstr_off:dynstr_off + len(dynstr_bytes)] = dynstr_bytes
    blob[dynsym_off:dynsym_off + len(dynsym_bytes)] = dynsym_bytes
    blob[shstr_off:shstr_off + len(shstrtab)] = shstrtab
    blob[shdr_off:shdr_off + len(shdrs)] = shdrs
    return bytes(blob)


# =============================================================================
# 1. Compatibility Invariants: 9 Tools, Platform Isolation, __version__, __all__
# =============================================================================


def test_mcp_9_tool_invariant_platform_isolation_and_parity_schemas() -> None:
    assert __version__ == "0.5.0"
    assert len(VMP_TOOL_NAMES) == 9

    for plat in (None, "generic", "android", "ios"):
        defs = vmp_tool_definitions(platform=plat)
        assert len(defs) == 9
        assert [d["name"] for d in defs] == list(VMP_TOOL_NAMES)
        by_name = {d["name"]: d for d in defs}
        for d in defs:
            assert d["inputSchema"].get("additionalProperties") is False

        emu_props = by_name["vmp_emu_run"]["inputSchema"]["properties"]
        for k in ("session_id", "save_checkpoint_id", "resume_checkpoint_id", "close_session", "use_native", "max_lazy_pages", "include_diagnostics"):
            assert k in emu_props

        for tool_k in ("vmp_verify_oracle", "vmp_emu_diff"):
            props = by_name[tool_k]["inputSchema"]["properties"]
            for parity_k in ("bundle", "extra_binaries", "run_init_arrays", "run_jni_onload", "jni_callbacks", "external_stubs", "tracer_pid"):
                assert parity_k in props, f"{parity_k} missing from {tool_k}"

        if plat == "android":
            assert "session" in emu_props
            assert "bundleId" not in emu_props
            assert "processGeneration" not in emu_props
            assert "pid" not in emu_props
        elif plat == "ios":
            assert "bundleId" in emu_props
            assert "processGeneration" in emu_props
            assert "pid" in emu_props
            assert "session" not in emu_props
        else:
            assert "session" not in emu_props
            assert "bundleId" not in emu_props

    # LiveBridge backward compatibility + new optional fields
    b_old = LiveBridge(platform="android", read_mem=lambda _a, _s: None)
    assert b_old.read_mem_batch is None and b_old.list_maps is None and b_old.rpc_call is None and b_old.pull_module is None
    b_new = LiveBridge(
        platform="ios",
        read_mem_batch=lambda items: [b"\x00" * sz for _, sz in items],
        list_maps=lambda: [],
        rpc_call=lambda req: {"ok": True, "result": req},
        pull_module=lambda _n: None,
    )
    assert b_new.rpc_call is not None

    # Original 54 __all__ symbols preserved
    assert len(vmp_core.__all__) >= 54
    for sym in ("Arm64EmuWorkbench", "EmuBundle", "LiveBridge", "VMP_TOOL_NAMES", "load_binary", "profile_vm_architecture"):
        assert sym in vmp_core.__all__


# =============================================================================
# 2. Lazy Code-Page Fetch (UC_HOOK_MEM_FETCH_UNMAPPED), Unhandled Stubs, Allocator
# =============================================================================


def test_lazy_code_page_fetch_unmapped_and_unhandled_stubs_actionable_error() -> None:
    code_page = 0x2_0000_0000
    # ARM64: mov x0, #0x42; ret
    code_blob = struct.pack("<II", 0xD2800840, 0xD65F03C0).ljust(0x1000, b"\x00")
    fetched_pages: list[int] = []

    def _fetcher(page: int, _size: int) -> bytes | None:
        fetched_pages.append(page)
        return code_blob if page == code_page else None

    wb = Arm64EmuWorkbench(page_fetcher=_fetcher, max_lazy_pages=16, enable_patch_overlay=False)
    res = wb.run_call(code_page, [], scan_aes_schedules=False)
    assert res["completed"] is True
    assert res["returnX0"] == 0x42
    assert fetched_pages == [code_page]
    assert wb.lazy_pages_fetched[0]["op"] == "fetch"

    # Unhandled stub visibility + actionableError
    stub_va = wb._get_or_create_stub("totally_unknown_vendor_helper")
    res_stub = wb.run_call(stub_va, [], scan_aes_schedules=False)
    assert res_stub["completed"] is True
    assert "totally_unknown_vendor_helper" in res_stub["unhandledStubs"]
    assert res_stub["stubCallsSummary"]["totally_unknown_vendor_helper"] >= 1
    assert res_stub["actionableError"]["errorCategory"] == "unhandled_stub"
    assert "totally_unknown_vendor_helper" in res_stub["actionableError"]["suggestedPatchCode"]
    assert "dh-vmp report-issue" in res_stub["actionableError"]["reportIssueCommand"]


def test_heap_coalescing_and_dedicated_mmap_region_isolation() -> None:
    wb = Arm64EmuWorkbench(enable_patch_overlay=False)

    # Heap coalescing: allocate two adjacent 64B blocks, free both, allocate 128B -> reuses coalesced block!
    p1 = wb.malloc(64)
    p2 = wb.malloc(64)
    assert _HEAP_BASE <= p1 < p2 < _HEAP_BASE + _HEAP_SIZE
    wb.free(p1)
    wb.free(p2)
    p3 = wb.malloc(128)
    assert p3 == p1

    # Dedicated mmap region strictly isolated at 0x5_0000_0000+
    m1 = wb.mmap_alloc(0x2000, prot=7)
    assert _MMAP_BASE <= m1 < _MMAP_LIMIT
    assert wb._classify_addr_region(m1) == "mmap"
    wb.mmap_free(m1, 0x2000)
    m2 = wb.mmap_alloc(0x2000, prot=7)
    assert m2 == m1


def test_pthread_once_trampoline_nested_zero_reentry() -> None:
    wb = Arm64EmuWorkbench(enable_patch_overlay=False)
    code_va = 0x2_1000_0000
    wb.uc.mem_map(code_va, 0x1000, UC_PROT_ALL)
    # init_fn at code_va: sets *counter += 7 via x9 = counter_ptr? Simpler:
    # Let init_fn write 0x777 into [x20] and return:
    #   mov w8, #0x777 (0x5280EEE8); str w8, [x20] (0xB9000288); ret (0xD65F03C0)
    wb.uc.mem_write(code_va, struct.pack("<III", 0x5280EEE8, 0xB9000288, 0xD65F03C0))

    once_p = wb.alloc_bytes(b"\x00" * 8)
    out_p = wb.alloc_bytes(b"\x00" * 8)
    wb.uc.reg_write(A.UC_ARM64_REG_X20, out_p)

    # First call executes init_fn via br x16 trampoline (no recursive emu_start!)
    r1 = wb.run_call(wb._stub_by_name["pthread_once"], [once_p, code_va], scan_aes_schedules=False)
    assert r1["completed"] is True and r1["returnX0"] == 0
    assert struct.unpack("<I", bytes(wb.uc.mem_read(out_p, 4)))[0] == 0x777

    # Zero out_p and call pthread_once again -> must NOT re-run init_fn!
    wb.uc.mem_write(out_p, b"\x00" * 4)
    r2 = wb.run_call(wb._stub_by_name["pthread_once"], [once_p, code_va], scan_aes_schedules=False)
    assert r2["completed"] is True and r2["returnX0"] == 0
    assert struct.unpack("<I", bytes(wb.uc.mem_read(out_p, 4)))[0] == 0


# =============================================================================
# 3. Persistent SessionManager + Named COW Checkpoints via vmp_emu_run
# =============================================================================


def test_persistent_session_manager_and_cow_checkpoints(tmp_path: Path) -> None:
    # Build tiny ELF with two functions:
    #   inc_global (0x10000): loads uint32 from 0x20000, adds x0, stores back, returns new value
    #     adrp x9, #0x20000 (pc=0x10000 -> +0x10000 = +16 pages -> immhi=4, immlo=0 -> 0x90000089)
    #     ldr w8, [x9]      (0xB9400128)
    #     add w8, w8, w0    (0x0B000108)
    #     str w8, [x9]      (0xB9000128)
    #     mov w0, w8        (0x2A0803E0)
    #     ret               (0xD65F03C0)
    code = struct.pack("<6I", 0x90000089, 0xB9400128, 0x0B000108, 0xB9000128, 0x2A0803E0, 0xD65F03C0)
    so_path = tmp_path / "libcounter.so"
    so_path.write_bytes(_make_minimal_arm64_elf(0x10000, code, data_va=0x20000, symbols={"inc_global": 0x10000}))

    sm = SessionManager(max_sessions=4)

    # Call 1: initialize global to 10 and save COW checkpoint "cp_10"
    r1 = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "binary": str(so_path),
            "symbol": "inc_global",
            "args": [10],
            "session_id": "sess_counter",
            "save_checkpoint_id": "cp_10",
            "include_diagnostics": True,
        },
        session_manager=sm,
    )
    assert r1["ok"] is True and r1["returnX0"] == 10
    assert r1["sessionReused"] is False
    assert r1["savedCheckpoint"]["checkpointId"] == "cp_10"
    assert "diagnostics" in r1

    # Call 2: reuse session without passing `binary` -> global becomes 10 + 5 = 15
    r2 = dispatch_vmp_tool(
        "vmp_emu_run",
        {"symbol": "inc_global", "args": [5], "session_id": "sess_counter"},
        session_manager=sm,
    )
    assert r2["ok"] is True and r2["returnX0"] == 15
    assert r2["sessionReused"] is True

    # Call 3: restore checkpoint "cp_10" (rewinds 15 -> 10), then add 2 -> 12, and close session!
    r3 = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "symbol": "inc_global",
            "args": [2],
            "session_id": "sess_counter",
            "resume_checkpoint_id": "cp_10",
            "close_session": True,
        },
        session_manager=sm,
    )
    assert r3["ok"] is True and r3["returnX0"] == 12
    assert r3["resumedCheckpointId"] == "cp_10"
    assert r3["sessionClosed"] is True
    assert sm.get("sess_counter") is None


# =============================================================================
# 4. Binary Loader: LRU Cache, Binary Search, ELF DT_RELA/DT_NEEDED/TLS, Mach-O Exports Trie & CryptID
# =============================================================================


def test_macho_exports_trie_and_encryption_info_64_and_lru_cache(tmp_path: Path) -> None:
    # Build synthetic Mach-O 64 with LC_SEGMENT_64 (__TEXT), LC_DYLD_EXPORTS_TRIE (0x80000033),
    # LC_ENCRYPTION_INFO_64 (0x2C, cryptid=1), and LC_LOAD_DYLIB (0xC)
    # Build a small exports trie encoding `_foo_sign` -> offset 0x1040 and `_foo_init` -> offset 0x1080
    # Node 0 (root): term_sz=0, children=1 -> edge "_foo_", child_off=node1
    # Node 1: term_sz=0, children=2 -> edge "sign", child_off=node2; edge "init", child_off=node3
    # Node 2: term_sz=3 (flags=0, addr_uleb=0x1040 -> 0xC0 0x20), children=0
    # Node 3: term_sz=3 (flags=0, addr_uleb=0x1080 -> 0x80 0x21), children=0
    def _uleb(v: int) -> bytes:
        out = bytearray()
        while True:
            b = v & 0x7F
            v >>= 7
            if v:
                out.append(b | 0x80)
            else:
                out.append(b)
                break
        return bytes(out)

    node2 = bytes([3, 0]) + _uleb(0x1040) + bytes([0])
    node3 = bytes([3, 0]) + _uleb(0x1080) + bytes([0])
    # Compute offsets dynamically
    node1_off = 1 + 1 + len(b"_foo_\x00") + 1  # root has 1-byte child_off
    # Estimate node1 size: term(1) + cnt(1) + "sign\0"(5) + uleb(1) + "init\0"(5) + uleb(1) = 14
    node2_off = node1_off + 14
    node3_off = node2_off + len(node2)
    root = bytes([0, 1]) + b"_foo_\x00" + _uleb(node1_off)
    node1 = bytes([0, 2]) + b"sign\x00" + _uleb(node2_off) + b"init\x00" + _uleb(node3_off)
    trie = root + node1 + node2 + node3
    assert len(root) == node1_off and len(root + node1) == node2_off

    dylib_name = b"/usr/lib/libSystem.B.dylib\x00"
    lc_dylib_sz = (24 + len(dylib_name) + 7) & ~7
    lc_dylib = struct.pack("<IIIIII", 0xC, lc_dylib_sz, 24, 0, 0x10000, 0x10000) + dylib_name.ljust(lc_dylib_sz - 24, b"\x00")
    lc_txt = struct.pack("<II16sQQQQIIII", 0x19, 72 + 80, b"__TEXT".ljust(16, b"\x00"), 0x100000000, 0x3000, 0, 0x3000, 5, 5, 1, 0)
    sec_txt = struct.pack("<16s16sQQIIIIIIII", b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"), 0x100001000, 0x200, 0x1000, 2, 0, 0, 0x80000400, 0, 0, 0)
    lc_exp = struct.pack("<IIII", 0x80000033, 16, 0x2000, len(trie))
    lc_enc = struct.pack("<IIIIII", 0x2C, 24, 0x1000, 0x200, 1, 0)

    cmds = lc_txt + sec_txt + lc_exp + lc_enc + lc_dylib
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 4, len(cmds), 0x200085, 0)

    blob = bytearray(0x3000)
    blob[:len(hdr + cmds)] = hdr + cmds
    blob[0x2000:0x2000 + len(trie)] = trie

    p = tmp_path / "stripped_enc_ios"
    p.write_bytes(bytes(blob))

    clear_binary_cache()
    img1 = load_binary(p, use_cache=True)
    img2 = load_binary(p, use_cache=True)
    assert img1 is img2  # LRU hit!
    assert img1.symbols.get("_foo_sign") == 0x100001040
    assert img1.symbols.get("_foo_init") == 0x100001080
    assert img1.encrypted is True
    assert img1.crypt_id == 1
    assert img1.crypt_off == 0x1000 and img1.crypt_size == 0x200
    assert "/usr/lib/libSystem.B.dylib" in img1.needed_libs
    assert img1.section_of(0x100001040) is not None
    assert img1.va_to_off(0x100001040) == 0x1040


def test_elf_pt_dynamic_dt_rela_fallback_with_plt_tls_and_dt_needed(tmp_path: Path) -> None:
    """Verify seeing `.rela.plt` does NOT suppress `PT_DYNAMIC` `DT_RELA`, and records TLS relocs & DT_NEEDED."""
    # Build minimal ELF64 with PT_LOAD + PT_DYNAMIC, section `.rela.plt` present, `.rela.dyn` stripped!
    dynstr = b"\x00libc.so\x00libz.so\x00tls_var\x00"
    off_libc = dynstr.index(b"libc.so")
    off_libz = dynstr.index(b"libz.so")
    off_tls = dynstr.index(b"tls_var")

    # dynsym: idx 0 = NULL, idx 1 = tls_var
    dynsym = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack("<IBBHQQ", off_tls, 0x16, 0, 0, 0, 8)
    # DT_RELA entries at VA 0x1400 (file off 0x1400):
    #   1) R_AARCH64_RELATIVE (1027) at 0x2000 -> 0x1100
    #   2) R_AARCH64_TLS_TPREL64 (1030) sym=1 at 0x2008, addend=0x10
    #   3) R_AARCH64_TLSDESC (1031) sym=1 at 0x2010, addend=0x20
    dt_rela = (
        struct.pack("<QQq", 0x2000, 1027, 0x1100)
        + struct.pack("<QQq", 0x2008, (1 << 32) | 1030, 0x10)
        + struct.pack("<QQq", 0x2010, (1 << 32) | 1031, 0x20)
    )
    rela_plt = b""  # empty .rela.plt section present

    # PT_DYNAMIC entries at VA 0x1500
    dyn_entries = [
        (1, off_libc),       # DT_NEEDED libc.so
        (1, off_libz),       # DT_NEEDED libz.so
        (5, 0x1200),         # DT_STRTAB
        (10, len(dynstr)),   # DT_STRSZ
        (6, 0x1300),         # DT_SYMTAB
        (11, 24),            # DT_SYMENT
        (7, 0x1400),         # DT_RELA
        (8, len(dt_rela)),   # DT_RELASZ
        (9, 24),             # DT_RELAENT
        (0, 0),              # DT_NULL
    ]
    dyn_bytes = b"".join(struct.pack("<QQ", t, v) for t, v in dyn_entries)

    shstrtab = b"\x00.rela.plt\x00.dynsym\x00.dynstr\x00.shstrtab\x00"
    shstr_off = 0x1700
    shdr_off = 0x1800

    ehdr = struct.pack(
        "<4sBBBB8sHHIQQQIHHHHHH",
        b"\x7fELF", 2, 1, 1, 0, b"\x00" * 8,
        3, 183, 1, 0x1000, 64, shdr_off, 0, 64, 56, 2, 64, 5, 4,
    )
    ph_load = struct.pack("<IIQQQQQQ", 1, 7, 0x1000, 0x1000, 0x1000, 0x1200, 0x2000, 0x1000)
    ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, 0x1500, 0x1500, 0x1500, len(dyn_bytes), len(dyn_bytes), 8)

    def _sh(no: int, st: int, fl: int, va: int, fo: int, sz: int, lnk: int = 0, ent: int = 0) -> bytes:
        return struct.pack("<IIQQQQIIQQ", no, st, fl, va, fo, sz, lnk, 0, 8, ent)

    shdrs = b"".join([
        _sh(0, 0, 0, 0, 0, 0),
        _sh(shstrtab.index(b".rela.plt"), 4, 2, 0x1600, 0x1600, len(rela_plt), lnk=2, ent=24),
        _sh(shstrtab.index(b".dynsym"), 11, 2, 0x1300, 0x1300, len(dynsym), lnk=3, ent=24),
        _sh(shstrtab.index(b".dynstr"), 3, 2, 0x1200, 0x1200, len(dynstr)),
        _sh(shstrtab.index(b".shstrtab"), 3, 0, 0, shstr_off, len(shstrtab)),
    ])

    blob = bytearray(0x2400)
    blob[0:64] = ehdr
    blob[64:120] = ph_load
    blob[120:176] = ph_dyn
    blob[0x1200:0x1200 + len(dynstr)] = dynstr
    blob[0x1300:0x1300 + len(dynsym)] = dynsym
    blob[0x1400:0x1400 + len(dt_rela)] = dt_rela
    blob[0x1500:0x1500 + len(dyn_bytes)] = dyn_bytes
    blob[shstr_off:shstr_off + len(shstrtab)] = shstrtab
    blob[shdr_off:shdr_off + len(shdrs)] = shdrs

    p = tmp_path / "stripped_rela_dyn.so"
    p.write_bytes(bytes(blob))

    img = load_binary(p, use_cache=False)
    assert img.needed_libs == ["libc.so", "libz.so"]
    assert img.relatives.get(0x2000) == 0x1100
    assert 0x2008 in img.tls_relocs and img.tls_relocs[0x2008]["type"] == "R_AARCH64_TLS_TPREL64"
    assert 0x2010 in img.tls_relocs and img.tls_relocs[0x2010]["type"] == "R_AARCH64_TLSDESC"


# =============================================================================
# 5. VirtualFS, Android OS Properties/Syscalls/Hooks/JNI/Linker
# =============================================================================


def test_virtual_fs_proc_maps_status_urandom_and_host_mount(tmp_path: Path) -> None:
    host_dir = tmp_path / "app_assets"
    host_dir.mkdir()
    (host_dir / "config.txt").write_bytes(b"secret_cfg=1\n")

    wb1 = Arm64EmuWorkbench(tracer_pid=0, random_seed=998877, enable_patch_overlay=False)
    wb2 = Arm64EmuWorkbench(tracer_pid=4242, random_seed=998877, enable_patch_overlay=False)
    wb1.vfs.mount_dir("/data/app/assets", host_dir)
    wb1.vfs.mount_file("/data/local/tmp/flag.txt", "OK_FLAG")

    # /proc/self/maps dynamically generated with zero Frida/Zygisk artifacts
    fd_maps = wb1.vfs.open("/proc/self/maps")
    assert fd_maps >= 32
    maps_txt = wb1.vfs.read(fd_maps, 8192).decode("utf-8")
    assert "[heap]" in maps_txt and "[stack]" in maps_txt
    assert "frida" not in maps_txt.lower() and "zygisk" not in maps_txt.lower()
    wb1.vfs.close(fd_maps)

    # /proc/self/status reflects tracer_pid
    fd_st1 = wb1.vfs.open("/proc/self/status")
    fd_st2 = wb2.vfs.open("/proc/self/status")
    assert b"TracerPid:\t0\n" in wb1.vfs.read(fd_st1, 1024)
    assert b"TracerPid:\t4242\n" in wb2.vfs.read(fd_st2, 1024)

    # Deterministic seeded /dev/urandom
    fd_r1 = wb1.vfs.open("/dev/urandom")
    fd_r2 = wb2.vfs.open("/dev/urandom")
    assert wb1.vfs.read(fd_r1, 32) == wb2.vfs.read(fd_r2, 32)

    # Mounted host dir + pread + lseek + stat + getdents64
    fd_cfg = wb1.vfs.open("/data/app/assets/config.txt")
    assert wb1.vfs.pread(fd_cfg, 6, 7) == b"cfg=1\n"
    assert wb1.vfs.lseek(fd_cfg, 0, 2) == len("secret_cfg=1\n")
    assert wb1.vfs.fstat(fd_cfg)["size"] == len("secret_cfg=1\n")
    fd_dir = wb1.vfs.open("/data/app/assets")
    dents = wb1.vfs.getdents64(fd_dir, 1024)
    assert isinstance(dents, bytes) and b"config.txt" in dents

    # Verify via actual ARM64 `svc #0` syscall execution (openat + read + close on /data/local/tmp/flag.txt)
    code_va = 0x2_2000_0000
    wb1.uc.mem_map(code_va, 0x1000, UC_PROT_ALL)
    # fn(path_ptr=x0, out_buf=x1):
    #   mov x19, x1          ; save out_buf
    #   mov x1, x0           ; pathname
    #   mov x0, #-100        ; AT_FDCWD (movn x0, #99 -> 0x92800C60)
    #   mov x2, #0           ; O_RDONLY
    #   mov x8, #56          ; openat
    #   svc #0               ; x0 = fd
    #   mov x20, x0          ; save fd
    #   mov x1, x19          ; buf
    #   mov x2, #16          ; count
    #   mov x8, #63          ; read
    #   svc #0               ; x0 = bytes read
    #   mov x21, x0
    #   mov x0, x20
    #   mov x8, #57          ; close
    #   svc #0
    #   mov x0, x21
    #   ret
    insns = [
        0xAA0103F3,  # mov x19, x1
        0xAA0003E1,  # mov x1, x0
        0x92800C60,  # mov x0, #-100
        0xD2800002,  # mov x2, #0
        0xD2800708,  # mov x8, #56
        0xD4000001,  # svc #0
        0xAA0003F4,  # mov x20, x0
        0xAA1303E1,  # mov x1, x19
        0xD2800202,  # mov x2, #16
        0xD28007E8,  # mov x8, #63
        0xD4000001,  # svc #0
        0xAA0003F5,  # mov x21, x0
        0xAA1403E0,  # mov x0, x20
        0xD2800728,  # mov x8, #57
        0xD4000001,  # svc #0
        0xAA1503E0,  # mov x0, x21
        0xD65F03C0,  # ret
    ]
    wb1.uc.mem_write(code_va, struct.pack(f"<{len(insns)}I", *insns))
    path_p = wb1.alloc_cstr("/data/local/tmp/flag.txt")
    out_p = wb1.alloc_bytes(b"\x00" * 32)
    res = wb1.run_call(code_va, [path_p, out_p], scan_aes_schedules=False)
    assert res["completed"] is True and res["returnX0"] == 7
    assert bytes(wb1.uc.mem_read(out_p, 7)) == b"OK_FLAG"


def test_android_properties_streaming_sha256_evp_zlib_and_jni_ext_rpc() -> None:
    rpc_seen: list[dict[str, Any]] = []

    def _mock_rpc(req: dict[str, Any]) -> dict[str, Any]:
        rpc_seen.append(req)
        return {"ok": True, "result": "RPC_LIVE_TOKEN_777"}

    wb = Arm64EmuWorkbench(
        system_properties={"ro.product.model": "Pixel 9 Pro", "ro.custom.key": "ABC123"},
        rpc_call=_mock_rpc,
        enable_patch_overlay=False,
    )

    # 1. Android __system_property_get & __system_property_find + __system_property_read
    k_p = wb.alloc_cstr("ro.product.model")
    v_p = wb.alloc_bytes(b"\x00" * 128)
    r_pg = wb.run_call(wb._stub_by_name["__system_property_get"], [k_p, v_p], scan_aes_schedules=False)
    assert r_pg["returnX0"] == len("Pixel 9 Pro")
    assert wb.read_cstr(v_p) == b"Pixel 9 Pro"

    pi = wb.run_call(wb._stub_by_name["__system_property_find"], [k_p], scan_aes_schedules=False)["returnX0"]
    assert pi >= 0x10000
    n_out = wb.alloc_bytes(b"\x00" * 128)
    v_out = wb.alloc_bytes(b"\x00" * 128)
    r_pr = wb.run_call(wb._stub_by_name["__system_property_read"], [pi, n_out, v_out], scan_aes_schedules=False)
    assert r_pr["returnX0"] == len("Pixel 9 Pro")
    assert wb.read_cstr(n_out) == b"ro.product.model" and wb.read_cstr(v_out) == b"Pixel 9 Pro"

    # 2. Streaming SHA256_Init / SHA256_Update / SHA256_Final
    ctx_p = wb.alloc_bytes(b"\x00" * 128)
    p1 = wb.alloc_bytes(b"hello ")
    p2 = wb.alloc_bytes(b"vmp-core")
    md_p = wb.alloc_bytes(b"\x00" * 32)
    assert wb.run_call(wb._stub_by_name["SHA256_Init"], [ctx_p], scan_aes_schedules=False)["returnX0"] == 1
    assert wb.run_call(wb._stub_by_name["SHA256_Update"], [ctx_p, p1, 6], scan_aes_schedules=False)["returnX0"] == 1
    assert wb.run_call(wb._stub_by_name["SHA256_Update"], [ctx_p, p2, 8], scan_aes_schedules=False)["returnX0"] == 1
    assert wb.run_call(wb._stub_by_name["SHA256_Final"], [md_p, ctx_p], scan_aes_schedules=False)["returnX0"] == 1
    assert bytes(wb.uc.mem_read(md_p, 32)) == hashlib.sha256(b"hello vmp-core").digest()

    # 3. Streaming zlib deflateInit2_ -> deflate -> inflateInit2_ -> inflate
    payload = b"DecryptHub-VMP-Streaming-Zlib-" * 8
    src_p = wb.alloc_bytes(payload)
    comp_p = wb.alloc_bytes(b"\x00" * 512)
    decomp_p = wb.alloc_bytes(b"\x00" * 512)
    zstrm_d = wb.alloc_bytes(struct.pack("<QI4xQQI4xQ", src_p, len(payload), 0, comp_p, 512, 0))
    assert wb.run_call(wb._stub_by_name["deflateInit2_"], [zstrm_d, 6, 8, 15, 8, 0], scan_aes_schedules=False)["returnX0"] == 0
    assert wb.run_call(wb._stub_by_name["deflate"], [zstrm_d, 4], scan_aes_schedules=False)["returnX0"] == 1
    comp_len = struct.unpack("<Q", bytes(wb.uc.mem_read(zstrm_d + 40, 8)))[0]
    assert zlib.decompress(bytes(wb.uc.mem_read(comp_p, comp_len))) == payload

    zstrm_i = wb.alloc_bytes(struct.pack("<QI4xQQI4xQ", comp_p, comp_len, 0, decomp_p, 512, 0))
    assert wb.run_call(wb._stub_by_name["inflateInit2_"], [zstrm_i, 15], scan_aes_schedules=False)["returnX0"] == 0
    assert wb.run_call(wb._stub_by_name["inflate"], [zstrm_i, 4], scan_aes_schedules=False)["returnX0"] == 1
    out_len = struct.unpack("<Q", bytes(wb.uc.mem_read(zstrm_i + 40, 8)))[0]
    assert bytes(wb.uc.mem_read(decomp_p, out_len)) == payload

    # 4. Extended JNI: NewIntArray/SetIntArrayRegion/GetIntArrayRegion + ExceptionCheck + Live RPC fallback
    env_p = wb.setup_jni_env()
    vtable_p = struct.unpack("<Q", bytes(wb.uc.mem_read(env_p, 8)))[0]

    def _jni_slot(idx: int) -> int:
        return struct.unpack("<Q", bytes(wb.uc.mem_read(vtable_p + idx * 8, 8)))[0]

    iarr_h = wb.run_call(_jni_slot(179), [env_p, 4], scan_aes_schedules=False)["returnX0"]
    ints_in = wb.alloc_bytes(struct.pack("<4i", 10, -20, 30, 40))
    ints_out = wb.alloc_bytes(b"\x00" * 16)
    wb.run_call(_jni_slot(211), [env_p, iarr_h, 0, 4, ints_in], scan_aes_schedules=False)
    wb.run_call(_jni_slot(203), [env_p, iarr_h, 0, 4, ints_out], scan_aes_schedules=False)
    assert struct.unpack("<4i", bytes(wb.uc.mem_read(ints_out, 16))) == (10, -20, 30, 40)

    # ThrowNew -> ExceptionCheck == 1 -> ExceptionClear -> ExceptionCheck == 0
    cls_ex = wb.run_call(_jni_slot(6), [env_p, wb.alloc_cstr("java/lang/RuntimeException")], scan_aes_schedules=False)["returnX0"]
    wb.run_call(_jni_slot(14), [env_p, cls_ex, wb.alloc_cstr("boom")], scan_aes_schedules=False)
    assert wb.run_call(_jni_slot(228), [env_p], scan_aes_schedules=False)["returnX0"] == 1
    assert wb.run_call(_jni_slot(15), [env_p], scan_aes_schedules=False)["returnX0"] != 0
    wb.run_call(_jni_slot(17), [env_p], scan_aes_schedules=False)
    assert wb.run_call(_jni_slot(228), [env_p], scan_aes_schedules=False)["returnX0"] == 0

    # Live RPC fallback on unmocked JNI CallObjectMethodA (slot 36)
    cls_app = wb.run_call(_jni_slot(6), [env_p, wb.alloc_cstr("com/demo/Auth")], scan_aes_schedules=False)["returnX0"]
    mid = wb.run_call(_jni_slot(33), [env_p, cls_app, wb.alloc_cstr("fetchLiveToken"), wb.alloc_cstr("()Ljava/lang/String;")], scan_aes_schedules=False)["returnX0"]
    jval_arr = wb.alloc_bytes(b"\x00" * 16)
    ret_h = wb.run_call(_jni_slot(36), [env_p, cls_app, mid, jval_arr], scan_aes_schedules=False)["returnX0"]
    assert wb.jni_get_object(ret_h) == "RPC_LIVE_TOKEN_777"
    assert rpc_seen and rpc_seen[-1]["kind"] == "jni" and rpc_seen[-1]["method"] == "fetchLiveToken"


# =============================================================================
# 6. iOS Platform Layer: ObjcRuntime, Streaming CCCryptor*, Keychain, MGCopyAnswer, Darwin Mach Traps
# =============================================================================


def test_ios_objc_runtime_streaming_cccryptor_keychain_and_gestalt() -> None:
    rpc_seen: list[dict[str, Any]] = []
    wb = Arm64EmuWorkbench(
        rpc_call=lambda req: (rpc_seen.append(req) or {"ok": True, "result": "LIVE_OBJC_VAL"}),
        enable_patch_overlay=False,
    )

    # 1. ObjcRuntime: [NSString stringWithUTF8String:"hello"] -> UTF8String / length / dataUsingEncoding:
    nsstr_cls = wb.run_call(wb._stub_by_name["objc_getClass"], [wb.alloc_cstr("NSString")], scan_aes_schedules=False)["returnX0"]
    sel_from_utf8 = wb.run_call(wb._stub_by_name["sel_registerName"], [wb.alloc_cstr("stringWithUTF8String:")], scan_aes_schedules=False)["returnX0"]
    sel_utf8 = wb.run_call(wb._stub_by_name["sel_registerName"], [wb.alloc_cstr("UTF8String")], scan_aes_schedules=False)["returnX0"]
    sel_data = wb.run_call(wb._stub_by_name["sel_registerName"], [wb.alloc_cstr("dataUsingEncoding:")], scan_aes_schedules=False)["returnX0"]
    sel_bytes = wb.run_call(wb._stub_by_name["sel_registerName"], [wb.alloc_cstr("bytes")], scan_aes_schedules=False)["returnX0"]
    sel_len = wb.run_call(wb._stub_by_name["sel_registerName"], [wb.alloc_cstr("length")], scan_aes_schedules=False)["returnX0"]

    s_obj = wb.run_call(wb._stub_by_name["objc_msgSend"], [nsstr_cls, sel_from_utf8, wb.alloc_cstr("hello_ios")], scan_aes_schedules=False)["returnX0"]
    cstr_p = wb.run_call(wb._stub_by_name["objc_msgSend"], [s_obj, sel_utf8], scan_aes_schedules=False)["returnX0"]
    assert wb.read_cstr(cstr_p) == b"hello_ios"

    d_obj = wb.run_call(wb._stub_by_name["objc_msgSend"], [s_obj, sel_data, 4], scan_aes_schedules=False)["returnX0"]
    d_len = wb.run_call(wb._stub_by_name["objc_msgSend"], [d_obj, sel_len], scan_aes_schedules=False)["returnX0"]
    d_ptr = wb.run_call(wb._stub_by_name["objc_msgSend"], [d_obj, sel_bytes], scan_aes_schedules=False)["returnX0"]
    assert d_len == 9 and bytes(wb.uc.mem_read(d_ptr, 9)) == b"hello_ios"

    # Unmocked selector falls back to Live RPC cleanly
    sel_custom = wb.run_call(wb._stub_by_name["sel_registerName"], [wb.alloc_cstr("secretRemoteSelector")], scan_aes_schedules=False)["returnX0"]
    rpc_obj = wb.run_call(wb._stub_by_name["objc_msgSend"], [s_obj, sel_custom], scan_aes_schedules=False)["returnX0"]
    assert wb.objc.unwrap_python(rpc_obj) == "LIVE_OBJC_VAL"
    assert rpc_seen and rpc_seen[-1]["kind"] == "objc"

    # 2. Streaming CCCryptorCreate -> CCCryptorUpdate (2 chunks) -> CCCryptorFinal -> CCCryptorRelease
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    iv = bytes(range(16))
    msg = b"streaming-commoncrypto-aes128-cbc"
    k_p = wb.alloc_bytes(key)
    iv_p = wb.alloc_bytes(iv)
    ref_out = wb.alloc_bytes(b"\x00" * 8)
    moved_p = wb.alloc_bytes(b"\x00" * 8)
    ct_p = wb.alloc_bytes(b"\x00" * 128)
    dec_p = wb.alloc_bytes(b"\x00" * 128)

    # Encrypt (op=0, alg=0, opts=1 PKCS7 CBC)
    assert wb.run_call(wb._stub_by_name["CCCryptorCreate"], [0, 0, 1, k_p, 16, iv_p, ref_out], scan_aes_schedules=False)["returnX0"] == 0
    cryptor = struct.unpack("<Q", bytes(wb.uc.mem_read(ref_out, 8)))[0]
    assert wb.run_call(wb._stub_by_name["CCCryptorUpdate"], [cryptor, wb.alloc_bytes(msg[:10]), 10, ct_p, 128, moved_p], scan_aes_schedules=False)["returnX0"] == 0
    assert wb.run_call(wb._stub_by_name["CCCryptorUpdate"], [cryptor, wb.alloc_bytes(msg[10:]), len(msg) - 10, ct_p, 128, moved_p], scan_aes_schedules=False)["returnX0"] == 0
    assert wb.run_call(wb._stub_by_name["CCCryptorFinal"], [cryptor, ct_p, 128, moved_p], scan_aes_schedules=False)["returnX0"] == 0
    ct_len = struct.unpack("<Q", bytes(wb.uc.mem_read(moved_p, 8)))[0]
    assert ct_len == 48
    assert wb.run_call(wb._stub_by_name["CCCryptorRelease"], [cryptor], scan_aes_schedules=False)["returnX0"] == 0

    # Decrypt back to verify exact streaming round-trip
    assert wb.run_call(wb._stub_by_name["CCCryptorCreate"], [1, 0, 1, k_p, 16, iv_p, ref_out], scan_aes_schedules=False)["returnX0"] == 0
    dec_ref = struct.unpack("<Q", bytes(wb.uc.mem_read(ref_out, 8)))[0]
    assert wb.run_call(wb._stub_by_name["CCCryptorUpdate"], [dec_ref, ct_p, ct_len, dec_p, 128, moved_p], scan_aes_schedules=False)["returnX0"] == 0
    assert wb.run_call(wb._stub_by_name["CCCryptorFinal"], [dec_ref, dec_p, 128, moved_p], scan_aes_schedules=False)["returnX0"] == 0
    dec_len = struct.unpack("<Q", bytes(wb.uc.mem_read(moved_p, 8)))[0]
    assert bytes(wb.uc.mem_read(dec_p, dec_len)) == msg
    wb.run_call(wb._stub_by_name["CCCryptorRelease"], [dec_ref], scan_aes_schedules=False)

    # 3. In-memory Keychain SecItemAdd + SecItemCopyMatching & MGCopyAnswer
    item_dict = wb.objc.new_nsdict({"acct": "demo_user", "v_Data": b"KEYCHAIN_SECRET"})
    assert wb.run_call(wb._stub_by_name["SecItemAdd"], [item_dict, 0], scan_aes_schedules=False)["returnX0"] == 0
    q_dict = wb.objc.new_nsdict({"acct": "demo_user", "r_Data": True})
    kc_res_p = wb.alloc_bytes(b"\x00" * 8)
    assert wb.run_call(wb._stub_by_name["SecItemCopyMatching"], [q_dict, kc_res_p], scan_aes_schedules=False)["returnX0"] == 0
    kc_obj_p = struct.unpack("<Q", bytes(wb.uc.mem_read(kc_res_p, 8)))[0]
    assert bytes(wb.objc.unwrap_python(kc_obj_p)) == b"KEYCHAIN_SECRET"

    gest_k = wb.objc.new_nsstring("ProductType")
    gest_v = wb.run_call(wb._stub_by_name["MGCopyAnswer"], [gest_k], scan_aes_schedules=False)["returnX0"]
    assert wb.objc.unwrap_python(gest_v) == "iPhone15,2"


# =============================================================================
# 7. .dhbox v2 Export + Standalone Offline Blackbox Harness Execution
# =============================================================================


def test_dhbox_v2_export_and_standalone_offline_harness_execution(tmp_path: Path) -> None:
    # ARM64 function xor_buf(in_ptr=x0, len=x1, out_ptr=x2):
    #   xor every byte with 0x5A and write to out_ptr, return len
    #   0x00: mov x3, #0               (0xD2800003)
    #   0x04: cmp x3, x1               (0xEB01007F)
    #   0x08: b.hs +20 (0x1C)          (0x540000A2)
    #   0x0C: ldrb w4, [x0, x3]        (0x38636804)
    #   0x10: eor w4, w4, #0x5a        (0x521B0084? Wait: simpler use mov w5, #0x5a; eor w4, w4, w5)
    # Use clean register form:
    #   0x00: mov x3, #0               (0xD2800003)
    #   0x04: mov w5, #0x5a            (0x52800B45)
    #   0x08: cmp x3, x1               (0xEB01007F)
    #   0x0C: b.hs +24 (0x24)          (0x540000C2)
    #   0x10: ldrb w4, [x0, x3]        (0x38636804)
    #   0x14: eor w4, w4, w5           (0x4A050084)
    #   0x18: strb w4, [x2, x3]        (0x38236844)
    #   0x1C: add x3, x3, #1           (0x91000463)
    #   0x20: b -24 (0x08)             (0x17FFFFFA)
    #   0x24: mov x0, x1               (0xAA0103E0)
    #   0x28: ret                      (0xD65F03C0)
    code = struct.pack(
        "<11I",
        0xD2800003, 0x52800B45, 0xEB01007F, 0x540000C2,
        0x38636804, 0x4A050084, 0x38236844, 0x91000463,
        0x17FFFFFA, 0xAA0103E0, 0xD65F03C0,
    )
    so_path = tmp_path / "libxorbox.so"
    so_path.write_bytes(_make_minimal_arm64_elf(0x10000, code, symbols={"xor_buf": 0x10000}))

    wb = Arm64EmuWorkbench(so_path, system_properties={"ro.box.tag": "v2"}, enable_patch_overlay=False)
    wb.vfs.mount_file("/data/box/token.txt", "BOX_VFS_OK")

    box_dir = tmp_path / "demo.dhbox"
    box = DhBox.from_workbench(
        wb,
        box_dir,
        target_symbol="xor_buf",
        default_args=[{"type": "bytes", "hex": "01020304"}, 4, {"type": "outbuf", "size": 4}],
    )
    # Backward compatibility: v1 EmuBundle.load reads v2 cleanly!
    v1_loaded = EmuBundle.load(box_dir)
    assert v1_loaded.platform == "android"

    # V2 loader restores VFS & properties
    box2 = DhBox.load(box_dir)
    assert box2.vfs_files["/data/box/token.txt"] == b"BOX_VFS_OK"
    assert box2.env["properties"]["ro.box.tag"] == "v2"

    # Generate standalone offline blackbox harness & execute it in a fresh Python subprocess!
    harness_py = tmp_path / "run_xorbox_offline.py"
    box.export_blackbox_harness(harness_py)
    assert harness_py.is_file()

    env = dict(os.environ)
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    env["PYTHONPATH"] = src_dir + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    proc = subprocess.run(
        [sys.executable, str(harness_py), "--hex", "11223344", "--out-size", "4"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    out_obj = json.loads(proc.stdout)
    assert out_obj["completed"] is True
    assert out_obj["returnX0"] == 4
    expected = bytes(b ^ 0x5A for b in bytes.fromhex("11223344")).hex()
    assert out_obj["outbufs"][0]["hex"] == expected


# =============================================================================
# 8. Phase 2: Sandboxed Hot-Reload Patch Overlay + Crash Isolation
# =============================================================================


def test_patch_overlay_hot_reload_fixes_run_and_isolates_syntax_errors(tmp_path: Path) -> None:
    patch_dir = tmp_path / "user_patches"
    wb = Arm64EmuWorkbench(patch_dir=patch_dir, enable_patch_overlay=True)

    # Map a tiny ARM64 snippet invoking custom Linux syscall #999:
    #   mov x8, #999 (0xD2807CE8); svc #0 (0xD4000001); ret (0xD65F03C0)
    code_va = 0x2_3000_0000
    wb.uc.mem_map(code_va, 0x1000, UC_PROT_ALL)
    wb.uc.mem_write(code_va, struct.pack("<III", 0xD2807CE8, 0xD4000001, 0xD65F03C0))

    # 1. Before patch: syscall 999 returns -ENOSYS (-38) with actionableError
    r_before = wb.run_call(code_va, [], scan_aes_schedules=False)
    assert r_before["returnX0"] == ((-38) & 0xFFFFFFFFFFFFFFFF)
    assert r_before["actionableError"]["errorCategory"] == "unhandled_syscall"

    # 2. Hot-drop a valid syscall patch WITHOUT restarting/recreating workbench!
    sc_patch = patch_dir / "syscalls" / "fix_999.py"
    sc_patch.parent.mkdir(parents=True, exist_ok=True)
    sc_patch.write_text(
        'from decrypthub_vmp_core.patch_overlay import register_syscall\n\n'
        '@register_syscall(999, abi="linux")\n'
        'def handle_999(wb, args):\n'
        '    return 0x1337\n',
        encoding="utf-8",
    )

    r_after = wb.run_call(code_va, [], scan_aes_schedules=False)
    assert r_after["completed"] is True
    assert r_after["returnX0"] == 0x1337
    assert "patchErrors" not in r_after

    # 3. Also hot-patch an unhandled stub in-place without reloading binary!
    stub_va = wb._get_or_create_stub("vendor_magic_fn")
    assert wb.run_call(stub_va, [], scan_aes_schedules=False)["returnX0"] == 0
    stub_patch = patch_dir / "stubs" / "fix_vendor_magic.py"
    stub_patch.parent.mkdir(parents=True, exist_ok=True)
    stub_patch.write_text(
        'from decrypthub_vmp_core.patch_overlay import register_stub\n\n'
        '@register_stub("vendor_magic_fn")\n'
        'def stub_magic(wb):\n'
        '    return 0xCAFE\n',
        encoding="utf-8",
    )
    r_stub = wb.run_call(stub_va, [], scan_aes_schedules=False)
    assert r_stub["returnX0"] == 0xCAFE
    assert "vendor_magic_fn" not in r_stub["unhandledStubs"]

    # 4. Drop a broken patch with SyntaxError -> MUST NOT crash runner, MUST report patchErrors & keep valid patches working!
    broken_patch = patch_dir / "stubs" / "broken_syntax.py"
    broken_patch.write_text("def oops(:\n    return 1\n", encoding="utf-8")

    r_isolated = wb.run_call(code_va, [], scan_aes_schedules=False)
    assert r_isolated["completed"] is True
    assert r_isolated["returnX0"] == 0x1337  # valid syscall patch still active!
    assert "patchErrors" in r_isolated and len(r_isolated["patchErrors"]) == 1
    assert r_isolated["patchErrors"][0]["errorType"] == "SyntaxError"
    assert r_isolated["patchErrors"][0]["line"] == 1


# =============================================================================
# 9. Editable Install Protection, Sanitized Issue Report & dh-vmp CLI
# =============================================================================


def test_pkg_updater_editable_detection_and_upgrade_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeDist:
        def read_text(self, name: str) -> str | None:
            if name == "direct_url.json":
                return json.dumps({"url": "file:///src/decrypthub-vmp-core", "dir_info": {"editable": True}})
            return None

    monkeypatch.setattr(importlib.metadata, "distribution", lambda _pkg: _FakeDist())
    assert detect_cli_install_method("dh-vmp") == "editable"

    allowed, reason = should_allow_auto_upgrade("editable")
    assert allowed is False and "editable" in reason.lower()

    ok_run, msg_run = run_dual_upgrade("editable", "android-decrypt-hub")
    assert ok_run is False and "editable" in msg_run.lower()

    allowed_pip, _ = should_allow_auto_upgrade("pip")
    assert allowed_pip is True


def test_sanitized_issue_report_redacts_secrets_and_rejects_binaries(tmp_path: Path) -> None:
    dirty_text = (
        r"Crash at C:\Users\alice\Documents\secret.so and /Users/bob/proj and /home/carol/work. "
        "token=ghp_1234567890abcdefghij1234567890ABCD "
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzNDU2In0.abcDEF1234567890_-xyz "
        "api_key=MY_SUPER_SECRET_KEY_999 imei=861234567890123 "
        "uuid=123e4567-e89b-12d3-a456-426614174000 "
        "rawkey=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
    )
    cleaned, warns = sanitize_text(dirty_text)
    for forbidden in ("alice", "bob", "carol", "ghp_123456", "eyJhbGciOi", "MY_SUPER_SECRET_KEY_999", "861234567890123", "123e4567-e89b", "00112233445566778899aabbccddeeff"):
        assert forbidden not in cleaned
    assert "<USER_HOME>" in cleaned and len(warns) >= 5

    # Binary files MUST be strictly rejected
    fake_so = tmp_path / "libtarget.so"
    fake_so.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)
    ok_so, msg_so = check_attachment_allowed(fake_so)
    assert ok_so is False and "forbidden" in msg_so.lower()

    fake_txt_bin = tmp_path / "dump.txt"
    fake_txt_bin.write_bytes(b"HEADER\x00BINARY_DUMP")
    ok_bin, _ = check_attachment_allowed(fake_txt_bin)
    assert ok_bin is False

    # Full report caps >16 ARM64 insns to 16, rejects binary attachment, builds gh CLI + URL
    rep = build_sanitized_issue_report(
        title="Bug in C:\\Users\\alice\\app",
        error_category="unhandled_stub",
        error_message=dirty_text,
        repro_insns=[0xD503201F] * 24,
        repro_registers={"x0": "0x7b4c201234", "x1": "0x42"},
        include_patches=False,
        attachments=[fake_so],
        patch_dir=tmp_path / "empty_patches",
    )
    assert "alice" not in rep["title"]
    assert "alice" not in rep["markdown"]
    assert "ghp_123456" not in rep["markdown"]
    assert len(rep["rejectedAttachments"]) == 1
    assert rep["markdown"].count(".word 0xd503201f") == 16
    assert "<ptr+0x234>" in rep["markdown"]
    assert rep["ghCommand"].startswith("gh issue create --repo decrypthub/decrypthub-vmp-core")
    assert rep["issueUrl"].startswith("https://github.com/decrypthub/decrypthub-vmp-core/issues/new?")


def test_dh_vmp_cli_commands_and_stdio_error_diagnostics(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pdir = tmp_path / "cli_patches"

    # 1. dh-vmp info --json
    assert dh_vmp_main(["--patch-dir", str(pdir), "info", "--json"]) == 0
    info = json.loads(capsys.readouterr().out)
    assert info["coreVersion"] == __version__
    assert info["userPatchDir"] == str(pdir.resolve())
    assert "nativeBackend" in info

    # 2. dh-vmp patches init-template / list / validate
    assert dh_vmp_main(["--patch-dir", str(pdir), "patches", "init-template", "stubs", "my_helper", "--json"]) == 0
    created = json.loads(capsys.readouterr().out)
    assert Path(created["path"]).is_file()

    assert dh_vmp_main(["--patch-dir", str(pdir), "patches", "list", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed["loadedPatches"]) == 1

    assert dh_vmp_main(["--patch-dir", str(pdir), "patches", "validate", "--json"]) == 0
    val = json.loads(capsys.readouterr().out)
    assert val["valid"] is True

    # 3. dh-vmp dev-clone --dry-run --json
    assert dh_vmp_main(["dev-clone", "--dir", str(tmp_path / "clone_dst"), "--dry-run", "--json"]) == 0
    clone_out = json.loads(capsys.readouterr().out)
    assert clone_out["dryRun"] is True and len(clone_out["commands"]) == 2

    # 4. dh-vmp report-issue --include-patches --out ... --json
    out_md = tmp_path / "issue.md"
    assert dh_vmp_main(["--patch-dir", str(pdir), "report-issue", "--include-patches", "--out", str(out_md), "--json"]) == 0
    rep_out = json.loads(capsys.readouterr().out)
    assert out_md.is_file() and "my_helper" in out_md.read_text(encoding="utf-8")
    assert "gh issue create" in rep_out["ghCommand"]

    # 5. stdio MCP server error response includes diagnostics + actionableError
    err_resp = handle_mcp_request({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {"name": "vmp_emu_run", "arguments": {"symbol": "missing_sym"}},
    })
    assert err_resp is not None and err_resp["result"]["isError"] is True
    err_body = json.loads(err_resp["result"]["content"][0]["text"])
    assert "diagnostics" in err_body and "actionableError" in err_body


def test_profile_vm_architecture_lifted_event_cap_and_native_bridge_fallback() -> None:
    # Generate 5,000 dispatcher events (> old 4,096 cap!) and verify all 5,000 are analyzed
    rows = []
    for i in range(5000):
        regs = ["0x0"] * 31
        regs[13] = hex(0x20100 + (i % 4) * 0x20)
        regs[20] = hex(0x500000 + i * 4)
        rows.append({
            "seq": i * 5,
            "dispatchPc": "0x20000",
            "handlerPc": regs[13],
            "regs": regs,
        })
    prof = profile_vm_architecture(rows, max_dispatch_events=10000)
    assert prof["primaryDispatcher"]["hits"] == 5000
    assert prof["primaryDispatcher"]["regSnapshotsAnalyzed"] == 5000

    # Native bridge gracefully reports status without failing when dh_vmp_native is absent
    st = get_native_status(force_refresh=True)
    assert st["backend"] in {"python-unicorn", "dh-vmp-native"}
    assert isinstance(st["available"], bool)


def test_android_sysroot_linker_property_callback_and_dladdr_trampoline(tmp_path: Path) -> None:
    # Build two minimal ELFs: libdep.so exporting dep_fn -> returns 0x55
    dep_code = struct.pack("<II", 0xD2800AA0, 0xD65F03C0)  # mov x0, #0x55; ret
    dep_bytes = _make_minimal_arm64_elf(0x10000, dep_code, symbols={"dep_fn": 0x10000})

    # Pull-module callback simulates pulling libdep.so from a live Android device and caching into sysroot
    pulled: list[str] = []

    def _pull(name: str) -> bytes | None:
        pulled.append(name)
        return dep_bytes if name == "libdep.so" else None

    main_code = struct.pack("<II", 0xD2800020, 0xD65F03C0)  # mov x0, #1; ret
    main_so = tmp_path / "libmain.so"
    main_so.write_bytes(_make_minimal_arm64_elf(0x10000, main_code, symbols={"main_fn": 0x10000}))

    wb = Arm64EmuWorkbench(main_so, system_properties={"ro.test.cb": "CB_VAL"}, enable_patch_overlay=False)
    wb.img.needed_libs.append("libdep.so")

    sysroot_dir = tmp_path / "sysroot_api34"
    linker = AndroidSysrootLinker(api_level=34, sysroot_dir=sysroot_dir, pull_module=_pull)
    rep = linker.load_needed_recursive(wb)
    assert pulled == ["libdep.so"]
    assert (sysroot_dir / "libdep.so").is_file()
    assert any(item["name"] == "libdep.so" for item in rep["loaded"])
    assert wb.run_call("dep_fn", [], scan_aes_schedules=False)["returnX0"] == 0x55

    # Verify Bionic TPIDR_EL0 slot 0 self-pointer & slot 5 stack canary
    tpidr = int(wb.uc.reg_read(A.UC_ARM64_REG_TPIDR_EL0))
    slot0 = struct.unpack("<Q", bytes(wb.uc.mem_read(tpidr, 8)))[0]
    canary = struct.unpack("<Q", bytes(wb.uc.mem_read(tpidr + 0x28, 8)))[0]
    assert slot0 == tpidr and canary == 0x5A5A_CAFE_BABE_1337

    # Verify __system_property_read_callback invokes guest callback via zero-reentry trampoline:
    # cb(cookie=x0, name=x1, value=x2, serial=x3): str x2, [x0]; ret
    cb_va = 0x2_4000_0000
    wb.uc.mem_map(cb_va, 0x1000, UC_PROT_ALL)
    wb.uc.mem_write(cb_va, struct.pack("<II", 0xF9000002, 0xD65F03C0))
    pi = wb.run_call(wb._stub_by_name["__system_property_find"], [wb.alloc_cstr("ro.test.cb")], scan_aes_schedules=False)["returnX0"]
    cookie_p = wb.alloc_bytes(b"\x00" * 8)
    r_cb = wb.run_call(wb._stub_by_name["__system_property_read_callback"], [pi, cb_va, cookie_p], scan_aes_schedules=False)
    assert r_cb["completed"] is True
    val_ptr = struct.unpack("<Q", bytes(wb.uc.mem_read(cookie_p, 8)))[0]
    assert wb.read_cstr(val_ptr) == b"CB_VAL"

    # Verify dladdr resolves main_fn symbol & image name
    dl_info_p = wb.alloc_bytes(b"\x00" * 32)
    r_dl = wb.run_call(wb._stub_by_name["dladdr"], [wb.resolve_symbol("main_fn"), dl_info_p], scan_aes_schedules=False)
    assert r_dl["returnX0"] == 1
    fname_p, _fbase, sname_p, saddr = struct.unpack("<QQQQ", bytes(wb.uc.mem_read(dl_info_p, 32)))
    assert b"libmain.so" in wb.read_cstr(fname_p)
    assert wb.read_cstr(sname_p) == b"main_fn" and saddr == wb.resolve_symbol("main_fn")

