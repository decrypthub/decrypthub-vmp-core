"""Unit tests for the final Wave-7 commercial VMP polish pack (7A Douyin / 7B Taobao / 7C Meituan):

1. iOS ARM64 synthetic commpage at `0xFFFFFC000` (Python Unicorn + Rust `dh_vmp_native`).
2. iOS `libc++` HLE stubs: `_Znwm`/`_Znam`/`_ZdlPv`/`_ZdaPv`, `std::__1::__call_once`, and
   Apple ARM64 ABI v1 SSO `std::__1::basic_string<char>` (short + long modes).
3. `vmp_snapshot_for_emu` hit-time buffer ingestion (`hit_buffers`, `stack_hex`, `stack_addr`)
   and ASCII/non-pointer filter on automatic `x0..x28` captures.
4. Android ARM64 TBI stripping on loaded snapshot registers + runtime TBI tagged-page aliasing,
   plus `va_space` (`"auto" | "runtime" | "file"`) file-vs-runtime VA guard (`vaSpaceWarning`).
5. `vmp_analyze_trace(mode="decompile_native")` ARM64 `ldar`/`stlr`/`ldaxr` lifting (including
   Meituan's exact `0x88dffd35` `ldar w21, [x9]`) and honest `"degraded": True` + `"warning"`.
6. `vmp_emu_dispatch` (`x30_ret_table` CFF detection + `mode="dispatch"` `lazy_live_fetch` &
   `crashDiagnostics`) and `vmp_analyze_trace(mode="vmp")` (`cryptoAnalysisSkippedReason` +
   `traceFilteredSparse`).
"""
from __future__ import annotations

import base64
import json
import struct
from pathlib import Path

import pytest

from decrypthub_vmp_core import (
    Arm64EmuWorkbench,
    DhBox,
    EmuBundle,
    LiveBridge,
    analyze_vmp_rows,
    deflatten_cff_function,
    dispatch_vmp_tool,
    get_native_status,
    vmp_tool_definitions,
)
from decrypthub_vmp_core.emu_bundle import _is_plausible_user_pointer


def _pack_insns(*words: int) -> bytes:
    return b"".join(struct.pack("<I", w & 0xFFFFFFFF) for w in words)


def _enc_movz_x(rd: int, imm16: int, shift: int = 0) -> int:
    hw = shift // 16
    return 0xD2800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def _enc_movk_x(rd: int, imm16: int, shift: int = 0) -> int:
    hw = shift // 16
    return 0xF2800000 | ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def _enc_load_u64(rd: int, val: int) -> list[int]:
    words = [_enc_movz_x(rd, val & 0xFFFF, 0)]
    for sh in (16, 32, 48):
        chunk = (val >> sh) & 0xFFFF
        if chunk:
            words.append(_enc_movk_x(rd, chunk, sh))
    return words


def _enc_bl(pc: int, target: int) -> int:
    delta = (target - pc) >> 2
    return 0x94000000 | (delta & 0x03FFFFFF)


def _enc_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _build_minimal_arm64_elf(
    out_path: Path,
    *,
    code_bytes: bytes,
    symbols: list[tuple[str, int, int]],
    code_va: int = 0x1000,
) -> Path:
    """Build a minimal valid 64-bit little-endian AArch64 ELF shared object with `.text` and `.symtab`."""
    code_off = 0x1000
    text_sz = max(len(code_bytes), 0x100)
    code_padded = code_bytes.ljust((text_sz + 0xFFF) & ~0xFFF, b"\x00")

    strtab = bytearray(b"\x00")
    sym_entries = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)]
    for name, va, sz in symbols:
        name_off = len(strtab)
        strtab.extend(name.encode("utf-8") + b"\x00")
        # STB_GLOBAL (1) << 4 | STT_FUNC (2) == 0x12, shndx = 1 (.text)
        sym_entries.append(struct.pack("<IBBHQQ", name_off, 0x12, 0, 1, va, sz))
    symtab_bytes = b"".join(sym_entries)

    shstrtab = bytearray(b"\x00")
    sh_name_text = len(shstrtab); shstrtab.extend(b".text\x00")
    sh_name_symtab = len(shstrtab); shstrtab.extend(b".symtab\x00")
    sh_name_strtab = len(shstrtab); shstrtab.extend(b".strtab\x00")
    sh_name_shstr = len(shstrtab); shstrtab.extend(b".shstrtab\x00")

    symtab_off = code_off + len(code_padded)
    strtab_off = symtab_off + len(symtab_bytes)
    shstr_off = strtab_off + len(strtab)
    shoff = (shstr_off + len(shstrtab) + 15) & ~15

    # ELF64 header + 1 PT_LOAD program header
    phoff = 64
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,       # ET_DYN
        183,     # EM_AARCH64
        1,       # EV_CURRENT
        code_va,
        phoff,
        shoff,
        0,
        64,
        56,
        1,       # e_phnum
        64,
        5,       # e_shnum
        4,       # e_shstrndx
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,       # PT_LOAD
        5,       # PF_R | PF_X
        code_off,
        code_va,
        code_va,
        len(code_padded),
        len(code_padded),
        0x1000,
    )
    shdrs = b"".join([
        struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack("<IIQQQQIIQQ", sh_name_text, 1, 6, code_va, code_off, len(code_padded), 0, 0, 16, 0),
        struct.pack("<IIQQQQIIQQ", sh_name_symtab, 2, 0, 0, symtab_off, len(symtab_bytes), 3, 1, 8, 24),
        struct.pack("<IIQQQQIIQQ", sh_name_strtab, 3, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", sh_name_shstr, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0),
    ])

    buf = bytearray(shoff + len(shdrs))
    buf[0:64] = ehdr
    buf[phoff : phoff + 56] = phdr
    buf[code_off : code_off + len(code_padded)] = code_padded
    buf[symtab_off : symtab_off + len(symtab_bytes)] = symtab_bytes
    buf[strtab_off : strtab_off + len(strtab)] = strtab
    buf[shstr_off : shstr_off + len(shstrtab)] = shstrtab
    buf[shoff : shoff + len(shdrs)] = shdrs
    out_path.write_bytes(bytes(buf))
    return out_path


def _build_minimal_slid_macho(
    out_path: Path,
    *,
    text_base: int = 0x100000000,
    text_size: int = 0x10000,
    func_map: dict[int, bytes],
    function_starts: list[int],
) -> Path:
    """Build a minimal valid ARM64 Mach-O with `__TEXT/__text` and `LC_FUNCTION_STARTS`."""
    text_fileoff = 0x1000
    text_sec_va = text_base + text_fileoff
    text_sec_size = text_size - text_fileoff

    text_blob = bytearray(text_sec_size)
    for fva, code in func_map.items():
        off = fva - text_sec_va
        assert 0 <= off and off + len(code) <= len(text_blob)
        text_blob[off : off + len(code)] = code

    fs_blob = bytearray()
    prev = text_base
    for fva in sorted(function_starts):
        fs_blob.extend(_enc_uleb128(fva - prev))
        prev = fva
    fs_blob.append(0)
    fs_off = text_fileoff + len(text_blob)

    seg_cmd_size = 72 + 80  # LC_SEGMENT_64 + 1 section_64
    fs_cmd_size = 16        # LC_FUNCTION_STARTS (linkedit_data_command)
    sizeofcmds = seg_cmd_size + fs_cmd_size

    mh = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,   # MH_MAGIC_64
        0x0100000C,   # CPU_TYPE_ARM64
        0,            # CPU_SUBTYPE_ARM64_ALL
        2,            # MH_EXECUTE
        2,            # ncmds
        sizeofcmds,
        0,
        0,
    )
    seg_cmd = struct.pack(
        "<II16sQQQQIIII",
        0x19,               # LC_SEGMENT_64
        seg_cmd_size,
        b"__TEXT".ljust(16, b"\x00"),
        text_base,
        text_size,
        0,
        text_size,
        5,                  # maxprot r-x
        5,                  # initprot r-x
        1,                  # nsects
        0,
    )
    sect_cmd = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text".ljust(16, b"\x00"),
        b"__TEXT".ljust(16, b"\x00"),
        text_sec_va,
        text_sec_size,
        text_fileoff,
        4,
        0,
        0,
        0x80000400,         # S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
        0,
        0,
        0,
    )
    fs_cmd = struct.pack(
        "<IIII",
        0x26,               # LC_FUNCTION_STARTS
        fs_cmd_size,
        fs_off,
        len(fs_blob),
    )

    total_sz = fs_off + len(fs_blob)
    raw = bytearray(total_sz)
    hdr = mh + seg_cmd + sect_cmd + fs_cmd
    raw[0 : len(hdr)] = hdr
    raw[text_fileoff : text_fileoff + len(text_blob)] = text_blob
    raw[fs_off : fs_off + len(fs_blob)] = fs_blob
    out_path.write_bytes(bytes(raw))
    return out_path


# ===========================================================================
# 1. iOS ARM64 Synthetic Commpage at 0xFFFFFC000
# ===========================================================================

def test_ios_synthetic_commpage_python_and_native(tmp_path: Path):
    """iOS `mach_continuous_time` reads 0xFFFFFC090, 0xFFFFFC091, [0xFFFFFC0A8] without UC_ERR_READ_UNMAPPED."""
    code_va = 0x240000000
    sp_va = 0x7FC0002000
    # x8 = 0xFFFFFC000; ldrb w9, [x8, #0x90]; ldrb w10, [x8, #0x91]; ldr x11, [x8, #0xa8]
    # x0 = (x9 << 16) | (x10 << 8) | x11 -> expects (0 << 16) | (1 << 8) | 0 == 0x100
    insns = _pack_insns(
        *_enc_load_u64(8, 0xFFFFFC000),
        0x39424109,  # ldrb w9, [x8, #0x90]
        0x3942450A,  # ldrb w10, [x8, #0x91]
        0xF940550B,  # ldr x11, [x8, #0xa8]
        0xD370BC09,  # lsl x9, x9, #16   (actually use ubfm? let's encode cleanly via add shift!)
    )
    # Use rock-solid exact encodings:
    # add x0, x11, x10, lsl #8  -> 0x8B0A2160
    # add x0, x0, x9, lsl #16   -> 0x8B094000
    insns = _pack_insns(
        *_enc_load_u64(8, 0xFFFFFC000),
        0x39424109,  # ldrb w9, [x8, #0x90]   -> 0
        0x3942450A,  # ldrb w10, [x8, #0x91]  -> 1
        0xF940550B,  # ldr x11, [x8, #0xa8]   -> 0
        0x8B0A2160,  # add x0, x11, x10, lsl #8
        0x8B094000,  # add x0, x0, x9, lsl #16
        0xD65F03C0,  # ret
    )
    code_page = bytearray(0x1000)
    code_page[: len(insns)] = insns

    bdir = tmp_path / "ios_commpage_bundle"
    EmuBundle.create(
        bdir,
        platform="ios",
        regs={"pc": code_va, "sp": sp_va, "x29": sp_va},
        raw_segments=[
            {"va": code_va, "data": bytes(code_page), "perms": "r-x", "label": "code"},
            {"va": sp_va - 0x1000, "data": b"\x00" * 0x4000, "perms": "rw-", "label": "stack"},
        ],
    )

    modes = [False, True] if get_native_status().get("available") else [False]
    for use_native in modes:
        res = dispatch_vmp_tool(
            "vmp_emu_run",
            {"bundle": str(bdir), "symbol": hex(code_va), "use_native": use_native},
        )
        assert res["ok"] is True, f"use_native={use_native}: {res}"
        assert res["completed"] is True
        assert res["returnX0"] == 0x100, f"use_native={use_native}: expected 0x100, got {res['returnX0']:#x}"

    # Direct Arm64EmuWorkbench(platform="ios") maps read-only commpage too
    wb_ios = Arm64EmuWorkbench(platform="ios")
    assert wb_ios.uc.mem_read(0xFFFFFC090, 2) == b"\x00\x01"
    assert wb_ios.uc.mem_read(0xFFFFFC0A8, 8) == b"\x00" * 8
    # Android should NOT map iOS commpage
    wb_android = Arm64EmuWorkbench(platform="android")
    assert wb_android._find_mapped_region(0xFFFFFC000) is None


# ===========================================================================
# 2. iOS libc++ HLE Stubs: operator new/delete, __call_once, SSO basic_string
# ===========================================================================

def test_ios_libcxx_operator_new_delete_and_call_once(tmp_path: Path):
    """Test `_Znwm`/`_ZdlPv` + `std::__1::__call_once` trampoline execution via Mach-O `liveSymbols`."""
    code_va = 0x250000000
    sp_va = 0x7FC0003000
    data_va = 0x250002000  # [0]=once_flag (u64), [8]=counter (u64)
    cb_va = code_va + 0x200
    live_new_va = 0x190001010
    live_del_va = 0x190001040
    live_once_va = 0x190001080

    # Callback fn(void *arg=x0): increments *(u64*)x0 by 1 and returns
    cb_insns = _pack_insns(
        0xF9400009,  # ldr x9, [x0]
        0x91000529,  # add x9, x9, #1
        0xF9000009,  # str x9, [x0]
        0xD65F03C0,  # ret
    )

    # Main test function:
    #   1) ptr = __Znwm(64); write 0x5A to [ptr]; __ZdlPv(ptr)
    #   2) __ZNSt3__111__call_onceERVmPvPFvS2_E(&flag, &counter, cb_va)  # runs cb -> counter=1, flag=~0
    #   3) __ZNSt3__111__call_onceERVmPvPFvS2_E(&flag, &counter, cb_va)  # skips cb -> counter stays 1
    #   4) returns counter (1) in x0
    w: list[int] = [
        0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
        0xA9BF53F3,  # stp x19, x20, [sp, #-16]!
        # x19 = live_once_va, x20 = data_va
        *_enc_load_u64(19, live_once_va),
        *_enc_load_u64(20, data_va),
        # Call __Znwm(64)
        _enc_movz_x(0, 64),
        *_enc_load_u64(9, live_new_va),
        0xD63F0120,  # blr x9
        # Write marker byte & call __ZdlPv(ptr)
        _enc_movz_x(10, 0x5A),
        0x3900000A,  # strb w10, [x0]
        *_enc_load_u64(9, live_del_va),
        0xD63F0120,  # blr x9
        # First __call_once(&flag, &counter, cb_va)
        0xAA1403E0,  # mov x0, x20
        0x91002281,  # add x1, x20, #8
        *_enc_load_u64(2, cb_va),
        0xD63F0260,  # blr x19
        # Second __call_once(&flag, &counter, cb_va)
        0xAA1403E0,  # mov x0, x20
        0x91002281,  # add x1, x20, #8
        *_enc_load_u64(2, cb_va),
        0xD63F0260,  # blr x19
        # Load counter -> x0
        0xF9400680,  # ldr x0, [x20, #8]
        0xA8C153F3,  # ldp x19, x20, [sp], #16
        0xA8C17BFD,  # ldp x29, x30, [sp], #16
        0xD65F03C0,  # ret
    ]
    code_page = bytearray(0x1000)
    main_bytes = _pack_insns(*w)
    code_page[: len(main_bytes)] = main_bytes
    code_page[0x200 : 0x200 + len(cb_insns)] = cb_insns

    bdir = tmp_path / "ios_libcxx_once_bundle"
    EmuBundle.create(
        bdir,
        platform="ios",
        regs={"pc": code_va, "sp": sp_va, "x29": sp_va},
        raw_segments=[
            {"va": code_va, "data": bytes(code_page), "perms": "r-x", "label": "code"},
            {"va": data_va, "data": b"\x00" * 0x1000, "perms": "rw-", "label": "data"},
            {"va": sp_va - 0x1000, "data": b"\x00" * 0x4000, "perms": "rw-", "label": "stack"},
        ],
        live_symbols={
            "__Znwm": hex(live_new_va),
            "__ZdlPv": hex(live_del_va),
            "__ZNSt3__111__call_onceERVmPvPFvS2_E": hex(live_once_va),
        },
    )

    wb = Arm64EmuWorkbench(platform="ios")
    wb.load_snapshot_bundle(bdir)
    res = wb.run_call(code_va, [], use_native=False)
    assert res["completed"] is True, res
    assert res["returnX0"] == 1
    flag_after = struct.unpack("<Q", bytes(wb.uc.mem_read(data_va, 8)))[0]
    assert flag_after == 0xFFFFFFFFFFFFFFFF
    assert res["stubCallsSummary"].get("_Znwm", 0) == 1
    assert res["stubCallsSummary"].get("_ZdlPv", 0) == 1
    assert res["stubCallsSummary"].get("_ZNSt3__111__call_onceERVmPvPFvS2_E", 0) == 2


def test_ios_libcxx_basic_string_sso_short_and_long():
    """Verify Apple ARM64 libc++ ABI v1 SSO `std::__1::basic_string<char>` short & long mode stubs."""
    wb = Arm64EmuWorkbench(platform="ios")

    sym_init = wb._resolve_registered_stub_addr(
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEPKcm"
    )
    sym_assign = wb._resolve_registered_stub_addr(
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKc"
    )
    sym_cctor = wb._resolve_registered_stub_addr(
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2ERKS5_"
    )
    sym_cassign = wb._resolve_registered_stub_addr(
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEaSERKS5_"
    )
    sym_append = wb._resolve_registered_stub_addr(
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKc"
    )
    sym_dtor = wb._resolve_registered_stub_addr(
        "__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED2Ev"
    )
    assert all(a is not None for a in (sym_init, sym_assign, sym_cctor, sym_cassign, sym_append, sym_dtor))

    s1 = wb.malloc(24)
    s2 = wb.malloc(24)
    short_txt = b"hello_vmp"
    long_txt = b"0123456789abcdef0123456789abcdef_long"
    p_short = wb.alloc_cstr(short_txt.decode())
    p_long = wb.alloc_cstr(long_txt.decode())

    # 1. Short SSO __initEPKcm (len=9 <= 22)
    r1 = wb.run_call(sym_init, [s1, p_short, len(short_txt)], use_native=False)
    assert r1["completed"] is True
    raw_short = bytes(wb.uc.mem_read(s1, 24))
    assert (raw_short[0] & 1) == 0
    assert (raw_short[0] >> 1) == len(short_txt)
    assert raw_short[1 : 1 + len(short_txt) + 1] == short_txt + b"\x00"

    # 2. assignEPKc -> transitions short to long (> 22 bytes)
    r2 = wb.run_call(sym_assign, [s1, p_long], use_native=False)
    assert r2["completed"] is True
    raw_long = bytes(wb.uc.mem_read(s1, 24))
    cap_tag, slen, dptr = struct.unpack("<QQQ", raw_long)
    assert (cap_tag & 1) == 1
    assert slen == len(long_txt)
    assert wb.read_cstr(dptr) == long_txt

    # 3. Copy ctor C2ERKS5_ deep-copies long string into s2
    r3 = wb.run_call(sym_cctor, [s2, s1], use_native=False)
    assert r3["completed"] is True
    cap2, slen2, dptr2 = struct.unpack("<QQQ", bytes(wb.uc.mem_read(s2, 24)))
    assert (cap2 & 1) == 1
    assert slen2 == len(long_txt)
    assert dptr2 != dptr
    assert wb.read_cstr(dptr2) == long_txt

    # 4. assignEPKc transitions s1 back to short, then copy assign s2 = s1, then append
    wb.run_call(sym_assign, [s1, p_short], use_native=False)
    wb.run_call(sym_cassign, [s2, s1], use_native=False)
    p_suf = wb.alloc_cstr("_ok")
    wb.run_call(sym_append, [s2, p_suf], use_native=False)
    raw_s2 = bytes(wb.uc.mem_read(s2, 24))
    assert (raw_s2[0] & 1) == 0
    assert (raw_s2[0] >> 1) == len(short_txt) + 3
    assert raw_s2[1 : 1 + len(short_txt) + 4] == short_txt + b"_ok\x00"

    # 5. D2Ev runs cleanly
    assert wb.run_call(sym_dtor, [s1], use_native=False)["completed"] is True
    assert wb.run_call(sym_dtor, [s2], use_native=False)["completed"] is True


# ===========================================================================
# 3. vmp_snapshot_for_emu: hit_buffers, stack_hex/stack_addr & ASCII filter
# ===========================================================================

def test_snapshot_hit_buffers_stack_hex_and_ascii_pointer_filter(tmp_path: Path):
    """Hit-time `hit_buffers` and `stack_hex` override stale live reads; ASCII/small regs skipped cleanly."""
    sp_va = 0x16F004080
    ptr_va = 0x210005040
    unmapped_hit_va = 0x290001100
    pc_va = 0x104001000

    requested_vas: list[int] = []

    def _mock_read_mem(va: int, size: int, _ctx: dict | None = None) -> bytes | None:
        requested_vas.append(va)
        if (sp_va & ~0xFFF) <= va <= (sp_va & ~0xFFF) + 0x8000:
            return b"\xDE" * size  # stale post-hit stack bytes
        if va == (ptr_va & ~0xFFF):
            return b"\xAD" * size  # stale post-hit VM state bytes
        if va == (pc_va & ~0xFFF):
            return _pack_insns(0xD503201F, 0xD65F03C0).ljust(size, b"\x00")
        return None  # unmapped on live device!

    # Unit check on pointer plausibility filter (returns clean int VA or None)
    assert _is_plausible_user_pointer(0x6D6F632E6E617574) is None  # "tuann.com"
    assert _is_plausible_user_pointer(0x0000000000001234) is None  # small int
    assert _is_plausible_user_pointer(0x4141414141414141) is None  # repeated byte
    assert _is_plausible_user_pointer(0xFFFFFFFFFFFFFFFC) is None  # negative int
    assert _is_plausible_user_pointer(ptr_va) == ptr_va

    bridge = LiveBridge(read_mem=_mock_read_mem)
    out_dir = tmp_path / "hit_buf_snap"
    hit_vm_state = b"LIVE_VM_STATE_AT_HIT_TIME_012345"
    hit_stack_bytes = b"EXACT_HIT_STACK_FRAME_BYTES_9876"
    hit_unmapped_bytes = b"FREED_HEAP_BUFFER_CAPTURED_AT_HIT"

    res = dispatch_vmp_tool(
        "vmp_snapshot_for_emu",
        {
            "output_dir": str(out_dir),
            "regs": {
                "pc": hex(pc_va),
                "sp": hex(sp_va),
                "x0": "0x6d6f632e6e617574",  # ASCII "tuann.com"
                "x1": "0x1234",              # small int
                "x2": "0x4141414141414141",  # repeated byte
                "x3": hex(ptr_va),           # valid pointer
            },
            "stack_bytes": 4096,
            "pointer_window_bytes": 4096,
            "stack_hex": hit_stack_bytes.hex(),
            "hit_buffers": [
                {"va": hex(ptr_va), "hex": hit_vm_state.hex(), "label": "vm_state_hit"},
                {
                    "va": hex(unmapped_hit_va),
                    "base64": base64.b64encode(hit_unmapped_bytes).decode("ascii"),
                    "label": "freed_hit_buf",
                },
            ],
        },
        bridge=bridge,
    )
    assert res["ok"] is True, res
    # Non-pointers MUST NOT be probed or pollute captureErrors!
    assert all((va >> 48) == 0 and va not in {0x6D6F632E6E617000, 0x1000} for va in requested_vas)
    assert not any(f"reg_x{i}" in e for i in (0, 1, 2) for e in res.get("captureErrors", []))
    assert len(res.get("hitBuffers", [])) == 3  # 2 explicit hit_buffers + stack_hex

    # Verify manifest + DhBox preserve hit_buffers AND workbench loads exact hit-time bytes!
    box = DhBox.load(out_dir)
    assert len(box.hit_buffers) == 3

    wb = Arm64EmuWorkbench(platform="ios")
    wb.load_snapshot_bundle(out_dir)
    assert bytes(wb.uc.mem_read(sp_va, len(hit_stack_bytes))) == hit_stack_bytes
    assert bytes(wb.uc.mem_read(ptr_va, len(hit_vm_state))) == hit_vm_state
    assert bytes(wb.uc.mem_read(unmapped_hit_va, len(hit_unmapped_bytes))) == hit_unmapped_bytes


# ===========================================================================
# 4. Android ARM64 TBI Strip + va_space File-vs-Runtime VA Guard
# ===========================================================================

def test_android_tbi_reg_strip_and_runtime_tagged_deref(tmp_path: Path):
    """Android snapshot strips TBI top byte on regs AND aliases runtime TBI-tagged data derefs."""
    code_va = 0x260000000
    sp_va = 0x7FC0004000
    page1_va = 0x75DAB61000
    page2_va = 0x75DAB62000

    x0_tagged = 0xB400000000000000 | (page1_va + 0x20)
    x1_tagged = 0xB400000000000000 | (page1_va + 0x40)
    nested_tagged_ptr = 0xB400000000000000 | (page2_va + 0x08)

    page1 = bytearray(0x1000)
    struct.pack_into("<Q", page1, 0x20, 0x1000)
    struct.pack_into("<Q", page1, 0x40, nested_tagged_ptr)
    page2 = bytearray(0x1000)
    struct.pack_into("<Q", page2, 0x08, 0x2345)

    # ldr x9, [x0]; ldr x10, [x1]; ldr x11, [x10]; add x0, x9, x11; ret
    insns = _pack_insns(
        0xF9400009,  # ldr x9, [x0]
        0xF940002A,  # ldr x10, [x1]
        0xF940014B,  # ldr x11, [x10]
        0x8B0B0120,  # add x0, x9, x11
        0xD65F03C0,  # ret
    )
    code_page = bytearray(0x1000)
    code_page[: len(insns)] = insns

    bdir = tmp_path / "android_tbi_bundle"
    EmuBundle.create(
        bdir,
        platform="android",
        regs={
            "pc": code_va,
            "sp": 0xB400000000000000 | sp_va,
            "x29": 0xB400000000000000 | sp_va,
            "x0": x0_tagged,
            "x1": x1_tagged,
        },
        raw_segments=[
            {"va": code_va, "data": bytes(code_page), "perms": "r-x", "label": "code"},
            {"va": page1_va, "data": bytes(page1), "perms": "rw-", "label": "heap1"},
            {"va": page2_va, "data": bytes(page2), "perms": "rw-", "label": "heap2"},
            {"va": sp_va - 0x1000, "data": b"\x00" * 0x4000, "perms": "rw-", "label": "stack"},
        ],
    )

    res = dispatch_vmp_tool(
        "vmp_emu_run",
        {"bundle": str(bdir), "symbol": hex(code_va), "use_native": False},
    )
    assert res["ok"] is True, res
    assert res["completed"] is True
    assert res["returnX0"] == 0x3345
    assert any(p.get("op") == "tbi-alias" for p in res.get("lazyPagesFetched", []))


def test_va_space_file_vs_runtime_guard_on_slid_macho(tmp_path: Path):
    """`va_space='auto'` warns on overlap-zone file VA; `va_space='file'` slides cleanly; `'runtime'` silences."""
    text_base = 0x100000000
    slide = 0x6000
    # File VA 0x100002000 returns 0x11 (NOT listed in LC_FUNCTION_STARTS)
    # File VA 0x100008000 returns 0x77 (LISTED in LC_FUNCTION_STARTS)
    # With image_base = 0x100006000 (slide = 0x6000):
    #   - runtime VA 0x100008000 == file VA 0x100002000 (returns 0x11)
    #   - runtime VA 0x10000E000 == file VA 0x100008000 (returns 0x77)
    fva_other = 0x100002000
    fva_target = 0x100008000
    macho_path = _build_minimal_slid_macho(
        tmp_path / "slid_guard.macho",
        text_base=text_base,
        text_size=0x10000,
        func_map={
            fva_other: _pack_insns(_enc_movz_x(0, 0x11), 0xD65F03C0),
            fva_target: _pack_insns(_enc_movz_x(0, 0x77), 0xD65F03C0),
        },
        function_starts=[fva_target],
    )
    bdir = tmp_path / "slid_bundle"
    EmuBundle.create(
        bdir,
        platform="ios",
        image_path=macho_path,
        image_base=text_base + slide,
        regs={"pc": fva_target + slide, "sp": 0x7001F0000},
    )

    # 1. va_space="auto" with ambiguous file VA 0x100008000 -> executes runtime 0x100008000 + emits vaSpaceWarning
    r_auto = dispatch_vmp_tool(
        "vmp_emu_run",
        {"bundle": str(bdir), "symbol": hex(fva_target), "va_space": "auto", "use_native": False},
    )
    assert r_auto["ok"] is True, r_auto
    assert r_auto["returnX0"] == 0x11
    assert "vaSpaceWarning" in r_auto
    assert hex(fva_target + slide) in r_auto["vaSpaceWarning"]
    assert "va_space='file'" in r_auto["vaSpaceWarning"]

    # 2. va_space="file" -> adds imageSlide -> executes 0x10000E000 -> returns 0x77, no warning
    r_file = dispatch_vmp_tool(
        "vmp_emu_run",
        {"bundle": str(bdir), "symbol": hex(fva_target), "va_space": "file", "use_native": False},
    )
    assert r_file["ok"] is True, r_file
    assert r_file["returnX0"] == 0x77
    assert "vaSpaceWarning" not in r_file

    # 3. va_space="runtime" -> exact VA 0x100008000 -> returns 0x11, no warning
    r_rt = dispatch_vmp_tool(
        "vmp_emu_run",
        {"bundle": str(bdir), "symbol": hex(fva_target), "va_space": "runtime", "use_native": False},
    )
    assert r_rt["ok"] is True, r_rt
    assert r_rt["returnX0"] == 0x11
    assert "vaSpaceWarning" not in r_rt

    # 4. va_space="auto" with below-min_guest_va file VA 0x100002000 -> auto-slides to 0x100008000, returns 0x11, no warning
    r_low = dispatch_vmp_tool(
        "vmp_emu_run",
        {"bundle": str(bdir), "symbol": hex(fva_other), "va_space": "auto", "use_native": False},
    )
    assert r_low["ok"] is True, r_low
    assert r_low["returnX0"] == 0x11
    assert "vaSpaceWarning" not in r_low


# ===========================================================================
# 5. vmp_analyze_trace(mode="decompile_native"): ldar/stlr + degraded flag
# ===========================================================================

@pytest.mark.skipif(not get_native_status().get("available"), reason="dh_vmp_native not built")
def test_decompile_native_ldar_stlr_and_honest_degraded_flag(tmp_path: Path):
    """Rust ARM64 decoder lifts Meituan's exact `0x88dffd35` (`ldar w21, [x9]`) + `stlr`/`ldaxr`/`ldarb`/`ldarh`
    bit-exactly, and `_format_decompile_response` emits `degraded: True` + `warning` when unverified.
    """
    # Stack-based atomic acquire/release sequence using exact Meituan `0x88dffd35` (`ldar w21, [x9]`):
    #   sub sp, sp, #16           (0xD10043FF)
    #   mov x9, sp                (0x910003E9)
    #   stlr w0, [x9]             (0x889FFD20)
    #   ldar w21, [x9]            (0x88DFFD35)  <-- exact Meituan instruction
    #   add w21, w21, w1          (0x0B0102B5)
    #   stlr w21, [x9]            (0x889FFD35)
    #   ldaxr w22, [x9]           (0x885FFD36)
    #   stlrb w22, [x9]           (0x089FFD36)
    #   ldarb w23, [x9]           (0x08DFFD37)
    #   stlrh w22, [x9]           (0x489FFD36)
    #   ldarh w24, [x9]           (0x48DFFD38)
    #   eor w0, w22, w23          (0x4A1702C0)
    #   add w0, w0, w24           (0x0B180000)
    #   add sp, sp, #16           (0x910043FF)
    #   ret                       (0xD65F03C0)
    code = _pack_insns(
        0xD10043FF,
        0x910003E9,
        0x889FFD20,
        0x88DFFD35,
        0x0B0102B5,
        0x889FFD35,
        0x885FFD36,
        0x089FFD36,
        0x08DFFD37,
        0x489FFD36,
        0x48DFFD38,
        0x4A1702C0,
        0x0B180000,
        0x910043FF,
        0xD65F03C0,
    )
    # Create an empty dummy tracedb dir (code_bytes_hex mode drives trace-free/fallback specialization)
    dummy_trace = tmp_path / "dummy_trace.jsonl"
    dummy_trace.write_text("", encoding="utf-8")

    res_ok = dispatch_vmp_tool(
        "vmp_analyze_trace",
        {
            "path": str(dummy_trace),
            "mode": "decompile_native",
            "entry_va": "0x1000",
            "code_bytes_hex": code.hex(),
            "param_count": 2,
            "verify_vectors": 10,
        },
    )
    assert res_ok["ok"] is True, res_ok
    assert res_ok["bitExactVerified"] is True, res_ok
    assert res_ok["vectorsPassed"] == 10
    assert res_ok["degraded"] is False
    assert "warning" not in res_ok

    # With verify_vectors=0 -> bitExactVerified is False -> degraded MUST be True with explicit warning!
    res_unverified = dispatch_vmp_tool(
        "vmp_analyze_trace",
        {
            "path": str(dummy_trace),
            "mode": "decompile_native",
            "entry_va": "0x1000",
            "code_bytes_hex": code.hex(),
            "param_count": 2,
            "verify_vectors": 0,
        },
    )
    assert res_unverified["ok"] is True, res_unverified
    assert res_unverified["bitExactVerified"] is False
    assert res_unverified["degraded"] is True
    assert "warning" in res_unverified and "DEGRADED DECOMPILATION" in res_unverified["warning"]


# ===========================================================================
# 6. vmp_emu_dispatch (x30_ret_table, lazy_live_fetch, crashDiagnostics) &
#    vmp_analyze_trace (compact cryptoAnalysisSkippedReason, traceFilteredSparse)
# ===========================================================================

def test_cff_deflatten_detects_x30_ret_table_dispatcher(tmp_path: Path):
    """Meituan-style `ldr w9, [x30, w8, uxtw #2]; add x30, x30, w9, uxtw; ret` classified as `x30_ret_table`."""
    code_va = 0x1000
    # Function at 0x1000:
    #   cmp w0, #1
    #   cset w8, ne
    #   bl 0x1018 (x30 return-table helper)
    #   .word 0x10  (delta0 -> 0x101C)
    #   .word 0x18  (delta1 -> 0x1024)
    # Shared x30 dispatcher at 0x1018:
    #   ldr w9, [x30, w8, uxtw #2]   (0xB8685BC9)
    #   add x30, x30, w9, uxtw       (0x8B2943DE)
    #   ret                          (0xD65F03C0)
    insns = _pack_insns(
        0x7100041F,              # 0x1000: cmp w0, #1
        0x1A9F07E8,              # 0x1004: cset w8, eq
        _enc_bl(0x1008, 0x1018), # 0x1008: bl 0x1018
        0x00000010,              # 0x100C: inline offset 0
        0x00000018,              # 0x1010: inline offset 1
        0xD503201F,              # 0x1014: nop
        0xB8685BC9,              # 0x1018: ldr w9, [x30, w8, uxtw #2]
        0x8B2943DE,              # 0x101C: add x30, x30, w9, uxtw
        0xD65F03C0,              # 0x1020: ret
    )
    elf_path = _build_minimal_arm64_elf(
        tmp_path / "meituan_x30_ret.so",
        code_bytes=insns,
        symbols=[("cff_x30_func", code_va, len(insns))],
        code_va=code_va,
    )

    # Test both via direct helper (shared x30 callee) and via MCP tool
    rep = dispatch_vmp_tool(
        "vmp_emu_dispatch",
        {"mode": "deflatten", "binary": str(elf_path), "symbol": "cff_x30_func"},
    )
    assert rep["ok"] is True, rep
    assert rep["cffDetected"] is True, rep
    assert rep["cffStyle"] == "x30_ret_table"
    assert len(rep.get("x30InlineCallsites", [])) >= 1

    # Also test direct inline x30 dispatcher inside the function itself
    inline_insns = _pack_insns(
        0xB8685BC9,  # ldr w9, [x30, w8, uxtw #2]
        0x8B2943DE,  # add x30, x30, w9, uxtw
        0xD65F03C0,  # ret
    )
    elf2 = _build_minimal_arm64_elf(
        tmp_path / "meituan_x30_inline.so",
        code_bytes=inline_insns,
        symbols=[("x30_inline", code_va, len(inline_insns))],
        code_va=code_va,
    )
    rep2 = deflatten_cff_function(elf2, "x30_inline")
    assert rep2["cffDetected"] is True
    assert rep2["cffStyle"] == "x30_ret_table"
    assert len(rep2.get("x30RetDispatchers", [])) >= 1


def test_vmp_emu_dispatch_lazy_live_fetch_and_crash_diagnostics(tmp_path: Path):
    """`vmp_emu_dispatch(mode='dispatch')` supports `lazy_live_fetch` and returns structured `crashDiagnostics`."""
    code_va = 0x270000000
    sp_va = 0x7FC0005000
    remote_data_va = 0x270009000
    handler_va = code_va + 0x40

    # Entry at code_va:
    #   x9 = remote_data_va; ldr x10, [x9]; br x10
    # Handler at code_va + 0x40:
    #   mov x0, #0x42; ret
    entry_words = [
        *_enc_load_u64(9, remote_data_va),
        0xF940012A,  # ldr x10, [x9]
        0xD61F0140,  # br x10   <-- dispatch_pc!
    ]
    dispatch_pc = code_va + (len(entry_words) - 1) * 4
    handler_words = [_enc_movz_x(0, 0x42), 0xD65F03C0]

    code_page = bytearray(0x1000)
    entry_bytes = _pack_insns(*entry_words)
    code_page[: len(entry_bytes)] = entry_bytes
    code_page[0x40 : 0x40 + 8] = _pack_insns(*handler_words)

    remote_page = struct.pack("<Q", handler_va).ljust(0x1000, b"\x00")

    bdir = tmp_path / "dispatch_lazy_bundle"
    EmuBundle.create(
        bdir,
        platform="ios",
        regs={"pc": code_va, "sp": sp_va, "x29": sp_va},
        raw_segments=[
            {"va": code_va, "data": bytes(code_page), "perms": "r-x", "label": "code"},
            {"va": sp_va - 0x1000, "data": b"\x00" * 0x4000, "perms": "rw-", "label": "stack"},
        ],
    )

    # 1. Without lazy_live_fetch -> returns ok=False with structured crashDiagnostics!
    r_fail = dispatch_vmp_tool(
        "vmp_emu_dispatch",
        {
            "mode": "dispatch",
            "bundle": str(bdir),
            "symbol": hex(code_va),
            "dispatch_pc": hex(dispatch_pc),
        },
    )
    assert r_fail["ok"] is False, r_fail
    assert "crashDiagnostics" in r_fail
    cd = r_fail["crashDiagnostics"]
    assert cd["faultAddr"] == hex(remote_data_va)
    assert cd["faultAccess"] == "read"
    assert "ldr" in cd.get("crashInsn", "")

    # 2. With lazy_live_fetch=True + bridge -> succeeds and records lazyPagesFetched + handler hit!
    bridge = LiveBridge(read_mem=lambda va, sz, _c=None: remote_page if va == remote_data_va else None)
    r_ok = dispatch_vmp_tool(
        "vmp_emu_dispatch",
        {
            "mode": "dispatch",
            "bundle": str(bdir),
            "symbol": hex(code_va),
            "dispatch_pc": hex(dispatch_pc),
            "lazy_live_fetch": True,
        },
        bridge=bridge,
    )
    assert r_ok["ok"] is True, r_ok
    assert r_ok["totalDispatchHits"] == 1
    assert r_ok["returnX0"] == 0x42
    assert any(p["page"] == hex(remote_data_va) for p in r_ok.get("lazyPagesFetched", []))


def test_vmp_analyze_trace_compact_crypto_note_and_sparse_filter_flag(tmp_path: Path):
    """Compact traces emit `cryptoAnalysisSkippedReason`; sparse `only_at_pcs` traces emit `traceFilteredSparse`."""
    # 1. Compact trace (PC-only rows, sequential normal execution)
    compact_rows = [{"seq": i, "addr": hex(0x10000 + (i % 8) * 4)} for i in range(40)]
    rep_compact = analyze_vmp_rows(compact_rows)
    assert "cryptoAnalysisSkippedReason" in rep_compact
    assert "compact trace" in rep_compact["cryptoAnalysisSkippedReason"]
    assert rep_compact.get("traceFilteredSparse", False) is False

    # 2. Sparse/filtered trace (`only_at_pcs` — repeated hits at 2 non-adjacent PCs with seq jumps)
    sparse_rows = [
        {"seq": i * 25, "pc": "0x104000" if (i % 2 == 0) else "0x108000"}
        for i in range(60)
    ]
    sparse_path = tmp_path / "sparse_only_at_pcs.jsonl"
    sparse_path.write_text("\n".join(json.dumps(r) for r in sparse_rows) + "\n", encoding="utf-8")

    rep_sparse = dispatch_vmp_tool("vmp_analyze_trace", {"path": str(sparse_path), "mode": "vmp"})
    assert rep_sparse["ok"] is True, rep_sparse
    assert rep_sparse.get("traceFilteredSparse") is True
    assert "traceFilteredSparseNote" in rep_sparse
    assert "cryptoAnalysisSkippedReason" in rep_sparse
    # Must NOT hallucinate a bogus compact-jump dispatcher on sparse filtered traces!
    assert not any(d.get("kind") == "compact-jump" for d in rep_sparse.get("likelyVmpDispatchers", []))


def test_schema_exposes_wave7_polish_parameters():
    tools = {t["name"]: t for t in vmp_tool_definitions(platform="ios")}
    snap_props = tools["vmp_snapshot_for_emu"]["inputSchema"]["properties"]
    assert {"hit_buffers", "stack_hex", "stack_addr"} <= set(snap_props)
    emu_props = tools["vmp_emu_run"]["inputSchema"]["properties"]
    assert "va_space" in emu_props
    disp_props = tools["vmp_emu_dispatch"]["inputSchema"]["properties"]
    assert {"lazy_live_fetch", "max_lazy_pages"} <= set(disp_props)
