"""Comprehensive regression tests for Wave-4 fixes (2027-01-02) covering all 12 P0/P1 defects.

1. Live-memory iOS 16+ Mach-O import recovery (`LC_DYSYMTAB` + `LC_SYMTAB` including `N_UNDF` +
   `__stubs`/`__auth_stubs`/`__got`/`__la_symbol_ptr`), `_resolve_plt_stub_target` for `__stubs`
   and arm64e `__auth_stubs`, and live-overwritten chained fixup detection avoiding `img.relatives`
   / `__mod_init_func` corruption.
2. Live-pulled iOS Mach-O `__cfstring` indexing with ARM64e 40-bit PAC stripping and uniform
   page-aligned (`0x1000`) ASLR slide auto-inference (both UTF-8 `__cstring` and UTF-16 `__ustring`).
3. iOS `MH_EXECUTE` live snapshot ASLR slide preserved in `Arm64EmuWorkbench.load_image()`,
   `load_snapshot_bundle()`, `_apply_file_va_slide()`, and `native_bridge.build_native_session_from_image()`.
4. Rust `native_bridge` 8-page TLS mapping `[_TLS_BASE - _PAGE, _TLS_BASE + 7*_PAGE)` (no double-map
   `UC_ERR_MAP` overlap), full 8-page TLS checkpoint capture/restore, and dynamic `dlsym` stub hook range.
5. Darwin `svc #0x80` 32-bit negative Mach traps (`w16 = 0xFFFFFFE4` -> `-28 task_self_trap`) and
   signed `lookup_arm64_syscall_name` with dedicated Mach trap table (never `abs(nr)` mislabeling).
6. Android `LiveBridge` JNI RPC return coercion (`"false"` -> 0, `"true"` -> 1, `"null"` -> NULL 0,
   `byte[]` via `{"type": "bytes", "hex": ...}` / `resultHex` / raw `bytes`) and signed/bool primitive
   argument forwarding from raw 64-bit GPRs.
7. ARM64e 40-bit PAC pointer handling (`strip_arm64_pac(va_bits=40)`, `dispatch_once` PAC-signed
   `invoke_fn`, `ObjcRuntime` PAC-signed `recv`/`sel`/`CFConstantString.data_ptr`, and `_on_mem_unmapped`
   `UC_MEM_FETCH_UNMAPPED` PC rewrite + clean continuation).
8. Mach-O `S_ZEROFILL` / `S_GB_ZEROFILL` / `S_THREAD_LOCAL_ZEROFILL` (`__bss`/`__common`) at `fileoff=0`
   skipped from file-backed `img.sections`, `va_to_off`, and `vmp_disasm(mode="strings")`.
9. Truncated ELF (`PT_LOAD`, `iter_sections`, `sec.data`, `decode_android_rela_aps2`) and Mach-O
   (header bounds, fat binary lacking arm64 slice, truncated `LC_DYLD_INFO` ULEB/SLEB) guards.
10. `BinaryIndexCache` invalidates on `_coreVersion` mismatch and never caches `partialImage=True`.
11. `mcp_tools.py` & `emu_workbench.py` / `native_bridge.py` hygiene: `vmp_analyze_trace` missing `path`
    validation before `profile`/`export_tracedb`/`merge_tracedb`, session reuse applying `objc_mocks`/
    `vfs_mounts`/`patch_hex`, per-run sliced & capped `syscalls`/`jniCalls`/`objcCalls`/`lazyPagesFetched`,
    optional `binary` in `vmp_emu_dispatch`, and `vmp_disasm(mode="strings")` cap aligned to 500.
12. `trace_io.py` (`normalize_trace_row`): split `x0_x15` + `x16_x30` concatenation to 31-element `regs`
    and optional preservation of `q0_q31` / `simd`, `nzcv`, and `flags` without polluting absent rows.
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

import pytest

import decrypthub_vmp_core
from decrypthub_vmp_core.binary_loader import (
    decode_arm64_stub_got_va,
    index_macho_cfstrings,
    load_binary,
    lookup_arm64_syscall_name,
    strip_arm64_pac,
)
from decrypthub_vmp_core.binary_vmp import (
    BinaryIndexCache,
    _resolve_plt_stub_target,
    analyze_binary_vmp,
    inspect_binary_vmp,
)
from decrypthub_vmp_core.emu_bundle import EmuBundle
from decrypthub_vmp_core.emu_stubs import _PAGE, _SENTINEL, _TLS_BASE
from decrypthub_vmp_core.emu_workbench import Arm64EmuWorkbench, SessionManager
from decrypthub_vmp_core.mcp_tools import LiveBridge, dispatch_vmp_tool, vmp_tool_definitions
from decrypthub_vmp_core.native_bridge import (
    build_native_session_from_image,
    build_native_session_from_workbench,
    get_native_status,
    run_native_l0_from_workbench,
)
from decrypthub_vmp_core.trace_io import normalize_trace_row

_HAS_NATIVE = bool(get_native_status().get("available", False))


def _encode_adrp(rd: int, pc: int, target_va: int) -> int:
    delta_pages = ((target_va & ~0xFFF) - (pc & ~0xFFF)) >> 12
    imm = delta_pages & 0x1FFFFF
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def _encode_add_imm12(rd: int, rn: int, imm12: int) -> int:
    return 0x91000000 | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def _encode_ldr_uimm64(rt: int, rn: int, byte_off: int) -> int:
    assert byte_off % 8 == 0
    return 0xF9400000 | (((byte_off // 8) & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def _mov_imm64(reg: int, val: int) -> list[int]:
    out: list[int] = []
    v = val & 0xFFFFFFFFFFFFFFFF
    out.append(0xD2800000 | (((v >> 0) & 0xFFFF) << 5) | reg)
    for shift_i in (1, 2, 3):
        part = (v >> (shift_i * 16)) & 0xFFFF
        if part:
            out.append(0xF2800000 | (shift_i << 21) | (part << 5) | reg)
    return out


def _make_minimal_arm64_elf(path: Path, code_bytes: bytes, data_bytes: bytes = b"\x00" * 64) -> Path:
    page = 0x1000
    text_va = 0x1000
    data_va = 0x2000
    ehdr_size = 64
    phdr_size = 56
    buf = bytearray(page * 3)
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,
        183,
        1,
        text_va,
        ehdr_size,
        0,
        0,
        ehdr_size,
        phdr_size,
        2,
        64,
        0,
        0,
    )
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        ehdr_size,
        1,
        5,
        page,
        text_va,
        text_va,
        len(code_bytes),
        max(len(code_bytes), 0x100),
        page,
    )
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        ehdr_size + phdr_size,
        1,
        6,
        page * 2,
        data_va,
        data_va,
        len(data_bytes),
        max(len(data_bytes), 0x100),
        page,
    )
    buf[page : page + len(code_bytes)] = code_bytes
    buf[page * 2 : page * 2 + len(data_bytes)] = data_bytes
    path.write_bytes(bytes(buf))
    return path


# ---------------------------------------------------------------------------
# Fix 1: Live-memory iOS 16+ Mach-O indirect symtab / stub recovery &
#        live-overwritten chained fixups guard
# ---------------------------------------------------------------------------


def test_fix1_live_macho_indirect_symtab_stubs_and_corrupted_chained_fixups(tmp_path: Path) -> None:
    """Live-dumped iOS 16+ Mach-O with dyld-overwritten chained fixups recovers imports via
    LC_DYSYMTAB + LC_SYMTAB (including N_UNDF) + __got / __stubs / __auth_stubs without
    polluting img.relatives or __mod_init_func.
    """
    text_base = 0x100000000
    data_const_va = text_base + 0x4000
    linkedit_va = text_base + 0x8000

    # Layout:
    #   __TEXT       [0x100000000, +0x4000) fileoff 0x0000
    #     __text       va=0x100001000 sz=0x100  off=0x1000
    #     __stubs      va=0x100002000 sz=12     off=0x2000  (S_SYMBOL_STUBS=0x8, res1=0, res2=12)
    #     __auth_stubs va=0x100002100 sz=16     off=0x2100  (S_SYMBOL_STUBS=0x8, res1=1, res2=16)
    #   __DATA_CONST [0x100004000, +0x4000) fileoff 0x4000
    #     __got           va=0x100004000 sz=16  off=0x4000  (S_NON_LAZY_SYMBOL_POINTERS=0x6, res1=2)
    #     __auth_got      va=0x100004020 sz=8   off=0x4020  (S_NON_LAZY_SYMBOL_POINTERS=0x6, res1=4)
    #     __la_symbol_ptr va=0x100004040 sz=8   off=0x4040  (S_LAZY_SYMBOL_POINTERS=0x7, res1=5)
    #     __mod_init_func va=0x100004100 sz=8   off=0x4100  (S_MOD_INIT_FUNC_POINTERS=0x9)
    #   __LINKEDIT   [0x100008000, +0x4000) fileoff 0x8000
    #     LC_SYMTAB (symoff=0x8000, stroff=0x8200)
    #     LC_DYSYMTAB (indirectsymoff=0x8400)
    #     LC_DYLD_CHAINED_FIXUPS (dataoff=0x8800)

    got_stub_va = data_const_va + 0x0080  # target of __stubs[0]
    auth_got_stub_va = data_const_va + 0x0088  # target of __auth_stubs[0]

    sec_text = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text".ljust(16, b"\x00"),
        b"__TEXT".ljust(16, b"\x00"),
        text_base + 0x1000,
        0x100,
        0x1000,
        2,
        0,
        0,
        0x80000400,
        0,
        0,
        0,
    )
    sec_stubs = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__stubs".ljust(16, b"\x00"),
        b"__TEXT".ljust(16, b"\x00"),
        text_base + 0x2000,
        12,
        0x2000,
        2,
        0,
        0,
        0x80000408,  # S_SYMBOL_STUBS (0x8)
        0,           # reserved1 = indirect sym index 0
        12,          # reserved2 = 12-byte arm64 stub
        0,
    )
    sec_auth_stubs = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__auth_stubs".ljust(16, b"\x00"),
        b"__TEXT".ljust(16, b"\x00"),
        text_base + 0x2100,
        16,
        0x2100,
        2,
        0,
        0,
        0x80000408,  # S_SYMBOL_STUBS (0x8)
        1,           # reserved1 = indirect sym index 1
        16,          # reserved2 = 16-byte arm64e stub
        0,
    )
    lc_text = (
        struct.pack(
            "<II16sQQQQIIII",
            0x19,
            72 + 80 * 3,
            b"__TEXT".ljust(16, b"\x00"),
            text_base,
            0x4000,
            0,
            0x4000,
            5,
            5,
            3,
            0,
        )
        + sec_text
        + sec_stubs
        + sec_auth_stubs
    )

    sec_got = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__got".ljust(16, b"\x00"),
        b"__DATA_CONST".ljust(16, b"\x00"),
        data_const_va,
        16,
        0x4000,
        3,
        0,
        0,
        0x6,  # S_NON_LAZY_SYMBOL_POINTERS
        2,    # reserved1 = indirect sym index 2
        0,
        0,
    )
    sec_auth_got = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__auth_got".ljust(16, b"\x00"),
        b"__DATA_CONST".ljust(16, b"\x00"),
        data_const_va + 0x20,
        8,
        0x4020,
        3,
        0,
        0,
        0x6,  # S_NON_LAZY_SYMBOL_POINTERS
        4,
        0,
        0,
    )
    sec_la = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__la_symbol_ptr".ljust(16, b"\x00"),
        b"__DATA_CONST".ljust(16, b"\x00"),
        data_const_va + 0x40,
        8,
        0x4040,
        3,
        0,
        0,
        0x7,  # S_LAZY_SYMBOL_POINTERS
        5,
        0,
        0,
    )
    sec_mod_init = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__mod_init_func".ljust(16, b"\x00"),
        b"__DATA_CONST".ljust(16, b"\x00"),
        data_const_va + 0x100,
        8,
        0x4100,
        3,
        0,
        0,
        0x9,  # S_MOD_INIT_FUNC_POINTERS
        0,
        0,
        0,
    )
    lc_dc = (
        struct.pack(
            "<II16sQQQQIIII",
            0x19,
            72 + 80 * 4,
            b"__DATA_CONST".ljust(16, b"\x00"),
            data_const_va,
            0x4000,
            0x4000,
            0x4000,
            3,
            3,
            4,
            0,
        )
        + sec_got
        + sec_auth_got
        + sec_la
        + sec_mod_init
    )
    lc_le = struct.pack(
        "<II16sQQQQIIII",
        0x19,
        72,
        b"__LINKEDIT".ljust(16, b"\x00"),
        linkedit_va,
        0x4000,
        0x8000,
        0x4000,
        1,
        1,
        0,
        0,
    )

    # Build LC_SYMTAB with 1 defined symbol (idx 0) and 6 N_UNDF symbols (idx 1..6)
    sym_names = [
        "_my_defined_fn",
        "_objc_msgSend",
        "_CCCrypt",
        "_malloc",
        "___stack_chk_guard",
        "_free",
        "_memcpy",
    ]
    strtab = bytearray(b"\x00")
    name_offs: list[int] = []
    for nm in sym_names:
        name_offs.append(len(strtab))
        strtab.extend(nm.encode("ascii") + b"\x00")

    symtab_bytes = bytearray()
    # Index 0: N_SECT (0x0E | N_EXT=0x01 = 0x0F), defined at text_base + 0x1000
    symtab_bytes.extend(struct.pack("<IBBHQ", name_offs[0], 0x0F, 1, 0, text_base + 0x1000))
    # Indices 1..6: N_UNDF | N_EXT (0x01), n_value=0
    for idx in range(1, len(sym_names)):
        symtab_bytes.extend(struct.pack("<IBBHQ", name_offs[idx], 0x01, 0, 0, 0))

    lc_symtab = struct.pack("<IIIIII", 0x2, 24, 0x8000, len(sym_names), 0x8200, len(strtab))
    # LC_DYSYMTAB: 80 bytes; indirectsymoff at +56, nindirectsyms at +60
    indirect_syms = [1, 2, 3, 4, 5, 6]
    lc_dysymtab = struct.pack(
        "<20I",
        0xB, 80,
        0, 0, 0, 1, 1, 6,
        0, 0, 0, 0, 0, 0,
        0x8400, len(indirect_syms),
        0, 0, 0, 0,
    )

    # Build LC_DYLD_CHAINED_FIXUPS claiming 2 imports on page 0 of __DATA_CONST (segment idx 1),
    # while __DATA_CONST bytes have ALREADY been overwritten in live memory by dyld with slid
    # shared-cache / live runtime pointers (no bind bit set, so valid_binds == 0 and rebase
    # target = text_base + slid_va falls far outside the binary!).
    cf_syms = b"\x00_malloc\x00_free\x00"
    starts_in_seg = struct.pack("<IHHQIH", 24, 0x4000, 6, 0x4000, 0, 1) + struct.pack("<H", 0)
    starts_in_img = struct.pack("<IIII", 3, 0, 16, 0) + starts_in_seg
    cf_hdr = struct.pack("<7I", 0, 0x20, 0x60, 0x80, 2, 1, 0)
    cf_imps = struct.pack("<II", (1 << 9) | 1, (cf_syms.index(b"_free") << 9) | 1)
    cf_blob = bytearray(0x100)
    cf_blob[0 : len(cf_hdr)] = cf_hdr
    cf_blob[0x20 : 0x20 + len(starts_in_img)] = starts_in_img
    cf_blob[0x60 : 0x60 + len(cf_imps)] = cf_imps
    cf_blob[0x80 : 0x80 + len(cf_syms)] = cf_syms
    lc_fixups = struct.pack("<IIII", 0x80000034, 16, 0x8800, len(cf_blob))

    cmds = lc_text + lc_dc + lc_le + lc_symtab + lc_dysymtab + lc_fixups
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 6, len(cmds), 0x200085, 0)

    blob = bytearray(0xC000)
    blob[0 : len(hdr)] = hdr
    blob[len(hdr) : len(hdr) + len(cmds)] = cmds

    # __stubs[0] at 0x100002000: ADRP x16, #got_page; LDR x16, [x16, #0x80]; BR x16
    stub0_va = text_base + 0x2000
    blob[0x2000:0x200C] = struct.pack(
        "<III",
        _encode_adrp(16, stub0_va, got_stub_va),
        _encode_ldr_uimm64(16, 16, got_stub_va & 0xFFF),
        0xD61F0200,
    )
    # __auth_stubs[0] at 0x100002100: ADRP x17, #got_page; ADD x17, x17, #0x88; LDR x16, [x17]; BRAA x16, x17
    stub1_va = text_base + 0x2100
    blob[0x2100:0x2110] = struct.pack(
        "<IIII",
        _encode_adrp(17, stub1_va, auth_got_stub_va),
        _encode_add_imm12(17, 17, auth_got_stub_va & 0xFFF),
        _encode_ldr_uimm64(16, 17, 0),
        0xD71F0A11,
    )

    # Live-overwritten pointers in __DATA_CONST (simulating dyld-applied runtime pointers)
    blob[0x4000:0x4010] = struct.pack("<QQ", 0x00000001_9A110000, 0x00000001_9A120000)
    # __mod_init_func holds a clean runtime constructor pointer
    blob[0x4100:0x4108] = struct.pack("<Q", text_base + 0x1000)

    # __LINKEDIT tables
    blob[0x8000 : 0x8000 + len(symtab_bytes)] = symtab_bytes
    blob[0x8200 : 0x8200 + len(strtab)] = strtab
    blob[0x8400 : 0x8400 + len(indirect_syms) * 4] = struct.pack(f"<{len(indirect_syms)}I", *indirect_syms)
    blob[0x8800 : 0x8800 + len(cf_blob)] = cf_blob

    p = tmp_path / "live_ios16.macho"
    p.write_bytes(bytes(blob))

    img = load_binary(p, use_cache=False)
    # Corrupted live-overwritten chained fixups MUST NOT pollute img.relatives
    assert img.relatives == {}
    # __mod_init_func preserved cleanly
    assert img.init_array == [text_base + 0x1000]
    # All 6 imports recovered from __stubs, __auth_stubs, __got, __auth_got, __la_symbol_ptr!
    assert img.imports[got_stub_va] == "_objc_msgSend"
    assert img.imports[auth_got_stub_va] == "_CCCrypt"
    assert img.imports[data_const_va] == "_malloc"
    assert img.imports[data_const_va + 8] == "___stack_chk_guard"
    assert img.imports[data_const_va + 0x20] == "_free"
    assert img.imports[data_const_va + 0x40] == "_memcpy"

    # _resolve_plt_stub_target must recognize BOTH iOS __stubs AND arm64e __auth_stubs
    assert decode_arm64_stub_got_va(bytes(blob[0x2000:0x200C]), stub0_va) == got_stub_va
    assert decode_arm64_stub_got_va(bytes(blob[0x2100:0x2110]), stub1_va) == auth_got_stub_va
    assert _resolve_plt_stub_target(img, stub0_va) == "_objc_msgSend"
    assert _resolve_plt_stub_target(img, stub1_va) == "_CCCrypt"


# ---------------------------------------------------------------------------
# Fix 2: Live-pulled iOS Mach-O __cfstring ASLR slide + ARM64e PAC recovery
# ---------------------------------------------------------------------------


def test_fix2_live_macho_cfstrings_aslr_slide_and_pac(tmp_path: Path) -> None:
    """Live-dumped iOS Mach-O with ASLR slide + ARM64e PAC tags on __cfstring data_ptr recovers all strings."""
    text_base = 0x100000000
    live_slide = 0x04A2C000  # realistic page-aligned iOS ASLR slide
    pac_tag_a = 0x8C2A_5300_0000_0000  # non-zero bits in 63..40 (40-bit VA PAC!)
    pac_tag_b = 0xD14B_1200_0000_0000

    sec_text = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"),
        text_base + 0x1000, 0x100, 0x1000, 2, 0, 0, 0x80000400, 0, 0, 0,
    )
    sec_cstr = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__cstring".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"),
        text_base + 0x2000, 0x200, 0x2000, 0, 0, 0, 0x2, 0, 0, 0,
    )
    sec_ustr = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__ustring".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"),
        text_base + 0x2400, 0x100, 0x2400, 1, 0, 0, 0, 0, 0, 0,
    )
    sec_cfstr = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__cfstring".ljust(16, b"\x00"), b"__DATA".ljust(16, b"\x00"),
        text_base + 0x3000, 32 * 3, 0x3000, 3, 0, 0, 0, 0, 0, 0,
    )
    lc_text = (
        struct.pack("<II16sQQQQIIII", 0x19, 72 + 80 * 3, b"__TEXT".ljust(16, b"\x00"), text_base, 0x3000, 0, 0x3000, 5, 5, 3, 0)
        + sec_text + sec_cstr + sec_ustr
    )
    lc_data = (
        struct.pack("<II16sQQQQIIII", 0x19, 72 + 80, b"__DATA".ljust(16, b"\x00"), text_base + 0x3000, 0x1000, 0x3000, 0x1000, 3, 3, 1, 0)
        + sec_cfstr
    )
    cmds = lc_text + lc_data
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 2, len(cmds), 0x200085, 0)

    blob = bytearray(0x4000)
    blob[:len(hdr)] = hdr
    blob[len(hdr):len(hdr) + len(cmds)] = cmds
    blob[0x1000:0x1004] = struct.pack("<I", 0xD65F03C0)

    s1 = b"https://api.example.com/v2/sign\x00"
    s2 = b"X-Device-Token\x00"
    u3 = "密钥签名OK".encode("utf-16-le") + b"\x00\x00"
    blob[0x2010 : 0x2010 + len(s1)] = s1
    blob[0x2080 : 0x2080 + len(s2)] = s2
    blob[0x2420 : 0x2420 + len(u3)] = u3

    # Write slid + PAC-signed data pointers into __cfstring
    ptr1 = pac_tag_a | (text_base + 0x2010 + live_slide)
    ptr2 = (text_base + 0x2080 + live_slide)  # unsigned slid pointer
    ptr3 = pac_tag_b | (text_base + 0x2420 + live_slide)
    blob[0x3000:0x3020] = struct.pack("<QQQQ", 0, 0x7C8, ptr1, len(s1) - 1)
    blob[0x3020:0x3040] = struct.pack("<QQQQ", 0, 0x7C8, ptr2, len(s2) - 1)
    blob[0x3040:0x3060] = struct.pack("<QQQQ", 0, 0x7D0, ptr3, 6)

    p = tmp_path / "live_cfstrings.macho"
    p.write_bytes(bytes(blob))

    img = load_binary(p, use_cache=False)
    cfs = index_macho_cfstrings(img)
    assert len(cfs) == 3
    assert [c["text"] for c in cfs] == [
        "https://api.example.com/v2/sign",
        "X-Device-Token",
        "密钥签名OK",
    ]
    assert cfs[0]["strVa"] == hex(text_base + 0x2010)
    assert cfs[2]["strVa"] == hex(text_base + 0x2420)

    # Regression (iOS 15.6 live LC_DYLD_INFO_ONLY): img.relatives[va+16] ALSO carries runtime slide
    img.relatives[text_base + 0x3000 + 16] = ptr1
    img.relatives[text_base + 0x3020 + 16] = ptr2
    img.relatives[text_base + 0x3040 + 16] = ptr3
    cfs_rel = index_macho_cfstrings(img)
    assert len(cfs_rel) == 3
    assert [c["text"] for c in cfs_rel] == [
        "https://api.example.com/v2/sign",
        "X-Device-Token",
        "密钥签名OK",
    ]


# ---------------------------------------------------------------------------
# Fix 3: iOS MH_EXECUTE live snapshot ASLR slide preserved
# ---------------------------------------------------------------------------


def test_fix3_macho_mh_execute_aslr_slide_workbench_and_native(tmp_path: Path) -> None:
    """Loading an MH_EXECUTE binary with runtime image_base > 0x100000000 applies ASLR slide."""
    text_base = 0x100000000
    runtime_base = 0x104ABC000
    expected_slide = runtime_base - text_base

    sec_text = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"),
        text_base + 0x1000, 0x100, 0x1000, 2, 0, 0, 0x80000400, 0, 0, 0,
    )
    lc_pz = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__PAGEZERO".ljust(16, b"\x00"), 0, text_base, 0, 0, 0, 0, 0, 0)
    lc_txt = (
        struct.pack("<II16sQQQQIIII", 0x19, 72 + 80, b"__TEXT".ljust(16, b"\x00"), text_base, 0x2000, 0, 0x2000, 5, 5, 1, 0)
        + sec_text
    )
    cmds = lc_pz + lc_txt
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 2, len(cmds), 0x200085, 0)
    blob = bytearray(0x2000)
    blob[:len(hdr)] = hdr
    blob[len(hdr):len(hdr) + len(cmds)] = cmds
    # add x0, x0, #7; ret
    blob[0x1000:0x1008] = struct.pack("<II", 0x91001C00, 0xD65F03C0)

    macho_p = tmp_path / "ios_app_exec"
    macho_p.write_bytes(bytes(blob))

    # 1. Direct workbench with live image_base
    wb = Arm64EmuWorkbench(macho_p, image_base=runtime_base)
    assert wb.image_slide == expected_slide
    # Both file VA (0x100001000) and runtime VA (0x104ABD000) resolve to runtime VA
    assert wb.resolve_symbol(text_base + 0x1000) == runtime_base + 0x1000
    assert wb.resolve_symbol(runtime_base + 0x1000) == runtime_base + 0x1000
    res = wb.run_call(runtime_base + 0x1000, [35], scan_aes_schedules=False)
    assert res["completed"] is True and res["returnX0"] == 42

    # 2. Via EmuBundle live snapshot with bundle.image_base == runtime_base
    bdir = tmp_path / "ios_live.bundle"
    EmuBundle.create(
        bdir,
        platform="ios",
        image_path=str(macho_p),
        image_base=runtime_base,
        regs={"pc": runtime_base + 0x1000, "x0": 100},
        raw_segments=[],
    )
    wb2 = Arm64EmuWorkbench(None)
    wb2.load_snapshot_bundle(bdir)
    assert wb2.image_slide == expected_slide
    res2 = wb2.run_call(runtime_base + 0x1000, None, scan_aes_schedules=False)
    assert res2["completed"] is True and res2["returnX0"] == 107

    # 3. Rust native_bridge.build_native_session_from_image honors the same ASLR slide
    if _HAS_NATIVE:
        sess, entry_va, sent, _sp, slide = build_native_session_from_image(
            macho_p,
            text_base + 0x1000,
            [50],
            image_base=runtime_base,
        )
        try:
            assert slide == expected_slide
            assert entry_va == runtime_base + 0x1000
            r0 = sess.run_l0(entry_va, sent, max_insns=1000)
            assert r0["ok"] is True and r0["returnX0"] == 57
        finally:
            sess.close()


# ---------------------------------------------------------------------------
# Fix 4: Rust native_bridge 8-page TLS mapping (no UC_ERR_MAP overlap),
#        8-page TLS checkpoints, and dynamic dlsym stub hooks
# ---------------------------------------------------------------------------


def test_fix4_tls_8page_checkpoints_and_native_no_double_map_and_dlsym(tmp_path: Path) -> None:
    """Verify full 8-page TLS snapshot/restore in checkpoints, zero UC_ERR_MAP double-map in
    build_native_session_from_workbench, and dynamic dlsym stub execution inside Rust native L0.
    """
    # 1. Checkpoint preserves negative TLS slot (_TLS_BASE - 8) AND high TLS page (_TLS_BASE + 5*4096)
    wb_ckpt = Arm64EmuWorkbench(None)
    neg_tls_va = _TLS_BASE - 8
    high_tls_va = _TLS_BASE + _PAGE * 5 + 0x40
    wb_ckpt.uc.mem_write(neg_tls_va, struct.pack("<Q", 0xCAFE_0001_0002_0003))
    wb_ckpt.uc.mem_write(high_tls_va, struct.pack("<Q", 0xBEEF_4455_6677_8899))
    ckpt = wb_ckpt.capture_live_checkpoint()
    assert (_TLS_BASE - _PAGE) in ckpt["dirty_pages"]
    assert (_TLS_BASE + _PAGE * 5) in ckpt["dirty_pages"]

    # Overwrite both slots after checkpoint, then restore
    wb_ckpt.uc.mem_write(neg_tls_va, struct.pack("<Q", 0))
    wb_ckpt.uc.mem_write(high_tls_va, struct.pack("<Q", 0))
    wb_ckpt.restore_checkpoint(ckpt)
    assert struct.unpack("<Q", bytes(wb_ckpt.uc.mem_read(neg_tls_va, 8)))[0] == 0xCAFE_0001_0002_0003
    assert struct.unpack("<Q", bytes(wb_ckpt.uc.mem_read(high_tls_va, 8)))[0] == 0xBEEF_4455_6677_8899

    # 2. Rust native_bridge: no UC_ERR_MAP double-mapping of _TLS_BASE - _PAGE,
    #    guest reads [TPIDR_EL0, #-8] AND invokes a dynamically allocated dlsym() stub!
    if not _HAS_NATIVE:
        pytest.skip("dh_vmp_native not available")

    # Build a tiny ELF function:
    #   stp x29, x30, [sp, #-32]!
    #   mrs x9, tpidr_el0          ; 0xD53BD049
    #   ldr x19, [x9, #-8]         ; 0xF85F8133  (reads negative TLS page!)
    #   mov x0, #0                 ; RTLD_DEFAULT
    #   mov x1, x0_in (passed in x0 -> saved first in x20)
    #   blr x1_dlsym               ; calls dlsym(NULL, "my_dyn_fn") -> allocates NEW stub past pre-run _stub_cursor!
    #   blr x0                     ; calls the newly allocated dlsym stub (registered via external stub)
    #   add x0, x0, x19            ; return stub_ret + negative_tls_val
    #   ldp x29, x30, [sp], #32
    #   ret
    insns = [
        0xA9BE7BFD,  # stp x29, x30, [sp, #-32]!
        0xA90153F3,  # stp x19, x20, [sp, #16]
        0xAA0003F4,  # mov x20, x0  (sym_name cstr ptr)
        0xAA0103EA,  # mov x10, x1  (dlsym stub addr)
        0xD53BD049,  # mrs x9, tpidr_el0
        0xF85F8133,  # ldur x19, [x9, #-8]
        0xD2800000,  # mov x0, #0
        0xAA1403E1,  # mov x1, x20
        0xD63F0140,  # blr x10      (dlsym(0, "my_dyn_fn"))
        0xD63F0000,  # blr x0       (call dynamic dlsym stub -> should fire _on_native_stub!)
        0x8B130000,  # add x0, x0, x19
        0xA94153F3,  # ldp x19, x20, [sp, #16]
        0xA8C27BFD,  # ldp x29, x30, [sp], #32
        0xD65F03C0,  # ret
    ]
    elf_p = _make_minimal_arm64_elf(tmp_path / "tls_dlsym.so", struct.pack(f"<{len(insns)}I", *insns))
    wb = Arm64EmuWorkbench(elf_p)
    # Register a brand-new external stub ONLY when dlsym resolves it via custom stub_by_name?
    # Wait: register_external_stub allocates right away; to test dynamic allocation past initial
    # _stub_cursor, call dlsym("completely_new_unknown_sym_wave4") and check stub_calls records it!
    wb.uc.mem_write(_TLS_BASE - 8, struct.pack("<Q", 0x100))
    sym_cstr = wb.alloc_cstr("completely_new_unknown_sym_wave4")
    dlsym_addr = wb._stub_by_name["dlsym"]
    pre_cursor = wb._stub_cursor

    # Verify build_native_session_from_workbench itself succeeds with zero UC_ERR_MAP overlap
    sess, _entry, _sent, _sp = build_native_session_from_workbench(wb, 0x1000, [sym_cstr, dlsym_addr], enable_hybrid_callbacks=True)
    try:
        assert struct.unpack("<Q", sess.mem_read(_TLS_BASE - 8, 8))[0] == 0x100
    finally:
        sess.close()

    handled, res, fb = run_native_l0_from_workbench(
        wb,
        0x1000,
        [sym_cstr, dlsym_addr],
        scan_aes_schedules=False,
    )
    assert handled is True and fb is None and res is not None, f"Unexpected fallback: {fb}"
    assert res["nativeAccelerated"] is True
    assert res["completed"] is True
    assert res["returnX0"] == 0x100  # unknown stub returns 0 + 0x100 from [TPIDR_EL0, #-8]
    # Prove dlsym allocated a NEW stub >= pre_cursor AND calling it fired _on_native_stub!
    assert wb._stub_cursor > pre_cursor
    assert "completely_new_unknown_sym_wave4" in res["unhandledStubs"]


# ---------------------------------------------------------------------------
# Fix 5: Darwin svc #0x80 32-bit negative Mach traps (w16) & Mach trap names
# ---------------------------------------------------------------------------


def test_fix5_darwin_w16_negative_mach_traps_and_signed_lookup() -> None:
    """32-bit negative Mach traps in w16 (0x00000000FFFFFFE4) dispatch as -28 task_self_trap
    (not ENOSYS) and lookup_arm64_syscall_name resolves negative traps without abs() collision.
    """
    assert lookup_arm64_syscall_name(-26, darwin=True) == "mach_reply_port"
    assert lookup_arm64_syscall_name(-27, darwin=True) == "thread_self_trap"
    assert lookup_arm64_syscall_name(-28, darwin=True) == "task_self_trap"
    assert lookup_arm64_syscall_name(-29, darwin=True) == "host_self_trap"
    assert lookup_arm64_syscall_name(-31, darwin=True) == "mach_msg_trap"
    assert lookup_arm64_syscall_name(-89, darwin=True) == "mach_timebase_info_trap"
    # Positive BSD syscall 26 remains ptrace, never confused with -26 mach_reply_port
    assert lookup_arm64_syscall_name(26, darwin=True) == "ptrace"

    wb = Arm64EmuWorkbench(None)
    from unicorn import UC_PROT_ALL

    code_va = 0x2000_0000
    wb.uc.mem_map(code_va, 0x2000, UC_PROT_ALL)
    # 1) movn w16, #27  -> w16 = 0xFFFFFFE4 (zero-extended into x16 = 0x00000000FFFFFFE4 == -28!)
    #    svc #0x80
    #    ret
    wb.uc.mem_write(code_va, struct.pack("<III", 0x12800370, 0xD4001001, 0xD65F03C0))
    r1 = wb.run_call(code_va, [], scan_aes_schedules=False)
    assert r1["completed"] is True
    assert r1["returnX0"] == 0x1001  # task_self_trap port, NOT ENOSYS (78)
    assert len(r1["syscalls"]) == 1
    assert r1["syscalls"][0]["nr"] == -28
    assert r1["syscalls"][0]["name"] == "task_self_trap"
    assert not r1["syscalls"][0].get("unhandled")

    # 2) movn w16, #25 -> -26 (mach_reply_port), must NOT be mislabeled as BSD #26 (ptrace)!
    wb.uc.mem_write(code_va + 0x40, struct.pack("<III", 0x12800330, 0xD4001001, 0xD65F03C0))
    r2 = wb.run_call(code_va + 0x40, [], scan_aes_schedules=False)
    assert r2["completed"] is True
    assert r2["returnX0"] == 0x1003
    assert r2["syscalls"][0]["nr"] == -26
    assert r2["syscalls"][0]["name"] == "mach_reply_port"


# ---------------------------------------------------------------------------
# Fix 6: Android LiveBridge JNI RPC return coercion & primitive arg forwarding
# ---------------------------------------------------------------------------


def test_fix6_android_jni_rpc_return_coercion_and_primitive_args() -> None:
    """Verify JNI RPC handles 'false'/'true'/'null'/byte[]/resultHex returns and forwards typed
    boolean/signed integer primitive arguments cleanly from raw 64-bit GPRs.
    """
    seen_reqs: list[dict[str, Any]] = []
    responses: dict[str, dict[str, Any]] = {
        "isDebug": {"ok": True, "result": "false"},
        "isEnabled": {"ok": True, "result": "true"},
        "getOptionalCtx": {"ok": True, "result": "null"},
        "getBytesTyped": {"ok": True, "result": {"type": "bytes", "hex": "deadbeef"}},
        "getBytesResultHex": {"ok": True, "result": "[B@123", "resultHex": "cafebabe"},
        "getBytesRaw": {"ok": True, "result": b"\x01\x02\x03\x04"},
        "compute": {"ok": True, "result": "42"},
    }

    def fake_rpc(req: dict[str, Any]) -> dict[str, Any]:
        seen_reqs.append(req)
        return responses[req["method"]]

    wb = Arm64EmuWorkbench(rpc_call=fake_rpc, enable_patch_overlay=False)
    env_p = wb.setup_jni_env()
    vtable_p = struct.unpack("<Q", bytes(wb.uc.mem_read(env_p, 8)))[0]

    def _slot(idx: int) -> int:
        return struct.unpack("<Q", bytes(wb.uc.mem_read(vtable_p + idx * 8, 8)))[0]

    cls_h = wb.run_call(_slot(6), [env_p, wb.alloc_cstr("com/test/Sec")], scan_aes_schedules=False)["returnX0"]

    def _get_mid(name: str, sig: str) -> int:
        return wb.run_call(
            _slot(33),
            [env_p, cls_h, wb.alloc_cstr(name), wb.alloc_cstr(sig)],
            scan_aes_schedules=False,
        )["returnX0"]

    # 1. Stringified "false" -> 0 (NOT truthy 1!); "true" -> 1
    mid_dbg = _get_mid("isDebug", "()Z")
    assert wb.run_call(_slot(37), [env_p, cls_h, mid_dbg], scan_aes_schedules=False)["returnX0"] == 0

    mid_en = _get_mid("isEnabled", "()Z")
    assert wb.run_call(_slot(37), [env_p, cls_h, mid_en], scan_aes_schedules=False)["returnX0"] == 1

    # 2. Stringified "null" -> 0 (NULL jobject, NOT a non-null handle!)
    mid_ctx = _get_mid("getOptionalCtx", "()Landroid/content/Context;")
    assert wb.run_call(_slot(34), [env_p, cls_h, mid_ctx], scan_aes_schedules=False)["returnX0"] == 0

    # 3. byte[] returns: {"type":"bytes","hex":...}, resultHex, and raw bytes
    for mname, expected in [
        ("getBytesTyped", bytearray.fromhex("deadbeef")),
        ("getBytesResultHex", bytearray.fromhex("cafebabe")),
        ("getBytesRaw", bytearray(b"\x01\x02\x03\x04")),
    ]:
        mid_b = _get_mid(mname, "()[B")
        h_b = wb.run_call(_slot(34), [env_p, cls_h, mid_b], scan_aes_schedules=False)["returnX0"]
        assert h_b != 0 and wb.jni_get_object(h_b) == expected

    # 4. Primitive argument forwarding from raw 64-bit GPRs: (ZISBC)I
    mid_comp = _get_mid("compute", "(ZISBC)I")
    # Pass raw ARM64 64-bit GPR values:
    #   x3 = 0x100 (low byte 0 -> False), x4 = 0xFFFFFFFF (-1 as jint),
    #   x5 = 0xFFFE (-2 as jshort), x6 = 0xFF (-1 as jbyte), x7 = 0x0041 ('A' = 65 as jchar)
    r_comp = wb.run_call(
        _slot(49),
        [env_p, cls_h, mid_comp, 0x100, 0xFFFFFFFF, 0xFFFE, 0xFF, 0x41],
        scan_aes_schedules=False,
    )
    assert r_comp["returnX0"] == 42
    comp_req = seen_reqs[-1]
    assert comp_req["args"] == [False, -1, -2, -1, 65]
    assert type(comp_req["args"][0]) is bool


# ---------------------------------------------------------------------------
# Fix 7: ARM64e PAC pointer handling (40-bit VA, dispatch_once, ObjcRuntime,
#        _on_mem_unmapped PC rewrite)
# ---------------------------------------------------------------------------


def test_fix7_arm64e_pac_40bit_dispatch_once_objc_and_fetch_unmapped() -> None:
    """Verify 40-bit PAC stripping, PAC-signed dispatch_once invoke_fn, PAC-signed ObjcRuntime
    pointers, and PAC-tagged instruction fetch PC rewrite in _on_mem_unmapped.
    """
    # 1. strip_arm64_pac 40-bit vs 48-bit & kernel preservation
    assert strip_arm64_pac(0x8C2A_5301_0400_1234, va_bits=40) == 0x1_0400_1234
    assert strip_arm64_pac(0xFFFF_0001_0400_1234, va_bits=40) == 0x1_0400_1234
    assert strip_arm64_pac(0xFFFF_FFF0_0700_4000, va_bits=40) == 0xFFFF_FFF0_0700_4000
    assert strip_arm64_pac(0xB400_0078_1234_5678, va_bits=48) == 0x0000_0078_1234_5678

    from unicorn import UC_PROT_ALL

    wb = Arm64EmuWorkbench(None, enable_patch_overlay=False)
    code_va = 0x2200_0000
    wb.uc.mem_map(code_va, 0x2000, UC_PROT_ALL)

    # 2. s_dispatch_once strips ARM64e PAC on block->invoke_fn
    flag_va = wb.malloc(16)
    wb.uc.mem_write(flag_va, struct.pack("<Q", 0))
    # Block invoke fn at code_va + 0x100: writes 0x99 to flag_va; ret
    invoke_va = code_va + 0x100
    inv_insns = (
        _mov_imm64(9, flag_va)
        + _mov_imm64(10, 0x99)
        + [0xF900012A, 0xD65F03C0]  # str x10, [x9]; ret
    )
    wb.uc.mem_write(invoke_va, struct.pack(f"<{len(inv_insns)}I", *inv_insns))
    pred_va = wb.malloc(8)
    wb.uc.mem_write(pred_va, struct.pack("<q", 0))
    blk_va = wb.malloc(32)
    pac_invoke = 0xA57F_9900_0000_0000 | invoke_va
    wb.uc.mem_write(blk_va, struct.pack("<QQQQ", 0, 0, pac_invoke, 0))

    r_once = wb.run_call(wb._stub_by_name["dispatch_once"], [pred_va, blk_va], scan_aes_schedules=False)
    assert r_once["completed"] is True
    assert struct.unpack("<Q", bytes(wb.uc.mem_read(flag_va, 8)))[0] == 0x99

    # 3. ObjcRuntime strips PAC on CFConstantString.data_ptr, recv_ptr, and sel_ptr
    cstr_va = wb.alloc_cstr("PAC-Hello")
    cf_va = wb.malloc(32)
    wb.uc.mem_write(cf_va, struct.pack("<QQQQ", 0, 0x7C8, 0x9A3E_4100_0000_0000 | cstr_va, 9))
    sel_len = wb.objc.register_selector("length")
    r_msg = wb.run_call(
        wb._stub_by_name["objc_msgSend"],
        [0xC311_2200_0000_0000 | cf_va, 0xE777_8800_0000_0000 | sel_len],
        scan_aes_schedules=False,
    )
    assert r_msg["completed"] is True and r_msg["returnX0"] == 9

    # 4. _on_mem_unmapped handles PAC-tagged instruction fetch (br x16 with PAC tag in bits 63..40)
    target_va = code_va + 0x200
    wb.uc.mem_write(target_va, struct.pack("<II", 0xD2800A80, 0xD65F03C0))  # mov x0, #84; ret
    wb.uc.mem_write(code_va + 0x300, struct.pack("<I", 0xD61F0200))  # br x16
    wb.uc.reg_write(wb._xreg_id(16) if hasattr(wb, "_xreg_id") else 215, 0x8C2A_5300_0000_0000 | target_va)
    from unicorn import arm64_const as A

    wb.uc.reg_write(A.UC_ARM64_REG_X16, 0x8C2A_5300_0000_0000 | target_va)
    # Use a 2-insn trampoline that loads PAC-tagged target into x16 from x0 then br x16
    wb.uc.mem_write(code_va + 0x320, struct.pack("<II", 0xAA0003F0, 0xD61F0200))  # mov x16, x0; br x16
    r_pac_br = wb.run_call(code_va + 0x320, [0x8C2A_5300_0000_0000 | target_va], scan_aes_schedules=False)
    assert r_pac_br["completed"] is True and r_pac_br["returnX0"] == 84


# ---------------------------------------------------------------------------
# Fix 8: Mach-O S_ZEROFILL (__bss / __common) at fileoff=0 skipped
# ---------------------------------------------------------------------------


def test_fix8_macho_zerofill_sections_excluded_from_va_to_off_and_strings(tmp_path: Path) -> None:
    """Mach-O S_ZEROFILL/S_GB_ZEROFILL/S_THREAD_LOCAL_ZEROFILL sections at fileoff=0 must not
    read __TEXT Mach-O header bytes in va_to_off or vmp_disasm(mode='strings').
    """
    text_base = 0x100000000
    sec_text = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"),
        text_base + 0x1000, 0x100, 0x1000, 2, 0, 0, 0x80000400, 0, 0, 0,
    )
    sec_cstr = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__cstring".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"),
        text_base + 0x1200, 0x40, 0x1200, 0, 0, 0, 0x2, 0, 0, 0,
    )
    # Zerofill sections at fileoff=0 in __DATA (filesize=0, vmsize=0x3000)
    sec_bss = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__bss".ljust(16, b"\x00"), b"__DATA".ljust(16, b"\x00"),
        text_base + 0x4000, 0x1000, 0, 3, 0, 0, 0x1, 0, 0, 0,  # S_ZEROFILL
    )
    sec_common = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__common".ljust(16, b"\x00"), b"__DATA".ljust(16, b"\x00"),
        text_base + 0x5000, 0x1000, 0, 3, 0, 0, 0xC, 0, 0, 0,  # S_GB_ZEROFILL
    )
    sec_tbss = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__thread_bss".ljust(16, b"\x00"), b"__DATA".ljust(16, b"\x00"),
        text_base + 0x6000, 0x1000, 0, 3, 0, 0, 0x12, 0, 0, 0,  # S_THREAD_LOCAL_ZEROFILL
    )
    lc_txt = (
        struct.pack("<II16sQQQQIIII", 0x19, 72 + 80 * 2, b"__TEXT".ljust(16, b"\x00"), text_base, 0x2000, 0, 0x2000, 5, 5, 2, 0)
        + sec_text + sec_cstr
    )
    lc_data = (
        struct.pack("<II16sQQQQIIII", 0x19, 72 + 80 * 3, b"__DATA".ljust(16, b"\x00"), text_base + 0x4000, 0x3000, 0, 0, 3, 3, 3, 0)
        + sec_bss + sec_common + sec_tbss
    )
    cmds = lc_txt + lc_data
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 2, len(cmds), 0, 0)

    blob = bytearray(0x2000)
    blob[:len(hdr)] = hdr
    blob[len(hdr):len(hdr) + len(cmds)] = cmds
    blob[0x1000:0x1004] = struct.pack("<I", 0xD65F03C0)
    blob[0x1200:0x1214] = b"REAL_CSTRING_VALUE\x00\x00"

    p = tmp_path / "zerofill.macho"
    p.write_bytes(bytes(blob))

    img = load_binary(p, use_cache=False)
    sec_names = {s.name for s in img.sections}
    assert "__bss" not in sec_names
    assert "__common" not in sec_names
    assert "__thread_bss" not in sec_names
    assert img.va_to_off(text_base + 0x4000) is None
    assert img.va_to_off(text_base + 0x5000) is None

    srep = inspect_binary_vmp(p, mode="strings")
    found_secs = {item["section"] for item in srep["strings"]}
    assert "__bss" not in found_secs and "__common" not in found_secs
    assert any(item["value"] == "REAL_CSTRING_VALUE" for item in srep["strings"])


# ---------------------------------------------------------------------------
# Fix 9: Truncated ELF / Mach-O guards
# ---------------------------------------------------------------------------


def test_fix9_truncated_elf_and_macho_guards(tmp_path: Path) -> None:
    """Verify truncated ELF segments/sections/APS2 and truncated/non-arm64 fat Mach-O + truncated
    LC_DYLD_INFO ULEB128/SLEB128 streams are safely guarded.
    """
    # 1. Truncated ELF: PT_LOAD filesz exceeds EOF + corrupted/truncated SHT_ANDROID_RELA
    elf_p = _make_minimal_arm64_elf(tmp_path / "trunc.so", struct.pack("<I", 0xD65F03C0))
    raw_elf = bytearray(elf_p.read_bytes())
    # Set PT_LOAD[1].p_filesz to 0x90000 (past EOF)
    struct.pack_into("<Q", raw_elf, 64 + 56 + 32, 0x90000)
    elf_p.write_bytes(bytes(raw_elf))
    img_elf = load_binary(elf_p, use_cache=False)
    assert any(t.startswith("segment:PT_LOAD_") for t in img_elf.truncated_tables)

    # Truncated APS2 SLEB128 inside _apply_aps2_raw_helper records SHT_ANDROID_RELA instead of raising
    from decrypthub_vmp_core.binary_loader import _apply_aps2_raw_helper

    _apply_aps2_raw_helper(img_elf, b"APS2\x80\x80", None)
    assert "SHT_ANDROID_RELA" in img_elf.truncated_tables

    # 2. Truncated Mach-O header (< 32 bytes) raises clear ValueError (not struct.error)
    tiny_macho = tmp_path / "tiny.macho"
    tiny_macho.write_bytes(b"\xcf\xfa\xed\xfe\x00\x00")
    with pytest.raises(ValueError, match="Truncated Mach-O"):
        load_binary(tiny_macho, use_cache=False)

    # 3. Fat Mach-O with only x86_64 slice raises clear error mentioning arm64
    fat_x86 = tmp_path / "x86_only.fat"
    fat_hdr = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x01000007, 3, 0x1000, 0x1000, 12)
    fat_x86.write_bytes(fat_hdr + b"\x00" * 64)
    with pytest.raises(ValueError, match="no arm64 slice"):
        load_binary(fat_x86, use_cache=False)

    # 4. Mach-O with truncated ULEB128 in LC_DYLD_INFO rebase & bind streams records into truncated_tables
    text_base = 0x100000000
    lc_txt = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__TEXT".ljust(16, b"\x00"), text_base, 0x2000, 0, 0x2000, 5, 5, 0, 0)
    # rebase_off=0x1000, rebase_sz=3 (op 0x20 + truncated ULEB128 0x80 0x80)
    # bind_off=0x1010, bind_sz=3 (op 0x60 SET_ADDEND_SLEB + truncated SLEB128 0x80 0x80)
    lc_dyld = struct.pack("<II10I", 0x80000022, 48, 0x1000, 3, 0x1010, 3, 0, 0, 0, 0, 0, 0)
    cmds = lc_txt + lc_dyld
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 2, len(cmds), 0, 0)
    m_buf = bytearray(0x2000)
    m_buf[:len(hdr)] = hdr
    m_buf[len(hdr):len(hdr) + len(cmds)] = cmds
    m_buf[0x1000:0x1003] = b"\x20\x80\x80"
    m_buf[0x1010:0x1013] = b"\x60\x80\x80"
    dyld_p = tmp_path / "trunc_dyld_info.macho"
    dyld_p.write_bytes(bytes(m_buf))
    img_d = load_binary(dyld_p, use_cache=False)
    assert "LC_DYLD_INFO:rebase" in img_d.truncated_tables
    assert "LC_DYLD_INFO:bind" in img_d.truncated_tables


# ---------------------------------------------------------------------------
# Fix 10: BinaryIndexCache _coreVersion invalidation & skip partialImage
# ---------------------------------------------------------------------------


def test_fix10_binary_index_cache_version_invalidation_and_no_partial_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BinaryIndexCache invalidates when __version__ changes and refuses to cache partialImage=True."""
    elf_p = _make_minimal_arm64_elf(tmp_path / "cache_test.so", struct.pack("<I", 0xD65F03C0))

    r1 = analyze_binary_vmp(elf_p, use_cache=True)
    assert r1["fromCache"] is False
    r2 = analyze_binary_vmp(elf_p, use_cache=True)
    assert r2["fromCache"] is True

    # Simulate package upgrade: __version__ changes -> cache MUST invalidate
    monkeypatch.setattr(decrypthub_vmp_core, "__version__", "99.99.99-test")
    assert BinaryIndexCache(elf_p).load_if_fresh() is None
    r3 = analyze_binary_vmp(elf_p, use_cache=True)
    assert r3["fromCache"] is False

    # Partial / truncated image MUST NOT be cached
    trunc_p = _make_minimal_arm64_elf(tmp_path / "partial_nocache.so", struct.pack("<I", 0xD65F03C0))
    raw = bytearray(trunc_p.read_bytes())
    struct.pack_into("<Q", raw, 64 + 56 + 32, 0x90000)
    trunc_p.write_bytes(bytes(raw))
    rp = analyze_binary_vmp(trunc_p, use_cache=True)
    assert rp.get("partialImage") is True
    assert not BinaryIndexCache(trunc_p).cache_path.exists()


# ---------------------------------------------------------------------------
# Fix 11: mcp_tools.py & workbench/native hygiene
# ---------------------------------------------------------------------------


def test_fix11_mcp_tools_path_validation_session_reuse_obs_caps_and_schemas(tmp_path: Path) -> None:
    """Verify vmp_analyze_trace path validation, vmp_emu_run session reuse applying objc_mocks/
    vfs_mounts/patch_hex, per-run sliced & capped observability lists, optional binary in
    vmp_emu_dispatch schema, and strings limit=500.
    """
    # 1. vmp_analyze_trace missing path raises ValueError (NOT KeyError) for profile/export_tracedb/merge_tracedb
    for mode in ("profile", "export_tracedb", "merge_tracedb"):
        with pytest.raises(ValueError, match="requires `path`"):
            dispatch_vmp_tool("vmp_analyze_trace", {"mode": mode})

    # 2. vmp_emu_dispatch schema makes `binary` optional
    defs = {d["name"]: d for d in vmp_tool_definitions()}
    assert "binary" not in defs["vmp_emu_dispatch"]["inputSchema"]["required"]
    assert "symbol" in defs["vmp_emu_dispatch"]["inputSchema"]["required"]

    # 3. vmp_disasm(mode="strings") supports limit up to 500 (not silently capped at 200)
    str_blob = bytearray()
    for i in range(260):
        str_blob.extend(f"STR_ITEM_{i:04d}\x00".encode("ascii"))
    elf_str = _make_minimal_arm64_elf(tmp_path / "many_strings.so", struct.pack("<I", 0xD65F03C0), bytes(str_blob))
    sres = inspect_binary_vmp(elf_str, mode="strings", limit=300)
    assert sres["totalMatches"] == 260

    # 4. vmp_emu_run session reuse applies objc_mocks, vfs_mounts, and patch_hex + slices per-run syscalls/objcCalls
    # Tiny ELF function at 0x1000: mov x0, #11; svc #0 (getpid=172); ret -> actually let's do:
    #   mov x8, #172; svc #0; mov x0, #11; ret
    code_sc = struct.pack("<IIII", 0xD2801588, 0xD4000001, 0xD2800160, 0xD65F03C0)
    elf_sess = _make_minimal_arm64_elf(tmp_path / "sess_reuse.so", code_sc)
    sm = SessionManager()
    sid = "wave4-reuse-session"

    r_first = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "binary": str(elf_sess),
            "symbol": "0x1000",
            "session_id": sid,
            "use_native": False,
            "scan_aes_schedules": False,
        },
        session_manager=sm,
    )
    assert r_first["ok"] is True and r_first["returnX0"] == 11
    assert len(r_first["syscalls"]) == 1

    # Second call on reused session: supplies patch_hex (changes `mov x0, #11` -> `mov x0, #77`),
    # vfs_mounts, and objc_mocks!
    r_second = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "symbol": "0x1000",
            "session_id": sid,
            "use_native": False,
            "scan_aes_schedules": False,
            "vfs_mounts": {"/etc/wave4.txt": "HELLO_WAVE4"},
            "objc_mocks": {"Wave4Cls.secretVal": "MOCK_OK"},
            "patch_hex": {
                "target": "0x1008",
                "hex": struct.pack("<I", 0xD28009A0).hex(),  # mov x0, #77
            },
        },
        session_manager=sm,
    )
    assert r_second["ok"] is True and r_second["sessionReused"] is True
    assert r_second["returnX0"] == 77
    # Per-run slicing: second call reports ONLY 1 syscall (not cumulative 2!)
    assert len(r_second["syscalls"]) == 1
    assert isinstance(r_second["objcCalls"], list)
    wb_live = sm.get(sid)
    assert wb_live is not None
    fd_v = wb_live.vfs.open("/etc/wave4.txt")
    assert fd_v >= 0
    assert wb_live.vfs.read(fd_v, 64) == b"HELLO_WAVE4"
    wb_live.vfs.close(fd_v)
    cls_h = wb_live.objc.get_class("Wave4Cls")
    assert wb_live.objc.unwrap_python(wb_live.objc._dispatch_msg(cls_h, "secretVal", [])) == "MOCK_OK"

    # Also verify native L0 reused-session slicing when dh_vmp_native is available
    if _HAS_NATIVE:
        r_third = dispatch_vmp_tool(
            "vmp_emu_run",
            {
                "symbol": "0x1000",
                "session_id": sid,
                "use_native": True,
                "scan_aes_schedules": False,
            },
            session_manager=sm,
        )
        assert r_third["ok"] is True and r_third["nativeAccelerated"] is True
        assert r_third["returnX0"] == 77
        assert len(r_third["syscalls"]) == 1
        assert isinstance(r_third["objcCalls"], list) and len(r_third["objcCalls"]) == 0

    # Verify >128 cap & *Total/*Truncated flags on syscalls
    # Loop 150 getpid syscalls: mov x19, #150; loop: mov x8, #172; svc #0; subs x19, x19, #1; b.ne loop; mov x0, #0; ret
    loop_code = struct.pack(
        "<7I",
        0xD28012D3,  # mov x19, #150
        0xD2801588,  # mov x8, #172 (getpid)
        0xD4000001,  # svc #0
        0xF1000673,  # subs x19, x19, #1
        0x54FFFFA1,  # b.ne -12 (back to mov x8)
        0xD2800000,  # mov x0, #0
        0xD65F03C0,  # ret
    )
    elf_cap = _make_minimal_arm64_elf(tmp_path / "cap_sc.so", loop_code)
    wb_cap = Arm64EmuWorkbench(elf_cap)
    r_cap = wb_cap.run_call(0x1000, [], scan_aes_schedules=False)
    assert r_cap["completed"] is True
    assert r_cap["syscallsTotal"] == 150
    assert r_cap["syscallsTruncated"] is True
    assert len(r_cap["syscalls"]) == 128


# ---------------------------------------------------------------------------
# Fix 12: trace_io.normalize_trace_row split x0_x15+x16_x30 & q0_q31/nzcv/flags
# ---------------------------------------------------------------------------


def test_fix12_trace_io_split_regs_and_simd_nzcv_flags_preservation() -> None:
    """Verify normalize_trace_row concatenates IDH split x0_x15 + x16_x30 into 31-element regs
    and preserves optional q0_q31/simd, nzcv, and flags without adding keys when absent.
    """
    lo_regs = [hex(i) for i in range(16)]
    hi_regs = [hex(0x100 + i) for i in range(15)]
    q_regs = [f"0x{i:032x}" for i in range(32)]
    raw_idh = {
        "index": 7,
        "pc": "0x100004000",
        "disasm": "br x16",
        "sp": "0x16fdf0000",
        "nzcv": "0x60000000",
        "flags": 3,
        "x0_x15": lo_regs,
        "x16_x30": hi_regs,
        "q0_q31": q_regs,
    }
    norm = normalize_trace_row(raw_idh, 0)
    assert norm["seq"] == 7
    assert norm["addr"] == "0x100004000"
    assert norm["nzcv"] == "0x60000000"
    assert norm["flags"] == 3
    assert len(norm["regs"]) == 31
    assert norm["regs"][0] == "0x0"
    assert norm["regs"][15] == "0xf"
    assert norm["regs"][16] == "0x100"
    assert norm["regs"][30] == hex(0x100 + 14)
    assert len(norm["q0_q31"]) == 32
    assert norm["q0_q31"][31] == f"0x{31:032x}"

    # Absent optional fields must NOT appear on plain rows (schema/parity compatibility)
    plain = normalize_trace_row({"seq": 1, "addr": "0x1000", "text": "nop"}, 0)
    assert "nzcv" not in plain
    assert "flags" not in plain
    assert "q0_q31" not in plain
    assert "simd" not in plain
    assert "regs" not in plain

    # x0_x15 alone still works (backwards compatible)
    lo_only = normalize_trace_row({"seq": 2, "addr": "0x1004", "text": "nop", "x0_x15": lo_regs}, 0)
    assert len(lo_only["regs"]) == 16
