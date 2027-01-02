"""Unit tests for Wave-6 static ARM64 upgrades in `vmp_disasm` / `inspect_binary_vmp`:

1. `mode="functions"`: Mach-O `LC_FUNCTION_STARTS` (ULEB128) + ELF `.symtab` `STT_FUNC` fallback + `(path, mtime, size)` caching.
2. `mode="xrefs"`: Fast vectorized `numpy` + pure-Python `array('I')` parity ARM64 `ADRP+ADD/LDR/STR`, `ADR`, `BL`/`B` xref scanner
   with one-shot string `query` (including Mach-O `__cfstring` indirection) and `enclosing_func` + 2-insn `disasm` annotation.
3. Automatic Mach-O `__stubs` / `__auth_stubs` / `__objc_stubs` and ELF `.plt` (incl. BTI-prefixed) import annotation in `mode="disasm"`.
"""
from __future__ import annotations

import os
import struct
from pathlib import Path

import pytest

from decrypthub_vmp_core import analyze_binary_vmp, deflatten_cff_function, dispatch_vmp_tool, vmp_tool_definitions
from decrypthub_vmp_core.binary_loader import clear_binary_cache, load_binary
from decrypthub_vmp_core.binary_vmp import (
    _FUNC_TABLE_CACHE,
    _infer_live_dump_slide,
    _np,
    _scan_section_xrefs_numpy,
    _scan_section_xrefs_python,
    clear_function_table_cache,
    inspect_binary_vmp,
)


# ---------------------------------------------------------------------------
# ARM64 instruction encoders (minimal, exact per ARMv8-A ISA)
# ---------------------------------------------------------------------------

def _enc_adrp(rd: int, pc: int, target_va: int) -> int:
    delta_pages = ((target_va & ~0xFFF) - (pc & ~0xFFF)) >> 12
    assert -(1 << 20) <= delta_pages < (1 << 20)
    imm21 = delta_pages & 0x1FFFFF
    immlo = imm21 & 0x3
    immhi = (imm21 >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def _enc_adr(rd: int, pc: int, target_va: int) -> int:
    delta = target_va - pc
    assert -(1 << 20) <= delta < (1 << 20)
    imm21 = delta & 0x1FFFFF
    immlo = imm21 & 0x3
    immhi = (imm21 >> 2) & 0x7FFFF
    return 0x10000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def _enc_add_imm(rd: int, rn: int, imm12: int, *, sh: int = 0) -> int:
    return 0x91000000 | ((sh & 1) << 22) | ((imm12 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def _enc_ldr_x(rt: int, rn: int, byte_off: int) -> int:
    assert byte_off % 8 == 0
    return 0xF9400000 | (((byte_off // 8) & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def _enc_str_x(rt: int, rn: int, byte_off: int) -> int:
    assert byte_off % 8 == 0
    return 0xF9000000 | (((byte_off // 8) & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def _enc_bl(pc: int, target_va: int) -> int:
    delta = (target_va - pc) >> 2
    return 0x94000000 | (delta & 0x03FFFFFF)


def _enc_b(pc: int, target_va: int) -> int:
    delta = (target_va - pc) >> 2
    return 0x14000000 | (delta & 0x03FFFFFF)


def _enc_br(rn: int) -> int:
    return 0xD61F0000 | ((rn & 0x1F) << 5)


_NOP = 0xD503201F
_RET = 0xD65F03C0
_BTI_C = 0xD503245F


def _encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


# ---------------------------------------------------------------------------
# Synthetic ARM64 Mach-O builder (with LC_FUNCTION_STARTS, __stubs, __objc_stubs, __cstring, __cfstring)
# ---------------------------------------------------------------------------

def _build_synthetic_macho(out_path: Path) -> dict[str, int]:
    text_base = 0x100000000
    text_va = text_base + 0x1000
    stubs_va = text_base + 0x1200
    objc_stubs_va = text_base + 0x1300
    cstring_va = text_base + 0x2000
    methname_va = text_base + 0x2100
    const_va = text_base + 0x2200

    data_const_base = text_base + 0x4000
    cfstr_va = data_const_base + 0x000
    selrefs_va = data_const_base + 0x100
    got_va = data_const_base + 0x200

    data_base = text_base + 0x5000
    global_slot_va = data_base + 0x18

    # Layout strings in __cstring & __objc_methname
    s1 = b"x-s-common-secret\x00"
    s2 = b"nearby-adr-tag\x00"
    s3 = b"cfstr-token-key\x00"
    cstring_blob = s1 + s2 + s3
    s1_va = cstring_va
    s2_va = cstring_va + len(s1)
    s3_va = cstring_va + len(s1) + len(s2)

    sel_bytes = b"signPayload:\x00"
    sel_va = methname_va
    const_qword_va = const_va + 0x20

    # Stub VAs: 2 entries in __stubs (12 bytes each): [0] _objc_msgSend, [1] _CCCrypt
    stub_msgsend_va = stubs_va
    stub_cccrypt_va = stubs_va + 12
    objc_stub_sign_va = objc_stubs_va

    # Functions in __text
    fn0_va = text_va + 0x00
    fn1_va = text_va + 0x40
    fn2_va = text_va + 0x60

    # Build fn0 (at 0x100001000): ADRP+ADD(s1), ADRP+LDR(const_qword), ADR(s2), BL(_objc_msgSend), BL(_CCCrypt), BL(fn1), RET
    fn0_insns: list[int] = []
    pc = fn0_va
    fn0_insns.append(_enc_adrp(0, pc, s1_va)); pc += 4
    fn0_insns.append(_enc_add_imm(0, 0, s1_va & 0xFFF)); pc += 4
    fn0_insns.append(_enc_adrp(8, pc, const_qword_va)); pc += 4
    fn0_insns.append(_enc_ldr_x(9, 8, const_qword_va & 0xFFF)); pc += 4
    fn0_insns.append(_enc_adr(2, pc, s2_va)); pc += 4
    fn0_insns.append(_enc_bl(pc, stub_msgsend_va)); pc += 4
    fn0_insns.append(_enc_bl(pc, stub_cccrypt_va)); pc += 4
    fn0_insns.append(_enc_bl(pc, fn1_va)); pc += 4
    fn0_insns.append(_RET); pc += 4

    # Build fn1 (at 0x100001040): ADRP+ADD(cfstr_va), ADRP+STR(global_slot_va), B(fn2)
    fn1_insns: list[int] = []
    pc = fn1_va
    fn1_insns.append(_enc_adrp(0, pc, cfstr_va)); pc += 4
    fn1_insns.append(_enc_add_imm(0, 0, cfstr_va & 0xFFF)); pc += 4
    fn1_insns.append(_enc_adrp(10, pc, global_slot_va)); pc += 4
    fn1_insns.append(_enc_str_x(0, 10, global_slot_va & 0xFFF)); pc += 4
    fn1_insns.append(_enc_b(pc, fn2_va)); pc += 4

    # Build fn2 (at 0x100001060): non-adjacent ADRP x3; NOP; NOP; ADD x3, x3, #off(s1); BL(objc_stub_sign); RET
    fn2_insns: list[int] = []
    pc = fn2_va
    fn2_insns.append(_enc_adrp(3, pc, s1_va)); pc += 4
    fn2_insns.append(_NOP); pc += 4
    fn2_insns.append(_NOP); pc += 4
    fn2_insns.append(_enc_add_imm(3, 3, s1_va & 0xFFF)); pc += 4
    fn2_insns.append(_enc_bl(pc, objc_stub_sign_va)); pc += 4
    fn2_insns.append(_RET); pc += 4

    text_buf = bytearray(0x200)
    text_buf[0x00:0x00 + len(fn0_insns) * 4] = struct.pack(f"<{len(fn0_insns)}I", *fn0_insns)
    text_buf[0x40:0x40 + len(fn1_insns) * 4] = struct.pack(f"<{len(fn1_insns)}I", *fn1_insns)
    text_buf[0x60:0x60 + len(fn2_insns) * 4] = struct.pack(f"<{len(fn2_insns)}I", *fn2_insns)

    # __stubs: 2 stubs (12 bytes each)
    stubs_buf = bytearray()
    for i, sva in enumerate((stub_msgsend_va, stub_cccrypt_va)):
        gva = got_va + i * 8
        stubs_buf += struct.pack(
            "<3I",
            _enc_adrp(16, sva, gva),
            _enc_ldr_x(16, 16, gva & 0xFFF),
            _enc_br(16),
        )

    # __objc_stubs: 1 stub (32 bytes): adrp x1, selrefs; ldr x1, [x1, #off]; adrp x16, got; ldr x16, [x16, #off]; br x16
    objc_stubs_buf = struct.pack(
        "<8I",
        _enc_adrp(1, objc_stub_sign_va, selrefs_va),
        _enc_ldr_x(1, 1, selrefs_va & 0xFFF),
        _enc_adrp(16, objc_stub_sign_va + 8, got_va),
        _enc_ldr_x(16, 16, got_va & 0xFFF),
        _enc_br(16),
        0xD4200020,
        0xD4200020,
        0xD4200020,
    )

    # __LINKEDIT at file offset 0x6000
    linkedit_off = 0x6000
    # 1. LC_FUNCTION_STARTS ULEB128 deltas relative to text_base: [fn0_va, fn1_va, fn2_va]
    fs_bytes = (
        _encode_uleb128(fn0_va - text_base)
        + _encode_uleb128(fn1_va - fn0_va)
        + _encode_uleb128(fn2_va - fn1_va)
        + b"\x00\x00\x00\x00"
    )
    fs_off = linkedit_off
    fs_sz = len(fs_bytes)

    # 2. LC_SYMTAB: 2 undefined external symbols (_objc_msgSend, _CCCrypt) + 1 defined symbol (_fn1_named)
    sym_strtab = b"\x00_objc_msgSend\x00_CCCrypt\x00_fn1_named\x00"
    strx_msgsend = 1
    strx_cccrypt = strx_msgsend + len("_objc_msgSend") + 1
    strx_fn1 = strx_cccrypt + len("_CCCrypt") + 1
    nlists = (
        struct.pack("<IBBHQ", strx_msgsend, 0x01, 0, 0, 0)  # N_EXT | N_UNDF
        + struct.pack("<IBBHQ", strx_cccrypt, 0x01, 0, 0, 0)
        + struct.pack("<IBBHQ", strx_fn1, 0x0F, 1, 0, fn1_va)  # N_EXT | N_SECT
    )
    sym_off = (fs_off + fs_sz + 7) & ~7
    ind_off = sym_off + len(nlists)
    indirect_syms = struct.pack("<II", 0, 1)  # __stubs[0] -> sym 0 (_objc_msgSend), __stubs[1] -> sym 1 (_CCCrypt)
    str_off = ind_off + len(indirect_syms)

    linkedit_blob = bytearray((str_off - linkedit_off) + len(sym_strtab))
    linkedit_blob[0:fs_sz] = fs_bytes
    linkedit_blob[sym_off - linkedit_off:sym_off - linkedit_off + len(nlists)] = nlists
    linkedit_blob[ind_off - linkedit_off:ind_off - linkedit_off + len(indirect_syms)] = indirect_syms
    linkedit_blob[str_off - linkedit_off:str_off - linkedit_off + len(sym_strtab)] = sym_strtab

    def _pack_section(
        sectname: str, segname: str, addr: int, size: int, offset: int, flags: int, res1: int = 0, res2: int = 0
    ) -> bytes:
        return struct.pack(
            "<16s16sQQIIIIIIII",
            sectname.encode("ascii").ljust(16, b"\x00"),
            segname.encode("ascii").ljust(16, b"\x00"),
            addr,
            size,
            offset,
            2,
            0,
            0,
            flags,
            res1,
            res2,
            0,
        )

    def _pack_segment(segname: str, vmaddr: int, vmsize: int, fileoff: int, filesize: int, prot: int, sects: list[bytes]) -> bytes:
        cmdsize = 72 + len(sects) * 80
        hdr = struct.pack(
            "<II16sQQQQIIII",
            0x19,  # LC_SEGMENT_64
            cmdsize,
            segname.encode("ascii").ljust(16, b"\x00"),
            vmaddr,
            vmsize,
            fileoff,
            filesize,
            prot,
            prot,
            len(sects),
            0,
        )
        return hdr + b"".join(sects)

    seg_text = _pack_segment(
        "__TEXT",
        text_base,
        0x4000,
        0x0,
        0x4000,
        5,
        [
            _pack_section("__text", "__TEXT", text_va, len(text_buf), 0x1000, 0x80000400),
            _pack_section("__stubs", "__TEXT", stubs_va, len(stubs_buf), 0x1200, 0x80000408, res1=0, res2=12),
            _pack_section("__objc_stubs", "__TEXT", objc_stubs_va, len(objc_stubs_buf), 0x1300, 0x80000400),
            _pack_section("__cstring", "__TEXT", cstring_va, len(cstring_blob), 0x2000, 0x2),
            _pack_section("__objc_methname", "__TEXT", methname_va, len(sel_bytes), 0x2100, 0x2),
            _pack_section("__const", "__TEXT", const_va, 0x100, 0x2200, 0x0),
        ],
    )
    seg_data_const = _pack_segment(
        "__DATA_CONST",
        data_const_base,
        0x1000,
        0x4000,
        0x1000,
        3,
        [
            _pack_section("__cfstring", "__DATA_CONST", cfstr_va, 32, 0x4000, 0x0),
            _pack_section("__objc_selrefs", "__DATA_CONST", selrefs_va, 8, 0x4100, 0x0),
            _pack_section("__got", "__DATA_CONST", got_va, 16, 0x4200, 0x6),
        ],
    )
    seg_data = _pack_segment(
        "__DATA",
        data_base,
        0x1000,
        0x5000,
        0x1000,
        3,
        [
            _pack_section("__data", "__DATA", data_base, 0x100, 0x5000, 0x0),
        ],
    )
    seg_linkedit = _pack_segment(
        "__LINKEDIT",
        text_base + 0x6000,
        0x1000,
        linkedit_off,
        len(linkedit_blob),
        1,
        [],
    )

    lc_symtab = struct.pack("<IIIIII", 0x2, 24, sym_off, 3, str_off, len(sym_strtab))
    # LC_DYSYMTAB: 80 bytes; indirectsymoff at +56, nindirectsyms at +60
    lc_dysymtab = struct.pack("<II18I", 0xB, 80, *([0] * 12), ind_off, 2, 0, 0, 0, 0)
    lc_func_starts = struct.pack("<IIII", 0x26, 16, fs_off, fs_sz)

    load_cmds = seg_text + seg_data_const + seg_data + seg_linkedit + lc_symtab + lc_dysymtab + lc_func_starts
    mach_hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 7, len(load_cmds), 0, 0)

    img_buf = bytearray(linkedit_off + len(linkedit_blob))
    img_buf[0:32] = mach_hdr
    img_buf[32:32 + len(load_cmds)] = load_cmds
    img_buf[0x1000:0x1000 + len(text_buf)] = text_buf
    img_buf[0x1200:0x1200 + len(stubs_buf)] = stubs_buf
    img_buf[0x1300:0x1300 + len(objc_stubs_buf)] = objc_stubs_buf
    img_buf[0x2000:0x2000 + len(cstring_blob)] = cstring_blob
    img_buf[0x2100:0x2100 + len(sel_bytes)] = sel_bytes
    img_buf[0x2220:0x2228] = struct.pack("<Q", 0x1122334455667788)
    # __cfstring entry pointing to s3_va ("cfstr-token-key")
    img_buf[0x4000:0x4020] = struct.pack("<QQQQ", 0, 0x7C8, s3_va, len(s3) - 1)
    # __objc_selrefs entry pointing to sel_va ("signPayload:")
    img_buf[0x4100:0x4108] = struct.pack("<Q", sel_va)
    img_buf[linkedit_off:linkedit_off + len(linkedit_blob)] = linkedit_blob

    out_path.write_bytes(bytes(img_buf))
    return {
        "fn0": fn0_va,
        "fn1": fn1_va,
        "fn2": fn2_va,
        "s1": s1_va,
        "s2": s2_va,
        "s3": s3_va,
        "cfstr": cfstr_va,
        "const_qword": const_qword_va,
        "global_slot": global_slot_va,
        "stub_msgsend": stub_msgsend_va,
        "stub_cccrypt": stub_cccrypt_va,
        "objc_stub_sign": objc_stub_sign_va,
    }


# ---------------------------------------------------------------------------
# Synthetic ARM64 ELF64 builder (with .text, .plt (BTI), .rodata, .got.plt, .rela.plt, .symtab)
# ---------------------------------------------------------------------------

def _build_synthetic_elf(out_path: Path) -> dict[str, int]:
    text_va = 0x10000
    plt_va = 0x11000
    rodata_va = 0x12000
    got_va = 0x20000

    caller_va = text_va + 0x00
    callee_va = text_va + 0x40
    plt_evp_va = plt_va + 0x20  # after 32-byte resolver slot; starts with BTI C!
    got_evp_va = got_va + 0x18

    salt_bytes = b"kuaishou-sig-salt\x00"
    salt_va = rodata_va + 0x10
    ro_qword_va = rodata_va + 0x40

    # caller: ADRP+ADD(salt_va), ADRP+LDR(ro_qword_va), BL(callee_va), BL(plt_evp_va), RET
    caller_insns: list[int] = []
    pc = caller_va
    caller_insns.append(_enc_adrp(0, pc, salt_va)); pc += 4
    caller_insns.append(_enc_add_imm(0, 0, salt_va & 0xFFF)); pc += 4
    caller_insns.append(_enc_adrp(1, pc, ro_qword_va)); pc += 4
    caller_insns.append(_enc_ldr_x(2, 1, ro_qword_va & 0xFFF)); pc += 4
    caller_insns.append(_enc_bl(pc, callee_va)); pc += 4
    caller_insns.append(_enc_bl(pc, plt_evp_va)); pc += 4
    caller_insns.append(_RET); pc += 4

    callee_insns = [_NOP, _RET]

    text_buf = bytearray(0x100)
    text_buf[0x00:len(caller_insns) * 4] = struct.pack(f"<{len(caller_insns)}I", *caller_insns)
    text_buf[0x40:0x40 + len(callee_insns) * 4] = struct.pack(f"<{len(callee_insns)}I", *callee_insns)

    # .plt with BTI C landing pad at plt_evp_va
    plt_buf = bytearray(0x60)
    plt_buf[0x20:0x34] = struct.pack(
        "<5I",
        _BTI_C,
        _enc_adrp(16, plt_evp_va + 4, got_evp_va),
        _enc_ldr_x(17, 16, got_evp_va & 0xFFF),
        _enc_add_imm(16, 16, got_evp_va & 0xFFF),
        _enc_br(17),
    )

    rodata_buf = bytearray(0x100)
    rodata_buf[0x10:0x10 + len(salt_bytes)] = salt_bytes
    rodata_buf[0x40:0x48] = struct.pack("<Q", 0xCAFEBABE12345678)

    got_buf = bytearray(0x40)

    # String tables & symbol tables
    shstrtab = b"\x00.text\x00.plt\x00.rodata\x00.got.plt\x00.dynsym\x00.dynstr\x00.rela.plt\x00.symtab\x00.strtab\x00.shstrtab\x00"
    def _shstr(name: str) -> int:
        return shstrtab.index(name.encode("ascii") + b"\x00")

    dynstr = b"\x00EVP_DigestUpdate\x00"
    dynsym = (
        struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)
        + struct.pack("<IBBHQQ", 1, (1 << 4) | 2, 0, 0, 0, 0)  # STB_GLOBAL | STT_FUNC, SHN_UNDEF
    )
    # R_AARCH64_JUMP_SLOT = 1026, sym idx 1
    rela_plt = struct.pack("<QQq", got_evp_va, (1 << 32) | 1026, 0)

    strtab = b"\x00elf_caller\x00elf_callee\x00"
    symtab = (
        struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)
        + struct.pack("<IBBHQQ", 1, (1 << 4) | 2, 0, 1, caller_va, len(caller_insns) * 4)
        + struct.pack("<IBBHQQ", 1 + len("elf_caller") + 1, (1 << 4) | 2, 0, 1, callee_va, len(callee_insns) * 4)
    )

    # File layout:
    # 0x0000: ELF header + 2 PT_LOAD program headers
    # 0x1000: .text (va 0x10000)
    # 0x2000: .plt  (va 0x11000)
    # 0x3000: .rodata (va 0x12000)
    # 0x4000: .got.plt (va 0x20000)
    # 0x4100+: metadata sections + section header table
    meta_off = 0x4100
    parts: list[tuple[str, int, int, int, int, bytes, int, int, int]] = []
    # (name, sh_type, sh_flags, sh_addr, sh_off, raw, sh_link, sh_info, sh_entsize)
    cur = meta_off
    def _alloc(blob: bytes) -> int:
        nonlocal cur
        off = (cur + 7) & ~7
        cur = off + len(blob)
        return off

    dynsym_off = _alloc(dynsym)
    dynstr_off = _alloc(dynstr)
    rela_plt_off = _alloc(rela_plt)
    symtab_off = _alloc(symtab)
    strtab_off = _alloc(strtab)
    shstrtab_off = _alloc(shstrtab)
    shdr_off = (cur + 7) & ~7

    # Section indices:
    # 0: NULL, 1: .text, 2: .plt, 3: .rodata, 4: .got.plt, 5: .dynsym, 6: .dynstr, 7: .rela.plt, 8: .symtab, 9: .strtab, 10: .shstrtab
    shdrs = [
        struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack("<IIQQQQIIQQ", _shstr(".text"), 1, 0x6, text_va, 0x1000, len(text_buf), 0, 0, 16, 0),
        struct.pack("<IIQQQQIIQQ", _shstr(".plt"), 1, 0x6, plt_va, 0x2000, len(plt_buf), 0, 0, 16, 16),
        struct.pack("<IIQQQQIIQQ", _shstr(".rodata"), 1, 0x2, rodata_va, 0x3000, len(rodata_buf), 0, 0, 8, 0),
        struct.pack("<IIQQQQIIQQ", _shstr(".got.plt"), 1, 0x3, got_va, 0x4000, len(got_buf), 0, 0, 8, 8),
        struct.pack("<IIQQQQIIQQ", _shstr(".dynsym"), 11, 0x2, 0, dynsym_off, len(dynsym), 6, 1, 8, 24),
        struct.pack("<IIQQQQIIQQ", _shstr(".dynstr"), 3, 0x2, 0, dynstr_off, len(dynstr), 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", _shstr(".rela.plt"), 4, 0x2, 0, rela_plt_off, len(rela_plt), 5, 4, 8, 24),
        struct.pack("<IIQQQQIIQQ", _shstr(".symtab"), 2, 0x0, 0, symtab_off, len(symtab), 9, 1, 8, 24),
        struct.pack("<IIQQQQIIQQ", _shstr(".strtab"), 3, 0x0, 0, strtab_off, len(strtab), 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", _shstr(".shstrtab"), 3, 0x0, 0, shstrtab_off, len(shstrtab), 0, 0, 1, 0),
    ]

    phdr_off = 64
    phdrs = (
        struct.pack("<IIQQQQQQ", 1, 5, 0x1000, text_va, text_va, 0x2100, 0x2100, 0x1000)  # RX: text+plt+rodata
        + struct.pack("<IIQQQQQQ", 1, 6, 0x4000, got_va, got_va, 0x100, 0x100, 0x1000)    # RW: got.plt
    )
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,       # ET_DYN
        183,     # EM_AARCH64
        1,
        0,
        phdr_off,
        shdr_off,
        0,
        64,
        56,
        2,
        64,
        len(shdrs),
        10,      # e_shstrndx -> .shstrtab
    )

    buf = bytearray(shdr_off + len(shdrs) * 64)
    buf[0:64] = ehdr
    buf[64:64 + len(phdrs)] = phdrs
    buf[0x1000:0x1000 + len(text_buf)] = text_buf
    buf[0x2000:0x2000 + len(plt_buf)] = plt_buf
    buf[0x3000:0x3000 + len(rodata_buf)] = rodata_buf
    buf[0x4000:0x4000 + len(got_buf)] = got_buf
    buf[dynsym_off:dynsym_off + len(dynsym)] = dynsym
    buf[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    buf[rela_plt_off:rela_plt_off + len(rela_plt)] = rela_plt
    buf[symtab_off:symtab_off + len(symtab)] = symtab
    buf[strtab_off:strtab_off + len(strtab)] = strtab
    buf[shstrtab_off:shstrtab_off + len(shstrtab)] = shstrtab
    for i, sh in enumerate(shdrs):
        buf[shdr_off + i * 64:shdr_off + (i + 1) * 64] = sh

    out_path.write_bytes(bytes(buf))
    return {
        "caller": caller_va,
        "callee": callee_va,
        "plt_evp": plt_evp_va,
        "salt": salt_va,
        "ro_qword": ro_qword_va,
    }


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_macho_functions_xrefs_and_stub_disasm(tmp_path: Path) -> None:
    clear_binary_cache()
    clear_function_table_cache()
    macho_path = tmp_path / "synth_xhs.macho"
    addrs = _build_synthetic_macho(macho_path)

    # 1. mode="functions": LC_FUNCTION_STARTS parsing, enclosing lookup, range listing, and cache hit
    fn_res = inspect_binary_vmp(macho_path, mode="functions", target=hex(addrs["fn0"] + 0x14))
    assert fn_res["source"] == "LC_FUNCTION_STARTS"
    assert fn_res["totalFunctions"] == 3
    assert fn_res["function"] == {
        "start": hex(addrs["fn0"]),
        "end": hex(addrs["fn1"]),
        "size": 0x40,
        "name": f"sub_{addrs['fn0']:x}",
        "index": 0,
    }
    assert fn_res["prevFunction"] is None
    assert fn_res["nextFunction"]["name"] == "_fn1_named"

    # Cache populated per (path, mtime, size)
    st = macho_path.stat()
    ckey = (str(macho_path.resolve()), st.st_mtime_ns, st.st_size)
    assert ckey in _FUNC_TABLE_CACHE

    # Range query by end_va and by count
    rng = inspect_binary_vmp(macho_path, mode="functions", target=hex(addrs["fn0"]), end_va=hex(addrs["fn2"]))
    assert [f["start"] for f in rng["functions"]] == [hex(addrs["fn0"]), hex(addrs["fn1"])]
    assert rng["matchedCount"] == 2
    assert rng["truncated"] is False

    cnt_res = inspect_binary_vmp(macho_path, mode="functions", target=hex(addrs["fn1"]), count=2)
    assert [f["start"] for f in cnt_res["functions"]] == [hex(addrs["fn1"]), hex(addrs["fn2"])]

    # 2. mode="xrefs" one-shot string query (ADRP+ADD both adjacent & non-adjacent 3 insns apart!)
    xr_s1 = inspect_binary_vmp(macho_path, mode="xrefs", query="x-s-common")
    assert xr_s1["totalHits"] == 2
    assert [h["kind"] for h in xr_s1["xrefs"]] == ["adrp_add", "adrp_add"]
    assert [h["enclosing_func"]["start"] for h in xr_s1["xrefs"]] == [hex(addrs["fn0"]), hex(addrs["fn2"])]
    assert "x-s-common-secret" in (xr_s1["xrefs"][0]["target_preview"] or "")
    assert len(xr_s1["xrefs"][0]["disasm"]) == 2
    assert "adrp" in xr_s1["xrefs"][1]["disasm"][0] and "add" in xr_s1["xrefs"][1]["disasm"][1]

    # 3. mode="xrefs" ADR query
    xr_adr = inspect_binary_vmp(macho_path, mode="xrefs", query="nearby-adr")
    assert xr_adr["totalHits"] == 1
    assert xr_adr["xrefs"][0]["kind"] == "adr"
    assert xr_adr["xrefs"][0]["enclosing_func"]["start"] == hex(addrs["fn0"])

    # 4. mode="xrefs" Mach-O __cfstring indirection via one-shot query!
    xr_cf = inspect_binary_vmp(macho_path, mode="xrefs", query="cfstr-token")
    assert xr_cf["totalHits"] == 1
    assert xr_cf["xrefs"][0]["kind"] == "adrp_add"
    assert xr_cf["xrefs"][0]["target_va"] == hex(addrs["cfstr"])
    assert "CFString" in (xr_cf["xrefs"][0]["target_preview"] or "")
    assert xr_cf["xrefs"][0]["enclosing_func"]["name"] == "_fn1_named"

    # 5. mode="xrefs" comma-separated hex VAs for ADRP+LDR and ADRP+STR
    xr_multi = inspect_binary_vmp(
        macho_path,
        mode="xrefs",
        target=f"{hex(addrs['const_qword'])},{hex(addrs['global_slot'])}",
        xref_kind="data",
    )
    assert xr_multi["totalHits"] == 2
    assert {h["kind"] for h in xr_multi["xrefs"]} == {"adrp_ldr", "adrp_str"}

    # 6. mode="xrefs" call xrefs by stub symbol name (`_CCCrypt`), defined symbol (`_fn1_named`), and tail-call B (`fn2`)
    xr_cc = inspect_binary_vmp(macho_path, mode="xrefs", target="_CCCrypt", xref_kind="call")
    assert xr_cc["totalHits"] == 1
    assert xr_cc["xrefs"][0]["kind"] == "bl"
    assert xr_cc["xrefs"][0]["target_preview"] == "_CCCrypt"
    assert "_CCCrypt" in xr_cc["xrefs"][0]["disasm"][0]

    xr_fn2 = inspect_binary_vmp(macho_path, mode="xrefs", target=hex(addrs["fn2"]), xref_kind="call")
    assert xr_fn2["totalHits"] == 1
    assert xr_fn2["xrefs"][0]["kind"] == "b"
    assert xr_fn2["xrefs"][0]["enclosing_func"]["name"] == "_fn1_named"

    # 7. mode="disasm" automatic __stubs + __objc_stubs + defined symbol annotations
    dis0 = inspect_binary_vmp(macho_path, mode="disasm", target=hex(addrs["fn0"]), count=12)
    joined0 = "\n".join(dis0["lines"])
    assert "; _objc_msgSend" in joined0
    assert "; _CCCrypt" in joined0
    assert "; _fn1_named" in joined0

    dis2 = inspect_binary_vmp(macho_path, mode="disasm", target=hex(addrs["fn2"]), count=8)
    joined2 = "\n".join(dis2["lines"])
    assert "; objc_msgSend$signPayload:" in joined2

    # 8. numpy vs pure-Python fallback bit-for-bit parity check
    img = load_binary(macho_path)
    text_sec = next(s for s in img.sections if s.name == "__text")
    sec_raw = memoryview(img.data)[text_sec.fileoff:text_sec.fileoff + text_sec.size]
    d_targets = {addrs["s1"], addrs["s2"], addrs["cfstr"], addrs["const_qword"], addrs["global_slot"]}
    c_targets = {addrs["stub_msgsend"], addrs["stub_cccrypt"], addrs["fn1"], addrs["fn2"], addrs["objc_stub_sign"]}
    py_hits, py_trunc = _scan_section_xrefs_python(sec_raw, text_sec.vaddr, d_targets, c_targets, 100)
    assert py_trunc is False
    assert len(py_hits) == 11
    if _np is not None:
        np_hits, np_trunc = _scan_section_xrefs_numpy(sec_raw, text_sec.vaddr, d_targets, c_targets, 100)
        assert np_trunc == py_trunc
        assert np_hits == py_hits


def test_elf_functions_xrefs_and_bti_plt_disasm(tmp_path: Path) -> None:
    clear_binary_cache()
    clear_function_table_cache()
    elf_path = tmp_path / "synth_ks.so"
    addrs = _build_synthetic_elf(elf_path)

    # 1. mode="functions" ELF .symtab STT_FUNC + Unicorn runtime VA normalization
    fn_res = inspect_binary_vmp(elf_path, mode="functions", target=hex(0x1_0000_0000 + addrs["caller"] + 8))
    assert fn_res["source"] == "elf_symtab"
    assert fn_res["totalFunctions"] == 2
    assert fn_res["function"]["name"] == "elf_caller"
    assert fn_res["function"]["start"] == hex(addrs["caller"])
    assert fn_res["function"]["size"] == 28
    assert fn_res["normalizedFrom"] == hex(0x1_0000_0000 + addrs["caller"] + 8)

    # 2. mode="xrefs" ELF .rodata string query
    xr_salt = inspect_binary_vmp(elf_path, mode="xrefs", query="kuaishou-sig")
    assert xr_salt["totalHits"] == 1
    assert xr_salt["xrefs"][0]["kind"] == "adrp_add"
    assert xr_salt["xrefs"][0]["enclosing_func"]["name"] == "elf_caller"

    # 3. mode="xrefs" ELF ADRP+LDR + call to elf_callee + call to BTI-prefixed .plt stub EVP_DigestUpdate
    xr_ldr = inspect_binary_vmp(elf_path, mode="xrefs", target=hex(addrs["ro_qword"]), xref_kind="data")
    assert xr_ldr["totalHits"] == 1 and xr_ldr["xrefs"][0]["kind"] == "adrp_ldr"

    xr_callee = inspect_binary_vmp(elf_path, mode="xrefs", target="elf_callee", xref_kind="call")
    assert xr_callee["totalHits"] == 1 and xr_callee["xrefs"][0]["kind"] == "bl"

    xr_plt = inspect_binary_vmp(elf_path, mode="xrefs", target="EVP_DigestUpdate", xref_kind="call")
    assert xr_plt["totalHits"] == 1
    assert xr_plt["xrefs"][0]["kind"] == "bl"
    assert xr_plt["xrefs"][0]["target_va"] == hex(addrs["plt_evp"])
    assert xr_plt["xrefs"][0]["target_preview"] == "EVP_DigestUpdate"

    # 4. mode="disasm" annotates BOTH defined symbol and BTI-prefixed .plt import
    dis = inspect_binary_vmp(elf_path, mode="disasm", target="elf_caller", count=10)
    joined = "\n".join(dis["lines"])
    assert "; elf_callee" in joined
    assert "; EVP_DigestUpdate" in joined

    # 5. Pure-Python vs numpy parity on ELF
    img = load_binary(elf_path)
    text_sec = next(s for s in img.sections if s.name == ".text")
    sec_raw = memoryview(img.data)[text_sec.fileoff:text_sec.fileoff + text_sec.size]
    py_hits, _ = _scan_section_xrefs_python(
        sec_raw, text_sec.vaddr, {addrs["salt"], addrs["ro_qword"]}, {addrs["callee"], addrs["plt_evp"]}, 50
    )
    assert len(py_hits) == 4
    if _np is not None:
        np_hits, _ = _scan_section_xrefs_numpy(
            sec_raw, text_sec.vaddr, {addrs["salt"], addrs["ro_qword"]}, {addrs["callee"], addrs["plt_evp"]}, 50
        )
        assert np_hits == py_hits


def test_mcp_vmp_disasm_schema_and_dispatch_for_functions_and_xrefs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import decrypthub_vmp_core.binary_vmp as bvmp

    defs = vmp_tool_definitions(platform="ios")
    disasm_def = next(d for d in defs if d["name"] == "vmp_disasm")
    props = disasm_def["inputSchema"]["properties"]
    assert set(props["mode"]["enum"]) == {"disasm", "bytes", "symbols", "strings", "functions", "xrefs"}
    for key in ("query", "xref_kind", "end_va", "limit"):
        assert key in props

    macho_path = tmp_path / "mcp_test.macho"
    addrs = _build_synthetic_macho(macho_path)

    r_fn = dispatch_vmp_tool("vmp_disasm", {"path": str(macho_path), "mode": "functions", "target": hex(addrs["fn1"])})
    assert r_fn["ok"] is True
    assert r_fn["function"]["name"] == "_fn1_named"

    r_xr = dispatch_vmp_tool(
        "vmp_disasm",
        {"path": str(macho_path), "mode": "xrefs", "query": "x-s-common", "xref_kind": "data", "limit": 10},
    )
    assert r_xr["ok"] is True
    assert r_xr["totalHits"] == 2
    assert r_xr["xrefs"][0]["enclosing_func"]["start"] == hex(addrs["fn0"])

    # Verify end-to-end pure-Python fallback path when numpy is absent
    monkeypatch.setattr(bvmp, "_np", None)
    r_xr_py = dispatch_vmp_tool(
        "vmp_disasm",
        {"path": str(macho_path), "mode": "xrefs", "query": "cfstr-token", "xref_kind": "all", "limit": 10},
    )
    assert r_xr_py["ok"] is True
    assert r_xr_py["scanner"] == "python"
    assert r_xr_py["totalHits"] == 1
    assert r_xr_py["xrefs"][0]["target_va"] == hex(addrs["cfstr"])


def test_cff_jump_table_flattening_detector_and_numpy_python_parity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Verify OLLVM/CFF register-indexed jump-table dispatchers (`ldr [xBase, wIdx, uxtw #3]; add; br`
    and `ldrsw [xBase, xIdx, lsl #2]; add; br`) are clustered by enclosing function in `analyze_binary_vmp`.
    """
    import decrypthub_vmp_core.binary_vmp as bvmp

    clear_binary_cache()
    clear_function_table_cache()

    text_base = 0x100000000
    text_va = text_base + 0x1000
    fn_cff_va = text_va + 0x00
    fn_ldrsw_va = text_va + 0x80
    fn_plain_va = text_va + 0xC0

    # ARM64 encodings:
    # ldr x8, [x24, w8, uxtw #3]  -> size=3(11) 111 0 00 01 1 Rm=8 option=010(uxtw) S=1 10 Rn=24 Rt=8 = 0xF8685B08
    ldr_x8_x24_w8_uxtw3 = 0xF8685B08
    # add x8, x8, x9              -> 0x8B090108
    add_x8_x8_x9 = 0x8B090108
    # br x8                       -> 0xD61F0100
    br_x8 = 0xD61F0100
    # braa x8, x24                -> 0xD71F0918
    braa_x8_x24 = 0xD71F0918
    # ldrsw x8, [x23, x8, lsl #2] -> size=2(10) 111 0 00 10 1 Rm=8 option=011(lsl) S=1 10 Rn=23 Rt=8 = 0xB8A87AE8
    ldrsw_x8_x23_x8_lsl2 = 0xB8A87AE8
    # add x8, x23, x8             -> 0x8B0802E8
    add_x8_x23_x8 = 0x8B0802E8

    fn_cff_insns = [
        # 3x `ldr x8, [x24, w8, uxtw #3]; add x8, x8, x9; br x8` + 1x `braa x8, x24`
        ldr_x8_x24_w8_uxtw3, add_x8_x8_x9, br_x8, _NOP,
        ldr_x8_x24_w8_uxtw3, add_x8_x8_x9, br_x8, _NOP,
        ldr_x8_x24_w8_uxtw3, add_x8_x8_x9, br_x8, _NOP,
        ldr_x8_x24_w8_uxtw3, add_x8_x8_x9, braa_x8_x24, _RET,
    ]
    fn_ldrsw_insns = [
        ldrsw_x8_x23_x8_lsl2, add_x8_x23_x8, br_x8, _NOP,
        ldrsw_x8_x23_x8_lsl2, add_x8_x23_x8, br_x8, _RET,
    ]
    fn_plain_insns = [_NOP, _RET]

    text_buf = bytearray(0x100)
    text_buf[0x00:len(fn_cff_insns) * 4] = struct.pack(f"<{len(fn_cff_insns)}I", *fn_cff_insns)
    text_buf[0x80:0x80 + len(fn_ldrsw_insns) * 4] = struct.pack(f"<{len(fn_ldrsw_insns)}I", *fn_ldrsw_insns)
    text_buf[0xC0:0xC0 + len(fn_plain_insns) * 4] = struct.pack(f"<{len(fn_plain_insns)}I", *fn_plain_insns)

    linkedit_off = 0x2000
    fs_bytes = (
        _encode_uleb128(fn_cff_va - text_base)
        + _encode_uleb128(fn_ldrsw_va - fn_cff_va)
        + _encode_uleb128(fn_plain_va - fn_ldrsw_va)
        + b"\x00\x00\x00\x00"
    )
    sect_text = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text".ljust(16, b"\x00"),
        b"__TEXT".ljust(16, b"\x00"),
        text_va,
        len(text_buf),
        0x1000,
        2,
        0,
        0,
        0x80000400,
        0,
        0,
        0,
    )
    seg_text = struct.pack(
        "<II16sQQQQIIII",
        0x19,
        72 + 80,
        b"__TEXT".ljust(16, b"\x00"),
        text_base,
        0x2000,
        0,
        0x2000,
        5,
        5,
        1,
        0,
    ) + sect_text
    seg_linkedit = struct.pack(
        "<II16sQQQQIIII",
        0x19,
        72,
        b"__LINKEDIT".ljust(16, b"\x00"),
        text_base + 0x2000,
        0x1000,
        linkedit_off,
        len(fs_bytes),
        1,
        1,
        0,
        0,
    )
    lc_fs = struct.pack("<IIII", 0x26, 16, linkedit_off, len(fs_bytes))
    load_cmds = seg_text + seg_linkedit + lc_fs
    mach_hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 3, len(load_cmds), 0, 0)

    raw_img = bytearray(linkedit_off + len(fs_bytes))
    raw_img[0:32] = mach_hdr
    raw_img[32:32 + len(load_cmds)] = load_cmds
    raw_img[0x1000:0x1000 + len(text_buf)] = text_buf
    raw_img[linkedit_off:linkedit_off + len(fs_bytes)] = fs_bytes

    macho_path = tmp_path / "synth_ollvm_cff.macho"
    macho_path.write_bytes(bytes(raw_img))

    rep_np = analyze_binary_vmp(macho_path, use_cache=False, detail=True)
    assert rep_np["indirectBranchesTotal"] == 6
    assert rep_np["cffJumpTableTotalFunctions"] == 2
    cands = rep_np["cffJumpTableCandidates"]
    assert len(cands) == 2

    top0, top1 = cands[0], cands[1]
    assert top0["func_start"] == hex(fn_cff_va)
    assert top0["br_count"] == 4
    assert top0["jump_table_br_count"] == 4
    assert top0["pattern"] == "ldr_indexed_add_br"
    assert len(top0["sample_pcs"]) == 4
    assert any("br x8" in ln for ln in top0["sample_context"])

    assert top1["func_start"] == hex(fn_ldrsw_va)
    assert top1["br_count"] == 2
    assert top1["jump_table_br_count"] == 2
    assert top1["pattern"] == "ldrsw_indexed_add_br"

    # Parity check with pure-Python scanner fallback (`_np = None`)
    monkeypatch.setattr(bvmp, "_np", None)
    rep_py = analyze_binary_vmp(macho_path, use_cache=False, detail=True)
    assert rep_py["indirectBranchesTotal"] == rep_np["indirectBranchesTotal"]
    assert rep_py["cffJumpTableTotalFunctions"] == rep_np["cffJumpTableTotalFunctions"]
    assert rep_py["cffJumpTableCandidates"] == rep_np["cffJumpTableCandidates"]


def test_disasm_preview_distinguishes_cstr_from_raw_binary_bytes(tmp_path: Path) -> None:
    """Ensure `vmp_disasm` never formats 16 raw non-ASCII bytes as ambiguous `[hex]` next to C-strings."""
    clear_binary_cache()
    clear_function_table_cache()

    elf_path = tmp_path / "synth_rodata_preview.so"
    addrs = _build_synthetic_elf(elf_path)
    raw = bytearray(elf_path.read_bytes())

    # Patch `.rodata` (fileoff 0x3000, va 0x12000):
    # - 0x12010: printable C-string "46a8qpMw6643TDiV\0"
    # - 0x12040: 16 raw non-ASCII binary bytes (exact Wave-6C libcore.so regression case!)
    cstr_bytes = b"46a8qpMw6643TDiV\x00"
    bin16 = bytes.fromhex("aa92b639679b9d5e1e4e39458f990fc9")
    raw[0x3010:0x3010 + len(cstr_bytes)] = cstr_bytes
    raw[0x3040:0x3040 + len(bin16)] = bin16

    # Patch `.text` caller (fileoff 0x1000, va 0x10000) to do ADRP+ADD to both 0x12010 and 0x12040
    pc = addrs["caller"]
    insns = [
        _enc_adrp(0, pc, addrs["salt"]),
        _enc_add_imm(0, 0, addrs["salt"] & 0xFFF),
        _enc_adrp(1, pc + 8, addrs["ro_qword"]),
        _enc_add_imm(1, 1, addrs["ro_qword"] & 0xFFF),
        _RET,
    ]
    raw[0x1000:0x1000 + len(insns) * 4] = struct.pack(f"<{len(insns)}I", *insns)
    elf_path.write_bytes(bytes(raw))

    dis = inspect_binary_vmp(elf_path, mode="disasm", target="elf_caller", count=8)
    joined = "\n".join(dis["lines"])
    assert 'cstr="46a8qpMw6643TDiV"' in joined
    assert "bytes(16)=aa92b639679b9d5e1e4e39458f990fc9" in joined
    assert "[aa92b639" not in joined


def test_vmp_disasm_bidirectional_query_filter_alias(tmp_path: Path) -> None:
    """Verify `query` <-> `filter` bidirectional aliasing across strings/symbols/functions/xrefs."""
    clear_binary_cache()
    clear_function_table_cache()
    macho_path = tmp_path / "alias_test.macho"
    addrs = _build_synthetic_macho(macho_path)

    # 1. mode="strings" with `query` aliases cleanly to `filter`
    r_str = dispatch_vmp_tool("vmp_disasm", {"path": str(macho_path), "mode": "strings", "query": "x-s-common"})
    assert r_str["ok"] is True
    assert r_str["totalMatches"] == 1
    assert r_str["strings"][0]["value"] == "x-s-common-secret"

    # 2. mode="symbols" with `query` aliases cleanly to `filter`
    r_sym = dispatch_vmp_tool("vmp_disasm", {"path": str(macho_path), "mode": "symbols", "query": "fn1"})
    assert r_sym["ok"] is True
    assert [s["name"] for s in r_sym["symbols"]] == ["_fn1_named"]

    # 3. mode="functions" with `query` aliases cleanly to `filter`
    r_fn = dispatch_vmp_tool("vmp_disasm", {"path": str(macho_path), "mode": "functions", "query": "fn1"})
    assert r_fn["ok"] is True
    assert [f["name"] for f in r_fn["functions"]] == ["_fn1_named"]

    # 4. mode="xrefs" with `filter` (no `query`, no `target`) aliases cleanly to `query`
    r_xr = dispatch_vmp_tool("vmp_disasm", {"path": str(macho_path), "mode": "xrefs", "filter": "x-s-common"})
    assert r_xr["ok"] is True
    assert r_xr["totalHits"] == 2
    assert r_xr["query"] == "x-s-common"

    # 5. mode="xrefs" with explicit `target` does NOT treat `filter` as `query`
    r_xr_tgt = dispatch_vmp_tool(
        "vmp_disasm",
        {"path": str(macho_path), "mode": "xrefs", "target": hex(addrs["fn2"]), "xref_kind": "call", "filter": "x-s-common"},
    )
    assert r_xr_tgt["ok"] is True
    assert r_xr_tgt["totalHits"] == 1
    assert r_xr_tgt["xrefs"][0]["kind"] == "b"
    assert "query" not in r_xr_tgt


def test_live_pulled_slid_pac_macho_cfstring_and_selref_xrefs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Simulate a live-memory-pulled iOS ARM64e PAC Mach-O where section headers are unslid
    (`__TEXT=0x100000000`) while live pointers in `__cfstring` & `__objc_selrefs` carry
    runtime ASLR slide (`+0x2018000`) and top-16 PAC tags (`0xABCD...`).
    """
    import decrypthub_vmp_core.binary_vmp as bvmp

    clear_binary_cache()
    clear_function_table_cache()

    base_macho = tmp_path / "slid_pac_taobao.macho"
    addrs = _build_synthetic_macho(base_macho)
    raw = bytearray(base_macho.read_bytes())

    slide = 0x2018000
    pac_tag = 0xABCD << 48

    # Patch `__cfstring` entry (fileoff 0x4000, +16 = cstr_ptr) to slid + PAC-tagged pointer
    slid_s3 = pac_tag | (addrs["s3"] + slide)
    raw[0x4010:0x4018] = struct.pack("<Q", slid_s3)

    # Patch `__objc_selrefs` entry (fileoff 0x4100) to slid + PAC-tagged pointer to "signPayload:"
    sel_va = 0x100002100
    selrefs_va = 0x100004100
    slid_sel = pac_tag | (sel_va + slide)
    raw[0x4100:0x4108] = struct.pack("<Q", slid_sel)

    # Also add an `ADRP+LDR` to `selrefs_va` inside fn1 (replacing its trailing `b fn2`? No, place at fn2+0x18 before end!)
    # fn2 currently has 6 insns (0x60..0x74); add a direct ADRP+LDR x1, [x1, #selrefs_off] at fn2+0x18 (0x100001078)
    pc_sel = addrs["fn2"] + 0x18
    extra_insns = [
        _enc_adrp(1, pc_sel, selrefs_va),
        _enc_ldr_x(1, 1, selrefs_va & 0xFFF),
        _RET,
    ]
    raw[0x1000 + 0x78:0x1000 + 0x78 + len(extra_insns) * 4] = struct.pack(f"<{len(extra_insns)}I", *extra_insns)
    base_macho.write_bytes(bytes(raw))

    img = load_binary(base_macho)
    assert _infer_live_dump_slide(img) == slide
    assert img._live_dump_slide == slide

    # 1. One-shot `mode="xrefs"` for ObjC `@"cfstr-token-key"` resolves slid+PAC `__cfstring`
    xr_cf = inspect_binary_vmp(base_macho, mode="xrefs", query="cfstr-token")
    assert xr_cf["inferredSlide"] == hex(slide)
    assert xr_cf["totalHits"] == 1
    assert xr_cf["xrefs"][0]["kind"] == "adrp_add"
    assert xr_cf["xrefs"][0]["target_va"] == hex(addrs["cfstr"])
    assert "CFString" in (xr_cf["xrefs"][0]["target_preview"] or "")
    assert xr_cf["xrefs"][0]["enclosing_func"]["name"] == "_fn1_named"

    # 2. One-shot `mode="xrefs"` for ObjC selector `"signPayload:"` resolves slid+PAC `__objc_selrefs`
    xr_sel = inspect_binary_vmp(base_macho, mode="xrefs", query="signPayload:")
    assert xr_sel["inferredSlide"] == hex(slide)
    assert xr_sel["totalHits"] == 1
    assert xr_sel["xrefs"][0]["kind"] == "adrp_ldr"
    assert xr_sel["xrefs"][0]["target_va"] == hex(selrefs_va)
    assert xr_sel["xrefs"][0]["target_preview"] == "@selector(signPayload:)"

    # 3. `mode="disasm"` on fn2 still annotates `; objc_msgSend$signPayload:` through slid+PAC selref!
    dis2 = inspect_binary_vmp(base_macho, mode="disasm", target=hex(addrs["fn2"]), count=8)
    assert "; objc_msgSend$signPayload:" in "\n".join(dis2["lines"])

    # 4. Pure-Python fallback (`_np = None`) matches identically on slid+PAC binary
    monkeypatch.setattr(bvmp, "_np", None)
    xr_cf_py = inspect_binary_vmp(base_macho, mode="xrefs", query="cfstr-token")
    assert xr_cf_py["scanner"] == "python"
    assert xr_cf_py["inferredSlide"] == hex(slide)
    assert xr_cf_py["totalHits"] == 1
    assert xr_cf_py["xrefs"][0]["target_va"] == hex(addrs["cfstr"])

    xr_sel_py = inspect_binary_vmp(base_macho, mode="xrefs", query="signPayload:")
    assert xr_sel_py["totalHits"] == 1
    assert xr_sel_py["xrefs"][0]["target_va"] == hex(selrefs_va)


def test_disasm_continues_past_inline_data_words_and_kind_alias(tmp_path: Path) -> None:
    """Verify `vmp_disasm(mode='disasm')` emits `.word` for embedded invalid ARM64 words instead of
    stopping early, and `vmp_disasm(mode='xrefs', kind=...)` aliases `xref_kind`.
    """
    clear_binary_cache()
    clear_function_table_cache()

    macho_path = tmp_path / "inline_data_disasm.macho"
    addrs = _build_synthetic_macho(macho_path)
    raw = bytearray(macho_path.read_bytes())

    # Inject valid insns + 2 invalid ARM64 words + udf + trailing valid insns (bl _CCCrypt; ret) at fn0
    fn0 = addrs["fn0"]
    seq = [
        _NOP,
        0xFFFFFF63,  # invalid ARM64 inline literal (exact Taobao word!)
        0xDEFB6825,  # invalid ARM64 junk word
        0x000000A6,  # udf #0xa6
        _NOP,
        _enc_bl(fn0 + 20, addrs["stub_cccrypt"]),
        _RET,
    ]
    raw[0x1000:0x1000 + len(seq) * 4] = struct.pack(f"<{len(seq)}I", *seq)
    macho_path.write_bytes(bytes(raw))

    dis = dispatch_vmp_tool("vmp_disasm", {"path": str(macho_path), "mode": "disasm", "target": hex(fn0), "count": 7})
    assert dis["ok"] is True
    assert dis["instructionCount"] == 7
    assert dis["invalidWordCount"] == 2
    joined = "\n".join(dis["lines"])
    assert ".word 0xffffff63 ; inline data" in joined
    assert ".word 0xdefb6825 ; inline data" in joined
    assert "udf #0xa6 ; inline data (0x000000a6)" in joined
    assert "; _CCCrypt" in joined
    assert "ret" in dis["lines"][-1]

    # Verify `kind` alias works for `xref_kind`
    xr = dispatch_vmp_tool(
        "vmp_disasm",
        {"path": str(macho_path), "mode": "xrefs", "target": "_CCCrypt", "kind": "call"},
    )
    assert xr["ok"] is True
    assert xr["xrefKind"] == "call"
    assert xr["totalHits"] == 1
    assert xr["xrefs"][0]["kind"] == "bl"


def test_deflatten_indirect_jump_table_mba_and_csel_cff(tmp_path: Path) -> None:
    """Verify `deflatten_cff_function` recovers commercial indirect jump-table & MBA-computed `br` CFF:
    1. Taobao SecurityGuard-style `adr + ldrsw #lit + add/mvn/eor + [sp] key + br` with inline junk words.
    2. Xiaohongshu/Hikari-style `csel + ldr x8, [x24, w8, uxtw #3] + add key + br x8` 2-way encrypted table.
    """
    clear_binary_cache()
    clear_function_table_cache()

    macho_path = tmp_path / "commercial_indirect_cff.macho"
    addrs = _build_synthetic_macho(macho_path)
    raw = bytearray(macho_path.read_bytes())

    # --- Function A (at fn0 = 0x100001000): Taobao-style MBA computed `br` over inline `.word` junk ---
    # Exact Taobao sequence (offset 0x00..0x48):
    #   +0x00: mov w8, #0xb8             -> 0x52801708
    #   +0x04: str w8, [sp, #0x40]       -> 0xB90043E8
    #   +0x08: add x8, sp, #0x40         -> 0x910103E8
    #   +0x0c: adr x20, .+4              -> _enc_adr(20, fn0+0x0c, fn0+0x10)
    #   +0x10: ldrsw x22, #lit (+0x30)   -> 0x98000000 | (((0x20 >> 2) & 0x7FFFF) << 5) | 22 = 0x98000116
    #   +0x14: add x22, x22, #0x10       -> _enc_add_imm(22, 22, 0x10)
    #   +0x18: mvn x22, x22              -> 0xAA3603F6
    #   +0x1c: ldrsw x13, [x8]           -> 0xB980010D
    #   +0x20: eor x22, x22, x13         -> 0xCA0D02D6
    #   +0x24: add x20, x20, x22         -> 0x8B160294
    #   +0x28: br x20                    -> _enc_br(20)
    #   +0x2c: .word 0xdefb6825 (junk)
    #   +0x30: .word 0xffffff63 (literal: s32(-157); ~(-157+16)^0xb8 = 0x8c^0xb8 = 0x34 -> fn0+0x10+0x34 = fn0+0x44!)
    #   +0x34..+0x40: junk words
    #   +0x44: bl _CCCrypt ; ret
    fn0 = addrs["fn0"]
    seq_a = [
        0x52801708,
        0xB90043E8,
        0x910103E8,
        _enc_adr(20, fn0 + 0x0C, fn0 + 0x10),
        0x98000116,  # ldrsw x22, pc+0x20 (fn0+0x30)
        _enc_add_imm(22, 22, 0x10),
        0xAA3603F6,  # mvn x22, x22
        0xB980010D,  # ldrsw x13, [x8]
        0xCA0D02D6,  # eor x22, x22, x13
        0x8B160294,  # add x20, x20, x22
        _enc_br(20),
        0xDEFB6825,  # junk
        0xFFFFFF63,  # inline literal
        0xE23FECE9,  # junk
        0x000000A6,  # udf junk
        0xBA97C441,  # junk
        0x6603F02D,  # junk
        _enc_bl(fn0 + 0x44, addrs["stub_cccrypt"]),
        _RET,
    ]
    raw[0x1000:0x1000 + len(seq_a) * 4] = struct.pack(f"<{len(seq_a)}I", *seq_a)

    # --- Function B (at 0x100001080): Xiaohongshu-style `csel` + encrypted 64-bit jump table ---
    # Store 2 encrypted 64-bit entries in __const at 0x100002240 (fileoff 0x2240), decrypt key = +0x1234:
    fn_b = 0x100001080
    tab_va = 0x100002240
    blk_t0 = fn_b + 0x30  # calls _objc_msgSend; ret
    blk_t1 = fn_b + 0x40  # calls _CCCrypt; ret
    enc_key = 0x1234
    raw[0x2240:0x2250] = struct.pack("<QQ", blk_t0 - enc_key, blk_t1 - enc_key)

    seq_b = [
        _enc_adrp(24, fn_b + 0x00, tab_va),
        _enc_add_imm(24, 24, tab_va & 0xFFF),
        0x52800008,  # mov w8, #0
        0x52800029,  # mov w9, #1
        0x1A881128,  # csel w8, w9, w8, ne
        0xF8685B08,  # ldr x8, [x24, w8, uxtw #3]
        _enc_add_imm(8, 8, enc_key),  # Wait: 0x1234 > 0xFFF -> use mov w9, #0x1234; add x8, x8, x9!
        _NOP,
        _NOP,
        _NOP,
        _NOP,
        _NOP,
        # +0x30 (blk_t0)
        _enc_bl(blk_t0, addrs["stub_msgsend"]),
        _RET,
        _NOP,
        _NOP,
        # +0x40 (blk_t1)
        _enc_bl(blk_t1, addrs["stub_cccrypt"]),
        _RET,
    ]
    seq_b[6] = 0x52824689  # mov w9, #0x1234
    seq_b[7] = 0x8B090108  # add x8, x8, x9
    seq_b[8] = _enc_br(8)
    raw[0x1080:0x1080 + len(seq_b) * 4] = struct.pack(f"<{len(seq_b)}I", *seq_b)
    macho_path.write_bytes(bytes(raw))

    out_dir_a = tmp_path / "out_a"
    rep_a = deflatten_cff_function(macho_path, hex(fn0), out_dir=out_dir_a)
    assert rep_a["cffDetected"] is True
    assert rep_a["cffStyle"] == "indirect_jump_table"
    assert rep_a["resolvedIndirectBranchCount"] == 1
    assert rep_a["indirectDispatchers"][0]["targets"] == [hex(fn0 + 0x44)]
    assert rep_a["realBlockCount"] == 2
    assert rep_a["totalCalls"] == 1
    assert rep_a["resolvedCalls"][0]["symbol"] == "_CCCrypt"
    assert (out_dir_a / "apply_deflatten_ida.py").is_file()

    rep_b = deflatten_cff_function(macho_path, hex(fn_b))
    assert rep_b["cffDetected"] is True
    assert rep_b["cffStyle"] == "indirect_jump_table"
    assert rep_b["resolvedIndirectBranchCount"] == 1
    assert rep_b["indirectDispatchers"][0]["method"] == "tail_csel_fork"
    assert set(rep_b["indirectDispatchers"][0]["targets"]) == {hex(blk_t0), hex(blk_t1)}
    assert rep_b["realBlockCount"] == 3
    assert {c["symbol"] for c in rep_b["resolvedCalls"]} == {"_objc_msgSend", "_CCCrypt"}
