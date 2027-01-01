"""Sanitized regression tests for Android 15 / real-world ARM64 .so hardening fixes.

Uses pure synthetic ELF64 binaries and tiny raw ARM64 code snippets (zero third-party
binaries or proprietary data) to lock down:
1. Signed negative R_AARCH64_RELATIVE addends (both .rela.dyn and APS2 packed relocations).
2. .init_array reconciliation via R_AARCH64_ABS64 referencing local defined symbols.
3. STT_GNU_IFUNC (pyelftools 'STT_LOOS' / type 10) resolution with Bionic __ifunc_arg_t.
4. Bionic ARM64 negative-offset TLS slot TLS_SLOT_BIONIC_TLS at [TPIDR_EL0, #-8].
5. Rust Hybrid bidirectional D0..D7 floating-point register sync & user ARM64 helper code
   placed beyond wb._stub_cursor (e.g., qsort comparator callbacks).
6. Android 15 libc/Bionic stubs (sprintf, __sprintf_chk, deterministic rand/srand,
   _Exit/exit clean stop, __loader_shared_globals) and ro.arch='arm64' property.
"""
from __future__ import annotations

import math
import struct
from pathlib import Path

import pytest
from unicorn import UC_PROT_ALL, arm64_const as A

from decrypthub_vmp_core import (
    Arm64EmuWorkbench,
    dispatch_vmp_tool,
    get_native_status,
    load_binary,
)
from decrypthub_vmp_core.binary_loader import (
    LoadedImage,
    _apply_aps2_raw_helper,
    clear_binary_cache,
)
from decrypthub_vmp_core.os.android.properties import AndroidSystemProperties


def _encode_sleb128(val: int) -> bytes:
    out = bytearray()
    more = True
    while more:
        byte = val & 0x7F
        val >>= 7
        if (val == 0 and (byte & 0x40) == 0) or (val == -1 and (byte & 0x40) != 0):
            more = False
        else:
            byte |= 0x80
        out.append(byte)
    return bytes(out)


def _encode_adr(rd: int, delta: int) -> int:
    imm = delta & 0x1FFFFF
    immlo = imm & 0x3
    immhi = (imm >> 2) & 0x7FFFF
    return (immlo << 29) | (0x10 << 24) | (immhi << 5) | (rd & 0x1F)


def _build_hardening_elf(
    code_bytes: bytes,
    *,
    data_bytes: bytes = b"\x00" * 0x100,
    init_array_raw: bytes = b"",
    symbols: list[tuple[str, int, int]] | None = None,
    relas: list[tuple[int, int, int]] | None = None,
    code_va: int = 0x1000,
    data_va: int = 0x2000,
) -> bytes:
    """Build a synthetic ARM64 ELF64 shared object with custom .dynsym st_info, .rela.dyn, and .init_array."""
    code_off = 0x1000
    data_off = 0x2000
    meta_off = 0x3000

    # .dynstr & .dynsym (symbol tuples: (name, va, st_info))
    dynstr = bytearray(b"\x00")
    sym_entries = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)]
    for sname, sva, st_info in (symbols or []):
        name_off = len(dynstr)
        dynstr.extend(sname.encode("utf-8") + b"\x00")
        shndx = 1 if sva < data_va else 2
        sym_entries.append(struct.pack("<IBBHQQ", name_off, st_info, 0, shndx, sva, 16))
    dynsym_bytes = b"".join(sym_entries)
    dynstr_bytes = bytes(dynstr)

    # .rela.dyn: (r_offset, r_info, r_addend signed int64)
    rela_bytes = b"".join(struct.pack("<QQq", r_off, r_info, r_add) for r_off, r_info, r_add in (relas or []))

    # Place .init_array at the start of .data if present
    data_buf = bytearray(data_bytes)
    if init_array_raw:
        if len(data_buf) < len(init_array_raw):
            data_buf.extend(b"\x00" * (len(init_array_raw) - len(data_buf)))
        data_buf[: len(init_array_raw)] = init_array_raw

    # Section string table
    shstr_names = [b"", b".text", b".data", b".dynsym", b".dynstr", b".rela.dyn", b".init_array", b".shstrtab"]
    shstr_offs: dict[bytes, int] = {}
    shstrtab = bytearray()
    for nm in shstr_names:
        shstr_offs[nm] = len(shstrtab)
        shstrtab.extend(nm + b"\x00")
    shstrtab_bytes = bytes(shstrtab)

    dynstr_off = meta_off
    dynsym_off = (dynstr_off + len(dynstr_bytes) + 7) & ~7
    rela_off = (dynsym_off + len(dynsym_bytes) + 7) & ~7
    shstr_off = (rela_off + len(rela_bytes) + 7) & ~7
    shdr_off = (shstr_off + len(shstrtab_bytes) + 7) & ~7

    ehdr = struct.pack(
        "<4sBBBB8sHHIQQQIHHHHHH",
        b"\x7fELF", 2, 1, 1, 0, b"\x00" * 8,
        3, 183, 1, code_va, 64, shdr_off, 0, 64, 56, 2, 64, 8, 7,
    )
    ph_code = struct.pack("<IIQQQQQQ", 1, 5, code_off, code_va, code_va, len(code_bytes), max(len(code_bytes), 0x1000), 0x1000)
    ph_data = struct.pack("<IIQQQQQQ", 1, 6, data_off, data_va, data_va, len(data_buf), max(len(data_buf), 0x1000), 0x1000)

    def _shdr(name_key: bytes, sh_type: int, flags: int, addr: int, off: int, size: int, link: int = 0, entsize: int = 0) -> bytes:
        return struct.pack("<IIQQQQIIQQ", shstr_offs[name_key], sh_type, flags, addr, off, size, link, 0, 8, entsize)

    shdrs = b"".join([
        _shdr(b"", 0, 0, 0, 0, 0),
        _shdr(b".text", 1, 0x6, code_va, code_off, len(code_bytes)),
        _shdr(b".data", 1, 0x3, data_va, data_off, len(data_buf)),
        _shdr(b".dynsym", 11, 0x2, 0, dynsym_off, len(dynsym_bytes), link=4, entsize=24),
        _shdr(b".dynstr", 3, 0x2, 0, dynstr_off, len(dynstr_bytes)),
        _shdr(b".rela.dyn", 4, 0x2, 0, rela_off, len(rela_bytes), link=3, entsize=24),
        _shdr(b".init_array", 14, 0x3, data_va, data_off, len(init_array_raw), entsize=8),
        _shdr(b".shstrtab", 3, 0, 0, shstr_off, len(shstrtab_bytes)),
    ])

    blob = bytearray(shdr_off + len(shdrs))
    blob[0:64] = ehdr
    blob[64:120] = ph_code
    blob[120:176] = ph_data
    blob[code_off:code_off + len(code_bytes)] = code_bytes
    blob[data_off:data_off + len(data_buf)] = data_buf
    blob[dynstr_off:dynstr_off + len(dynstr_bytes)] = dynstr_bytes
    blob[dynsym_off:dynsym_off + len(dynsym_bytes)] = dynsym_bytes
    blob[rela_off:rela_off + len(rela_bytes)] = rela_bytes
    blob[shstr_off:shstr_off + len(shstrtab_bytes)] = shstrtab_bytes
    blob[shdr_off:shdr_off + len(shdrs)] = shdrs
    return bytes(blob)


def test_negative_relative_relocation_preserved_in_rela_and_aps2(tmp_path: Path) -> None:
    """Negative signed R_AARCH64_RELATIVE addends must not be dropped by ELF or APS2 parsers."""
    clear_binary_cache()
    code = struct.pack("<I", 0xD65F03C0)  # ret
    neg_addend = -0x1000
    pos_addend = 0x1000
    elf_path = tmp_path / "neg_rel.so"
    elf_path.write_bytes(
        _build_hardening_elf(
            code,
            relas=[
                (0x2010, 1027, pos_addend),  # R_AARCH64_RELATIVE positive
                (0x2018, 1027, neg_addend),  # R_AARCH64_RELATIVE negative
            ],
        )
    )
    img = load_binary(elf_path, use_cache=False)
    assert img.relatives[0x2010] == pos_addend
    assert img.relatives[0x2018] == neg_addend

    wb = Arm64EmuWorkbench(enable_patch_overlay=False)
    wb.load_image(elf_path)
    got_pos = struct.unpack("<Q", bytes(wb.uc.mem_read(wb.image_slide + 0x2010, 8)))[0]
    got_neg = struct.unpack("<Q", bytes(wb.uc.mem_read(wb.image_slide + 0x2018, 8)))[0]
    assert got_pos == ((wb.image_slide + pos_addend) & 0xFFFFFFFFFFFFFFFF)
    assert got_neg == ((wb.image_slide + neg_addend) & 0xFFFFFFFFFFFFFFFF)

    # Also verify APS2 packed relocation helper preserves negative R_AARCH64_RELATIVE addends
    aps2_raw = b"APS2" + b"".join([
        _encode_sleb128(1),       # num_relocs
        _encode_sleb128(0x2020),  # initial r_offset
        _encode_sleb128(1),       # group_size
        _encode_sleb128(1 | 2 | 4 | 8),  # grouped info, offset_delta, addend, has_addend
        _encode_sleb128(0),       # group_offset_delta
        _encode_sleb128(1027),    # R_AARCH64_RELATIVE
        _encode_sleb128(-0x280),  # negative delta_addend
    ])
    dummy = LoadedImage(path=str(elf_path), fmt="elf", data=b"")
    _apply_aps2_raw_helper(dummy, aps2_raw, lambda _i: "")
    assert dummy.relatives[0x2020] == -0x280


def test_init_array_reconciled_from_abs64_local_symbol(tmp_path: Path) -> None:
    """Zero-initialized .init_array slots populated by R_AARCH64_ABS64 to a local symbol must run."""
    clear_binary_cache()
    # my_ctor at 0x1000: write 0x1337 into data_va + 0x20 (0x2020)
    ctor_code = struct.pack(
        "<IIII",
        0x528266E8,                   # movz w8, #0x1337
        _encode_adr(9, 0x2020 - 0x1004),  # adr x9, 0x2020
        0xB9000128,                   # str w8, [x9]
        0xD65F03C0,                   # ret
    )
    elf_path = tmp_path / "abs64_init.so"
    elf_path.write_bytes(
        _build_hardening_elf(
            ctor_code,
            init_array_raw=b"\x00" * 8,  # zero in file, populated by R_AARCH64_ABS64 reloc
            symbols=[("my_ctor", 0x1000, 0x12)],  # sym index 1
            relas=[(0x2000, (1 << 32) | 257, 0)],  # R_AARCH64_ABS64 -> sym 1 (my_ctor)
        )
    )
    img = load_binary(elf_path, use_cache=False)
    assert img.init_array == [0x1000]

    wb = Arm64EmuWorkbench(enable_patch_overlay=False)
    wb.load_image(elf_path)
    init_res = wb.run_init_arrays()
    assert init_res["executed"] == 1
    written = struct.unpack("<I", bytes(wb.uc.mem_read(wb.image_slide + 0x2020, 4)))[0]
    assert written == 0x1337


@pytest.mark.parametrize("use_native", [False, True])
def test_stt_gnu_ifunc_bionic_arg_resolution(tmp_path: Path, use_native: bool) -> None:
    """STT_GNU_IFUNC (pyelftools 'STT_LOOS'/10) must resolve via Bionic __ifunc_arg_t in both modes."""
    if use_native and not get_native_status().get("available"):
        pytest.skip("Rust native accelerator DLL not available")
    clear_binary_cache()
    # Resolver at 0x1000: checks [x1, #0x12] == 0 and *(u64*)x1 == 32, returns address of impl (0x1024)
    # Impl at 0x1024: add x0, x0, #7; ret
    code = struct.pack(
        "<IIIIIIIIIII",
        0x39404829,  # 0x00: ldrb w9, [x1, #0x12]
        0xF9400028,  # 0x04: ldr x8, [x1]
        0xD1008108,  # 0x08: sub x8, x8, #32
        0xAA090108,  # 0x0c: orr x8, x8, x9
        _encode_adr(0, 0x24 - 0x10),  # 0x10: adr x0, impl (0x1024)
        0xB5000048,  # 0x14: cbnz x8, +8 (0x101c)
        0xD65F03C0,  # 0x18: ret
        0xAA1F03E0,  # 0x1c: mov x0, xzr
        0xD65F03C0,  # 0x20: ret
        0x91001C00,  # 0x24 (impl): add x0, x0, #7
        0xD65F03C0,  # 0x28: ret
    )
    elf_path = tmp_path / "ifunc_test.so"
    # st_info = (STB_GLOBAL << 4) | STT_GNU_IFUNC(10) = 0x1A
    elf_path.write_bytes(
        _build_hardening_elf(
            code,
            symbols=[("my_ifunc_fn", 0x1000, 0x1A)],
        )
    )
    img = load_binary(elf_path, use_cache=False)
    assert "my_ifunc_fn" in img.ifunc_symbols

    wb = Arm64EmuWorkbench(enable_patch_overlay=False)
    wb.load_image(elf_path)
    resolved = wb.resolve_symbol("my_ifunc_fn")
    assert resolved == wb.image_slide + 0x1024

    res = wb.run_call("my_ifunc_fn", [35], use_native=use_native, scan_aes_schedules=False)
    assert res["stopReason"] == "returned"
    assert res["returnX0"] == 42


@pytest.mark.parametrize("use_native", [False, True])
def test_bionic_negative_tls_slot_bionic_tls(use_native: bool) -> None:
    """AOSP Android 10-15 Bionic pthread_setspecific reads bionic_tls* from [TPIDR_EL0, #-8]."""
    if use_native and not get_native_status().get("available"):
        pytest.skip("Rust native accelerator DLL not available")
    wb = Arm64EmuWorkbench(enable_patch_overlay=False)
    code_va = 0x20000000
    wb.uc.mem_map(code_va, 0x1000, UC_PROT_ALL)
    # mrs x10, tpidr_el0; ldur x10, [x10, #-8]; stp x0, x1, [x10, #0x10]; ldr x0, [x10, #0x10]; ret
    code = struct.pack("<IIIII", 0xD53BD04A, 0xF85F814A, 0xA9010540, 0xF9400940, 0xD65F03C0)
    wb.uc.mem_write(code_va, code)

    res = wb.run_call(code_va, [0xCAFEBABE12345678, 0x99], use_native=use_native, scan_aes_schedules=False)
    assert res["stopReason"] == "returned"
    assert res["returnX0"] == 0xCAFEBABE12345678


@pytest.mark.parametrize("use_native", [False, True])
def test_fp_d0_d7_sync_and_user_helper_code_beyond_stub_cursor(use_native: bool) -> None:
    """Rust Hybrid must sync D0..D7 bidirectionally and allow user ARM64 callbacks past _stub_cursor."""
    if use_native and not get_native_status().get("available"):
        pytest.skip("Rust native accelerator DLL not available")
    wb = Arm64EmuWorkbench(enable_patch_overlay=False)
    code_va = 0x20000000
    wb.uc.mem_map(code_va, 0x1000, UC_PROT_ALL)

    # 1) Floating-point D0 + D1 -> D0 (fadd d0, d0, d1; ret)
    wb.uc.mem_write(code_va, struct.pack("<II", 0x1E612800, 0xD65F03C0))
    wb.uc.reg_write(A.UC_ARM64_REG_D0, struct.unpack("<Q", struct.pack("<d", 1.5))[0])
    wb.uc.reg_write(A.UC_ARM64_REG_D1, struct.unpack("<Q", struct.pack("<d", 2.75))[0])
    r_fp = wb.run_call(code_va, [], use_native=use_native, scan_aes_schedules=False)
    assert r_fp["stopReason"] == "returned"
    got_d0 = struct.unpack("<d", struct.pack("<Q", wb.uc.reg_read(A.UC_ARM64_REG_D0) & 0xFFFFFFFFFFFFFFFF))[0]
    assert math.isclose(got_d0, 4.25, rel_tol=1e-12)

    # 2) User ARM64 callback placed past _stub_cursor (like qsort comparator): must NOT be treated as a stub
    caller_va = code_va + 0x100
    wb.uc.mem_write(
        caller_va,
        struct.pack("<IIII", 0xA9BF7BFD, 0xD63F0040, 0xA8C17BFD, 0xD65F03C0),  # stp; blr x2; ldp; ret
    )
    user_cb_va = wb._stub_cursor + 0x1000
    wb.uc.mem_write(user_cb_va, struct.pack("<II", 0x8B010000, 0xD65F03C0))  # add x0, x0, x1; ret
    r_cb = wb.run_call(caller_va, [19, 23, user_cb_va], use_native=use_native, scan_aes_schedules=False)
    assert r_cb["stopReason"] == "returned"
    assert r_cb["returnX0"] == 42


def test_android15_hardening_stubs_and_ro_arch_property() -> None:
    """Verify sprintf, __sprintf_chk, deterministic rand/srand, _Exit, __loader_shared_globals, and ro.arch."""
    assert AndroidSystemProperties().get("ro.arch") == "arm64"

    wb = Arm64EmuWorkbench(enable_patch_overlay=False)
    # 1) sprintf & __sprintf_chk
    buf = wb.malloc(64)
    fmt = wb.alloc_cstr("k=%d:%s")
    val_s = wb.alloc_cstr("ok")
    r_sp = wb.run_call(wb._get_or_create_stub("sprintf"), [buf, fmt, 7, val_s], scan_aes_schedules=False)
    assert r_sp["stopReason"] == "returned"
    assert r_sp["returnX0"] == 6
    assert wb.read_cstr(buf) == b"k=7:ok"

    buf2 = wb.malloc(64)
    r_chk = wb.run_call(wb._get_or_create_stub("__sprintf_chk"), [buf2, 0, 64, fmt, 9, val_s], scan_aes_schedules=False)
    assert r_chk["stopReason"] == "returned"
    assert wb.read_cstr(buf2) == b"k=9:ok"

    # 2) deterministic srand + rand
    srand_va = wb._get_or_create_stub("srand")
    rand_va = wb._get_or_create_stub("rand")
    wb.run_call(srand_va, [12345], scan_aes_schedules=False)
    v1 = wb.run_call(rand_va, [], scan_aes_schedules=False)["returnX0"]
    wb.run_call(srand_va, [12345], scan_aes_schedules=False)
    v2 = wb.run_call(rand_va, [], scan_aes_schedules=False)["returnX0"]
    assert v1 == v2 and 0 <= v1 <= 0x7FFFFFFF

    # 3) __loader_shared_globals returns struct with valid null-terminated string ptr at +0x418
    r_lsg = wb.run_call(wb._get_or_create_stub("__loader_shared_globals"), [], scan_aes_schedules=False)
    lsg_ptr = r_lsg["returnX0"]
    assert lsg_ptr >= 0x10000
    sentinel_ptr = struct.unpack("<Q", bytes(wb.uc.mem_read(lsg_ptr + 0x418, 8)))[0]
    assert sentinel_ptr >= 0x10000
    assert wb.read_cstr(sentinel_ptr) == b""

    # 4) _Exit stops execution cleanly instead of falling through to unmapped code
    exit_va = wb._get_or_create_stub("_Exit")
    caller_va = 0x20000000
    wb.uc.mem_map(caller_va, 0x1000, UC_PROT_ALL)
    # blr x0; brk #0 (brk must NEVER execute if _Exit stops cleanly)
    wb.uc.mem_write(caller_va, struct.pack("<II", 0xD63F0000, 0xD4200000))
    r_exit = wb.run_call(caller_va, [exit_va], scan_aes_schedules=False)
    assert r_exit["stopReason"] != "uc_error"
    assert r_exit.get("error") is None


def test_decompile_android_stack_protector_strong_folds_canary(tmp_path: Path) -> None:
    """Native decompiler must handle `MRS Xt, TPIDR_EL0` + `-fstack-protector-strong` canary
    checks, fold them out completely, simplify MBA, and pass 20/20 bit-exact verification."""
    if not get_native_status(force_refresh=True).get("available"):
        pytest.skip("Rust native accelerator DLL not available")
    clear_binary_cache()
    code = struct.pack(
        "<IIIIIIIIIIIIII",
        0xD10083FF,  # 0x00: sub sp, sp, #32
        0xD53BD048,  # 0x04: mrs x8, tpidr_el0
        0xF9401509,  # 0x08: ldr x9, [x8, #0x28]
        0xF9000BE9,  # 0x0c: str x9, [sp, #16]
        0xCA010003,  # 0x10: eor x3, x0, x1
        0x8A010004,  # 0x14: and x4, x0, x1
        0x8B040460,  # 0x18: add x0, x3, x4, lsl #1   (MBA: x0 + x1)
        0xF9400BEA,  # 0x1c: ldr x10, [sp, #16]
        0xF9401509,  # 0x20: ldr x9, [x8, #0x28]
        0xEB09015F,  # 0x24: cmp x10, x9
        0x54000061,  # 0x28: b.ne +12 (0x34 fail)
        0x910083FF,  # 0x2c: add sp, sp, #32
        0xD65F03C0,  # 0x30: ret
        0xD4200000,  # 0x34: brk #0
    )
    elf_path = tmp_path / "stack_canary.so"
    elf_path.write_bytes(_build_hardening_elf(code, symbols=[("protected_add", 0x1000, 0x12)]))

    rep = dispatch_vmp_tool(
        "vmp_analyze_trace",
        {
            "mode": "decompile_native",
            "binary": str(elf_path),
            "symbol": "protected_add",
            "param_count": 2,
            "verify_vectors": 20,
        },
    )
    assert rep["ok"] is True, rep
    assert rep["bitExactVerified"] is True, rep
    assert rep["vectorsPassed"] == 20
    assert rep.get("unknownInsnsCount", 0) == 0
    assert "arg0 + arg1" in rep["cCode"] or "arg1 + arg0" in rep["cCode"], rep["cCode"]


def test_decompile_ios_arm64e_pac_nested_helper_retab_retaa(tmp_path: Path) -> None:
    """Native decompiler must decode iOS arm64e PAC instructions (PACIBSP/PACIASP/RETAB/RETAA)
    so nested helper returns via RETAB/RETAA lift cleanly with 0 unknown instructions and 20/20 parity."""
    if not get_native_status(force_refresh=True).get("available"):
        pytest.skip("Rust native accelerator DLL not available")
    clear_binary_cache()
    code = struct.pack(
        "<IIIIIIIIII",
        0xD503237F,  # 0x00 (entry):  pacibsp
        0xA9BF7BFD,  # 0x04:          stp x29, x30, [sp, #-16]!
        0x94000004,  # 0x08:          bl +16 (0x18 helper)
        0x91001400,  # 0x0c:          add x0, x0, #5
        0xA8C17BFD,  # 0x10:          ldp x29, x30, [sp], #16
        0xD65F0FFF,  # 0x14:          retab
        0xD503233F,  # 0x18 (helper): paciasp
        0xCA010000,  # 0x1c:          eor x0, x0, x1
        0x91002400,  # 0x20:          add x0, x0, #9
        0xD65F0BFF,  # 0x24:          retaa
    )
    elf_path = tmp_path / "ios_pac.so"
    elf_path.write_bytes(_build_hardening_elf(code, symbols=[("pac_entry", 0x1000, 0x12)]))

    rep = dispatch_vmp_tool(
        "vmp_analyze_trace",
        {
            "mode": "decompile_native",
            "binary": str(elf_path),
            "symbol": "pac_entry",
            "param_count": 2,
            "verify_vectors": 20,
        },
    )
    assert rep["ok"] is True, rep
    assert rep["bitExactVerified"] is True, rep
    assert rep["vectorsPassed"] == 20
    assert rep.get("unknownInsnsCount", 0) == 0


def test_decompile_native_and_probe_crypto_honor_run_init_arrays(tmp_path: Path) -> None:
    """Both `vmp_analyze_trace(mode='decompile_native', run_init_arrays=True)` and
    `vmp_probe_crypto(run_init_arrays=True)` must observe `.init_array`-decrypted globals."""
    if not get_native_status(force_refresh=True).get("available"):
        pytest.skip("Rust native accelerator DLL not available")
    clear_binary_cache()
    # 0x1000: init_secret() -> writes 0x55AA1122 to data_va+0x20 (0x2020)
    init_code = struct.pack(
        "<IIIII",
        0x52822448,                        # movz w8, #0x1122
        0x72AAB548,                        # movk w8, #0x55aa, lsl #16
        _encode_adr(9, 0x2020 - 0x1008),   # adr x9, 0x2020
        0xB9000128,                        # str w8, [x9]
        0xD65F03C0,                        # ret
    )
    # 0x1020: secret_mix(arg0) -> (w0 ^ *(u32*)0x2020) + 0x10
    mix_code = struct.pack(
        "<IIIII",
        _encode_adr(9, 0x2020 - 0x1020),   # adr x9, 0x2020
        0xB9400128,                        # ldr w8, [x9]
        0x4A080000,                        # eor w0, w0, w8
        0x11004000,                        # add w0, w0, #0x10
        0xD65F03C0,                        # ret
    )
    # 0x1040: secret_xor_buf(in_ptr=x0, len=x1, ts=x2, nonce=x3, dev=x4, out_ptr=x5)
    xor_code = struct.pack(
        "<IIIIIIIIIIII",
        _encode_adr(9, 0x2020 - 0x1040),   # 0x40: adr x9, 0x2020
        0x39400128,                        # 0x44: ldrb w8, [x9] (0x22)
        0xD280000A,                        # 0x48: mov x10, #0
        0xEB01015F,                        # 0x4c: cmp x10, x1
        0x540000C2,                        # 0x50: b.hs +24 (0x68)
        0x386A680B,                        # 0x54: ldrb w11, [x0, x10]
        0x4A08016B,                        # 0x58: eor w11, w11, w8
        0x382A68AB,                        # 0x5c: strb w11, [x5, x10]
        0x9100054A,                        # 0x60: add x10, x10, #1
        0x17FFFFFA,                        # 0x64: b -24 (0x4c)
        0xAA0103E0,                        # 0x68: mov x0, x1
        0xD65F03C0,                        # 0x6c: ret
    )
    code_blob = bytearray(0x80)
    code_blob[0x00 : 0x00 + len(init_code)] = init_code
    code_blob[0x20 : 0x20 + len(mix_code)] = mix_code
    code_blob[0x40 : 0x40 + len(xor_code)] = xor_code

    elf_path = tmp_path / "init_decrypted_secret.so"
    elf_path.write_bytes(
        _build_hardening_elf(
            bytes(code_blob),
            init_array_raw=struct.pack("<Q", 0x1000),
            symbols=[
                ("init_secret", 0x1000, 0x12),
                ("secret_mix", 0x1020, 0x12),
                ("secret_xor_buf", 0x1040, 0x12),
            ],
        )
    )

    # 1) Decompile with run_init_arrays=True -> sees decrypted 0x55aa1122 and passes 20/20 verify
    dec = dispatch_vmp_tool(
        "vmp_analyze_trace",
        {
            "mode": "decompile_native",
            "binary": str(elf_path),
            "symbol": "secret_mix",
            "param_count": 1,
            "run_init_arrays": True,
            "verify_vectors": 20,
        },
    )
    assert dec["ok"] is True, dec
    assert dec["bitExactVerified"] is True, dec
    assert dec["vectorsPassed"] == 20
    assert "55aa1122" in dec["cCode"].lower(), dec["cCode"]

    # 2) vmp_probe_crypto with run_init_arrays=True -> main probe_crypto_oracle observes decrypted key byte 0x22
    payload = bytes([1, 2, 3, 4, 5, 6, 7, 8])
    probe = dispatch_vmp_tool(
        "vmp_probe_crypto",
        {
            "binary": str(elf_path),
            "symbol": "secret_xor_buf",
            "payload_hex": payload.hex(),
            "out_size": 8,
            "run_init_arrays": True,
            "probe_extra_args": False,
            "probe_stages": False,
            "detect_modified_tables": False,
        },
    )
    assert probe["ok"] is True, probe
    assert probe["baseOutputHex"] == bytes(b ^ 0x22 for b in payload).hex()

