"""Tests for Wave-7A/7C LiveBridge snapshot & emulation fixes:
1. `restore_patches` overwriting live inline-hook trampolines (Dobby `ldr x17,#8; br x17` / `adrp+add+br`)
   in captured and lazy-fetched pages + `restoredHooks` in manifest.json + `inlineHookTrampolineWarning`.
2. `live_symbols` (`liveSymbols` in manifest.json with ARM64e PAC bits stripped) auto-binding built-in
   libc/malloc/pthread/os_unfair_lock/CommonCrypto/ObjC HLE stubs when `imagePath=null`.
3. Rich `crashDiagnostics` (`faultAddr`, `faultAccess`, `faultSize`, `lazyFetchError`) on unmapped faults.
4. Non-empty `lazyPagesFetched`, `stubCallsSummary`, and `jniCalls` across Python Unicorn & `dh-vmp-native`.
5. Actionable Android `JNIEnv*` `hint` when crashing with live heap/MTE `x0` without `{"type": "jni_env"}`.
"""
from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any

from decrypthub_vmp_core import (
    Arm64EmuWorkbench,
    EmuBundle,
    LiveBridge,
    detect_arm64_inline_hook_trampoline,
    dispatch_vmp_tool,
    snapshot_bundle_via_reader,
    vmp_tool_definitions,
)
from decrypthub_vmp_core.native_bridge import get_native_status


def _pack_insns(*words: int) -> bytes:
    return b"".join(struct.pack("<I", w & 0xFFFFFFFF) for w in words)


def _dobby_ldr_x17_trampoline(target_va: int) -> bytes:
    # ldr x17, #8 (0x58000051); br x17 (0xD61F0220); .quad target_va
    return struct.pack("<IIQ", 0x58000051, 0xD61F0220, target_va & 0xFFFFFFFFFFFFFFFF)


def _adrp_add_br_x16_trampoline(pc: int, target_va: int) -> bytes:
    # adrp x16, page_delta; add x16, x16, #page_off; br x16
    delta_pages = ((target_va & ~0xFFF) - (pc & ~0xFFF)) >> 12
    imm21 = delta_pages & 0x1FFFFF
    immlo = imm21 & 0x3
    immhi = (imm21 >> 2) & 0x7FFFF
    w_adrp = 0x90000000 | (immlo << 29) | (immhi << 5) | 16
    page_off = target_va & 0xFFF
    w_add = 0x91000000 | (page_off << 10) | (16 << 5) | 16
    w_br = 0xD61F0200
    return struct.pack("<III", w_adrp, w_add, w_br)


def test_detect_arm64_inline_hook_trampolines():
    pc = 0x287CDF5A0
    tramp_dobby = _dobby_ldr_x17_trampoline(0x11E6B4264)
    hit = detect_arm64_inline_hook_trampoline(tramp_dobby, pc)
    assert hit is not None
    assert hit["kind"] == "ldr_br"
    assert hit["reg"] == "x17"
    assert hit["target"] == "0x11e6b4264"

    tramp_adrp = _adrp_add_br_x16_trampoline(pc, pc + 0x2140)
    hit2 = detect_arm64_inline_hook_trampoline(tramp_adrp, pc)
    assert hit2 is not None
    assert hit2["kind"] == "adrp_add_br"
    assert hit2["reg"] == "x16"
    assert hit2["target"] == hex(pc + 0x2140)

    # Normal prologue (`stp x29, x30, [sp, #-16]!; mov x29, sp; mov x0, #42; ret`) must not false-positive
    normal = _pack_insns(0xA9BF7BFD, 0x910003FD, 0xD2800540, 0xD65F03C0)
    assert detect_arm64_inline_hook_trampoline(normal, pc) is None


def test_snapshot_inline_hook_trampoline_warning_and_restore_patches(tmp_path: Path):
    target_pc = 0x287CDF5A0
    code_page_va = target_pc & ~0xFFF
    sp_va = 0x16B002000
    tramp = _dobby_ldr_x17_trampoline(0x11E6B4264)

    # Original function: mov x0, #0x1337; add x0, x0, #1; nop; ret
    orig_prologue = _pack_insns(0xD28266E0, 0x91000400, 0xD503201F, 0xD65F03C0)
    assert len(orig_prologue) == len(tramp) == 16

    live_page = bytearray(0x1000)
    off = target_pc - code_page_va
    live_page[off : off + 16] = tramp
    stack_mem = b"\x00" * 0x8000

    def _read_mem(va: int, sz: int) -> bytes | None:
        if va == code_page_va and sz == 0x1000:
            return bytes(live_page)
        if va == target_pc and sz <= 16:
            return bytes(live_page[off : off + sz])
        if (sp_va - 0x1000) <= va <= (sp_va + 0x8000):
            return stack_mem[:sz].ljust(sz, b"\x00")
        return None

    regs = {"pc": target_pc, "sp": sp_va, "x0": 0, "x29": sp_va}

    # 1. Without restore_patches -> loud inlineHookTrampolineWarning emitted
    b1_dir = tmp_path / "bundle_warn"
    res_warn = snapshot_bundle_via_reader(
        b1_dir,
        platform="ios",
        regs=regs,
        read_mem=_read_mem,
        extra_ranges=[(code_page_va, 0x1000, "target_code")],
    )
    assert "inlineHookTrampolineWarning" in res_warn
    assert "0x287cdf5a0" in res_warn["inlineHookTrampolineWarning"]
    assert "0x11e6b4264" in res_warn["inlineHookTrampolineWarning"]
    assert res_warn["inlineHookTrampoline"]["kind"] == "ldr_br"
    m1 = json.loads((b1_dir / "manifest.json").read_text(encoding="utf-8"))
    assert "inlineHookTrampolineWarning" in m1["meta"]

    # 2. With restore_patches -> overwrites trampoline, records restoredHooks, suppresses warning, emulates original!
    b2_dir = tmp_path / "bundle_restored"
    bridge = LiveBridge(platform="ios", read_mem=_read_mem)
    res_fixed = dispatch_vmp_tool(
        "vmp_snapshot_for_emu",
        {
            "output_dir": str(b2_dir),
            "regs": {k: hex(v) for k, v in regs.items()},
            "extra_ranges": [{"va": hex(code_page_va), "size": 0x1000, "label": "target_code"}],
            "restore_patches": [{"va": hex(target_pc), "bytes_hex": orig_prologue.hex(), "label": "dobby_hook_0"}],
        },
        bridge=bridge,
    )
    assert res_fixed["ok"] is True
    assert "inlineHookTrampolineWarning" not in res_fixed
    assert len(res_fixed["restoredHooks"]) == 1
    assert res_fixed["restoredHooks"][0]["va"] == hex(target_pc)
    assert res_fixed["restoredHooks"][0]["applied"] is True
    assert res_fixed["restoredHooks"][0]["appliedSegments"] == 1

    m2 = json.loads((b2_dir / "manifest.json").read_text(encoding="utf-8"))
    assert m2["restoredHooks"][0]["bytesHex"] == orig_prologue.hex()

    # Run inside vmp_emu_run (imagePath=null) and verify original prologue executes cleanly!
    run_res = dispatch_vmp_tool(
        "vmp_emu_run",
        {"bundle": str(b2_dir), "symbol": hex(target_pc), "use_native": False},
    )
    assert run_res["ok"] is True
    assert run_res["completed"] is True
    assert run_res["returnX0"] == 0x1338


def test_restore_patches_reapplied_on_lazy_fetched_code_page(tmp_path: Path):
    """If a hook sits on a page fetched later via lazy_live_fetch, restoredHooks must still patch it."""
    entry_va = 0x290000100
    callee_va = 0x290004200
    sp_va = 0x16C002000

    # entry: stp x29, x30, [sp, #-16]!; bl +0x4100 (callee_va); ldp x29, x30, [sp], #16; ret
    imm26 = ((callee_va - (entry_va + 4)) >> 2) & 0x03FFFFFF
    entry_code = _pack_insns(0xA9BF7BFD, 0x94000000 | imm26, 0xA8C17BFD, 0xD65F03C0)
    # live callee has Dobby trampoline; original callee returns 0xCAFE
    orig_callee = _pack_insns(0xD2995FC0, 0xD65F03C0, 0xD503201F, 0xD503201F)
    tramp_callee = _dobby_ldr_x17_trampoline(0x11E6B4999)

    entry_page = bytearray(0x1000)
    entry_page[0x100 : 0x100 + len(entry_code)] = entry_code
    callee_page = bytearray(0x1000)
    callee_page[0x200 : 0x200 + len(tramp_callee)] = tramp_callee

    bundle_dir = tmp_path / "lazy_restore_bundle"
    EmuBundle.create(
        bundle_dir,
        platform="ios",
        regs={"pc": entry_va, "sp": sp_va, "x29": sp_va},
        raw_segments=[
            {"va": entry_va & ~0xFFF, "data": bytes(entry_page), "perms": "r-x", "label": "entry"},
            {"va": sp_va - 0x1000, "data": b"\x00" * 0x4000, "perms": "rw-", "label": "stack"},
        ],
        restore_patches=[{"va": hex(callee_va), "bytes_hex": orig_callee.hex()}],
    )

    fetched: list[int] = []

    def _read_mem(va: int, sz: int) -> bytes | None:
        fetched.append(va)
        if va == (callee_va & ~0xFFF):
            return bytes(callee_page)
        return None

    bridge = LiveBridge(platform="ios", read_mem=_read_mem)
    res = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "bundle": str(bundle_dir),
            "symbol": hex(entry_va),
            "lazy_live_fetch": True,
            "use_native": False,
        },
        bridge=bridge,
    )
    assert res["ok"] is True
    assert res["completed"] is True
    assert res["returnX0"] == 0xCAFE
    assert any(p["page"] == hex(callee_va & ~0xFFF) for p in res["lazyPagesFetched"])
    assert (callee_va & ~0xFFF) in fetched


def test_live_symbols_hle_stubs_with_null_image_path_and_pac_stripping(tmp_path: Path):
    """When imagePath=null, liveSymbols in manifest.json (with PAC tags stripped) bind Unicorn HLE stubs."""
    code_va = 0x280000100
    data_va = 0x280002000
    sp_va = 0x16D004000

    # Runtime dyld shared cache addresses (with ARM64e PAC top-16 bits set on some!)
    malloc_va = 0x18B256068
    free_va = 0x18B256100
    memcpy_va = 0x18B100200
    lock_va = 0x1BB3B0200
    unlock_va = 0x1BB3B0240
    # Neighbor function on the SAME 4KB page as malloc/free (must stay intact when live-fetched!)
    neighbor_va = 0x18B256800

    # Build ARM64 test function using live runtime addresses passed in x19..x24:
    #   x19 = lock_va, x20 = unlock_va, x21 = malloc_va, x22 = memcpy_va, x23 = free_va, x24 = neighbor_va
    #   x0 = lock_ptr (data_va), x1 = src_ptr (data_va + 0x100)
    # 1. stp x29, x30, [sp, #-32]!; stp x25, x26, [sp, #16]
    # 2. mov x25, x0 (lock_ptr); mov x26, x1 (src_ptr)
    # 3. blr x19 (os_unfair_lock_lock(lock_ptr))
    # 4. mov x0, #32; blr x21 (malloc(32)) -> x27 = ptr
    # 5. mov x27, x0
    # 6. mov x0, x27; mov x1, x26; mov x2, #4; blr x22 (memcpy(ptr, src, 4))
    # 7. ldr w28, [x27]  (read copied 0x11223344)
    # 8. mov x0, x27; blr x23 (free(ptr))
    # 9. mov x0, x25; blr x20 (os_unfair_lock_unlock(lock_ptr))
    # 10. blr x24 (neighbor_va on same page as malloc -> returns 0x55)
    # 11. add x0, x0, x28
    # 12. ldp x25, x26, [sp, #16]; ldp x29, x30, [sp], #32; ret
    insns = _pack_insns(
        0xA9BE7BFD,  # stp x29, x30, [sp, #-32]!
        0xA9016BF9,  # stp x25, x26, [sp, #16]
        0xAA0003F9,  # mov x25, x0
        0xAA0103FA,  # mov x26, x1
        0xD63F0260,  # blr x19 (os_unfair_lock_lock)
        0xD2800400,  # mov x0, #32
        0xD63F02A0,  # blr x21 (malloc)
        0xAA0003FB,  # mov x27, x0
        0xAA1B03E0,  # mov x0, x27
        0xAA1A03E1,  # mov x1, x26
        0xD2800082,  # mov x2, #4
        0xD63F02C0,  # blr x22 (memcpy)
        0xB940037C,  # ldr w28, [x27]
        0xAA1B03E0,  # mov x0, x27
        0xD63F02E0,  # blr x23 (free)
        0xAA1903E0,  # mov x0, x25
        0xD63F0280,  # blr x20 (os_unfair_lock_unlock)
        0xD63F0300,  # blr x24 (neighbor_va -> 0x55)
        0x8B1C0000,  # add x0, x0, x28
        0xA9416BF9,  # ldp x25, x26, [sp, #16]
        0xA8C27BFD,  # ldp x29, x30, [sp], #32
        0xD65F03C0,  # ret
    )
    code_page = bytearray(0x1000)
    code_page[0x100 : 0x100 + len(insns)] = insns

    data_page = bytearray(0x1000)
    struct.pack_into("<I", data_page, 0x100, 0x11223300)

    # Simulated live libsystem_malloc page: garbage traps at malloc/free, valid code at neighbor_va!
    live_malloc_page = bytearray(0x1000)
    # Put `udf #0` at malloc_va and free_va so entering Apple's live code would immediately fail
    struct.pack_into("<I", live_malloc_page, malloc_va & 0xFFF, 0x00000000)
    struct.pack_into("<I", live_malloc_page, free_va & 0xFFF, 0x00000000)
    # Put `mov x0, #0x55; ret` at neighbor_va
    struct.pack_into("<II", live_malloc_page, neighbor_va & 0xFFF, 0xD2800AA0, 0xD65F03C0)

    def _read_mem(va: int, sz: int) -> bytes | None:
        if va == (code_va & ~0xFFF):
            return bytes(code_page)
        if va == (data_va & ~0xFFF):
            return bytes(data_page)
        if (sp_va - 0x1000) <= va <= (sp_va + 0x8000):
            return b"\x00" * sz
        if va == (malloc_va & ~0xFFF):
            return bytes(live_malloc_page)
        return None

    regs = {
        "pc": code_va,
        "sp": sp_va,
        "x29": sp_va,
        "x0": data_va,
        "x1": data_va + 0x100,
        "x19": lock_va,
        "x20": unlock_va,
        "x21": malloc_va,
        "x22": memcpy_va,
        "x23": free_va,
        "x24": neighbor_va,
    }

    bundle_dir = tmp_path / "ios_live_syms"
    bridge = LiveBridge(platform="ios", read_mem=_read_mem)
    snap = dispatch_vmp_tool(
        "vmp_snapshot_for_emu",
        {
            "output_dir": str(bundle_dir),
            "regs": {k: hex(v) for k, v in regs.items()},
            "extra_ranges": [
                {"va": hex(code_va & ~0xFFF), "size": 0x1000, "label": "code"},
                {"va": hex(data_va & ~0xFFF), "size": 0x1000, "label": "data"},
            ],
            "live_symbols": {
                "_malloc": hex(0x83AB000000000000 | malloc_va),  # PAC-tagged + leading underscore!
                "free": hex(free_va),
                "_platform_memmove": hex(0x4567000000000000 | memcpy_va),  # Darwin platform alias + PAC!
                "_os_unfair_lock_lock": hex(lock_va),
                "os_unfair_lock_unlock": hex(unlock_va),
            },
        },
        bridge=bridge,
    )
    assert snap["ok"] is True
    assert snap["imagePath"] is None
    assert snap["liveSymbolCount"] == 5

    manifest = json.loads((bundle_dir / "manifest.json").read_text(encoding="utf-8"))
    # Verify PAC top-16 bits were stripped in manifest.json!
    assert manifest["liveSymbols"]["_malloc"] == hex(malloc_va)
    assert manifest["liveSymbols"]["_platform_memmove"] == hex(memcpy_va)

    # Run with use_native=True (must automatically route liveSymbols cleanly through Python Unicorn HLE!)
    res = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "bundle": str(bundle_dir),
            "symbol": hex(code_va),
            "lazy_live_fetch": True,
            "use_native": True,
        },
        bridge=bridge,
    )
    assert res["ok"] is True
    assert res["completed"] is True
    assert res["returnX0"] == 0x11223355
    # Verify stubCallsSummary recorded all built-in stubs!
    ss = res["stubCallsSummary"]
    assert ss.get("malloc", 0) == 1
    assert ss.get("free", 0) == 1
    assert ss.get("memmove", 0) == 1
    assert ss.get("os_unfair_lock_lock", 0) == 1
    assert ss.get("os_unfair_lock_unlock", 0) == 1
    # Verify lazyPagesFetched is non-empty!
    assert len(res["lazyPagesFetched"]) >= 1
    # Verify memoryMap lists liveSymbolsBound!
    assert len(res["memoryMap"].get("liveSymbolsBound", [])) == 5


def test_crash_diagnostics_fault_addr_access_size_and_lazy_error(tmp_path: Path):
    """Unmapped read crashes must report exact faultAddr, faultAccess, faultSize, and lazyFetchError."""
    code_va = 0x200000000
    bad_va = 0x1BB3B1918
    # ldr x0, [x0] (0xF9400000); ret (0xD65F03C0)
    code = _pack_insns(0xF9400000, 0xD65F03C0)

    # 1. lazy_live_fetch disabled
    wb1 = Arm64EmuWorkbench(enable_patch_overlay=False)
    wb1.uc.mem_map(code_va, 0x1000)
    wb1.uc.mem_write(code_va, code)
    r1 = wb1.run_call(code_va, [bad_va], use_native=False)
    assert r1["completed"] is False
    cd1 = r1["crashDiagnostics"]
    assert cd1["faultAddr"] == hex(bad_va)
    assert cd1["faultAccess"] == "read"
    assert cd1["faultSize"] == 8
    assert "disabled" in cd1["lazyFetchError"].lower()

    # 2. lazy_live_fetch enabled, read_mem returns None
    wb2 = Arm64EmuWorkbench(page_fetcher=lambda _va, _sz: None, enable_patch_overlay=False)
    wb2.uc.mem_map(code_va, 0x1000)
    wb2.uc.mem_write(code_va, code)
    r2 = wb2.run_call(code_va, [bad_va], use_native=False)
    cd2 = r2["crashDiagnostics"]
    assert cd2["faultAddr"] == hex(bad_va)
    assert cd2["faultAccess"] == "read"
    assert cd2["faultSize"] == 8
    assert "none/empty" in cd2["lazyFetchError"].lower()

    # 3. lazy_live_fetch enabled, read_mem raises exception
    def _boom(_va: int, _sz: int) -> bytes | None:
        raise RuntimeError("usb ipc timeout")

    wb3 = Arm64EmuWorkbench(page_fetcher=_boom, enable_patch_overlay=False)
    wb3.uc.mem_map(code_va, 0x1000)
    wb3.uc.mem_write(code_va, code)
    r3 = wb3.run_call(code_va, [bad_va], use_native=False)
    cd3 = r3["crashDiagnostics"]
    assert cd3["faultAddr"] == hex(bad_va)
    assert "RuntimeError: usb ipc timeout" in cd3["lazyFetchError"]


def test_observability_lazy_pages_and_jni_calls_native_and_python(tmp_path: Path):
    """Both Python Unicorn and Rust dh-vmp-native must populate lazyPagesFetched, stubCallsSummary, and jniCalls."""
    code_va = 0x210000000
    lazy_str_va = 0x220001000

    # Also test a CPU-level lazy data page load (`ldr w11, [x2]`) alongside the stub-level lazy string read!
    lazy_data_va = 0x220005000
    lazy_data_page = bytearray(0x1000)
    struct.pack_into("<I", lazy_data_page, 0, 100)

    # ARM64 JNI function:
    #   x0 = JNIEnv*, x1 = cstr_va (lazy-fetched inside stub read_cstr!), x2 = lazy_data_va (lazy-fetched by CPU ldr!)
    #   1. stp x29, x30, [sp, #-16]!
    #   2. ldr w20, [x2]              ; CPU read -> triggers native set_page_fetcher / UC_HOOK_MEM_READ_UNMAPPED!
    #   3. ldr x9, [x0]               ; vtable = *env
    #   4. ldr x10, [x9, #(167*8)]    ; NewStringUTF (slot 167 = 0x538)
    #   5. mov x19, x0                ; save env
    #   6. blr x10                    ; jstr = (*env)->NewStringUTF(env, cstr_va)
    #   7. mov x1, x0                 ; jstr
    #   8. mov x0, x19                ; env
    #   9. ldr x9, [x0]
    #  10. ldr x10, [x9, #(168*8)]    ; GetStringUTFLength (slot 168 = 0x540)
    #  11. blr x10                    ; len = (*env)->GetStringUTFLength(env, jstr)
    #  12. add x0, x0, x20            ; len (11) + 100 = 111
    #  13. ldp x29, x30, [sp], #16
    #  14. ret
    insns = _pack_insns(
        0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
        0xB9400054,  # ldr w20, [x2]
        0xF9400009,  # ldr x9, [x0]
        0xF9429D2A,  # ldr x10, [x9, #0x538]  (167*8 = 1336 = 0x538; imm12 = 167)
        0xAA0003F3,  # mov x19, x0
        0xD63F0140,  # blr x10
        0xAA0003E1,  # mov x1, x0
        0xAA1303E0,  # mov x0, x19
        0xF9400009,  # ldr x9, [x0]
        0xF942A12A,  # ldr x10, [x9, #0x540]  (168*8 = 1344 = 0x540; imm12 = 168)
        0xD63F0140,  # blr x10
        0x8B140000,  # add x0, x0, x20
        0xA8C17BFD,  # ldp x29, x30, [sp], #16
        0xD65F03C0,  # ret
    )
    code_page = bytearray(0x1000)
    code_page[: len(insns)] = insns

    lazy_page = bytearray(0x1000)
    lazy_page[:11] = b"hello_world"

    def _read_mem(va: int, _sz: int) -> bytes | None:
        if va == lazy_str_va:
            return bytes(lazy_page)
        if va == lazy_data_va:
            return bytes(lazy_data_page)
        return None

    bridge = LiveBridge(platform="android", read_mem=_read_mem)

    for use_native in ([False, True] if get_native_status().get("available") else [False]):
        bdir = tmp_path / f"obs_native_{use_native}"
        EmuBundle.create(
            bdir,
            platform="android",
            regs={"pc": code_va, "sp": 0x7001F0000},
            raw_segments=[{"va": code_va, "data": bytes(code_page), "perms": "r-x", "label": "code"}],
        )
        res = dispatch_vmp_tool(
            "vmp_emu_run",
            {
                "bundle": str(bdir),
                "symbol": hex(code_va),
                "args": [{"type": "jni_env"}, hex(lazy_str_va), hex(lazy_data_va)],
                "lazy_live_fetch": True,
                "use_native": use_native,
            },
            bridge=bridge,
        )
        assert res["ok"] is True, f"use_native={use_native}: {res}"
        assert res["completed"] is True
        assert res["returnX0"] == 111
        # Both jniCalls AND stubCallsSummary AND lazyPagesFetched MUST be non-empty!
        jni_ops = [c.get("op") for c in res["jniCalls"]]
        assert "NewStringUTF" in jni_ops, f"use_native={use_native}: jniCalls={res['jniCalls']}"
        assert "GetStringUTFLength" in jni_ops, f"use_native={use_native}: jniCalls={res['jniCalls']}"
        assert res["stubCallsSummary"].get("JNIEnv::NewStringUTF", 0) >= 1
        assert res["stubCallsSummary"].get("JNIEnv::GetStringUTFLength", 0) >= 1
        fetched_pages = {p["page"] for p in res["lazyPagesFetched"]}
        assert hex(lazy_data_va) in fetched_pages, f"use_native={use_native}: lazyPagesFetched={res['lazyPagesFetched']}"
        assert hex(lazy_str_va) in fetched_pages, f"use_native={use_native}: lazyPagesFetched={res['lazyPagesFetched']}"


def test_android_live_jnienv_crash_emits_actionable_hint(tmp_path: Path):
    """Android crash with live MTE-tagged x0 (libart JNIEnv*) emits clear hint to pass {type:'jni_env'}."""
    code_va = 0x230000000
    sp_va = 0x7FC0002000
    mte_jnienv = 0xB4000075DAB613E0

    # Function dereferences x0 as JNIEnv* (`ldr x9, [x0]; ldr x10, [x9, #0x20]; blr x10; ret`)
    # Slot 4 = GetVersion (0x20) -> returns 0x00010006 when {type:'jni_env'} is passed!
    insns = _pack_insns(
        0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
        0xF9400009,  # ldr x9, [x0]
        0xF940112A,  # ldr x10, [x9, #0x20]
        0xD63F0140,  # blr x10
        0xA8C17BFD,  # ldp x29, x30, [sp], #16
        0xD65F03C0,  # ret
    )
    code_page = bytearray(0x1000)
    code_page[: len(insns)] = insns

    bdir = tmp_path / "android_mte_bundle"
    EmuBundle.create(
        bdir,
        platform="android",
        regs={"pc": code_va, "sp": sp_va, "x29": sp_va, "x0": mte_jnienv},
        raw_segments=[
            {"va": code_va, "data": bytes(code_page), "perms": "r-x", "label": "code"},
            {"va": sp_va - 0x1000, "data": b"\x00" * 0x4000, "perms": "rw-", "label": "stack"},
        ],
    )

    # 1. Without {type:'jni_env'} -> crashes with unmapped read on MTE x0 and emits clear hint!
    r_crash = dispatch_vmp_tool(
        "vmp_emu_run",
        {"bundle": str(bdir), "symbol": hex(code_va), "use_native": False},
    )
    assert r_crash["ok"] is False
    assert r_crash["completed"] is False
    assert "hint" in r_crash
    assert '{"type": "jni_env"}' in r_crash["hint"]
    assert hex(mte_jnienv) in r_crash["hint"]
    # Android TBI top byte is stripped on loaded snapshot registers (0xb4000075dab613e0 -> 0x75dab613e0)
    assert r_crash["crashDiagnostics"]["faultAddr"] == hex(mte_jnienv & 0x00FFFFFFFFFFFFFF)

    # 2. With args=[{"type": "jni_env"}] -> completes cleanly with JNI_VERSION_1_6 and NO hint!
    r_ok = dispatch_vmp_tool(
        "vmp_emu_run",
        {"bundle": str(bdir), "symbol": hex(code_va), "args": [{"type": "jni_env"}], "use_native": False},
    )
    assert r_ok["ok"] is True
    assert r_ok["completed"] is True
    assert r_ok["returnX0"] == 0x00010006
    assert "hint" not in r_ok
    assert any(c.get("op") == "GetVersion" for c in r_ok["jniCalls"])


def test_schema_exposes_restore_patches_and_live_symbols():
    tools = {t["name"]: t for t in vmp_tool_definitions(platform="ios")}
    snap_props = tools["vmp_snapshot_for_emu"]["inputSchema"]["properties"]
    assert "restore_patches" in snap_props
    assert "live_symbols" in snap_props
    emu_props = tools["vmp_emu_run"]["inputSchema"]["properties"]
    assert "restore_patches" in emu_props
    assert "live_symbols" in emu_props


def test_builtin_memcpy_and_darwin_mach_vm_traps_lazy_fetch():
    """Built-in memcpy/memcmp auto-fetch unmapped live pages via _SwitchableUc and Darwin Mach traps -10/-12/-15 work."""
    remote_src = 0x240008000
    remote_page = b"DECRYPTHUB_LAZY_MEMCPY_OK\x00".ljust(0x1000, b"\x00")
    wb = Arm64EmuWorkbench(
        page_fetcher=lambda va, sz: remote_page if va == remote_src else None,
        enable_patch_overlay=False,
    )
    dst = wb.malloc(64)
    r_cp = wb.run_call(wb._stub_by_name["memcpy"], [dst, remote_src, 25], use_native=False)
    assert r_cp["completed"] is True
    assert bytes(wb.uc.mem_read(dst, 25)) == b"DECRYPTHUB_LAZY_MEMCPY_OK"
    assert any(p["page"] == hex(remote_src) for p in r_cp["lazyPagesFetched"])

    # Darwin Mach trap -10 (_kernelrpc_mach_vm_allocate_trap) & -12 (_kernelrpc_mach_vm_deallocate_trap)
    code_va = 0x240020000
    wb.uc.mem_map(code_va, 0x1000)
    # movn x16, #9 (x16 = -10); svc #0x80 (0xD4001001); ret
    wb.uc.mem_write(code_va, _pack_insns(0x92800130, 0xD4001001, 0xD65F03C0))
    out_ptr = wb.alloc_bytes(b"\x00" * 8)
    r_trap = wb.run_call(code_va, [0x1001, out_ptr, 0x4000, 1], use_native=False)
    assert r_trap["completed"] is True
    assert r_trap["returnX0"] == 0
    alloc_va = struct.unpack("<Q", bytes(wb.uc.mem_read(out_ptr, 8)))[0]
    assert alloc_va >= 0x500000000

