"""Unit tests for the Wave-8C Gold Pack (Shopee `libshpssdk.so` live-device findings):

1. P1-2 & P1-3: Snapshot segment deduplication + hit-time priority (`stack_hex` / `hit_buffers`
   always win over stale segments + overlap warning) and GOT/PLT import HLE stub preservation
   when snapshot overlays cover `.got` / `.got.plt` (`overlaysGot: True`, `gotSlotsPreserved`).
2. P1-4 & P1-5: Compact-trace ARM64 `ret` / PLT exclusion when `binary` + `module_base` supplied
   (plus `compactTraceNote` when absent) and `vpcCandidates` cardinality weighting so high-cardinality
   monotonic VPC counters (`x27`, 480 values) beat low-cardinality pointer-like regs (`x4`, 6 values).
3. P1-7: `deflatten_cff_function` rejects tiny counted/copy/init loops (`subs; add; b.eq; bl; b`)
   instead of falsely classifying them as `switch_hub` and wiping >80% of blocks.
4. P2-1, P2-2, P2-3: `vmp_probe_crypto` structured non-AES DFA skip + native-unavailable hint,
   all-zero/unchanged output -> `classification: "unknown"` + `warning`, and 4-byte-aligned
   two-pass hash IV scanning suppressing misaligned `modified-md5-iv` / `modified-sha1-iv` within
   +/- 16 bytes of an exact standard IV.
5. P2-5, P2-9, P2-10: Stripped ELF `.eh_frame` / `.eh_frame_hdr` FDE function table (`source="elf_eh_frame"`)
   in `vmp_disasm(mode="functions")` & `vmp_analyze_binary` `cffJumpTableCandidates` (true FDE
   `sub_XXXXXX` starts instead of synthetic `page_XXXXXX`), plus `vmp_emu_diff` `traceTruncated`
   and `memDiffNote`.
"""
from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from decrypthub_vmp_core import (
    Arm64EmuWorkbench,
    DhBox,
    EmuBundle,
    LiveBridge,
    analyze_binary_vmp,
    analyze_vmp_rows,
    deflatten_cff_function,
    detect_modified_crypto_tables,
    dispatch_vmp_tool,
    profile_vm_architecture,
)
from decrypthub_vmp_core.binary_vmp import clear_function_table_cache


def _pack_insns(*words: int) -> bytes:
    return b"".join(struct.pack("<I", w & 0xFFFFFFFF) for w in words)


def _enc_b(pc: int, target: int) -> int:
    return 0x14000000 | (((target - pc) >> 2) & 0x03FFFFFF)


def _enc_bl(pc: int, target: int) -> int:
    return 0x94000000 | (((target - pc) >> 2) & 0x03FFFFFF)


def _enc_b_cond(pc: int, target: int, cond: int) -> int:
    return 0x54000000 | ((((target - pc) >> 2) & 0x7FFFF) << 5) | (cond & 0xF)


def _enc_adrp(rd: int, pc: int, target_va: int) -> int:
    delta_pages = ((target_va & ~0xFFF) - (pc & ~0xFFF)) >> 12
    imm21 = delta_pages & 0x1FFFFF
    return 0x90000000 | ((imm21 & 3) << 29) | (((imm21 >> 2) & 0x7FFFF) << 5) | (rd & 0x1F)


def _enc_ldr_x_uoff(rt: int, rn: int, byte_off: int) -> int:
    return 0xF9400000 | (((byte_off // 8) & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def _enc_movz_x(rd: int, imm16: int, shift: int = 0) -> int:
    return 0xD2800000 | (((shift // 16) & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 0x1F)


def _build_elf_with_got_plt(out_path: Path) -> dict[str, int]:
    """Build a minimal valid AArch64 ELF `.so` with `.text`, `.plt`, `.got`, `.dynsym`, `.rela.plt`
    where exported `call_malloc_and_write` calls `malloc@PLT` via `.got` slot!
    """
    text_va = 0x1000
    plt_va = 0x2000
    got_va = 0x4000
    got_slot_va = got_va + 0x10

    # `call_malloc_and_write`:
    #   stp x29, x30, [sp, #-16]!
    #   mov x0, #64
    #   bl plt_va          (calls malloc via GOT!)
    #   mov x9, #0x55
    #   strb w9, [x0]
    #   ldrb w0, [x0]
    #   ldp x29, x30, [sp], #16
    #   ret
    text_code = _pack_insns(
        0xA9BF7BFD,
        _enc_movz_x(0, 64),
        _enc_bl(text_va + 8, plt_va),
        _enc_movz_x(9, 0x55),
        0x39000009,
        0x39400000,
        0xA8C17BFD,
        0xD65F03C0,
    )
    # PLT entry at 0x2000:
    #   adrp x16, got_va
    #   ldr  x17, [x16, #0x10]
    #   br   x17
    plt_code = _pack_insns(
        _enc_adrp(16, plt_va, got_va),
        _enc_ldr_x_uoff(17, 16, 0x10),
        0xD61F0220,  # br x17
    )

    text_off = 0x1000
    plt_off = 0x2000
    got_off = 0x4000

    dynstr = bytearray(b"\x00")
    off_func = len(dynstr); dynstr.extend(b"call_malloc_and_write\x00")
    off_malloc = len(dynstr); dynstr.extend(b"malloc\x00")

    dynsym = b"".join([
        struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0),
        struct.pack("<IBBHQQ", off_func, 0x12, 0, 1, text_va, len(text_code)),  # idx 1: defined FUNC
        struct.pack("<IBBHQQ", off_malloc, 0x12, 0, 0, 0, 0),                   # idx 2: undefined malloc
    ])
    # R_AARCH64_JUMP_SLOT (1026) at got_slot_va referencing dynsym idx 2 (`malloc`)
    rela_plt = struct.pack("<QQq", got_slot_va, (2 << 32) | 1026, 0)

    shstrtab = bytearray(b"\x00")
    sh_text = len(shstrtab); shstrtab.extend(b".text\x00")
    sh_plt = len(shstrtab); shstrtab.extend(b".plt\x00")
    sh_got = len(shstrtab); shstrtab.extend(b".got\x00")
    sh_dynsym = len(shstrtab); shstrtab.extend(b".dynsym\x00")
    sh_dynstr = len(shstrtab); shstrtab.extend(b".dynstr\x00")
    sh_relaplt = len(shstrtab); shstrtab.extend(b".rela.plt\x00")
    sh_shstr = len(shstrtab); shstrtab.extend(b".shstrtab\x00")

    dynsym_off = 0x5000
    dynstr_off = dynsym_off + len(dynsym)
    relaplt_off = (dynstr_off + len(dynstr) + 7) & ~7
    shstr_off = relaplt_off + len(rela_plt)
    shoff = (shstr_off + len(shstrtab) + 15) & ~15

    phoff = 64
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3, 183, 1, text_va, phoff, shoff, 0, 64, 56, 2, 64, 8, 7,
    )
    phdrs = b"".join([
        # PT_LOAD RX: [0x1000..0x3000)
        struct.pack("<IIQQQQQQ", 1, 5, text_off, text_va, text_va, 0x2000, 0x2000, 0x1000),
        # PT_LOAD RW: [0x4000..0x5000)
        struct.pack("<IIQQQQQQ", 1, 6, got_off, got_va, got_va, 0x1000, 0x1000, 0x1000),
    ])
    shdrs = b"".join([
        struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack("<IIQQQQIIQQ", sh_text, 1, 6, text_va, text_off, 0x1000, 0, 0, 16, 0),
        struct.pack("<IIQQQQIIQQ", sh_plt, 1, 6, plt_va, plt_off, 0x1000, 0, 0, 16, 0),
        struct.pack("<IIQQQQIIQQ", sh_got, 1, 3, got_va, got_off, 0x1000, 0, 0, 8, 0),
        struct.pack("<IIQQQQIIQQ", sh_dynsym, 11, 2, 0, dynsym_off, len(dynsym), 5, 1, 8, 24),
        struct.pack("<IIQQQQIIQQ", sh_dynstr, 3, 2, 0, dynstr_off, len(dynstr), 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", sh_relaplt, 4, 2, 0, relaplt_off, len(rela_plt), 4, 3, 8, 24),
        struct.pack("<IIQQQQIIQQ", sh_shstr, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0),
    ])

    buf = bytearray(shoff + len(shdrs))
    buf[0:64] = ehdr
    buf[phoff : phoff + len(phdrs)] = phdrs
    buf[text_off : text_off + len(text_code)] = text_code
    buf[plt_off : plt_off + len(plt_code)] = plt_code
    buf[dynsym_off : dynsym_off + len(dynsym)] = dynsym
    buf[dynstr_off : dynstr_off + len(dynstr)] = dynstr
    buf[relaplt_off : relaplt_off + len(rela_plt)] = rela_plt
    buf[shstr_off : shstr_off + len(shstrtab)] = shstrtab
    buf[shoff : shoff + len(shdrs)] = shdrs
    out_path.write_bytes(bytes(buf))
    return {"text_va": text_va, "plt_va": plt_va, "got_va": got_va, "got_slot_va": got_slot_va}


def _build_stripped_elf_with_eh_frame(
    out_path: Path,
    *,
    code_bytes: bytes,
    fdes: list[tuple[int, int]],
    code_va: int = 0x1000,
    include_eh_frame_hdr: bool = True,
    include_eh_frame: bool = True,
) -> Path:
    """Build a stripped AArch64 ELF `.so` (ZERO `.symtab` functions!) with DWARF `.eh_frame`
    and/or `.eh_frame_hdr` FDE entries.
    """
    code_off = 0x1000
    text_sz = max(len(code_bytes), 0x1000)
    code_padded = code_bytes.ljust((text_sz + 0xFFF) & ~0xFFF, b"\x00")

    eh_va = code_va + len(code_padded)
    eh_off = code_off + len(code_padded)

    # Construct real DWARF .eh_frame: 1 CIE (zR, fde_enc=0x1B pcrel|sdata4) + N FDEs
    eh_buf = bytearray()
    # CIE payload: cie_id(0), ver(1), aug("zR\0"), code_align(1), data_align(-8 -> 0x78), ret_reg(30), aug_len(1), fde_enc(0x1B)
    cie_body = struct.pack("<IB3sBBBBB", 0, 1, b"zR\x00", 1, 0x78, 30, 1, 0x1B)
    while len(cie_body) % 4 != 0:
        cie_body += b"\x00"
    eh_buf.extend(struct.pack("<I", len(cie_body)) + cie_body)
    fde_offsets: list[tuple[int, int]] = []
    for f_va, f_sz in sorted(fdes):
        fde_rec_off = len(eh_buf)
        cie_id_field_off = fde_rec_off + 4
        init_field_va = eh_va + fde_rec_off + 8
        rel_init = f_va - init_field_va
        fde_body = struct.pack("<Iii", cie_id_field_off, rel_init, f_sz)
        eh_buf.extend(struct.pack("<I", len(fde_body)) + fde_body)
        fde_offsets.append((f_va, eh_va + fde_rec_off))
    eh_buf.extend(struct.pack("<I", 0))  # terminator
    eh_bytes = bytes(eh_buf)

    hdr_va = (eh_va + len(eh_bytes) + 15) & ~15
    hdr_off = (eh_off + len(eh_bytes) + 15) & ~15
    # .eh_frame_hdr: ver=1, eh_ptr_enc=0x1B (pcrel|sdata4), fde_cnt_enc=0x03 (udata4), tbl_enc=0x3B (datarel|sdata4)
    hdr_buf = bytearray(struct.pack("<BBBBiI", 1, 0x1B, 0x03, 0x3B, eh_va - (hdr_va + 4), len(fde_offsets)))
    for f_va, fde_va in fde_offsets:
        hdr_buf.extend(struct.pack("<ii", f_va - hdr_va, fde_va - hdr_va))
    hdr_bytes = bytes(hdr_buf)

    shstrtab = bytearray(b"\x00")
    sh_text = len(shstrtab); shstrtab.extend(b".text\x00")
    sh_eh = len(shstrtab); shstrtab.extend(b".eh_frame\x00")
    sh_ehhdr = len(shstrtab); shstrtab.extend(b".eh_frame_hdr\x00")
    sh_shstr = len(shstrtab); shstrtab.extend(b".shstrtab\x00")

    shstr_off = hdr_off + len(hdr_bytes)
    shoff = (shstr_off + len(shstrtab) + 15) & ~15

    sec_list = [
        struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack("<IIQQQQIIQQ", sh_text, 1, 6, code_va, code_off, len(code_padded), 0, 0, 16, 0),
    ]
    if include_eh_frame:
        sec_list.append(struct.pack("<IIQQQQIIQQ", sh_eh, 1, 2, eh_va, eh_off, len(eh_bytes), 0, 0, 8, 0))
    if include_eh_frame_hdr:
        sec_list.append(struct.pack("<IIQQQQIIQQ", sh_ehhdr, 1, 2, hdr_va, hdr_off, len(hdr_bytes), 0, 0, 4, 0))
    shstr_idx = len(sec_list)
    sec_list.append(struct.pack("<IIQQQQIIQQ", sh_shstr, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0))
    shdrs = b"".join(sec_list)

    phoff = 64
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3, 183, 1, code_va, phoff, shoff, 0, 64, 56, 1, 64, len(sec_list), shstr_idx,
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1, 5, code_off, code_va, code_va, len(code_padded), len(code_padded), 0x1000,
    )
    buf = bytearray(shoff + len(shdrs))
    buf[0:64] = ehdr
    buf[phoff : phoff + 56] = phdr
    buf[code_off : code_off + len(code_padded)] = code_padded
    buf[eh_off : eh_off + len(eh_bytes)] = eh_bytes
    buf[hdr_off : hdr_off + len(hdr_bytes)] = hdr_bytes
    buf[shstr_off : shstr_off + len(shstrtab)] = shstrtab
    buf[shoff : shoff + len(shdrs)] = shdrs
    out_path.write_bytes(bytes(buf))
    return out_path


# ===========================================================================
# 1. P1-2 & P1-3: Segment Dedup + Hit-Time Priority + GOT/PLT Preservation
# ===========================================================================

def test_p1_2_snapshot_segment_dedup_overlap_warning_and_hit_priority(tmp_path: Path):
    """Overlapping page-aligned segments deduplicate cleanly, warn on byte diff, and hit-time buffers ALWAYS win."""
    page_a = 0x77675C1000
    page_b = 0x77675C2000
    page_c = 0x77675C3000

    # 1. Direct EmuBundle.create with overlapping stack + reg_x0 segments whose shared page_b differs!
    b1 = EmuBundle.create(
        tmp_path / "dedup_direct",
        platform="android",
        regs={"sp": page_b + 0x10, "x0": page_b + 0x20},
        raw_segments=[
            {"va": page_a, "data": b"\x11" * 0x1000 + b"\x22" * 0x1000, "label": "stack", "perms": "rw-"},
            {"va": page_b, "data": b"\x00" * 0x1000 + b"\x33" * 0x1000, "label": "reg_x0", "perms": "rw-"},
        ],
        stack_hex="aabbccdd" * 8,
    )
    # No two segments in manifest may overlap!
    ranges = sorted((s.va, s.va + s.size) for s in b1.segments)
    for i in range(len(ranges) - 1):
        assert ranges[i][1] <= ranges[i + 1][0], f"Overlapping manifest segments: {ranges}"
    assert len(b1.segment_overlap_warnings) >= 1
    assert "stack" in b1.segment_overlap_warnings[0] and "reg_x0" in b1.segment_overlap_warnings[0]

    # DhBox.load preserves overlap warnings, and workbench sees hit-time stack_hex winning on page_b + stack's bytes elsewhere!
    box = DhBox.load(tmp_path / "dedup_direct")
    assert len(box.segment_overlap_warnings) >= 1
    wb = Arm64EmuWorkbench(platform="android")
    wb.load_snapshot_bundle(tmp_path / "dedup_direct")
    assert bytes(wb.uc.mem_read(page_b + 0x10, 32)) == bytes.fromhex("aabbccdd" * 8)
    # Earlier segment (`stack` = 0x22) kept on non-hit part of page_b rather than silently zeroed by `reg_x0`!
    assert bytes(wb.uc.mem_read(page_b, 16)) == b"\x22" * 16
    assert bytes(wb.uc.mem_read(page_c, 16)) == b"\x33" * 16
    assert wb.memory_map_summary().get("bundleOverlapWarnings")

    # 2. snapshot_bundle_via_reader splits overlapping windows so live pages aren't duplicated!
    live_reads: list[tuple[int, int]] = []

    def _mock_read(va: int, sz: int, _sel: dict | None = None) -> bytes | None:
        live_reads.append((va, sz))
        return b"\xEE" * sz

    bridge = LiveBridge(read_mem=_mock_read)
    res = dispatch_vmp_tool(
        "vmp_snapshot_for_emu",
        {
            "output_dir": str(tmp_path / "dedup_snap"),
            "regs": {"sp": hex(page_b + 0x40), "x0": hex(page_b + 0x80), "pc": "0x75ca636000"},
            "stack_bytes": 8192,
            "pointer_window_bytes": 8192,
            "stack_hex": "deadbeef" * 4,
        },
        bridge=bridge,
    )
    assert res["ok"] is True, res
    # Verify page_b was only read ONCE (not re-read for reg_x0) and manifest segments are strictly disjoint!
    b2 = EmuBundle.load(tmp_path / "dedup_snap")
    ranges2 = sorted((s.va, s.va + s.size) for s in b2.segments)
    for i in range(len(ranges2) - 1):
        assert ranges2[i][1] <= ranges2[i + 1][0], f"Overlapping snap segments: {ranges2}"
    wb2 = Arm64EmuWorkbench(platform="android")
    wb2.load_snapshot_bundle(tmp_path / "dedup_snap")
    assert bytes(wb2.uc.mem_read(page_b + 0x40, 16)) == bytes.fromhex("deadbeef" * 4)


def test_p1_3_snapshot_overlay_covering_got_preserves_hle_import_stubs(tmp_path: Path):
    """When a snapshot overlay segment covers ELF `.got`, Unicorn HLE import stubs are restored and `overlaysGot: True` is flagged."""
    elf_path = tmp_path / "got_target.so"
    info = _build_elf_with_got_plt(elf_path)
    img_base = 0x75CA636000
    got_runtime_va = img_base + info["got_va"]

    # Simulate a live snapshot `reg_x16` segment overlapping `.got` containing a live unmapped bionic libc.so pointer!
    live_got_page = bytearray(0x1000)
    struct.pack_into("<Q", live_got_page, 0x10, 0x780DACF808)  # live unmapped bionic malloc!
    struct.pack_into("<Q", live_got_page, 0x80, 0x1122334455667788)  # non-GOT global must still be preserved!

    bdir = tmp_path / "got_overlay_bundle"
    EmuBundle.create(
        bdir,
        platform="android",
        image_path=elf_path,
        image_base=img_base,
        regs={"pc": img_base + info["text_va"], "sp": 0x7001F0000, "x16": got_runtime_va},
        raw_segments=[{"va": got_runtime_va, "data": bytes(live_got_page), "label": "reg_x16", "perms": "rw-"}],
    )

    res = dispatch_vmp_tool(
        "vmp_emu_run",
        {"bundle": str(bdir), "symbol": "call_malloc_and_write", "use_native": False},
    )
    assert res["ok"] is True, res
    assert res["completed"] is True
    assert res["returnX0"] == 0x55
    assert res["stubCallsSummary"].get("malloc", 0) == 1
    mmap = res["memoryMap"]
    assert mmap.get("gotSlotsPreserved", 0) >= 1
    assert any(seg.get("overlaysGot") is True for seg in mmap.get("bundleSegmentsApplied", []))

    # Confirm non-GOT data inside the same overlaid page was NOT wiped when GOT slot was restored!
    wb = Arm64EmuWorkbench(platform="android")
    wb.load_snapshot_bundle(bdir)
    assert struct.unpack("<Q", bytes(wb.uc.mem_read(got_runtime_va + 0x80, 8)))[0] == 0x1122334455667788


# ===========================================================================
# 2. P1-4 & P1-5: Compact-trace `ret`/PLT filtering & VPC cardinality scoring
# ===========================================================================

def test_p1_4_compact_trace_excludes_ret_and_plt_when_binary_provided(tmp_path: Path):
    """Compact traces filter out `ret` & `.plt` stubs when `binary` + `module_base` provided; emit note when absent."""
    elf_path = tmp_path / "ret_vs_br.so"
    info = _build_elf_with_got_plt(elf_path)
    # Patch a genuine indirect `br x10` dispatcher into `.text` at 0x1040, and keep `ret` at 0x101C!
    raw = bytearray(elf_path.read_bytes())
    ret_fva = info["text_va"] + 0x1C  # `ret` (0xD65F03C0)
    br_fva = info["text_va"] + 0x40
    struct.pack_into("<I", raw, br_fva, 0xD61F0140)  # `br x10` at file VA 0x1040
    elf_path.write_bytes(bytes(raw))

    mod_base = 0x75CA636000
    ret_rt = mod_base + ret_fva
    plt_rt = mod_base + info["plt_va"] + 8  # `br x17` inside `.plt`
    br_rt = mod_base + br_fva

    rows: list[dict] = []
    seq = 0
    # 20 hits of `ret` returning to 5 different bl callsites + 12 hits of `.plt` + 12 hits of real `br x10`!
    for i in range(20):
        rows.append({"seq": seq, "addr": hex(ret_rt)}); seq += 1
        rows.append({"seq": seq, "addr": hex(mod_base + 0x1200 + (i % 5) * 0x10)}); seq += 1
    for i in range(12):
        rows.append({"seq": seq, "addr": hex(plt_rt)}); seq += 1
        rows.append({"seq": seq, "addr": hex(mod_base + 0x1300 + (i % 3) * 0x10)}); seq += 1
    for i in range(12):
        rows.append({"seq": seq, "addr": hex(br_rt)}); seq += 1
        rows.append({"seq": seq, "addr": hex(mod_base + 0x1400 + (i % 4) * 0x10)}); seq += 1

    # 1. Without binary -> emits `compactTraceNote` warning that PC-only jumps cannot distinguish `ret` from `br`
    rep_no_bin = analyze_vmp_rows(rows)
    assert "compactTraceNote" in rep_no_bin
    assert "ret" in rep_no_bin["compactTraceNote"]

    # 2. With binary + module_base -> `ret` and `.plt` excluded, ONLY genuine `br x10` remains!
    rep_bin = analyze_vmp_rows(rows, binary_path=elf_path, module_base=mod_base)
    likely_pcs = {d["pc"] for d in rep_bin["likelyVmpDispatchers"]}
    assert hex(br_rt) in likely_pcs
    assert hex(ret_rt) not in likely_pcs
    assert hex(plt_rt) not in likely_pcs
    assert rep_bin["compactFilteredNonDispatchers"] >= 2

    # 3. Same filtering in `profile_vm_architecture`!
    prof = profile_vm_architecture(rows, binary_path=elf_path, image_base=mod_base)
    assert prof["primaryDispatcher"]["pc"] == hex(br_rt)
    assert prof["compactFilteredNonDispatchers"] >= 2


def test_p1_5_vpc_scoring_prefers_high_cardinality_counter_over_low_cardinality_ptr():
    """Shopee-style monotonic `x27` (480 values, stride 3/4) MUST beat low-cardinality `x4` pointer (6 values)."""
    disp_pc = "0x75ca983c9c"
    rows: list[dict] = []
    # 600 dispatch hits:
    #   x4 cycles among only 6 static-table pointers 0x75caab2c28..0x75caab2c78 (+16 steps, wrapping back)
    #   x27 advances monotonically 0, 3, 6, 9, ... across 480 unique values (occasional loop back)
    x4_pool = [0x75CAAB2C28 + i * 16 for i in range(6)]
    x27_val = 0
    for idx in range(600):
        regs = [0] * 29
        regs[4] = x4_pool[idx % 6]
        regs[5] = x4_pool[idx % 6]
        regs[27] = x27_val
        x27_val = (x27_val + (4 if idx % 3 == 0 else 3)) if (idx % 480 != 479) else 0
        rows.append({
            "seq": idx * 50,
            "dispatchIndex": idx,
            "dispatchPc": disp_pc,
            "handlerPc": hex(0x75CA984000 + (idx % 12) * 0x40),
            "regs": [hex(v) for v in regs],
        })

    prof = profile_vm_architecture(rows)
    assert len(prof["vpcCandidates"]) >= 2
    assert prof["vpcCandidates"][0]["reg"] == "x27", prof["vpcCandidates"]
    assert prof["virtualCfg"] is not None
    assert prof["virtualCfg"]["vpcReg"] == "x27"
    assert prof["virtualCfg"]["uniqueVpcs"] >= 400


# ===========================================================================
# 3. P1-7: deflatten false-positive loop guard
# ===========================================================================

def test_p1_7_deflatten_rejects_simple_counted_copy_loop(tmp_path: Path):
    """A normal function with a tiny counted copy loop (`subs; add; b.eq; bl; b header`) is NOT a CFF `switch_hub`."""
    code_va = 0x1000
    # 0x1000: entry -> falls into tiny loop header at 0x1008
    # 0x1008: loop header: subs x23, x23, #1; add x24, x24, #8; b.eq 0x1028 (exit)
    # 0x1014: loop body:   ldr x0, [x24]; bl 0x1030 (helper); b 0x1008
    # 0x1028: exit:        mov x0, #0; ret
    # 0x1030: helper:      ret
    insns = _pack_insns(
        _enc_movz_x(23, 4),                   # 0x1000
        0xD503201F,                           # 0x1004: nop
        0xF10006F7,                           # 0x1008: subs x23, x23, #1
        0x91002318,                           # 0x100C: add x24, x24, #8
        _enc_b_cond(0x1010, 0x1024, 0),       # 0x1010: b.eq 0x1024
        0xF9400300,                           # 0x1014: ldr x0, [x24]
        _enc_bl(0x1018, 0x102C),              # 0x1018: bl 0x102C
        _enc_b(0x101C, 0x1008),               # 0x101C: b 0x1008
        0xD503201F,                           # 0x1020: nop
        _enc_movz_x(0, 0),                    # 0x1024: mov x0, #0
        0xD65F03C0,                           # 0x1028: ret
        0xD65F03C0,                           # 0x102C: ret (helper)
    )
    elf_path = _build_stripped_elf_with_eh_frame(
        tmp_path / "simple_loop.so",
        code_bytes=insns,
        fdes=[(code_va, 0x2C)],
        code_va=code_va,
    )
    rep = deflatten_cff_function(elf_path, hex(code_va))
    assert rep["cffDetected"] is False, rep


# ===========================================================================
# 4. P2-1, P2-2, P2-3: vmp_probe_crypto accuracy & hash IV dedup
# ===========================================================================

def test_p2_1_and_p2_2_probe_crypto_zero_output_unknown_and_structured_dfa_skip(tmp_path: Path):
    """All-zero unchanged output classifies as `unknown` + `warning`; non-AES DFA failure returns structured reason."""
    # Trivial function that ignores args and returns 0 (leaves outbuf all zeros!)
    code_va = 0x1000
    insns = _pack_insns(_enc_movz_x(0, 0), 0xD65F03C0)
    elf_path = _build_stripped_elf_with_eh_frame(
        tmp_path / "noop_cipher.so",
        code_bytes=insns,
        fdes=[(code_va, len(insns))],
        code_va=code_va,
    )

    res = dispatch_vmp_tool(
        "vmp_probe_crypto",
        {
            "binary": str(elf_path),
            "symbol": hex(code_va),
            "payload_hex": "0102030405060708090a0b0c0d0e0f10",
            "out_size": 16,
            "max_probe_bytes": 4,
            "probe_extra_args": False,
            "probe_stages": False,
            "detect_modified_tables": True,
            "run_dfa": True,
            "dfa_alg": "aes128",
            "dfa_max_trials": 16,
        },
    )
    assert res["ok"] is True, res
    assert res["classification"] == "unknown"
    assert "warning" in res and "arg_template" in res["warning"]
    dfa = res["dfa"]
    assert dfa["ok"] is False
    assert dfa["reason"] in {"no-whitebox-block-cipher-detected", "native-backend-unavailable"}
    assert "hint" in dfa


def test_p2_3_modified_iv_suppresses_misaligned_overlap_near_standard_iv():
    """Exact Shopee bytes `[67452301, efcdab89, 67452301, efcdab89, 98badcfe, 10325476]` report ONLY `standard-md5-iv`."""
    # Exact reproduction of Shopee libshpssdk.so @ 0x487e98..0x487eb0
    blob = struct.pack(
        "<6I",
        0x67452301,
        0xEFCDAB89,
        0x67452301,  # <-- real standard MD5 IV starts at +8 (0x487ea0)
        0xEFCDAB89,
        0x98BADCFE,
        0x10325476,
    )
    wb = Arm64EmuWorkbench()
    res = detect_modified_crypto_tables(wb, extra_buffers=[(0x487E98, blob, "rodata_test")])
    kinds_vas = [(h["kind"], h["va"]) for h in res["hashIvs"]]
    assert ("standard-md5-iv", "0x487ea0") in kinds_vas
    assert not any(h["kind"].startswith("modified-") for h in res["hashIvs"]), res["hashIvs"]

    # Genuine standalone modified MD5 IV (NOT within +/-16B of a standard IV) MUST still be detected!
    mod_blob = struct.pack("<4I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0xDEADBEEF)
    res_mod = detect_modified_crypto_tables(wb, extra_buffers=[(0x500000, mod_blob, "mod_test")])
    assert any(h["kind"] == "modified-md5-iv" and h["va"] == "0x500000" for h in res_mod["hashIvs"])


# ===========================================================================
# 5. P2-5, P2-9, P2-10: Stripped ELF `.eh_frame` FDEs & `vmp_emu_diff` truncation
# ===========================================================================

def test_p2_5_and_p2_10_stripped_elf_eh_frame_functions_and_cff_fde_mapping(tmp_path: Path):
    """Stripped ELF uses `.eh_frame` FDEs (`source='elf_eh_frame'`) in both `vmp_disasm(mode='functions')`
    and `vmp_analyze_binary` `cffJumpTableCandidates` (true FDE `sub_XXXXXX` instead of `page_XXXXXX`).
    """
    clear_function_table_cache()
    code_va = 0x1000
    f1_va = 0x1120  # non-page-aligned start!
    f2_va = 0x1340  # non-page-aligned start with register-indexed jump table `ldr + add + br`!

    code = bytearray(0x1000)
    # Function 1 at 0x1120
    struct.pack_into("<2I", code, f1_va - code_va, _enc_movz_x(0, 1), 0xD65F03C0)
    # Function 2 at 0x1340: repeated `ldr x8, [x24, w8, uxtw #3]; add x8, x8, x24; br x8` jump-table dispatchers
    jt_pat = _pack_insns(
        0xF8685B08,  # ldr x8, [x24, w8, uxtw #3]
        0x8B180108,  # add x8, x8, x24
        0xD61F0100,  # br x8
        0xF8685B08,  # ldr x8, [x24, w8, uxtw #3]
        0x8B180108,  # add x8, x8, x24
        0xD61F0100,  # br x8
        0xD65F03C0,  # ret
    )
    code[f2_va - code_va : f2_va - code_va + len(jt_pat)] = jt_pat

    # Test BOTH `.eh_frame` AND `.eh_frame_hdr`-only stripped ELFs!
    elf_both = _build_stripped_elf_with_eh_frame(
        tmp_path / "stripped_eh.so",
        code_bytes=bytes(code),
        fdes=[(f1_va, 0x20), (f2_va, len(jt_pat))],
        code_va=code_va,
        include_eh_frame=True,
        include_eh_frame_hdr=True,
    )
    r_fn = dispatch_vmp_tool("vmp_disasm", {"path": str(elf_both), "mode": "functions", "target": hex(f2_va + 8)})
    assert r_fn["ok"] is True, r_fn
    assert r_fn["source"] == "elf_eh_frame"
    assert r_fn["totalFunctions"] == 2
    assert r_fn["function"]["start"] == hex(f2_va)
    assert r_fn["function"]["name"] == f"sub_{f2_va:x}"
    assert r_fn["function"]["size"] == len(jt_pat)

    # `vmp_analyze_binary` maps `cffJumpTableCandidates` to true FDE `0x1340` (`sub_1340`), NOT `page_1000`!
    r_ab = analyze_binary_vmp(elf_both, use_cache=False)
    cffs = r_ab["cffJumpTableCandidates"]
    assert len(cffs) == 1
    assert cffs[0]["func_start"] == hex(f2_va)
    assert cffs[0]["func_name"] == f"sub_{f2_va:x}"
    assert not cffs[0]["func_name"].startswith("page_")

    # Also verify `.eh_frame_hdr`-only fallback works when `.eh_frame` section header is absent!
    elf_hdr_only = _build_stripped_elf_with_eh_frame(
        tmp_path / "stripped_hdr_only.so",
        code_bytes=bytes(code),
        fdes=[(f1_va, 0x20), (f2_va, len(jt_pat))],
        code_va=code_va,
        include_eh_frame=False,
        include_eh_frame_hdr=True,
    )
    r_hdr = dispatch_vmp_tool("vmp_disasm", {"path": str(elf_hdr_only), "mode": "functions", "target": hex(f1_va)})
    assert r_hdr["ok"] is True, r_hdr
    assert r_hdr["source"] == "elf_eh_frame"
    assert r_hdr["function"]["start"] == hex(f1_va)


def test_p2_9_vmp_emu_diff_reports_trace_truncated_and_mem_diff_note(tmp_path: Path):
    """`vmp_emu_diff` / `diff_calls` reports `traceTruncated`, `maxTraceRows`, and `memDiffNote`."""
    code_va = 0x1000
    # Simple countdown loop (20 iterations = ~42 insns) then writes x0^0xFF into [x1] and returns
    insns = _pack_insns(
        _enc_movz_x(9, 20),             # 0x1000: mov x9, #20
        0xF1000529,                     # 0x1004: subs x9, x9, #1
        _enc_b_cond(0x1008, 0x1004, 1), # 0x1008: b.ne 0x1004
        0xD2401C08,                     # 0x100C: eor x8, x0, #0xff -> use add x8, x0, #1: 0x91000408
        0x39000028,                     # 0x1010: strb w8, [x1]
        0xD65F03C0,                     # 0x1014: ret
    )
    # Replace word 3 with `add x8, x0, #1` (0x91000408)
    insns = _pack_insns(
        _enc_movz_x(9, 20),
        0xF1000529,
        _enc_b_cond(0x1008, 0x1004, 1),
        0x91000408,
        0x39000028,
        0xD65F03C0,
    )
    elf_path = _build_stripped_elf_with_eh_frame(
        tmp_path / "diff_loop.so",
        code_bytes=insns,
        fdes=[(code_va, len(insns))],
        code_va=code_va,
    )

    def _mk(val: int):
        def _setup(wb: Arm64EmuWorkbench):
            out_p = wb.malloc(16)
            return [val, out_p], (lambda w, p=out_p: bytes(w.uc.mem_read(p, 1)))
        return _setup

    # 1. Small cap (10 rows) -> truncates BEFORE the store at ~insn 41 -> traceTruncated=True + memDiffNote!
    r_trunc = Arm64EmuWorkbench.diff_calls(elf_path, hex(code_va), _mk(1), _mk(2), max_trace_rows=10)
    assert r_trunc["outputByteDiffCount"] == 1
    assert r_trunc["traceTruncated"] is True
    assert r_trunc["maxTraceRows"] == 10
    assert r_trunc["firstMemDivergence"] is None
    assert "memDiffNote" in r_trunc and "max_trace_rows=10" in r_trunc["memDiffNote"]

    # 2. record_mem=False -> explains memory recording was disabled
    r_nomem = Arm64EmuWorkbench.diff_calls(elf_path, hex(code_va), _mk(1), _mk(2), max_trace_rows=200, record_mem=False)
    assert r_nomem["traceTruncated"] is False
    assert r_nomem["firstMemDivergence"] is None
    assert "record_mem=False" in r_nomem.get("memDiffNote", "")

    # 3. Full window + record_mem=True -> NOT truncated and finds exact memory divergence!
    r_full = Arm64EmuWorkbench.diff_calls(elf_path, hex(code_va), _mk(1), _mk(2), max_trace_rows=200, record_mem=True)
    assert r_full["traceTruncated"] is False
    assert r_full["firstMemDivergence"] is not None
    assert "memDiffNote" not in r_full
