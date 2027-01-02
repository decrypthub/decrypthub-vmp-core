"""PC-side High-Speed Offline Binary Indexer & VMP Static Analyzer (ELF + Mach-O ARM64).

Capabilities:
- Re-exports unified ELF64 / Mach-O 64-bit ARM64 loader (`binary_loader.py`)
- Automatic detection & BFS devirtualization of ARM64 `x30`-relative inline jump-table dispatchers
- Computed-goto indirect branch (`br xN`) VMP dispatcher & direct `svc #0` syscall scanning
- Static crypto primitive & white-box LUT discovery + SQLite `BinaryIndexCache`
"""
from __future__ import annotations

import array
import bisect
import hashlib
import json
import math
import os
import re
import sqlite3
import struct
import sys
import threading
import uuid
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import numpy as _np  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - optional fast-path accelerator
    _np = None  # type: ignore[assignment]

from .binary_loader import (
    CS_ARCH_ARM64,
    CS_MODE_ARM,
    Cs,
    LoadedImage,
    Section,
    Segment,
    _DARWIN_ARM64_SYSCALLS,
    _LINUX_ARM64_SYSCALLS,
    _load_elf,
    _load_macho,
    _make_arm64_cs,
    decode_arm64_stub_got_va,
    decode_chained_ptr,
    index_macho_cfstrings,
    load_binary,
    lookup_arm64_syscall_name,
    strip_arm64_pac,
)

# Known cryptographic signatures
# ---------------------------------------------------------------------------
_AES_SBOX_HEAD = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
_AES_INV_SBOX_HEAD = bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")
_OPENSSL_AES_TTABLE = bytes.fromhex("a56363c6847c7cf8")
_SHA256_K_LE = struct.pack("<4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
_SHA256_K_BE = struct.pack(">4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
_SHA256_IV_LE = struct.pack("<4I", 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A)
_SHA1_IV_LE = struct.pack("<5I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
_MD5_IV_LE = struct.pack("<4I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
_SM4_SBOX_HEAD = bytes.fromhex("d690e9fecce13db716b614c228fb2c05")
_SM4_FK_LE = struct.pack("<4I", 0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC)
_SM4_FK_BE = struct.pack(">4I", 0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC)
_SM3_IV_LE = struct.pack("<4I", 0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600)
_SM3_IV_BE = struct.pack(">4I", 0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600)
_CHACHA20_SIGMA = b"expand 32-byte k"
_BASE64_STD = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

_ARMV8_CRYPTO_MNEMS = {
    "aese", "aesd", "aesmc", "aesimc",
    "sha1c", "sha1p", "sha1m", "sha1h", "sha1su0", "sha1su1",
    "sha256h", "sha256h2", "sha256su0", "sha256su1",
    "sha512h", "sha512h2", "sha512su0", "sha512su1",
    "sm4e", "sm4ekey", "sm3ss1", "sm3tt1a", "sm3tt1b", "sm3tt2a", "sm3tt2b",
    "eor3", "rax1", "xar", "bcax",
    "pmull", "pmull2",
}

def _decode_arm64_bl_target(insn_word: int, pc: int) -> int | None:
    if (insn_word & 0xFC000000) != 0x94000000:
        return None
    imm26 = insn_word & 0x03FFFFFF
    if imm26 & (1 << 25):
        imm26 -= (1 << 26)
    return pc + (imm26 << 2)


def _decode_arm64_b_target(insn_word: int, pc: int) -> int | None:
    if (insn_word & 0xFC000000) != 0x14000000:
        return None
    imm26 = insn_word & 0x03FFFFFF
    if imm26 & (1 << 25):
        imm26 -= (1 << 26)
    return pc + (imm26 << 2)


def detect_x30_dispatchers(img: LoadedImage) -> list[dict[str, Any]]:
    """Detect Meituan-style ARM64 `x30`-relative inline jump-table dispatchers:
        ldr wN, [x30, wM, uxtw #2]
        add x30, x30, wN, uxtw
        ...
        ret
    and automatically discover every `bl <dispatcher>` site and its inline u32 offset table.
    """
    md = _make_arm64_cs()
    found: list[dict[str, Any]] = []
    seen_disp: set[int] = set()

    for sec in img.exec_sections():
        raw = img.data[sec.fileoff:sec.fileoff + sec.size]
        # Fast pre-scan over 32-bit words for `add x30, x30, wN, uxtw` (encoding: 0x8b2043de | (Rm << 16))
        # ARM64 ADD (extended register, 64-bit): sf=1 op=0 S=0 01011 opt=00 1 Rm option=010(uxtw) imm3=000 Rn=30 Rd=30
        # => 1 0 0 01011 00 1 Rm[4:0] 010 000 11110 11110 = 0x8b2043de (mask ~0x001f0000)
        for off in range(4, len(raw) - 4, 4):
            w = struct.unpack_from("<I", raw, off)[0]
            # Match `add x30, x30, wN, uxtw` (0x8B2043DE), `sxtw` (0x8B20C3DE), or `add x30, x30, xN` (0x8B0003DE)
            if (w & 0xFFE0FFFF) not in (0x8B2043DE, 0x8B20C3DE, 0x8B0003DE):
                continue
            rm = (w >> 16) & 0x1F
            # Check previous instruction is `ldr/ldrsw <rm>, [x30, w?/x?, uxtw/lsl #2]`
            prev = struct.unpack_from("<I", raw, off - 4)[0]
            if (prev & 0xFFE0FFE0) not in (0xB8605BC0, 0xB8A05BC0, 0xB8607BC0, 0xB8A07BC0):
                continue
            rt = prev & 0x1F
            if rt != rm:
                continue
            # Check `ret` (0xd65f03c0) within next 3 instructions
            has_ret = False
            for k in range(1, 5):
                if off + k * 4 + 4 <= len(raw):
                    nw = struct.unpack_from("<I", raw, off + k * 4)[0]
                    if nw == 0xD65F03C0:
                        has_ret = True
                        break
            if not has_ret:
                continue
            # Entry may have 1-2 prologue insns (e.g. `stp x0, x1, [sp, #-16]!`) before `ldr`
            entry_off = off - 4
            if entry_off >= 4:
                pre2 = struct.unpack_from("<I", raw, entry_off - 4)[0]
                # `stp x?, x?, [sp, #-imm]!` -> (pre2 & 0xFFC003E0) == 0xA98003E0
                if (pre2 & 0xFFC003E0) == 0xA98003E0:
                    entry_off -= 4
            disp_va = sec.vaddr + entry_off
            if disp_va in seen_disp:
                continue
            seen_disp.add(disp_va)
            insns = [f"{i.address:#x}: {i.mnemonic} {i.op_str}".strip() for i in md.disasm(raw[entry_off:off + 16], disp_va)]
            found.append({
                "dispatcherVa": hex(disp_va),
                "symbol": img.addr_to_sym.get(disp_va),
                "section": sec.name,
                "idxReg": f"w{(prev >> 16) & 0x1F}",
                "offsetReg": f"w{rm}",
                "disasm": insns[:6],
                "callSites": [],
            })

    if not found:
        return []

    disp_map = {int(d["dispatcherVa"], 16): d for d in found}
    disp_sym_to_va = {d["symbol"]: int(d["dispatcherVa"], 16) for d in found if d.get("symbol")}

    # Resolve 1-hop PLT / stub entries pointing to any detected x30 dispatcher (common in ELF .so)
    plt_to_disp: dict[int, int] = {}
    for sec in img.sections:
        if not sec.executable or sec.size < 16 or sec.name not in {".plt", "__stubs", "__auth_stubs"}:
            continue
        raw = img.data[sec.fileoff:sec.fileoff + sec.size]
        for off in range(0, len(raw) - 12, 4):
            w0 = struct.unpack_from("<I", raw, off)[0]
            # ADRP x16, #page: (w0 & 0x9F00001F) == 0x90000010
            if (w0 & 0x9F00001F) != 0x90000010:
                continue
            w1 = struct.unpack_from("<I", raw, off + 4)[0]
            # LDR x17, [x16, #uimm12*8]: (w1 & 0xFFC003FF) == 0xF9400211
            if (w1 & 0xFFC003FF) != 0xF9400211:
                continue
            stub_va = sec.vaddr + off
            immlo = (w0 >> 29) & 3
            immhi = (w0 >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= (1 << 21)
            page = (stub_va & ~0xFFF) + (imm << 12)
            uimm12 = ((w1 >> 10) & 0xFFF) * 8
            got_va = page + uimm12
            sym = img.imports.get(got_va)
            if sym and sym in disp_sym_to_va:
                plt_to_disp[stub_va] = disp_sym_to_va[sym]

    # Scan all executable sections for `bl <dispatcherVa>` or `bl <dispatcher@plt>`
    for sec in img.exec_sections():
        raw = img.data[sec.fileoff:sec.fileoff + sec.size]
        for off in range(0, len(raw) - 4, 4):
            w = struct.unpack_from("<I", raw, off)[0]
            pc = sec.vaddr + off
            tgt = _decode_arm64_bl_target(w, pc)
            if tgt is None:
                continue
            real_disp = tgt if tgt in disp_map else plt_to_disp.get(tgt)
            if real_disp is not None:
                site = devirt_x30_site(img, pc, real_disp)
                if tgt != real_disp:
                    site["viaPltVa"] = hex(tgt)
                disp_map[real_disp]["callSites"].append(site)

    return found


def devirt_x30_site(img: LoadedImage, bl_va: int, dispatcher_va: int, *, max_states: int = 512) -> dict[str, Any]:
    """Extract inline u32 state table at `bl_va + 4` and BFS-recover reachable state blocks."""
    md = _make_arm64_cs()
    table_va = bl_va + 4
    table_off = img.va_to_off(table_va)
    sec = img.section_of(table_va)
    if table_off is None or sec is None:
        return {"blVa": hex(bl_va), "tableVa": hex(table_va), "states": {}, "blocks": []}

    # Read consecutive valid inline u32 relative offsets until hitting the first target or invalid entry
    states: dict[int, int] = {}
    first_target: int | None = None
    for idx in range(max_states):
        entry_va = table_va + idx * 4
        if first_target is not None and entry_va >= first_target:
            break
        o = table_off + idx * 4
        if o + 4 > len(img.data):
            break
        rel = struct.unpack_from("<I", img.data, o)[0]
        if rel == 0 or rel > 0x02000000 or (rel & 3) != 0:
            break
        tgt = table_va + rel
        if not (sec.vaddr <= tgt < sec.vaddr + sec.size):
            break
        probe = img.read_va(tgt, 4)
        if not probe:
            break
        dis = list(md.disasm(probe, tgt))
        if not dis or dis[0].mnemonic == "udf":
            break
        states[idx] = tgt
        if first_target is None or tgt < first_target:
            first_target = tgt

    # Detect initial state set immediately before `bl_va`
    start_state: int | None = None
    pre_bytes = img.read_va(bl_va - 16, 16)
    if pre_bytes:
        for ins in md.disasm(pre_bytes, bl_va - 16):
            if ins.mnemonic == "mov" and (ins.op_str.startswith("x0, #") or ins.op_str.startswith("w0, #")):
                try:
                    start_state = int(ins.op_str.split("#", 1)[1], 0)
                except ValueError:
                    pass
            elif ins.mnemonic == "ldr" and ins.op_str.startswith("w0, #"):
                try:
                    lit_va = int(ins.op_str.split("#", 1)[1], 0)
                    lb = img.read_va(lit_va, 4)
                    if lb:
                        start_state = struct.unpack("<I", lb)[0]
                except ValueError:
                    pass

    # BFS over state blocks
    blocks: list[dict[str, Any]] = []
    visited: set[int] = set()
    q: deque[int] = deque()
    if start_state is not None and start_state in states:
        q.append(states[start_state])
    for st_idx in sorted(states):
        if states[st_idx] not in q:
            q.append(states[st_idx])

    addr_to_states: dict[int, list[int]] = {}
    for st_idx, tgt in states.items():
        addr_to_states.setdefault(tgt, []).append(st_idx)

    while q and len(blocks) < 256:
        va = q.popleft()
        if va in visited:
            continue
        visited.add(va)
        code = img.read_va(va, 400)
        if not code:
            continue
        ins_list = []
        next_state: int | None = None
        tail_kind = "fallthrough"
        tail_target: int | None = None
        calls: list[str] = []

        for ins in md.disasm(code, va):
            ins_list.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}".strip())
            if ins.mnemonic == "mov" and (ins.op_str.startswith("x0, #") or ins.op_str.startswith("w0, #")):
                try:
                    next_state = int(ins.op_str.split("#", 1)[1], 0)
                except ValueError:
                    pass
            elif ins.mnemonic == "bl":
                try:
                    ct = int(ins.op_str.lstrip("#"), 0)
                    calls.append(img.addr_to_sym.get(ct) or hex(ct))
                except ValueError:
                    calls.append(ins.op_str)
            elif ins.mnemonic == "blr":
                calls.append(f"blr {ins.op_str}")
            elif ins.mnemonic == "b":
                try:
                    bt = int(ins.op_str.lstrip("#"), 0)
                    if bt == bl_va:
                        tail_kind = "dispatch"
                        tail_target = bt
                    else:
                        tail_kind = "branch"
                        tail_target = bt
                        if bt not in visited and img.is_exec(bt):
                            q.append(bt)
                except ValueError:
                    tail_kind = "branch"
                break
            elif ins.mnemonic in {"ret", "retaa", "retab"}:
                tail_kind = "ret"
                break
            if len(ins_list) >= 80:
                break

        blocks.append({
            "va": hex(va),
            "stateIds": addr_to_states.get(va, []),
            "insnCount": len(ins_list),
            "tail": tail_kind,
            "nextState": next_state,
            "calls": calls,
            "disasmPreview": ins_list[:16],
        })

    return {
        "blVa": hex(bl_va),
        "dispatcherVa": hex(dispatcher_va),
        "tableVa": hex(table_va),
        "startState": start_state,
        "stateCount": len(states),
        "states": {str(k): hex(v) for k, v in sorted(states.items())},
        "blocks": blocks,
    }


# ---------------------------------------------------------------------------
# General VMP Patterns, Direct Syscalls, and Crypto / White-Box LUT Scanner
# ---------------------------------------------------------------------------
def _shannon_entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    counts = [0] * 256
    for b in buf:
        counts[b] += 1
    n = float(len(buf))
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def _is_plt_veneer_br(raw: bytes, off: int, rn: int) -> bool:
    """Return True only when `br x16`/`br x17` matches a genuine 2-3 insn PLT/linker veneer
    (`adrp x16/x17, #page; ldr/add x16/x17, [x16/x17, #imm]; br x16/x17`) rather than a
    computed-table OLLVM indirect-branch or copied-LR VMP dispatcher.
    """
    if rn not in (16, 17) or off < 8:
        return False
    w_prev1 = struct.unpack_from("<I", raw, off - 4)[0]
    w_prev2 = struct.unpack_from("<I", raw, off - 8)[0]
    # PLT veneer #1: adrp x16, #... ; ldr x17, [x16, #uimm] ; (optional add x16) ; br x17
    # PLT veneer #2: adrp x16, #... ; add x16, x16, #imm ; br x16
    is_adrp_16_17_2 = (w_prev2 & 0x9F00001E) == 0x90000010
    is_ldr_uimm_16_17_1 = (w_prev1 & 0xFFC003DE) == 0xF9400210
    is_add_imm_16_17_1 = (w_prev1 & 0xFF8003DE) == 0x91000210
    if is_adrp_16_17_2 and (is_ldr_uimm_16_17_1 or is_add_imm_16_17_1):
        return True
    if off >= 12:
        w_prev3 = struct.unpack_from("<I", raw, off - 12)[0]
        is_adrp_3 = (w_prev3 & 0x9F00001E) == 0x90000010
        is_ldr_2 = (w_prev2 & 0xFFC003DE) == 0xF9400210
        if is_adrp_3 and is_ldr_2 and is_add_imm_16_17_1:
            return True
    return False


def _is_plt_veneer_br_words(words: Any, idx: int, rn: int) -> bool:
    """Zero-copy uint32-array twin of `_is_plt_veneer_br`."""
    if rn not in (16, 17) or idx < 2:
        return False
    w_prev1 = int(words[idx - 1])
    w_prev2 = int(words[idx - 2])
    is_adrp_16_17_2 = (w_prev2 & 0x9F00001E) == 0x90000010
    is_ldr_uimm_16_17_1 = (w_prev1 & 0xFFC003DE) == 0xF9400210
    is_add_imm_16_17_1 = (w_prev1 & 0xFF8003DE) == 0x91000210
    if is_adrp_16_17_2 and (is_ldr_uimm_16_17_1 or is_add_imm_16_17_1):
        return True
    if idx >= 3:
        w_prev3 = int(words[idx - 3])
        is_adrp_3 = (w_prev3 & 0x9F00001E) == 0x90000010
        is_ldr_2 = (w_prev2 & 0xFFC003DE) == 0xF9400210
        if is_adrp_3 and is_ldr_2 and is_add_imm_16_17_1:
            return True
    return False


def _classify_br_jump_table(words: Any, idx: int, rn: int) -> tuple[str | None, bool, int]:
    """Pure bitwise classifier for ARM64 OLLVM/CFF jump-table dispatchers preceding `br`/`braa*`/`brab*`.

    Detects:
    - `ldr_indexed_add_br` / `ldrsw_indexed_add_br`: register-indexed `ldr`/`ldrsw [Xbase, X/Widx, ...]` + `add`/`sub`/`eor` + `br Xn`
    - `ldr_indexed_br`: register-indexed `ldr [Xbase, X/Widx, ...]` + `br Xn` (direct VM/CFF pointer table)
    - `ldr_add_br`: `adrp`/`adr` + `ldr`/`ldrsw` (unsigned offset) + `add`/`sub`/`eor` + `br Xn`
    - `adr_add_br`: `adr`/`adrp` + `add`/`sub` targeting `Xn` + `br Xn`
    - `copied_lr`: `mov`/`add` copying `x30` (LR) into a branch register (inline jump-table variant)
    """
    lo = max(0, idx - 8)
    has_idx_ldr = False
    has_ldrsw = False
    has_uimm_ldr = False
    has_alu = False
    writes_rn_alu = False
    has_adr = False
    copied_lr = False

    for k in range(idx - 1, lo - 1, -1):
        wk = int(words[k])
        if wk == 0 or (wk & 0xFFE0001F) == 0xD4200000:  # UDF / BRK
            break
        if (wk & 0xFC000000) == 0x14000000:  # unconditional B
            break
        if (wk & 0xFE1F0000) == 0xD61F0000:  # BR / BRAA / BRAB / RET (stop unless BLR)
            if (wk & 0xFFFFFC1F) != 0xD63F0000:
                break
        # Check copied LR (`mov Xd, x30` = ORR Xd, XZR, X30; or `add Xd, x30, ...`)
        if (
            (wk & 0xFFFFFFE0) == 0xAA1E03E0
            or (wk & 0xFF8003E0) == 0x910003C0
            or (wk & 0xFF0003E0) == 0x8B0003C0
        ):
            copied_lr = True
        # Register-indexed LDR/LDRSW/LDRH/LDRB (`V=0`, `opc != 0`)
        if (wk & 0x3F200C00) == 0x38200800 and ((wk >> 22) & 0x3) != 0:
            has_idx_ldr = True
            if ((wk >> 30) & 0x3) == 2 and ((wk >> 22) & 0x3) == 2:
                has_ldrsw = True
        # Unsigned-offset LDR/LDRSW/LDRH/LDRB (`V=0`, `opc != 0`)
        elif (wk & 0x3F000000) == 0x39000000 and ((wk >> 22) & 0x3) != 0:
            has_uimm_ldr = True
            if ((wk >> 30) & 0x3) == 2 and ((wk >> 22) & 0x3) == 2:
                has_ldrsw = True
        # 64-bit ADD/SUB (imm, shifted/extended reg) or EOR (shifted reg)
        elif (
            (wk & 0xBF800000) == 0x91000000
            or (wk & 0xBF000000) == 0x8B000000
            or (wk & 0xFF200000) == 0xCA000000
        ):
            has_alu = True
            if (wk & 0x1F) == rn:
                writes_rn_alu = True
        # ADRP / ADR
        elif (wk & 0x9F000000) in (0x90000000, 0x10000000):
            has_adr = True

    pattern: str | None = None
    score = 1
    if has_idx_ldr and has_alu:
        pattern = "ldrsw_indexed_add_br" if has_ldrsw else "ldr_indexed_add_br"
        score += 5
    elif has_idx_ldr:
        pattern = "ldr_indexed_br"
        score += 4
    elif has_uimm_ldr and has_alu and has_adr:
        pattern = "ldr_add_br"
        score += 3
    elif has_adr and has_alu and writes_rn_alu:
        pattern = "adr_add_br"
        score += 3
    elif has_ldrsw or (has_uimm_ldr and has_alu):
        score += 2
    if copied_lr:
        score += 4
    if rn not in (16, 17):
        score += 1
    return pattern, copied_lr, score


def scan_indirect_and_syscalls(img: LoadedImage, *, max_hits: int = 128) -> dict[str, Any]:
    """Scan executable sections for `br xN`/`braa*` indirect dispatchers, OLLVM/CFF register-indexed
    jump-table clusters, `svc #0/#0x80` direct syscalls, ARM64e PAC usage, and ARMv8/v8.2 hardware crypto clusters.
    """
    md = _make_arm64_cs()
    # Top-scored br sites kept without running Capstone until final top-K selection
    br_ranked: list[tuple[int, int, str, int, int, bool, bool, str | None]] = []
    # Raw (va, rn, pattern) list for OLLVM/CFF enclosing-function clustering
    br_cluster_events: list[tuple[int, str | None]] = []
    br_total = 0
    jt_br_total = 0
    svc_sites: list[dict[str, Any]] = []
    crypto_clusters: dict[int, int] = {}
    pac_fn_count = 0
    br_pool_cap = max(max_hits * 8, 512)
    min_pool_score = 0

    def _record_svc(sec_obj: Section, sec_raw: bytes | memoryview, off_b: int, w: int) -> None:
        if len(svc_sites) >= max_hits:
            return
        va = sec_obj.vaddr + off_b
        nr_guess = None
        lo = max(0, off_b - 24)
        pre = list(md.disasm(bytes(sec_raw[lo:off_b + 4]), sec_obj.vaddr + lo))
        for ins in reversed(pre[:-1]):
            if ins.mnemonic == "mov" and (
                ins.op_str.startswith("x8, #")
                or ins.op_str.startswith("w8, #")
                or ins.op_str.startswith("x16, #")
                or ins.op_str.startswith("w16, #")
            ):
                try:
                    nr_guess = int(ins.op_str.split("#", 1)[1], 0)
                    break
                except ValueError:
                    pass
        svc_sites.append({
            "va": hex(va),
            "section": sec_obj.name,
            "svcImm": 0x80 if w == 0xD4001001 else 0,
            "syscallNr": nr_guess,
            "syscallName": lookup_arm64_syscall_name(nr_guess, darwin=(w == 0xD4001001)),
            "context": [f"{i.address:#x}: {i.mnemonic} {i.op_str}" for i in pre[-4:]],
        })

    def _record_br(sec_obj: Section, words_win: Any, wi: int, abs_word_idx: int, w: int) -> None:
        nonlocal br_total, jt_br_total, min_pool_score
        rn = (w >> 5) & 0x1F
        if _is_plt_veneer_br_words(words_win, wi, rn):
            return
        br_total += 1
        va = sec_obj.vaddr + (abs_word_idx << 2)
        pat, copied_lr, score = _classify_br_jump_table(words_win, wi, rn)
        if pat is not None:
            jt_br_total += 1
        br_cluster_events.append((va, pat))
        is_pac = (w & 0xFFFFFC1F) != 0xD61F0000
        if len(br_ranked) < br_pool_cap or score > min_pool_score:
            br_ranked.append((score, va, sec_obj.name, sec_obj.fileoff + (abs_word_idx << 2), rn, is_pac, copied_lr, pat))
            if len(br_ranked) >= br_pool_cap * 2:
                br_ranked.sort(key=lambda item: (-item[0], item[1]))
                del br_ranked[br_pool_cap:]
                min_pool_score = br_ranked[-1][0]

    chunk_words = 4_194_304  # 16 MB chunks keep peak RAM bounded on 250MB+ Mach-O

    for sec in img.exec_sections():
        if sec.size < 4 or sec.fileoff < 0 or sec.fileoff >= len(img.data):
            continue
        sec_end_file = min(len(img.data), sec.fileoff + sec.size)
        sec_raw = memoryview(img.data)[sec.fileoff:sec_end_file]
        total_words = len(sec_raw) // 4
        if total_words <= 0:
            continue

        if _np is not None:
            u_pac1 = _np.uint32(0xD503237F)
            u_pac2 = _np.uint32(0xD503233F)
            u_svc1 = _np.uint32(0xD4000001)
            u_svc2 = _np.uint32(0xD4001001)
            u_brm1 = _np.uint32(0xFFFFFC1F)
            u_brm2 = _np.uint32(0xFFFFFC00)
            u_br0 = _np.uint32(0xD61F0000)
            u_br1 = _np.uint32(0xD61F081F)
            u_br2 = _np.uint32(0xD61F0C1F)
            u_br3 = _np.uint32(0xD71F0800)
            u_br4 = _np.uint32(0xD71F0C00)
            u_cm1 = _np.uint32(0xFF3E0C00)
            u_cm2 = _np.uint32(0xFFE08C00)
            u_cm3 = _np.uint32(0xBF20FC00)
            u_cm4 = _np.uint32(0xFF000000)

            for chunk_start in range(0, total_words, chunk_words):
                clen = min(chunk_words, total_words - chunk_start)
                lookback = min(8, chunk_start)
                words_win = _np.frombuffer(
                    sec_raw, dtype="<u4", count=clen + lookback, offset=(chunk_start - lookback) * 4
                )
                words = words_win[lookback:]

                pac_fn_count += int(_np.count_nonzero((words == u_pac1) | (words == u_pac2)))

                if len(svc_sites) < max_hits:
                    svc_idxs = _np.flatnonzero((words == u_svc1) | (words == u_svc2))
                    for si in svc_idxs.tolist():
                        abs_i = chunk_start + si
                        _record_svc(sec, sec_raw, abs_i << 2, int(words[si]))
                        if len(svc_sites) >= max_hits:
                            break

                m1 = words & u_brm1
                m2 = words & u_brm2
                br_mask = (m1 == u_br0) | (m1 == u_br1) | (m1 == u_br2) | (m2 == u_br3) | (m2 == u_br4)
                br_idxs = _np.flatnonzero(br_mask)
                for bi in br_idxs.tolist():
                    _record_br(sec, words_win, bi + lookback, chunk_start + bi, int(words[bi]))

                c1 = words & u_cm1
                crypto_mask = (
                    (c1 == _np.uint32(0x4E280800))
                    | (c1 == _np.uint32(0x5E280800))
                    | ((words & u_cm2) == _np.uint32(0x5E000000))
                    | ((words & u_cm3) == _np.uint32(0x0E20E000))
                    | ((words & u_cm4) == _np.uint32(0xCE000000))
                )
                cr_idxs = _np.flatnonzero(crypto_mask)
                for ci in cr_idxs.tolist():
                    abs_i = chunk_start + ci
                    off_b = abs_i << 2
                    va = sec.vaddr + off_b
                    dis = list(md.disasm(bytes(sec_raw[off_b:off_b + 4]), va))
                    if dis and dis[0].mnemonic in _ARMV8_CRYPTO_MNEMS:
                        bucket = va & ~0xFFF
                        crypto_clusters[bucket] = crypto_clusters.get(bucket, 0) + 1
        else:
            words_arr = array.array("I")
            words_arr.frombytes(bytes(sec_raw[:total_words * 4]))
            if sys.byteorder != "little":
                words_arr.byteswap()
            for idx_w, w in enumerate(words_arr):
                if w in (0xD503237F, 0xD503233F):
                    pac_fn_count += 1
                    continue
                if w in (0xD4000001, 0xD4001001):
                    _record_svc(sec, sec_raw, idx_w << 2, w)
                    continue
                if (
                    (w & 0xFFFFFC1F) == 0xD61F0000
                    or (w & 0xFFFFFC1F) in (0xD61F081F, 0xD61F0C1F)
                    or (w & 0xFFFFFC00) in (0xD71F0800, 0xD71F0C00)
                ):
                    _record_br(sec, words_arr, idx_w, idx_w, w)
                    continue
                if (
                    (w & 0xFF3E0C00) in (0x4E280800, 0x5E280800)
                    or (w & 0xFFE08C00) == 0x5E000000
                    or (w & 0xBF20FC00) == 0x0E20E000
                    or (w & 0xFF000000) == 0xCE000000
                ):
                    off_b = idx_w << 2
                    va = sec.vaddr + off_b
                    dis = list(md.disasm(bytes(sec_raw[off_b:off_b + 4]), va))
                    if dis and dis[0].mnemonic in _ARMV8_CRYPTO_MNEMS:
                        bucket = va & ~0xFFF
                        crypto_clusters[bucket] = crypto_clusters.get(bucket, 0) + 1

    # Materialize Capstone context ONLY for the top `max_hits` indirect branches
    br_ranked.sort(key=lambda item: (-item[0], item[1]))
    br_sites: list[dict[str, Any]] = []
    for _score, va, sec_name, file_off, rn, is_pac, copied_lr, pat in br_ranked[:max_hits]:
        lo_f = max(0, file_off - 20)
        lo_va = va - (file_off - lo_f)
        pre = [f"{i.address:#x}: {i.mnemonic} {i.op_str}" for i in md.disasm(img.data[lo_f:file_off + 4], lo_va)]
        entry_br: dict[str, Any] = {
            "va": hex(va),
            "section": sec_name,
            "reg": f"x{rn}",
            "pac": is_pac,
            "context": pre[-5:],
        }
        if copied_lr:
            entry_br["copiedLrDispatch"] = True
        if pat:
            entry_br["pattern"] = pat
        br_sites.append(entry_br)

    # Group OLLVM/CFF register-indexed jump-table dispatchers by enclosing function
    cff_candidates: list[dict[str, Any]] = []
    cff_total_funcs = 0
    if jt_br_total > 0:
        ftab = _get_function_table(img)
        clusters: dict[int, dict[str, Any]] = {}
        for va, pat in br_cluster_events:
            fn = ftab.lookup(va)
            fkey = int(fn["start"], 16) if fn is not None else (va & ~0xFFF)
            c = clusters.get(fkey)
            if c is None:
                c = {
                    "fn": fn,
                    "fkey": fkey,
                    "br_count": 0,
                    "jt_count": 0,
                    "pats": {},
                    "samples": [],
                }
                clusters[fkey] = c
            c["br_count"] += 1
            if pat is not None:
                c["jt_count"] += 1
                c["pats"][pat] = c["pats"].get(pat, 0) + 1
                if len(c["samples"]) < 8:
                    c["samples"].append(va)

        jt_clusters = [c for c in clusters.values() if c["jt_count"] > 0]
        cff_total_funcs = len(jt_clusters)
        jt_clusters.sort(key=lambda c: (-c["jt_count"], -c["br_count"], c["fkey"]))
        for c in jt_clusters[:32]:
            fn = c["fn"]
            top_pat = max(c["pats"].items(), key=lambda kv: (kv[1], kv[0]))[0]
            sample_ctx: list[str] = []
            if c["samples"]:
                s0 = c["samples"][0]
                off0 = img.va_to_off(s0)
                if off0 is not None:
                    lo0 = max(0, off0 - 20)
                    lo_va0 = s0 - (off0 - lo0)
                    sample_ctx = [
                        f"{i.address:#x}: {i.mnemonic} {i.op_str}"
                        for i in md.disasm(img.data[lo0:off0 + 4], lo_va0)
                    ][-5:]
            cand_entry: dict[str, Any] = {
                "func_start": fn["start"] if fn is not None else hex(c["fkey"]),
                "func_name": fn["name"] if fn is not None else f"page_{c['fkey']:x}",
                "br_count": c["br_count"],
                "jump_table_br_count": c["jt_count"],
                "sample_pcs": [hex(pc) for pc in c["samples"]],
                "pattern": top_pat,
                "pattern_counts": c["pats"],
                "sample_context": sample_ctx,
            }
            if fn is not None:
                cand_entry["func_end"] = fn["end"]
                cand_entry["func_size"] = fn["size"]
            cff_candidates.append(cand_entry)

    return {
        "indirectBranches": br_sites,
        "indirectBranchesTotal": br_total,
        "cffJumpTableCandidates": cff_candidates,
        "cffJumpTableTotalFunctions": cff_total_funcs,
        "directSyscalls": svc_sites,
        "pacFunctionCount": pac_fn_count,
        "armv8CryptoPages": [
            {"page": hex(p), "cryptoInsns": c}
            for p, c in sorted(crypto_clusters.items(), key=lambda kv: -kv[1])[:16]
        ],
    }


def scan_crypto_and_whitebox(img: LoadedImage) -> dict[str, Any]:
    """Scan binary for standard crypto constants and high-entropy white-box LUT tables."""
    sigs = [
        ("AES_SBOX", _AES_SBOX_HEAD),
        ("AES_INV_SBOX", _AES_INV_SBOX_HEAD),
        ("OPENSSL_AES_TTABLE", _OPENSSL_AES_TTABLE),
        ("SM4_SBOX", _SM4_SBOX_HEAD),
        ("SM4_FK_LE", _SM4_FK_LE),
        ("SM4_FK_BE", _SM4_FK_BE),
        ("SM3_IV_LE", _SM3_IV_LE),
        ("SM3_IV_BE", _SM3_IV_BE),
        ("CHACHA20_SIGMA", _CHACHA20_SIGMA),
        ("SHA256_K_LE", _SHA256_K_LE),
        ("SHA256_K_BE", _SHA256_K_BE),
        ("SHA256_IV_LE", _SHA256_IV_LE),
        ("SHA1_IV_LE", _SHA1_IV_LE),
        ("MD5_IV_LE", _MD5_IV_LE),
        ("BASE64_ALPHABET", _BASE64_STD),
    ]
    const_hits: list[dict[str, Any]] = []
    wb_candidates: list[dict[str, Any]] = []

    for sec in img.ro_sections():
        blob = img.data[sec.fileoff:sec.fileoff + sec.size]
        for label, needle in sigs:
            start = 0
            while True:
                idx = blob.find(needle, start)
                if idx < 0:
                    break
                const_hits.append({
                    "kind": label,
                    "va": hex(sec.vaddr + idx),
                    "section": sec.name,
                    "symbol": img.addr_to_sym.get(sec.vaddr + idx),
                })
                start = idx + 1
                if len(const_hits) >= 128:
                    break

        # Sliding 4KB high-entropy window scan for White-Box AES / large LUTs.
        # Compute .rodata background median entropy so encrypted/compressed string pools or packed
        # sections are calibrated with confidence levels instead of falsely flagged as white-box AES.
        step = 4096
        if len(blob) >= step:
            win_ents: list[float] = []
            for off in range(0, len(blob) - step + 1, step):
                win_ents.append(_shannon_entropy(blob[off:off + step]))
            sorted_ents = sorted(win_ents)
            bg_ent = sorted_ents[len(sorted_ents) // 2] if sorted_ents else 0.0

            def _emit_wb_span(start_off: int, ents: list[float]) -> None:
                span = len(ents) * step
                if span < 8192:
                    return
                avg_e = sum(ents) / len(ents)
                chunk = blob[start_off:start_off + min(span, 65536)]
                # Check byte-value uniformity (true white-box LUTs / S-box tables have near-uniform
                # 256-byte histogram without long ASCII runs or sparse zero-byte bias).
                counts = [0] * 256
                for b in chunk:
                    counts[b] += 1
                expected = len(chunk) / 256.0
                chi2_norm = sum(((c - expected) ** 2) / expected for c in counts) / 256.0 if expected > 0 else 999.0
                # Power-of-two / AES-LUT-aligned sizes (e.g. 16KB..512KB) & contrast vs .rodata background
                is_lut_aligned = (span % 4096 == 0) and (span >= 16384)
                contrast = avg_e - bg_ent
                if avg_e >= 7.85 and chi2_norm <= 2.2 and is_lut_aligned and contrast >= 0.45:
                    confidence = "high"
                    hint = "white-box AES / large cryptographic LUT candidate"
                elif avg_e >= 7.70 and chi2_norm <= 3.5 and contrast >= 0.25:
                    confidence = "medium"
                    hint = "high-entropy data span (possible white-box LUT, encrypted bytecode, or compressed blob)"
                else:
                    confidence = "low"
                    hint = "generic high-entropy blob (close to encrypted/compressed .rodata background; verify xrefs before assuming white-box LUT)"
                wb_candidates.append({
                    "va": hex(sec.vaddr + start_off),
                    "end": hex(sec.vaddr + start_off + span),
                    "sizeBytes": span,
                    "avgEntropy": round(avg_e, 3),
                    "rodataBackgroundEntropy": round(bg_ent, 3),
                    "uniformityScore": round(chi2_norm, 3),
                    "confidence": confidence,
                    "section": sec.name,
                    "hint": hint,
                })

            cur_start: int | None = None
            cur_ents: list[float] = []
            for idx_w, ent in enumerate(win_ents):
                off = idx_w * step
                if ent >= 7.55:
                    if cur_start is None:
                        cur_start = off
                        cur_ents = [ent]
                    else:
                        cur_ents.append(ent)
                else:
                    if cur_start is not None:
                        _emit_wb_span(cur_start, cur_ents)
                        cur_start = None
                        cur_ents = []
            if cur_start is not None:
                _emit_wb_span(cur_start, cur_ents)

    _conf_rank = {"high": 0, "medium": 1, "low": 2}
    wb_candidates.sort(key=lambda x: (_conf_rank.get(x.get("confidence", "low"), 2), -x["sizeBytes"], -x["avgEntropy"]))
    return {
        "cryptoConstants": const_hits,
        "whiteboxLutCandidates": wb_candidates[:16],
    }


def _resolve_plt_stub_target(img: LoadedImage, stub_va: int) -> str | None:
    """Resolve a 1-hop ARM64/ARM64e `.plt` / `.plt.sec` / `__stubs` / `__auth_stubs` entry to its imported symbol name."""
    cached = img.stub_symbols.get(stub_va)
    if cached:
        return cached
    off = img.va_to_off(stub_va)
    if off is None or off + 8 > len(img.data):
        return None
    raw = img.data[off:min(len(img.data), off + 20)]
    got_va = decode_arm64_stub_got_va(raw, stub_va)
    return img.imports.get(got_va) if got_va is not None else None


def _infer_live_dump_slide(img: LoadedImage) -> int:
    """Infer exact page-aligned runtime ASLR slide on live-memory-pulled iOS Mach-O images (cached on `LoadedImage`).

    In live-pulled Mach-O dumps (`idh_pull_image(..., full_macho=True)`), section headers retain
    unslid link-time VAs (`__TEXT` at `0x100000000`), while 64-bit pointers inside `__cfstring`
    and `__objc_selrefs` hold runtime slid (and possibly PAC-tagged) VAs. Returns `0` for normal
    unslid on-disk Mach-O binaries or non-Mach-O images.
    """
    if img._live_dump_slide is not None:
        return img._live_dump_slide
    if img.fmt != "macho":
        img._live_dump_slide = 0
        return 0

    cstr_secs = [s for s in img.sections if s.name == "__cstring" and s.size > 0 and s.fileoff < len(img.data)]
    cf_secs = [s for s in img.sections if s.name == "__cfstring" and s.size >= 32 and s.fileoff < len(img.data)]

    def _is_exact_cstr(va: int, length: int, secs: list[Section]) -> bool:
        for sec in secs:
            if sec.vaddr <= va and va + length <= sec.vaddr + sec.size:
                off = sec.fileoff + (va - sec.vaddr)
                if off + length >= len(img.data):
                    return False
                if off > sec.fileoff and img.data[off - 1] != 0:
                    return False
                if img.data[off + length] != 0:
                    return False
                chunk = img.data[off:off + length]
                return all(32 <= b < 127 or b in (9, 10, 13) for b in chunk)
        return False

    # 1. Primary path: sample ASCII entries in `__cfstring` and match against `__cstring`
    if cf_secs and cstr_secs:
        samples: list[tuple[int, int]] = []
        for cf_sec in cf_secs:
            cf_end = min(len(img.data), cf_sec.fileoff + cf_sec.size)
            max_ent = min((cf_end - cf_sec.fileoff) // 32, 4096)
            for idx_c in range(max_ent):
                _isa, flags, raw_ptr, ln = struct.unpack_from("<QQQQ", img.data, cf_sec.fileoff + idx_c * 32)
                if raw_ptr == 0 or (flags & 0x10) != 0:  # skip NULL & UTF-16
                    continue
                if not (4 <= ln <= 256):
                    continue
                clean_ptr = raw_ptr & 0x0000FFFFFFFFFFFF
                if clean_ptr == 0:
                    continue
                samples.append((clean_ptr, int(ln)))
                if len(samples) >= 32:
                    break
            if len(samples) >= 32:
                break

        if samples:
            # Fast check: normal on-disk Mach-O (slide == 0)
            unslid_hits = sum(1 for ptr, ln in samples if _is_exact_cstr(ptr, ln, cstr_secs))
            if unslid_hits >= max(1, len(samples) // 2):
                img._live_dump_slide = 0
                return 0

            # Also check chained rebase offsets (on-disk chained fixups -> slide == 0)
            text_base = img.text_base or 0x100000000
            chained_hits = 0
            for cf_sec in cf_secs:
                cf_end = min(len(img.data), cf_sec.fileoff + cf_sec.size)
                for idx_c in range(min((cf_end - cf_sec.fileoff) // 32, 64)):
                    _isa, flags, raw_ptr, ln = struct.unpack_from("<QQQQ", img.data, cf_sec.fileoff + idx_c * 32)
                    if raw_ptr and (flags & 0x10) == 0 and 4 <= ln <= 256:
                        dec = decode_chained_ptr(raw_ptr, image_base=text_base)
                        if dec and _is_exact_cstr(dec, int(ln), cstr_secs):
                            chained_hits += 1
            if chained_hits >= max(1, len(samples) // 2):
                img._live_dump_slide = 0
                return 0

            # Pick an anchor sample (prefer longer string to minimize false page-offset collisions)
            anchors = sorted(samples, key=lambda item: -item[1])[:4]
            best_slide = 0
            best_score = unslid_hits
            seen_slides: set[int] = set()
            for p0, len0 in anchors:
                page_off = p0 & 0xFFF
                for sec in cstr_secs:
                    first_va = (sec.vaddr & ~0xFFF) + page_off
                    if first_va < sec.vaddr:
                        first_va += 0x1000
                    sec_end = sec.vaddr + sec.size
                    cand_va = first_va
                    while cand_va + len0 < sec_end:
                        cand_slide = p0 - cand_va
                        if cand_slide > 0 and (cand_slide & 0xFFF) == 0 and cand_slide not in seen_slides:
                            if _is_exact_cstr(cand_va, len0, cstr_secs):
                                seen_slides.add(cand_slide)
                                score = sum(
                                    1
                                    for pi, li in samples
                                    if pi > cand_slide and _is_exact_cstr(pi - cand_slide, li, cstr_secs)
                                )
                                if score > best_score:
                                    best_score = score
                                    best_slide = cand_slide
                                    if best_score * 4 >= len(samples) * 3:
                                        img._live_dump_slide = best_slide
                                        return best_slide
                        cand_va += 0x1000
            min_required = 1 if len(samples) == 1 else max(2, len(samples) // 2)
            if best_slide > 0 and best_score >= min_required:
                img._live_dump_slide = best_slide
                return best_slide

    # 2. Fallback path: match `__objc_selrefs` pointers against `__objc_methname`
    meth_secs = [s for s in img.sections if s.name == "__objc_methname" and s.size > 0 and s.fileoff < len(img.data)]
    sel_secs = [s for s in img.sections if s.name == "__objc_selrefs" and s.size >= 8 and s.fileoff < len(img.data)]
    if meth_secs and sel_secs:
        def _is_valid_sel(va: int) -> bool:
            for sec in meth_secs:
                if sec.vaddr <= va < sec.vaddr + sec.size:
                    off = sec.fileoff + (va - sec.vaddr)
                    if off >= len(img.data):
                        return False
                    if off > sec.fileoff and img.data[off - 1] != 0:
                        return False
                    end = img.data.find(b"\x00", off, min(len(img.data), off + 128))
                    if end <= off + 1:
                        return False
                    chunk = img.data[off:end]
                    return all(32 <= b < 127 for b in chunk)
            return False

        sel_ptrs: list[int] = []
        text_base = img.text_base or 0x100000000
        # Filter out dyld shared-cache pointers (far above image address range)
        img_span = max((s.vaddr + s.size for s in img.sections), default=text_base + len(img.data)) - text_base
        for ssec in sel_secs:
            n_ent = min((min(len(img.data), ssec.fileoff + ssec.size) - ssec.fileoff) // 8, 512)
            for idx_s in range(n_ent):
                q = struct.unpack_from("<Q", img.data, ssec.fileoff + idx_s * 8)[0]
                p = q & 0x0000FFFFFFFFFFFF
                if text_base <= p < text_base + img_span + 0x40000000:
                    sel_ptrs.append(p)
                    if len(sel_ptrs) >= 24:
                        break
            if len(sel_ptrs) >= 24:
                break

        if sel_ptrs:
            unslid_s = sum(1 for p in sel_ptrs if _is_valid_sel(p))
            if unslid_s >= max(1, len(sel_ptrs) // 2):
                img._live_dump_slide = 0
                return 0
            best_slide = 0
            best_score = unslid_s
            seen_s: set[int] = set()
            for p0 in sel_ptrs[:3]:
                page_off = p0 & 0xFFF
                for sec in meth_secs:
                    first_va = (sec.vaddr & ~0xFFF) + page_off
                    if first_va < sec.vaddr:
                        first_va += 0x1000
                    cand_va = first_va
                    sec_end = sec.vaddr + sec.size
                    while cand_va < sec_end:
                        cand_slide = p0 - cand_va
                        if cand_slide > 0 and (cand_slide & 0xFFF) == 0 and cand_slide not in seen_s:
                            if _is_valid_sel(cand_va):
                                seen_s.add(cand_slide)
                                score = sum(1 for pi in sel_ptrs if pi > cand_slide and _is_valid_sel(pi - cand_slide))
                                if score > best_score:
                                    best_score = score
                                    best_slide = cand_slide
                                    if best_score * 4 >= len(sel_ptrs) * 3:
                                        img._live_dump_slide = best_slide
                                        return best_slide
                        cand_va += 0x1000
            if best_slide > 0 and best_score >= max(2, len(sel_ptrs) // 2):
                img._live_dump_slide = best_slide
                return best_slide

    img._live_dump_slide = 0
    return 0


def _resolve_objc_stub_selector(img: LoadedImage, stub_va: int) -> str | None:
    """Decode Xcode 14+ Mach-O `__objc_stubs` (`adrp x1; ldr x1, [x1, #selref]; ...`) into `objc_msgSend$<sel>`."""
    if img.fmt != "macho":
        return None
    sec = img.section_of(stub_va)
    if sec is None or sec.name != "__objc_stubs":
        return None
    raw = img.read_va(stub_va, 8)
    if not raw or len(raw) < 8:
        return None
    w0, w1 = struct.unpack_from("<II", raw, 0)
    if (w0 & 0x9F00001F) != 0x90000001:  # ADRP x1, #page
        return None
    if (w1 & 0xFFC003FF) != 0xF9400021:  # LDR x1, [x1, #imm12*8]
        return None
    immlo = (w0 >> 29) & 0x3
    immhi = (w0 >> 5) & 0x7FFFF
    imm21 = (immhi << 2) | immlo
    if imm21 & (1 << 20):
        imm21 -= (1 << 21)
    page = (stub_va & ~0xFFF) + (imm21 << 12)
    selref_va = page + (((w1 >> 10) & 0xFFF) * 8)
    slide = _infer_live_dump_slide(img)
    sel_ptr = img.relatives.get(selref_va)
    if sel_ptr is None:
        raw_q = img.read_va(selref_va, 8)
        if not raw_q or len(raw_q) < 8:
            return None
        q = struct.unpack("<Q", raw_q)[0]
        clean = q & 0x0000FFFFFFFFFFFF
        if slide > 0 and clean > slide and img.va_to_off(clean - slide) is not None:
            sel_ptr = clean - slide
        elif img.va_to_off(clean) is not None:
            sel_ptr = clean
        else:
            sel_ptr = decode_chained_ptr(q, image_base=img.text_base or 0x100000000)
    else:
        clean = sel_ptr & 0x0000FFFFFFFFFFFF
        if slide > 0 and clean > slide and img.va_to_off(clean - slide) is not None:
            sel_ptr = clean - slide
        else:
            sel_ptr = clean
    if not sel_ptr:
        return None
    sel_name = _read_cstr_ascii(img, sel_ptr, max_len=128)
    if not sel_name:
        return None
    return f"objc_msgSend${sel_name}"


def _resolve_call_target_symbol(img: LoadedImage, target_va: int) -> str | None:
    """Resolve a `bl`/`b` target VA to its symbol name (defined symtab, cached stub, PLT/stub decode, or ObjC stub)."""
    sym = img.addr_to_sym.get(target_va)
    if sym:
        return sym
    stub = img.stub_symbols.get(target_va)
    if stub:
        return stub
    psym = _resolve_plt_stub_target(img, target_va)
    if psym:
        return psym
    return _resolve_objc_stub_selector(img, target_va)


def cluster_interpreter_calls(
    img: LoadedImage,
    interpreter_va: int,
    *,
    max_sites: int = 256,
) -> dict[str, Any]:
    """Find all `bl`/`b <interpreter_va>` callsites (including tail-call `b` and 1-hop PLT stubs)
    and backward-resolve constant `x0`/`x1`/`x2` arguments (`adrp+add` / `adr` / `mov`) to cluster
    multi-program interpreter invocations (Meituan `progs.py` style).
    """
    md = _make_arm64_cs()
    sites: list[dict[str, Any]] = []
    clusters: dict[tuple[int | None, int | None, int | None], list[str]] = {}
    _STOP_MNEMS = {"ret", "retaa", "retab", "b", "br", "bl", "blr", "udf", "brk"}

    for sec in img.exec_sections():
        raw = img.data[sec.fileoff:sec.fileoff + sec.size]
        for off in range(0, len(raw) - 4, 4):
            w = struct.unpack_from("<I", raw, off)[0]
            op_hi = w & 0xFC000000
            if op_hi not in (0x94000000, 0x14000000):  # BL or tail-call B
                continue
            va = sec.vaddr + off
            imm26 = w & 0x03FFFFFF
            if imm26 & 0x02000000:
                imm26 -= 0x04000000
            target = va + (imm26 << 2)
            if target != interpreter_va:
                # Check 1-hop stub (.plt / __stubs)
                sym_name = _resolve_plt_stub_target(img, target)
                if not sym_name or img.symbols.get(sym_name) != interpreter_va:
                    continue
            lo = max(0, off - 64)
            all_pre = list(md.disasm(raw[lo:off], sec.vaddr + lo))
            # Restrict to current basic block (don't bleed across previous function's ret/b/bl)
            bb_start = 0
            for idx in range(len(all_pre) - 1, -1, -1):
                if all_pre[idx].mnemonic in _STOP_MNEMS:
                    bb_start = idx + 1
                    break
            pre = all_pre[bb_start:]
            regs: dict[str, int] = {}
            for ins in pre:
                mnem = ins.mnemonic
                ops = [p.strip() for p in ins.op_str.split(",")]
                if mnem == "adrp" and len(ops) == 2 and ops[1].startswith("#"):
                    try:
                        regs[ops[0]] = int(ops[1][1:], 0)
                    except ValueError:
                        pass
                elif mnem == "adr" and len(ops) == 2 and ops[1].startswith("#"):
                    try:
                        regs[ops[0]] = int(ops[1][1:], 0)
                    except ValueError:
                        pass
                elif mnem == "add" and len(ops) == 3 and ops[2].startswith("#"):
                    src = "x" + ops[1][1:] if ops[1].startswith("w") else ops[1]
                    dst = "x" + ops[0][1:] if ops[0].startswith("w") else ops[0]
                    if src in regs:
                        try:
                            regs[dst] = regs[src] + int(ops[2][1:], 0)
                        except ValueError:
                            pass
                elif mnem in ("mov", "movz") and len(ops) == 2 and ops[1].startswith("#"):
                    try:
                        dst = "x" + ops[0][1:] if ops[0].startswith("w") else ops[0]
                        regs[dst] = int(ops[1][1:], 0)
                    except ValueError:
                        pass
                elif mnem == "mov" and len(ops) == 2:
                    src = "x" + ops[1][1:] if ops[1].startswith("w") else ops[1]
                    dst = "x" + ops[0][1:] if ops[0].startswith("w") else ops[0]
                    if src in regs:
                        regs[dst] = regs[src]
            x0, x1, x2 = regs.get("x0"), regs.get("x1"), regs.get("x2")
            key = (x0, x1, x2)
            clusters.setdefault(key, []).append(hex(va))
            sites.append({
                "callsiteVa": hex(va),
                "kind": "bl" if op_hi == 0x94000000 else "tail_b",
                "x0": hex(x0) if x0 is not None else None,
                "x1": hex(x1) if x1 is not None else None,
                "x2": hex(x2) if x2 is not None else None,
            })
            if len(sites) >= max_sites:
                break

    grouped = [
        {
            "x0": hex(k[0]) if k[0] is not None else None,
            "x1": hex(k[1]) if k[1] is not None else None,
            "x2": hex(k[2]) if k[2] is not None else None,
            "callCount": len(v),
            "callsites": v[:16],
        }
        for k, v in sorted(clusters.items(), key=lambda kv: -len(kv[1]))
    ]
    return {
        "interpreterVa": hex(interpreter_va),
        "interpreterSymbol": img.addr_to_sym.get(interpreter_va),
        "totalCallsites": len(sites),
        "uniqueProgramGroups": len(grouped),
        "groups": grouped[:64],
    }


def _file_quick_fingerprint(p: Path) -> tuple[int, int, str]:
    st = p.stat()
    h = hashlib.sha256()
    with p.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return st.st_size, int(st.st_mtime_ns), h.hexdigest()


def _current_core_version() -> str:
    import decrypthub_vmp_core  # noqa: PLC0415

    return str(getattr(decrypthub_vmp_core, "__version__", ""))


class BinaryIndexCache:
    """SQLite persistent binary index cache (<binary>.dhidx.sqlite) for instant repeat queries."""

    SCHEMA_VERSION = 3

    def __init__(self, binary_path: str | Path, cache_path: str | Path | None = None) -> None:
        self.binary_path = Path(binary_path).resolve()
        self.cache_path = Path(cache_path) if cache_path else Path(str(self.binary_path) + ".dhidx.sqlite")

    def load_if_fresh(self) -> dict[str, Any] | None:
        if not self.cache_path.is_file():
            return None
        con: sqlite3.Connection | None = None
        try:
            size, mtime_ns, sha = _file_quick_fingerprint(self.binary_path)
            con = sqlite3.connect(str(self.cache_path))
            row = con.execute(
                "SELECT schema_ver, size, mtime_ns, sha256, report_json FROM meta WHERE id = 1"
            ).fetchone()
            if not row:
                return None
            if row[0] == self.SCHEMA_VERSION and row[1] == size and row[3] == sha:
                report = json.loads(row[4])
                if not report.get("_cacheFull"):
                    return None
                if report.get("_coreVersion") != _current_core_version():
                    return None
                if report.get("partialImage"):
                    return None
                report.pop("_cacheFull", None)
                report.pop("_coreVersion", None)
                report["fromCache"] = True
                report["cachePath"] = str(self.cache_path)
                return report
        except Exception:
            return None
        finally:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass
        return None

    def save(self, img: LoadedImage, report: dict[str, Any]) -> None:
        if report.get("partialImage"):
            return
        size, mtime_ns, sha = _file_quick_fingerprint(self.binary_path)
        tmp = self.cache_path.with_name(f"{self.cache_path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
        con: sqlite3.Connection | None = None
        try:
            con = sqlite3.connect(str(tmp))
            con.execute(
                "CREATE TABLE meta (id INTEGER PRIMARY KEY, schema_ver INTEGER, size INTEGER, mtime_ns INTEGER, sha256 TEXT, report_json TEXT)"
            )
            con.execute("CREATE TABLE symbols (name TEXT, va INTEGER)")
            con.execute("CREATE INDEX idx_sym_name ON symbols(name)")
            con.execute("CREATE INDEX idx_sym_va ON symbols(va)")
            payload = {**report, "_cacheFull": True, "_coreVersion": _current_core_version()}
            con.execute(
                "INSERT INTO meta VALUES (1, ?, ?, ?, ?, ?)",
                (self.SCHEMA_VERSION, size, mtime_ns, sha, json.dumps(payload, ensure_ascii=False)),
            )
            con.executemany("INSERT INTO symbols VALUES (?, ?)", list(img.symbols.items()))
            con.commit()
            con.close()
            con = None
            tmp.replace(self.cache_path)
        except Exception:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass


def _parse_eh_frame_hdr_count(img: LoadedImage) -> dict[str, Any] | None:
    """Parse DWARF `.eh_frame_hdr` header to report the indexed FDE/function count."""
    sec = next((s for s in img.sections if s.name == ".eh_frame_hdr"), None)
    if not sec or sec.size < 12:
        return None
    raw = img.data[sec.fileoff:sec.fileoff + min(sec.size, 32)]
    if len(raw) < 12 or raw[0] != 1:
        return None
    eh_ptr_enc, fde_cnt_enc = raw[1], raw[2]

    def _enc_size(enc: int) -> int | None:
        if enc == 0xFF:
            return 0
        fmt = enc & 0x0F
        if fmt in (0x02, 0x0A):
            return 2
        if fmt in (0x03, 0x0B):
            return 4
        if fmt in (0x04, 0x0C):
            return 8
        return None

    s1 = _enc_size(eh_ptr_enc)
    s2 = _enc_size(fde_cnt_enc)
    if s1 is None or s2 is None or s2 == 0 or 4 + s1 + s2 > len(raw):
        return None
    off = 4 + s1
    if s2 == 2:
        cnt = struct.unpack_from("<H", raw, off)[0]
    elif s2 == 4:
        cnt = struct.unpack_from("<I", raw, off)[0]
    else:
        cnt = struct.unpack_from("<Q", raw, off)[0]
    if cnt <= 0 or cnt > 5_000_000:
        return None
    return {"va": hex(sec.vaddr), "size": sec.size, "fdeCount": int(cnt)}


def _read_cstr_ascii(img: LoadedImage, va: int, max_len: int = 160) -> str | None:
    off = img.va_to_off(va)
    if off is None:
        return None
    raw = img.data[off:min(len(img.data), off + max_len)]
    if not raw:
        return None
    nul = raw.find(b"\x00")
    if nul <= 0:
        return None
    head = raw[:nul]
    if not all(32 <= b < 127 for b in head):
        return None
    return head.decode("ascii", "strict")


def _scan_jni_native_tables(img: LoadedImage, limit: int = 64) -> list[dict[str, Any]]:
    """Detect statically relocated `JNINativeMethod { const char *name, *sig; void *fnPtr; }` triples
    in `.rela.dyn` / `img.relatives`: three consecutive 8-byte pointer slots at `slot, slot+8, slot+16`
    where slot+0 -> identifier C-string, slot+8 -> JNI descriptor starting with `(` and containing `)`,
    and slot+16 -> executable code address.
    """
    if not img.relatives:
        return []
    exec_ranges = [(s.vaddr, s.vaddr + s.size) for s in img.exec_sections()]
    if not exec_ranges:
        exec_ranges = [(g.vaddr, g.vaddr + g.memsz) for g in img.segments if g.executable and g.memsz > 0]

    def _is_exec(va: int) -> bool:
        return any(lo <= va < hi for lo, hi in exec_ranges)

    hits: list[dict[str, Any]] = []
    seen_slots: set[int] = set()
    for slot in sorted(img.relatives.keys()):
        if slot in seen_slots:
            continue
        if (slot + 8) not in img.relatives or (slot + 16) not in img.relatives:
            continue
        name_va = img.relatives[slot]
        sig_va = img.relatives[slot + 8]
        fn_va = img.relatives[slot + 16]
        if not _is_exec(fn_va):
            continue
        sig_s = _read_cstr_ascii(img, sig_va, 256)
        if not sig_s or not sig_s.startswith("(") or ")" not in sig_s:
            continue
        name_s = _read_cstr_ascii(img, name_va, 128)
        if not name_s or " " in name_s or len(name_s) < 1:
            continue
        seen_slots.update((slot, slot + 8, slot + 16))
        hits.append({
            "tableSlotVa": hex(slot),
            "name": name_s,
            "signature": sig_s,
            "fnPtrVa": hex(fn_va),
            "symbol": img.addr_to_sym.get(fn_va),
        })
        if len(hits) >= limit:
            break
    return hits


_COMPACT_INDIRECT_BRANCH_LIMIT = 24
_COMPACT_CFF_CANDIDATE_LIMIT = 16
_COMPACT_IMPORT_LIMIT = 48
_FULL_INDIRECT_BRANCH_LIMIT = 512
_FULL_IMPORT_LIMIT = 2000


def _apply_detail_view(report: dict[str, Any], *, detail: bool) -> dict[str, Any]:
    """Return either the full report (`detail=True`) or a compact MCP-friendly view (`detail=False`)."""
    out = dict(report)
    full_br = list(out.get("indirectBranches") or ())
    total_br = max(int(out.get("indirectBranchesTotal", len(full_br))), len(full_br))
    full_imp = list(out.get("imports") or ())
    total_imp = max(int(out.get("importCount", len(full_imp))), len(full_imp))
    full_cff = list(out.get("cffJumpTableCandidates") or ())

    if detail:
        out["indirectBranchesTotal"] = total_br
        out["indirectBranchesTruncated"] = total_br > len(full_br)
        out["importCount"] = total_imp
        out["importsTruncated"] = total_imp > len(full_imp)
        return out

    x30 = out.get("x30InlineDispatchers") or []
    if x30:
        x30_compact: list[dict[str, Any]] = []
        for d in x30:
            cs_list = d.get("callSites") or []
            compact_sites = []
            for cs in cs_list[:8]:
                compact_sites.append({
                    "blVa": cs.get("blVa"),
                    "tableVa": cs.get("tableVa"),
                    "startState": cs.get("startState"),
                    "stateCount": cs.get("stateCount", len(cs.get("states") or {})),
                    "blockCount": cs.get("blockCount", len(cs.get("blocks") or [])),
                    **({"viaPltVa": cs["viaPltVa"]} if cs.get("viaPltVa") else {}),
                })
            x30_compact.append({
                **{k: v for k, v in d.items() if k != "callSites"},
                "callSiteCount": int(d.get("callSiteCount", len(cs_list))),
                "callSitesTruncated": bool(d.get("callSitesTruncated", len(cs_list) > 8)),
                "callSites": compact_sites,
            })
        out["x30InlineDispatchers"] = x30_compact

    out["indirectBranchesTotal"] = total_br
    out["indirectBranchesTruncated"] = total_br > _COMPACT_INDIRECT_BRANCH_LIMIT
    out["indirectBranches"] = full_br[:_COMPACT_INDIRECT_BRANCH_LIMIT]
    if "cffJumpTableCandidates" in out:
        out["cffJumpTableCandidates"] = full_cff[:_COMPACT_CFF_CANDIDATE_LIMIT]
    out["importCount"] = total_imp
    out["importsTruncated"] = total_imp > _COMPACT_IMPORT_LIMIT
    out["imports"] = full_imp[:_COMPACT_IMPORT_LIMIT]
    return out


def analyze_binary_vmp(
    path: str | Path,
    *,
    use_cache: bool = False,
    cluster_interpreter: int | str | None = None,
    detail: bool = False,
) -> dict[str, Any]:
    """Full offline VMP & cryptographic triage report for an ELF or Mach-O ARM64 binary."""
    p = Path(path).resolve()
    cache = BinaryIndexCache(p) if use_cache else None
    if cache is not None and cluster_interpreter is None:
        cached = cache.load_if_fresh()
        if cached is not None:
            return _apply_detail_view(cached, detail=detail)

    img = load_binary(p)
    if cluster_interpreter is not None:
        if isinstance(cluster_interpreter, str):
            iva = img.symbols.get(cluster_interpreter) or img.symbols.get("_" + cluster_interpreter)
            if iva is None:
                iva = int(cluster_interpreter, 0)
        else:
            iva = int(cluster_interpreter)
        return {
            "path": str(p),
            "format": img.fmt,
            "clusterOnly": True,
            "interpreterClusters": cluster_interpreter_calls(img, iva),
        }

    x30 = detect_x30_dispatchers(img)
    ctrl = scan_indirect_and_syscalls(img, max_hits=_FULL_INDIRECT_BRANCH_LIMIT)
    crypto = scan_crypto_and_whitebox(img)
    sym_entries: list[dict[str, Any]] = []
    for sname, sva in sorted(img.symbols.items(), key=lambda kv: (kv[1], kv[0])):
        if sname.startswith(("$x", "$d", "$a", "$t")):
            continue
        sec = img.section_of(sva)
        sym_entries.append({
            "name": sname,
            "va": hex(sva),
            "section": sec.name if sec else None,
        })
    import_entries = [
        {"name": iname, "gotVa": hex(iva)}
        for iva, iname in sorted(img.imports.items(), key=lambda kv: (kv[0], kv[1]))
    ]
    eh_info = _parse_eh_frame_hdr_count(img)
    jni_tables = _scan_jni_native_tables(img)
    br_sites = ctrl["indirectBranches"]
    br_total = int(ctrl.get("indirectBranchesTotal", len(br_sites)))
    out: dict[str, Any] = {
        "path": str(p),
        "format": img.fmt,
        "segments": len(img.segments),
        "sections": len(img.sections),
        "sectionsDetail": [
            {
                "name": s.name,
                "segment": s.segment or None,
                "va": hex(s.vaddr),
                "size": s.size,
                "executable": s.executable,
                "writable": s.writable,
            }
            for s in img.sections[:64]
        ],
        "symbolCount": len(img.symbols),
        "importCount": len(img.imports),
        "relativeCount": len(img.relatives),
        "symbols": sym_entries[:160],
        "imports": import_entries[:_FULL_IMPORT_LIMIT],
        "importsTruncated": len(import_entries) > _FULL_IMPORT_LIMIT,
        **({"ehFrameHdr": eh_info, "ehFrameFunctionCount": eh_info["fdeCount"]} if eh_info else {}),
        **({"jniNativeTableCandidates": jni_tables} if jni_tables else {}),
        "pacFunctionCount": ctrl.get("pacFunctionCount", 0),
        "x30InlineDispatchers": x30,
        "cffJumpTableTotalFunctions": int(ctrl.get("cffJumpTableTotalFunctions", 0)),
        "cffJumpTableCandidates": list(ctrl.get("cffJumpTableCandidates") or ()),
        "indirectBranchesTotal": br_total,
        "indirectBranchesTruncated": br_total > len(br_sites),
        "indirectBranches": br_sites,
        "directSyscalls": ctrl["directSyscalls"],
        "armv8CryptoPages": ctrl["armv8CryptoPages"],
        "cryptoConstants": crypto["cryptoConstants"],
        "whiteboxLutCandidates": crypto["whiteboxLutCandidates"],
        "fromCache": False,
    }
    if img.truncated_tables:
        out["partialImage"] = True
        out["truncatedTables"] = list(dict.fromkeys(img.truncated_tables))
        out["partialImageWarning"] = (
            f"Binary appears truncated or __TEXT-only (file bytes={len(img.data)}, missing/truncated: "
            f"{', '.join(out['truncatedTables'][:8])}); re-pull with idh_pull_image(..., full_macho=true) "
            "for complete symbols, imports, and __DATA_CONST white-box LUT analysis."
        )
    if img.fmt == "macho":
        cf = index_macho_cfstrings(img, limit=2000)
        out["cfstringCountSampled"] = len(cf)
    if x30:
        # Automatically cluster callsites to detected x30 dispatchers if multi-site
        iva = int(x30[0]["dispatcherVa"], 16)
        out["interpreterClusters"] = cluster_interpreter_calls(img, iva)
    if cache is not None and not out.get("partialImage"):
        cache.save(img, out)
        out["cachePath"] = str(cache.cache_path)
    return _apply_detail_view(out, detail=detail)


def _resolve_inspect_va(img: LoadedImage, target: str | int) -> tuple[int, str | None, str | None]:
    """Resolve a symbol name, file VA, or Unicorn PIE runtime VA (`0x100000000+va`) to `(file_va, sym, normalized_from)`."""
    if isinstance(target, str):
        t = target.strip()
        if t in img.symbols:
            va = img.symbols[t]
            return va, t, None
        if ("_" + t) in img.symbols:
            va = img.symbols["_" + t]
            return va, "_" + t, None
        raw_va = int(t, 0)
    else:
        raw_va = int(target)
    if img.va_to_off(raw_va) is not None:
        return raw_va, img.addr_to_sym.get(raw_va), None
    # Auto-strip default Unicorn PIE image base (0x1_0000_0000) so agents can paste runtime VAs directly
    if raw_va >= 0x1_0000_0000 and img.va_to_off(raw_va - 0x1_0000_0000) is not None:
        va = raw_va - 0x1_0000_0000
        return va, img.addr_to_sym.get(va), hex(raw_va)
    raise ValueError(f"Target VA/symbol {target!r} is not mapped in {img.path}")


def _preview_data_at(img: LoadedImage, va: int) -> str | None:
    sym = img.addr_to_sym.get(va)
    imp = img.imports.get(va)
    if imp:
        return f"GOT:{imp}"
    rel_tgt = img.relatives.get(va)
    if rel_tgt is not None:
        rsym = img.addr_to_sym.get(rel_tgt)
        return f"RELA->{rel_tgt:#x}" + (f" ({rsym})" if rsym else "")
    raw = img.read_va(va, 48)
    if raw is None:
        off = img.va_to_off(va)
        if off is None:
            return sym
        raw = img.data[off:min(len(img.data), off + 48)]
    if not raw:
        return sym
    nul = raw.find(b"\x00")
    cand = raw[:nul] if nul >= 0 else raw[:32]
    if len(cand) >= 3 and all(32 <= b < 127 or b in (9, 10, 13) for b in cand):
        s = cand.decode("ascii", "replace")[:40]
        return f"{sym + ' ' if sym else ''}cstr={json.dumps(s)}"
    raw16 = raw[:16]
    hx = raw16.hex()
    return f"{sym + ' ' if sym else ''}bytes({len(raw16)})={hx}"


# ---------------------------------------------------------------------------
# Cached Function Table (`LC_FUNCTION_STARTS` / ELF symtab) & Fast ARM64 Xrefs
# ---------------------------------------------------------------------------

@dataclass
class _FunctionTable:
    starts: list[int]
    ends: list[int]
    sym_names: dict[int, str]
    source: str

    def __len__(self) -> int:
        return len(self.starts)

    def func_dict(self, idx: int) -> dict[str, Any]:
        s = self.starts[idx]
        e = self.ends[idx]
        return {
            "start": hex(s),
            "end": hex(e),
            "size": max(0, e - s),
            "name": self.sym_names.get(s) or f"sub_{s:x}",
            "index": idx,
        }

    def lookup(self, va: int) -> dict[str, Any] | None:
        if not self.starts:
            return None
        idx = bisect.bisect_right(self.starts, va) - 1
        if idx < 0:
            return None
        if va < self.ends[idx] or va == self.starts[idx]:
            return self.func_dict(idx)
        return None


_FUNC_TABLE_CACHE_LOCK = threading.Lock()
_FUNC_TABLE_CACHE: "OrderedDict[tuple[str, int, int], _FunctionTable]" = OrderedDict()
_FUNC_TABLE_CACHE_MAX = 16


def clear_function_table_cache() -> None:
    """Clear the bounded `(path, mtime, size)` cache for parsed function tables."""
    with _FUNC_TABLE_CACHE_LOCK:
        _FUNC_TABLE_CACHE.clear()


def _decode_macho_function_starts(data: bytes, off: int, size: int, text_base: int) -> list[int]:
    """Decode Mach-O `LC_FUNCTION_STARTS` ULEB128 delta stream into sorted function start VAs."""
    if not off or not size or off < 0 or off >= len(data):
        return []
    end = min(len(data), off + size)
    starts: list[int] = []
    addr = text_base
    pos = off
    while pos < end:
        b = data[pos]
        pos += 1
        if b < 0x80:
            if b == 0:
                break
            addr += b
            starts.append(addr)
            continue
        delta = b & 0x7F
        shift = 7
        while pos < end:
            b = data[pos]
            pos += 1
            delta |= (b & 0x7F) << shift
            if b < 0x80:
                break
            shift += 7
            if shift > 63:
                break
        if delta == 0:
            break
        addr += delta
        starts.append(addr)
    return starts


def _sorted_exec_bounds(img: LoadedImage) -> list[tuple[int, int]]:
    secs = img.exec_sections()
    if secs:
        return sorted((s.vaddr, s.vaddr + s.size) for s in secs if s.size > 0)
    return sorted(
        (seg.vaddr, seg.vaddr + max(seg.memsz, seg.filesz))
        for seg in img.segments
        if seg.executable and max(seg.memsz, seg.filesz) > 0
    )


def _compute_func_ends(
    starts: list[int],
    exec_bounds: list[tuple[int, int]],
    explicit_sizes: dict[int, int] | None = None,
) -> list[int]:
    n = len(starts)
    ends = [0] * n
    b_idx = 0
    b_len = len(exec_bounds)
    for i, s in enumerate(starts):
        while b_idx < b_len and exec_bounds[b_idx][1] <= s:
            b_idx += 1
        sec_end = exec_bounds[b_idx][1] if (b_idx < b_len and exec_bounds[b_idx][0] <= s) else 0
        sz = explicit_sizes.get(s, 0) if explicit_sizes else 0
        if sz > 0:
            ends[i] = s + sz
            continue
        nxt = starts[i + 1] if (i + 1 < n) else 0
        if nxt > s and (not sec_end or nxt <= sec_end):
            ends[i] = nxt
        elif sec_end > s:
            ends[i] = sec_end
        elif nxt > s:
            ends[i] = nxt
        else:
            ends[i] = s + 4
    return ends


def _read_uleb128(data: bytes | memoryview, pos: int, end: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while pos < end:
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if b < 0x80:
            return val, pos
        shift += 7
        if shift > 63:
            break
    return val, pos


def _read_sleb128(data: bytes | memoryview, pos: int, end: int) -> tuple[int, int]:
    val = 0
    shift = 0
    b = 0
    while pos < end:
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if b < 0x80:
            break
        if shift > 63:
            break
    if shift < 64 and (b & 0x40):
        val |= -(1 << shift)
    return val, pos


def _read_eh_pe(
    data: bytes | memoryview,
    pos: int,
    end: int,
    enc: int,
    field_va: int,
    datarel_base: int,
    *,
    is_range: bool = False,
) -> tuple[int | None, int]:
    """Decode one DWARF Exception Header pointer (`DW_EH_PE_*`) at `pos`."""
    if enc == 0xFF:
        return None, pos
    fmt = enc & 0x0F
    if fmt == 0x00:  # absptr (64-bit on AArch64)
        if pos + 8 > end:
            return None, end
        raw_v = struct.unpack_from("<Q", data, pos)[0]
        pos += 8
    elif fmt == 0x01:
        raw_v, pos = _read_uleb128(data, pos, end)
    elif fmt == 0x02:
        if pos + 2 > end:
            return None, end
        raw_v = struct.unpack_from("<H", data, pos)[0]
        pos += 2
    elif fmt == 0x03:
        if pos + 4 > end:
            return None, end
        raw_v = struct.unpack_from("<I", data, pos)[0]
        pos += 4
    elif fmt == 0x04:
        if pos + 8 > end:
            return None, end
        raw_v = struct.unpack_from("<Q", data, pos)[0]
        pos += 8
    elif fmt == 0x09:
        raw_v, pos = _read_sleb128(data, pos, end)
    elif fmt == 0x0A:
        if pos + 2 > end:
            return None, end
        raw_v = struct.unpack_from("<h", data, pos)[0]
        pos += 2
    elif fmt == 0x0B:
        if pos + 4 > end:
            return None, end
        raw_v = struct.unpack_from("<i", data, pos)[0]
        pos += 4
    elif fmt == 0x0C:
        if pos + 8 > end:
            return None, end
        raw_v = struct.unpack_from("<q", data, pos)[0]
        pos += 8
    else:
        return None, end

    if is_range:
        return int(raw_v), pos

    rel = enc & 0x70
    if rel == 0x00:  # DW_EH_PE_absptr
        return int(raw_v), pos
    if rel == 0x10:  # DW_EH_PE_pcrel
        return field_va + int(raw_v), pos
    if rel == 0x30:  # DW_EH_PE_datarel
        return datarel_base + int(raw_v), pos
    return int(raw_v), pos


def _parse_elf_eh_frame_functions(img: LoadedImage) -> tuple[list[int], dict[int, int]]:
    """Extract sorted function start VAs (and exact FDE sizes when `.eh_frame` is walked)
    from ELF `.eh_frame` / `.eh_frame_hdr` for stripped ARM64 `.so` binaries.
    """
    exec_bounds = _sorted_exec_bounds(img)

    def _in_exec(va: int) -> bool:
        if va <= 0 or (va & 3) != 0:
            return False
        if not exec_bounds:
            return True
        return any(lo <= va < hi for lo, hi in exec_bounds)

    # 1. Direct `.eh_frame` CIE/FDE walk (yields BOTH exact function start AND exact FDE size!)
    eh_sec = next((s for s in img.sections if s.name == ".eh_frame" and s.size >= 16), None)
    if eh_sec is not None and eh_sec.size <= 32 * 1024 * 1024:
        data_mv = memoryview(img.data)[eh_sec.fileoff : min(len(img.data), eh_sec.fileoff + eh_sec.size)]
        end_eh = len(data_mv)
        pos = 0
        cie_fde_enc: dict[int, int] = {}
        func_sizes: dict[int, int] = {}
        while pos + 8 <= end_eh:
            rec_start = pos
            length = struct.unpack_from("<I", data_mv, pos)[0]
            pos += 4
            if length == 0:
                break
            if length == 0xFFFFFFFF:
                if pos + 8 > end_eh:
                    break
                length = struct.unpack_from("<Q", data_mv, pos)[0]
                pos += 8
            rec_end = pos + length
            if rec_end > end_eh or pos + 4 > rec_end:
                break
            cie_id_off = pos
            cie_id = struct.unpack_from("<I", data_mv, pos)[0]
            pos += 4
            if cie_id == 0:
                # CIE record: version(1), aug_str(NUL-terminated), code_align(uleb), data_align(sleb), ret_reg, [aug_data]
                if pos >= rec_end:
                    pos = rec_end
                    continue
                cie_ver = data_mv[pos]
                pos += 1
                nul_i = bytes(data_mv[pos:min(rec_end, pos + 32)]).find(b"\x00")
                if nul_i < 0:
                    pos = rec_end
                    continue
                aug_str = bytes(data_mv[pos : pos + nul_i]).decode("ascii", "ignore")
                pos += nul_i + 1
                if cie_ver >= 4 and pos + 2 <= rec_end:
                    pos += 2  # address_size, segment_selector_size
                _, pos = _read_uleb128(data_mv, pos, rec_end)  # code alignment factor
                _, pos = _read_sleb128(data_mv, pos, rec_end)  # data alignment factor
                if cie_ver == 1:
                    pos += 1
                else:
                    _, pos = _read_uleb128(data_mv, pos, rec_end)  # return address register
                fde_enc = 0x00  # default absptr
                if aug_str.startswith("z"):
                    aug_len, pos = _read_uleb128(data_mv, pos, rec_end)
                    aug_end = min(rec_end, pos + aug_len)
                    for ch in aug_str[1:]:
                        if pos >= aug_end:
                            break
                        if ch == "L":
                            pos += 1  # LSDA encoding
                        elif ch == "P":
                            p_enc = data_mv[pos]
                            pos += 1
                            _, pos = _read_eh_pe(data_mv, pos, aug_end, p_enc, eh_sec.vaddr + pos, eh_sec.vaddr)
                        elif ch == "R":
                            fde_enc = data_mv[pos]
                            pos += 1
                        elif ch == "S":
                            pass
                        else:
                            break
                cie_fde_enc[rec_start] = fde_enc
            else:
                # FDE record: cie_pointer is relative to the cie_id field offset!
                cie_off = cie_id_off - cie_id
                fde_enc = cie_fde_enc.get(cie_off, 0x1B)  # fallback pcrel|sdata4
                init_loc, pos2 = _read_eh_pe(
                    data_mv, pos, rec_end, fde_enc, eh_sec.vaddr + pos, eh_sec.vaddr
                )
                addr_range, _ = _read_eh_pe(
                    data_mv, pos2, rec_end, fde_enc, eh_sec.vaddr + pos2, eh_sec.vaddr, is_range=True
                )
                if init_loc is not None and _in_exec(init_loc):
                    sz_v = int(addr_range) if (addr_range is not None and 0 < addr_range < 0x10000000) else 0
                    if init_loc not in func_sizes or sz_v > func_sizes[init_loc]:
                        func_sizes[init_loc] = sz_v
            pos = rec_end
        if func_sizes:
            return sorted(func_sizes.keys()), func_sizes

    # 2. Fast `.eh_frame_hdr` binary search table fallback (works even if `.eh_frame` section header was stripped)
    hdr_sec = next((s for s in img.sections if s.name == ".eh_frame_hdr" and s.size >= 12), None)
    if hdr_sec is not None:
        raw_h = memoryview(img.data)[hdr_sec.fileoff : min(len(img.data), hdr_sec.fileoff + hdr_sec.size)]
        end_h = len(raw_h)
        if end_h >= 12 and raw_h[0] == 1:
            eh_ptr_enc, fde_cnt_enc, tbl_enc = raw_h[1], raw_h[2], raw_h[3]
            if tbl_enc != 0xFF and fde_cnt_enc != 0xFF:
                _, pos_h = _read_eh_pe(raw_h, 4, end_h, eh_ptr_enc, hdr_sec.vaddr + 4, hdr_sec.vaddr)
                fde_cnt, pos_h = _read_eh_pe(raw_h, pos_h, end_h, fde_cnt_enc, hdr_sec.vaddr + pos_h, hdr_sec.vaddr, is_range=True)
                if fde_cnt is not None and 0 < fde_cnt <= 2_000_000:
                    starts_h: list[int] = []
                    if tbl_enc == 0x3B and pos_h + fde_cnt * 8 <= end_h:
                        # Common fast path: DW_EH_PE_datarel | DW_EH_PE_sdata4
                        hdr_va = hdr_sec.vaddr
                        for init_rel, _fde_rel in struct.iter_unpack("<ii", raw_h[pos_h : pos_h + fde_cnt * 8]):
                            va_c = hdr_va + init_rel
                            if _in_exec(va_c):
                                starts_h.append(va_c)
                    else:
                        for _ in range(fde_cnt):
                            if pos_h >= end_h:
                                break
                            init_v, pos_h = _read_eh_pe(raw_h, pos_h, end_h, tbl_enc, hdr_sec.vaddr + pos_h, hdr_sec.vaddr)
                            _, pos_h = _read_eh_pe(raw_h, pos_h, end_h, tbl_enc, hdr_sec.vaddr + pos_h, hdr_sec.vaddr)
                            if init_v is not None and _in_exec(init_v):
                                starts_h.append(init_v)
                    if starts_h:
                        return sorted(set(starts_h)), {}

    return [], {}


def _build_function_table(img: LoadedImage) -> _FunctionTable:
    exec_bounds = _sorted_exec_bounds(img)
    sym_names = {
        va: name
        for va, name in img.addr_to_sym.items()
        if not name.startswith(("$x", "$d", "$a", "$t"))
    }

    if img.fmt == "macho" and img.func_starts_off and img.func_starts_size:
        text_base = img.text_base
        if not text_base:
            tseg = next((seg for seg in img.segments if seg.name == "__TEXT"), None)
            text_base = tseg.vaddr if tseg is not None else 0x100000000
        starts = _decode_macho_function_starts(img.data, img.func_starts_off, img.func_starts_size, text_base)
        if starts:
            # Ensure strictly ascending unique order (defensive against malformed tables)
            if any(starts[i] >= starts[i + 1] for i in range(len(starts) - 1)):
                starts = sorted(set(starts))
            ends = _compute_func_ends(starts, exec_bounds)
            return _FunctionTable(starts=starts, ends=ends, sym_names=sym_names, source="LC_FUNCTION_STARTS")

    if img.fmt == "elf":
        if len(img.elf_func_sizes) > 2:
            starts = sorted(img.elf_func_sizes.keys())
            ends = _compute_func_ends(starts, exec_bounds, explicit_sizes=img.elf_func_sizes)
            return _FunctionTable(starts=starts, ends=ends, sym_names=sym_names, source="elf_symtab")
        eh_starts, eh_sizes = _parse_elf_eh_frame_functions(img)
        if len(eh_starts) > len(img.elf_func_sizes):
            merged_sizes = dict(eh_sizes)
            for k_s, v_s in img.elf_func_sizes.items():
                if k_s not in merged_sizes or v_s > merged_sizes[k_s]:
                    merged_sizes[k_s] = v_s
            starts = sorted(set(eh_starts) | set(img.elf_func_sizes.keys()))
            ends = _compute_func_ends(starts, exec_bounds, explicit_sizes=merged_sizes or None)
            return _FunctionTable(starts=starts, ends=ends, sym_names=sym_names, source="elf_eh_frame")
        if img.elf_func_sizes:
            starts = sorted(img.elf_func_sizes.keys())
            ends = _compute_func_ends(starts, exec_bounds, explicit_sizes=img.elf_func_sizes)
            return _FunctionTable(starts=starts, ends=ends, sym_names=sym_names, source="elf_symtab")

    # Fallback: executable symbols (excluding PLT/stub sections)
    stub_secs = {".plt", ".plt.sec", "__stubs", "__auth_stubs", "__objc_stubs"}
    cand_vas: list[int] = []
    for va in sym_names:
        sec = img.section_of(va)
        if sec is not None:
            if sec.executable and sec.name not in stub_secs:
                cand_vas.append(va)
        elif img.is_exec(va):
            cand_vas.append(va)
    starts = sorted(set(cand_vas))
    ends = _compute_func_ends(starts, exec_bounds)
    return _FunctionTable(starts=starts, ends=ends, sym_names=sym_names, source="symbols_fallback")


def _get_function_table(img: LoadedImage) -> _FunctionTable:
    cache_key: tuple[str, int, int] | None = None
    try:
        p = Path(img.path).expanduser()
        st = p.stat()
        cache_key = (str(p.resolve()), st.st_mtime_ns, st.st_size)
        with _FUNC_TABLE_CACHE_LOCK:
            cached = _FUNC_TABLE_CACHE.get(cache_key)
            if cached is not None:
                _FUNC_TABLE_CACHE.move_to_end(cache_key)
                return cached
    except OSError:
        cache_key = None

    ftab = _build_function_table(img)
    if cache_key is not None:
        with _FUNC_TABLE_CACHE_LOCK:
            _FUNC_TABLE_CACHE[cache_key] = ftab
            _FUNC_TABLE_CACHE.move_to_end(cache_key)
            while len(_FUNC_TABLE_CACHE) > _FUNC_TABLE_CACHE_MAX:
                _FUNC_TABLE_CACHE.popitem(last=False)
    return ftab


def _parse_va_or_symbol_soft(img: LoadedImage, raw_target: str | int) -> tuple[int, str | None, str | None]:
    """Like `_resolve_inspect_va`, but also accepts function VAs even in stripped binaries."""
    return _resolve_inspect_va(img, raw_target)


def _resolve_xref_target_list(img: LoadedImage, target: str | int | list[Any] | tuple[Any, ...]) -> list[int]:
    """Parse `target` (int, hex VA, symbol/stub name, comma-separated string, or list) into unique VAs."""
    items: list[str | int]
    if isinstance(target, (list, tuple)):
        items = list(target)
    elif isinstance(target, str):
        items = [part.strip() for part in target.split(",") if part.strip()]
    else:
        items = [target]

    stub_by_name: dict[str, list[int]] | None = None
    imp_by_name: dict[str, list[int]] | None = None
    out: list[int] = []
    seen: set[int] = set()

    def _add(v: int) -> None:
        if v not in seen:
            seen.add(v)
            out.append(v)

    for item in items:
        if isinstance(item, int):
            va = item
            if img.va_to_off(va) is None and va >= 0x1_0000_0000 and img.va_to_off(va - 0x1_0000_0000) is not None:
                va -= 0x1_0000_0000
            _add(va)
            continue
        t = str(item).strip()
        if not t:
            continue
        # 1. Exact defined symbol match
        if t in img.symbols:
            _add(img.symbols[t])
            continue
        if ("_" + t) in img.symbols:
            _add(img.symbols["_" + t])
            continue
        if t.startswith("_") and t[1:] in img.symbols:
            _add(img.symbols[t[1:]])
            continue
        # 2. Numeric VA (hex or dec)
        try:
            raw_va = int(t, 0)
            if img.va_to_off(raw_va) is None and raw_va >= 0x1_0000_0000 and img.va_to_off(raw_va - 0x1_0000_0000) is not None:
                raw_va -= 0x1_0000_0000
            _add(raw_va)
            continue
        except ValueError:
            pass
        # 3. Cached stub symbol name (e.g. `_CCCrypt`, `_objc_msgSend`, `malloc`)
        if stub_by_name is None:
            stub_by_name = {}
            for sva, sname in img.stub_symbols.items():
                stub_by_name.setdefault(sname, []).append(sva)
        matched_stubs = (
            stub_by_name.get(t)
            or stub_by_name.get("_" + t)
            or (stub_by_name.get(t[1:]) if t.startswith("_") else None)
        )
        if matched_stubs:
            for sva in matched_stubs:
                _add(sva)
            continue
        # 4. GOT import slot symbol name fallback
        if imp_by_name is None:
            imp_by_name = {}
            for gva, gname in img.imports.items():
                imp_by_name.setdefault(gname, []).append(gva)
        matched_imps = (
            imp_by_name.get(t)
            or imp_by_name.get("_" + t)
            or (imp_by_name.get(t[1:]) if t.startswith("_") else None)
        )
        if matched_imps:
            for gva in matched_imps:
                _add(gva)
            continue
        raise ValueError(f"Target VA/symbol {t!r} not found in {img.path}")
    return out


def _find_string_targets_for_query(
    img: LoadedImage,
    query: str,
    *,
    max_strings: int = 128,
) -> tuple[list[dict[str, Any]], dict[int, str], bool]:
    """Scan string sections (Mach-O __cstring/__const/__objc_methname + __cfstring; ELF .rodata/.dynstr) for `query`."""
    needle_bytes = query.encode("utf-8")
    if not needle_bytes:
        return [], {}, False

    if img.fmt == "macho":
        preferred_names = ("__cstring", "__objc_methname", "__const", "__objc_classname", "__objc_methtype")
        sec_order = {nm: i for i, nm in enumerate(preferred_names)}
        scan_secs = sorted(
            (s for s in img.sections if s.name in sec_order and s.size > 0 and s.fileoff < len(img.data)),
            key=lambda s: (sec_order[s.name], s.vaddr),
        )
    else:
        def _elf_str_rank(name: str) -> int:
            if name == ".rodata" or name.startswith(".rodata."):
                return 0
            if name in (".dynstr", ".strtab"):
                return 1
            if name == ".data.rel.ro" or name.startswith(".data.rel.ro."):
                return 2
            return 9

        scan_secs = sorted(
            (s for s in img.sections if _elf_str_rank(s.name) < 9 and s.size > 0 and s.fileoff < len(img.data)),
            key=lambda s: (_elf_str_rank(s.name), s.vaddr),
        )
    if not scan_secs:
        scan_secs = [s for s in img.ro_sections() if s.size > 0 and s.fileoff < len(img.data)]

    pat = re.compile(re.escape(needle_bytes), re.IGNORECASE)
    matched: list[dict[str, Any]] = []
    preview_map: dict[int, str] = {}
    truncated = False

    for sec in scan_secs:
        blob = img.data[sec.fileoff:min(len(img.data), sec.fileoff + sec.size)]
        blen = len(blob)
        min_pos = 0
        for m in pat.finditer(blob):
            m_start = m.start()
            if m_start < min_pos:
                continue
            # Walk backward to C-string start (preceding NUL or non-printable byte)
            s_start = m_start
            lo_bound = max(0, m_start - 512)
            while s_start > lo_bound:
                b = blob[s_start - 1]
                if b == 0 or (b < 32 and b not in (9, 10, 13)) or b >= 127:
                    break
                s_start -= 1
            # Walk forward to terminating NUL or non-printable byte
            s_end = m.end()
            hi_bound = min(blen, m.end() + 512)
            while s_end < hi_bound:
                b = blob[s_end]
                if b == 0 or (b < 32 and b not in (9, 10, 13)) or b >= 127:
                    break
                s_end += 1
            min_pos = s_end + 1
            str_va = sec.vaddr + s_start
            if str_va in preview_map:
                continue
            if len(matched) >= max_strings:
                truncated = True
                break
            text = blob[s_start:s_end].decode("utf-8", "replace")[:160]
            preview_map[str_va] = repr(text)
            matched.append({
                "va": hex(str_va),
                "section": sec.name,
                "value": text,
            })
        if truncated:
            break

    # Mach-O indirection: map `__cfstring` (NSString @"...") AND `__objc_selrefs` (@selector(...))
    # entries pointing to matched string VAs — stripping PAC top-16 bits and subtracting any inferred
    # live-memory ASLR slide (`idh_pull_image(..., full_macho=True)`).
    if img.fmt == "macho" and preview_map:
        str_va_set = set(preview_map.keys())
        text_base = img.text_base or 0x100000000
        slide = _infer_live_dump_slide(img)
        target_arr = _np.fromiter(str_va_set, dtype="<u8", count=len(str_va_set)) if _np is not None else None
        slid_target_arr = (
            _np.fromiter((v + slide for v in str_va_set), dtype="<u8", count=len(str_va_set))
            if (_np is not None and slide > 0)
            else None
        )

        # 1. `__cfstring` (32-byte structs, cstr pointer at +16)
        for cf_sec in img.sections:
            if cf_sec.name != "__cfstring" or cf_sec.size < 32 or cf_sec.fileoff >= len(img.data):
                continue
            cf_raw = memoryview(img.data)[cf_sec.fileoff:min(len(img.data), cf_sec.fileoff + cf_sec.size)]
            n_ent = len(cf_raw) // 32
            if n_ent <= 0:
                continue
            if _np is not None and target_arr is not None:
                qwords = _np.frombuffer(cf_raw, dtype="<u8", count=n_ent * 4)
                ptrs = qwords[2::4]
                clean = ptrs & _np.uint64(0x0000FFFFFFFFFFFF)
                hit_mask = _np.isin(clean, target_arr)
                if slid_target_arr is not None:
                    hit_mask |= _np.isin(clean, slid_target_arr)
                if slide == 0:
                    chained_mask = (ptrs & _np.uint64(1 << 63)) == 0
                    if bool(_np.any(chained_mask)):
                        chained_vas = _np.uint64(text_base) + (ptrs & _np.uint64(0xFFFFFFFFF))
                        hit_mask |= chained_mask & _np.isin(chained_vas, target_arr)
                hit_indices = _np.flatnonzero(hit_mask).tolist()
            else:
                hit_indices = []
                for idx_c in range(n_ent):
                    raw_ptr = struct.unpack_from("<Q", cf_raw, idx_c * 32 + 16)[0]
                    c_va = raw_ptr & 0x0000FFFFFFFFFFFF
                    unslid = (c_va - slide) if (slide > 0 and c_va > slide) else 0
                    if (
                        c_va in str_va_set
                        or (unslid and unslid in str_va_set)
                        or (slide == 0 and decode_chained_ptr(raw_ptr, image_base=text_base) in str_va_set)
                    ):
                        hit_indices.append(idx_c)

            for idx_c in hit_indices:
                cf_va = cf_sec.vaddr + idx_c * 32
                if cf_va in preview_map:
                    continue
                raw_ptr = struct.unpack_from("<Q", cf_raw, idx_c * 32 + 16)[0]
                c_va = raw_ptr & 0x0000FFFFFFFFFFFF
                rel_ptr = img.relatives.get(cf_va + 16)
                rel_clean = (rel_ptr & 0x0000FFFFFFFFFFFF) if rel_ptr is not None else 0
                backing: int | None = None
                cands: list[int] = []
                if slide > 0:
                    if c_va > slide:
                        cands.append(c_va - slide)
                    if rel_clean > slide:
                        cands.append(rel_clean - slide)
                cands.extend([c_va, rel_clean, decode_chained_ptr(raw_ptr, image_base=text_base)])
                for cand in cands:
                    if cand in str_va_set:
                        backing = cand
                        break
                if backing is None:
                    continue
                preview_map[cf_va] = f"CFString @{preview_map[backing]}"
                matched.append({
                    "va": hex(cf_va),
                    "section": "__cfstring",
                    "backingStrVa": hex(backing),
                    "value": preview_map[backing].strip("'"),
                })

        # 2. `__objc_selrefs` (8-byte pointers to `__objc_methname`)
        for sr_sec in img.sections:
            if sr_sec.name != "__objc_selrefs" or sr_sec.size < 8 or sr_sec.fileoff >= len(img.data):
                continue
            sr_raw = memoryview(img.data)[sr_sec.fileoff:min(len(img.data), sr_sec.fileoff + sr_sec.size)]
            n_ent = len(sr_raw) // 8
            if n_ent <= 0:
                continue
            if _np is not None and target_arr is not None:
                ptrs = _np.frombuffer(sr_raw, dtype="<u8", count=n_ent)
                clean = ptrs & _np.uint64(0x0000FFFFFFFFFFFF)
                hit_mask = _np.isin(clean, target_arr)
                if slid_target_arr is not None:
                    hit_mask |= _np.isin(clean, slid_target_arr)
                if slide == 0:
                    chained_mask = (ptrs & _np.uint64(1 << 63)) == 0
                    if bool(_np.any(chained_mask)):
                        chained_vas = _np.uint64(text_base) + (ptrs & _np.uint64(0xFFFFFFFFF))
                        hit_mask |= chained_mask & _np.isin(chained_vas, target_arr)
                hit_indices = _np.flatnonzero(hit_mask).tolist()
            else:
                hit_indices = []
                for idx_s in range(n_ent):
                    raw_ptr = struct.unpack_from("<Q", sr_raw, idx_s * 8)[0]
                    c_va = raw_ptr & 0x0000FFFFFFFFFFFF
                    unslid = (c_va - slide) if (slide > 0 and c_va > slide) else 0
                    if (
                        c_va in str_va_set
                        or (unslid and unslid in str_va_set)
                        or (slide == 0 and decode_chained_ptr(raw_ptr, image_base=text_base) in str_va_set)
                    ):
                        hit_indices.append(idx_s)

            for idx_s in hit_indices:
                sr_va = sr_sec.vaddr + idx_s * 8
                if sr_va in preview_map:
                    continue
                raw_ptr = struct.unpack_from("<Q", sr_raw, idx_s * 8)[0]
                c_va = raw_ptr & 0x0000FFFFFFFFFFFF
                backing = None
                for cand in (
                    (c_va - slide) if (slide > 0 and c_va > slide) else 0,
                    c_va,
                    decode_chained_ptr(raw_ptr, image_base=text_base),
                ):
                    if cand in str_va_set:
                        backing = cand
                        break
                if backing is None:
                    continue
                sel_label = preview_map[backing].strip("'\"")
                preview_map[sr_va] = f"@selector({sel_label})"
                matched.append({
                    "va": hex(sr_va),
                    "section": "__objc_selrefs",
                    "backingStrVa": hex(backing),
                    "value": sel_label,
                })

    return matched, preview_map, truncated


def _check_adrp_follow_insns(
    words: Any,
    idx: int,
    base_va: int,
    adrp_page: int,
    rd: int,
    target_set: set[int],
) -> list[tuple[int, int, str, int]]:
    """Inspect up to 6 instructions following an `ADRP` in the same basic block for `ADD`/`LDR`/`STR` hits."""
    n = len(words)
    adrp_pc = base_va + (idx << 2)
    hits: list[tuple[int, int, str, int]] = []
    max_k = min(6, n - 1 - idx)
    for k in range(1, max_k + 1):
        wk = int(words[idx + k])
        follow_pc = adrp_pc + (k << 2)

        # 1. 64-bit ADD immediate: ADD Xd, Xn, #imm12{, lsl #12}
        if (wk & 0xFF800000) == 0x91000000:
            rn = (wk >> 5) & 0x1F
            if rn == rd:
                sh = (wk >> 22) & 1
                add_off = ((wk >> 10) & 0xFFF) << (12 if sh else 0)
                eff = adrp_page + add_off
                if eff in target_set:
                    hits.append((adrp_pc, follow_pc, "adrp_add", eff))
            if (wk & 0x1F) == rd:
                break
            continue

        # 2. Unsigned-offset LDR/STR (integer B/H/W/X + SIMD B/H/S/D/Q): [Xn, #imm12*scale]
        if (wk & 0x3B000000) == 0x39000000:
            rn = (wk >> 5) & 0x1F
            size_bits = (wk >> 30) & 0x3
            is_simd = (wk >> 26) & 0x1
            opc = (wk >> 22) & 0x3
            if rn == rd:
                if is_simd and size_bits == 0 and (opc & 2) == 2:
                    scale = 16
                else:
                    scale = 1 << size_bits
                imm12 = (wk >> 10) & 0xFFF
                eff = adrp_page + imm12 * scale
                if eff in target_set:
                    is_store = (opc == 0) if not is_simd else ((opc & 1) == 0)
                    hits.append((adrp_pc, follow_pc, "adrp_str" if is_store else "adrp_ldr", eff))
            # If a non-SIMD load writes into `rd`, stop tracking `adrp_page` in `rd`
            if not is_simd and opc != 0 and (wk & 0x1F) == rd:
                break
            continue

        # 3. Basic-block boundaries / register clobber stops
        if wk == 0 or (wk & 0xFFE0001F) == 0xD4200000:  # UDF / BRK
            break
        if (wk & 0xFC000000) == 0x14000000:  # B (unconditional)
            break
        if (wk & 0xFE1F0000) == 0xD61F0000:  # BR / BRAA / BRAB / BLR / RET / RETAA / RETAB
            if (wk & 0xFFFFFC1F) in (0xD63F0000,):  # BLR
                if rd < 19:
                    break
                continue
            break
        if (wk & 0xFC000000) == 0x94000000:  # BL
            if rd < 19:
                break
            continue
        if (wk & 0x9F000000) in (0x90000000, 0x10000000) and (wk & 0x1F) == rd:  # ADRP / ADR overwrites rd
            break
    return hits


def _scan_section_xrefs_numpy(
    raw: bytes | memoryview,
    base_va: int,
    data_targets: set[int],
    call_targets: set[int],
    max_hits: int,
) -> tuple[list[tuple[int, int, str, int]], bool]:
    """Vectorized numpy ARM64 xref scanner (processes 258 MB `__text` in ~0.2-0.5s)."""
    assert _np is not None
    total_words = len(raw) // 4
    if total_words <= 0:
        return [], False

    hits: list[tuple[int, int, str, int]] = []
    truncated = False

    data_pages: set[int] = {t & ~0xFFF for t in data_targets} if data_targets else set()
    data_pages_arr = _np.fromiter(data_pages, dtype=_np.int64, count=len(data_pages)) if len(data_pages) > 8 else None
    data_min = min(data_targets) if data_targets else 0
    data_max = max(data_targets) if data_targets else 0
    data_arr = _np.fromiter(data_targets, dtype=_np.int64, count=len(data_targets)) if len(data_targets) > 8 else None

    call_min = min(call_targets) if call_targets else 0
    call_max = max(call_targets) if call_targets else 0
    call_arr = _np.fromiter(call_targets, dtype=_np.int64, count=len(call_targets)) if len(call_targets) > 8 else None

    chunk_words = 4_194_304  # 16 MB per chunk -> low peak RAM
    u_adrp_mask = _np.uint32(0x9F000000)
    u_adrp_val = _np.uint32(0x90000000)
    u_adr_val = _np.uint32(0x10000000)
    u_bl_mask = _np.uint32(0x7C000000)
    u_bl_val = _np.uint32(0x14000000)

    def _match_set(vals: Any, tset: set[int], tarr: Any) -> Any:
        if tarr is not None:
            return _np.isin(vals, tarr)
        it = iter(tset)
        mask = vals == next(it)
        for v in it:
            mask |= vals == v
        return mask

    for chunk_start in range(0, total_words, chunk_words):
        clen = min(chunk_words, total_words - chunk_start)
        look_len = min(clen + 6, total_words - chunk_start)
        chunk_base = base_va + (chunk_start << 2)
        chunk_end = chunk_base + (clen << 2)
        words_with_look = _np.frombuffer(raw, dtype="<u4", count=look_len, offset=chunk_start * 4)
        words = words_with_look[:clen]
        chunk_hits: list[tuple[int, int, str, int]] = []

        # 1. ADRP + ADD/LDR/STR data xrefs
        if data_pages:
            adrp_idx = _np.flatnonzero((words & u_adrp_mask) == u_adrp_val)
            if adrp_idx.size > 0:
                w = words[adrp_idx]
                pcs = chunk_base + (adrp_idx.astype(_np.int64) << 2)
                imm21 = (((w >> _np.uint32(5)) & _np.uint32(0x7FFFF)).astype(_np.int64) << 2) | (
                    (w >> _np.uint32(29)) & _np.uint32(0x3)
                ).astype(_np.int64)
                imm21 = (imm21 << 43) >> 43
                pages = (pcs & ~0xFFF) + (imm21 << 12)
                pmask = _match_set(pages, data_pages, data_pages_arr)
                matched_pos = _np.flatnonzero(pmask)
                for m_i in matched_pos.tolist():
                    wi = int(adrp_idx[m_i])
                    page_va = int(pages[m_i])
                    rd = int(words[wi]) & 0x1F
                    for h in _check_adrp_follow_insns(words_with_look, wi, chunk_base, page_va, rd, data_targets):
                        chunk_hits.append(h)

        # 2. ADR (+/- 1 MiB) data xrefs — skip chunks out of reach
        if data_targets and (chunk_end + 0x100000 >= data_min) and (chunk_base - 0x100000 <= data_max):
            adr_idx = _np.flatnonzero((words & u_adrp_mask) == u_adr_val)
            if adr_idx.size > 0:
                w = words[adr_idx]
                pcs = chunk_base + (adr_idx.astype(_np.int64) << 2)
                imm21 = (((w >> _np.uint32(5)) & _np.uint32(0x7FFFF)).astype(_np.int64) << 2) | (
                    (w >> _np.uint32(29)) & _np.uint32(0x3)
                ).astype(_np.int64)
                imm21 = (imm21 << 43) >> 43
                targets = pcs + imm21
                tmask = _match_set(targets, data_targets, data_arr)
                for m_i in _np.flatnonzero(tmask).tolist():
                    pc = int(pcs[m_i])
                    tva = int(targets[m_i])
                    chunk_hits.append((pc, pc, "adr", tva))

        # 3. BL / B (+/- 128 MiB) call/branch xrefs — skip chunks out of reach
        if call_targets and (chunk_end + 0x08000000 >= call_min) and (chunk_base - 0x08000000 <= call_max):
            br_idx = _np.flatnonzero((words & u_bl_mask) == u_bl_val)
            if br_idx.size > 0:
                w = words[br_idx]
                pcs = chunk_base + (br_idx.astype(_np.int64) << 2)
                imm26 = (w & _np.uint32(0x03FFFFFF)).astype(_np.int64)
                imm26 = (imm26 << 38) >> 38
                targets = pcs + (imm26 << 2)
                tmask = _match_set(targets, call_targets, call_arr)
                for m_i in _np.flatnonzero(tmask).tolist():
                    pc = int(pcs[m_i])
                    tva = int(targets[m_i])
                    kind = "bl" if (int(w[m_i]) & 0x80000000) else "b"
                    chunk_hits.append((pc, pc, kind, tva))

        if chunk_hits:
            chunk_hits.sort(key=lambda item: (item[0], item[1], item[3]))
            for h in chunk_hits:
                if len(hits) >= max_hits:
                    truncated = True
                    return hits, truncated
                hits.append(h)

    return hits, truncated


def _scan_section_xrefs_python(
    raw: bytes | memoryview,
    base_va: int,
    data_targets: set[int],
    call_targets: set[int],
    max_hits: int,
) -> tuple[list[tuple[int, int, str, int]], bool]:
    """Zero-dependency pure-Python `array('I')` fallback ARM64 xref scanner."""
    n_bytes = len(raw) & ~3
    if n_bytes <= 0:
        return [], False
    words = array.array("I")
    words.frombytes(raw[:n_bytes] if isinstance(raw, (bytes, bytearray)) else bytes(raw[:n_bytes]))
    if sys.byteorder != "little":
        words.byteswap()

    n = len(words)
    sec_end = base_va + (n << 2)
    data_pages = {t & ~0xFFF for t in data_targets} if data_targets else set()
    check_adr = bool(data_targets) and (sec_end + 0x100000 >= min(data_targets)) and (base_va - 0x100000 <= max(data_targets))
    check_call = bool(call_targets) and (sec_end + 0x08000000 >= min(call_targets)) and (base_va - 0x08000000 <= max(call_targets))

    hits: list[tuple[int, int, str, int]] = []
    truncated = False

    for i, w in enumerate(words):
        pc = base_va + (i << 2)
        op9f = w & 0x9F000000
        if data_pages and op9f == 0x90000000:  # ADRP
            imm21 = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 0x3)
            if imm21 & 0x100000:
                imm21 -= 0x200000
            page = (pc & ~0xFFF) + (imm21 << 12)
            if page in data_pages:
                for h in _check_adrp_follow_insns(words, i, base_va, page, w & 0x1F, data_targets):
                    if len(hits) >= max_hits:
                        return hits, True
                    hits.append(h)
        elif check_adr and op9f == 0x10000000:  # ADR
            imm21 = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 0x3)
            if imm21 & 0x100000:
                imm21 -= 0x200000
            tva = pc + imm21
            if tva in data_targets:
                if len(hits) >= max_hits:
                    return hits, True
                hits.append((pc, pc, "adr", tva))
        elif check_call and (w & 0x7C000000) == 0x14000000:  # B / BL
            imm26 = w & 0x03FFFFFF
            if imm26 & 0x02000000:
                imm26 -= 0x04000000
            tva = pc + (imm26 << 2)
            if tva in call_targets:
                if len(hits) >= max_hits:
                    return hits, True
                kind = "bl" if (w & 0x80000000) else "b"
                hits.append((pc, pc, kind, tva))

    return hits, truncated


def _format_xref_disasm_snippet(img: LoadedImage, md: Any, pc: int, follow_pc: int) -> list[str]:
    """Produce a concise 2-instruction ARM64 disassembly snippet for an xref hit."""
    out: list[str] = []
    if follow_pc != pc and follow_pc != pc + 4:
        addrs = (pc, follow_pc)
    else:
        addrs = (pc, pc + 4)
    for addr in addrs:
        raw4 = img.read_va(addr, 4)
        if not raw4 or len(raw4) < 4:
            continue
        ins_list = list(md.disasm(raw4, addr))
        if not ins_list:
            w = struct.unpack("<I", raw4)[0]
            out.append(f"{addr:#x}: .word {w:#010x}")
            continue
        ins = ins_list[0]
        note = ""
        if ins.mnemonic in ("bl", "b"):
            tok = ins.op_str.split(",")[-1].strip()
            if tok.startswith("#"):
                try:
                    tsym = _resolve_call_target_symbol(img, int(tok[1:], 0))
                    if tsym:
                        note = f" ; {tsym}"
                except ValueError:
                    pass
        out.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}".strip() + note)
    return out


def inspect_binary_vmp(
    path: str | Path,
    *,
    mode: str = "disasm",
    target: str | int | list[Any] | None = None,
    query: str | None = None,
    xref_kind: str = "all",
    end_va: str | int | None = None,
    count: int | None = None,
    size: int = 256,
    filter_text: str | None = None,
    min_str_len: int = 5,
    limit: int | None = None,
) -> dict[str, Any]:
    """Static ARM64 binary inspector: annotated disassembly, bytes, symbols, strings, functions, and fast xrefs."""
    img = load_binary(path)
    m = (mode or "disasm").strip().lower()

    # Bidirectional ergonomic alias between `query` and `filter_text`:
    # - strings/symbols/functions accept `query` when `filter_text` is empty
    # - xrefs accepts `filter_text` as `query` when both `query` and `target` are empty
    if m in ("strings", "symbols", "functions"):
        if not (filter_text and str(filter_text).strip()) and (query and str(query).strip()):
            filter_text = str(query).strip()
    elif m == "xrefs":
        if target is None and not (query and str(query).strip()) and (filter_text and str(filter_text).strip()):
            query = str(filter_text).strip()

    if m == "symbols":
        needle = (filter_text or "").lower()
        lim = max(1, min(int(limit if limit is not None else 200), 500))
        matches: list[dict[str, Any]] = []
        for sname, sva in sorted(img.symbols.items(), key=lambda kv: (kv[1], kv[0])):
            if sname.startswith(("$x", "$d", "$a", "$t")):
                continue
            if needle and needle not in sname.lower():
                continue
            sec = img.section_of(sva)
            matches.append({"name": sname, "va": hex(sva), "section": sec.name if sec else None})
        return {
            "path": img.path,
            "format": img.fmt,
            "mode": "symbols",
            "totalMatches": len(matches),
            "symbols": matches[:lim],
        }

    if m == "strings":
        needle = (filter_text or "").lower()
        lim = max(1, min(int(limit if limit is not None else 200), 500))
        min_l = max(4, min(int(min_str_len), 64))
        hits: list[dict[str, Any]] = []
        seen_secs = img.sections if img.sections else [
            Section(seg.name, seg.name, seg.vaddr, seg.filesz, seg.fileoff, seg.executable, seg.writable)
            for seg in img.segments if seg.filesz > 0
        ]
        _WORD_CHARS = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./:=&-%@+ ")
        for sec in seen_secs:
            if sec.executable or sec.size <= 0 or sec.fileoff < 0 or sec.fileoff >= len(img.data):
                continue
            if sec.fileoff == 0 and sec.name in ("__bss", "__common", "__thread_bss", ".bss", ".tbss"):
                continue
            blob = img.data[sec.fileoff:min(len(img.data), sec.fileoff + sec.size)]
            i = 0
            n = len(blob)
            while i < n:
                if 32 <= blob[i] < 127:
                    j = i
                    while j < n and 32 <= blob[j] < 127:
                        j += 1
                    slen = j - i
                    if slen >= min_l:
                        raw_s = blob[i:j]
                        # Suppress high-entropy LUT / table false positives: require NUL termination
                        # and >= 75% word/path characters (real C/ObjC literals in .rodata/__cstring).
                        nul_term = (j < n and blob[j] == 0)
                        word_ratio = sum(1 for b in raw_s if b in _WORD_CHARS) / slen
                        if nul_term and word_ratio >= 0.75:
                            s_val = raw_s.decode("ascii", "replace")
                            if not needle or needle in s_val.lower():
                                hits.append({
                                    "va": hex(sec.vaddr + i),
                                    "section": sec.name,
                                    "value": s_val[:160],
                                })
                                if len(hits) >= lim:
                                    break
                    i = j + 1
                else:
                    i += 1
            if len(hits) >= lim:
                break
        return {
            "path": img.path,
            "format": img.fmt,
            "mode": "strings",
            "totalMatches": len(hits),
            "strings": hits,
        }

    if m == "functions":
        ftab = _get_function_table(img)
        lim = max(1, min(int(limit if limit is not None else 100), 500))
        needle = (filter_text or "").lower()

        if target is not None and end_va is None and count is None:
            if isinstance(target, list):
                raise ValueError("mode='functions' expects a single `target` VA or symbol")
            va, _sym, norm_from = _resolve_inspect_va(img, target)
            fn = ftab.lookup(va)
            prev_fn = None
            next_fn = None
            if fn is not None:
                fidx = fn["index"]
                if fidx > 0:
                    prev_fn = ftab.func_dict(fidx - 1)
                if fidx + 1 < len(ftab):
                    next_fn = ftab.func_dict(fidx + 1)
            else:
                ins_idx = bisect.bisect_right(ftab.starts, va)
                if ins_idx > 0:
                    prev_fn = ftab.func_dict(ins_idx - 1)
                if ins_idx < len(ftab):
                    next_fn = ftab.func_dict(ins_idx)
            res_f: dict[str, Any] = {
                "path": img.path,
                "format": img.fmt,
                "mode": "functions",
                "source": ftab.source,
                "totalFunctions": len(ftab),
                "va": hex(va),
                "function": fn,
                "prevFunction": prev_fn,
                "nextFunction": next_fn,
            }
            if norm_from:
                res_f["normalizedFrom"] = norm_from
            return res_f

        # Range or listing mode
        start_va_int: int | None = None
        end_va_int: int | None = None
        norm_from = None
        if target is not None:
            if isinstance(target, list):
                raise ValueError("mode='functions' expects a single `target` VA or symbol")
            try:
                start_va_int, _sym, norm_from = _resolve_inspect_va(img, target)
            except ValueError:
                # Allow numeric range start boundaries (e.g. "0x0" or segment base) even if unmapped
                if isinstance(target, int):
                    start_va_int = target
                else:
                    start_va_int = int(str(target).strip(), 0)
                if img.va_to_off(start_va_int) is None and start_va_int >= 0x1_0000_0000 and img.va_to_off(start_va_int - 0x1_0000_0000) is not None:
                    norm_from = hex(start_va_int)
                    start_va_int -= 0x1_0000_0000
        if end_va is not None:
            raw_end = int(end_va, 0) if isinstance(end_va, str) else int(end_va)
            if img.va_to_off(raw_end) is None and raw_end >= 0x1_0000_0000 and img.va_to_off(raw_end - 0x1_0000_0000) is not None:
                raw_end -= 0x1_0000_0000
            end_va_int = raw_end

        cap = min(lim, max(1, int(count))) if count is not None else lim
        lo_idx = bisect.bisect_left(ftab.starts, start_va_int) if start_va_int is not None else 0
        # If target landed inside a function and count (without end_va) was requested, include that enclosing function
        if start_va_int is not None and end_va_int is None and lo_idx > 0:
            if ftab.starts[lo_idx - 1] <= start_va_int < ftab.ends[lo_idx - 1]:
                lo_idx -= 1
        hi_idx = bisect.bisect_left(ftab.starts, end_va_int) if end_va_int is not None else len(ftab)

        items: list[dict[str, Any]] = []
        matched_total = 0
        if not needle:
            matched_total = max(0, hi_idx - lo_idx)
            for idx_f in range(lo_idx, min(hi_idx, lo_idx + cap)):
                items.append(ftab.func_dict(idx_f))
        else:
            for idx_f in range(lo_idx, hi_idx):
                s = ftab.starts[idx_f]
                nm = ftab.sym_names.get(s) or f"sub_{s:x}"
                if needle in nm.lower():
                    matched_total += 1
                    if len(items) < cap:
                        items.append(ftab.func_dict(idx_f))

        res_list: dict[str, Any] = {
            "path": img.path,
            "format": img.fmt,
            "mode": "functions",
            "source": ftab.source,
            "totalFunctions": len(ftab),
            "matchedCount": matched_total,
            "truncated": matched_total > len(items),
            "functions": items,
        }
        if start_va_int is not None:
            res_list["startVa"] = hex(start_va_int)
        if end_va_int is not None:
            res_list["endVa"] = hex(end_va_int)
        if norm_from:
            res_list["normalizedFrom"] = norm_from
        return res_list

    if m == "xrefs":
        xk = (xref_kind or "all").strip().lower()
        if xk not in ("all", "data", "call"):
            raise ValueError(f"Unsupported xref_kind: {xref_kind!r} (expected 'all', 'data', or 'call')")
        if target is None and not (query and str(query).strip()):
            raise ValueError("mode='xrefs' requires `target` (hex VA(s) or symbol) and/or `query` (string substring)")

        lim = max(1, min(int(limit if limit is not None else 80), 500))
        target_vas: list[int] = []
        preview_map: dict[int, str] = {}
        matched_strings: list[dict[str, Any]] = []
        strings_truncated = False

        if target is not None:
            target_vas.extend(_resolve_xref_target_list(img, target))
        if query and str(query).strip():
            matched_strings, q_previews, strings_truncated = _find_string_targets_for_query(
                img, str(query).strip(), max_strings=128
            )
            preview_map.update(q_previews)
            seen_t = set(target_vas)
            for sva in q_previews:
                if sva not in seen_t:
                    seen_t.add(sva)
                    target_vas.append(sva)

        target_set = set(target_vas)
        if not target_set:
            return {
                "path": img.path,
                "format": img.fmt,
                "mode": "xrefs",
                "xrefKind": xk,
                "scanner": "numpy" if _np is not None else "python",
                "query": query,
                "matchedStrings": matched_strings,
                "matchedStringsTruncated": strings_truncated,
                "targetVas": [],
                "totalHits": 0,
                "truncated": False,
                "xrefs": [],
            }

        data_targets = target_set if xk in ("all", "data") else set()
        if xk == "call":
            call_targets = target_set
        elif xk == "all":
            # Avoid scanning 64M BL/B instructions for non-executable data/string targets
            call_targets = {v for v in target_set if img.is_exec(v) or v in img.stub_symbols}
        else:
            call_targets = set()

        raw_hits: list[tuple[int, int, str, int]] = []
        truncated = False
        scanner_name = "numpy" if _np is not None else "python"
        for sec in img.exec_sections():
            if sec.size < 4 or sec.fileoff < 0 or sec.fileoff >= len(img.data):
                continue
            rem = lim - len(raw_hits)
            if rem <= 0:
                truncated = True
                break
            sec_raw = memoryview(img.data)[sec.fileoff:min(len(img.data), sec.fileoff + sec.size)]
            if _np is not None:
                sec_hits, sec_trunc = _scan_section_xrefs_numpy(sec_raw, sec.vaddr, data_targets, call_targets, rem)
            else:
                sec_hits, sec_trunc = _scan_section_xrefs_python(sec_raw, sec.vaddr, data_targets, call_targets, rem)
            raw_hits.extend(sec_hits)
            if sec_trunc:
                truncated = True
                break

        ftab = _get_function_table(img) if raw_hits else None
        md = _make_arm64_cs() if raw_hits else None

        xref_items: list[dict[str, Any]] = []
        for pc, follow_pc, kind, tva in raw_hits:
            prev = preview_map.get(tva)
            if prev is None:
                prev = _resolve_call_target_symbol(img, tva) if kind in ("bl", "b") else _preview_data_at(img, tva)
                if prev is not None:
                    preview_map[tva] = prev
            item: dict[str, Any] = {
                "pc": hex(pc),
                "kind": kind,
                "target_va": hex(tva),
                "target_preview": prev,
                "enclosing_func": ftab.lookup(pc) if ftab is not None else None,
                "disasm": _format_xref_disasm_snippet(img, md, pc, follow_pc) if md is not None else [],
            }
            if follow_pc != pc:
                item["follow_pc"] = hex(follow_pc)
            xref_items.append(item)

        inferred_slide = _infer_live_dump_slide(img) if img.fmt == "macho" else 0
        res_x: dict[str, Any] = {
            "path": img.path,
            "format": img.fmt,
            "mode": "xrefs",
            "xrefKind": xk,
            "scanner": scanner_name,
            "targetVas": [hex(v) for v in target_vas[:128]],
            "totalHits": len(xref_items),
            "truncated": truncated,
            "xrefs": xref_items,
        }
        if inferred_slide > 0:
            res_x["inferredSlide"] = hex(inferred_slide)
        if query is not None:
            res_x["query"] = query
            res_x["matchedStrings"] = matched_strings
            res_x["matchedStringsTruncated"] = strings_truncated
        return res_x

    if target is None:
        raise ValueError(f"mode={m!r} requires `target` (symbol name or hex VA)")
    if isinstance(target, list):
        raise ValueError(f"mode={m!r} expects a single `target` (symbol name or hex VA)")

    va, sym, norm_from = _resolve_inspect_va(img, target)
    sec = img.section_of(va)

    if m == "bytes":
        sz = max(1, min(int(size), 4096))
        raw = img.read_va(va, sz)
        if raw is None:
            # Clamp to section/file end
            off = img.va_to_off(va)
            if off is None:
                raise ValueError(f"VA {hex(va)} unreadable")
            raw = img.data[off:min(len(img.data), off + sz)]
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in raw[:512])
        res: dict[str, Any] = {
            "path": img.path,
            "format": img.fmt,
            "mode": "bytes",
            "va": hex(va),
            "section": sec.name if sec else None,
            "symbol": sym,
            "size": len(raw),
            "hex": raw.hex(),
            "asciiPreview": asc,
        }
        if norm_from:
            res["normalizedFrom"] = norm_from
        if len(raw) >= 4 and len(raw) <= 512:
            n32 = min(len(raw) // 4, 64)
            res["u32Le"] = [hex(x) for x in struct.unpack_from(f"<{n32}I", raw, 0)]
        if len(raw) >= 8 and len(raw) <= 512:
            n64 = min(len(raw) // 8, 64)
            qwords = struct.unpack_from(f"<{n64}Q", raw, 0)
            u64_out: list[str] = []
            rela_targets: list[dict[str, Any]] = []
            for idx_q, q in enumerate(qwords):
                slot_va = va + idx_q * 8
                rel_tgt = img.relatives.get(slot_va)
                if rel_tgt is not None:
                    rsym = img.addr_to_sym.get(rel_tgt)
                    u64_out.append(f"{rel_tgt:#x} [RELA" + (f" {rsym}]" if rsym else "]"))
                    rela_targets.append({
                        "index": idx_q,
                        "slotVa": hex(slot_va),
                        "targetVa": hex(rel_tgt),
                        "symbol": rsym,
                    })
                elif q in img.addr_to_sym:
                    u64_out.append(f"{q:#x} ({img.addr_to_sym[q]})")
                else:
                    u64_out.append(hex(q))
            res["u64Le"] = u64_out
            if rela_targets:
                res["relocatedTargets"] = rela_targets
        return res

    if m == "disasm":
        cnt = max(1, min(int(count if count is not None else 80), 400))
        off = img.va_to_off(va)
        if off is None:
            raise ValueError(f"VA {hex(va)} unreadable")
        max_bytes = cnt * 4
        if sec is not None:
            sec_rem = (sec.vaddr + sec.size) - va
            max_bytes = min(max_bytes, max(4, sec_rem))
        code = img.data[off:min(len(img.data), off + max_bytes)]
        md = _make_arm64_cs()
        adrp_pages: dict[str, int] = {}
        last_sys_nr: int | None = None
        lines: list[str] = []
        end_va = va
        emitted = 0
        invalid_words = 0
        cur_pos = 0
        code_len = len(code)

        # ARM64 instructions are fixed 4-byte stride; never stop early when Capstone encounters
        # embedded inline literal/jump-table/junk words inside a function body.
        while cur_pos + 4 <= code_len and emitted < cnt:
            decoded_any = False
            for ins in md.disasm(code[cur_pos:], va + cur_pos):
                decoded_any = True
                mnem = ins.mnemonic
                ops_str = ins.op_str
                note = ""
                if ins.address != va and ins.address in img.addr_to_sym:
                    lines.append(f"; --- {img.addr_to_sym[ins.address]} ({ins.address:#x}) ---")
                parts = [p.strip() for p in ops_str.split(",")]
                if mnem == "adrp" and len(parts) == 2 and parts[1].startswith("#"):
                    try:
                        adrp_pages[parts[0]] = int(parts[1][1:], 0)
                    except ValueError:
                        pass
                elif mnem == "adr" and len(parts) == 2 and parts[1].startswith("#"):
                    try:
                        tva = int(parts[1][1:], 0)
                        prev = _preview_data_at(img, tva)
                        note = f" ; -> {tva:#x}" + (f" {prev}" if prev else "")
                    except ValueError:
                        pass
                elif mnem == "add" and len(parts) == 3 and parts[1] in adrp_pages and parts[2].startswith("#"):
                    try:
                        tva = adrp_pages[parts[1]] + int(parts[2][1:], 0)
                        prev = _preview_data_at(img, tva)
                        note = f" ; -> {tva:#x}" + (f" {prev}" if prev else "")
                    except ValueError:
                        pass
                elif mnem in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "str", "strb", "strh") and len(parts) >= 2 and "[" in ops_str:
                    inside = ops_str[ops_str.find("[") + 1:ops_str.find("]")]
                    bparts = [p.strip() for p in inside.split(",")]
                    if bparts and bparts[0] in adrp_pages:
                        try:
                            boff = int(bparts[1][1:], 0) if len(bparts) > 1 and bparts[1].startswith("#") else 0
                            tva = adrp_pages[bparts[0]] + boff
                            prev = _preview_data_at(img, tva)
                            note = f" ; -> [{tva:#x}]" + (f" {prev}" if prev else "")
                        except ValueError:
                            pass
                elif mnem in ("bl", "b") or mnem.startswith("b.") or mnem in ("cbz", "cbnz", "tbz", "tbnz"):
                    imm_tok = parts[-1] if parts else ""
                    if imm_tok.startswith("#"):
                        try:
                            tva = int(imm_tok[1:], 0)
                            if mnem in ("bl", "b"):
                                tsym = _resolve_call_target_symbol(img, tva)
                            else:
                                tsym = img.addr_to_sym.get(tva)
                            if tsym:
                                note = f" ; {tsym}"
                        except ValueError:
                            pass
                elif mnem in ("mov", "movz") and len(parts) == 2 and parts[0] in ("w8", "x8", "w16", "x16") and parts[1].startswith("#"):
                    try:
                        last_sys_nr = int(parts[1][1:], 0)
                    except ValueError:
                        pass
                elif mnem == "svc":
                    is_darwin = ("0x80" in ops_str)
                    sname = lookup_arm64_syscall_name(last_sys_nr, darwin=is_darwin)
                    if sname:
                        note = f" ; syscall {sname} ({last_sys_nr})"
                elif mnem == "udf":
                    w_udf = struct.unpack_from("<I", code, ins.address - va)[0]
                    note = f" ; inline data ({w_udf:#010x})"
                # Invalidate adrp cache if destination register was overwritten by non-adrp
                if mnem != "adrp" and parts and parts[0] in adrp_pages and mnem not in ("str", "strb", "strh", "stp", "cmp", "cmn", "tst", "cbz", "cbnz", "tbz", "tbnz"):
                    adrp_pages.pop(parts[0], None)

                lines.append(f"{ins.address:#x}: {mnem} {ops_str}".strip() + note)
                end_va = ins.address + ins.size
                cur_pos = end_va - va
                emitted += 1
                if emitted >= cnt:
                    break

            if emitted >= cnt or cur_pos + 4 > code_len:
                break
            # Capstone stopped early on an undecodable 4-byte inline data word; emit `.word` and continue.
            cur_va = va + cur_pos
            if cur_va != va and cur_va in img.addr_to_sym:
                lines.append(f"; --- {img.addr_to_sym[cur_va]} ({cur_va:#x}) ---")
            w_raw = struct.unpack_from("<I", code, cur_pos)[0]
            adrp_pages.clear()
            lines.append(f"{cur_va:#x}: .word {w_raw:#010x} ; inline data")
            invalid_words += 1
            emitted += 1
            cur_pos += 4
            end_va = va + cur_pos
            if not decoded_any and cur_pos > code_len:
                break

        res = {
            "path": img.path,
            "format": img.fmt,
            "mode": "disasm",
            "startVa": hex(va),
            "endVa": hex(end_va),
            "nextVa": hex(end_va),
            "section": sec.name if sec else None,
            "symbol": sym,
            "instructionCount": emitted,
            "lines": lines,
        }
        if invalid_words > 0:
            res["invalidWordCount"] = invalid_words
        if norm_from:
            res["normalizedFrom"] = norm_from
        return res

    raise ValueError(
        f"Unsupported inspect mode: {mode!r} (expected 'disasm', 'bytes', 'symbols', 'strings', 'functions', or 'xrefs')"
    )
