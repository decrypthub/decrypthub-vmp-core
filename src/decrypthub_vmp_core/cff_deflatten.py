"""Hybrid Static + Force-Branch Micro-Emulation OLLVM Control-Flow Flattening (CFF) Deflattener.

Recovers clean real-block CFGs from real Clang/NDK ARM64 OLLVM CFF functions (and OLLVM-obfuscated VMP handlers):
1. Static CFG extraction ranks all CFF dispatcher hubs (high in-degree back-edge nodes) and expands
   Clang switch-comparison spines (including pre-header fallthrough entry nodes).
2. Auto-promotes pointer arguments on demand when probing functions with buffer/string parameters
   (e.g., `sign(payload, len, ts, nonce, dev_id, out)`), so prologues never crash on unmapped reads.
3. Seeds micro-emulation with diverse concrete scalar probes (handling Clang `-O2` LICM-hoisted
   `csel` instructions in the prologue while automatically pruning invariant opaque predicates / BCF),
   and forks both True/False outcomes at `csel`/`csinc`/`csinv`/`csneg` and conditional branches inside
   real blocks.
4. Emits structured deflattened CFG edges, clean real-block disassembly, and an optional IDAPython
   annotation/XREF script.
"""
from __future__ import annotations

import json
import re
from collections import deque
from pathlib import Path
from typing import Any

try:
    from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
    from unicorn import (
        UC_ARCH_ARM64,
        UC_HOOK_CODE,
        UC_HOOK_MEM_READ_UNMAPPED,
        UC_HOOK_MEM_WRITE_UNMAPPED,
        UC_MODE_ARM,
        Uc,
        arm64_const as A,
    )
    _XREGS_ALL = [getattr(A, f"UC_ARM64_REG_X{i}") for i in range(29)]
except ImportError:  # pragma: no cover
    CS_ARCH_ARM64 = CS_MODE_ARM = Cs = None  # type: ignore[assignment]
    UC_ARCH_ARM64 = UC_MODE_ARM = Uc = None  # type: ignore[assignment]
    UC_HOOK_CODE = UC_HOOK_MEM_READ_UNMAPPED = UC_HOOK_MEM_WRITE_UNMAPPED = 0
    A = None  # type: ignore[assignment]
    _XREGS_ALL = []

from .binary_vmp import _infer_live_dump_slide, _resolve_call_target_symbol
from .emu_stubs import _IMG_BASE, _SENTINEL, _STACK_BASE, _STACK_SIZE
from .emu_workbench import Arm64EmuWorkbench

# ARM64 NZCV bit encodings: N=bit31, Z=bit30, C=bit29, V=bit28 -> (true_nzcv, false_nzcv)
_ARM64_COND_NZCV: dict[str, tuple[int, int]] = {
    "eq": (0x40000000, 0x00000000),
    "ne": (0x00000000, 0x40000000),
    "cs": (0x20000000, 0x00000000),
    "hs": (0x20000000, 0x00000000),
    "cc": (0x00000000, 0x20000000),
    "lo": (0x00000000, 0x20000000),
    "mi": (0x80000000, 0x00000000),
    "pl": (0x00000000, 0x80000000),
    "vs": (0x10000000, 0x00000000),
    "vc": (0x00000000, 0x10000000),
    "hi": (0x20000000, 0x40000000),
    "ls": (0x40000000, 0x20000000),
    "ge": (0x00000000, 0x80000000),
    "lt": (0x80000000, 0x00000000),
    "gt": (0x00000000, 0x40000000),
    "le": (0x40000000, 0x00000000),
}

_BRANCH_IMM_RE = re.compile(r"#(0x[0-9a-fA-F]+|-?\d+)$")
_SPINE_SAFE_MNEMS = frozenset({
    "cmp", "cmn", "tst", "subs", "sub", "adds", "add", "mov", "movz", "movk", "movn",
    "ldr", "ldur", "ldrh", "ldrb", "ldrsw", "adr", "adrp", "sxtw", "uxtw", "and", "ands",
    "lsr", "lsl", "ubfx", "eor", "nop", "b", "br", "cbz", "cbnz", "tbz", "tbnz",
})

_DIVERSE_SCALAR_SEEDS: tuple[tuple[int, int, int, int], ...] = (
    (16, 16, 0, 0),
    (16, 1, 6, 1),
    (16, 2, 10, 3),
    (16, 3, 2, 5),
    (0, 0, 7, 2),
    (7, 5, 1, 0),
    (10, 8, 9, 4),
    (1, 2, 3, 4),
)


def _eval_arm64_cond(cond: str, nzcv: int) -> bool | None:
    n = (nzcv >> 31) & 1
    z = (nzcv >> 30) & 1
    c = (nzcv >> 29) & 1
    v = (nzcv >> 28) & 1
    if cond == "eq":
        return z == 1
    if cond == "ne":
        return z == 0
    if cond in ("cs", "hs"):
        return c == 1
    if cond in ("cc", "lo"):
        return c == 0
    if cond == "mi":
        return n == 1
    if cond == "pl":
        return n == 0
    if cond == "vs":
        return v == 1
    if cond == "vc":
        return v == 0
    if cond == "hi":
        return c == 1 and z == 0
    if cond == "ls":
        return not (c == 1 and z == 0)
    if cond == "ge":
        return n == v
    if cond == "lt":
        return n != v
    if cond == "gt":
        return z == 0 and n == v
    if cond == "le":
        return not (z == 0 and n == v)
    return None


def _parse_branch_target(op_str: str) -> int | None:
    m = _BRANCH_IMM_RE.search(op_str.strip())
    if not m:
        return None
    try:
        return int(m.group(1), 0)
    except ValueError:
        return None


def _disasm_func_blocks(
    wb: Arm64EmuWorkbench,
    entry_va: int,
    *,
    max_func_bytes: int = 65536,
    max_blocks: int = 512,
    extra_jump_targets: dict[int, set[int]] | None = None,
) -> dict[int, dict[str, Any]]:
    """Build a static basic-block map `{start_va: block_dict}` via BFS from `entry_va`.

    Resolves both direct branches and Clang/LLVM ARM64 jump tables (`adr/adrp` + `ldrb/ldrh/ldrsw` + `add` + `br xR`),
    and optionally merges dynamically discovered indirect-branch targets (`extra_jump_targets`).
    """
    lo_bound = max(0x1000, entry_va - 4096)
    hi_bound = entry_va + max_func_bytes

    leaders: set[int] = {entry_va}
    insns: dict[int, tuple[str, str]] = {}
    q: deque[int] = deque([entry_va])
    seen_pc: set[int] = set()
    indirect_succs: dict[int, list[int]] = {}
    if extra_jump_targets:
        for br_pc, tgts in extra_jump_targets.items():
            valid_tgts = sorted(t for t in tgts if lo_bound <= t < hi_bound and (t & 3) == 0)
            if valid_tgts:
                indirect_succs[br_pc] = valid_tgts
                for t in valid_tgts:
                    leaders.add(t)
                    q.append(t)

    # Track function-wide constant register addresses (`adr`/`adrp+add`) and upper bounds (`cmp wIdx, #N`)
    # so jump tables whose table base was hoisted into the prologue are resolved statically!
    const_reg_vas: dict[str, int] = {}
    cmp_bounds: dict[str, int] = {}
    deferred_brs: list[int] = []
    indirect_methods: dict[int, str] = {}
    live_slide = _infer_live_dump_slide(wb.img) if wb.img is not None else 0

    def _canon_r(tok: str) -> str:
        t = tok.strip().lower()
        return ("x" + t[1:]) if (t.startswith("w") and t[1:].isdigit()) else t

    def _is_valid_code_target(t_va: int, br_pc: int) -> bool:
        if t_va == br_pc or not (lo_bound <= t_va < hi_bound) or (t_va & 3):
            return False
        try:
            r4 = bytes(wb.uc.mem_read(t_va, 4))
        except Exception:
            r4 = wb.img.read_va(t_va - wb.image_slide, 4) if wb.img is not None else None
        if not r4 or len(r4) < 4:
            return False
        dis_t = list(wb.md.disasm(r4, t_va))
        return bool(dis_t and dis_t[0].mnemonic.lower() not in {"udf", "brk", "hlt"})

    # Lazily allocated scratch Unicorn instance for fast, fault-isolated dispatch-tail micro-evaluation
    # (never mutates `wb.uc`, maps data/jump-table pages on demand from `wb.uc`/`wb.img`).
    tail_uc_box: dict[str, Any] = {"uc": None, "mapped": set(), "sp0": 0x7F008000}

    def _get_tail_uc() -> Any:
        if tail_uc_box["uc"] is not None:
            return tail_uc_box["uc"]
        if Uc is None:
            return None
        t_uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        s_base = 0x7F000000
        t_uc.mem_map(s_base, 0x10000)
        mapped: set[int] = {s_base + i * 0x1000 for i in range(16)}

        def _map_page(va_any: int) -> bool:
            pg = va_any & ~0xFFF
            if pg in mapped:
                return True
            if len(mapped) >= 512:
                return False
            try:
                t_uc.mem_map(pg, 0x1000)
                blob: bytes | None = None
                try:
                    blob = bytes(wb.uc.mem_read(pg, 0x1000))
                except Exception:
                    if wb.img is not None:
                        blob = wb.img.read_va(pg - wb.image_slide, 0x1000)
                if blob:
                    t_uc.mem_write(pg, blob)
                mapped.add(pg)
                return True
            except Exception:
                return False

        def _on_tail_unmap(_u: Any, _acc: int, addr: int, _sz: int, _val: int, _ud: Any) -> bool:
            return _map_page(addr)

        t_uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, _on_tail_unmap)
        for pg in range(lo_bound & ~0xFFF, (hi_bound + 0xFFF) & ~0xFFF, 0x1000):
            _map_page(pg)
        tail_uc_box["uc"] = t_uc
        tail_uc_box["mapped"] = mapped
        return t_uc

    def _normalize_candidate_target(val: int, br_pc: int) -> int | None:
        clean = val & 0x0000FFFFFFFFFFFF
        if _is_valid_code_target(clean, br_pc):
            return clean
        if live_slide > 0 and clean > live_slide and _is_valid_code_target(clean - live_slide, br_pc):
            return clean - live_slide
        return None

    def _collect_block_tail(br_pc: int, max_insns: int = 28) -> list[tuple[int, str, str]]:
        win: list[tuple[int, str, str]] = []
        p_c = br_pc
        while p_c in insns and len(win) < max_insns:
            m_c, o_c = insns[p_c]
            if p_c != br_pc and (
                m_c in {"bl", "blr", "blraa", "blrab", "b", "br", "braa", "brab", "braaz", "brabz", "ret", "retaa", "retab", "svc", "udf", "brk"}
                or m_c.startswith("b.")
                or m_c in {"cbz", "cbnz", "tbz", "tbnz"}
            ):
                break
            win.append((p_c, m_c, o_c))
            p_c -= 4
        win.reverse()
        return win

    def _try_resolve_jt_at(br_pc: int) -> tuple[list[int], str]:
        """Resolve ARM64 jump-table or MBA-computed `br`/`braa` dispatch tail feeding `br_pc`."""
        win = _collect_block_tail(br_pc, max_insns=28)
        if not win:
            return [], ""
        br_ops = [x.strip() for x in win[-1][2].split(",")]
        tgt_reg = _canon_r(br_ops[0]) if br_ops else ""
        if not tgt_reg or not (tgt_reg.startswith("x") and tgt_reg[1:].isdigit()):
            return [], ""
        tgt_reg_idx = int(tgt_reg[1:])

        # 1. Fast static PC-relative jump table decoder (`adr` + `ldrb/ldrh/ldrsw/ldr [xTab, xIdx]` + `add`)
        base_va: int | None = None
        tab_reg: str | None = None
        idx_reg: str | None = None
        elem_sz = 0
        signed = False
        shift = 0
        for _pc_w, m_w, o_w in win[:-1]:
            parts = [x.strip().lower() for x in o_w.split(",")]
            if m_w == "adr" and len(parts) >= 2 and _canon_r(parts[0]) == tgt_reg and parts[1].startswith("#"):
                try:
                    base_va = int(parts[1][1:], 0)
                except ValueError:
                    pass
            elif m_w in {"ldrb", "ldrsb", "ldrh", "ldrsh", "ldrsw", "ldr"} and len(parts) >= 2:
                mm = re.search(r"\[([xw]\d+),\s*([xw]\d+)", o_w.lower())
                if mm:
                    tab_reg = _canon_r(mm.group(1))
                    idx_reg = _canon_r(mm.group(2))
                    if m_w in {"ldrb", "ldrsb"}:
                        elem_sz = 1
                    elif m_w in {"ldrh", "ldrsh"}:
                        elem_sz = 2
                    elif m_w == "ldr" and parts[0].startswith("x"):
                        elem_sz = 8
                    else:
                        elem_sz = 4
                    signed = m_w in {"ldrsb", "ldrsh", "ldrsw"}
            elif m_w == "add" and len(parts) >= 3 and _canon_r(parts[0]) == tgt_reg and _canon_r(parts[1]) == tgt_reg:
                if len(parts) >= 4:
                    sh_m = re.search(r"#(\d+|0x[0-9a-f]+)", parts[3])
                    if sh_m:
                        shift = int(sh_m.group(1), 0)

        if base_va is not None and tab_reg is not None and idx_reg is not None and elem_sz in (1, 2, 4):
            tab_va = const_reg_vas.get(tab_reg)
            if tab_va is not None:
                bound = cmp_bounds.get(idx_reg)
                n_entries = (bound + 1) if (bound is not None and 1 <= bound <= 128) else 64
                out_tgts: list[int] = []
                for idx_i in range(n_entries):
                    try:
                        raw_e = bytes(wb.uc.mem_read(tab_va + idx_i * elem_sz, elem_sz))
                    except Exception:
                        break
                    val_e = int.from_bytes(raw_e, "little", signed=signed)
                    t_va = (base_va + (val_e << shift)) & 0xFFFFFFFFFFFFFFFF
                    if _is_valid_code_target(t_va, br_pc):
                        if t_va not in out_tgts:
                            out_tgts.append(t_va)
                    elif bound is None:
                        break
                if out_tgts:
                    return out_tgts, "static_jump_table"

        # 2. Fault-isolated Unicorn tail micro-evaluation:
        #    Handles Taobao SecurityGuard MBA computed `br` (`adr + ldrsw #lit + eor/mvn/sub + [sp/x29] key + br`),
        #    Xiaohongshu/Hikari encrypted jump tables (`csel` + `ldr [xTab, wIdx, uxtw #3] + mov/movk + add + br`),
        #    and general indexed jump-table sweeps!
        t_uc = _get_tail_uc()
        if t_uc is None:
            return [], ""
        sp0 = tail_uc_box["sp0"]

        csel_cond: str | None = None
        for _pc_w, m_w, o_w in win[:-1]:
            if m_w in {"csel", "csinc", "csinv", "csneg"}:
                c_tok = o_w.split(",")[-1].strip().lower()
                if c_tok in _ARM64_COND_NZCV:
                    csel_cond = c_tok

        cand_starts: list[int] = []
        for idx_w in range(len(win) - 2, -1, -1):
            mw = win[idx_w][1]
            if mw in {"csel", "csinc", "csinv", "csneg"}:
                cand_starts.append(win[max(0, idx_w - 4)][0])
                break
        for idx_w in range(len(win) - 2, -1, -1):
            if win[idx_w][1] == "adr" and br_pc - win[idx_w][0] <= 64:
                cand_starts.append(win[max(0, idx_w - 5)][0])
                cand_starts.append(win[max(0, idx_w - 3)][0])
                break
        cand_starts.append(win[0][0])

        nzcv_runs = list(_ARM64_COND_NZCV[csel_cond]) if csel_cond else [0]
        reg_seed_map: dict[int, int] = {}
        for rname, rva in const_reg_vas.items():
            if rname.startswith("x") and rname[1:].isdigit():
                ri = int(rname[1:])
                if 0 <= ri < 31:
                    reg_seed_map[ri] = rva

        def _exec_tail(st_pc: int, nzcv_val: int, extra_regs: dict[int, int] | None = None) -> int | None:
            for r_i in range(31):
                val_r = reg_seed_map.get(r_i, 0)
                if extra_regs and r_i in extra_regs:
                    val_r = extra_regs[r_i]
                t_uc.reg_write(getattr(A, f"UC_ARM64_REG_X{r_i}"), val_r)
            t_uc.reg_write(A.UC_ARM64_REG_SP, sp0)
            t_uc.reg_write(A.UC_ARM64_REG_X29, sp0 + 0x200)
            t_uc.reg_write(A.UC_ARM64_REG_NZCV, nzcv_val)
            t_uc.mem_write(sp0 - 0x400, b"\x00" * 0x800)
            try:
                t_uc.emu_start(st_pc, br_pc, count=64)
            except Exception:
                pass
            raw_tgt = int(t_uc.reg_read(getattr(A, f"UC_ARM64_REG_X{tgt_reg_idx}")))
            return _normalize_candidate_target(raw_tgt, br_pc)

        resolved: list[int] = []
        for st_pc in dict.fromkeys(cand_starts):
            for nz in nzcv_runs:
                tgt_va = _exec_tail(st_pc, nz)
                if tgt_va is not None and tgt_va not in resolved:
                    resolved.append(tgt_va)
            if resolved:
                return resolved, ("tail_csel_fork" if csel_cond and len(resolved) >= 2 else "tail_micro_eval")

        # 3. Variable-index register-indexed jump-table sweep (e.g. switch/CFF `ldr [xTab, wIdx, uxtw #3]; add/xor; br`)
        if tab_reg is not None and idx_reg is not None and tab_reg in const_reg_vas and idx_reg.startswith("x") and idx_reg[1:].isdigit():
            idx_reg_num = int(idx_reg[1:])
            ldr_start = win[0][0]
            for pc_w, m_w, o_w in win[:-1]:
                if m_w in {"ldrb", "ldrsb", "ldrh", "ldrsh", "ldrsw", "ldr"} and "[" in o_w:
                    ldr_start = pc_w
                    break
            bound = cmp_bounds.get(idx_reg)
            n_sweep = (bound + 1) if (bound is not None and 1 <= bound <= 128) else 64
            swept: list[int] = []
            misses = 0
            for idx_i in range(n_sweep):
                tgt_va = _exec_tail(ldr_start, 0, extra_regs={idx_reg_num: idx_i})
                if tgt_va is not None:
                    misses = 0
                    if tgt_va not in swept:
                        swept.append(tgt_va)
                else:
                    misses += 1
                    if bound is None and misses >= 4:
                        break
            if swept:
                return swept, "indexed_table_sweep"

        return [], ""

    while q and len(insns) < max_func_bytes // 4:
        pc = q.popleft()
        if pc in seen_pc or pc < lo_bound or pc >= hi_bound or (pc & 3):
            continue
        cur = pc
        while cur not in seen_pc and lo_bound <= cur < hi_bound:
            seen_pc.add(cur)
            try:
                raw = bytes(wb.uc.mem_read(cur, 4))
            except Exception:
                break
            dis = list(wb.md.disasm(raw, cur))
            if not dis:
                break
            ins = dis[0]
            mnem = ins.mnemonic.lower()
            ops = ins.op_str.strip()
            insns[cur] = (mnem, ops)

            # Record adr/adrp+add constant addresses and cmp bounds for static jump-table decoding
            op_parts = [x.strip().lower() for x in ops.split(",")]
            if mnem in {"adr", "adrp"} and len(op_parts) >= 2 and op_parts[1].startswith("#"):
                try:
                    const_reg_vas[_canon_r(op_parts[0])] = int(op_parts[1][1:], 0)
                except ValueError:
                    pass
            elif mnem == "add" and len(op_parts) == 3 and op_parts[2].startswith("#"):
                r_src = _canon_r(op_parts[1])
                if r_src in const_reg_vas:
                    try:
                        const_reg_vas[_canon_r(op_parts[0])] = const_reg_vas[r_src] + int(op_parts[2][1:], 0)
                    except ValueError:
                        pass
            elif mnem == "cmp" and len(op_parts) >= 2 and op_parts[1].startswith("#"):
                try:
                    cmp_bounds[_canon_r(op_parts[0])] = int(op_parts[1][1:], 0)
                except ValueError:
                    pass

            if mnem in {"ret", "retaa", "retab", "brk", "udf", "hlt"}:
                break
            if mnem == "b":
                tgt = _parse_branch_target(ops)
                if tgt is not None and lo_bound <= tgt < hi_bound:
                    leaders.add(tgt)
                    q.append(tgt)
                break
            if mnem.startswith("b.") or mnem in {"cbz", "cbnz", "tbz", "tbnz"}:
                tgt = _parse_branch_target(ops)
                ft = cur + 4
                leaders.add(ft)
                q.append(ft)
                if tgt is not None and lo_bound <= tgt < hi_bound:
                    leaders.add(tgt)
                    q.append(tgt)
                break
            if mnem in {"br", "braa", "brab", "braaz", "brabz"}:
                deferred_brs.append(cur)
                break
            cur += 4

        # Resolve any newly reached indirect `br` jump tables / MBA dispatch tails right away and continue BFS!
        while deferred_brs:
            br_pc = deferred_brs.pop()
            if br_pc not in indirect_succs:
                jt_tgts, jt_method = _try_resolve_jt_at(br_pc)
                if jt_tgts:
                    indirect_succs[br_pc] = jt_tgts
                    indirect_methods[br_pc] = jt_method
                    for t_va in jt_tgts:
                        leaders.add(t_va)
                        if t_va not in seen_pc:
                            q.append(t_va)

    blocks: dict[int, dict[str, Any]] = {}
    sorted_leaders = sorted(v for v in leaders if v in insns)[:max_blocks]
    leader_set = set(sorted_leaders)

    for start in sorted_leaders:
        cur = start
        blk_insns: list[tuple[int, str, str]] = []
        succs: list[int] = []
        is_ret = False
        while cur in insns:
            if cur != start and cur in leader_set:
                succs.append(cur)
                break
            mnem, ops = insns[cur]
            blk_insns.append((cur, mnem, ops))
            if mnem in {"ret", "retaa", "retab"}:
                is_ret = True
                break
            if mnem == "b":
                tgt = _parse_branch_target(ops)
                if tgt is not None and tgt in leader_set:
                    succs.append(tgt)
                break
            if mnem.startswith("b.") or mnem in {"cbz", "cbnz", "tbz", "tbnz"}:
                tgt = _parse_branch_target(ops)
                ft = cur + 4
                if tgt is not None and tgt in leader_set:
                    succs.append(tgt)
                if ft in leader_set:
                    succs.append(ft)
                break
            if mnem in {"br", "braa", "brab", "braaz", "brabz"}:
                for t_va in indirect_succs.get(cur, ()):
                    if t_va in leader_set and t_va not in succs:
                        succs.append(t_va)
                break
            if mnem in {"brk", "udf", "hlt"}:
                break
            cur += 4
        if blk_insns:
            end_pc = blk_insns[-1][0]
            blk_entry: dict[str, Any] = {
                "start": start,
                "end": end_pc,
                "insns": blk_insns,
                "succs": succs,
                "preds": [],
                "isRet": is_ret,
            }
            if end_pc in indirect_succs:
                blk_entry["indirectTargets"] = list(indirect_succs[end_pc])
                blk_entry["indirectMethod"] = indirect_methods.get(end_pc, "dynamic_trace")
            blocks[start] = blk_entry

    for start, blk in blocks.items():
        for s in blk["succs"]:
            if s in blocks:
                blocks[s]["preds"].append(start)
    return blocks


def _is_spine_block(blk: dict[str, Any], *, disp_va: int | None = None) -> bool:
    """Return True if a basic block looks like a pure CFF switch-tree dispatcher node.

    Real CFF blocks ending in an unconditional back-edge to `disp_va` are explicitly excluded;
    a switch-spine node either branches conditionally (`len(succs) >= 2`) or dispatches indirectly (`br`).
    """
    ins = blk["insns"]
    if not ins or blk["isRet"] or len(ins) > 12:
        return False
    if disp_va is not None and blk["succs"] == [disp_va]:
        return False
    has_cond_or_indirect = False
    for _pc, mnem, _ops in ins:
        if mnem in {"bl", "blr", "blraa", "blrab", "svc"}:
            return False
        if mnem.startswith(("str", "stp", "stur", "st1", "st2")):
            return False
        if mnem.startswith("b.") or mnem in {"cbz", "cbnz", "tbz", "tbnz", "br", "braa", "brab"}:
            has_cond_or_indirect = True
            continue
        if mnem not in _SPINE_SAFE_MNEMS:
            return False
    return has_cond_or_indirect and (len(blk["succs"]) >= 2 or any(m in {"br", "braa", "brab"} for _, m, _ in ins))


def _expand_spine(blocks: dict[int, dict[str, Any]], entry_va: int, disp_va: int) -> set[int]:
    """Expand switch spine from `disp_va` across pure comparison-tree blocks (allowing pre-header entry jumps)."""
    spine: set[int] = {disp_va}
    q: deque[int] = deque(blocks[disp_va]["succs"])
    while q:
        cand = q.popleft()
        if cand in spine or cand == entry_va or cand not in blocks:
            continue
        blk = blocks[cand]
        if not _is_spine_block(blk, disp_va=disp_va):
            continue
        # Clang often jumps from a single-successor pre-header straight into the 2nd comparison block
        preds = blk["preds"]
        if any(p in spine for p in preds) and all(
            (p in spine)
            or (p == entry_va)
            or (p < disp_va and len(blocks[p]["succs"]) == 1)
            for p in preds
        ):
            spine.add(cand)
            for s in blk["succs"]:
                if s not in spine:
                    q.append(s)
    return spine


def _is_opaque_parity_fork(blk_info: dict[str, Any], fork_pc: int, mnem: str, ops: str) -> bool | None:
    """Detect provably invariant OLLVM BCF parity opaque predicates before force-branching.

    Tracks per-register parity provenance `(root_symbol_or_slot, bit0_flipped)` so ALL compiler lowerings
    of `v*(v+1) & 1 == 0` are proven statically:
      - Clang 17: `madd r, v, v, v`
      - Clang 19: `mvn r2, v; mul r, v, r2`
      - GCC / OLLVM: `add/sub/eor r2, v, #odd; mul/and r, v, r2`
    Returns True if the branch/csel condition is provably ALWAYS TRUE, False if ALWAYS FALSE, or None.
    """
    parity_cls: dict[str, tuple[str, bool]] = {}
    even_regs: set[str] = set()

    def _cr(tok: str) -> str:
        t = tok.strip().lower()
        return ("x" + t[1:]) if (t.startswith("w") and t[1:].isdigit()) else t

    def _get_pc(r: str) -> tuple[str, bool]:
        return parity_cls.get(r, (r, False))

    last_tst_even: bool = False
    for pc_i, m_i, o_i in blk_info["insns"]:
        if pc_i >= fork_pc:
            break
        parts = [x.strip().lower() for x in o_i.split(",")]
        if m_i in {"ldr", "ldur"} and len(parts) >= 2:
            dst = _cr(parts[0])
            slot = ",".join(parts[1:]).strip()
            parity_cls[dst] = (f"mem:{slot}", False)
            even_regs.discard(dst)
        elif m_i == "mov" and len(parts) == 2 and not parts[1].startswith("#"):
            dst, src = _cr(parts[0]), _cr(parts[1])
            parity_cls[dst] = _get_pc(src)
            if src in even_regs:
                even_regs.add(dst)
            else:
                even_regs.discard(dst)
        elif m_i == "mvn" and len(parts) == 2:
            dst, src = _cr(parts[0]), _cr(parts[1])
            root_s, fl_s = _get_pc(src)
            parity_cls[dst] = (root_s, not fl_s)
            even_regs.discard(dst)
        elif m_i in {"add", "adds", "sub", "subs", "eor"} and len(parts) == 3 and parts[2].startswith("#"):
            dst, src = _cr(parts[0]), _cr(parts[1])
            try:
                imm_v = int(parts[2][1:], 0)
                root_s, fl_s = _get_pc(src)
                parity_cls[dst] = (root_s, fl_s ^ bool(imm_v & 1))
                if src in even_regs and (imm_v & 1) == 0:
                    even_regs.add(dst)
                else:
                    even_regs.discard(dst)
            except ValueError:
                parity_cls.pop(dst, None)
                even_regs.discard(dst)
        elif m_i in {"mul", "and", "ands"} and len(parts) >= 3 and not parts[2].startswith("#"):
            dst, r1, r2 = _cr(parts[0]), _cr(parts[1]), _cr(parts[2])
            root1, fl1 = _get_pc(r1)
            root2, fl2 = _get_pc(r2)
            if (r1 in even_regs) or (r2 in even_regs) or (root1 == root2 and fl1 != fl2):
                even_regs.add(dst)
            else:
                even_regs.discard(dst)
            parity_cls.pop(dst, None)
        elif m_i == "madd" and len(parts) >= 4:
            dst, r1, r2, r3 = _cr(parts[0]), _cr(parts[1]), _cr(parts[2]), _cr(parts[3])
            p1, p2, p3 = _get_pc(r1), _get_pc(r2), _get_pc(r3)
            # v*v + v (same root, same parity) or (even + even)
            if (p1 == p2 == p3) or ((p1[0] == p2[0] and p1[1] != p2[1]) and r3 in even_regs):
                even_regs.add(dst)
            else:
                even_regs.discard(dst)
            parity_cls.pop(dst, None)
        elif m_i in {"tst", "ands"} and len(parts) >= 2:
            r0 = _cr(parts[0])
            last_tst_even = (r0 in even_regs) and (parts[-1] in {"#1", "#0x1"})
        elif m_i in {"cmp", "cmn", "subs", "adds"}:
            last_tst_even = False
        elif parts:
            dst = _cr(parts[0])
            parity_cls.pop(dst, None)
            even_regs.discard(dst)

    if mnem in {"csel", "csinc", "csinv", "csneg"} and last_tst_even:
        cond = ops.split(",")[-1].strip().lower()
        if cond == "eq":
            return True
        if cond == "ne":
            return False
    elif mnem in {"b.eq", "b.ne"} and last_tst_even:
        return mnem == "b.eq"
    elif mnem in {"tbz", "tbnz"}:
        parts = [x.strip().lower() for x in ops.split(",")]
        if len(parts) >= 3 and _cr(parts[0]) in even_regs and parts[1] in {"#0", "#0x0"}:
            return mnem == "tbz"
    return None


def _detect_x30_ret_dispatcher_in_insns(blk_insns: list[tuple[int, str, str]]) -> dict[str, Any] | None:
    """Detect Meituan-style `x30`-return-table OLLVM dispatcher inside a block ending in `ret`:
    e.g. `ldr wN, [x30, wM, uxtw #2]; add x30, x30, wN, uxtw; ...; ret`.
    """
    if not blk_insns:
        return None
    last_pc, last_m, _last_o = blk_insns[-1]
    if last_m not in {"ret", "retaa", "retab"}:
        return None
    tail = blk_insns[-10:-1]
    table_insn: str | None = None
    add_insn: str | None = None
    for pc_i, m_i, o_i in tail:
        ol = o_i.lower()
        if m_i.startswith(("ldr", "ldur")) and ("[x30," in ol or "[lr," in ol or "[x30]" in ol or "[lr]" in ol):
            table_insn = f"{pc_i:#x}: {m_i} {o_i}".strip()
        if m_i in {"add", "adds", "sub", "subs"} and (
            ol.startswith(("x30, x30,", "lr, lr,", "x30, lr,", "lr, x30,"))
            or (table_insn is not None and ol.startswith(("x30,", "lr,")))
        ):
            add_insn = f"{pc_i:#x}: {m_i} {o_i}".strip()
    if add_insn is not None and (table_insn is not None or "x30" in add_insn):
        return {
            "retVa": last_pc,
            "tableInsn": table_insn,
            "addInsn": add_insn,
            "disasm": [f"{p:#x}: {m} {o}".strip() for p, m, o in blk_insns[-8:]],
        }
    return None


def _detect_cff_candidates(
    blocks: dict[int, dict[str, Any]],
    entry_va: int,
    override_dispatcher_va: int | None = None,
) -> list[tuple[int, set[int], int]]:
    """Return ranked `(disp_va, spine_set, score)` candidates for CFF dispatchers in the function."""
    if override_dispatcher_va is not None and override_dispatcher_va in blocks:
        return [(override_dispatcher_va, _expand_spine(blocks, entry_va, override_dispatcher_va), 9999)]

    cands: list[tuple[int, set[int], int]] = []
    for va, blk in blocks.items():
        if va == entry_va:
            continue
        n_preds = len(blk["preds"])
        n_back = sum(1 for p in blk["preds"] if p >= va)
        if n_preds < 2 or n_back < 1:
            continue
        if not _is_spine_block(blk):
            continue
        spine = _expand_spine(blocks, entry_va, va)
        # Guard against simple counted/copy/init loops (e.g. arg-copy loop with `subs; add; b.eq; ldr; bl memcpy; b header`):
        # A genuine CFF switch-hub either has an indirect `br` jump table, >= 2 distinct back-edges returning
        # to the hub, OR >= 3 non-spine outgoing target blocks dispatched from the switch spine.
        has_indirect_in_spine = any(
            m in {"br", "braa", "brab", "braaz", "brabz"}
            for sp in spine
            for _, m, _ in blocks[sp]["insns"]
        )
        back_preds = [p for p in blk["preds"] if p >= va and p not in spine]
        spine_exits = {s for sp in spine for s in blocks[sp]["succs"] if s not in spine}
        if not has_indirect_in_spine:
            # Simple 1-backedge loop with <= 2 exits (loop body + loop exit): NOT a CFF switch-hub!
            if len(back_preds) <= 1 and len(spine_exits) <= 2:
                continue
            # Tiny copy/init loop whose back-edge bodies are <= 8 insns with `bl` calls and <= 2 exits
            if len(spine_exits) <= 2 and back_preds and all(
                len(blocks[bp]["insns"]) <= 8
                and any(m in {"bl", "blr", "blraa", "blrab"} for _, m, _ in blocks[bp]["insns"])
                for bp in back_preds
                if bp in blocks
            ):
                continue
        score = n_preds * 4 + n_back * 6 + len(spine) * 3
        cands.append((va, spine, score))
    cands.sort(key=lambda item: (-item[2], item[0]))
    return cands


def _write_deflatten_ida_script(out_dir: Path, report: dict[str, Any]) -> str:
    ida_path = out_dir / "apply_deflatten_ida.py"
    edges_json = json.dumps(report.get("cfgEdges", []), ensure_ascii=False)
    spine_json = json.dumps(report.get("backboneFileVas", []), ensure_ascii=False)
    disp_fva = report.get("dispatcherFileVa") or "0x0"
    src = f'''# Auto-generated by decrypthub-vmp-core CFF Deflattener. Run in IDA Pro: File -> Script file...
import json
import ida_xref, idaapi, idc

BASE = idaapi.get_imagebase()
EDGES = json.loads({edges_json!r})
SPINE = json.loads({spine_json!r})
DISP = {disp_fva!r}

def _to_ea(h):
    off = int(h, 16)
    return BASE + off if (off < 0x40000000 and BASE > 0 and off < BASE) else off

for sp_h in SPINE:
    ea = _to_ea(sp_h)
    idc.set_cmt(ea, f"[DecryptHub CFF] Backbone/switch block (dispatcher={{DISP}})", 1)

by_from = {{}}
for ed in EDGES:
    by_from.setdefault(ed["fromFileVa"], []).append(ed)

added = 0
for f_h, elist in by_from.items():
    f_ea = _to_ea(f_h)
    summary = ", ".join(f"{{e['condition']}} -> {{e['toFileVa']}}" for e in elist)
    idc.set_cmt(f_ea, f"[DecryptHub Deflattened CFG] {{summary}}", 1)
    for ed in elist:
        t_ea = _to_ea(ed["toFileVa"])
        ida_xref.add_cref(f_ea, t_ea, ida_xref.fl_JN | ida_xref.XREF_USER)
        added += 1
print(f"[DecryptHub CFF] Annotated {{len(SPINE)}} backbone blocks and {{added}} deflattened CFG edges.")
'''
    ida_path.write_text(src, encoding="utf-8")
    return str(ida_path)


def deflatten_cff_function(
    workbench_or_binary: Arm64EmuWorkbench | str | Path,
    target: str | int,
    *,
    dispatcher_pc: int | str | None = None,
    args: list[int] | tuple[int, ...] | None = None,
    max_func_bytes: int = 65536,
    max_blocks: int = 512,
    max_explored_states: int = 128,
    max_steps_per_hop: int = 30000,
    image_base: int = _IMG_BASE,
    out_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Recover a clean real-block CFG from an ARM64 OLLVM Control-Flow Flattened function."""
    wb = (
        workbench_or_binary
        if isinstance(workbench_or_binary, Arm64EmuWorkbench)
        else Arm64EmuWorkbench(workbench_or_binary, image_base=image_base)
    )
    entry_va = wb.resolve_symbol(target)
    slide = wb.image_slide

    def _to_fva(va: int) -> int:
        return va - slide if (slide and va >= slide) else va

    override_disp: int | None = None
    if dispatcher_pc is not None:
        raw_d = int(dispatcher_pc, 0) if isinstance(dispatcher_pc, str) else int(dispatcher_pc)
        override_disp = (raw_d + slide) if (slide and raw_d < _IMG_BASE) else raw_d

    blocks = _disasm_func_blocks(wb, entry_va, max_func_bytes=max_func_bytes, max_blocks=max_blocks)
    if not blocks:
        raise ValueError(f"Could not disassemble ARM64 blocks at {hex(entry_va)}")

    cands = _detect_cff_candidates(blocks, entry_va, override_dispatcher_va=override_disp)
    # Dynamic fallback ONLY for unresolved indirect `br` blocks where neither static jump-table
    # decoding nor fault-isolated tail micro-evaluation could recover `br xR` targets.
    unresolved_br_pcs = {
        blk["insns"][-1][0]
        for blk in blocks.values()
        if blk["insns"]
        and blk["insns"][-1][1] in {"br", "braa", "brab", "braaz", "brabz"}
        and not blk.get("indirectTargets")
    }
    if not cands and unresolved_br_pcs:
        lo_dyn = max(0x1000, entry_va - 4096)
        hi_dyn = entry_va + max_func_bytes
        br_pcs = unresolved_br_pcs
        dyn_targets: dict[int, set[int]] = {}
        snap_dyn = wb.capture_clean_state()
        sp_dyn = _STACK_BASE + _STACK_SIZE - 0x4000
        for s_vals in _DIVERSE_SCALAR_SEEDS[:6]:
            wb.restore_clean_state(snap_dyn)
            wb.uc.reg_write(A.UC_ARM64_REG_SP, sp_dyn)
            wb.uc.reg_write(A.UC_ARM64_REG_X29, sp_dyn)
            wb.uc.reg_write(A.UC_ARM64_REG_LR, _SENTINEL)
            for ri in range(4):
                wb.uc.reg_write(getattr(A, f"UC_ARM64_REG_X{ri}"), s_vals[ri])
            pending_br: list[int | None] = [None]

            def _on_dyn_br(_uc: Any, pc: int, _sz: int, _u: Any) -> None:
                if pending_br[0] is not None:
                    if lo_dyn <= pc < hi_dyn and (pc & 3) == 0:
                        dyn_targets.setdefault(pending_br[0], set()).add(pc)
                    pending_br[0] = None
                if pc in br_pcs:
                    pending_br[0] = pc

            h_db = wb.uc.hook_add(UC_HOOK_CODE, _on_dyn_br)
            try:
                wb.uc.emu_start(entry_va, _SENTINEL, count=8000)
            except Exception:
                pass
            finally:
                wb.uc.hook_del(h_db)
        wb.restore_clean_state(snap_dyn)
        if dyn_targets:
            blocks = _disasm_func_blocks(
                wb,
                entry_va,
                max_func_bytes=max_func_bytes,
                max_blocks=max_blocks,
                extra_jump_targets=dyn_targets,
            )
            cands = _detect_cff_candidates(blocks, entry_va, override_dispatcher_va=override_disp)

    def _build_indirect_jump_table_report() -> dict[str, Any]:
        # BFS reachable blocks from entry_va using direct + resolved indirect edges
        reach_order: list[int] = []
        reach_seen: set[int] = set()
        rq: deque[int] = deque([entry_va])
        while rq:
            bva = rq.popleft()
            if bva in reach_seen or bva not in blocks:
                continue
            reach_seen.add(bva)
            reach_order.append(bva)
            for sv in blocks[bva]["succs"]:
                if sv not in reach_seen and sv in blocks:
                    rq.append(sv)

        cfg_edges_ind: list[dict[str, Any]] = []
        indirect_dispatchers_out: list[dict[str, Any]] = []
        call_counts: dict[int, list[int]] = {}
        total_calls = 0
        total_br_blks = 0
        real_blocks_ind: list[dict[str, Any]] = []
        lin_disasm_ind: list[str] = []

        for bva in reach_order:
            blk = blocks[bva]
            b_insns = blk["insns"]
            last_pc, last_m, last_o = b_insns[-1]
            is_br = last_m in {"br", "braa", "brab", "braaz", "brabz"}
            if is_br:
                total_br_blks += 1
            if blk.get("indirectTargets"):
                indirect_dispatchers_out.append({
                    "brVa": hex(last_pc),
                    "brFileVa": hex(_to_fva(last_pc)),
                    "blockStartFileVa": hex(_to_fva(bva)),
                    "method": blk.get("indirectMethod", "tail_micro_eval"),
                    "targets": [hex(_to_fva(t)) for t in blk["indirectTargets"]],
                })

            blk_calls: list[dict[str, Any]] = []
            for pc_i, m_i, o_i in b_insns:
                if m_i == "bl" or (m_i == "b" and (_parse_branch_target(o_i) not in blocks)):
                    ct = _parse_branch_target(o_i)
                    if ct is not None:
                        ct_fva = _to_fva(ct)
                        csym = _resolve_call_target_symbol(wb.img, ct_fva) if wb.img is not None else None
                        call_counts.setdefault(ct, []).append(pc_i)
                        total_calls += 1
                        blk_calls.append({
                            "callsiteFileVa": hex(_to_fva(pc_i)),
                            "targetFileVa": hex(ct_fva),
                            **({"symbol": csym} if csym else {}),
                        })

            if is_br and blk.get("indirectTargets"):
                ind_tgts = blk["indirectTargets"]
                for t_idx, t_va in enumerate(ind_tgts):
                    cond_str = "indirect" if len(ind_tgts) == 1 else f"indirect[{t_idx}]"
                    cfg_edges_ind.append({
                        "fromVa": hex(bva),
                        "fromFileVa": hex(_to_fva(bva)),
                        "toVa": hex(t_va),
                        "toFileVa": hex(_to_fva(t_va)),
                        "condition": cond_str,
                        "via": blk.get("indirectMethod", "tail_micro_eval"),
                        "branchSiteFileVa": hex(_to_fva(last_pc)),
                    })
            elif last_m.startswith("b.") or last_m in {"cbz", "cbnz", "tbz", "tbnz"}:
                btgt = _parse_branch_target(last_o)
                ft_va = last_pc + 4
                cond_tag = last_m[2:] if last_m.startswith("b.") else last_m
                for sv in blk["succs"]:
                    lbl = f"true:{cond_tag}" if sv == btgt else (f"false:!{cond_tag}" if sv == ft_va else "branch")
                    cfg_edges_ind.append({
                        "fromVa": hex(bva),
                        "fromFileVa": hex(_to_fva(bva)),
                        "toVa": hex(sv),
                        "toFileVa": hex(_to_fva(sv)),
                        "condition": lbl,
                        "branchSiteFileVa": hex(_to_fva(last_pc)),
                    })
            else:
                for sv in blk["succs"]:
                    cfg_edges_ind.append({
                        "fromVa": hex(bva),
                        "fromFileVa": hex(_to_fva(bva)),
                        "toVa": hex(sv),
                        "toFileVa": hex(_to_fva(sv)),
                        "condition": "unconditional",
                    })

            lines = [f"{_to_fva(pc):#x}: {m} {o}".strip() for pc, m, o in b_insns]
            real_blocks_ind.append({
                "va": hex(bva),
                "fileVa": hex(_to_fva(bva)),
                "endFileVa": hex(_to_fva(blk["end"])),
                "insnCount": len(lines),
                "isEntry": bva == entry_va,
                "isReturn": bool(blk["isRet"]),
                **({"calls": blk_calls} if blk_calls else {}),
                **({"resolvedIndirectTargets": [hex(_to_fva(t)) for t in blk["indirectTargets"]]} if blk.get("indirectTargets") else {}),
                "disasm": lines[:32],
            })
            if len(lin_disasm_ind) < 400:
                lin_disasm_ind.append(f"; === Block {_to_fva(bva):#x} ===")
                lin_disasm_ind.extend(lines)

        resolved_calls_out: list[dict[str, Any]] = []
        for ct_va, sites in sorted(call_counts.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            ct_fva = _to_fva(ct_va)
            csym = _resolve_call_target_symbol(wb.img, ct_fva) if wb.img is not None else None
            resolved_calls_out.append({
                "targetVa": hex(ct_va),
                "targetFileVa": hex(ct_fva),
                "symbol": csym,
                "callCount": len(sites),
                "callsites": [hex(_to_fva(s)) for s in sites[:8]],
            })

        ind_report: dict[str, Any] = {
            "target": hex(entry_va),
            "targetFileVa": hex(_to_fva(entry_va)),
            "cffDetected": True,
            "cffStyle": "indirect_jump_table",
            "totalStaticBlocks": len(blocks),
            "realBlockCount": len(real_blocks_ind),
            "indirectBranchCount": total_br_blks,
            "resolvedIndirectBranchCount": len(indirect_dispatchers_out),
            "indirectDispatchers": indirect_dispatchers_out,
            "totalCalls": total_calls,
            "uniqueCallTargets": len(resolved_calls_out),
            "resolvedCalls": resolved_calls_out[:128],
            "backboneBlockCount": len(indirect_dispatchers_out),
            "backboneFileVas": [d["brFileVa"] for d in indirect_dispatchers_out],
            "cfgEdgeCount": len(cfg_edges_ind),
            "cfgEdges": cfg_edges_ind,
            "realBlocks": real_blocks_ind,
            "linearizedDisasm": lin_disasm_ind[:400],
        }
        if out_dir is not None:
            od = Path(out_dir).expanduser().resolve()
            od.mkdir(parents=True, exist_ok=True)
            ida_script = _write_deflatten_ida_script(od, ind_report)
            rep_path = od / "deflatten_report.json"
            rep_path.write_text(json.dumps(ind_report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            ind_report["files"] = {"idaScript": ida_script, "report": str(rep_path)}
        return ind_report

    def _detect_x30_ret_dispatchers_in_func() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        inline_disps: list[dict[str, Any]] = []
        bl_callsites: list[dict[str, Any]] = []
        checked_callees: dict[int, dict[str, Any] | None] = {}
        for bva, blk in blocks.items():
            hit = _detect_x30_ret_dispatcher_in_insns(blk["insns"])
            if hit is not None:
                inline_disps.append({
                    "blockStartVa": hex(bva),
                    "blockStartFileVa": hex(_to_fva(bva)),
                    "retVa": hex(hit["retVa"]),
                    "retFileVa": hex(_to_fva(hit["retVa"])),
                    "tableInsn": hit["tableInsn"],
                    "addInsn": hit["addInsn"],
                    "disasm": hit["disasm"],
                })
            for pc_i, m_i, o_i in blk["insns"]:
                if m_i != "bl":
                    continue
                ct = _parse_branch_target(o_i)
                if ct is None:
                    continue
                if ct not in checked_callees:
                    callee_insns: list[tuple[int, str, str]] = []
                    try:
                        raw_c = bytes(wb.uc.mem_read(ct, 40))
                        for ci in wb.md.disasm(raw_c, ct):
                            cm = ci.mnemonic.lower()
                            callee_insns.append((ci.address, cm, ci.op_str.strip()))
                            if cm in {"ret", "retaa", "retab", "b", "br"}:
                                break
                    except Exception:
                        pass
                    checked_callees[ct] = _detect_x30_ret_dispatcher_in_insns(callee_insns)
                callee_hit = checked_callees[ct]
                if callee_hit is not None:
                    bl_callsites.append({
                        "callsiteVa": hex(pc_i),
                        "callsiteFileVa": hex(_to_fva(pc_i)),
                        "dispatcherVa": hex(ct),
                        "dispatcherFileVa": hex(_to_fva(ct)),
                        "tableInsn": callee_hit["tableInsn"],
                        "addInsn": callee_hit["addInsn"],
                    })
        return inline_disps, bl_callsites

    def _build_x30_ret_table_report(
        x30_disps: list[dict[str, Any]],
        x30_callsites: list[dict[str, Any]],
    ) -> dict[str, Any]:
        real_blocks_x30: list[dict[str, Any]] = []
        lin_disasm_x30: list[str] = []
        cfg_edges_x30: list[dict[str, Any]] = []
        for bva in sorted(blocks):
            blk = blocks[bva]
            lines = [f"{_to_fva(pc):#x}: {m} {o}".strip() for pc, m, o in blk["insns"]]
            real_blocks_x30.append({
                "va": hex(bva),
                "fileVa": hex(_to_fva(bva)),
                "endFileVa": hex(_to_fva(blk["end"])),
                "insnCount": len(lines),
                "isEntry": bva == entry_va,
                "isReturn": bool(blk["isRet"]) and not any(d["blockStartVa"] == hex(bva) for d in x30_disps),
                "disasm": lines[:32],
            })
            if len(lin_disasm_x30) < 400:
                lin_disasm_x30.append(f"; === Block {_to_fva(bva):#x} ===")
                lin_disasm_x30.extend(lines)
            for sv in blk["succs"]:
                cfg_edges_x30.append({
                    "fromVa": hex(bva),
                    "fromFileVa": hex(_to_fva(bva)),
                    "toVa": hex(sv),
                    "toFileVa": hex(_to_fva(sv)),
                    "condition": "direct",
                })
        backbone_fvas = [d["retFileVa"] for d in x30_disps] + [c["callsiteFileVa"] for c in x30_callsites]
        x30_rep: dict[str, Any] = {
            "target": hex(entry_va),
            "targetFileVa": hex(_to_fva(entry_va)),
            "cffDetected": True,
            "cffStyle": "x30_ret_table",
            "totalStaticBlocks": len(blocks),
            "realBlockCount": len(real_blocks_x30),
            "x30RetDispatchers": x30_disps,
            **({"x30InlineCallsites": x30_callsites} if x30_callsites else {}),
            "backboneBlockCount": len(backbone_fvas),
            "backboneFileVas": backbone_fvas,
            "cfgEdgeCount": len(cfg_edges_x30),
            "cfgEdges": cfg_edges_x30,
            "realBlocks": real_blocks_x30,
            "linearizedDisasm": lin_disasm_x30[:400],
        }
        if out_dir is not None:
            od = Path(out_dir).expanduser().resolve()
            od.mkdir(parents=True, exist_ok=True)
            ida_script = _write_deflatten_ida_script(od, x30_rep)
            rep_path = od / "deflatten_report.json"
            rep_path.write_text(json.dumps(x30_rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            x30_rep["files"] = {"idaScript": ida_script, "report": str(rep_path)}
        return x30_rep

    indirect_blks = [blk for blk in blocks.values() if blk.get("indirectTargets")]
    x30_disps, x30_callsites = _detect_x30_ret_dispatchers_in_func()
    max_hub_back = max(
        (sum(1 for p in blocks[dv]["preds"] if p >= dv) for dv, _, _ in cands),
        default=0,
    )
    if override_disp is None and len(indirect_blks) >= 2 and max_hub_back < 3:
        return _build_indirect_jump_table_report()
    if override_disp is None and (x30_disps or x30_callsites) and max_hub_back < 3:
        return _build_x30_ret_table_report(x30_disps, x30_callsites)

    if not cands:
        if indirect_blks:
            return _build_indirect_jump_table_report()
        if x30_disps or x30_callsites:
            return _build_x30_ret_table_report(x30_disps, x30_callsites)
        return {
            "target": hex(entry_va),
            "targetFileVa": hex(_to_fva(entry_va)),
            "cffDetected": False,
            "totalStaticBlocks": len(blocks),
            "reason": "No high-indegree CFF dispatcher back-edge hub detected in function",
        }

    pc_to_blk: dict[int, int] = {}
    for b_start, blk in blocks.items():
        for pc_i, _m, _o in blk["insns"]:
            pc_to_blk[pc_i] = b_start

    clean_snap = wb.capture_clean_state()
    stack_window_sz = 0x4000
    sp_init = _STACK_BASE + _STACK_SIZE - 0x4000
    stack_lo = sp_init - 0x3000

    # Auto-promote pointer arguments if caller did not supply explicit args, AND detect which
    # CFF candidate hub is actually entered first from entry_va!
    pointer_arg_slots: set[int] = set()
    base_arg_vals = [int(v) for v in (args or (16, 16, 1798300000, 0x11223344, 16, 16, 16, 16))][:8]
    while len(base_arg_vals) < 8:
        base_arg_vals.append(16)

    cand_spine_owner: dict[int, int] = {}
    for c_disp, c_spine, _sc in cands:
        for sp_va in c_spine:
            cand_spine_owner.setdefault(sp_va, c_disp)

    active_disp_va: int | None = override_disp
    if args is None:
        # Use distinct low-page sentinel addresses spaced by 0x20 so faulting pointer args
        # (even when dereferenced deep inside real CFF blocks, not just the prologue!) map unambiguously to x0..x7.
        probe_arg_vals = [0x10 + ri * 0x20 for ri in range(8)]
        scratch_ptrs: dict[int, int] = {}
        for _retry in range(9):
            wb.restore_clean_state(clean_snap)
            wb.uc.reg_write(A.UC_ARM64_REG_SP, sp_init)
            wb.uc.reg_write(A.UC_ARM64_REG_X29, sp_init)
            wb.uc.reg_write(A.UC_ARM64_REG_LR, _SENTINEL)
            for ri in range(8):
                val = scratch_ptrs[ri] if ri in scratch_ptrs else probe_arg_vals[ri]
                wb.uc.reg_write(getattr(A, f"UC_ARM64_REG_X{ri}"), val)

            fault_addr: list[int] = []
            hit_cand: list[int] = []

            def _on_unmap(_uc: Any, _acc: int, addr: int, _sz: int, _val: int, _u: Any) -> bool:
                fault_addr.append(addr)
                return False

            def _on_probe_c(uc: Any, pc: int, _sz: int, _u: Any) -> None:
                if not hit_cand:
                    b_s = pc_to_blk.get(pc)
                    if b_s in cand_spine_owner:
                        hit_cand.append(cand_spine_owner[b_s])
                if pc == _SENTINEL:
                    uc.emu_stop()

            hu = wb.uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, _on_unmap)
            hc = wb.uc.hook_add(UC_HOOK_CODE, _on_probe_c)
            stub_exc = False
            try:
                wb.uc.emu_start(entry_va, _SENTINEL, count=max(60000, max_steps_per_hop))
            except Exception:
                stub_exc = True
            finally:
                wb.uc.hook_del(hu)
                wb.uc.hook_del(hc)

            if hit_cand and active_disp_va is None:
                active_disp_va = hit_cand[0]
            cand_fault_addrs = list(fault_addr)
            if not cand_fault_addrs and stub_exc:
                # Python libc stubs (memcpy/strlen/snprintf at _STUB_BASE) call uc.mem_read() directly,
                # which raises UcError without firing UC_HOOK_MEM_*_UNMAPPED; inspect live stub arg regs x0..x5!
                for sr in range(6):
                    cand_fault_addrs.append(int(wb.uc.reg_read(getattr(A, f"UC_ARM64_REG_X{sr}"))))
            if cand_fault_addrs:
                matched_ri: int | None = None
                for fa in cand_fault_addrs:
                    for ri in range(8):
                        if ri not in scratch_ptrs and fa == probe_arg_vals[ri]:
                            matched_ri = ri
                            break
                    if matched_ri is not None:
                        break
                if matched_ri is None:
                    for fa in cand_fault_addrs:
                        for ri in range(8):
                            if ri not in scratch_ptrs and probe_arg_vals[ri] <= fa < probe_arg_vals[ri] + 0x20:
                                matched_ri = ri
                                break
                        if matched_ri is not None:
                            break
                if matched_ri is not None:
                    wb.restore_clean_state(clean_snap)
                    pointer_arg_slots.add(matched_ri)
                    # Re-allocate all promoted buffers cleanly in persistent probe map
                    scratch_ptrs = {
                        slot: wb.alloc_bytes(b"probe_input_0123456789abcdef\x00".ljust(4096, b"\x00"))
                        for slot in sorted(pointer_arg_slots)
                    }
                    continue
            break
    elif active_disp_va is None and len(cands) > 1:
        # Caller provided concrete args: detect which candidate CFF hub is entered first!
        wb.restore_clean_state(clean_snap)
        wb.uc.reg_write(A.UC_ARM64_REG_SP, sp_init)
        wb.uc.reg_write(A.UC_ARM64_REG_X29, sp_init)
        wb.uc.reg_write(A.UC_ARM64_REG_LR, _SENTINEL)
        for ri in range(8):
            wb.uc.reg_write(getattr(A, f"UC_ARM64_REG_X{ri}"), base_arg_vals[ri])
        hit_cand_args: list[int] = []

        def _on_probe_args(uc: Any, pc: int, _sz: int, _u: Any) -> None:
            b_s = pc_to_blk.get(pc)
            if b_s in cand_spine_owner:
                hit_cand_args.append(cand_spine_owner[b_s])
                uc.emu_stop()
            elif pc == _SENTINEL:
                uc.emu_stop()

        hca = wb.uc.hook_add(UC_HOOK_CODE, _on_probe_args)
        try:
            wb.uc.emu_start(entry_va, _SENTINEL, count=8000)
        except Exception:
            pass
        finally:
            wb.uc.hook_del(hca)
        if hit_cand_args:
            active_disp_va = hit_cand_args[0]

    if active_disp_va is None:
        active_disp_va = cands[0][0]
    disp_va = active_disp_va
    spine = next((sp for dv, sp, _ in cands if dv == disp_va), _expand_spine(blocks, entry_va, disp_va))
    other_disps = [hex(_to_fva(dv)) for dv, _, _ in cands if dv != disp_va]

    # Materialize clean scratch buffers once and re-capture clean baseline for micro-emulation
    wb.restore_clean_state(clean_snap)
    resolved_ptr_args: dict[int, int] = {}
    for ri in sorted(pointer_arg_slots):
        resolved_ptr_args[ri] = wb.alloc_bytes(b"probe_input_0123456789abcdef\x00".ljust(4096, b"\x00"))
    run_snap = wb.capture_clean_state()

    def _snap_cpu_stack() -> tuple[Any, bytes]:
        return wb.uc.context_save(), bytes(wb.uc.mem_read(stack_lo, stack_window_sz))

    def _restore_cpu_stack(ctx: Any, st_blob: bytes) -> None:
        wb.uc.context_restore(ctx)
        wb.uc.mem_write(stack_lo, st_blob)

    def _step_from_spine(start_pc: int, ctx: Any, st_blob: bytes) -> tuple[int | None, Any, bytes]:
        """Run from a spine entry (`disp_va` or pre-header target inside `spine`) until landing on a real block."""
        _restore_cpu_stack(ctx, st_blob)
        landed: list[int] = []

        def _on_code(uc: Any, pc: int, _sz: int, _u: Any) -> None:
            if pc == _SENTINEL:
                landed.append(_SENTINEL)
                uc.emu_stop()
                return
            blk_s = pc_to_blk.get(pc)
            if blk_s is not None and blk_s not in spine:
                landed.append(blk_s)
                uc.emu_stop()

        h = wb.uc.hook_add(UC_HOOK_CODE, _on_code)
        try:
            wb.uc.emu_start(start_pc, _SENTINEL, count=max_steps_per_hop)
        except Exception:
            pass
        finally:
            wb.uc.hook_del(h)
        if not landed:
            return None, None, b""
        n_ctx, n_st = _snap_cpu_stack()
        return landed[0], n_ctx, n_st

    def _run_real_block_for_transitions(
        blk_va: int,
        ctx: Any,
        st_blob: bytes,
    ) -> list[tuple[str, int | None, int, Any, bytes]]:
        """Execute one real block until it enters `spine` (or returns), forking conditional selects/branches."""
        _restore_cpu_stack(ctx, st_blob)
        blk_info = blocks.get(blk_va)
        if blk_info is None:
            return []

        fork_sites: list[tuple[int, str, str]] = []
        hit_spine: list[int] = []
        hit_ret = [False]

        def _probe_first_path(uc: Any, pc: int, _sz: int, _u: Any) -> None:
            b_now = pc_to_blk.get(pc)
            if b_now in spine:
                hit_spine.append(pc)
                uc.emu_stop()
                return
            if pc == _SENTINEL:
                hit_ret[0] = True
                uc.emu_stop()
                return
            if not fork_sites and b_now == blk_va:
                ins_entry = next(((m, o) for p, m, o in blk_info["insns"] if p == pc), None)
                if ins_entry is not None:
                    mnem, ops = ins_entry
                    if mnem in {"csel", "csinc", "csinv", "csneg"} or mnem.startswith("b.") or mnem in {"cbz", "cbnz", "tbz", "tbnz"}:
                        fork_sites.append((pc, mnem, ops))
                        uc.emu_stop()

        h = wb.uc.hook_add(UC_HOOK_CODE, _probe_first_path)
        try:
            wb.uc.emu_start(blk_va, _SENTINEL, count=max_steps_per_hop)
        except Exception:
            pass
        finally:
            wb.uc.hook_del(h)

        if not fork_sites:
            if hit_spine:
                d_ctx, d_st = _snap_cpu_stack()
                return [("unconditional", None, hit_spine[0], d_ctx, d_st)]
            if hit_ret[0] or blk_info["isRet"]:
                return [("return", None, 0, None, b"")]
            return []

        fork_pc, f_mnem, f_ops = fork_sites[0]
        pre_ctx, pre_st = _snap_cpu_stack()

        def _finish_to_spine(start_pc: int) -> tuple[int | None, bool, Any, bytes]:
            sp_hit: list[int] = []
            r_hit = [False]

            def _on_c(uc: Any, pc: int, _sz: int, _u: Any) -> None:
                if pc_to_blk.get(pc) in spine:
                    sp_hit.append(pc)
                    uc.emu_stop()
                elif pc == _SENTINEL:
                    r_hit[0] = True
                    uc.emu_stop()

            hh = wb.uc.hook_add(UC_HOOK_CODE, _on_c)
            try:
                wb.uc.emu_start(start_pc, _SENTINEL, count=max_steps_per_hop)
            except Exception:
                pass
            finally:
                wb.uc.hook_del(hh)
            c2, s2 = _snap_cpu_stack()
            return (sp_hit[0] if sp_hit else None), r_hit[0], c2, s2

        outcomes: list[tuple[str, int | None, int, Any, bytes]] = []
        opaque_const = _is_opaque_parity_fork(blk_info, fork_pc, f_mnem, f_ops)
        if opaque_const is not None:
            opaque_forks_pruned.add(fork_pc)
        if f_mnem in {"csel", "csinc", "csinv", "csneg"}:
            cond = f_ops.split(",")[-1].strip().lower()
            nzcv_pair = _ARM64_COND_NZCV.get(cond)
            if nzcv_pair is not None:
                choices = (
                    [(f"unconditional (opaque-predicate collapsed)", nzcv_pair[0] if opaque_const else nzcv_pair[1])]
                    if opaque_const is not None
                    else [(f"true:{cond}", nzcv_pair[0]), (f"false:!{cond}", nzcv_pair[1])]
                )
                for label_prefix, nzcv_val in choices:
                    _restore_cpu_stack(pre_ctx, pre_st)
                    wb.uc.reg_write(A.UC_ARM64_REG_NZCV, nzcv_val)
                    sp_pc, r_ok, c_end, s_end = _finish_to_spine(fork_pc)
                    if sp_pc is not None:
                        outcomes.append((label_prefix, fork_pc, sp_pc, c_end, s_end))
                    elif r_ok:
                        outcomes.append((f"{label_prefix}:return", fork_pc, 0, None, b""))
        else:
            tgt_pc = _parse_branch_target(f_ops)
            cond_tag = f_mnem[2:] if f_mnem.startswith("b.") else f_mnem
            branch_starts: list[tuple[str, int]] = []
            if opaque_const is True and tgt_pc is not None:
                branch_starts.append(("unconditional (opaque-predicate collapsed)", tgt_pc))
            elif opaque_const is False:
                branch_starts.append(("unconditional (opaque-predicate collapsed)", fork_pc + 4))
            else:
                if tgt_pc is not None:
                    branch_starts.append((f"true:{cond_tag}", tgt_pc))
                branch_starts.append((f"false:!{cond_tag}", fork_pc + 4))
            for label_prefix, b_start in branch_starts:
                _restore_cpu_stack(pre_ctx, pre_st)
                sp_pc, r_ok, c_end, s_end = _finish_to_spine(b_start)
                if sp_pc is not None:
                    outcomes.append((label_prefix, fork_pc, sp_pc, c_end, s_end))
                elif r_ok:
                    outcomes.append((f"{label_prefix}:return", fork_pc, 0, None, b""))

        return outcomes

    # Step 1: Run diverse concrete scalar seeds through entry_va -> spine to discover ALL
    # Clang LICM-hoisted prologue csel outcomes while naturally pruning invariant opaque predicates!
    scalar_slots = [ri for ri in range(8) if ri not in resolved_ptr_args]
    prologue_csel_outcomes: dict[int, set[bool]] = {}
    entry_csel_pcs = {
        pc: o.split(",")[-1].strip().lower()
        for pc, m, o in blocks[entry_va]["insns"]
        if m in {"csel", "csinc", "csinv", "csneg"}
    }

    worklist: deque[tuple[int, str, int | None, int, Any, bytes]] = deque()
    opaque_forks_pruned: set[int] = set()
    seed_reg_sigs: set[tuple[int, ...]] = set()
    seed_tuples = [tuple(base_arg_vals[:4])] if args is not None else list(_DIVERSE_SCALAR_SEEDS)

    for s_vals in seed_tuples:
        wb.restore_clean_state(run_snap)
        wb.uc.reg_write(A.UC_ARM64_REG_SP, sp_init)
        wb.uc.reg_write(A.UC_ARM64_REG_X29, sp_init)
        wb.uc.reg_write(A.UC_ARM64_REG_LR, _SENTINEL)
        for ri in range(8):
            if ri in resolved_ptr_args:
                wb.uc.reg_write(getattr(A, f"UC_ARM64_REG_X{ri}"), resolved_ptr_args[ri])
            else:
                wb.uc.reg_write(getattr(A, f"UC_ARM64_REG_X{ri}"), base_arg_vals[ri])
        if args is None:
            for s_idx, slot in enumerate(scalar_slots[:len(s_vals)]):
                wb.uc.reg_write(getattr(A, f"UC_ARM64_REG_X{slot}"), s_vals[s_idx])

        hit_sp: list[int] = []

        def _on_prol(uc: Any, pc: int, _sz: int, _u: Any) -> None:
            if pc in entry_csel_pcs:
                ev = _eval_arm64_cond(entry_csel_pcs[pc], int(uc.reg_read(A.UC_ARM64_REG_NZCV)))
                if ev is not None:
                    prologue_csel_outcomes.setdefault(pc, set()).add(ev)
            if pc_to_blk.get(pc) in spine:
                hit_sp.append(pc)
                uc.emu_stop()
            elif pc == _SENTINEL:
                uc.emu_stop()

        hp = wb.uc.hook_add(UC_HOOK_CODE, _on_prol)
        try:
            wb.uc.emu_start(entry_va, _SENTINEL, count=max_steps_per_hop)
        except Exception:
            pass
        finally:
            wb.uc.hook_del(hp)

        if hit_sp:
            p_ctx, p_st = _snap_cpu_stack()
            sig = tuple(int(wb.uc.reg_read(rc)) & 0xFFFFFFFF for rc in _XREGS_ALL[:28])
            if sig not in seed_reg_sigs:
                seed_reg_sigs.add(sig)
                worklist.append((entry_va, "entry", None, hit_sp[0], p_ctx, p_st))

    hoisted_opaque_count = sum(
        1 for vals in prologue_csel_outcomes.values() if len(vals) == 1
    ) if len(seed_tuples) >= 4 else 0

    # Step 2: BFS micro-emulation over discovered real blocks (allow up to 4 distinct incoming
    # register states per real block so hoisted prologue `csel` targets like `mov w27, w16` are all explored!)
    discovered_edges: dict[tuple[int, int, str], int | None] = {}
    explored_per_block: dict[int, int] = {}
    explored_block_sigs: set[tuple[int, tuple[int, ...]]] = set()
    real_block_order: list[int] = [entry_va]
    hops = 0

    while worklist and hops < max_explored_states:
        from_blk, cond_lbl, fork_pc, spine_pc, d_ctx, d_st = worklist.popleft()
        hops += 1
        nxt_blk, r_ctx, r_st = _step_from_spine(spine_pc, d_ctx, d_st)
        if nxt_blk is None or nxt_blk == _SENTINEL:
            continue
        discovered_edges.setdefault((from_blk, nxt_blk, cond_lbl), fork_pc)
        if nxt_blk not in real_block_order:
            real_block_order.append(nxt_blk)
        reg_sig = tuple(int(wb.uc.reg_read(rc)) & 0xFFFFFFFF for rc in _XREGS_ALL[:28])
        if (nxt_blk, reg_sig) in explored_block_sigs or explored_per_block.get(nxt_blk, 0) >= 6:
            continue
        explored_block_sigs.add((nxt_blk, reg_sig))
        explored_per_block[nxt_blk] = explored_per_block.get(nxt_blk, 0) + 1
        transitions = _run_real_block_for_transitions(nxt_blk, r_ctx, r_st)
        for t_cond, t_fork, t_sp_pc, t_ctx, t_st in transitions:
            if t_ctx is not None:
                worklist.append((nxt_blk, t_cond, t_fork, t_sp_pc, t_ctx, t_st))

    wb.restore_clean_state(clean_snap)

    # Collapse opaque-predicate forks where True and False lead to the exact same successor,
    # and clean up duplicate labels when hoisted prologue csel reaches multiple successors from one block.
    by_from_raw: dict[int, list[tuple[int, str, int | None]]] = {}
    for (f_va, t_va, c_lbl), f_pc in discovered_edges.items():
        by_from_raw.setdefault(f_va, []).append((t_va, c_lbl, f_pc))

    final_edges: list[dict[str, Any]] = []
    collapsed_opaque = hoisted_opaque_count + len(opaque_forks_pruned)
    for f_va, elist in sorted(by_from_raw.items()):
        targets = {t_va for t_va, _, _ in elist}
        if len(elist) == 2 and len(targets) == 1 and elist[0][1].startswith(("true:", "false:")):
            collapsed_opaque += 1
            t_only = next(iter(targets))
            final_edges.append({
                "fromVa": hex(f_va),
                "fromFileVa": hex(_to_fva(f_va)),
                "toVa": hex(t_only),
                "toFileVa": hex(_to_fva(t_only)),
                "condition": "unconditional (opaque-predicate collapsed)",
                **({"branchSiteFileVa": hex(_to_fva(elist[0][2]))} if elist[0][2] is not None else {}),
            })
        else:
            for t_va, c_lbl, f_pc in sorted(elist, key=lambda x: (x[1], x[0])):
                eff_lbl = "hoisted-branch" if (c_lbl == "unconditional" and len(targets) >= 2) else c_lbl
                final_edges.append({
                    "fromVa": hex(f_va),
                    "fromFileVa": hex(_to_fva(f_va)),
                    "toVa": hex(t_va),
                    "toFileVa": hex(_to_fva(t_va)),
                    "condition": eff_lbl,
                    **({"branchSiteFileVa": hex(_to_fva(f_pc))} if f_pc is not None else {}),
                })

    real_blocks_out: list[dict[str, Any]] = []
    linearized_disasm: list[str] = []
    for b_va in real_block_order:
        blk = blocks.get(b_va)
        if blk is None:
            continue
        lines = [f"{_to_fva(pc):#x}: {m} {o}".strip() for pc, m, o in blk["insns"]]
        real_blocks_out.append({
            "va": hex(b_va),
            "fileVa": hex(_to_fva(b_va)),
            "endFileVa": hex(_to_fva(blk["end"])),
            "insnCount": len(lines),
            "isEntry": b_va == entry_va,
            "isReturn": bool(blk["isRet"]),
            "disasm": lines,
        })
        linearized_disasm.append(f"; === Real Block {_to_fva(b_va):#x} ===")
        linearized_disasm.extend(lines)

    if not final_edges and indirect_blks:
        return _build_indirect_jump_table_report()

    # Post-BFS sanity guard: reject degenerate loop false positives where a tiny switch-hub deletes
    # >80% of a large function's static blocks while leaving only <= 2 real blocks.
    if (
        override_disp is None
        and len(blocks) >= 12
        and len(real_blocks_out) <= 2
        and (len(blocks) - len(real_blocks_out)) > 0.80 * len(blocks)
    ):
        if indirect_blks:
            return _build_indirect_jump_table_report()
        if x30_disps or x30_callsites:
            return _build_x30_ret_table_report(x30_disps, x30_callsites)
        return {
            "target": hex(entry_va),
            "targetFileVa": hex(_to_fva(entry_va)),
            "cffDetected": False,
            "totalStaticBlocks": len(blocks),
            "reason": (
                f"Rejected degenerate loop hub at {hex(_to_fva(disp_va))}: "
                f"removing it collapsed {len(blocks)} static blocks down to {len(real_blocks_out)} real blocks (>80% loss)."
            ),
        }

    report: dict[str, Any] = {
        "target": hex(entry_va),
        "targetFileVa": hex(_to_fva(entry_va)),
        "cffDetected": True,
        "cffStyle": "switch_hub",
        "dispatcherVa": hex(disp_va),
        "dispatcherFileVa": hex(_to_fva(disp_va)),
        **({"otherDispatcherFileVas": other_disps} if other_disps else {}),
        **({"autoPromotedPointerArgs": [f"x{i}" for i in sorted(pointer_arg_slots)]} if pointer_arg_slots else {}),
        "totalStaticBlocks": len(blocks),
        "backboneBlockCount": len(spine),
        "backboneFileVas": [hex(_to_fva(v)) for v in sorted(spine)],
        "realBlockCount": len(real_blocks_out),
        "deadOrSwitchBlocksRemoved": max(0, len(blocks) - len(real_blocks_out)),
        "opaquePredicatesCollapsed": collapsed_opaque,
        "cfgEdgeCount": len(final_edges),
        "cfgEdges": final_edges,
        "realBlocks": real_blocks_out,
        "linearizedDisasm": linearized_disasm[:400],
    }

    if out_dir is not None:
        od = Path(out_dir).expanduser().resolve()
        od.mkdir(parents=True, exist_ok=True)
        ida_script = _write_deflatten_ida_script(od, report)
        rep_path = od / "deflatten_report.json"
        rep_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        report["files"] = {"idaScript": ida_script, "report": str(rep_path)}

    return report
