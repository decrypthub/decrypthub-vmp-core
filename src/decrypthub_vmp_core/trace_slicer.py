"""Memory-aware ARM64 backward taint slicer (`str -> ldr` hops) & differential trace comparator."""
from __future__ import annotations

import re
from typing import Any

from .trace_io import (
    _CANON_REG_RE,
    _FLAG_ALU_SET_RE,
    _FLAG_ONLY_SET_RE,
    _FLAG_READ_RE,
    _HARMLESS_RE,
    _LOAD_RE,
    _REG_TOKEN_RE,
    _SIMD_CRYPTO_OP_RE,
    _STORE_RE,
    _SUPPORTED_ALU_RE,
    _canon_reg,
    _extract_regs,
    _is_valid_reg,
    _is_zero_reg,
    _parse_int_addr,
)

def _add_bytes(target: set[int], base: int, size: int) -> None:
    for i in range(max(1, min(size, 64))):
        target.add(base + i)


def _overlaps_bytes(target: set[int], base: int, size: int) -> bool:
    return any((base + i) in target for i in range(max(1, min(size, 64))))


def _clear_bytes(target: set[int], base: int, size: int) -> None:
    for i in range(max(1, min(size, 64))):
        target.discard(base + i)


def _merge_byte_ranges(addrs: set[int]) -> list[dict[str, Any]]:
    if not addrs:
        return []
    ordered = sorted(addrs)
    ranges: list[dict[str, Any]] = []
    start = prev = ordered[0]
    for cur in ordered[1:]:
        if cur == prev + 1:
            prev = cur
        else:
            ranges.append({"addr": hex(start), "size": prev - start + 1})
            start = prev = cur
    ranges.append({"addr": hex(start), "size": prev - start + 1})
    return ranges


def _find_mem_bracket_idx(operands: str) -> int:
    """Locate the `[` starting the ARM64 memory address operand (skipping vector lane indices like `v0.b[0]`)."""
    idx = operands.rfind("[")
    while idx >= 0:
        inner = operands[idx + 1:].split("]", 1)[0]
        if _REG_TOKEN_RE.search(inner):
            return idx
        idx = operands.rfind("[", 0, idx)
    return -1


_RMW_DST_MNEMS = {
    "movk", "bfi", "bfxil", "bfm",
    "aese", "aesd", "sha1c", "sha1p", "sha1m", "sha1su0",
    "sha256h", "sha256h2", "sha256su0", "sha256su1",
    "sha512h", "sha512h2", "sha512su0", "sha512su1",
    "sm4e", "sm4ekey", "tbx", "ins",
    "usra", "ssra", "sli", "sri", "bsl", "bit", "bif",
    "mla", "mls", "fmla", "fmls",
}


def slice_trace_rows(
    rows: list[dict[str, Any]],
    *,
    register: str | None = None,
    mem_addr: str | None = None,
    mem_size: int = 8,
    before_seq: int | None = None,
    max_scan: int = 16384,
    include_address_deps: bool = False,
    track_simd: bool = False,
) -> dict[str, Any]:
    needed_regs: set[str] = set()
    needed_bytes: set[int] = set()
    seed_reg: str | None = None
    seed_mem: dict[str, Any] | None = None

    if register:
        reg = _canon_reg(register)
        if not _is_valid_reg(reg, track_simd=track_simd):
            raise ValueError("register must be x0..x30/w0..w30/sp (or v0..v31/q0..q31 with track_simd=True)")
        needed_regs.add(reg)
        seed_reg = reg
    if mem_addr:
        if not 1 <= mem_size <= 64:
            raise ValueError("mem_size must be 1..64")
        base = _parse_int_addr(mem_addr)
        _add_bytes(needed_bytes, base, mem_size)
        seed_mem = {"addr": hex(base), "size": mem_size}
    if not seed_reg and not seed_mem:
        raise ValueError("slice requires register or mem_addr")

    window = [r for r in rows if before_seq is None or r["seq"] < before_seq]
    if max_scan > 0 and len(window) > max_scan:
        window = window[-max_scan:]

    selected: list[dict[str, Any]] = []
    barrier: dict[str, Any] | None = None
    memory_hops = 0
    needed_flags = False

    for idx_w in range(len(window) - 1, -1, -1):
        row = window[idx_w]
        next_row = window[idx_w + 1] if idx_w + 1 < len(window) else None
        if not needed_regs and not needed_bytes and not needed_flags:
            break
        if row.get("kind") == "stub_call":
            stub_name = str(row.get("stub") or "external_stub")
            writes = [a for a in (row.get("mem") or []) if a.get("op") in {"w", "rw"}]
            if needed_bytes and any(_overlaps_bytes(needed_bytes, _parse_int_addr(w["addr"]), w["size"]) for w in writes):
                selected.append({**row, "reason": "stub-mem-write"})
                barrier = {"seq": row["seq"], "reason": f"external stub memory write: {stub_name}"}
                break
            if "x0" in needed_regs or (not writes and needed_bytes):
                selected.append({**row, "reason": "stub-call"})
                barrier = {"seq": row["seq"], "reason": f"external stub call: {stub_name}"}
                break
            continue

        parts = row["text"].strip().lower().split()
        mnem = parts[0] if parts else ""
        operands = " ".join(parts[1:])
        bidx = _find_mem_bracket_idx(operands)
        pre_bracket = operands[:bidx] if bidx >= 0 else operands
        in_bracket = operands[bidx:] if bidx >= 0 else ""
        pre_regs = _extract_regs(pre_bracket, track_simd=track_simd)
        addr_regs = [_canon_reg(t) for t in _REG_TOKEN_RE.findall(in_bracket) if not _is_zero_reg(t)]
        addr_regs = [r for r in addr_regs if _CANON_REG_RE.match(r)]
        has_wb = ("]!" in in_bracket) or ("]," in in_bracket)

        # Detect PLT trampoline `br x16`/`br x17` whose body was skipped (returned straight to caller `bl+4`)
        if mnem == "br" and pre_regs and _canon_reg(pre_regs[0]) in {"x16", "x17"} and idx_w >= 2 and next_row is not None:
            # Look back up to 4 instructions for the calling `bl` whose return site equals next_row["addr"]
            nxt_pc = _parse_int_addr(next_row["addr"])
            for back_k in range(1, min(6, idx_w + 1)):
                bt = (window[idx_w - back_k].get("text") or "").strip().lower()
                if bt.startswith("bl ") and (_parse_int_addr(window[idx_w - back_k]["addr"]) + 4) == nxt_pc:
                    if needed_regs or needed_bytes or needed_flags:
                        barrier = {"seq": row["seq"], "reason": f"skipped external PLT call via {row['text']}"}
                        break
            if barrier is not None:
                break

        if _FLAG_ONLY_SET_RE.match(mnem):
            if needed_flags:
                selected.append({**row, "reason": "flags"})
                # ccmp/ccmn also READ NZCV before updating flags; only cmp/cmn/tst kill prior flags.
                if mnem not in {"ccmp", "ccmn"}:
                    needed_flags = False
                for tok in _REG_TOKEN_RE.findall(operands):
                    if not _is_zero_reg(tok):
                        reg = _canon_reg(tok)
                        if _CANON_REG_RE.match(reg):
                            needed_regs.add(reg)
            continue

        if _HARMLESS_RE.match(mnem) and not has_wb:
            continue

        if _STORE_RE.match(mnem):
            writes = [a for a in (row.get("mem") or []) if a.get("op") in {"w", "rw"}]
            touched = False
            touched_mem: list[dict[str, Any]] = []
            if writes and needed_bytes:
                is_pair = mnem in {"stp", "stnp"}
                is_vec_multi = mnem in {"st1", "st2", "st3", "st4"}
                if (is_pair and len(pre_regs) < 2) or (not is_pair and len(pre_regs) < 1):
                    overlapping = [w for w in writes if _overlaps_bytes(needed_bytes, _parse_int_addr(w["addr"]), w["size"])]
                    if overlapping:
                        selected.append({**row, "reason": "non-gpr-store", "memTouched": overlapping})
                        barrier = {"seq": row["seq"], "reason": f"non-GPR store provenance not tracked: {row['text']}"}
                        break
                if is_vec_multi and len(pre_regs) >= 2:
                    if len(writes) >= len(pre_regs):
                        for idx_v, reg_tok in enumerate(pre_regs):
                            w = writes[idx_v]
                            base = _parse_int_addr(w["addr"])
                            if _overlaps_bytes(needed_bytes, base, w["size"]):
                                _clear_bytes(needed_bytes, base, w["size"])
                                if not _is_zero_reg(reg_tok):
                                    needed_regs.add(_canon_reg(reg_tok))
                                touched_mem.append(w)
                                touched = True
                    else:
                        for w in writes:
                            base = _parse_int_addr(w["addr"])
                            if _overlaps_bytes(needed_bytes, base, w["size"]):
                                _clear_bytes(needed_bytes, base, w["size"])
                                for reg_tok in pre_regs:
                                    if not _is_zero_reg(reg_tok):
                                        needed_regs.add(_canon_reg(reg_tok))
                                touched_mem.append(w)
                                touched = True
                elif is_pair and len(pre_regs) >= 2:
                    if len(writes) >= 2:
                        for idx in (0, 1):
                            w = writes[idx]
                            base = _parse_int_addr(w["addr"])
                            if _overlaps_bytes(needed_bytes, base, w["size"]):
                                _clear_bytes(needed_bytes, base, w["size"])
                                if not _is_zero_reg(pre_regs[idx]):
                                    needed_regs.add(_canon_reg(pre_regs[idx]))
                                touched_mem.append(w)
                                touched = True
                    else:
                        w = writes[0]
                        base = _parse_int_addr(w["addr"])
                        half = max(1, w["size"] // 2)
                        if _overlaps_bytes(needed_bytes, base, half):
                            _clear_bytes(needed_bytes, base, half)
                            if not _is_zero_reg(pre_regs[0]):
                                needed_regs.add(_canon_reg(pre_regs[0]))
                            touched = True
                        if _overlaps_bytes(needed_bytes, base + half, w["size"] - half):
                            _clear_bytes(needed_bytes, base + half, w["size"] - half)
                            if not _is_zero_reg(pre_regs[1]):
                                needed_regs.add(_canon_reg(pre_regs[1]))
                            touched = True
                        if touched:
                            touched_mem.append(w)
                else:
                    for w in writes:
                        base = _parse_int_addr(w["addr"])
                        if _overlaps_bytes(needed_bytes, base, w["size"]):
                            _clear_bytes(needed_bytes, base, w["size"])
                            if pre_regs and not _is_zero_reg(pre_regs[0]):
                                needed_regs.add(_canon_reg(pre_regs[0]))
                            touched_mem.append(w)
                            touched = True
            if touched:
                memory_hops += 1
                if include_address_deps:
                    needed_regs.update(addr_regs)
                selected.append({**row, "reason": "memory-write", "memTouched": touched_mem})
                continue
            if has_wb and addr_regs and addr_regs[0] in needed_regs:
                selected.append({**row, "reason": "writeback-base"})
            continue

        if _LOAD_RE.match(mnem):
            is_pair = mnem in {"ldp", "ldnp"}
            is_vec_multi = mnem in {"ld1", "ld2", "ld3", "ld4"}
            is_lane_load = is_vec_multi and ("[" in pre_bracket)
            raw_dests = pre_regs[:4] if is_vec_multi else (pre_regs[:2] if is_pair else pre_regs[:1])
            dests = [(idx, "" if _is_zero_reg(tok) else _canon_reg(tok)) for idx, tok in enumerate(raw_dests)]
            matched = [(idx, reg) for idx, reg in dests if reg and reg in needed_regs]
            if not matched:
                if has_wb and addr_regs and addr_regs[0] in needed_regs:
                    selected.append({**row, "reason": "writeback-base"})
                continue
            reads = [a for a in (row.get("mem") or []) if a.get("op") in {"r", "rw"}]
            if not reads:
                selected.append({**row, "reason": "memory input"})
                barrier = {"seq": row["seq"], "reason": "memory provenance requires recorded access addresses and values"}
                break
            touched_mem = []
            if (is_pair or is_vec_multi) and len(dests) >= 2:
                if len(reads) >= len(dests):
                    for idx, reg in matched:
                        if not is_lane_load:
                            needed_regs.discard(reg)
                        acc = reads[idx]
                        _add_bytes(needed_bytes, _parse_int_addr(acc["addr"]), acc["size"])
                        touched_mem.append(acc)
                elif is_pair and len(dests) == 2:
                    acc = reads[0]
                    base = _parse_int_addr(acc["addr"])
                    half = max(1, acc["size"] // 2)
                    for idx, reg in matched:
                        needed_regs.discard(reg)
                        _add_bytes(needed_bytes, base if idx == 0 else base + half, half if idx == 0 else acc["size"] - half)
                    touched_mem.append(acc)
                else:
                    for idx, reg in matched:
                        if not is_lane_load:
                            needed_regs.discard(reg)
                    for acc in reads:
                        _add_bytes(needed_bytes, _parse_int_addr(acc["addr"]), acc["size"])
                        touched_mem.append(acc)
            else:
                for _, reg in matched:
                    if not is_lane_load:
                        needed_regs.discard(reg)
                for acc in reads:
                    _add_bytes(needed_bytes, _parse_int_addr(acc["addr"]), acc["size"])
                    touched_mem.append(acc)
            memory_hops += 1
            if include_address_deps:
                needed_regs.update(addr_regs)
            selected.append({**row, "reason": "memory-read", "memTouched": touched_mem})
            continue

        if not _SUPPORTED_ALU_RE.match(mnem) and not (track_simd and _SIMD_CRYPTO_OP_RE.match(mnem)):
            is_bl = bool(re.match(r"^(?:bl|blr|blra[a-z]*)$", mnem))
            if is_bl:
                # If the trace stepped INTO the callee (next executed PC != call_pc + 4), the callee's
                # entire body is already in `window`; `bl` itself only assigns x30 = pc + 4.
                stepped_into = next_row is not None and _parse_int_addr(next_row["addr"]) != (_parse_int_addr(row["addr"]) + 4)
                if stepped_into:
                    if "x30" in needed_regs:
                        needed_regs.discard("x30")
                        selected.append({**row, "reason": "call-link"})
                    continue
                if needed_regs or needed_bytes or needed_flags:
                    barrier = {"seq": row["seq"], "reason": f"unsupported instruction or call: {mnem}"}
                    break
                continue
            is_sys_call = bool(re.match(r"^(?:svc|hvc|smc)$", mnem))
            if is_sys_call:
                if needed_regs or needed_bytes or needed_flags:
                    barrier = {"seq": row["seq"], "reason": f"unsupported instruction or call: {mnem}"}
                    break
                continue
            writes_mem = [a for a in (row.get("mem") or []) if a.get("op") in {"w", "rw"}]
            is_atomic_mem = bool(re.match(r"^(?:stxr|stlxr|stxp|stlxp|cas|swp|ldadd|ldclr|ldeor|ldset)", mnem))
            if needed_bytes and (
                is_atomic_mem
                or any(_overlaps_bytes(needed_bytes, _parse_int_addr(w["addr"]), w["size"]) for w in writes_mem)
            ):
                barrier = {"seq": row["seq"], "reason": f"unsupported memory write: {mnem}"}
                break
            first_tok = operands.split(",", 1)[0].strip() if operands else ""
            cand_dst = "" if (not first_tok or _is_zero_reg(first_tok)) else _canon_reg(first_tok)
            if cand_dst and cand_dst in needed_regs:
                barrier = {"seq": row["seq"], "reason": f"unsupported instruction or call: {mnem}"}
                break
            continue

        first_op = operands.split(",", 1)[0].strip()
        dst_is_zero = _is_zero_reg(first_op)
        dst = "" if dst_is_zero else _canon_reg(first_op)
        if not dst_is_zero and not _is_valid_reg(dst, track_simd=track_simd):
            barrier = {"seq": row["seq"], "reason": "unrecognized destination operand"}
            break
        sets_needed_flags = needed_flags and bool(_FLAG_ALU_SET_RE.match(mnem))
        writes_needed_dst = (not dst_is_zero) and (dst in needed_regs)
        if not writes_needed_dst and not sets_needed_flags:
            continue
        selected.append(row if writes_needed_dst else {**row, "reason": "flags"})
        if writes_needed_dst:
            is_lane_dst = "[" in first_op
            if not is_lane_dst and mnem not in _RMW_DST_MNEMS:
                needed_regs.discard(dst)
            else:
                needed_regs.add(dst)
        if sets_needed_flags:
            needed_flags = False
        if _FLAG_READ_RE.match(mnem):
            needed_flags = True
        if "," in operands:
            rest = operands.split(",", 1)[1]
            src_regs = [_canon_reg(t) for t in _extract_regs(rest, track_simd=track_simd) if not _is_zero_reg(t)]
        else:
            src_regs = []
        for sreg in src_regs:
            if _is_valid_reg(sreg, track_simd=track_simd):
                needed_regs.add(sreg)

    selected.reverse()
    unresolved_regs = sorted(needed_regs)
    unresolved_mem = _merge_byte_ranges(needed_bytes)
    return {
        "register": seed_reg,
        "memSeed": seed_mem,
        "scanned": len(window),
        "selected": selected,
        "memoryHops": memory_hops,
        "unresolved": unresolved_regs,
        "unresolvedMem": unresolved_mem,
        "barrier": barrier,
        "complete": barrier is None and not unresolved_regs and not unresolved_mem and not needed_flags,
    }


def diff_trace_rows(rows_a: list[dict[str, Any]], rows_b: list[dict[str, Any]]) -> dict[str, Any]:
    min_len = min(len(rows_a), len(rows_b))
    first_pc_div: dict[str, Any] | None = None
    first_data_div: dict[str, Any] | None = None
    div_writes: dict[str, dict[str, Any]] = {}
    pcs_a: dict[str, int] = {}
    pcs_b: dict[str, int] = {}
    for r in rows_a:
        pcs_a[r["addr"]] = pcs_a.get(r["addr"], 0) + 1
    for r in rows_b:
        pcs_b[r["addr"]] = pcs_b.get(r["addr"], 0) + 1

    for i in range(min_len):
        a, b = rows_a[i], rows_b[i]
        if a["addr"] != b["addr"]:
            first_pc_div = {
                "index": i,
                "seqA": a["seq"],
                "seqB": b["seq"],
                "pcA": a["addr"],
                "pcB": b["addr"],
                "textA": a["text"],
                "textB": b["text"],
                "contextBefore": [{"seq": x["seq"], "addr": x["addr"], "text": x["text"]} for x in rows_a[max(0, i - 3):i]],
            }
            break
        mem_a, mem_b = a.get("mem") or [], b.get("mem") or []
        mem_diffs: list[dict[str, Any]] = []
        for mi in range(max(len(mem_a), len(mem_b))):
            ma = mem_a[mi] if mi < len(mem_a) else None
            mb = mem_b[mi] if mi < len(mem_b) else None
            if ma != mb:
                mem_diffs.append({"a": ma, "b": mb})
                if ma and mb and ma.get("op") in {"w", "rw"} and ma["addr"] == mb["addr"] and ma["val"] != mb["val"]:
                    prev = div_writes.get(ma["addr"])
                    if prev:
                        prev["count"] += 1
                    elif len(div_writes) < 64:
                        div_writes[ma["addr"]] = {
                            "addr": ma["addr"],
                            "pc": a["addr"],
                            "seq": a["seq"],
                            "valA": ma["val"],
                            "valB": mb["val"],
                            "count": 1,
                        }
        reg_diffs: list[dict[str, str]] = []
        regs_a, regs_b = a.get("regs"), b.get("regs")
        if isinstance(regs_a, list) and isinstance(regs_b, list):
            for ri in range(min(len(regs_a), len(regs_b))):
                if regs_a[ri] != regs_b[ri]:
                    reg_diffs.append({"reg": f"x{ri}", "valA": regs_a[ri], "valB": regs_b[ri]})
            if a.get("sp") and b.get("sp") and a["sp"] != b["sp"]:
                reg_diffs.append({"reg": "sp", "valA": a["sp"], "valB": b["sp"]})
        if first_data_div is None and (mem_diffs or reg_diffs):
            first_data_div = {
                "index": i,
                "seq": a["seq"],
                "pc": a["addr"],
                "text": a["text"],
                "memDiffs": mem_diffs[:4],
                "regDiffs": reg_diffs[:12],
            }

    if first_pc_div is not None:
        # Continue collecting post-divergence memory-write value differences by address so a brief
        # branch divergence does not blind subsequent divergentMemoryWrites.
        post_writes_a: dict[str, tuple[str, int, str]] = {}
        post_writes_b: dict[str, tuple[str, int, str]] = {}
        start_idx = first_pc_div["index"]
        for r in rows_a[start_idx:]:
            for ma in r.get("mem") or ():
                if ma.get("op") in {"w", "rw"}:
                    post_writes_a[ma["addr"]] = (r["addr"], r["seq"], ma["val"])
        for r in rows_b[start_idx:]:
            for mb in r.get("mem") or ():
                if mb.get("op") in {"w", "rw"}:
                    post_writes_b[mb["addr"]] = (r["addr"], r["seq"], mb["val"])
        for addr_k, (pc_a, seq_a, val_a) in post_writes_a.items():
            if addr_k in post_writes_b and post_writes_b[addr_k][2] != val_a:
                if addr_k in div_writes:
                    div_writes[addr_k]["count"] += 1
                elif len(div_writes) < 64:
                    div_writes[addr_k] = {
                        "addr": addr_k,
                        "pc": pc_a,
                        "seq": seq_a,
                        "valA": val_a,
                        "valB": post_writes_b[addr_k][2],
                        "count": 1,
                        "postPcDivergence": True,
                    }

    shared = sum(1 for pc in pcs_a if pc in pcs_b)
    only_a = sorted(({"pc": pc, "hits": h} for pc, h in pcs_a.items() if pc not in pcs_b), key=lambda x: -x["hits"])
    only_b = sorted(({"pc": pc, "hits": h} for pc, h in pcs_b.items() if pc not in pcs_a), key=lambda x: -x["hits"])
    return {
        "countA": len(rows_a),
        "countB": len(rows_b),
        "alignedPrefix": first_pc_div["index"] if first_pc_div else min_len,
        "identicalControlFlow": first_pc_div is None and len(rows_a) == len(rows_b),
        "firstPcDivergence": first_pc_div,
        "firstDataDivergence": first_data_div,
        "divergentMemoryWrites": list(div_writes.values()),
        "pcSummary": {
            "uniquePcsA": len(pcs_a),
            "uniquePcsB": len(pcs_b),
            "sharedPcs": shared,
            "onlyInA": only_a[:16],
            "onlyInB": only_b[:16],
        },
    }
