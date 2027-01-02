"""Virtual Basic-Block CFG reconstruction, Opcode-Field recovery, `cmp`-tree dispatcher detection & Virtual Pseudo-C decompiler (`xdec` Phase 2)."""
from __future__ import annotations

import re
from collections import Counter
from typing import Any, Sequence

from .trace_io import (
    _INDIRECT_BRANCH_RE,
    _LOAD_RE,
    _STORE_RE,
    _canon_reg,
    _extract_regs,
    _is_zero_reg,
    _parse_int_addr,
)
from .vm_handler_lifter import _render_lifted_effect

_CMP_FLAG_RE = re.compile(r"^(?:cmp|cmn|tst|subs|adds|ands|bics|ccmp|ccmn)$")
_B_COND_RE = re.compile(r"^b\.[a-z]+$")
_DIRECT_COND_BR_RE = re.compile(r"^(?:cbz|cbnz|tbz|tbnz)$")
_COND_BR_RE = re.compile(r"^(?:b\.[a-z]+|cbz|cbnz|tbz|tbnz)$")
_BRANCH_BACKEDGE_RE = re.compile(r"^(?:b|b\.[a-z]+|cbz|cbnz|tbz|tbnz)$")
_CALL_OR_RET_RE = re.compile(r"^(?:bl|blr|blraa|blraaz|blrab|blrabz|ret|retaa|retab|svc)$")
_TREE_SETUP_RE = re.compile(
    r"^(?:mov|movz|movk|movn|add|sub|and|orr|eor|bic|mvn|ubfx|sbfx|bfxil|"
    r"lsl|lsr|asr|uxtb|uxth|uxtw|sxtw|sxtb|sxth|adr|adrp|nop|hint|bti)$"
)
_ADVANCE_OP_RE = re.compile(r"^(?:add|adds|sub|subs)$")


def _split_mnem_ops(text: str) -> tuple[str, str]:
    s = text.strip()
    if not s:
        return "", ""
    sp = s.find(" ")
    if sp < 0:
        return s.lower(), ""
    return s[:sp].lower(), s[sp + 1 :].strip().lower()


def _parse_load_regs(ops: str) -> tuple[str | None, list[str], bool]:
    """Return `(dst_canon, addr_regs_canon, has_indexed_or_wb)` for an ARM64 `ldr*` operand string."""
    lb = ops.find("[")
    rb = ops.find("]", lb + 1) if lb >= 0 else -1
    dst_part = ops[:lb] if lb >= 0 else ops
    dst_tokens = _extract_regs(dst_part)
    dst_reg = _canon_reg(dst_tokens[0]) if (dst_tokens and not _is_zero_reg(dst_tokens[0])) else None
    if lb < 0 or rb < 0:
        return dst_reg, [], False
    inside = ops[lb + 1 : rb]
    after = ops[rb + 1 :].strip()
    addr_tokens = _extract_regs(inside)
    addr_regs = [
        _canon_reg(tok)
        for tok in addr_tokens
        if not _is_zero_reg(tok) and _canon_reg(tok) not in {"sp", "x29"}
    ]
    is_post_or_pre = after.startswith("!") or after.startswith(",")
    is_reg_indexed = len(addr_tokens) >= 2
    return dst_reg, addr_regs, (is_post_or_pre or is_reg_indexed)


def detect_cmp_tree_dispatchers(
    rows: Sequence[dict[str, Any]],
    *,
    lut_ranges: Sequence[tuple[int, int]] | None = None,
    max_candidates: int = 24,
    max_dispatchers: int = 8,
    max_events: int = 65536,
) -> list[dict[str, Any]]:
    """Detect compare-tree / conditional-branch VMP dispatchers (e.g., Clang binary-search
    `cmp`/`subs`/`tst` + `b.eq`/`b.lt`/`b.gt`/`b.le`/`b.ge`/`cbz`/`cbnz`/`tbz`/`tbnz` switch trees
    used by commercial VMPs when `br xN` jump tables are absent).

    Criteria for a genuine compare-tree VMP dispatcher:
      1. Hot loop header visited >= 8 times with non-call/non-ret back-edges from >= 2 distinct PCs;
      2. Bytecode/table fetch (`ldr*` hitting a `lookupTableCandidates` range, reading >= 3 distinct
         addresses, or using a post/pre/register-indexed or advancing pointer/index register);
      3. Conditional comparison tree (>= 2 distinct conditional-branch PCs comparing the fetched/opcode
         register) dispatching >= 8 cycles to >= 4 distinct leaf handler targets.
    """
    n_rows = len(rows)
    if n_rows < 24:
        return []

    parsed_addr: list[str] = [""] * n_rows
    parsed_addr_i: list[int] = [0] * n_rows
    parsed_mnem: list[str] = [""] * n_rows
    parsed_ops: list[str] = [""] * n_rows
    parsed_seq: list[int] = [0] * n_rows

    visits_by_pc: dict[str, list[int]] = {}
    backedges_by_pc: dict[str, set[str]] = {}
    has_text_rows = 0

    for i, r in enumerate(rows):
        addr = str(r.get("addr") or "0x0")
        addr_i = _parse_int_addr(addr)
        text = str(r.get("text") or "").strip()
        mn, ops = _split_mnem_ops(text)
        seq_v = int(r.get("seq", i))
        parsed_addr[i] = addr
        parsed_addr_i[i] = addr_i
        parsed_mnem[i] = mn
        parsed_ops[i] = ops
        parsed_seq[i] = seq_v
        if not mn:
            continue
        has_text_rows += 1
        visits_by_pc.setdefault(addr, []).append(i)
        if i > 0 and parsed_mnem[i - 1]:
            prev_i = parsed_addr_i[i - 1]
            if prev_i + 4 != addr_i and _BRANCH_BACKEDGE_RE.match(parsed_mnem[i - 1]):
                backedges_by_pc.setdefault(addr, set()).add(parsed_addr[i - 1])

    if has_text_rows < 24:
        return []

    cand_pcs = [
        pc
        for pc, idxs in visits_by_pc.items()
        if len(idxs) >= 8 and len(backedges_by_pc.get(pc, ())) >= 2
    ]
    if not cand_pcs:
        return []

    cand_pcs.sort(
        key=lambda pc: (
            -len(visits_by_pc[pc]) * len(backedges_by_pc[pc]),
            -len(visits_by_pc[pc]),
            pc,
        )
    )

    norm_luts: list[tuple[int, int]] = [(int(lo), int(hi)) for lo, hi in (lut_ranges or ())]
    found: list[dict[str, Any]] = []
    seen_roots: set[str] = set()

    for cand_pc in cand_pcs[:max_candidates]:
        v_idxs = visits_by_pc[cand_pc]
        # If candidate is a bare `b <header>` shared latch, normalize reported root PC to `<header>`
        bare_trampoline_targets: Counter[str] = Counter()
        for s_idx in v_idxs[:16]:
            if parsed_mnem[s_idx] == "b" and s_idx + 1 < n_rows:
                bare_trampoline_targets[parsed_addr[s_idx + 1]] += 1
        is_bare_latch = bool(
            bare_trampoline_targets
            and bare_trampoline_targets.most_common(1)[0][1] * 10 >= min(len(v_idxs), 16) * 8
        )
        root_pc = bare_trampoline_targets.most_common(1)[0][0] if is_bare_latch else cand_pc
        if root_pc in seen_roots:
            continue

        handler_targets: Counter[str] = Counter()
        cycle_seqs: list[tuple[int, str]] = []
        cycle_events: list[tuple[int, int, str, list[int] | None, int | None, str | None, int]] = []
        tree_branch_pcs: set[str] = set()
        fetch_insns: Counter[str] = Counter()
        opcode_reg_votes: Counter[str] = Counter()
        fetch_mem_addrs: set[int] = set()
        lut_hit_count = 0
        has_indexed_or_advancing_fetch = False
        dyn_mnems: dict[str, list[str]] = {}
        dyn_disasm: dict[str, list[str]] = {}

        for ci, s_idx in enumerate(v_idxs):
            e_idx = v_idxs[ci + 1] if (ci + 1) < len(v_idxs) else min(n_rows, s_idx + 2048)
            if e_idx <= s_idx + 2:
                continue
            root_p = (s_idx + 1) if (is_bare_latch and s_idx + 1 < e_idx) else s_idx
            limit_p = min(e_idx, root_p + 96)

            # 1. Detect bytecode/table fetch near loop header (or pipelined in preceding latch tail)
            op_regs: set[str] = set()
            fetch_ptr_regs: set[str] = set()
            fetch_found_here = False
            for fi in range(root_p, min(limit_p, root_p + 12)):
                fmn = parsed_mnem[fi]
                if _COND_BR_RE.match(fmn) or _CALL_OR_RET_RE.match(fmn) or _STORE_RE.match(fmn):
                    break
                if _LOAD_RE.match(fmn):
                    dst_r, ptr_rs, idx_or_wb = _parse_load_regs(parsed_ops[fi])
                    if dst_r:
                        op_regs.add(dst_r)
                        opcode_reg_votes[dst_r] += 1
                    fetch_ptr_regs.update(ptr_rs)
                    if idx_or_wb:
                        has_indexed_or_advancing_fetch = True
                    fetch_insns[f"{fmn} {parsed_ops[fi]}".strip()] += 1
                    fetch_found_here = True
                    for acc in rows[fi].get("mem") or ():
                        if acc.get("op") in {"r", "rw"} and acc.get("addr") is not None:
                            ma = _parse_int_addr(acc["addr"])
                            fetch_mem_addrs.add(ma)
                            if norm_luts and any(lo <= ma < hi for lo, hi in norm_luts):
                                lut_hit_count += 1
                    break

            if not fetch_found_here and s_idx > 0:
                for fi in range(s_idx - 1, max(-1, s_idx - 5), -1):
                    fmn = parsed_mnem[fi]
                    if _LOAD_RE.match(fmn):
                        dst_r, ptr_rs, idx_or_wb = _parse_load_regs(parsed_ops[fi])
                        if dst_r:
                            op_regs.add(dst_r)
                            opcode_reg_votes[dst_r] += 1
                        fetch_ptr_regs.update(ptr_rs)
                        if idx_or_wb:
                            has_indexed_or_advancing_fetch = True
                        fetch_insns[f"{fmn} {parsed_ops[fi]}".strip()] += 1
                        for acc in rows[fi].get("mem") or ():
                            if acc.get("op") in {"r", "rw"} and acc.get("addr") is not None:
                                ma = _parse_int_addr(acc["addr"])
                                fetch_mem_addrs.add(ma)
                                if norm_luts and any(lo <= ma < hi for lo, hi in norm_luts):
                                    lut_hit_count += 1
                        break

            if fetch_ptr_regs and not has_indexed_or_advancing_fetch:
                adv_end = min(e_idx, root_p + 128)
                for ai in range(s_idx, adv_end):
                    if _ADVANCE_OP_RE.match(parsed_mnem[ai]):
                        a_regs = _extract_regs(parsed_ops[ai])
                        if a_regs and _canon_reg(a_regs[0]) in fetch_ptr_regs:
                            has_indexed_or_advancing_fetch = True
                            break

            # 2. Walk conditional compare-tree starting at `root_p` until exiting to a leaf handler
            p = root_p
            last_cond_br_idx: int | None = None
            cycle_branches: list[str] = []

            while p < limit_p:
                # Clang multi-branch reusing prior `cmp` flags (`cmp w8, #k; b.eq H1; b.gt Right`)
                if last_cond_br_idx == p - 1 and _B_COND_RE.match(parsed_mnem[p]):
                    cycle_branches.append(parsed_addr[p])
                    last_cond_br_idx = p
                    p += 1
                    continue

                advanced = False
                peek_hi = min(limit_p, p + 8)
                for q in range(p, peek_hi):
                    mn = parsed_mnem[q]
                    ops = parsed_ops[q]
                    if not mn:
                        break
                    if _STORE_RE.match(mn) or _CALL_OR_RET_RE.match(mn) or _INDIRECT_BRANCH_RE.match(mn):
                        break
                    if _LOAD_RE.match(mn):
                        if last_cond_br_idx is not None:
                            break
                        dst_r, _ptr_rs, _wb = _parse_load_regs(ops)
                        if dst_r:
                            op_regs.add(dst_r)
                        continue
                    if mn == "b":
                        if last_cond_br_idx is None and (q - p) <= 2:
                            p = q + 1
                            advanced = True
                        break
                    if _DIRECT_COND_BR_RE.match(mn):
                        q_regs = _extract_regs(ops)
                        treg = _canon_reg(q_regs[0]) if (q_regs and not _is_zero_reg(q_regs[0])) else None
                        if treg is not None and (last_cond_br_idx is None or not op_regs or treg in op_regs):
                            op_regs.add(treg)
                            opcode_reg_votes[treg] += 1
                            cycle_branches.append(parsed_addr[q])
                            last_cond_br_idx = q
                            p = q + 1
                            advanced = True
                        break
                    if _CMP_FLAG_RE.match(mn):
                        q_regs = [_canon_reg(t) for t in _extract_regs(ops) if not _is_zero_reg(t)]
                        if mn in {"subs", "adds", "ands", "bics"}:
                            dst_c = q_regs[0] if q_regs else None
                            src_cs = q_regs[1:] if len(q_regs) > 1 else q_regs
                        else:
                            dst_c = None
                            src_cs = q_regs
                        reg_matches = (
                            last_cond_br_idx is None
                            or not op_regs
                            or any(r in op_regs for r in src_cs)
                        )
                        if not reg_matches:
                            break
                        # Locate following `b.<cc>` (at q+1, or q+2 across one harmless setup insn)
                        br_q: int | None = None
                        if q + 1 < limit_p and _B_COND_RE.match(parsed_mnem[q + 1]):
                            br_q = q + 1
                        elif (
                            q + 2 < limit_p
                            and _B_COND_RE.match(parsed_mnem[q + 2])
                            and _TREE_SETUP_RE.match(parsed_mnem[q + 1])
                        ):
                            br_q = q + 2
                        if br_q is None:
                            break
                        if not op_regs and src_cs:
                            op_regs.add(src_cs[0])
                            opcode_reg_votes[src_cs[0]] += 1
                        if dst_c is not None and any(r in op_regs for r in src_cs):
                            op_regs.add(dst_c)
                        cycle_branches.append(parsed_addr[br_q])
                        last_cond_br_idx = br_q
                        p = br_q + 1
                        advanced = True
                        break
                    if _TREE_SETUP_RE.match(mn):
                        q_regs = [_canon_reg(t) for t in _extract_regs(ops) if not _is_zero_reg(t)]
                        if len(q_regs) >= 2 and any(r in op_regs for r in q_regs[1:]):
                            op_regs.add(q_regs[0])
                        continue
                    break

                if not advanced:
                    break

            if last_cond_br_idx is None or p >= e_idx:
                continue
            handler_pc = parsed_addr[p]
            if handler_pc == cand_pc or handler_pc == root_pc:
                continue
            if _CALL_OR_RET_RE.match(parsed_mnem[p]) and parsed_mnem[p].startswith("ret"):
                continue

            handler_targets[handler_pc] += 1
            tree_branch_pcs.update(cycle_branches)
            if len(cycle_seqs) < max_events:
                cycle_seqs.append((parsed_seq[root_p], handler_pc))

            # Collect dynamic handler mnemonics/disasm for profile ISA table
            ml = dyn_mnems.setdefault(handler_pc, [])
            dl = dyn_disasm.setdefault(handler_pc, [])
            if len(ml) < 128 or len(dl) < 24:
                for hi in range(p, min(e_idx, p + 24)):
                    hmn = parsed_mnem[hi]
                    if not hmn:
                        continue
                    if len(ml) < 128:
                        ml.append(hmn)
                    if len(dl) < 24:
                        dl.append(f"{parsed_addr[hi]}: {hmn} {parsed_ops[hi]}".strip())

            # Preserve register snapshot at header if recorded in trace rows
            regs_raw = rows[root_p].get("regs")
            if isinstance(regs_raw, list) and len(regs_raw) >= 29 and len(cycle_events) < max_events:
                try:
                    regs_parsed = [_parse_int_addr(v) for v in regs_raw[:29]]
                    cycle_events.append((ci, parsed_seq[root_p], handler_pc, regs_parsed, None, None, 0))
                except Exception:
                    pass

        total_hits = sum(handler_targets.values())
        unique_handlers = len(handler_targets)
        has_fetch_evidence = (
            lut_hit_count > 0
            or len(fetch_mem_addrs) >= 3
            or has_indexed_or_advancing_fetch
        )
        if total_hits < 8 or unique_handlers < 4 or len(tree_branch_pcs) < 2 or not has_fetch_evidence:
            continue

        seen_roots.add(root_pc)
        top_fetch = fetch_insns.most_common(1)[0][0] if fetch_insns else ""
        top_op_reg = opcode_reg_votes.most_common(1)[0][0] if opcode_reg_votes else None
        header_sample_idx = (v_idxs[0] + 1) if (is_bare_latch and v_idxs[0] + 1 < n_rows) else v_idxs[0]
        header_insn = f"{parsed_mnem[header_sample_idx]} {parsed_ops[header_sample_idx]}".strip()

        found.append({
            "pc": root_pc,
            "insn": header_insn or top_fetch or "cmp-tree",
            "kind": "cmp-tree",
            "dispatcherKind": "cmp-tree",
            "hits": total_hits,
            "uniqueTargets": unique_handlers,
            "likelyVmpDispatcher": True,
            "backEdgeSources": sorted(backedges_by_pc.get(cand_pc, ()))[:16],
            "cmpTreeNodeCount": len(tree_branch_pcs),
            "cmpTreeBranches": sorted(tree_branch_pcs)[:24],
            "fetchInsn": top_fetch or None,
            "opcodeReg": top_op_reg,
            "lutHitCount": lut_hit_count,
            "topTargets": [
                {"target": t, "hits": h}
                for t, h in handler_targets.most_common(24)
            ],
            "_targets": dict(handler_targets),
            "_seqs": cycle_seqs,
            "_events": cycle_events,
            "_dyn_mnems": dyn_mnems,
            "_dyn_disasm": dyn_disasm,
        })
        if len(found) >= max_dispatchers:
            break

    found.sort(key=lambda d: (-d["hits"] * d["uniqueTargets"] * d["uniqueTargets"], -d["uniqueTargets"]))
    return found


def reconstruct_virtual_cfg_and_format(
    primary_events: list[tuple[str, list[int] | None, int | None, str | None, int]],
    *,
    top_vpc_reg: str | None,
    top_vpc_idx: int | None,
    top_vpc_stride: int,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any] | None, dict[str, Any] | None]:
    """Compute per-handler GPR deltas, reconstruct Virtual Basic-Block CFG, and recover VM bytecode opcode/operand fields."""
    handler_reg_deltas: dict[str, dict[str, Any]] = {}
    virtual_cfg: dict[str, Any] | None = None
    bytecode_format: dict[str, Any] | None = None

    if len(primary_events) < 2:
        return handler_reg_deltas, virtual_cfg, bytecode_format

    h_mod_counts: dict[str, Counter[int]] = {}
    h_pair_counts: dict[str, int] = {}
    h_vpc_seq: dict[str, int] = {}
    h_vpc_back: dict[str, int] = {}
    h_vpc_fwd: dict[str, int] = {}
    non_seq_edges: dict[tuple[int, int, str], int] = {}
    vpc_hits: Counter[int] = Counter()
    vpc_meta: dict[int, tuple[str, str | None]] = {}
    ev_vpcs: list[int | None] = []

    for ev in primary_events:
        h_pc, regs_v, v_addr, v_hex, v_pre = ev
        if v_addr is not None:
            v_cur: int | None = v_addr
        elif top_vpc_idx is not None and regs_v is not None:
            v_cur = regs_v[top_vpc_idx] - v_pre
        else:
            v_cur = None
        ev_vpcs.append(v_cur)
        if v_cur is not None:
            vpc_hits[v_cur] += 1
            if v_cur not in vpc_meta or (vpc_meta[v_cur][1] is None and v_hex is not None):
                vpc_meta[v_cur] = (h_pc, v_hex)

    # Learn per-handler expected VPC stride (handles variable-length bytecode VMs like 1B/3B/5B/9B
    # as well as negative-stride VMs without shattering straight-line basic blocks!)
    h_delta_counts: dict[str, Counter[int]] = {}
    for idx in range(len(primary_events) - 1):
        h_cur = primary_events[idx][0]
        v0, v1 = ev_vpcs[idx], ev_vpcs[idx + 1]
        if v0 is not None and v1 is not None:
            d = v1 - v0
            if -64 <= d <= 64 and d != 0:
                h_delta_counts.setdefault(h_cur, Counter())[d] += 1

    per_handler_stride: dict[str, int] = {}
    for h_cur, cnts in h_delta_counts.items():
        top_d, top_c = cnts.most_common(1)[0]
        tot_c = sum(cnts.values())
        # If handler advances by a consistent small stride (>=70% or only observed small delta), treat it as that handler's natural length
        if (top_d > 0 and top_vpc_stride >= 0) or (top_d < 0 and top_vpc_stride < 0):
            if top_c * 10 >= tot_c * 7:
                per_handler_stride[h_cur] = top_d
    is_varlen_vm = len(set(per_handler_stride.values())) > 1
    vpc_expected_next: dict[int, int] = {}

    for idx in range(len(primary_events) - 1):
        h_cur, regs_cur, _va0, _vh0, _vp0 = primary_events[idx]
        _h_nxt, regs_nxt, _va1, _vh1, _vp1 = primary_events[idx + 1]
        if regs_cur is not None and regs_nxt is not None:
            h_pair_counts[h_cur] = h_pair_counts.get(h_cur, 0) + 1
            mc = h_mod_counts.setdefault(h_cur, Counter())
            for ri in range(29):
                if regs_cur[ri] != regs_nxt[ri]:
                    mc[ri] += 1
        v0, v1 = ev_vpcs[idx], ev_vpcs[idx + 1]
        exp_stride = per_handler_stride.get(h_cur, top_vpc_stride)
        if v0 is not None and v1 is not None and exp_stride != 0:
            vpc_expected_next.setdefault(v0, v0 + exp_stride)
            if v1 == v0 + exp_stride:
                h_vpc_seq[h_cur] = h_vpc_seq.get(h_cur, 0) + 1
            elif (v1 < v0) if exp_stride > 0 else (v1 > v0):
                h_vpc_back[h_cur] = h_vpc_back.get(h_cur, 0) + 1
                non_seq_edges[(v0, v1, h_cur)] = non_seq_edges.get((v0, v1, h_cur), 0) + 1
            else:
                h_vpc_fwd[h_cur] = h_vpc_fwd.get(h_cur, 0) + 1
                non_seq_edges[(v0, v1, h_cur)] = non_seq_edges.get((v0, v1, h_cur), 0) + 1

    for h_pc, total_p in h_pair_counts.items():
        mc = h_mod_counts.get(h_pc, Counter())
        always_m = [f"x{ri}" for ri, c in sorted(mc.items()) if ri != top_vpc_idx and c * 10 >= total_p * 9]
        sometimes_m = [f"x{ri}" for ri, c in sorted(mc.items()) if ri != top_vpc_idx and 0 < c * 10 < total_p * 9]
        sq = h_vpc_seq.get(h_pc, 0)
        bk = h_vpc_back.get(h_pc, 0)
        fw = h_vpc_fwd.get(h_pc, 0)
        if bk > 0:
            vbeh = "loop_or_backward_branch"
        elif fw > 0 and sq > 0:
            vbeh = "conditional_branch"
        elif fw > 0:
            vbeh = "unconditional_jump"
        elif sq > 0:
            vbeh = "sequential"
        else:
            vbeh = "unknown"
        handler_reg_deltas[h_pc] = {
            "alwaysModifiedRegs": always_m[:12],
            "sometimesModifiedRegs": sometimes_m[:12],
            "vpcBehavior": vbeh,
            "isVmBranch": vbeh in {"loop_or_backward_branch", "conditional_branch", "unconditional_jump"},
        }

    if top_vpc_stride != 0 and len(vpc_hits) >= 2:
        leaders: set[int] = set()
        if ev_vpcs[0] is not None:
            leaders.add(ev_vpcs[0])
        branch_src_vpcs: set[int] = set()
        for (v0, v1, _h_pc) in non_seq_edges:
            leaders.add(v1)
            branch_src_vpcs.add(v0)
            exp_ft = vpc_expected_next.get(v0, v0 + top_vpc_stride)
            if exp_ft in vpc_hits:
                leaders.add(exp_ft)
        ordered_vpcs = sorted(vpc_hits.keys(), reverse=(top_vpc_stride < 0))
        for i_v in range(1, len(ordered_vpcs)):
            prev_v = ordered_vpcs[i_v - 1]
            exp_nxt = vpc_expected_next.get(prev_v, prev_v + top_vpc_stride)
            if ordered_vpcs[i_v] != exp_nxt:
                leaders.add(ordered_vpcs[i_v])

        blocks_raw: list[list[int]] = []
        cur_blk: list[int] = []
        for v in ordered_vpcs:
            if cur_blk:
                exp_nxt = vpc_expected_next.get(cur_blk[-1], cur_blk[-1] + top_vpc_stride)
                if v in leaders or v != exp_nxt:
                    blocks_raw.append(cur_blk)
                    cur_blk = [v]
                else:
                    cur_blk.append(v)
            else:
                cur_blk.append(v)
            if v in branch_src_vpcs:
                blocks_raw.append(cur_blk)
                cur_blk = []
        if cur_blk:
            blocks_raw.append(cur_blk)

        start_to_bid = {blk[0]: f"VB{bi:02d}" for bi, blk in enumerate(blocks_raw)}
        blk_of_vpc: dict[int, int] = {}
        for bi, blk in enumerate(blocks_raw):
            for v in blk:
                blk_of_vpc[v] = bi
        blk_succs: dict[int, set[str]] = {bi: set() for bi in range(len(blocks_raw))}
        for idx in range(len(ev_vpcs) - 1):
            v0, v1 = ev_vpcs[idx], ev_vpcs[idx + 1]
            if v0 is None or v1 is None:
                continue
            b0, b1 = blk_of_vpc.get(v0), blk_of_vpc.get(v1)
            if b0 is not None and b1 is not None and (b0 != b1 or v1 <= v0):
                blk_succs[b0].add(start_to_bid[blocks_raw[b1][0]])

        vblocks_out = [
            {
                "blockId": f"VB{bi:02d}",
                "startVpc": hex(blk[0]),
                "endVpc": hex(blk[-1]),
                "insnCount": len(blk),
                "entryHits": vpc_hits[blk[0]],
                "succs": sorted(blk_succs[bi]),
                "vpcs": [hex(v) for v in blk[:128]],
            }
            for bi, blk in enumerate(blocks_raw[:64])
        ]
        edges_out = [
            {
                "fromVpc": hex(v0),
                "toVpc": hex(v1),
                "handlerPc": h_pc,
                "kind": "loop_backedge" if v1 <= v0 else "forward_jump",
                "count": cnt,
            }
            for (v0, v1, h_pc), cnt in sorted(non_seq_edges.items(), key=lambda kv: -kv[1])[:64]
        ]
        vm_branch_handlers = sorted(h for h, info in handler_reg_deltas.items() if info["isVmBranch"])
        virtual_cfg = {
            "vpcReg": top_vpc_reg,
            "stride": top_vpc_stride,
            "variableLength": is_varlen_vm,
            **({"perHandlerStride": per_handler_stride} if is_varlen_vm else {}),
            "uniqueVpcs": len(vpc_hits),
            "blockCount": len(blocks_raw),
            "branchEdgeCount": len(non_seq_edges),
            "loopBackEdges": sum(1 for (v0, v1, _) in non_seq_edges if (v1 <= v0 if top_vpc_stride > 0 else v1 >= v0)),
            "vmBranchHandlers": vm_branch_handlers,
            "blocks": vblocks_out,
            "edges": edges_out,
        }

    if top_vpc_stride >= 1:
        word_samples: list[tuple[int, bytes, str]] = []
        for v_addr in sorted(vpc_meta.keys()):
            h_pc, v_hex = vpc_meta[v_addr]
            if not v_hex:
                continue
            try:
                raw_w = bytes.fromhex(v_hex)[:top_vpc_stride]
            except ValueError:
                continue
            if len(raw_w) >= top_vpc_stride:
                word_samples.append((v_addr, raw_w, h_pc))
        if len(word_samples) >= 4:
            uniq_h_in_words = len({h for _, _, h in word_samples})
            best_field: dict[str, Any] | None = None
            best_score = -1.0
            for width in (1, 2):
                if width > top_vpc_stride:
                    continue
                for off in range(0, top_vpc_stride - width + 1, width):
                    val_to_h: dict[int, Counter[str]] = {}
                    for _, wbytes, h_pc in word_samples:
                        val = wbytes[off] if width == 1 else int.from_bytes(wbytes[off:off + 2], "little")
                        val_to_h.setdefault(val, Counter())[h_pc] += 1
                    consistent = sum(cnts.most_common(1)[0][1] for cnts in val_to_h.values())
                    purity = consistent / len(word_samples)
                    n_vals = len(val_to_h)
                    if n_vals < min(uniq_h_in_words, 2):
                        continue
                    ratio_pen = min(1.0, uniq_h_in_words / max(1, n_vals))
                    score = purity * 0.75 + ratio_pen * 0.20 + (0.04 if off == 0 else 0.0) + (0.01 if width == 1 else 0.0)
                    if score > best_score:
                        best_score = score
                        best_field = {
                            "offset": off,
                            "width": width,
                            "endian": "le",
                            "purity": round(purity, 3),
                            "distinctOpcodeValues": n_vals,
                            "uniqueHandlers": uniq_h_in_words,
                            "opcodeToHandler": {
                                hex(val): cnts.most_common(1)[0][0]
                                for val, cnts in sorted(val_to_h.items())[:128]
                            },
                        }
            # Detect rolling-key / encrypted bytecode even when every sample happened to have a
            # distinct encrypted byte (1-to-1 accidental purity == 1.0 overfitting!):
            # plaintext opcode fields have distinctOpcodeValues close to uniqueHandlers.
            overfit_encrypted = (
                best_field is not None
                and uniq_h_in_words >= 3
                and best_field["distinctOpcodeValues"] > max(int(uniq_h_in_words * 1.45), uniq_h_in_words + 3)
                and best_field["distinctOpcodeValues"] * 10 >= len(word_samples) * 8
            )
            if best_field is not None and best_field["purity"] >= 0.85 and not overfit_encrypted:
                by_h: dict[str, list[bytes]] = {}
                for _, wb_s, h_pc in word_samples:
                    by_h.setdefault(h_pc, []).append(wb_s)
                op_lo, op_hi = best_field["offset"], best_field["offset"] + best_field["width"]
                operand_offs = [
                    b_off
                    for b_off in range(top_vpc_stride)
                    if not (op_lo <= b_off < op_hi)
                    and any(len({w[b_off] for w in grp}) > 1 for grp in by_h.values() if len(grp) >= 2)
                ]
                bytecode_format = {
                    "strideBytes": top_vpc_stride,
                    "encryptedOrRollingKey": False,
                    "sampledUniqueInstructions": len(word_samples),
                    "opcodeField": best_field,
                    "operandByteOffsets": operand_offs,
                }
            elif best_field is not None:
                # Encrypted / rolling-key bytecode: raw byte purity < 0.85, preserve dynamic handler map
                bytecode_format = {
                    "strideBytes": top_vpc_stride,
                    "encryptedOrRollingKey": True,
                    "sampledUniqueInstructions": len(word_samples),
                    "rawBestPurity": best_field["purity"],
                    "opcodeField": {
                        "offset": best_field["offset"],
                        "width": best_field["width"],
                        "endian": "le",
                        "purity": best_field["purity"],
                        "distinctOpcodeValues": best_field["distinctOpcodeValues"],
                        "uniqueHandlers": uniq_h_in_words,
                        "opcodeToHandler": {},
                    },
                    "operandByteOffsets": [],
                }

    return handler_reg_deltas, virtual_cfg, bytecode_format


def build_virtual_disasm_and_pseudo_c(
    *,
    primary_pc: str,
    primary_events: list[tuple[str, list[int] | None, int | None, str | None, int]] | None,
    top_vpc_idx: int | None,
    virtual_cfg: dict[str, Any] | None,
    bytecode_format: dict[str, Any] | None,
    handler_isa_table: list[dict[str, Any]],
    handler_lifted_effects: dict[str, list[dict[str, Any]]],
    prelude_decoded_fields: dict[str, tuple[Any, ...]],
    detected_vrf_reg: str | None,
    detected_vrf_shift: int,
    detected_vsp_reg: str | None = None,
    detected_vsp_elem_bytes: int = 8,
    vm_ctx_regs: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Emit structured `virtualDisassembly` rows and compilable-style `virtualPseudoC` listing."""
    virtual_disasm: list[dict[str, Any]] = []
    protected_operand_regs: set[str] = set(vm_ctx_regs or ())
    if detected_vrf_reg and detected_vrf_reg != "sp":
        protected_operand_regs.add(detected_vrf_reg)
    if detected_vsp_reg and detected_vsp_reg != "sp":
        protected_operand_regs.add(detected_vsp_reg)
    if top_vpc_idx is not None:
        protected_operand_regs.add(f"x{top_vpc_idx}")
    is_encrypted_bc = bool(bytecode_format and bytecode_format.get("encryptedOrRollingKey"))
    vpc_to_regs_first: dict[int, list[int]] = {}
    for ev in (primary_events or ()):
        _hpc, rg_e, va_e, _vh, vp_e = ev
        v_i = va_e if va_e is not None else ((rg_e[top_vpc_idx] - vp_e) if (top_vpc_idx is not None and rg_e is not None) else None)
        if v_i is not None and rg_e is not None and v_i not in vpc_to_regs_first:
            vpc_to_regs_first[v_i] = rg_e
    field_to_reg_pre: dict[tuple[int, int, int, int | None], int] = {
        (node[1], node[2], node[3], node[4]): int(reg[1:])
        for reg, node in prelude_decoded_fields.items()
        if node[0] == "field" and reg.startswith("x") and reg[1:].isdigit()
    }
    expr_to_reg_pre: dict[tuple[Any, ...], int] = {
        node: int(reg[1:])
        for reg, node in prelude_decoded_fields.items()
        if node[0] != "field" and reg.startswith("x") and reg[1:].isdigit()
    }

    if bytecode_format is not None and primary_events:
        h_lookup = {h["handlerPc"]: h for h in handler_isa_table}
        op_f = bytecode_format["opcodeField"]
        stride_b = bytecode_format["strideBytes"]
        is_varlen_bc = bool(virtual_cfg and virtual_cfg.get("variableLength"))
        per_h_stride = (virtual_cfg.get("perHandlerStride") or {}) if virtual_cfg else {}
        seen_v: dict[int, tuple[str, str, int]] = {}
        for ev in primary_events:
            h_pc_e, _rg, v_addr_e, v_hex_e, _vp = ev
            if v_addr_e is None or not v_hex_e:
                continue
            prev_cnt = seen_v[v_addr_e][2] if v_addr_e in seen_v else 0
            seen_v[v_addr_e] = (h_pc_e, v_hex_e, prev_cnt + 1)
        for v_addr_e in sorted(seen_v.keys())[:128]:
            h_pc_e, v_hex_e, h_cnt = seen_v[v_addr_e]
            want_len = max(stride_b, int(per_h_stride.get(h_pc_e, 0))) if is_varlen_bc else stride_b
            if is_varlen_bc and want_len < 16:
                want_len = max(want_len, 8)
            try:
                raw_all = bytes.fromhex(v_hex_e)
                raw_w = raw_all[:want_len] if len(raw_all) >= want_len else raw_all
            except ValueError:
                continue
            if len(raw_w) < stride_b:
                continue
            off_f, wid_f = op_f["offset"], op_f["width"]
            op_val = raw_w[off_f] if wid_f == 1 else int.from_bytes(raw_w[off_f:off_f + 2], "little")
            hi_obj = h_lookup.get(h_pc_e) or {}
            entry_vd: dict[str, Any] = {
                "vpcAddr": hex(v_addr_e),
                "opcode": hex(op_val) if not is_encrypted_bc else f"enc:{hex(op_val)}",
                "wordHex": raw_w.hex(),
                "handlerId": hi_obj.get("handlerId"),
                "handlerPc": h_pc_e,
                "semantic": hi_obj.get("inferredSemantic", "unknown"),
                "vmOpHint": hi_obj.get("vmOpHint", "vm_unknown"),
                "vpcBehavior": hi_obj.get("vpcBehavior", "unknown"),
                "hits": h_cnt,
            }
            l_effs = handler_lifted_effects.get(h_pc_e)
            if l_effs:
                if is_encrypted_bc and v_addr_e in vpc_to_regs_first:
                    entry_vd["decryptedFromRegs"] = True
                    entry_vd["liftedStmt"] = "; ".join(
                        _render_lifted_effect(
                            ef,
                            regs_v=vpc_to_regs_first[v_addr_e],
                            field_to_reg=field_to_reg_pre,
                            subst_operand_regs=True,
                            protected_regs=protected_operand_regs,
                            expr_to_reg=expr_to_reg_pre,
                        )
                        for ef in l_effs[:3]
                    )
                elif not is_encrypted_bc:
                    entry_vd["liftedStmt"] = "; ".join(_render_lifted_effect(ef, raw_w=raw_w) for ef in l_effs[:3])
            virtual_disasm.append(entry_vd)

    virtual_pseudo_c: list[str] = []
    if virtual_cfg is None:
        return virtual_disasm, virtual_pseudo_c

    vdis_by_vpc = {int(d["vpcAddr"], 16): d for d in virtual_disasm}
    h_by_pc = {h["handlerPc"]: h for h in handler_isa_table}
    edges_by_from: dict[int, list[dict[str, Any]]] = {}
    loop_targets: set[int] = set()
    for ed in virtual_cfg.get("edges") or ():
        fv, tv = int(ed["fromVpc"], 16), int(ed["toVpc"], 16)
        edges_by_from.setdefault(fv, []).append(ed)
        if ed.get("kind") == "loop_backedge":
            loop_targets.add(tv)
    start_to_bid = {int(b["startVpc"], 16): b["blockId"] for b in virtual_cfg.get("blocks") or ()}
    stride_c = virtual_cfg["stride"]
    vpc_to_hpc: dict[int, str] = {}
    vpc_to_regs: dict[int, list[int]] = {}
    for ev in (primary_events or ()):
        h_pc_e, rg_e, va_e, _vh_e, vp_e = ev
        v_i = va_e if va_e is not None else ((rg_e[top_vpc_idx] - vp_e) if (top_vpc_idx is not None and rg_e is not None) else None)
        if v_i is not None and v_i not in vpc_to_hpc:
            vpc_to_hpc[v_i] = h_pc_e
            if rg_e is not None:
                vpc_to_regs[v_i] = rg_e
    field_to_reg: dict[tuple[int, int, int, int | None], int] = {
        (node[1], node[2], node[3], node[4]): int(reg[1:])
        for reg, node in prelude_decoded_fields.items()
        if node[0] == "field" and reg.startswith("x") and reg[1:].isdigit()
    }

    lifted_count = len(handler_lifted_effects)
    has_lifted = lifted_count > 0
    vrf_note = f", vrf={detected_vrf_reg}" if detected_vrf_reg else ""
    vsp_note = f", vsp={detected_vsp_reg}" if detected_vsp_reg else ""
    slot_bits = (detected_vsp_elem_bytes * 8) if (detected_vsp_reg and not detected_vrf_reg) else (8 << detected_vrf_shift)
    vr_c_type = "uint32_t" if slot_bits == 32 else "uint64_t"
    virtual_pseudo_c.append(
        f"// Auto-devirtualized VM program (dispatcher={primary_pc}, vpc={virtual_cfg['vpcReg']}{vrf_note}{vsp_note}, stride={stride_c}B, lifted={lifted_count}/{len(handler_isa_table)})"
    )
    if has_lifted:
        virtual_pseudo_c.append("static inline uint64_t rol64(uint64_t x, unsigned n) { n &= 63; return n ? ((x << n) | (x >> (64 - n))) : x; }")
        virtual_pseudo_c.append("static inline uint64_t ror64(uint64_t x, unsigned n) { n &= 63; return n ? ((x >> n) | (x << (64 - n))) : x; }")
        if slot_bits == 32:
            virtual_pseudo_c.append("static inline uint32_t rol32(uint32_t x, unsigned n) { n &= 31; return n ? ((x << n) | (x >> (32 - n))) : x; }")
            virtual_pseudo_c.append("static inline uint32_t ror32(uint32_t x, unsigned n) { n &= 31; return n ? ((x >> n) | (x << (32 - n))) : x; }")
        sig_params = ["void *vm_state"]
        if detected_vrf_reg or not detected_vsp_reg:
            sig_params.append(f"{vr_c_type} *vr")
        if detected_vsp_reg:
            vsp_c_type = "uint32_t" if detected_vsp_elem_bytes == 4 else "uint64_t"
            sig_params.append(f"{vsp_c_type} *vsp")
        virtual_pseudo_c.append(f"{vr_c_type} vm_program_devirt({', '.join(sig_params)}) {{")
    else:
        virtual_pseudo_c.append("void vm_program_devirt(void *vm_state) {")

    temp_counter = [0]
    for blk in (virtual_cfg.get("blocks") or ())[:32]:
        b_lo = int(blk["startVpc"], 16)
        b_hi = int(blk["endVpc"], 16)
        loop_note = " /* LOOP HEADER */" if b_lo in loop_targets else ""
        virtual_pseudo_c.append(f"{blk['blockId']}:{loop_note}  // {blk['startVpc']}..{blk['endVpc']} (insns={blk['insnCount']}, hits={blk['entryHits']})")
        # Iterate exact observed VPCs (supports variable-length bytecode & negative-stride VMs without skipping or fabricating VPCs)
        blk_vpcs = [int(v, 16) for v in blk.get("vpcs") or ()]
        if not blk_vpcs:
            if stride_c > 0:
                blk_vpcs = list(range(b_lo, b_hi + 1, stride_c))
            elif stride_c < 0:
                blk_vpcs = list(range(b_lo, b_hi - 1, stride_c))
            else:
                blk_vpcs = [b_lo]
        for cur_v in blk_vpcs:
            if len(virtual_pseudo_c) >= 240:
                break
            vd = vdis_by_vpc.get(cur_v)
            edge_list = edges_by_from.get(cur_v)
            # For encrypted/rolling-key bytecode, bypass raw encrypted bytes and render from decrypted dispatch registers
            if vd is not None and not is_encrypted_bc:
                raw_b = bytes.fromhex(vd["wordHex"])
                l_effs = handler_lifted_effects.get(vd["handlerPc"])
                if l_effs:
                    tgt_bid = start_to_bid.get(int(edge_list[0]["toVpc"], 16), edge_list[0]["toVpc"]) if edge_list else None
                    stmt = "; ".join(
                        _render_lifted_effect(ef, raw_w=raw_b, branch_target_bid=tgt_bid, decompose_temps=temp_counter, temp_c_type=vr_c_type)
                        for ef in l_effs[:3]
                    )
                    if edge_list:
                        ed0 = edge_list[0]
                        virtual_pseudo_c.append(f"    {stmt};  // {ed0['kind']} x{ed0['count']} @ {hex(cur_v)}")
                    else:
                        virtual_pseudo_c.append(f"    {stmt};  // {vd['handlerId']} op={vd['opcode']} @ {hex(cur_v)}")
                else:
                    args_str = ""
                    if bytecode_format is not None:
                        op_offs = bytecode_format.get("operandByteOffsets") or []
                        small_ops = [f"b{o}=0x{raw_b[o]:02x}" for o in op_offs if o < 8 and o < len(raw_b) and raw_b[o] != 0]
                        imm_val = int.from_bytes(raw_b[8:16], "little") if len(raw_b) >= 16 else 0
                        if imm_val:
                            small_ops.append(f"imm={hex(imm_val)}")
                        args_str = ", ".join(small_ops)
                    op_label = f"{vd['vmOpHint']}_{vd['handlerId']}"
                    if edge_list:
                        ed0 = edge_list[0]
                        tgt_bid = start_to_bid.get(int(ed0["toVpc"], 16), ed0["toVpc"])
                        virtual_pseudo_c.append(f"    if ({op_label}({args_str})) goto {tgt_bid};  // {ed0['kind']} x{ed0['count']} @ {hex(cur_v)}")
                    else:
                        virtual_pseudo_c.append(f"    {op_label}({args_str});  // op={vd['opcode']} @ {hex(cur_v)}")
            else:
                h_pc_v = vpc_to_hpc.get(cur_v) or (vd["handlerPc"] if vd is not None else None)
                hi_v = h_by_pc.get(h_pc_v or "") or {}
                l_effs_r = handler_lifted_effects.get(h_pc_v or "")
                rg_v = vpc_to_regs.get(cur_v)
                enc_tag = " [decrypted-regs]" if is_encrypted_bc else ""
                if l_effs_r and rg_v is not None and (field_to_reg or detected_vsp_reg or is_encrypted_bc):
                    tgt_bid = start_to_bid.get(int(edge_list[0]["toVpc"], 16), edge_list[0]["toVpc"]) if edge_list else None
                    stmt = "; ".join(
                        _render_lifted_effect(
                            ef,
                            regs_v=rg_v,
                            field_to_reg=field_to_reg,
                            branch_target_bid=tgt_bid,
                            decompose_temps=temp_counter,
                            temp_c_type=vr_c_type,
                            subst_operand_regs=is_encrypted_bc,
                            protected_regs=protected_operand_regs,
                            expr_to_reg=expr_to_reg_pre,
                        )
                        for ef in l_effs_r[:3]
                    )
                    if edge_list:
                        ed0 = edge_list[0]
                        virtual_pseudo_c.append(f"    {stmt};  // {ed0['kind']} x{ed0['count']} @ {hex(cur_v)}{enc_tag}")
                    else:
                        virtual_pseudo_c.append(f"    {stmt};  // {hi_v.get('handlerId', 'H?')} @ {hex(cur_v)}{enc_tag}")
                else:
                    op_label = f"{hi_v.get('vmOpHint', 'vm_op')}_{hi_v.get('handlerId', 'H?')}"
                    l_sem_note = f" [{hi_v['liftedSemantics']}]" if hi_v.get("liftedSemantics") else ""
                    if edge_list:
                        ed0 = edge_list[0]
                        tgt_bid = start_to_bid.get(int(ed0["toVpc"], 16), ed0["toVpc"])
                        virtual_pseudo_c.append(f"    if ({op_label}()) goto {tgt_bid};  // {ed0['kind']} x{ed0['count']} @ {hex(cur_v)}{enc_tag}{l_sem_note}")
                    else:
                        virtual_pseudo_c.append(f"    {op_label}();  // @ {hex(cur_v)}{enc_tag}{l_sem_note}")
        if blk.get("succs") and not edges_by_from.get(b_hi):
            virtual_pseudo_c.append(f"    goto {blk['succs'][0]};")
    virtual_pseudo_c.append("}")
    return virtual_disasm, virtual_pseudo_c
