"""PC-side VMP trace orchestrator, skeleton/CFG/bytecode profiler & unified public façade.

Submodules:
- `trace_io.py`:         ARM64 token canonicalization & streaming JSONL trace loader
- `trace_slicer.py`:     Memory-aware backward taint slicer (`slice_trace_rows`) & diff (`diff_trace_rows`)
- `ssa_expr.py`:         Symbolic SSA AST, linear-MBA simplifier & `lift_trace_slice`
- `vm_handler_lifter.py`: Dispatcher-prelude decoder & symbolic VM handler lifter
- `tracedb.py`:          xdec-compatible TraceDB exporter (`export_tracedb`), `merge_tracedbs` & IDA/Ghidra scripts
"""
from __future__ import annotations

import math
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from .ssa_expr import (
    _MASK32,
    _MASK64,
    _apply_shift_mod,
    _bin_e,
    _collect_syms_consts,
    _const_e,
    _expr_size,
    _fmt_expr,
    _match_twice,
    _pair_set,
    _parse_arm_operand,
    _sym_e,
    _un_e,
    lift_trace_slice,
)
from .trace_io import (
    _CANON_REG_RE,
    _CANON_VEC_RE,
    _CRYPTO_OP_RE,
    _FLAG_ALU_SET_RE,
    _FLAG_ONLY_SET_RE,
    _FLAG_READ_RE,
    _HARMLESS_RE,
    _INDIRECT_BRANCH_RE,
    _INVERT_COND,
    _LOAD_RE,
    _LR_WRITE_RE,
    _REG_TOKEN_RE,
    _RET_OP_RE,
    _SIGNED_CONDS,
    _SIMD_CRYPTO_OP_RE,
    _STORE_RE,
    _SUPPORTED_ALU_RE,
    _VEC_TOKEN_RE,
    _canon_reg,
    _dispatcher_rank_key,
    _extract_regs,
    _hex64,
    _is_lr_compute_insn,
    _is_valid_reg,
    _is_zero_reg,
    _iter_rows,
    _parse_int_addr,
    _resolve_indirect_target_from_regs,
    load_trace_file,
    load_trace_iter,
    normalize_trace_row,
)
from .trace_slicer import (
    _add_bytes,
    _clear_bytes,
    _merge_byte_ranges,
    _overlaps_bytes,
    diff_trace_rows,
    slice_trace_rows,
)
from .tracedb import (
    _write_tracedb_disasm_scripts,
    export_tracedb,
    merge_tracedbs,
)
from .vm_devirt import (
    build_virtual_disasm_and_pseudo_c,
    detect_cmp_tree_dispatchers,
    reconstruct_virtual_cfg_and_format,
)
from .vm_handler_lifter import (
    _COND_TO_C,
    _classify_handler_semantics,
    _detect_vm_storage_layout,
    _detect_vrf_layout,
    _disasm_dispatcher_prelude,
    _disasm_handler_from_image,
    _fold_field_bitop,
    _format_field_label,
    _infer_lifted_op_hint,
    _lift_vm_handler_body,
    _load_store_width_bytes,
    _make_field_e,
    _parse_mem_bracket,
    _render_lifted_effect,
    _split_arm_ops,
    _vm_expr_fmt,
    _vm_expr_subst,
    _vm_expr_subst_from_regs,
)


def _classify_table_span(span: int) -> str:
    if 192 <= span <= 320:
        return "~256B (S-box / byte-table candidate)"
    if 900 <= span <= 1280:
        return "~1KB (single T-table / 256x32b LUT candidate)"
    if 3500 <= span <= 4608:
        return "~4KB (4xT-table / AES lookup-table candidate)"
    if 4608 < span <= 524288:
        return f"{span}B (large / white-box LUT candidate)"
    return f"{span}B (read-only lookup table candidate)"


_PLT_STUB_SECTIONS = {".plt", ".plt.sec", "__stubs", "__auth_stubs", "__objc_stubs"}


def _classify_compact_pc_from_binary(img_obj: Any, pc_va: int, slide: int) -> str | None:
    """Inspect a candidate dispatcher PC in a loaded ARM64 binary to exclude `ret` and PLT stubs.

    Returns:
      - `"plt"`: PC lies inside `.plt`/`.plt.sec`/`__stubs`/`__auth_stubs`/`__objc_stubs`
      - `"x30-ret-table"`: `ret` preceded by an `x30` table computation (genuine dispatcher — keep!)
      - `"ret"`: ordinary function return (`ret`/`ret xN`/`retaa`/`retab`) — exclude!
      - `None`: indirect branch or other instruction (keep as candidate)
    """
    if img_obj is None:
        return None
    fva = pc_va - slide if (slide and pc_va >= slide) else pc_va
    if img_obj.va_to_off(fva) is None and fva >= 0x1_0000_0000 and img_obj.va_to_off(fva - 0x1_0000_0000) is not None:
        fva -= 0x1_0000_0000
    sec = img_obj.section_of(fva)
    if sec is not None and sec.name in _PLT_STUB_SECTIONS:
        return "plt"
    raw4 = img_obj.read_va(fva, 4)
    if not raw4 or len(raw4) < 4:
        return None
    w = int.from_bytes(raw4, "little")
    # ARM64 ret / ret xN: 1101011 0010 11111 000000 Rn 00000 (0xD65F0000 mask 0xFFFFFC1F)
    # ARM64 retaa (0xD65F0BFF) / retab (0xD65F0FFF)
    is_ret_word = ((w & 0xFFFFFC1F) == 0xD65F0000) or (w in (0xD65F0BFF, 0xD65F0FFF))
    if not is_ret_word:
        return None
    # Distinguish Meituan-style `x30`-return-table dispatcher (`add/sub x30, x30, ...` right before `ret`)
    # from ordinary function returns (`ret` returning to dozens of `bl` callsites).
    pre_raw = img_obj.read_va(fva - 12, 12) if fva >= 12 else None
    if pre_raw and len(pre_raw) == 12:
        for off_p in (0, 4, 8):
            pw = int.from_bytes(pre_raw[off_p : off_p + 4], "little")
            # ADD/ADDS/SUB/SUBS (extended/shifted/imm) writing X30 (Rd == 30) with Rn == 30:
            # Bits [4:0] == 30 (Rd=x30) and [9:5] == 30 (Rn=x30) and opcode in add/sub family
            if (pw & 0x1F) == 30 and ((pw >> 5) & 0x1F) == 30:
                op_hi = (pw >> 24) & 0xFF
                if op_hi in (0x8B, 0xAB, 0xCB, 0xEB, 0x91, 0xB1, 0xD1, 0xF1):
                    return "x30-ret-table"
    return "ret"


def analyze_vmp_rows(
    rows: list[dict[str, Any]],
    *,
    max_preview: int = 64,
    binary_path: str | Path | None = None,
    module_base: int | str = 0,
) -> dict[str, Any]:
    dispatchers: dict[str, dict[str, Any]] = {}
    compact_edges: dict[str, dict[str, Any]] = {}
    pages: dict[int, dict[str, Any]] = {}
    total_reads = 0
    total_writes = 0
    total_crypto = 0
    edge_rows = 0
    dispatcher_rows = 0
    compact_rows = 0
    full_rows = 0

    if rows:
        bucket_size = max(1, math.ceil(len(rows) / 16))
        bucket_count = math.ceil(len(rows) / bucket_size)
        windows = [
            {
                "window": bi,
                "startSeq": rows[bi * bucket_size]["seq"],
                "endSeq": rows[min(len(rows) - 1, (bi + 1) * bucket_size - 1)]["seq"],
                "totalInsns": 0,
                "cryptoOps": 0,
                "indirectBranches": 0,
                "memReads": 0,
                "memWrites": 0,
            }
            for bi in range(bucket_count)
        ]
    else:
        bucket_size = 1
        bucket_count = 1
        windows = [
            {
                "window": 0,
                "startSeq": 0,
                "endSeq": 0,
                "totalInsns": 0,
                "cryptoOps": 0,
                "indirectBranches": 0,
                "memReads": 0,
                "memWrites": 0,
            }
        ]

    def _rec_disp(target_map: dict[str, dict[str, Any]], src_pc: str, insn: str, kind: str, seq_v: int, dst_pc: str) -> dict[str, Any]:
        d = target_map.get(src_pc)
        if d is None:
            d = {"insn": insn, "kind": kind, "hits": 0, "targets": {}, "seqs": []}
            target_map[src_pc] = d
        d["hits"] += 1
        if len(d["targets"]) < 4096 or dst_pc in d["targets"]:
            d["targets"][dst_pc] = d["targets"].get(dst_pc, 0) + 1
        if len(d["seqs"]) < 256:
            d["seqs"].append((seq_v, dst_pc))
        return d

    for i, row in enumerate(rows):
        win = windows[min(bucket_count - 1, i // bucket_size)]
        win["totalInsns"] += 1

        # 1. Explicit dispatcher snapshot row (dispatchPc + handlerPc)
        if row.get("dispatchPc") and row.get("handlerPc"):
            dispatcher_rows += 1
            win["indirectBranches"] += 1
            _rec_disp(dispatchers, row["dispatchPc"], "dispatcher-hook", "dispatcher-hook", row["seq"], row["handlerPc"])
            continue

        # 2. Explicit edge row (from + to, empty text)
        if row.get("from") and row.get("to"):
            if _parse_int_addr(row["from"]) == 0:
                continue
            edge_rows += 1
            d = _rec_disp(compact_edges, row["from"], "edge", "edge", row["seq"], row["to"])
            if len(d["targets"]) >= 2:
                win["indirectBranches"] += 1
            continue

        text_s = (row.get("text") or "").strip()
        # 3. Compact PC-only row (empty text): detect non-sequential jumps
        if not text_s:
            compact_rows += 1
            if i > 0 and not rows[i - 1].get("from"):
                prev_pc_i = _parse_int_addr(rows[i - 1]["addr"])
                cur_pc_i = _parse_int_addr(row["addr"])
                if prev_pc_i + 4 != cur_pc_i:
                    d = _rec_disp(compact_edges, rows[i - 1]["addr"], "compact-jump", "compact-jump", rows[i - 1]["seq"], row["addr"])
                    if len(d["targets"]) >= 2:
                        win["indirectBranches"] += 1
            continue

        # 4. Full disassembled instruction row
        full_rows += 1
        parts = text_s.split()
        mnem = parts[0].lower() if parts else ""

        if _CRYPTO_OP_RE.match(mnem):
            total_crypto += 1
            win["cryptoOps"] += 1
        is_x30_ret_dispatch = False
        if _RET_OP_RE.match(mnem) and i > 0:
            # Detect Meituan-style x30-relative inline jump-table dispatcher (`add x30, x30, wN, uxtw; ...; ret`)
            for back in range(max(0, i - 3), i):
                if _is_lr_compute_insn((rows[back].get("text") or "").strip().lower()):
                    is_x30_ret_dispatch = True
                    break
        is_sparse_ret = False
        if _RET_OP_RE.match(mnem) and not is_x30_ret_dispatch and isinstance(row.get("regs"), list) and len(row["regs"]) >= 31:
            cand_ret_tgt = _resolve_indirect_target_from_regs(text_s, row.get("regs"))
            if cand_ret_tgt is not None:
                if i + 1 < len(rows):
                    is_sparse_ret = _parse_int_addr(rows[i + 1]["addr"]) != _parse_int_addr(cand_ret_tgt)
                elif i > 0:
                    is_sparse_ret = rows[i]["addr"] in dispatchers
        if _INDIRECT_BRANCH_RE.match(mnem) or is_x30_ret_dispatch or is_sparse_ret:
            # Do NOT blacklist `br x16`/`br x17` by register name alone (OLLVM -ibr & VMP dispatchers
            # frequently use x16/x17); polymorphic filtering (`uniqueTargets >= 2`) excludes monomorphic PLT veneers.
            win["indirectBranches"] += 1
            reg_tgt = _resolve_indirect_target_from_regs(text_s, row.get("regs"))
            nxt = reg_tgt if reg_tgt is not None else (rows[i + 1]["addr"] if i + 1 < len(rows) else None)
            if nxt is not None:
                _rec_disp(
                    dispatchers,
                    row["addr"],
                    text_s,
                    "x30-ret-table" if is_x30_ret_dispatch else ("indirect-reg-snapshot" if reg_tgt is not None else "indirect-branch"),
                    row["seq"],
                    nxt,
                )

        for acc in row.get("mem") or []:
            addr = _parse_int_addr(acc["addr"])
            size = max(1, int(acc.get("size", 1) or 1))
            page_base = addr & ~0xFFF
            p = pages.get(page_base)
            if p is None:
                p = {
                    "reads": 0, "writes": 0,
                    "min_addr": addr, "max_addr": addr + size - 1,
                    "read_offs": set(), "write_offs": set(),
                    "reader_pcs": {}, "writer_pcs": {},
                }
                pages[page_base] = p
            p["min_addr"] = min(p["min_addr"], addr)
            p["max_addr"] = max(p["max_addr"], addr + size - 1)
            off = addr - page_base
            if acc.get("op") in {"r", "rw"}:
                p["reads"] += 1
                total_reads += 1
                win["memReads"] += 1
                if len(p["read_offs"]) < 4096:
                    p["read_offs"].add(off)
                if len(p["reader_pcs"]) < 64 or row["addr"] in p["reader_pcs"]:
                    p["reader_pcs"][row["addr"]] = p["reader_pcs"].get(row["addr"], 0) + 1
            if acc.get("op") in {"w", "rw"}:
                p["writes"] += 1
                total_writes += 1
                win["memWrites"] += 1
                if len(p["write_offs"]) < 4096:
                    p["write_offs"].add(off)
                if len(p["writer_pcs"]) < 64 or row["addr"] in p["writer_pcs"]:
                    p["writer_pcs"][row["addr"]] = p["writer_pcs"].get(row["addr"], 0) + 1

    # Detect sparse / filtered PC traces (e.g. `only_at_pcs` hooks) so handler frequencies are not miscomputed
    is_filtered_sparse = False
    if len(rows) >= 4 and edge_rows == 0 and dispatcher_rows == 0:
        big_seq_gaps = sum(1 for k in range(1, len(rows)) if rows[k]["seq"] - rows[k - 1]["seq"] > 1)
        unique_addrs = len({r["addr"] for r in rows if r.get("addr")})
        non_seq_pcs = sum(
            1
            for k in range(1, len(rows))
            if _parse_int_addr(rows[k - 1]["addr"]) + 4 != _parse_int_addr(rows[k]["addr"])
        )
        if big_seq_gaps >= max(2, len(rows) // 3):
            is_filtered_sparse = True
        elif len(rows) >= 8 and unique_addrs <= 8 and non_seq_pcs >= int(0.8 * (len(rows) - 1)):
            is_filtered_sparse = True

    # Merge multi-target non-sequential transitions from edge/compact modes (provably indirect on ARM64)
    # Skip synthetic compact-jump merges on sparsely filtered PC traces (`only_at_pcs`) to avoid bogus frequencies.
    # When `binary_path` is provided, inspect candidate compact PCs to exclude ordinary `ret` & PLT stubs!
    compact_img_obj = None
    compact_slide = _parse_int_addr(module_base) if module_base else 0
    compact_filtered_non_disp = 0
    if binary_path and compact_edges:
        try:
            from .binary_vmp import load_binary
            compact_img_obj = load_binary(binary_path)
        except Exception:
            compact_img_obj = None

    if not (is_filtered_sparse and compact_rows > 0 and full_rows == 0):
        for src_pc, d in compact_edges.items():
            if len(d["targets"]) >= 2 and src_pc not in dispatchers:
                if compact_img_obj is not None and d.get("kind") in {"compact-jump", "edge"}:
                    cls_pc = _classify_compact_pc_from_binary(compact_img_obj, _parse_int_addr(src_pc), compact_slide)
                    if cls_pc in {"ret", "plt"}:
                        compact_filtered_non_disp += 1
                        continue
                    if cls_pc == "x30-ret-table":
                        d = {**d, "kind": "x30-ret-table", "insn": "ret (x30-ret-table)"}
                dispatchers[src_pc] = d

    all_indirect = sorted(
        (
            {
                "pc": pc,
                "insn": d["insn"],
                "kind": d.get("kind", "indirect-branch"),
                "hits": d["hits"],
                "uniqueTargets": len(d["targets"]),
                "likelyVmpDispatcher": (d["hits"] >= 4 and len(d["targets"]) >= 3) or (d["hits"] >= 8 and len(d["targets"]) >= 2),
                "topTargets": [
                    {"target": t, "hits": h}
                    for t, h in sorted(d["targets"].items(), key=lambda kv: -kv[1])[:24]
                ],
                "_seqs": d["seqs"],
            }
            for pc, d in dispatchers.items()
            # Filter out genuine monomorphic PLT veneers (`br x16`/`br x17` with 1 fixed target)
            if not (
                len(d["targets"]) <= 1
                and d["insn"].lower().startswith("br ")
                and d["insn"].lower().split()[1] in {"x16", "x17"}
            )
        ),
        key=lambda item: (-_dispatcher_rank_key(item["hits"], item["uniqueTargets"])[0], -_dispatcher_rank_key(item["hits"], item["uniqueTargets"])[1]),
    )

    prev_cap = max(8, min(int(max_preview), 256))
    seq_cap = min(prev_cap, 32)
    primary = next((d for d in all_indirect if d["likelyVmpDispatcher"]), None)
    folded: dict[str, Any] | None = None
    if primary is not None:
        seqs = primary["_seqs"]
        all_spans = [
            seqs[idx + 1][0] - seq
            for idx, (seq, _t) in enumerate(seqs)
            if idx + 1 < len(seqs) and (seqs[idx + 1][0] - seq) > 0
        ]
        transitions = [
            {
                "dispatchIndex": idx,
                "dispatchSeq": seq,
                "handlerPc": target,
                "insnsInHandler": (seqs[idx + 1][0] - seq) if idx + 1 < len(seqs) else None,
            }
            for idx, (seq, target) in enumerate(seqs[:seq_cap])
        ]
        folded = {
            "dispatcherPc": primary["pc"],
            "dispatcherInsn": primary["insn"],
            "totalDispatches": primary["hits"],
            "uniqueHandlers": primary["uniqueTargets"],
            "avgArmInsnsPerHandler": round(sum(all_spans) / len(all_spans), 1) if all_spans else None,
            "sequenceTruncated": len(seqs) > seq_cap,
            "sequencePreview": transitions,
        }

    def _top_pcs(pc_map: dict[str, int]) -> list[dict[str, Any]]:
        return [{"pc": pc, "count": cnt} for pc, cnt in sorted(pc_map.items(), key=lambda kv: -kv[1])[:8]]

    lut_candidates: list[dict[str, Any]] = []
    vm_state_candidates: list[dict[str, Any]] = []
    # Include both static RO pages (`writes == 0`) AND runtime-decrypted dynamic LUT pages
    # (`reads >= 16 && reads >= writes * 4 && len(read_offs) >= 8`).
    lut_page_bases = sorted(
        pb for pb, p in pages.items()
        if p["reads"] > 0 and (p["writes"] == 0 or (p["reads"] >= p["writes"] * 4 and len(p["read_offs"]) >= 8))
    )
    ro_clusters: list[dict[str, Any]] = []
    for pb in lut_page_bases:
        p = pages[pb]
        is_dyn = p["writes"] > 0
        if (
            ro_clusters
            and ro_clusters[-1]["dynamic"] == is_dyn
            and pb == ro_clusters[-1]["last_page"] + 0x1000
            and (p["max_addr"] - ro_clusters[-1]["min_addr"] + 1) <= 524288
        ):
            c = ro_clusters[-1]
            c["last_page"] = pb
            c["max_addr"] = max(c["max_addr"], p["max_addr"])
            c["reads"] += p["reads"]
            c["writes"] += p["writes"]
            c["unique_offsets"] += len(p["read_offs"])
            for pc, cnt in p["reader_pcs"].items():
                c["reader_pcs"][pc] = c["reader_pcs"].get(pc, 0) + cnt
        else:
            ro_clusters.append({
                "last_page": pb,
                "dynamic": is_dyn,
                "min_addr": p["min_addr"],
                "max_addr": p["max_addr"],
                "reads": p["reads"],
                "writes": p["writes"],
                "unique_offsets": len(p["read_offs"]),
                "reader_pcs": dict(p["reader_pcs"]),
            })
    for c in ro_clusters:
        span = int(c["max_addr"] - c["min_addr"] + 1)
        if c["reads"] >= 16 and c["unique_offsets"] >= 8 and span <= 524288:
            lut_candidates.append({
                "base": hex(c["min_addr"]),
                "end": hex(c["max_addr"] + 1),
                "spanBytes": span,
                "reads": c["reads"],
                "writes": c["writes"],
                "kind": "dynamic-rw" if c["dynamic"] else "static-ro",
                "uniqueOffsets": c["unique_offsets"],
                "hint": _classify_table_span(span),
                "topReaderPcs": _top_pcs(c["reader_pcs"]),
            })
    for p in pages.values():
        span = int(p["max_addr"] - p["min_addr"] + 1)
        if p["reads"] >= 8 and p["writes"] >= 8 and (len(p["read_offs"]) + len(p["write_offs"])) <= 1024:
            vm_state_candidates.append({
                "base": hex(p["min_addr"]),
                "end": hex(p["max_addr"] + 1),
                "spanBytes": span,
                "reads": p["reads"],
                "writes": p["writes"],
                "uniqueReadOffsets": len(p["read_offs"]),
                "uniqueWriteOffsets": len(p["write_offs"]),
                "topReaderPcs": _top_pcs(p["reader_pcs"]),
                "topWriterPcs": _top_pcs(p["writer_pcs"]),
            })
    lut_candidates.sort(key=lambda x: -x["reads"])
    vm_state_candidates.sort(key=lambda x: -(x["reads"] + x["writes"]))

    win_out = [
        {**w, "cryptoRatio": round(w["cryptoOps"] / w["totalInsns"], 3) if w["totalInsns"] else 0.0}
        for w in windows
    ]
    hotspots = sorted(
        (w for w in win_out if w["cryptoOps"] >= 4),
        key=lambda w: (-w["cryptoRatio"], -w["cryptoOps"]),
    )[:5]

    likely_dispatchers = [
        {k: v for k, v in d.items() if k != "_seqs"}
        for d in all_indirect if d["likelyVmpDispatcher"]
    ][:8]

    lut_ranges = [
        (_parse_int_addr(c["base"]), _parse_int_addr(c["end"]))
        for c in lut_candidates
    ]
    cmp_tree_raw = detect_cmp_tree_dispatchers(rows, lut_ranges=lut_ranges) if full_rows >= 24 else []
    cmp_tree_public = [
        {k: v for k, v in d.items() if not k.startswith("_")}
        for d in cmp_tree_raw
    ]
    seen_likely_pcs = {d["pc"] for d in likely_dispatchers}
    for ct in cmp_tree_public:
        if ct["pc"] not in seen_likely_pcs and len(likely_dispatchers) < 8:
            likely_dispatchers.append(ct)
            seen_likely_pcs.add(ct["pc"])

    if folded is None and cmp_tree_raw:
        ct0 = cmp_tree_raw[0]
        ct_seqs = ct0["_seqs"]
        ct_spans = [
            ct_seqs[idx + 1][0] - seq
            for idx, (seq, _t) in enumerate(ct_seqs)
            if idx + 1 < len(ct_seqs) and (ct_seqs[idx + 1][0] - seq) > 0
        ]
        folded = {
            "dispatcherPc": ct0["pc"],
            "dispatcherInsn": ct0["insn"],
            "dispatcherKind": "cmp-tree",
            "totalDispatches": ct0["hits"],
            "uniqueHandlers": ct0["uniqueTargets"],
            "avgArmInsnsPerHandler": round(sum(ct_spans) / len(ct_spans), 1) if ct_spans else None,
            "sequenceTruncated": len(ct_seqs) > seq_cap,
            "sequencePreview": [
                {
                    "dispatchIndex": idx,
                    "dispatchSeq": seq,
                    "handlerPc": target,
                    "insnsInHandler": (ct_seqs[idx + 1][0] - seq) if idx + 1 < len(ct_seqs) else None,
                }
                for idx, (seq, target) in enumerate(ct_seqs[:seq_cap])
            ],
        }

    indirect_likely_pcs = {d["pc"] for d in likely_dispatchers if d.get("kind") != "cmp-tree"}
    if indirect_likely_pcs:
        full_vm_stream = fold_vm_stream(rows, indirect_likely_pcs, max_steps=256, already_normalized=True)
    elif cmp_tree_raw:
        ct0 = cmp_tree_raw[0]
        ct_seqs = ct0["_seqs"]
        full_vm_stream = []
        for idx, (seq_v, h_pc) in enumerate(ct_seqs):
            span_i = (ct_seqs[idx + 1][0] - seq_v) if (idx + 1 < len(ct_seqs) and ct_seqs[idx + 1][0] > seq_v) else 1
            if (
                full_vm_stream
                and full_vm_stream[-1]["dispatchPc"] == ct0["pc"]
                and full_vm_stream[-1]["handlerPc"] == h_pc
            ):
                full_vm_stream[-1]["repeatCount"] += 1
                full_vm_stream[-1]["insnCount"] += span_i
            else:
                full_vm_stream.append({
                    "step": len(full_vm_stream),
                    "dispatchPc": ct0["pc"],
                    "handlerPc": h_pc,
                    "startSeq": seq_v,
                    "insnCount": span_i,
                    "memReads": 0,
                    "memWrites": 0,
                    "repeatCount": 1,
                })
                if len(full_vm_stream) >= 256:
                    break
    else:
        full_vm_stream = []
    vm_stream = full_vm_stream[:prev_cap]

    trace_kind = (
        "dispatcher"
        if dispatcher_rows > 0 and full_rows == 0
        else ("edge" if edge_rows > 0 and full_rows == 0 else ("compact" if compact_rows > 0 and full_rows == 0 else "full"))
    )

    out_vmp: dict[str, Any] = {
        "traceKind": trace_kind,
        "totalInstructions": len(rows),
        "hasMemoryTrace": (total_reads + total_writes) > 0,
        "totalMemReads": total_reads,
        "totalMemWrites": total_writes,
        "totalCryptoOps": total_crypto,
        "cryptoOpRatio": round(total_crypto / len(rows), 3) if rows else 0.0,
        "indirectBranches": [{k: v for k, v in d.items() if k != "_seqs"} for d in all_indirect[:16]],
        "cmpTreeDispatchers": cmp_tree_public,
        "likelyVmpDispatchers": likely_dispatchers,
        "foldedHandlers": folded,
        "vmStreamTotalSteps": len(full_vm_stream),
        "vmStreamTotalDispatches": sum(int(s.get("repeatCount", 1)) for s in full_vm_stream),
        "vmStreamTruncated": len(full_vm_stream) > prev_cap,
        "vmStream": vm_stream,
        "lookupTableCandidates": lut_candidates[:16],
        "vmStateRegionCandidates": vm_state_candidates[:16],
        "cryptoHotspots": hotspots,
        "windows": win_out,
    }
    if full_rows == 0 and len(rows) > 0:
        out_vmp["cryptoAnalysisSkippedReason"] = (
            f"{trace_kind} trace carries PC/edges only (no instruction text); "
            "use mode='full' or pass binary for crypto opcode analysis"
        )
    if compact_rows > 0 and full_rows == 0:
        if compact_img_obj is not None:
            out_vmp["compactFilteredNonDispatchers"] = compact_filtered_non_disp
        else:
            out_vmp["compactTraceNote"] = (
                "Compact PC-only trace without binary cannot distinguish function `ret` (returning to multiple `bl` "
                "callsites) or PLT stubs from indirect `br` VMP dispatchers; pass `binary` and `module_base`/`image_base` "
                "to filter `ret`/PLT sites."
            )
    if is_filtered_sparse:
        out_vmp["traceFilteredSparse"] = True
        out_vmp["traceFilteredSparseNote"] = (
            "Trace appears sparsely filtered (e.g. only_at_pcs); sequential transitions and "
            "handler frequency counts only reflect sampled PCs."
        )
    return out_vmp


def fold_vm_stream(
    raw_rows: list[dict[str, Any]],
    dispatcher_pcs: set[str],
    *,
    max_steps: int = 128,
    already_normalized: bool = False,
) -> list[dict[str, Any]]:
    """Compress raw ARM64 instruction trace into a compact handler-level logical VM op stream
    with run-length folding of tight repeated handler sequences (massively cuts AI token usage).
    """
    if not raw_rows or not dispatcher_pcs:
        return []
    rows = raw_rows if already_normalized else [normalize_trace_row(r, idx) for idx, r in enumerate(raw_rows)]
    norm_pcs = {p.lower() for p in dispatcher_pcs}
    steps: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None

    for i, r in enumerate(rows):
        dpc = (r.get("dispatchPc") or r.get("from") or "").lower()
        hpc = (r.get("handlerPc") or r.get("to") or "").lower()
        if dpc and hpc:
            if dpc in norm_pcs:
                if cur is not None:
                    cur["insnCount"] = max(1, int(r.get("seq", i)) - int(cur["startSeq"]))
                    steps.append(cur)
                cur = {
                    "dispatchPc": dpc,
                    "handlerPc": hpc,
                    "startSeq": r.get("seq", i),
                    "insnCount": 1,
                    "memReads": 0,
                    "memWrites": 0,
                    "repeatCount": 1,
                }
            continue
        pc = (r.get("addr") or "").lower()
        if pc in norm_pcs and i + 1 < len(rows):
            if cur is not None:
                steps.append(cur)
            nxt = rows[i + 1]
            cur = {
                "dispatchPc": pc,
                "handlerPc": (nxt.get("addr") or "").lower(),
                "startSeq": r.get("seq", i),
                "insnCount": 0,
                "memReads": 0,
                "memWrites": 0,
                "repeatCount": 1,
            }
            continue
        if cur is not None:
            cur["insnCount"] += 1
            for m in r.get("mem") or ():
                if m.get("op") == "w":
                    cur["memWrites"] += 1
                else:
                    cur["memReads"] += 1
    if cur is not None:
        steps.append(cur)

    # Run-length compress consecutive identical (dispatchPc, handlerPc) executions
    compressed: list[dict[str, Any]] = []
    for st in steps:
        if (
            compressed
            and compressed[-1]["dispatchPc"] == st["dispatchPc"]
            and compressed[-1]["handlerPc"] == st["handlerPc"]
        ):
            compressed[-1]["repeatCount"] += 1
            compressed[-1]["insnCount"] += st["insnCount"]
            compressed[-1]["memReads"] += st["memReads"]
            compressed[-1]["memWrites"] += st["memWrites"]
        else:
            compressed.append(st)
            if len(compressed) >= max_steps:
                break
    for idx, st in enumerate(compressed):
        st["step"] = idx
    return compressed


def profile_vm_architecture(
    rows_or_path: str | Path | Iterable[dict[str, Any]],
    *,
    binary_path: str | Path | None = None,
    image_base: int | str = 0,
    max_handlers: int = 64,
    max_rows: int = 2_000_000,
    max_dispatch_events: int = 65536,
) -> dict[str, Any]:
    """xdec-inspired automated VMP skeleton profiler.

    Works seamlessly over million-row `dispatcher`, `edge`, `compact`, or `full` traces:
      1. Identifies primary & secondary dispatchers with handler fanout;
      2. Scores VPC (Virtual PC) candidate registers (monotonically advancing / constant-stride GPRs)
         and VM-context / register-file / constant-table base pointers when `regs` are present;
      3. Builds a Per-Handler Semantic ISA Table (static disassembly from `binary_path` or dynamic
         instruction aggregation from `full` traces) classifying handlers into crypto/alu/load/store/branch_cond/ext_call;
      4. Produces a compact run-length-folded macro-VM stream preview and concrete deobfuscation recommendations.
    """
    dispatchers: dict[str, dict[str, Any]] = {}
    compact_edges: dict[str, dict[str, Any]] = {}
    # Store per-dispatcher event tuples (seq, handlerPc, regs[:29], vpcAddr_int|None, vpcBytesHex|None, vpcPreDelta)
    disp_events_by_pc: dict[str, list[tuple[int, int, str, list[int] | None, int | None, str | None, int]]] = {}
    # For full traces, capture executed instruction mnemonics per handler
    dyn_handler_mnems: dict[str, list[str]] = {}
    dyn_handler_disasm: dict[str, list[str]] = {}
    # Bounded full-row buffer + page read/write tracker for compare-tree dispatcher detection
    full_row_buf: list[dict[str, Any]] = []
    full_row_buf_cap = 200_000
    prof_pages: dict[int, list[int]] = {}  # page_base -> [reads, writes, min_addr, max_addr]

    total_rows = 0
    edge_rows = 0
    dispatcher_rows = 0
    compact_rows = 0
    full_rows = 0
    prev_row: dict[str, Any] | None = None
    prev_was_indirect = False
    prev_disp_pc: str | None = None
    prev_handler_pc: str | None = None
    pending_reg_handler_pc: str | None = None
    pending_sparse_ret: tuple[dict[str, Any], str, str] | None = None
    recent_texts: list[str] = []

    event_cap = max(256, int(max_dispatch_events))

    def _add_disp(tmap: dict[str, dict[str, Any]], src: str, insn: str, kind: str, seq_v: int, dst: str) -> dict[str, Any]:
        d = tmap.get(src)
        if d is None:
            d = {"insn": insn, "kind": kind, "hits": 0, "targets": {}, "seqs": []}
            tmap[src] = d
        d["hits"] += 1
        if len(d["targets"]) < 4096 or dst in d["targets"]:
            d["targets"][dst] = d["targets"].get(dst, 0) + 1
        if len(d["seqs"]) < event_cap:
            d["seqs"].append((seq_v, dst))
        return d

    def _record_disp_event(src: str, dst: str, row_obj: dict[str, Any]) -> None:
        regs_raw = row_obj.get("regs")
        regs_parsed: list[int] | None = None
        if isinstance(regs_raw, list) and len(regs_raw) >= 29:
            try:
                regs_parsed = [_parse_int_addr(v) for v in regs_raw[:29]]
            except Exception:
                regs_parsed = None
        vpc_addr_raw = row_obj.get("vpcAddr")
        vpc_addr_i = _parse_int_addr(vpc_addr_raw) if vpc_addr_raw is not None else None
        vpc_bytes = row_obj.get("vpcBytesHex") if isinstance(row_obj.get("vpcBytesHex"), str) else None
        vpc_pre = int(row_obj.get("vpcPreDelta", 0) or 0)
        if regs_parsed is None and vpc_addr_i is None and vpc_bytes is None:
            return
        bucket = disp_events_by_pc.setdefault(src, [])
        if len(bucket) < event_cap:
            d_ord = int(row_obj["dispatchIndex"]) if isinstance(row_obj.get("dispatchIndex"), int) else total_rows
            bucket.append((d_ord, int(row_obj.get("seq", total_rows)), dst, regs_parsed, vpc_addr_i, vpc_bytes, vpc_pre))

    for r in _iter_rows(rows_or_path, max_rows=max_rows):
        total_rows += 1
        if pending_sparse_ret is not None:
            p_row, p_text, p_tgt = pending_sparse_ret
            pending_sparse_ret = None
            cur_addr_chk = r.get("addr") or r.get("from") or r.get("dispatchPc")
            if cur_addr_chk and _parse_int_addr(cur_addr_chk) != _parse_int_addr(p_tgt):
                _add_disp(dispatchers, p_row["addr"], p_text, "indirect-reg-snapshot", p_row["seq"], p_tgt)
                _record_disp_event(p_row["addr"], p_tgt, p_row)

        if r.get("dispatchPc") and r.get("handlerPc"):
            dispatcher_rows += 1
            src, dst = r["dispatchPc"], r["handlerPc"]
            _add_disp(dispatchers, src, "dispatcher-hook", "dispatcher-hook", r["seq"], dst)
            _record_disp_event(src, dst, r)
            prev_row = r
            pending_reg_handler_pc = None
            continue

        if r.get("from") and r.get("to"):
            if _parse_int_addr(r["from"]) == 0:
                continue
            edge_rows += 1
            _add_disp(compact_edges, r["from"], "edge", "edge", r["seq"], r["to"])
            _record_disp_event(r["from"], r["to"], r)
            prev_row = r
            pending_reg_handler_pc = None
            continue

        text_s = (r.get("text") or "").strip()
        if not text_s:
            compact_rows += 1
            if prev_row is not None and not prev_row.get("from"):
                p_i = _parse_int_addr(prev_row["addr"])
                c_i = _parse_int_addr(r["addr"])
                if p_i + 4 != c_i:
                    _add_disp(compact_edges, prev_row["addr"], "compact-jump", "compact-jump", prev_row["seq"], r["addr"])
                    _record_disp_event(prev_row["addr"], r["addr"], prev_row)
            prev_row = r
            pending_reg_handler_pc = None
            continue

        full_rows += 1
        if len(full_row_buf) < full_row_buf_cap:
            full_row_buf.append(r)
            for acc in r.get("mem") or ():
                a_i = _parse_int_addr(acc["addr"])
                sz_i = max(1, int(acc.get("size", 1) or 1))
                pb = a_i & ~0xFFF
                pp = prof_pages.get(pb)
                if pp is None:
                    pp = [0, 0, a_i, a_i + sz_i - 1]
                    prof_pages[pb] = pp
                else:
                    if a_i < pp[2]:
                        pp[2] = a_i
                    if a_i + sz_i - 1 > pp[3]:
                        pp[3] = a_i + sz_i - 1
                if acc.get("op") in {"r", "rw"}:
                    pp[0] += 1
                if acc.get("op") in {"w", "rw"}:
                    pp[1] += 1
        parts = text_s.split()
        mnem = parts[0].lower() if parts else ""
        is_x30_ret = bool(_RET_OP_RE.match(mnem) and any(_is_lr_compute_insn(t) for t in recent_texts[-3:]))
        is_ind_now = bool(_INDIRECT_BRANCH_RE.match(mnem) or is_x30_ret)
        is_cand_sparse_ret = bool(_RET_OP_RE.match(mnem) and not is_x30_ret and isinstance(r.get("regs"), list) and len(r["regs"]) >= 31)

        if pending_reg_handler_pc is not None:
            if _parse_int_addr(r["addr"]) == _parse_int_addr(pending_reg_handler_pc):
                prev_handler_pc = pending_reg_handler_pc
            else:
                prev_handler_pc = None
            pending_reg_handler_pc = None

        # If this row is an indirect branch WITH PREINST `regs` (e.g. real on-device QBDI
        # `onlyAtPcs=[dispPc], recordRegs=true`), resolve `handlerPc` immediately from `regs`!
        reg_tgt_now = _resolve_indirect_target_from_regs(text_s, r.get("regs")) if (is_ind_now or is_cand_sparse_ret) else None
        if reg_tgt_now is not None and is_ind_now:
            _add_disp(
                dispatchers,
                r["addr"],
                text_s,
                "x30-ret-table" if is_x30_ret else "indirect-reg-snapshot",
                r["seq"],
                reg_tgt_now,
            )
            _record_disp_event(r["addr"], reg_tgt_now, r)
            prev_was_indirect = False
            prev_disp_pc = r["addr"]
            prev_handler_pc = None
            pending_reg_handler_pc = reg_tgt_now
        elif reg_tgt_now is not None and is_cand_sparse_ret:
            pending_sparse_ret = (r, text_s, reg_tgt_now)
            prev_was_indirect = False
            prev_handler_pc = None
        else:
            if prev_row is not None and prev_was_indirect:
                _add_disp(dispatchers, prev_row["addr"], prev_row["text"].strip(), "indirect-branch", prev_row["seq"], r["addr"])
                _record_disp_event(prev_row["addr"], r["addr"], prev_row)
                prev_disp_pc = prev_row["addr"]
                prev_handler_pc = r["addr"]
            if prev_handler_pc is not None and not is_ind_now:
                ml = dyn_handler_mnems.setdefault(prev_handler_pc, [])
                if len(ml) < 128:
                    ml.append(mnem)
                dl = dyn_handler_disasm.setdefault(prev_handler_pc, [])
                if len(dl) < 24:
                    dl.append(f"{r['addr']}: {text_s}")
            if is_ind_now:
                prev_handler_pc = None
            prev_was_indirect = is_ind_now
        recent_texts.append(text_s.lower())
        if len(recent_texts) > 6:
            recent_texts.pop(0)
        prev_row = r

    if pending_sparse_ret is not None:
        p_row, p_text, p_tgt = pending_sparse_ret
        if p_row["addr"] in dispatchers:
            _add_disp(dispatchers, p_row["addr"], p_text, "indirect-reg-snapshot", p_row["seq"], p_tgt)
            _record_disp_event(p_row["addr"], p_tgt, p_row)

    prof_img_early = None
    prof_slide_early = _parse_int_addr(image_base) if image_base else 0
    prof_compact_filtered = 0
    if binary_path:
        try:
            from .binary_vmp import load_binary
            prof_img_early = load_binary(binary_path)
        except Exception:
            prof_img_early = None

    for src, d in compact_edges.items():
        if len(d["targets"]) >= 2 and src not in dispatchers:
            if prof_img_early is not None and d.get("kind") in {"compact-jump", "edge"}:
                cls_pc = _classify_compact_pc_from_binary(prof_img_early, _parse_int_addr(src), prof_slide_early)
                if cls_pc in {"ret", "plt"}:
                    prof_compact_filtered += 1
                    continue
                if cls_pc == "x30-ret-table":
                    d = {**d, "kind": "x30-ret-table", "insn": "ret (x30-ret-table)"}
            dispatchers[src] = d

    ranked = sorted(
        (
            {
                "pc": pc,
                "insn": d["insn"],
                "kind": d["kind"],
                "hits": d["hits"],
                "uniqueTargets": len(d["targets"]),
                "likelyVmpDispatcher": (d["hits"] >= 4 and len(d["targets"]) >= 3) or (d["hits"] >= 8 and len(d["targets"]) >= 2),
                "_targets": d["targets"],
                "_seqs": d["seqs"],
            }
            for pc, d in dispatchers.items()
            if not (
                len(d["targets"]) <= 1
                and d["insn"].lower().startswith("br ")
                and d["insn"].lower().split()[1] in {"x16", "x17"}
            )
        ),
        key=lambda item: (-_dispatcher_rank_key(item["hits"], item["uniqueTargets"])[0], -_dispatcher_rank_key(item["hits"], item["uniqueTargets"])[1]),
    )

    primary = next((d for d in ranked if d["likelyVmpDispatcher"]), ranked[0] if ranked else None)

    # Detect compare-tree (`cmp`/`subs`/`tst` + conditional branch) VMP dispatchers alongside indirect dispatchers
    prof_lut_ranges: list[tuple[int, int]] = [
        (pp[2], pp[3] + 1)
        for pp in prof_pages.values()
        if pp[0] >= 16 and (pp[1] == 0 or pp[0] >= pp[1] * 4)
    ]
    cmp_tree_raw = (
        detect_cmp_tree_dispatchers(full_row_buf, lut_ranges=prof_lut_ranges, max_events=event_cap)
        if len(full_row_buf) >= 24
        else []
    )
    cmp_tree_public = [
        {k: v for k, v in d.items() if not k.startswith("_")}
        for d in cmp_tree_raw
    ]

    # Threaded-code multi-dispatcher unification: merge dispatchers that either (a) jump into an
    # overlapping handler pool (Jaccard >= 0.25 or >= 2 shared targets), or (b) sit inside the tail
    # of a handler targeted by another dispatcher in the group (direct-threaded cycle A -> B -> C).
    threaded_dispatcher_pcs: list[str] = []
    if primary is not None:
        primary_tgts = set(primary["_targets"].keys())
        group_disps = [primary]
        group_pcs_set = {primary["pc"]}
        group_pc_ints = [_parse_int_addr(primary["pc"])]
        group_tgt_ints = [_parse_int_addr(t) for t in primary_tgts]
        changed = True
        while changed:
            changed = False
            for cand in ranked:
                if cand["pc"] in group_pcs_set:
                    continue
                cand_tgts = set(cand["_targets"].keys())
                if not cand_tgts:
                    continue
                inter = len(primary_tgts & cand_tgts)
                union = len(primary_tgts | cand_tgts)
                cand_pc_i = _parse_int_addr(cand["pc"])
                cand_tgt_ints = [_parse_int_addr(t) for t in cand_tgts]
                in_handler_tail = any(0 <= (cand_pc_i - h_i) <= 0x800 for h_i in group_tgt_ints) or any(
                    0 <= (g_i - t_i) <= 0x800 for g_i in group_pc_ints for t_i in cand_tgt_ints
                )
                if inter >= 2 or (union > 0 and (inter / union) >= 0.25) or in_handler_tail:
                    group_disps.append(cand)
                    group_pcs_set.add(cand["pc"])
                    group_pc_ints.append(cand_pc_i)
                    primary_tgts |= cand_tgts
                    group_tgt_ints = [_parse_int_addr(t) for t in primary_tgts]
                    changed = True
        if len(group_disps) >= 2:
            threaded_dispatcher_pcs = [d["pc"] for d in group_disps]
            merged_targets: dict[str, int] = {}
            merged_seqs: list[tuple[int, str]] = []
            merged_raw_events: list[tuple[int, int, str, list[int] | None, int | None, str | None, int]] = []
            for d in group_disps:
                for t_pc, t_cnt in d["_targets"].items():
                    merged_targets[t_pc] = merged_targets.get(t_pc, 0) + t_cnt
                merged_seqs.extend(d["_seqs"])
                merged_raw_events.extend(disp_events_by_pc.get(d["pc"]) or ())
            merged_seqs.sort(key=lambda kv: kv[0])
            merged_raw_events.sort(key=lambda ev: (ev[0], ev[1]))
            primary = {
                **primary,
                "kind": "threaded-multi-dispatcher",
                "hits": sum(d["hits"] for d in group_disps),
                "uniqueTargets": len(merged_targets),
                "likelyVmpDispatcher": True,
                "_targets": merged_targets,
                "_seqs": merged_seqs[:event_cap],
            }
            primary_events_with_seq = merged_raw_events[:event_cap]
        else:
            primary_events_with_seq = disp_events_by_pc.get(primary["pc"]) or []
    elif cmp_tree_raw:
        ct0 = cmp_tree_raw[0]
        primary = ct0
        primary_events_with_seq = list(ct0.get("_events") or ())[:event_cap]
        for h_pc, mn_list in (ct0.get("_dyn_mnems") or {}).items():
            if h_pc not in dyn_handler_mnems:
                dyn_handler_mnems[h_pc] = mn_list
        for h_pc, ds_list in (ct0.get("_dyn_disasm") or {}).items():
            if h_pc not in dyn_handler_disasm:
                dyn_handler_disasm[h_pc] = ds_list
    else:
        primary_events_with_seq = []

    # Strip leading `(ord, seq)` into the 5-tuple expected by downstream CFG/format helpers
    primary_events = [
        (ev[2], ev[3], ev[4], ev[5], ev[6])
        for ev in primary_events_with_seq
    ] if primary_events_with_seq else None

    # 1. Automated VPC / VM-Context / Scratch Register Profiling from dispatcher reg snapshots
    vpc_candidates: list[dict[str, Any]] = []
    vm_ctx_candidates: list[dict[str, Any]] = []
    vm_scratch_regs: list[dict[str, Any]] = []
    reg_samples = [ev[1] for ev in (primary_events or ()) if ev[1] is not None]
    handler_pc_samples = [_parse_int_addr(ev[0]) for ev in (primary_events or ()) if ev[1] is not None]
    if primary is not None and len(reg_samples) >= 4:
        n_samp = len(reg_samples)
        for ri in range(29):
            vals = [s[ri] for s in reg_samples]
            # The indirect-branch target register itself (`br xN` -> `regs[N] == handlerPc`) is native PC, never VPC!
            if vals == handler_pc_samples:
                continue
            uniq = set(vals)
            val_counts = Counter(vals)
            dom_val, dom_cnt = val_counts.most_common(1)[0]
            stability = dom_cnt / n_samp

            # Constant / near-constant pointer -> VM context / register-file / jump-table base
            if dom_val >= 0x10000 and stability >= 0.85:
                vm_ctx_candidates.append({
                    "reg": f"x{ri}",
                    "dominantVal": hex(dom_val),
                    "stabilityRatio": round(stability, 3),
                    "uniqueValues": len(uniq),
                })
                continue

            if len(uniq) < 3:
                continue

            # Compute signed 64-bit consecutive deltas
            deltas: list[int] = []
            for k in range(1, n_samp):
                diff = vals[k] - vals[k - 1]
                if diff > (1 << 63):
                    diff -= 1 << 64
                elif diff < -(1 << 63):
                    diff += 1 << 64
                if diff != 0:
                    deltas.append(diff)
            if len(deltas) >= 3:
                pos_small = [d for d in deltas if 1 <= d <= 32]
                neg_small = [d for d in deltas if -32 <= d <= -1]
                pos_ratio = len(pos_small) / len(deltas)
                neg_ratio = len(neg_small) / len(deltas)
                dominant_stride, stride_cnt = Counter(deltas).most_common(1)[0]
                stride_consistency = stride_cnt / len(deltas)
                uniq_cnt = len(uniq)
                min_v, max_v = min(vals), max(vals)
                span_v = max_v - min_v
                is_ptr_like = min_v >= 0x10000
                # Check if pointer-like values sit inside static non-executable .data/.rodata with tiny span
                in_static_data = False
                if is_ptr_like and prof_img_early is not None:
                    check_fva = min_v - prof_slide_early if (prof_slide_early and min_v >= prof_slide_early) else min_v
                    sec_v = prof_img_early.section_of(check_fva)
                    if sec_v is not None and not sec_v.executable:
                        in_static_data = True

                def _apply_vpc_cardinality_weight(raw_score: float) -> float:
                    # Reward high unique-value coverage (e.g. monotonic bytecode index/pointer across 480 states)
                    # and strongly penalize low-cardinality pointer-like registers (e.g. descriptor ptr cycling
                    # over 6 static .data slots across 7000+ dispatches).
                    cov_bonus = min(0.25, 0.03 * math.log2(max(1, uniq_cnt)))
                    weighted = raw_score + cov_bonus
                    if n_samp >= 100 and uniq_cnt <= 16:
                        weighted *= (0.45 if is_ptr_like else 0.60)
                    elif n_samp >= 40 and uniq_cnt <= 6 and (uniq_cnt / n_samp) < 0.15:
                        weighted *= (0.55 if is_ptr_like else 0.70)
                    if is_ptr_like and span_v <= 256 and n_samp >= 64 and uniq_cnt <= 16:
                        weighted *= 0.75
                    if in_static_data and span_v <= 512 and uniq_cnt <= 16 and n_samp >= 40:
                        weighted *= 0.75
                    return round(min(1.0, weighted), 3)

                # VPC advances forward with small positive stride (bytecode pointer or VPC index)
                if pos_ratio >= 0.55 and (1 <= dominant_stride <= 32 or pos_ratio >= 0.70):
                    score = _apply_vpc_cardinality_weight(pos_ratio * 0.50 + stride_consistency * 0.25)
                    vpc_candidates.append({
                        "reg": f"x{ri}",
                        "score": score,
                        "dominantStride": dominant_stride,
                        "positiveSmallStepRatio": round(pos_ratio, 3),
                        "strideConsistency": round(stride_consistency, 3),
                        "uniqueValues": uniq_cnt,
                        "minVal": hex(min_v),
                        "maxVal": hex(max_v),
                        "isPointerLike": is_ptr_like,
                        "sampleValues": [hex(v) for v in vals[:6]],
                    })
                    continue
                if neg_ratio >= 0.70 and -32 <= dominant_stride <= -1:
                    score = _apply_vpc_cardinality_weight(neg_ratio * 0.42 + stride_consistency * 0.20)
                    vpc_candidates.append({
                        "reg": f"x{ri}",
                        "score": score,
                        "dominantStride": dominant_stride,
                        "positiveSmallStepRatio": 0.0,
                        "strideConsistency": round(stride_consistency, 3),
                        "uniqueValues": uniq_cnt,
                        "minVal": hex(min_v),
                        "maxVal": hex(max_v),
                        "isPointerLike": is_ptr_like,
                        "sampleValues": [hex(v) for v in vals[:6]],
                    })
                    continue

            if len(uniq) >= 4:
                vm_scratch_regs.append({
                    "reg": f"x{ri}",
                    "uniqueValues": len(uniq),
                    "sampleValues": [hex(v) for v in vals[:4]],
                })

        vpc_candidates.sort(key=lambda c: (-c["score"], -c["uniqueValues"], -(1 if c["isPointerLike"] else 0)))
        vm_ctx_candidates.sort(key=lambda c: (-c["stabilityRatio"], c["reg"]))

    # 1B. Per-Handler Dynamic Register-Delta & VPC-Transition Behavior + Virtual CFG + Opcode-Field Recovery
    top_vpc_reg = vpc_candidates[0]["reg"] if vpc_candidates else None
    top_vpc_idx = int(top_vpc_reg[1:]) if (top_vpc_reg and top_vpc_reg.startswith("x")) else None
    top_vpc_stride = int(vpc_candidates[0]["dominantStride"]) if vpc_candidates else 0
    handler_reg_deltas: dict[str, dict[str, Any]] = {}
    virtual_cfg: dict[str, Any] | None = None
    bytecode_format: dict[str, Any] | None = None
    virtual_disasm: list[dict[str, Any]] = []

    if primary is not None and primary_events and len(primary_events) >= 2:
        handler_reg_deltas, virtual_cfg, bytecode_format = reconstruct_virtual_cfg_and_format(
            primary_events,
            top_vpc_reg=top_vpc_reg,
            top_vpc_idx=top_vpc_idx,
            top_vpc_stride=top_vpc_stride,
        )

    # 2. Per-Handler Semantic ISA Table (static binary disassembly or dynamic full-trace aggregation)
    img_obj = None
    md_obj = None
    inferred_slide = _parse_int_addr(image_base) if image_base else 0
    if binary_path:
        try:
            from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs  # type: ignore
            from .binary_vmp import load_binary

            img_obj = load_binary(binary_path)
            md_obj = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
            if not inferred_slide and primary is not None:
                p_va = _parse_int_addr(primary["pc"])
                min_seg_va = min((s.vaddr for s in img_obj.segments if s.filesz > 0), default=0)
                max_seg_va = max((s.vaddr + s.memsz for s in img_obj.segments if s.filesz > 0), default=0)
                if not (min_seg_va <= p_va < max_seg_va):
                    # Try matching page-offset (low 12 bits) of primary dispatcher against static `br` sites
                    # to recover true ASLR slide on real Android/iOS traces (e.g. 0x7b4c200000 / 0x104a8c000).
                    try:
                        from .binary_vmp import scan_indirect_and_syscalls
                        p_low12 = p_va & 0xFFF
                        cand_slides: list[int] = []
                        for b in scan_indirect_and_syscalls(img_obj, max_hits=256).get("indirectBranches") or ():
                            b_va = _parse_int_addr(b["va"])
                            if (b_va & 0xFFF) == p_low12 and p_va >= b_va:
                                cand_slides.append((p_va - b_va) & ~0xFFF)
                        if len(set(cand_slides)) == 1:
                            inferred_slide = cand_slides[0]
                    except Exception:
                        pass
                    if not inferred_slide and p_va >= 0x1_0000_0000 and min_seg_va < 0x1000_0000:
                        inferred_slide = 0x1_0000_0000
        except Exception:
            img_obj = None
            md_obj = None

    handler_isa_table: list[dict[str, Any]] = []
    isa_cat_counts: Counter[str] = Counter()
    vm_stream_preview: list[dict[str, Any]] = []
    avg_insns_overall: float | None = None
    dispatcher_prelude: dict[str, Any] | None = None
    handler_lifted_effects: dict[str, list[dict[str, Any]]] = {}
    vrf_reg_votes: Counter[str] = Counter()

    if primary is not None:
        seqs = primary["_seqs"]
        # Estimate average ARM64 instructions per handler from consecutive dispatch seq deltas
        handler_spans: dict[str, list[int]] = {}
        all_spans: list[int] = []
        for idx in range(len(seqs) - 1):
            cur_seq, cur_h = seqs[idx]
            nxt_seq, _ = seqs[idx + 1]
            delta = nxt_seq - cur_seq
            if delta > 0:
                all_spans.append(delta)
                handler_spans.setdefault(cur_h, []).append(delta)
        if all_spans:
            avg_insns_overall = round(sum(all_spans) / len(all_spans), 1)

        prelude_vpc_delta = 0
        prelude_decoded_fields: dict[str, tuple[Any, ...]] = {}
        if img_obj is not None and md_obj is not None:
            pre_info = _disasm_dispatcher_prelude(img_obj, md_obj, _parse_int_addr(primary["pc"]), inferred_slide, top_vpc_reg)
            prelude_vpc_delta = int(pre_info["vpcDelta"])
            prelude_decoded_fields = pre_info["decodedFields"]
            if pre_info["disasm"]:
                dispatcher_prelude = {
                    "vpcReg": top_vpc_reg,
                    "vpcDelta": prelude_vpc_delta,
                    "decodedFields": pre_info["decodedFieldLabels"],
                    "disasm": pre_info["disasm"],
                }

        vm_ctx_reg_set = {c["reg"] for c in vm_ctx_candidates}
        total_hits = max(1, primary["hits"])
        top_handlers = sorted(primary["_targets"].items(), key=lambda kv: -kv[1])[:max(1, min(int(max_handlers), 256))]
        raw_handler_disasms: list[tuple[str, int, list[str], list[str]]] = []
        for h_pc, hits in top_handlers:
            disasm_lines: list[str] = []
            mnems: list[str] = []
            if img_obj is not None and md_obj is not None:
                disasm_lines = _disasm_handler_from_image(img_obj, md_obj, _parse_int_addr(h_pc), inferred_slide)
                mnems = [ln.split(": ", 1)[1].split()[0].lower() for ln in disasm_lines if ": " in ln]
            if not mnems and h_pc in dyn_handler_mnems:
                mnems = dyn_handler_mnems[h_pc]
                disasm_lines = dyn_handler_disasm.get(h_pc, [])
            raw_handler_disasms.append((h_pc, hits, disasm_lines, mnems))

        detected_vrf_reg, detected_vrf_shift, detected_vsp_reg, detected_vsp_elem_bytes = _detect_vm_storage_layout(
            [d_lines for _, _, d_lines, _ in raw_handler_disasms],
            top_vpc_reg,
        )

        # In pipelined variable-length direct-threaded VMs (e.g. Stack-VMs where each handler advances
        # VPC by its own instruction length and prefetches the next 1-byte opcode), the primary `br`
        # prelude belongs to ONE handler (with its own operand length) rather than a shared fixed prelude.
        # Use the dominant observed `vpcPreDelta` across events as the handler-entry VPC offset instead!
        effective_handler_vpc_delta = prelude_vpc_delta
        effective_decoded_fields = prelude_decoded_fields
        if virtual_cfg and virtual_cfg.get("variableLength") and primary.get("kind") == "threaded-multi-dispatcher":
            pre_d_counts = Counter(ev[4] for ev in (primary_events or ()) if ev[4] > 0)
            if pre_d_counts:
                effective_handler_vpc_delta = pre_d_counts.most_common(1)[0][0]
            else:
                effective_handler_vpc_delta = 0
            effective_decoded_fields = {}

        for h_idx, (h_pc, hits, disasm_lines, mnems) in enumerate(raw_handler_disasms):
            sem_kind, dom_mnems, op_hint = _classify_handler_semantics(mnems)
            dyn_info = handler_reg_deltas.get(h_pc) or {}
            lifted = _lift_vm_handler_body(
                disasm_lines,
                vpc_reg=top_vpc_reg,
                vpc_delta=effective_handler_vpc_delta,
                decoded_fields=effective_decoded_fields,
                vm_ctx_regs=vm_ctx_reg_set,
                stride_bytes=top_vpc_stride or 16,
                vrf_base_reg=detected_vrf_reg,
                vrf_shift=detected_vrf_shift,
                vsp_base_reg=detected_vsp_reg,
                vsp_elem_bytes=detected_vsp_elem_bytes,
            ) if disasm_lines else {"liftedSemantics": None, "vrfReg": None, "_effects": []}
            if lifted["vrfReg"]:
                vrf_reg_votes[lifted["vrfReg"]] += 1
            if lifted["_effects"]:
                handler_lifted_effects[h_pc] = lifted["_effects"]
                l_sem, l_hint = _infer_lifted_op_hint(lifted["_effects"], dyn_info.get("vpcBehavior") == "loop_or_backward_branch")
                if l_sem:
                    sem_kind = l_sem
                if l_hint:
                    op_hint = l_hint
            if dyn_info.get("isVmBranch"):
                op_hint = "vm_loop_branch" if dyn_info.get("vpcBehavior") == "loop_or_backward_branch" else "vm_branch"
                if sem_kind not in {"branch_cond", "ext_call"}:
                    sem_kind = "vm_branch"
            isa_cat_counts[sem_kind] += 1
            spans = handler_spans.get(h_pc) or []
            avg_h = round(sum(spans) / len(spans), 1) if spans else (len(disasm_lines) or None)
            h_entry: dict[str, Any] = {
                "handlerId": f"H{h_idx:02d}",
                "handlerPc": h_pc,
                "fileVa": hex(_parse_int_addr(h_pc) - inferred_slide) if (inferred_slide and _parse_int_addr(h_pc) >= inferred_slide) else h_pc,
                "hits": hits,
                "sharePct": round((hits / total_hits) * 100.0, 2),
                "avgArmInsns": avg_h,
                "inferredSemantic": sem_kind,
                "vmOpHint": op_hint,
                "dominantMnemonics": dom_mnems,
                "sampleDisasm": disasm_lines[:12],
            }
            if lifted["liftedSemantics"]:
                h_entry["liftedSemantics"] = lifted["liftedSemantics"]
            if dyn_info:
                h_entry["vpcBehavior"] = dyn_info["vpcBehavior"]
                h_entry["isVmBranch"] = dyn_info["isVmBranch"]
                h_entry["alwaysModifiedRegs"] = dyn_info["alwaysModifiedRegs"]
                h_entry["sometimesModifiedRegs"] = dyn_info["sometimesModifiedRegs"]
            handler_isa_table.append(h_entry)

        if not detected_vrf_reg and vrf_reg_votes:
            detected_vrf_reg = vrf_reg_votes.most_common(1)[0][0]
        if dispatcher_prelude is not None:
            if detected_vrf_reg:
                dispatcher_prelude["vrfBaseReg"] = detected_vrf_reg
                dispatcher_prelude["vrfSlotBits"] = 8 << detected_vrf_shift
            if detected_vsp_reg:
                dispatcher_prelude["vspBaseReg"] = detected_vsp_reg
                dispatcher_prelude["vspSlotBits"] = detected_vsp_elem_bytes * 8

        virtual_disasm, virtual_pseudo_c = build_virtual_disasm_and_pseudo_c(
            primary_pc=primary["pc"],
            primary_events=primary_events,
            top_vpc_idx=top_vpc_idx,
            virtual_cfg=virtual_cfg,
            bytecode_format=bytecode_format,
            handler_isa_table=handler_isa_table,
            handler_lifted_effects=handler_lifted_effects,
            prelude_decoded_fields=prelude_decoded_fields,
            detected_vrf_reg=detected_vrf_reg,
            detected_vrf_shift=detected_vrf_shift,
            detected_vsp_reg=detected_vsp_reg,
            detected_vsp_elem_bytes=detected_vsp_elem_bytes,
            vm_ctx_regs=vm_ctx_reg_set,
        )

        # Compact run-length macro-stream preview
        for seq_v, h_pc in seqs[:512]:
            if vm_stream_preview and vm_stream_preview[-1]["handlerPc"] == h_pc:
                vm_stream_preview[-1]["repeatCount"] += 1
            else:
                vm_stream_preview.append({"startSeq": seq_v, "handlerPc": h_pc, "repeatCount": 1})
                if len(vm_stream_preview) >= 64:
                    break

    trace_kind = (
        "dispatcher"
        if dispatcher_rows > 0 and full_rows == 0
        else ("edge" if edge_rows > 0 and full_rows == 0 else ("compact" if compact_rows > 0 and full_rows == 0 else "full"))
    )

    recs: list[str] = []
    if primary is not None:
        is_cmp_tree = primary.get("kind") == "cmp-tree"
        if is_cmp_tree:
            op_note = f", opcodeReg={primary.get('opcodeReg')}" if primary.get("opcodeReg") else ""
            fetch_note = f", fetch=`{primary.get('fetchInsn')}`" if primary.get("fetchInsn") else ""
            recs.append(
                f"Primary compare-tree VMP dispatcher (dispatcherKind='cmp-tree') at {primary['pc']} "
                f"({primary['hits']} dispatches across {primary['uniqueTargets']} unique handlers via "
                f"{primary.get('cmpTreeNodeCount', 0)} conditional-branch nodes{op_note}{fetch_note}"
                + (f", avg {avg_insns_overall} ARM64 insns/handler" if avg_insns_overall is not None else "")
                + ")."
            )
            recs.append(
                f"Conditional-branch compare-tree dispatchers do not use `br xN`; inspect `{primary['pc']}` via `vmp_disasm` "
                f"and attach `hook_pcs` (or QBDI `onlyAtPcs=['{primary['pc']}']` with `recordRegs=true`) to capture opcode/VPC values."
            )
        else:
            recs.append(
                f"Primary VMP dispatcher at {primary['pc']} ({primary['hits']} dispatches across {primary['uniqueTargets']} unique handlers"
                + (f", avg {avg_insns_overall} ARM64 insns/handler" if avg_insns_overall is not None else "")
                + ")."
            )
        if vpc_candidates:
            top_v = vpc_candidates[0]
            recs.append(
                f"Top VPC candidate: {top_v['reg']} (score={top_v['score']}, stride={top_v['dominantStride']}, range {top_v['minVal']}..{top_v['maxVal']})."
            )
        elif not reg_samples and not is_cmp_tree:
            recs.append(
                f"Re-run with trace_mode='dispatcher' and dispatcher_pcs=['{primary['pc']}'] (or QBDI onlyAtPcs+recordRegs) to capture GPRs at dispatch for automated VPC/VM-context identification."
            )
        if virtual_cfg is not None:
            recs.append(
                f"Reconstructed Virtual CFG: {virtual_cfg['uniqueVpcs']} unique VPCs -> {virtual_cfg['blockCount']} virtual basic blocks, {virtual_cfg['branchEdgeCount']} branch edges ({virtual_cfg['loopBackEdges']} loops)."
            )
        if bytecode_format is not None:
            of = bytecode_format["opcodeField"]
            recs.append(
                f"Recovered VM instruction format ({bytecode_format['strideBytes']}B words): opcode at byte offset {of['offset']} (width={of['width']}B, purity={of['purity']}), operand offsets={bytecode_format['operandByteOffsets']}."
            )
        if vm_ctx_candidates:
            ctxs = ", ".join(f"{c['reg']}={c['dominantVal']}" for c in vm_ctx_candidates[:4])
            recs.append(f"Constant pointer candidates (VM state / jump table / S-box bases): {ctxs}.")
        if not binary_path and trace_kind in {"edge", "dispatcher", "compact"}:
            recs.append("Pass binary='/path/to/lib.so' to disassemble every active handler into the semantic ISA table.")
        if trace_kind == "compact" and prof_img_early is None:
            recs.append(
                "Compact PC-only trace without binary cannot distinguish function `ret` (returning to multiple `bl` callsites) "
                "or PLT stubs from indirect `br` VMP dispatchers; pass `binary` and `image_base`/`module_base` to filter `ret`/PLT sites."
            )
    else:
        recs.append("No multi-target indirect or compare-tree dispatcher detected; inspect control-flow hotspots or broaden trace window.")
        if trace_kind == "compact" and prof_img_early is None:
            recs.append(
                "Compact PC-only trace without binary cannot distinguish function `ret` or PLT stubs from indirect `br` VMP dispatchers."
            )

    prof_likely: list[dict[str, Any]] = [
        {
            "pc": d["pc"],
            "insn": d["insn"],
            "kind": d["kind"],
            "dispatcherKind": d["kind"],
            "hits": d["hits"],
            "uniqueTargets": d["uniqueTargets"],
        }
        for d in ranked
        if d["likelyVmpDispatcher"]
    ][:8]
    seen_prof_pcs = {d["pc"] for d in prof_likely}
    for ct in cmp_tree_public:
        if ct["pc"] not in seen_prof_pcs and len(prof_likely) < 8:
            prof_likely.append({
                "pc": ct["pc"],
                "insn": ct["insn"],
                "kind": "cmp-tree",
                "dispatcherKind": "cmp-tree",
                "hits": ct["hits"],
                "uniqueTargets": ct["uniqueTargets"],
                "cmpTreeNodeCount": ct["cmpTreeNodeCount"],
                "fetchInsn": ct["fetchInsn"],
                "opcodeReg": ct["opcodeReg"],
            })
            seen_prof_pcs.add(ct["pc"])

    return {
        "traceKind": trace_kind,
        "totalRows": total_rows,
        **({"compactFilteredNonDispatchers": prof_compact_filtered} if (trace_kind == "compact" and prof_img_early is not None) else {}),
        **(
            {
                "compactTraceNote": (
                    "Compact PC-only trace without binary cannot distinguish function `ret` (returning to multiple `bl` "
                    "callsites) or PLT stubs from indirect `br` VMP dispatchers; pass `binary` and `image_base`/`module_base`."
                )
            }
            if (trace_kind == "compact" and prof_img_early is None)
            else {}
        ),
        "dispatcherKind": primary["kind"] if primary is not None else None,
        "primaryDispatcher": (
            {
                "pc": primary["pc"],
                "insn": primary["insn"],
                "kind": primary["kind"],
                "dispatcherKind": primary["kind"],
                "hits": primary["hits"],
                "uniqueHandlers": primary["uniqueTargets"],
                "avgArmInsnsPerHandler": avg_insns_overall,
                "regSnapshotsAnalyzed": len(reg_samples),
                **({"threadedDispatcherPcs": threaded_dispatcher_pcs} if threaded_dispatcher_pcs else {}),
                **(
                    {
                        "cmpTreeNodeCount": primary.get("cmpTreeNodeCount"),
                        "fetchInsn": primary.get("fetchInsn"),
                        "opcodeReg": primary.get("opcodeReg"),
                    }
                    if primary.get("kind") == "cmp-tree"
                    else {}
                ),
            }
            if primary is not None
            else None
        ),
        "cmpTreeDispatchers": cmp_tree_public,
        "likelyVmpDispatchers": prof_likely,
        "vpcCandidates": vpc_candidates[:6],
        "vmContextBaseCandidates": vm_ctx_candidates[:10],
        "vmScratchRegisters": vm_scratch_regs[:10],
        "dispatcherPrelude": dispatcher_prelude,
        "isaCategoryCounts": dict(isa_cat_counts),
        "handlerIsaTable": handler_isa_table,
        "virtualCfg": virtual_cfg,
        "bytecodeFormat": bytecode_format,
        "virtualDisassembly": virtual_disasm,
        "virtualPseudoC": "\n".join(virtual_pseudo_c) if (primary is not None and virtual_pseudo_c) else "",
        "vmStreamPreview": vm_stream_preview,
        "recommendations": recs,
    }
