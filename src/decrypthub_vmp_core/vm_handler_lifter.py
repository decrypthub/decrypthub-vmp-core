"""ARM64 VMP dispatcher-prelude bitfield/struct decoder & symbolic VM handler lifter."""
from __future__ import annotations

import re
from collections import Counter
from typing import Any

from .ssa_expr import (
    _MASK32,
    _MASK64,
    _apply_shift_mod,
    _bin_e,
    _const_e,
    _expr_size,
    _sym_e,
    _un_e,
    factor_complex_expr_temps,
)
from .trace_io import (
    _CANON_REG_RE,
    _CRYPTO_OP_RE,
    _INVERT_COND,
    _LOAD_RE,
    _SIGNED_CONDS,
    _STORE_RE,
    _canon_reg,
    _is_zero_reg,
)

def _classify_handler_semantics(mnems: list[str]) -> tuple[str, list[str], str]:
    """Infer coarse semantic ISA category + fine-grained `vmOpHint` of a VM handler from ARM64 mnemonics."""
    if not mnems:
        return "unknown", [], "vm_unknown"
    c = Counter(mnems)
    crypto_hits = sum(1 for m in mnems if _CRYPTO_OP_RE.match(m))
    strong_crypto = sum(1 for m in mnems if re.match(r"^(?:aese|aesd|aesmc|aesimc|sha1|sha256|pmull|eor|ror|rev|rbit)", m))
    hw_crypto = sum(1 for m in mnems if re.match(r"^(?:aese|aesd|aesmc|aesimc|sha1|sha256|pmull)", m))
    ext_calls = sum(1 for m in mnems if re.match(r"^(?:bl|blr|blra|svc)", m))
    loads = sum(1 for m in mnems if _LOAD_RE.match(m))
    stores = sum(1 for m in mnems if _STORE_RE.match(m))
    cond_br = sum(1 for m in mnems if re.match(r"^(?:b\.|cbz|cbnz|tbz|tbnz|csel|csinc|csinv|csneg|cset|cmp|tst)", m))
    alu = sum(1 for m in mnems if re.match(r"^(?:add|adds|sub|subs|mul|madd|msub|udiv|sdiv|and|orr|eor|lsl|lsr|asr|ror|ubfx|sbfx|bfi)", m))
    top_m = [k for k, _ in c.most_common(6)]

    # Fine-grained VM op hint (distinguishes xor / ror / mul / add_sub / load / store / host_call / aes_sha)
    if ext_calls > 0:
        op_hint = "vm_host_call"
    elif hw_crypto > 0:
        op_hint = "vm_aes_or_sha"
    elif c.get("ror", 0) + c.get("extr", 0) > 0:
        op_hint = "vm_ror_rol"
    elif c.get("eor", 0) + c.get("eon", 0) > 0 and c.get("mul", 0) == 0:
        op_hint = "vm_xor"
    elif c.get("mul", 0) + c.get("madd", 0) + c.get("umull", 0) + c.get("smull", 0) > 0:
        op_hint = "vm_mul"
    elif c.get("sub", 0) + c.get("subs", 0) > 0 and c.get("add", 0) <= 2:
        op_hint = "vm_sub"
    elif c.get("and", 0) + c.get("ands", 0) + c.get("orr", 0) + c.get("bic", 0) > 0 and c.get("add", 0) <= 2:
        op_hint = "vm_bitwise"
    elif c.get("lsl", 0) + c.get("lsr", 0) + c.get("asr", 0) > 0 and c.get("add", 0) <= 2:
        op_hint = "vm_shift"
    elif stores >= 2 and stores > loads:
        op_hint = "vm_store"
    elif loads >= 2 and loads > stores and alu <= 2:
        op_hint = "vm_load"
    elif c.get("add", 0) + c.get("adds", 0) >= 2:
        op_hint = "vm_add"
    elif cond_br >= 2:
        op_hint = "vm_cond_branch"
    elif len(mnems) <= 4:
        op_hint = "vm_nop_or_ret"
    else:
        op_hint = "vm_mov_or_alu"

    if ext_calls > 0:
        return "ext_call", top_m, op_hint
    if strong_crypto >= 2 or (crypto_hits >= 3 and crypto_hits * 3 >= len(mnems)):
        return "crypto", top_m, op_hint
    if cond_br >= 2 and alu <= 2:
        return "branch_cond", top_m, op_hint
    if stores >= 2 and stores > loads:
        return "store", top_m, op_hint
    if loads >= 2 and loads > stores and alu <= 2:
        return "load", top_m, op_hint
    if alu >= 2:
        return "alu", top_m, op_hint
    if loads > 0 and stores > 0:
        return "mem_rw", top_m, op_hint
    if len(mnems) <= 4:
        return "dispatcher_or_nop", top_m, op_hint
    return "alu", top_m, op_hint


def _disasm_handler_from_image(img: Any, md: Any, handler_va: int, slide: int, max_insns: int = 128) -> list[str]:
    file_va = handler_va - slide if (slide and handler_va >= slide) else handler_va
    chunk = img.read_va(file_va, max_insns * 4)
    if not chunk:
        # Try smaller read near end of section
        for n in (256, 128, 64, 32, 16, 4):
            chunk = img.read_va(file_va, n)
            if chunk:
                break
    if not chunk:
        return []
    lines: list[str] = []
    for ins in md.disasm(chunk, file_va):
        lines.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}".strip())
        if len(lines) >= 2 and ins.mnemonic.lower() in {"b", "br", "braa", "brab", "ret", "retaa", "retab"}:
            break
    return lines


_COND_TO_C = {
    "eq": "==",
    "ne": "!=",
    "lo": "<",
    "cc": "<",
    "hs": ">=",
    "cs": ">=",
    "ls": "<=",
    "hi": ">",
    "lt": "<",
    "le": "<=",
    "gt": ">",
    "ge": ">=",
}


def _split_arm_ops(ops_str: str) -> list[str]:
    ops: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in ops_str:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            ops.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        ops.append("".join(buf).strip())
    return ops


def _load_store_width_bytes(mnem: str, reg_tok: str) -> int:
    m = mnem.lower()
    if m in {"ldrb", "ldurb", "ldrsb", "ldursb", "strb", "sturb"}:
        return 1
    if m in {"ldrh", "ldurh", "ldrsh", "ldursh", "strh", "sturh"}:
        return 2
    if m in {"ldrsw", "ldursw"}:
        return 4
    r = reg_tok.strip().lower()
    if r.startswith("w"):
        return 4
    return 8


def _parse_mem_bracket(ops: list[str], start_idx: int = 1) -> tuple[str | None, str | None, int, int, int]:
    """Parse ARM64 memory operand starting at `ops[start_idx]`.

    Supports offset `[base, #imm]`, indexed `[base, idx, lsl/uxtw #sh]`,
    post-indexed `[base], #imm`, and pre-indexed `[base, #imm]!`.
    Returns `(base_reg, idx_reg, idx_shift, eff_imm_offset, writeback_delta)`.
    """
    if start_idx >= len(ops):
        return None, None, 0, 0, 0
    mem_tok = ops[start_idx].strip().lower()
    wb_delta = 0
    if not mem_tok.startswith("["):
        return None, None, 0, 0, 0
    end_b = mem_tok.find("]")
    if end_b < 0:
        return None, None, 0, 0, 0
    is_pre_index = mem_tok[end_b + 1:].strip().startswith("!")
    inner = mem_tok[1:end_b].strip()
    if start_idx + 1 < len(ops):
        nxt = ops[start_idx + 1].strip().lower()
        if nxt.startswith("#"):
            try:
                wb_delta = int(nxt[1:], 0)
            except ValueError:
                wb_delta = 0
    parts = [p.strip() for p in inner.split(",") if p.strip()]
    if not parts:
        return None, None, 0, 0, wb_delta
    base = _canon_reg(parts[0])
    if not _CANON_REG_RE.match(base):
        return None, None, 0, 0, wb_delta
    idx_reg: str | None = None
    idx_shift = 0
    imm_off = 0
    if len(parts) >= 2:
        p1 = parts[1]
        if p1.startswith("#"):
            try:
                imm_off = int(p1[1:], 0)
            except ValueError:
                imm_off = 0
        else:
            cand = _canon_reg(p1)
            if _CANON_REG_RE.match(cand):
                idx_reg = cand
    if len(parts) >= 3:
        m_sh = re.search(r"#(0x[0-9a-f]+|\d+)", parts[2])
        if m_sh:
            idx_shift = int(m_sh.group(1), 0)
    if is_pre_index and imm_off:
        wb_delta = imm_off
    return base, idx_reg, idx_shift, imm_off, wb_delta


def _make_field_e(w_bytes: int, off: int, lsb: int = 0, mask: int | None = None) -> tuple[Any, ...]:
    return ("field", w_bytes, off, lsb, mask)


def _fold_field_bitop(node: tuple[Any, ...], op_kind: str, imm1: int = 0, imm2: int = 0) -> tuple[Any, ...]:
    """Compose bitfield extraction (`ubfx`, `lsr`, `and`, `uxtb`, `uxth`, `uxtw`) onto a bytecode `field` node."""
    w, off, lsb, mask = node[1], node[2], node[3], node[4]
    rem_bits = max(1, w * 8 - lsb)
    cur_mask = mask if mask is not None else ((1 << rem_bits) - 1)
    if op_kind == "and":
        return _make_field_e(w, off, lsb, cur_mask & imm1)
    if op_kind == "uxtb":
        return _make_field_e(w, off, lsb, cur_mask & 0xFF)
    if op_kind == "uxth":
        return _make_field_e(w, off, lsb, cur_mask & 0xFFFF)
    if op_kind == "uxtw":
        return _make_field_e(w, off, lsb, cur_mask & 0xFFFFFFFF)
    if op_kind == "lsr":
        if imm1 < 0 or lsb + imm1 >= w * 8:
            return _const_e(0)
        return _make_field_e(w, off, lsb + imm1, cur_mask >> imm1)
    if op_kind == "ubfx":
        if imm2 <= 0 or imm2 > 64 or imm1 < 0 or lsb + imm1 >= w * 8:
            return _const_e(0)
        new_mask = (cur_mask >> imm1) & ((1 << imm2) - 1)
        return _make_field_e(w, off, lsb + imm1, new_mask)
    return node


def _format_field_label(node: tuple[Any, ...], *, concrete: bool = False) -> str:
    w, off, lsb, mask = node[1], node[2], node[3], node[4]
    full_mask = (1 << (w * 8)) - 1
    if lsb == 0 and (mask is None or mask == full_mask or (w == 1 and mask in {0x1F, 0x3F, 0x7F})):
        return f"VM_OP_U{w * 8}({off})" if concrete else f"u{w * 8}[+{off}]"
    if mask is not None and mask > 0 and (mask & (mask + 1)) == 0:
        bw = mask.bit_length()
        return f"VM_OP_BITS{w * 8}({off}, {lsb}, {bw})" if concrete else f"u{w * 8}[+{off}][{lsb + bw - 1}:{lsb}]"
    eff_m = mask if mask is not None else ((1 << max(1, w * 8 - lsb)) - 1)
    base_s = f"VM_OP_U{w * 8}({off})" if concrete else f"u{w * 8}[+{off}]"
    return f"(({base_s} >> {lsb}) & 0x{eff_m:x})" if lsb else f"({base_s} & 0x{eff_m:x})"


def _disasm_dispatcher_prelude(
    img: Any,
    md: Any,
    disp_va: int,
    slide: int,
    vpc_reg: str | None,
    *,
    max_back_insns: int = 16,
) -> dict[str, Any]:
    """Lift the ARM64 fetch-decode prelude immediately preceding a VMP dispatcher indirect branch.

    Supports both struct-field byte/word loads (`ldrb w10, [vpc, #2]`) AND packed 16/32/64-bit
    RISC/Dalvik/DroidGuard instruction words (`ldr w8, [vpc], #4` + `ubfx` / `lsr` / `and` / `uxtb` / `sbfx`).
    """
    file_va = disp_va - slide if (slide and disp_va >= slide) else disp_va
    seg_lo = next(
        (s.vaddr for s in getattr(img, "segments", ()) if s.filesz > 0 and s.vaddr <= file_va <= s.vaddr + s.filesz),
        0,
    )
    start_va = max(seg_lo, file_va - max_back_insns * 4)
    chunk = img.read_va(start_va, max(0, file_va - start_va))
    if not chunk:
        return {"vpcDelta": 0, "decodedFields": {}, "decodedFieldLabels": {}, "disasm": []}
    all_insns = list(md.disasm(chunk, start_va))
    # Truncate to instructions strictly after the last branch/terminator in this window
    term_mnems = {"ret", "retaa", "retab", "b", "br", "braa", "brab", "bl", "blr"}
    start_i = 0
    for i, ins in enumerate(all_insns):
        m = ins.mnemonic.lower()
        if m in term_mnems or m.startswith(("b.", "cbz", "cbnz", "tbz", "tbnz")):
            start_i = i + 1
    blk = all_insns[start_i:]
    lines = [f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}".strip() for ins in blk]
    decoded_fields: dict[str, tuple[Any, ...]] = {}
    vpc_delta = 0
    if vpc_reg:
        vpc_c = _canon_reg(vpc_reg)
        for ins in blk:
            m = ins.mnemonic.lower()
            ops = _split_arm_ops(ins.op_str.lower())
            if m in {"add", "sub"} and len(ops) >= 3 and _canon_reg(ops[0]) == vpc_c and _canon_reg(ops[1]) == vpc_c and ops[2].startswith("#"):
                try:
                    step = int(ops[2][1:], 0)
                    vpc_delta += step if m == "add" else -step
                except ValueError:
                    pass
                continue
            if _LOAD_RE.match(m) and len(ops) >= 2 and m not in {"ldp", "ldnp"}:
                dst = _canon_reg(ops[0])
                base, idx_r, _sh, imm_off, wb_delta = _parse_mem_bracket(ops, 1)
                if base == vpc_c and idx_r is None and _CANON_REG_RE.match(dst):
                    eff_off = vpc_delta + imm_off
                    if dst != vpc_c and 0 <= eff_off <= 64:
                        w_bytes = _load_store_width_bytes(m, ops[0])
                        fld = _make_field_e(w_bytes, eff_off)
                        if m in {"ldrsb", "ldursb"}:
                            fld = _un_e("sxt8", fld, [0])
                        elif m in {"ldrsh", "ldursh"}:
                            fld = _un_e("sxt16", fld, [0])
                        elif m in {"ldrsw", "ldursw"}:
                            fld = _un_e("sxt32", fld, [0])
                        decoded_fields[dst] = fld
                    if wb_delta:
                        vpc_delta += wb_delta
                    continue
            if not ops or _is_zero_reg(ops[0]):
                continue
            dst = _canon_reg(ops[0])
            if not _CANON_REG_RE.match(dst) or dst == vpc_c:
                continue
            src0 = _canon_reg(ops[1]) if len(ops) >= 2 else ""
            src_node = decoded_fields.get(src0)
            if src_node is not None and src_node[0] == "field":
                if m in {"mov", "movz"} and len(ops) == 2:
                    decoded_fields[dst] = src_node
                    continue
                if m in {"uxtb", "uxth", "uxtw"} and len(ops) >= 2:
                    decoded_fields[dst] = _fold_field_bitop(src_node, m)
                    continue
                if m in {"sxtb", "sxth", "sxtw"} and len(ops) >= 2:
                    bits = 8 if m == "sxtb" else (16 if m == "sxth" else 32)
                    decoded_fields[dst] = _un_e(f"sxt{bits}", _fold_field_bitop(src_node, f"uxt{m[3]}"), [0])
                    continue
                if m in {"and", "ands", "lsr"} and len(ops) >= 3 and ops[2].startswith("#"):
                    try:
                        imm_v = int(ops[2][1:], 0)
                        decoded_fields[dst] = _fold_field_bitop(src_node, "and" if m.startswith("and") else "lsr", imm_v)
                        continue
                    except ValueError:
                        pass
                if m in {"ubfx", "sbfx"} and len(ops) >= 4 and ops[2].startswith("#") and ops[3].startswith("#"):
                    try:
                        b_lsb = int(ops[2][1:], 0)
                        b_wid = int(ops[3][1:], 0)
                        bf = _fold_field_bitop(src_node, "ubfx", b_lsb, b_wid)
                        decoded_fields[dst] = _un_e(f"sxt{b_wid}", bf, [0]) if (m == "sbfx" and bf[0] == "field") else bf
                        continue
                    except ValueError:
                        pass
                # Preserve symbolic rolling-key / XOR / affine bytecode decryption ops instead of dropping field!
                if m in {"eor", "add", "adds", "sub", "subs", "ror", "lsl", "mul"} and len(ops) >= 3:
                    op_sym_map = {"eor": "^", "add": "+", "adds": "+", "sub": "-", "subs": "-", "ror": "ror", "lsl": "<<", "mul": "*"}
                    rhs_tok = ops[2].strip().lower()
                    if rhs_tok.startswith("#"):
                        try:
                            rhs_node: tuple[Any, ...] = _const_e(int(rhs_tok[1:], 0))
                        except ValueError:
                            rhs_node = _sym_e(rhs_tok)
                    else:
                        rc = _canon_reg(rhs_tok)
                        rhs_node = decoded_fields.get(rc, _sym_e(rc))
                    decoded_fields[dst] = _bin_e(op_sym_map[m], src_node, rhs_node, [0])
                    continue
            # If prelude overwrote `dst` with a non-field value (e.g. jump-table pointer), drop stale field binding
            if dst in decoded_fields:
                decoded_fields.pop(dst, None)

    labels: dict[str, str] = {}
    for reg, node in sorted(decoded_fields.items()):
        if node[0] == "field":
            labels[reg] = _format_field_label(node, concrete=False)
        else:
            labels[reg] = _vm_expr_fmt(node, concrete=False)
    return {
        "vpcDelta": vpc_delta,
        "decodedFields": decoded_fields,
        "decodedFieldLabels": labels,
        "disasm": lines,
    }


def _vm_expr_subst(e: tuple[Any, ...], raw_w: bytes, mba_cnt: list[int]) -> tuple[Any, ...]:
    tag = e[0]
    if tag in {"const", "sym", "vstack"}:
        return e
    if tag == "field":
        w, off, lsb, mask = e[1], e[2], e[3], e[4]
        if off < 0 or off + w > len(raw_w):
            return e
        val = int.from_bytes(raw_w[off:off + w], "little") >> lsb
        eff_mask = mask if mask is not None else ((1 << max(1, w * 8 - lsb)) - 1)
        return _const_e(val & eff_mask)
    if tag == "vr":
        return ("vr", _vm_expr_subst(e[1], raw_w, mba_cnt))
    if tag == "mem":
        return ("mem", e[1], _vm_expr_subst(e[2], raw_w, mba_cnt))
    if tag == "un":
        return _un_e(e[1], _vm_expr_subst(e[2], raw_w, mba_cnt), mba_cnt)
    if tag == "bin":
        return _bin_e(e[1], _vm_expr_subst(e[2], raw_w, mba_cnt), _vm_expr_subst(e[3], raw_w, mba_cnt), mba_cnt)
    return e


def _vm_expr_fmt(e: tuple[Any, ...], *, concrete: bool = False, depth: int = 0) -> str:
    if depth > 14:
        return "..."
    tag = e[0]
    if tag == "const":
        v = e[1]
        if concrete and v >= 0x10000:
            return f"0x{v:x}ULL"
        return str(v) if v < 16 else hex(v)
    if tag == "sym":
        return str(e[1])
    if tag == "field":
        return _format_field_label(e, concrete=concrete)
    if tag == "vstack":
        return f"vsp[{e[1]}]"
    if tag == "vr":
        idx_e = e[1]
        if concrete and idx_e[0] == "const":
            return f"vr[{idx_e[1]}]"
        return f"VR[{_vm_expr_fmt(idx_e, concrete=concrete, depth=depth + 1)}]"
    if tag == "mem":
        return f"*(uint{e[1]}_t *)({_vm_expr_fmt(e[2], concrete=concrete, depth=depth + 1)})"
    if tag == "un":
        op, inner = e[1], _vm_expr_fmt(e[2], concrete=concrete, depth=depth + 1)
        if op in {"~", "-"}:
            return f"{op}({inner})" if e[2][0] == "bin" else f"{op}{inner}"
        if concrete and op == "uxtb":
            return f"(uint8_t)({inner})"
        if concrete and op == "uxth":
            return f"(uint16_t)({inner})"
        if concrete and op == "uxtw":
            return f"(uint32_t)({inner})"
        if concrete and op.startswith("sxt") and op[3:].isdigit():
            bits = int(op[3:])
            if bits in {8, 16, 32}:
                return f"(int{bits}_t)({inner})"
        return f"{op}({inner})"
    if tag == "bin":
        op, l, r = e[1], e[2], e[3]
        ls = _vm_expr_fmt(l, concrete=concrete, depth=depth + 1)
        rs = _vm_expr_fmt(r, concrete=concrete, depth=depth + 1)
        if op == "ror":
            return f"ror64({ls}, {rs})"
        if op == "rol":
            return f"rol64({ls}, {rs})"
        if op == "ror32":
            return f"ror32({ls}, {rs})"
        if op == "rol32":
            return f"rol32({ls}, {rs})"
        if op == "sdiv":
            return f"((int64_t)({ls}) / (int64_t)({rs}))"
        if op == "asr":
            return f"((int64_t)({ls}) >> {rs})"
        lp = f"({ls})" if l[0] == "bin" else ls
        rp = f"({rs})" if r[0] == "bin" else rs
        return f"{lp} {op} {rp}"
    return str(e)


def _infer_lifted_op_hint(effects: list[dict[str, Any]], is_backedge: bool) -> tuple[str | None, str | None]:
    """Derive exact `(inferredSemantic, vmOpHint)` from symbolically lifted handler effects."""
    if not effects:
        return None, None
    first = effects[0]
    kind = first["kind"]
    if kind == "host_call":
        return "ext_call", "vm_host_call"
    if kind == "cond_branch":
        return "vm_branch", ("vm_loop_branch" if is_backedge else "vm_cond_branch")
    if kind == "vm_return":
        return "dispatcher_or_nop", "vm_return"
    if kind == "vsp_adjust":
        return "alu", ("vm_push_or_sp_adj" if first["deltaSlots"] > 0 else "vm_pop_or_sp_adj")
    if kind == "mem_store":
        return "store", f"vm_store{first['widthBits']}"
    if kind in {"vr_store", "vstack_store"}:
        ve = first["valExpr"]
        tag = ve[0]
        if kind == "vstack_store" and tag in {"field", "const"}:
            return "alu", "vm_push_imm"
        if kind == "vstack_store" and tag == "vstack":
            return "alu", "vm_stack_dup_or_mov"
        if tag == "mem":
            return "load", f"vm_load{ve[1]}"
        if tag == "vr":
            return "alu", "vm_mov_reg"
        if tag in {"field", "const"}:
            return "alu", "vm_mov_imm"
        if tag == "bin":
            op = ve[1]
            if op in {"rol", "rol32"}:
                return "crypto", "vm_rol"
            if op in {"ror", "ror32"}:
                return "crypto", "vm_ror"
            if op == "^":
                return "crypto", "vm_xor"
            if op == "+":
                return "alu", "vm_add"
            if op == "-":
                return "alu", "vm_sub"
            if op == "*":
                return "alu", "vm_mul"
            if op in {"&", "|"}:
                return "alu", "vm_bitwise"
            if op in {"<<", ">>", "asr"}:
                return "alu", "vm_shift"
        if tag == "un" and ve[1] in {"rev32", "rev64"}:
            return "crypto", "vm_bswap"
    return None, None


def _is_always_even_expr(e: tuple[Any, ...], depth: int = 0) -> bool:
    """Return True if an integer AST expression is provably always even (bit 0 == 0).

    Detects classic OLLVM Bogus Control Flow (BCF) invariants such as `x * (x + 1)`,
    `x * (x - 1)`, `x + x * x` (`madd w, x, x, x`), `x << k (k >= 1)`, and `2 * y`.
    """
    if depth > 6 or not e:
        return False
    tag = e[0]
    if tag == "const":
        return (int(e[1]) & 1) == 0
    if tag == "bin":
        op, l, r = e[1], e[2], e[3]
        if op == "<<":
            return r[0] == "const" and int(r[1]) >= 1
        if op == "&":
            return _is_always_even_expr(l, depth + 1) or _is_always_even_expr(r, depth + 1)
        if op in {"+", "-", "^"}:
            if _is_always_even_expr(l, depth + 1) and _is_always_even_expr(r, depth + 1):
                return True
            if l == r:
                return True
            # x + (x * x) or (x * x) + x  ===  x * (x + 1)  (always even!)
            if op in {"+", "-"}:
                if r[0] == "bin" and r[1] == "*" and r[2] == l and r[3] == l:
                    return True
                if l[0] == "bin" and l[1] == "*" and l[2] == r and l[3] == r:
                    return True
        if op == "*":
            if _is_always_even_expr(l, depth + 1) or _is_always_even_expr(r, depth + 1):
                return True
            # x * (x +- odd), x * (~x), x * (x ^ odd)
            for a, b in ((l, r), (r, l)):
                if b[0] == "un" and b[1] == "~" and b[2] == a:
                    return True
                if b[0] == "bin" and b[1] in {"+", "-", "^"}:
                    if (b[2] == a and b[3][0] == "const" and (int(b[3][1]) & 1) == 1) or (
                        b[1] in {"+", "^"} and b[3] == a and b[2][0] == "const" and (int(b[2][1]) & 1) == 1
                    ):
                        return True
    return False


def _vm_expr_subst_from_regs(
    e: tuple[Any, ...],
    regs_v: list[int],
    field_to_reg: dict[tuple[int, int, int, int | None], int],
    mba_cnt: list[int],
    *,
    subst_operand_regs: bool = False,
    protected_regs: set[str] | None = None,
    expr_to_reg: dict[tuple[Any, ...], int] | None = None,
) -> tuple[Any, ...]:
    if expr_to_reg and e in expr_to_reg:
        ri_ex = expr_to_reg[e]
        if 0 <= ri_ex < len(regs_v):
            return _const_e(regs_v[ri_ex])
    tag = e[0]
    if tag in {"const", "vstack"}:
        return e
    if tag == "sym":
        name = str(e[1])
        if (
            subst_operand_regs
            and name.startswith("x")
            and name[1:].isdigit()
            and (protected_regs is None or name not in protected_regs)
        ):
            ri = int(name[1:])
            if 0 <= ri < len(regs_v) and regs_v[ri] <= 0xFFFF:
                return _const_e(regs_v[ri])
        return e
    if tag == "field":
        w, off, lsb, mask = e[1], e[2], e[3], e[4]
        eff_mask = mask if mask is not None else ((1 << max(1, w * 8 - lsb)) - 1)
        ri = field_to_reg.get((w, off, lsb, mask))
        if ri is not None and ri < len(regs_v):
            return _const_e(regs_v[ri] & eff_mask)
        ri_base = field_to_reg.get((w, off, lsb, None))
        if ri_base is not None and ri_base < len(regs_v):
            return _const_e(regs_v[ri_base] & eff_mask)
        ri_word = field_to_reg.get((w, off, 0, None))
        if ri_word is not None and ri_word < len(regs_v):
            return _const_e((regs_v[ri_word] >> lsb) & eff_mask)
        return e
    if tag == "vr":
        return ("vr", _vm_expr_subst_from_regs(e[1], regs_v, field_to_reg, mba_cnt, subst_operand_regs=subst_operand_regs, protected_regs=protected_regs, expr_to_reg=expr_to_reg))
    if tag == "mem":
        return ("mem", e[1], _vm_expr_subst_from_regs(e[2], regs_v, field_to_reg, mba_cnt, subst_operand_regs=subst_operand_regs, protected_regs=protected_regs, expr_to_reg=expr_to_reg))
    if tag == "un":
        return _un_e(e[1], _vm_expr_subst_from_regs(e[2], regs_v, field_to_reg, mba_cnt, subst_operand_regs=subst_operand_regs, protected_regs=protected_regs, expr_to_reg=expr_to_reg), mba_cnt)
    if tag == "bin":
        return _bin_e(
            e[1],
            _vm_expr_subst_from_regs(e[2], regs_v, field_to_reg, mba_cnt, subst_operand_regs=subst_operand_regs, protected_regs=protected_regs, expr_to_reg=expr_to_reg),
            _vm_expr_subst_from_regs(e[3], regs_v, field_to_reg, mba_cnt, subst_operand_regs=subst_operand_regs, protected_regs=protected_regs, expr_to_reg=expr_to_reg),
            mba_cnt,
        )
    return e


def _render_lifted_effect(
    eff: dict[str, Any],
    *,
    raw_w: bytes | None = None,
    regs_v: list[int] | None = None,
    field_to_reg: dict[tuple[int, int, int, int | None], int] | None = None,
    branch_target_bid: str | None = None,
    decompose_temps: list[int] | None = None,
    temp_c_type: str = "uint64_t",
    subst_operand_regs: bool = False,
    protected_regs: set[str] | None = None,
    expr_to_reg: dict[tuple[Any, ...], int] | None = None,
) -> str:
    mba_cnt = [0]
    concrete = raw_w is not None or (regs_v is not None and (bool(field_to_reg) or subst_operand_regs or bool(expr_to_reg)))

    def _ev(node: tuple[Any, ...]) -> tuple[Any, ...]:
        if raw_w is not None:
            return _vm_expr_subst(node, raw_w, mba_cnt)
        if regs_v is not None and (field_to_reg or subst_operand_regs or expr_to_reg):
            return _vm_expr_subst_from_regs(
                node,
                regs_v,
                field_to_reg or {},
                mba_cnt,
                subst_operand_regs=subst_operand_regs,
                protected_regs=protected_regs,
                expr_to_reg=expr_to_reg,
            )
        return node

    def _fmt_with_temps(val_node: tuple[Any, ...]) -> tuple[str, str]:
        ev_node = _ev(val_node)
        if decompose_temps is not None:
            t_binds, reduced = factor_complex_expr_temps(ev_node, decompose_temps)
            if t_binds:
                prefix = "; ".join(f"{temp_c_type} {tn} = {_vm_expr_fmt(te, concrete=concrete)}" for tn, te in t_binds) + "; "
                return prefix, _vm_expr_fmt(reduced, concrete=concrete)
        return "", _vm_expr_fmt(ev_node, concrete=concrete)

    kind = eff["kind"]
    if kind == "vr_store":
        dst_s = _vm_expr_fmt(("vr", _ev(eff["dstIdx"])), concrete=concrete)
        pre_s, val_s = _fmt_with_temps(eff["valExpr"])
        return f"{pre_s}{dst_s} = {val_s}"
    if kind == "vstack_store":
        pre_s, val_s = _fmt_with_temps(eff["valExpr"])
        return f"{pre_s}vsp[{eff['slotOff']}] = {val_s}"
    if kind == "vsp_adjust":
        ds = int(eff["deltaSlots"])
        return f"vsp += {ds}" if ds >= 0 else f"vsp -= {-ds}"
    if kind == "mem_store":
        addr_s = _vm_expr_fmt(_ev(eff["addrExpr"]), concrete=concrete)
        pre_s, val_s = _fmt_with_temps(eff["valExpr"])
        return f"{pre_s}*(uint{eff['widthBits']}_t *)({addr_s}) = {val_s}"
    if kind == "cond_branch":
        cond = eff["cond"]
        c_op = _COND_TO_C.get(cond, cond)
        lhs_e = _ev(eff["lhs"])
        rhs_e = _ev(eff["rhs"])
        lhs_s = _vm_expr_fmt(lhs_e, concrete=concrete)
        rhs_s = _vm_expr_fmt(rhs_e, concrete=concrete)
        if cond in _SIGNED_CONDS:
            c_cast = "int32_t" if eff.get("cmpWidth") == 32 else "int64_t"
            lhs_s = f"({c_cast})({lhs_s})"
            rhs_s = f"({c_cast})({rhs_s})"
        tgt_s = branch_target_bid or _vm_expr_fmt(_ev(eff["targetExpr"]), concrete=concrete)
        return f"if ({lhs_s} {c_op} {rhs_s}) goto {tgt_s}"
    if kind == "host_call":
        args_s = ", ".join(_vm_expr_fmt(_ev(a), concrete=concrete) for a in eff["args"])
        return f"vm_host_call_{eff['target']}({args_s})"
    if kind == "vm_return":
        pre_s, ret_s = _fmt_with_temps(eff["valExpr"])
        return f"{pre_s}return {ret_s}"
    return "/* unknown */"


def _detect_vm_storage_layout(
    handler_disasms: list[list[str]],
    vpc_reg: str | None,
) -> tuple[str | None, int, str | None, int]:
    """Detect both Register-VM VRF (`[vrf, idx, lsl/uxtw #2/#3]`) AND Stack-VM VSP (`[vsp], #+-4/8`, `[vsp, #+-4/8]!`, `add/sub vsp, #4/8`).

    Returns `(vrf_base_reg, vrf_shift, vsp_base_reg, vsp_elem_bytes)`.
    """
    vpc_c = _canon_reg(vpc_reg) if vpc_reg else None
    reg_votes: Counter[str] = Counter()
    shift_by_reg: dict[str, Counter[int]] = {}
    for lines in handler_disasms:
        sp_aliases: set[str] = set()
        shifted_idx: dict[str, int] = {}
        for ln in lines[:48]:
            text = ln.split(": ", 1)[1].strip().lower() if ": " in ln else ln.strip().lower()
            if not text:
                continue
            parts = text.split(None, 1)
            mnem = parts[0]
            ops = _split_arm_ops(parts[1]) if len(parts) > 1 else []
            if mnem == "mov" and len(ops) == 2 and ops[1].strip() == "sp":
                sp_aliases.add(_canon_reg(ops[0]))
                continue
            if mnem == "add" and len(ops) == 3 and ops[1].strip() == "sp" and ops[2].strip() in {"#0", "#0x0"}:
                sp_aliases.add(_canon_reg(ops[0]))
                continue
            if mnem in {"lsl", "ubfiz"} and len(ops) >= 3 and ops[2].startswith("#"):
                try:
                    sh_v = int(ops[2][1:], 0)
                    if sh_v in {2, 3}:
                        shifted_idx[_canon_reg(ops[0])] = sh_v
                except ValueError:
                    pass
            if not (_LOAD_RE.match(mnem) or _STORE_RE.match(mnem)) or mnem in {"ldp", "ldnp", "stp", "stnp"}:
                if ops:
                    dst_r = _canon_reg(ops[0])
                    sp_aliases.discard(dst_r)
                    if mnem not in {"lsl", "ubfiz"}:
                        shifted_idx.pop(dst_r, None)
                continue
            base, idx_r, shift, _imm, _wb = _parse_mem_bracket(ops, 1)
            eff_base = "sp" if (base in sp_aliases) else base
            eff_shift = shift if shift in {2, 3} else shifted_idx.get(idx_r or "", 0)
            if eff_base and (eff_base != "sp" or base in sp_aliases) and eff_base != vpc_c and idx_r is not None and eff_shift in {2, 3}:
                reg_votes[eff_base] += 1
                shift_by_reg.setdefault(eff_base, Counter())[eff_shift] += 1
            if _LOAD_RE.match(mnem) and ops:
                dst_r = _canon_reg(ops[0])
                sp_aliases.discard(dst_r)
                shifted_idx.pop(dst_r, None)
    best_vrf = reg_votes.most_common(1)[0][0] if reg_votes else None
    best_shift = shift_by_reg[best_vrf].most_common(1)[0][0] if best_vrf else 3

    # Pass 2: Detect Stack-VM Virtual Stack Pointer (VSP) across handlers
    vsp_votes: Counter[str] = Counter()
    vsp_handlers: dict[str, set[int]] = {}
    vsp_widths: dict[str, Counter[int]] = {}
    for h_i, lines in enumerate(handler_disasms):
        adj_regs: dict[str, int] = {}
        mem_regs: dict[str, int] = {}
        for ln in lines[:40]:
            text = ln.split(": ", 1)[1].strip().lower() if ": " in ln else ln.strip().lower()
            if not text:
                continue
            parts = text.split(None, 1)
            mnem = parts[0]
            ops = _split_arm_ops(parts[1]) if len(parts) > 1 else []
            if mnem in {"add", "sub"} and len(ops) >= 3 and ops[2].startswith("#"):
                r0, r1 = _canon_reg(ops[0]), _canon_reg(ops[1])
                if r0 == r1 and r0 not in {"sp", vpc_c, best_vrf} and _CANON_REG_RE.match(r0):
                    try:
                        step = abs(int(ops[2][1:], 0))
                    except ValueError:
                        step = 0
                    if step in {4, 8, 12, 16, 24, 32}:
                        adj_regs[r0] = step
                continue
            if (_LOAD_RE.match(mnem) or _STORE_RE.match(mnem)) and len(ops) >= 2 and mnem not in {"ldp", "ldnp", "stp", "stnp"}:
                base, idx_r, _sh, imm_off, wb_d = _parse_mem_bracket(ops, 1)
                if not base or base in {"sp", vpc_c, best_vrf} or idx_r is not None:
                    continue
                w_b = _load_store_width_bytes(mnem, ops[0])
                if w_b not in {4, 8}:
                    continue
                if abs(wb_d) in {4, 8}:
                    vsp_votes[base] += 2
                    vsp_handlers.setdefault(base, set()).add(h_i)
                    vsp_widths.setdefault(base, Counter())[abs(wb_d)] += 2
                elif -64 <= imm_off <= 64 and (imm_off % w_b) == 0:
                    mem_regs[base] = w_b
        for r_cand, w_b in mem_regs.items():
            if r_cand in adj_regs:
                vsp_votes[r_cand] += 2
                vsp_handlers.setdefault(r_cand, set()).add(h_i)
                vsp_widths.setdefault(r_cand, Counter())[w_b] += 2

    best_vsp: str | None = None
    best_vsp_elem = 8
    for cand_r, cnt in vsp_votes.most_common():
        if cnt >= 4 and len(vsp_handlers.get(cand_r, ())) >= 2:
            best_vsp = cand_r
            best_vsp_elem = vsp_widths[cand_r].most_common(1)[0][0]
            break
    return best_vrf, best_shift, best_vsp, best_vsp_elem


def _detect_vrf_layout(handler_disasms: list[list[str]], vpc_reg: str | None) -> tuple[str | None, int]:
    vrf_reg, vrf_shift, _vsp_r, _vsp_w = _detect_vm_storage_layout(handler_disasms, vpc_reg)
    return vrf_reg, vrf_shift


def _lift_vm_handler_body(
    disasm_lines: list[str],
    *,
    vpc_reg: str | None,
    vpc_delta: int,
    decoded_fields: dict[str, tuple[Any, ...]],
    vm_ctx_regs: set[str],
    stride_bytes: int,
    vrf_base_reg: str | None = None,
    vrf_shift: int = 3,
    vsp_base_reg: str | None = None,
    vsp_elem_bytes: int = 8,
) -> dict[str, Any]:
    """Symbolically lift one ARM64 VMP handler basic block into structured Register-VM or Stack-VM equations."""
    vpc_c = _canon_reg(vpc_reg) if vpc_reg else None
    vrf_c = _canon_reg(vrf_base_reg) if vrf_base_reg else None
    vsp_c = _canon_reg(vsp_base_reg) if vsp_base_reg else None
    vrf_elem_bytes = 1 << vrf_shift
    vsp_delta = 0
    reg_env: dict[str, tuple[Any, ...]] = dict(decoded_fields)
    if vpc_c:
        reg_env[vpc_c] = _bin_e("+", _sym_e("VPC"), _const_e(vpc_delta), [0]) if vpc_delta else _sym_e("VPC")
    if vsp_c:
        reg_env[vsp_c] = _sym_e("VSP")
    for ctx_r in vm_ctx_regs:
        cr = _canon_reg(ctx_r)
        if cr not in {vpc_c, vsp_c} and cr not in reg_env:
            reg_env[cr] = _sym_e("vr" if cr == vrf_c else f"ctx_{cr}")

    mba_cnt = [0]
    effects: list[dict[str, Any]] = []
    vrf_votes: Counter[str] = Counter()
    vrf_alias_regs: set[str] = set()
    last_cmp: tuple[tuple[Any, ...], tuple[Any, ...], int] | None = None
    pending_fallthrough_br: tuple[str, int, tuple[Any, ...], tuple[Any, ...], int] | None = None
    pending_csel_br: dict[str, tuple[str, int, tuple[Any, ...], tuple[Any, ...]]] = {}
    reg_env_dirty_x0 = False

    def _is_vrf_base(base: str | None) -> bool:
        if not base or base == vpc_c:
            return False
        if vrf_c is not None:
            return base == vrf_c or base in vrf_alias_regs
        return base != "sp"

    def _extract_vrf_indexed(base: str | None, idx_r: str | None, shift: int) -> tuple[Any, ...] | None:
        if not _is_vrf_base(base) or idx_r is None:
            return None
        if shift in {2, 3}:
            return _eval_op(idx_r)
        if shift == 0 and vrf_c is not None:
            idx_e = _eval_op(idx_r)
            if idx_e[0] == "bin" and idx_e[1] == "<<" and idx_e[3] == ("const", vrf_shift):
                return idx_e[2]
        return None

    def _is_vrf_fixed(base: str | None, idx_r: str | None, imm_off: int, w_bytes: int) -> bool:
        if vrf_c is None or not _is_vrf_base(base) or idx_r is not None:
            return False
        return w_bytes == vrf_elem_bytes and 0 <= imm_off < 64 * vrf_elem_bytes and (imm_off % vrf_elem_bytes) == 0

    def _eval_op(tok: str) -> tuple[Any, ...]:
        s = tok.strip().lower()
        if s in {"xzr", "wzr"}:
            return _const_e(0)
        if s.startswith("#"):
            try:
                return _const_e(int(s[1:], 0))
            except ValueError:
                return _sym_e(s)
        cr = _canon_reg(s)
        if _CANON_REG_RE.match(cr):
            return reg_env.get(cr, _sym_e(cr))
        return _sym_e(s)

    def _flush_pending_br() -> None:
        nonlocal pending_fallthrough_br
        if pending_fallthrough_br is not None and vpc_c and vpc_c in reg_env:
            p_cond, p_cw, p_lhs, p_rhs, _ = pending_fallthrough_br
            effects.append({
                "kind": "cond_branch",
                "cond": p_cond,
                "cmpWidth": p_cw,
                "lhs": p_lhs,
                "rhs": p_rhs,
                "targetExpr": reg_env[vpc_c],
            })
            pending_fallthrough_br = None

    bounded_lines = disasm_lines[:128]
    skipped_opaque = 0
    skip_until_va = -1
    for ln_idx, ln in enumerate(bounded_lines):
        if ": " in ln:
            va_part, text_raw = ln.split(": ", 1)
            try:
                cur_va = int(va_part.strip(), 16)
            except ValueError:
                cur_va = -1
            text = text_raw.strip().lower()
        else:
            cur_va = -1
            text = ln.strip().lower()
        if not text:
            continue
        if skip_until_va >= 0 and cur_va >= 0 and cur_va < skip_until_va:
            continue
        skip_until_va = -1
        if pending_fallthrough_br is not None and cur_va >= 0 and cur_va >= pending_fallthrough_br[4]:
            _flush_pending_br()
            break

        parts = text.split(None, 1)
        mnem = parts[0]
        ops = _split_arm_ops(parts[1]) if len(parts) > 1 else []

        # Stop cleanly at unconditional handler exit / tail dispatch branch
        if mnem in {"b", "br", "braa", "brab", "ret", "retaa", "retab"}:
            _flush_pending_br()
            break

        # Handle compiler-emitted conditional skip over VPC update (`cmp ...; b.<cond> .Lexit; add vpc, vpc, off`)
        if mnem.startswith("b.") or mnem in {"cbz", "cbnz"}:
            if vpc_c and pending_fallthrough_br is None and ops:
                tgt_tok = ops[-1].lstrip("#")
                try:
                    b_tgt_va = int(tgt_tok, 0)
                except ValueError:
                    b_tgt_va = -1
                writes_vpc_before_tgt = False
                if b_tgt_va > cur_va >= 0:
                    for rem_ln in bounded_lines[ln_idx + 1:]:
                        if ": " not in rem_ln:
                            continue
                        r_va_s, r_txt = rem_ln.split(": ", 1)
                        try:
                            r_va = int(r_va_s.strip(), 16)
                        except ValueError:
                            break
                        if r_va >= b_tgt_va:
                            break
                        r_parts = r_txt.strip().lower().split(None, 1)
                        if len(r_parts) > 1:
                            r_ops = _split_arm_ops(r_parts[1])
                            if r_ops and _canon_reg(r_ops[0]) == vpc_c:
                                writes_vpc_before_tgt = True
                                break
                if writes_vpc_before_tgt:
                    if mnem.startswith("b.") and last_cmp is not None:
                        raw_c = mnem[2:]
                        inv_c = _INVERT_COND.get(raw_c)
                        if inv_c:
                            pending_fallthrough_br = (inv_c, last_cmp[2], last_cmp[0], last_cmp[1], b_tgt_va)
                            continue
                    elif mnem in {"cbz", "cbnz"} and len(ops) >= 2:
                        cw = 32 if ops[0].strip().startswith("w") else 64
                        inv_c = "ne" if mnem == "cbz" else "eq"
                        pending_fallthrough_br = (inv_c, cw, _eval_op(ops[0]), _const_e(0), b_tgt_va)
                        continue
            # Opaque-predicate / internal-guard tolerance: if a forward internal branch stays within
            # this handler (doesn't touch VPC and handler continues), keep lifting along the main path
            # up to 4 internal branches instead of returning `liftedSemantics: None`!
            if skipped_opaque < 4 and ln_idx + 1 < len(bounded_lines):
                skipped_opaque += 1
                continue
            break

        if mnem.startswith(("tbz", "tbnz")):
            # Statically prove classic OLLVM BCF parity opaque predicates (e.g. `tbz (x*(x+1)), #0, .Lreal`)
            if len(ops) >= 3 and ops[1].strip() in {"#0", "#0x0"}:
                bit_expr = _eval_op(ops[0])
                if _is_always_even_expr(bit_expr):
                    if mnem == "tbz":
                        try:
                            t_va = int(ops[2].strip().lstrip("#"), 0)
                            if cur_va >= 0 and t_va > cur_va:
                                skip_until_va = t_va
                                continue
                        except ValueError:
                            pass
                    else:
                        # `tbnz even_expr, #0, tgt` is provably never taken
                        continue
            if skipped_opaque < 4 and ln_idx + 1 < len(bounded_lines):
                skipped_opaque += 1
                continue
            break

        if mnem in {"bl", "blr", "blraa", "blrab"}:
            tgt_raw = ops[0].lstrip("#") if ops else "0"
            call_args: list[tuple[Any, ...]] = []
            if "x0" in reg_env:
                call_args.append(reg_env["x0"])
            if "x1" in reg_env and reg_env["x1"][0] in {"field", "vr", "const", "bin", "mem", "sym"}:
                call_args.append(reg_env["x1"])
            if "x2" in reg_env and reg_env["x2"][0] in {"field", "vr", "const", "bin", "mem"}:
                call_args.append(reg_env["x2"])
            effects.append({"kind": "host_call", "target": tgt_raw, "args": call_args})
            reg_env["x0"] = _sym_e(f"call_{tgt_raw}_ret")
            vrf_alias_regs.discard("x0")
            continue

        if mnem == "cmp" and len(ops) >= 2:
            c0 = _canon_reg(ops[0])
            c1 = _canon_reg(ops[1])
            # Ignore VPC bounds checks (`cmp vpc, end_reg`) so VM compare flags survive
            if vpc_c and (c0 == vpc_c or c1 == vpc_c):
                continue
            cmp_w = 32 if ops[0].strip().startswith("w") else 64
            last_cmp = (_eval_op(ops[0]), _eval_op(ops[1]), cmp_w)
            continue

        if mnem == "csel" and len(ops) >= 4:
            dst = _canon_reg(ops[0])
            t_e = _eval_op(ops[1])
            f_e = _eval_op(ops[2])
            cond = ops[3].strip().lower()
            vrf_alias_regs.discard(dst)
            if vpc_c and dst == vpc_c and last_cmp is not None:
                is_f_fallthrough = _canon_reg(ops[2]) == vpc_c
                eff_cond = cond if is_f_fallthrough else _INVERT_COND.get(cond, cond)
                effects.append({
                    "kind": "cond_branch",
                    "cond": eff_cond,
                    "cmpWidth": last_cmp[2],
                    "lhs": last_cmp[0],
                    "rhs": last_cmp[1],
                    "targetExpr": t_e if is_f_fallthrough else f_e,
                })
            elif last_cmp is not None and _CANON_REG_RE.match(dst):
                # Track conditional delta register (e.g. `csel w8, wzr, w8, eq; add x26, x26, w8, sxtw #2`)
                is_t_zero = (t_e == _const_e(0))
                eff_cond = _INVERT_COND.get(cond, cond) if is_t_zero else cond
                pending_csel_br[dst] = (eff_cond, last_cmp[2], last_cmp[0], last_cmp[1])
            continue

        if mnem == "cset" and len(ops) >= 2 and last_cmp is not None:
            dst = _canon_reg(ops[0])
            cond = ops[1].strip().lower()
            c_op = _COND_TO_C.get(cond)
            if c_op and _CANON_REG_RE.match(dst):
                vrf_alias_regs.discard(dst)
                reg_env[dst] = ("bin", c_op, last_cmp[0], last_cmp[1])
                if dst == "x0":
                    reg_env_dirty_x0 = True
            continue

        if mnem in {"ldp", "ldnp"} and len(ops) >= 3 and vsp_c:
            d0, d1 = _canon_reg(ops[0]), _canon_reg(ops[1])
            base, idx_r, _sh, imm_off, wb_d = _parse_mem_bracket(ops, 2)
            w_bytes = _load_store_width_bytes("ldr", ops[0])
            if base == vsp_c and idx_r is None and w_bytes == vsp_elem_bytes:
                eff_vsp_off = vsp_delta + imm_off
                if wb_d:
                    vsp_delta += wb_d
                    reg_env[vsp_c] = _bin_e("+", _sym_e("VSP"), _const_e(vsp_delta), mba_cnt) if vsp_delta >= 0 else _bin_e("-", _sym_e("VSP"), _const_e(-vsp_delta), mba_cnt)
                if (eff_vsp_off % vsp_elem_bytes) == 0:
                    slot0 = eff_vsp_off // vsp_elem_bytes
                    if _CANON_REG_RE.match(d0) and d0 != vsp_c:
                        reg_env[d0] = ("vstack", slot0)
                        if d0 == "x0":
                            reg_env_dirty_x0 = True
                    if _CANON_REG_RE.match(d1) and d1 != vsp_c:
                        reg_env[d1] = ("vstack", slot0 + 1)
                        if d1 == "x0":
                            reg_env_dirty_x0 = True
                continue

        if mnem in {"stp", "stnp"} and len(ops) >= 3 and vsp_c:
            v0, v1 = _eval_op(ops[0]), _eval_op(ops[1])
            base, idx_r, _sh, imm_off, wb_s = _parse_mem_bracket(ops, 2)
            w_bytes = _load_store_width_bytes("str", ops[0])
            if base == vsp_c and idx_r is None and w_bytes == vsp_elem_bytes:
                eff_vsp_off = vsp_delta + imm_off
                if wb_s:
                    vsp_delta += wb_s
                    reg_env[vsp_c] = _bin_e("+", _sym_e("VSP"), _const_e(vsp_delta), mba_cnt) if vsp_delta >= 0 else _bin_e("-", _sym_e("VSP"), _const_e(-vsp_delta), mba_cnt)
                if (eff_vsp_off % vsp_elem_bytes) == 0:
                    slot0 = eff_vsp_off // vsp_elem_bytes
                    effects.append({"kind": "vstack_store", "slotOff": slot0, "valExpr": v0})
                    effects.append({"kind": "vstack_store", "slotOff": slot0 + 1, "valExpr": v1})
                continue

        if _LOAD_RE.match(mnem) and len(ops) >= 2 and mnem not in {"ldp", "ldnp"}:
            dst = _canon_reg(ops[0])
            if not _CANON_REG_RE.match(dst):
                continue
            base, idx_r, shift, imm_off, wb_d = _parse_mem_bracket(ops, 1)
            w_bytes = _load_store_width_bytes(mnem, ops[0])
            if base == vpc_c and idx_r is None:
                eff_off = vpc_delta + imm_off
                if wb_d:
                    vpc_delta += wb_d
                    if vpc_c:
                        reg_env[vpc_c] = _bin_e("+", _sym_e("VPC"), _const_e(vpc_delta), mba_cnt)
                if dst != vpc_c and 0 <= eff_off < max(stride_bytes, 64):
                    fld_e: tuple[Any, ...] = _make_field_e(w_bytes, eff_off)
                    if mnem in {"ldrsb", "ldursb"}:
                        fld_e = _un_e("sxt8", fld_e, mba_cnt)
                    elif mnem in {"ldrsh", "ldursh"}:
                        fld_e = _un_e("sxt16", fld_e, mba_cnt)
                    elif mnem in {"ldrsw", "ldursw"}:
                        fld_e = _un_e("sxt32", fld_e, mba_cnt)
                    reg_env[dst] = fld_e
                    continue
            if base == vsp_c and idx_r is None and w_bytes in {4, 8} and w_bytes <= vsp_elem_bytes:
                eff_vsp_off = vsp_delta + imm_off
                if wb_d:
                    vsp_delta += wb_d
                    reg_env[vsp_c] = _bin_e("+", _sym_e("VSP"), _const_e(vsp_delta), mba_cnt) if vsp_delta >= 0 else _bin_e("-", _sym_e("VSP"), _const_e(-vsp_delta), mba_cnt)
                if dst != vsp_c and (eff_vsp_off % vsp_elem_bytes) == 0:
                    reg_env[dst] = ("vstack", eff_vsp_off // vsp_elem_bytes)
                    if dst == "x0":
                        reg_env_dirty_x0 = True
                    continue
            vrf_idx_e = _extract_vrf_indexed(base, idx_r, shift)
            if vrf_idx_e is not None:
                assert base is not None
                vrf_votes["sp" if base in vrf_alias_regs else base] += 1
                vrf_alias_regs.discard(dst)
                reg_env[dst] = ("vr", vrf_idx_e)
                if dst == "x0":
                    reg_env_dirty_x0 = True
                continue
            if _is_vrf_fixed(base, idx_r, imm_off, w_bytes):
                assert base is not None
                vrf_votes["sp" if base in vrf_alias_regs else base] += 1
                vrf_alias_regs.discard(dst)
                reg_env[dst] = ("vr", _const_e(imm_off // vrf_elem_bytes))
                if dst == "x0":
                    reg_env_dirty_x0 = True
                continue
            if base is not None:
                addr_e = _eval_op(base)
                if idx_r is not None:
                    idx_e = _eval_op(idx_r)
                    if shift:
                        idx_e = _bin_e("<<", idx_e, _const_e(shift), mba_cnt)
                    addr_e = _bin_e("+", addr_e, idx_e, mba_cnt)
                elif imm_off:
                    addr_e = _bin_e("+", addr_e, _const_e(imm_off), mba_cnt)
                vrf_alias_regs.discard(dst)
                reg_env[dst] = ("mem", w_bytes * 8, addr_e)
                if dst == "x0":
                    reg_env_dirty_x0 = True
            continue

        if _STORE_RE.match(mnem) and len(ops) >= 2 and mnem not in {"stp", "stnp"}:
            val_e = _eval_op(ops[0])
            base, idx_r, shift, imm_off, wb_s = _parse_mem_bracket(ops, 1)
            w_bytes = _load_store_width_bytes(mnem, ops[0])
            if base == vsp_c and idx_r is None and w_bytes in {4, 8} and w_bytes <= vsp_elem_bytes:
                eff_vsp_off = vsp_delta + imm_off
                if wb_s:
                    vsp_delta += wb_s
                    reg_env[vsp_c] = _bin_e("+", _sym_e("VSP"), _const_e(vsp_delta), mba_cnt) if vsp_delta >= 0 else _bin_e("-", _sym_e("VSP"), _const_e(-vsp_delta), mba_cnt)
                if (eff_vsp_off % vsp_elem_bytes) == 0:
                    effects.append({"kind": "vstack_store", "slotOff": eff_vsp_off // vsp_elem_bytes, "valExpr": val_e})
                    continue
            vrf_idx_s = _extract_vrf_indexed(base, idx_r, shift)
            if vrf_idx_s is not None:
                assert base is not None
                vrf_votes["sp" if base in vrf_alias_regs else base] += 1
                effects.append({"kind": "vr_store", "dstIdx": vrf_idx_s, "valExpr": val_e})
                continue
            if _is_vrf_fixed(base, idx_r, imm_off, w_bytes):
                assert base is not None
                vrf_votes["sp" if base in vrf_alias_regs else base] += 1
                effects.append({"kind": "vr_store", "dstIdx": _const_e(imm_off // vrf_elem_bytes), "valExpr": val_e})
                continue
            if base is not None and base != "sp":
                addr_e = _eval_op(base)
                if idx_r is not None:
                    idx_e = _eval_op(idx_r)
                    if shift:
                        idx_e = _bin_e("<<", idx_e, _const_e(shift), mba_cnt)
                    addr_e = _bin_e("+", addr_e, idx_e, mba_cnt)
                elif imm_off:
                    addr_e = _bin_e("+", addr_e, _const_e(imm_off), mba_cnt)
                effects.append({"kind": "mem_store", "widthBits": w_bytes * 8, "addrExpr": addr_e, "valExpr": val_e})
            continue

        if not ops or _is_zero_reg(ops[0]):
            continue
        dst = _canon_reg(ops[0])
        if not _CANON_REG_RE.match(dst):
            continue
        if vsp_c and dst == vsp_c and mnem in {"add", "sub"} and len(ops) >= 3 and _canon_reg(ops[1]) == vsp_c and ops[2].startswith("#"):
            try:
                step_v = int(ops[2][1:], 0)
                vsp_delta += step_v if mnem == "add" else -step_v
                reg_env[vsp_c] = _bin_e("+", _sym_e("VSP"), _const_e(vsp_delta), mba_cnt) if vsp_delta >= 0 else _bin_e("-", _sym_e("VSP"), _const_e(-vsp_delta), mba_cnt)
                continue
            except ValueError:
                pass
        is_w_dst = ops[0].strip().startswith("w")
        # Track stack-allocated VRF aliases (`mov x10, sp` / `add x10, sp, #0`)
        if vrf_c == "sp" and (
            (mnem == "mov" and len(ops) == 2 and ops[1].strip() == "sp")
            or (mnem == "add" and len(ops) == 3 and ops[1].strip() == "sp" and ops[2].strip() in {"#0", "#0x0"})
        ):
            vrf_alias_regs.add(dst)
            reg_env[dst] = _sym_e("vr")
            continue
        vrf_alias_regs.discard(dst)

        expr: tuple[Any, ...] | None = None
        if mnem in {"mov", "movz"} and len(ops) >= 2:
            v = _eval_op(ops[1])
            if len(ops) >= 3:
                v = _apply_shift_mod(v, ops[2], mba_cnt)
            expr = v
        elif mnem == "movk" and len(ops) >= 2 and ops[1].startswith("#"):
            try:
                imm_v = int(ops[1][1:], 0) & 0xFFFF
                sh_v = 0
                if len(ops) >= 3 and "lsl" in ops[2]:
                    sh_v = int(ops[2].split("#", 1)[1], 0)
                prev_e = reg_env.get(dst)
                if prev_e and prev_e[0] == "const":
                    expr = _const_e((int(prev_e[1]) & ~(0xFFFF << sh_v)) | (imm_v << sh_v))
                else:
                    expr = _const_e(imm_v << sh_v)
            except ValueError:
                pass
        elif mnem in {"adrp", "adr"} and len(ops) >= 2 and ops[1].startswith("#"):
            try:
                expr = _const_e(int(ops[1][1:], 0))
            except ValueError:
                pass
        elif mnem == "mvn" and len(ops) >= 2:
            expr = _un_e("~", _eval_op(ops[1]), mba_cnt)
        elif mnem in {"neg", "negs"} and len(ops) >= 2:
            expr = _un_e("-", _eval_op(ops[1]), mba_cnt)
        elif mnem in {"uxtb", "uxth", "uxtw"} and len(ops) >= 2:
            src_e = _eval_op(ops[1])
            expr = _fold_field_bitop(src_e, mnem) if src_e[0] == "field" else _un_e(mnem, src_e, mba_cnt)
        elif mnem in {"sxtb", "sxth", "sxtw"} and len(ops) >= 2:
            bits = 8 if mnem == "sxtb" else (16 if mnem == "sxth" else 32)
            src_e = _eval_op(ops[1])
            base_e = _fold_field_bitop(src_e, f"uxt{mnem[3]}") if src_e[0] == "field" else src_e
            expr = _un_e(f"sxt{bits}", base_e, mba_cnt)
        elif mnem in {"ubfx", "sbfx"} and len(ops) >= 4:
            src_e = _eval_op(ops[1])
            lsb_e = _eval_op(ops[2])
            wid_e = _eval_op(ops[3])
            if lsb_e[0] == "const" and wid_e[0] == "const":
                b_lsb, b_wid = int(lsb_e[1]), int(wid_e[1])
                if 0 <= b_lsb < 64 and 0 < b_wid <= 64:
                    if src_e[0] == "field":
                        bf_e = _fold_field_bitop(src_e, "ubfx", b_lsb, b_wid)
                    else:
                        bf_e = _bin_e("&", _bin_e(">>", src_e, lsb_e, mba_cnt), _const_e((1 << b_wid) - 1), mba_cnt)
                    expr = _un_e(f"sxt{b_wid}", bf_e, mba_cnt) if mnem == "sbfx" else bf_e
        elif mnem == "ubfiz" and len(ops) >= 4:
            src_e = _eval_op(ops[1])
            lsb_e = _eval_op(ops[2])
            wid_e = _eval_op(ops[3])
            if lsb_e[0] == "const" and wid_e[0] == "const":
                b_lsb, b_wid = int(lsb_e[1]), int(wid_e[1])
                masked = src_e if b_wid >= 32 else _bin_e("&", src_e, _const_e((1 << b_wid) - 1), mba_cnt)
                expr = _bin_e("<<", masked, lsb_e, mba_cnt) if b_lsb > 0 else masked
        elif mnem == "extr" and len(ops) >= 4 and _canon_reg(ops[1]) == _canon_reg(ops[2]):
            expr = _bin_e("ror32" if is_w_dst else "ror", _eval_op(ops[1]), _eval_op(ops[3]), mba_cnt)
        elif mnem in {"rev", "rev32"} and len(ops) >= 2:
            expr = _un_e("rev32" if (is_w_dst or mnem == "rev32") else "rev64", _eval_op(ops[1]), mba_cnt)
        elif mnem in {"add", "adds", "sub", "subs", "eor", "eon", "and", "ands", "orr", "orn", "bic", "bics", "mul", "udiv", "sdiv", "lsl", "lsr", "asr", "ror"} and len(ops) >= 3:
            lhs = _eval_op(ops[1])
            rhs = _eval_op(ops[2])
            if len(ops) >= 4:
                rhs = _apply_shift_mod(rhs, ops[3], mba_cnt)
            # Propagate conditional branch info if `csel`-derived register feeds a `vpc` update!
            if vpc_c and mnem in {"add", "adds", "sub", "subs"}:
                c1_r = _canon_reg(ops[1])
                c2_r = _canon_reg(ops[2])
                csel_info = pending_csel_br.get(c1_r) or pending_csel_br.get(c2_r)
                if csel_info is not None:
                    if dst == vpc_c:
                        effects.append({
                            "kind": "cond_branch",
                            "cond": csel_info[0],
                            "cmpWidth": csel_info[1],
                            "lhs": csel_info[2],
                            "rhs": csel_info[3],
                            "targetExpr": _bin_e("+" if mnem.startswith("add") else "-", lhs, rhs, mba_cnt),
                        })
                    else:
                        pending_csel_br[dst] = csel_info
            # Cleanly fold register-index / bitfield masks & shifts directly onto bytecode `field` nodes
            if mnem in {"and", "ands"} and lhs[0] == "field" and rhs[0] == "const":
                expr = _fold_field_bitop(lhs, "and", int(rhs[1]))
            elif mnem == "lsr" and lhs[0] == "field" and rhs[0] == "const":
                expr = _fold_field_bitop(lhs, "lsr", int(rhs[1]))
            elif mnem in {"add", "adds"}:
                expr = _bin_e("+", lhs, rhs, mba_cnt)
            elif mnem in {"sub", "subs"}:
                expr = _bin_e("-", lhs, rhs, mba_cnt)
            elif mnem == "eor":
                expr = _bin_e("^", lhs, rhs, mba_cnt)
            elif mnem == "eon":
                expr = _bin_e("^", lhs, _un_e("~", rhs, mba_cnt), mba_cnt)
            elif mnem in {"and", "ands"}:
                expr = _bin_e("&", lhs, rhs, mba_cnt)
            elif mnem == "orr":
                expr = _bin_e("|", lhs, rhs, mba_cnt)
            elif mnem == "orn":
                expr = _bin_e("|", lhs, _un_e("~", rhs, mba_cnt), mba_cnt)
            elif mnem in {"bic", "bics"}:
                expr = _bin_e("&", lhs, _un_e("~", rhs, mba_cnt), mba_cnt)
            elif mnem == "mul":
                expr = _bin_e("*", lhs, rhs, mba_cnt)
            elif mnem == "udiv":
                expr = _bin_e("/", lhs, rhs, mba_cnt)
            elif mnem == "sdiv":
                expr = _bin_e("sdiv", lhs, rhs, mba_cnt)
            elif mnem == "lsl":
                expr = _bin_e("<<", lhs, rhs, mba_cnt)
            elif mnem == "lsr":
                expr = _bin_e(">>", lhs, rhs, mba_cnt)
            elif mnem == "asr":
                expr = _bin_e("asr", lhs, rhs, mba_cnt)
            elif mnem == "ror":
                expr = _bin_e("ror32" if is_w_dst else "ror", lhs, rhs, mba_cnt)
        elif mnem in {"madd", "msub"} and len(ops) >= 4:
            prod = _bin_e("*", _eval_op(ops[1]), _eval_op(ops[2]), mba_cnt)
            acc = _eval_op(ops[3])
            expr = _bin_e("+" if mnem == "madd" else "-", acc, prod, mba_cnt)
        if expr is not None:
            if _expr_size(expr, limit=113) > 112:
                expr = _sym_e(f"tmp_{dst}_{len(effects)}")
            reg_env[dst] = expr
            # Track indirect VSP updates (e.g. Clang DUP: `add x13, x8, #8; str x12, [x8]; mov x8, x13`)
            if vsp_c and dst == vsp_c:
                if expr == ("sym", "VSP"):
                    vsp_delta = 0
                elif expr[0] == "bin" and expr[1] in {"+", "-"} and expr[2] == ("sym", "VSP") and expr[3][0] == "const":
                    vsp_delta = int(expr[3][1]) if expr[1] == "+" else -int(expr[3][1])
            if dst == "x0" and expr[0] != "const":
                reg_env_dirty_x0 = True

    _flush_pending_br()
    if vsp_c and vsp_delta != 0 and (vsp_delta % vsp_elem_bytes) == 0:
        has_ret = any(ef["kind"] == "vm_return" for ef in effects) or (not effects and reg_env_dirty_x0)
        if not has_ret:
            effects.append({"kind": "vsp_adjust", "deltaSlots": vsp_delta // vsp_elem_bytes})
    if not effects and reg_env_dirty_x0 and "x0" in reg_env and reg_env["x0"][0] != "const":
        effects.append({"kind": "vm_return", "valExpr": reg_env["x0"]})

    vrf_reg = vrf_votes.most_common(1)[0][0] if vrf_votes else vrf_c
    sem_str = "; ".join(_render_lifted_effect(ef) for ef in effects[:3]) if effects else None
    return {
        "liftedSemantics": sem_str,
        "vrfReg": vrf_reg,
        "_effects": effects,
    }
