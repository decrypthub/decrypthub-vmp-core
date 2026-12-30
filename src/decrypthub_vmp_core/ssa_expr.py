"""Trace-to-SSA symbolic expression AST, constant folder & linear-MBA algebraic simplifier."""
from __future__ import annotations

import re
from typing import Any

from .trace_io import (
    _CANON_REG_RE,
    _LOAD_RE,
    _STORE_RE,
    _canon_reg,
    _is_zero_reg,
    _parse_int_addr,
)
from .trace_slicer import slice_trace_rows

_MASK64 = 0xFFFFFFFFFFFFFFFF
_MASK32 = 0xFFFFFFFF


def _const_e(v: int) -> tuple[Any, ...]:
    return ("const", v & _MASK64)


def _sym_e(name: str) -> tuple[Any, ...]:
    return ("sym", name)


def _expr_size(e: tuple[Any, ...], limit: int = 0) -> int:
    """Count AST nodes with memoized DAG sharing and optional early cutoff to prevent exponential blowup."""
    memo: dict[int, int] = {}

    def _walk(node: tuple[Any, ...]) -> int:
        nid = id(node)
        cached = memo.get(nid)
        if cached is not None:
            return cached
        tag = node[0]
        if tag in {"const", "sym", "field", "vstack"}:
            res = 1
        elif tag == "vr":
            res = 1 + _walk(node[1])
        elif tag in {"un", "mem"}:
            res = 1 + _walk(node[2])
        else:
            left = _walk(node[2])
            if limit and left >= limit:
                res = limit + 1
            else:
                res = 1 + left + _walk(node[3])
        if limit and res > limit:
            res = limit + 1
        memo[nid] = res
        return res

    return _walk(e)


def _expr_order_key(e: tuple[Any, ...], depth: int = 0) -> tuple[Any, ...]:
    """Bounded deterministic ordering key for commutative normalization (never flattens shared DAGs via repr())."""
    if depth >= 4:
        return (str(e[0]), len(e))
    tag = e[0]
    if tag in {"const", "sym", "vstack"}:
        return (tag, str(e[1]))
    if tag == "field":
        return (tag, e[1], e[2], e[3], -1 if e[4] is None else e[4])
    if tag == "vr":
        return (tag, _expr_order_key(e[1], depth + 1))
    if tag in {"un", "mem"}:
        return (tag, e[1], _expr_order_key(e[2], depth + 1))
    return (tag, e[1], _expr_order_key(e[2], depth + 1), _expr_order_key(e[3], depth + 1))


def factor_complex_expr_temps(
    e: tuple[Any, ...],
    temp_counter: list[int],
    *,
    threshold: int = 12,
    sub_min: int = 5,
) -> tuple[list[tuple[str, tuple[Any, ...]]], tuple[Any, ...]]:
    """Decompose an oversized nested expression DAG into readable SSA temporary bindings `[(tName, subExpr), ...]`.

    Performs common-subexpression elimination (CSE) across repeated subtrees and keeps simple
    expressions (`_expr_size(e) <= threshold`) completely untouched.
    """
    if _expr_size(e) <= threshold:
        return [], e
    bindings: list[tuple[str, tuple[Any, ...]]] = []
    memo: dict[tuple[Any, ...], str] = {}

    def _walk(node: tuple[Any, ...], is_root: bool) -> tuple[Any, ...]:
        tag = node[0]
        if tag in {"const", "sym", "field", "vstack"}:
            return node
        if node in memo:
            return _sym_e(memo[node])
        if tag == "vr":
            rebuilt = ("vr", _walk(node[1], False))
            return rebuilt
        if tag == "mem":
            rebuilt = ("mem", node[1], _walk(node[2], False))
        elif tag == "un":
            rebuilt = ("un", node[1], _walk(node[2], False))
        elif tag == "bin":
            rebuilt = ("bin", node[1], _walk(node[2], False), _walk(node[3], False))
        else:
            return node
        if rebuilt in memo:
            return _sym_e(memo[rebuilt])
        if not is_root and _expr_size(rebuilt) >= sub_min:
            tname = f"t{temp_counter[0]}"
            temp_counter[0] += 1
            memo[node] = tname
            memo[rebuilt] = tname
            bindings.append((tname, rebuilt))
            return _sym_e(tname)
        return rebuilt

    root_reduced = _walk(e, True)
    return bindings, root_reduced


def _un_e(op: str, x: tuple[Any, ...], mba_cnt: list[int]) -> tuple[Any, ...]:
    if x[0] == "const":
        v = x[1]
        if op == "~":
            return _const_e(~v)
        if op == "-":
            return _const_e(-v)
        if op == "uxtb":
            return _const_e(v & 0xFF)
        if op == "uxth":
            return _const_e(v & 0xFFFF)
        if op == "uxtw":
            return _const_e(v & _MASK32)
        if op.startswith("sxt") and op[3:].isdigit():
            bits = int(op[3:])
            if 1 <= bits <= 63:
                m = (1 << bits) - 1
                raw = v & m
                return _const_e(raw - (1 << bits) if (raw & (1 << (bits - 1))) else raw)
        if op == "rev32":
            w = v & _MASK32
            return _const_e(((w & 0xFF) << 24) | (((w >> 8) & 0xFF) << 16) | (((w >> 16) & 0xFF) << 8) | ((w >> 24) & 0xFF))
        if op == "rev64":
            return _const_e(int.from_bytes((v & _MASK64).to_bytes(8, "little"), "big"))
    if op == "~":
        # Double negation ~~x -> x
        if x[0] == "un" and x[1] == "~":
            mba_cnt[0] += 1
            return x[2]
        # De Morgan MBA: ~(~a | ~b) -> a & b; ~(~a & ~b) -> a | b
        if x[0] == "bin" and x[1] in {"|", "&"}:
            l, r = x[2], x[3]
            if l[0] == "un" and l[1] == "~" and r[0] == "un" and r[1] == "~":
                mba_cnt[0] += 1
                return _bin_e("&" if x[1] == "|" else "|", l[2], r[2], mba_cnt)
    if op == "-" and x[0] == "un" and x[1] == "-":
        return x[2]
    if op in {"uxtb", "uxth", "uxtw"} and x[0] == "un" and x[1] == op:
        return x
    if op == "uxtw" and x[0] == "bin" and x[1] in {"ror32", "rol32", "lsr32", "asr32", "udiv32", "sdiv32"}:
        return x
    return ("un", op, x)


def _match_twice(e: tuple[Any, ...]) -> tuple[Any, ...] | None:
    """Match `2 * X` or `X << 1` and return `X`."""
    if e[0] == "bin":
        if e[1] == "<<" and e[3] == ("const", 1):
            return e[2]
        if e[1] == "*":
            if e[2] == ("const", 2):
                return e[3]
            if e[3] == ("const", 2):
                return e[2]
    return None


def _pair_set(a: tuple[Any, ...], b: tuple[Any, ...]) -> tuple[tuple[Any, ...], tuple[Any, ...]]:
    return (a, b) if _expr_order_key(a) <= _expr_order_key(b) else (b, a)


def _s64(v: int) -> int:
    u = v & _MASK64
    return u - (1 << 64) if (u & (1 << 63)) else u


def _s32(v: int) -> int:
    u = v & _MASK32
    return u - (1 << 32) if (u & (1 << 31)) else u


def _eval_mba_concrete(e: tuple[Any, ...], env: dict[tuple[Any, ...], int], mask: int) -> int | None:
    if e in env:
        return env[e] & mask
    tag = e[0]
    if tag == "const":
        return e[1] & mask
    if tag == "un":
        v = _eval_mba_concrete(e[2], env, mask)
        if v is None:
            return None
        if e[1] == "~":
            return (~v) & mask
        if e[1] == "-":
            return (-v) & mask
        return None
    if tag == "bin":
        l = _eval_mba_concrete(e[2], env, mask)
        r = _eval_mba_concrete(e[3], env, mask)
        if l is None or r is None:
            return None
        op = e[1]
        if op == "+":
            return (l + r) & mask
        if op == "-":
            return (l - r) & mask
        if op == "*":
            return (l * r) & mask
        if op == "^":
            return (l ^ r) & mask
        if op == "&":
            return (l & r) & mask
        if op == "|":
            return (l | r) & mask
        if op == "<<" and e[3][0] == "const":
            return (l << (r & 63)) & mask
    return None


def _collect_mba_atoms(e: tuple[Any, ...], atoms: list[tuple[Any, ...]], max_atoms: int = 3) -> bool:
    tag = e[0]
    if tag == "const":
        return True
    if tag == "un" and e[1] in {"~", "-"}:
        return _collect_mba_atoms(e[2], atoms, max_atoms)
    if tag == "bin" and e[1] in {"+", "-", "*", "^", "&", "|"}:
        return _collect_mba_atoms(e[2], atoms, max_atoms) and _collect_mba_atoms(e[3], atoms, max_atoms)
    if tag == "bin" and e[1] == "<<" and e[3][0] == "const":
        return _collect_mba_atoms(e[2], atoms, max_atoms)
    if e not in atoms:
        if len(atoms) >= max_atoms:
            return False
        atoms.append(e)
    return True


_SIMBA_PROBES = (
    (0x13579BDF2468ACE0, 0xFEDCBA9876543211, 0x5A5A3C3C96966969, 0x243F6A8885A308D3),
    (0x9E3779B97F4A7C15, 0xBF58476D1CE4E5B9, 0x94D049BB133111EB, 0xD1310BA698DFB5AC),
    (0x00000000FFFFFFFF, 0xFFFFFFFF00000000, 0x0F0F0F0F0F0F0F0F, 0xF0F0F0F00F0F0F0F),
    (0x7FFFFFFFFFFFFFFF, 0x8000000000000001, 0x0123456789ABCDEF, 0xCAFEBABEDEADBEEF),
)


def _signed_mod(v: int, mask: int) -> int:
    u = v & mask
    half = (mask + 1) >> 1
    return u - (mask + 1) if u >= half else u


def _scale_term(coeff: int, expr: tuple[Any, ...]) -> tuple[Any, ...]:
    if coeff == 1:
        return expr
    if coeff == -1:
        return ("un", "-", expr)
    return ("bin", "*", expr, _const_e(coeff))


def _conj_expr(mask_bits: int, atoms: list[tuple[Any, ...]]) -> tuple[Any, ...]:
    chosen = [atoms[j] for j in range(len(atoms)) if (mask_bits >> j) & 1]
    acc = chosen[0]
    for nxt in chosen[1:]:
        acc = ("bin", "&", acc, nxt)
    return acc


def _build_simba_candidate(coeffs: list[int], atoms: list[tuple[Any, ...]], mask: int) -> tuple[Any, ...] | None:
    """Reconstruct a compact bitwise+arithmetic AST from Möbius-inverted linear-MBA basis coefficients."""
    k = len(atoms)
    c = [_signed_mod(v, mask) for v in coeffs]
    const_term = c[0]
    c[0] = 0

    terms: list[tuple[int, tuple[Any, ...]]] = []

    # 1. Exact 3-var XOR folding: a^b^c = a + b + c - 2(ab + ac + bc) + 4(abc)
    if k >= 3:
        for i in range(k):
            for j in range(i + 1, k):
                for l_idx in range(j + 1, k):
                    m3 = (1 << i) | (1 << j) | (1 << l_idx)
                    c3 = c[m3]
                    if c3 != 0 and (c3 % 4) == 0:
                        q = c3 // 4
                        m_ij = (1 << i) | (1 << j)
                        m_il = (1 << i) | (1 << l_idx)
                        m_jl = (1 << j) | (1 << l_idx)
                        if (
                            c[m_ij] == -2 * q
                            and c[m_il] == -2 * q
                            and c[m_jl] == -2 * q
                            and c[1 << i] == q
                            and c[1 << j] == q
                            and c[1 << l_idx] == q
                        ):
                            c[m3] = c[m_ij] = c[m_il] = c[m_jl] = 0
                            c[1 << i] = c[1 << j] = c[1 << l_idx] = 0
                            terms.append((q, ("bin", "^", ("bin", "^", atoms[i], atoms[j]), atoms[l_idx])))

    # 2. Pairwise bitwise identities:
    #    q*(a ^ b)   = q*a + q*b - 2q*(a & b)
    #    q*(a | b)   = q*a + q*b -  q*(a & b)
    #    q*(a & ~b)  = q*a       -  q*(a & b)
    for i in range(k):
        for j in range(i + 1, k):
            m_ij = (1 << i) | (1 << j)
            cij = c[m_ij]
            if cij == 0:
                continue
            ci = c[1 << i]
            cj = c[1 << j]
            if (cij % 2) == 0:
                q = -cij // 2
                if ci == q and cj == q:
                    c[m_ij] = 0
                    c[1 << i] = 0
                    c[1 << j] = 0
                    terms.append((q, ("bin", "^", atoms[i], atoms[j])))
                    continue
            q = -cij
            if ci == q and cj == q:
                c[m_ij] = 0
                c[1 << i] = 0
                c[1 << j] = 0
                terms.append((q, ("bin", "|", atoms[i], atoms[j])))
            elif ci == q and cj == 0:
                c[m_ij] = 0
                c[1 << i] = 0
                terms.append((q, ("bin", "&", atoms[i], ("un", "~", atoms[j]))))
            elif cj == q and ci == 0:
                c[m_ij] = 0
                c[1 << j] = 0
                terms.append((q, ("bin", "&", ("un", "~", atoms[i]), atoms[j])))

    # 3. Remaining single-variable and conjunction terms (recognize ~a = -1 - a)
    for m in range(1, 1 << k):
        cm = c[m]
        if cm == 0:
            continue
        expr_m = _conj_expr(m, atoms)
        if cm == -1 and const_term == -1 and m.bit_count() == 1:
            const_term = 0
            terms.append((1, ("un", "~", expr_m)))
        else:
            terms.append((cm, expr_m))

    # Reject overly dense linear combinations (not a genuine simplification)
    if len(terms) > 5:
        return None
    if not terms:
        return _const_e(const_term & mask)

    # Order positive terms first so `a - b` formats cleanly instead of `(-b) + a`
    pos_terms = [(coef, ex) for coef, ex in terms if coef > 0]
    neg_terms = [(-coef, ex) for coef, ex in terms if coef < 0]

    acc: tuple[Any, ...] | None = None
    for coef, ex in pos_terms:
        piece = _scale_term(coef, ex)
        acc = piece if acc is None else ("bin", "+", acc, piece)
    for coef, ex in neg_terms:
        piece = _scale_term(coef, ex)
        acc = ("un", "-", piece) if acc is None else ("bin", "-", acc, piece)

    assert acc is not None
    if const_term != 0:
        if const_term > 0:
            acc = ("bin", "+", acc, _const_e(const_term))
        else:
            acc = ("bin", "-", acc, _const_e(-const_term))
    return acc


def _try_simba_simplify(e: tuple[Any, ...], mba_cnt: list[int], *, bits: int = 64) -> tuple[Any, ...]:
    """True algebraic SiMBA linear-MBA simplifier via Boolean-lattice Möbius inversion
    over <= 4 atomic variables modulo 2^bits, verified on full-width concrete probes."""
    if _expr_size(e, limit=5) < 5 or _expr_size(e, limit=129) > 128:
        return e
    atoms: list[tuple[Any, ...]] = []
    if not _collect_mba_atoms(e, atoms, max_atoms=4) or not atoms:
        return e
    mask = _MASK32 if bits == 32 else _MASK64
    k = len(atoms)
    cur_sz = _expr_size(e)

    # Step 1: Evaluate on all 2^k Boolean lattice points {0, 1}^k
    f_vals: list[int] = []
    for m in range(1 << k):
        env = {atoms[j]: (m >> j) & 1 for j in range(k)}
        tv = _eval_mba_concrete(e, env, mask)
        if tv is None:
            return e
        f_vals.append(tv)

    # Step 2: Fast Möbius inversion over Z / 2^bits Z to recover exact conjunction basis coefficients
    coeffs = list(f_vals)
    for bit in range(k):
        step = 1 << bit
        for m in range(1 << k):
            if m & step:
                coeffs[m] = (coeffs[m] - coeffs[m ^ step]) & mask

    cand = _build_simba_candidate(coeffs, atoms, mask)
    if cand is None or _expr_size(cand) >= cur_sz:
        return e

    # Step 3: Verify exact equivalence on full-width 64-bit / 32-bit concrete probes
    for pr in _SIMBA_PROBES:
        env = {atoms[j]: pr[j] & mask for j in range(k)}
        ev_orig = _eval_mba_concrete(e, env, mask)
        ev_cand = _eval_mba_concrete(cand, env, mask)
        if ev_orig is None or ev_cand is None or ev_orig != ev_cand:
            return e

    mba_cnt[0] += 1
    return cand


def _bin_e(op: str, a: tuple[Any, ...], b: tuple[Any, ...], mba_cnt: list[int]) -> tuple[Any, ...]:
    # Constant folding
    if a[0] == "const" and b[0] == "const":
        av, bv = a[1], b[1]
        if op == "+":
            return _const_e(av + bv)
        if op == "-":
            return _const_e(av - bv)
        if op == "*":
            return _const_e(av * bv)
        if op == "/" and bv != 0:
            return _const_e(av // bv)
        if op == "sdiv" and bv != 0:
            sa, sb = _s64(av), _s64(bv)
            if sa == -(1 << 63) and sb == -1:
                return _const_e(sa)
            q = abs(sa) // abs(sb)
            return _const_e(-q if (sa < 0) ^ (sb < 0) else q)
        if op == "^":
            return _const_e(av ^ bv)
        if op == "&":
            return _const_e(av & bv)
        if op == "|":
            return _const_e(av | bv)
        if op == "<<":
            return _const_e(av << (bv & 63))
        if op == ">>":
            return _const_e((av & _MASK64) >> (bv & 63))
        if op == "asr":
            return _const_e(_s64(av) >> (bv & 63))
        if op == "lsr32":
            return _const_e((av & _MASK32) >> (bv & 31))
        if op == "asr32":
            return _const_e((_s32(av) >> (bv & 31)) & _MASK32)
        if op == "sdiv32" and (bv & _MASK32) != 0:
            sa, sb = _s32(av), _s32(bv)
            if sa == -(1 << 31) and sb == -1:
                return _const_e(sa & _MASK32)
            q = abs(sa) // abs(sb)
            return _const_e((-q if (sa < 0) ^ (sb < 0) else q) & _MASK32)
        if op == "udiv32" and (bv & _MASK32) != 0:
            return _const_e(((av & _MASK32) // (bv & _MASK32)) & _MASK32)
        if op == "ror":
            sh = bv & 63
            return _const_e(((av >> sh) | (av << (64 - sh))) & _MASK64) if sh else _const_e(av)
        if op == "rol":
            sh = bv & 63
            return _const_e(((av << sh) | (av >> (64 - sh))) & _MASK64) if sh else _const_e(av)
        if op == "ror32":
            w32 = av & _MASK32
            sh = bv & 31
            return _const_e((((w32 >> sh) | (w32 << (32 - sh))) & _MASK32) if sh else w32)
        if op == "rol32":
            w32 = av & _MASK32
            sh = bv & 31
            return _const_e((((w32 << sh) | (w32 >> (32 - sh))) & _MASK32) if sh else w32)

    # Canonical ordering for commutative operators (put const on the right)
    if op in {"+", "*", "^", "&", "|"}:
        if a[0] == "const" and b[0] != "const":
            a, b = b, a
        elif a[0] != "const" and b[0] != "const" and _expr_order_key(a) > _expr_order_key(b):
            a, b = b, a

    # Algebraic identities
    if op == "+":
        if b == ("const", 0):
            return a
        if a[0] == "bin" and a[1] == "+" and a[3][0] == "const" and b[0] == "const":
            return _bin_e("+", a[2], _const_e(a[3][1] + b[1]), mba_cnt)
        # a + (~b + 1) -> a - b
        for lhs, rhs in ((a, b), (b, a)):
            if rhs[0] == "bin" and rhs[1] == "+" and rhs[3] == ("const", 1) and rhs[2][0] == "un" and rhs[2][1] == "~":
                mba_cnt[0] += 1
                return _bin_e("-", lhs, rhs[2][2], mba_cnt)
            if rhs[0] == "un" and rhs[1] == "-":
                mba_cnt[0] += 1
                return _bin_e("-", lhs, rhs[2], mba_cnt)
            # (x ^ y) + (x & y) -> x | y
            if lhs[0] == "bin" and lhs[1] == "^" and rhs[0] == "bin" and rhs[1] == "&":
                if _pair_set(lhs[2], lhs[3]) == _pair_set(rhs[2], rhs[3]):
                    mba_cnt[0] += 1
                    return _bin_e("|", lhs[2], lhs[3], mba_cnt)
            # (x - r) + r -> x
            if lhs[0] == "bin" and lhs[1] == "-" and lhs[3] == rhs:
                mba_cnt[0] += 1
                return lhs[2]
        # Linear MBA: (x ^ y) + 2*(x & y) -> x + y
        for lhs, rhs in ((a, b), (b, a)):
            inner = _match_twice(rhs)
            if lhs[0] == "bin" and lhs[1] == "^" and inner is not None and inner[0] == "bin" and inner[1] == "&":
                if _pair_set(lhs[2], lhs[3]) == _pair_set(inner[2], inner[3]):
                    mba_cnt[0] += 1
                    return _bin_e("+", lhs[2], lhs[3], mba_cnt)
            # Linear MBA: (x | y) + (x & y) -> x + y
            if lhs[0] == "bin" and lhs[1] == "|" and rhs[0] == "bin" and rhs[1] == "&":
                if _pair_set(lhs[2], lhs[3]) == _pair_set(rhs[2], rhs[3]):
                    mba_cnt[0] += 1
                    return _bin_e("+", lhs[2], lhs[3], mba_cnt)
    elif op == "-":
        if b == ("const", 0):
            return a
        if a == ("const", 0):
            return _un_e("-", b, mba_cnt)
        if a == b:
            return _const_e(0)
        # OLLVM -sub: ((a + r) + b) - r -> a + b; (a + r) - r -> a
        if a[0] == "bin" and a[1] == "+":
            if a[2] == b:
                mba_cnt[0] += 1
                return a[3]
            if a[3] == b:
                mba_cnt[0] += 1
                return a[2]
            if a[2][0] == "bin" and a[2][1] == "+":
                if a[2][2] == b:
                    mba_cnt[0] += 1
                    return _bin_e("+", a[2][3], a[3], mba_cnt)
                if a[2][3] == b:
                    mba_cnt[0] += 1
                    return _bin_e("+", a[2][2], a[3], mba_cnt)
            if a[3][0] == "bin" and a[3][1] == "+":
                if a[3][2] == b:
                    mba_cnt[0] += 1
                    return _bin_e("+", a[2], a[3][3], mba_cnt)
                if a[3][3] == b:
                    mba_cnt[0] += 1
                    return _bin_e("+", a[2], a[3][2], mba_cnt)
        # Linear MBA: (x | y) - (x & y) -> x ^ y
        if a[0] == "bin" and a[1] == "|" and b[0] == "bin" and b[1] == "&":
            if _pair_set(a[2], a[3]) == _pair_set(b[2], b[3]):
                mba_cnt[0] += 1
                return _bin_e("^", a[2], a[3], mba_cnt)
        # Linear MBA: (x + y) - (x & y) -> x | y ; (x + y) - (x | y) -> x & y
        if a[0] == "bin" and a[1] == "+" and b[0] == "bin" and b[1] in {"&", "|"}:
            if _pair_set(a[2], a[3]) == _pair_set(b[2], b[3]):
                mba_cnt[0] += 1
                return _bin_e("|" if b[1] == "&" else "&", a[2], a[3], mba_cnt)
        # Linear MBA: (x ^ y) - 2*(~x & y) -> x - y
        inner = _match_twice(b)
        if a[0] == "bin" and a[1] == "^" and inner is not None and inner[0] == "bin" and inner[1] == "&":
            x, y = a[2], a[3]
            il, ir = inner[2], inner[3]
            for neg_side, pos_side in ((il, ir), (ir, il)):
                if neg_side[0] == "un" and neg_side[1] == "~":
                    if neg_side[2] == x and pos_side == y:
                        mba_cnt[0] += 1
                        return _bin_e("-", x, y, mba_cnt)
                    if neg_side[2] == y and pos_side == x:
                        mba_cnt[0] += 1
                        return _bin_e("-", y, x, mba_cnt)
    elif op == "^":
        if b == ("const", 0):
            return a
        if a == b:
            return _const_e(0)
        if a[0] == "bin" and a[1] == "^" and a[3][0] == "const" and b[0] == "const":
            return _bin_e("^", a[2], _const_e(a[3][1] ^ b[1]), mba_cnt)
        # (x ^ y) ^ y -> x ; (x ^ y) ^ x -> y
        for lhs, rhs in ((a, b), (b, a)):
            if lhs[0] == "bin" and lhs[1] == "^":
                if lhs[2] == rhs:
                    mba_cnt[0] += 1
                    return lhs[3]
                if lhs[3] == rhs:
                    mba_cnt[0] += 1
                    return lhs[2]
    elif op == "&":
        if b == ("const", 0):
            return _const_e(0)
        if b == ("const", _MASK64):
            return a
        if a == b:
            return a
        if a[0] == "bin" and a[1] == "&" and a[3][0] == "const" and b[0] == "const":
            return _bin_e("&", a[2], _const_e(a[3][1] & b[1]), mba_cnt)
        # (a ^ ~b) & a -> a & b
        for lhs, rhs in ((a, b), (b, a)):
            if lhs[0] == "bin" and lhs[1] == "^":
                if lhs[2] == rhs and lhs[3][0] == "un" and lhs[3][1] == "~":
                    mba_cnt[0] += 1
                    return _bin_e("&", rhs, lhs[3][2], mba_cnt)
                if lhs[3] == rhs and lhs[2][0] == "un" and lhs[2][1] == "~":
                    mba_cnt[0] += 1
                    return _bin_e("&", rhs, lhs[2][2], mba_cnt)
    elif op == "|":
        if b == ("const", 0):
            return a
        if a == b:
            return a
        if a[0] == "bin" and a[1] == "|" and a[3][0] == "const" and b[0] == "const":
            return _bin_e("|", a[2], _const_e(a[3][1] | b[1]), mba_cnt)
        # OLLVM -sub XOR: (~a & b) | (a & ~b) -> a ^ b
        if a[0] == "bin" and a[1] == "&" and b[0] == "bin" and b[1] == "&":
            def _split_not_and(node: tuple[Any, ...]) -> tuple[tuple[Any, ...], tuple[Any, ...]] | None:
                if node[2][0] == "un" and node[2][1] == "~":
                    return node[2][2], node[3]
                if node[3][0] == "un" and node[3][1] == "~":
                    return node[3][2], node[2]
                return None
            pa = _split_not_and(a)
            pb = _split_not_and(b)
            if pa is not None and pb is not None and pa[0] == pb[1] and pa[1] == pb[0]:
                mba_cnt[0] += 1
                return _bin_e("^", pa[0], pa[1], mba_cnt)
        # (x & y) | (x ^ y) -> x | y
        for lhs, rhs in ((a, b), (b, a)):
            if lhs[0] == "bin" and lhs[1] == "&" and rhs[0] == "bin" and rhs[1] == "^":
                if _pair_set(lhs[2], lhs[3]) == _pair_set(rhs[2], rhs[3]):
                    mba_cnt[0] += 1
                    return _bin_e("|", lhs[2], lhs[3], mba_cnt)
    elif op == "*":
        if b == ("const", 0):
            return _const_e(0)
        if b == ("const", 1):
            return a
    elif op in {"<<", ">>", "asr", "ror", "rol", "ror32", "rol32"}:
        if op in {"ror32", "rol32"} and a[0] == "un" and a[1] == "uxtw":
            a = a[2]
        if b == ("const", 0):
            return a
        if op == "ror" and b[0] == "un" and b[1] == "-":
            return _bin_e("rol", a, b[2], mba_cnt)
        if op == "ror32" and b[0] == "un" and b[1] == "-":
            return _bin_e("rol32", a, b[2], mba_cnt)
        if op == "ror" and a[0] == "bin" and a[1] == "ror" and a[3][0] == "const" and b[0] == "const":
            mba_cnt[0] += 1
            return _bin_e("ror", a[2], _const_e((a[3][1] + b[1]) & 63), mba_cnt)
        if op == "rol" and a[0] == "bin" and a[1] == "rol" and a[3][0] == "const" and b[0] == "const":
            mba_cnt[0] += 1
            return _bin_e("rol", a[2], _const_e((a[3][1] + b[1]) & 63), mba_cnt)
        if op == "ror32" and a[0] == "bin" and a[1] == "ror32" and a[3][0] == "const" and b[0] == "const":
            mba_cnt[0] += 1
            return _bin_e("ror32", a[2], _const_e((a[3][1] + b[1]) & 31), mba_cnt)
        if op == "rol32" and a[0] == "bin" and a[1] == "rol32" and a[3][0] == "const" and b[0] == "const":
            mba_cnt[0] += 1
            return _bin_e("rol32", a[2], _const_e((a[3][1] + b[1]) & 31), mba_cnt)

    node = ("bin", op, a, b)
    if op in {"+", "-", "^", "&", "|"}:
        return _try_simba_simplify(node, mba_cnt)
    return node


def _fmt_expr(e: tuple[Any, ...], depth: int = 0) -> str:
    if depth > 14:
        return "..."
    tag = e[0]
    if tag == "const":
        v = e[1]
        return str(v) if v < 16 else hex(v)
    if tag == "sym":
        return str(e[1])
    if tag == "un":
        op, inner = e[1], _fmt_expr(e[2], depth + 1)
        if op in {"~", "-"}:
            return f"{op}({inner})" if e[2][0] == "bin" else f"{op}{inner}"
        return f"{op}({inner})"
    op, l, r = e[1], e[2], e[3]
    ls = _fmt_expr(l, depth + 1)
    rs = _fmt_expr(r, depth + 1)
    if op in {"ror", "rol", "ror32", "rol32"}:
        return f"{op}({ls}, {rs})"
    if op == "lsr32":
        return f"((uint32_t)({ls}) >> {rs})"
    if op == "asr32":
        return f"((int32_t)({ls}) >> {rs})"
    if op == "sdiv32":
        return f"((int32_t)({ls}) / (int32_t)({rs}))"
    if op == "udiv32":
        return f"((uint32_t)({ls}) / (uint32_t)({rs}))"
    if op == "sdiv":
        return f"((int64_t)({ls}) / (int64_t)({rs}))"
    if op == "asr":
        return f"((int64_t)({ls}) >> {rs})"
    lp = f"({ls})" if l[0] == "bin" else ls
    rp = f"({rs})" if r[0] == "bin" else rs
    return f"{lp} {op} {rp}"


def _collect_syms_consts(e: tuple[Any, ...], syms: set[str], consts: set[int]) -> None:
    tag = e[0]
    if tag == "sym":
        syms.add(e[1])
    elif tag == "const":
        if e[1] not in {0, 1, 2, 4, 8}:
            consts.add(e[1])
    elif tag == "un":
        _collect_syms_consts(e[2], syms, consts)
    elif tag == "bin":
        _collect_syms_consts(e[2], syms, consts)
        _collect_syms_consts(e[3], syms, consts)


def _parse_arm_operand(tok: str, reg_env: dict[str, tuple[Any, ...]]) -> tuple[Any, ...]:
    s = tok.strip().lower()
    if s in {"xzr", "wzr"}:
        return _const_e(0)
    if s.startswith("#"):
        try:
            return _const_e(int(s[1:], 0))
        except ValueError:
            return _sym_e(s)
    if re.match(r"^(?:0x[0-9a-f]+|-?\d+)$", s):
        try:
            return _const_e(int(s, 0))
        except ValueError:
            return _sym_e(s)
    creg = _canon_reg(s)
    if _CANON_REG_RE.match(creg):
        if creg not in reg_env:
            reg_env[creg] = _sym_e(creg)
        return reg_env[creg]
    return _sym_e(s)


def _apply_shift_mod(val: tuple[Any, ...], mod: str, mba_cnt: list[int]) -> tuple[Any, ...]:
    parts = mod.strip().lower().split()
    if not parts:
        return val
    op = parts[0]
    try:
        amt = int(parts[1].lstrip("#"), 0) if len(parts) >= 2 else 0
    except ValueError:
        return val
    if op == "lsl":
        return _bin_e("<<", val, _const_e(amt), mba_cnt)
    if op == "lsr":
        return _bin_e(">>", val, _const_e(amt), mba_cnt)
    if op == "asr":
        return _bin_e("asr", val, _const_e(amt), mba_cnt)
    if op == "ror":
        return _bin_e("ror", val, _const_e(amt), mba_cnt)
    if op in {"uxtb", "uxth", "uxtw"}:
        v2 = _un_e(op, val, mba_cnt)
        return _bin_e("<<", v2, _const_e(amt), mba_cnt) if amt else v2
    return val


def lift_trace_slice(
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
    """Lift a backward trace slice into simplified SSA expressions with constant folding & linear-MBA reduction."""
    sliced = slice_trace_rows(
        rows,
        register=register,
        mem_addr=mem_addr,
        mem_size=mem_size,
        before_seq=before_seq,
        max_scan=max_scan,
        include_address_deps=include_address_deps,
        track_simd=track_simd,
    )
    selected = sliced["selected"]
    reg_env: dict[str, tuple[Any, ...]] = {}
    mem_env: dict[str, tuple[Any, ...]] = {}
    # Byte-granular interval table: (base_int, size_int, expr) for sub-width loads like str x0; ldrb w1, [sp, #1]
    mem_stores: list[tuple[int, int, tuple[Any, ...]]] = []
    mba_cnt = [0]
    ir_steps: list[dict[str, Any]] = []
    temp_idx = 0
    last_cmp_expr: str | None = None

    def _lookup_mem_expr(addr_str: str, size_b: int) -> tuple[Any, ...] | None:
        addr_i = _parse_int_addr(addr_str)
        # Search most recent store covering [addr_i, addr_i + size_b)
        for s_base, s_sz, s_expr in reversed(mem_stores):
            if s_base <= addr_i and addr_i + size_b <= s_base + s_sz:
                delta = addr_i - s_base
                res = s_expr
                if delta > 0:
                    res = _bin_e(">>", res, _const_e(delta * 8), mba_cnt)
                if size_b == 1:
                    res = _un_e("uxtb", res, mba_cnt)
                elif size_b == 2:
                    res = _un_e("uxth", res, mba_cnt)
                elif size_b == 4:
                    res = _un_e("uxtw", res, mba_cnt)
                return res
            # Partial overlap invalidates older stores
            if s_base < addr_i + size_b and addr_i < s_base + s_sz:
                return None
        return mem_env.get(addr_str)

    def _w32_op(tok: str, val: tuple[Any, ...]) -> tuple[Any, ...]:
        if not tok.strip().lower().startswith("w"):
            return val
        if val[0] == "const":
            return _const_e(val[1] & _MASK32)
        return val

    for row in selected:
        text = (row.get("text") or "").strip().lower()
        parts = text.split(None, 1)
        if not parts:
            continue
        mnem = parts[0]
        ops_str = parts[1] if len(parts) > 1 else ""
        # Split operands outside brackets
        ops: list[str] = []
        depth_b = 0
        cur_buf: list[str] = []
        for ch in ops_str:
            if ch == "[":
                depth_b += 1
            elif ch == "]":
                depth_b = max(0, depth_b - 1)
            if ch == "," and depth_b == 0:
                ops.append("".join(cur_buf).strip())
                cur_buf = []
            else:
                cur_buf.append(ch)
        if cur_buf:
            ops.append("".join(cur_buf).strip())

        if mnem in {"cmp", "cmn", "tst"} and len(ops) >= 2:
            c_lhs = _w32_op(ops[0], _parse_arm_operand(ops[0], reg_env))
            c_rhs = _w32_op(ops[1], _parse_arm_operand(ops[1], reg_env))
            last_cmp_expr = f"{_fmt_expr(c_lhs)} {mnem} {_fmt_expr(c_rhs)}"
            continue

        if _STORE_RE.match(mnem):
            writes = [a for a in (row.get("mem") or ()) if a.get("op") in {"w", "rw"}]
            is_pair = mnem in {"stp", "stnp"}
            src_ops = ops[:2] if is_pair else ops[:1]
            for idx_w, w in enumerate(writes):
                src_tok = src_ops[idx_w] if idx_w < len(src_ops) else (src_ops[0] if src_ops else "")
                if not src_tok:
                    continue
                sz_w = int(w.get("size", 8) or 8)
                val_e = _w32_op(src_tok, _parse_arm_operand(src_tok, reg_env))
                if sz_w == 1:
                    val_e = _un_e("uxtb", val_e, mba_cnt)
                elif sz_w == 2:
                    val_e = _un_e("uxth", val_e, mba_cnt)
                elif sz_w == 4:
                    val_e = _un_e("uxtw", val_e, mba_cnt)
                mem_env[w["addr"]] = val_e
                mem_stores.append((_parse_int_addr(w["addr"]), sz_w, val_e))
                if len(ir_steps) < 64:
                    ir_steps.append({"seq": row["seq"], "pc": row["addr"], "ir": f"mem{sz_w*8}[{w['addr']}] = {_fmt_expr(val_e)}"})
            continue

        if _LOAD_RE.match(mnem):
            reads = [a for a in (row.get("mem") or ()) if a.get("op") in {"r", "rw"}]
            is_pair = mnem in {"ldp", "ldnp"}
            dst_ops = ops[:2] if is_pair else ops[:1]
            for idx_d, dst_tok in enumerate(dst_ops):
                if _is_zero_reg(dst_tok):
                    continue
                dreg = _canon_reg(dst_tok)
                if not _CANON_REG_RE.match(dreg):
                    continue
                acc = reads[idx_d] if idx_d < len(reads) else (reads[0] if reads else None)
                if acc is not None:
                    sz_r = int(acc.get("size", 8) or 8)
                    found_m = _lookup_mem_expr(acc["addr"], sz_r)
                    expr = found_m if found_m is not None else _sym_e(f"mem{sz_r*8}[{acc['addr']}]")
                else:
                    expr = _sym_e(f"mem[{row['addr']}]")
                reg_env[dreg] = expr
                if len(ir_steps) < 64:
                    ir_steps.append({"seq": row["seq"], "pc": row["addr"], "ir": f"{dreg} = {_fmt_expr(expr)}"})
            continue

        if not ops or _is_zero_reg(ops[0]):
            continue
        dreg = _canon_reg(ops[0])
        if not _CANON_REG_RE.match(dreg):
            continue

        is_w_dst = ops[0].strip().lower().startswith("w")
        expr: tuple[Any, ...] | None = None
        if mnem in {"mov", "movz"} and len(ops) >= 2:
            v = _w32_op(ops[1], _parse_arm_operand(ops[1], reg_env))
            if len(ops) >= 3:
                v = _apply_shift_mod(v, ops[2], mba_cnt)
            expr = _const_e(v[1] & _MASK32) if (is_w_dst and v[0] == "const") else v
        elif mnem == "movn" and len(ops) >= 2:
            v = _parse_arm_operand(ops[1], reg_env)
            if len(ops) >= 3:
                v = _apply_shift_mod(v, ops[2], mba_cnt)
            nv = _un_e("~", v, mba_cnt)
            expr = _const_e(nv[1] & _MASK32) if (is_w_dst and nv[0] == "const") else nv
        elif mnem == "movk" and len(ops) >= 2:
            base_v = reg_env.get(dreg, _sym_e(dreg))
            imm_v = _parse_arm_operand(ops[1], reg_env)
            sh = 0
            if len(ops) >= 3 and "lsl" in ops[2]:
                mm = re.search(r"#(0x[0-9a-f]+|\d+)", ops[2])
                if mm:
                    try:
                        cand_sh = int(mm.group(1), 0)
                        if 0 <= cand_sh <= 48:
                            sh = cand_sh
                    except ValueError:
                        pass
            cleared = _bin_e("&", base_v, _const_e(_MASK64 ^ (0xFFFF << sh)), mba_cnt)
            shifted = _bin_e("<<", imm_v, _const_e(sh), mba_cnt)
            expr = _bin_e("|", cleared, shifted, mba_cnt)
        elif mnem == "mvn" and len(ops) >= 2:
            v = _w32_op(ops[1], _parse_arm_operand(ops[1], reg_env))
            if len(ops) >= 3:
                v = _apply_shift_mod(v, ops[2], mba_cnt)
            nv = _un_e("~", v, mba_cnt)
            expr = _const_e(nv[1] & _MASK32) if (is_w_dst and nv[0] == "const") else nv
        elif mnem in {"neg", "negs"} and len(ops) >= 2:
            v = _w32_op(ops[1], _parse_arm_operand(ops[1], reg_env))
            nv = _un_e("-", v, mba_cnt)
            expr = _const_e(nv[1] & _MASK32) if (is_w_dst and nv[0] == "const") else nv
        elif mnem in {"uxtb", "uxth", "uxtw"} and len(ops) >= 2:
            expr = _un_e(mnem, _parse_arm_operand(ops[1], reg_env), mba_cnt)
        elif mnem in {"sxtb", "sxth", "sxtw"} and len(ops) >= 2:
            sbits = {"sxtb": "sxt8", "sxth": "sxt16", "sxtw": "sxt32"}[mnem]
            raw_s = _un_e(sbits, _parse_arm_operand(ops[1], reg_env), mba_cnt)
            expr = _un_e("uxtw", raw_s, mba_cnt) if is_w_dst else raw_s
        elif mnem in {"rev", "rev32"} and len(ops) >= 2:
            is32 = is_w_dst or mnem == "rev32"
            expr = _un_e("rev32" if is32 else "rev64", _parse_arm_operand(ops[1], reg_env), mba_cnt)
        elif mnem in {"add", "adds", "sub", "subs", "eor", "eon", "and", "ands", "orr", "orn", "bic", "bics", "mul", "udiv", "sdiv", "lsl", "lsr", "asr", "ror"} and len(ops) >= 3:
            lhs = _w32_op(ops[1], _parse_arm_operand(ops[1], reg_env)) if is_w_dst else _parse_arm_operand(ops[1], reg_env)
            rhs = _w32_op(ops[2], _parse_arm_operand(ops[2], reg_env)) if is_w_dst else _parse_arm_operand(ops[2], reg_env)
            if len(ops) >= 4:
                rhs = _apply_shift_mod(rhs, ops[3], mba_cnt)
            if mnem in {"add", "adds"}:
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
                expr = _bin_e("udiv32" if is_w_dst else "/", lhs, rhs, mba_cnt)
            elif mnem == "sdiv":
                expr = _bin_e("sdiv32" if is_w_dst else "sdiv", lhs, rhs, mba_cnt)
            elif mnem == "lsl":
                expr = _bin_e("<<", lhs, _bin_e("&", rhs, _const_e(31), mba_cnt) if is_w_dst else rhs, mba_cnt)
            elif mnem == "lsr":
                expr = _bin_e("lsr32" if is_w_dst else ">>", lhs, rhs, mba_cnt)
            elif mnem == "asr":
                expr = _bin_e("asr32" if is_w_dst else "asr", lhs, rhs, mba_cnt)
            elif mnem == "ror":
                expr = _bin_e("ror32" if is_w_dst else "ror", lhs, rhs, mba_cnt)
            if expr is not None and is_w_dst and expr[0] == "const":
                expr = _const_e(expr[1] & _MASK32)
        elif mnem in {"madd", "msub"} and len(ops) >= 4:
            prod = _bin_e("*", _w32_op(ops[1], _parse_arm_operand(ops[1], reg_env)), _w32_op(ops[2], _parse_arm_operand(ops[2], reg_env)), mba_cnt)
            acc = _w32_op(ops[3], _parse_arm_operand(ops[3], reg_env))
            expr = _bin_e("+" if mnem == "madd" else "-", acc, prod, mba_cnt)
            if is_w_dst and expr[0] == "const":
                expr = _const_e(expr[1] & _MASK32)
        elif mnem in {"ubfx", "sbfx"} and len(ops) >= 4:
            src = _w32_op(ops[1], _parse_arm_operand(ops[1], reg_env)) if is_w_dst else _parse_arm_operand(ops[1], reg_env)
            lsb = _parse_arm_operand(ops[2], reg_env)
            wid = _parse_arm_operand(ops[3], reg_env)
            if lsb[0] == "const" and wid[0] == "const" and 0 <= lsb[1] < 64 and 0 < wid[1] <= 64:
                mask = (1 << wid[1]) - 1
                extracted = _bin_e("&", _bin_e(">>", src, lsb, mba_cnt), _const_e(mask), mba_cnt)
                expr = _un_e(f"sxt{wid[1]}", extracted, mba_cnt) if mnem == "sbfx" else extracted
                if is_w_dst:
                    expr = _un_e("uxtw", expr, mba_cnt)
        elif mnem == "bfi" and len(ops) >= 4:
            dst_old = reg_env.get(dreg, _sym_e(dreg))
            src = _parse_arm_operand(ops[1], reg_env)
            lsb = _parse_arm_operand(ops[2], reg_env)
            wid = _parse_arm_operand(ops[3], reg_env)
            if lsb[0] == "const" and wid[0] == "const" and 0 <= lsb[1] < 64 and 0 < wid[1] <= 64:
                field_mask = (1 << wid[1]) - 1
                clear_mask = _MASK64 ^ ((field_mask << lsb[1]) & _MASK64)
                ins_bits = _bin_e("<<", _bin_e("&", src, _const_e(field_mask), mba_cnt), lsb, mba_cnt)
                expr = _bin_e("|", _bin_e("&", dst_old, _const_e(clear_mask), mba_cnt), ins_bits, mba_cnt)
                if is_w_dst:
                    expr = _un_e("uxtw", expr, mba_cnt)
        elif mnem == "extr" and len(ops) >= 4:
            hi_op = _parse_arm_operand(ops[1], reg_env)
            lo_op = _parse_arm_operand(ops[2], reg_env)
            sh = _parse_arm_operand(ops[3], reg_env)
            if hi_op == lo_op:
                expr = _bin_e("ror32" if is_w_dst else "ror", lo_op, sh, mba_cnt)
            elif sh[0] == "const":
                width_b = 32 if is_w_dst else 64
                amt = sh[1] & (width_b - 1)
                if amt == 0:
                    expr = _un_e("uxtw", lo_op, mba_cnt) if is_w_dst else lo_op
                else:
                    lo_part = _bin_e("lsr32" if is_w_dst else ">>", lo_op, _const_e(amt), mba_cnt)
                    hi_part = _bin_e("<<", hi_op, _const_e(width_b - amt), mba_cnt)
                    expr = _bin_e("|", hi_part, lo_part, mba_cnt)
                    if is_w_dst:
                        expr = _un_e("uxtw", expr, mba_cnt)
        elif mnem == "csel" and len(ops) >= 4:
            t_val = _w32_op(ops[1], _parse_arm_operand(ops[1], reg_env))
            f_val = _w32_op(ops[2], _parse_arm_operand(ops[2], reg_env))
            cond_s = ops[3].strip()
            cond_lbl = f"{last_cmp_expr} ? {cond_s}" if last_cmp_expr else cond_s
            expr = _sym_e(f"({cond_lbl} ? {_fmt_expr(t_val)} : {_fmt_expr(f_val)})")
        elif mnem == "cset" and len(ops) >= 2:
            cond_s = ops[1].strip()
            cond_lbl = f"{last_cmp_expr} ({cond_s})" if last_cmp_expr else cond_s
            expr = _sym_e(f"(int)({cond_lbl})")
        if expr is None:
            temp_idx += 1
            expr = _sym_e(f"op_{temp_idx}({text})")
        elif expr[0] == "const" and is_w_dst:
            # AArch64 32-bit Wd destination writes always zero-extend to 64 bits.
            expr = _const_e(expr[1] & _MASK32)

        # Bind oversized sub-expressions to an SSA temp name so DAG stays linear & readable
        if _expr_size(expr, limit=49) > 48:
            temp_idx += 1
            tname = f"t{temp_idx}"
            if len(ir_steps) < 64:
                ir_steps.append({"seq": row["seq"], "pc": row["addr"], "ir": f"{tname} = {_fmt_expr(expr)}"})
            expr = _sym_e(tname)
        elif len(ir_steps) < 64:
            ir_steps.append({"seq": row["seq"], "pc": row["addr"], "ir": f"{dreg} = {_fmt_expr(expr)}"})
        reg_env[dreg] = expr

    if sliced["register"]:
        final_node = reg_env.get(sliced["register"], _sym_e(sliced["register"]))
        target_label = sliced["register"]
    elif sliced["memSeed"]:
        mkey = sliced["memSeed"]["addr"]
        final_node = mem_env.get(mkey, _sym_e(f"mem[{mkey}]"))
        target_label = f"mem[{mkey}]"
    else:
        final_node = _sym_e("unknown")
        target_label = "unknown"

    syms: set[str] = set()
    consts: set[int] = set()
    _collect_syms_consts(final_node, syms, consts)

    return {
        "target": target_label,
        "finalExpr": _fmt_expr(final_node),
        "mbaSimplifications": mba_cnt[0],
        "constantsFound": [hex(c) for c in sorted(consts)[:32]],
        "inputSources": sorted(syms)[:32],
        "slicedInsnCount": len(selected),
        "memoryHops": sliced["memoryHops"],
        "sliceComplete": sliced["complete"],
        "barrier": sliced["barrier"],
        "unresolved": sliced["unresolved"],
        "unresolvedMem": sliced["unresolvedMem"],
        "irSteps": ir_steps,
    }
