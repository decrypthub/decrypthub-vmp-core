//! SSA Optimization & Deobfuscation Passes:
//! - Constant Folding & Algebraic Normalization
//! - Backward `DemandedBits` Elimination
//! - Linear SiMBA (Boolean-Lattice Möbius Inversion over up to 4 variables, bit-exact verified)
//! - Affine & Polynomial Bijection Cancellation (`a_inv * (a*x + b) -> x`, `Q(P(x)) -> x` mod 2^w)
//! - Dead Code Elimination (DCE) & Reachable Node Compaction

use std::collections::{HashMap, HashSet};

use crate::decompiler::ssa_ir::{
    sign_ext_u64, width_mask, BinOp, IrArena, IrBudgetExceeded, IrOp, NodeId, SsaFunction, UnOp,
};

#[derive(Debug, Clone, Default)]
pub struct PassStats {
    pub initial_nodes: usize,
    pub final_nodes: usize,
    pub const_folds: usize,
    pub algebraic_rewrites: usize,
    pub demanded_bits_rewrites: usize,
    pub simba_linear_rewrites: usize,
    pub simba_affine_poly_rewrites: usize,
}

#[inline]
fn is_bool_node(arena: &IrArena, id: NodeId) -> bool {
    if arena.bits_of(id) == 1 {
        return true;
    }
    match arena.get(id).op {
        IrOp::Bin {
            op: BinOp::Eq | BinOp::Ne | BinOp::ULt | BinOp::ULe | BinOp::SLt | BinOp::SLe,
            ..
        } => true,
        IrOp::Bin {
            op: BinOp::And,
            rhs,
            ..
        } => arena.const_val(rhs) == Some(1),
        _ => false,
    }
}

/// Evaluate a binary op on concrete `u64` operands masked to `bits`.
#[inline]
pub fn eval_binop(op: BinOp, bits: u8, lhs: u64, rhs: u64) -> u64 {
    let m = width_mask(bits);
    let a = lhs & m;
    let b = rhs & m;
    let sh_mask = if bits <= 32 { 31 } else { 63 };
    let res = match op {
        BinOp::Add => a.wrapping_add(b),
        BinOp::Sub => a.wrapping_sub(b),
        BinOp::Mul => a.wrapping_mul(b),
        BinOp::UMulH => (((a as u128) * (b as u128)) >> 64) as u64,
        BinOp::SMulH => (((a as i64 as i128) * (b as i64 as i128)) >> 64) as u64,
        BinOp::UDiv => {
            if b == 0 {
                0
            } else {
                a / b
            }
        }
        BinOp::SDiv => {
            let sa = sign_ext_u64(a, bits) as i64;
            let sb = sign_ext_u64(b, bits) as i64;
            if sb == 0 {
                0
            } else {
                sa.wrapping_div(sb) as u64
            }
        }
        BinOp::And => a & b,
        BinOp::Or => a | b,
        BinOp::Xor => a ^ b,
        BinOp::Shl => a.wrapping_shl((b as u32) & sh_mask),
        BinOp::LShr => a.wrapping_shr((b as u32) & sh_mask),
        BinOp::AShr => {
            let sa = sign_ext_u64(a, bits) as i64;
            (sa.wrapping_shr((b as u32) & sh_mask)) as u64
        }
        BinOp::Ror => {
            let amt = (b as u32) & sh_mask;
            if bits == 32 {
                (a as u32).rotate_right(amt) as u64
            } else if bits == 64 {
                a.rotate_right(amt)
            } else {
                let w = bits as u32;
                let r = amt % w.max(1);
                ((a >> r) | (a << (w - r))) & m
            }
        }
        BinOp::Eq => u64::from(a == b),
        BinOp::Ne => u64::from(a != b),
        BinOp::ULt => u64::from(a < b),
        BinOp::ULe => u64::from(a <= b),
        BinOp::SLt => u64::from((sign_ext_u64(a, bits) as i64) < (sign_ext_u64(b, bits) as i64)),
        BinOp::SLe => u64::from((sign_ext_u64(a, bits) as i64) <= (sign_ext_u64(b, bits) as i64)),
    };
    res & m
}

#[inline]
pub fn eval_unop(op: UnOp, bits: u8, arg: u64, arg_bits: u8) -> u64 {
    let m = width_mask(bits);
    let a = arg & width_mask(arg_bits);
    let res = match op {
        UnOp::Not => !a,
        UnOp::Neg => a.wrapping_neg(),
        UnOp::ZExt(_) => a,
        UnOp::SExt(_) => sign_ext_u64(a, arg_bits),
        UnOp::Trunc(w) => a & width_mask(w),
        UnOp::Bswap => {
            if bits <= 16 {
                (a as u16).swap_bytes() as u64
            } else if bits <= 32 {
                (a as u32).swap_bytes() as u64
            } else {
                a.swap_bytes()
            }
        }
        UnOp::Rev16 => {
            if bits <= 32 {
                let v = a as u32;
                ((((v & 0x00FF_00FF) << 8) | ((v >> 8) & 0x00FF_00FF)) as u64) & m
            } else {
                ((a & 0x00FF_00FF_00FF_00FF) << 8) | ((a >> 8) & 0x00FF_00FF_00FF_00FF)
            }
        }
        UnOp::Rev32In64 => {
            let lo = (a as u32).swap_bytes() as u64;
            let hi = ((a >> 32) as u32).swap_bytes() as u64;
            (hi << 32) | lo
        }
        UnOp::Rbit => {
            if bits <= 32 {
                (a as u32).reverse_bits() as u64
            } else {
                a.reverse_bits()
            }
        }
        UnOp::Clz => {
            if bits <= 32 {
                (a as u32).leading_zeros() as u64
            } else {
                a.leading_zeros() as u64
            }
        }
        UnOp::Cls => {
            if bits <= 32 {
                let v = a as u32;
                let s = if (v & 0x8000_0000) != 0 { !v } else { v };
                s.leading_zeros().saturating_sub(1) as u64
            } else {
                let s = if (a & (1u64 << 63)) != 0 { !a } else { a };
                s.leading_zeros().saturating_sub(1) as u64
            }
        }
        UnOp::Popcnt => a.count_ones() as u64,
    };
    res & m
}

/// Exact modular multiplicative inverse of odd `a` modulo `2^bits` via Newton-Raphson.
pub fn mod_inv_pow2(a: u64, bits: u8) -> Option<u64> {
    if (a & 1) == 0 {
        return None;
    }
    let mut x = a; // Exact mod 4 already for odd a (Wait: a*a == 1 mod 8!)
    for _ in 0..6 {
        x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
    }
    Some(x & width_mask(bits))
}

// ============================================================================
// Pass 1: Constant Folding + Algebraic Normalization
// ============================================================================

fn rewrite_const_alg(
    arena: &mut IrArena,
    id: NodeId,
    memo: &mut HashMap<NodeId, NodeId>,
    stats: &mut PassStats,
) -> Result<NodeId, IrBudgetExceeded> {
    if let Some(&mapped) = memo.get(&id) {
        return Ok(mapped);
    }
    let node = arena.get(id).clone();
    let bits = node.bits;
    let mask = width_mask(bits);

    let out = match node.op {
        IrOp::Const(_) | IrOp::Param(_) | IrOp::SummaryOut { .. } => id,
        IrOp::Phi {
            loop_id,
            reg,
            init,
            next,
        } => {
            // Register identity before recursing into cyclic `next`
            memo.insert(id, id);
            let new_init = rewrite_const_alg(arena, init, memo, stats)?;
            let new_next = match next {
                Some(nx) => Some(rewrite_const_alg(arena, nx, memo, stats)?),
                None => None,
            };
            if new_init != init || new_next != next {
                arena.nodes[id as usize].op = IrOp::Phi {
                    loop_id,
                    reg,
                    init: new_init,
                    next: new_next,
                };
            }
            id
        }
        IrOp::Un { op, arg } => {
            let a = rewrite_const_alg(arena, arg, memo, stats)?;
            let a_bits = arena.bits_of(a);
            if let Some(cv) = arena.const_val(a) {
                stats.const_folds += 1;
                arena.konst(bits, eval_unop(op, bits, cv, a_bits))?
            } else {
                // Double negation / double bitwise NOT / redundant zext/trunc
                match (op, &arena.get(a).op) {
                    (UnOp::Not, IrOp::Un { op: UnOp::Not, arg: inner }) => {
                        stats.algebraic_rewrites += 1;
                        *inner
                    }
                    (UnOp::Neg, IrOp::Un { op: UnOp::Neg, arg: inner }) => {
                        stats.algebraic_rewrites += 1;
                        *inner
                    }
                    (UnOp::Trunc(w), _) if w == a_bits && bits == a_bits => {
                        stats.algebraic_rewrites += 1;
                        a
                    }
                    (UnOp::ZExt(w), _) if w == a_bits && bits == a_bits => {
                        stats.algebraic_rewrites += 1;
                        a
                    }
                    // Trunc(w, ZExt(_, inner)) -> inner (when inner.bits == w) or Trunc(w, inner)
                    (UnOp::Trunc(w), IrOp::Un { op: UnOp::ZExt(_), arg: inner }) => {
                        let ib = arena.bits_of(*inner);
                        let inner_id = *inner;
                        if ib == w && bits == w {
                            stats.algebraic_rewrites += 1;
                            inner_id
                        } else if ib > w && bits == w {
                            stats.algebraic_rewrites += 1;
                            let tr = arena.unary(w, UnOp::Trunc(w), inner_id)?;
                            rewrite_const_alg(arena, tr, memo, stats)?
                        } else {
                            arena.unary(bits, op, a)?
                        }
                    }
                    // Trunc(w, Trunc(w2, inner)) -> Trunc(w, inner) when w <= w2
                    (UnOp::Trunc(w), IrOp::Un { op: UnOp::Trunc(w2), arg: inner })
                        if w <= *w2 && bits == w =>
                    {
                        let inner_id = *inner;
                        stats.algebraic_rewrites += 1;
                        let tr = arena.unary(w, UnOp::Trunc(w), inner_id)?;
                        rewrite_const_alg(arena, tr, memo, stats)?
                    }
                    // Trunc(w, And(x, c)) when c covers all low w bits -> Trunc(w, x)
                    (UnOp::Trunc(w), IrOp::Bin { op: BinOp::And, lhs, rhs })
                        if bits == w && arena.const_val(*rhs).map(|c| (c & width_mask(w)) == width_mask(w)).unwrap_or(false) =>
                    {
                        let x = *lhs;
                        stats.algebraic_rewrites += 1;
                        let tr = arena.unary(w, UnOp::Trunc(w), x)?;
                        rewrite_const_alg(arena, tr, memo, stats)?
                    }
                    // Push Trunc(32) down into 64-bit rotation `(ZExt(x32) >> s2) | (ZExt(x32) << s1)`
                    (UnOp::Trunc(32), IrOp::Bin { op: BinOp::Or, lhs, rhs }) if bits == 32 => {
                        let (l64, r64) = (*lhs, *rhs);
                        let match_rot32 = |a_id: NodeId, b_id: NodeId| -> Option<(NodeId, u64)> {
                            if let (
                                IrOp::Bin { op: BinOp::Shl, lhs: x1, rhs: k1 },
                                IrOp::Bin { op: BinOp::LShr, lhs: x2, rhs: k2 },
                            ) = (arena.get(a_id).op.clone(), arena.get(b_id).op.clone())
                            {
                                if x1 == x2 {
                                    if let (Some(s1), Some(s2)) = (arena.const_val(k1), arena.const_val(k2)) {
                                        if s1 > 0 && s2 > 0 && s1 + s2 == 32 {
                                            // Ensure upper 32 bits of x1 are 0 (ZExt(32->64) or And(_, 0xFFFFFFFF))
                                            let zero_hi = matches!(
                                                arena.get(x1).op,
                                                IrOp::Un { op: UnOp::ZExt(_), arg } if arena.bits_of(arg) <= 32
                                            ) || (known_possible_ones(arena, x1, 4) >> 32) == 0;
                                            if zero_hi {
                                                return Some((x1, s2));
                                            }
                                        }
                                    }
                                }
                            }
                            None
                        };
                        if let Some((x64, ramt)) = match_rot32(l64, r64).or_else(|| match_rot32(r64, l64)) {
                            stats.algebraic_rewrites += 1;
                            let x32 = arena.unary(32, UnOp::Trunc(32), x64)?;
                            let nx = rewrite_const_alg(arena, x32, memo, stats)?;
                            let rk = arena.konst(32, ramt)?;
                            arena.bin(32, BinOp::Ror, nx, rk)?
                        } else {
                            // General Trunc(32, Or(l64, r64)) narrowing when operands are narrowable
                            let is_narrowable = |id: NodeId| -> bool {
                                matches!(
                                    arena.get(id).op,
                                    IrOp::Const(_) | IrOp::Un { op: UnOp::ZExt(_), .. } | IrOp::Param(_)
                                )
                            };
                            if is_narrowable(l64) || is_narrowable(r64) {
                                stats.algebraic_rewrites += 1;
                                let l32 = arena.unary(32, UnOp::Trunc(32), l64)?;
                                let r32 = arena.unary(32, UnOp::Trunc(32), r64)?;
                                let nl = rewrite_const_alg(arena, l32, memo, stats)?;
                                let nr = rewrite_const_alg(arena, r32, memo, stats)?;
                                let nb = arena.bin(32, BinOp::Or, nl, nr)?;
                                rewrite_const_alg(arena, nb, memo, stats)?
                            } else {
                                arena.unary(bits, op, a)?
                            }
                        }
                    }
                    // Push Trunc(32) down into 64-bit Add/Sub/Mul/And/Xor/Shl over ZExt/Const
                    (UnOp::Trunc(w), IrOp::Bin { op: bop, lhs, rhs })
                        if bits == w
                            && w == 32
                            && matches!(
                                bop,
                                BinOp::Add
                                    | BinOp::Sub
                                    | BinOp::Mul
                                    | BinOp::And
                                    | BinOp::Xor
                                    | BinOp::Shl
                            ) =>
                    {
                        let (bop_c, l64, r64) = (*bop, *lhs, *rhs);
                        let is_narrowable = |id: NodeId| -> bool {
                            matches!(
                                arena.get(id).op,
                                IrOp::Const(_)
                                    | IrOp::Un { op: UnOp::ZExt(_), .. }
                                    | IrOp::Param(_)
                            )
                        };
                        let sh_ok = bop_c != BinOp::Shl
                            || arena.const_val(r64).map(|c| c < 32).unwrap_or(false);
                        if sh_ok && (is_narrowable(l64) || is_narrowable(r64)) {
                            stats.algebraic_rewrites += 1;
                            let l32 = arena.unary(32, UnOp::Trunc(32), l64)?;
                            let r32 = arena.unary(32, UnOp::Trunc(32), r64)?;
                            let nl = rewrite_const_alg(arena, l32, memo, stats)?;
                            let nr = rewrite_const_alg(arena, r32, memo, stats)?;
                            let nb = arena.bin(32, bop_c, nl, nr)?;
                            rewrite_const_alg(arena, nb, memo, stats)?
                        } else {
                            arena.unary(bits, op, a)?
                        }
                    }
                    // Trunc(32, Select(c, t, e)) -> Select(c, Trunc(32, t), Trunc(32, e))
                    (
                        UnOp::Trunc(w),
                        IrOp::Select {
                            cond,
                            then_val,
                            else_val,
                        },
                    ) if bits == w && w == 32 => {
                        let (c_id, t_id, e_id) = (*cond, *then_val, *else_val);
                        stats.algebraic_rewrites += 1;
                        let t32 = arena.unary(32, UnOp::Trunc(32), t_id)?;
                        let e32 = arena.unary(32, UnOp::Trunc(32), e_id)?;
                        let nt = rewrite_const_alg(arena, t32, memo, stats)?;
                        let ne = rewrite_const_alg(arena, e32, memo, stats)?;
                        let ns = arena.select(32, c_id, nt, ne)?;
                        rewrite_const_alg(arena, ns, memo, stats)?
                    }
                    _ => arena.unary(bits, op, a)?,
                }
            }
        }
        IrOp::Bin { op, lhs, rhs } => {
            let mut l = rewrite_const_alg(arena, lhs, memo, stats)?;
            let mut r = rewrite_const_alg(arena, rhs, memo, stats)?;

            // Canonicalize commutative ops: put constants on RHS, lower NodeId on LHS
            if op.is_commutative() {
                let lc = arena.const_val(l).is_some();
                let rc = arena.const_val(r).is_some();
                if (lc && !rc) || (!lc && !rc && l > r) {
                    std::mem::swap(&mut l, &mut r);
                }
            }

            // Full constant folding
            if let (Some(lv), Some(rv)) = (arena.const_val(l), arena.const_val(r)) {
                stats.const_folds += 1;
                let res = eval_binop(op, bits, lv, rv);
                let cid = arena.konst(bits, res)?;
                memo.insert(id, cid);
                return Ok(cid);
            }

            // Algebraic identities
            let r_const = arena.const_val(r);
            let simplified = match (op, r_const) {
                (BinOp::Add, Some(0))
                | (BinOp::Sub, Some(0))
                | (BinOp::Xor, Some(0))
                | (BinOp::Or, Some(0))
                | (BinOp::Shl, Some(0))
                | (BinOp::LShr, Some(0))
                | (BinOp::AShr, Some(0))
                | (BinOp::Ror, Some(0))
                | (BinOp::Mul, Some(1))
                | (BinOp::UDiv, Some(1))
                | (BinOp::SDiv, Some(1)) => {
                    stats.algebraic_rewrites += 1;
                    Some(l)
                }
                (BinOp::And, Some(v)) if v == mask => {
                    stats.algebraic_rewrites += 1;
                    Some(l)
                }
                (BinOp::Mul, Some(0)) | (BinOp::And, Some(0)) => {
                    stats.algebraic_rewrites += 1;
                    Some(arena.konst(bits, 0)?)
                }
                (BinOp::Or, Some(v)) if v == mask => {
                    stats.algebraic_rewrites += 1;
                    Some(arena.konst(bits, mask)?)
                }
                (BinOp::Sub, _) if l == r => {
                    stats.algebraic_rewrites += 1;
                    Some(arena.konst(bits, 0)?)
                }
                (BinOp::Xor, _) if l == r => {
                    stats.algebraic_rewrites += 1;
                    Some(arena.konst(bits, 0)?)
                }
                (BinOp::And | BinOp::Or, _) if l == r => {
                    stats.algebraic_rewrites += 1;
                    Some(l)
                }
                (BinOp::Eq, _) if l == r => {
                    stats.algebraic_rewrites += 1;
                    Some(arena.konst(bits, 1)?)
                }
                (BinOp::Ne, _) if l == r => {
                    stats.algebraic_rewrites += 1;
                    Some(arena.konst(bits, 0)?)
                }
                // 2-operand canonical Linear MBA peepholes (invariant to arbitrarily complex sub-DAGs a, b!):
                // (a ^ b) + 2*(a & b) -> a + b; (a | b) + (a & b) -> a + b; (a ^ b) + (a & b) -> a | b
                (BinOp::Add, None) => {
                    let match_mba_add = |p: NodeId, q: NodeId| -> Option<(BinOp, NodeId, NodeId)> {
                        let op_p = arena.get(p).op.clone();
                        let op_q = arena.get(q).op.clone();
                        // (a ^ b) + (a & b) -> a | b
                        if let (
                            IrOp::Bin { op: BinOp::Xor, lhs: a1, rhs: b1 },
                            IrOp::Bin { op: BinOp::And, lhs: a2, rhs: b2 },
                        ) = (&op_p, &op_q)
                        {
                            if (*a1 == *a2 && *b1 == *b2) || (*a1 == *b2 && *b1 == *a2) {
                                return Some((BinOp::Or, *a1, *b1));
                            }
                        }
                        // (a | b) + (a & b) -> a + b
                        if let (
                            IrOp::Bin { op: BinOp::Or, lhs: a1, rhs: b1 },
                            IrOp::Bin { op: BinOp::And, lhs: a2, rhs: b2 },
                        ) = (&op_p, &op_q)
                        {
                            if (*a1 == *a2 && *b1 == *b2) || (*a1 == *b2 && *b1 == *a2) {
                                return Some((BinOp::Add, *a1, *b1));
                            }
                        }
                        // (a ^ b) + 2*(a & b) / ((a & b) << 1) / ((a & b) + (a & b)) -> a + b
                        if let IrOp::Bin { op: BinOp::Xor, lhs: a1, rhs: b1 } = op_p {
                            let inner_and = match op_q {
                                IrOp::Bin { op: BinOp::Mul, lhs: x, rhs: c }
                                    if arena.const_val(c) == Some(2) => Some(x),
                                IrOp::Bin { op: BinOp::Shl, lhs: x, rhs: c }
                                    if arena.const_val(c) == Some(1) => Some(x),
                                IrOp::Bin { op: BinOp::Add, lhs: x, rhs: y }
                                    if x == y => Some(x),
                                _ => None,
                            };
                            if let Some(and_id) = inner_and {
                                if let IrOp::Bin { op: BinOp::And, lhs: a2, rhs: b2 } = arena.get(and_id).op {
                                    if (a1 == a2 && b1 == b2) || (a1 == b2 && b1 == a2) {
                                        return Some((BinOp::Add, a1, b1));
                                    }
                                }
                            }
                        }
                        None
                    };
                    if let Some((new_op, ma, mb)) =
                        match_mba_add(l, r).or_else(|| match_mba_add(r, l))
                    {
                        stats.simba_linear_rewrites += 1;
                        let nb = arena.bin(bits, new_op, ma, mb)?;
                        Some(rewrite_const_alg(arena, nb, memo, stats)?)
                    } else {
                        None
                    }
                }
                // (a | b) - (a & b) -> a ^ b; (a + b) - 2*(a & b) -> a ^ b; (a + b) - (a & b) -> a | b;
                // (a | b) - (a ^ b) -> a & b; (a + b) - (a | b) -> a & b; 2*(a | b) - (a ^ b) -> a + b
                (BinOp::Sub, None) => {
                    let op_l = arena.get(l).op.clone();
                    let op_r = arena.get(r).op.clone();
                    let mba_sub = match (&op_l, &op_r) {
                        (
                            IrOp::Bin { op: BinOp::Or, lhs: a1, rhs: b1 },
                            IrOp::Bin { op: BinOp::And, lhs: a2, rhs: b2 },
                        ) if (*a1 == *a2 && *b1 == *b2) || (*a1 == *b2 && *b1 == *a2) => {
                            Some((BinOp::Xor, *a1, *b1))
                        }
                        (
                            IrOp::Bin { op: BinOp::Or, lhs: a1, rhs: b1 },
                            IrOp::Bin { op: BinOp::Xor, lhs: a2, rhs: b2 },
                        ) if (*a1 == *a2 && *b1 == *b2) || (*a1 == *b2 && *b1 == *a2) => {
                            Some((BinOp::And, *a1, *b1))
                        }
                        (
                            IrOp::Bin { op: BinOp::Add, lhs: a1, rhs: b1 },
                            IrOp::Bin { op: BinOp::And, lhs: a2, rhs: b2 },
                        ) if (*a1 == *a2 && *b1 == *b2) || (*a1 == *b2 && *b1 == *a2) => {
                            Some((BinOp::Or, *a1, *b1))
                        }
                        (
                            IrOp::Bin { op: BinOp::Add, lhs: a1, rhs: b1 },
                            IrOp::Bin { op: BinOp::Or, lhs: a2, rhs: b2 },
                        ) if (*a1 == *a2 && *b1 == *b2) || (*a1 == *b2 && *b1 == *a2) => {
                            Some((BinOp::And, *a1, *b1))
                        }
                        (IrOp::Bin { op: BinOp::Add, lhs: a1, rhs: b1 }, _) => {
                            let inner_and = match op_r {
                                IrOp::Bin { op: BinOp::Mul, lhs: x, rhs: c }
                                    if arena.const_val(c) == Some(2) => Some(x),
                                IrOp::Bin { op: BinOp::Shl, lhs: x, rhs: c }
                                    if arena.const_val(c) == Some(1) => Some(x),
                                _ => None,
                            };
                            inner_and.and_then(|aid| match arena.get(aid).op {
                                IrOp::Bin { op: BinOp::And, lhs: a2, rhs: b2 }
                                    if (*a1 == a2 && *b1 == b2) || (*a1 == b2 && *b1 == a2) =>
                                {
                                    Some((BinOp::Xor, *a1, *b1))
                                }
                                _ => None,
                            })
                        }
                        (_, IrOp::Bin { op: BinOp::Xor, lhs: a2, rhs: b2 }) => {
                            let inner_or = match op_l {
                                IrOp::Bin { op: BinOp::Mul, lhs: x, rhs: c }
                                    if arena.const_val(c) == Some(2) => Some(x),
                                IrOp::Bin { op: BinOp::Shl, lhs: x, rhs: c }
                                    if arena.const_val(c) == Some(1) => Some(x),
                                _ => None,
                            };
                            inner_or.and_then(|oid| match arena.get(oid).op {
                                IrOp::Bin { op: BinOp::Or, lhs: a1, rhs: b1 }
                                    if (a1 == *a2 && b1 == *b2) || (a1 == *b2 && b1 == *a2) =>
                                {
                                    Some((BinOp::Add, a1, b1))
                                }
                                _ => None,
                            })
                        }
                        _ => None,
                    };
                    if let Some((new_op, ma, mb)) = mba_sub {
                        stats.simba_linear_rewrites += 1;
                        let nb = arena.bin(bits, new_op, ma, mb)?;
                        Some(rewrite_const_alg(arena, nb, memo, stats)?)
                    } else {
                        None
                    }
                }
                // Normalize boolean comparisons `Eq(ZExt(c_bool), 0)` / `Ne(ZExt(c_bool), 0)`
                (BinOp::Eq, Some(0)) => {
                    match arena.get(l).op.clone() {
                        IrOp::Un { op: UnOp::ZExt(_), arg: inner } if is_bool_node(arena, inner) => {
                            stats.algebraic_rewrites += 1;
                            let ib = arena.bits_of(inner);
                            let one = arena.konst(ib, 1)?;
                            let inv = arena.bin(ib, BinOp::Xor, inner, one)?;
                            let inv_s = rewrite_const_alg(arena, inv, memo, stats)?;
                            let z = if ib == bits { inv_s } else if bits < ib { arena.unary(bits, UnOp::Trunc(bits), inv_s)? } else { arena.unary(bits, UnOp::ZExt(bits), inv_s)? };
                            Some(rewrite_const_alg(arena, z, memo, stats)?)
                        }
                        IrOp::Bin { op: BinOp::Xor, lhs: inner, rhs: k1 }
                            if is_bool_node(arena, inner) && arena.const_val(k1) == Some(1) =>
                        {
                            stats.algebraic_rewrites += 1;
                            let ib = arena.bits_of(inner);
                            let z = if ib == bits { inner } else if bits < ib { arena.unary(bits, UnOp::Trunc(bits), inner)? } else { arena.unary(bits, UnOp::ZExt(bits), inner)? };
                            Some(rewrite_const_alg(arena, z, memo, stats)?)
                        }
                        _ => None,
                    }
                }
                (BinOp::Ne, Some(0)) => {
                    match arena.get(l).op.clone() {
                        IrOp::Un { op: UnOp::ZExt(_), arg: inner } if is_bool_node(arena, inner) => {
                            stats.algebraic_rewrites += 1;
                            let ib = arena.bits_of(inner);
                            let z = if ib == bits { inner } else if bits < ib { arena.unary(bits, UnOp::Trunc(bits), inner)? } else { arena.unary(bits, UnOp::ZExt(bits), inner)? };
                            Some(rewrite_const_alg(arena, z, memo, stats)?)
                        }
                        _ => None,
                    }
                }
                // Reassociate (x op c1) op c2 -> x op (c1 op c2)
                (BinOp::Add, Some(c2)) => {
                    if let IrOp::Bin {
                        op: BinOp::Add,
                        lhs: x,
                        rhs: c1_id,
                    } = arena.get(l).op
                    {
                        if let Some(c1) = arena.const_val(c1_id) {
                            stats.algebraic_rewrites += 1;
                            let nc = arena.konst(bits, c1.wrapping_add(c2) & mask)?;
                            let res = arena.bin(bits, BinOp::Add, x, nc)?;
                            Some(rewrite_const_alg(arena, res, memo, stats)?)
                        } else {
                            None
                        }
                    } else if let IrOp::Bin {
                        op: BinOp::Sub,
                        lhs: x,
                        rhs: c1_id,
                    } = arena.get(l).op
                    {
                        if let Some(c1) = arena.const_val(c1_id) {
                            stats.algebraic_rewrites += 1;
                            let nc = arena.konst(bits, c2.wrapping_sub(c1) & mask)?;
                            let res = arena.bin(bits, BinOp::Add, x, nc)?;
                            Some(rewrite_const_alg(arena, res, memo, stats)?)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                (BinOp::Sub, Some(c2)) => {
                    // Canonicalize x - c2 -> x + (-c2) when nested with Add, or fold (x + c1) - c2
                    if let IrOp::Bin {
                        op: BinOp::Add,
                        lhs: x,
                        rhs: c1_id,
                    } = arena.get(l).op
                    {
                        if let Some(c1) = arena.const_val(c1_id) {
                            stats.algebraic_rewrites += 1;
                            let nc = arena.konst(bits, c1.wrapping_sub(c2) & mask)?;
                            let res = arena.bin(bits, BinOp::Add, x, nc)?;
                            Some(rewrite_const_alg(arena, res, memo, stats)?)
                        } else {
                            None
                        }
                    } else if let IrOp::Bin {
                        op: BinOp::Sub,
                        lhs: x,
                        rhs: c1_id,
                    } = arena.get(l).op
                    {
                        if let Some(c1) = arena.const_val(c1_id) {
                            stats.algebraic_rewrites += 1;
                            let nc = arena.konst(bits, c1.wrapping_add(c2) & mask)?;
                            let res = arena.bin(bits, BinOp::Sub, x, nc)?;
                            Some(rewrite_const_alg(arena, res, memo, stats)?)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                (BinOp::Xor, Some(c2)) => {
                    if let IrOp::Bin {
                        op: BinOp::Xor,
                        lhs: x,
                        rhs: c1_id,
                    } = arena.get(l).op
                    {
                        if let Some(c1) = arena.const_val(c1_id) {
                            stats.algebraic_rewrites += 1;
                            let nc = arena.konst(bits, (c1 ^ c2) & mask)?;
                            let res = arena.bin(bits, BinOp::Xor, x, nc)?;
                            Some(rewrite_const_alg(arena, res, memo, stats)?)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                (BinOp::And, Some(c2)) => {
                    // OLLVM BCF opaque predicate: `(x * (x + 1)) & 1 == 0` and `(x * (x - 1)) & 1 == 0`
                    let is_bcf_even = if c2 == 1 {
                        if let IrOp::Bin { op: BinOp::Mul, lhs: ma, rhs: mb } = arena.get(l).op {
                            let is_adj = |u: NodeId, v: NodeId| -> bool {
                                match arena.get(v).op {
                                    IrOp::Bin { op: BinOp::Add | BinOp::Sub, lhs: x, rhs: c } => {
                                        x == u && arena.const_val(c).map(|cv| (cv & 1) == 1).unwrap_or(false)
                                    }
                                    _ => false,
                                }
                            };
                            is_adj(ma, mb) || is_adj(mb, ma)
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if is_bcf_even {
                        stats.algebraic_rewrites += 1;
                        Some(arena.konst(bits, 0)?)
                    } else if let IrOp::Un { op: UnOp::ZExt(_), arg: inner } = arena.get(l).op {
                        let inner_mask = width_mask(arena.bits_of(inner));
                        if (c2 & inner_mask) == inner_mask {
                            stats.algebraic_rewrites += 1;
                            Some(l)
                        } else {
                            None
                        }
                    } else if c2 == 0xFFFF_FFFF && bits == 64 {
                        // Collapse `And(Or(LShr(ZExt(x32), s2), Shl(ZExt(x32), s1)), 0xFFFFFFFF)` -> `ZExt(64, Ror32(x32, s2))`!
                        if let IrOp::Bin { op: BinOp::Or, lhs: ol, rhs: or_ } = arena.get(l).op.clone() {
                            let match_rot32 = |a_id: NodeId, b_id: NodeId| -> Option<(NodeId, u64)> {
                                if let (
                                    IrOp::Bin { op: BinOp::Shl, lhs: x1, rhs: k1 },
                                    IrOp::Bin { op: BinOp::LShr, lhs: x2, rhs: k2 },
                                ) = (arena.get(a_id).op.clone(), arena.get(b_id).op.clone())
                                {
                                    if x1 == x2 {
                                        if let (Some(s1), Some(s2)) = (arena.const_val(k1), arena.const_val(k2)) {
                                            if s1 > 0 && s2 > 0 && s1 + s2 == 32 && (known_possible_ones(arena, x1, 4) >> 32) == 0 {
                                                return Some((x1, s2));
                                            }
                                        }
                                    }
                                }
                                None
                            };
                            if let Some((x64, ramt)) = match_rot32(ol, or_).or_else(|| match_rot32(or_, ol)) {
                                stats.algebraic_rewrites += 1;
                                let x32 = arena.unary(32, UnOp::Trunc(32), x64)?;
                                let nx = rewrite_const_alg(arena, x32, memo, stats)?;
                                let rk = arena.konst(32, ramt)?;
                                let rot = arena.bin(32, BinOp::Ror, nx, rk)?;
                                Some(arena.unary(64, UnOp::ZExt(64), rot)?)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else if let IrOp::Bin {
                        op: BinOp::And,
                        lhs: x,
                        rhs: c1_id,
                    } = arena.get(l).op
                    {
                        if let Some(c1) = arena.const_val(c1_id) {
                            stats.algebraic_rewrites += 1;
                            let nc = arena.konst(bits, (c1 & c2) & mask)?;
                            let res = arena.bin(bits, BinOp::And, x, nc)?;
                            Some(rewrite_const_alg(arena, res, memo, stats)?)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                (BinOp::Or, None) => {
                    // Canonicalize `(x << k) | (x >> (bits - k))` -> `ror(x, bits - k)`
                    let match_rot = |a_id: NodeId, b_id: NodeId| -> Option<(NodeId, u64)> {
                        if let (
                            IrOp::Bin { op: BinOp::Shl, lhs: x1, rhs: k1 },
                            IrOp::Bin { op: BinOp::LShr, lhs: x2, rhs: k2 },
                        ) = (arena.get(a_id).op.clone(), arena.get(b_id).op.clone())
                        {
                            if x1 == x2 {
                                if let (Some(s1), Some(s2)) = (arena.const_val(k1), arena.const_val(k2)) {
                                    if s1 > 0 && s2 > 0 && s1 + s2 == bits as u64 {
                                        return Some((x1, s2));
                                    }
                                }
                            }
                        }
                        None
                    };
                    if let Some((rx, ramt)) = match_rot(l, r).or_else(|| match_rot(r, l)) {
                        stats.algebraic_rewrites += 1;
                        let rk = arena.konst(bits, ramt)?;
                        Some(arena.bin(bits, BinOp::Ror, rx, rk)?)
                    } else {
                        None
                    }
                }
                (BinOp::Or, Some(c2)) => {
                    if let IrOp::Bin {
                        op: BinOp::Or,
                        lhs: x,
                        rhs: c1_id,
                    } = arena.get(l).op
                    {
                        if let Some(c1) = arena.const_val(c1_id) {
                            stats.algebraic_rewrites += 1;
                            let nc = arena.konst(bits, (c1 | c2) & mask)?;
                            let res = arena.bin(bits, BinOp::Or, x, nc)?;
                            Some(rewrite_const_alg(arena, res, memo, stats)?)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                (BinOp::Mul, Some(c2)) => {
                    if let IrOp::Bin {
                        op: BinOp::Mul,
                        lhs: x,
                        rhs: c1_id,
                    } = arena.get(l).op
                    {
                        if let Some(c1) = arena.const_val(c1_id) {
                            stats.algebraic_rewrites += 1;
                            let nc = arena.konst(bits, c1.wrapping_mul(c2) & mask)?;
                            let res = arena.bin(bits, BinOp::Mul, x, nc)?;
                            Some(rewrite_const_alg(arena, res, memo, stats)?)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                _ => None,
            };

            match simplified {
                Some(s) => s,
                None => arena.bin(bits, op, l, r)?,
            }
        }
        IrOp::Select {
            cond,
            then_val,
            else_val,
        } => {
            let c = rewrite_const_alg(arena, cond, memo, stats)?;
            let t = rewrite_const_alg(arena, then_val, memo, stats)?;
            let e = rewrite_const_alg(arena, else_val, memo, stats)?;
            if let Some(cv) = arena.const_val(c) {
                stats.const_folds += 1;
                if cv != 0 { t } else { e }
            } else if t == e {
                stats.algebraic_rewrites += 1;
                t
            } else if is_bool_node(arena, c) && arena.const_val(t) == Some(1) && arena.const_val(e) == Some(0) {
                // `Select(c_bool, 1, 0)` -> `ZExt/Trunc(bits, c_bool)`
                stats.algebraic_rewrites += 1;
                let cb = arena.bits_of(c);
                if bits == cb {
                    c
                } else if bits < cb {
                    arena.unary(bits, UnOp::Trunc(bits), c)?
                } else {
                    arena.unary(bits, UnOp::ZExt(bits), c)?
                }
            } else if is_bool_node(arena, c) && arena.const_val(t) == Some(0) && arena.const_val(e) == Some(1) {
                // `Select(c_bool, 0, 1)` -> `ZExt/Trunc(bits, !c_bool)`
                stats.algebraic_rewrites += 1;
                let cb = arena.bits_of(c);
                let one = arena.konst(cb, 1)?;
                let inv = arena.bin(cb, BinOp::Xor, c, one)?;
                let inv_s = rewrite_const_alg(arena, inv, memo, stats)?;
                if bits == cb {
                    inv_s
                } else if bits < cb {
                    arena.unary(bits, UnOp::Trunc(bits), inv_s)?
                } else {
                    arena.unary(bits, UnOp::ZExt(bits), inv_s)?
                }
            } else {
                // Normalize inverted / redundant boolean select conditions
                match arena.get(c).op.clone() {
                    IrOp::Bin { op: BinOp::Xor, lhs: c_inner, rhs: k1 }
                        if is_bool_node(arena, c_inner) && arena.const_val(k1) == Some(1) =>
                    {
                        stats.algebraic_rewrites += 1;
                        arena.select(bits, c_inner, e, t)?
                    }
                    IrOp::Bin { op: BinOp::Eq, lhs: c_inner, rhs: k0 }
                        if is_bool_node(arena, c_inner) && arena.const_val(k0) == Some(0) =>
                    {
                        stats.algebraic_rewrites += 1;
                        arena.select(bits, c_inner, e, t)?
                    }
                    IrOp::Bin { op: BinOp::Ne, lhs: c_inner, rhs: k0 }
                        if is_bool_node(arena, c_inner) && arena.const_val(k0) == Some(0) =>
                    {
                        stats.algebraic_rewrites += 1;
                        arena.select(bits, c_inner, t, e)?
                    }
                    IrOp::Un { op: UnOp::ZExt(_) | UnOp::Trunc(_), arg: c_inner }
                        if is_bool_node(arena, c_inner) =>
                    {
                        stats.algebraic_rewrites += 1;
                        arena.select(bits, c_inner, t, e)?
                    }
                    _ => arena.select(bits, c, t, e)?,
                }
            }
        }
        IrOp::Extract { val, lsb, width } => {
            let v = rewrite_const_alg(arena, val, memo, stats)?;
            if let Some(cv) = arena.const_val(v) {
                stats.const_folds += 1;
                let extracted = (cv.wrapping_shr(lsb as u32)) & width_mask(width);
                arena.konst(bits, extracted)?
            } else if lsb == 0 && width >= arena.bits_of(v) && bits == arena.bits_of(v) {
                stats.algebraic_rewrites += 1;
                v
            } else {
                arena.intern(bits, IrOp::Extract { val: v, lsb, width })?
            }
        }
        IrOp::Load {
            addr,
            size_bytes,
            mem_ver,
        } => {
            let a = rewrite_const_alg(arena, addr, memo, stats)?;
            arena.intern(
                bits,
                IrOp::Load {
                    addr: a,
                    size_bytes,
                    mem_ver,
                },
            )?
        }
        IrOp::AesE { state, key } => {
            let s = rewrite_const_alg(arena, state, memo, stats)?;
            let k = rewrite_const_alg(arena, key, memo, stats)?;
            arena.intern(bits, IrOp::AesE { state: s, key: k })?
        }
        IrOp::AesMc { state } => {
            let s = rewrite_const_alg(arena, state, memo, stats)?;
            arena.intern(bits, IrOp::AesMc { state: s })?
        }
        IrOp::Call { target, args } => {
            let mut new_args = Vec::with_capacity(args.len());
            for a in args {
                new_args.push(rewrite_const_alg(arena, a, memo, stats)?);
            }
            arena.intern(
                bits,
                IrOp::Call {
                    target,
                    args: new_args,
                },
            )?
        }
    };

    memo.insert(id, out);
    Ok(out)
}

// ============================================================================
// Pass 2: Backward `DemandedBits` Elimination
// ============================================================================

/// Compute an upper bound on bits that can ever be 1 in `id`.
fn known_possible_ones(arena: &IrArena, id: NodeId, depth: u8) -> u64 {
    let bits = arena.bits_of(id);
    let m = width_mask(bits);
    if depth == 0 {
        return m;
    }
    match &arena.get(id).op {
        IrOp::Const(v) => *v & m,
        IrOp::Bin { op, lhs, rhs } => match op {
            BinOp::And => {
                known_possible_ones(arena, *lhs, depth - 1)
                    & known_possible_ones(arena, *rhs, depth - 1)
            }
            BinOp::Or | BinOp::Xor => {
                known_possible_ones(arena, *lhs, depth - 1)
                    | known_possible_ones(arena, *rhs, depth - 1)
            }
            BinOp::Shl => {
                if let Some(sh) = arena.const_val(*rhs) {
                    if sh >= bits as u64 {
                        0
                    } else {
                        (known_possible_ones(arena, *lhs, depth - 1) << sh) & m
                    }
                } else {
                    m
                }
            }
            BinOp::LShr => {
                if let Some(sh) = arena.const_val(*rhs) {
                    if sh >= bits as u64 {
                        0
                    } else {
                        known_possible_ones(arena, *lhs, depth - 1) >> sh
                    }
                } else {
                    m
                }
            }
            BinOp::Eq | BinOp::Ne | BinOp::ULt | BinOp::ULe | BinOp::SLt | BinOp::SLe => 1,
            _ => m,
        },
        IrOp::Un { op, arg } => match op {
            UnOp::Trunc(w) => known_possible_ones(arena, *arg, depth - 1) & width_mask(*w),
            UnOp::ZExt(_) => known_possible_ones(arena, *arg, depth - 1),
            _ => m,
        },
        IrOp::Extract { width, .. } => width_mask(*width),
        _ => m,
    }
}

fn simplify_demanded_bits(
    arena: &mut IrArena,
    id: NodeId,
    demand: u64,
    memo: &mut HashMap<(NodeId, u64), NodeId>,
    stats: &mut PassStats,
) -> Result<NodeId, IrBudgetExceeded> {
    let bits = arena.bits_of(id);
    let eff_demand = demand & width_mask(bits);
    if eff_demand == 0 {
        stats.demanded_bits_rewrites += 1;
        return arena.konst(bits, 0);
    }
    if let Some(&res) = memo.get(&(id, eff_demand)) {
        return Ok(res);
    }

    // If none of the demanded bits can ever be 1, result under this demand is 0!
    let possible = known_possible_ones(arena, id, 6);
    if (possible & eff_demand) == 0 && !matches!(arena.get(id).op, IrOp::Const(0)) {
        stats.demanded_bits_rewrites += 1;
        let z = arena.konst(bits, 0)?;
        memo.insert((id, eff_demand), z);
        return Ok(z);
    }

    let node = arena.get(id).clone();
    let out = match node.op {
        IrOp::Bin { op, lhs, rhs } => match op {
            BinOp::And => {
                if let Some(rv) = arena.const_val(rhs) {
                    let next_dem = eff_demand & rv;
                    if next_dem == 0 {
                        stats.demanded_bits_rewrites += 1;
                        arena.konst(bits, 0)?
                    } else if (eff_demand & !rv) == 0 {
                        // All demanded bits are already preserved by `& rv`; simplify lhs under next_dem
                        let nl = simplify_demanded_bits(arena, lhs, next_dem, memo, stats)?;
                        if (known_possible_ones(arena, nl, 4) & !rv) == 0 {
                            stats.demanded_bits_rewrites += 1;
                            nl
                        } else {
                            arena.bin(bits, BinOp::And, nl, rhs)?
                        }
                    } else {
                        let nl = simplify_demanded_bits(arena, lhs, next_dem, memo, stats)?;
                        arena.bin(bits, BinOp::And, nl, rhs)?
                    }
                } else {
                    let nl = simplify_demanded_bits(arena, lhs, eff_demand, memo, stats)?;
                    let nr = simplify_demanded_bits(arena, rhs, eff_demand, memo, stats)?;
                    arena.bin(bits, BinOp::And, nl, nr)?
                }
            }
            BinOp::Or | BinOp::Xor => {
                let nl = simplify_demanded_bits(arena, lhs, eff_demand, memo, stats)?;
                let nr = simplify_demanded_bits(arena, rhs, eff_demand, memo, stats)?;
                if arena.const_val(nl) == Some(0) {
                    stats.demanded_bits_rewrites += 1;
                    nr
                } else if arena.const_val(nr) == Some(0) {
                    stats.demanded_bits_rewrites += 1;
                    nl
                } else {
                    arena.bin(bits, op, nl, nr)?
                }
            }
            BinOp::Add | BinOp::Sub => {
                // Only bits 0..=highest_demanded_bit affect arithmetic carry into eff_demand
                let hi_bit = 63 - eff_demand.leading_zeros();
                let low_mask = if hi_bit >= 63 {
                    u64::MAX
                } else {
                    (1u64 << (hi_bit + 1)) - 1
                };
                let nl = simplify_demanded_bits(arena, lhs, low_mask, memo, stats)?;
                let nr = simplify_demanded_bits(arena, rhs, low_mask, memo, stats)?;
                if arena.const_val(nr) == Some(0) {
                    stats.demanded_bits_rewrites += 1;
                    nl
                } else if op == BinOp::Add && arena.const_val(nl) == Some(0) {
                    stats.demanded_bits_rewrites += 1;
                    nr
                } else {
                    arena.bin(bits, op, nl, nr)?
                }
            }
            _ => id,
        },
        IrOp::Un { op, arg } => match op {
            UnOp::Trunc(w) => {
                let sub_dem = eff_demand & width_mask(w);
                let na = simplify_demanded_bits(arena, arg, sub_dem, memo, stats)?;
                arena.unary(bits, op, na)?
            }
            UnOp::ZExt(_) => {
                let na = simplify_demanded_bits(arena, arg, eff_demand, memo, stats)?;
                arena.unary(bits, op, na)?
            }
            _ => id,
        },
        _ => id,
    };

    memo.insert((id, eff_demand), out);
    Ok(out)
}

// ============================================================================
// Pass 3: Linear + Affine + Polynomial SiMBA (Bit-Exact Verified!)
// ============================================================================

#[inline]
fn is_linear_mba_op(arena: &IrArena, id: NodeId) -> bool {
    match &arena.get(id).op {
        IrOp::Un {
            op: UnOp::Not | UnOp::Neg,
            ..
        } => true,
        IrOp::Bin { op, lhs, rhs } => match op {
            BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor => true,
            BinOp::Mul => arena.const_val(*lhs).is_some() || arena.const_val(*rhs).is_some(),
            BinOp::Shl => arena.const_val(*rhs).is_some(),
            _ => false,
        },
        _ => false,
    }
}

fn collect_mba_leaves(
    arena: &IrArena,
    id: NodeId,
    root_bits: u8,
    leaves: &mut Vec<NodeId>,
    visited: &mut HashSet<NodeId>,
    node_count: &mut usize,
) -> bool {
    if !visited.insert(id) {
        return true;
    }
    if *node_count > 256 {
        return false;
    }
    *node_count += 1;
    let node = arena.get(id);
    if node.bits != root_bits {
        if !leaves.contains(&id) {
            if leaves.len() >= 4 {
                return false;
            }
            leaves.push(id);
        }
        return true;
    }
    let m = width_mask(root_bits);
    match &node.op {
        IrOp::Const(_) => true,
        IrOp::Un {
            op: UnOp::Not | UnOp::Neg,
            arg,
        } => collect_mba_leaves(arena, *arg, root_bits, leaves, visited, node_count),
        IrOp::Bin { op, lhs, rhs } => match op {
            BinOp::Add | BinOp::Sub => {
                collect_mba_leaves(arena, *lhs, root_bits, leaves, visited, node_count)
                    && collect_mba_leaves(arena, *rhs, root_bits, leaves, visited, node_count)
            }
            BinOp::And | BinOp::Or | BinOp::Xor => {
                // Non-uniform constants inside bitwise ops are treated as opaque leaf variables so
                // `(x ^ 0x1234) + 2*(x & 0x1234)` simplifies cleanly to `x + 0x1234`!
                for &child in &[*lhs, *rhs] {
                    if let Some(cv) = arena.const_val(child) {
                        if cv != 0 && cv != m {
                            if !leaves.contains(&child) {
                                if leaves.len() >= 4 {
                                    return false;
                                }
                                leaves.push(child);
                            }
                            continue;
                        }
                    }
                    if !collect_mba_leaves(arena, child, root_bits, leaves, visited, node_count) {
                        return false;
                    }
                }
                true
            }
            BinOp::Shl => {
                if let Some(sh) = arena.const_val(*rhs) {
                    if sh < root_bits as u64 {
                        return collect_mba_leaves(arena, *lhs, root_bits, leaves, visited, node_count);
                    }
                }
                if !leaves.contains(&id) {
                    if leaves.len() >= 4 {
                        return false;
                    }
                    leaves.push(id);
                }
                true
            }
            BinOp::Mul => {
                if arena.const_val(*lhs).is_some() {
                    collect_mba_leaves(arena, *rhs, root_bits, leaves, visited, node_count)
                } else if arena.const_val(*rhs).is_some() {
                    collect_mba_leaves(arena, *lhs, root_bits, leaves, visited, node_count)
                } else {
                    if !leaves.contains(&id) {
                        if leaves.len() >= 4 {
                            return false;
                        }
                        leaves.push(id);
                    }
                    true
                }
            }
            _ => {
                if !leaves.contains(&id) {
                    if leaves.len() >= 4 {
                        return false;
                    }
                    leaves.push(id);
                }
                true
            }
        },
        _ => {
            if !leaves.contains(&id) {
                if leaves.len() >= 4 {
                    return false;
                }
                leaves.push(id);
            }
            true
        }
    }
}

fn eval_dag_with_leaves(
    arena: &IrArena,
    id: NodeId,
    leaf_vals: &HashMap<NodeId, u64>,
    memo: &mut HashMap<NodeId, u64>,
) -> u64 {
    if let Some(&v) = leaf_vals.get(&id) {
        return v & width_mask(arena.bits_of(id));
    }
    if let Some(&v) = memo.get(&id) {
        return v;
    }
    let node = arena.get(id);
    let val = match &node.op {
        IrOp::Const(c) => *c & width_mask(node.bits),
        IrOp::Un { op, arg } => {
            let av = eval_dag_with_leaves(arena, *arg, leaf_vals, memo);
            eval_unop(*op, node.bits, av, arena.bits_of(*arg))
        }
        IrOp::Bin { op, lhs, rhs } => {
            let lv = eval_dag_with_leaves(arena, *lhs, leaf_vals, memo);
            let rv = eval_dag_with_leaves(arena, *rhs, leaf_vals, memo);
            eval_binop(*op, node.bits, lv, rv)
        }
        _ => 0,
    };
    memo.insert(id, val);
    val
}

fn expr_size(arena: &IrArena, id: NodeId, visited: &mut HashSet<NodeId>) -> usize {
    if !visited.insert(id) {
        return 0;
    }
    match &arena.get(id).op {
        IrOp::Const(_) | IrOp::Param(_) | IrOp::Phi { .. } | IrOp::SummaryOut { .. } => 1,
        IrOp::Un { arg, .. } => 1 + expr_size(arena, *arg, visited),
        IrOp::Bin { lhs, rhs, .. } => {
            1 + expr_size(arena, *lhs, visited) + expr_size(arena, *rhs, visited)
        }
        IrOp::Select {
            cond,
            then_val,
            else_val,
        } => {
            1 + expr_size(arena, *cond, visited)
                + expr_size(arena, *then_val, visited)
                + expr_size(arena, *else_val, visited)
        }
        _ => 1,
    }
}

/// Reconstruct minimal IR expression from Möbius coefficients `c[0..(1<<k)]` mod `2^bits`.
fn reconstruct_from_mobius(
    arena: &mut IrArena,
    bits: u8,
    leaves: &[NodeId],
    c: &[u64],
) -> Result<Option<NodeId>, IrBudgetExceeded> {
    let k = leaves.len();
    let m = width_mask(bits);
    let neg1 = m;
    let neg2 = (2u64).wrapping_neg() & m;

    // Fast canonical 1-variable & 2-variable recognizers
    if k == 1 {
        let x = leaves[0];
        let (c0, c1) = (c[0] & m, c[1] & m);
        if c1 == 0 {
            return Ok(Some(arena.konst(bits, c0)?));
        }
        if c0 == 0 && c1 == 1 {
            return Ok(Some(x));
        }
        if c0 == neg1 && c1 == neg1 {
            return Ok(Some(arena.unary(bits, UnOp::Not, x)?));
        }
        if c0 == 0 && c1 == neg1 {
            return Ok(Some(arena.unary(bits, UnOp::Neg, x)?));
        }
    } else if k == 2 {
        let (x, y) = (leaves[0], leaves[1]);
        let (c0, cx, cy, cxy) = (c[0] & m, c[1] & m, c[2] & m, c[3] & m);
        // Classic 2-var bitwise / arithmetic identities
        let core: Option<NodeId> = match (cx, cy, cxy) {
            (1, 1, 0) => Some(arena.bin(bits, BinOp::Add, x, y)?),
            (1, b, 0) if b == neg1 => Some(arena.bin(bits, BinOp::Sub, x, y)?),
            (a, 1, 0) if a == neg1 => Some(arena.bin(bits, BinOp::Sub, y, x)?),
            (1, 1, d) if d == neg2 => Some(arena.bin(bits, BinOp::Xor, x, y)?),
            (1, 1, d) if d == neg1 => Some(arena.bin(bits, BinOp::Or, x, y)?),
            (0, 0, 1) => Some(arena.bin(bits, BinOp::And, x, y)?),
            (1, 0, d) if d == neg1 => {
                let ny = arena.unary(bits, UnOp::Not, y)?;
                Some(arena.bin(bits, BinOp::And, x, ny)?)
            }
            (0, 1, d) if d == neg1 => {
                let nx = arena.unary(bits, UnOp::Not, x)?;
                Some(arena.bin(bits, BinOp::And, y, nx)?)
            }
            _ => None,
        };
        if let Some(base) = core {
            return if c0 == 0 {
                Ok(Some(base))
            } else {
                let k0 = arena.konst(bits, c0)?;
                Ok(Some(arena.bin(bits, BinOp::Add, base, k0)?))
            };
        }
    }

    // General Möbius sum: c[0] + sum_{S != 0, c[S] != 0} c[S] * (AND_{i in S} leaves[i])
    // Group common bitwise pairs `(1, 1, -2) -> x^y` / `(1, 1, -1) -> x|y` when clean, else linear combination.
    let mut terms: Vec<(u64, NodeId)> = Vec::new();
    for s in 1..(1usize << k) {
        let coeff = c[s] & m;
        if coeff == 0 {
            continue;
        }
        let mut conj: Option<NodeId> = None;
        for i in 0..k {
            if (s & (1 << i)) != 0 {
                conj = Some(match conj {
                    None => leaves[i],
                    Some(prev) => arena.bin(bits, BinOp::And, prev, leaves[i])?,
                });
            }
        }
        if let Some(conj_id) = conj {
            terms.push((coeff, conj_id));
        }
    }

    // Only keep if compact (<= 4 non-zero terms)
    if terms.len() > 4 {
        return Ok(None);
    }

    let mut acc: Option<NodeId> = None;
    for (coeff, term) in terms {
        let scaled = if coeff == 1 {
            term
        } else if coeff == neg1 {
            arena.unary(bits, UnOp::Neg, term)?
        } else {
            let ck = arena.konst(bits, coeff)?;
            arena.bin(bits, BinOp::Mul, term, ck)?
        };
        acc = Some(match acc {
            None => scaled,
            Some(prev) => {
                if coeff == neg1 {
                    arena.bin(bits, BinOp::Sub, prev, term)?
                } else {
                    arena.bin(bits, BinOp::Add, prev, scaled)?
                }
            }
        });
    }
    let c0 = c[0] & m;
    let final_id = match acc {
        None => arena.konst(bits, c0)?,
        Some(expr) if c0 == 0 => expr,
        Some(expr) => {
            let ck = arena.konst(bits, c0)?;
            arena.bin(bits, BinOp::Add, expr, ck)?
        }
    };
    Ok(Some(final_id))
}

#[inline]
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn verify_mba_equiv(
    arena: &IrArena,
    orig: NodeId,
    cand: NodeId,
    leaves: &[NodeId],
    bits: u8,
) -> bool {
    let m = width_mask(bits);
    let mut rng = 0xD1B5_4A32_D192_ED03u64;
    let mut leaf_vals = HashMap::with_capacity(leaves.len());
    for trial in 0..16 {
        leaf_vals.clear();
        for &lf in leaves {
            // Preserve true constant values if a non-uniform constant was promoted to leaf!
            let v = if let Some(cv) = arena.const_val(lf) {
                cv & m
            } else if trial == 0 {
                0
            } else if trial == 1 {
                m
            } else {
                splitmix64(&mut rng) & m
            };
            leaf_vals.insert(lf, v);
        }
        let mut m1 = HashMap::new();
        let mut m2 = HashMap::new();
        let v1 = eval_dag_with_leaves(arena, orig, &leaf_vals, &mut m1) & m;
        let v2 = eval_dag_with_leaves(arena, cand, &leaf_vals, &mut m2) & m;
        if v1 != v2 {
            return false;
        }
    }
    true
}

/// Arbitrary-degree Ring-DAG Polynomial & Hensel-Inverse Bijection Simplifier (`mod 2^bits`).
///
/// Handles:
/// - Affine bijections: `a_inv * (a*x + b) - a_inv*b -> x`
/// - Tier-3 VRF affine+XOR wrappers: `(((x * k + c) ^ m) ^ m - c) * inv_k -> x`
/// - Degree-2..N permutation polynomials & 6-step Hensel fixed-point inverses (`P_inv(P(expr)) -> expr`)
///   even when `expr` is a multi-variable sum (`a + b`) or an arbitrary nonlinear sub-DAG (`v` found
///   via `Mul(v, v)` square-bottleneck detection)!
fn try_simplify_univariate_poly(
    arena: &mut IrArena,
    id: NodeId,
    bits: u8,
) -> Result<Option<NodeId>, IrBudgetExceeded> {
    if bits != 32 && bits != 64 {
        return Ok(None);
    }
    // Only trigger on modular ring/xor roots
    let is_ring_root = match &arena.get(id).op {
        IrOp::Un { op: UnOp::Neg, .. } => true,
        IrOp::Bin { op: BinOp::Add | BinOp::Sub | BinOp::Mul, .. } => true,
        IrOp::Bin { op: BinOp::Shl | BinOp::Xor, lhs, rhs } => {
            arena.const_val(*lhs).is_some() || arena.const_val(*rhs).is_some()
        }
        _ => false,
    };
    if !is_ring_root {
        return Ok(None);
    }

    let m = width_mask(bits);

    // Helper: collect unique ring leaves (stopping at non-ring ops or at explicit `stop_node`)
    // plus any `v` appearing as a square `Mul(v, v)` inside the DAG (Hensel polynomial bottleneck!).
    fn collect_ring_dag(
        arena: &IrArena,
        cur: NodeId,
        bits: u8,
        stop_node: Option<NodeId>,
        allow_xor_const: bool,
        leaves: &mut Vec<NodeId>,
        squares: &mut Vec<NodeId>,
        visited: &mut HashSet<NodeId>,
        node_count: &mut usize,
        max_leaves: usize,
    ) -> bool {
        if Some(cur) == stop_node {
            if !leaves.contains(&cur) {
                if leaves.len() >= max_leaves {
                    return false;
                }
                leaves.push(cur);
            }
            return true;
        }
        if !visited.insert(cur) {
            return true;
        }
        if *node_count > 512 {
            return false;
        }
        *node_count += 1;
        let node = arena.get(cur);
        if node.bits != bits {
            if !leaves.contains(&cur) {
                if leaves.len() >= max_leaves {
                    return false;
                }
                leaves.push(cur);
            }
            return true;
        }
        match &node.op {
            IrOp::Const(_) => true,
            IrOp::Un { op: UnOp::Neg, arg } => collect_ring_dag(
                arena, *arg, bits, stop_node, allow_xor_const, leaves, squares, visited, node_count, max_leaves,
            ),
            IrOp::Bin { op, lhs, rhs } => match op {
                BinOp::Add | BinOp::Sub => {
                    collect_ring_dag(
                        arena, *lhs, bits, stop_node, allow_xor_const, leaves, squares, visited, node_count, max_leaves,
                    ) && collect_ring_dag(
                        arena, *rhs, bits, stop_node, allow_xor_const, leaves, squares, visited, node_count, max_leaves,
                    )
                }
                BinOp::Mul => {
                    if lhs == rhs && !squares.contains(lhs) && arena.const_val(*lhs).is_none() {
                        squares.push(*lhs);
                    }
                    collect_ring_dag(
                        arena, *lhs, bits, stop_node, allow_xor_const, leaves, squares, visited, node_count, max_leaves,
                    ) && collect_ring_dag(
                        arena, *rhs, bits, stop_node, allow_xor_const, leaves, squares, visited, node_count, max_leaves,
                    )
                }
                BinOp::Shl => {
                    if arena.const_val(*rhs).map(|s| s < bits as u64).unwrap_or(false) {
                        collect_ring_dag(
                            arena, *lhs, bits, stop_node, allow_xor_const, leaves, squares, visited, node_count, max_leaves,
                        )
                    } else {
                        if !leaves.contains(&cur) {
                            if leaves.len() >= max_leaves {
                                return false;
                            }
                            leaves.push(cur);
                        }
                        true
                    }
                }
                BinOp::Xor => {
                    if allow_xor_const && arena.const_val(*rhs).is_some() {
                        collect_ring_dag(
                            arena, *lhs, bits, stop_node, allow_xor_const, leaves, squares, visited, node_count, max_leaves,
                        )
                    } else if allow_xor_const && arena.const_val(*lhs).is_some() {
                        collect_ring_dag(
                            arena, *rhs, bits, stop_node, allow_xor_const, leaves, squares, visited, node_count, max_leaves,
                        )
                    } else {
                        if !leaves.contains(&cur) {
                            if leaves.len() >= max_leaves {
                                return false;
                            }
                            leaves.push(cur);
                        }
                        true
                    }
                }
                _ => {
                    if !leaves.contains(&cur) {
                        if leaves.len() >= max_leaves {
                            return false;
                        }
                        leaves.push(cur);
                    }
                    true
                }
            },
            _ => {
                if !leaves.contains(&cur) {
                    if leaves.len() >= max_leaves {
                        return false;
                    }
                    leaves.push(cur);
                }
                true
            }
        }
    }

    // Attempt affine fit `c0 + sum_i c_i * leaves[i] (mod 2^bits)` over `leaves` (1..=3 leaves)
    // and verify on 32 full-width deterministic edge + random input tuples!
    let try_fit_affine = |arena: &mut IrArena, leaves: &[NodeId]| -> Result<Option<NodeId>, IrBudgetExceeded> {
        let k = leaves.len();
        if k == 0 || k > 3 {
            return Ok(None);
        }
        let eval_at = |arena: &IrArena, vals: &[u64]| -> u64 {
            let mut lmap = HashMap::with_capacity(k);
            for (i, &lf) in leaves.iter().enumerate() {
                lmap.insert(lf, vals[i] & m);
            }
            let mut em = HashMap::new();
            eval_dag_with_leaves(arena, id, &lmap, &mut em) & m
        };

        let zeros = [0u64; 3];
        let c0 = eval_at(arena, &zeros[..k]);
        let mut coeffs = [0u64; 3];
        for i in 0..k {
            let mut unit = [0u64; 3];
            unit[i] = 1;
            coeffs[i] = eval_at(arena, &unit[..k]).wrapping_sub(c0) & m;
        }

        // Verify bit-exact match across 32 edge + random full-width points!
        let mut rng = 0x517C_C1B7_2722_0A95u64 ^ (id as u64);
        let edge_vals: [u64; 8] = [
            0,
            1,
            2,
            3,
            7,
            m,
            1u64 << (bits - 1),
            0xA5A5_5A5A_1337_BEEFu64 & m,
        ];
        for trial in 0..32usize {
            let mut xs = [0u64; 3];
            for i in 0..k {
                xs[i] = if trial < edge_vals.len() {
                    edge_vals[(trial + i * 3) % edge_vals.len()] & m
                } else {
                    splitmix64(&mut rng) & m
                };
            }
            let mut pred = c0;
            for i in 0..k {
                pred = pred.wrapping_add(coeffs[i].wrapping_mul(xs[i])) & m;
            }
            if eval_at(arena, &xs[..k]) != pred {
                return Ok(None);
            }
        }

        // Reconstruct compact canonical IR for `c0 + sum_i coeffs[i] * leaves[i]`
        let neg1 = m;
        let mut acc: Option<NodeId> = None;
        for i in 0..k {
            let ci = coeffs[i];
            if ci == 0 {
                continue;
            }
            let lf = leaves[i];
            if ci == 1 {
                acc = Some(match acc {
                    None => lf,
                    Some(prev) => arena.bin(bits, BinOp::Add, prev, lf)?,
                });
            } else if ci == neg1 {
                acc = Some(match acc {
                    None => arena.unary(bits, UnOp::Neg, lf)?,
                    Some(prev) => arena.bin(bits, BinOp::Sub, prev, lf)?,
                });
            } else {
                let ck = arena.konst(bits, ci)?;
                let term = arena.bin(bits, BinOp::Mul, lf, ck)?;
                acc = Some(match acc {
                    None => term,
                    Some(prev) => arena.bin(bits, BinOp::Add, prev, term)?,
                });
            }
        }
        let cand = match acc {
            None => arena.konst(bits, c0)?,
            Some(expr) if c0 == 0 => expr,
            Some(expr) => {
                let k0 = arena.konst(bits, c0)?;
                arena.bin(bits, BinOp::Add, expr, k0)?
            }
        };

        let orig_sz = expr_size(arena, id, &mut HashSet::new());
        let cand_sz = expr_size(arena, cand, &mut HashSet::new());
        if cand_sz < orig_sz {
            Ok(Some(cand))
        } else {
            Ok(None)
        }
    };

    // Pass A: pure ring ops first (keeps `x ^ const` as a clean leaf so affine/Hensel over `x ^ const` cancels!),
    // then retry with `allow_xor_const = true` to catch mixed affine+XOR VRF wrappers!
    let mut all_squares = Vec::new();
    for allow_xor in [false, true] {
        let mut leaves = Vec::new();
        let mut squares = Vec::new();
        let mut vis = HashSet::new();
        let mut cnt = 0usize;
        let ok = collect_ring_dag(
            arena,
            id,
            bits,
            None,
            allow_xor,
            &mut leaves,
            &mut squares,
            &mut vis,
            &mut cnt,
            3,
        );
        for sq in squares {
            if !all_squares.contains(&sq) {
                all_squares.push(sq);
            }
        }
        if ok && cnt >= 3 {
            if leaves.is_empty() {
                let mut em = HashMap::new();
                let cv = eval_dag_with_leaves(arena, id, &HashMap::new(), &mut em) & m;
                return Ok(Some(arena.konst(bits, cv)?));
            }
            if let Some(cand) = try_fit_affine(arena, &leaves)? {
                return Ok(Some(cand));
            }
        }
    }

    // Pass B: square-bottleneck detection for `P_inv(P(expr))` where `expr` itself is complex/nonlinear!
    if !all_squares.is_empty() {
        for &sq_var in all_squares.iter().rev().take(4) {
            let mut s_leaves = Vec::new();
            let mut s_sq = Vec::new();
            let mut s_vis = HashSet::new();
            let mut s_cnt = 0usize;
            if collect_ring_dag(
                arena,
                id,
                bits,
                Some(sq_var),
                false,
                &mut s_leaves,
                &mut s_sq,
                &mut s_vis,
                &mut s_cnt,
                1,
            ) && s_leaves.len() == 1
                && s_cnt >= 4
            {
                if let Some(cand) = try_fit_affine(arena, &s_leaves)? {
                    return Ok(Some(cand));
                }
            }
        }
    }

    Ok(None)
}

fn rewrite_simba(
    arena: &mut IrArena,
    id: NodeId,
    memo: &mut HashMap<NodeId, NodeId>,
    stats: &mut PassStats,
) -> Result<NodeId, IrBudgetExceeded> {
    if let Some(&mapped) = memo.get(&id) {
        return Ok(mapped);
    }
    let node = arena.get(id).clone();
    let bits = node.bits;

    // First simplify children bottom-up
    let rebuilt = match node.op {
        IrOp::Const(_) | IrOp::Param(_) | IrOp::SummaryOut { .. } => id,
        IrOp::Phi {
            loop_id,
            reg,
            init,
            next,
        } => {
            memo.insert(id, id);
            let ni = rewrite_simba(arena, init, memo, stats)?;
            let nn = match next {
                Some(nx) => Some(rewrite_simba(arena, nx, memo, stats)?),
                None => None,
            };
            if ni != init || nn != next {
                arena.nodes[id as usize].op = IrOp::Phi {
                    loop_id,
                    reg,
                    init: ni,
                    next: nn,
                };
            }
            return Ok(id);
        }
        IrOp::Un { op, arg } => {
            let na = rewrite_simba(arena, arg, memo, stats)?;
            arena.unary(bits, op, na)?
        }
        IrOp::Bin { op, lhs, rhs } => {
            let nl = rewrite_simba(arena, lhs, memo, stats)?;
            let nr = rewrite_simba(arena, rhs, memo, stats)?;
            arena.bin(bits, op, nl, nr)?
        }
        IrOp::Select {
            cond,
            then_val,
            else_val,
        } => {
            let nc = rewrite_simba(arena, cond, memo, stats)?;
            let nt = rewrite_simba(arena, then_val, memo, stats)?;
            let ne = rewrite_simba(arena, else_val, memo, stats)?;
            arena.select(bits, nc, nt, ne)?
        }
        IrOp::Extract { val, lsb, width } => {
            let nv = rewrite_simba(arena, val, memo, stats)?;
            arena.intern(bits, IrOp::Extract { val: nv, lsb, width })?
        }
        IrOp::Load {
            addr,
            size_bytes,
            mem_ver,
        } => {
            let na = rewrite_simba(arena, addr, memo, stats)?;
            arena.intern(
                bits,
                IrOp::Load {
                    addr: na,
                    size_bytes,
                    mem_ver,
                },
            )?
        }
        IrOp::AesE { state, key } => {
            let ns = rewrite_simba(arena, state, memo, stats)?;
            let nk = rewrite_simba(arena, key, memo, stats)?;
            arena.intern(bits, IrOp::AesE { state: ns, key: nk })?
        }
        IrOp::AesMc { state } => {
            let ns = rewrite_simba(arena, state, memo, stats)?;
            arena.intern(bits, IrOp::AesMc { state: ns })?
        }
        IrOp::Call { target, args } => {
            let mut na = Vec::with_capacity(args.len());
            for a in args {
                na.push(rewrite_simba(arena, a, memo, stats)?);
            }
            arena.intern(bits, IrOp::Call { target, args: na })?
        }
    };

    // Attempt 1: Affine & Polynomial Bijection Cancellation (mod 2^w)
    if let Some(poly_simp) = try_simplify_univariate_poly(arena, rebuilt, bits)? {
        stats.simba_affine_poly_rewrites += 1;
        memo.insert(id, poly_simp);
        return Ok(poly_simp);
    }

    // Attempt 2: Linear SiMBA via Boolean-Lattice Möbius Inversion (1..=4 variables)
    if is_linear_mba_op(arena, rebuilt) {
        let orig_sz = expr_size(arena, rebuilt, &mut HashSet::new());
        if orig_sz >= 4 {
            let mut leaves = Vec::new();
            let mut vis = HashSet::new();
            let mut cnt = 0usize;
            if collect_mba_leaves(arena, rebuilt, bits, &mut leaves, &mut vis, &mut cnt)
                && !leaves.is_empty()
                && leaves.len() <= 4
            {
                let k = leaves.len();
                let m = width_mask(bits);
                let mut f = vec![0u64; 1 << k];
                let mut lvals = HashMap::with_capacity(k);
                for mask in 0..(1usize << k) {
                    lvals.clear();
                    for i in 0..k {
                        lvals.insert(leaves[i], ((mask >> i) & 1) as u64);
                    }
                    let mut em = HashMap::new();
                    f[mask] = eval_dag_with_leaves(arena, rebuilt, &lvals, &mut em) & m;
                }
                // Exact Möbius inversion over Boolean lattice {0, 1}^k (mod 2^bits)
                for i in 0..k {
                    for mask in 0..(1usize << k) {
                        if (mask & (1 << i)) != 0 {
                            f[mask] = f[mask].wrapping_sub(f[mask ^ (1 << i)]) & m;
                        }
                    }
                }
                if let Some(cand) = reconstruct_from_mobius(arena, bits, &leaves, &f)? {
                    let cand_sz = expr_size(arena, cand, &mut HashSet::new());
                    if cand_sz < orig_sz && verify_mba_equiv(arena, rebuilt, cand, &leaves, bits) {
                        stats.simba_linear_rewrites += 1;
                        memo.insert(id, cand);
                        return Ok(cand);
                    }
                }
            }
        }
    }

    memo.insert(id, rebuilt);
    Ok(rebuilt)
}

// ============================================================================
// Full Fixpoint Pipeline Driver
// ============================================================================

/// Run all SSA simplification & deobfuscation passes on `func`:
/// Constant Folding + Algebraic Normalization -> `DemandedBits` -> Linear/Affine/Poly SiMBA -> Final Fold + DCE count.
pub fn run_all_passes(func: &mut SsaFunction) -> Result<PassStats, IrBudgetExceeded> {
    let mut stats = PassStats {
        initial_nodes: func.arena.len(),
        ..PassStats::default()
    };

    // Helper to apply a root rewriter to all live roots (return_val, stores, loops) up to 4 fixpoint rounds
    for round in 0..4 {
        let before = stats.const_folds
            + stats.algebraic_rewrites
            + stats.demanded_bits_rewrites
            + stats.simba_linear_rewrites
            + stats.simba_affine_poly_rewrites;
        // 1. Constant folding + algebraic normalization
        let mut memo = HashMap::new();
        if let Some(rv) = func.return_val {
            func.return_val = Some(rewrite_const_alg(&mut func.arena, rv, &mut memo, &mut stats)?);
        }
        for st in &mut func.stores {
            st.addr = rewrite_const_alg(&mut func.arena, st.addr, &mut memo, &mut stats)?;
            st.val = rewrite_const_alg(&mut func.arena, st.val, &mut memo, &mut stats)?;
        }
        for sc in &mut func.summary_calls {
            for b in &mut sc.input_bytes {
                *b = rewrite_const_alg(&mut func.arena, *b, &mut memo, &mut stats)?;
            }
        }
        for lp in &mut func.loops {
            lp.continue_cond =
                rewrite_const_alg(&mut func.arena, lp.continue_cond, &mut memo, &mut stats)?;
            for &mut (_, phi_id, ref mut init, ref mut next) in &mut lp.phis {
                *init = rewrite_const_alg(&mut func.arena, *init, &mut memo, &mut stats)?;
                *next = rewrite_const_alg(&mut func.arena, *next, &mut memo, &mut stats)?;
                func.arena.set_phi_next(phi_id, *next);
            }
            for st in &mut lp.body_stores {
                st.addr = rewrite_const_alg(&mut func.arena, st.addr, &mut memo, &mut stats)?;
                st.val = rewrite_const_alg(&mut func.arena, st.val, &mut memo, &mut stats)?;
            }
        }

        // 2. DemandedBits elimination
        let mut db_memo = HashMap::new();
        if let Some(rv) = func.return_val {
            let dem = width_mask(func.arena.bits_of(rv));
            func.return_val =
                Some(simplify_demanded_bits(&mut func.arena, rv, dem, &mut db_memo, &mut stats)?);
        }
        for st in &mut func.stores {
            let vm = width_mask((st.size_bytes * 8).min(64));
            st.val = simplify_demanded_bits(&mut func.arena, st.val, vm, &mut db_memo, &mut stats)?;
        }
        for sc in &mut func.summary_calls {
            for b in &mut sc.input_bytes {
                *b = simplify_demanded_bits(&mut func.arena, *b, 0xFF, &mut db_memo, &mut stats)?;
            }
        }

        // 3. Linear + Affine + Polynomial/Hensel SiMBA
        if round < 3 {
            let mut sm_memo = HashMap::new();
            if let Some(rv) = func.return_val {
                func.return_val =
                    Some(rewrite_simba(&mut func.arena, rv, &mut sm_memo, &mut stats)?);
            }
            for st in &mut func.stores {
                st.addr = rewrite_simba(&mut func.arena, st.addr, &mut sm_memo, &mut stats)?;
                st.val = rewrite_simba(&mut func.arena, st.val, &mut sm_memo, &mut stats)?;
            }
            for sc in &mut func.summary_calls {
                for b in &mut sc.input_bytes {
                    *b = rewrite_simba(&mut func.arena, *b, &mut sm_memo, &mut stats)?;
                }
            }
            for lp in &mut func.loops {
                lp.continue_cond =
                    rewrite_simba(&mut func.arena, lp.continue_cond, &mut sm_memo, &mut stats)?;
                for &mut (_, phi_id, ref mut init, ref mut next) in &mut lp.phis {
                    *init = rewrite_simba(&mut func.arena, *init, &mut sm_memo, &mut stats)?;
                    *next = rewrite_simba(&mut func.arena, *next, &mut sm_memo, &mut stats)?;
                    func.arena.set_phi_next(phi_id, *next);
                }
            }
        }
        let after = stats.const_folds
            + stats.algebraic_rewrites
            + stats.demanded_bits_rewrites
            + stats.simba_linear_rewrites
            + stats.simba_affine_poly_rewrites;
        if round >= 1 && after == before {
            break;
        }
    }

    // Count live reachable nodes (DCE metric)
    let mut live = HashSet::new();
    fn mark_live(arena: &IrArena, id: NodeId, live: &mut HashSet<NodeId>) {
        if !live.insert(id) {
            return;
        }
        match &arena.get(id).op {
            IrOp::Const(_) | IrOp::Param(_) | IrOp::SummaryOut { .. } => {}
            IrOp::Phi { init, next, .. } => {
                mark_live(arena, *init, live);
                if let Some(nx) = next {
                    mark_live(arena, *nx, live);
                }
            }
            IrOp::Bin { lhs, rhs, .. } => {
                mark_live(arena, *lhs, live);
                mark_live(arena, *rhs, live);
            }
            IrOp::Un { arg, .. } => mark_live(arena, *arg, live),
            IrOp::Select {
                cond,
                then_val,
                else_val,
            } => {
                mark_live(arena, *cond, live);
                mark_live(arena, *then_val, live);
                mark_live(arena, *else_val, live);
            }
            IrOp::Extract { val, .. } => mark_live(arena, *val, live),
            IrOp::Load { addr, .. } => mark_live(arena, *addr, live),
            IrOp::AesE { state, key } => {
                mark_live(arena, *state, live);
                mark_live(arena, *key, live);
            }
            IrOp::AesMc { state } => mark_live(arena, *state, live),
            IrOp::Call { args, .. } => {
                for &a in args {
                    mark_live(arena, a, live);
                }
            }
        }
    }
    if let Some(rv) = func.return_val {
        mark_live(&func.arena, rv, &mut live);
    }
    for st in &func.stores {
        mark_live(&func.arena, st.addr, &mut live);
        mark_live(&func.arena, st.val, &mut live);
    }
    for sc in &func.summary_calls {
        for &b in &sc.input_bytes {
            mark_live(&func.arena, b, &mut live);
        }
    }
    for lp in &func.loops {
        mark_live(&func.arena, lp.continue_cond, &mut live);
        for &(_, phi_id, init, next) in &lp.phis {
            mark_live(&func.arena, phi_id, &mut live);
            mark_live(&func.arena, init, &mut live);
            mark_live(&func.arena, next, &mut live);
        }
        for st in &lp.body_stores {
            mark_live(&func.arena, st.addr, &mut live);
            mark_live(&func.arena, st.val, &mut live);
        }
    }
    stats.final_nodes = live.len();
    Ok(stats)
}
