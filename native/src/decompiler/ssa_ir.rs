//! Arena-allocated, hash-consed (DAG-deduplicated) typed SSA IR + Structured C Emitter.
//!
//! Hard node-budget circuit breaker keeps RAM bounded (< 500 MB even on huge VMP traces).

use std::collections::{HashMap, HashSet};
use std::fmt::Write as FmtWrite;

pub type NodeId = u32;

pub const DEFAULT_MAX_IR_NODES: usize = 500_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrBudgetExceeded {
    pub limit: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    UMulH,
    SMulH,
    UDiv,
    SDiv,
    And,
    Or,
    Xor,
    Shl,
    LShr,
    AShr,
    Ror,
    Eq,
    Ne,
    ULt,
    ULe,
    SLt,
    SLe,
}

impl BinOp {
    pub fn is_commutative(self) -> bool {
        matches!(
            self,
            BinOp::Add
                | BinOp::Mul
                | BinOp::UMulH
                | BinOp::SMulH
                | BinOp::And
                | BinOp::Or
                | BinOp::Xor
                | BinOp::Eq
                | BinOp::Ne
        )
    }

    pub fn c_symbol(self) -> &'static str {
        match self {
            BinOp::Add => "+",
            BinOp::Sub => "-",
            BinOp::Mul => "*",
            BinOp::UMulH => "umulh",
            BinOp::SMulH => "smulh",
            BinOp::UDiv | BinOp::SDiv => "/",
            BinOp::And => "&",
            BinOp::Or => "|",
            BinOp::Xor => "^",
            BinOp::Shl => "<<",
            BinOp::LShr | BinOp::AShr => ">>",
            BinOp::Ror => "ror",
            BinOp::Eq => "==",
            BinOp::Ne => "!=",
            BinOp::ULt | BinOp::SLt => "<",
            BinOp::ULe | BinOp::SLe => "<=",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnOp {
    Not,
    Neg,
    ZExt(u8),
    SExt(u8),
    Trunc(u8),
    Bswap,
    Rev16,
    Rev32In64,
    Rbit,
    Clz,
    Cls,
    Popcnt,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IrOp {
    Const(u64),
    /// Symbolic input parameter (e.g. 0..7 -> arg0..arg7, 31 -> sp0).
    Param(u16),
    /// SSA loop Phi node (loop_id, var_reg, init_val, backedge_val).
    Phi {
        loop_id: u32,
        reg: u16,
        init: NodeId,
        next: Option<NodeId>,
    },
    Bin {
        op: BinOp,
        lhs: NodeId,
        rhs: NodeId,
    },
    Un {
        op: UnOp,
        arg: NodeId,
    },
    Select {
        cond: NodeId,
        then_val: NodeId,
        else_val: NodeId,
    },
    Extract {
        val: NodeId,
        lsb: u8,
        width: u8,
    },
    Load {
        addr: NodeId,
        size_bytes: u8,
        mem_ver: u32,
    },
    AesE {
        state: NodeId,
        key: NodeId,
    },
    AesMc {
        state: NodeId,
    },
    Call {
        target: u64,
        args: Vec<NodeId>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IrNode {
    pub bits: u8,
    pub op: IrOp,
}

#[inline]
pub const fn width_mask(bits: u8) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else if bits == 0 {
        0
    } else {
        (1u64 << bits) - 1
    }
}

#[inline]
pub fn sign_ext_u64(val: u64, from_bits: u8) -> u64 {
    if from_bits >= 64 || from_bits == 0 {
        return val;
    }
    let shift = 64 - from_bits;
    (((val << shift) as i64) >> shift) as u64
}

/// Hash-consed Arena storing all SSA IR nodes with O(1) DAG deduplication and hard RAM cap.
#[derive(Debug, Clone)]
pub struct IrArena {
    pub nodes: Vec<IrNode>,
    hash_cons: HashMap<IrNode, NodeId>,
    pub max_nodes: usize,
}

impl Default for IrArena {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_IR_NODES)
    }
}

impl IrArena {
    pub fn new(max_nodes: usize) -> Self {
        Self {
            nodes: Vec::with_capacity(1024),
            hash_cons: HashMap::with_capacity(1024),
            max_nodes: max_nodes.max(256),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    #[inline]
    pub fn get(&self, id: NodeId) -> &IrNode {
        &self.nodes[id as usize]
    }

    #[inline]
    pub fn bits_of(&self, id: NodeId) -> u8 {
        self.nodes[id as usize].bits
    }

    pub fn intern(&mut self, bits: u8, op: IrOp) -> Result<NodeId, IrBudgetExceeded> {
        let norm_op = match op {
            IrOp::Const(v) => IrOp::Const(v & width_mask(bits)),
            other => other,
        };
        let key = IrNode { bits, op: norm_op };
        // Do not hash-cons mutable Phi placeholders while next == None
        let cacheable = !matches!(key.op, IrOp::Phi { next: None, .. });
        if cacheable {
            if let Some(&existing) = self.hash_cons.get(&key) {
                return Ok(existing);
            }
        }
        if self.nodes.len() >= self.max_nodes {
            return Err(IrBudgetExceeded {
                limit: self.max_nodes,
            });
        }
        let id = self.nodes.len() as NodeId;
        self.nodes.push(key.clone());
        if cacheable {
            self.hash_cons.insert(key, id);
        }
        Ok(id)
    }

    pub fn set_phi_next(&mut self, phi_id: NodeId, next_val: NodeId) {
        if let Some(node) = self.nodes.get_mut(phi_id as usize) {
            if let IrOp::Phi { next, .. } = &mut node.op {
                *next = Some(next_val);
            }
        }
    }

    #[inline]
    pub fn konst(&mut self, bits: u8, v: u64) -> Result<NodeId, IrBudgetExceeded> {
        self.intern(bits, IrOp::Const(v & width_mask(bits)))
    }

    #[inline]
    pub fn param(&mut self, bits: u8, idx: u16) -> Result<NodeId, IrBudgetExceeded> {
        self.intern(bits, IrOp::Param(idx))
    }

    #[inline]
    pub fn bin(
        &mut self,
        bits: u8,
        op: BinOp,
        lhs: NodeId,
        rhs: NodeId,
    ) -> Result<NodeId, IrBudgetExceeded> {
        self.intern(bits, IrOp::Bin { op, lhs, rhs })
    }

    #[inline]
    pub fn unary(&mut self, bits: u8, op: UnOp, arg: NodeId) -> Result<NodeId, IrBudgetExceeded> {
        self.intern(bits, IrOp::Un { op, arg })
    }

    #[inline]
    pub fn select(
        &mut self,
        bits: u8,
        cond: NodeId,
        then_val: NodeId,
        else_val: NodeId,
    ) -> Result<NodeId, IrBudgetExceeded> {
        self.intern(
            bits,
            IrOp::Select {
                cond,
                then_val,
                else_val,
            },
        )
    }

    pub fn const_val(&self, id: NodeId) -> Option<u64> {
        match self.nodes[id as usize].op {
            IrOp::Const(v) => Some(v),
            _ => None,
        }
    }

    pub fn approx_ram_bytes(&self) -> usize {
        self.nodes.capacity() * std::mem::size_of::<IrNode>()
            + self.hash_cons.capacity() * (std::mem::size_of::<IrNode>() + 16)
    }
}

/// Memory store side-effect emitted in SSA block order.
#[derive(Debug, Clone)]
pub struct MemStoreStmt {
    pub addr: NodeId,
    pub val: NodeId,
    pub size_bytes: u8,
    pub mem_ver: u32,
}

#[derive(Debug, Clone)]
pub enum SsaTerminator {
    Return(Option<NodeId>),
    Jump(u32),
    Branch {
        cond: NodeId,
        then_blk: u32,
        else_blk: u32,
    },
}

#[derive(Debug, Clone)]
pub struct SsaBlock {
    pub id: u32,
    pub pc: u64,
    pub stores: Vec<MemStoreStmt>,
    pub term: SsaTerminator,
}

/// Structured loop discovered via Loop Widening in `Specializer`.
#[derive(Debug, Clone)]
pub struct WidenedLoop {
    pub loop_id: u32,
    pub header_pc: u64,
    /// `(reg_idx, phi_node_id, init_val, step_next_val)`
    pub phis: Vec<(u16, NodeId, NodeId, NodeId)>,
    /// Condition keeping the loop running (`true` -> continue backedge).
    pub continue_cond: NodeId,
    /// True for bottom-tested (`do { ... } while (cond)`) loops, false for pre-tested (`while (cond) { ... }`).
    pub is_do_while: bool,
    pub body_stores: Vec<MemStoreStmt>,
    pub max_observed_iters: usize,
}

/// Structured C AST statements emitted from simplified SSA IR.
#[derive(Debug, Clone)]
pub enum StructuredStmt {
    VarDecl {
        name: String,
        bits: u8,
        expr: NodeId,
    },
    Assign {
        name: String,
        expr: NodeId,
    },
    Store {
        addr: NodeId,
        val: NodeId,
        size_bytes: u8,
    },
    If {
        cond: NodeId,
        then_body: Vec<StructuredStmt>,
        else_body: Vec<StructuredStmt>,
    },
    While {
        cond: NodeId,
        body: Vec<StructuredStmt>,
    },
    Return(Option<NodeId>),
}

/// Complete lifted & specialized SSA function ready for optimization, verification, and C emission.
#[derive(Debug, Clone)]
pub struct SsaFunction {
    pub name: String,
    pub entry_pc: u64,
    pub param_count: u16,
    pub arena: IrArena,
    pub blocks: Vec<SsaBlock>,
    pub loops: Vec<WidenedLoop>,
    pub stores: Vec<MemStoreStmt>,
    pub return_val: Option<NodeId>,
    pub structured: Vec<StructuredStmt>,
}

impl SsaFunction {
    /// Collect all live `NodeId`s referenced by return value, loops, and stores,
    /// count their in-degrees (for automatic CSE temporary factoring), and emit clean structured C.
    pub fn emit_c(&self) -> String {
        let mut out = String::with_capacity(1024);
        let mut use_counts: HashMap<NodeId, usize> = HashMap::new();
        let mut visited: HashSet<NodeId> = HashSet::new();
        let mut postorder: Vec<NodeId> = Vec::new();

        fn visit(
            arena: &IrArena,
            id: NodeId,
            use_counts: &mut HashMap<NodeId, usize>,
            visited: &mut HashSet<NodeId>,
            postorder: &mut Vec<NodeId>,
        ) {
            *use_counts.entry(id).or_insert(0) += 1;
            if !visited.insert(id) {
                return;
            }
            match &arena.get(id).op {
                IrOp::Const(_) | IrOp::Param(_) => {}
                IrOp::Phi { init, next, .. } => {
                    visit(arena, *init, use_counts, visited, postorder);
                    if let Some(nx) = next {
                        visit(arena, *nx, use_counts, visited, postorder);
                    }
                }
                IrOp::Bin { lhs, rhs, .. } => {
                    visit(arena, *lhs, use_counts, visited, postorder);
                    visit(arena, *rhs, use_counts, visited, postorder);
                }
                IrOp::Un { arg, .. } => visit(arena, *arg, use_counts, visited, postorder),
                IrOp::Select {
                    cond,
                    then_val,
                    else_val,
                } => {
                    visit(arena, *cond, use_counts, visited, postorder);
                    visit(arena, *then_val, use_counts, visited, postorder);
                    visit(arena, *else_val, use_counts, visited, postorder);
                }
                IrOp::Extract { val, .. } => visit(arena, *val, use_counts, visited, postorder),
                IrOp::Load { addr, .. } => visit(arena, *addr, use_counts, visited, postorder),
                IrOp::AesE { state, key } => {
                    visit(arena, *state, use_counts, visited, postorder);
                    visit(arena, *key, use_counts, visited, postorder);
                }
                IrOp::AesMc { state } => visit(arena, *state, use_counts, visited, postorder),
                IrOp::Call { args, .. } => {
                    for &a in args {
                        visit(arena, a, use_counts, visited, postorder);
                    }
                }
            }
            postorder.push(id);
        }

        // Map Phi nodes to named loop variables
        let mut phi_names: HashMap<NodeId, String> = HashMap::new();
        for lp in &self.loops {
            for &(reg, phi_id, init, next) in &lp.phis {
                phi_names.insert(phi_id, format!("v_l{}_x{}", lp.loop_id, reg));
                visit(&self.arena, init, &mut use_counts, &mut visited, &mut postorder);
                visit(&self.arena, next, &mut use_counts, &mut visited, &mut postorder);
            }
            visit(
                &self.arena,
                lp.continue_cond,
                &mut use_counts,
                &mut visited,
                &mut postorder,
            );
            for st in &lp.body_stores {
                visit(&self.arena, st.addr, &mut use_counts, &mut visited, &mut postorder);
                visit(&self.arena, st.val, &mut use_counts, &mut visited, &mut postorder);
            }
        }
        for st in &self.stores {
            visit(&self.arena, st.addr, &mut use_counts, &mut visited, &mut postorder);
            visit(&self.arena, st.val, &mut use_counts, &mut visited, &mut postorder);
        }
        if let Some(rv) = self.return_val {
            visit(&self.arena, rv, &mut use_counts, &mut visited, &mut postorder);
        }

        // Determine CSE temps: hoist non-trivial nodes used >= 2 times (excluding loop-dependent nodes)
        let mut loop_dep: HashSet<NodeId> = phi_names.keys().copied().collect();
        for &id in &postorder {
            let dep = match &self.arena.get(id).op {
                IrOp::Phi { .. } => true,
                IrOp::Bin { lhs, rhs, .. } => loop_dep.contains(lhs) || loop_dep.contains(rhs),
                IrOp::Un { arg, .. } => loop_dep.contains(arg),
                IrOp::Select {
                    cond,
                    then_val,
                    else_val,
                } => {
                    loop_dep.contains(cond)
                        || loop_dep.contains(then_val)
                        || loop_dep.contains(else_val)
                }
                IrOp::Extract { val, .. } => loop_dep.contains(val),
                IrOp::Load { addr, .. } => loop_dep.contains(addr),
                IrOp::AesE { state, key } => loop_dep.contains(state) || loop_dep.contains(key),
                IrOp::AesMc { state } => loop_dep.contains(state),
                IrOp::Call { args, .. } => args.iter().any(|a| loop_dep.contains(a)),
                _ => false,
            };
            if dep {
                loop_dep.insert(id);
            }
        }

        let mut cse_names: HashMap<NodeId, String> = HashMap::new();
        let mut cse_order: Vec<NodeId> = Vec::new();
        for &id in &postorder {
            if loop_dep.contains(&id) {
                continue;
            }
            let trivial = matches!(self.arena.get(id).op, IrOp::Const(_) | IrOp::Param(_));
            if !trivial && use_counts.get(&id).copied().unwrap_or(0) >= 2 {
                let name = format!("t{}", cse_order.len());
                cse_names.insert(id, name);
                cse_order.push(id);
            }
        }

        // Function signature
        let params: Vec<String> = (0..self.param_count)
            .map(|i| format!("uint64_t arg{}", i))
            .collect();
        let _ = writeln!(
            out,
            "uint64_t {}({}) {{",
            self.name,
            if params.is_empty() {
                "void".to_string()
            } else {
                params.join(", ")
            }
        );

        // Emit CSE temporaries
        for &id in &cse_order {
            let name = &cse_names[&id];
            let expr_s = self.fmt_expr(id, &phi_names, &cse_names, true);
            let ty = c_uint_type(self.arena.bits_of(id));
            let _ = writeln!(out, "    {} {} = {};", ty, name, expr_s);
        }

        // Emit widened loops cleanly
        for lp in &self.loops {
            for &(_, phi_id, init, _) in &lp.phis {
                let pname = &phi_names[&phi_id];
                let init_s = self.fmt_expr(init, &phi_names, &cse_names, false);
                let ty = c_uint_type(self.arena.bits_of(phi_id));
                let _ = writeln!(out, "    {} {} = {};", ty, pname, init_s);
            }
            let cond_s = self.fmt_expr(lp.continue_cond, &phi_names, &cse_names, false);
            if lp.is_do_while {
                let _ = writeln!(out, "    int _cont_{};", lp.loop_id);
                let _ = writeln!(out, "    do {{");
            } else {
                let _ = writeln!(out, "    while ({}) {{", cond_s);
            }
            for st in &lp.body_stores {
                let addr_s = self.fmt_expr(st.addr, &phi_names, &cse_names, false);
                let val_s = self.fmt_expr(st.val, &phi_names, &cse_names, false);
                let pty = c_uint_type(st.size_bytes * 8);
                let _ = writeln!(out, "        *({}*)({}) = {};", pty, addr_s, val_s);
            }
            if lp.is_do_while {
                let _ = writeln!(out, "        _cont_{} = ({});", lp.loop_id, cond_s);
            }
            // Compute next values simultaneously via temps when multiple phis exist
            if lp.phis.len() > 1 {
                for (k, &(_, phi_id, _, next)) in lp.phis.iter().enumerate() {
                    let next_s = self.fmt_expr(next, &phi_names, &cse_names, false);
                    let ty = c_uint_type(self.arena.bits_of(phi_id));
                    let _ = writeln!(out, "        {} _next_{} = {};", ty, k, next_s);
                }
                for (k, &(_, phi_id, _, _)) in lp.phis.iter().enumerate() {
                    let _ = writeln!(out, "        {} = _next_{};", phi_names[&phi_id], k);
                }
            } else if let Some(&(_, phi_id, _, next)) = lp.phis.first() {
                let next_s = self.fmt_expr(next, &phi_names, &cse_names, false);
                let _ = writeln!(out, "        {} = {};", phi_names[&phi_id], next_s);
            }
            if lp.is_do_while {
                let _ = writeln!(out, "    }} while (_cont_{});", lp.loop_id);
            } else {
                let _ = writeln!(out, "    }}");
            }
        }

        // Emit top-level stores
        for st in &self.stores {
            let addr_s = self.fmt_expr(st.addr, &phi_names, &cse_names, false);
            let val_s = self.fmt_expr(st.val, &phi_names, &cse_names, false);
            let pty = c_uint_type(st.size_bytes * 8);
            let _ = writeln!(out, "    *({}*)({}) = {};", pty, addr_s, val_s);
        }

        // Emit return
        if let Some(rv) = self.return_val {
            let rs = self.fmt_expr(rv, &phi_names, &cse_names, false);
            let _ = writeln!(out, "    return {};", rs);
        } else {
            let _ = writeln!(out, "    return 0;");
        }
        out.push_str("}\n");
        out
    }

    fn fmt_expr(
        &self,
        id: NodeId,
        phi_names: &HashMap<NodeId, String>,
        cse_names: &HashMap<NodeId, String>,
        ignore_self_cse: bool,
    ) -> String {
        if !ignore_self_cse {
            if let Some(name) = cse_names.get(&id) {
                return name.clone();
            }
        }
        if let Some(pname) = phi_names.get(&id) {
            return pname.clone();
        }
        let node = self.arena.get(id);
        match &node.op {
            IrOp::Const(v) => {
                if *v <= 9 {
                    format!("{}", v)
                } else {
                    format!("0x{:x}ULL", v)
                }
            }
            IrOp::Param(idx) => {
                if *idx == 31 {
                    "sp0".to_string()
                } else {
                    format!("arg{}", idx)
                }
            }
            IrOp::Phi { loop_id, reg, .. } => format!("v_l{}_x{}", loop_id, reg),
            IrOp::Bin { op, lhs, rhs } => {
                let ls = self.fmt_expr(*lhs, phi_names, cse_names, false);
                let rs = self.fmt_expr(*rhs, phi_names, cse_names, false);
                match op {
                    BinOp::Ror => format!("ror{}({}, {})", node.bits, ls, rs),
                    BinOp::UMulH => format!("((uint64_t)(((__uint128_t){} * (__uint128_t){}) >> 64))", ls, rs),
                    BinOp::SMulH => format!("((uint64_t)(((__int128_t)(int64_t){} * (__int128_t)(int64_t){}) >> 64))", ls, rs),
                    BinOp::SDiv => format!("((int64_t){} / (int64_t){})", ls, rs),
                    BinOp::AShr => format!("((int64_t){} >> {})", ls, rs),
                    BinOp::SLt => format!("((int64_t){} < (int64_t){})", ls, rs),
                    BinOp::SLe => format!("((int64_t){} <= (int64_t){})", ls, rs),
                    _ => format!("({} {} {})", ls, op.c_symbol(), rs),
                }
            }
            IrOp::Un { op, arg } => {
                let s = self.fmt_expr(*arg, phi_names, cse_names, false);
                match op {
                    UnOp::Not => format!("(~{})", s),
                    UnOp::Neg => format!("(-{})", s),
                    UnOp::ZExt(b) => format!("(({}){})", c_uint_type(*b), s),
                    UnOp::SExt(b) => format!("((int{}_t){})", (*b).max(8), s),
                    UnOp::Trunc(b) => format!("(({}){})", c_uint_type(*b), s),
                    UnOp::Bswap => format!("__builtin_bswap{}({})", node.bits.max(32), s),
                    UnOp::Rev16 => format!("rev16_{}({})", node.bits, s),
                    UnOp::Rev32In64 => format!("rev32_64({})", s),
                    UnOp::Rbit => format!("rbit{}({})", node.bits, s),
                    UnOp::Clz => format!("__builtin_clzll({})", s),
                    UnOp::Cls => format!("cls{}({})", node.bits, s),
                    UnOp::Popcnt => format!("__builtin_popcountll({})", s),
                }
            }
            IrOp::Select {
                cond,
                then_val,
                else_val,
            } => format!(
                "({} ? {} : {})",
                self.fmt_expr(*cond, phi_names, cse_names, false),
                self.fmt_expr(*then_val, phi_names, cse_names, false),
                self.fmt_expr(*else_val, phi_names, cse_names, false)
            ),
            IrOp::Extract { val, lsb, width } => {
                let vs = self.fmt_expr(*val, phi_names, cse_names, false);
                let mask = width_mask(*width);
                if *lsb == 0 {
                    format!("({} & 0x{:x}ULL)", vs, mask)
                } else {
                    format!("(({} >> {}) & 0x{:x}ULL)", vs, lsb, mask)
                }
            }
            IrOp::Load {
                addr, size_bytes, ..
            } => {
                let as_s = self.fmt_expr(*addr, phi_names, cse_names, false);
                format!("(*({}*)({}))", c_uint_type(size_bytes * 8), as_s)
            }
            IrOp::AesE { state, key } => format!(
                "aese({}, {})",
                self.fmt_expr(*state, phi_names, cse_names, false),
                self.fmt_expr(*key, phi_names, cse_names, false)
            ),
            IrOp::AesMc { state } => format!(
                "aesmc({})",
                self.fmt_expr(*state, phi_names, cse_names, false)
            ),
            IrOp::Call { target, args } => {
                let a: Vec<String> = args
                    .iter()
                    .map(|x| self.fmt_expr(*x, phi_names, cse_names, false))
                    .collect();
                format!("sub_{:x}({})", target, a.join(", "))
            }
        }
    }
}

fn c_uint_type(bits: u8) -> &'static str {
    match bits {
        0..=8 => "uint8_t",
        9..=16 => "uint16_t",
        17..=32 => "uint32_t",
        _ => "uint64_t",
    }
}
