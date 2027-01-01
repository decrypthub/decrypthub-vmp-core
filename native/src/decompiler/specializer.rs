//! `xdec`-Inspired Context-Sensitive Partial Evaluator (`Specializer`), Unified Shadow Memory,
//! Path-Sensitive Fork-and-Merge (for VMP `BR_COND` & `if/else` diamonds), Loop Widening,
//! Built-in SSA IL Interpreter (`eval_ssa_function`), and 20-Vector Bit-Exact Self-Verifier.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::os::raw::c_void;
use std::sync::Arc;

use crate::backend::{CpuBackend, Unicorn2Backend};
use crate::decompiler::arm64_decode::{
    decode_arm64, Arm64Cond, Arm64Op, BitfieldOp, BranchRegKind, CselOp, ExtendType, LogicOp,
    MemIndexMode, NeonCryptoOp, ShiftType, UnaryBitOp,
};
use crate::decompiler::passes::{eval_binop, eval_unop, run_all_passes, PassStats};
use crate::decompiler::ssa_ir::{
    sign_ext_u64, width_mask, BinOp, BufferParamSpec, IrArena, IrBudgetExceeded, IrOp,
    MemStoreStmt, NodeId, SsaFunction, SummaryCallStmt, UnOp, WidenedLoop, DEFAULT_MAX_IR_NODES,
};
use crate::decompiler::summaries::{
    arm64_aesd, arm64_aese, arm64_aesimc, arm64_aesmc, detect_stripped_callee_summary,
    eval_crypto_summary, SummaryKind,
};
use crate::memory::{align_down, align_up, SharedImage, PAGE_SIZE};
use crate::unicorn_ffi::{
    arm64_x_reg, UcEngine, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_TPIDRRO_EL0,
    UC_ARM64_REG_TPIDR_EL0, UC_ARM64_REG_X0, UC_ARM64_REG_X30, UC_PROT_ALL, UC_PROT_READ,
    UC_PROT_WRITE,
};

const SPECIALIZER_STACK_TOP: u64 = 0x7F00_0000;
const SPECIALIZER_STACK_LO: u64 = 0x7EC0_0000;
const SPECIALIZER_STACK_HI: u64 = 0x7F01_0000;
const SPECIALIZER_TLS_BASE: u64 = 0x7FF0_0000;
const SPECIALIZER_STACK_CANARY: u64 = 0x5A5A_CAFE_BABE_1337;
const RETURN_SENTINEL_LR: u64 = 0xDEAD_BEEF_0000_0000;

/// Symbolic/concrete hybrid value tracked by the Specializer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SymVal {
    Concrete(u64),
    Symbolic(NodeId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlagKind {
    Sub {
        lhs: SymVal,
        rhs: SymVal,
        is_64: bool,
    },
    Add {
        lhs: SymVal,
        rhs: SymVal,
        res: SymVal,
        is_64: bool,
    },
    Logic {
        res: SymVal,
        is_64: bool,
    },
    DirectNzcv(u8),
}

#[derive(Debug, Clone)]
pub struct DecompileConfig {
    pub name: String,
    pub entry_pc: u64,
    pub base_va: u64,
    pub param_count: u16,
    /// Optional concrete initial register overrides (e.g., bytecode pointer `vpc`, table base).
    pub concrete_init_regs: HashMap<u8, u64>,
    /// Optional typed input/output buffer parameter specs for buffer-driven signature decompilation.
    pub buffer_params: Vec<BufferParamSpec>,
    /// Optional known symbol table (`guest_va -> symbol_name`) for libc/crypto function summaries.
    pub known_symbols: HashMap<u64, String>,
    /// Compact TraceDB concrete edges (`from_pc -> Vec<to_pc>`).
    pub trace_edges: HashMap<u64, Vec<u64>>,
    pub max_steps: usize,
    pub max_nodes: usize,
    /// Number of header visits before promoting symbolic loop variables to SSA Phi nodes (default 2).
    pub widening_threshold: usize,
    pub verify_vectors: usize,
}

impl Default for DecompileConfig {
    fn default() -> Self {
        Self {
            name: "decompiled_fn".to_string(),
            entry_pc: 0,
            base_va: 0,
            param_count: 4,
            concrete_init_regs: HashMap::new(),
            buffer_params: Vec::new(),
            known_symbols: HashMap::new(),
            trace_edges: HashMap::new(),
            max_steps: 250_000,
            max_nodes: DEFAULT_MAX_IR_NODES,
            widening_threshold: 2,
            verify_vectors: 20,
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub vectors_tested: usize,
    pub vectors_passed: usize,
    pub bit_exact: bool,
    pub first_mismatch: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DecompileReport {
    pub ok: bool,
    pub c_code: String,
    pub python_code: String,
    pub steps_specialized: usize,
    pub loops_widened: usize,
    pub pass_stats: PassStats,
    pub verify: Option<VerifyReport>,
    pub ir_ram_bytes: usize,
    pub summaries_applied: usize,
    pub unknown_insns_count: usize,
    pub unknown_insns_sample: Vec<(u64, u32)>,
    pub error: Option<String>,
}

/// Unified byte-addressed concrete shadow memory overlaying `SharedImage` + stack + globals.
/// Handles arbitrary mixed-size accesses (`STR X` -> `LDR W`/`LDRB`, `STRB`x4 -> `LDR W`, VRF slots,
/// VLA stack frames, `_va[]` argument arrays, and nested mini-VM stacks) with exact byte semantics.
#[derive(Debug, Clone, Default)]
struct ShadowMem {
    /// Concrete-address writes: `addr -> (size_bytes, value)` where `size_bytes in {1, 2, 4, 8}`.
    slots: HashMap<u64, (u8, SymVal)>,
    /// Symbolic-address store-forwarding cache `(addr_node, size_bytes) -> value`.
    sym_slots: HashMap<(NodeId, u8), SymVal>,
}

impl ShadowMem {
    fn write_concrete(&mut self, arena: &mut IrArena, addr: u64, size: u8, val: SymVal) -> Result<(), IrBudgetExceeded> {
        let sz = size.clamp(1, 8);
        let new_end = addr.saturating_add(sz as u64);

        // Find any previously written slots in `[addr - 7 .. new_end)` that overlap `[addr .. new_end)`
        let scan_lo = addr.saturating_sub(7);
        let mut overlapping: Vec<(u64, u8, SymVal)> = Vec::new();
        for a in scan_lo..new_end {
            if let Some(&(old_sz, old_v)) = self.slots.get(&a) {
                let old_end = a.saturating_add(old_sz as u64);
                if a < new_end && old_end > addr {
                    overlapping.push((a, old_sz, old_v));
                }
            }
        }
        for (old_a, old_sz, old_v) in overlapping {
            self.slots.remove(&old_a);
            // Preserve any non-overwritten bytes of the old slot as 1-byte entries!
            let old_end = old_a.saturating_add(old_sz as u64);
            if old_a < addr || old_end > new_end {
                for i in 0..old_sz {
                    let ba = old_a.wrapping_add(i as u64);
                    if ba < addr || ba >= new_end {
                        let byte_val = match old_v {
                            SymVal::Concrete(c) => SymVal::Concrete((c >> (i * 8)) & 0xFF),
                            SymVal::Symbolic(id) => {
                                let ex = arena.intern(
                                    8,
                                    IrOp::Extract {
                                        val: id,
                                        lsb: i * 8,
                                        width: 8,
                                    },
                                )?;
                                SymVal::Symbolic(ex)
                            }
                        };
                        self.slots.insert(ba, (1, byte_val));
                    }
                }
            }
        }

        let norm_val = match val {
            SymVal::Concrete(c) => SymVal::Concrete(c & width_mask(sz * 8)),
            SymVal::Symbolic(_) => val,
        };
        self.slots.insert(addr, (sz, norm_val));
        Ok(())
    }

    fn read_concrete(
        &self,
        addr: u64,
        size: u8,
        image: &SharedImage,
        arena: &mut IrArena,
    ) -> Result<Option<(SymVal, bool)>, IrBudgetExceeded> {
        let sz = size.clamp(1, 8);
        // Fast path 1: exact (addr, sz) match in shadow memory
        if let Some(&(s_sz, s_val)) = self.slots.get(&addr) {
            if s_sz == sz {
                return Ok(Some((s_val, false)));
            }
        }

        // Fast path 2: enclosing slot covering `[addr .. addr + sz)`
        let scan_lo = addr.saturating_sub(7);
        let req_end = addr.saturating_add(sz as u64);
        for base in scan_lo..=addr {
            if let Some(&(s_sz, s_val)) = self.slots.get(&base) {
                let s_end = base.saturating_add(s_sz as u64);
                if base <= addr && s_end >= req_end {
                    let byte_off = (addr - base) as u8;
                    let bits = sz * 8;
                    let extracted = match s_val {
                        SymVal::Concrete(c) => {
                            SymVal::Concrete((c >> (byte_off * 8)) & width_mask(bits))
                        }
                        SymVal::Symbolic(id) => {
                            if byte_off == 0 && arena.bits_of(id) == bits {
                                SymVal::Symbolic(id)
                            } else if byte_off == 0 && bits < arena.bits_of(id) {
                                SymVal::Symbolic(arena.unary(bits, UnOp::Trunc(bits), id)?)
                            } else {
                                let ex = arena.intern(
                                    bits,
                                    IrOp::Extract {
                                        val: id,
                                        lsb: byte_off * 8,
                                        width: bits,
                                    },
                                )?;
                                SymVal::Symbolic(ex)
                            }
                        }
                    };
                    return Ok(Some((extracted, false)));
                }
            }
        }

        // Fast path 3: check if ANY shadow slot overlaps `[addr .. req_end)`
        let mut any_overlap = false;
        for a in scan_lo..req_end {
            if let Some(&(s_sz, _)) = self.slots.get(&a) {
                if a.saturating_add(s_sz as u64) > addr {
                    any_overlap = true;
                    break;
                }
            }
        }

        if any_overlap {
            // Reconstruct little-endian value byte-by-byte from shadow slots + image/zero fallback
            let bits = sz * 8;
            let mut acc = SymVal::Concrete(0);
            for i in 0..sz {
                let ba = addr.wrapping_add(i as u64);
                let bval = self.read_single_byte(ba, image, arena)?;
                let shifted = if i == 0 {
                    bval
                } else {
                    match bval {
                        SymVal::Concrete(c) => SymVal::Concrete((c & 0xFF) << (i * 8)),
                        SymVal::Symbolic(id) => {
                            let wid = if arena.bits_of(id) < bits {
                                arena.unary(bits, UnOp::ZExt(bits), id)?
                            } else {
                                id
                            };
                            let sh = arena.konst(bits, (i * 8) as u64)?;
                            SymVal::Symbolic(arena.bin(bits, BinOp::Shl, wid, sh)?)
                        }
                    }
                };
                acc = match (acc, shifted) {
                    (SymVal::Concrete(a), SymVal::Concrete(b)) => SymVal::Concrete(a | b),
                    (a, b) => {
                        let an = sym_to_node_raw(arena, a, bits)?;
                        let bn = sym_to_node_raw(arena, b, bits)?;
                        SymVal::Symbolic(arena.bin(bits, BinOp::Or, an, bn)?)
                    }
                };
            }
            return Ok(Some((acc, false)));
        }

        // Fast path 4: untouched by shadow writes -> fold directly from `SharedImage` (RO/data/rel.ro)
        if let Some(bytes) = image.read_bytes(addr, sz as usize) {
            let mut v = 0u64;
            for (i, &b) in bytes.iter().enumerate() {
                v |= (b as u64) << (i * 8);
            }
            return Ok(Some((SymVal::Concrete(v), true)));
        }

        // Virtual stack default zero initialization
        if (SPECIALIZER_STACK_LO..SPECIALIZER_STACK_HI).contains(&addr) {
            return Ok(Some((SymVal::Concrete(0), false)));
        }

        Ok(None)
    }

    fn read_single_byte(
        &self,
        addr: u64,
        image: &SharedImage,
        arena: &mut IrArena,
    ) -> Result<SymVal, IrBudgetExceeded> {
        let scan_lo = addr.saturating_sub(7);
        for base in scan_lo..=addr {
            if let Some(&(s_sz, s_val)) = self.slots.get(&base) {
                if base.saturating_add(s_sz as u64) > addr {
                    let off = (addr - base) as u8;
                    return Ok(match s_val {
                        SymVal::Concrete(c) => SymVal::Concrete((c >> (off * 8)) & 0xFF),
                        SymVal::Symbolic(id) => {
                            let ex = arena.intern(
                                8,
                                IrOp::Extract {
                                    val: id,
                                    lsb: off * 8,
                                    width: 8,
                                },
                            )?;
                            SymVal::Symbolic(ex)
                        }
                    });
                }
            }
        }
        if let Some(b) = image.read_bytes(addr, 1) {
            return Ok(SymVal::Concrete(b[0] as u64));
        }
        Ok(SymVal::Concrete(0))
    }
}

fn sym_to_node_raw(arena: &mut IrArena, v: SymVal, bits: u8) -> Result<NodeId, IrBudgetExceeded> {
    match v {
        SymVal::Concrete(c) => arena.konst(bits, c & width_mask(bits)),
        SymVal::Symbolic(id) => {
            let b = arena.bits_of(id);
            if b == bits {
                Ok(id)
            } else if bits < b {
                // Fast collapse of Trunc(32, ZExt(64, inner_32))!
                if let IrOp::Un {
                    op: UnOp::ZExt(_),
                    arg: inner,
                } = arena.get(id).op
                {
                    if arena.bits_of(inner) == bits {
                        return Ok(inner);
                    }
                }
                arena.unary(bits, UnOp::Trunc(bits), id)
            } else {
                arena.unary(bits, UnOp::ZExt(bits), id)
            }
        }
    }
}

#[derive(Debug, Clone)]
struct EvalState {
    regs: [SymVal; 31],
    sp: SymVal,
    vregs: [(SymVal, SymVal); 32],
    flags: Option<FlagKind>,
    shadow: ShadowMem,
    mem_ver: u32,
    last_ro_read: u64,
}

impl EvalState {
    fn new(
        arena: &mut IrArena,
        param_count: u16,
        concrete_init: &HashMap<u8, u64>,
        buffer_params: &[BufferParamSpec],
    ) -> Result<Self, IrBudgetExceeded> {
        let mut regs = [SymVal::Concrete(0); 31];
        for i in 0..param_count.min(8) {
            if let Some(&cv) = concrete_init.get(&(i as u8)) {
                regs[i as usize] = SymVal::Concrete(cv);
            } else {
                regs[i as usize] = SymVal::Symbolic(arena.param(64, i)?);
            }
        }
        for (&r, &v) in concrete_init {
            if (r as usize) < 31 {
                regs[r as usize] = SymVal::Concrete(v);
            }
        }
        if !concrete_init.contains_key(&30) {
            regs[30] = SymVal::Concrete(RETURN_SENTINEL_LR);
        }
        let sp_val = concrete_init
            .get(&31)
            .copied()
            .unwrap_or(SPECIALIZER_STACK_TOP);
        let mut shadow = ShadowMem::default();
        // Pre-populate Android/iOS stack protector canary at [TPIDR_EL0 + 0x28] & bionic_tls* at [-0x08]
        shadow.write_concrete(
            arena,
            SPECIALIZER_TLS_BASE + 0x28,
            8,
            SymVal::Concrete(SPECIALIZER_STACK_CANARY),
        )?;
        shadow.write_concrete(
            arena,
            SPECIALIZER_TLS_BASE - 0x08,
            8,
            SymVal::Concrete(SPECIALIZER_TLS_BASE + 0x2000),
        )?;
        // Seed declared input/output buffer parameter regions into ShadowMem
        for bp in buffer_params {
            if (bp.reg as usize) < 31 {
                regs[bp.reg as usize] = SymVal::Concrete(bp.base_va);
            }
            if let Some(lr) = bp.len_reg {
                if (lr as usize) < 31 {
                    regs[lr as usize] = SymVal::Concrete(bp.len as u64);
                }
            }
            if bp.is_output {
                for i in 0..bp.len.min(4096) {
                    shadow.write_concrete(
                        arena,
                        bp.base_va.wrapping_add(i as u64),
                        1,
                        SymVal::Concrete(0),
                    )?;
                }
            } else if let Some(ref fb) = bp.fixed_bytes {
                for (i, &b) in fb.iter().take(4096).enumerate() {
                    shadow.write_concrete(
                        arena,
                        bp.base_va.wrapping_add(i as u64),
                        1,
                        SymVal::Concrete(b as u64),
                    )?;
                }
                shadow.write_concrete(
                    arena,
                    bp.base_va.wrapping_add(fb.len().min(4096) as u64),
                    1,
                    SymVal::Concrete(0),
                )?;
            } else {
                let p_base = arena.param(64, bp.reg as u16)?;
                for i in 0..bp.len.min(4096) {
                    let addr_node = if i == 0 {
                        p_base
                    } else {
                        let off = arena.konst(64, i as u64)?;
                        arena.bin(64, BinOp::Add, p_base, off)?
                    };
                    let bnode = arena.intern(
                        8,
                        IrOp::Load {
                            addr: addr_node,
                            size_bytes: 1,
                            mem_ver: 0,
                        },
                    )?;
                    shadow.write_concrete(
                        arena,
                        bp.base_va.wrapping_add(i as u64),
                        1,
                        SymVal::Symbolic(bnode),
                    )?;
                }
            }
        }
        Ok(Self {
            regs,
            sp: SymVal::Concrete(sp_val),
            vregs: [(SymVal::Concrete(0), SymVal::Concrete(0)); 32],
            flags: None,
            shadow,
            mem_ver: 0,
            last_ro_read: 0,
        })
    }

    #[inline]
    fn get_reg(&self, r: u8, sp_ok: bool) -> SymVal {
        if r == 31 {
            if sp_ok {
                self.sp
            } else {
                SymVal::Concrete(0)
            }
        } else {
            self.regs[r as usize]
        }
    }

    #[inline]
    fn set_reg(&mut self, r: u8, val: SymVal, sp_ok: bool) {
        if r == 31 {
            if sp_ok {
                self.sp = val;
            }
        } else {
            self.regs[r as usize] = val;
        }
    }

    /// Reconvergence key for diamond CFG / VMP `BR_COND` merging:
    /// combines native PC, concrete SP, last RO table/bytecode read VA, and all concrete
    /// callee-saved VM control registers `x19..x29` (ignoring dead caller-saved CFF scratch regs!).
    fn reconv_key(&self, pc: u64) -> (u64, u64, u64, u64) {
        let sp_c = match self.sp {
            SymVal::Concrete(v) => v,
            SymVal::Symbolic(id) => (id as u64) | (1u64 << 63),
        };
        let mut h = std::collections::hash_map::DefaultHasher::new();
        for r in 19..30usize {
            match self.regs[r] {
                SymVal::Concrete(v) => {
                    r.hash(&mut h);
                    v.hash(&mut h);
                }
                SymVal::Symbolic(_) => {
                    (r + 100).hash(&mut h);
                }
            }
        }
        (pc, sp_c, self.last_ro_read, h.finish())
    }
}

/// Context-sensitive partial evaluator + fork-merge + loop widener (`xdec`-inspired).
pub struct Specializer {
    image: Arc<SharedImage>,
    cfg: DecompileConfig,
    arena: IrArena,
    stores: Vec<MemStoreStmt>,
    summary_calls: Vec<SummaryCallStmt>,
    next_summary_id: u32,
    summaries_applied: usize,
    loops: Vec<WidenedLoop>,
    next_loop_id: u32,
    unknown_insns_count: usize,
    unknown_insns_sample: Vec<(u64, u32)>,
}

impl Specializer {
    pub fn new(image: Arc<SharedImage>, cfg: DecompileConfig) -> Self {
        let max_nodes = cfg.max_nodes;
        Self {
            image,
            cfg,
            arena: IrArena::new(max_nodes),
            stores: Vec::new(),
            summary_calls: Vec::new(),
            next_summary_id: 0,
            summaries_applied: 0,
            loops: Vec::new(),
            next_loop_id: 0,
            unknown_insns_count: 0,
            unknown_insns_sample: Vec::new(),
        }
    }

    /// Apply a high-level libc or unmodified crypto function summary when stepping a `BL`/`BLR`.
    fn try_apply_call_summary(
        &mut self,
        target: u64,
        st: &mut EvalState,
    ) -> Result<bool, IrBudgetExceeded> {
        let Some(kind) =
            detect_stripped_callee_summary(&self.image, target, &self.cfg.known_symbols)
        else {
            return Ok(false);
        };
        match kind {
            SummaryKind::Memcpy | SummaryKind::Memmove => {
                if let (SymVal::Concrete(dst), SymVal::Concrete(src), SymVal::Concrete(n)) = (
                    st.get_reg(0, false),
                    st.get_reg(1, false),
                    st.get_reg(2, false),
                ) {
                    if dst >= 0x1000 && src >= 0x1000 && n <= 4096 {
                        let mut tmp = Vec::with_capacity(n as usize);
                        for i in 0..n {
                            tmp.push(st.shadow.read_single_byte(
                                src.wrapping_add(i),
                                &self.image,
                                &mut self.arena,
                            )?);
                        }
                        for (i, bv) in tmp.into_iter().enumerate() {
                            st.shadow.write_concrete(
                                &mut self.arena,
                                dst.wrapping_add(i as u64),
                                1,
                                bv,
                            )?;
                        }
                        st.set_reg(0, SymVal::Concrete(dst), false);
                        self.summaries_applied += 1;
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            SummaryKind::Memset => {
                if let (SymVal::Concrete(dst), ch_v, SymVal::Concrete(n)) = (
                    st.get_reg(0, false),
                    st.get_reg(1, false),
                    st.get_reg(2, false),
                ) {
                    if dst >= 0x1000 && n <= 4096 {
                        let bval = self.mask_sym(ch_v, 8)?;
                        for i in 0..n {
                            st.shadow.write_concrete(
                                &mut self.arena,
                                dst.wrapping_add(i),
                                1,
                                bval,
                            )?;
                        }
                        st.set_reg(0, SymVal::Concrete(dst), false);
                        self.summaries_applied += 1;
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            SummaryKind::Strlen => {
                if let SymVal::Concrete(s) = st.get_reg(0, false) {
                    if s >= 0x1000 {
                        for i in 0..1024u64 {
                            let bv = st.shadow.read_single_byte(
                                s.wrapping_add(i),
                                &self.image,
                                &mut self.arena,
                            )?;
                            match bv {
                                SymVal::Concrete(0) => {
                                    st.set_reg(0, SymVal::Concrete(i), false);
                                    self.summaries_applied += 1;
                                    return Ok(true);
                                }
                                SymVal::Concrete(_) => {}
                                SymVal::Symbolic(_) => return Ok(false),
                            }
                        }
                    }
                }
                Ok(false)
            }
            SummaryKind::Strcmp => {
                if let (SymVal::Concrete(a), SymVal::Concrete(b)) =
                    (st.get_reg(0, false), st.get_reg(1, false))
                {
                    if a >= 0x1000 && b >= 0x1000 {
                        for i in 0..1024u64 {
                            let ba = st.shadow.read_single_byte(
                                a.wrapping_add(i),
                                &self.image,
                                &mut self.arena,
                            )?;
                            let bb = st.shadow.read_single_byte(
                                b.wrapping_add(i),
                                &self.image,
                                &mut self.arena,
                            )?;
                            match (ba, bb) {
                                (SymVal::Concrete(ca), SymVal::Concrete(cb)) => {
                                    if ca != cb || ca == 0 {
                                        let diff = (ca as i64 - cb as i64) as u64;
                                        st.set_reg(0, SymVal::Concrete(diff), false);
                                        self.summaries_applied += 1;
                                        return Ok(true);
                                    }
                                }
                                _ => return Ok(false),
                            }
                        }
                    }
                }
                Ok(false)
            }
            SummaryKind::Sha256OneShot
            | SummaryKind::Md5OneShot
            | SummaryKind::Sm3OneShot
            | SummaryKind::Base64Encode => {
                if let (SymVal::Concrete(in_ptr), SymVal::Concrete(len), SymVal::Concrete(out_ptr)) = (
                    st.get_reg(0, false),
                    st.get_reg(1, false),
                    st.get_reg(2, false),
                ) {
                    if in_ptr >= 0x1000 && out_ptr >= 0x1000 && len <= 4096 {
                        let mut input_bytes = Vec::with_capacity(len as usize);
                        for i in 0..len {
                            let bv = st.shadow.read_single_byte(
                                in_ptr.wrapping_add(i),
                                &self.image,
                                &mut self.arena,
                            )?;
                            input_bytes.push(self.to_node(bv, 8)?);
                        }
                        let call_id = self.next_summary_id;
                        self.next_summary_id += 1;
                        let out_len = if kind == SummaryKind::Base64Encode {
                            ((len as usize + 2) / 3) * 4
                        } else {
                            kind.output_len()
                        };
                        self.summary_calls.push(SummaryCallStmt {
                            call_id,
                            kind_name: kind.c_name().to_string(),
                            input_bytes,
                            out_len,
                        });
                        for j in 0..out_len {
                            let out_node = self.arena.intern(
                                8,
                                IrOp::SummaryOut {
                                    call_id,
                                    byte_idx: j as u16,
                                },
                            )?;
                            st.shadow.write_concrete(
                                &mut self.arena,
                                out_ptr.wrapping_add(j as u64),
                                1,
                                SymVal::Symbolic(out_node),
                            )?;
                        }
                        let ret_val = if kind == SummaryKind::Base64Encode {
                            out_len as u64
                        } else {
                            out_ptr
                        };
                        st.set_reg(0, SymVal::Concrete(ret_val), false);
                        self.summaries_applied += 1;
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            SummaryKind::HmacSha256OneShot => {
                // Signature: hmac_sha256(key, key_len, msg, msg_len, out32)
                if let (
                    SymVal::Concrete(k_ptr),
                    SymVal::Concrete(k_len),
                    SymVal::Concrete(m_ptr),
                    SymVal::Concrete(m_len),
                    SymVal::Concrete(out_ptr),
                ) = (
                    st.get_reg(0, false),
                    st.get_reg(1, false),
                    st.get_reg(2, false),
                    st.get_reg(3, false),
                    st.get_reg(4, false),
                ) {
                    if k_ptr >= 0x1000
                        && m_ptr >= 0x1000
                        && out_ptr >= 0x1000
                        && k_len <= 1024
                        && m_len <= 4096
                    {
                        let mut input_bytes = Vec::with_capacity(2 + (k_len + m_len) as usize);
                        let kl_le = (k_len as u16).to_le_bytes();
                        input_bytes.push(self.to_node(SymVal::Concrete(kl_le[0] as u64), 8)?);
                        input_bytes.push(self.to_node(SymVal::Concrete(kl_le[1] as u64), 8)?);
                        for i in 0..k_len {
                            let bv = st.shadow.read_single_byte(
                                k_ptr.wrapping_add(i),
                                &self.image,
                                &mut self.arena,
                            )?;
                            input_bytes.push(self.to_node(bv, 8)?);
                        }
                        for i in 0..m_len {
                            let bv = st.shadow.read_single_byte(
                                m_ptr.wrapping_add(i),
                                &self.image,
                                &mut self.arena,
                            )?;
                            input_bytes.push(self.to_node(bv, 8)?);
                        }
                        let call_id = self.next_summary_id;
                        self.next_summary_id += 1;
                        self.summary_calls.push(SummaryCallStmt {
                            call_id,
                            kind_name: kind.c_name().to_string(),
                            input_bytes,
                            out_len: 32,
                        });
                        for j in 0..32usize {
                            let out_node = self.arena.intern(
                                8,
                                IrOp::SummaryOut {
                                    call_id,
                                    byte_idx: j as u16,
                                },
                            )?;
                            st.shadow.write_concrete(
                                &mut self.arena,
                                out_ptr.wrapping_add(j as u64),
                                1,
                                SymVal::Symbolic(out_node),
                            )?;
                        }
                        st.set_reg(0, SymVal::Concrete(out_ptr), false);
                        self.summaries_applied += 1;
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            SummaryKind::Crc32OneShot => {
                // Signature: uint32_t dh_crc32(const uint8_t *in, size_t len)
                if let (SymVal::Concrete(in_ptr), SymVal::Concrete(len)) =
                    (st.get_reg(0, false), st.get_reg(1, false))
                {
                    if in_ptr >= 0x1000 && len <= 4096 {
                        let mut input_bytes = Vec::with_capacity(len as usize);
                        for i in 0..len {
                            let bv = st.shadow.read_single_byte(
                                in_ptr.wrapping_add(i),
                                &self.image,
                                &mut self.arena,
                            )?;
                            input_bytes.push(self.to_node(bv, 8)?);
                        }
                        let call_id = self.next_summary_id;
                        self.next_summary_id += 1;
                        self.summary_calls.push(SummaryCallStmt {
                            call_id,
                            kind_name: kind.c_name().to_string(),
                            input_bytes,
                            out_len: 4,
                        });
                        let mut acc = SymVal::Concrete(0);
                        for j in 0..4u16 {
                            let bn = self.arena.intern(8, IrOp::SummaryOut { call_id, byte_idx: j })?;
                            let bz = self.eval_un(UnOp::ZExt(32), 32, SymVal::Symbolic(bn), 8)?;
                            let sh = if j == 0 {
                                bz
                            } else {
                                self.eval_bin(BinOp::Shl, 32, bz, SymVal::Concrete((j as u64) * 8))?
                            };
                            acc = self.eval_bin(BinOp::Or, 32, acc, sh)?;
                        }
                        let res64 = self.eval_un(UnOp::ZExt(64), 64, acc, 32)?;
                        st.set_reg(0, res64, false);
                        self.summaries_applied += 1;
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            SummaryKind::Aes128Block => {
                // Signature: dh_aes128_encrypt_block(key16, in16, out16)
                if let (SymVal::Concrete(k_ptr), SymVal::Concrete(in_ptr), SymVal::Concrete(out_ptr)) = (
                    st.get_reg(0, false),
                    st.get_reg(1, false),
                    st.get_reg(2, false),
                ) {
                    if k_ptr >= 0x1000 && in_ptr >= 0x1000 && out_ptr >= 0x1000 {
                        let mut input_bytes = Vec::with_capacity(32);
                        for i in 0..16u64 {
                            let bv = st.shadow.read_single_byte(
                                k_ptr.wrapping_add(i),
                                &self.image,
                                &mut self.arena,
                            )?;
                            input_bytes.push(self.to_node(bv, 8)?);
                        }
                        for i in 0..16u64 {
                            let bv = st.shadow.read_single_byte(
                                in_ptr.wrapping_add(i),
                                &self.image,
                                &mut self.arena,
                            )?;
                            input_bytes.push(self.to_node(bv, 8)?);
                        }
                        let call_id = self.next_summary_id;
                        self.next_summary_id += 1;
                        self.summary_calls.push(SummaryCallStmt {
                            call_id,
                            kind_name: kind.c_name().to_string(),
                            input_bytes,
                            out_len: 16,
                        });
                        for j in 0..16usize {
                            let out_node = self.arena.intern(
                                8,
                                IrOp::SummaryOut {
                                    call_id,
                                    byte_idx: j as u16,
                                },
                            )?;
                            st.shadow.write_concrete(
                                &mut self.arena,
                                out_ptr.wrapping_add(j as u64),
                                1,
                                SymVal::Symbolic(out_node),
                            )?;
                        }
                        st.set_reg(0, SymVal::Concrete(out_ptr), false);
                        self.summaries_applied += 1;
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    fn read_u32_img(&self, va: u64) -> Option<u32> {
        let bytes = self.image.read_bytes(va, 4)?;
        Some(u32::from_le_bytes(bytes[0..4].try_into().unwrap()))
    }

    fn read_ro_scalar(&self, va: u64, size_bytes: u8) -> Option<u64> {
        let bytes = self.image.read_bytes(va, size_bytes as usize)?;
        let mut v = 0u64;
        for (i, &b) in bytes.iter().enumerate() {
            v |= (b as u64) << (i * 8);
        }
        Some(v)
    }

    fn to_node(&mut self, v: SymVal, bits: u8) -> Result<NodeId, IrBudgetExceeded> {
        sym_to_node_raw(&mut self.arena, v, bits)
    }

    fn extract_byte(&mut self, v: SymVal, byte_idx: u8) -> Result<SymVal, IrBudgetExceeded> {
        let shift = (byte_idx as u64) * 8;
        match v {
            SymVal::Concrete(c) => Ok(SymVal::Concrete((c >> shift) & 0xFF)),
            SymVal::Symbolic(id) => {
                let ex = self.arena.intern(
                    8,
                    IrOp::Extract {
                        val: id,
                        lsb: shift as u8,
                        width: 8,
                    },
                )?;
                Ok(SymVal::Symbolic(ex))
            }
        }
    }

    fn pack_bytes_u64(&mut self, bytes: &[SymVal]) -> Result<SymVal, IrBudgetExceeded> {
        let mut acc = SymVal::Concrete(0);
        for (i, &bv) in bytes.iter().take(8).enumerate() {
            let z = self.eval_un(UnOp::ZExt(64), 64, bv, 8)?;
            let sh = if i == 0 {
                z
            } else {
                self.eval_bin(BinOp::Shl, 64, z, SymVal::Concrete((i as u64) * 8))?
            };
            acc = self.eval_bin(BinOp::Or, 64, acc, sh)?;
        }
        Ok(acc)
    }

    fn eval_select(
        &mut self,
        bits: u8,
        cond: SymVal,
        then_v: SymVal,
        else_v: SymVal,
    ) -> Result<SymVal, IrBudgetExceeded> {
        let m = width_mask(bits);
        match cond {
            SymVal::Concrete(c) => {
                let chosen = if c != 0 { then_v } else { else_v };
                match chosen {
                    SymVal::Concrete(v) => Ok(SymVal::Concrete(v & m)),
                    SymVal::Symbolic(_) => self.mask_sym(chosen, bits),
                }
            }
            SymVal::Symbolic(cid) => {
                if then_v == else_v {
                    return self.mask_sym(then_v, bits);
                }
                let tn = self.to_node(then_v, bits)?;
                let en = self.to_node(else_v, bits)?;
                let sel = self.arena.intern(
                    bits,
                    IrOp::Select {
                        cond: cid,
                        then_val: tn,
                        else_val: en,
                    },
                )?;
                Ok(SymVal::Symbolic(sel))
            }
        }
    }

    /// Evaluate binary operation with O(1) eager algebraic & Tier-3 VRF cancellation!
    fn eval_bin(
        &mut self,
        op: BinOp,
        bits: u8,
        mut a: SymVal,
        mut b: SymVal,
    ) -> Result<SymVal, IrBudgetExceeded> {
        let m = width_mask(bits);
        if let (SymVal::Concrete(lv), SymVal::Concrete(rv)) = (a, b) {
            return Ok(SymVal::Concrete(eval_binop(op, bits, lv, rv)));
        }

        // Canonicalize commutative ops: put Concrete on RHS
        if op.is_commutative() && matches!(a, SymVal::Concrete(_)) && matches!(b, SymVal::Symbolic(_))
        {
            std::mem::swap(&mut a, &mut b);
        }

        // Fast O(1) identities + instant Tier-3 VRF `(((x*k + c) ^ m) ^ m - c) * inv_k -> x` collapse!
        match (op, a, b) {
            (BinOp::Add | BinOp::Sub | BinOp::Xor | BinOp::Or | BinOp::Shl | BinOp::LShr | BinOp::AShr | BinOp::Ror, x, SymVal::Concrete(0)) => {
                return self.mask_sym(x, bits);
            }
            (BinOp::Mul | BinOp::UDiv | BinOp::SDiv, x, SymVal::Concrete(1)) => {
                return self.mask_sym(x, bits);
            }
            (BinOp::And, x, SymVal::Concrete(c)) if (c & m) == m => {
                return self.mask_sym(x, bits);
            }
            (BinOp::Mul | BinOp::And, _, SymVal::Concrete(0)) => {
                return Ok(SymVal::Concrete(0));
            }
            (BinOp::Or, _, SymVal::Concrete(c)) if (c & m) == m => {
                return Ok(SymVal::Concrete(m));
            }
            (BinOp::Sub | BinOp::Xor, x, y) if x == y => {
                return Ok(SymVal::Concrete(0));
            }
            (BinOp::And | BinOp::Or, x, y) if x == y => {
                return self.mask_sym(x, bits);
            }
            // Instant reassociation of constants for XOR, ADD, SUB, MUL, AND!
            (BinOp::Xor, SymVal::Symbolic(lid), SymVal::Concrete(c2))
                if self.arena.bits_of(lid) == bits =>
            {
                if let IrOp::Bin { op: BinOp::Xor, lhs: x, rhs: c1_id } = self.arena.get(lid).op {
                    if let Some(c1) = self.arena.const_val(c1_id) {
                        let nc = (c1 ^ c2) & m;
                        return self.eval_bin(BinOp::Xor, bits, SymVal::Symbolic(x), SymVal::Concrete(nc));
                    }
                }
            }
            (BinOp::Add, SymVal::Symbolic(lid), SymVal::Concrete(c2))
                if self.arena.bits_of(lid) == bits =>
            {
                match self.arena.get(lid).op {
                    IrOp::Bin { op: BinOp::Add, lhs: x, rhs: c1_id } => {
                        if let Some(c1) = self.arena.const_val(c1_id) {
                            let nc = c1.wrapping_add(c2) & m;
                            return self.eval_bin(BinOp::Add, bits, SymVal::Symbolic(x), SymVal::Concrete(nc));
                        }
                    }
                    IrOp::Bin { op: BinOp::Sub, lhs: x, rhs: c1_id } => {
                        if let Some(c1) = self.arena.const_val(c1_id) {
                            let nc = c2.wrapping_sub(c1) & m;
                            return self.eval_bin(BinOp::Add, bits, SymVal::Symbolic(x), SymVal::Concrete(nc));
                        }
                    }
                    _ => {}
                }
            }
            (BinOp::Sub, SymVal::Symbolic(lid), SymVal::Concrete(c2))
                if self.arena.bits_of(lid) == bits =>
            {
                match self.arena.get(lid).op {
                    IrOp::Bin { op: BinOp::Add, lhs: x, rhs: c1_id } => {
                        if let Some(c1) = self.arena.const_val(c1_id) {
                            let nc = c1.wrapping_sub(c2) & m;
                            return self.eval_bin(BinOp::Add, bits, SymVal::Symbolic(x), SymVal::Concrete(nc));
                        }
                    }
                    IrOp::Bin { op: BinOp::Sub, lhs: x, rhs: c1_id } => {
                        if let Some(c1) = self.arena.const_val(c1_id) {
                            let nc = c1.wrapping_add(c2) & m;
                            return self.eval_bin(BinOp::Sub, bits, SymVal::Symbolic(x), SymVal::Concrete(nc));
                        }
                    }
                    _ => {}
                }
            }
            (BinOp::Mul, SymVal::Symbolic(lid), SymVal::Concrete(c2))
                if self.arena.bits_of(lid) == bits =>
            {
                if let IrOp::Bin { op: BinOp::Mul, lhs: x, rhs: c1_id } = self.arena.get(lid).op {
                    if let Some(c1) = self.arena.const_val(c1_id) {
                        let nc = c1.wrapping_mul(c2) & m;
                        return self.eval_bin(BinOp::Mul, bits, SymVal::Symbolic(x), SymVal::Concrete(nc));
                    }
                }
            }
            (BinOp::And, SymVal::Symbolic(lid), SymVal::Concrete(c2))
                if self.arena.bits_of(lid) == bits =>
            {
                if let IrOp::Bin { op: BinOp::And, lhs: x, rhs: c1_id } = self.arena.get(lid).op {
                    if let Some(c1) = self.arena.const_val(c1_id) {
                        let nc = (c1 & c2) & m;
                        return self.eval_bin(BinOp::And, bits, SymVal::Symbolic(x), SymVal::Concrete(nc));
                    }
                }
            }
            _ => {}
        }

        let ln = self.to_node(a, bits)?;
        let rn = self.to_node(b, bits)?;
        // Check again if `to_node` canonicalized both sides equal (e.g. after Trunc(ZExt))
        if ln == rn {
            match op {
                BinOp::Sub | BinOp::Xor | BinOp::Ne => return Ok(SymVal::Concrete(0)),
                BinOp::Eq => return Ok(SymVal::Concrete(1)),
                BinOp::And | BinOp::Or => return Ok(SymVal::Symbolic(ln)),
                _ => {}
            }
        }
        Ok(SymVal::Symbolic(self.arena.bin(bits, op, ln, rn)?))
    }

    fn mask_sym(&mut self, v: SymVal, bits: u8) -> Result<SymVal, IrBudgetExceeded> {
        match v {
            SymVal::Concrete(c) => Ok(SymVal::Concrete(c & width_mask(bits))),
            SymVal::Symbolic(id) => {
                if self.arena.bits_of(id) == bits {
                    Ok(v)
                } else {
                    Ok(SymVal::Symbolic(self.to_node(v, bits)?))
                }
            }
        }
    }

    fn eval_un(
        &mut self,
        op: UnOp,
        bits: u8,
        a: SymVal,
        in_bits: u8,
    ) -> Result<SymVal, IrBudgetExceeded> {
        match a {
            SymVal::Concrete(cv) => Ok(SymVal::Concrete(eval_unop(op, bits, cv, in_bits))),
            SymVal::Symbolic(_) => {
                let an = self.to_node(a, in_bits)?;
                Ok(SymVal::Symbolic(self.arena.unary(bits, op, an)?))
            }
        }
    }

    fn apply_shift(
        &mut self,
        v: SymVal,
        shift: ShiftType,
        amount: u8,
        is_64: bool,
    ) -> Result<SymVal, IrBudgetExceeded> {
        let bits = if is_64 { 64 } else { 32 };
        if amount == 0 {
            return self.mask_sym(v, bits);
        }
        let op = match shift {
            ShiftType::Lsl => BinOp::Shl,
            ShiftType::Lsr => BinOp::LShr,
            ShiftType::Asr => BinOp::AShr,
            ShiftType::Ror => BinOp::Ror,
        };
        self.eval_bin(op, bits, v, SymVal::Concrete(amount as u64))
    }

    fn apply_extend(
        &mut self,
        v: SymVal,
        ext: ExtendType,
        shift: u8,
        is_64: bool,
    ) -> Result<SymVal, IrBudgetExceeded> {
        let bits = if is_64 { 64 } else { 32 };
        let extended = match ext {
            ExtendType::Uxtb => self.eval_bin(BinOp::And, bits, v, SymVal::Concrete(0xFF))?,
            ExtendType::Uxth => self.eval_bin(BinOp::And, bits, v, SymVal::Concrete(0xFFFF))?,
            ExtendType::Uxtw => self.eval_bin(BinOp::And, bits, v, SymVal::Concrete(0xFFFF_FFFF))?,
            ExtendType::Uxtx => self.mask_sym(v, bits)?,
            ExtendType::Sxtb => self.eval_un(UnOp::SExt(bits), bits, v, 8)?,
            ExtendType::Sxth => self.eval_un(UnOp::SExt(bits), bits, v, 16)?,
            ExtendType::Sxtw => self.eval_un(UnOp::SExt(bits), bits, v, 32)?,
            ExtendType::Sxtx => self.mask_sym(v, bits)?,
        };
        if shift > 0 {
            self.eval_bin(BinOp::Shl, bits, extended, SymVal::Concrete(shift as u64))
        } else {
            Ok(extended)
        }
    }

    fn eval_cond(
        &mut self,
        cond: Arm64Cond,
        flags: Option<FlagKind>,
    ) -> Result<SymVal, IrBudgetExceeded> {
        let Some(fl) = flags else {
            return Ok(SymVal::Concrete(1));
        };
        if matches!(cond, Arm64Cond::Al | Arm64Cond::Nv) {
            return Ok(SymVal::Concrete(1));
        }
        match fl {
            FlagKind::DirectNzcv(nzcv) => {
                let n = (nzcv >> 3) & 1 != 0;
                let z = (nzcv >> 2) & 1 != 0;
                let c = (nzcv >> 1) & 1 != 0;
                let v = (nzcv & 1) != 0;
                let sat = match cond {
                    Arm64Cond::Eq => z,
                    Arm64Cond::Ne => !z,
                    Arm64Cond::Cs => c,
                    Arm64Cond::Cc => !c,
                    Arm64Cond::Mi => n,
                    Arm64Cond::Pl => !n,
                    Arm64Cond::Vs => v,
                    Arm64Cond::Vc => !v,
                    Arm64Cond::Hi => c && !z,
                    Arm64Cond::Ls => !c || z,
                    Arm64Cond::Ge => n == v,
                    Arm64Cond::Lt => n != v,
                    Arm64Cond::Gt => !z && (n == v),
                    Arm64Cond::Le => z || (n != v),
                    Arm64Cond::Al | Arm64Cond::Nv => true,
                };
                Ok(SymVal::Concrete(u64::from(sat)))
            }
            FlagKind::Sub { lhs, rhs, is_64 } => {
                let bits = if is_64 { 64 } else { 32 };
                match cond {
                    Arm64Cond::Eq => self.eval_bin(BinOp::Eq, bits, lhs, rhs),
                    Arm64Cond::Ne => self.eval_bin(BinOp::Ne, bits, lhs, rhs),
                    Arm64Cond::Cs => {
                        let lt = self.eval_bin(BinOp::ULt, bits, lhs, rhs)?;
                        self.eval_bin(BinOp::Xor, 1, lt, SymVal::Concrete(1))
                    }
                    Arm64Cond::Cc => self.eval_bin(BinOp::ULt, bits, lhs, rhs),
                    Arm64Cond::Hi => {
                        let le = self.eval_bin(BinOp::ULe, bits, lhs, rhs)?;
                        self.eval_bin(BinOp::Xor, 1, le, SymVal::Concrete(1))
                    }
                    Arm64Cond::Ls => self.eval_bin(BinOp::ULe, bits, lhs, rhs),
                    Arm64Cond::Ge => {
                        let lt = self.eval_bin(BinOp::SLt, bits, lhs, rhs)?;
                        self.eval_bin(BinOp::Xor, 1, lt, SymVal::Concrete(1))
                    }
                    Arm64Cond::Lt => self.eval_bin(BinOp::SLt, bits, lhs, rhs),
                    Arm64Cond::Gt => {
                        let le = self.eval_bin(BinOp::SLe, bits, lhs, rhs)?;
                        self.eval_bin(BinOp::Xor, 1, le, SymVal::Concrete(1))
                    }
                    Arm64Cond::Le => self.eval_bin(BinOp::SLe, bits, lhs, rhs),
                    Arm64Cond::Mi => {
                        let diff = self.eval_bin(BinOp::Sub, bits, lhs, rhs)?;
                        self.eval_bin(BinOp::SLt, bits, diff, SymVal::Concrete(0))
                    }
                    Arm64Cond::Pl => {
                        let diff = self.eval_bin(BinOp::Sub, bits, lhs, rhs)?;
                        let lt = self.eval_bin(BinOp::SLt, bits, diff, SymVal::Concrete(0))?;
                        self.eval_bin(BinOp::Xor, 1, lt, SymVal::Concrete(1))
                    }
                    Arm64Cond::Vs | Arm64Cond::Vc => {
                        // Overflow for Sub(a, b): ((a ^ b) & (a ^ diff)) <s 0
                        let diff = self.eval_bin(BinOp::Sub, bits, lhs, rhs)?;
                        let x1 = self.eval_bin(BinOp::Xor, bits, lhs, rhs)?;
                        let x2 = self.eval_bin(BinOp::Xor, bits, lhs, diff)?;
                        let ov = self.eval_bin(BinOp::And, bits, x1, x2)?;
                        let vs = self.eval_bin(BinOp::SLt, bits, ov, SymVal::Concrete(0))?;
                        if cond == Arm64Cond::Vs {
                            Ok(vs)
                        } else {
                            self.eval_bin(BinOp::Xor, 1, vs, SymVal::Concrete(1))
                        }
                    }
                    Arm64Cond::Al | Arm64Cond::Nv => Ok(SymVal::Concrete(1)),
                }
            }
            FlagKind::Add {
                lhs,
                rhs,
                res,
                is_64,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                // Exact ARM64 ADDS/CMN flags (concrete fast path + symbolic path)
                if let (SymVal::Concrete(a), SymVal::Concrete(b)) = (lhs, rhs) {
                    let m = width_mask(bits);
                    let aa = a & m;
                    let bb = b & m;
                    let r = aa.wrapping_add(bb) & m;
                    let sign_bit = 1u64 << (bits - 1);
                    let n = (r & sign_bit) != 0;
                    let z = r == 0;
                    let c = (aa as u128 + bb as u128) > (m as u128);
                    let v = (((aa ^ r) & (bb ^ r)) & sign_bit) != 0;
                    let nzcv = ((n as u8) << 3) | ((z as u8) << 2) | ((c as u8) << 1) | (v as u8);
                    return self.eval_cond(cond, Some(FlagKind::DirectNzcv(nzcv)));
                }
                match cond {
                    Arm64Cond::Eq => self.eval_bin(BinOp::Eq, bits, res, SymVal::Concrete(0)),
                    Arm64Cond::Ne => self.eval_bin(BinOp::Ne, bits, res, SymVal::Concrete(0)),
                    Arm64Cond::Cs => self.eval_bin(BinOp::ULt, bits, res, lhs),
                    Arm64Cond::Cc => {
                        let c = self.eval_bin(BinOp::ULt, bits, res, lhs)?;
                        self.eval_bin(BinOp::Xor, 1, c, SymVal::Concrete(1))
                    }
                    Arm64Cond::Mi => self.eval_bin(BinOp::SLt, bits, res, SymVal::Concrete(0)),
                    Arm64Cond::Pl => {
                        let lt = self.eval_bin(BinOp::SLt, bits, res, SymVal::Concrete(0))?;
                        self.eval_bin(BinOp::Xor, 1, lt, SymVal::Concrete(1))
                    }
                    Arm64Cond::Hi => {
                        let c = self.eval_bin(BinOp::ULt, bits, res, lhs)?;
                        let nz = self.eval_bin(BinOp::Ne, bits, res, SymVal::Concrete(0))?;
                        self.eval_bin(BinOp::And, 1, c, nz)
                    }
                    Arm64Cond::Ls => {
                        let c = self.eval_bin(BinOp::ULt, bits, res, lhs)?;
                        let nz = self.eval_bin(BinOp::Ne, bits, res, SymVal::Concrete(0))?;
                        let hi = self.eval_bin(BinOp::And, 1, c, nz)?;
                        self.eval_bin(BinOp::Xor, 1, hi, SymVal::Concrete(1))
                    }
                    _ => {
                        // Overflow V = ((lhs ^ res) & (rhs ^ res)) <s 0
                        let x1 = self.eval_bin(BinOp::Xor, bits, lhs, res)?;
                        let x2 = self.eval_bin(BinOp::Xor, bits, rhs, res)?;
                        let ov = self.eval_bin(BinOp::And, bits, x1, x2)?;
                        let v = self.eval_bin(BinOp::SLt, bits, ov, SymVal::Concrete(0))?;
                        let n = self.eval_bin(BinOp::SLt, bits, res, SymVal::Concrete(0))?;
                        let z = self.eval_bin(BinOp::Eq, bits, res, SymVal::Concrete(0))?;
                        match cond {
                            Arm64Cond::Vs => Ok(v),
                            Arm64Cond::Vc => self.eval_bin(BinOp::Xor, 1, v, SymVal::Concrete(1)),
                            Arm64Cond::Lt => self.eval_bin(BinOp::Xor, 1, n, v),
                            Arm64Cond::Ge => {
                                let lt = self.eval_bin(BinOp::Xor, 1, n, v)?;
                                self.eval_bin(BinOp::Xor, 1, lt, SymVal::Concrete(1))
                            }
                            Arm64Cond::Le => {
                                let lt = self.eval_bin(BinOp::Xor, 1, n, v)?;
                                self.eval_bin(BinOp::Or, 1, z, lt)
                            }
                            Arm64Cond::Gt => {
                                let lt = self.eval_bin(BinOp::Xor, 1, n, v)?;
                                let le = self.eval_bin(BinOp::Or, 1, z, lt)?;
                                self.eval_bin(BinOp::Xor, 1, le, SymVal::Concrete(1))
                            }
                            _ => Ok(SymVal::Concrete(1)),
                        }
                    }
                }
            }
            FlagKind::Logic { res, is_64 } => {
                let bits = if is_64 { 64 } else { 32 };
                match cond {
                    Arm64Cond::Eq | Arm64Cond::Ls => {
                        self.eval_bin(BinOp::Eq, bits, res, SymVal::Concrete(0))
                    }
                    Arm64Cond::Ne => self.eval_bin(BinOp::Ne, bits, res, SymVal::Concrete(0)),
                    Arm64Cond::Mi | Arm64Cond::Lt => {
                        self.eval_bin(BinOp::SLt, bits, res, SymVal::Concrete(0))
                    }
                    Arm64Cond::Pl | Arm64Cond::Ge => {
                        let lt = self.eval_bin(BinOp::SLt, bits, res, SymVal::Concrete(0))?;
                        self.eval_bin(BinOp::Xor, 1, lt, SymVal::Concrete(1))
                    }
                    Arm64Cond::Gt => {
                        let le = self.eval_bin(BinOp::SLe, bits, res, SymVal::Concrete(0))?;
                        self.eval_bin(BinOp::Xor, 1, le, SymVal::Concrete(1))
                    }
                    Arm64Cond::Le => self.eval_bin(BinOp::SLe, bits, res, SymVal::Concrete(0)),
                    Arm64Cond::Cs | Arm64Cond::Hi | Arm64Cond::Vs => Ok(SymVal::Concrete(0)),
                    Arm64Cond::Cc | Arm64Cond::Vc => Ok(SymVal::Concrete(1)),
                    Arm64Cond::Al | Arm64Cond::Nv => Ok(SymVal::Concrete(1)),
                }
            }
        }
    }

    /// Inspect a symbolic address/branch-target `root_id` to see if it depends on a `Select(cond, ...)`
    /// whose two outcomes (`cond = 1` vs `cond = 0`) resolve to two concrete addresses `(a1, a0)`:
    /// - If both are in `ShadowMem`/virtual stack: caller can directly fold `Select(cond, read(a1), read(a0))`!
    /// - If both are in `SharedImage` (`.rodata`/`.text` bytecode/jump tables): caller triggers fork-and-merge!
    fn find_split_cond_for_addr(&self, root_id: NodeId) -> Option<(NodeId, u64, u64, bool)> {
        let mut cands: Vec<NodeId> = Vec::new();
        let mut vis: HashSet<NodeId> = HashSet::new();
        fn collect(
            arena: &IrArena,
            id: NodeId,
            depth: usize,
            vis: &mut HashSet<NodeId>,
            out: &mut Vec<NodeId>,
        ) {
            if depth == 0 || !vis.insert(id) || out.len() >= 8 {
                return;
            }
            match &arena.get(id).op {
                IrOp::Select {
                    cond,
                    then_val,
                    else_val,
                } => {
                    if !out.contains(cond) {
                        out.push(*cond);
                    }
                    collect(arena, *then_val, depth - 1, vis, out);
                    collect(arena, *else_val, depth - 1, vis, out);
                }
                IrOp::Bin { lhs, rhs, .. } => {
                    collect(arena, *lhs, depth - 1, vis, out);
                    collect(arena, *rhs, depth - 1, vis, out);
                }
                IrOp::Un { arg, .. } | IrOp::Extract { val: arg, .. } => {
                    collect(arena, *arg, depth - 1, vis, out);
                }
                _ => {}
            }
        }
        collect(&self.arena, root_id, 40, &mut vis, &mut cands);

        for cond in cands {
            let mut m1 = HashMap::new();
            let mut m0 = HashMap::new();
            let v1 = eval_const_with_subst(&self.arena, root_id, cond, 1, &mut m1);
            let v0 = eval_const_with_subst(&self.arena, root_id, cond, 0, &mut m0);
            if let (Some(a1), Some(a0)) = (v1, v0) {
                if a1 != a0 {
                    let both_img = self.image.read_bytes(a1, 1).is_some()
                        && self.image.read_bytes(a0, 1).is_some();
                    if both_img {
                        return Some((cond, a1, a0, true));
                    }
                    let both_stack = (SPECIALIZER_STACK_LO..SPECIALIZER_STACK_HI).contains(&a1)
                        && (SPECIALIZER_STACK_LO..SPECIALIZER_STACK_HI).contains(&a0);
                    if both_stack {
                        return Some((cond, a1, a0, false));
                    }
                }
            }
        }
        None
    }

    fn substitute_symval(
        &mut self,
        v: SymVal,
        target: NodeId,
        val: u64,
        memo: &mut HashMap<NodeId, SymVal>,
    ) -> Result<SymVal, IrBudgetExceeded> {
        match v {
            SymVal::Concrete(_) => Ok(v),
            SymVal::Symbolic(id) => self.substitute_node(id, target, val, memo),
        }
    }

    fn substitute_node(
        &mut self,
        id: NodeId,
        target: NodeId,
        val: u64,
        memo: &mut HashMap<NodeId, SymVal>,
    ) -> Result<SymVal, IrBudgetExceeded> {
        if id == target {
            let m = width_mask(self.arena.bits_of(id));
            return Ok(SymVal::Concrete(val & m));
        }
        if let Some(&res) = memo.get(&id) {
            return Ok(res);
        }
        let node = self.arena.get(id).clone();
        let bits = node.bits;
        let out = match node.op {
            IrOp::Const(c) => SymVal::Concrete(c),
            IrOp::Param(_) | IrOp::Phi { .. } => SymVal::Symbolic(id),
            IrOp::Un { op, arg } => {
                let na = self.substitute_node(arg, target, val, memo)?;
                let abits = self.arena.bits_of(arg);
                self.eval_un(op, bits, na, abits)?
            }
            IrOp::Bin { op, lhs, rhs } => {
                let nl = self.substitute_node(lhs, target, val, memo)?;
                let nr = self.substitute_node(rhs, target, val, memo)?;
                self.eval_bin(op, bits, nl, nr)?
            }
            IrOp::Select {
                cond,
                then_val,
                else_val,
            } => {
                let nc = self.substitute_node(cond, target, val, memo)?;
                match nc {
                    SymVal::Concrete(cv) => {
                        if cv != 0 {
                            self.substitute_node(then_val, target, val, memo)?
                        } else {
                            self.substitute_node(else_val, target, val, memo)?
                        }
                    }
                    SymVal::Symbolic(cid) => {
                        let nt = self.substitute_node(then_val, target, val, memo)?;
                        let ne = self.substitute_node(else_val, target, val, memo)?;
                        if nt == ne {
                            nt
                        } else {
                            let tn = self.to_node(nt, bits)?;
                            let en = self.to_node(ne, bits)?;
                            SymVal::Symbolic(self.arena.select(bits, cid, tn, en)?)
                        }
                    }
                }
            }
            IrOp::Extract {
                val: inner,
                lsb,
                width,
            } => {
                let nv = self.substitute_node(inner, target, val, memo)?;
                match nv {
                    SymVal::Concrete(c) => {
                        SymVal::Concrete((c.wrapping_shr(lsb as u32)) & width_mask(width))
                    }
                    SymVal::Symbolic(nid) => SymVal::Symbolic(self.arena.intern(
                        bits,
                        IrOp::Extract {
                            val: nid,
                            lsb,
                            width,
                        },
                    )?),
                }
            }
            IrOp::Load {
                addr,
                size_bytes,
                mem_ver,
            } => {
                let na = self.substitute_node(addr, target, val, memo)?;
                let an = self.to_node(na, 64)?;
                SymVal::Symbolic(self.arena.intern(
                    bits,
                    IrOp::Load {
                        addr: an,
                        size_bytes,
                        mem_ver,
                    },
                )?)
            }
            _ => SymVal::Symbolic(id),
        };
        memo.insert(id, out);
        Ok(out)
    }

    fn substitute_eval_state(
        &mut self,
        st: &EvalState,
        target: NodeId,
        val: u64,
    ) -> Result<EvalState, IrBudgetExceeded> {
        let mut memo = HashMap::new();
        let mut out = st.clone();
        for r in 0..31 {
            out.regs[r] = self.substitute_symval(st.regs[r], target, val, &mut memo)?;
        }
        out.sp = self.substitute_symval(st.sp, target, val, &mut memo)?;
        if let Some(fl) = st.flags {
            out.flags = Some(match fl {
                FlagKind::Sub { lhs, rhs, is_64 } => FlagKind::Sub {
                    lhs: self.substitute_symval(lhs, target, val, &mut memo)?,
                    rhs: self.substitute_symval(rhs, target, val, &mut memo)?,
                    is_64,
                },
                FlagKind::Add {
                    lhs,
                    rhs,
                    res,
                    is_64,
                } => FlagKind::Add {
                    lhs: self.substitute_symval(lhs, target, val, &mut memo)?,
                    rhs: self.substitute_symval(rhs, target, val, &mut memo)?,
                    res: self.substitute_symval(res, target, val, &mut memo)?,
                    is_64,
                },
                FlagKind::Logic { res, is_64 } => FlagKind::Logic {
                    res: self.substitute_symval(res, target, val, &mut memo)?,
                    is_64,
                },
                FlagKind::DirectNzcv(nz) => FlagKind::DirectNzcv(nz),
            });
        }
        for (&addr, &(sz, sv)) in &st.shadow.slots {
            let nsv = self.substitute_symval(sv, target, val, &mut memo)?;
            out.shadow.slots.insert(addr, (sz, nsv));
        }
        Ok(out)
    }

    /// Merge two reconverged `EvalState`s under condition `cond`: `cond ? st_t : st_f`.
    fn merge_states(
        &mut self,
        cond: NodeId,
        st_t: &EvalState,
        st_f: &EvalState,
    ) -> Result<EvalState, IrBudgetExceeded> {
        let mut merged = st_t.clone();
        let merge_sv = |spec: &mut Self, vt: SymVal, vf: SymVal, bits: u8| -> Result<SymVal, IrBudgetExceeded> {
            if vt == vf {
                return Ok(vt);
            }
            let tn = spec.to_node(vt, bits)?;
            let fn_ = spec.to_node(vf, bits)?;
            if tn == fn_ {
                Ok(SymVal::Symbolic(tn))
            } else {
                Ok(SymVal::Symbolic(spec.arena.select(bits, cond, tn, fn_)?))
            }
        };

        for r in 0..31 {
            merged.regs[r] = merge_sv(self, st_t.regs[r], st_f.regs[r], 64)?;
        }
        merged.sp = merge_sv(self, st_t.sp, st_f.sp, 64)?;
        for i in 0..32 {
            merged.vregs[i].0 = merge_sv(self, st_t.vregs[i].0, st_f.vregs[i].0, 64)?;
            merged.vregs[i].1 = merge_sv(self, st_t.vregs[i].1, st_f.vregs[i].1, 64)?;
        }

        // Merge shadow memory slots touched by either branch!
        let mut all_addrs: HashSet<u64> = st_t.shadow.slots.keys().copied().collect();
        all_addrs.extend(st_f.shadow.slots.keys().copied());
        let mut new_slots = HashMap::with_capacity(all_addrs.len());
        for addr in all_addrs {
            match (st_t.shadow.slots.get(&addr), st_f.shadow.slots.get(&addr)) {
                (Some(&(szt, vt)), Some(&(szf, vf))) if szt == szf => {
                    let mv = merge_sv(self, vt, vf, (szt * 8).min(64))?;
                    new_slots.insert(addr, (szt, mv));
                }
                (Some(&(szt, vt)), _) => {
                    let vf = st_f
                        .shadow
                        .read_concrete(addr, szt, &self.image, &mut self.arena)?
                        .map(|(v, _)| v)
                        .unwrap_or(SymVal::Concrete(0));
                    let mv = merge_sv(self, vt, vf, (szt * 8).min(64))?;
                    new_slots.insert(addr, (szt, mv));
                }
                (None, Some(&(szf, vf))) => {
                    let vt = st_t
                        .shadow
                        .read_concrete(addr, szf, &self.image, &mut self.arena)?
                        .map(|(v, _)| v)
                        .unwrap_or(SymVal::Concrete(0));
                    let mv = merge_sv(self, vt, vf, (szf * 8).min(64))?;
                    new_slots.insert(addr, (szf, mv));
                }
                (None, None) => {}
            }
        }
        merged.shadow.slots = new_slots;
        merged.shadow.sym_slots.clear();
        merged.mem_ver = st_t.mem_ver.max(st_f.mem_ver) + 1;
        Ok(merged)
    }

    /// Execute one ARM64 instruction abstractly on `st`.
    fn step_insn(
        &mut self,
        pc: u64,
        st: &mut EvalState,
        stores_sink: &mut Vec<MemStoreStmt>,
        trace_edge_cursor: &mut HashMap<u64, usize>,
    ) -> Result<StepOutcome, IrBudgetExceeded> {
        let Some(raw) = self.read_u32_img(pc) else {
            return Ok(StepOutcome::Return);
        };
        let insn = decode_arm64(pc, raw);
        let next_pc = pc.wrapping_add(4);

        match insn.op {
            Arm64Op::Nop | Arm64Op::Barrier => Ok(StepOutcome::Next(next_pc)),
            Arm64Op::Udf { .. } | Arm64Op::Brk { .. } | Arm64Op::Svc { .. } => {
                Ok(StepOutcome::Return)
            }
            Arm64Op::NeonMoviZero { vd } => {
                st.vregs[vd as usize] = (SymVal::Concrete(0), SymVal::Concrete(0));
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::NeonMovi16B { vd, imm8, is_128 } => {
                let lane64 = (imm8 as u64).wrapping_mul(0x0101_0101_0101_0101u64);
                st.vregs[vd as usize] = (
                    SymVal::Concrete(lane64),
                    SymVal::Concrete(if is_128 { lane64 } else { 0 }),
                );
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::NeonDupGpr {
                vd,
                rn,
                elem_bytes,
                is_128,
            } => {
                let src = st.get_reg(rn, false);
                let lane64 = if elem_bytes == 1 {
                    let b = self.mask_sym(src, 8)?;
                    self.eval_bin(BinOp::Mul, 64, b, SymVal::Concrete(0x0101_0101_0101_0101u64))?
                } else {
                    src
                };
                st.vregs[vd as usize] = (lane64, if is_128 { lane64 } else { SymVal::Concrete(0) });
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::NeonAdd2D { vd, vn, vm } => {
                let (a_lo, a_hi) = st.vregs[vn as usize];
                let (b_lo, b_hi) = st.vregs[vm as usize];
                let lo = self.eval_bin(BinOp::Add, 64, a_lo, b_lo)?;
                let hi = self.eval_bin(BinOp::Add, 64, a_hi, b_hi)?;
                st.vregs[vd as usize] = (lo, hi);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::NeonCrypto { op, vd, vn, vm } => {
                let (a_lo, a_hi) = st.vregs[vn as usize];
                let (b_lo, b_hi) = st.vregs[vm as usize];
                match op {
                    NeonCryptoOp::Eor16B => {
                        let lo = self.eval_bin(BinOp::Xor, 64, a_lo, b_lo)?;
                        let hi = self.eval_bin(BinOp::Xor, 64, a_hi, b_hi)?;
                        st.vregs[vd as usize] = (lo, hi);
                    }
                    NeonCryptoOp::And16B => {
                        let lo = self.eval_bin(BinOp::And, 64, a_lo, b_lo)?;
                        let hi = self.eval_bin(BinOp::And, 64, a_hi, b_hi)?;
                        st.vregs[vd as usize] = (lo, hi);
                    }
                    NeonCryptoOp::Orr16B => {
                        let lo = self.eval_bin(BinOp::Or, 64, a_lo, b_lo)?;
                        let hi = self.eval_bin(BinOp::Or, 64, a_hi, b_hi)?;
                        st.vregs[vd as usize] = (lo, hi);
                    }
                    NeonCryptoOp::Aese | NeonCryptoOp::Aesd => {
                        let (d_lo, d_hi) = st.vregs[vd as usize];
                        if let (
                            SymVal::Concrete(sl),
                            SymVal::Concrete(sh),
                            SymVal::Concrete(kl),
                            SymVal::Concrete(kh),
                        ) = (d_lo, d_hi, a_lo, a_hi)
                        {
                            let mut s = [0u8; 16];
                            let mut k = [0u8; 16];
                            s[0..8].copy_from_slice(&sl.to_le_bytes());
                            s[8..16].copy_from_slice(&sh.to_le_bytes());
                            k[0..8].copy_from_slice(&kl.to_le_bytes());
                            k[8..16].copy_from_slice(&kh.to_le_bytes());
                            let r = if op == NeonCryptoOp::Aese {
                                arm64_aese(s, k)
                            } else {
                                arm64_aesd(s, k)
                            };
                            st.vregs[vd as usize] = (
                                SymVal::Concrete(u64::from_le_bytes(r[0..8].try_into().unwrap())),
                                SymVal::Concrete(u64::from_le_bytes(r[8..16].try_into().unwrap())),
                            );
                        }
                    }
                    NeonCryptoOp::Aesmc | NeonCryptoOp::Aesimc => {
                        if let (SymVal::Concrete(sl), SymVal::Concrete(sh)) = (a_lo, a_hi) {
                            let mut s = [0u8; 16];
                            s[0..8].copy_from_slice(&sl.to_le_bytes());
                            s[8..16].copy_from_slice(&sh.to_le_bytes());
                            let r = if op == NeonCryptoOp::Aesmc {
                                arm64_aesmc(s)
                            } else {
                                arm64_aesimc(s)
                            };
                            st.vregs[vd as usize] = (
                                SymVal::Concrete(u64::from_le_bytes(r[0..8].try_into().unwrap())),
                                SymVal::Concrete(u64::from_le_bytes(r[8..16].try_into().unwrap())),
                            );
                        }
                    }
                }
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::NeonExt {
                vd,
                vn,
                vm,
                imm4,
                is_128,
            } => {
                let nbytes = if is_128 { 16usize } else { 8usize };
                let shift = (imm4 as usize).min(nbytes);
                let mut src = Vec::with_capacity(nbytes * 2);
                for reg_i in [vn, vm] {
                    let (lo, hi) = st.vregs[reg_i as usize];
                    for b in 0..8usize {
                        let bv = self.extract_byte(lo, b as u8)?;
                        src.push(bv);
                    }
                    if is_128 {
                        for b in 0..8usize {
                            let bv = self.extract_byte(hi, b as u8)?;
                            src.push(bv);
                        }
                    }
                }
                let lo = self.pack_bytes_u64(&src[shift..shift + 8])?;
                let hi = if is_128 {
                    self.pack_bytes_u64(&src[shift + 8..shift + 16])?
                } else {
                    SymVal::Concrete(0)
                };
                st.vregs[vd as usize] = (lo, hi);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::NeonTbl {
                vd,
                vn,
                vm,
                len_regs,
                is_tbx,
                is_128,
            } => {
                let tbl_len = (len_regs as usize) * 16;
                let mut tbl_bytes: Vec<SymVal> = Vec::with_capacity(tbl_len);
                for r in 0..len_regs {
                    let (lo, hi) = st.vregs[((vn + r) & 31) as usize];
                    for b in 0..8u8 {
                        tbl_bytes.push(self.extract_byte(lo, b)?);
                    }
                    for b in 0..8u8 {
                        tbl_bytes.push(self.extract_byte(hi, b)?);
                    }
                }
                let nbytes = if is_128 { 16usize } else { 8usize };
                let (idx_lo, idx_hi) = st.vregs[vm as usize];
                let (orig_lo, orig_hi) = st.vregs[vd as usize];
                let mut out_bytes = Vec::with_capacity(nbytes);
                for i in 0..nbytes {
                    let idx_v = if i < 8 {
                        self.extract_byte(idx_lo, i as u8)?
                    } else {
                        self.extract_byte(idx_hi, (i - 8) as u8)?
                    };
                    let fallback = if is_tbx {
                        if i < 8 {
                            self.extract_byte(orig_lo, i as u8)?
                        } else {
                            self.extract_byte(orig_hi, (i - 8) as u8)?
                        }
                    } else {
                        SymVal::Concrete(0)
                    };
                    match idx_v {
                        SymVal::Concrete(c) => {
                            if (c as usize) < tbl_len {
                                out_bytes.push(tbl_bytes[c as usize]);
                            } else {
                                out_bytes.push(fallback);
                            }
                        }
                        SymVal::Symbolic(_) => {
                            // Symbolic index over small concrete table -> ITE chain (when <= 16 entries)
                            let mut acc = fallback;
                            if tbl_len <= 16 {
                                for ti in (0..tbl_len).rev() {
                                    let cond = self.eval_bin(
                                        BinOp::Eq,
                                        8,
                                        idx_v,
                                        SymVal::Concrete(ti as u64),
                                    )?;
                                    acc = self.eval_select(8, cond, tbl_bytes[ti], acc)?;
                                }
                            }
                            out_bytes.push(acc);
                        }
                    }
                }
                let lo = self.pack_bytes_u64(&out_bytes[0..8])?;
                let hi = if is_128 {
                    self.pack_bytes_u64(&out_bytes[8..16])?
                } else {
                    SymVal::Concrete(0)
                };
                st.vregs[vd as usize] = (lo, hi);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::NeonRev {
                vd,
                vn,
                rev_bits,
                elem_bits,
                is_128,
            } => {
                let nbytes = if is_128 { 16usize } else { 8usize };
                let (v_lo, v_hi) = st.vregs[vn as usize];
                let mut bytes = Vec::with_capacity(nbytes);
                for b in 0..8u8 {
                    bytes.push(self.extract_byte(v_lo, b)?);
                }
                if is_128 {
                    for b in 0..8u8 {
                        bytes.push(self.extract_byte(v_hi, b)?);
                    }
                }
                let grp = (rev_bits / 8) as usize;
                let esz = (elem_bits / 8) as usize;
                let mut out = bytes.clone();
                if grp >= esz && esz > 0 {
                    let elems_per_grp = grp / esz;
                    for g in (0..nbytes).step_by(grp) {
                        for e in 0..elems_per_grp {
                            let src_off = g + (elems_per_grp - 1 - e) * esz;
                            let dst_off = g + e * esz;
                            for k in 0..esz {
                                out[dst_off + k] = bytes[src_off + k];
                            }
                        }
                    }
                }
                let lo = self.pack_bytes_u64(&out[0..8])?;
                let hi = if is_128 {
                    self.pack_bytes_u64(&out[8..16])?
                } else {
                    SymVal::Concrete(0)
                };
                st.vregs[vd as usize] = (lo, hi);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::NeonLdSt1 {
                is_load,
                vt,
                rn,
                count,
                post_inc,
                is_128,
            } => {
                let base_v = st.get_reg(rn, true);
                let stride: u64 = if is_128 { 16 } else { 8 };
                if let SymVal::Concrete(mut addr) = base_v {
                    for r in 0..count {
                        let vreg = ((vt + r) & 31) as usize;
                        if is_load {
                            let lo = st
                                .shadow
                                .read_concrete(addr, 8, &self.image, &mut self.arena)?
                                .map(|(v, _)| v)
                                .unwrap_or(SymVal::Concrete(0));
                            let hi = if is_128 {
                                st.shadow
                                    .read_concrete(addr.wrapping_add(8), 8, &self.image, &mut self.arena)?
                                    .map(|(v, _)| v)
                                    .unwrap_or(SymVal::Concrete(0))
                            } else {
                                SymVal::Concrete(0)
                            };
                            st.vregs[vreg] = (lo, hi);
                        } else {
                            let (lo, hi) = st.vregs[vreg];
                            st.shadow.write_concrete(&mut self.arena, addr, 8, lo)?;
                            if is_128 {
                                st.shadow.write_concrete(&mut self.arena, addr.wrapping_add(8), 8, hi)?;
                            }
                        }
                        addr = addr.wrapping_add(stride);
                    }
                    if post_inc {
                        let delta = (count as u64) * stride;
                        let new_base =
                            self.eval_bin(BinOp::Add, 64, base_v, SymVal::Concrete(delta))?;
                        st.set_reg(rn, new_base, true);
                    }
                }
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::FmovGpr {
                rd,
                rn,
                to_gpr,
                is_64,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                if to_gpr {
                    let v = self.mask_sym(st.vregs[rn as usize].0, bits)?;
                    st.set_reg(rd, v, false);
                } else {
                    let v = self.mask_sym(st.get_reg(rn, false), bits)?;
                    st.vregs[rd as usize] = (v, SymVal::Concrete(0));
                }
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::NeonPopcntStep { vd, vn, is_uaddlv } => {
                if !is_uaddlv {
                    let res = self.eval_un(UnOp::Popcnt, 64, st.vregs[vn as usize].0, 64)?;
                    st.vregs[vd as usize] = (res, SymVal::Concrete(0));
                } else {
                    st.vregs[vd as usize] = (st.vregs[vn as usize].0, SymVal::Concrete(0));
                }
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::Adr { rd, target, .. } => {
                st.set_reg(rd, SymVal::Concrete(target), false);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::Movz {
                rd,
                imm16,
                shift,
                is_64,
            } => {
                let v = ((imm16 as u64) << shift) & width_mask(if is_64 { 64 } else { 32 });
                st.set_reg(rd, SymVal::Concrete(v), false);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::Movn {
                rd,
                imm16,
                shift,
                is_64,
            } => {
                let mask = width_mask(if is_64 { 64 } else { 32 });
                let v = (!((imm16 as u64) << shift)) & mask;
                st.set_reg(rd, SymVal::Concrete(v), false);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::Movk {
                rd,
                imm16,
                shift,
                is_64,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                let clear_mask = !(0xFFFFu64 << shift) & width_mask(bits);
                let cur = st.get_reg(rd, false);
                let cleared = self.eval_bin(BinOp::And, bits, cur, SymVal::Concrete(clear_mask))?;
                let res = self.eval_bin(
                    BinOp::Or,
                    bits,
                    cleared,
                    SymVal::Concrete((imm16 as u64) << shift),
                )?;
                st.set_reg(rd, res, false);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::AddImm {
                rd,
                rn,
                imm,
                is_sub,
                set_flags,
                is_64,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                let lhs = st.get_reg(rn, true);
                let rhs = SymVal::Concrete(imm);
                let op = if is_sub { BinOp::Sub } else { BinOp::Add };
                let res = self.eval_bin(op, bits, lhs, rhs)?;
                if set_flags {
                    st.flags = Some(if is_sub {
                        FlagKind::Sub { lhs, rhs, is_64 }
                    } else {
                        FlagKind::Add {
                            lhs,
                            rhs,
                            res,
                            is_64,
                        }
                    });
                    if rd != 31 {
                        st.set_reg(rd, res, false);
                    }
                } else {
                    st.set_reg(rd, res, true);
                }
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::AddReg {
                rd,
                rn,
                rm,
                shift,
                amount,
                is_sub,
                set_flags,
                is_64,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                let lhs = st.get_reg(rn, false);
                let rhs = self.apply_shift(st.get_reg(rm, false), shift, amount, is_64)?;
                let op = if is_sub { BinOp::Sub } else { BinOp::Add };
                let res = self.eval_bin(op, bits, lhs, rhs)?;
                if set_flags {
                    st.flags = Some(if is_sub {
                        FlagKind::Sub { lhs, rhs, is_64 }
                    } else {
                        FlagKind::Add {
                            lhs,
                            rhs,
                            res,
                            is_64,
                        }
                    });
                }
                if rd != 31 {
                    st.set_reg(rd, res, false);
                }
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::AddExt {
                rd,
                rn,
                rm,
                extend,
                amount,
                is_sub,
                set_flags,
                is_64,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                let lhs = st.get_reg(rn, true);
                let rhs = self.apply_extend(st.get_reg(rm, false), extend, amount, is_64)?;
                let op = if is_sub { BinOp::Sub } else { BinOp::Add };
                let res = self.eval_bin(op, bits, lhs, rhs)?;
                if set_flags {
                    st.flags = Some(if is_sub {
                        FlagKind::Sub { lhs, rhs, is_64 }
                    } else {
                        FlagKind::Add {
                            lhs,
                            rhs,
                            res,
                            is_64,
                        }
                    });
                    if rd != 31 {
                        st.set_reg(rd, res, false);
                    }
                } else {
                    st.set_reg(rd, res, true);
                }
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::AdcSbc {
                rd,
                rn,
                rm,
                is_sub,
                set_flags,
                is_64,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                let carry = self.eval_cond(Arm64Cond::Cs, st.flags)?;
                let lhs = st.get_reg(rn, false);
                let mut rhs = st.get_reg(rm, false);
                if is_sub {
                    rhs = self.eval_un(UnOp::Not, bits, rhs, bits)?;
                }
                let s1 = self.eval_bin(BinOp::Add, bits, lhs, rhs)?;
                let res = self.eval_bin(BinOp::Add, bits, s1, carry)?;
                if set_flags {
                    st.flags = Some(FlagKind::Add {
                        lhs,
                        rhs,
                        res,
                        is_64,
                    });
                }
                if rd != 31 {
                    st.set_reg(rd, res, false);
                }
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::LogicImm {
                op,
                rd,
                rn,
                imm,
                is_64,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                let lhs = st.get_reg(rn, false);
                let rhs = SymVal::Concrete(imm);
                let (bop, set_flags) = match op {
                    LogicOp::And => (BinOp::And, false),
                    LogicOp::Orr => (BinOp::Or, false),
                    LogicOp::Eor => (BinOp::Xor, false),
                    LogicOp::Ands => (BinOp::And, true),
                    _ => (BinOp::And, false),
                };
                let res = self.eval_bin(bop, bits, lhs, rhs)?;
                if set_flags {
                    st.flags = Some(FlagKind::Logic { res, is_64 });
                    if rd != 31 {
                        st.set_reg(rd, res, false);
                    }
                } else {
                    st.set_reg(rd, res, true);
                }
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::LogicReg {
                op,
                rd,
                rn,
                rm,
                shift,
                amount,
                is_64,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                let lhs = st.get_reg(rn, false);
                let mut rhs = self.apply_shift(st.get_reg(rm, false), shift, amount, is_64)?;
                let (bop, invert, set_flags) = match op {
                    LogicOp::And => (BinOp::And, false, false),
                    LogicOp::Bic => (BinOp::And, true, false),
                    LogicOp::Orr => (BinOp::Or, false, false),
                    LogicOp::Orn => (BinOp::Or, true, false),
                    LogicOp::Eor => (BinOp::Xor, false, false),
                    LogicOp::Eon => (BinOp::Xor, true, false),
                    LogicOp::Ands => (BinOp::And, false, true),
                    LogicOp::Bics => (BinOp::And, true, true),
                };
                if invert {
                    rhs = self.eval_un(UnOp::Not, bits, rhs, bits)?;
                }
                let res = self.eval_bin(bop, bits, lhs, rhs)?;
                if set_flags {
                    st.flags = Some(FlagKind::Logic { res, is_64 });
                }
                if rd != 31 {
                    st.set_reg(rd, res, false);
                }
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::Bitfield {
                op,
                rd,
                rn,
                immr,
                imms,
                is_64,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                let src = st.get_reg(rn, false);
                let res = match op {
                    BitfieldOp::Ubfm => {
                        if imms + 1 == immr {
                            let sh = bits - immr;
                            self.eval_bin(BinOp::Shl, bits, src, SymVal::Concrete(sh as u64))?
                        } else if imms == bits - 1 {
                            self.eval_bin(BinOp::LShr, bits, src, SymVal::Concrete(immr as u64))?
                        } else if imms >= immr {
                            let w = imms - immr + 1;
                            let shifted = if immr > 0 {
                                self.eval_bin(BinOp::LShr, bits, src, SymVal::Concrete(immr as u64))?
                            } else {
                                src
                            };
                            self.eval_bin(
                                BinOp::And,
                                bits,
                                shifted,
                                SymVal::Concrete(width_mask(w)),
                            )?
                        } else {
                            let masked = self.eval_bin(
                                BinOp::And,
                                bits,
                                src,
                                SymVal::Concrete(width_mask(imms + 1)),
                            )?;
                            self.eval_bin(
                                BinOp::Shl,
                                bits,
                                masked,
                                SymVal::Concrete((bits - immr) as u64),
                            )?
                        }
                    }
                    BitfieldOp::Sbfm => {
                        if imms == bits - 1 {
                            self.eval_bin(BinOp::AShr, bits, src, SymVal::Concrete(immr as u64))?
                        } else if imms >= immr {
                            let w = imms - immr + 1;
                            let shifted = if immr > 0 {
                                self.eval_bin(BinOp::LShr, bits, src, SymVal::Concrete(immr as u64))?
                            } else {
                                src
                            };
                            self.eval_un(UnOp::SExt(bits), bits, shifted, w)?
                        } else {
                            let sh = bits - immr;
                            let sl = self.eval_bin(BinOp::Shl, bits, src, SymVal::Concrete(sh as u64))?;
                            self.eval_un(UnOp::SExt(bits), bits, sl, sh + imms + 1)?
                        }
                    }
                    BitfieldOp::Bfm => {
                        let dst = st.get_reg(rd, false);
                        if imms < immr {
                            let pos = bits - immr;
                            let w = imms + 1;
                            let fmask = width_mask(w);
                            let clear = !(fmask << pos) & width_mask(bits);
                            let d_clr =
                                self.eval_bin(BinOp::And, bits, dst, SymVal::Concrete(clear))?;
                            let s_bits =
                                self.eval_bin(BinOp::And, bits, src, SymVal::Concrete(fmask))?;
                            let s_sh = self.eval_bin(
                                BinOp::Shl,
                                bits,
                                s_bits,
                                SymVal::Concrete(pos as u64),
                            )?;
                            self.eval_bin(BinOp::Or, bits, d_clr, s_sh)?
                        } else {
                            let w = imms - immr + 1;
                            let fmask = width_mask(w);
                            let d_clr = self.eval_bin(
                                BinOp::And,
                                bits,
                                dst,
                                SymVal::Concrete((!fmask) & width_mask(bits)),
                            )?;
                            let s_sh = self.eval_bin(
                                BinOp::LShr,
                                bits,
                                src,
                                SymVal::Concrete(immr as u64),
                            )?;
                            let s_bits =
                                self.eval_bin(BinOp::And, bits, s_sh, SymVal::Concrete(fmask))?;
                            self.eval_bin(BinOp::Or, bits, d_clr, s_bits)?
                        }
                    }
                };
                st.set_reg(rd, res, false);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::Extr {
                rd,
                rn,
                rm,
                lsb,
                is_64,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                let res = if rn == rm {
                    self.eval_bin(
                        BinOp::Ror,
                        bits,
                        st.get_reg(rn, false),
                        SymVal::Concrete(lsb as u64),
                    )?
                } else {
                    let lo = self.eval_bin(
                        BinOp::LShr,
                        bits,
                        st.get_reg(rm, false),
                        SymVal::Concrete(lsb as u64),
                    )?;
                    let hi = self.eval_bin(
                        BinOp::Shl,
                        bits,
                        st.get_reg(rn, false),
                        SymVal::Concrete((bits - lsb) as u64),
                    )?;
                    self.eval_bin(BinOp::Or, bits, hi, lo)?
                };
                st.set_reg(rd, res, false);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::ShiftVar {
                rd,
                rn,
                rm,
                shift,
                is_64,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                let bop = match shift {
                    ShiftType::Lsl => BinOp::Shl,
                    ShiftType::Lsr => BinOp::LShr,
                    ShiftType::Asr => BinOp::AShr,
                    ShiftType::Ror => BinOp::Ror,
                };
                let res = self.eval_bin(bop, bits, st.get_reg(rn, false), st.get_reg(rm, false))?;
                st.set_reg(rd, res, false);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::Div {
                rd,
                rn,
                rm,
                signed,
                is_64,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                let bop = if signed { BinOp::SDiv } else { BinOp::UDiv };
                let res = self.eval_bin(bop, bits, st.get_reg(rn, false), st.get_reg(rm, false))?;
                st.set_reg(rd, res, false);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::Madd {
                rd,
                rn,
                rm,
                ra,
                is_sub,
                is_64,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                let prod = self.eval_bin(
                    BinOp::Mul,
                    bits,
                    st.get_reg(rn, false),
                    st.get_reg(rm, false),
                )?;
                let res = if ra == 31 {
                    if is_sub {
                        self.eval_un(UnOp::Neg, bits, prod, bits)?
                    } else {
                        prod
                    }
                } else {
                    let acc = st.get_reg(ra, false);
                    let bop = if is_sub { BinOp::Sub } else { BinOp::Add };
                    self.eval_bin(bop, bits, acc, prod)?
                };
                st.set_reg(rd, res, false);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::Mull {
                rd,
                rn,
                rm,
                ra,
                signed,
                is_sub,
            } => {
                let lhs = if signed {
                    self.eval_un(UnOp::SExt(64), 64, st.get_reg(rn, false), 32)?
                } else {
                    self.eval_bin(
                        BinOp::And,
                        64,
                        st.get_reg(rn, false),
                        SymVal::Concrete(0xFFFF_FFFF),
                    )?
                };
                let rhs = if signed {
                    self.eval_un(UnOp::SExt(64), 64, st.get_reg(rm, false), 32)?
                } else {
                    self.eval_bin(
                        BinOp::And,
                        64,
                        st.get_reg(rm, false),
                        SymVal::Concrete(0xFFFF_FFFF),
                    )?
                };
                let prod = self.eval_bin(BinOp::Mul, 64, lhs, rhs)?;
                let res = if ra == 31 {
                    prod
                } else {
                    let bop = if is_sub { BinOp::Sub } else { BinOp::Add };
                    self.eval_bin(bop, 64, st.get_reg(ra, false), prod)?
                };
                st.set_reg(rd, res, false);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::Mulh { rd, rn, rm, signed } => {
                let bop = if signed { BinOp::SMulH } else { BinOp::UMulH };
                let res = self.eval_bin(bop, 64, st.get_reg(rn, false), st.get_reg(rm, false))?;
                st.set_reg(rd, res, false);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::UnaryBit { op, rd, rn, is_64 } => {
                let bits = if is_64 { 64 } else { 32 };
                let uop = match op {
                    UnaryBitOp::Rbit => UnOp::Rbit,
                    UnaryBitOp::Rev16 => UnOp::Rev16,
                    UnaryBitOp::Rev32 => {
                        if is_64 {
                            UnOp::Rev32In64
                        } else {
                            UnOp::Bswap
                        }
                    }
                    UnaryBitOp::Rev64 => UnOp::Bswap,
                    UnaryBitOp::Clz => UnOp::Clz,
                    UnaryBitOp::Cls => UnOp::Cls,
                };
                let res = self.eval_un(uop, bits, st.get_reg(rn, false), bits)?;
                st.set_reg(rd, res, false);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::CondCompare {
                is_sub,
                is_imm,
                rn,
                rm_or_imm5,
                cond,
                nzcv,
                is_64,
            } => {
                let c = self.eval_cond(cond, st.flags)?;
                match c {
                    SymVal::Concrete(v) => {
                        if v != 0 {
                            let lhs = st.get_reg(rn, false);
                            let rhs = if is_imm {
                                SymVal::Concrete(rm_or_imm5 as u64)
                            } else {
                                st.get_reg(rm_or_imm5, false)
                            };
                            let bits = if is_64 { 64 } else { 32 };
                            st.flags = Some(if is_sub {
                                FlagKind::Sub { lhs, rhs, is_64 }
                            } else {
                                let res = self.eval_bin(BinOp::Add, bits, lhs, rhs)?;
                                FlagKind::Add {
                                    lhs,
                                    rhs,
                                    res,
                                    is_64,
                                }
                            });
                        } else {
                            st.flags = Some(FlagKind::DirectNzcv(nzcv));
                        }
                        Ok(StepOutcome::Next(next_pc))
                    }
                    SymVal::Symbolic(cid) => Ok(StepOutcome::SplitOnCond {
                        cond: cid,
                        resume_pc: pc,
                    }),
                }
            }
            Arm64Op::CondSelect {
                op,
                rd,
                rn,
                rm,
                cond,
                is_64,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                let c = self.eval_cond(cond, st.flags)?;
                let t_val = self.mask_sym(st.get_reg(rn, false), bits)?;
                let mut e_val = self.mask_sym(st.get_reg(rm, false), bits)?;
                match op {
                    CselOp::Csel => {}
                    CselOp::Csinc => {
                        e_val = self.eval_bin(BinOp::Add, bits, e_val, SymVal::Concrete(1))?;
                    }
                    CselOp::Csinv => {
                        e_val = self.eval_un(UnOp::Not, bits, e_val, bits)?;
                    }
                    CselOp::Csneg => {
                        e_val = self.eval_un(UnOp::Neg, bits, e_val, bits)?;
                    }
                }
                let res = match c {
                    SymVal::Concrete(v) => {
                        if v != 0 {
                            t_val
                        } else {
                            e_val
                        }
                    }
                    SymVal::Symbolic(cid) => {
                        if t_val == e_val {
                            t_val
                        } else {
                            let tn = self.to_node(t_val, bits)?;
                            let en = self.to_node(e_val, bits)?;
                            SymVal::Symbolic(self.arena.select(bits, cid, tn, en)?)
                        }
                    }
                };
                st.set_reg(rd, res, false);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::LoadLiteral {
                rt,
                target,
                size_bytes,
                sign_extend,
                is_simd,
            } => {
                let val = if let Some(raw_v) = self.read_ro_scalar(target, size_bytes) {
                    st.last_ro_read = target;
                    let v = if sign_extend {
                        sign_ext_u64(raw_v, size_bytes * 8)
                    } else {
                        raw_v
                    };
                    SymVal::Concrete(v)
                } else {
                    let an = self.arena.konst(64, target)?;
                    let ld = self.arena.intern(
                        (size_bytes * 8).min(64),
                        IrOp::Load {
                            addr: an,
                            size_bytes,
                            mem_ver: st.mem_ver,
                        },
                    )?;
                    SymVal::Symbolic(ld)
                };
                if is_simd {
                    st.vregs[rt as usize] = (val, SymVal::Concrete(0));
                } else {
                    st.set_reg(rt, val, false);
                }
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::LoadStore {
                is_load,
                is_simd,
                sign_extend,
                sign_extend_64,
                size_bytes,
                rt,
                rn,
                offset,
                mode,
            } => {
                let base = st.get_reg(rn, true);
                let addr = match mode {
                    MemIndexMode::RegOffset { rm, extend, shift } => {
                        let idx = self.apply_extend(st.get_reg(rm, false), extend, shift, true)?;
                        self.eval_bin(BinOp::Add, 64, base, idx)?
                    }
                    MemIndexMode::PostIndex => base,
                    _ => {
                        if offset == 0 {
                            base
                        } else {
                            self.eval_bin(BinOp::Add, 64, base, SymVal::Concrete(offset as u64))?
                        }
                    }
                };

                // Detect symbolic-select load:
                // - If targeting RO image (VMP `BR_COND` bytecode fetch): trigger fork-and-merge!
                // - If targeting stack/VRF slots (e.g. Clang Tier-1 `csel ptr, &vrf[t], &vrf[f]; ldr`):
                //   fold directly to `Select(cond, shadow_read(a1), shadow_read(a0))` in O(1)!
                let mut folded_select_load: Option<SymVal> = None;
                if is_load {
                    if let SymVal::Symbolic(addr_id) = addr {
                        if let Some((split_cond, a1, a0, is_img)) =
                            self.find_split_cond_for_addr(addr_id)
                        {
                            if is_img {
                                return Ok(StepOutcome::SplitOnCond {
                                    cond: split_cond,
                                    resume_pc: pc,
                                });
                            } else if !is_simd {
                                let v1 = st
                                    .shadow
                                    .read_concrete(a1, size_bytes, &self.image, &mut self.arena)?
                                    .map(|(v, _)| v);
                                let v0 = st
                                    .shadow
                                    .read_concrete(a0, size_bytes, &self.image, &mut self.arena)?
                                    .map(|(v, _)| v);
                                if let (Some(vt), Some(vf)) = (v1, v0) {
                                    let bits = (size_bytes * 8).min(64);
                                    let mv = if vt == vf {
                                        vt
                                    } else {
                                        let tn = self.to_node(vt, bits)?;
                                        let fn_ = self.to_node(vf, bits)?;
                                        SymVal::Symbolic(
                                            self.arena.select(bits, split_cond, tn, fn_)?,
                                        )
                                    };
                                    folded_select_load = Some(mv);
                                }
                            }
                        }
                    }
                }

                if matches!(mode, MemIndexMode::PreIndex | MemIndexMode::PostIndex) {
                    let wb = self.eval_bin(BinOp::Add, 64, base, SymVal::Concrete(offset as u64))?;
                    st.set_reg(rn, wb, true);
                }

                if is_load {
                    if let Some(mv) = folded_select_load {
                        let final_v = if sign_extend {
                            let out_b = if sign_extend_64 { 64 } else { 32 };
                            self.eval_un(UnOp::SExt(out_b), out_b, mv, size_bytes * 8)?
                        } else {
                            self.mask_sym(mv, (size_bytes * 8).min(64))?
                        };
                        st.set_reg(rt, final_v, false);
                        return Ok(StepOutcome::Next(next_pc));
                    }
                    if is_simd && size_bytes == 16 {
                        if let SymVal::Concrete(caddr) = addr {
                            let lo = st
                                .shadow
                                .read_concrete(caddr, 8, &self.image, &mut self.arena)?
                                .map(|(v, _)| v)
                                .unwrap_or(SymVal::Concrete(0));
                            let hi = st
                                .shadow
                                .read_concrete(caddr.wrapping_add(8), 8, &self.image, &mut self.arena)?
                                .map(|(v, _)| v)
                                .unwrap_or(SymVal::Concrete(0));
                            st.vregs[rt as usize] = (lo, hi);
                        }
                        return Ok(StepOutcome::Next(next_pc));
                    }

                    let loaded = match addr {
                        SymVal::Concrete(caddr) => {
                            if let Some((v, from_ro)) =
                                st.shadow
                                    .read_concrete(caddr, size_bytes, &self.image, &mut self.arena)?
                            {
                                if from_ro {
                                    st.last_ro_read = caddr;
                                }
                                v
                            } else {
                                let an = self.arena.konst(64, caddr)?;
                                SymVal::Symbolic(self.arena.intern(
                                    (size_bytes * 8).min(64),
                                    IrOp::Load {
                                        addr: an,
                                        size_bytes,
                                        mem_ver: st.mem_ver,
                                    },
                                )?)
                            }
                        }
                        SymVal::Symbolic(an) => {
                            if let Some(&cached) = st.shadow.sym_slots.get(&(an, size_bytes)) {
                                cached
                            } else {
                                SymVal::Symbolic(self.arena.intern(
                                    (size_bytes * 8).min(64),
                                    IrOp::Load {
                                        addr: an,
                                        size_bytes,
                                        mem_ver: st.mem_ver,
                                    },
                                )?)
                            }
                        }
                    };

                    let final_v = if sign_extend {
                        let out_b = if sign_extend_64 { 64 } else { 32 };
                        self.eval_un(UnOp::SExt(out_b), out_b, loaded, size_bytes * 8)?
                    } else {
                        self.mask_sym(loaded, (size_bytes * 8).min(64))?
                    };

                    if is_simd {
                        st.vregs[rt as usize] = (final_v, SymVal::Concrete(0));
                    } else {
                        st.set_reg(rt, final_v, false);
                    }
                } else {
                    // Store
                    if is_simd && size_bytes == 16 {
                        if let SymVal::Concrete(caddr) = addr {
                            let (lo, hi) = st.vregs[rt as usize];
                            st.shadow.write_concrete(&mut self.arena, caddr, 8, lo)?;
                            st.shadow.write_concrete(
                                &mut self.arena,
                                caddr.wrapping_add(8),
                                8,
                                hi,
                            )?;
                            return Ok(StepOutcome::Next(next_pc));
                        }
                    }
                    let val = if is_simd {
                        st.vregs[rt as usize].0
                    } else {
                        st.get_reg(rt, false)
                    };
                    match addr {
                        SymVal::Concrete(caddr) => {
                            st.shadow
                                .write_concrete(&mut self.arena, caddr, size_bytes, val)?;
                        }
                        SymVal::Symbolic(an) => {
                            let vn = self.to_node(val, (size_bytes * 8).min(64))?;
                            st.mem_ver += 1;
                            st.shadow.sym_slots.clear();
                            st.shadow
                                .sym_slots
                                .insert((an, size_bytes), SymVal::Symbolic(vn));
                            stores_sink.push(MemStoreStmt {
                                addr: an,
                                val: vn,
                                size_bytes,
                                mem_ver: st.mem_ver,
                            });
                        }
                    }
                }
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::LoadStorePair {
                is_load,
                is_simd,
                sign_extend,
                size_bytes,
                rt,
                rt2,
                rn,
                offset,
                mode,
            } => {
                let base = st.get_reg(rn, true);
                let addr1 = match mode {
                    MemIndexMode::PostIndex => base,
                    _ => self.eval_bin(BinOp::Add, 64, base, SymVal::Concrete(offset as u64))?,
                };
                let addr2 =
                    self.eval_bin(BinOp::Add, 64, addr1, SymVal::Concrete(size_bytes as u64))?;
                if matches!(mode, MemIndexMode::PreIndex | MemIndexMode::PostIndex) {
                    let wb = self.eval_bin(BinOp::Add, 64, base, SymVal::Concrete(offset as u64))?;
                    st.set_reg(rn, wb, true);
                }

                if is_load {
                    if is_simd && size_bytes == 16 {
                        if let (SymVal::Concrete(a1), SymVal::Concrete(a2)) = (addr1, addr2) {
                            let lo1 = st.shadow.read_concrete(a1, 8, &self.image, &mut self.arena)?.map(|(v, _)| v).unwrap_or(SymVal::Concrete(0));
                            let hi1 = st.shadow.read_concrete(a1.wrapping_add(8), 8, &self.image, &mut self.arena)?.map(|(v, _)| v).unwrap_or(SymVal::Concrete(0));
                            let lo2 = st.shadow.read_concrete(a2, 8, &self.image, &mut self.arena)?.map(|(v, _)| v).unwrap_or(SymVal::Concrete(0));
                            let hi2 = st.shadow.read_concrete(a2.wrapping_add(8), 8, &self.image, &mut self.arena)?.map(|(v, _)| v).unwrap_or(SymVal::Concrete(0));
                            st.vregs[rt as usize] = (lo1, hi1);
                            st.vregs[rt2 as usize] = (lo2, hi2);
                        }
                        return Ok(StepOutcome::Next(next_pc));
                    }
                    let mut load_one = |spec: &mut Self, a: SymVal| -> Result<SymVal, IrBudgetExceeded> {
                        let raw_v = match a {
                            SymVal::Concrete(ca) => {
                                if let Some((v, from_ro)) =
                                    st.shadow.read_concrete(ca, size_bytes, &spec.image, &mut spec.arena)?
                                {
                                    if from_ro {
                                        st.last_ro_read = ca;
                                    }
                                    v
                                } else {
                                    let an = spec.arena.konst(64, ca)?;
                                    SymVal::Symbolic(spec.arena.intern(
                                        (size_bytes * 8).min(64),
                                        IrOp::Load { addr: an, size_bytes, mem_ver: st.mem_ver },
                                    )?)
                                }
                            }
                            SymVal::Symbolic(an) => SymVal::Symbolic(spec.arena.intern(
                                (size_bytes * 8).min(64),
                                IrOp::Load { addr: an, size_bytes, mem_ver: st.mem_ver },
                            )?),
                        };
                        if sign_extend {
                            spec.eval_un(UnOp::SExt(64), 64, raw_v, size_bytes * 8)
                        } else {
                            spec.mask_sym(raw_v, (size_bytes * 8).min(64))
                        }
                    };
                    let v1 = load_one(self, addr1)?;
                    let v2 = load_one(self, addr2)?;
                    if is_simd {
                        st.vregs[rt as usize] = (v1, SymVal::Concrete(0));
                        st.vregs[rt2 as usize] = (v2, SymVal::Concrete(0));
                    } else {
                        st.set_reg(rt, v1, false);
                        st.set_reg(rt2, v2, false);
                    }
                } else {
                    if is_simd && size_bytes == 16 {
                        if let (SymVal::Concrete(a1), SymVal::Concrete(a2)) = (addr1, addr2) {
                            let (lo1, hi1) = st.vregs[rt as usize];
                            let (lo2, hi2) = st.vregs[rt2 as usize];
                            st.shadow.write_concrete(&mut self.arena, a1, 8, lo1)?;
                            st.shadow.write_concrete(&mut self.arena, a1.wrapping_add(8), 8, hi1)?;
                            st.shadow.write_concrete(&mut self.arena, a2, 8, lo2)?;
                            st.shadow.write_concrete(&mut self.arena, a2.wrapping_add(8), 8, hi2)?;
                        }
                        return Ok(StepOutcome::Next(next_pc));
                    }
                    let v1 = if is_simd { st.vregs[rt as usize].0 } else { st.get_reg(rt, false) };
                    let v2 = if is_simd { st.vregs[rt2 as usize].0 } else { st.get_reg(rt2, false) };
                    for (a, v) in [(addr1, v1), (addr2, v2)] {
                        match a {
                            SymVal::Concrete(ca) => {
                                st.shadow.write_concrete(&mut self.arena, ca, size_bytes, v)?;
                            }
                            SymVal::Symbolic(an) => {
                                let vn = self.to_node(v, (size_bytes * 8).min(64))?;
                                st.mem_ver += 1;
                                st.shadow.sym_slots.clear();
                                stores_sink.push(MemStoreStmt {
                                    addr: an,
                                    val: vn,
                                    size_bytes,
                                    mem_ver: st.mem_ver,
                                });
                            }
                        }
                    }
                }
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::B { target, is_link } => {
                if is_link {
                    if self.try_apply_call_summary(target, st)? {
                        return Ok(StepOutcome::Next(next_pc));
                    }
                    st.set_reg(30, SymVal::Concrete(next_pc), false);
                }
                Ok(StepOutcome::Next(target))
            }
            Arm64Op::BranchReg { rn, kind } => match kind {
                BranchRegKind::Ret => {
                    if let SymVal::Concrete(lr) = st.get_reg(rn, false) {
                        if lr == RETURN_SENTINEL_LR || self.read_u32_img(lr).is_none() {
                            return Ok(StepOutcome::Return);
                        }
                        return Ok(StepOutcome::Next(lr));
                    }
                    Ok(StepOutcome::Return)
                }
                BranchRegKind::Br | BranchRegKind::Blr => {
                    if kind == BranchRegKind::Blr {
                        if let SymVal::Concrete(tgt) = st.get_reg(rn, false) {
                            if self.try_apply_call_summary(tgt, st)? {
                                return Ok(StepOutcome::Next(next_pc));
                            }
                        }
                        st.set_reg(30, SymVal::Concrete(next_pc), false);
                    }
                    match st.get_reg(rn, false) {
                        SymVal::Concrete(tgt) => Ok(StepOutcome::IndirectNext(tgt)),
                        SymVal::Symbolic(tid) => {
                            if let Some((split_cond, _, _, true)) =
                                self.find_split_cond_for_addr(tid)
                            {
                                return Ok(StepOutcome::SplitOnCond {
                                    cond: split_cond,
                                    resume_pc: pc,
                                });
                            }
                            if let Some(tgts) = self.cfg.trace_edges.get(&pc) {
                                if !tgts.is_empty() {
                                    let cur = trace_edge_cursor.entry(pc).or_insert(0);
                                    let tgt = tgts[*cur % tgts.len()];
                                    *cur += 1;
                                    return Ok(StepOutcome::IndirectNext(tgt));
                                }
                            }
                            Ok(StepOutcome::Return)
                        }
                    }
                }
            },
            Arm64Op::BCond { cond, target } => {
                let c = self.eval_cond(cond, st.flags)?;
                match c {
                    SymVal::Concrete(v) => {
                        Ok(StepOutcome::Next(if v != 0 { target } else { next_pc }))
                    }
                    SymVal::Symbolic(cid) => Ok(StepOutcome::CondBranch {
                        cond: cid,
                        taken: target,
                        fallthrough: next_pc,
                    }),
                }
            }
            Arm64Op::Cbz {
                rt,
                is_nz,
                is_64,
                target,
            } => {
                let bits = if is_64 { 64 } else { 32 };
                let rv = st.get_reg(rt, false);
                let op = if is_nz { BinOp::Ne } else { BinOp::Eq };
                let c = self.eval_bin(op, bits, rv, SymVal::Concrete(0))?;
                match c {
                    SymVal::Concrete(v) => {
                        Ok(StepOutcome::Next(if v != 0 { target } else { next_pc }))
                    }
                    SymVal::Symbolic(cid) => Ok(StepOutcome::CondBranch {
                        cond: cid,
                        taken: target,
                        fallthrough: next_pc,
                    }),
                }
            }
            Arm64Op::Tbz {
                rt,
                bit,
                is_nz,
                target,
            } => {
                let rv = st.get_reg(rt, false);
                let masked = self.eval_bin(BinOp::And, 64, rv, SymVal::Concrete(1u64 << bit))?;
                let op = if is_nz { BinOp::Ne } else { BinOp::Eq };
                let c = self.eval_bin(op, 64, masked, SymVal::Concrete(0))?;
                match c {
                    SymVal::Concrete(v) => {
                        Ok(StepOutcome::Next(if v != 0 { target } else { next_pc }))
                    }
                    SymVal::Symbolic(cid) => Ok(StepOutcome::CondBranch {
                        cond: cid,
                        taken: target,
                        fallthrough: next_pc,
                    }),
                }
            }
            Arm64Op::MrsTpidr { rd, read_only } => {
                let tls_va = if read_only {
                    SPECIALIZER_TLS_BASE + PAGE_SIZE
                } else {
                    SPECIALIZER_TLS_BASE
                };
                st.set_reg(rd, SymVal::Concrete(tls_va), false);
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::PacOp { rd, is_strip } => {
                if is_strip {
                    let rv = st.get_reg(rd, false);
                    let stripped =
                        self.eval_bin(BinOp::And, 64, rv, SymVal::Concrete(0x0000_FFFF_FFFF_FFFF))?;
                    st.set_reg(rd, stripped, false);
                }
                Ok(StepOutcome::Next(next_pc))
            }
            Arm64Op::Unknown(raw_word) => {
                self.unknown_insns_count += 1;
                if self.unknown_insns_sample.len() < 32 {
                    self.unknown_insns_sample.push((pc, raw_word));
                }
                Ok(StepOutcome::Next(next_pc))
            }
        }
    }

    /// Path-sensitive fork-and-merge for forward symbolic branches & VMP `BR_COND` splits!
    /// Executes both arms up to their earliest common reconvergence point `(pc, sp, last_ro_read, callee_saved)`
    /// (or function `Return`), merges states with `Select(cond, true_val, false_val)`, and returns
    /// `(reconv_pc_opt, merged_state, total_arm_steps)` where `None` means both arms returned!
    fn fork_and_merge(
        &mut self,
        cond: NodeId,
        pc_t: u64,
        mut st_t: EvalState,
        pc_f: u64,
        mut st_f: EvalState,
        stores_sink: &mut Vec<MemStoreStmt>,
        trace_cursor: &mut HashMap<u64, usize>,
        depth: usize,
        budget: usize,
    ) -> Result<(Option<u64>, EvalState, usize), IrBudgetExceeded> {
        let arm_cap = (budget / 2).clamp(256, 30_000);
        let mut total_steps = 0usize;

        // 1. Run True arm, recording potential join states at `BR`, backward/forward `B`, and `Return`
        let mut true_joins: HashMap<(u64, u64, u64, u64), (Option<u64>, EvalState)> = HashMap::new();
        let mut cur_pc = pc_t;
        let mut t_steps = 0usize;
        let mut t_stores = Vec::new();
        let mut t_returned = false;
        let mut t_cur_map = trace_cursor.clone();

        while t_steps < arm_cap {
            t_steps += 1;
            total_steps += 1;
            match self.step_insn(cur_pc, &mut st_t, &mut t_stores, &mut t_cur_map)? {
                StepOutcome::Next(nxt) => {
                    let is_jump = nxt != cur_pc.wrapping_add(4);
                    cur_pc = nxt;
                    if is_jump && true_joins.len() < 1024 {
                        let k = st_t.reconv_key(cur_pc);
                        true_joins.entry(k).or_insert_with(|| (Some(cur_pc), st_t.clone()));
                    }
                }
                StepOutcome::IndirectNext(nxt) => {
                    cur_pc = nxt;
                    if true_joins.len() < 1024 {
                        let k = st_t.reconv_key(cur_pc);
                        true_joins.entry(k).or_insert_with(|| (Some(cur_pc), st_t.clone()));
                    }
                }
                StepOutcome::Return => {
                    t_returned = true;
                    true_joins.insert((u64::MAX, 0, 0, 0), (None, st_t.clone()));
                    break;
                }
                StepOutcome::SplitOnCond {
                    cond: sub_c,
                    resume_pc,
                } => {
                    if depth < 12 {
                        let sub_t = self.substitute_eval_state(&st_t, sub_c, 1)?;
                        let sub_f = self.substitute_eval_state(&st_t, sub_c, 0)?;
                        let (rpc, mst, used) = self.fork_and_merge(
                            sub_c,
                            resume_pc,
                            sub_t,
                            resume_pc,
                            sub_f,
                            &mut t_stores,
                            &mut t_cur_map,
                            depth + 1,
                            arm_cap.saturating_sub(t_steps),
                        )?;
                        total_steps += used;
                        t_steps += used;
                        st_t = mst;
                        match rpc {
                            Some(np) => {
                                cur_pc = np;
                                let k = st_t.reconv_key(cur_pc);
                                true_joins.entry(k).or_insert_with(|| (Some(cur_pc), st_t.clone()));
                            }
                            None => {
                                t_returned = true;
                                true_joins.insert((u64::MAX, 0, 0, 0), (None, st_t.clone()));
                                break;
                            }
                        }
                    } else {
                        break;
                    }
                }
                StepOutcome::CondBranch {
                    cond: sub_c,
                    taken,
                    fallthrough,
                } => {
                    if depth < 12 && taken > cur_pc {
                        let sub_t = self.substitute_eval_state(&st_t, sub_c, 1)?;
                        let sub_f = self.substitute_eval_state(&st_t, sub_c, 0)?;
                        let (rpc, mst, used) = self.fork_and_merge(
                            sub_c,
                            taken,
                            sub_t,
                            fallthrough,
                            sub_f,
                            &mut t_stores,
                            &mut t_cur_map,
                            depth + 1,
                            arm_cap.saturating_sub(t_steps),
                        )?;
                        total_steps += used;
                        t_steps += used;
                        st_t = mst;
                        match rpc {
                            Some(np) => {
                                cur_pc = np;
                                let k = st_t.reconv_key(cur_pc);
                                true_joins.entry(k).or_insert_with(|| (Some(cur_pc), st_t.clone()));
                            }
                            None => {
                                t_returned = true;
                                true_joins.insert((u64::MAX, 0, 0, 0), (None, st_t.clone()));
                                break;
                            }
                        }
                    } else {
                        cur_pc = fallthrough;
                    }
                }
            }
        }
        if !t_returned {
            let k = st_t.reconv_key(cur_pc);
            true_joins.entry(k).or_insert_with(|| (Some(cur_pc), st_t.clone()));
        }

        // 2. Run False arm until it hits the earliest matching reconvergence point in `true_joins`!
        let mut f_pc = pc_f;
        let mut f_steps = 0usize;
        let mut f_stores = Vec::new();
        let mut f_cur_map = trace_cursor.clone();
        let mut matched: Option<(Option<u64>, EvalState)> = None;

        // Check immediate entry match (e.g. single-arm `if (c) { ... }` where fallthrough IS the join!)
        let init_fk = st_f.reconv_key(f_pc);
        if let Some((rpc, tst)) = true_joins.get(&init_fk) {
            matched = Some((*rpc, tst.clone()));
        }

        while matched.is_none() && f_steps < arm_cap {
            f_steps += 1;
            total_steps += 1;
            match self.step_insn(f_pc, &mut st_f, &mut f_stores, &mut f_cur_map)? {
                StepOutcome::Next(nxt) => {
                    let is_jump = nxt != f_pc.wrapping_add(4);
                    f_pc = nxt;
                    if is_jump {
                        let k = st_f.reconv_key(f_pc);
                        if let Some((rpc, tst)) = true_joins.get(&k) {
                            matched = Some((*rpc, tst.clone()));
                            break;
                        }
                    }
                }
                StepOutcome::IndirectNext(nxt) => {
                    f_pc = nxt;
                    let k = st_f.reconv_key(f_pc);
                    if let Some((rpc, tst)) = true_joins.get(&k) {
                        matched = Some((*rpc, tst.clone()));
                        break;
                    }
                }
                StepOutcome::Return => {
                    if let Some((rpc, tst)) = true_joins.get(&(u64::MAX, 0, 0, 0)) {
                        matched = Some((*rpc, tst.clone()));
                    } else {
                        matched = Some((None, st_t.clone()));
                    }
                    break;
                }
                StepOutcome::SplitOnCond {
                    cond: sub_c,
                    resume_pc,
                } => {
                    if depth < 12 {
                        let sub_t = self.substitute_eval_state(&st_f, sub_c, 1)?;
                        let sub_f = self.substitute_eval_state(&st_f, sub_c, 0)?;
                        let (rpc, mst, used) = self.fork_and_merge(
                            sub_c,
                            resume_pc,
                            sub_t,
                            resume_pc,
                            sub_f,
                            &mut f_stores,
                            &mut f_cur_map,
                            depth + 1,
                            arm_cap.saturating_sub(f_steps),
                        )?;
                        total_steps += used;
                        f_steps += used;
                        st_f = mst;
                        match rpc {
                            Some(np) => {
                                f_pc = np;
                                let k = st_f.reconv_key(f_pc);
                                if let Some((mrpc, tst)) = true_joins.get(&k) {
                                    matched = Some((*mrpc, tst.clone()));
                                    break;
                                }
                            }
                            None => {
                                if let Some((mrpc, tst)) = true_joins.get(&(u64::MAX, 0, 0, 0)) {
                                    matched = Some((*mrpc, tst.clone()));
                                } else {
                                    matched = Some((None, st_t.clone()));
                                }
                                break;
                            }
                        }
                    } else {
                        break;
                    }
                }
                StepOutcome::CondBranch {
                    cond: sub_c,
                    taken,
                    fallthrough,
                } => {
                    if depth < 12 && taken > f_pc {
                        let sub_t = self.substitute_eval_state(&st_f, sub_c, 1)?;
                        let sub_f = self.substitute_eval_state(&st_f, sub_c, 0)?;
                        let (rpc, mst, used) = self.fork_and_merge(
                            sub_c,
                            taken,
                            sub_t,
                            fallthrough,
                            sub_f,
                            &mut f_stores,
                            &mut f_cur_map,
                            depth + 1,
                            arm_cap.saturating_sub(f_steps),
                        )?;
                        total_steps += used;
                        f_steps += used;
                        st_f = mst;
                        match rpc {
                            Some(np) => {
                                f_pc = np;
                                let k = st_f.reconv_key(f_pc);
                                if let Some((mrpc, tst)) = true_joins.get(&k) {
                                    matched = Some((*mrpc, tst.clone()));
                                    break;
                                }
                            }
                            None => {
                                if let Some((mrpc, tst)) = true_joins.get(&(u64::MAX, 0, 0, 0)) {
                                    matched = Some((*mrpc, tst.clone()));
                                } else {
                                    matched = Some((None, st_t.clone()));
                                }
                                break;
                            }
                        }
                    } else {
                        f_pc = fallthrough;
                    }
                }
            }
        }

        // Preserve any external symbolic stores made identically on both arms
        if !t_stores.is_empty() && t_stores.len() == f_stores.len() {
            for (st1, st2) in t_stores.iter().zip(f_stores.iter()) {
                if st1.addr == st2.addr && st1.size_bytes == st2.size_bytes {
                    let mv = if st1.val == st2.val {
                        st1.val
                    } else {
                        self.arena.select(
                            (st1.size_bytes * 8).min(64),
                            cond,
                            st1.val,
                            st2.val,
                        )?
                    };
                    stores_sink.push(MemStoreStmt {
                        addr: st1.addr,
                        val: mv,
                        size_bytes: st1.size_bytes,
                        mem_ver: st1.mem_ver.max(st2.mem_ver),
                    });
                }
            }
        }

        let (reconv_pc, chosen_t) = match matched {
            Some((rpc, tst)) => (rpc, tst),
            None => (None, st_t),
        };
        let merged = self.merge_states(cond, &chosen_t, &st_f)?;
        Ok((reconv_pc, merged, total_steps))
    }

    /// Run trace-guided partial evaluation with unified ShadowMem, fork-and-merge, and symbolic-only Loop Widening.
    pub fn specialize(self) -> Result<(SsaFunction, usize), IrBudgetExceeded> {
        let (func, steps, _, _, _) = self.specialize_with_diag()?;
        Ok((func, steps))
    }

    pub fn specialize_with_diag(
        mut self,
    ) -> Result<(SsaFunction, usize, usize, usize, Vec<(u64, u32)>), IrBudgetExceeded> {
        let mut st = EvalState::new(
            &mut self.arena,
            self.cfg.param_count,
            &self.cfg.concrete_init_regs,
            &self.cfg.buffer_params,
        )?;
        let mut pc = self.cfg.entry_pc;
        let mut steps = 0usize;
        let mut trace_cursor: HashMap<u64, usize> = HashMap::new();
        let mut header_first_state: HashMap<u64, EvalState> = HashMap::new();
        let mut widened_headers: HashSet<u64> = HashSet::new();

        let mut stores = Vec::new();
        while steps < self.cfg.max_steps {
            header_first_state.entry(pc).or_insert_with(|| st.clone());

            steps += 1;
            match self.step_insn(pc, &mut st, &mut stores, &mut trace_cursor)? {
                StepOutcome::Next(nxt) | StepOutcome::IndirectNext(nxt) => pc = nxt,
                StepOutcome::Return => break,
                StepOutcome::SplitOnCond { cond, resume_pc } => {
                    let st_t = self.substitute_eval_state(&st, cond, 1)?;
                    let st_f = self.substitute_eval_state(&st, cond, 0)?;
                    let rem = self.cfg.max_steps.saturating_sub(steps);
                    let (rpc, mst, used) = self.fork_and_merge(
                        cond,
                        resume_pc,
                        st_t,
                        resume_pc,
                        st_f,
                        &mut stores,
                        &mut trace_cursor,
                        0,
                        rem,
                    )?;
                    steps += used;
                    st = mst;
                    match rpc {
                        Some(np) => pc = np,
                        None => break,
                    }
                }
                StepOutcome::CondBranch {
                    cond,
                    taken,
                    fallthrough,
                } => {
                    // Backward symbolic loop backedge (`taken <= pc`): widen into a clean SSA Phi loop!
                    if taken <= pc && !widened_headers.contains(&taken) {
                        if let Some(prev_st) = header_first_state.get(&taken).cloned() {
                            let changed_regs: Vec<u16> = (0u16..31)
                                .filter(|&r| prev_st.regs[r as usize] != st.regs[r as usize])
                                .collect();
                            if !changed_regs.is_empty() {
                                widened_headers.insert(taken);
                                if let Some((exit_pc, post_state, widened)) = self.widen_loop_at(
                                    taken,
                                    &prev_st,
                                    &changed_regs,
                                    &mut trace_cursor,
                                )? {
                                    self.loops.push(widened);
                                    st = post_state;
                                    pc = exit_pc;
                                    continue;
                                }
                            }
                        }
                    }

                    // Forward symbolic branch (`if / else`): fork-and-merge cleanly!
                    if taken > pc {
                        let st_t = self.substitute_eval_state(&st, cond, 1)?;
                        let st_f = self.substitute_eval_state(&st, cond, 0)?;
                        let rem = self.cfg.max_steps.saturating_sub(steps);
                        let (rpc, mst, used) = self.fork_and_merge(
                            cond,
                            taken,
                            st_t,
                            fallthrough,
                            st_f,
                            &mut stores,
                            &mut trace_cursor,
                            0,
                            rem,
                        )?;
                        steps += used;
                        st = mst;
                        match rpc {
                            Some(np) => pc = np,
                            None => break,
                        }
                        continue;
                    }

                    // Fallback for already-widened backward branch
                    if let Some(tgts) = self.cfg.trace_edges.get(&pc) {
                        if !tgts.is_empty() {
                            let c = trace_cursor.entry(pc).or_insert(0);
                            let chosen = tgts[*c % tgts.len()];
                            *c += 1;
                            pc = chosen;
                            continue;
                        }
                    }
                    let _ = cond;
                    pc = fallthrough;
                }
            }
        }

        let ret_node = self.to_node(st.get_reg(0, false), 64)?;
        self.stores.extend(stores);

        // Snapshot final symbolic/concrete bytes of every declared output buffer into `self.stores`
        let out_bufs: Vec<BufferParamSpec> = self
            .cfg
            .buffer_params
            .iter()
            .filter(|bp| bp.is_output)
            .cloned()
            .collect();
        for bp in &out_bufs {
            let p_base = self.arena.param(64, bp.reg as u16)?;
            for i in 0..bp.len.min(4096) {
                let bv = st.shadow.read_single_byte(
                    bp.base_va.wrapping_add(i as u64),
                    &self.image,
                    &mut self.arena,
                )?;
                let vn = self.to_node(bv, 8)?;
                let an = if i == 0 {
                    p_base
                } else {
                    let off = self.arena.konst(64, i as u64)?;
                    self.arena.bin(64, BinOp::Add, p_base, off)?
                };
                self.stores.push(MemStoreStmt {
                    addr: an,
                    val: vn,
                    size_bytes: 1,
                    mem_ver: st.mem_ver,
                });
            }
        }

        let func = SsaFunction {
            name: self.cfg.name.clone(),
            entry_pc: self.cfg.entry_pc,
            param_count: self.cfg.param_count,
            arena: self.arena,
            blocks: Vec::new(),
            loops: self.loops,
            stores: self.stores,
            buffer_params: self.cfg.buffer_params.clone(),
            summary_calls: self.summary_calls,
            return_val: Some(ret_node),
            structured: Vec::new(),
        };
        Ok((
            func,
            steps,
            self.summaries_applied,
            self.unknown_insns_count,
            self.unknown_insns_sample,
        ))
    }

    /// Lift ONE symbolic iteration of a widened loop starting at `header_pc`:
    /// promotes `changed_regs` to SSA `Phi` nodes, captures `continue_cond` and backedge `next` expressions,
    /// and returns `(exit_pc, post_loop_state, WidenedLoop)`.
    fn widen_loop_at(
        &mut self,
        header_pc: u64,
        init_state: &EvalState,
        changed_regs: &[u16],
        trace_cursor: &mut HashMap<u64, usize>,
    ) -> Result<Option<(u64, EvalState, WidenedLoop)>, IrBudgetExceeded> {
        let loop_id = self.next_loop_id;
        self.next_loop_id += 1;

        let mut sym_st = init_state.clone();
        let mut phi_specs: Vec<(u16, NodeId, NodeId)> = Vec::new();
        for &r in changed_regs {
            let init_node = self.to_node(init_state.regs[r as usize], 64)?;
            let phi_id = self.arena.intern(
                64,
                IrOp::Phi {
                    loop_id,
                    reg: r,
                    init: init_node,
                    next: None,
                },
            )?;
            sym_st.regs[r as usize] = SymVal::Symbolic(phi_id);
            phi_specs.push((r, phi_id, init_node));
        }

        let mut body_stores = Vec::new();
        let mut cur_pc = header_pc;
        let mut continue_cond: Option<NodeId> = None;
        let mut exit_pc: Option<u64> = None;
        let mut is_pre_test_header = false;
        let mut body_steps = 0usize;

        while body_steps < 512 {
            body_steps += 1;
            match self.step_insn(cur_pc, &mut sym_st, &mut body_stores, trace_cursor)? {
                StepOutcome::Next(nxt) | StepOutcome::IndirectNext(nxt) => {
                    if nxt == header_pc {
                        break;
                    }
                    cur_pc = nxt;
                }
                StepOutcome::Return | StepOutcome::SplitOnCond { .. } => {
                    return Ok(None);
                }
                StepOutcome::CondBranch {
                    cond,
                    taken,
                    fallthrough,
                } => {
                    if taken == header_pc {
                        continue_cond = Some(cond);
                        exit_pc = Some(fallthrough);
                        break;
                    } else if fallthrough == header_pc {
                        let one = self.arena.konst(1, 1)?;
                        let inv = self.arena.bin(1, BinOp::Xor, cond, one)?;
                        continue_cond = Some(inv);
                        exit_pc = Some(taken);
                        break;
                    } else if body_steps <= 4 && taken > cur_pc && fallthrough == cur_pc + 4 {
                        let one = self.arena.konst(1, 1)?;
                        let inv = self.arena.bin(1, BinOp::Xor, cond, one)?;
                        continue_cond = Some(inv);
                        exit_pc = Some(taken);
                        is_pre_test_header = true;
                        cur_pc = fallthrough;
                    } else if body_steps <= 4 && taken == cur_pc + 4 {
                        continue_cond = Some(cond);
                        exit_pc = Some(fallthrough);
                        is_pre_test_header = true;
                        cur_pc = taken;
                    } else {
                        cur_pc = fallthrough;
                    }
                }
            }
        }

        let (Some(raw_cond), Some(ex_pc)) = (continue_cond, exit_pc) else {
            return Ok(None);
        };

        let mut phis = Vec::with_capacity(phi_specs.len());
        for (r, phi_id, init_node) in phi_specs {
            let next_node = self.to_node(sym_st.regs[r as usize], 64)?;
            self.arena.set_phi_next(phi_id, next_node);
            phis.push((r, phi_id, init_node, next_node));
        }

        let mut post_st = init_state.clone();
        for &(r, phi_id, _, _) in &phis {
            post_st.regs[r as usize] = SymVal::Symbolic(phi_id);
        }

        let widened = WidenedLoop {
            loop_id,
            header_pc,
            phis,
            continue_cond: raw_cond,
            is_do_while: !is_pre_test_header,
            body_stores,
            max_observed_iters: 1_000_000,
        };
        Ok(Some((ex_pc, post_st, widened)))
    }
}

/// Evaluate `id` assuming `target_cond == subst_val`; returns `Some(u64)` ONLY if result folds completely to a constant!
fn eval_const_with_subst(
    arena: &IrArena,
    id: NodeId,
    target_cond: NodeId,
    subst_val: u64,
    memo: &mut HashMap<NodeId, Option<u64>>,
) -> Option<u64> {
    if id == target_cond {
        return Some(subst_val & width_mask(arena.bits_of(id)));
    }
    if let Some(&cached) = memo.get(&id) {
        return cached;
    }
    let node = arena.get(id);
    let m = width_mask(node.bits);
    let res = match &node.op {
        IrOp::Const(c) => Some(*c & m),
        IrOp::Un { op, arg } => {
            let a = eval_const_with_subst(arena, *arg, target_cond, subst_val, memo)?;
            Some(eval_unop(*op, node.bits, a, arena.bits_of(*arg)))
        }
        IrOp::Bin { op, lhs, rhs } => {
            let l = eval_const_with_subst(arena, *lhs, target_cond, subst_val, memo)?;
            let r = eval_const_with_subst(arena, *rhs, target_cond, subst_val, memo)?;
            Some(eval_binop(*op, node.bits, l, r))
        }
        IrOp::Select {
            cond,
            then_val,
            else_val,
        } => {
            let c = eval_const_with_subst(arena, *cond, target_cond, subst_val, memo)?;
            if c != 0 {
                eval_const_with_subst(arena, *then_val, target_cond, subst_val, memo).map(|v| v & m)
            } else {
                eval_const_with_subst(arena, *else_val, target_cond, subst_val, memo).map(|v| v & m)
            }
        }
        IrOp::Extract { val, lsb, width } => {
            let v = eval_const_with_subst(arena, *val, target_cond, subst_val, memo)?;
            Some((v.wrapping_shr(*lsb as u32)) & width_mask(*width) & m)
        }
        _ => None,
    };
    memo.insert(id, res);
    res
}

enum StepOutcome {
    Next(u64),
    IndirectNext(u64),
    CondBranch {
        cond: NodeId,
        taken: u64,
        fallthrough: u64,
    },
    SplitOnCond {
        cond: NodeId,
        resume_pc: u64,
    },
    Return,
}

// ============================================================================
// Built-in SSA IL Interpreter + Bit-Exact Self-Verifier
// ============================================================================

fn eval_node_env(
    arena: &IrArena,
    id: NodeId,
    args: &[u64],
    phi_env: &HashMap<NodeId, u64>,
    mem: &HashMap<u64, u8>,
    summary_outs: &HashMap<(u32, u16), u8>,
    memo: &mut HashMap<NodeId, u64>,
) -> u64 {
    if let Some(&v) = phi_env.get(&id) {
        return v & width_mask(arena.bits_of(id));
    }
    if let Some(&v) = memo.get(&id) {
        return v;
    }
    let node = arena.get(id);
    let m = width_mask(node.bits);
    let val = match &node.op {
        IrOp::Const(c) => *c & m,
        IrOp::Param(idx) => {
            if *idx == 31 {
                SPECIALIZER_STACK_TOP
            } else {
                args.get(*idx as usize).copied().unwrap_or(0) & m
            }
        }
        IrOp::Phi { init, .. } => {
            eval_node_env(arena, *init, args, phi_env, mem, summary_outs, memo) & m
        }
        IrOp::Bin { op, lhs, rhs } => {
            let l = eval_node_env(arena, *lhs, args, phi_env, mem, summary_outs, memo);
            let r = eval_node_env(arena, *rhs, args, phi_env, mem, summary_outs, memo);
            eval_binop(*op, node.bits, l, r)
        }
        IrOp::Un { op, arg } => {
            let a = eval_node_env(arena, *arg, args, phi_env, mem, summary_outs, memo);
            eval_unop(*op, node.bits, a, arena.bits_of(*arg))
        }
        IrOp::Select {
            cond,
            then_val,
            else_val,
        } => {
            let c = eval_node_env(arena, *cond, args, phi_env, mem, summary_outs, memo);
            if c != 0 {
                eval_node_env(arena, *then_val, args, phi_env, mem, summary_outs, memo) & m
            } else {
                eval_node_env(arena, *else_val, args, phi_env, mem, summary_outs, memo) & m
            }
        }
        IrOp::Extract { val, lsb, width } => {
            let v = eval_node_env(arena, *val, args, phi_env, mem, summary_outs, memo);
            (v.wrapping_shr(*lsb as u32)) & width_mask(*width) & m
        }
        IrOp::Load {
            addr, size_bytes, ..
        } => {
            let a = eval_node_env(arena, *addr, args, phi_env, mem, summary_outs, memo);
            let mut v = 0u64;
            for i in 0..(*size_bytes as u64).min(8) {
                let b = mem.get(&(a.wrapping_add(i))).copied().unwrap_or(0);
                v |= (b as u64) << (i * 8);
            }
            v & m
        }
        IrOp::SummaryOut { call_id, byte_idx } => {
            summary_outs.get(&(*call_id, *byte_idx)).copied().unwrap_or(0) as u64 & m
        }
        IrOp::AesE { .. } | IrOp::AesMc { .. } | IrOp::Call { .. } => 0,
    };
    memo.insert(id, val);
    val
}

/// Built-in SSA IL Interpreter: executes simplified SSA IR (including summarized crypto calls,
/// widened Phi loops, and memory stores) on concrete input register arguments `args`.
pub fn eval_ssa_function(
    func: &SsaFunction,
    args: &[u64],
    mem: &mut HashMap<u64, u8>,
) -> Result<u64, String> {
    let mut phi_env: HashMap<NodeId, u64> = HashMap::new();
    let mut summary_outs: HashMap<(u32, u16), u8> = HashMap::new();

    // 1. Evaluate summarized cryptographic/library calls in execution order
    if !func.summary_calls.is_empty() {
        let mut sum_memo = HashMap::new();
        for sc in &func.summary_calls {
            let mut in_bytes = Vec::with_capacity(sc.input_bytes.len());
            for &bid in &sc.input_bytes {
                let v = eval_node_env(&func.arena, bid, args, &phi_env, mem, &summary_outs, &mut sum_memo);
                in_bytes.push((v & 0xFF) as u8);
            }
            let Some(kind) = SummaryKind::from_c_name(&sc.kind_name) else {
                continue;
            };
            let out_bytes = eval_crypto_summary(kind, &in_bytes);
            for (j, &b) in out_bytes.iter().enumerate() {
                summary_outs.insert((sc.call_id, j as u16), b);
            }
        }
    }

    for lp in &func.loops {
        let mut init_memo = HashMap::new();
        for &(_, phi_id, init, _) in &lp.phis {
            let v = eval_node_env(&func.arena, init, args, &phi_env, mem, &summary_outs, &mut init_memo);
            phi_env.insert(phi_id, v);
        }

        let mut iters = 0usize;
        let cap = lp.max_observed_iters.max(100_000);
        loop {
            let mut cond_memo = HashMap::new();
            let c = eval_node_env(
                &func.arena,
                lp.continue_cond,
                args,
                &phi_env,
                mem,
                &summary_outs,
                &mut cond_memo,
            );
            if !lp.is_do_while && c == 0 {
                break;
            }
            if iters >= cap {
                return Err(format!(
                    "SSA interpreter loop {} exceeded {} iterations",
                    lp.loop_id, cap
                ));
            }
            iters += 1;

            for st in &lp.body_stores {
                let a = eval_node_env(&func.arena, st.addr, args, &phi_env, mem, &summary_outs, &mut cond_memo);
                let v = eval_node_env(&func.arena, st.val, args, &phi_env, mem, &summary_outs, &mut cond_memo);
                for i in 0..(st.size_bytes as u64).min(8) {
                    mem.insert(a.wrapping_add(i), ((v >> (i * 8)) & 0xFF) as u8);
                }
            }

            let mut next_vals = Vec::with_capacity(lp.phis.len());
            for &(_, phi_id, _, next) in &lp.phis {
                let nv = eval_node_env(&func.arena, next, args, &phi_env, mem, &summary_outs, &mut cond_memo);
                next_vals.push((phi_id, nv));
            }
            for (phi_id, nv) in next_vals {
                phi_env.insert(phi_id, nv);
            }
            if lp.is_do_while && c == 0 {
                break;
            }
        }
    }

    let mut final_memo = HashMap::new();
    for st in &func.stores {
        let a = eval_node_env(&func.arena, st.addr, args, &phi_env, mem, &summary_outs, &mut final_memo);
        let v = eval_node_env(&func.arena, st.val, args, &phi_env, mem, &summary_outs, &mut final_memo);
        for i in 0..(st.size_bytes as u64).min(8) {
            mem.insert(a.wrapping_add(i), ((v >> (i * 8)) & 0xFF) as u8);
        }
    }

    if let Some(rv) = func.return_val {
        Ok(eval_node_env(
            &func.arena,
            rv,
            args,
            &phi_env,
            mem,
            &summary_outs,
            &mut final_memo,
        ))
    } else {
        Ok(0)
    }
}

/// Bit-exact verifier comparing `eval_ssa_function` against any concrete oracle (e.g. Unicorn)
/// across `num_vectors` deterministic pseudo-random concrete input vectors.
pub fn verify_bit_exact<F>(
    func: &SsaFunction,
    num_vectors: usize,
    value_mask: u64,
    mut oracle: F,
) -> VerifyReport
where
    F: FnMut(&[u64]) -> Result<u64, String>,
{
    let n = num_vectors.max(1);
    let mut rng = 0xA24B_AED4_963E_E407u64;
    let mut passed = 0usize;
    let mut first_mismatch = None;

    let mut loop_bound_params: HashSet<u16> = HashSet::new();
    if !func.loops.is_empty() {
        fn collect_params(
            arena: &IrArena,
            id: NodeId,
            vis: &mut HashSet<NodeId>,
            out: &mut HashSet<u16>,
        ) {
            if !vis.insert(id) {
                return;
            }
            match &arena.get(id).op {
                IrOp::Param(p) => {
                    out.insert(*p);
                }
                IrOp::Phi { init, .. } => collect_params(arena, *init, vis, out),
                IrOp::Bin { lhs, rhs, .. } => {
                    collect_params(arena, *lhs, vis, out);
                    collect_params(arena, *rhs, vis, out);
                }
                IrOp::Un { arg, .. } => collect_params(arena, *arg, vis, out),
                IrOp::Select {
                    cond,
                    then_val,
                    else_val,
                } => {
                    collect_params(arena, *cond, vis, out);
                    collect_params(arena, *then_val, vis, out);
                    collect_params(arena, *else_val, vis, out);
                }
                _ => {}
            }
        }
        let mut vis = HashSet::new();
        for lp in &func.loops {
            collect_params(&func.arena, lp.continue_cond, &mut vis, &mut loop_bound_params);
        }
    }

    for vec_idx in 0..n {
        let mut args = Vec::with_capacity(func.param_count as usize);
        for p_idx in 0..func.param_count {
            rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            let mut v = (z ^ (z >> 31)) & value_mask;
            if loop_bound_params.contains(&p_idx) {
                v = (v % 32) + 1;
            }
            args.push(v);
        }
        let mut mem = HashMap::new();
        let ssa_res = eval_ssa_function(func, &args, &mut mem);
        let oracle_res = oracle(&args);
        match (ssa_res, oracle_res) {
            (Ok(sv), Ok(ov)) if sv == ov => {
                passed += 1;
            }
            (Ok(sv), Ok(ov)) => {
                if first_mismatch.is_none() {
                    first_mismatch = Some(format!(
                        "vec[{}] args={:?}: ssa={:#x} != oracle={:#x}",
                        vec_idx, args, sv, ov
                    ));
                }
            }
            (Err(e), _) => {
                if first_mismatch.is_none() {
                    first_mismatch = Some(format!("vec[{}] ssa eval error: {}", vec_idx, e));
                }
            }
            (_, Err(e)) => {
                if first_mismatch.is_none() {
                    first_mismatch = Some(format!("vec[{}] oracle error: {}", vec_idx, e));
                }
            }
        }
    }

    VerifyReport {
        vectors_tested: n,
        vectors_passed: passed,
        bit_exact: passed == n,
        first_mismatch,
    }
}

fn map_image_into_unicorn(uc: &mut Unicorn2Backend, image: &SharedImage) {
    let mut mapped = HashSet::new();
    for seg in &image.segments {
        let mut p = align_down(seg.base);
        let end = p.saturating_add(align_up(seg.size));
        while p < end {
            if mapped.insert(p) {
                let _ = uc.mem_map(p, PAGE_SIZE, seg.perms | UC_PROT_ALL);
            }
            p = p.saturating_add(PAGE_SIZE);
        }
        let _ = uc.mem_write(seg.base, &seg.data);
    }
}

/// High-level standalone entry: specialize ARM64 code bytes, optimize with all passes (incl. SiMBA &
/// Ring-DAG Hensel polynomial bijection cancellation), and verify bit-for-bit against concrete Unicorn
/// execution on `verify_vectors` random inputs!
pub fn decompile_with_unicorn_verify(
    image: Arc<SharedImage>,
    cfg: DecompileConfig,
) -> DecompileReport {
    let verify_n = cfg.verify_vectors;
    let entry_pc = cfg.entry_pc;
    let init_regs = cfg.concrete_init_regs.clone();
    let buf_params = cfg.buffer_params.clone();

    let spec = Specializer::new(Arc::clone(&image), cfg);
    let (mut func, steps, summaries_applied, unknown_insns_count, unknown_insns_sample) =
        match spec.specialize_with_diag() {
            Ok(res) => res,
            Err(e) => {
                return DecompileReport {
                    ok: false,
                    c_code: String::new(),
                    python_code: String::new(),
                    steps_specialized: 0,
                    loops_widened: 0,
                    pass_stats: PassStats::default(),
                    verify: None,
                    ir_ram_bytes: 0,
                    summaries_applied: 0,
                    unknown_insns_count: 0,
                    unknown_insns_sample: Vec::new(),
                    error: Some(format!("IR node budget exceeded ({})", e.limit)),
                };
            }
        };

    let pass_stats = match run_all_passes(&mut func) {
        Ok(s) => s,
        Err(e) => {
            return DecompileReport {
                ok: false,
                c_code: String::new(),
                python_code: String::new(),
                steps_specialized: steps,
                loops_widened: func.loops.len(),
                pass_stats: PassStats::default(),
                verify: None,
                ir_ram_bytes: func.arena.approx_ram_bytes(),
                summaries_applied,
                unknown_insns_count,
                unknown_insns_sample,
                error: Some(format!("Pass IR budget exceeded ({})", e.limit)),
            };
        }
    };

    let verify = if verify_n > 0 {
        let sentinel: u64 = 0x7FFF_8000;
        let stack_base: u64 = 0x7EE0_0000;
        let stack_size: u64 = 0x0020_0000; // 2 MiB stack for real VMP VLA frames
        match Unicorn2Backend::new_arm64(true) {
            Ok(mut uc) => {
                map_image_into_unicorn(&mut uc, &image);
                let _ = uc.mem_map(stack_base, stack_size, UC_PROT_READ | UC_PROT_WRITE);
                let _ = uc.mem_map(sentinel, PAGE_SIZE, UC_PROT_ALL);
                let _ = uc.mem_map(
                    SPECIALIZER_TLS_BASE - PAGE_SIZE,
                    PAGE_SIZE * 4,
                    UC_PROT_READ | UC_PROT_WRITE,
                );
                let _ = uc.mem_write(
                    SPECIALIZER_TLS_BASE + 0x28,
                    &SPECIALIZER_STACK_CANARY.to_le_bytes(),
                );
                let _ = uc.mem_write(
                    SPECIALIZER_TLS_BASE - 0x08,
                    &(SPECIALIZER_TLS_BASE + 0x2000).to_le_bytes(),
                );
                // Map all declared buffer parameter regions into Unicorn
                for bp in &buf_params {
                    let lo = align_down(bp.base_va);
                    let hi = align_up(bp.base_va.saturating_add(bp.len.max(64) as u64 + 64));
                    let _ = uc.mem_map(lo, hi.saturating_sub(lo).max(PAGE_SIZE), UC_PROT_READ | UC_PROT_WRITE);
                }

                let rep = if buf_params.is_empty() {
                    verify_bit_exact(&func, verify_n, u64::MAX, |args| {
                        let _ = uc.reg_write_u64(UC_ARM64_REG_SP, stack_base + stack_size - 0x1000);
                        let _ = uc.reg_write_u64(UC_ARM64_REG_X30, sentinel);
                        let _ = uc.reg_write_u64(UC_ARM64_REG_TPIDR_EL0, SPECIALIZER_TLS_BASE);
                        let _ = uc.reg_write_u64(
                            UC_ARM64_REG_TPIDRRO_EL0,
                            SPECIALIZER_TLS_BASE + PAGE_SIZE,
                        );
                        for i in 0..30 {
                            let _ = uc.reg_write_u64(arm64_x_reg(i), 0);
                        }
                        for (&r, &v) in &init_regs {
                            if (r as usize) < 31 {
                                let _ = uc.reg_write_u64(arm64_x_reg(r as usize), v);
                            }
                        }
                        for (i, &v) in args.iter().enumerate() {
                            if !init_regs.contains_key(&(i as u8)) {
                                let _ = uc.reg_write_u64(arm64_x_reg(i), v);
                            }
                        }
                        uc.emu_start(entry_pc, sentinel, 0, 5_000_000)
                            .map_err(|e| e.to_string())?;
                        let pc_after = uc.reg_read_u64(UC_ARM64_REG_PC).map_err(|e| e.to_string())?;
                        if pc_after != sentinel {
                            return Err(format!("did not reach return sentinel (pc={:#x})", pc_after));
                        }
                        uc.reg_read_u64(UC_ARM64_REG_X0).map_err(|e| e.to_string())
                    })
                } else {
                    // Buffer-aware 20-vector verification: checks BOTH return X0 AND every byte of every output buffer!
                    let n = verify_n.max(1);
                    let mut rng = 0xA24B_AED4_963E_E407u64;
                    let mut passed = 0usize;
                    let mut first_mismatch = None;
                    for vec_idx in 0..n {
                        let mut args = vec![0u64; func.param_count.max(8) as usize];
                        for p_idx in 0..func.param_count as usize {
                            rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
                            let mut z = rng;
                            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                            args[p_idx] = z ^ (z >> 31);
                        }
                        let mut mem: HashMap<u64, u8> = HashMap::new();
                        for bp in &buf_params {
                            if (bp.reg as usize) < args.len() {
                                args[bp.reg as usize] = bp.base_va;
                            }
                            if let Some(lr) = bp.len_reg {
                                if (lr as usize) < args.len() {
                                    args[lr as usize] = bp.len as u64;
                                }
                            }
                            if bp.is_output {
                                let zeros = vec![0u8; bp.len];
                                let _ = uc.mem_write(bp.base_va, &zeros);
                            } else if let Some(ref fb) = bp.fixed_bytes {
                                let mut raw = fb.clone();
                                raw.push(0);
                                let _ = uc.mem_write(bp.base_va, &raw);
                                for (i, &b) in raw.iter().enumerate() {
                                    mem.insert(bp.base_va.wrapping_add(i as u64), b);
                                }
                            } else {
                                let mut raw = Vec::with_capacity(bp.len);
                                for i in 0..bp.len {
                                    rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
                                    let b = ((rng ^ (rng >> 29)) & 0xFF) as u8;
                                    raw.push(b);
                                    mem.insert(bp.base_va.wrapping_add(i as u64), b);
                                }
                                let _ = uc.mem_write(bp.base_va, &raw);
                            }
                        }

                        // Run SSA interpreter
                        let ssa_res = eval_ssa_function(&func, &args[..func.param_count as usize], &mut mem);

                        // Run concrete Unicorn oracle
                        let _ = uc.reg_write_u64(UC_ARM64_REG_SP, stack_base + stack_size - 0x1000);
                        let _ = uc.reg_write_u64(UC_ARM64_REG_X30, sentinel);
                        let _ = uc.reg_write_u64(UC_ARM64_REG_TPIDR_EL0, SPECIALIZER_TLS_BASE);
                        let _ = uc.reg_write_u64(UC_ARM64_REG_TPIDRRO_EL0, SPECIALIZER_TLS_BASE + PAGE_SIZE);
                        for i in 0..30 {
                            let _ = uc.reg_write_u64(arm64_x_reg(i), 0);
                        }
                        for (&r, &v) in &init_regs {
                            if (r as usize) < 31 {
                                let _ = uc.reg_write_u64(arm64_x_reg(r as usize), v);
                            }
                        }
                        for i in 0..func.param_count.min(8) as usize {
                            if !init_regs.contains_key(&(i as u8)) {
                                let _ = uc.reg_write_u64(arm64_x_reg(i), args[i]);
                            }
                        }
                        let uc_run = uc
                            .emu_start(entry_pc, sentinel, 0, 5_000_000)
                            .map_err(|e| e.to_string())
                            .and_then(|_| {
                                let pc_after = uc.reg_read_u64(UC_ARM64_REG_PC).map_err(|e| e.to_string())?;
                                if pc_after != sentinel {
                                    return Err(format!("did not reach return sentinel (pc={:#x})", pc_after));
                                }
                                uc.reg_read_u64(UC_ARM64_REG_X0).map_err(|e| e.to_string())
                            });

                        match (ssa_res, uc_run) {
                            (Ok(sv), Ok(ov)) if sv == ov => {
                                let mut all_bufs_ok = true;
                                for bp in &buf_params {
                                    if !bp.is_output {
                                        continue;
                                    }
                                    let mut uc_out = vec![0u8; bp.len];
                                    let _ = uc.mem_read(bp.base_va, &mut uc_out);
                                    let ssa_out: Vec<u8> = (0..bp.len)
                                        .map(|i| mem.get(&bp.base_va.wrapping_add(i as u64)).copied().unwrap_or(0))
                                        .collect();
                                    if uc_out != ssa_out {
                                        all_bufs_ok = false;
                                        if first_mismatch.is_none() {
                                            first_mismatch = Some(format!(
                                                "vec#{vec_idx} out{} mismatch: ssa={:02x?} vs oracle={:02x?}",
                                                bp.reg,
                                                &ssa_out[..ssa_out.len().min(16)],
                                                &uc_out[..uc_out.len().min(16)]
                                            ));
                                        }
                                        break;
                                    }
                                }
                                if all_bufs_ok {
                                    passed += 1;
                                }
                            }
                            (Ok(sv), Ok(ov)) => {
                                if first_mismatch.is_none() {
                                    first_mismatch = Some(format!(
                                        "vec#{vec_idx} retX0 mismatch: ssa={sv:#x} vs oracle={ov:#x}"
                                    ));
                                }
                            }
                            (Err(e), _) => {
                                if first_mismatch.is_none() {
                                    first_mismatch = Some(format!("vec#{vec_idx} ssa err: {e}"));
                                }
                            }
                            (_, Err(e)) => {
                                if first_mismatch.is_none() {
                                    first_mismatch = Some(format!("vec#{vec_idx} oracle err: {e}"));
                                }
                            }
                        }
                    }
                    VerifyReport {
                        vectors_tested: n,
                        vectors_passed: passed,
                        bit_exact: passed == n,
                        first_mismatch,
                    }
                };
                Some(rep)
            }
            Err(_) => None,
        }
    } else {
        None
    };

    let c_code = func.emit_c();
    let python_code = func.emit_python();
    let ir_ram_bytes = func.arena.approx_ram_bytes();
    let loops_widened = func.loops.len();

    DecompileReport {
        ok: true,
        c_code,
        python_code,
        steps_specialized: steps,
        loops_widened,
        pass_stats,
        verify,
        ir_ram_bytes,
        summaries_applied,
        unknown_insns_count,
        unknown_insns_sample,
        error: None,
    }
}

struct LiveTraceState {
    last_block_end: u64,
    edges: HashMap<u64, Vec<u64>>,
    edge_count: usize,
}

extern "C" fn cb_live_spec_block(
    _uc: UcEngine,
    address: u64,
    size: u32,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut LiveTraceState) };
    if st.last_block_end != 0 && st.edge_count < 200_000 {
        st.edges.entry(st.last_block_end).or_default().push(address);
        st.edge_count += 1;
    }
    st.last_block_end = address.saturating_add(size.saturating_sub(4) as u64);
}

/// Concrete-guided live function decompilation: runs a fast concrete Unicorn pass on `sample_args`
/// over the live binary image to collect exact dynamic control-flow edges, then specializes,
/// simplifies (SiMBA + Hensel polynomial bijection cancellation), and 20-vector bit-exact verifies!
pub fn specialize_live_function(
    image: Arc<SharedImage>,
    mut cfg: DecompileConfig,
    sample_args: &[u64],
) -> DecompileReport {
    if let Ok(mut uc) = Unicorn2Backend::new_arm64(true) {
        let sentinel: u64 = 0x7FFF_8000;
        let stack_base: u64 = 0x7EE0_0000;
        let stack_size: u64 = 0x0020_0000;
        map_image_into_unicorn(&mut uc, &image);
        let _ = uc.mem_map(stack_base, stack_size, UC_PROT_READ | UC_PROT_WRITE);
        let _ = uc.mem_map(sentinel, PAGE_SIZE, UC_PROT_ALL);
        let _ = uc.mem_map(
            SPECIALIZER_TLS_BASE - PAGE_SIZE,
            PAGE_SIZE * 4,
            UC_PROT_READ | UC_PROT_WRITE,
        );
        let _ = uc.mem_write(
            SPECIALIZER_TLS_BASE + 0x28,
            &SPECIALIZER_STACK_CANARY.to_le_bytes(),
        );
        let _ = uc.mem_write(
            SPECIALIZER_TLS_BASE - 0x08,
            &(SPECIALIZER_TLS_BASE + 0x2000).to_le_bytes(),
        );
        let _ = uc.reg_write_u64(UC_ARM64_REG_SP, stack_base + stack_size - 0x1000);
        let _ = uc.reg_write_u64(UC_ARM64_REG_X30, sentinel);
        let _ = uc.reg_write_u64(UC_ARM64_REG_TPIDR_EL0, SPECIALIZER_TLS_BASE);
        let _ = uc.reg_write_u64(
            UC_ARM64_REG_TPIDRRO_EL0,
            SPECIALIZER_TLS_BASE + PAGE_SIZE,
        );
        for bp in &cfg.buffer_params {
            let lo = align_down(bp.base_va);
            let hi = align_up(bp.base_va.saturating_add(bp.len.max(64) as u64 + 64));
            let _ = uc.mem_map(lo, hi.saturating_sub(lo).max(PAGE_SIZE), UC_PROT_READ | UC_PROT_WRITE);
            if bp.is_output {
                let _ = uc.mem_write(bp.base_va, &vec![0u8; bp.len]);
            } else if let Some(ref fb) = bp.fixed_bytes {
                let mut raw = fb.clone();
                raw.push(0);
                let _ = uc.mem_write(bp.base_va, &raw);
            } else {
                let sample: Vec<u8> = (0..bp.len).map(|i| ((i * 17 + 0x41) & 0xFF) as u8).collect();
                let _ = uc.mem_write(bp.base_va, &sample);
            }
        }
        for (&r, &v) in &cfg.concrete_init_regs {
            if (r as usize) < 31 {
                let _ = uc.reg_write_u64(arm64_x_reg(r as usize), v);
            }
        }
        for i in 0..cfg.param_count.min(8) as usize {
            if !cfg.concrete_init_regs.contains_key(&(i as u8)) {
                let v = sample_args
                    .get(i)
                    .copied()
                    .unwrap_or(0x1111_2222_3333_4444u64.wrapping_add(i as u64 * 0x1337));
                let _ = uc.reg_write_u64(arm64_x_reg(i), v);
            }
        }
        for bp in &cfg.buffer_params {
            if (bp.reg as usize) < 31 {
                let _ = uc.reg_write_u64(arm64_x_reg(bp.reg as usize), bp.base_va);
            }
            if let Some(lr) = bp.len_reg {
                if (lr as usize) < 31 {
                    let _ = uc.reg_write_u64(arm64_x_reg(lr as usize), bp.len as u64);
                }
            }
        }
        let mut lt = Box::new(LiveTraceState {
            last_block_end: 0,
            edges: HashMap::new(),
            edge_count: 0,
        });
        let ud = lt.as_mut() as *mut LiveTraceState as *mut c_void;
        if let Ok(hh) = uc.hook_add_block(cb_live_spec_block, ud, 1, 0) {
            let _ = uc.emu_start(cfg.entry_pc, sentinel, 0, 5_000_000);
            let _ = uc.hook_del(hh);
        }
        for (from, tos) in lt.edges {
            cfg.trace_edges.entry(from).or_default().extend(tos);
        }
    }
    decompile_with_unicorn_verify(image, cfg)
}

/// Convenience helper for decompiling a raw ARM64 code buffer at `base_va`.
pub fn decompile_bytes(code: &[u8], base_va: u64, mut cfg: DecompileConfig) -> DecompileReport {
    let mut img = SharedImage::default();
    img.add_segment(
        base_va,
        align_up(code.len() as u64).max(PAGE_SIZE),
        UC_PROT_ALL,
        code.to_vec(),
    );
    if cfg.entry_pc == 0 {
        cfg.entry_pc = base_va;
    }
    cfg.base_va = base_va;
    decompile_with_unicorn_verify(Arc::new(img), cfg)
}
