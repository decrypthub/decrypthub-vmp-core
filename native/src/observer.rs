//! Four-Tier Native Observation Engine (L0 Bare Metal, L1 Heatmap/Jaccard/Watchpoints,
//! L2 Breakpoints/DHDB/TraceDB v6-compat/Dispatcher Loop Folding),
//! Multi-Core Parallel Differential Stage Locator (`diff_stages_parallel`),
//! and Automated White-Box AES-128 DFA Engine (`dfa_attack_aes128`).

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::os::raw::{c_int, c_void};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use crate::backend::{Arm64Gprs, BackendError, CpuBackend, Unicorn2Backend};
use crate::memory::{align_down, LayeredMemory, SharedImage, PAGE_SIZE};
use crate::unicorn_ffi::{
    arm64_x_reg, UcEngine, UcHook, UnicornApi, UC_ARM64_REG_PC, UC_ARM64_REG_X0, UC_PROT_READ,
    UC_PROT_WRITE,
};

// ============================================================================
// Runtime Low-Frequency Boundary Callbacks (Zero-Fallback Hybrid Execution!)
// ============================================================================

pub const CALLBACK_CONTINUE: c_int = 0;
pub const CALLBACK_STOP_OK: c_int = 1;
pub const CALLBACK_UNHANDLED: c_int = 2;

/// Extern C syscall callback: `(user_data, session_id, intno, svc_imm, regs_in_out[35]) -> action`.
/// `regs_in_out` layout: `[x0..x30 (0..31), sp (31), pc (32), nzcv (33), tpidr_el0 (34)]`.
pub type SyscallCallbackFn = extern "C" fn(
    user_data: *mut c_void,
    session_id: u64,
    intno: u32,
    svc_imm: u32,
    regs_in_out: *mut u64,
) -> c_int;

/// Extern C stub address-range callback: `(user_data, session_id, pc, regs_in_out[35]) -> action`.
pub type StubCallbackFn = extern "C" fn(
    user_data: *mut c_void,
    session_id: u64,
    pc: u64,
    regs_in_out: *mut u64,
) -> c_int;

/// Thread-local re-entrant callback context allowing callbacks to safely invoke
/// `dh_session_mem_read` / `dh_session_mem_write` / `dh_session_mmap` / `dh_session_reg_*`
/// without deadlocking the global session registry mutex.
#[derive(Clone, Copy)]
pub struct ActiveCallbackCtx {
    pub session_id: u64,
    pub api: &'static UnicornApi,
    pub uc: UcEngine,
    pub memory: *mut LayeredMemory,
    pub regs_buf: *mut [u64; 35],
}

thread_local! {
    static ACTIVE_CB_CTX: Cell<Option<ActiveCallbackCtx>> = const { Cell::new(None) };
}

pub fn active_callback_ctx(session_id: u64) -> Option<ActiveCallbackCtx> {
    ACTIVE_CB_CTX.with(|c| {
        let cur = c.get()?;
        if cur.session_id == session_id {
            Some(cur)
        } else {
            None
        }
    })
}

pub(crate) struct ActiveCallbackGuard {
    prev: Option<ActiveCallbackCtx>,
}

impl ActiveCallbackGuard {
    pub(crate) fn enter(ctx: ActiveCallbackCtx) -> Self {
        let prev = ACTIVE_CB_CTX.with(|c| c.replace(Some(ctx)));
        Self { prev }
    }
}

impl Drop for ActiveCallbackGuard {
    fn drop(&mut self) {
        ACTIVE_CB_CTX.with(|c| c.set(self.prev));
    }
}

#[derive(Debug, Clone)]
pub enum BoundaryStopReason {
    ResumeAt(u64),
    StopOk,
    Unhandled(String),
}

pub struct BoundaryHookState {
    pub api: &'static UnicornApi,
    pub session_id: u64,
    pub memory_ptr: *mut LayeredMemory,
    pub active: bool,
    pub allow_intr: bool,
    pub until_pc: u64,
    pub syscall_cb: Option<SyscallCallbackFn>,
    pub syscall_ud: *mut c_void,
    pub stub_cb: Option<StubCallbackFn>,
    pub stub_ud: *mut c_void,
    pub stub_lo: u64,
    pub stub_hi: u64,
    pub syscall_callbacks_invoked: u64,
    pub stub_callbacks_invoked: u64,
    pub pending_stop: Option<BoundaryStopReason>,
}

unsafe impl Send for BoundaryHookState {}

/// Manages persistent low-frequency syscall (`UC_HOOK_INTR`) and address-range stub
/// (`UC_HOOK_CODE[stub_lo, stub_hi]`) hooks for a `NativeSession`.
pub struct BoundaryManager {
    pub state: Box<BoundaryHookState>,
    intr_hook: Option<UcHook>,
    stub_hook: Option<UcHook>,
}

unsafe impl Send for BoundaryManager {}

impl BoundaryManager {
    pub fn new(api: &'static UnicornApi) -> Self {
        Self {
            state: Box::new(BoundaryHookState {
                api,
                session_id: 0,
                memory_ptr: std::ptr::null_mut(),
                active: false,
                allow_intr: true,
                until_pc: 0,
                syscall_cb: None,
                syscall_ud: std::ptr::null_mut(),
                stub_cb: None,
                stub_ud: std::ptr::null_mut(),
                stub_lo: 0,
                stub_hi: 0,
                syscall_callbacks_invoked: 0,
                stub_callbacks_invoked: 0,
                pending_stop: None,
            }),
            intr_hook: None,
            stub_hook: None,
        }
    }

    pub fn has_any(&self) -> bool {
        self.state.syscall_cb.is_some() || self.state.stub_cb.is_some()
    }

    pub fn set_syscall_callback(
        &mut self,
        backend: &mut Unicorn2Backend,
        cb: Option<SyscallCallbackFn>,
        user_data: *mut c_void,
    ) -> Result<(), BackendError> {
        self.state.syscall_cb = cb;
        self.state.syscall_ud = user_data;
        if cb.is_some() {
            if self.intr_hook.is_none() {
                let ud = self.state.as_mut() as *mut BoundaryHookState as *mut c_void;
                let hh = backend.hook_add_intr(cb_boundary_intr, ud)?;
                self.intr_hook = Some(hh);
            }
        } else if let Some(hh) = self.intr_hook.take() {
            let _ = backend.hook_del(hh);
        }
        Ok(())
    }

    pub fn set_stub_callback(
        &mut self,
        backend: &mut Unicorn2Backend,
        stub_lo: u64,
        stub_hi: u64,
        cb: Option<StubCallbackFn>,
        user_data: *mut c_void,
    ) -> Result<(), BackendError> {
        if let Some(hh) = self.stub_hook.take() {
            let _ = backend.hook_del(hh);
        }
        self.state.stub_cb = cb;
        self.state.stub_ud = user_data;
        self.state.stub_lo = stub_lo;
        self.state.stub_hi = stub_hi;
        if cb.is_some() && stub_lo <= stub_hi {
            let ud = self.state.as_mut() as *mut BoundaryHookState as *mut c_void;
            let hh = backend.hook_add_code(cb_boundary_stub, ud, stub_lo, stub_hi)?;
            self.stub_hook = Some(hh);
            let _ = backend.remove_tb_cache(stub_lo, stub_hi.saturating_add(4));
            let _ = backend.flush_tb();
        } else {
            let _ = backend.flush_tb();
        }
        Ok(())
    }

    pub fn detach(&mut self, backend: &mut Unicorn2Backend) {
        self.state.active = false;
        if let Some(hh) = self.intr_hook.take() {
            let _ = backend.hook_del(hh);
        }
        if let Some(hh) = self.stub_hook.take() {
            let _ = backend.hook_del(hh);
        }
    }

    pub fn begin_run(&mut self, session_id: u64, memory: *mut LayeredMemory, until_pc: u64) {
        self.state.session_id = session_id;
        self.state.memory_ptr = memory;
        self.state.until_pc = until_pc;
        self.state.syscall_callbacks_invoked = 0;
        self.state.stub_callbacks_invoked = 0;
        self.state.pending_stop = None;
        self.state.allow_intr = true;
        self.state.active = self.has_any();
    }

    pub fn begin_run_stub_only(&mut self, session_id: u64, memory: *mut LayeredMemory, until_pc: u64) {
        self.state.session_id = session_id;
        self.state.memory_ptr = memory;
        self.state.until_pc = until_pc;
        self.state.syscall_callbacks_invoked = 0;
        self.state.stub_callbacks_invoked = 0;
        self.state.pending_stop = None;
        self.state.allow_intr = false;
        self.state.active = self.state.stub_cb.is_some();
    }

    pub fn end_run(&mut self) -> (u64, u64) {
        self.state.active = false;
        self.state.memory_ptr = std::ptr::null_mut();
        (
            self.state.syscall_callbacks_invoked,
            self.state.stub_callbacks_invoked,
        )
    }
}

extern "C" fn cb_boundary_intr(uc: UcEngine, intno: u32, user_data: *mut c_void) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut BoundaryHookState) };
    if !st.active || !st.allow_intr || intno != 2 {
        return;
    }
    let Some(cb) = st.syscall_cb else {
        return;
    };

    let mut regs = [0u64; 35];
    let _ = unsafe { Unicorn2Backend::read_gprs_batch_raw(st.api, uc, &mut regs) };
    let orig_pc = regs[32];

    // Extract 16-bit SVC immediate (`SVC #0` -> 0, `SVC #0x80` -> 0x80).
    // In Unicorn 2 ARM64, PC inside EXCP_SWI already points to `svc_pc + 4`.
    let mut svc_imm: u32 = 0;
    let mut insn_bytes = [0u8; 4];
    if unsafe { (st.api.uc_mem_read)(uc, orig_pc.wrapping_sub(4), insn_bytes.as_mut_ptr(), 4) } == 0
    {
        let w = u32::from_le_bytes(insn_bytes);
        if (w & 0xFFE0_001F) == 0xD400_0001 {
            svc_imm = (w >> 5) & 0xFFFF;
        }
    } else if unsafe { (st.api.uc_mem_read)(uc, orig_pc, insn_bytes.as_mut_ptr(), 4) } == 0 {
        let w = u32::from_le_bytes(insn_bytes);
        if (w & 0xFFE0_001F) == 0xD400_0001 {
            svc_imm = (w >> 5) & 0xFFFF;
        }
    }

    let action = {
        let _guard = ActiveCallbackGuard::enter(ActiveCallbackCtx {
            session_id: st.session_id,
            api: st.api,
            uc,
            memory: st.memory_ptr,
            regs_buf: &mut regs as *mut [u64; 35],
        });
        cb(st.syscall_ud, st.session_id, intno, svc_imm, regs.as_mut_ptr())
    };
    st.syscall_callbacks_invoked += 1;

    let _ = unsafe { Unicorn2Backend::write_gprs_raw(st.api, uc, &regs) };
    match action {
        CALLBACK_CONTINUE => {
            st.pending_stop = Some(BoundaryStopReason::ResumeAt(regs[32]));
            let _ = unsafe { (st.api.uc_emu_stop)(uc) };
        }
        CALLBACK_STOP_OK => {
            st.pending_stop = Some(BoundaryStopReason::StopOk);
            let _ = unsafe { (st.api.uc_emu_stop)(uc) };
        }
        _ => {
            st.pending_stop = Some(BoundaryStopReason::Unhandled(format!(
                "UC_ERR_EXCEPTION: unhandled syscall (intno={}, svc_imm={:#x}, x8={}, pc={:#x})",
                intno, svc_imm, regs[8], orig_pc
            )));
            let _ = unsafe { (st.api.uc_emu_stop)(uc) };
        }
    }
}

extern "C" fn cb_boundary_stub(uc: UcEngine, address: u64, _size: u32, user_data: *mut c_void) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut BoundaryHookState) };
    if !st.active {
        return;
    }
    let Some(cb) = st.stub_cb else {
        return;
    };

    let mut regs = [0u64; 35];
    let _ = unsafe { Unicorn2Backend::read_gprs_batch_raw(st.api, uc, &mut regs) };
    regs[32] = address;

    let action = {
        let _guard = ActiveCallbackGuard::enter(ActiveCallbackCtx {
            session_id: st.session_id,
            api: st.api,
            uc,
            memory: st.memory_ptr,
            regs_buf: &mut regs as *mut [u64; 35],
        });
        cb(st.stub_ud, st.session_id, address, regs.as_mut_ptr())
    };
    st.stub_callbacks_invoked += 1;

    match action {
        CALLBACK_CONTINUE => {
            let new_pc = regs[32];
            if new_pc == address {
                // Handler left PC unchanged: write back mutated GPRs and let instruction run normally.
                let _ = unsafe { Unicorn2Backend::write_gprs_no_pc_raw(st.api, uc, &regs) };
            } else if new_pc == regs[30] {
                // Fast return to LR: if stub slot contains real ARM64 `RET` (0xD65F03C0),
                // write non-PC regs and let the hardware RET transfer control with ZERO emu_stop!
                let mut insn_bytes = [0u8; 4];
                let is_ret = unsafe {
                    (st.api.uc_mem_read)(uc, address, insn_bytes.as_mut_ptr(), 4) == 0
                        && u32::from_le_bytes(insn_bytes) == 0xD65F_03C0
                };
                if is_ret {
                    let _ = unsafe { Unicorn2Backend::write_gprs_no_pc_raw(st.api, uc, &regs) };
                } else {
                    let _ = unsafe { Unicorn2Backend::write_gprs_raw(st.api, uc, &regs) };
                    st.pending_stop = Some(BoundaryStopReason::ResumeAt(new_pc));
                    let _ = unsafe { (st.api.uc_emu_stop)(uc) };
                }
            } else {
                // Trampoline / redirected control transfer (`new_pc != lr`):
                // stop Unicorn cleanly and let outer Rust loop resume from `new_pc`!
                let _ = unsafe { Unicorn2Backend::write_gprs_raw(st.api, uc, &regs) };
                st.pending_stop = Some(BoundaryStopReason::ResumeAt(new_pc));
                let _ = unsafe { (st.api.uc_emu_stop)(uc) };
            }
        }
        CALLBACK_STOP_OK => {
            let _ = unsafe { Unicorn2Backend::write_gprs_raw(st.api, uc, &regs) };
            st.pending_stop = Some(BoundaryStopReason::StopOk);
            let _ = unsafe { (st.api.uc_emu_stop)(uc) };
        }
        _ => {
            let _ = unsafe { Unicorn2Backend::write_gprs_raw(st.api, uc, &regs) };
            st.pending_stop = Some(BoundaryStopReason::Unhandled(format!(
                "UC_ERR_EXCEPTION: unhandled stub at pc={:#x} (x0={:#x}, lr={:#x})",
                address, regs[0], regs[30]
            )));
            let _ = unsafe { (st.api.uc_emu_stop)(uc) };
        }
    }
}

/// Shared outer execution loop handling seamless zero-corruption resumption across
/// syscall (`UC_HOOK_INTR`) and stub (`UC_HOOK_CODE[lo,hi]`) boundary callbacks.
fn emu_start_boundary_loop(
    backend: &mut Unicorn2Backend,
    mut boundary: Option<&mut BoundaryManager>,
    entry: u64,
    until: u64,
    timeout_us: u64,
    max_insns: u64,
) -> Result<(), String> {
    let mut cur_pc = entry;
    let mut resumes = 0u64;
    let max_resumes = if max_insns > 0 {
        max_insns.max(1024)
    } else {
        10_000_000
    };
    loop {
        if until != 0 && cur_pc == until {
            let _ = backend.reg_write_u64(UC_ARM64_REG_PC, until);
            return Ok(());
        }
        if let Some(bm) = boundary.as_deref_mut() {
            bm.state.pending_stop = None;
            bm.state.until_pc = until;
        }
        let res = backend.emu_start(cur_pc, until, timeout_us, max_insns as usize);
        if let Some(bm) = boundary.as_deref_mut() {
            if let Some(stop) = bm.state.pending_stop.take() {
                match stop {
                    BoundaryStopReason::StopOk => return Ok(()),
                    BoundaryStopReason::Unhandled(msg) => return Err(msg),
                    BoundaryStopReason::ResumeAt(next_pc) => {
                        resumes += 1;
                        if resumes > max_resumes {
                            return Err("boundary callback resume limit exceeded".to_string());
                        }
                        cur_pc = next_pc;
                        continue;
                    }
                }
            }
        }
        return res.map_err(|e| e.to_string());
    }
}

// ============================================================================
// L0 Bare-Metal Runner (Zero Hooks unless Boundary Callbacks Registered)
// ============================================================================

#[derive(Debug, Clone)]
pub struct L0RunResult {
    pub ok: bool,
    pub final_pc: u64,
    pub return_x0: u64,
    pub elapsed_ms: f64,
    pub syscall_callbacks_invoked: u64,
    pub stub_callbacks_invoked: u64,
    pub error: Option<String>,
}

pub fn run_l0(
    backend: &mut Unicorn2Backend,
    entry: u64,
    until: u64,
    max_insns: u64,
    timeout_us: u64,
) -> L0RunResult {
    run_l0_with_boundary(backend, None, entry, until, max_insns, timeout_us)
}

pub fn run_l0_with_boundary(
    backend: &mut Unicorn2Backend,
    mut boundary: Option<&mut BoundaryManager>,
    entry: u64,
    until: u64,
    max_insns: u64,
    timeout_us: u64,
) -> L0RunResult {
    let t0 = Instant::now();
    let res = emu_start_boundary_loop(
        backend,
        boundary.as_deref_mut(),
        entry,
        until,
        timeout_us,
        max_insns,
    );
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let final_pc = backend.reg_read_u64(UC_ARM64_REG_PC).unwrap_or(0);
    let return_x0 = backend.reg_read_u64(UC_ARM64_REG_X0).unwrap_or(0);
    let (sc_cnt, st_cnt) = boundary
        .map(|bm| {
            (
                bm.state.syscall_callbacks_invoked,
                bm.state.stub_callbacks_invoked,
            )
        })
        .unwrap_or((0, 0));
    match res {
        Ok(()) => L0RunResult {
            ok: true,
            final_pc,
            return_x0,
            elapsed_ms,
            syscall_callbacks_invoked: sc_cnt,
            stub_callbacks_invoked: st_cnt,
            error: None,
        },
        Err(e) => L0RunResult {
            ok: false,
            final_pc,
            return_x0,
            elapsed_ms,
            syscall_callbacks_invoked: sc_cnt,
            stub_callbacks_invoked: st_cnt,
            error: Some(e),
        },
    }
}

// ============================================================================
// L1 Native Bounded Edge Table (< 16 MB RAM) + Jaccard Phase Segmentation + Watchpoints
// ============================================================================

pub const MAX_EDGE_TABLE_ENTRIES: usize = 65_536;
const EDGE_TABLE_SLOTS: usize = 131_072; // Power of 2, 50% max load -> 131072 * 40B = 5.24 MB!
const EDGE_TABLE_MASK: usize = EDGE_TABLE_SLOTS - 1;

#[derive(Debug, Clone, Copy, Default)]
pub struct EdgeEntry {
    pub from_pc: u64,
    pub to_pc: u64,
    pub hits: u64,
    pub first_seq: u64,
    pub last_seq: u64,
}

/// Flat open-addressed bounded native edge hash table (~5.2 MB, zero per-hit heap allocations).
pub struct BoundedEdgeTable {
    slots: Vec<EdgeEntry>,
    pub count: usize,
    pub overflow_drops: u64,
}

impl BoundedEdgeTable {
    pub fn new() -> Self {
        Self {
            slots: vec![EdgeEntry::default(); EDGE_TABLE_SLOTS],
            count: 0,
            overflow_drops: 0,
        }
    }

    #[inline]
    fn hash_edge(from_pc: u64, to_pc: u64) -> usize {
        let mut h = from_pc.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        h ^= to_pc.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h ^= h >> 30;
        h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
        (h ^ (h >> 31)) as usize
    }

    #[inline]
    pub fn record(&mut self, from_pc: u64, to_pc: u64, seq: u64) {
        if from_pc == 0 && to_pc == 0 {
            return;
        }
        let mut idx = Self::hash_edge(from_pc, to_pc) & EDGE_TABLE_MASK;
        loop {
            let slot = &mut self.slots[idx];
            if slot.hits == 0 {
                if self.count >= MAX_EDGE_TABLE_ENTRIES {
                    self.overflow_drops += 1;
                    return;
                }
                slot.from_pc = from_pc;
                slot.to_pc = to_pc;
                slot.hits = 1;
                slot.first_seq = seq;
                slot.last_seq = seq;
                self.count += 1;
                return;
            }
            if slot.from_pc == from_pc && slot.to_pc == to_pc {
                slot.hits += 1;
                slot.last_seq = seq;
                return;
            }
            idx = (idx + 1) & EDGE_TABLE_MASK;
        }
    }

    pub fn entries(&self) -> Vec<EdgeEntry> {
        let mut out = Vec::with_capacity(self.count);
        for s in &self.slots {
            if s.hits > 0 {
                out.push(*s);
            }
        }
        out
    }

    pub fn ram_bytes(&self) -> usize {
        self.slots.capacity() * std::mem::size_of::<EdgeEntry>()
    }
}

#[derive(Debug, Clone)]
pub struct WatchRange {
    pub begin: u64,
    pub end: u64,
    pub read: bool,
    pub write: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct WatchEvent {
    pub seq: u64,
    pub pc: u64,
    pub addr: u64,
    pub size: u32,
    pub value: u64,
    pub is_write: bool,
}

#[derive(Debug, Clone)]
pub struct PhaseSegment {
    pub phase_index: usize,
    pub start_block_seq: u64,
    pub end_block_seq: u64,
    pub start_insn_est: u64,
    pub end_insn_est: u64,
    pub unique_pcs: usize,
    pub jaccard_from_prev: f64,
    pub top_pc: u64,
}

#[derive(Debug, Clone)]
pub struct L1Config {
    pub entry: u64,
    pub until: u64,
    pub max_insns: u64,
    pub timeout_us: u64,
    pub chunk_insns: u64,
    pub bucket_blocks: u64,
    pub jaccard_threshold: f64,
    pub watch_ranges: Vec<WatchRange>,
    pub max_watch_events: usize,
}

impl Default for L1Config {
    fn default() -> Self {
        Self {
            entry: 0,
            until: 0,
            max_insns: 100_000_000,
            timeout_us: 0,
            chunk_insns: 0,
            bucket_blocks: 4096,
            jaccard_threshold: 0.35,
            watch_ranges: Vec::new(),
            max_watch_events: 16_384,
        }
    }
}

#[derive(Debug, Clone)]
pub struct L1Report {
    pub ok: bool,
    pub final_pc: u64,
    pub return_x0: u64,
    pub elapsed_ms: f64,
    pub total_blocks: u64,
    pub total_insns_est: u64,
    pub unique_edges: usize,
    pub overflow_drops: u64,
    pub edge_table_ram_bytes: usize,
    pub top_edges: Vec<EdgeEntry>,
    pub all_edges: Vec<EdgeEntry>,
    pub phases: Vec<PhaseSegment>,
    pub watch_events: Vec<WatchEvent>,
    pub syscall_callbacks_invoked: u64,
    pub stub_callbacks_invoked: u64,
    pub error: Option<String>,
}

struct L1HookState {
    api: &'static UnicornApi,
    edges: BoundedEdgeTable,
    last_block_end: u64,
    total_blocks: u64,
    total_insns_est: u64,
    // Jaccard time-bucket state
    bucket_blocks: u64,
    jaccard_threshold: f64,
    cur_bucket_start_block: u64,
    cur_bucket_start_insn: u64,
    cur_bucket_pcs: HashSet<u64>,
    cur_bucket_top_pc: u64,
    prev_bucket_pcs: Option<HashSet<u64>>,
    phases: Vec<PhaseSegment>,
    // Watchpoint events
    watch_events: Vec<WatchEvent>,
    max_watch_events: usize,
}

impl L1HookState {
    #[inline]
    fn flush_bucket(&mut self) {
        if self.cur_bucket_pcs.is_empty() {
            return;
        }
        let jaccard = if let Some(prev) = &self.prev_bucket_pcs {
            let inter = self
                .cur_bucket_pcs
                .iter()
                .filter(|pc| prev.contains(pc))
                .count();
            let union = prev.len() + self.cur_bucket_pcs.len() - inter;
            if union == 0 {
                1.0
            } else {
                inter as f64 / union as f64
            }
        } else {
            0.0
        };

        let start_new_phase =
            self.phases.is_empty() || jaccard < self.jaccard_threshold;
        if start_new_phase {
            let idx = self.phases.len();
            self.phases.push(PhaseSegment {
                phase_index: idx,
                start_block_seq: self.cur_bucket_start_block,
                end_block_seq: self.total_blocks,
                start_insn_est: self.cur_bucket_start_insn,
                end_insn_est: self.total_insns_est,
                unique_pcs: self.cur_bucket_pcs.len(),
                jaccard_from_prev: jaccard,
                top_pc: self.cur_bucket_top_pc,
            });
        } else if let Some(last) = self.phases.last_mut() {
            last.end_block_seq = self.total_blocks;
            last.end_insn_est = self.total_insns_est;
            last.unique_pcs = last.unique_pcs.max(self.cur_bucket_pcs.len());
        }

        let mut next_prev = HashSet::new();
        std::mem::swap(&mut next_prev, &mut self.cur_bucket_pcs);
        self.prev_bucket_pcs = Some(next_prev);
        self.cur_bucket_start_block = self.total_blocks;
        self.cur_bucket_start_insn = self.total_insns_est;
        self.cur_bucket_top_pc = 0;
    }
}

extern "C" fn cb_l1_block(_uc: UcEngine, address: u64, size: u32, user_data: *mut c_void) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut L1HookState) };
    let seq = st.total_blocks;
    if st.last_block_end != 0 {
        st.edges.record(st.last_block_end, address, seq);
    }
    let insns = (size / 4).max(1) as u64;
    st.total_blocks += 1;
    st.total_insns_est += insns;
    // Last instruction address inside this basic block
    st.last_block_end = address.saturating_add((size.saturating_sub(4)) as u64);

    if st.bucket_blocks > 0 {
        if st.cur_bucket_pcs.len() < 2048 {
            st.cur_bucket_pcs.insert(address);
        }
        if st.cur_bucket_top_pc == 0 {
            st.cur_bucket_top_pc = address;
        }
        if (st.total_blocks - st.cur_bucket_start_block) >= st.bucket_blocks {
            st.flush_bucket();
        }
    }
}

extern "C" fn cb_l1_watch_read(
    uc: UcEngine,
    _access: c_int,
    address: u64,
    size: c_int,
    value: i64,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut L1HookState) };
    if st.watch_events.len() < st.max_watch_events {
        let pc = unsafe { Unicorn2Backend::read_pc_raw(st.api, uc) };
        st.watch_events.push(WatchEvent {
            seq: st.total_insns_est,
            pc,
            addr: address,
            size: size.max(0) as u32,
            value: value as u64,
            is_write: false,
        });
    }
}

extern "C" fn cb_l1_watch_write(
    uc: UcEngine,
    _access: c_int,
    address: u64,
    size: c_int,
    value: i64,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut L1HookState) };
    if st.watch_events.len() < st.max_watch_events {
        let pc = unsafe { Unicorn2Backend::read_pc_raw(st.api, uc) };
        st.watch_events.push(WatchEvent {
            seq: st.total_insns_est,
            pc,
            addr: address,
            size: size.max(0) as u32,
            value: value as u64,
            is_write: true,
        });
    }
}

pub fn run_l1(backend: &mut Unicorn2Backend, cfg: &L1Config) -> Result<L1Report, BackendError> {
    run_l1_with_boundary(backend, None, cfg)
}

pub fn run_l1_with_boundary(
    backend: &mut Unicorn2Backend,
    mut boundary: Option<&mut BoundaryManager>,
    cfg: &L1Config,
) -> Result<L1Report, BackendError> {
    let mut state = Box::new(L1HookState {
        api: backend.api(),
        edges: BoundedEdgeTable::new(),
        last_block_end: 0,
        total_blocks: 0,
        total_insns_est: 0,
        bucket_blocks: cfg.bucket_blocks,
        jaccard_threshold: cfg.jaccard_threshold,
        cur_bucket_start_block: 0,
        cur_bucket_start_insn: 0,
        cur_bucket_pcs: HashSet::with_capacity(512),
        cur_bucket_top_pc: 0,
        prev_bucket_pcs: None,
        phases: Vec::new(),
        watch_events: Vec::new(),
        max_watch_events: cfg.max_watch_events,
    });
    let ud = state.as_mut() as *mut L1HookState as *mut c_void;
    let h_blk = backend.hook_add_block(cb_l1_block, ud, 1, 0)?;
    let mut watch_hooks = Vec::new();
    for wr in &cfg.watch_ranges {
        if wr.read {
            if let Ok(h) = backend.hook_add_mem_read(cb_l1_watch_read, ud, wr.begin, wr.end) {
                watch_hooks.push(h);
            }
        }
        if wr.write {
            if let Ok(h) = backend.hook_add_mem_write(cb_l1_watch_write, ud, wr.begin, wr.end) {
                watch_hooks.push(h);
            }
        }
    }

    // Flush TB so Unicorn re-translates any cached unhooked TBs with the new block/watch hooks!
    let _ = backend.flush_tb();
    let t0 = Instant::now();
    let mut run_err: Option<String> = None;

    if cfg.chunk_insns > 0 && cfg.max_insns > 0 {
        let mut cur_pc = cfg.entry;
        let mut executed_budget = 0u64;
        while executed_budget < cfg.max_insns && cur_pc != cfg.until {
            let step = cfg.chunk_insns.min(cfg.max_insns - executed_budget);
            match emu_start_boundary_loop(
                backend,
                boundary.as_deref_mut(),
                cur_pc,
                cfg.until,
                cfg.timeout_us,
                step,
            ) {
                Ok(()) => {
                    executed_budget += step;
                    cur_pc = backend.reg_read_u64(UC_ARM64_REG_PC).unwrap_or(cfg.until);
                    if cur_pc == cfg.until {
                        break;
                    }
                }
                Err(e) => {
                    run_err = Some(e);
                    break;
                }
            }
        }
    } else if let Err(e) = emu_start_boundary_loop(
        backend,
        boundary.as_deref_mut(),
        cfg.entry,
        cfg.until,
        cfg.timeout_us,
        cfg.max_insns,
    ) {
        run_err = Some(e);
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let _ = backend.hook_del(h_blk);
    for h in watch_hooks {
        let _ = backend.hook_del(h);
    }
    let _ = backend.flush_tb();

    state.flush_bucket();

    let final_pc = backend.reg_read_u64(UC_ARM64_REG_PC).unwrap_or(0);
    let return_x0 = backend.reg_read_u64(UC_ARM64_REG_X0).unwrap_or(0);

    let mut all_edges = state.edges.entries();
    all_edges.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.from_pc.cmp(&b.from_pc)));
    let top_edges = all_edges.iter().take(64).copied().collect();
    let (sc_cnt, st_cnt) = boundary
        .map(|bm| {
            (
                bm.state.syscall_callbacks_invoked,
                bm.state.stub_callbacks_invoked,
            )
        })
        .unwrap_or((0, 0));

    Ok(L1Report {
        ok: run_err.is_none(),
        final_pc,
        return_x0,
        elapsed_ms,
        total_blocks: state.total_blocks,
        total_insns_est: state.total_insns_est,
        unique_edges: state.edges.count,
        overflow_drops: state.edges.overflow_drops,
        edge_table_ram_bytes: state.edges.ram_bytes(),
        top_edges,
        all_edges,
        phases: state.phases,
        watch_events: state.watch_events,
        syscall_callbacks_invoked: sc_cnt,
        stub_callbacks_invoked: st_cnt,
        error: run_err,
    })
}

// ============================================================================
// L2 Breakpoints, Compact Binary DHDB, TraceDB v6-compat, Dispatcher + Loop Folding
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegCondOp {
    Eq,
    Ne,
    Lt,
    Gt,
}

#[derive(Debug, Clone, Copy)]
pub struct RegCondition {
    pub reg_index: usize, // 0..=30 -> X0..X30
    pub op: RegCondOp,
    pub value: u64,
}

#[derive(Debug, Clone)]
pub struct BreakpointSpec {
    pub addr: u64,
    pub hit_count: u64, // 0 or 1 = first hit
    pub cond: Option<RegCondition>,
    pub stop_on_hit: bool,
}

#[derive(Debug, Clone)]
pub struct BreakpointHit {
    pub addr: u64,
    pub hit_num: u64,
    pub seq: u64,
    pub gprs: Arm64Gprs,
}

#[derive(Debug, Clone)]
pub struct DispatcherSnapshot {
    pub seq: u64,
    pub dispatch_pc: u64,
    pub target_pc: u64,
    pub gprs: Arm64Gprs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FoldedToken {
    Single(u64),
    Loop { pattern: Vec<u64>, repeat: usize },
}

/// Generalized O(N) loop folder supporting arbitrary loop periods up to `max_period` (up to 4096!).
pub fn fold_loops_generalized(seq: &[u64], max_period: usize) -> Vec<FoldedToken> {
    let max_p = max_period.clamp(1, 4096);
    let n = seq.len();
    let mut out = Vec::new();
    let mut i = 0usize;

    // Position index of upcoming occurrences makes large-period detection O(N) on average!
    let mut positions: HashMap<u64, Vec<usize>> = HashMap::new();
    for (idx, &v) in seq.iter().enumerate() {
        positions.entry(v).or_default().push(idx);
    }

    while i < n {
        let mut best_p = 0usize;
        let mut best_rep = 1usize;
        let mut best_cover = 0usize;

        if let Some(pos_list) = positions.get(&seq[i]) {
            // Binary search first occurrence strictly after i
            let start_pos = pos_list.partition_point(|&p| p <= i);
            for &next_idx in &pos_list[start_pos..] {
                let p = next_idx - i;
                if p > max_p {
                    break;
                }
                if i + 2 * p > n {
                    break;
                }
                // Quick check first repeat
                if seq[i..i + p] == seq[i + p..i + 2 * p] {
                    let mut rep = 2usize;
                    while i + (rep + 1) * p <= n
                        && seq[i..i + p] == seq[i + rep * p..i + (rep + 1) * p]
                    {
                        rep += 1;
                    }
                    let cover = rep * p;
                    if cover > best_cover || (cover == best_cover && p < best_p) {
                        best_p = p;
                        best_rep = rep;
                        best_cover = cover;
                    }
                }
            }
        }

        if best_p > 0 && best_rep >= 2 {
            out.push(FoldedToken::Loop {
                pattern: seq[i..i + best_p].to_vec(),
                repeat: best_rep,
            });
            i += best_rep * best_p;
        } else {
            out.push(FoldedToken::Single(seq[i]));
            i += 1;
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct L2Config {
    pub entry: u64,
    pub until: u64,
    pub max_insns: u64,
    pub timeout_us: u64,
    pub breakpoints: Vec<BreakpointSpec>,
    pub watch_ranges: Vec<WatchRange>,
    pub dispatcher_pcs: Vec<u64>,
    pub max_dispatcher_snapshots: usize,
    pub max_loop_period: usize,
    pub module_base: u64,
    pub module_end: u64,
    pub tracedb_out_dir: Option<String>,
    pub dhdb_out_path: Option<String>,
}

impl Default for L2Config {
    fn default() -> Self {
        Self {
            entry: 0,
            until: 0,
            max_insns: 10_000_000,
            timeout_us: 0,
            breakpoints: Vec::new(),
            watch_ranges: Vec::new(),
            dispatcher_pcs: Vec::new(),
            max_dispatcher_snapshots: 4096,
            max_loop_period: 4096,
            module_base: 0,
            module_end: 0,
            tracedb_out_dir: None,
            dhdb_out_path: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct L2Report {
    pub ok: bool,
    pub final_pc: u64,
    pub return_x0: u64,
    pub elapsed_ms: f64,
    pub total_blocks: u64,
    pub total_insns_est: u64,
    pub unique_edges: usize,
    pub unique_pcs: usize,
    pub breakpoint_hits: Vec<BreakpointHit>,
    pub watch_events: Vec<WatchEvent>,
    pub dispatcher_snapshots: Vec<DispatcherSnapshot>,
    pub folded_dispatch_sequence: Vec<FoldedToken>,
    pub tracedb_dir: Option<String>,
    pub dhdb_path: Option<String>,
    pub dhdb_bytes: usize,
    pub syscall_callbacks_invoked: u64,
    pub stub_callbacks_invoked: u64,
    pub error: Option<String>,
}

struct L2HookState {
    api: &'static UnicornApi,
    edges: BoundedEdgeTable,
    unique_pcs: HashSet<u64>,
    last_block_end: u64,
    total_blocks: u64,
    total_insns_est: u64,
    // Breakpoints
    bp_specs: Vec<BreakpointSpec>,
    bp_counters: Vec<u64>,
    bp_hits: Vec<BreakpointHit>,
    // Watchpoints
    watch_events: Vec<WatchEvent>,
    // Dispatcher snapshots
    dispatcher_set: HashSet<u64>,
    pending_disp_idx: Option<usize>,
    disp_snapshots: Vec<DispatcherSnapshot>,
    max_disp_snapshots: usize,
}

extern "C" fn cb_l2_block(_uc: UcEngine, address: u64, size: u32, user_data: *mut c_void) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut L2HookState) };
    if let Some(didx) = st.pending_disp_idx.take() {
        if let Some(snap) = st.disp_snapshots.get_mut(didx) {
            snap.target_pc = address;
        }
    }
    let seq = st.total_blocks;
    if st.last_block_end != 0 {
        st.edges.record(st.last_block_end, address, seq);
    }
    if st.unique_pcs.len() < 2_000_000 {
        st.unique_pcs.insert(address);
    }
    let insns = (size / 4).max(1) as u64;
    st.total_blocks += 1;
    st.total_insns_est += insns;
    st.last_block_end = address.saturating_add((size.saturating_sub(4)) as u64);
}

extern "C" fn cb_l2_bp(uc: UcEngine, address: u64, _size: u32, user_data: *mut c_void) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut L2HookState) };
    for i in 0..st.bp_specs.len() {
        if st.bp_specs[i].addr != address {
            continue;
        }
        if let Some(cond) = st.bp_specs[i].cond {
            let mut val: u64 = 0;
            let reg_id = arm64_x_reg(cond.reg_index);
            let _ = unsafe {
                (st.api.uc_reg_read)(uc, reg_id, &mut val as *mut u64 as *mut c_void)
            };
            let matched = match cond.op {
                RegCondOp::Eq => val == cond.value,
                RegCondOp::Ne => val != cond.value,
                RegCondOp::Lt => val < cond.value,
                RegCondOp::Gt => val > cond.value,
            };
            if !matched {
                continue;
            }
        }
        st.bp_counters[i] += 1;
        let target_hit = st.bp_specs[i].hit_count.max(1);
        if st.bp_counters[i] >= target_hit {
            if let Ok(gprs) = unsafe { Unicorn2Backend::read_gprs_raw(st.api, uc) } {
                st.bp_hits.push(BreakpointHit {
                    addr: address,
                    hit_num: st.bp_counters[i],
                    seq: st.total_insns_est,
                    gprs,
                });
            }
            if st.bp_specs[i].stop_on_hit {
                let _ = unsafe { (st.api.uc_emu_stop)(uc) };
            }
        }
    }
}

extern "C" fn cb_l2_dispatcher(uc: UcEngine, address: u64, _size: u32, user_data: *mut c_void) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut L2HookState) };
    if st.disp_snapshots.len() >= st.max_disp_snapshots || !st.dispatcher_set.contains(&address) {
        return;
    }
    if let Ok(gprs) = unsafe { Unicorn2Backend::read_gprs_raw(st.api, uc) } {
        let idx = st.disp_snapshots.len();
        st.disp_snapshots.push(DispatcherSnapshot {
            seq: st.total_insns_est,
            dispatch_pc: address,
            target_pc: 0,
            gprs,
        });
        st.pending_disp_idx = Some(idx);
    }
}

extern "C" fn cb_l2_watch_read(
    uc: UcEngine,
    _access: c_int,
    address: u64,
    size: c_int,
    value: i64,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut L2HookState) };
    if st.watch_events.len() < 32_768 {
        let pc = unsafe { Unicorn2Backend::read_pc_raw(st.api, uc) };
        st.watch_events.push(WatchEvent {
            seq: st.total_insns_est,
            pc,
            addr: address,
            size: size.max(0) as u32,
            value: value as u64,
            is_write: false,
        });
    }
}

extern "C" fn cb_l2_watch_write(
    uc: UcEngine,
    _access: c_int,
    address: u64,
    size: c_int,
    value: i64,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut L2HookState) };
    if st.watch_events.len() < 32_768 {
        let pc = unsafe { Unicorn2Backend::read_pc_raw(st.api, uc) };
        st.watch_events.push(WatchEvent {
            seq: st.total_insns_est,
            pc,
            addr: address,
            size: size.max(0) as u32,
            value: value as u64,
            is_write: true,
        });
    }
}

#[inline]
fn encode_varint_u64(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

#[inline]
fn encode_zigzag_i64(v: i64, out: &mut Vec<u8>) {
    let zz = ((v << 1) ^ (v >> 63)) as u64;
    encode_varint_u64(zz, out);
}

#[inline]
pub fn decode_varint_u64(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() && shift < 64 {
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    Err("truncated varint in DHDB".to_string())
}

#[inline]
pub fn decode_zigzag_i64(buf: &[u8], pos: &mut usize) -> Result<i64, String> {
    let zz = decode_varint_u64(buf, pos)?;
    Ok(((zz >> 1) as i64) ^ (-((zz & 1) as i64)))
}

/// Encode compact binary `DHDB` (Delta + ZigZag + Varint encoded PCs & edges, ready for Zstd).
pub fn encode_dhdb_binary(module_base: u64, pcs: &[u64], edges: &[EdgeEntry]) -> Vec<u8> {
    let mut sorted_pcs = pcs.to_vec();
    sorted_pcs.sort_unstable();
    sorted_pcs.dedup();

    let mut out = Vec::with_capacity(32 + sorted_pcs.len() * 4 + edges.len() * 12);
    out.extend_from_slice(b"DHDB");
    out.extend_from_slice(&1u16.to_le_bytes()); // version 1
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&module_base.to_le_bytes());
    out.extend_from_slice(&(sorted_pcs.len() as u32).to_le_bytes());
    out.extend_from_slice(&(edges.len() as u32).to_le_bytes());

    let mut prev_pc = module_base;
    for &pc in &sorted_pcs {
        encode_zigzag_i64(pc.wrapping_sub(prev_pc) as i64, &mut out);
        prev_pc = pc;
    }

    let mut prev_from = module_base;
    let mut prev_to = module_base;
    for e in edges {
        encode_zigzag_i64(e.from_pc.wrapping_sub(prev_from) as i64, &mut out);
        encode_zigzag_i64(e.to_pc.wrapping_sub(prev_to) as i64, &mut out);
        encode_varint_u64(e.hits, &mut out);
        encode_varint_u64(e.first_seq, &mut out);
        encode_varint_u64(e.last_seq.saturating_sub(e.first_seq), &mut out);
        prev_from = e.from_pc;
        prev_to = e.to_pc;
    }
    out
}

/// Decode compact binary `DHDB` back into `(module_base, pcs, edges)`.
pub fn decode_dhdb_binary(buf: &[u8]) -> Result<(u64, Vec<u64>, Vec<EdgeEntry>), String> {
    if buf.len() < 24 || &buf[0..4] != b"DHDB" {
        return Err("invalid DHDB magic".to_string());
    }
    let module_base = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    let pc_count = u32::from_le_bytes(buf[16..20].try_into().unwrap()) as usize;
    let edge_count = u32::from_le_bytes(buf[20..24].try_into().unwrap()) as usize;

    let mut pos = 24usize;
    let mut pcs = Vec::with_capacity(pc_count);
    let mut prev_pc = module_base;
    for _ in 0..pc_count {
        let delta = decode_zigzag_i64(buf, &mut pos)?;
        let pc = prev_pc.wrapping_add(delta as u64);
        pcs.push(pc);
        prev_pc = pc;
    }

    let mut edges = Vec::with_capacity(edge_count);
    let mut prev_from = module_base;
    let mut prev_to = module_base;
    for _ in 0..edge_count {
        let df = decode_zigzag_i64(buf, &mut pos)?;
        let dt = decode_zigzag_i64(buf, &mut pos)?;
        let hits = decode_varint_u64(buf, &mut pos)?;
        let first_seq = decode_varint_u64(buf, &mut pos)?;
        let span = decode_varint_u64(buf, &mut pos)?;
        let from_pc = prev_from.wrapping_add(df as u64);
        let to_pc = prev_to.wrapping_add(dt as u64);
        edges.push(EdgeEntry {
            from_pc,
            to_pc,
            hits,
            first_seq,
            last_seq: first_seq.saturating_add(span),
        });
        prev_from = from_pc;
        prev_to = to_pc;
    }
    Ok((module_base, pcs, edges))
}

/// Export exact `adh-tracedb/v6-compat` (`trace.row`, `flow.row`, `callgraph.row`, `manifest.json`)
/// directly from Rust at native speed.
pub fn export_tracedb_v6_compat(
    out_dir: &Path,
    module_base: u64,
    module_end: u64,
    pcs: &[u64],
    edges: &[EdgeEntry],
) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("create_dir_all failed: {}", e))?;

    let in_mod = |pc: u64| -> bool {
        module_base != 0 && pc >= module_base && (module_end == 0 || pc < module_end)
    };
    let rebase = |pc: u64| -> u64 {
        if in_mod(pc) {
            pc - module_base
        } else {
            pc
        }
    };

    // 1. trace.row
    let trace_path = out_dir.join("trace.row");
    {
        let mut sorted_pcs = pcs.to_vec();
        sorted_pcs.sort_unstable();
        sorted_pcs.dedup();
        let mut w = BufWriter::new(File::create(&trace_path).map_err(|e| e.to_string())?);
        for pc in &sorted_pcs {
            writeln!(w, "0x{:x}", rebase(*pc)).map_err(|e| e.to_string())?;
        }
    }

    // 2. flow.row + callgraph.row + dispatcher ranking
    let flow_path = out_dir.join("flow.row");
    let cg_path = out_dir.join("callgraph.row");
    let mut disp_hits: HashMap<u64, u64> = HashMap::new();
    let mut disp_targets: HashMap<u64, HashSet<u64>> = HashMap::new();
    let mut call_events = 0usize;

    {
        let mut fw = BufWriter::new(File::create(&flow_path).map_err(|e| e.to_string())?);
        let mut cw = BufWriter::new(File::create(&cg_path).map_err(|e| e.to_string())?);
        for e in edges {
            let f_off = rebase(e.from_pc);
            let t_off = rebase(e.to_pc);
            writeln!(
                fw,
                "{}\t0x{:x}\t0x{:x}\t0x{:x}\t0x{:x}\tedge\t{}",
                e.first_seq, e.from_pc, e.to_pc, f_off, t_off, e.hits
            )
            .map_err(|er| er.to_string())?;
            *disp_hits.entry(e.from_pc).or_insert(0) += e.hits;
            disp_targets.entry(e.from_pc).or_default().insert(e.to_pc);
            if module_base != 0 && in_mod(e.from_pc) != in_mod(e.to_pc) {
                let kind = if in_mod(e.from_pc) {
                    "external_call"
                } else {
                    "external_return"
                };
                writeln!(
                    cw,
                    "{{\"seq\":{},\"from\":\"0x{:x}\",\"to\":\"0x{:x}\",\"fromOff\":\"0x{:x}\",\"toOff\":\"0x{:x}\",\"kind\":\"{}\"}}",
                    e.first_seq, e.from_pc, e.to_pc, f_off, t_off, kind
                )
                .map_err(|er| er.to_string())?;
                call_events += 1;
            }
        }
    }

    let mut top_disps: Vec<(u64, u64, usize)> = disp_targets
        .iter()
        .filter_map(|(&pc, tset)| {
            let hits = disp_hits.get(&pc).copied().unwrap_or(0);
            if (hits >= 4 && tset.len() >= 3) || (hits >= 8 && tset.len() >= 2) {
                Some((pc, hits, tset.len()))
            } else {
                None
            }
        })
        .collect();
    top_disps.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.1.cmp(&a.1)));
    top_disps.truncate(8);

    // 3. manifest.json
    let manifest_path = out_dir.join("manifest.json");
    let mut mw = BufWriter::new(File::create(&manifest_path).map_err(|e| e.to_string())?);
    let mod_base_json = if module_base != 0 {
        format!("\"0x{:x}\"", module_base)
    } else {
        "null".to_string()
    };
    let mod_end_json = if module_end != 0 {
        format!("\"0x{:x}\"", module_end)
    } else {
        "null".to_string()
    };
    let disps_json: Vec<String> = top_disps
        .iter()
        .map(|(pc, hits, ut)| {
            format!(
                "{{\"pc\":\"0x{:x}\",\"hits\":{},\"uniqueTargets\":{}}}",
                pc, hits, ut
            )
        })
        .collect();
    let esc = |p: &Path| p.to_string_lossy().replace('\\', "\\\\");
    writeln!(
        mw,
        "{{\n  \"format\": \"adh-tracedb/v6-compat\",\n  \"engine\": \"dh_vmp_native\",\n  \"rebased\": {},\n  \"moduleBase\": {},\n  \"moduleEnd\": {},\n  \"totalRows\": {},\n  \"edgeCount\": {},\n  \"uniquePcs\": {},\n  \"callEvents\": {},\n  \"topDispatchers\": [{}],\n  \"files\": {{\n    \"trace\": \"{}\",\n    \"flow\": \"{}\",\n    \"callgraph\": \"{}\",\n    \"manifest\": \"{}\"\n  }}\n}}",
        module_base != 0,
        mod_base_json,
        mod_end_json,
        pcs.len(),
        edges.len(),
        pcs.len(),
        call_events,
        disps_json.join(", "),
        esc(&trace_path),
        esc(&flow_path),
        esc(&cg_path),
        esc(&manifest_path),
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn run_l2(backend: &mut Unicorn2Backend, cfg: &L2Config) -> Result<L2Report, BackendError> {
    run_l2_with_boundary(backend, None, cfg)
}

pub fn run_l2_with_boundary(
    backend: &mut Unicorn2Backend,
    mut boundary: Option<&mut BoundaryManager>,
    cfg: &L2Config,
) -> Result<L2Report, BackendError> {
    let mut state = Box::new(L2HookState {
        api: backend.api(),
        edges: BoundedEdgeTable::new(),
        unique_pcs: HashSet::with_capacity(4096),
        last_block_end: 0,
        total_blocks: 0,
        total_insns_est: 0,
        bp_specs: cfg.breakpoints.clone(),
        bp_counters: vec![0; cfg.breakpoints.len()],
        bp_hits: Vec::new(),
        watch_events: Vec::new(),
        dispatcher_set: cfg.dispatcher_pcs.iter().copied().collect(),
        pending_disp_idx: None,
        disp_snapshots: Vec::new(),
        max_disp_snapshots: cfg.max_dispatcher_snapshots,
    });
    let ud = state.as_mut() as *mut L2HookState as *mut c_void;
    let mut hooks = Vec::new();
    hooks.push(backend.hook_add_block(cb_l2_block, ud, 1, 0)?);

    // Targeted per-PC hooks (zero overhead on non-matching instructions!)
    let mut bp_addrs: HashSet<u64> = HashSet::new();
    for bp in &cfg.breakpoints {
        if bp_addrs.insert(bp.addr) {
            hooks.push(backend.hook_add_code(cb_l2_bp, ud, bp.addr, bp.addr)?);
        }
    }
    for &dpc in &cfg.dispatcher_pcs {
        hooks.push(backend.hook_add_code(cb_l2_dispatcher, ud, dpc, dpc)?);
    }
    for wr in &cfg.watch_ranges {
        if wr.read {
            hooks.push(backend.hook_add_mem_read(cb_l2_watch_read, ud, wr.begin, wr.end)?);
        }
        if wr.write {
            hooks.push(backend.hook_add_mem_write(cb_l2_watch_write, ud, wr.begin, wr.end)?);
        }
    }

    // Flush TB so newly attached L2 block/breakpoint/dispatcher hooks always trigger!
    let _ = backend.flush_tb();
    let t0 = Instant::now();
    let run_err = emu_start_boundary_loop(
        backend,
        boundary.as_deref_mut(),
        cfg.entry,
        cfg.until,
        cfg.timeout_us,
        cfg.max_insns,
    )
    .err();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    for h in hooks {
        let _ = backend.hook_del(h);
    }
    let _ = backend.flush_tb();

    let final_pc = backend.reg_read_u64(UC_ARM64_REG_PC).unwrap_or(0);
    let return_x0 = backend.reg_read_u64(UC_ARM64_REG_X0).unwrap_or(0);

    let mut edges = state.edges.entries();
    edges.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.first_seq.cmp(&b.first_seq)));
    let pcs: Vec<u64> = state.unique_pcs.iter().copied().collect();

    let mut tracedb_dir = None;
    if let Some(dir) = &cfg.tracedb_out_dir {
        if !dir.is_empty() {
            export_tracedb_v6_compat(Path::new(dir), cfg.module_base, cfg.module_end, &pcs, &edges)
                .map_err(BackendError::InvalidArg)?;
            tracedb_dir = Some(dir.clone());
        }
    }

    let mut dhdb_path = None;
    let mut dhdb_bytes = 0usize;
    if let Some(p) = &cfg.dhdb_out_path {
        if !p.is_empty() {
            let blob = encode_dhdb_binary(cfg.module_base, &pcs, &edges);
            dhdb_bytes = blob.len();
            if let Some(parent) = Path::new(p).parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(parent);
                }
            }
            fs::write(p, &blob).map_err(|e| BackendError::InvalidArg(e.to_string()))?;
            dhdb_path = Some(p.clone());
        }
    }

    let target_seq: Vec<u64> = state
        .disp_snapshots
        .iter()
        .map(|s| if s.target_pc != 0 { s.target_pc } else { s.dispatch_pc })
        .collect();
    let folded = fold_loops_generalized(&target_seq, cfg.max_loop_period);
    let (sc_cnt, st_cnt) = boundary
        .map(|bm| {
            (
                bm.state.syscall_callbacks_invoked,
                bm.state.stub_callbacks_invoked,
            )
        })
        .unwrap_or((0, 0));

    Ok(L2Report {
        ok: run_err.is_none(),
        final_pc,
        return_x0,
        elapsed_ms,
        total_blocks: state.total_blocks,
        total_insns_est: state.total_insns_est,
        unique_edges: edges.len(),
        unique_pcs: pcs.len(),
        breakpoint_hits: state.bp_hits,
        watch_events: state.watch_events,
        dispatcher_snapshots: state.disp_snapshots,
        folded_dispatch_sequence: folded,
        tracedb_dir,
        dhdb_path,
        dhdb_bytes,
        syscall_callbacks_invoked: sc_cnt,
        stub_callbacks_invoked: st_cnt,
        error: run_err,
    })
}

// ============================================================================
// L1+ Native Multi-Core Concurrent Differential Stage Locator
// ============================================================================

#[derive(Debug, Clone)]
pub struct MemoryPatch {
    pub addr: u64,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct PerturbedRunSpec {
    pub label: String,
    pub patches: Vec<MemoryPatch>,
}

/// Snapshot of writable initial memory regions + registers used to spawn clean parallel workers.
#[derive(Debug, Clone)]
pub struct WorkerInitState {
    pub layer0: Arc<SharedImage>,
    pub writable_regions: Vec<(u64, u32, Vec<u8>)>, // (page_aligned_base, perms, data)
    pub gprs: Arm64Gprs,
    pub entry: u64,
    pub until: u64,
    pub max_insns: u64,
}

#[derive(Debug, Clone)]
pub struct DiffStage {
    pub stage_index: usize,
    pub addr: u64,
    pub size: usize,
    pub first_write_seq: u64,
    pub last_write_seq: u64,
    pub first_writer_pc: u64,
    pub last_writer_pc: u64,
    pub affected_labels: Vec<String>,
    pub entropy: f64,
    pub base_hex_preview: String,
    pub perturbed_hex_preview: String,
    pub ascii_preview: String,
}

#[derive(Debug, Clone)]
pub struct DiffStagesReport {
    pub ok: bool,
    pub workers_used: usize,
    pub elapsed_ms: f64,
    pub baseline_dirty_pages: usize,
    pub stages: Vec<DiffStage>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct ClusterMeta {
    first_seq: u64,
    last_seq: u64,
    first_pc: u64,
    last_pc: u64,
}

struct DiffWorkerHookState {
    api: &'static UnicornApi,
    seq: u64,
    dirty_pages: HashSet<u64>,
    clusters: HashMap<u64, ClusterMeta>, // keyed by addr & !63 (64-byte write cluster)
}

extern "C" fn cb_diff_write(
    uc: UcEngine,
    _access: c_int,
    address: u64,
    size: c_int,
    _value: i64,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut DiffWorkerHookState) };
    let seq = st.seq;
    st.seq += 1;
    let pc = unsafe { Unicorn2Backend::read_pc_raw(st.api, uc) };
    let sz = size.max(1) as u64;
    let first_p = align_down(address);
    let last_p = align_down(address.saturating_add(sz - 1));
    st.dirty_pages.insert(first_p);
    if last_p != first_p {
        st.dirty_pages.insert(last_p);
    }
    let c_key = address & !63u64;
    st.clusters
        .entry(c_key)
        .and_modify(|m| {
            m.last_seq = seq;
            m.last_pc = pc;
        })
        .or_insert(ClusterMeta {
            first_seq: seq,
            last_seq: seq,
            first_pc: pc,
            last_pc: pc,
        });
}

fn spawn_worker_backend(init: &WorkerInitState) -> Result<Unicorn2Backend, BackendError> {
    let mut uc = Unicorn2Backend::new_arm64(true)?;
    // Map Layer 0 shared segments (zero-copy Arc slices!)
    let mut mapped_pages: HashSet<u64> = HashSet::new();
    for seg in &init.layer0.segments {
        let end = seg.base.saturating_add(seg.size);
        let mut any_mapped = false;
        let mut p = seg.base;
        while p < end {
            if mapped_pages.contains(&p) {
                any_mapped = true;
                break;
            }
            p = p.saturating_add(PAGE_SIZE);
        }
        if !any_mapped && seg.size > 0 {
            uc.mem_map(seg.base, seg.size, seg.perms | UC_PROT_READ)?;
            let mut q = seg.base;
            while q < end {
                mapped_pages.insert(q);
                q = q.saturating_add(PAGE_SIZE);
            }
        } else {
            let mut q = seg.base;
            while q < end {
                if mapped_pages.insert(q) {
                    uc.mem_map(q, PAGE_SIZE, seg.perms | UC_PROT_READ)?;
                } else {
                    let _ = uc.mem_protect(q, PAGE_SIZE, seg.perms | UC_PROT_READ);
                }
                q = q.saturating_add(PAGE_SIZE);
            }
        }
        if !seg.data.is_empty() {
            uc.mem_write(seg.base, &seg.data)?;
        }
    }
    // Map / overwrite writable regions (stack, heap, TLS, dirty pages)
    for (base, perms, data) in &init.writable_regions {
        let mut p = align_down(*base);
        let end = p.saturating_add(((data.len() as u64 + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)).max(PAGE_SIZE));
        while p < end {
            if mapped_pages.insert(p) {
                uc.mem_map(p, PAGE_SIZE, *perms | UC_PROT_READ | UC_PROT_WRITE)?;
            } else {
                let _ = uc.mem_protect(p, PAGE_SIZE, *perms | UC_PROT_READ | UC_PROT_WRITE);
            }
            p = p.saturating_add(PAGE_SIZE);
        }
        if !data.is_empty() {
            uc.mem_write(*base, data)?;
        }
    }
    uc.write_gprs(&init.gprs)?;
    Ok(uc)
}

struct WorkerDiffOutput {
    label: String,
    ok: bool,
    final_pages: HashMap<u64, [u8; 4096]>,
    clusters: HashMap<u64, ClusterMeta>,
    error: Option<String>,
}

fn execute_diff_worker(
    init: &WorkerInitState,
    label: String,
    patches: &[MemoryPatch],
) -> WorkerDiffOutput {
    let mut uc = match spawn_worker_backend(init) {
        Ok(u) => u,
        Err(e) => {
            return WorkerDiffOutput {
                label,
                ok: false,
                final_pages: HashMap::new(),
                clusters: HashMap::new(),
                error: Some(e.to_string()),
            };
        }
    };
    let mut patch_pages = HashSet::new();
    for patch in patches {
        if let Err(e) = uc.mem_write(patch.addr, &patch.bytes) {
            return WorkerDiffOutput {
                label,
                ok: false,
                final_pages: HashMap::new(),
                clusters: HashMap::new(),
                error: Some(e.to_string()),
            };
        }
        if !patch.bytes.is_empty() {
            let p0 = align_down(patch.addr);
            let p1 = align_down(patch.addr + (patch.bytes.len() as u64 - 1));
            let mut p = p0;
            while p <= p1 {
                patch_pages.insert(p);
                p += PAGE_SIZE;
            }
        }
    }

    let mut st = Box::new(DiffWorkerHookState {
        api: uc.api(),
        seq: 0,
        dirty_pages: patch_pages,
        clusters: HashMap::new(),
    });
    let ud = st.as_mut() as *mut DiffWorkerHookState as *mut c_void;
    let h_w = match uc.hook_add_mem_write(cb_diff_write, ud, 1, 0) {
        Ok(h) => h,
        Err(e) => {
            return WorkerDiffOutput {
                label,
                ok: false,
                final_pages: HashMap::new(),
                clusters: HashMap::new(),
                error: Some(e.to_string()),
            };
        }
    };

    let err = uc
        .emu_start(init.entry, init.until, 0, init.max_insns as usize)
        .err()
        .map(|e| e.to_string());
    let _ = uc.hook_del(h_w);

    let mut final_pages = HashMap::with_capacity(st.dirty_pages.len());
    let mut buf = [0u8; 4096];
    for &pva in &st.dirty_pages {
        if uc.mem_read(pva, &mut buf).is_ok() {
            final_pages.insert(pva, buf);
        }
    }

    WorkerDiffOutput {
        label,
        ok: err.is_none(),
        final_pages,
        clusters: std::mem::take(&mut st.clusters),
        error: err,
    }
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / n;
            ent -= p * p.log2();
        }
    }
    ent
}

fn ascii_preview(data: &[u8], max_len: usize) -> String {
    data.iter()
        .take(max_len)
        .map(|&b| {
            if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

/// Execute baseline + all perturbed runs concurrently across native OS threads (sharing Layer 0
/// read-only segments zero-copy!) and produce chronological differential dataflow stages.
pub fn diff_stages_parallel(
    init: &WorkerInitState,
    base_patches: &[MemoryPatch],
    perturbed: &[PerturbedRunSpec],
) -> DiffStagesReport {
    let t0 = Instant::now();
    let total_jobs = 1 + perturbed.len();

    let mut outputs: Vec<WorkerDiffOutput> = Vec::with_capacity(total_jobs);
    thread::scope(|s| {
        let mut handles = Vec::with_capacity(total_jobs);
        handles.push(s.spawn(move || {
            execute_diff_worker(init, "__baseline__".to_string(), base_patches)
        }));
        for spec in perturbed {
            let lbl = spec.label.clone();
            let patches = &spec.patches;
            handles.push(s.spawn(move || execute_diff_worker(init, lbl, patches)));
        }
        for h in handles {
            if let Ok(res) = h.join() {
                outputs.push(res);
            }
        }
    });

    if outputs.is_empty() {
        return DiffStagesReport {
            ok: false,
            workers_used: 0,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            baseline_dirty_pages: 0,
            stages: Vec::new(),
            error: Some("no worker output".to_string()),
        };
    }

    let base = &outputs[0];
    let baseline_dirty_pages = base.final_pages.len();
    if !base.ok {
        return DiffStagesReport {
            ok: false,
            workers_used: outputs.len(),
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            baseline_dirty_pages,
            stages: Vec::new(),
            error: base.error.clone(),
        };
    }

    // Aggregate differing 64-byte clusters across all perturbed runs
    let mut cluster_labels: BTreeMap<u64, HashSet<String>> = BTreeMap::new();
    let mut cluster_samples: HashMap<u64, (Vec<u8>, Vec<u8>)> = HashMap::new();
    let mut cluster_meta: HashMap<u64, ClusterMeta> = HashMap::new();

    for run in &outputs[1..] {
        let mut all_pages: HashSet<u64> = base.final_pages.keys().copied().collect();
        all_pages.extend(run.final_pages.keys().copied());

        for pva in all_pages {
            let b_page = base.final_pages.get(&pva);
            let p_page = run.final_pages.get(&pva);
            let zeros = [0u8; 4096];
            let ba = b_page.unwrap_or(&zeros);
            let pa = p_page.unwrap_or(&zeros);
            if ba == pa {
                continue;
            }
            // Scan 64-byte clusters inside this page
            for off in (0..4096).step_by(64) {
                let bs = &ba[off..off + 64];
                let ps = &pa[off..off + 64];
                if bs != ps {
                    let c_addr = pva + off as u64;
                    // Trim exact differing subrange inside this 64B line
                    let mut lo = 0;
                    while lo < 64 && bs[lo] == ps[lo] {
                        lo += 1;
                    }
                    let mut hi = 64;
                    while hi > lo && bs[hi - 1] == ps[hi - 1] {
                        hi -= 1;
                    }
                    cluster_labels
                        .entry(c_addr)
                        .or_default()
                        .insert(run.label.clone());
                    cluster_samples
                        .entry(c_addr)
                        .or_insert_with(|| (bs[lo..hi].to_vec(), ps[lo..hi].to_vec()));
                    if let Some(m) = base.clusters.get(&c_addr).or_else(|| run.clusters.get(&c_addr))
                    {
                        cluster_meta
                            .entry(c_addr)
                            .and_modify(|cur| {
                                if m.first_seq < cur.first_seq {
                                    cur.first_seq = m.first_seq;
                                    cur.first_pc = m.first_pc;
                                }
                                if m.last_seq > cur.last_seq {
                                    cur.last_seq = m.last_seq;
                                    cur.last_pc = m.last_pc;
                                }
                            })
                            .or_insert(*m);
                    }
                }
            }
        }
    }

    // Merge contiguous 64-byte differing clusters that share affected labels
    let mut stages: Vec<DiffStage> = Vec::new();
    let keys: Vec<u64> = cluster_labels.keys().copied().collect();
    let mut idx = 0usize;
    while idx < keys.len() {
        let start_addr = keys[idx];
        let mut labels_vec: Vec<String> = cluster_labels[&start_addr].iter().cloned().collect();
        labels_vec.sort();
        let (mut base_bytes, mut pert_bytes) = cluster_samples[&start_addr].clone();
        let mut meta = cluster_meta.get(&start_addr).copied().unwrap_or(ClusterMeta {
            first_seq: u64::MAX,
            last_seq: 0,
            first_pc: 0,
            last_pc: 0,
        });
        let mut end_addr = start_addr + 64;
        idx += 1;
        while idx < keys.len() && keys[idx] == end_addr {
            let mut next_lbls: Vec<String> = cluster_labels[&keys[idx]].iter().cloned().collect();
            next_lbls.sort();
            if next_lbls != labels_vec {
                break;
            }
            if let Some((b2, p2)) = cluster_samples.get(&keys[idx]) {
                if base_bytes.len() < 256 {
                    base_bytes.extend_from_slice(b2);
                    pert_bytes.extend_from_slice(p2);
                }
            }
            if let Some(m2) = cluster_meta.get(&keys[idx]) {
                if m2.first_seq < meta.first_seq {
                    meta.first_seq = m2.first_seq;
                    meta.first_pc = m2.first_pc;
                }
                if m2.last_seq > meta.last_seq {
                    meta.last_seq = m2.last_seq;
                    meta.last_pc = m2.last_pc;
                }
            }
            end_addr += 64;
            idx += 1;
        }
        let ent = shannon_entropy(&base_bytes);
        let prev_len = base_bytes.len().min(32);
        stages.push(DiffStage {
            stage_index: 0,
            addr: start_addr,
            size: (end_addr - start_addr) as usize,
            first_write_seq: if meta.first_seq == u64::MAX {
                0
            } else {
                meta.first_seq
            },
            last_write_seq: meta.last_seq,
            first_writer_pc: meta.first_pc,
            last_writer_pc: meta.last_pc,
            affected_labels: labels_vec,
            entropy: ent,
            base_hex_preview: crate::json::hex_encode(&base_bytes[..prev_len]),
            perturbed_hex_preview: crate::json::hex_encode(&pert_bytes[..prev_len]),
            ascii_preview: ascii_preview(&base_bytes, 32),
        });
    }

    // Sort chronologically by first_write_seq (then address)
    stages.sort_by(|a, b| {
        a.first_write_seq
            .cmp(&b.first_write_seq)
            .then_with(|| a.addr.cmp(&b.addr))
    });
    for (i, st) in stages.iter_mut().enumerate() {
        st.stage_index = i;
    }

    DiffStagesReport {
        ok: true,
        workers_used: outputs.len(),
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        baseline_dirty_pages,
        stages,
        error: None,
    }
}

// ============================================================================
// L1+ Automated White-Box AES-128 DFA Engine (Exact Piret-Quisquater Solver)
// ============================================================================

pub const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

pub const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
pub const fn aes_xtime(a: u8) -> u8 {
    let hi = a & 0x80;
    let res = a << 1;
    if hi != 0 {
        res ^ 0x1b
    } else {
        res
    }
}

#[inline]
pub const fn aes_mul(a: u8, m: u8) -> u8 {
    match m {
        1 => a,
        2 => aes_xtime(a),
        3 => aes_xtime(a) ^ a,
        _ => {
            let mut x = a;
            let mut y = m;
            let mut acc = 0u8;
            let mut i = 0;
            while i < 8 {
                if (y & 1) != 0 {
                    acc ^= x;
                }
                x = aes_xtime(x);
                y >>= 1;
                i += 1;
            }
            acc
        }
    }
}

pub fn aes128_expand_key(k0: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut rks = [[0u8; 16]; 11];
    rks[0] = *k0;
    for r in 1..=10 {
        let prev = rks[r - 1];
        let mut cur = [0u8; 16];
        cur[0] = prev[0] ^ AES_SBOX[prev[13] as usize] ^ AES_RCON[r - 1];
        cur[1] = prev[1] ^ AES_SBOX[prev[14] as usize];
        cur[2] = prev[2] ^ AES_SBOX[prev[15] as usize];
        cur[3] = prev[3] ^ AES_SBOX[prev[12] as usize];
        for i in 4..16 {
            cur[i] = prev[i] ^ cur[i - 4];
        }
        rks[r] = cur;
    }
    rks
}

/// Invert the AES-128 key schedule from Round 10 key `K10` back to Master Key `K0`.
pub fn aes128_invert_key_schedule(k10: &[u8; 16]) -> [u8; 16] {
    let mut cur = *k10;
    for r in (1..=10).rev() {
        let mut prev = [0u8; 16];
        for i in (4..16).rev() {
            prev[i] = cur[i] ^ cur[i - 4];
        }
        prev[0] = cur[0] ^ AES_SBOX[prev[13] as usize] ^ AES_RCON[r - 1];
        prev[1] = cur[1] ^ AES_SBOX[prev[14] as usize];
        prev[2] = cur[2] ^ AES_SBOX[prev[15] as usize];
        prev[3] = cur[3] ^ AES_SBOX[prev[12] as usize];
        cur = prev;
    }
    cur
}

fn shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    s[1] = t[5];
    s[5] = t[9];
    s[9] = t[13];
    s[13] = t[1];

    s[2] = t[10];
    s[10] = t[2];
    s[6] = t[14];
    s[14] = t[6];

    s[3] = t[15];
    s[15] = t[11];
    s[11] = t[7];
    s[7] = t[3];
}

fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        s[i] = aes_mul(a0, 2) ^ aes_mul(a1, 3) ^ a2 ^ a3;
        s[i + 1] = a0 ^ aes_mul(a1, 2) ^ aes_mul(a2, 3) ^ a3;
        s[i + 2] = a0 ^ a1 ^ aes_mul(a2, 2) ^ aes_mul(a3, 3);
        s[i + 3] = aes_mul(a0, 3) ^ a1 ^ a2 ^ aes_mul(a3, 2);
    }
}

/// Standard FIPS-197 AES-128 single-block encryption (used for verification & DFA testing).
pub fn aes128_encrypt_block(pt: &[u8; 16], k0: &[u8; 16]) -> [u8; 16] {
    let rks = aes128_expand_key(k0);
    let mut s = *pt;
    for i in 0..16 {
        s[i] ^= rks[0][i];
    }
    for r in 1..=9 {
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        shift_rows(&mut s);
        mix_columns(&mut s);
        for i in 0..16 {
            s[i] ^= rks[r][i];
        }
    }
    for b in &mut s {
        *b = AES_SBOX[*b as usize];
    }
    shift_rows(&mut s);
    for i in 0..16 {
        s[i] ^= rks[10][i];
    }
    s
}

/// Exact Piret-Quisquater Round-10 ShiftRows column-fault byte index groups.
pub const PQ_GROUPS: [[usize; 4]; 4] = [
    [0, 13, 10, 7],
    [4, 1, 14, 11],
    [8, 5, 2, 15],
    [12, 9, 6, 3],
];

const MC_ROTATIONS: [[u8; 4]; 4] = [
    [2, 1, 1, 3],
    [3, 2, 1, 1],
    [1, 3, 2, 1],
    [1, 1, 3, 2],
];

/// Identify which Piret-Quisquater group (0..=3) a faulted ciphertext belongs to (exact 4-byte diff).
pub fn classify_pq_fault_group(clean_ct: &[u8; 16], faulted_ct: &[u8; 16]) -> Option<usize> {
    let mut diff_mask: u16 = 0;
    for i in 0..16 {
        if clean_ct[i] != faulted_ct[i] {
            diff_mask |= 1u16 << i;
        }
    }
    if diff_mask.count_ones() != 4 {
        return None;
    }
    for (g, idxs) in PQ_GROUPS.iter().enumerate() {
        let g_mask = (1u16 << idxs[0]) | (1u16 << idxs[1]) | (1u16 << idxs[2]) | (1u16 << idxs[3]);
        if diff_mask == g_mask {
            return Some(g);
        }
    }
    None
}

/// Solve all `(k0, k1, k2, k3)` 32-bit key-group candidates for ONE faulted ciphertext in group `g`.
fn solve_pq_group_single_fault(
    clean_ct: &[u8; 16],
    faulted_ct: &[u8; 16],
    group: usize,
) -> HashSet<[u8; 4]> {
    let idxs = PQ_GROUPS[group];
    let c = [
        clean_ct[idxs[0]],
        clean_ct[idxs[1]],
        clean_ct[idxs[2]],
        clean_ct[idxs[3]],
    ];
    let cf = [
        faulted_ct[idxs[0]],
        faulted_ct[idxs[1]],
        faulted_ct[idxs[2]],
        faulted_ct[idxs[3]],
    ];

    // Precompute for each of the 4 byte positions: diff_val -> Vec<k_byte>
    // where InvSbox[c[j] ^ k] ^ InvSbox[cf[j] ^ k] == diff_val.
    let mut solutions_by_diff: [[Vec<u8>; 256]; 4] =
        std::array::from_fn(|_| std::array::from_fn(|_| Vec::new()));
    for j in 0..4 {
        for k in 0u16..256 {
            let kb = k as u8;
            let d = AES_INV_SBOX[(c[j] ^ kb) as usize] ^ AES_INV_SBOX[(cf[j] ^ kb) as usize];
            solutions_by_diff[j][d as usize].push(kb);
        }
    }

    let mut candidates = HashSet::new();
    for rot in &MC_ROTATIONS {
        for f in 1u8..=255 {
            let d0 = aes_mul(f, rot[0]) as usize;
            let s0 = &solutions_by_diff[0][d0];
            if s0.is_empty() {
                continue;
            }
            let d1 = aes_mul(f, rot[1]) as usize;
            let s1 = &solutions_by_diff[1][d1];
            if s1.is_empty() {
                continue;
            }
            let d2 = aes_mul(f, rot[2]) as usize;
            let s2 = &solutions_by_diff[2][d2];
            if s2.is_empty() {
                continue;
            }
            let d3 = aes_mul(f, rot[3]) as usize;
            let s3 = &solutions_by_diff[3][d3];
            if s3.is_empty() {
                continue;
            }
            for &k0 in s0 {
                for &k1 in s1 {
                    for &k2 in s2 {
                        for &k3 in s3 {
                            candidates.insert([k0, k1, k2, k3]);
                        }
                    }
                }
            }
        }
    }
    candidates
}

#[derive(Debug, Clone)]
pub struct DfaAttackResult {
    pub ok: bool,
    pub recovered_k10: Option<[u8; 16]>,
    pub recovered_k0: Option<[u8; 16]>,
    pub verified_with_plaintext: bool,
    pub total_faults_supplied: usize,
    pub valid_faults_per_group: [usize; 4],
    pub candidate_counts_per_group: [usize; 4],
    pub elapsed_ms: f64,
    pub message: String,
}

/// Offline Piret-Quisquater AES-128 DFA Solver: recovers `K10` and inverts key schedule to `K0`.
/// Uses noise-tolerant consensus voting per column group so accidental non-state faults (e.g.
/// register pointer flips during automated live fault injection) never poison genuine state faults!
pub fn solve_pq_aes128_dfa(
    clean_ct: &[u8; 16],
    faulted_cts: &[[u8; 16]],
    known_pt: Option<&[u8; 16]>,
) -> DfaAttackResult {
    let t0 = Instant::now();
    let mut group_votes: [HashMap<[u8; 4], usize>; 4] = std::array::from_fn(|_| HashMap::new());
    let mut valid_faults = [0usize; 4];

    for fct in faulted_cts {
        let Some(g) = classify_pq_fault_group(clean_ct, fct) else {
            continue;
        };
        let cands = solve_pq_group_single_fault(clean_ct, fct, g);
        if cands.is_empty() {
            continue;
        }
        valid_faults[g] += 1;
        for cand in cands {
            *group_votes[g].entry(cand).or_insert(0) += 1;
        }
    }

    // Select top-voted consensus candidates for each column group!
    let mut g_vecs: [Vec<[u8; 4]>; 4] = std::array::from_fn(|_| Vec::new());
    let mut cand_counts = [0usize; 4];
    for g in 0..4 {
        if let Some(&max_v) = group_votes[g].values().max() {
            let mut top: Vec<[u8; 4]> = group_votes[g]
                .iter()
                .filter(|&(_, &v)| v == max_v)
                .map(|(&k, _)| k)
                .collect();
            top.sort_unstable();
            cand_counts[g] = top.len();
            g_vecs[g] = top;
        }
    }

    if g_vecs.iter().any(|v| v.is_empty()) {
        return DfaAttackResult {
            ok: false,
            recovered_k10: None,
            recovered_k0: None,
            verified_with_plaintext: false,
            total_faults_supplied: faulted_cts.len(),
            valid_faults_per_group: valid_faults,
            candidate_counts_per_group: cand_counts,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            message: format!(
                "incomplete column faults (valid per group: {:?}, candidates: {:?})",
                valid_faults, cand_counts
            ),
        };
    }

    let total_combos: usize = g_vecs
        .iter()
        .fold(1usize, |acc, v| acc.saturating_mul(v.len()));

    // Exact unique solution across all 4 groups
    if total_combos == 1 {
        let mut k10 = [0u8; 16];
        for g in 0..4 {
            let idxs = PQ_GROUPS[g];
            let kv = g_vecs[g][0];
            for j in 0..4 {
                k10[idxs[j]] = kv[j];
            }
        }
        let k0 = aes128_invert_key_schedule(&k10);
        let verified = known_pt
            .map(|pt| aes128_encrypt_block(pt, &k0) == *clean_ct)
            .unwrap_or(false);
        return DfaAttackResult {
            ok: true,
            recovered_k10: Some(k10),
            recovered_k0: Some(k0),
            verified_with_plaintext: verified,
            total_faults_supplied: faulted_cts.len(),
            valid_faults_per_group: valid_faults,
            candidate_counts_per_group: cand_counts,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            message: "recovered unique AES-128 master key via Piret-Quisquater DFA".to_string(),
        };
    }

    // Multiple surviving candidates -> disambiguate via known_pt if within fast search budget
    if let Some(pt) = known_pt {
        if total_combos <= 1_000_000 {
            for c0 in &g_vecs[0] {
                for c1 in &g_vecs[1] {
                    for c2 in &g_vecs[2] {
                        for c3 in &g_vecs[3] {
                            let mut k10 = [0u8; 16];
                            for (g, kv) in [(0, c0), (1, c1), (2, c2), (3, c3)] {
                                let idxs = PQ_GROUPS[g];
                                for j in 0..4 {
                                    k10[idxs[j]] = kv[j];
                                }
                            }
                            let k0 = aes128_invert_key_schedule(&k10);
                            if aes128_encrypt_block(pt, &k0) == *clean_ct {
                                return DfaAttackResult {
                                    ok: true,
                                    recovered_k10: Some(k10),
                                    recovered_k0: Some(k0),
                                    verified_with_plaintext: true,
                                    total_faults_supplied: faulted_cts.len(),
                                    valid_faults_per_group: valid_faults,
                                    candidate_counts_per_group: cand_counts,
                                    elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                                    message: format!(
                                        "recovered & verified AES-128 master key across {} candidates",
                                        total_combos
                                    ),
                                };
                            }
                        }
                    }
                }
            }
        }
    }

    DfaAttackResult {
        ok: false,
        recovered_k10: None,
        recovered_k0: None,
        verified_with_plaintext: false,
        total_faults_supplied: faulted_cts.len(),
        valid_faults_per_group: valid_faults,
        candidate_counts_per_group: cand_counts,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        message: format!(
            "ambiguous key candidates ({:?}, total={}); supply additional faults or known_pt",
            cand_counts, total_combos
        ),
    }
}

/// Configuration for automated parallel COW Unicorn fault injection + Piret-Quisquater AES-128 DFA.
#[derive(Debug, Clone)]
pub struct LiveDfaConfig {
    pub ct_addr: u64,
    pub known_pt: Option<[u8; 16]>,
    /// Optional memory address range holding the AES state (if 0..0, tracks all writes).
    pub state_range_begin: u64,
    pub state_range_end: u64,
    /// Optional PC filter (if non-zero, inject faults at writes issued by this PC).
    pub target_pc: u64,
    /// Maximum fault trials to execute across worker threads.
    pub max_trials: usize,
}

#[derive(Debug, Clone)]
pub struct LiveDfaReport {
    pub dfa: DfaAttackResult,
    pub clean_ct: [u8; 16],
    pub total_writes_profiled: usize,
    pub trials_executed: usize,
    pub valid_pq_faults_collected: usize,
}

struct WriteProfileState {
    api: &'static UnicornApi,
    target_pc: u64,
    writes: Vec<(usize, u64, u64, u32)>, // (write_idx, pc, addr, size)
    counter: usize,
}

extern "C" fn cb_dfa_profile_write(
    uc: UcEngine,
    _access: c_int,
    address: u64,
    size: c_int,
    _value: i64,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut WriteProfileState) };
    let idx = st.counter;
    st.counter += 1;
    let pc = unsafe { Unicorn2Backend::read_pc_raw(st.api, uc) };
    if st.target_pc == 0 || pc == st.target_pc {
        if st.writes.len() < 200_000 {
            st.writes.push((idx, pc, address, size.max(1) as u32));
        }
    }
}

struct FaultInjectState {
    api: &'static UnicornApi,
    target_write_idx: usize,
    byte_offset: u64,
    xor_mask: u8,
    counter: usize,
    injected: bool,
    pending_flip_addr: Option<u64>,
}

extern "C" fn cb_dfa_inject_write(
    uc: UcEngine,
    _access: c_int,
    address: u64,
    size: c_int,
    _value: i64,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut FaultInjectState) };
    if let Some(paddr) = st.pending_flip_addr.take() {
        let mut b = [0u8; 1];
        if unsafe { (st.api.uc_mem_read)(uc, paddr, b.as_mut_ptr(), 1) } == 0 {
            b[0] ^= st.xor_mask;
            let _ = unsafe { (st.api.uc_mem_write)(uc, paddr, b.as_ptr(), 1) };
        }
    }
    let idx = st.counter;
    st.counter += 1;
    if !st.injected && idx == st.target_write_idx {
        // UC_HOOK_MEM_WRITE fires after the current instruction's UC_HOOK_CODE and before RAM commit.
        // Flipping on the very next UC_HOOK_CODE (or next write) mutates the committed byte immediately!
        st.injected = true;
        let sz = size.max(1) as u64;
        st.pending_flip_addr = Some(address + (st.byte_offset % sz));
    }
}

extern "C" fn cb_dfa_post_store_code(
    uc: UcEngine,
    _address: u64,
    _size: u32,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut FaultInjectState) };
    if let Some(paddr) = st.pending_flip_addr.take() {
        let mut b = [0u8; 1];
        if unsafe { (st.api.uc_mem_read)(uc, paddr, b.as_mut_ptr(), 1) } == 0 {
            b[0] ^= st.xor_mask;
            let _ = unsafe { (st.api.uc_mem_write)(uc, paddr, b.as_ptr(), 1) };
        }
    }
}

struct BlockHitProfileState {
    hits: HashMap<u64, usize>,
}

extern "C" fn cb_dfa_profile_block(
    _uc: UcEngine,
    address: u64,
    _size: u32,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut BlockHitProfileState) };
    if st.hits.len() < 16_384 || st.hits.contains_key(&address) {
        *st.hits.entry(address).or_insert(0) += 1;
    }
}

struct RegFaultInjectState {
    api: &'static UnicornApi,
    target_hit: usize,
    cur_hit: usize,
    reg_id: c_int,
    byte_shift: u32,
    xor_mask: u8,
}

extern "C" fn cb_dfa_inject_reg(
    uc: UcEngine,
    _address: u64,
    _size: u32,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut RegFaultInjectState) };
    st.cur_hit += 1;
    if st.cur_hit == st.target_hit {
        let mut val: u64 = 0;
        if unsafe { (st.api.uc_reg_read)(uc, st.reg_id, &mut val as *mut u64 as *mut c_void) } == 0
        {
            val ^= (st.xor_mask as u64) << st.byte_shift;
            let _ = unsafe {
                (st.api.uc_reg_write)(uc, st.reg_id, &val as *const u64 as *const c_void)
            };
        }
    }
}

/// Automated Parallel COW Unicorn Fault-Injection + Piret-Quisquater AES-128 Key Recovery.
/// Supports BOTH memory-spilled AES state AND `-O2`/`-O3` register-allocated White-Box AES loops!
pub fn dfa_attack_aes128_live(
    init: &WorkerInitState,
    cfg: &LiveDfaConfig,
) -> Result<LiveDfaReport, BackendError> {
    let t0 = Instant::now();
    let range_lo = if cfg.state_range_begin != 0 {
        cfg.state_range_begin
    } else {
        1
    };
    let range_hi = if cfg.state_range_end != 0 {
        cfg.state_range_end
    } else {
        0
    };

    // 1. Clean baseline run: capture clean_ct + profile candidate write indices AND block hit counts!
    let mut clean_uc = spawn_worker_backend(init)?;
    let mut prof = Box::new(WriteProfileState {
        api: clean_uc.api(),
        target_pc: cfg.target_pc,
        writes: Vec::new(),
        counter: 0,
    });
    let mut blk_prof = Box::new(BlockHitProfileState {
        hits: HashMap::new(),
    });
    let pud = prof.as_mut() as *mut WriteProfileState as *mut c_void;
    let bud = blk_prof.as_mut() as *mut BlockHitProfileState as *mut c_void;
    let h_prof = clean_uc.hook_add_mem_write(cb_dfa_profile_write, pud, range_lo, range_hi)?;
    let h_blk = clean_uc.hook_add_block(cb_dfa_profile_block, bud, 1, 0)?;
    clean_uc.emu_start(init.entry, init.until, 0, init.max_insns as usize)?;
    let _ = clean_uc.hook_del(h_prof);
    let _ = clean_uc.hook_del(h_blk);

    let mut clean_ct = [0u8; 16];
    clean_uc.mem_read(cfg.ct_addr, &mut clean_ct)?;
    let total_writes = prof.writes.len();

    let n_threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8);
    let wave_size = (n_threads * 4).max(16);

    let mut faulted_cts: Vec<[u8; 16]> = Vec::new();
    let mut group_counts = [0usize; 4];
    let mut trials_executed = 0usize;

    // 2. Strategy A: Memory-write fault injection (handles stack/heap/VM-RAM state writes)
    if total_writes > 0 {
        let max_trials = cfg.max_trials.max(32);
        let mut candidate_indices: Vec<(usize, u64, u8)> = Vec::new();
        for &(w_idx, _pc, _addr, sz) in prof.writes.iter().rev() {
            let lanes = (sz as u64).min(8);
            for off in 0..lanes {
                candidate_indices.push((w_idx, off, 0x01));
                candidate_indices.push((w_idx, off, 0xA5));
                if candidate_indices.len() >= max_trials {
                    break;
                }
            }
            if candidate_indices.len() >= max_trials {
                break;
            }
        }

        for wave in candidate_indices.chunks(wave_size) {
            let wave_results: Vec<Option<[u8; 16]>> = thread::scope(|s| {
                let chunk_sz = (wave.len() + n_threads - 1) / n_threads;
                let mut handles = Vec::new();
                for sub in wave.chunks(chunk_sz.max(1)) {
                    handles.push(s.spawn(move || {
                        let mut local_out = Vec::with_capacity(sub.len());
                        for &(w_idx, byte_off, mask) in sub {
                            let res = (|| -> Option<[u8; 16]> {
                                let mut uc = spawn_worker_backend(init).ok()?;
                                let mut fst = Box::new(FaultInjectState {
                                    api: uc.api(),
                                    target_write_idx: w_idx,
                                    byte_offset: byte_off,
                                    xor_mask: mask,
                                    counter: 0,
                                    injected: false,
                                    pending_flip_addr: None,
                                });
                                let fud = fst.as_mut() as *mut FaultInjectState as *mut c_void;
                                let hw = uc
                                    .hook_add_mem_write(cb_dfa_inject_write, fud, range_lo, range_hi)
                                    .ok()?;
                                let hc = uc
                                    .hook_add_code(cb_dfa_post_store_code, fud, 1, 0)
                                    .ok()?;
                                let _ = uc.emu_start(init.entry, init.until, 0, init.max_insns as usize);
                                let _ = uc.hook_del(hw);
                                let _ = uc.hook_del(hc);
                                let mut ct = [0u8; 16];
                                uc.mem_read(cfg.ct_addr, &mut ct).ok()?;
                                Some(ct)
                            })();
                            local_out.push(res);
                        }
                        local_out
                    }));
                }
                let mut merged = Vec::new();
                for h in handles {
                    if let Ok(v) = h.join() {
                        merged.extend(v);
                    }
                }
                merged
            });

            trials_executed += wave.len();
            for maybe_ct in wave_results {
                if let Some(ct) = maybe_ct {
                    if let Some(g) = classify_pq_fault_group(&clean_ct, &ct) {
                        group_counts[g] += 1;
                        faulted_cts.push(ct);
                    }
                }
            }

            if group_counts.iter().all(|&c| c >= 2) {
                let probe = solve_pq_aes128_dfa(&clean_ct, &faulted_cts, cfg.known_pt.as_ref());
                if probe.ok {
                    return Ok(LiveDfaReport {
                        dfa: DfaAttackResult {
                            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                            ..probe
                        },
                        clean_ct,
                        total_writes_profiled: total_writes,
                        trials_executed,
                        valid_pq_faults_collected: faulted_cts.len(),
                    });
                }
            }
        }
    }

    // 3. Strategy B: Automatic Register-State Fault Injection at AES Round Loop Header!
    // Catches `-O2`/`-O3` register-allocated White-Box AES where state bytes stay in GPRs X0..X30!
    if !group_counts.iter().all(|&c| c >= 2) {
        let mut round_headers: Vec<(u64, usize)> = if cfg.target_pc != 0 {
            let h = blk_prof.hits.get(&cfg.target_pc).copied().unwrap_or(9);
            vec![(cfg.target_pc, h)]
        } else {
            // Find blocks executed 7..=12 times (a 9-round fall-through loop hits UC_HOOK_BLOCK 8 times
            // and UC_HOOK_CODE 9 times!)
            let mut cands: Vec<(u64, usize)> = blk_prof
                .hits
                .iter()
                .filter(|&(_, &cnt)| (7..=12).contains(&cnt))
                .map(|(&pc, &cnt)| (pc, cnt))
                .collect();
            // Prefer exact 8-hit / 9-hit loop headers first, ordered by PC
            cands.sort_by(|a, b| {
                let da = (a.1 as isize - 8).abs();
                let db = (b.1 as isize - 8).abs();
                da.cmp(&db).then_with(|| a.0.cmp(&b.0))
            });
            cands.truncate(6);
            cands
        };

        for (loop_pc, total_hits) in round_headers.drain(..) {
            // Note: fall-through entry into loop_pc means UC_HOOK_CODE fires `total_hits + 1` times!
            // Test `total_hits + 1` (Round 9 on fall-through 9-round loop) first, then `total_hits`, then `total_hits - 1`.
            let hit_targets = [
                total_hits + 1,
                total_hits,
                total_hits.saturating_sub(1).max(1),
            ];

            for target_hit in hit_targets {
                let mut reg_jobs: Vec<(usize, u32, u8)> = Vec::new();
                // Try low byte (bit 0) across all 31 GPRs first (2 distinct XOR masks -> immediate unique key!)
                for r in 0..31usize {
                    reg_jobs.push((r, 0, 0x01));
                    reg_jobs.push((r, 0, 0xA5));
                }
                // Also try upper byte lanes (bits 8, 16, 24) for 32-bit packed state registers
                for r in 0..31usize {
                    for sh in [8u32, 16, 24] {
                        reg_jobs.push((r, sh, 0x01));
                        reg_jobs.push((r, sh, 0xA5));
                    }
                }

                for wave in reg_jobs.chunks(wave_size) {
                    let wave_results: Vec<Option<[u8; 16]>> = thread::scope(|s| {
                        let chunk_sz = (wave.len() + n_threads - 1) / n_threads;
                        let mut handles = Vec::new();
                        for sub in wave.chunks(chunk_sz.max(1)) {
                            handles.push(s.spawn(move || {
                                let mut local_out = Vec::with_capacity(sub.len());
                                for &(reg_idx, byte_shift, mask) in sub {
                                    let res = (|| -> Option<[u8; 16]> {
                                        let mut uc = spawn_worker_backend(init).ok()?;
                                        let mut rst = Box::new(RegFaultInjectState {
                                            api: uc.api(),
                                            target_hit,
                                            cur_hit: 0,
                                            reg_id: arm64_x_reg(reg_idx),
                                            byte_shift,
                                            xor_mask: mask,
                                        });
                                        let rud =
                                            rst.as_mut() as *mut RegFaultInjectState as *mut c_void;
                                        let hc = uc
                                            .hook_add_code(cb_dfa_inject_reg, rud, loop_pc, loop_pc)
                                            .ok()?;
                                        let _ = uc.emu_start(
                                            init.entry,
                                            init.until,
                                            0,
                                            init.max_insns as usize,
                                        );
                                        let _ = uc.hook_del(hc);
                                        let mut ct = [0u8; 16];
                                        uc.mem_read(cfg.ct_addr, &mut ct).ok()?;
                                        Some(ct)
                                    })();
                                    local_out.push(res);
                                }
                                local_out
                            }));
                        }
                        let mut merged = Vec::new();
                        for h in handles {
                            if let Ok(v) = h.join() {
                                merged.extend(v);
                            }
                        }
                        merged
                    });

                    trials_executed += wave.len();
                    for maybe_ct in wave_results {
                        if let Some(ct) = maybe_ct {
                            if let Some(g) = classify_pq_fault_group(&clean_ct, &ct) {
                                group_counts[g] += 1;
                                faulted_cts.push(ct);
                            }
                        }
                    }

                    if group_counts.iter().all(|&c| c >= 2) {
                        let probe =
                            solve_pq_aes128_dfa(&clean_ct, &faulted_cts, cfg.known_pt.as_ref());
                        if probe.ok {
                            return Ok(LiveDfaReport {
                                dfa: DfaAttackResult {
                                    elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                                    ..probe
                                },
                                clean_ct,
                                total_writes_profiled: total_writes,
                                trials_executed,
                                valid_pq_faults_collected: faulted_cts.len(),
                            });
                        }
                    }
                }
            }
        }
    }

    let mut dfa = solve_pq_aes128_dfa(&clean_ct, &faulted_cts, cfg.known_pt.as_ref());
    dfa.elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok(LiveDfaReport {
        dfa,
        clean_ct,
        total_writes_profiled: total_writes,
        trials_executed,
        valid_pq_faults_collected: faulted_cts.len(),
    })
}

// ============================================================================
// L1+ Automated White-Box SM4-128 DFA Engine (GB/T 32907-2016)
// ============================================================================

pub const SM4_SBOX: [u8; 256] = [
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
];

pub const SM4_FK: [u32; 4] = [0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc];

pub const SM4_CK: [u32; 32] = [
    0x00070e15, 0x1c232a31, 0x383f464d, 0x545b6269, 0x70777e85, 0x8c939aa1, 0xa8afb6bd, 0xc4cbd2d9,
    0xe0e7eef5, 0xfc030a11, 0x181f262d, 0x343b4249, 0x50575e65, 0x6c737a81, 0x888f969d, 0xa4abb2b9,
    0xc0c7ced5, 0xdce3eaf1, 0xf8ff060d, 0x141b2229, 0x30373e45, 0x4c535a61, 0x686f767d, 0x848b9299,
    0xa0a7aeb5, 0xbcc3cad1, 0xd8dfe6ed, 0xf4fb0209, 0x10171e25, 0x2c333a41, 0x484f565d, 0x646b7279,
];

#[inline]
pub const fn sm4_tau(a: u32) -> u32 {
    ((SM4_SBOX[((a >> 24) & 0xFF) as usize] as u32) << 24)
        | ((SM4_SBOX[((a >> 16) & 0xFF) as usize] as u32) << 16)
        | ((SM4_SBOX[((a >> 8) & 0xFF) as usize] as u32) << 8)
        | (SM4_SBOX[(a & 0xFF) as usize] as u32)
}

#[inline]
pub const fn sm4_l(b: u32) -> u32 {
    b ^ b.rotate_left(2) ^ b.rotate_left(10) ^ b.rotate_left(18) ^ b.rotate_left(24)
}

/// Exact inverse of SM4 linear diffusion `L(B)` over GF(2)[x]/(x^32+1):
/// `L^-1(C) = L^31(C)` = XOR of rotations `[0, 2, 4, 8, 12, 14, 16, 18, 22, 24, 30]`.
#[inline]
pub const fn sm4_l_inv(c: u32) -> u32 {
    c ^ c.rotate_left(2)
        ^ c.rotate_left(4)
        ^ c.rotate_left(8)
        ^ c.rotate_left(12)
        ^ c.rotate_left(14)
        ^ c.rotate_left(16)
        ^ c.rotate_left(18)
        ^ c.rotate_left(22)
        ^ c.rotate_left(24)
        ^ c.rotate_left(30)
}

#[inline]
pub const fn sm4_t(x: u32) -> u32 {
    sm4_l(sm4_tau(x))
}

#[inline]
pub const fn sm4_l_key(b: u32) -> u32 {
    b ^ b.rotate_left(13) ^ b.rotate_left(23)
}

#[inline]
pub const fn sm4_t_key(x: u32) -> u32 {
    sm4_l_key(sm4_tau(x))
}

#[inline]
fn bytes16_to_be_words(b: &[u8; 16]) -> [u32; 4] {
    [
        u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
    ]
}

#[inline]
fn be_words_to_bytes16(w: &[u32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&w[0].to_be_bytes());
    out[4..8].copy_from_slice(&w[1].to_be_bytes());
    out[8..12].copy_from_slice(&w[2].to_be_bytes());
    out[12..16].copy_from_slice(&w[3].to_be_bytes());
    out
}

/// Standard GB/T 32907-2016 SM4-128 key expansion: `MK[16] -> rk[32]`.
pub fn sm4_expand_key(mk: &[u8; 16]) -> [u32; 32] {
    let mkw = bytes16_to_be_words(mk);
    let mut k = [0u32; 36];
    for i in 0..4 {
        k[i] = mkw[i] ^ SM4_FK[i];
    }
    let mut rk = [0u32; 32];
    for i in 0..32 {
        k[i + 4] = k[i] ^ sm4_t_key(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ SM4_CK[i]);
        rk[i] = k[i + 4];
    }
    rk
}

/// Exact SM4-128 reverse key schedule: `[rk28, rk29, rk30, rk31] -> MK[16]`.
pub fn sm4_invert_key_schedule(last4_rks: &[u32; 4]) -> [u8; 16] {
    let mut k = [0u32; 36];
    // rk[28]=K[32], rk[29]=K[33], rk[30]=K[34], rk[31]=K[35]
    k[32] = last4_rks[0];
    k[33] = last4_rks[1];
    k[34] = last4_rks[2];
    k[35] = last4_rks[3];
    for i in (0..32).rev() {
        k[i] = k[i + 4] ^ sm4_t_key(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ SM4_CK[i]);
    }
    let mk_words = [
        k[0] ^ SM4_FK[0],
        k[1] ^ SM4_FK[1],
        k[2] ^ SM4_FK[2],
        k[3] ^ SM4_FK[3],
    ];
    be_words_to_bytes16(&mk_words)
}

/// Standard GB/T 32907-2016 SM4-128 single-block encryption.
pub fn sm4_encrypt_block(pt: &[u8; 16], mk: &[u8; 16]) -> [u8; 16] {
    let rk = sm4_expand_key(mk);
    let mut x = [0u32; 36];
    let ptw = bytes16_to_be_words(pt);
    x[0..4].copy_from_slice(&ptw);
    for i in 0..32 {
        x[i + 4] = x[i] ^ sm4_t(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ rk[i]);
    }
    be_words_to_bytes16(&[x[35], x[34], x[33], x[32]])
}

#[derive(Debug, Clone)]
pub struct Sm4DfaResult {
    pub ok: bool,
    pub recovered_mk: Option<[u8; 16]>,
    pub recovered_rks_28_31: Option<[u32; 4]>,
    pub verified_with_plaintext: bool,
    pub total_faults_supplied: usize,
    /// Valid faults matched for rounds `[31, 30, 29, 28]` respectively.
    pub valid_faults_per_round: [usize; 4],
    pub elapsed_ms: f64,
    pub message: String,
}

/// Peel one SM4 round backwards from state `[X_{r+4}, X_{r+3}, X_{r+2}, X_{r+1}]` using `rk_r`
/// to recover `[X_{r+3}, X_{r+2}, X_{r+1}, X_r]`.
#[inline]
fn sm4_peel_round(w: [u32; 4], rk: u32) -> [u32; 4] {
    let x_r = w[0] ^ sm4_t(w[1] ^ w[2] ^ w[3] ^ rk);
    [w[1], w[2], w[3], x_r]
}

/// Solve candidate 32-bit round key `rk_r` from clean state `[X_{r+4}, X_{r+3}, X_{r+2}, X_{r+1}]`
/// and faulted states where a fault entered `X_{r+3}` right before round `r`.
/// Supports BOTH single-byte faults AND multi-byte / full-word faults with noise-tolerant voting.
fn solve_sm4_single_round(clean_w: [u32; 4], faulted_ws: &[[u32; 4]]) -> (Vec<u32>, usize) {
    let mut lane_votes: [[usize; 256]; 4] = [[0; 256]; 4];
    let mut lane_faults = [0usize; 4];
    let mut valid_faults = 0usize;

    let a_clean = clean_w[1] ^ clean_w[2] ^ clean_w[3];

    for &fw in faulted_ws {
        // Must preserve X_{r+2} and X_{r+1}, and perturb both X_{r+3} and X_{r+4}.
        if fw[2] != clean_w[2] || fw[3] != clean_w[3] || fw[1] == clean_w[1] || fw[0] == clean_w[0]
        {
            continue;
        }
        let a_fault = fw[1] ^ fw[2] ^ fw[3];
        let da = a_clean ^ a_fault;
        let db = sm4_l_inv(clean_w[0] ^ fw[0]);

        // Byte-level consistency check + per-lane candidate extraction
        let mut lane_cands: [Vec<u8>; 4] = std::array::from_fn(|_| Vec::new());
        let mut consistent = true;
        for j in 0..4 {
            let sh = 24 - (j * 8);
            let daj = ((da >> sh) & 0xFF) as u8;
            let dbj = ((db >> sh) & 0xFF) as u8;
            if daj == 0 && dbj != 0 {
                consistent = false;
                break;
            }
            if daj != 0 && dbj == 0 {
                consistent = false;
                break;
            }
            if daj != 0 {
                let acj = ((a_clean >> sh) & 0xFF) as u8;
                let afj = ((a_fault >> sh) & 0xFF) as u8;
                for k in 0u16..256 {
                    let kb = k as u8;
                    if (SM4_SBOX[(acj ^ kb) as usize] ^ SM4_SBOX[(afj ^ kb) as usize]) == dbj {
                        lane_cands[j].push(kb);
                    }
                }
                if lane_cands[j].is_empty() {
                    consistent = false;
                    break;
                }
            }
        }
        if !consistent {
            continue;
        }
        valid_faults += 1;
        for j in 0..4 {
            if !lane_cands[j].is_empty() {
                lane_faults[j] += 1;
                for &kb in &lane_cands[j] {
                    lane_votes[j][kb as usize] += 1;
                }
            }
        }
    }

    if lane_faults.iter().any(|&c| c == 0) {
        return (Vec::new(), valid_faults);
    }

    let mut top_bytes: [Vec<u8>; 4] = std::array::from_fn(|_| Vec::new());
    for j in 0..4 {
        let max_v = lane_votes[j].iter().copied().max().unwrap_or(0);
        if max_v == 0 {
            return (Vec::new(), valid_faults);
        }
        for k in 0u16..256 {
            if lane_votes[j][k as usize] == max_v {
                top_bytes[j].push(k as u8);
            }
        }
    }

    let total: usize = top_bytes
        .iter()
        .fold(1usize, |acc, v| acc.saturating_mul(v.len()));
    if total > 4096 {
        return (Vec::new(), valid_faults);
    }

    let mut rks = Vec::with_capacity(total);
    for &b0 in &top_bytes[0] {
        for &b1 in &top_bytes[1] {
            for &b2 in &top_bytes[2] {
                for &b3 in &top_bytes[3] {
                    rks.push(
                        ((b0 as u32) << 24)
                            | ((b1 as u32) << 16)
                            | ((b2 as u32) << 8)
                            | (b3 as u32),
                    );
                }
            }
        }
    }
    (rks, valid_faults)
}

/// Offline 4-round sequential SM4-128 DFA solver: recovers `rk[31] -> rk[30] -> rk[29] -> rk[28] -> MK`.
pub fn solve_sm4_dfa(
    clean_ct: &[u8; 16],
    faulted_cts: &[[u8; 16]],
    known_pt: Option<&[u8; 16]>,
) -> Sm4DfaResult {
    let t0 = Instant::now();
    let w31 = bytes16_to_be_words(clean_ct);
    let f31: Vec<[u32; 4]> = faulted_cts.iter().map(bytes16_to_be_words).collect();

    let mut best_counts = [0usize; 4];
    let (rk31_cands, v31) = solve_sm4_single_round(w31, &f31);
    best_counts[0] = v31;

    if rk31_cands.is_empty() {
        return Sm4DfaResult {
            ok: false,
            recovered_mk: None,
            recovered_rks_28_31: None,
            verified_with_plaintext: false,
            total_faults_supplied: faulted_cts.len(),
            valid_faults_per_round: best_counts,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            message: format!(
                "insufficient round-31 faults (valid={:?}); need faults on X34 before round 31",
                best_counts
            ),
        };
    }

    let mut surviving: Vec<([u8; 16], [u32; 4], [usize; 4])> = Vec::new();
    let mut visited_combos = 0usize;

    for &rk31 in rk31_cands.iter().take(64) {
        let w30 = sm4_peel_round(w31, rk31);
        let f30: Vec<[u32; 4]> = f31.iter().map(|&w| sm4_peel_round(w, rk31)).collect();
        let (rk30_cands, v30) = solve_sm4_single_round(w30, &f30);
        if v30 > best_counts[1] {
            best_counts[1] = v30;
        }
        for &rk30 in rk30_cands.iter().take(64) {
            let w29 = sm4_peel_round(w30, rk30);
            let f29: Vec<[u32; 4]> = f30.iter().map(|&w| sm4_peel_round(w, rk30)).collect();
            let (rk29_cands, v29) = solve_sm4_single_round(w29, &f29);
            if v29 > best_counts[2] {
                best_counts[2] = v29;
            }
            for &rk29 in rk29_cands.iter().take(64) {
                let w28 = sm4_peel_round(w29, rk29);
                let f28: Vec<[u32; 4]> = f29.iter().map(|&w| sm4_peel_round(w, rk29)).collect();
                let (rk28_cands, v28) = solve_sm4_single_round(w28, &f28);
                if v28 > best_counts[3] {
                    best_counts[3] = v28;
                }
                for &rk28 in rk28_cands.iter().take(64) {
                    visited_combos += 1;
                    if visited_combos > 65_536 {
                        break;
                    }
                    let rks = [rk28, rk29, rk30, rk31];
                    let mk = sm4_invert_key_schedule(&rks);
                    if let Some(pt) = known_pt {
                        if sm4_encrypt_block(pt, &mk) == *clean_ct {
                            return Sm4DfaResult {
                                ok: true,
                                recovered_mk: Some(mk),
                                recovered_rks_28_31: Some(rks),
                                verified_with_plaintext: true,
                                total_faults_supplied: faulted_cts.len(),
                                valid_faults_per_round: [v31, v30, v29, v28],
                                elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                                message: "recovered & verified SM4-128 master key via 4-round DFA"
                                    .to_string(),
                            };
                        }
                    } else {
                        surviving.push((mk, rks, [v31, v30, v29, v28]));
                    }
                }
            }
        }
    }

    if known_pt.is_none() && surviving.len() == 1 {
        let (mk, rks, counts) = surviving[0];
        return Sm4DfaResult {
            ok: true,
            recovered_mk: Some(mk),
            recovered_rks_28_31: Some(rks),
            verified_with_plaintext: false,
            total_faults_supplied: faulted_cts.len(),
            valid_faults_per_round: counts,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            message: "recovered unique SM4-128 master key (ciphertext-only 4-round DFA)".to_string(),
        };
    }

    Sm4DfaResult {
        ok: false,
        recovered_mk: None,
        recovered_rks_28_31: None,
        verified_with_plaintext: false,
        total_faults_supplied: faulted_cts.len(),
        valid_faults_per_round: best_counts,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        message: format!(
            "SM4 DFA incomplete/ambiguous (valid faults per round [31,30,29,28]={:?}, surviving={})",
            best_counts,
            surviving.len()
        ),
    }
}

#[derive(Debug, Clone)]
pub struct LiveSm4DfaReport {
    pub dfa: Sm4DfaResult,
    pub clean_ct: [u8; 16],
    pub total_writes_profiled: usize,
    pub trials_executed: usize,
    pub valid_faults_collected: usize,
}

struct WordFaultInjectState {
    api: &'static UnicornApi,
    target_write_idx: usize,
    lane_offset: u64,
    flip_len: usize,
    xor_mask: u32,
    counter: usize,
    injected: bool,
    pending_flip_addr: Option<u64>,
}

extern "C" fn cb_sm4_inject_write(
    uc: UcEngine,
    _access: c_int,
    address: u64,
    size: c_int,
    _value: i64,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut WordFaultInjectState) };
    if let Some(paddr) = st.pending_flip_addr.take() {
        let mut buf = [0u8; 4];
        let n = st.flip_len.clamp(1, 4);
        if unsafe { (st.api.uc_mem_read)(uc, paddr, buf.as_mut_ptr(), n as u64) } == 0 {
            let mask_b = st.xor_mask.to_le_bytes();
            for i in 0..n {
                buf[i] ^= mask_b[i];
            }
            let _ = unsafe { (st.api.uc_mem_write)(uc, paddr, buf.as_ptr(), n as u64) };
        }
    }
    let idx = st.counter;
    st.counter += 1;
    if !st.injected && idx == st.target_write_idx {
        st.injected = true;
        let sz = size.max(1) as u64;
        let off = if st.lane_offset < sz { st.lane_offset } else { 0 };
        st.pending_flip_addr = Some(address + off);
    }
}

extern "C" fn cb_sm4_post_store_code(
    uc: UcEngine,
    _address: u64,
    _size: u32,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut WordFaultInjectState) };
    if let Some(paddr) = st.pending_flip_addr.take() {
        let mut buf = [0u8; 4];
        let n = st.flip_len.clamp(1, 4);
        if unsafe { (st.api.uc_mem_read)(uc, paddr, buf.as_mut_ptr(), n as u64) } == 0 {
            let mask_b = st.xor_mask.to_le_bytes();
            for i in 0..n {
                buf[i] ^= mask_b[i];
            }
            let _ = unsafe { (st.api.uc_mem_write)(uc, paddr, buf.as_ptr(), n as u64) };
        }
    }
}

struct WordRegFaultInjectState {
    api: &'static UnicornApi,
    target_hit: usize,
    cur_hit: usize,
    reg_id: c_int,
    shift: u32,
    xor_mask: u32,
}

extern "C" fn cb_sm4_inject_reg(
    uc: UcEngine,
    _address: u64,
    _size: u32,
    user_data: *mut c_void,
) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut WordRegFaultInjectState) };
    st.cur_hit += 1;
    if st.cur_hit == st.target_hit {
        let mut val: u64 = 0;
        if unsafe { (st.api.uc_reg_read)(uc, st.reg_id, &mut val as *mut u64 as *mut c_void) } == 0
        {
            val ^= (st.xor_mask as u64) << st.shift;
            let _ = unsafe {
                (st.api.uc_reg_write)(uc, st.reg_id, &val as *const u64 as *const c_void)
            };
        }
    }
}

/// Automated Parallel COW Unicorn Fault-Injection + 4-Round SM4-128 Key Recovery.
/// Supports BOTH memory-spilled SM4 state (`uint32_t x[36]` / VMP RAM) AND `-O2`/`-O3`
/// register-allocated SM4 loops!
pub fn dfa_attack_sm4_live(
    init: &WorkerInitState,
    cfg: &LiveDfaConfig,
) -> Result<LiveSm4DfaReport, BackendError> {
    let t0 = Instant::now();
    let range_lo = if cfg.state_range_begin != 0 {
        cfg.state_range_begin
    } else {
        1
    };
    let range_hi = if cfg.state_range_end != 0 {
        cfg.state_range_end
    } else {
        0
    };

    // 1. Clean baseline run: capture clean_ct + write profile + block hit profile
    let mut clean_uc = spawn_worker_backend(init)?;
    let mut prof = Box::new(WriteProfileState {
        api: clean_uc.api(),
        target_pc: cfg.target_pc,
        writes: Vec::new(),
        counter: 0,
    });
    let mut blk_prof = Box::new(BlockHitProfileState {
        hits: HashMap::new(),
    });
    let pud = prof.as_mut() as *mut WriteProfileState as *mut c_void;
    let bud = blk_prof.as_mut() as *mut BlockHitProfileState as *mut c_void;
    let h_prof = clean_uc.hook_add_mem_write(cb_dfa_profile_write, pud, range_lo, range_hi)?;
    let h_blk = clean_uc.hook_add_block(cb_dfa_profile_block, bud, 1, 0)?;
    clean_uc.emu_start(init.entry, init.until, 0, init.max_insns as usize)?;
    let _ = clean_uc.hook_del(h_prof);
    let _ = clean_uc.hook_del(h_blk);

    let mut clean_ct = [0u8; 16];
    clean_uc.mem_read(cfg.ct_addr, &mut clean_ct)?;
    let total_writes = prof.writes.len();

    let n_threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8);
    let wave_size = (n_threads * 4).max(16);

    let mut faulted_cts: Vec<[u8; 16]> = Vec::new();
    let mut seen_cts: HashSet<[u8; 16]> = HashSet::new();
    seen_cts.insert(clean_ct);
    let mut trials_executed = 0usize;

    // 3 distinct full-word masks uniquely resolve all 4 bytes of a round key in just 3 trials!
    const WORD_MASKS: [u32; 3] = [0x0102_0408, 0xA55A_3CC3, 0x5A3C_C3A5];

    // 2. Strategy A: Memory-write fault injection (last N writes in reverse chronological order)
    if total_writes > 0 {
        let max_trials = cfg.max_trials.max(96);
        let mut jobs: Vec<(usize, u64, usize, u32)> = Vec::new();
        for &(w_idx, _pc, _addr, sz) in prof.writes.iter().rev() {
            let sz_usize = (sz as usize).clamp(1, 8);
            if sz_usize >= 4 {
                let lanes = sz_usize / 4;
                for lane in 0..lanes {
                    for &mask in &WORD_MASKS {
                        jobs.push((w_idx, (lane * 4) as u64, 4, mask));
                    }
                }
            } else {
                for &mask in &WORD_MASKS {
                    jobs.push((w_idx, 0, sz_usize, mask));
                }
            }
            if jobs.len() >= max_trials {
                jobs.truncate(max_trials);
                break;
            }
        }

        for wave in jobs.chunks(wave_size) {
            let wave_results: Vec<Option<[u8; 16]>> = thread::scope(|s| {
                let chunk_sz = (wave.len() + n_threads - 1) / n_threads;
                let mut handles = Vec::new();
                for sub in wave.chunks(chunk_sz.max(1)) {
                    handles.push(s.spawn(move || {
                        let mut local = Vec::with_capacity(sub.len());
                        for &(w_idx, lane_off, flen, mask) in sub {
                            let res = (|| -> Option<[u8; 16]> {
                                let mut uc = spawn_worker_backend(init).ok()?;
                                let mut fst = Box::new(WordFaultInjectState {
                                    api: uc.api(),
                                    target_write_idx: w_idx,
                                    lane_offset: lane_off,
                                    flip_len: flen,
                                    xor_mask: mask,
                                    counter: 0,
                                    injected: false,
                                    pending_flip_addr: None,
                                });
                                let fud =
                                    fst.as_mut() as *mut WordFaultInjectState as *mut c_void;
                                let hw = uc
                                    .hook_add_mem_write(cb_sm4_inject_write, fud, range_lo, range_hi)
                                    .ok()?;
                                let hc = uc
                                    .hook_add_code(cb_sm4_post_store_code, fud, 1, 0)
                                    .ok()?;
                                let _ = uc.emu_start(
                                    init.entry,
                                    init.until,
                                    0,
                                    init.max_insns as usize,
                                );
                                let _ = uc.hook_del(hw);
                                let _ = uc.hook_del(hc);
                                let mut ct = [0u8; 16];
                                uc.mem_read(cfg.ct_addr, &mut ct).ok()?;
                                Some(ct)
                            })();
                            local.push(res);
                        }
                        local
                    }));
                }
                let mut merged = Vec::new();
                for h in handles {
                    if let Ok(v) = h.join() {
                        merged.extend(v);
                    }
                }
                merged
            });

            trials_executed += wave.len();
            for maybe_ct in wave_results {
                if let Some(ct) = maybe_ct {
                    if seen_cts.insert(ct) {
                        faulted_cts.push(ct);
                    }
                }
            }

            if faulted_cts.len() >= 8 {
                let probe = solve_sm4_dfa(&clean_ct, &faulted_cts, cfg.known_pt.as_ref());
                if probe.ok {
                    return Ok(LiveSm4DfaReport {
                        dfa: Sm4DfaResult {
                            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                            ..probe
                        },
                        clean_ct,
                        total_writes_profiled: total_writes,
                        trials_executed,
                        valid_faults_collected: faulted_cts.len(),
                    });
                }
            }
        }
    }

    // 3. Strategy B: Register-state fault injection at SM4 round loop header (for `-O2`/`-O3` register loops!)
    let probe_a = solve_sm4_dfa(&clean_ct, &faulted_cts, cfg.known_pt.as_ref());
    if probe_a.ok {
        return Ok(LiveSm4DfaReport {
            dfa: Sm4DfaResult {
                elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                ..probe_a
            },
            clean_ct,
            total_writes_profiled: total_writes,
            trials_executed,
            valid_faults_collected: faulted_cts.len(),
        });
    }

    let mut round_headers: Vec<(u64, usize)> = if cfg.target_pc != 0 {
        let h = blk_prof.hits.get(&cfg.target_pc).copied().unwrap_or(32);
        vec![(cfg.target_pc, h)]
    } else {
        let mut cands: Vec<(u64, usize)> = blk_prof
            .hits
            .iter()
            .filter(|&(_, &cnt)| {
                (28..=36).contains(&cnt) || (14..=18).contains(&cnt) || (7..=10).contains(&cnt)
            })
            .map(|(&pc, &cnt)| (pc, cnt))
            .collect();
        cands.sort_by(|a, b| {
            let da = (a.1 as isize - 32).abs();
            let db = (b.1 as isize - 32).abs();
            da.cmp(&db).then_with(|| a.0.cmp(&b.0))
        });
        cands.truncate(6);
        cands
    };

    for (loop_pc, total_hits) in round_headers.drain(..) {
        let mut hit_targets: Vec<usize> = Vec::new();
        for delta in [1isize, 0, -1, -2, -3, -4] {
            let h = (total_hits as isize + delta).max(1) as usize;
            if !hit_targets.contains(&h) {
                hit_targets.push(h);
            }
        }
        for target_hit in hit_targets {
            let mut reg_jobs: Vec<(usize, u32, u32)> = Vec::new();
            for r in 0..31usize {
                for &mask in &WORD_MASKS {
                    reg_jobs.push((r, 0, mask));
                }
            }
            for wave in reg_jobs.chunks(wave_size) {
                let wave_results: Vec<Option<[u8; 16]>> = thread::scope(|s| {
                    let chunk_sz = (wave.len() + n_threads - 1) / n_threads;
                    let mut handles = Vec::new();
                    for sub in wave.chunks(chunk_sz.max(1)) {
                        handles.push(s.spawn(move || {
                            let mut local = Vec::with_capacity(sub.len());
                            for &(reg_idx, shift, mask) in sub {
                                let res = (|| -> Option<[u8; 16]> {
                                    let mut uc = spawn_worker_backend(init).ok()?;
                                    let mut rst = Box::new(WordRegFaultInjectState {
                                        api: uc.api(),
                                        target_hit,
                                        cur_hit: 0,
                                        reg_id: arm64_x_reg(reg_idx),
                                        shift,
                                        xor_mask: mask,
                                    });
                                    let rud = rst.as_mut() as *mut WordRegFaultInjectState
                                        as *mut c_void;
                                    let hc = uc
                                        .hook_add_code(cb_sm4_inject_reg, rud, loop_pc, loop_pc)
                                        .ok()?;
                                    let _ = uc.emu_start(
                                        init.entry,
                                        init.until,
                                        0,
                                        init.max_insns as usize,
                                    );
                                    let _ = uc.hook_del(hc);
                                    let mut ct = [0u8; 16];
                                    uc.mem_read(cfg.ct_addr, &mut ct).ok()?;
                                    Some(ct)
                                })();
                                local.push(res);
                            }
                            local
                        }));
                    }
                    let mut merged = Vec::new();
                    for h in handles {
                        if let Ok(v) = h.join() {
                            merged.extend(v);
                        }
                    }
                    merged
                });

                trials_executed += wave.len();
                for maybe_ct in wave_results {
                    if let Some(ct) = maybe_ct {
                        if seen_cts.insert(ct) {
                            faulted_cts.push(ct);
                        }
                    }
                }
            }

            if faulted_cts.len() >= 8 {
                let probe = solve_sm4_dfa(&clean_ct, &faulted_cts, cfg.known_pt.as_ref());
                if probe.ok {
                    return Ok(LiveSm4DfaReport {
                        dfa: Sm4DfaResult {
                            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                            ..probe
                        },
                        clean_ct,
                        total_writes_profiled: total_writes,
                        trials_executed,
                        valid_faults_collected: faulted_cts.len(),
                    });
                }
            }
        }
    }

    let mut dfa = solve_sm4_dfa(&clean_ct, &faulted_cts, cfg.known_pt.as_ref());
    dfa.elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok(LiveSm4DfaReport {
        dfa,
        clean_ct,
        total_writes_profiled: total_writes,
        trials_executed,
        valid_faults_collected: faulted_cts.len(),
    })
}
