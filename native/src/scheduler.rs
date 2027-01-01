//! Cooperative Multi-Threading (`CooperativeScheduler`) + ARM64 Linux Signal Frame Delivery
//! (`SignalDispatcher` with exact `siginfo_t` + `ucontext_t` + `rt_sigreturn` trampoline).

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::os::raw::c_void;

use crate::backend::{Arm64Gprs, BackendError, CpuBackend, CpuContext, Unicorn2Backend};
use crate::memory::{align_down, LayeredMemory, PAGE_SIZE};
use crate::observer::{
    ActiveCallbackCtx, ActiveCallbackGuard, BoundaryManager, BoundaryStopReason, CALLBACK_CONTINUE,
    CALLBACK_STOP_OK,
};
use crate::unicorn_ffi::{
    arm64_x_reg, UcEngine, UnicornApi, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_TPIDR_EL0,
    UC_ARM64_REG_X0, UC_ARM64_REG_X30, UC_ERR_FETCH_PROT, UC_ERR_FETCH_UNMAPPED, UC_ERR_READ_PROT,
    UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_PROT, UC_ERR_WRITE_UNMAPPED, UC_PROT_EXEC, UC_PROT_READ,
};

// ---- Linux AArch64 Signal Numbers ----
pub const SIGILL: i32 = 4;
pub const SIGTRAP: i32 = 5;
pub const SIGBUS: i32 = 7;
pub const SIGFPE: i32 = 8;
pub const SIGSEGV: i32 = 11;
pub const SIGSYS: i32 = 31;

// ---- Linux AArch64 Syscall Numbers ----
pub const SYS_EXIT: u64 = 93;
pub const SYS_EXIT_GROUP: u64 = 94;
pub const SYS_FUTEX: u64 = 98;
pub const SYS_SCHED_YIELD: u64 = 124;
pub const SYS_RT_SIGACTION: u64 = 134;
pub const SYS_RT_SIGRETURN: u64 = 139;
pub const SYS_GETPID: u64 = 172;
pub const SYS_GETTID: u64 = 178;
pub const SYS_MUNMAP: u64 = 215;
pub const SYS_CLONE: u64 = 220;
pub const SYS_MMAP: u64 = 222;
pub const SYS_MPROTECT: u64 = 226;

// ---- Futex Ops ----
pub const FUTEX_WAIT: u64 = 0;
pub const FUTEX_WAKE: u64 = 1;
pub const FUTEX_CMD_MASK: u64 = 0x7F;
pub const EAGAIN_NEG: u64 = (-11i64) as u64;

// ---- ARM64 Linux rt_sigframe ABI Offsets ----
pub const SIGINFO_SIZE: u64 = 128;
pub const UCONTEXT_OFFSET: u64 = 128;
pub const UCONTEXT_MCONTEXT_OFFSET: u64 = 176; // 0xB0: exact AArch64 Linux offsetof(ucontext_t, uc_mcontext)
pub const MCONTEXT_FAULT_ADDR_OFF: u64 = 0;
pub const MCONTEXT_REGS_OFF: u64 = 8; // regs[0..31] -> 248 bytes
pub const MCONTEXT_SP_OFF: u64 = 256;
pub const MCONTEXT_PC_OFF: u64 = 264;
pub const MCONTEXT_PSTATE_OFF: u64 = 272;
pub const RT_SIGFRAME_ALLOC_SIZE: u64 = 1024; // 16-byte aligned

/// Dedicated RX trampoline VA containing: `mov x8, #139; svc #0`.
pub const SIGRETURN_TRAMPOLINE_VA: u64 = 0x7FFF_4000;
/// Default thread exit sentinel VA.
pub const DEFAULT_EXIT_SENTINEL: u64 = 0x7FFF_8000;

/// ARM64 Linux `rt_sigaction` registration.
#[derive(Debug, Clone, Copy)]
pub struct SigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

/// Record of a delivered signal (for diagnostics & testing).
#[derive(Debug, Clone, Copy)]
pub struct SignalEvent {
    pub signo: i32,
    pub fault_addr: u64,
    pub fault_pc: u64,
    pub handler: u64,
    pub returned: bool,
}

/// ARM64 Linux Signal Dispatcher: builds authentic `siginfo_t` + `ucontext_t` stack frames,
/// redirects execution to the registered handler with `LR = rt_sigreturn trampoline`, and
/// restores modified `ucontext_t` GPRs/SP/PC/PSTATE on `rt_sigreturn`.
pub struct SignalDispatcher {
    handlers: HashMap<i32, SigAction>,
    trampoline_va: u64,
    trampoline_mapped: bool,
    pub events: Vec<SignalEvent>,
}

impl Default for SignalDispatcher {
    fn default() -> Self {
        Self::new(SIGRETURN_TRAMPOLINE_VA)
    }
}

impl SignalDispatcher {
    pub fn new(trampoline_va: u64) -> Self {
        Self {
            handlers: HashMap::new(),
            trampoline_va: align_down(trampoline_va),
            trampoline_mapped: false,
            events: Vec::new(),
        }
    }

    pub fn trampoline_va(&self) -> u64 {
        self.trampoline_va
    }

    pub fn ensure_trampoline(&mut self, backend: &mut Unicorn2Backend) -> Result<(), BackendError> {
        if self.trampoline_mapped {
            return Ok(());
        }
        // Check if already mapped
        let already = backend
            .mem_regions()
            .unwrap_or_default()
            .iter()
            .any(|r| self.trampoline_va >= r.begin && self.trampoline_va <= r.end);
        if !already {
            backend.mem_map(self.trampoline_va, PAGE_SIZE, UC_PROT_READ | UC_PROT_EXEC)?;
        }
        // mov x8, #139 (0xD2801168) ; svc #0 (0xD4000001)
        let mut code = [0u8; 8];
        code[0..4].copy_from_slice(&0xD280_1168u32.to_le_bytes());
        code[4..8].copy_from_slice(&0xD400_0001u32.to_le_bytes());
        backend.mem_write(self.trampoline_va, &code)?;
        self.trampoline_mapped = true;
        Ok(())
    }

    pub fn register_handler(&mut self, signo: i32, action: SigAction) {
        if action.handler == 0 || action.handler == 1 {
            // SIG_DFL (0) / SIG_IGN (1)
            self.handlers.remove(&signo);
        } else {
            self.handlers.insert(signo, action);
        }
    }

    pub fn get_handler(&self, signo: i32) -> Option<SigAction> {
        self.handlers.get(&signo).copied()
    }

    /// Push ARM64 Linux `rt_sigframe` (`siginfo_t` + `ucontext_t`) onto the current stack
    /// and update registers to enter the registered signal handler.
    pub fn deliver_signal(
        &mut self,
        backend: &mut Unicorn2Backend,
        signo: i32,
        fault_addr: u64,
        si_code: i32,
    ) -> Result<bool, BackendError> {
        let Some(action) = self.handlers.get(&signo).copied() else {
            return Ok(false);
        };
        self.ensure_trampoline(backend)?;

        let gprs = backend.read_gprs()?;
        let new_sp = gprs.sp.saturating_sub(RT_SIGFRAME_ALLOC_SIZE) & !0xFu64;
        let siginfo_ptr = new_sp;
        let ucontext_ptr = new_sp + UCONTEXT_OFFSET;

        // Build 1024-byte rt_sigframe
        let mut frame = [0u8; RT_SIGFRAME_ALLOC_SIZE as usize];
        // siginfo_t
        frame[0..4].copy_from_slice(&signo.to_le_bytes());
        frame[4..8].copy_from_slice(&0i32.to_le_bytes()); // si_errno
        frame[8..12].copy_from_slice(&si_code.to_le_bytes());
        frame[16..24].copy_from_slice(&fault_addr.to_le_bytes());

        // ucontext_t
        let uc = UCONTEXT_OFFSET as usize;
        let mc = uc + UCONTEXT_MCONTEXT_OFFSET as usize;
        frame[mc + MCONTEXT_FAULT_ADDR_OFF as usize..mc + MCONTEXT_FAULT_ADDR_OFF as usize + 8]
            .copy_from_slice(&fault_addr.to_le_bytes());
        for i in 0..31 {
            let off = mc + MCONTEXT_REGS_OFF as usize + i * 8;
            frame[off..off + 8].copy_from_slice(&gprs.x[i].to_le_bytes());
        }
        let sp_off = mc + MCONTEXT_SP_OFF as usize;
        let pc_off = mc + MCONTEXT_PC_OFF as usize;
        let ps_off = mc + MCONTEXT_PSTATE_OFF as usize;
        frame[sp_off..sp_off + 8].copy_from_slice(&gprs.sp.to_le_bytes());
        frame[pc_off..pc_off + 8].copy_from_slice(&gprs.pc.to_le_bytes());
        frame[ps_off..ps_off + 8].copy_from_slice(&gprs.nzcv.to_le_bytes());

        backend.mem_write(new_sp, &frame)?;

        // Prepare handler entry state: void handler(int sig, siginfo_t *info, void *ucontext)
        let mut next = gprs;
        next.x[0] = signo as u64;
        next.x[1] = siginfo_ptr;
        next.x[2] = ucontext_ptr;
        next.x[30] = if action.restorer != 0 {
            action.restorer
        } else {
            self.trampoline_va
        };
        next.sp = new_sp;
        next.pc = action.handler;
        backend.write_gprs(&next)?;

        self.events.push(SignalEvent {
            signo,
            fault_addr,
            fault_pc: gprs.pc,
            handler: action.handler,
            returned: false,
        });
        Ok(true)
    }

    /// Handle `SYS_rt_sigreturn` (139): read `ucontext_t` back from `SP + UCONTEXT_OFFSET`
    /// and restore all 31 GPRs + SP + PC + NZCV (preserving any modifications made by the handler!).
    pub fn handle_sigreturn(&mut self, backend: &mut Unicorn2Backend) -> Result<u64, BackendError> {
        let cur_sp = backend.reg_read_u64(UC_ARM64_REG_SP)?;
        let cur_tpidr = backend.reg_read_u64(UC_ARM64_REG_TPIDR_EL0).unwrap_or(0);
        let mut frame = [0u8; RT_SIGFRAME_ALLOC_SIZE as usize];
        backend.mem_read(cur_sp, &mut frame)?;

        let mc = (UCONTEXT_OFFSET + UCONTEXT_MCONTEXT_OFFSET) as usize;
        let mut restored = Arm64Gprs::default();
        for i in 0..31 {
            let off = mc + MCONTEXT_REGS_OFF as usize + i * 8;
            restored.x[i] = u64::from_le_bytes(frame[off..off + 8].try_into().unwrap());
        }
        let sp_off = mc + MCONTEXT_SP_OFF as usize;
        let pc_off = mc + MCONTEXT_PC_OFF as usize;
        let ps_off = mc + MCONTEXT_PSTATE_OFF as usize;
        restored.sp = u64::from_le_bytes(frame[sp_off..sp_off + 8].try_into().unwrap());
        restored.pc = u64::from_le_bytes(frame[pc_off..pc_off + 8].try_into().unwrap());
        restored.nzcv = u64::from_le_bytes(frame[ps_off..ps_off + 8].try_into().unwrap());
        restored.tpidr_el0 = cur_tpidr;

        backend.write_gprs(&restored)?;
        if let Some(ev) = self.events.iter_mut().rev().find(|e| !e.returned) {
            ev.returned = true;
        }
        Ok(restored.pc)
    }
}

/// Execution state of a virtual thread inside `CooperativeScheduler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadState {
    Runnable,
    FutexWait { uaddr: u64, expected: u32 },
    Joining { target_tid: u32, retval_ptr: u64 },
    Parked { wait_key: u64 },
    Exited(u64),
}

/// Slice control action requested re-entrantly by Python/C stub callbacks (`pthread_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedSliceAction {
    None,
    Yield { resume_pc: u64 },
    Park { resume_pc: u64 },
    Exit(u64),
    StopAllOk,
}

#[derive(Clone, Copy)]
struct ActiveSchedCtx {
    session_id: u64,
    scheduler: *mut CooperativeScheduler,
    backend: *mut Unicorn2Backend,
    current_tidx: usize,
    slice_action: *mut SchedSliceAction,
}

thread_local! {
    static ACTIVE_SCHED_CTX: Cell<Option<ActiveSchedCtx>> = const { Cell::new(None) };
}

struct ActiveSchedGuard {
    prev: Option<ActiveSchedCtx>,
}

impl ActiveSchedGuard {
    fn enter(ctx: ActiveSchedCtx) -> Self {
        let prev = ACTIVE_SCHED_CTX.with(|c| c.replace(Some(ctx)));
        Self { prev }
    }
}

impl Drop for ActiveSchedGuard {
    fn drop(&mut self) {
        ACTIVE_SCHED_CTX.with(|c| c.set(self.prev));
    }
}

fn active_sched_ctx(session_id: u64) -> Option<ActiveSchedCtx> {
    ACTIVE_SCHED_CTX.with(|c| {
        let cur = c.get()?;
        if cur.session_id == session_id {
            Some(cur)
        } else {
            None
        }
    })
}

pub fn sched_current_tid(session_id: u64) -> Option<u32> {
    let ctx = active_sched_ctx(session_id)?;
    let sched = unsafe { &*ctx.scheduler };
    sched.threads.get(ctx.current_tidx).map(|t| t.tid)
}

pub fn sched_spawn(
    session_id: u64,
    entry_pc: u64,
    arg0: u64,
    stack_base: u64,
    stack_size: u64,
    tpidr_el0: u64,
    exit_sentinel: u64,
) -> Result<u32, String> {
    let ctx = active_sched_ctx(session_id).ok_or_else(|| "no active scheduler for session".to_string())?;
    let sched = unsafe { &mut *ctx.scheduler };
    let backend = unsafe { &mut *ctx.backend };
    sched
        .spawn_thread(backend, entry_pc, arg0, stack_base, stack_size, tpidr_el0, exit_sentinel)
        .map_err(|e| e.to_string())
}

/// Join `target_tid`:
/// - returns `0` if `target_tid` already exited (writing `exit_code` to `retval_ptr` if non-zero),
/// - returns `1` if caller was parked in `ThreadState::Joining` (caller stub should stop slice),
/// - returns `-1` if `target_tid` is unknown or equals caller tid.
pub fn sched_join(session_id: u64, target_tid: u32, retval_ptr: u64, resume_pc: u64) -> i32 {
    let Some(ctx) = active_sched_ctx(session_id) else {
        return -1;
    };
    let sched = unsafe { &mut *ctx.scheduler };
    let backend = unsafe { &mut *ctx.backend };
    let cur_tid = match sched.threads.get(ctx.current_tidx) {
        Some(t) => t.tid,
        None => return -1,
    };
    if cur_tid == target_tid {
        return -1;
    }
    let Some(target) = sched.threads.iter().find(|t| t.tid == target_tid) else {
        return -1;
    };
    if let ThreadState::Exited(code) = target.state {
        if retval_ptr >= 0x10000 {
            let _ = backend.mem_write(retval_ptr, &code.to_le_bytes());
        }
        return 0;
    }
    sched.threads[ctx.current_tidx].state = ThreadState::Joining {
        target_tid,
        retval_ptr,
    };
    unsafe {
        *ctx.slice_action = SchedSliceAction::Park { resume_pc };
    }
    1
}

pub fn sched_yield(session_id: u64, resume_pc: u64) -> i32 {
    let Some(ctx) = active_sched_ctx(session_id) else {
        return -1;
    };
    unsafe {
        *ctx.slice_action = SchedSliceAction::Yield { resume_pc };
    }
    0
}

pub fn sched_exit(session_id: u64, retval: u64) -> i32 {
    let Some(ctx) = active_sched_ctx(session_id) else {
        return -1;
    };
    unsafe {
        *ctx.slice_action = SchedSliceAction::Exit(retval);
    }
    0
}

pub fn sched_park_wait(session_id: u64, wait_key: u64, resume_pc: u64) -> i32 {
    let Some(ctx) = active_sched_ctx(session_id) else {
        return -1;
    };
    let sched = unsafe { &mut *ctx.scheduler };
    if let Some(t) = sched.threads.get_mut(ctx.current_tidx) {
        t.state = ThreadState::Parked { wait_key };
        unsafe {
            *ctx.slice_action = SchedSliceAction::Park { resume_pc };
        }
        0
    } else {
        -1
    }
}

pub fn sched_wake(session_id: u64, wait_key: u64, max_wake: u32) -> u32 {
    let Some(ctx) = active_sched_ctx(session_id) else {
        return 0;
    };
    let sched = unsafe { &mut *ctx.scheduler };
    sched.wake_parked(wait_key, max_wake)
}

pub struct VirtualThread {
    pub tid: u32,
    pub ctx: CpuContext,
    pub stack_base: u64,
    pub stack_size: u64,
    pub tpidr_el0: u64,
    pub pc: u64,
    pub exit_sentinel: u64,
    pub state: ThreadState,
    pub slices_run: u64,
    pub est_insns: u64,
}

#[derive(Debug, Clone)]
pub struct SchedulerRunReport {
    pub completed: bool,
    pub deadlocked: bool,
    pub total_slices: u64,
    pub total_est_insns: u64,
    pub syscalls_handled: u64,
    pub signals_delivered: usize,
    pub syscall_callbacks_invoked: u64,
    pub stub_callbacks_invoked: u64,
    pub main_return_x0: u64,
    pub main_final_pc: u64,
    pub thread_results: Vec<(u32, ThreadState, u64)>,
    pub stop_reason: String,
}

/// Internal state captured by `UC_HOOK_INTR` during scheduled execution.
struct IntrStopState {
    api: &'static UnicornApi,
    pending_intno: Option<u32>,
    pending_pc: u64,
    blocks_in_slice: u64,
    insns_in_slice: u64,
}

extern "C" fn cb_sched_intr(uc: UcEngine, intno: u32, user_data: *mut c_void) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut IntrStopState) };
    st.pending_intno = Some(intno);
    st.pending_pc = unsafe { Unicorn2Backend::read_pc_raw(st.api, uc) };
    let _ = unsafe { (st.api.uc_emu_stop)(uc) };
}

extern "C" fn cb_sched_block(_uc: UcEngine, _addr: u64, size: u32, user_data: *mut c_void) {
    if user_data.is_null() {
        return;
    }
    let st = unsafe { &mut *(user_data as *mut IntrStopState) };
    st.blocks_in_slice += 1;
    st.insns_in_slice += (size / 4).max(1) as u64;
}

/// Cooperative round-robin multi-threaded ARM64 scheduler with futex, join, generic wait/wake,
/// hybrid boundary callbacks & signal delivery.
pub struct CooperativeScheduler {
    pub threads: Vec<VirtualThread>,
    run_queue: VecDeque<usize>,
    next_tid: u32,
    pub quantum_insns: usize,
    pub stop_when_main_exits: bool,
    pub signals: SignalDispatcher,
}

impl Default for CooperativeScheduler {
    fn default() -> Self {
        Self::new(50_000)
    }
}

impl CooperativeScheduler {
    pub fn new(quantum_insns: usize) -> Self {
        Self {
            threads: Vec::new(),
            run_queue: VecDeque::new(),
            next_tid: 1000,
            quantum_insns: quantum_insns.max(1),
            stop_when_main_exits: false,
            signals: SignalDispatcher::default(),
        }
    }

    pub fn set_next_tid(&mut self, tid: u32) {
        self.next_tid = tid.max(1);
    }

    /// Spawn a new virtual thread with its own `uc_context`, stack, `tid`, and `TPIDR_EL0`.
    pub fn spawn_thread(
        &mut self,
        backend: &mut Unicorn2Backend,
        entry_pc: u64,
        arg_x0: u64,
        stack_base: u64,
        stack_size: u64,
        tpidr_el0: u64,
        exit_sentinel: u64,
    ) -> Result<u32, BackendError> {
        self.spawn_thread_with_args(
            backend,
            entry_pc,
            &[arg_x0],
            None,
            stack_base,
            stack_size,
            tpidr_el0,
            exit_sentinel,
        )
    }

    /// Spawn a virtual thread with full AAPCS64 arguments (`x0..x7` + stack spills) and optional exact `sp`.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_thread_with_args(
        &mut self,
        backend: &mut Unicorn2Backend,
        entry_pc: u64,
        args: &[u64],
        sp_override: Option<u64>,
        stack_base: u64,
        stack_size: u64,
        tpidr_el0: u64,
        exit_sentinel: u64,
    ) -> Result<u32, BackendError> {
        let mut ctx = backend.context_alloc()?;
        // Save current clean baseline into ctx, then populate thread registers.
        backend.context_save(&mut ctx)?;
        let sp_top = sp_override
            .unwrap_or_else(|| stack_base.saturating_add(stack_size))
            & !0xFu64;
        ctx.write_reg_u64(UC_ARM64_REG_PC, entry_pc)?;
        ctx.write_reg_u64(UC_ARM64_REG_SP, sp_top)?;
        for i in 0..8usize {
            let v = args.get(i).copied().unwrap_or(0);
            ctx.write_reg_u64(arm64_x_reg(i), v)?;
        }
        for (idx_s, &sv) in args.iter().skip(8).enumerate() {
            let _ = backend.mem_write(sp_top + (idx_s as u64) * 8, &sv.to_le_bytes());
        }
        ctx.write_reg_u64(arm64_x_reg(29), sp_top)?;
        ctx.write_reg_u64(UC_ARM64_REG_X30, exit_sentinel)?;
        ctx.write_reg_u64(UC_ARM64_REG_TPIDR_EL0, tpidr_el0)?;

        let tid = self.next_tid;
        self.next_tid += 1;
        let idx = self.threads.len();
        self.threads.push(VirtualThread {
            tid,
            ctx,
            stack_base,
            stack_size,
            tpidr_el0,
            pc: entry_pc,
            exit_sentinel,
            state: ThreadState::Runnable,
            slices_run: 0,
            est_insns: 0,
        });
        self.run_queue.push_back(idx);
        Ok(tid)
    }

    /// Spawn a thread initialized with a full custom `Arm64Gprs` snapshot.
    pub fn spawn_thread_with_gprs(
        &mut self,
        backend: &mut Unicorn2Backend,
        gprs: &Arm64Gprs,
        stack_base: u64,
        stack_size: u64,
        exit_sentinel: u64,
    ) -> Result<u32, BackendError> {
        let saved = backend.read_gprs()?;
        backend.write_gprs(gprs)?;
        let mut ctx = backend.context_alloc()?;
        backend.context_save(&mut ctx)?;
        backend.write_gprs(&saved)?;

        let tid = self.next_tid;
        self.next_tid += 1;
        let idx = self.threads.len();
        self.threads.push(VirtualThread {
            tid,
            ctx,
            stack_base,
            stack_size,
            tpidr_el0: gprs.tpidr_el0,
            pc: gprs.pc,
            exit_sentinel,
            state: ThreadState::Runnable,
            slices_run: 0,
            est_insns: 0,
        });
        self.run_queue.push_back(idx);
        Ok(tid)
    }

    /// Cooperative `futex(uaddr, FUTEX_WAIT, expected)`:
    /// returns `true` if the thread was parked in `FutexWait`, `false` if `*uaddr != expected` (`-EAGAIN`).
    pub fn futex_wait(
        &mut self,
        backend: &Unicorn2Backend,
        thread_idx: usize,
        uaddr: u64,
        expected: u32,
    ) -> Result<bool, BackendError> {
        let cur = backend.mem_read_u32(uaddr)?;
        if cur == expected {
            self.threads[thread_idx].state = ThreadState::FutexWait { uaddr, expected };
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Cooperative `futex(uaddr, FUTEX_WAKE, max_wake)`: wakes up to `max_wake` waiting threads.
    pub fn futex_wake(&mut self, uaddr: u64, max_wake: u32) -> u32 {
        let mut woken = 0u32;
        for (idx, t) in self.threads.iter_mut().enumerate() {
            if woken >= max_wake {
                break;
            }
            if let ThreadState::FutexWait { uaddr: wa, .. } = t.state {
                if wa == uaddr {
                    t.state = ThreadState::Runnable;
                    let _ = t.ctx.write_reg_u64(UC_ARM64_REG_X0, 0);
                    self.run_queue.push_back(idx);
                    woken += 1;
                }
            }
        }
        woken
    }

    /// Wake up to `max_wake` threads parked on `wait_key` (used by mutex/condvar/semaphore).
    pub fn wake_parked(&mut self, wait_key: u64, max_wake: u32) -> u32 {
        let mut woken = 0u32;
        for (idx, t) in self.threads.iter_mut().enumerate() {
            if woken >= max_wake {
                break;
            }
            if let ThreadState::Parked { wait_key: wk } = t.state {
                if wk == wait_key {
                    t.state = ThreadState::Runnable;
                    self.run_queue.push_back(idx);
                    woken += 1;
                }
            }
        }
        woken
    }

    /// Mark thread `tidx` as `Exited(exit_code)` and wake any thread(s) blocked in `Joining`.
    pub fn finish_thread(&mut self, backend: &mut Unicorn2Backend, tidx: usize, exit_code: u64) {
        let Some(finished_tid) = self.threads.get(tidx).map(|t| t.tid) else {
            return;
        };
        self.threads[tidx].state = ThreadState::Exited(exit_code);
        for (j_idx, jt) in self.threads.iter_mut().enumerate() {
            if let ThreadState::Joining {
                target_tid,
                retval_ptr,
            } = jt.state
            {
                if target_tid == finished_tid {
                    if retval_ptr >= 0x10000 {
                        let _ = backend.mem_write(retval_ptr, &exit_code.to_le_bytes());
                    }
                    jt.state = ThreadState::Runnable;
                    let _ = jt.ctx.write_reg_u64(UC_ARM64_REG_X0, 0);
                    self.run_queue.push_back(j_idx);
                }
            }
        }
    }

    /// Run all spawned virtual threads cooperatively until completion, deadlock, or `max_total_insns`.
    pub fn run_until_done(
        &mut self,
        backend: &mut Unicorn2Backend,
        memory: &mut LayeredMemory,
        max_total_insns: u64,
    ) -> Result<SchedulerRunReport, BackendError> {
        self.run_until_done_with_boundary(backend, memory, None, 0, max_total_insns)
    }

    /// Run all spawned virtual threads cooperatively with optional `BoundaryManager` hybrid
    /// stub & syscall callbacks (powering real compiled `pthread_create`/`pthread_join`/mutex/condvar `.so`s).
    pub fn run_until_done_with_boundary(
        &mut self,
        backend: &mut Unicorn2Backend,
        memory: &mut LayeredMemory,
        mut boundary: Option<&mut BoundaryManager>,
        session_id: u64,
        max_total_insns: u64,
    ) -> Result<SchedulerRunReport, BackendError> {
        let mut intr_state = Box::new(IntrStopState {
            api: backend.api(),
            pending_intno: None,
            pending_pc: 0,
            blocks_in_slice: 0,
            insns_in_slice: 0,
        });
        let ud = intr_state.as_mut() as *mut IntrStopState as *mut c_void;
        let h_intr = backend.hook_add_intr(cb_sched_intr, ud)?;
        let h_block = backend.hook_add_block(cb_sched_block, ud, 1, 0)?;
        let _ = backend.flush_tb();

        let mem_ptr: *mut LayeredMemory = memory;
        if let Some(bm) = boundary.as_deref_mut() {
            bm.begin_run_stub_only(session_id, mem_ptr, 0);
        }

        let mut total_slices = 0u64;
        let mut total_est_insns = 0u64;
        let mut syscalls_handled = 0u64;
        let mut stop_reason = "completed".to_string();
        let mut deadlocked = false;
        let mut main_finished_early = false;
        let mut main_return_x0 = 0u64;
        let mut main_final_pc = 0u64;

        let run_result = (|| -> Result<(), BackendError> {
            while let Some(tidx) = self.run_queue.pop_front() {
                if total_est_insns >= max_total_insns {
                    stop_reason = "max_insns_reached".to_string();
                    self.run_queue.push_front(tidx);
                    break;
                }
                if self.threads[tidx].state != ThreadState::Runnable {
                    continue;
                }

                // Restore thread context
                backend.context_restore(&self.threads[tidx].ctx)?;
                let mut cur_pc = self.threads[tidx].pc;
                let sentinel = self.threads[tidx].exit_sentinel;
                let remaining = (max_total_insns - total_est_insns) as usize;
                let slice_budget = self.quantum_insns.min(remaining.max(1));

                intr_state.pending_intno = None;
                intr_state.pending_pc = 0;
                intr_state.blocks_in_slice = 0;
                intr_state.insns_in_slice = 0;
                let _ = memory.take_last_fault();

                let mut pending_slice_action = SchedSliceAction::None;
                let mut boundary_stop: Option<BoundaryStopReason> = None;
                let mut emu_res: Result<(), BackendError> = Ok(());

                // Execute slice, seamlessly following stub trampoline redirections (`ResumeAt`)
                let mut resumes = 0u32;
                loop {
                    if sentinel != 0 && cur_pc == sentinel {
                        let _ = backend.reg_write_u64(UC_ARM64_REG_PC, sentinel);
                        break;
                    }
                    if let Some(bm) = boundary.as_deref_mut() {
                        bm.state.pending_stop = None;
                        bm.state.until_pc = sentinel;
                    }
                    let sched_ptr: *mut CooperativeScheduler = self;
                    let backend_ptr: *mut Unicorn2Backend = backend;
                    let action_ptr: *mut SchedSliceAction = &mut pending_slice_action;
                    {
                        let _sched_guard = ActiveSchedGuard::enter(ActiveSchedCtx {
                            session_id,
                            scheduler: sched_ptr,
                            backend: backend_ptr,
                            current_tidx: tidx,
                            slice_action: action_ptr,
                        });
                        emu_res = backend.emu_start(cur_pc, sentinel, 0, slice_budget);
                    }
                    if pending_slice_action != SchedSliceAction::None {
                        break;
                    }
                    if let Some(bm) = boundary.as_deref_mut() {
                        if let Some(bstop) = bm.state.pending_stop.take() {
                            match bstop {
                                BoundaryStopReason::ResumeAt(next_pc) => {
                                    resumes += 1;
                                    if resumes > 4096 {
                                        boundary_stop = Some(BoundaryStopReason::Unhandled(
                                            "boundary trampoline resume limit exceeded in scheduler"
                                                .to_string(),
                                        ));
                                        break;
                                    }
                                    cur_pc = next_pc;
                                    continue;
                                }
                                other => {
                                    boundary_stop = Some(other);
                                    break;
                                }
                            }
                        }
                    }
                    break;
                }

                total_slices += 1;
                let slice_insns = intr_state.insns_in_slice.max(1);
                total_est_insns += slice_insns;
                self.threads[tidx].slices_run += 1;
                self.threads[tidx].est_insns += slice_insns;

                let mut requeue = true;
                let mut resume_pc_override: u64 = 0;

                if pending_slice_action != SchedSliceAction::None {
                    match pending_slice_action {
                        SchedSliceAction::Exit(retval) => {
                            self.finish_thread(backend, tidx, retval);
                            requeue = false;
                        }
                        SchedSliceAction::Park { resume_pc } => {
                            resume_pc_override = resume_pc;
                            requeue = false;
                        }
                        SchedSliceAction::Yield { resume_pc } => {
                            resume_pc_override = resume_pc;
                            requeue = true;
                        }
                        SchedSliceAction::StopAllOk => {
                            let x0 = backend.reg_read_u64(UC_ARM64_REG_X0).unwrap_or(0);
                            self.finish_thread(backend, tidx, x0);
                            self.run_queue.clear();
                            requeue = false;
                        }
                        SchedSliceAction::None => {}
                    }
                } else if let Some(bstop) = boundary_stop {
                    match bstop {
                        BoundaryStopReason::StopOk => {
                            let pc_now = backend.reg_read_u64(UC_ARM64_REG_PC)?;
                            if pc_now == sentinel {
                                let x0 = backend.reg_read_u64(UC_ARM64_REG_X0)?;
                                self.finish_thread(backend, tidx, x0);
                                requeue = false;
                            } else {
                                let x0 = backend.reg_read_u64(UC_ARM64_REG_X0)?;
                                self.finish_thread(backend, tidx, x0);
                                self.run_queue.clear();
                                requeue = false;
                            }
                        }
                        BoundaryStopReason::Unhandled(msg) => {
                            stop_reason = msg;
                            self.finish_thread(backend, tidx, 255);
                            requeue = false;
                        }
                        BoundaryStopReason::ResumeAt(_) => {}
                    }
                } else if let Some(intno) = intr_state.pending_intno.take() {
                    match intno {
                        2 => {
                            // ARM64 SVC (`SVC #0` Linux or `SVC #0x80` Darwin)
                            syscalls_handled += 1;
                            let gprs = backend.read_gprs()?;
                            let mut svc_imm: u32 = 0;
                            let mut ib = [0u8; 4];
                            if backend.mem_read(gprs.pc.wrapping_sub(4), &mut ib).is_ok() {
                                let w = u32::from_le_bytes(ib);
                                if (w & 0xFFE0_001F) == 0xD400_0001 {
                                    svc_imm = (w >> 5) & 0xFFFF;
                                }
                            }
                            let nr = gprs.x[8];
                            let is_native_sched_sc = svc_imm == 0
                                && matches!(
                                    nr,
                                    SYS_EXIT
                                        | SYS_EXIT_GROUP
                                        | SYS_SCHED_YIELD
                                        | SYS_GETTID
                                        | SYS_FUTEX
                                        | SYS_RT_SIGACTION
                                        | SYS_RT_SIGRETURN
                                        | SYS_CLONE
                                );
                            if is_native_sched_sc {
                                match nr {
                                    SYS_EXIT => {
                                        self.finish_thread(backend, tidx, gprs.x[0]);
                                        requeue = false;
                                    }
                                    SYS_EXIT_GROUP => {
                                        let code = gprs.x[0];
                                        for i in 0..self.threads.len() {
                                            if !matches!(self.threads[i].state, ThreadState::Exited(_)) {
                                                self.threads[i].state = ThreadState::Exited(code);
                                            }
                                        }
                                        self.run_queue.clear();
                                        requeue = false;
                                    }
                                    SYS_SCHED_YIELD => {
                                        backend.reg_write_u64(UC_ARM64_REG_X0, 0)?;
                                    }
                                    SYS_GETTID => {
                                        let tid = self.threads[tidx].tid as u64;
                                        backend.reg_write_u64(UC_ARM64_REG_X0, tid)?;
                                    }
                                    SYS_FUTEX => {
                                        let uaddr = gprs.x[0];
                                        let op = gprs.x[1] & FUTEX_CMD_MASK;
                                        let val = gprs.x[2] as u32;
                                        if op == FUTEX_WAIT {
                                            let parked = self.futex_wait(backend, tidx, uaddr, val)?;
                                            if parked {
                                                requeue = false;
                                            } else {
                                                backend.reg_write_u64(UC_ARM64_REG_X0, EAGAIN_NEG)?;
                                            }
                                        } else if op == FUTEX_WAKE {
                                            let woken = self.futex_wake(uaddr, val);
                                            backend.reg_write_u64(UC_ARM64_REG_X0, woken as u64)?;
                                        } else {
                                            backend.reg_write_u64(UC_ARM64_REG_X0, 0)?;
                                        }
                                    }
                                    SYS_RT_SIGACTION => {
                                        let signo = gprs.x[0] as i32;
                                        let act_ptr = gprs.x[1];
                                        if act_ptr != 0 {
                                            let handler = backend.mem_read_u64(act_ptr)?;
                                            let flags = backend.mem_read_u64(act_ptr + 8)?;
                                            let restorer = backend.mem_read_u64(act_ptr + 16)?;
                                            let mask = backend.mem_read_u64(act_ptr + 24)?;
                                            self.signals.register_handler(
                                                signo,
                                                SigAction {
                                                    handler,
                                                    flags,
                                                    restorer,
                                                    mask,
                                                },
                                            );
                                        }
                                        backend.reg_write_u64(UC_ARM64_REG_X0, 0)?;
                                    }
                                    SYS_RT_SIGRETURN => {
                                        let _restored_pc = self.signals.handle_sigreturn(backend)?;
                                    }
                                    SYS_CLONE => {
                                        let child_sp = gprs.x[1];
                                        let mut child_gprs = gprs;
                                        child_gprs.x[0] = 0;
                                        if child_sp != 0 {
                                            child_gprs.sp = child_sp;
                                        }
                                        let child_tid = self.spawn_thread_with_gprs(
                                            backend,
                                            &child_gprs,
                                            align_down(child_gprs.sp.saturating_sub(0x10000)),
                                            0x10000,
                                            sentinel,
                                        )?;
                                        backend.reg_write_u64(UC_ARM64_REG_X0, child_tid as u64)?;
                                    }
                                    _ => {}
                                }
                            } else if let Some((sc_cb, sc_ud)) = boundary
                                .as_deref()
                                .and_then(|bm| bm.state.syscall_cb.map(|cb| (cb, bm.state.syscall_ud)))
                            {
                                // Forward all other Linux / Darwin syscalls to hybrid Python handler
                                let mut regs = [0u64; 35];
                                let api = backend.api();
                                let raw_uc = backend.raw_uc();
                                let _ = unsafe {
                                    Unicorn2Backend::read_gprs_batch_raw(api, raw_uc, &mut regs)
                                };
                                let mut sc_slice_act = SchedSliceAction::None;
                                let sched_ptr: *mut CooperativeScheduler = self;
                                let backend_ptr: *mut Unicorn2Backend = backend;
                                let mem_p: *mut LayeredMemory = memory;
                                let action = {
                                    let _cb_guard = ActiveCallbackGuard::enter(ActiveCallbackCtx {
                                        session_id,
                                        api,
                                        uc: raw_uc,
                                        memory: mem_p,
                                        regs_buf: &mut regs as *mut [u64; 35],
                                    });
                                    let _sc_guard = ActiveSchedGuard::enter(ActiveSchedCtx {
                                        session_id,
                                        scheduler: sched_ptr,
                                        backend: backend_ptr,
                                        current_tidx: tidx,
                                        slice_action: &mut sc_slice_act,
                                    });
                                    sc_cb(sc_ud, session_id, intno, svc_imm, regs.as_mut_ptr())
                                };
                                if let Some(bm) = boundary.as_deref_mut() {
                                    bm.state.syscall_callbacks_invoked += 1;
                                }
                                let _ = unsafe { Unicorn2Backend::write_gprs_raw(api, raw_uc, &regs) };
                                match sc_slice_act {
                                    SchedSliceAction::Exit(retval) => {
                                        self.finish_thread(backend, tidx, retval);
                                        requeue = false;
                                    }
                                    SchedSliceAction::Park { resume_pc } => {
                                        resume_pc_override = resume_pc;
                                        requeue = false;
                                    }
                                    SchedSliceAction::Yield { resume_pc } => {
                                        resume_pc_override = resume_pc;
                                        requeue = true;
                                    }
                                    SchedSliceAction::StopAllOk => {
                                        self.finish_thread(backend, tidx, regs[0]);
                                        self.run_queue.clear();
                                        requeue = false;
                                    }
                                    SchedSliceAction::None => match action {
                                        CALLBACK_CONTINUE => {}
                                        CALLBACK_STOP_OK => {
                                            self.finish_thread(backend, tidx, regs[0]);
                                            self.run_queue.clear();
                                            requeue = false;
                                        }
                                        _ => {
                                            stop_reason = format!(
                                                "unhandled syscall (svc_imm={:#x}, x8={})",
                                                svc_imm, regs[8]
                                            );
                                            self.finish_thread(backend, tidx, 255);
                                            requeue = false;
                                        }
                                    },
                                }
                            } else {
                                // Standalone Rust scheduler fallback (when no Python boundary callback is attached)
                                match nr {
                                    SYS_GETPID => {
                                        backend.reg_write_u64(UC_ARM64_REG_X0, 1000)?;
                                    }
                                    SYS_MMAP => {
                                        let hint = gprs.x[0];
                                        let len = gprs.x[1];
                                        let prot = gprs.x[2] as u32;
                                        let flags = gprs.x[3];
                                        let fixed = (flags & 0x10) != 0;
                                        match memory.mmap.mmap(backend, hint, len, prot, fixed) {
                                            Ok(addr) => {
                                                backend.reg_write_u64(UC_ARM64_REG_X0, addr)?
                                            }
                                            Err(_) => backend
                                                .reg_write_u64(UC_ARM64_REG_X0, (-12i64) as u64)?,
                                        }
                                    }
                                    SYS_MUNMAP => {
                                        let rc = memory
                                            .mmap
                                            .munmap(backend, gprs.x[0], gprs.x[1])
                                            .map(|_| 0u64)
                                            .unwrap_or((-22i64) as u64);
                                        backend.reg_write_u64(UC_ARM64_REG_X0, rc)?;
                                    }
                                    SYS_MPROTECT => {
                                        let rc = memory
                                            .mmap
                                            .mprotect(backend, gprs.x[0], gprs.x[1], gprs.x[2] as u32)
                                            .map(|_| 0u64)
                                            .unwrap_or((-22i64) as u64);
                                        backend.reg_write_u64(UC_ARM64_REG_X0, rc)?;
                                    }
                                    _ => {
                                        backend.reg_write_u64(UC_ARM64_REG_X0, (-38i64) as u64)?;
                                    }
                                }
                            }
                        }
                        1 => {
                            let fault_pc = intr_state.pending_pc;
                            if !self.signals.deliver_signal(backend, SIGILL, fault_pc, 1)? {
                                stop_reason = format!("unhandled SIGILL at {:#x}", fault_pc);
                                self.finish_thread(backend, tidx, 128 + SIGILL as u64);
                                requeue = false;
                            }
                        }
                        7 => {
                            let fault_pc = intr_state.pending_pc;
                            if !self.signals.deliver_signal(backend, SIGTRAP, fault_pc, 1)? {
                                stop_reason = format!("unhandled SIGTRAP at {:#x}", fault_pc);
                                self.finish_thread(backend, tidx, 128 + SIGTRAP as u64);
                                requeue = false;
                            }
                        }
                        other => {
                            let fault_pc = intr_state.pending_pc;
                            stop_reason = format!("unhandled intr {} at {:#x}", other, fault_pc);
                            self.finish_thread(backend, tidx, 128 + other as u64);
                            requeue = false;
                        }
                    }
                } else if let Err(err) = emu_res {
                    let is_mem_fault = matches!(
                        err.uc_code(),
                        Some(
                            UC_ERR_READ_UNMAPPED
                                | UC_ERR_WRITE_UNMAPPED
                                | UC_ERR_FETCH_UNMAPPED
                                | UC_ERR_READ_PROT
                                | UC_ERR_WRITE_PROT
                                | UC_ERR_FETCH_PROT
                        )
                    );
                    if is_mem_fault {
                        let fault_addr = memory
                            .take_last_fault()
                            .map(|f| f.addr)
                            .unwrap_or(0);
                        let delivered = self.signals.deliver_signal(backend, SIGSEGV, fault_addr, 1)?;
                        if !delivered {
                            stop_reason =
                                format!("unhandled SIGSEGV (addr={:#x}): {}", fault_addr, err);
                            self.finish_thread(backend, tidx, 128 + SIGSEGV as u64);
                            requeue = false;
                        }
                    } else {
                        stop_reason = format!("emulation error: {}", err);
                        self.finish_thread(backend, tidx, 255);
                        requeue = false;
                    }
                } else {
                    // Normal stop: check if thread reached exit_sentinel
                    let cur_pc_now = backend.reg_read_u64(UC_ARM64_REG_PC)?;
                    if cur_pc_now == sentinel {
                        let x0 = backend.reg_read_u64(UC_ARM64_REG_X0)?;
                        self.finish_thread(backend, tidx, x0);
                        requeue = false;
                    }
                }

                // Save updated thread context & PC (honoring explicit resume_pc from stub hooks)
                let next_pc = if resume_pc_override != 0 {
                    resume_pc_override
                } else {
                    backend.reg_read_u64(UC_ARM64_REG_PC)?
                };
                self.threads[tidx].pc = next_pc;
                backend.context_save(&mut self.threads[tidx].ctx)?;
                let _ = self.threads[tidx].ctx.write_reg_u64(UC_ARM64_REG_PC, next_pc);

                if tidx == 0 {
                    if let ThreadState::Exited(code) = self.threads[0].state {
                        main_return_x0 = code;
                        main_final_pc = next_pc;
                        if self.stop_when_main_exits {
                            main_finished_early = true;
                            break;
                        }
                    }
                }

                if requeue && self.threads[tidx].state == ThreadState::Runnable {
                    self.run_queue.push_back(tidx);
                }
            }

            // Detect deadlock (non-exited threads still parked in FutexWait/Joining/Parked)
            if self.run_queue.is_empty()
                && !main_finished_early
                && self.threads.iter().any(|t| {
                    matches!(
                        t.state,
                        ThreadState::FutexWait { .. }
                            | ThreadState::Joining { .. }
                            | ThreadState::Parked { .. }
                    )
                })
            {
                deadlocked = true;
                stop_reason = "futex_deadlock".to_string();
            }
            Ok(())
        })();

        // Restore thread 0 context into backend so caller sees main thread's final registers
        if let Some(t0) = self.threads.first() {
            let _ = backend.context_restore(&t0.ctx);
            if let ThreadState::Exited(code) = t0.state {
                main_return_x0 = code;
                main_final_pc = t0.pc;
            } else {
                main_return_x0 = backend.reg_read_u64(UC_ARM64_REG_X0).unwrap_or(0);
                main_final_pc = t0.pc;
            }
        }

        let (sc_cbs, st_cbs) = if let Some(bm) = boundary.as_deref_mut() {
            bm.end_run()
        } else {
            (0, 0)
        };
        let _ = backend.hook_del(h_intr);
        let _ = backend.hook_del(h_block);
        let _ = backend.flush_tb();
        run_result?;

        let completed = if self.stop_when_main_exits {
            self.threads
                .first()
                .map(|t| matches!(t.state, ThreadState::Exited(_)))
                .unwrap_or(true)
        } else {
            self.threads
                .iter()
                .all(|t| matches!(t.state, ThreadState::Exited(_)))
        };
        let thread_results = self
            .threads
            .iter()
            .map(|t| (t.tid, t.state, t.est_insns))
            .collect();

        Ok(SchedulerRunReport {
            completed,
            deadlocked,
            total_slices,
            total_est_insns,
            syscalls_handled,
            signals_delivered: self.signals.events.len(),
            syscall_callbacks_invoked: sc_cbs,
            stub_callbacks_invoked: st_cbs,
            main_return_x0,
            main_final_pc,
            thread_results,
            stop_reason,
        })
    }
}
