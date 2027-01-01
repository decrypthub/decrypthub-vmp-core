//! Clean, leak-free, panic-safe C-ABI exported by `dh_vmp_native.dll` / `.so` / `.dylib`.
//!
//! Works identically across Python 3.10–3.14 via `ctypes` with ZERO Python callbacks on hot paths.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, OnceLock};

use std::time::Instant;

use crate::backend::{
    clear_dynarmic_cache, dynarmic_status, init_dynarmic, try_get_dynarmic, Arm64Gprs, CpuBackend,
    DynarmicBackend, Unicorn2Backend, DH_DYNARMIC_ABI_VERSION,
};
use crate::decompiler::{
    decompile_bytes, decompile_with_unicorn_verify, specialize_live_function, BufferParamSpec,
    DecompileConfig, DecompileReport,
};
use crate::json::{hex_decode, hex_encode, parse_json, JsonValue};
use crate::memory::{
    align_down, align_up, LayeredMemory, PageFetcherFn, SharedImage, DEFAULT_STACK_BASE,
    DEFAULT_STACK_SIZE, PAGE_SIZE,
};
use crate::observer::{
    active_callback_ctx, dfa_attack_aes128_live, dfa_attack_sm4_live, diff_stages_parallel,
    run_l0_with_boundary, run_l1_with_boundary, run_l2_with_boundary, solve_pq_aes128_dfa,
    solve_sm4_dfa, BoundaryManager, BreakpointSpec, DfaAttackResult, FoldedToken, L1Config,
    L2Config, LiveDfaConfig, MemoryPatch, PerturbedRunSpec, RegCondOp, RegCondition,
    Sm4DfaResult, StubCallbackFn, SyscallCallbackFn, WatchRange, WorkerInitState,
};
use crate::scheduler::{
    sched_current_tid, sched_exit, sched_join, sched_park_wait, sched_spawn, sched_wake,
    sched_yield, CooperativeScheduler, SigAction, ThreadState, DEFAULT_EXIT_SENTINEL,
};
use crate::unicorn_ffi::{
    self, ARM64_BATCH_GPRS_IDS, UC_ARM64_REG_SP, UC_ERR_OK, UC_PROT_READ, UC_PROT_WRITE,
};

pub struct NativeSession {
    pub backend: Unicorn2Backend,
    pub dynarmic: Option<DynarmicBackend>,
    pub backend_mode: String,
    pub memory: LayeredMemory,
    pub scheduler: CooperativeScheduler,
    pub boundary: BoundaryManager,
    pub last_edges: HashMap<u64, Vec<u64>>,
}

impl Drop for NativeSession {
    fn drop(&mut self) {
        self.boundary.detach(&mut self.backend);
        self.memory.detach_hooks(&mut self.backend);
    }
}

struct SessionRegistry {
    next_id: u64,
    sessions: HashMap<u64, NativeSession>,
}

static REGISTRY: OnceLock<Mutex<SessionRegistry>> = OnceLock::new();

thread_local! {
    static LAST_ERROR: RefCell<String> = const { RefCell::new(String::new()) };
}

fn reg() -> &'static Mutex<SessionRegistry> {
    REGISTRY.get_or_init(|| {
        Mutex::new(SessionRegistry {
            next_id: 1,
            sessions: HashMap::new(),
        })
    })
}

fn set_last_error(msg: impl Into<String>) {
    let text = msg.into();
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = text;
    });
}

fn alloc_c_string(s: String) -> *mut c_char {
    CString::new(s.replace('\0', " "))
        .unwrap_or_else(|_| CString::new("{}").unwrap())
        .into_raw()
}

fn json_ok_err(ok: bool, msg: &str) -> *mut c_char {
    let mut o = JsonValue::obj();
    o.insert("ok", ok.into());
    if !msg.is_empty() {
        o.insert("error", msg.into());
    }
    alloc_c_string(o.to_json_string())
}

unsafe fn read_c_str(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    Some(CStr::from_ptr(ptr).to_string_lossy().into_owned())
}

fn parse_optional_json(ptr: *const c_char) -> Result<JsonValue, String> {
    match unsafe { read_c_str(ptr) } {
        None => Ok(JsonValue::obj()),
        Some(s) if s.trim().is_empty() => Ok(JsonValue::obj()),
        Some(s) => parse_json(&s),
    }
}

fn gprs_to_json(g: &Arm64Gprs) -> JsonValue {
    let mut o = JsonValue::obj();
    let mut xs = JsonValue::arr();
    for &v in &g.x {
        xs.push(v.into());
    }
    o.insert("x", xs);
    o.insert("sp", g.sp.into());
    o.insert("pc", g.pc.into());
    o.insert("nzcv", g.nzcv.into());
    o.insert("tpidrEl0", g.tpidr_el0.into());
    o
}

fn dfa_to_json(r: &DfaAttackResult) -> JsonValue {
    let mut o = JsonValue::obj();
    o.insert("ok", r.ok.into());
    o.insert("message", r.message.clone().into());
    o.insert("verifiedWithPlaintext", r.verified_with_plaintext.into());
    o.insert("totalFaultsSupplied", r.total_faults_supplied.into());
    o.insert("elapsedMs", r.elapsed_ms.into());
    if let Some(k10) = r.recovered_k10 {
        o.insert("k10Hex", hex_encode(&k10).into());
    }
    if let Some(k0) = r.recovered_k0 {
        o.insert("k0Hex", hex_encode(&k0).into());
    }
    let mut vf = JsonValue::arr();
    let mut cc = JsonValue::arr();
    for i in 0..4 {
        vf.push(r.valid_faults_per_group[i].into());
        cc.push(r.candidate_counts_per_group[i].into());
    }
    o.insert("validFaultsPerGroup", vf);
    o.insert("candidateCountsPerGroup", cc);
    o
}

fn sm4_dfa_to_json(r: &Sm4DfaResult) -> JsonValue {
    let mut o = JsonValue::obj();
    o.insert("ok", r.ok.into());
    o.insert("alg", "sm4".into());
    o.insert("message", r.message.clone().into());
    o.insert("verifiedWithPlaintext", r.verified_with_plaintext.into());
    o.insert("totalFaultsSupplied", r.total_faults_supplied.into());
    o.insert("elapsedMs", r.elapsed_ms.into());
    if let Some(mk) = r.recovered_mk {
        o.insert("mkHex", hex_encode(&mk).into());
        o.insert("k0Hex", hex_encode(&mk).into());
    }
    if let Some(rks) = r.recovered_rks_28_31 {
        let mut arr = JsonValue::arr();
        for rk in rks {
            arr.push(format!("{:08x}", rk).into());
        }
        o.insert("roundKeys28To31Hex", arr);
    }
    let mut vr = JsonValue::arr();
    for c in r.valid_faults_per_round {
        vr.push(c.into());
    }
    o.insert("validFaultsPerRound", vr);
    o
}

fn decompile_report_to_json(r: &DecompileReport) -> JsonValue {
    let mut o = JsonValue::obj();
    o.insert("ok", r.ok.into());
    o.insert("cCode", r.c_code.clone().into());
    o.insert("pythonCode", r.python_code.clone().into());
    o.insert("stepsSpecialized", r.steps_specialized.into());
    o.insert("loopsWidened", r.loops_widened.into());
    o.insert("irRamBytes", r.ir_ram_bytes.into());
    o.insert("summariesApplied", r.summaries_applied.into());
    o.insert("unknownInsnsCount", r.unknown_insns_count.into());
    if !r.unknown_insns_sample.is_empty() {
        let mut arr = Vec::with_capacity(r.unknown_insns_sample.len());
        for &(pc, raw) in &r.unknown_insns_sample {
            let mut it = JsonValue::obj();
            it.insert("pc", format!("{:#x}", pc).into());
            it.insert("raw", format!("{:#010x}", raw).into());
            arr.push(it);
        }
        o.insert("unknownInsnsSample", JsonValue::Array(arr));
    }
    if let Some(e) = &r.error {
        o.insert("error", e.clone().into());
    }
    let mut ps = JsonValue::obj();
    ps.insert("initialNodes", r.pass_stats.initial_nodes.into());
    ps.insert("finalNodes", r.pass_stats.final_nodes.into());
    ps.insert("constFolds", r.pass_stats.const_folds.into());
    ps.insert("algebraicRewrites", r.pass_stats.algebraic_rewrites.into());
    ps.insert("demandedBitsRewrites", r.pass_stats.demanded_bits_rewrites.into());
    ps.insert("simbaLinearRewrites", r.pass_stats.simba_linear_rewrites.into());
    ps.insert("simbaAffinePolyRewrites", r.pass_stats.simba_affine_poly_rewrites.into());
    o.insert("passStats", ps);
    if let Some(v) = &r.verify {
        let mut vo = JsonValue::obj();
        vo.insert("vectorsTested", v.vectors_tested.into());
        vo.insert("vectorsPassed", v.vectors_passed.into());
        vo.insert("bitExact", v.bit_exact.into());
        if let Some(m) = &v.first_mismatch {
            vo.insert("firstMismatch", m.clone().into());
        }
        o.insert("verify", vo);
    }
    o
}

fn capture_worker_init_state(
    sess: &NativeSession,
    entry: u64,
    until: u64,
    max_insns: u64,
) -> Result<WorkerInitState, String> {
    let gprs = sess.backend.read_gprs().map_err(|e| e.to_string())?;
    let regions = sess.backend.mem_regions().map_err(|e| e.to_string())?;
    let mut writable_regions = Vec::new();
    let mut page_buf = [0u8; 4096];
    let mut base_buf = [0u8; 4096];

    for r in regions {
        if (r.perms & UC_PROT_WRITE) == 0 {
            continue;
        }
        // Snapshot only non-zero or modified-from-Layer-0 4 KiB pages to keep worker spawn < 1 ms!
        let mut p = align_down(r.begin);
        while p <= r.end {
            if sess.backend.mem_read(p, &mut page_buf).is_ok() {
                let differs = if sess.memory.layer0.read_baseline_page(p, &mut base_buf).is_some() {
                    page_buf != base_buf
                } else {
                    page_buf.iter().any(|&b| b != 0)
                };
                if differs {
                    writable_regions.push((p, r.perms, page_buf.to_vec()));
                }
            }
            match p.checked_add(PAGE_SIZE) {
                Some(nxt) => p = nxt,
                None => break,
            }
        }
    }

    // Ensure stack top pages around SP are always mapped in workers even if currently zeroed!
    let sp_page = align_down(gprs.sp);
    for delta in [-2i64, -1, 0, 1] {
        let p = sp_page.wrapping_add((delta * PAGE_SIZE as i64) as u64);
        if !writable_regions.iter().any(|(b, _, _)| *b == p)
            && sess.backend.mem_read(p, &mut page_buf).is_ok()
        {
            writable_regions.push((p, UC_PROT_READ | UC_PROT_WRITE, page_buf.to_vec()));
        }
    }

    Ok(WorkerInitState {
        layer0: Arc::clone(&sess.memory.layer0),
        writable_regions,
        gprs,
        entry,
        until,
        max_insns,
    })
}

// ============================================================================
// Exported C-ABI Functions
// ============================================================================

#[no_mangle]
pub extern "C" fn dh_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

#[no_mangle]
pub extern "C" fn dh_last_error() -> *mut c_char {
    let msg = LAST_ERROR.with(|slot| slot.borrow().clone());
    alloc_c_string(msg)
}

#[no_mangle]
pub extern "C" fn dh_native_version() -> *mut c_char {
    let (dyn_avail, dyn_path, dyn_abi) = dynarmic_status();
    let mut o = JsonValue::obj();
    o.insert("name", "dh_vmp_native".into());
    o.insert("version", env!("CARGO_PKG_VERSION").into());
    o.insert("arch", "arm64".into());
    o.insert("backend", "unicorn2-dynamic".into());
    o.insert("dynarmicStub", false.into());
    o.insert("dynarmicAvailable", dyn_avail.into());
    o.insert("dynarmicAbiVersion", (dyn_abi as u64).into());
    o.insert("dynarmicExpectedAbiVersion", (DH_DYNARMIC_ABI_VERSION as u64).into());
    if let Some(p) = dyn_path {
        o.insert("dynarmicPath", p.into());
    }
    alloc_c_string(o.to_json_string())
}

#[no_mangle]
pub extern "C" fn dh_native_init_dynarmic(dynarmic_lib_path: *const c_char) -> *mut c_char {
    catch_unwind(|| {
        let path_opt = unsafe { read_c_str(dynarmic_lib_path) };
        match init_dynarmic(path_opt.as_deref()) {
            Ok(api) => {
                let mut o = JsonValue::obj();
                o.insert("ok", true.into());
                o.insert("dynarmicAvailable", true.into());
                o.insert("dynarmicPath", api.lib_path.clone().into());
                o.insert("dynarmicAbiVersion", (api.abi_version as u64).into());
                o.insert("backend", "dynarmic-arm64".into());
                alloc_c_string(o.to_json_string())
            }
            Err(e) => {
                set_last_error(&e);
                let mut o = JsonValue::obj();
                o.insert("ok", false.into());
                o.insert("dynarmicAvailable", false.into());
                o.insert("error", e.into());
                alloc_c_string(o.to_json_string())
            }
        }
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_native_init_dynarmic"))
}

#[no_mangle]
pub extern "C" fn dh_native_unload_dynarmic() {
    let _ = catch_unwind(clear_dynarmic_cache);
}

#[no_mangle]
pub extern "C" fn dh_native_backend_info() -> *mut c_char {
    catch_unwind(|| {
        let (uc_ok, uc_path, uc_maj, uc_min) = match unicorn_ffi::get_unicorn() {
            Ok(api) => {
                let (maj, min, _) = api.version();
                (true, Some(api.lib_path.clone()), maj, min)
            }
            Err(_) => (false, None, 0, 0),
        };
        let (dyn_ok, dyn_path, dyn_abi) = dynarmic_status();
        let mut avail = JsonValue::arr();
        if uc_ok {
            avail.push("unicorn2-arm64".into());
        }
        if dyn_ok {
            avail.push("dynarmic-arm64".into());
        }
        let mut o = JsonValue::obj();
        o.insert("ok", uc_ok.into());
        o.insert(
            "defaultBackend",
            if dyn_ok { "dynarmic-arm64" } else { "unicorn2-arm64" }.into(),
        );
        o.insert("unicornAvailable", uc_ok.into());
        if let Some(p) = uc_path {
            o.insert("unicornPath", p.into());
            o.insert("unicornMajor", (uc_maj as u64).into());
            o.insert("unicornMinor", (uc_min as u64).into());
        }
        o.insert("dynarmicAvailable", dyn_ok.into());
        o.insert("dynarmicAbiVersion", (dyn_abi as u64).into());
        o.insert("dynarmicExpectedAbiVersion", (DH_DYNARMIC_ABI_VERSION as u64).into());
        if let Some(p) = dyn_path {
            o.insert("dynarmicPath", p.into());
        }
        o.insert("availableBackends", avail);
        alloc_c_string(o.to_json_string())
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_native_backend_info"))
}

#[no_mangle]
pub extern "C" fn dh_session_backend_name(handle: u64) -> *mut c_char {
    catch_unwind(|| {
        let guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get(&handle) else {
            return alloc_c_string("invalid".to_string());
        };
        let name = if sess.dynarmic.is_some() {
            "dynarmic-arm64"
        } else {
            sess.backend.backend_name()
        };
        alloc_c_string(name.to_string())
    })
    .unwrap_or_else(|_| alloc_c_string("error".to_string()))
}

#[no_mangle]
pub extern "C" fn dh_native_init(unicorn_lib_path: *const c_char) -> *mut c_char {
    catch_unwind(|| {
        let path_opt = unsafe { read_c_str(unicorn_lib_path) };
        match unicorn_ffi::init_unicorn(path_opt.as_deref()) {
            Ok(api) => {
                let (maj, min, combined) = api.version();
                let mut o = JsonValue::obj();
                o.insert("ok", true.into());
                o.insert("unicornPath", api.lib_path.clone().into());
                o.insert("unicornMajor", maj.into());
                o.insert("unicornMinor", min.into());
                o.insert("unicornCombined", combined.into());
                o.insert("backend", "unicorn2-arm64".into());
                alloc_c_string(o.to_json_string())
            }
            Err(e) => {
                set_last_error(&e);
                json_ok_err(false, &e)
            }
        }
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_native_init"))
}

#[no_mangle]
pub extern "C" fn dh_session_create(config_json: *const c_char) -> u64 {
    catch_unwind(|| {
        let cfg = match parse_optional_json(config_json) {
            Ok(v) => v,
            Err(e) => {
                set_last_error(e);
                return 0;
            }
        };
        let enable_max = cfg.get_bool("enableMaxCpu").unwrap_or(true);
        let map_default_stack = cfg.get_bool("mapDefaultStack").unwrap_or(true);
        let stack_base = cfg.get_u64("stackBase").unwrap_or(DEFAULT_STACK_BASE);
        let stack_size = cfg.get_u64("stackSize").unwrap_or(DEFAULT_STACK_SIZE);
        let quantum = cfg.get_u64("quantumInsns").unwrap_or(50_000) as usize;
        let backend_mode = cfg
            .get_str("backend")
            .unwrap_or("auto")
            .trim()
            .to_ascii_lowercase();
        let dynarmic_path = cfg.get_str("dynarmicPath").map(|s| s.to_string());

        let mut dynarmic: Option<DynarmicBackend> = match backend_mode.as_str() {
            "unicorn" | "unicorn2" => None,
            "dynarmic" => match DynarmicBackend::new(dynarmic_path.as_deref()) {
                Ok(d) => Some(d),
                Err(e) => {
                    set_last_error(format!(
                        "Dynarmic JIT backend requested, but dh_dynarmic is unavailable: {}. Run `dh-vmp install-dynarmic` or set DH_DYNARMIC_LIB.",
                        e
                    ));
                    return 0;
                }
            },
            "auto" => {
                if let Some(ref p) = dynarmic_path {
                    DynarmicBackend::new(Some(p)).ok()
                } else {
                    try_get_dynarmic().and_then(|api| DynarmicBackend::from_api(api).ok())
                }
            }
            other => {
                set_last_error(format!(
                    "Unsupported backend '{}'; expected 'auto', 'unicorn', or 'dynarmic'",
                    other
                ));
                return 0;
            }
        };

        let mut backend = match Unicorn2Backend::new_arm64(enable_max) {
            Ok(b) => b,
            Err(e) => {
                set_last_error(e.to_string());
                return 0;
            }
        };
        let mut memory = LayeredMemory::new(backend.api(), Arc::new(SharedImage::default()));
        if let Err(e) = memory.attach_unmapped_hook(&mut backend) {
            set_last_error(e.to_string());
            return 0;
        }
        if map_default_stack {
            if let Err(e) =
                memory.map_region(&mut backend, stack_base, stack_size, UC_PROT_READ | UC_PROT_WRITE)
            {
                set_last_error(e.to_string());
                return 0;
            }
            let init_sp = stack_base + stack_size - 0x1000;
            let _ = backend.reg_write_u64(UC_ARM64_REG_SP, init_sp);
            if let Some(ref mut d) = dynarmic {
                let _ = d.mem_map(stack_base, stack_size, UC_PROT_READ | UC_PROT_WRITE);
                let _ = d.reg_write_u64(UC_ARM64_REG_SP, init_sp);
            }
        }

        let boundary = BoundaryManager::new(backend.api());
        let session = NativeSession {
            backend,
            dynarmic,
            backend_mode,
            memory,
            scheduler: CooperativeScheduler::new(quantum),
            boundary,
            last_edges: HashMap::new(),
        };

        let mut guard = reg().lock().unwrap();
        let id = guard.next_id;
        guard.next_id += 1;
        guard.sessions.insert(id, session);
        id
    })
    .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn dh_session_destroy(handle: u64) {
    let _ = catch_unwind(|| {
        if active_callback_ctx(handle).is_some() {
            return;
        }
        if let Ok(mut guard) = reg().lock() {
            guard.sessions.remove(&handle);
        }
    });
}

#[no_mangle]
pub extern "C" fn dh_session_map_segment(
    handle: u64,
    base: u64,
    size: u64,
    perms: u32,
    data: *const u8,
    data_len: usize,
) -> c_int {
    catch_unwind(|| {
        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return -1;
        };
        let slice = if data.is_null() || data_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(data, data_len) }
        };
        match sess
            .memory
            .map_static_segment(&mut sess.backend, base, size, perms, slice)
        {
            Ok(()) => {
                if let Some(ref mut d) = sess.dynarmic {
                    let aligned_base = align_down(base);
                    let delta = base - aligned_base;
                    let aligned_size = align_up(size.max(delta + slice.len() as u64));
                    if let Err(e) = d.mem_map(aligned_base, aligned_size, perms) {
                        set_last_error(e.to_string());
                        return -2;
                    }
                    if !slice.is_empty() {
                        if let Err(e) = d.mem_write(base, slice) {
                            set_last_error(e.to_string());
                            return -2;
                        }
                    }
                }
                0
            }
            Err(e) => {
                set_last_error(e.to_string());
                -2
            }
        }
    })
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn dh_session_mem_read(
    handle: u64,
    addr: u64,
    out_buf: *mut u8,
    len: usize,
) -> c_int {
    catch_unwind(|| {
        if out_buf.is_null() && len > 0 {
            return -3;
        }
        if let Some(ctx) = active_callback_ctx(handle) {
            if len == 0 {
                return 0;
            }
            let err = unsafe { (ctx.api.uc_mem_read)(ctx.uc, addr, out_buf, len as u64) };
            return if err == UC_ERR_OK { 0 } else { -2 };
        }
        let guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get(&handle) else {
            return -1;
        };
        let out = if len == 0 {
            &mut []
        } else {
            unsafe { std::slice::from_raw_parts_mut(out_buf, len) }
        };
        match sess.memory.mem_read(&sess.backend, addr, out) {
            Ok(()) => 0,
            Err(e) => {
                set_last_error(e.to_string());
                -2
            }
        }
    })
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn dh_session_mem_write(
    handle: u64,
    addr: u64,
    data: *const u8,
    len: usize,
) -> c_int {
    catch_unwind(|| {
        if data.is_null() && len > 0 {
            return -3;
        }
        if let Some(ctx) = active_callback_ctx(handle) {
            if len == 0 {
                return 0;
            }
            let err = unsafe { (ctx.api.uc_mem_write)(ctx.uc, addr, data, len as u64) };
            if err != UC_ERR_OK {
                return -2;
            }
            if !ctx.memory.is_null() {
                unsafe { (&mut *ctx.memory).mark_host_dirty(addr, len) };
            }
            return 0;
        }
        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return -1;
        };
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(data, len) }
        };
        match sess.memory.mem_write(&mut sess.backend, addr, slice) {
            Ok(()) => {
                if let Some(ref mut d) = sess.dynarmic {
                    if !slice.is_empty() {
                        let _ = d.mem_write(addr, slice);
                    }
                }
                0
            }
            Err(e) => {
                set_last_error(e.to_string());
                -2
            }
        }
    })
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn dh_session_mmap(
    handle: u64,
    hint: u64,
    size: u64,
    prot: u32,
    fixed: c_int,
) -> u64 {
    catch_unwind(|| {
        if let Some(ctx) = active_callback_ctx(handle) {
            if ctx.memory.is_null() {
                return 0;
            }
            return unsafe {
                (&mut *ctx.memory)
                    .mmap
                    .mmap_raw(ctx.api, ctx.uc, hint, size, prot, fixed != 0)
                    .unwrap_or(0)
            };
        }
        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return 0;
        };
        match sess
            .memory
            .mmap
            .mmap(&mut sess.backend, hint, size, prot, fixed != 0)
        {
            Ok(addr) => {
                if let Some(ref mut d) = sess.dynarmic {
                    let _ = d.mem_map(align_down(addr), align_up(size), prot);
                }
                addr
            }
            Err(e) => {
                set_last_error(e.to_string());
                0
            }
        }
    })
    .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn dh_session_munmap(handle: u64, addr: u64, size: u64) -> c_int {
    catch_unwind(|| {
        if let Some(ctx) = active_callback_ctx(handle) {
            if ctx.memory.is_null() {
                return -2;
            }
            return unsafe {
                if (&mut *ctx.memory)
                    .mmap
                    .munmap_raw(ctx.api, ctx.uc, addr, size)
                    .is_ok()
                {
                    0
                } else {
                    -2
                }
            };
        }
        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return -1;
        };
        match sess.memory.mmap.munmap(&mut sess.backend, addr, size) {
            Ok(()) => {
                if let Some(ref mut d) = sess.dynarmic {
                    let _ = d.mem_unmap(align_down(addr), align_up(size));
                }
                0
            }
            Err(e) => {
                set_last_error(e.to_string());
                -2
            }
        }
    })
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn dh_session_mprotect(handle: u64, addr: u64, size: u64, prot: u32) -> c_int {
    catch_unwind(|| {
        if let Some(ctx) = active_callback_ctx(handle) {
            if ctx.memory.is_null() {
                return -2;
            }
            return unsafe {
                if (&mut *ctx.memory)
                    .mmap
                    .mprotect_raw(ctx.api, ctx.uc, addr, size, prot)
                    .is_ok()
                {
                    0
                } else {
                    -2
                }
            };
        }
        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return -1;
        };
        match sess.memory.mmap.mprotect(&mut sess.backend, addr, size, prot) {
            Ok(()) => {
                if let Some(ref mut d) = sess.dynarmic {
                    let _ = d.mem_protect(align_down(addr), align_up(size), prot);
                }
                0
            }
            Err(e) => {
                set_last_error(e.to_string());
                -2
            }
        }
    })
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn dh_session_set_page_fetcher(
    handle: u64,
    cb: Option<PageFetcherFn>,
    user_data: *mut c_void,
    budget: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return -1;
        };
        sess.memory.set_c_page_fetcher(cb, user_data, budget);
        0
    }))
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn dh_session_demand_stats(handle: u64) -> *mut c_char {
    catch_unwind(|| {
        let guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get(&handle) else {
            return json_ok_err(false, "invalid session handle");
        };
        let (fetches, hits, cached, budget) = sess.memory.demand_stats();
        let mut o = JsonValue::obj();
        o.insert("ok", true.into());
        o.insert("fetchCount", fetches.into());
        o.insert("cacheHits", hits.into());
        o.insert("cachedPages", cached.into());
        o.insert("budget", (budget as u64).into());
        alloc_c_string(o.to_json_string())
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_session_demand_stats"))
}

#[no_mangle]
pub extern "C" fn dh_session_set_syscall_callback(
    handle: u64,
    cb: Option<SyscallCallbackFn>,
    user_data: *mut c_void,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return -1;
        };
        match sess
            .boundary
            .set_syscall_callback(&mut sess.backend, cb, user_data)
        {
            Ok(()) => 0,
            Err(e) => {
                set_last_error(e.to_string());
                -2
            }
        }
    }))
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn dh_session_set_stub_callback(
    handle: u64,
    stub_lo: u64,
    stub_hi: u64,
    cb: Option<StubCallbackFn>,
    user_data: *mut c_void,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return -1;
        };
        match sess
            .boundary
            .set_stub_callback(&mut sess.backend, stub_lo, stub_hi, cb, user_data)
        {
            Ok(()) => 0,
            Err(e) => {
                set_last_error(e.to_string());
                -2
            }
        }
    }))
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn dh_session_reg_read(handle: u64, reg_id: c_int, out_val: *mut u64) -> c_int {
    catch_unwind(|| {
        if out_val.is_null() {
            return -3;
        }
        if let Some(ctx) = active_callback_ctx(handle) {
            if !ctx.regs_buf.is_null() {
                if let Some(pos) = ARM64_BATCH_GPRS_IDS.iter().position(|&id| id == reg_id) {
                    unsafe { *out_val = (*ctx.regs_buf)[pos] };
                    return 0;
                }
            }
            let mut v = 0u64;
            let err = unsafe {
                (ctx.api.uc_reg_read)(ctx.uc, reg_id, &mut v as *mut u64 as *mut c_void)
            };
            if err == UC_ERR_OK {
                unsafe { *out_val = v };
                return 0;
            }
            return -2;
        }
        let guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get(&handle) else {
            return -1;
        };
        match sess.backend.reg_read_u64(reg_id) {
            Ok(v) => {
                unsafe { *out_val = v };
                0
            }
            Err(e) => {
                set_last_error(e.to_string());
                -2
            }
        }
    })
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn dh_session_reg_write(handle: u64, reg_id: c_int, val: u64) -> c_int {
    catch_unwind(|| {
        if let Some(ctx) = active_callback_ctx(handle) {
            if !ctx.regs_buf.is_null() {
                if let Some(pos) = ARM64_BATCH_GPRS_IDS.iter().position(|&id| id == reg_id) {
                    unsafe { (*ctx.regs_buf)[pos] = val };
                }
            }
            let err = unsafe {
                (ctx.api.uc_reg_write)(ctx.uc, reg_id, &val as *const u64 as *const c_void)
            };
            return if err == UC_ERR_OK { 0 } else { -2 };
        }
        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return -1;
        };
        match sess.backend.reg_write_u64(reg_id, val) {
            Ok(()) => {
                if let Some(ref mut d) = sess.dynarmic {
                    let _ = d.reg_write_u64(reg_id, val);
                }
                0
            }
            Err(e) => {
                set_last_error(e.to_string());
                -2
            }
        }
    })
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn dh_session_reg_read_u128(
    handle: u64,
    reg_id: c_int,
    out_lo: *mut u64,
    out_hi: *mut u64,
) -> c_int {
    catch_unwind(|| {
        if out_lo.is_null() || out_hi.is_null() {
            return -3;
        }
        if let Some(ctx) = active_callback_ctx(handle) {
            let mut raw = [0u8; 16];
            let err = unsafe {
                (ctx.api.uc_reg_read)(ctx.uc, reg_id, raw.as_mut_ptr() as *mut c_void)
            };
            if err == UC_ERR_OK {
                unsafe {
                    *out_lo = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                    *out_hi = u64::from_le_bytes(raw[8..16].try_into().unwrap());
                }
                return 0;
            }
            return -2;
        }
        let guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get(&handle) else {
            return -1;
        };
        match sess.backend.reg_read_u128(reg_id) {
            Ok(v) => {
                unsafe {
                    *out_lo = v as u64;
                    *out_hi = (v >> 64) as u64;
                }
                0
            }
            Err(e) => {
                set_last_error(e.to_string());
                -2
            }
        }
    })
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn dh_session_reg_write_u128(
    handle: u64,
    reg_id: c_int,
    lo: u64,
    hi: u64,
) -> c_int {
    catch_unwind(|| {
        if let Some(ctx) = active_callback_ctx(handle) {
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&lo.to_le_bytes());
            raw[8..16].copy_from_slice(&hi.to_le_bytes());
            let err = unsafe {
                (ctx.api.uc_reg_write)(ctx.uc, reg_id, raw.as_ptr() as *const c_void)
            };
            return if err == UC_ERR_OK { 0 } else { -2 };
        }
        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return -1;
        };
        let v: u128 = (lo as u128) | ((hi as u128) << 64);
        match sess.backend.reg_write_u128(reg_id, v) {
            Ok(()) => 0,
            Err(e) => {
                set_last_error(e.to_string());
                -2
            }
        }
    })
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn dh_session_read_gprs(handle: u64) -> *mut c_char {
    catch_unwind(|| {
        if let Some(ctx) = active_callback_ctx(handle) {
            if !ctx.regs_buf.is_null() {
                let g = unsafe { Arm64Gprs::from_batch(&*ctx.regs_buf) };
                let mut o = gprs_to_json(&g);
                o.insert("ok", true.into());
                return alloc_c_string(o.to_json_string());
            }
        }
        let guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get(&handle) else {
            return json_ok_err(false, "invalid session handle");
        };
        match sess.backend.read_gprs() {
            Ok(g) => {
                let mut o = gprs_to_json(&g);
                o.insert("ok", true.into());
                alloc_c_string(o.to_json_string())
            }
            Err(e) => json_ok_err(false, &e.to_string()),
        }
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_session_read_gprs"))
}

#[no_mangle]
pub extern "C" fn dh_session_checkpoint_capture(handle: u64) -> *mut c_char {
    catch_unwind(|| {
        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return json_ok_err(false, "invalid session handle");
        };
        match sess.memory.capture_checkpoint(&mut sess.backend) {
            Ok((cp_id, page_count)) => {
                let mut o = JsonValue::obj();
                o.insert("ok", true.into());
                o.insert("checkpointId", cp_id.into());
                o.insert("dirtyPagesCaptured", page_count.into());
                alloc_c_string(o.to_json_string())
            }
            Err(e) => json_ok_err(false, &e.to_string()),
        }
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_session_checkpoint_capture"))
}

#[no_mangle]
pub extern "C" fn dh_session_checkpoint_restore(handle: u64, cp_id: u64) -> *mut c_char {
    catch_unwind(|| {
        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return json_ok_err(false, "invalid session handle");
        };
        match sess.memory.restore_checkpoint(&mut sess.backend, cp_id) {
            Ok(st) => {
                let mut o = JsonValue::obj();
                o.insert("ok", true.into());
                o.insert("pagesRestored", st.pages_restored.into());
                o.insert("pagesReverted", st.pages_reverted_to_baseline.into());
                o.insert("regionsUnmapped", st.regions_unmapped.into());
                o.insert("elapsedMs", st.elapsed_ms.into());
                alloc_c_string(o.to_json_string())
            }
            Err(e) => json_ok_err(false, &e.to_string()),
        }
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_session_checkpoint_restore"))
}

#[no_mangle]
pub extern "C" fn dh_session_checkpoint_free(handle: u64, cp_id: u64) -> c_int {
    catch_unwind(|| {
        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return -1;
        };
        if sess.memory.free_checkpoint(cp_id) { 0 } else { 1 }
    })
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn dh_session_run_l0(
    handle: u64,
    entry: u64,
    until: u64,
    max_insns: u64,
    timeout_us: u64,
) -> *mut c_char {
    catch_unwind(|| {
        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return json_ok_err(false, "invalid session handle");
        };

        let use_dynarmic = sess.dynarmic.is_some()
            && (sess.backend_mode == "dynarmic" || !sess.boundary.has_any());

        if use_dynarmic {
            if let Ok(gprs) = sess.backend.read_gprs() {
                if let Some(ref mut d) = sess.dynarmic {
                    let _ = d.write_gprs(&gprs);
                }
            }
            let t0 = Instant::now();
            let (run_res, final_gprs, dirty_pages) = {
                let d = sess.dynarmic.as_mut().unwrap();
                let res = d.run_with_count(entry, until, max_insns);
                let gprs = d.read_gprs().unwrap_or_default();
                let mut synced: Vec<(u64, Vec<u8>)> = Vec::new();
                if let Ok(regions) = d.mem_regions() {
                    let mut buf = vec![0u8; PAGE_SIZE as usize];
                    for r in regions {
                        if (r.perms & UC_PROT_WRITE) == 0 {
                            continue;
                        }
                        let mut p = align_down(r.begin);
                        while p <= r.end {
                            if d.mem_read(p, &mut buf).is_ok() && buf.iter().any(|&b| b != 0) {
                                synced.push((p, buf.clone()));
                            }
                            match p.checked_add(PAGE_SIZE) {
                                Some(nxt) => p = nxt,
                                None => break,
                            }
                        }
                    }
                }
                (res, gprs, synced)
            };
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let _ = sess.backend.write_gprs(&final_gprs);
            for (p, page_bytes) in dirty_pages {
                let _ = sess.memory.mem_write(&mut sess.backend, p, &page_bytes);
            }
            let mut o = JsonValue::obj();
            o.insert("backend", "dynarmic-arm64".into());
            o.insert("finalPc", final_gprs.pc.into());
            o.insert("returnX0", final_gprs.x[0].into());
            o.insert("elapsedMs", elapsed_ms.into());
            o.insert("syscallCallbacksInvoked", 0u64.into());
            o.insert("stubCallbacksInvoked", 0u64.into());
            match run_res {
                Ok(executed) => {
                    o.insert("ok", true.into());
                    o.insert("executedInsns", executed.into());
                }
                Err(e) => {
                    o.insert("ok", false.into());
                    o.insert("error", e.to_string().into());
                }
            }
            return alloc_c_string(o.to_json_string());
        }

        let mem_ptr: *mut LayeredMemory = &mut sess.memory;
        sess.boundary.begin_run(handle, mem_ptr, until);
        let r = run_l0_with_boundary(
            &mut sess.backend,
            Some(&mut sess.boundary),
            entry,
            until,
            max_insns,
            timeout_us,
        );
        let _ = sess.boundary.end_run();
        let mut o = JsonValue::obj();
        o.insert("ok", r.ok.into());
        o.insert("backend", "unicorn2-arm64".into());
        o.insert("finalPc", r.final_pc.into());
        o.insert("returnX0", r.return_x0.into());
        o.insert("elapsedMs", r.elapsed_ms.into());
        o.insert("syscallCallbacksInvoked", r.syscall_callbacks_invoked.into());
        o.insert("stubCallbacksInvoked", r.stub_callbacks_invoked.into());
        if let Some(e) = r.error {
            o.insert("error", e.into());
        }
        alloc_c_string(o.to_json_string())
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_session_run_l0"))
}

#[no_mangle]
pub extern "C" fn dh_session_run_l1(handle: u64, config_json: *const c_char) -> *mut c_char {
    catch_unwind(|| {
        let j = match parse_optional_json(config_json) {
            Ok(v) => v,
            Err(e) => return json_ok_err(false, &e),
        };
        let mut cfg = L1Config {
            entry: j.get_u64("entry").unwrap_or(0),
            until: j.get_u64("until").unwrap_or(0),
            max_insns: j.get_u64("maxInsns").unwrap_or(100_000_000),
            timeout_us: j.get_u64("timeoutUs").unwrap_or(0),
            chunk_insns: j.get_u64("chunkInsns").unwrap_or(0),
            bucket_blocks: j.get_u64("bucketBlocks").unwrap_or(4096),
            jaccard_threshold: j.get_f64("jaccardThreshold").unwrap_or(0.35),
            watch_ranges: Vec::new(),
            max_watch_events: j.get_u64("maxWatchEvents").unwrap_or(16_384) as usize,
        };
        if let Some(wrs) = j.get_arr("watchRanges") {
            for w in wrs {
                if let (Some(b), Some(e)) = (w.get_u64("begin"), w.get_u64("end")) {
                    cfg.watch_ranges.push(WatchRange {
                        begin: b,
                        end: e,
                        read: w.get_bool("read").unwrap_or(true),
                        write: w.get_bool("write").unwrap_or(true),
                    });
                }
            }
        }

        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return json_ok_err(false, "invalid session handle");
        };
        let mem_ptr: *mut LayeredMemory = &mut sess.memory;
        sess.boundary.begin_run(handle, mem_ptr, cfg.until);
        let res = run_l1_with_boundary(&mut sess.backend, Some(&mut sess.boundary), &cfg);
        let _ = sess.boundary.end_run();
        match res {
            Ok(rep) => {
                // Cache observed edges for subsequent `dh_decompile_trace`!
                sess.last_edges.clear();
                for e in &rep.all_edges {
                    sess.last_edges.entry(e.from_pc).or_default().push(e.to_pc);
                }
                let mut o = JsonValue::obj();
                o.insert("ok", rep.ok.into());
                o.insert("finalPc", rep.final_pc.into());
                o.insert("returnX0", rep.return_x0.into());
                o.insert("elapsedMs", rep.elapsed_ms.into());
                o.insert("totalBlocks", rep.total_blocks.into());
                o.insert("totalInsnsEst", rep.total_insns_est.into());
                o.insert("uniqueEdges", rep.unique_edges.into());
                o.insert("overflowDrops", rep.overflow_drops.into());
                o.insert("edgeTableRamBytes", rep.edge_table_ram_bytes.into());
                o.insert(
                    "syscallCallbacksInvoked",
                    rep.syscall_callbacks_invoked.into(),
                );
                o.insert("stubCallbacksInvoked", rep.stub_callbacks_invoked.into());
                if let Some(e) = rep.error {
                    o.insert("error", e.into());
                }
                let mut edges_arr = JsonValue::arr();
                for e in &rep.top_edges {
                    let mut eo = JsonValue::obj();
                    eo.insert("fromPc", e.from_pc.into());
                    eo.insert("toPc", e.to_pc.into());
                    eo.insert("hits", e.hits.into());
                    eo.insert("firstSeq", e.first_seq.into());
                    eo.insert("lastSeq", e.last_seq.into());
                    edges_arr.push(eo);
                }
                o.insert("topEdges", edges_arr);
                let mut phases_arr = JsonValue::arr();
                for p in &rep.phases {
                    let mut po = JsonValue::obj();
                    po.insert("phaseIndex", p.phase_index.into());
                    po.insert("startBlockSeq", p.start_block_seq.into());
                    po.insert("endBlockSeq", p.end_block_seq.into());
                    po.insert("startInsnEst", p.start_insn_est.into());
                    po.insert("endInsnEst", p.end_insn_est.into());
                    po.insert("uniquePcs", p.unique_pcs.into());
                    po.insert("jaccardFromPrev", p.jaccard_from_prev.into());
                    po.insert("topPc", p.top_pc.into());
                    phases_arr.push(po);
                }
                o.insert("phases", phases_arr);
                let mut we_arr = JsonValue::arr();
                for w in rep.watch_events.iter().take(256) {
                    let mut wo = JsonValue::obj();
                    wo.insert("seq", w.seq.into());
                    wo.insert("pc", w.pc.into());
                    wo.insert("addr", w.addr.into());
                    wo.insert("size", w.size.into());
                    wo.insert("value", w.value.into());
                    wo.insert("isWrite", w.is_write.into());
                    we_arr.push(wo);
                }
                o.insert("watchEventCount", rep.watch_events.len().into());
                o.insert("watchEvents", we_arr);
                alloc_c_string(o.to_json_string())
            }
            Err(e) => json_ok_err(false, &e.to_string()),
        }
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_session_run_l1"))
}

#[no_mangle]
pub extern "C" fn dh_session_run_l2(handle: u64, config_json: *const c_char) -> *mut c_char {
    catch_unwind(|| {
        let j = match parse_optional_json(config_json) {
            Ok(v) => v,
            Err(e) => return json_ok_err(false, &e),
        };
        let mut cfg = L2Config {
            entry: j.get_u64("entry").unwrap_or(0),
            until: j.get_u64("until").unwrap_or(0),
            max_insns: j.get_u64("maxInsns").unwrap_or(10_000_000),
            timeout_us: j.get_u64("timeoutUs").unwrap_or(0),
            breakpoints: Vec::new(),
            watch_ranges: Vec::new(),
            dispatcher_pcs: Vec::new(),
            max_dispatcher_snapshots: j.get_u64("maxDispatcherSnapshots").unwrap_or(4096) as usize,
            max_loop_period: j.get_u64("maxLoopPeriod").unwrap_or(4096) as usize,
            module_base: j.get_u64("moduleBase").unwrap_or(0),
            module_end: j.get_u64("moduleEnd").unwrap_or(0),
            tracedb_out_dir: j.get_str("tracedbOutDir").map(|s| s.to_string()),
            dhdb_out_path: j.get_str("dhdbOutPath").map(|s| s.to_string()),
        };
        if let Some(bps) = j.get_arr("breakpoints") {
            for bp in bps {
                if let Some(addr) = bp.get_u64("addr") {
                    let cond = if let (Some(ri), Some(val)) =
                        (bp.get_u64("regIndex"), bp.get_u64("condValue"))
                    {
                        let op = match bp.get_str("condOp").unwrap_or("==") {
                            "!=" => RegCondOp::Ne,
                            "<" => RegCondOp::Lt,
                            ">" => RegCondOp::Gt,
                            _ => RegCondOp::Eq,
                        };
                        Some(RegCondition {
                            reg_index: ri as usize,
                            op,
                            value: val,
                        })
                    } else {
                        None
                    };
                    cfg.breakpoints.push(BreakpointSpec {
                        addr,
                        hit_count: bp.get_u64("hitCount").unwrap_or(1),
                        cond,
                        stop_on_hit: bp.get_bool("stopOnHit").unwrap_or(true),
                    });
                }
            }
        }
        if let Some(wrs) = j.get_arr("watchRanges") {
            for w in wrs {
                if let (Some(b), Some(e)) = (w.get_u64("begin"), w.get_u64("end")) {
                    cfg.watch_ranges.push(WatchRange {
                        begin: b,
                        end: e,
                        read: w.get_bool("read").unwrap_or(true),
                        write: w.get_bool("write").unwrap_or(true),
                    });
                }
            }
        }
        if let Some(dpcs) = j.get_arr("dispatcherPcs") {
            for v in dpcs {
                if let Some(pc) = v.as_u64() {
                    cfg.dispatcher_pcs.push(pc);
                }
            }
        }

        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return json_ok_err(false, "invalid session handle");
        };
        let mem_ptr: *mut LayeredMemory = &mut sess.memory;
        sess.boundary.begin_run(handle, mem_ptr, cfg.until);
        let res = run_l2_with_boundary(&mut sess.backend, Some(&mut sess.boundary), &cfg);
        let _ = sess.boundary.end_run();
        match res {
            Ok(rep) => {
                let mut o = JsonValue::obj();
                o.insert("ok", rep.ok.into());
                o.insert("finalPc", rep.final_pc.into());
                o.insert("returnX0", rep.return_x0.into());
                o.insert("elapsedMs", rep.elapsed_ms.into());
                o.insert("totalBlocks", rep.total_blocks.into());
                o.insert("totalInsnsEst", rep.total_insns_est.into());
                o.insert("uniqueEdges", rep.unique_edges.into());
                o.insert("uniquePcs", rep.unique_pcs.into());
                o.insert("dhdbBytes", rep.dhdb_bytes.into());
                o.insert(
                    "syscallCallbacksInvoked",
                    rep.syscall_callbacks_invoked.into(),
                );
                o.insert("stubCallbacksInvoked", rep.stub_callbacks_invoked.into());
                if let Some(d) = rep.tracedb_dir {
                    o.insert("tracedbDir", d.into());
                }
                if let Some(p) = rep.dhdb_path {
                    o.insert("dhdbPath", p.into());
                }
                if let Some(e) = rep.error {
                    o.insert("error", e.into());
                }
                let mut bh_arr = JsonValue::arr();
                for h in &rep.breakpoint_hits {
                    let mut ho = JsonValue::obj();
                    ho.insert("addr", h.addr.into());
                    ho.insert("hitNum", h.hit_num.into());
                    ho.insert("seq", h.seq.into());
                    ho.insert("gprs", gprs_to_json(&h.gprs));
                    bh_arr.push(ho);
                }
                o.insert("breakpointHits", bh_arr);
                o.insert("dispatcherSnapshotCount", rep.dispatcher_snapshots.len().into());
                let mut folded_arr = JsonValue::arr();
                for tok in &rep.folded_dispatch_sequence {
                    match tok {
                        FoldedToken::Single(pc) => {
                            let mut to = JsonValue::obj();
                            to.insert("kind", "single".into());
                            to.insert("pc", (*pc).into());
                            folded_arr.push(to);
                        }
                        FoldedToken::Loop { pattern, repeat } => {
                            let mut to = JsonValue::obj();
                            to.insert("kind", "loop".into());
                            to.insert("repeat", (*repeat).into());
                            to.insert("period", pattern.len().into());
                            let mut pa = JsonValue::arr();
                            for &p in pattern.iter().take(32) {
                                pa.push(p.into());
                            }
                            to.insert("patternPreview", pa);
                            folded_arr.push(to);
                        }
                    }
                }
                o.insert("foldedSequence", folded_arr);
                alloc_c_string(o.to_json_string())
            }
            Err(e) => json_ok_err(false, &e.to_string()),
        }
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_session_run_l2"))
}

#[no_mangle]
pub extern "C" fn dh_session_register_sigaction(
    handle: u64,
    signo: c_int,
    handler: u64,
    flags: u64,
) -> c_int {
    catch_unwind(|| {
        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return -1;
        };
        sess.scheduler.signals.register_handler(
            signo,
            SigAction {
                handler,
                flags,
                restorer: 0,
                mask: 0,
            },
        );
        0
    })
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn dh_sched_current_tid(handle: u64) -> u32 {
    catch_unwind(|| sched_current_tid(handle).unwrap_or(0)).unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn dh_sched_spawn(
    handle: u64,
    entry_pc: u64,
    arg0: u64,
    stack_base: u64,
    stack_size: u64,
    tpidr_el0: u64,
    exit_sentinel: u64,
) -> u32 {
    catch_unwind(|| {
        match sched_spawn(
            handle,
            entry_pc,
            arg0,
            stack_base,
            stack_size,
            tpidr_el0,
            exit_sentinel,
        ) {
            Ok(tid) => tid,
            Err(e) => {
                set_last_error(e);
                0
            }
        }
    })
    .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn dh_sched_join(
    handle: u64,
    target_tid: u32,
    retval_ptr: u64,
    resume_pc: u64,
) -> c_int {
    catch_unwind(|| sched_join(handle, target_tid, retval_ptr, resume_pc)).unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn dh_sched_yield(handle: u64, resume_pc: u64) -> c_int {
    catch_unwind(|| sched_yield(handle, resume_pc)).unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn dh_sched_exit(handle: u64, retval: u64) -> c_int {
    catch_unwind(|| sched_exit(handle, retval)).unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn dh_sched_park_wait(handle: u64, wait_key: u64, resume_pc: u64) -> c_int {
    catch_unwind(|| sched_park_wait(handle, wait_key, resume_pc)).unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn dh_sched_wake(handle: u64, wait_key: u64, max_wake: u32) -> u32 {
    catch_unwind(|| sched_wake(handle, wait_key, max_wake)).unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn dh_session_run_threaded(handle: u64, config_json: *const c_char) -> *mut c_char {
    catch_unwind(|| {
        let j = match parse_optional_json(config_json) {
            Ok(v) => v,
            Err(e) => return json_ok_err(false, &e),
        };
        let quantum = j.get_u64("quantumInsns").unwrap_or(50_000) as usize;
        let max_total = j.get_u64("maxTotalInsns").unwrap_or(10_000_000);
        let default_sentinel = j.get_u64("exitSentinel").unwrap_or(DEFAULT_EXIT_SENTINEL);
        let stop_when_main_exits = j.get_bool("stopWhenMainExits").unwrap_or(false);
        let main_tid = j.get_u64("mainTid").map(|v| v as u32);
        let use_boundary = j.get_bool("useBoundary").unwrap_or(true);

        let mut guard = reg().lock().unwrap();
        let Some(sess) = guard.sessions.get_mut(&handle) else {
            return json_ok_err(false, "invalid session handle");
        };
        // Preserve already-registered signal handlers while resetting thread list for fresh run
        let saved_signals = std::mem::take(&mut sess.scheduler.signals);
        sess.scheduler = CooperativeScheduler::new(quantum);
        sess.scheduler.stop_when_main_exits = stop_when_main_exits;
        if let Some(tid) = main_tid {
            sess.scheduler.set_next_tid(tid);
        }
        sess.scheduler.signals = saved_signals;

        if let Some(sigs) = j.get_arr("sigactions") {
            for s in sigs {
                if let (Some(signo), Some(handler)) = (s.get_i64("signo"), s.get_u64("handler")) {
                    sess.scheduler.signals.register_handler(
                        signo as i32,
                        SigAction {
                            handler,
                            flags: s.get_u64("flags").unwrap_or(0),
                            restorer: s.get_u64("restorer").unwrap_or(0),
                            mask: 0,
                        },
                    );
                }
            }
        }

        if let Some(threads) = j.get_arr("threads") {
            for (i, t) in threads.iter().enumerate() {
                let entry = t.get_u64("entry").unwrap_or(0);
                let mut args_vec: Vec<u64> = Vec::new();
                if let Some(arr) = t.get_arr("args") {
                    for a in arr {
                        args_vec.push(a.as_u64().unwrap_or(0));
                    }
                } else {
                    args_vec.push(t.get_u64("arg0").unwrap_or(0));
                }
                let sp_override = t.get_u64("sp");
                let stack_size = t.get_u64("stackSize").unwrap_or(0x10000);
                let stack_base = match t.get_u64("stackBase") {
                    Some(b) => b,
                    None => match sp_override {
                        Some(spv) => align_down(spv.saturating_sub(stack_size)),
                        None => {
                            match sess.memory.mmap.mmap(
                                &mut sess.backend,
                                0,
                                stack_size,
                                UC_PROT_READ | UC_PROT_WRITE,
                                false,
                            ) {
                                Ok(b) => b,
                                Err(e) => return json_ok_err(false, &e.to_string()),
                            }
                        }
                    },
                };
                let tpidr = t.get_u64("tpidrEl0").unwrap_or(0x7000_0000 + (i as u64) * 0x1000);
                let sentinel = t.get_u64("exitSentinel").unwrap_or(default_sentinel);
                if let Err(e) = sess.scheduler.spawn_thread_with_args(
                    &mut sess.backend,
                    entry,
                    &args_vec,
                    sp_override,
                    stack_base,
                    stack_size,
                    tpidr,
                    sentinel,
                ) {
                    return json_ok_err(false, &e.to_string());
                }
            }
        }

        let bm_opt = if use_boundary && sess.boundary.has_any() {
            Some(&mut sess.boundary)
        } else {
            None
        };
        let t0 = Instant::now();
        match sess.scheduler.run_until_done_with_boundary(
            &mut sess.backend,
            &mut sess.memory,
            bm_opt,
            handle,
            max_total,
        ) {
            Ok(rep) => {
                let mut o = JsonValue::obj();
                o.insert("ok", (rep.completed && !rep.deadlocked).into());
                o.insert("completed", rep.completed.into());
                o.insert("deadlocked", rep.deadlocked.into());
                o.insert("elapsedMs", (t0.elapsed().as_secs_f64() * 1000.0).into());
                o.insert("mainReturnX0", rep.main_return_x0.into());
                o.insert("returnX0", rep.main_return_x0.into());
                o.insert("finalPc", rep.main_final_pc.into());
                o.insert("totalSlices", rep.total_slices.into());
                o.insert("totalEstInsns", rep.total_est_insns.into());
                o.insert("syscallsHandled", rep.syscalls_handled.into());
                o.insert("signalsDelivered", rep.signals_delivered.into());
                o.insert(
                    "syscallCallbacksInvoked",
                    rep.syscall_callbacks_invoked.into(),
                );
                o.insert("stubCallbacksInvoked", rep.stub_callbacks_invoked.into());
                o.insert("stopReason", rep.stop_reason.into());
                let mut tr_arr = JsonValue::arr();
                for (tid, st, insns) in rep.thread_results {
                    let mut to = JsonValue::obj();
                    to.insert("tid", tid.into());
                    to.insert("estInsns", insns.into());
                    match st {
                        ThreadState::Exited(code) => {
                            to.insert("state", "exited".into());
                            to.insert("exitCode", code.into());
                        }
                        ThreadState::Runnable => {
                            to.insert("state", "runnable".into());
                        }
                        ThreadState::FutexWait { uaddr, expected } => {
                            to.insert("state", "futex_wait".into());
                            to.insert("uaddr", uaddr.into());
                            to.insert("expected", expected.into());
                        }
                        ThreadState::Joining {
                            target_tid,
                            retval_ptr,
                        } => {
                            to.insert("state", "joining".into());
                            to.insert("targetTid", target_tid.into());
                            to.insert("retvalPtr", retval_ptr.into());
                        }
                        ThreadState::Parked { wait_key } => {
                            to.insert("state", "parked".into());
                            to.insert("waitKey", wait_key.into());
                        }
                    }
                    tr_arr.push(to);
                }
                o.insert("threads", tr_arr);
                alloc_c_string(o.to_json_string())
            }
            Err(e) => json_ok_err(false, &e.to_string()),
        }
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_session_run_threaded"))
}

#[no_mangle]
pub extern "C" fn dh_session_diff_stages(handle: u64, config_json: *const c_char) -> *mut c_char {
    catch_unwind(|| {
        let j = match parse_optional_json(config_json) {
            Ok(v) => v,
            Err(e) => return json_ok_err(false, &e),
        };
        let entry = j.get_u64("entry").unwrap_or(0);
        let until = j.get_u64("until").unwrap_or(0);
        let max_insns = j.get_u64("maxInsns").unwrap_or(5_000_000);

        let parse_patches = |arr: Option<&[JsonValue]>| -> Result<Vec<MemoryPatch>, String> {
            let mut out = Vec::new();
            if let Some(items) = arr {
                for p in items {
                    let addr = p.get_u64("addr").ok_or("patch missing addr")?;
                    let hex = p.get_str("hex").ok_or("patch missing hex")?;
                    let bytes = hex_decode(hex)?;
                    out.push(MemoryPatch { addr, bytes });
                }
            }
            Ok(out)
        };

        let base_patches = match parse_patches(j.get_arr("basePatches")) {
            Ok(v) => v,
            Err(e) => return json_ok_err(false, &e),
        };
        let mut perturbed = Vec::new();
        if let Some(runs) = j.get_arr("perturbed") {
            for r in runs {
                let label = r.get_str("label").unwrap_or("p").to_string();
                let patches = match parse_patches(r.get_arr("patches")) {
                    Ok(v) => v,
                    Err(e) => return json_ok_err(false, &e),
                };
                perturbed.push(PerturbedRunSpec { label, patches });
            }
        }

        // Snapshot session state under lock, then release lock while running multi-core workers!
        let init = {
            let guard = reg().lock().unwrap();
            let Some(sess) = guard.sessions.get(&handle) else {
                return json_ok_err(false, "invalid session handle");
            };
            match capture_worker_init_state(sess, entry, until, max_insns) {
                Ok(s) => s,
                Err(e) => return json_ok_err(false, &e),
            }
        };

        let rep = diff_stages_parallel(&init, &base_patches, &perturbed);
        let mut o = JsonValue::obj();
        o.insert("ok", rep.ok.into());
        o.insert("workersUsed", rep.workers_used.into());
        o.insert("elapsedMs", rep.elapsed_ms.into());
        o.insert("baselineDirtyPages", rep.baseline_dirty_pages.into());
        if let Some(e) = rep.error {
            o.insert("error", e.into());
        }
        let mut stages_arr = JsonValue::arr();
        for st in &rep.stages {
            let mut so = JsonValue::obj();
            so.insert("stageIndex", st.stage_index.into());
            so.insert("addr", st.addr.into());
            so.insert("size", st.size.into());
            so.insert("firstWriteSeq", st.first_write_seq.into());
            so.insert("lastWriteSeq", st.last_write_seq.into());
            so.insert("firstWriterPc", st.first_writer_pc.into());
            so.insert("lastWriterPc", st.last_writer_pc.into());
            so.insert("entropy", st.entropy.into());
            so.insert("baseHexPreview", st.base_hex_preview.clone().into());
            so.insert("perturbedHexPreview", st.perturbed_hex_preview.clone().into());
            so.insert("asciiPreview", st.ascii_preview.clone().into());
            let mut la = JsonValue::arr();
            for lbl in &st.affected_labels {
                la.push(lbl.clone().into());
            }
            so.insert("affectedLabels", la);
            stages_arr.push(so);
        }
        o.insert("stages", stages_arr);
        alloc_c_string(o.to_json_string())
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_session_diff_stages"))
}

#[no_mangle]
pub extern "C" fn dh_dfa_attack_aes128(config_json: *const c_char) -> *mut c_char {
    catch_unwind(|| {
        let j = match parse_optional_json(config_json) {
            Ok(v) => v,
            Err(e) => return json_ok_err(false, &e),
        };
        let clean_hex = match j.get_str("cleanCtHex") {
            Some(s) => s,
            None => return json_ok_err(false, "missing cleanCtHex"),
        };
        let clean_vec = match hex_decode(clean_hex) {
            Ok(v) if v.len() == 16 => v,
            _ => return json_ok_err(false, "cleanCtHex must be 16 bytes (32 hex chars)"),
        };
        let clean_ct: [u8; 16] = clean_vec.try_into().unwrap();

        let mut faulted_cts = Vec::new();
        if let Some(arr) = j.get_arr("faultedCtsHex") {
            for item in arr {
                if let Some(s) = item.as_str() {
                    if let Ok(v) = hex_decode(s) {
                        if v.len() == 16 {
                            faulted_cts.push(v.try_into().unwrap());
                        }
                    }
                }
            }
        }
        let known_pt: Option<[u8; 16]> = j.get_str("knownPtHex").and_then(|s| {
            let v = hex_decode(s).ok()?;
            v.try_into().ok()
        });

        let res = solve_pq_aes128_dfa(&clean_ct, &faulted_cts, known_pt.as_ref());
        alloc_c_string(dfa_to_json(&res).to_json_string())
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_dfa_attack_aes128"))
}

#[no_mangle]
pub extern "C" fn dh_session_dfa_attack_aes128(
    handle: u64,
    config_json: *const c_char,
) -> *mut c_char {
    catch_unwind(|| {
        let j = match parse_optional_json(config_json) {
            Ok(v) => v,
            Err(e) => return json_ok_err(false, &e),
        };
        let entry = j.get_u64("entry").unwrap_or(0);
        let until = j.get_u64("until").unwrap_or(0);
        let max_insns = j.get_u64("maxInsns").unwrap_or(5_000_000);
        let ct_addr = match j.get_u64("ctAddr") {
            Some(a) => a,
            None => return json_ok_err(false, "missing ctAddr"),
        };
        let known_pt: Option<[u8; 16]> = j.get_str("knownPtHex").and_then(|s| {
            let v = hex_decode(s).ok()?;
            v.try_into().ok()
        });
        let cfg = LiveDfaConfig {
            ct_addr,
            known_pt,
            state_range_begin: j.get_u64("stateRangeBegin").unwrap_or(0),
            state_range_end: j.get_u64("stateRangeEnd").unwrap_or(0),
            target_pc: j.get_u64("targetPc").unwrap_or(0),
            max_trials: j.get_u64("maxTrials").unwrap_or(256) as usize,
        };

        let init = {
            let guard = reg().lock().unwrap();
            let Some(sess) = guard.sessions.get(&handle) else {
                return json_ok_err(false, "invalid session handle");
            };
            match capture_worker_init_state(sess, entry, until, max_insns) {
                Ok(s) => s,
                Err(e) => return json_ok_err(false, &e),
            }
        };

        match dfa_attack_aes128_live(&init, &cfg) {
            Ok(rep) => {
                let mut o = dfa_to_json(&rep.dfa);
                o.insert("cleanCtHex", hex_encode(&rep.clean_ct).into());
                o.insert("totalWritesProfiled", rep.total_writes_profiled.into());
                o.insert("trialsExecuted", rep.trials_executed.into());
                o.insert("validPqFaultsCollected", rep.valid_pq_faults_collected.into());
                alloc_c_string(o.to_json_string())
            }
            Err(e) => json_ok_err(false, &e.to_string()),
        }
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_session_dfa_attack_aes128"))
}

#[no_mangle]
pub extern "C" fn dh_dfa_attack_sm4(config_json: *const c_char) -> *mut c_char {
    catch_unwind(|| {
        let j = match parse_optional_json(config_json) {
            Ok(v) => v,
            Err(e) => return json_ok_err(false, &e),
        };
        let clean_hex = match j.get_str("cleanCtHex") {
            Some(s) => s,
            None => return json_ok_err(false, "missing cleanCtHex"),
        };
        let clean_vec = match hex_decode(clean_hex) {
            Ok(v) if v.len() == 16 => v,
            _ => return json_ok_err(false, "cleanCtHex must be 16 bytes (32 hex chars)"),
        };
        let clean_ct: [u8; 16] = clean_vec.try_into().unwrap();

        let mut faulted_cts = Vec::new();
        if let Some(arr) = j.get_arr("faultedCtsHex") {
            for item in arr {
                if let Some(s) = item.as_str() {
                    if let Ok(v) = hex_decode(s) {
                        if v.len() == 16 {
                            faulted_cts.push(v.try_into().unwrap());
                        }
                    }
                }
            }
        }
        let known_pt: Option<[u8; 16]> = j.get_str("knownPtHex").and_then(|s| {
            let v = hex_decode(s).ok()?;
            v.try_into().ok()
        });

        let res = solve_sm4_dfa(&clean_ct, &faulted_cts, known_pt.as_ref());
        alloc_c_string(sm4_dfa_to_json(&res).to_json_string())
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_dfa_attack_sm4"))
}

#[no_mangle]
pub extern "C" fn dh_session_dfa_attack_sm4(
    handle: u64,
    config_json: *const c_char,
) -> *mut c_char {
    catch_unwind(|| {
        let j = match parse_optional_json(config_json) {
            Ok(v) => v,
            Err(e) => return json_ok_err(false, &e),
        };
        let entry = j.get_u64("entry").unwrap_or(0);
        let until = j.get_u64("until").unwrap_or(0);
        let max_insns = j.get_u64("maxInsns").unwrap_or(5_000_000);
        let ct_addr = match j.get_u64("ctAddr") {
            Some(a) => a,
            None => return json_ok_err(false, "missing ctAddr"),
        };
        let known_pt: Option<[u8; 16]> = j.get_str("knownPtHex").and_then(|s| {
            let v = hex_decode(s).ok()?;
            v.try_into().ok()
        });
        let cfg = LiveDfaConfig {
            ct_addr,
            known_pt,
            state_range_begin: j.get_u64("stateRangeBegin").unwrap_or(0),
            state_range_end: j.get_u64("stateRangeEnd").unwrap_or(0),
            target_pc: j.get_u64("targetPc").unwrap_or(0),
            max_trials: j.get_u64("maxTrials").unwrap_or(256) as usize,
        };

        let init = {
            let guard = reg().lock().unwrap();
            let Some(sess) = guard.sessions.get(&handle) else {
                return json_ok_err(false, "invalid session handle");
            };
            match capture_worker_init_state(sess, entry, until, max_insns) {
                Ok(s) => s,
                Err(e) => return json_ok_err(false, &e),
            }
        };

        match dfa_attack_sm4_live(&init, &cfg) {
            Ok(rep) => {
                let mut o = sm4_dfa_to_json(&rep.dfa);
                o.insert("cleanCtHex", hex_encode(&rep.clean_ct).into());
                o.insert("totalWritesProfiled", rep.total_writes_profiled.into());
                o.insert("trialsExecuted", rep.trials_executed.into());
                o.insert("validFaultsCollected", rep.valid_faults_collected.into());
                alloc_c_string(o.to_json_string())
            }
            Err(e) => json_ok_err(false, &e.to_string()),
        }
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_session_dfa_attack_sm4"))
}

fn parse_decompile_config(j: &JsonValue, default_edges: Option<&HashMap<u64, Vec<u64>>>) -> DecompileConfig {
    let mut cfg = DecompileConfig {
        name: j.get_str("name").unwrap_or("decompiled_fn").to_string(),
        entry_pc: j.get_u64("entryPc").unwrap_or(0),
        base_va: j.get_u64("baseVa").unwrap_or(0),
        param_count: j.get_u64("paramCount").unwrap_or(4) as u16,
        concrete_init_regs: HashMap::new(),
        buffer_params: Vec::new(),
        known_symbols: HashMap::new(),
        trace_edges: default_edges.cloned().unwrap_or_default(),
        max_steps: j.get_u64("maxSteps").unwrap_or(250_000) as usize,
        max_nodes: j.get_u64("maxNodes").unwrap_or(500_000) as usize,
        widening_threshold: j.get_u64("wideningThreshold").unwrap_or(2) as usize,
        verify_vectors: j.get_u64("verifyVectors").unwrap_or(20) as usize,
    };
    if let Some(regs) = j.get("concreteInitRegs").and_then(|v| v.as_obj()) {
        for (k, v) in regs {
            let idx_str = k.trim_start_matches('x').trim_start_matches('X');
            if let (Ok(r), Some(val)) = (idx_str.parse::<u8>(), v.as_u64()) {
                cfg.concrete_init_regs.insert(r, val);
            }
        }
    }
    if let Some(bufs) = j.get_arr("bufferParams") {
        for (idx, b) in bufs.iter().enumerate() {
            if let Some(reg) = b.get_u64("reg") {
                let len = b.get_u64("len").unwrap_or(16).clamp(1, 4096) as usize;
                let base_va = b
                    .get_u64("baseVa")
                    .unwrap_or(0x6000_0000u64.wrapping_add((idx as u64) * 0x10000));
                let is_output = b.get_bool("isOutput").unwrap_or(false);
                let len_reg = b.get_u64("lenReg").map(|v| v as u8);
                let fixed_bytes = b.get_str("fixedHex").and_then(|s| hex_decode(s).ok());
                cfg.buffer_params.push(BufferParamSpec {
                    reg: reg as u8,
                    base_va,
                    len,
                    is_output,
                    len_reg,
                    fixed_bytes,
                });
            }
        }
    }
    if let Some(syms) = j.get("knownSymbols").and_then(|v| v.as_obj()) {
        for (k, v) in syms {
            let parsed_va = if let Some(h) = k.strip_prefix("0x").or_else(|| k.strip_prefix("0X")) {
                u64::from_str_radix(h, 16).ok()
            } else {
                k.parse::<u64>().ok()
            };
            if let (Some(va), Some(name)) = (parsed_va, v.as_str()) {
                cfg.known_symbols.insert(va, name.to_string());
            }
        }
    }
    if let Some(edges) = j.get_arr("traceEdges") {
        for e in edges {
            if let (Some(f), Some(t)) = (e.get_u64("fromPc"), e.get_u64("toPc")) {
                cfg.trace_edges.entry(f).or_default().push(t);
            }
        }
    }
    cfg
}

#[no_mangle]
pub extern "C" fn dh_decompile_trace(handle: u64, config_json: *const c_char) -> *mut c_char {
    catch_unwind(|| {
        let j = match parse_optional_json(config_json) {
            Ok(v) => v,
            Err(e) => return json_ok_err(false, &e),
        };
        let (img, cfg) = {
            let guard = reg().lock().unwrap();
            let Some(sess) = guard.sessions.get(&handle) else {
                return json_ok_err(false, "invalid session handle");
            };
            let cfg = parse_decompile_config(&j, Some(&sess.last_edges));
            (Arc::new(sess.memory.snapshot_live_image(&sess.backend)), cfg)
        };
        let rep = decompile_with_unicorn_verify(img, cfg);
        alloc_c_string(decompile_report_to_json(&rep).to_json_string())
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_decompile_trace"))
}

#[no_mangle]
pub extern "C" fn dh_decompile_live_function(
    handle: u64,
    config_json: *const c_char,
) -> *mut c_char {
    catch_unwind(|| {
        let j = match parse_optional_json(config_json) {
            Ok(v) => v,
            Err(e) => return json_ok_err(false, &e),
        };
        let mut sample_args: Vec<u64> = Vec::new();
        if let Some(arr) = j.get_arr("sampleArgs") {
            for v in arr {
                if let Some(u) = v.as_u64() {
                    sample_args.push(u);
                }
            }
        }
        let (img, cfg) = {
            let guard = reg().lock().unwrap();
            let Some(sess) = guard.sessions.get(&handle) else {
                return json_ok_err(false, "invalid session handle");
            };
            let cfg = parse_decompile_config(&j, Some(&sess.last_edges));
            (Arc::new(sess.memory.snapshot_live_image(&sess.backend)), cfg)
        };
        let rep = specialize_live_function(img, cfg, &sample_args);
        alloc_c_string(decompile_report_to_json(&rep).to_json_string())
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_decompile_live_function"))
}

#[no_mangle]
pub extern "C" fn dh_decompile_bytes(
    code: *const u8,
    code_len: usize,
    base_va: u64,
    config_json: *const c_char,
) -> *mut c_char {
    catch_unwind(|| {
        if code.is_null() || code_len == 0 {
            return json_ok_err(false, "empty code buffer");
        }
        let j = match parse_optional_json(config_json) {
            Ok(v) => v,
            Err(e) => return json_ok_err(false, &e),
        };
        let slice = unsafe { std::slice::from_raw_parts(code, code_len) };
        let cfg = parse_decompile_config(&j, None);
        let rep = decompile_bytes(slice, base_va, cfg);
        alloc_c_string(decompile_report_to_json(&rep).to_json_string())
    })
    .unwrap_or_else(|_| json_ok_err(false, "panic in dh_decompile_bytes"))
}
