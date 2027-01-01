//! Pluggable CPU Emulation Backend (`CpuBackend` trait + `Unicorn2Backend` + runtime-loadable `DynarmicBackend`).

use std::fmt;
use std::os::raw::{c_int, c_void};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use crate::unicorn_ffi::{
    self, dynload, UcCbHookCode, UcCbHookInsnInvalid, UcCbHookIntr, UcCbHookMemAccess,
    UcCbHookMemInvalid, UcContext, UcEngine, UcErr, UcHook, UcMemRegion, UnicornApi,
    ARM64_BATCH_GPRS_IDS, UC_ARCH_ARM64, UC_ARM64_REG_CPACR_EL1, UC_ARM64_REG_PC, UC_ARM64_REG_SP,
    UC_CPU_ARM64_MAX, UC_CTL_WRITE_CPU_MODEL, UC_CTL_WRITE_TB_FLUSH, UC_CTL_WRITE_TB_REMOVE_CACHE,
    UC_CTL_WRITE_TLB_FLUSH, UC_ERR_OK, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_INSN_INVALID,
    UC_HOOK_INTR, UC_HOOK_MEM_PROT, UC_HOOK_MEM_READ, UC_HOOK_MEM_UNMAPPED, UC_HOOK_MEM_WRITE,
    UC_MODE_ARM,
};

#[derive(Debug, Clone)]
pub enum BackendError {
    Unicorn { code: UcErr, message: String },
    Unsupported(String),
    InvalidArg(String),
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BackendError::Unicorn { code, message } => {
                write!(f, "Unicorn error {}: {}", code, message)
            }
            BackendError::Unsupported(s) => write!(f, "Unsupported backend op: {}", s),
            BackendError::InvalidArg(s) => write!(f, "Invalid argument: {}", s),
        }
    }
}

impl std::error::Error for BackendError {}

impl BackendError {
    pub fn uc_code(&self) -> Option<UcErr> {
        match self {
            BackendError::Unicorn { code, .. } => Some(*code),
            _ => None,
        }
    }
}

/// Complete ARM64 GPR + control register snapshot read/written in ONE `uc_reg_*_batch` call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Arm64Gprs {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub nzcv: u64,
    pub tpidr_el0: u64,
}

impl Arm64Gprs {
    pub fn from_batch(vals: &[u64; 35]) -> Self {
        let mut x = [0u64; 31];
        x.copy_from_slice(&vals[0..31]);
        Self {
            x,
            sp: vals[31],
            pc: vals[32],
            nzcv: vals[33],
            tpidr_el0: vals[34],
        }
    }

    pub fn to_batch(&self) -> [u64; 35] {
        let mut vals = [0u64; 35];
        vals[0..31].copy_from_slice(&self.x);
        vals[31] = self.sp;
        vals[32] = self.pc;
        vals[33] = self.nzcv;
        vals[34] = self.tpidr_el0;
        vals
    }
}

/// RAII wrapper around Unicorn's `uc_context`.
pub struct CpuContext {
    api: &'static UnicornApi,
    raw: UcContext,
}

unsafe impl Send for CpuContext {}

impl CpuContext {
    pub fn raw(&self) -> UcContext {
        self.raw
    }

    pub fn read_reg_u64(&self, reg_id: c_int) -> Result<u64, BackendError> {
        let mut val: u64 = 0;
        let err = unsafe {
            (self.api.uc_context_reg_read)(
                self.raw,
                reg_id,
                &mut val as *mut u64 as *mut c_void,
            )
        };
        if err != UC_ERR_OK {
            return Err(BackendError::Unicorn {
                code: err,
                message: self.api.strerror(err),
            });
        }
        Ok(val)
    }

    pub fn write_reg_u64(&mut self, reg_id: c_int, val: u64) -> Result<(), BackendError> {
        let err = unsafe {
            (self.api.uc_context_reg_write)(
                self.raw,
                reg_id,
                &val as *const u64 as *const c_void,
            )
        };
        if err != UC_ERR_OK {
            return Err(BackendError::Unicorn {
                code: err,
                message: self.api.strerror(err),
            });
        }
        Ok(())
    }
}

impl Drop for CpuContext {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                let _ = (self.api.uc_context_free)(self.raw);
            }
            self.raw = std::ptr::null_mut();
        }
    }
}

/// Pluggable ARM64 CPU emulation backend abstraction.
pub trait CpuBackend: Send {
    fn backend_name(&self) -> &'static str;

    fn reg_read_u64(&self, reg_id: c_int) -> Result<u64, BackendError>;
    fn reg_write_u64(&mut self, reg_id: c_int, val: u64) -> Result<(), BackendError>;
    fn reg_read_u128(&self, reg_id: c_int) -> Result<u128, BackendError>;
    fn reg_write_u128(&mut self, reg_id: c_int, val: u128) -> Result<(), BackendError>;

    fn read_gprs(&self) -> Result<Arm64Gprs, BackendError>;
    fn write_gprs(&mut self, gprs: &Arm64Gprs) -> Result<(), BackendError>;

    fn mem_map(&mut self, addr: u64, size: u64, perms: u32) -> Result<(), BackendError>;
    fn mem_unmap(&mut self, addr: u64, size: u64) -> Result<(), BackendError>;
    fn mem_protect(&mut self, addr: u64, size: u64, perms: u32) -> Result<(), BackendError>;
    fn mem_read(&self, addr: u64, out: &mut [u8]) -> Result<(), BackendError>;
    fn mem_write(&mut self, addr: u64, data: &[u8]) -> Result<(), BackendError>;
    fn mem_regions(&self) -> Result<Vec<UcMemRegion>, BackendError>;

    fn context_alloc(&self) -> Result<CpuContext, BackendError>;
    fn context_save(&self, ctx: &mut CpuContext) -> Result<(), BackendError>;
    fn context_restore(&mut self, ctx: &CpuContext) -> Result<(), BackendError>;

    fn flush_tb(&mut self) -> Result<(), BackendError>;
    fn remove_tb_cache(&mut self, begin: u64, end: u64) -> Result<(), BackendError>;

    fn hook_add_code(
        &mut self,
        cb: UcCbHookCode,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
    ) -> Result<UcHook, BackendError>;
    fn hook_add_block(
        &mut self,
        cb: UcCbHookCode,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
    ) -> Result<UcHook, BackendError>;
    fn hook_add_mem_read(
        &mut self,
        cb: UcCbHookMemAccess,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
    ) -> Result<UcHook, BackendError>;
    fn hook_add_mem_write(
        &mut self,
        cb: UcCbHookMemAccess,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
    ) -> Result<UcHook, BackendError>;
    fn hook_add_mem_unmapped(
        &mut self,
        cb: UcCbHookMemInvalid,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
    ) -> Result<UcHook, BackendError>;
    fn hook_add_mem_prot(
        &mut self,
        cb: UcCbHookMemInvalid,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
    ) -> Result<UcHook, BackendError>;
    fn hook_add_intr(
        &mut self,
        cb: UcCbHookIntr,
        user_data: *mut c_void,
    ) -> Result<UcHook, BackendError>;
    fn hook_add_insn_invalid(
        &mut self,
        cb: UcCbHookInsnInvalid,
        user_data: *mut c_void,
    ) -> Result<UcHook, BackendError>;
    fn hook_del(&mut self, hh: UcHook) -> Result<(), BackendError>;

    fn emu_start(
        &mut self,
        begin: u64,
        until: u64,
        timeout_us: u64,
        count: usize,
    ) -> Result<(), BackendError>;
    fn emu_stop(&self) -> Result<(), BackendError>;
}

/// Production ARM64 Unicorn 2.x backend bound dynamically at runtime.
pub struct Unicorn2Backend {
    api: &'static UnicornApi,
    uc: UcEngine,
}

unsafe impl Send for Unicorn2Backend {}

impl Unicorn2Backend {
    pub fn new_arm64(enable_max_cpu: bool) -> Result<Self, BackendError> {
        let api = unicorn_ffi::get_unicorn().map_err(BackendError::Unsupported)?;
        let mut uc: UcEngine = std::ptr::null_mut();
        let err = unsafe { (api.uc_open)(UC_ARCH_ARM64, UC_MODE_ARM, &mut uc) };
        if err != UC_ERR_OK || uc.is_null() {
            return Err(BackendError::Unicorn {
                code: err,
                message: api.strerror(err),
            });
        }
        let mut backend = Self { api, uc };
        if enable_max_cpu {
            // Enable ARMv8-A MAX CPU model (NEON, AES, SHA1/SHA256, PMULL, CRC32).
            let err_cpu =
                unsafe { (api.uc_ctl)(backend.uc, UC_CTL_WRITE_CPU_MODEL, UC_CPU_ARM64_MAX) };
            if err_cpu != UC_ERR_OK {
                // Non-fatal fallback on older builds; continue with default CPU model.
                let _ = err_cpu;
            }
        }
        // Enable FP/ASIMD in CPACR_EL1 (FPEN bits [21:20] = 0b11) so NEON/AES never traps.
        if let Ok(cpacr) = backend.reg_read_u64(UC_ARM64_REG_CPACR_EL1) {
            let _ = backend.reg_write_u64(UC_ARM64_REG_CPACR_EL1, cpacr | (3u64 << 20));
        }
        Ok(backend)
    }

    #[inline]
    pub fn api(&self) -> &'static UnicornApi {
        self.api
    }

    #[inline]
    pub fn raw_uc(&self) -> UcEngine {
        self.uc
    }

    #[inline]
    fn check(&self, err: UcErr) -> Result<(), BackendError> {
        if err == UC_ERR_OK {
            Ok(())
        } else {
            Err(BackendError::Unicorn {
                code: err,
                message: self.api.strerror(err),
            })
        }
    }

    /// Fast static helper callable directly inside `extern "C"` Unicorn hooks using raw `UcEngine`.
    #[inline]
    pub unsafe fn read_gprs_batch_raw(
        api: &'static UnicornApi,
        uc: UcEngine,
        vals: &mut [u64; 35],
    ) -> UcErr {
        let mut ptrs: [*mut c_void; 35] = [std::ptr::null_mut(); 35];
        for i in 0..35 {
            ptrs[i] = &mut vals[i] as *mut u64 as *mut c_void;
        }
        (api.uc_reg_read_batch)(uc, ARM64_BATCH_GPRS_IDS.as_ptr(), ptrs.as_ptr(), 35)
    }

    #[inline]
    pub unsafe fn read_gprs_raw(api: &'static UnicornApi, uc: UcEngine) -> Result<Arm64Gprs, UcErr> {
        let mut vals = [0u64; 35];
        let err = Self::read_gprs_batch_raw(api, uc, &mut vals);
        if err != UC_ERR_OK {
            return Err(err);
        }
        Ok(Arm64Gprs::from_batch(&vals))
    }

    /// Fast batch write of all 35 GPR/control regs (`x0..x30, sp, pc, nzcv, tpidr_el0`).
    #[inline]
    pub unsafe fn write_gprs_raw(
        api: &'static UnicornApi,
        uc: UcEngine,
        vals: &[u64; 35],
    ) -> UcErr {
        let mut ptrs: [*const c_void; 35] = [std::ptr::null(); 35];
        for i in 0..35 {
            ptrs[i] = &vals[i] as *const u64 as *const c_void;
        }
        (api.uc_reg_write_batch)(uc, ARM64_BATCH_GPRS_IDS.as_ptr(), ptrs.as_ptr(), 35)
    }

    /// Fast batch write of all GPR/control regs EXCEPT PC (34 regs) so a real `RET` instruction
    /// at a stub slot can immediately execute and jump to `X30` with zero `uc_emu_stop` overhead.
    #[inline]
    pub unsafe fn write_gprs_no_pc_raw(
        api: &'static UnicornApi,
        uc: UcEngine,
        vals: &[u64; 35],
    ) -> UcErr {
        let mut ids: [c_int; 34] = [0; 34];
        let mut ptrs: [*const c_void; 34] = [std::ptr::null(); 34];
        let mut dst = 0usize;
        for i in 0..35 {
            if i == 32 {
                continue; // skip PC
            }
            ids[dst] = ARM64_BATCH_GPRS_IDS[i];
            ptrs[dst] = &vals[i] as *const u64 as *const c_void;
            dst += 1;
        }
        (api.uc_reg_write_batch)(uc, ids.as_ptr(), ptrs.as_ptr(), 34)
    }

    #[inline]
    pub unsafe fn read_pc_raw(api: &'static UnicornApi, uc: UcEngine) -> u64 {
        let mut pc: u64 = 0;
        let _ = (api.uc_reg_read)(uc, UC_ARM64_REG_PC, &mut pc as *mut u64 as *mut c_void);
        pc
    }

    #[inline]
    pub unsafe fn read_sp_raw(api: &'static UnicornApi, uc: UcEngine) -> u64 {
        let mut sp: u64 = 0;
        let _ = (api.uc_reg_read)(uc, UC_ARM64_REG_SP, &mut sp as *mut u64 as *mut c_void);
        sp
    }

    pub fn flush_tlb(&mut self) -> Result<(), BackendError> {
        let err = unsafe { (self.api.uc_ctl)(self.uc, UC_CTL_WRITE_TLB_FLUSH) };
        self.check(err)
    }

    pub fn mem_read_vec(&self, addr: u64, len: usize) -> Result<Vec<u8>, BackendError> {
        let mut buf = vec![0u8; len];
        self.mem_read(addr, &mut buf)?;
        Ok(buf)
    }

    pub fn mem_read_u32(&self, addr: u64) -> Result<u32, BackendError> {
        let mut b = [0u8; 4];
        self.mem_read(addr, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    pub fn mem_read_u64(&self, addr: u64) -> Result<u64, BackendError> {
        let mut b = [0u8; 8];
        self.mem_read(addr, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    pub fn mem_write_u32(&mut self, addr: u64, v: u32) -> Result<(), BackendError> {
        self.mem_write(addr, &v.to_le_bytes())
    }

    pub fn mem_write_u64(&mut self, addr: u64, v: u64) -> Result<(), BackendError> {
        self.mem_write(addr, &v.to_le_bytes())
    }
}

impl Drop for Unicorn2Backend {
    fn drop(&mut self) {
        if !self.uc.is_null() {
            unsafe {
                let _ = (self.api.uc_close)(self.uc);
            }
            self.uc = std::ptr::null_mut();
        }
    }
}

impl CpuBackend for Unicorn2Backend {
    fn backend_name(&self) -> &'static str {
        "unicorn2-arm64"
    }

    fn reg_read_u64(&self, reg_id: c_int) -> Result<u64, BackendError> {
        let mut val: u64 = 0;
        let err = unsafe {
            (self.api.uc_reg_read)(self.uc, reg_id, &mut val as *mut u64 as *mut c_void)
        };
        self.check(err)?;
        Ok(val)
    }

    fn reg_write_u64(&mut self, reg_id: c_int, val: u64) -> Result<(), BackendError> {
        let err = unsafe {
            (self.api.uc_reg_write)(self.uc, reg_id, &val as *const u64 as *const c_void)
        };
        self.check(err)
    }

    fn reg_read_u128(&self, reg_id: c_int) -> Result<u128, BackendError> {
        let mut val: [u64; 2] = [0; 2];
        let err = unsafe {
            (self.api.uc_reg_read)(self.uc, reg_id, val.as_mut_ptr() as *mut c_void)
        };
        self.check(err)?;
        Ok((val[0] as u128) | ((val[1] as u128) << 64))
    }

    fn reg_write_u128(&mut self, reg_id: c_int, val: u128) -> Result<(), BackendError> {
        let raw: [u64; 2] = [val as u64, (val >> 64) as u64];
        let err = unsafe {
            (self.api.uc_reg_write)(self.uc, reg_id, raw.as_ptr() as *const c_void)
        };
        self.check(err)
    }

    fn read_gprs(&self) -> Result<Arm64Gprs, BackendError> {
        unsafe { Unicorn2Backend::read_gprs_raw(self.api, self.uc) }.map_err(|code| {
            BackendError::Unicorn {
                code,
                message: self.api.strerror(code),
            }
        })
    }

    fn write_gprs(&mut self, gprs: &Arm64Gprs) -> Result<(), BackendError> {
        let vals = gprs.to_batch();
        let mut ptrs: [*const c_void; 35] = [std::ptr::null(); 35];
        for i in 0..35 {
            ptrs[i] = &vals[i] as *const u64 as *const c_void;
        }
        let err = unsafe {
            (self.api.uc_reg_write_batch)(
                self.uc,
                ARM64_BATCH_GPRS_IDS.as_ptr(),
                ptrs.as_ptr(),
                35,
            )
        };
        self.check(err)
    }

    fn mem_map(&mut self, addr: u64, size: u64, perms: u32) -> Result<(), BackendError> {
        let err = unsafe { (self.api.uc_mem_map)(self.uc, addr, size, perms) };
        self.check(err)
    }

    fn mem_unmap(&mut self, addr: u64, size: u64) -> Result<(), BackendError> {
        let err = unsafe { (self.api.uc_mem_unmap)(self.uc, addr, size) };
        self.check(err)
    }

    fn mem_protect(&mut self, addr: u64, size: u64, perms: u32) -> Result<(), BackendError> {
        let err = unsafe { (self.api.uc_mem_protect)(self.uc, addr, size, perms) };
        self.check(err)
    }

    fn mem_read(&self, addr: u64, out: &mut [u8]) -> Result<(), BackendError> {
        if out.is_empty() {
            return Ok(());
        }
        let err = unsafe {
            (self.api.uc_mem_read)(self.uc, addr, out.as_mut_ptr(), out.len() as u64)
        };
        self.check(err)
    }

    fn mem_write(&mut self, addr: u64, data: &[u8]) -> Result<(), BackendError> {
        if data.is_empty() {
            return Ok(());
        }
        let err = unsafe {
            (self.api.uc_mem_write)(self.uc, addr, data.as_ptr(), data.len() as u64)
        };
        self.check(err)
    }

    fn mem_regions(&self) -> Result<Vec<UcMemRegion>, BackendError> {
        let mut ptr: *mut UcMemRegion = std::ptr::null_mut();
        let mut count: u32 = 0;
        let err = unsafe { (self.api.uc_mem_regions)(self.uc, &mut ptr, &mut count) };
        self.check(err)?;
        let out = if ptr.is_null() || count == 0 {
            Vec::new()
        } else {
            let slice = unsafe { std::slice::from_raw_parts(ptr, count as usize) };
            let v = slice.to_vec();
            unsafe {
                let _ = (self.api.uc_free)(ptr as *mut c_void);
            }
            v
        };
        Ok(out)
    }

    fn context_alloc(&self) -> Result<CpuContext, BackendError> {
        let mut raw: UcContext = std::ptr::null_mut();
        let err = unsafe { (self.api.uc_context_alloc)(self.uc, &mut raw) };
        self.check(err)?;
        Ok(CpuContext { api: self.api, raw })
    }

    fn context_save(&self, ctx: &mut CpuContext) -> Result<(), BackendError> {
        let err = unsafe { (self.api.uc_context_save)(self.uc, ctx.raw) };
        self.check(err)
    }

    fn context_restore(&mut self, ctx: &CpuContext) -> Result<(), BackendError> {
        let err = unsafe { (self.api.uc_context_restore)(self.uc, ctx.raw) };
        self.check(err)
    }

    fn flush_tb(&mut self) -> Result<(), BackendError> {
        let err = unsafe { (self.api.uc_ctl)(self.uc, UC_CTL_WRITE_TB_FLUSH) };
        self.check(err)
    }

    fn remove_tb_cache(&mut self, begin: u64, end: u64) -> Result<(), BackendError> {
        let err = unsafe { (self.api.uc_ctl)(self.uc, UC_CTL_WRITE_TB_REMOVE_CACHE, begin, end) };
        self.check(err)
    }

    fn hook_add_code(
        &mut self,
        cb: UcCbHookCode,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
    ) -> Result<UcHook, BackendError> {
        let mut hh: UcHook = 0;
        let err = unsafe {
            (self.api.uc_hook_add)(
                self.uc,
                &mut hh,
                UC_HOOK_CODE,
                cb as *const c_void,
                user_data,
                begin,
                end,
            )
        };
        self.check(err)?;
        Ok(hh)
    }

    fn hook_add_block(
        &mut self,
        cb: UcCbHookCode,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
    ) -> Result<UcHook, BackendError> {
        let mut hh: UcHook = 0;
        let err = unsafe {
            (self.api.uc_hook_add)(
                self.uc,
                &mut hh,
                UC_HOOK_BLOCK,
                cb as *const c_void,
                user_data,
                begin,
                end,
            )
        };
        self.check(err)?;
        Ok(hh)
    }

    fn hook_add_mem_read(
        &mut self,
        cb: UcCbHookMemAccess,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
    ) -> Result<UcHook, BackendError> {
        let mut hh: UcHook = 0;
        let err = unsafe {
            (self.api.uc_hook_add)(
                self.uc,
                &mut hh,
                UC_HOOK_MEM_READ,
                cb as *const c_void,
                user_data,
                begin,
                end,
            )
        };
        self.check(err)?;
        Ok(hh)
    }

    fn hook_add_mem_write(
        &mut self,
        cb: UcCbHookMemAccess,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
    ) -> Result<UcHook, BackendError> {
        let mut hh: UcHook = 0;
        let err = unsafe {
            (self.api.uc_hook_add)(
                self.uc,
                &mut hh,
                UC_HOOK_MEM_WRITE,
                cb as *const c_void,
                user_data,
                begin,
                end,
            )
        };
        self.check(err)?;
        Ok(hh)
    }

    fn hook_add_mem_unmapped(
        &mut self,
        cb: UcCbHookMemInvalid,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
    ) -> Result<UcHook, BackendError> {
        let mut hh: UcHook = 0;
        let err = unsafe {
            (self.api.uc_hook_add)(
                self.uc,
                &mut hh,
                UC_HOOK_MEM_UNMAPPED,
                cb as *const c_void,
                user_data,
                begin,
                end,
            )
        };
        self.check(err)?;
        Ok(hh)
    }

    fn hook_add_mem_prot(
        &mut self,
        cb: UcCbHookMemInvalid,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
    ) -> Result<UcHook, BackendError> {
        let mut hh: UcHook = 0;
        let err = unsafe {
            (self.api.uc_hook_add)(
                self.uc,
                &mut hh,
                UC_HOOK_MEM_PROT,
                cb as *const c_void,
                user_data,
                begin,
                end,
            )
        };
        self.check(err)?;
        Ok(hh)
    }

    fn hook_add_intr(
        &mut self,
        cb: UcCbHookIntr,
        user_data: *mut c_void,
    ) -> Result<UcHook, BackendError> {
        let mut hh: UcHook = 0;
        let err = unsafe {
            (self.api.uc_hook_add)(
                self.uc,
                &mut hh,
                UC_HOOK_INTR,
                cb as *const c_void,
                user_data,
                1,
                0,
            )
        };
        self.check(err)?;
        Ok(hh)
    }

    fn hook_add_insn_invalid(
        &mut self,
        cb: UcCbHookInsnInvalid,
        user_data: *mut c_void,
    ) -> Result<UcHook, BackendError> {
        let mut hh: UcHook = 0;
        let err = unsafe {
            (self.api.uc_hook_add)(
                self.uc,
                &mut hh,
                UC_HOOK_INSN_INVALID,
                cb as *const c_void,
                user_data,
                1,
                0,
            )
        };
        self.check(err)?;
        Ok(hh)
    }

    fn hook_del(&mut self, hh: UcHook) -> Result<(), BackendError> {
        let err = unsafe { (self.api.uc_hook_del)(self.uc, hh) };
        self.check(err)
    }

    fn emu_start(
        &mut self,
        begin: u64,
        until: u64,
        timeout_us: u64,
        count: usize,
    ) -> Result<(), BackendError> {
        let err = unsafe { (self.api.uc_emu_start)(self.uc, begin, until, timeout_us, count) };
        self.check(err)
    }

    fn emu_stop(&self) -> Result<(), BackendError> {
        let err = unsafe { (self.api.uc_emu_stop)(self.uc) };
        self.check(err)
    }
}

// ============================================================================
// Runtime-Loadable Optional Dynarmic ARM64 JIT Backend (16-Function C-ABI)
// ============================================================================

pub const DH_DYNARMIC_ABI_VERSION: u32 = 1;

pub type DynEngine = *mut c_void;

/// Optional SVC callback invoked by `dh_dynarmic` when guest executes `SVC #imm`.
/// Return `0` to continue execution or non-zero to halt.
pub type DynSvcCb = unsafe extern "C" fn(user_data: *mut c_void, swi: u32) -> c_int;

/// Optional unmapped memory callback invoked by `dh_dynarmic` on fault.
/// Return `1` if page was mapped and access should retry, or `0` to fault.
pub type DynUnmappedCb = unsafe extern "C" fn(
    user_data: *mut c_void,
    is_write: c_int,
    addr: u64,
    size: u32,
) -> c_int;

/// Dynamically loaded C-ABI function table for `dh_dynarmic` (`.dll` / `.so` / `.dylib`).
///
/// Matches `native/dynarmic_bridge/include/dh_dynarmic.h` 1-to-1 with zero build-time C++ deps.
pub struct DynarmicApi {
    pub lib_path: String,
    pub abi_version: u32,
    _handle: usize,
    pub dh_dyn_version: unsafe extern "C" fn() -> u32,
    pub dh_dyn_open: unsafe extern "C" fn(flags: u32) -> DynEngine,
    pub dh_dyn_close: unsafe extern "C" fn(eng: DynEngine),
    pub dh_dyn_map: unsafe extern "C" fn(eng: DynEngine, base: u64, size: u64, perms: u32) -> c_int,
    pub dh_dyn_unmap: unsafe extern "C" fn(eng: DynEngine, base: u64, size: u64) -> c_int,
    pub dh_dyn_protect:
        unsafe extern "C" fn(eng: DynEngine, base: u64, size: u64, perms: u32) -> c_int,
    pub dh_dyn_mem_read:
        unsafe extern "C" fn(eng: DynEngine, addr: u64, out: *mut u8, len: usize) -> c_int,
    pub dh_dyn_mem_write:
        unsafe extern "C" fn(eng: DynEngine, addr: u64, data: *const u8, len: usize) -> c_int,
    pub dh_dyn_reg_read:
        unsafe extern "C" fn(eng: DynEngine, reg_id: c_int, out_val: *mut u64) -> c_int,
    pub dh_dyn_reg_write: unsafe extern "C" fn(eng: DynEngine, reg_id: c_int, val: u64) -> c_int,
    pub dh_dyn_read_gprs: unsafe extern "C" fn(eng: DynEngine, out_35: *mut u64) -> c_int,
    pub dh_dyn_write_gprs: unsafe extern "C" fn(eng: DynEngine, in_35: *const u64) -> c_int,
    pub dh_dyn_run: unsafe extern "C" fn(
        eng: DynEngine,
        begin: u64,
        until: u64,
        max_insns: u64,
        out_executed: *mut u64,
    ) -> c_int,
    pub dh_dyn_stop: unsafe extern "C" fn(eng: DynEngine) -> c_int,
    pub dh_dyn_clear_cache: unsafe extern "C" fn(eng: DynEngine, begin: u64, end: u64) -> c_int,
    pub dh_dyn_set_callbacks: unsafe extern "C" fn(
        eng: DynEngine,
        svc_cb: Option<DynSvcCb>,
        unmapped_cb: Option<DynUnmappedCb>,
        user_data: *mut c_void,
    ) -> c_int,
}

unsafe impl Send for DynarmicApi {}
unsafe impl Sync for DynarmicApi {}

static DYNARMIC_API: OnceLock<Mutex<Option<Arc<DynarmicApi>>>> = OnceLock::new();

fn dynarmic_slot() -> &'static Mutex<Option<Arc<DynarmicApi>>> {
    DYNARMIC_API.get_or_init(|| Mutex::new(None))
}

macro_rules! load_dyn_sym {
    ($handle:expr, $name:expr, $ty:ty) => {{
        let raw = dynload::get_symbol($handle, $name)
            .map_err(|_| format!("missing Dynarmic C-ABI symbol '{}'", $name))?;
        unsafe { std::mem::transmute::<*const c_void, $ty>(raw) }
    }};
}

fn dynarmic_lib_filename() -> &'static str {
    #[cfg(windows)]
    {
        "dh_dynarmic.dll"
    }
    #[cfg(target_os = "macos")]
    {
        "libdh_dynarmic.dylib"
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        "libdh_dynarmic.so"
    }
}

pub fn default_dynarmic_candidates() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(env_p) = std::env::var("DH_DYNARMIC_LIB") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    let fname = dynarmic_lib_filename();
    let home = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME"));
    if let Ok(h) = home {
        let cand = Path::new(&h).join(".decrypthub").join("native").join(fname);
        if cand.exists() {
            out.push(cand.to_string_lossy().into_owned());
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let cand = dir.join(fname);
            if cand.exists() {
                out.push(cand.to_string_lossy().into_owned());
            }
        }
    }
    out
}

impl DynarmicApi {
    pub fn load_from_path(path: &str) -> Result<Self, String> {
        let handle = dynload::load_library(path)?;
        let dh_dyn_version: unsafe extern "C" fn() -> u32 =
            load_dyn_sym!(handle, "dh_dyn_version", _);
        let ver = unsafe { dh_dyn_version() };
        if ver != DH_DYNARMIC_ABI_VERSION {
            return Err(format!(
                "Incompatible dh_dynarmic ABI version {} at '{}' (expected {})",
                ver, path, DH_DYNARMIC_ABI_VERSION
            ));
        }
        Ok(Self {
            lib_path: path.to_string(),
            abi_version: ver,
            _handle: handle,
            dh_dyn_version,
            dh_dyn_open: load_dyn_sym!(handle, "dh_dyn_open", _),
            dh_dyn_close: load_dyn_sym!(handle, "dh_dyn_close", _),
            dh_dyn_map: load_dyn_sym!(handle, "dh_dyn_map", _),
            dh_dyn_unmap: load_dyn_sym!(handle, "dh_dyn_unmap", _),
            dh_dyn_protect: load_dyn_sym!(handle, "dh_dyn_protect", _),
            dh_dyn_mem_read: load_dyn_sym!(handle, "dh_dyn_mem_read", _),
            dh_dyn_mem_write: load_dyn_sym!(handle, "dh_dyn_mem_write", _),
            dh_dyn_reg_read: load_dyn_sym!(handle, "dh_dyn_reg_read", _),
            dh_dyn_reg_write: load_dyn_sym!(handle, "dh_dyn_reg_write", _),
            dh_dyn_read_gprs: load_dyn_sym!(handle, "dh_dyn_read_gprs", _),
            dh_dyn_write_gprs: load_dyn_sym!(handle, "dh_dyn_write_gprs", _),
            dh_dyn_run: load_dyn_sym!(handle, "dh_dyn_run", _),
            dh_dyn_stop: load_dyn_sym!(handle, "dh_dyn_stop", _),
            dh_dyn_clear_cache: load_dyn_sym!(handle, "dh_dyn_clear_cache", _),
            dh_dyn_set_callbacks: load_dyn_sym!(handle, "dh_dyn_set_callbacks", _),
        })
    }
}

/// Explicitly initialize (or probe) the optional `dh_dynarmic` C-ABI JIT library.
pub fn init_dynarmic(explicit_path: Option<&str>) -> Result<Arc<DynarmicApi>, String> {
    if let Some(p) = explicit_path {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            let api = Arc::new(DynarmicApi::load_from_path(trimmed)?);
            if let Ok(mut guard) = dynarmic_slot().lock() {
                *guard = Some(Arc::clone(&api));
            }
            return Ok(api);
        }
    }
    if let Ok(guard) = dynarmic_slot().lock() {
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
    }
    let candidates = default_dynarmic_candidates();
    if candidates.is_empty() {
        return Err(format!(
            "Optional Dynarmic JIT library ({}) not found. Install via `dh-vmp install-dynarmic` or set DH_DYNARMIC_LIB.",
            dynarmic_lib_filename()
        ));
    }
    let mut errors = Vec::new();
    for cand in candidates {
        match DynarmicApi::load_from_path(&cand) {
            Ok(api) => {
                let arc = Arc::new(api);
                if let Ok(mut guard) = dynarmic_slot().lock() {
                    *guard = Some(Arc::clone(&arc));
                }
                return Ok(arc);
            }
            Err(e) => errors.push(format!("{}: {}", cand, e)),
        }
    }
    Err(format!(
        "Failed to dynamically load Dynarmic JIT library. Tried: {}",
        errors.join(" | ")
    ))
}

/// Non-throwing probe for the optional Dynarmic JIT library.
pub fn try_get_dynarmic() -> Option<Arc<DynarmicApi>> {
    init_dynarmic(None).ok()
}

/// Returns `(available, loaded_path, abi_version)` for runtime diagnostics.
pub fn dynarmic_status() -> (bool, Option<String>, u32) {
    if let Some(api) = try_get_dynarmic() {
        (true, Some(api.lib_path.clone()), api.abi_version)
    } else {
        (false, None, 0)
    }
}

/// Clear the cached Dynarmic API handle (forces subsequent `auto` sessions back to Unicorn2 unless re-initialized).
pub fn clear_dynarmic_cache() {
    if let Ok(mut guard) = dynarmic_slot().lock() {
        *guard = None;
    }
}

/// Runtime-loadable ARM64 Dynarmic JIT backend bridged through the 16-function C-ABI.
pub struct DynarmicBackend {
    api: Arc<DynarmicApi>,
    eng: DynEngine,
    regions: Vec<UcMemRegion>,
}

unsafe impl Send for DynarmicBackend {}

impl DynarmicBackend {
    pub fn new(explicit_path: Option<&str>) -> Result<Self, BackendError> {
        let api = init_dynarmic(explicit_path).map_err(BackendError::Unsupported)?;
        Self::from_api(api)
    }

    pub fn from_api(api: Arc<DynarmicApi>) -> Result<Self, BackendError> {
        let eng = unsafe { (api.dh_dyn_open)(0) };
        if eng.is_null() {
            return Err(BackendError::Unsupported(
                "dh_dyn_open returned NULL".to_string(),
            ));
        }
        Ok(Self {
            api,
            eng,
            regions: Vec::new(),
        })
    }

    pub fn api(&self) -> &DynarmicApi {
        &self.api
    }

    pub fn run_with_count(
        &mut self,
        begin: u64,
        until: u64,
        max_insns: u64,
    ) -> Result<u64, BackendError> {
        let mut executed: u64 = 0;
        let rc = unsafe {
            (self.api.dh_dyn_run)(self.eng, begin, until, max_insns, &mut executed as *mut u64)
        };
        if rc != 0 {
            return Err(BackendError::Unsupported(format!(
                "dh_dyn_run returned error code {} (executed={})",
                rc, executed
            )));
        }
        Ok(executed)
    }

    pub fn set_callbacks(
        &mut self,
        svc_cb: Option<DynSvcCb>,
        unmapped_cb: Option<DynUnmappedCb>,
        user_data: *mut c_void,
    ) -> Result<(), BackendError> {
        let rc = unsafe { (self.api.dh_dyn_set_callbacks)(self.eng, svc_cb, unmapped_cb, user_data) };
        if rc != 0 {
            return Err(BackendError::Unsupported(format!(
                "dh_dyn_set_callbacks failed with code {}",
                rc
            )));
        }
        Ok(())
    }

    fn check_rc(&self, op: &str, rc: c_int) -> Result<(), BackendError> {
        if rc == 0 {
            Ok(())
        } else {
            Err(BackendError::Unsupported(format!(
                "Dynarmic `{}` failed with code {}",
                op, rc
            )))
        }
    }
}

impl Drop for DynarmicBackend {
    fn drop(&mut self) {
        if !self.eng.is_null() {
            unsafe { (self.api.dh_dyn_close)(self.eng) };
            self.eng = std::ptr::null_mut();
        }
    }
}

impl CpuBackend for DynarmicBackend {
    fn backend_name(&self) -> &'static str {
        "dynarmic-arm64"
    }

    fn reg_read_u64(&self, reg_id: c_int) -> Result<u64, BackendError> {
        let mut val: u64 = 0;
        let rc = unsafe { (self.api.dh_dyn_reg_read)(self.eng, reg_id, &mut val as *mut u64) };
        self.check_rc("dh_dyn_reg_read", rc)?;
        Ok(val)
    }

    fn reg_write_u64(&mut self, reg_id: c_int, val: u64) -> Result<(), BackendError> {
        let rc = unsafe { (self.api.dh_dyn_reg_write)(self.eng, reg_id, val) };
        self.check_rc("dh_dyn_reg_write", rc)
    }

    fn reg_read_u128(&self, _reg_id: c_int) -> Result<u128, BackendError> {
        Err(BackendError::Unsupported(
            "128-bit SIMD register read not yet exposed in dh_dynarmic ABI v1".to_string(),
        ))
    }

    fn reg_write_u128(&mut self, _reg_id: c_int, _val: u128) -> Result<(), BackendError> {
        Err(BackendError::Unsupported(
            "128-bit SIMD register write not yet exposed in dh_dynarmic ABI v1".to_string(),
        ))
    }

    fn read_gprs(&self) -> Result<Arm64Gprs, BackendError> {
        let mut vals = [0u64; 35];
        let rc = unsafe { (self.api.dh_dyn_read_gprs)(self.eng, vals.as_mut_ptr()) };
        self.check_rc("dh_dyn_read_gprs", rc)?;
        Ok(Arm64Gprs::from_batch(&vals))
    }

    fn write_gprs(&mut self, gprs: &Arm64Gprs) -> Result<(), BackendError> {
        let vals = gprs.to_batch();
        let rc = unsafe { (self.api.dh_dyn_write_gprs)(self.eng, vals.as_ptr()) };
        self.check_rc("dh_dyn_write_gprs", rc)
    }

    fn mem_map(&mut self, addr: u64, size: u64, perms: u32) -> Result<(), BackendError> {
        let rc = unsafe { (self.api.dh_dyn_map)(self.eng, addr, size, perms) };
        self.check_rc("dh_dyn_map", rc)?;
        if size > 0 {
            let end = addr.saturating_add(size).saturating_sub(1);
            if !self
                .regions
                .iter()
                .any(|r| r.begin == addr && r.end == end)
            {
                self.regions.push(UcMemRegion {
                    begin: addr,
                    end,
                    perms,
                });
            }
        }
        Ok(())
    }

    fn mem_unmap(&mut self, addr: u64, size: u64) -> Result<(), BackendError> {
        let rc = unsafe { (self.api.dh_dyn_unmap)(self.eng, addr, size) };
        self.check_rc("dh_dyn_unmap", rc)?;
        let end = addr.saturating_add(size).saturating_sub(1);
        self.regions.retain(|r| r.end < addr || r.begin > end);
        Ok(())
    }

    fn mem_protect(&mut self, addr: u64, size: u64, perms: u32) -> Result<(), BackendError> {
        let rc = unsafe { (self.api.dh_dyn_protect)(self.eng, addr, size, perms) };
        self.check_rc("dh_dyn_protect", rc)?;
        let end = addr.saturating_add(size).saturating_sub(1);
        for r in &mut self.regions {
            if r.begin >= addr && r.end <= end {
                r.perms = perms;
            }
        }
        Ok(())
    }

    fn mem_read(&self, addr: u64, out: &mut [u8]) -> Result<(), BackendError> {
        if out.is_empty() {
            return Ok(());
        }
        let rc = unsafe { (self.api.dh_dyn_mem_read)(self.eng, addr, out.as_mut_ptr(), out.len()) };
        self.check_rc("dh_dyn_mem_read", rc)
    }

    fn mem_write(&mut self, addr: u64, data: &[u8]) -> Result<(), BackendError> {
        if data.is_empty() {
            return Ok(());
        }
        let rc =
            unsafe { (self.api.dh_dyn_mem_write)(self.eng, addr, data.as_ptr(), data.len()) };
        self.check_rc("dh_dyn_mem_write", rc)
    }

    fn mem_regions(&self) -> Result<Vec<UcMemRegion>, BackendError> {
        Ok(self.regions.clone())
    }

    fn context_alloc(&self) -> Result<CpuContext, BackendError> {
        Err(BackendError::Unsupported(
            "Unicorn uc_context is not used by DynarmicBackend (use read_gprs/write_gprs)".to_string(),
        ))
    }

    fn context_save(&self, _ctx: &mut CpuContext) -> Result<(), BackendError> {
        Err(BackendError::Unsupported(
            "Unicorn uc_context is not used by DynarmicBackend".to_string(),
        ))
    }

    fn context_restore(&mut self, _ctx: &CpuContext) -> Result<(), BackendError> {
        Err(BackendError::Unsupported(
            "Unicorn uc_context is not used by DynarmicBackend".to_string(),
        ))
    }

    fn flush_tb(&mut self) -> Result<(), BackendError> {
        let rc = unsafe { (self.api.dh_dyn_clear_cache)(self.eng, 0, u64::MAX) };
        self.check_rc("dh_dyn_clear_cache", rc)
    }

    fn remove_tb_cache(&mut self, begin: u64, end: u64) -> Result<(), BackendError> {
        let rc = unsafe { (self.api.dh_dyn_clear_cache)(self.eng, begin, end) };
        self.check_rc("dh_dyn_clear_cache", rc)
    }

    fn hook_add_code(
        &mut self,
        _: UcCbHookCode,
        _: *mut c_void,
        _: u64,
        _: u64,
    ) -> Result<UcHook, BackendError> {
        Err(BackendError::Unsupported(
            "Unicorn code hook unsupported on DynarmicBackend (automatically uses Unicorn2 for L1/L2)"
                .to_string(),
        ))
    }

    fn hook_add_block(
        &mut self,
        _: UcCbHookCode,
        _: *mut c_void,
        _: u64,
        _: u64,
    ) -> Result<UcHook, BackendError> {
        Err(BackendError::Unsupported(
            "Unicorn block hook unsupported on DynarmicBackend".to_string(),
        ))
    }

    fn hook_add_mem_read(
        &mut self,
        _: UcCbHookMemAccess,
        _: *mut c_void,
        _: u64,
        _: u64,
    ) -> Result<UcHook, BackendError> {
        Err(BackendError::Unsupported(
            "Unicorn mem_read hook unsupported on DynarmicBackend".to_string(),
        ))
    }

    fn hook_add_mem_write(
        &mut self,
        _: UcCbHookMemAccess,
        _: *mut c_void,
        _: u64,
        _: u64,
    ) -> Result<UcHook, BackendError> {
        Err(BackendError::Unsupported(
            "Unicorn mem_write hook unsupported on DynarmicBackend".to_string(),
        ))
    }

    fn hook_add_mem_unmapped(
        &mut self,
        _: UcCbHookMemInvalid,
        _: *mut c_void,
        _: u64,
        _: u64,
    ) -> Result<UcHook, BackendError> {
        Err(BackendError::Unsupported(
            "Use DynarmicBackend::set_callbacks for unmapped memory faults".to_string(),
        ))
    }

    fn hook_add_mem_prot(
        &mut self,
        _: UcCbHookMemInvalid,
        _: *mut c_void,
        _: u64,
        _: u64,
    ) -> Result<UcHook, BackendError> {
        Err(BackendError::Unsupported(
            "Unicorn mem_prot hook unsupported on DynarmicBackend".to_string(),
        ))
    }

    fn hook_add_intr(
        &mut self,
        _: UcCbHookIntr,
        _: *mut c_void,
    ) -> Result<UcHook, BackendError> {
        Err(BackendError::Unsupported(
            "Use DynarmicBackend::set_callbacks for SVC handling".to_string(),
        ))
    }

    fn hook_add_insn_invalid(
        &mut self,
        _: UcCbHookInsnInvalid,
        _: *mut c_void,
    ) -> Result<UcHook, BackendError> {
        Err(BackendError::Unsupported(
            "Unicorn insn_invalid hook unsupported on DynarmicBackend".to_string(),
        ))
    }

    fn hook_del(&mut self, _: UcHook) -> Result<(), BackendError> {
        Err(BackendError::Unsupported(
            "Unicorn hook_del unsupported on DynarmicBackend".to_string(),
        ))
    }

    fn emu_start(
        &mut self,
        begin: u64,
        until: u64,
        _timeout_us: u64,
        count: usize,
    ) -> Result<(), BackendError> {
        let _ = self.run_with_count(begin, until, count as u64)?;
        Ok(())
    }

    fn emu_stop(&self) -> Result<(), BackendError> {
        let rc = unsafe { (self.api.dh_dyn_stop)(self.eng) };
        self.check_rc("dh_dyn_stop", rc)
    }
}
