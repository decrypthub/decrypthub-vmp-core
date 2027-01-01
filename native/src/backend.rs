//! Pluggable CPU Emulation Backend (`CpuBackend` trait + `Unicorn2Backend` + `DynarmicBackendStub`).

use std::fmt;
use std::os::raw::{c_int, c_void};

use crate::unicorn_ffi::{
    self, UcCbHookCode, UcCbHookInsnInvalid, UcCbHookIntr, UcCbHookMemAccess, UcCbHookMemInvalid,
    UcContext, UcEngine, UcErr, UcHook, UcMemRegion, UnicornApi, ARM64_BATCH_GPRS_IDS,
    UC_ARCH_ARM64, UC_ARM64_REG_CPACR_EL1, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_CPU_ARM64_MAX,
    UC_CTL_WRITE_CPU_MODEL, UC_CTL_WRITE_TB_FLUSH, UC_CTL_WRITE_TB_REMOVE_CACHE,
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

/// Documented swap-in slot for a future Dynarmic ARM64 JIT backend (e.g. via `dynarmic_c` FFI).
///
/// Integration notes for future Dynarmic backend:
/// - Implement `Dynarmic::A64::UserCallbacks` bridging `MemoryRead*`/`MemoryWrite*` directly
///   to `LayeredMemory` (Layer 0 static `Arc<[u8]>` + Layer 1 demand page store + Layer 2 COW map).
/// - Map `CallSVC` to `CooperativeScheduler` / `SignalDispatcher`.
/// - Map `flush_tb` / `remove_tb_cache` to `Jit::ClearCache()` / `InvalidateCacheRange(vaddr, len)`.
/// - Keep `Unicorn2Backend` as the default universal runtime backend with zero build-time C++ deps.
pub struct DynarmicBackendStub {
    _private: (),
}

impl DynarmicBackendStub {
    pub fn new() -> Result<Self, BackendError> {
        Err(BackendError::Unsupported(
            "Dynarmic backend stub: compile with future `dynarmic` FFI integration to activate"
                .to_string(),
        ))
    }
}

macro_rules! dynarmic_stub_err {
    () => {
        Err(BackendError::Unsupported(
            "Dynarmic backend not compiled in; swap-in slot reserved".to_string(),
        ))
    };
}

impl CpuBackend for DynarmicBackendStub {
    fn backend_name(&self) -> &'static str {
        "dynarmic-arm64-stub"
    }
    fn reg_read_u64(&self, _: c_int) -> Result<u64, BackendError> { dynarmic_stub_err!() }
    fn reg_write_u64(&mut self, _: c_int, _: u64) -> Result<(), BackendError> { dynarmic_stub_err!() }
    fn reg_read_u128(&self, _: c_int) -> Result<u128, BackendError> { dynarmic_stub_err!() }
    fn reg_write_u128(&mut self, _: c_int, _: u128) -> Result<(), BackendError> { dynarmic_stub_err!() }
    fn read_gprs(&self) -> Result<Arm64Gprs, BackendError> { dynarmic_stub_err!() }
    fn write_gprs(&mut self, _: &Arm64Gprs) -> Result<(), BackendError> { dynarmic_stub_err!() }
    fn mem_map(&mut self, _: u64, _: u64, _: u32) -> Result<(), BackendError> { dynarmic_stub_err!() }
    fn mem_unmap(&mut self, _: u64, _: u64) -> Result<(), BackendError> { dynarmic_stub_err!() }
    fn mem_protect(&mut self, _: u64, _: u64, _: u32) -> Result<(), BackendError> { dynarmic_stub_err!() }
    fn mem_read(&self, _: u64, _: &mut [u8]) -> Result<(), BackendError> { dynarmic_stub_err!() }
    fn mem_write(&mut self, _: u64, _: &[u8]) -> Result<(), BackendError> { dynarmic_stub_err!() }
    fn mem_regions(&self) -> Result<Vec<UcMemRegion>, BackendError> { dynarmic_stub_err!() }
    fn context_alloc(&self) -> Result<CpuContext, BackendError> { dynarmic_stub_err!() }
    fn context_save(&self, _: &mut CpuContext) -> Result<(), BackendError> { dynarmic_stub_err!() }
    fn context_restore(&mut self, _: &CpuContext) -> Result<(), BackendError> { dynarmic_stub_err!() }
    fn flush_tb(&mut self) -> Result<(), BackendError> { dynarmic_stub_err!() }
    fn remove_tb_cache(&mut self, _: u64, _: u64) -> Result<(), BackendError> { dynarmic_stub_err!() }
    fn hook_add_code(&mut self, _: UcCbHookCode, _: *mut c_void, _: u64, _: u64) -> Result<UcHook, BackendError> { dynarmic_stub_err!() }
    fn hook_add_block(&mut self, _: UcCbHookCode, _: *mut c_void, _: u64, _: u64) -> Result<UcHook, BackendError> { dynarmic_stub_err!() }
    fn hook_add_mem_read(&mut self, _: UcCbHookMemAccess, _: *mut c_void, _: u64, _: u64) -> Result<UcHook, BackendError> { dynarmic_stub_err!() }
    fn hook_add_mem_write(&mut self, _: UcCbHookMemAccess, _: *mut c_void, _: u64, _: u64) -> Result<UcHook, BackendError> { dynarmic_stub_err!() }
    fn hook_add_mem_unmapped(&mut self, _: UcCbHookMemInvalid, _: *mut c_void, _: u64, _: u64) -> Result<UcHook, BackendError> { dynarmic_stub_err!() }
    fn hook_add_mem_prot(&mut self, _: UcCbHookMemInvalid, _: *mut c_void, _: u64, _: u64) -> Result<UcHook, BackendError> { dynarmic_stub_err!() }
    fn hook_add_intr(&mut self, _: UcCbHookIntr, _: *mut c_void) -> Result<UcHook, BackendError> { dynarmic_stub_err!() }
    fn hook_add_insn_invalid(&mut self, _: UcCbHookInsnInvalid, _: *mut c_void) -> Result<UcHook, BackendError> { dynarmic_stub_err!() }
    fn hook_del(&mut self, _: UcHook) -> Result<(), BackendError> { dynarmic_stub_err!() }
    fn emu_start(&mut self, _: u64, _: u64, _: u64, _: usize) -> Result<(), BackendError> { dynarmic_stub_err!() }
    fn emu_stop(&self) -> Result<(), BackendError> { dynarmic_stub_err!() }
}
