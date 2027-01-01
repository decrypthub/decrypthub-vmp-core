//! Dynamic Unicorn 2 C-API loader (Windows LoadLibraryExW + Unix dlopen).
//!
//! All constants verified directly against Unicorn 2.1.4 (`unicorn_const.py` / `arm64_const.py`).

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_uint, c_void};
use std::path::Path;
use std::sync::OnceLock;

pub type UcEngine = *mut c_void;
pub type UcContext = *mut c_void;
pub type UcHook = usize;
pub type UcErr = c_int;

// ---- Architecture & Mode ----
pub const UC_ARCH_ARM64: c_uint = 2;
pub const UC_MODE_ARM: c_uint = 0;

// ---- ARM64 CPU Models ----
pub const UC_CPU_ARM64_A57: c_int = 0;
pub const UC_CPU_ARM64_A53: c_int = 1;
pub const UC_CPU_ARM64_A72: c_int = 2;
pub const UC_CPU_ARM64_MAX: c_int = 3;

// ---- Memory Protection ----
pub const UC_PROT_NONE: u32 = 0;
pub const UC_PROT_READ: u32 = 1;
pub const UC_PROT_WRITE: u32 = 2;
pub const UC_PROT_EXEC: u32 = 4;
pub const UC_PROT_ALL: u32 = 7;

// ---- Error Codes ----
pub const UC_ERR_OK: UcErr = 0;
pub const UC_ERR_NOMEM: UcErr = 1;
pub const UC_ERR_ARCH: UcErr = 2;
pub const UC_ERR_HANDLE: UcErr = 3;
pub const UC_ERR_MODE: UcErr = 4;
pub const UC_ERR_VERSION: UcErr = 5;
pub const UC_ERR_READ_UNMAPPED: UcErr = 6;
pub const UC_ERR_WRITE_UNMAPPED: UcErr = 7;
pub const UC_ERR_FETCH_UNMAPPED: UcErr = 8;
pub const UC_ERR_HOOK: UcErr = 9;
pub const UC_ERR_INSN_INVALID: UcErr = 10;
pub const UC_ERR_MAP: UcErr = 11;
pub const UC_ERR_WRITE_PROT: UcErr = 12;
pub const UC_ERR_READ_PROT: UcErr = 13;
pub const UC_ERR_FETCH_PROT: UcErr = 14;
pub const UC_ERR_ARG: UcErr = 15;
pub const UC_ERR_READ_UNALIGNED: UcErr = 16;
pub const UC_ERR_WRITE_UNALIGNED: UcErr = 17;
pub const UC_ERR_FETCH_UNALIGNED: UcErr = 18;
pub const UC_ERR_HOOK_EXIST: UcErr = 19;
pub const UC_ERR_RESOURCE: UcErr = 20;
pub const UC_ERR_EXCEPTION: UcErr = 21;
pub const UC_ERR_OVERFLOW: UcErr = 22;

// ---- Hook Types ----
pub const UC_HOOK_INTR: c_int = 1;
pub const UC_HOOK_INSN: c_int = 2;
pub const UC_HOOK_CODE: c_int = 4;
pub const UC_HOOK_BLOCK: c_int = 8;
pub const UC_HOOK_MEM_READ_UNMAPPED: c_int = 16;
pub const UC_HOOK_MEM_WRITE_UNMAPPED: c_int = 32;
pub const UC_HOOK_MEM_FETCH_UNMAPPED: c_int = 64;
pub const UC_HOOK_MEM_UNMAPPED: c_int = 112;
pub const UC_HOOK_MEM_READ_PROT: c_int = 128;
pub const UC_HOOK_MEM_WRITE_PROT: c_int = 256;
pub const UC_HOOK_MEM_FETCH_PROT: c_int = 512;
pub const UC_HOOK_MEM_PROT: c_int = 896;
pub const UC_HOOK_MEM_INVALID: c_int = 1008;
pub const UC_HOOK_MEM_READ: c_int = 1024;
pub const UC_HOOK_MEM_WRITE: c_int = 2048;
pub const UC_HOOK_MEM_FETCH: c_int = 4096;
pub const UC_HOOK_MEM_VALID: c_int = 7168;
pub const UC_HOOK_MEM_READ_AFTER: c_int = 8192;
pub const UC_HOOK_INSN_INVALID: c_int = 16384;
pub const UC_HOOK_EDGE_GENERATED: c_int = 32768;

// ---- Memory Access Event Types ----
pub const UC_MEM_READ: c_int = 16;
pub const UC_MEM_WRITE: c_int = 17;
pub const UC_MEM_FETCH: c_int = 18;
pub const UC_MEM_READ_UNMAPPED: c_int = 19;
pub const UC_MEM_WRITE_UNMAPPED: c_int = 20;
pub const UC_MEM_FETCH_UNMAPPED: c_int = 21;
pub const UC_MEM_WRITE_PROT: c_int = 22;
pub const UC_MEM_READ_PROT: c_int = 23;
pub const UC_MEM_FETCH_PROT: c_int = 24;
pub const UC_MEM_READ_AFTER: c_int = 25;

// ---- Control Ops (Unicorn 2.x) ----
pub const UC_CTL_IO_NONE: u32 = 0;
pub const UC_CTL_IO_WRITE: u32 = 1;
pub const UC_CTL_IO_READ: u32 = 2;
pub const UC_CTL_IO_READ_WRITE: u32 = 3;

pub const UC_CTL_UC_MODE: u32 = 0;
pub const UC_CTL_UC_PAGE_SIZE: u32 = 1;
pub const UC_CTL_UC_ARCH: u32 = 2;
pub const UC_CTL_UC_TIMEOUT: u32 = 3;
pub const UC_CTL_UC_USE_EXITS: u32 = 4;
pub const UC_CTL_UC_EXITS_CNT: u32 = 5;
pub const UC_CTL_UC_EXITS: u32 = 6;
pub const UC_CTL_CPU_MODEL: u32 = 7;
pub const UC_CTL_TB_REQUEST_CACHE: u32 = 8;
pub const UC_CTL_TB_REMOVE_CACHE: u32 = 9;
pub const UC_CTL_TB_FLUSH: u32 = 10;
pub const UC_CTL_TLB_FLUSH: u32 = 11;
pub const UC_CTL_TLB_TYPE: u32 = 12;

#[inline]
pub const fn uc_ctl_encode(ctl: u32, op: u32, nargs: u32) -> c_int {
    ((op << 30) | (nargs << 26) | ctl) as c_int
}

pub const UC_CTL_WRITE_CPU_MODEL: c_int = uc_ctl_encode(UC_CTL_CPU_MODEL, UC_CTL_IO_WRITE, 1);
pub const UC_CTL_WRITE_TB_FLUSH: c_int = uc_ctl_encode(UC_CTL_TB_FLUSH, UC_CTL_IO_WRITE, 0);
pub const UC_CTL_WRITE_TLB_FLUSH: c_int = uc_ctl_encode(UC_CTL_TLB_FLUSH, UC_CTL_IO_WRITE, 0);
pub const UC_CTL_WRITE_TB_REMOVE_CACHE: c_int =
    uc_ctl_encode(UC_CTL_TB_REMOVE_CACHE, UC_CTL_IO_WRITE, 2);
pub const UC_CTL_WRITE_USE_EXITS: c_int = uc_ctl_encode(UC_CTL_UC_USE_EXITS, UC_CTL_IO_WRITE, 1);
pub const UC_CTL_WRITE_EXITS: c_int = uc_ctl_encode(UC_CTL_UC_EXITS, UC_CTL_IO_WRITE, 2);

// ---- ARM64 Register IDs (verified Unicorn 2.1.4) ----
pub const UC_ARM64_REG_X29: c_int = 1;
pub const UC_ARM64_REG_X30: c_int = 2;
pub const UC_ARM64_REG_NZCV: c_int = 3;
pub const UC_ARM64_REG_SP: c_int = 4;
pub const UC_ARM64_REG_WZR: c_int = 6;
pub const UC_ARM64_REG_XZR: c_int = 7;

pub const UC_ARM64_REG_D0: c_int = 40;
pub const UC_ARM64_REG_Q0: c_int = 104;
pub const UC_ARM64_REG_S0: c_int = 136;
pub const UC_ARM64_REG_W0: c_int = 168;
pub const UC_ARM64_REG_X0: c_int = 199;
pub const UC_ARM64_REG_V0: c_int = 228;
pub const UC_ARM64_REG_PC: c_int = 260;
pub const UC_ARM64_REG_CPACR_EL1: c_int = 261;
pub const UC_ARM64_REG_TPIDR_EL0: c_int = 262;
pub const UC_ARM64_REG_TPIDRRO_EL0: c_int = 263;
pub const UC_ARM64_REG_FPCR: c_int = 291;
pub const UC_ARM64_REG_FPSR: c_int = 292;

/// Exact mapping from ARM64 architectural register index 0..=30 -> Unicorn register ID.
pub const ARM64_X_REG_IDS: [c_int; 31] = [
    199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217,
    218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 1, 2,
];

/// Batch array of 35 registers: X0..X30, SP, PC, NZCV, TPIDR_EL0.
pub const ARM64_BATCH_GPRS_IDS: [c_int; 35] = [
    199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 216, 217,
    218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 1, 2, UC_ARM64_REG_SP, UC_ARM64_REG_PC,
    UC_ARM64_REG_NZCV, UC_ARM64_REG_TPIDR_EL0,
];

#[inline]
pub const fn arm64_x_reg(idx: usize) -> c_int {
    if idx < 31 {
        ARM64_X_REG_IDS[idx]
    } else {
        UC_ARM64_REG_SP
    }
}

#[inline]
pub const fn arm64_q_reg(idx: usize) -> c_int {
    UC_ARM64_REG_Q0 + (idx as c_int)
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UcMemRegion {
    pub begin: u64,
    pub end: u64,
    pub perms: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UcTb {
    pub pc: u64,
    pub icount: u16,
    pub size: u16,
}

// ---- Callback Signatures ----
pub type UcCbHookCode =
    extern "C" fn(uc: UcEngine, address: u64, size: u32, user_data: *mut c_void);
pub type UcCbHookIntr = extern "C" fn(uc: UcEngine, intno: u32, user_data: *mut c_void);
pub type UcCbHookMemInvalid = extern "C" fn(
    uc: UcEngine,
    access: c_int,
    address: u64,
    size: c_int,
    value: i64,
    user_data: *mut c_void,
) -> bool;
pub type UcCbHookMemAccess = extern "C" fn(
    uc: UcEngine,
    access: c_int,
    address: u64,
    size: c_int,
    value: i64,
    user_data: *mut c_void,
);
pub type UcCbHookInsnInvalid = extern "C" fn(uc: UcEngine, user_data: *mut c_void) -> bool;

// ---- Unicorn C API Table ----
pub struct UnicornApi {
    pub lib_path: String,
    _handle: usize,
    pub uc_version: unsafe extern "C" fn(major: *mut c_uint, minor: *mut c_uint) -> c_uint,
    pub uc_open: unsafe extern "C" fn(arch: c_uint, mode: c_uint, uc: *mut UcEngine) -> UcErr,
    pub uc_close: unsafe extern "C" fn(uc: UcEngine) -> UcErr,
    pub uc_errno: unsafe extern "C" fn(uc: UcEngine) -> UcErr,
    pub uc_strerror: unsafe extern "C" fn(code: UcErr) -> *const c_char,
    pub uc_ctl: unsafe extern "C" fn(uc: UcEngine, control: c_int, ...) -> UcErr,
    pub uc_mem_map:
        unsafe extern "C" fn(uc: UcEngine, address: u64, size: u64, perms: u32) -> UcErr,
    pub uc_mem_map_ptr: unsafe extern "C" fn(
        uc: UcEngine,
        address: u64,
        size: u64,
        perms: u32,
        ptr: *mut c_void,
    ) -> UcErr,
    pub uc_mem_unmap: unsafe extern "C" fn(uc: UcEngine, address: u64, size: u64) -> UcErr,
    pub uc_mem_protect:
        unsafe extern "C" fn(uc: UcEngine, address: u64, size: u64, perms: u32) -> UcErr,
    pub uc_mem_read:
        unsafe extern "C" fn(uc: UcEngine, address: u64, bytes: *mut u8, size: u64) -> UcErr,
    pub uc_mem_write:
        unsafe extern "C" fn(uc: UcEngine, address: u64, bytes: *const u8, size: u64) -> UcErr,
    pub uc_mem_regions: unsafe extern "C" fn(
        uc: UcEngine,
        regions: *mut *mut UcMemRegion,
        count: *mut u32,
    ) -> UcErr,
    pub uc_free: unsafe extern "C" fn(mem: *mut c_void) -> UcErr,
    pub uc_reg_read:
        unsafe extern "C" fn(uc: UcEngine, regid: c_int, value: *mut c_void) -> UcErr,
    pub uc_reg_write:
        unsafe extern "C" fn(uc: UcEngine, regid: c_int, value: *const c_void) -> UcErr,
    pub uc_reg_read_batch: unsafe extern "C" fn(
        uc: UcEngine,
        regs: *const c_int,
        vals: *const *mut c_void,
        count: c_int,
    ) -> UcErr,
    pub uc_reg_write_batch: unsafe extern "C" fn(
        uc: UcEngine,
        regs: *const c_int,
        vals: *const *const c_void,
        count: c_int,
    ) -> UcErr,
    pub uc_emu_start: unsafe extern "C" fn(
        uc: UcEngine,
        begin: u64,
        until: u64,
        timeout: u64,
        count: usize,
    ) -> UcErr,
    pub uc_emu_stop: unsafe extern "C" fn(uc: UcEngine) -> UcErr,
    pub uc_hook_add: unsafe extern "C" fn(
        uc: UcEngine,
        hh: *mut UcHook,
        hook_type: c_int,
        callback: *const c_void,
        user_data: *mut c_void,
        begin: u64,
        end: u64,
        ...
    ) -> UcErr,
    pub uc_hook_del: unsafe extern "C" fn(uc: UcEngine, hh: UcHook) -> UcErr,
    pub uc_context_alloc: unsafe extern "C" fn(uc: UcEngine, context: *mut UcContext) -> UcErr,
    pub uc_context_save: unsafe extern "C" fn(uc: UcEngine, context: UcContext) -> UcErr,
    pub uc_context_restore: unsafe extern "C" fn(uc: UcEngine, context: UcContext) -> UcErr,
    pub uc_context_free: unsafe extern "C" fn(context: UcContext) -> UcErr,
    pub uc_context_reg_read:
        unsafe extern "C" fn(context: UcContext, regid: c_int, value: *mut c_void) -> UcErr,
    pub uc_context_reg_write:
        unsafe extern "C" fn(context: UcContext, regid: c_int, value: *const c_void) -> UcErr,
}

unsafe impl Send for UnicornApi {}
unsafe impl Sync for UnicornApi {}

static UNICORN_API: OnceLock<UnicornApi> = OnceLock::new();

#[cfg(windows)]
pub(crate) mod dynload {
    use std::ffi::{c_void, CString};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(lpLibFileName: *const u16, hFile: *mut c_void, dwFlags: u32) -> usize;
        fn LoadLibraryW(lpLibFileName: *const u16) -> usize;
        fn GetProcAddress(hModule: usize, lpProcName: *const i8) -> *const c_void;
        fn GetLastError() -> u32;
    }

    fn to_wide(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn load_library(path: &str) -> Result<usize, String> {
        let p = Path::new(path);
        // Best-effort preload MinGW support DLLs from unicorn's directory (matching unicorn.py).
        if let Some(dir) = p.parent() {
            for dep in [
                "libwinpthread-1.dll",
                "libgcc_s_seh-1.dll",
                "libgcc_s_dw2-1.dll",
            ] {
                let dep_path = dir.join(dep);
                if dep_path.exists() {
                    let w = to_wide(&dep_path);
                    unsafe {
                        let _ = LoadLibraryW(w.as_ptr());
                    }
                }
            }
        }
        let wide = to_wide(p);
        let h = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH) };
        if h != 0 {
            return Ok(h);
        }
        let h2 = unsafe { LoadLibraryW(wide.as_ptr()) };
        if h2 != 0 {
            return Ok(h2);
        }
        let err = unsafe { GetLastError() };
        Err(format!("LoadLibrary failed for '{}' (Win32 error {})", path, err))
    }

    pub fn get_symbol(handle: usize, name: &str) -> Result<*const c_void, String> {
        let cname = CString::new(name).map_err(|e| e.to_string())?;
        let ptr = unsafe { GetProcAddress(handle, cname.as_ptr()) };
        if ptr.is_null() {
            Err(format!("missing Unicorn symbol '{}'", name))
        } else {
            Ok(ptr)
        }
    }
}

#[cfg(unix)]
pub(crate) mod dynload {
    use std::ffi::{c_char, c_int, c_void, CStr, CString};

    const RTLD_NOW: c_int = 2;
    const RTLD_LOCAL: c_int = 0;

    extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
    }

    pub fn load_library(path: &str) -> Result<usize, String> {
        let cpath = CString::new(path).map_err(|e| e.to_string())?;
        let h = unsafe { dlopen(cpath.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
        if h.is_null() {
            let msg = unsafe {
                let e = dlerror();
                if e.is_null() {
                    "unknown dlopen error".to_string()
                } else {
                    CStr::from_ptr(e).to_string_lossy().into_owned()
                }
            };
            Err(format!("dlopen failed for '{}': {}", path, msg))
        } else {
            Ok(h as usize)
        }
    }

    pub fn get_symbol(handle: usize, name: &str) -> Result<*const c_void, String> {
        let cname = CString::new(name).map_err(|e| e.to_string())?;
        let ptr = unsafe { dlsym(handle as *mut c_void, cname.as_ptr()) };
        if ptr.is_null() {
            Err(format!("missing Unicorn symbol '{}'", name))
        } else {
            Ok(ptr as *const c_void)
        }
    }
}

macro_rules! load_sym {
    ($handle:expr, $name:expr, $ty:ty) => {{
        let raw = dynload::get_symbol($handle, $name)?;
        unsafe { std::mem::transmute::<*const c_void, $ty>(raw) }
    }};
}

fn default_unicorn_candidates() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(env_p) = std::env::var("DH_UNICORN_LIB").or_else(|_| std::env::var("LIBUNICORN_PATH"))
    {
        if !env_p.trim().is_empty() {
            out.push(env_p);
        }
    }
    #[cfg(windows)]
    {
        // Common local Python site-packages locations on Windows
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            for py in ["Python314", "Python313", "Python312", "Python311", "Python310"] {
                let cand = Path::new(&local_app)
                    .join("Programs")
                    .join("Python")
                    .join(py)
                    .join("Lib")
                    .join("site-packages")
                    .join("unicorn")
                    .join("lib")
                    .join("unicorn.dll");
                if cand.exists() {
                    out.push(cand.to_string_lossy().into_owned());
                }
            }
        }
        out.push("unicorn.dll".to_string());
    }
    #[cfg(target_os = "macos")]
    {
        out.push("libunicorn.2.dylib".to_string());
        out.push("/opt/homebrew/lib/libunicorn.2.dylib".to_string());
        out.push("/usr/local/lib/libunicorn.2.dylib".to_string());
        out.push("libunicorn.dylib".to_string());
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        out.push("libunicorn.so.2".to_string());
        out.push("libunicorn.so".to_string());
        out.push("/usr/lib/libunicorn.so.2".to_string());
        out.push("/usr/local/lib/libunicorn.so.2".to_string());
    }
    out
}

impl UnicornApi {
    fn load_from_path(path: &str) -> Result<Self, String> {
        let handle = dynload::load_library(path)?;
        Ok(Self {
            lib_path: path.to_string(),
            _handle: handle,
            uc_version: load_sym!(handle, "uc_version", _),
            uc_open: load_sym!(handle, "uc_open", _),
            uc_close: load_sym!(handle, "uc_close", _),
            uc_errno: load_sym!(handle, "uc_errno", _),
            uc_strerror: load_sym!(handle, "uc_strerror", _),
            uc_ctl: load_sym!(handle, "uc_ctl", _),
            uc_mem_map: load_sym!(handle, "uc_mem_map", _),
            uc_mem_map_ptr: load_sym!(handle, "uc_mem_map_ptr", _),
            uc_mem_unmap: load_sym!(handle, "uc_mem_unmap", _),
            uc_mem_protect: load_sym!(handle, "uc_mem_protect", _),
            uc_mem_read: load_sym!(handle, "uc_mem_read", _),
            uc_mem_write: load_sym!(handle, "uc_mem_write", _),
            uc_mem_regions: load_sym!(handle, "uc_mem_regions", _),
            uc_free: load_sym!(handle, "uc_free", _),
            uc_reg_read: load_sym!(handle, "uc_reg_read", _),
            uc_reg_write: load_sym!(handle, "uc_reg_write", _),
            uc_reg_read_batch: load_sym!(handle, "uc_reg_read_batch", _),
            uc_reg_write_batch: load_sym!(handle, "uc_reg_write_batch", _),
            uc_emu_start: load_sym!(handle, "uc_emu_start", _),
            uc_emu_stop: load_sym!(handle, "uc_emu_stop", _),
            uc_hook_add: load_sym!(handle, "uc_hook_add", _),
            uc_hook_del: load_sym!(handle, "uc_hook_del", _),
            uc_context_alloc: load_sym!(handle, "uc_context_alloc", _),
            uc_context_save: load_sym!(handle, "uc_context_save", _),
            uc_context_restore: load_sym!(handle, "uc_context_restore", _),
            uc_context_free: load_sym!(handle, "uc_context_free", _),
            uc_context_reg_read: load_sym!(handle, "uc_context_reg_read", _),
            uc_context_reg_write: load_sym!(handle, "uc_context_reg_write", _),
        })
    }

    pub fn version(&self) -> (u32, u32, u32) {
        let mut major: c_uint = 0;
        let mut minor: c_uint = 0;
        let combined = unsafe { (self.uc_version)(&mut major, &mut minor) };
        (major, minor, combined)
    }

    pub fn strerror(&self, err: UcErr) -> String {
        unsafe {
            let p = (self.uc_strerror)(err);
            if p.is_null() {
                format!("UC_ERR({})", err)
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        }
    }
}

/// Initialize (or return already-initialized) global Unicorn C-API handle.
pub fn init_unicorn(explicit_path: Option<&str>) -> Result<&'static UnicornApi, String> {
    if let Some(api) = UNICORN_API.get() {
        return Ok(api);
    }
    let mut errors = Vec::new();
    let mut candidates = Vec::new();
    if let Some(p) = explicit_path {
        if !p.trim().is_empty() {
            candidates.push(p.to_string());
        }
    }
    candidates.extend(default_unicorn_candidates());
    for cand in candidates {
        match UnicornApi::load_from_path(&cand) {
            Ok(api) => {
                let _ = UNICORN_API.set(api);
                return Ok(UNICORN_API.get().unwrap());
            }
            Err(e) => errors.push(format!("{}: {}", cand, e)),
        }
    }
    Err(format!(
        "Failed to dynamically load Unicorn 2 library. Tried: {}",
        errors.join(" | ")
    ))
}

pub fn get_unicorn() -> Result<&'static UnicornApi, String> {
    if let Some(api) = UNICORN_API.get() {
        Ok(api)
    } else {
        init_unicorn(None)
    }
}

/// Helper to make a CString safely without embedded NUL panics.
pub fn to_cstring_lossy(s: &str) -> CString {
    CString::new(s.replace('\0', " ")).unwrap()
}
