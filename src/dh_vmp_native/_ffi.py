"""Universal Python 3.10-3.14 ctypes bridge for `dh_vmp_native` (.dll / .so / .dylib)."""
from __future__ import annotations

import ctypes
import json
import os
import sys
from pathlib import Path
from typing import Any

# C callback type for Layer 1 demand page fetcher:
# int page_fetcher(uint64_t va, size_t len, uint8_t *out_buf, void *user_data)
PAGE_FETCHER_CFUNC = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_uint64,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_void_p,
)

# C callback type for runtime low-frequency syscall boundary interception:
# int syscall_cb(void *user_data, uint64_t session_id, uint32_t intno, uint32_t svc_imm, uint64_t *regs_in_out)
SYSCALL_CALLBACK_CFUNC = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.c_uint64,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_uint64),
)

# C callback type for runtime address-range stub interception:
# int stub_cb(void *user_data, uint64_t session_id, uint64_t pc, uint64_t *regs_in_out)
STUB_CALLBACK_CFUNC = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.c_uint64,
    ctypes.c_uint64,
    ctypes.POINTER(ctypes.c_uint64),
)

CALLBACK_CONTINUE = 0
CALLBACK_STOP_OK = 1
CALLBACK_UNHANDLED = 2

# Verified Unicorn 2.1.4 ARM64 register IDs (matching src/unicorn_ffi.rs)
ARM64_REGS: dict[str, int] = {
    **{f"X{i}": 199 + i for i in range(29)},
    "X29": 1,
    "FP": 1,
    "X30": 2,
    "LR": 2,
    "NZCV": 3,
    "SP": 4,
    "PC": 260,
    "CPACR_EL1": 261,
    "TPIDR_EL0": 262,
    "TPIDRRO_EL0": 263,
    **{f"W{i}": 168 + i for i in range(31)},
    **{f"D{i}": 40 + i for i in range(32)},
    **{f"S{i}": 136 + i for i in range(32)},
    **{f"Q{i}": 104 + i for i in range(32)},
    **{f"V{i}": 228 + i for i in range(32)},
}

UC_PROT_NONE = 0
UC_PROT_READ = 1
UC_PROT_WRITE = 2
UC_PROT_EXEC = 4
UC_PROT_ALL = 7

SIGILL = 4
SIGTRAP = 5
SIGSEGV = 11

_LIB_CACHE: ctypes.CDLL | None = None
_INIT_INFO: dict[str, Any] | None = None


def _native_lib_filename() -> str:
    if sys.platform == "win32":
        return "dh_vmp_native.dll"
    if sys.platform == "darwin":
        return "libdh_vmp_native.dylib"
    return "libdh_vmp_native.so"


def find_native_library() -> Path:
    env_path = os.environ.get("DH_VMP_NATIVE_LIB")
    if env_path and Path(env_path).is_file():
        return Path(env_path)
    fname = _native_lib_filename()
    pkg_dir = Path(__file__).resolve().parent
    repo_root = pkg_dir.parent.parent
    candidates = [
        pkg_dir / fname,
        repo_root / "native" / "target" / "release" / fname,
        repo_root / "native" / "target" / "debug" / fname,
        repo_root / "target" / "release" / fname,
        repo_root / "target" / "debug" / fname,
    ]
    for c in candidates:
        if c.is_file():
            return c
    raise FileNotFoundError(
        f"Could not locate {fname}. Checked: {[str(c) for c in candidates]}. "
        "Build with `cargo build --release --manifest-path native/Cargo.toml`."
    )


def find_unicorn_library() -> str | None:
    env_p = os.environ.get("DH_UNICORN_LIB") or os.environ.get("LIBUNICORN_PATH")
    if env_p and Path(env_p).is_file():
        return env_p
    try:
        import unicorn  # type: ignore

        uc_dir = Path(unicorn.__file__).resolve().parent / "lib"
        names = (
            ["unicorn.dll"]
            if sys.platform == "win32"
            else (
                ["libunicorn.2.dylib", "libunicorn.dylib"]
                if sys.platform == "darwin"
                else ["libunicorn.so.2", "libunicorn.so"]
            )
        )
        for n in names:
            p = uc_dir / n
            if p.is_file():
                return str(p)
    except Exception:
        pass
    return None


def _bind_prototypes(lib: ctypes.CDLL) -> None:
    u64 = ctypes.c_uint64
    u32 = ctypes.c_uint32
    i32 = ctypes.c_int
    sz = ctypes.c_size_t
    vp = ctypes.c_void_p
    cp = ctypes.c_char_p

    lib.dh_free_string.argtypes = [vp]
    lib.dh_free_string.restype = None

    lib.dh_last_error.argtypes = []
    lib.dh_last_error.restype = vp

    lib.dh_native_version.argtypes = []
    lib.dh_native_version.restype = vp

    lib.dh_native_init.argtypes = [cp]
    lib.dh_native_init.restype = vp

    if hasattr(lib, "dh_native_init_dynarmic"):
        lib.dh_native_init_dynarmic.argtypes = [cp]
        lib.dh_native_init_dynarmic.restype = vp
    if hasattr(lib, "dh_native_unload_dynarmic"):
        lib.dh_native_unload_dynarmic.argtypes = []
        lib.dh_native_unload_dynarmic.restype = None
    if hasattr(lib, "dh_native_backend_info"):
        lib.dh_native_backend_info.argtypes = []
        lib.dh_native_backend_info.restype = vp
    if hasattr(lib, "dh_session_backend_name"):
        lib.dh_session_backend_name.argtypes = [u64]
        lib.dh_session_backend_name.restype = vp

    lib.dh_session_create.argtypes = [cp]
    lib.dh_session_create.restype = u64

    lib.dh_session_destroy.argtypes = [u64]
    lib.dh_session_destroy.restype = None

    lib.dh_session_map_segment.argtypes = [u64, u64, u64, u32, vp, sz]
    lib.dh_session_map_segment.restype = i32

    lib.dh_session_mem_read.argtypes = [u64, u64, vp, sz]
    lib.dh_session_mem_read.restype = i32

    lib.dh_session_mem_write.argtypes = [u64, u64, vp, sz]
    lib.dh_session_mem_write.restype = i32

    lib.dh_session_mmap.argtypes = [u64, u64, u64, u32, i32]
    lib.dh_session_mmap.restype = u64

    lib.dh_session_munmap.argtypes = [u64, u64, u64]
    lib.dh_session_munmap.restype = i32

    lib.dh_session_mprotect.argtypes = [u64, u64, u64, u32]
    lib.dh_session_mprotect.restype = i32

    lib.dh_session_set_page_fetcher.argtypes = [u64, vp, vp, sz]
    lib.dh_session_set_page_fetcher.restype = i32

    lib.dh_session_set_syscall_callback.argtypes = [u64, vp, vp]
    lib.dh_session_set_syscall_callback.restype = i32

    lib.dh_session_set_stub_callback.argtypes = [u64, u64, u64, vp, vp]
    lib.dh_session_set_stub_callback.restype = i32

    lib.dh_session_demand_stats.argtypes = [u64]
    lib.dh_session_demand_stats.restype = vp

    lib.dh_session_reg_read.argtypes = [u64, i32, ctypes.POINTER(u64)]
    lib.dh_session_reg_read.restype = i32

    lib.dh_session_reg_write.argtypes = [u64, i32, u64]
    lib.dh_session_reg_write.restype = i32

    if hasattr(lib, "dh_session_reg_read_u128"):
        lib.dh_session_reg_read_u128.argtypes = [u64, i32, ctypes.POINTER(u64), ctypes.POINTER(u64)]
        lib.dh_session_reg_read_u128.restype = i32
    if hasattr(lib, "dh_session_reg_write_u128"):
        lib.dh_session_reg_write_u128.argtypes = [u64, i32, u64, u64]
        lib.dh_session_reg_write_u128.restype = i32

    lib.dh_session_read_gprs.argtypes = [u64]
    lib.dh_session_read_gprs.restype = vp

    lib.dh_session_checkpoint_capture.argtypes = [u64]
    lib.dh_session_checkpoint_capture.restype = vp

    lib.dh_session_checkpoint_restore.argtypes = [u64, u64]
    lib.dh_session_checkpoint_restore.restype = vp

    lib.dh_session_checkpoint_free.argtypes = [u64, u64]
    lib.dh_session_checkpoint_free.restype = i32

    lib.dh_session_run_l0.argtypes = [u64, u64, u64, u64, u64]
    lib.dh_session_run_l0.restype = vp

    lib.dh_session_run_l1.argtypes = [u64, cp]
    lib.dh_session_run_l1.restype = vp

    lib.dh_session_run_l2.argtypes = [u64, cp]
    lib.dh_session_run_l2.restype = vp

    lib.dh_session_register_sigaction.argtypes = [u64, i32, u64, u64]
    lib.dh_session_register_sigaction.restype = i32

    lib.dh_session_run_threaded.argtypes = [u64, cp]
    lib.dh_session_run_threaded.restype = vp

    if hasattr(lib, "dh_sched_current_tid"):
        lib.dh_sched_current_tid.argtypes = [u64]
        lib.dh_sched_current_tid.restype = u32
    if hasattr(lib, "dh_sched_spawn"):
        lib.dh_sched_spawn.argtypes = [u64, u64, u64, u64, u64, u64, u64]
        lib.dh_sched_spawn.restype = u32
    if hasattr(lib, "dh_sched_join"):
        lib.dh_sched_join.argtypes = [u64, u32, u64, u64]
        lib.dh_sched_join.restype = i32
    if hasattr(lib, "dh_sched_yield"):
        lib.dh_sched_yield.argtypes = [u64, u64]
        lib.dh_sched_yield.restype = i32
    if hasattr(lib, "dh_sched_exit"):
        lib.dh_sched_exit.argtypes = [u64, u64]
        lib.dh_sched_exit.restype = i32
    if hasattr(lib, "dh_sched_park_wait"):
        lib.dh_sched_park_wait.argtypes = [u64, u64, u64]
        lib.dh_sched_park_wait.restype = i32
    if hasattr(lib, "dh_sched_wake"):
        lib.dh_sched_wake.argtypes = [u64, u64, u32]
        lib.dh_sched_wake.restype = u32

    lib.dh_session_diff_stages.argtypes = [u64, cp]
    lib.dh_session_diff_stages.restype = vp

    lib.dh_dfa_attack_aes128.argtypes = [cp]
    lib.dh_dfa_attack_aes128.restype = vp

    lib.dh_session_dfa_attack_aes128.argtypes = [u64, cp]
    lib.dh_session_dfa_attack_aes128.restype = vp

    lib.dh_dfa_attack_sm4.argtypes = [cp]
    lib.dh_dfa_attack_sm4.restype = vp

    lib.dh_session_dfa_attack_sm4.argtypes = [u64, cp]
    lib.dh_session_dfa_attack_sm4.restype = vp

    lib.dh_decompile_trace.argtypes = [u64, cp]
    lib.dh_decompile_trace.restype = vp

    lib.dh_decompile_live_function.argtypes = [u64, cp]
    lib.dh_decompile_live_function.restype = vp

    lib.dh_decompile_bytes.argtypes = [vp, sz, u64, cp]
    lib.dh_decompile_bytes.restype = vp


def take_json(lib: ctypes.CDLL, ptr: int | None) -> dict[str, Any]:
    if not ptr:
        return {"ok": False, "error": "null string returned from native core"}
    try:
        raw = ctypes.cast(ptr, ctypes.c_char_p).value
        text = raw.decode("utf-8", errors="replace") if raw else "{}"
        return json.loads(text)
    finally:
        lib.dh_free_string(ptr)


def take_string(lib: ctypes.CDLL, ptr: int | None) -> str:
    if not ptr:
        return ""
    try:
        raw = ctypes.cast(ptr, ctypes.c_char_p).value
        return raw.decode("utf-8", errors="replace") if raw else ""
    finally:
        lib.dh_free_string(ptr)


def get_lib(unicorn_path: str | None = None) -> ctypes.CDLL:
    global _LIB_CACHE, _INIT_INFO
    if _LIB_CACHE is None:
        lib_path = find_native_library()
        lib = ctypes.CDLL(str(lib_path))
        _bind_prototypes(lib)
        uc_path = unicorn_path or find_unicorn_library()
        uc_arg = uc_path.encode("utf-8") if uc_path else None
        init_res = take_json(lib, lib.dh_native_init(uc_arg))
        if not init_res.get("ok"):
            raise RuntimeError(f"dh_native_init failed: {init_res}")
        _INIT_INFO = init_res
        _LIB_CACHE = lib
    return _LIB_CACHE


def init_dynarmic(dynarmic_path: str | None = None) -> dict[str, Any]:
    """Explicitly load or probe the optional runtime-loadable `dh_dynarmic` ARM64 JIT plugin."""
    lib = get_lib()
    if not hasattr(lib, "dh_native_init_dynarmic"):
        return {
            "ok": False,
            "dynarmicAvailable": False,
            "error": "Current dh_vmp_native shared library does not export dh_native_init_dynarmic",
        }
    arg = dynarmic_path.encode("utf-8") if dynarmic_path else None
    return take_json(lib, lib.dh_native_init_dynarmic(arg))


def unload_dynarmic() -> None:
    """Clear the cached Dynarmic JIT plugin handle in `dh_vmp_native`."""
    lib = get_lib()
    if hasattr(lib, "dh_native_unload_dynarmic"):
        lib.dh_native_unload_dynarmic()


def native_backend_info() -> dict[str, Any]:
    lib = get_lib()
    ver = take_json(lib, lib.dh_native_version())
    binfo = (
        take_json(lib, lib.dh_native_backend_info())
        if hasattr(lib, "dh_native_backend_info")
        else {}
    )
    return {**ver, **(_INIT_INFO or {}), **binfo, "nativeLibPath": str(find_native_library())}
