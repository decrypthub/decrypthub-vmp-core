"""DecryptHub Native Rust ARM64 Emulation, Observation/Diff/DFA & SSA Decompilation Engine."""
from __future__ import annotations

__version__ = "0.5.0"

from ._ffi import (
    ARM64_REGS,
    CALLBACK_CONTINUE,
    CALLBACK_STOP_OK,
    CALLBACK_UNHANDLED,
    SIGILL,
    SIGSEGV,
    SIGTRAP,
    STUB_CALLBACK_CFUNC,
    SYSCALL_CALLBACK_CFUNC,
    UC_PROT_ALL,
    UC_PROT_EXEC,
    UC_PROT_NONE,
    UC_PROT_READ,
    UC_PROT_WRITE,
    find_native_library,
    find_unicorn_library,
    native_backend_info,
)
from .decompiler import NativeDecompiler, decompile_trace
from .session import (
    NativeEmuSession,
    RegFrame,
    capture_checkpoint,
    dfa_attack_aes128,
    dfa_attack_sm4,
    diff_runs,
    diff_stages_parallel,
    run_dfa,
    run_heatmap,
)

__all__ = [
    "__version__",
    "ARM64_REGS",
    "CALLBACK_CONTINUE",
    "CALLBACK_STOP_OK",
    "CALLBACK_UNHANDLED",
    "NativeDecompiler",
    "NativeEmuSession",
    "RegFrame",
    "SIGILL",
    "SIGSEGV",
    "SIGTRAP",
    "STUB_CALLBACK_CFUNC",
    "SYSCALL_CALLBACK_CFUNC",
    "UC_PROT_ALL",
    "UC_PROT_EXEC",
    "UC_PROT_NONE",
    "UC_PROT_READ",
    "UC_PROT_WRITE",
    "capture_checkpoint",
    "decompile_trace",
    "dfa_attack_aes128",
    "dfa_attack_sm4",
    "diff_runs",
    "diff_stages_parallel",
    "find_native_library",
    "find_unicorn_library",
    "native_backend_info",
    "run_dfa",
    "run_heatmap",
]
