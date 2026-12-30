"""DecryptHub PC-side VMP Static Analysis, Trace Folding, Hybrid Emulation & Oracle Verification Core (`decrypthub_vmp_core`).

Shared single source of truth consumed by AndroidDecryptHub (`adh`) and IOSDecryptHub (`idh`).
"""
from .binary_vmp import (
    BinaryIndexCache,
    LoadedImage,
    Section,
    Segment,
    analyze_binary_vmp,
    cluster_interpreter_calls,
    detect_x30_dispatchers,
    index_macho_cfstrings,
    load_binary,
    scan_crypto_and_whitebox,
    scan_indirect_and_syscalls,
    strip_arm64_pac,
)
from .aes_scanner import (
    scan_buffer_aes128_schedules,
    scan_buffer_aes192_schedules,
    scan_buffer_aes256_schedules,
    scan_buffer_chacha20_states,
    scan_buffer_crypto_schedules,
    scan_buffer_sm4_schedules,
)
from .cff_deflatten import deflatten_cff_function
from .emu_bundle import BundleSegment, EmuBundle, snapshot_bundle_via_reader
from .emu_workbench import Arm64EmuWorkbench
from .mcp_tools import (
    LiveBridge,
    VMP_TOOL_NAMES,
    dispatch_vmp_tool,
    vmp_tool_definitions,
)
from .oracle_verifier import (
    generate_test_vectors,
    load_python_candidate,
    make_subprocess_candidate,
    verify_oracle_parity,
)
from .stage_profiler import detect_modified_crypto_tables, probe_pipeline_stages
from .trace_analysis import (
    analyze_vmp_rows,
    diff_trace_rows,
    export_tracedb,
    fold_vm_stream,
    lift_trace_slice,
    load_trace_file,
    load_trace_iter,
    merge_tracedbs,
    normalize_trace_row,
    profile_vm_architecture,
    slice_trace_rows,
)

__version__ = "0.3.0"

__all__ = [
    "__version__",
    "Arm64EmuWorkbench",
    "BinaryIndexCache",
    "BundleSegment",
    "EmuBundle",
    "LiveBridge",
    "LoadedImage",
    "Section",
    "Segment",
    "VMP_TOOL_NAMES",
    "analyze_binary_vmp",
    "analyze_vmp_rows",
    "cluster_interpreter_calls",
    "deflatten_cff_function",
    "detect_modified_crypto_tables",
    "detect_x30_dispatchers",
    "diff_trace_rows",
    "dispatch_vmp_tool",
    "export_tracedb",
    "fold_vm_stream",
    "generate_test_vectors",
    "index_macho_cfstrings",
    "lift_trace_slice",
    "load_binary",
    "load_python_candidate",
    "load_trace_file",
    "load_trace_iter",
    "make_subprocess_candidate",
    "merge_tracedbs",
    "normalize_trace_row",
    "probe_pipeline_stages",
    "profile_vm_architecture",
    "scan_buffer_aes128_schedules",
    "scan_buffer_aes192_schedules",
    "scan_buffer_aes256_schedules",
    "scan_buffer_chacha20_states",
    "scan_buffer_crypto_schedules",
    "scan_buffer_sm4_schedules",
    "scan_crypto_and_whitebox",
    "scan_indirect_and_syscalls",
    "slice_trace_rows",
    "snapshot_bundle_via_reader",
    "strip_arm64_pac",
    "verify_oracle_parity",
    "vmp_tool_definitions",
]
