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
from .dhbox import DhBox
from .emu_bundle import BundleSegment, EmuBundle, snapshot_bundle_via_reader
from .emu_workbench import DEFAULT_SESSION_MANAGER, Arm64EmuWorkbench, SessionManager
from .mcp_tools import (
    LiveBridge,
    VMP_TOOL_NAMES,
    dispatch_vmp_tool,
    vmp_tool_definitions,
)
from .native_bridge import get_native_status
from .oracle_verifier import (
    generate_test_vectors,
    load_python_candidate,
    make_subprocess_candidate,
    verify_oracle_parity,
)
from .os.android.linker import AndroidSysrootLinker, setup_bionic_tls
from .os.android.properties import AndroidSystemProperties
from .os.ios.frameworks import IOSFrameworks
from .os.ios.objc import ObjcRuntime
from .os.vfs import VirtualFS
from .patch_overlay import (
    PatchOverlayManager,
    get_default_overlay,
    register_jni_mock,
    register_objc_mock,
    register_stub,
    register_syscall,
    register_vfs_file,
    register_vmp_rule,
)
from .pkg_updater import (
    CORE_PACKAGE_NAME,
    DEFAULT_VERSION_SOURCES,
    build_dual_upgrade_commands,
    build_mcp_update_notice,
    check_dual_package_updates,
    compare_versions,
    detect_cli_install_method,
    fetch_latest_package_version,
    is_newer_version,
    is_package_editable,
    parse_latest_from_payload,
    parse_version_tuple,
    run_dual_upgrade,
    should_allow_auto_upgrade,
)
from .self_heal import (
    build_actionable_error,
    build_sanitized_issue_report,
    collect_runtime_diagnostics,
    sanitize_text,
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

__version__ = "0.5.0"

__all__ = [
    "__version__",
    "AndroidSysrootLinker",
    "AndroidSystemProperties",
    "Arm64EmuWorkbench",
    "BinaryIndexCache",
    "BundleSegment",
    "CORE_PACKAGE_NAME",
    "DEFAULT_SESSION_MANAGER",
    "DEFAULT_VERSION_SOURCES",
    "DhBox",
    "EmuBundle",
    "IOSFrameworks",
    "LiveBridge",
    "LoadedImage",
    "ObjcRuntime",
    "PatchOverlayManager",
    "Section",
    "Segment",
    "SessionManager",
    "VMP_TOOL_NAMES",
    "VirtualFS",
    "analyze_binary_vmp",
    "analyze_vmp_rows",
    "build_actionable_error",
    "build_dual_upgrade_commands",
    "build_mcp_update_notice",
    "build_sanitized_issue_report",
    "check_dual_package_updates",
    "cluster_interpreter_calls",
    "collect_runtime_diagnostics",
    "compare_versions",
    "deflatten_cff_function",
    "detect_cli_install_method",
    "detect_modified_crypto_tables",
    "detect_x30_dispatchers",
    "diff_trace_rows",
    "dispatch_vmp_tool",
    "export_tracedb",
    "fetch_latest_package_version",
    "fold_vm_stream",
    "generate_test_vectors",
    "get_default_overlay",
    "get_native_status",
    "index_macho_cfstrings",
    "is_newer_version",
    "is_package_editable",
    "lift_trace_slice",
    "load_binary",
    "load_python_candidate",
    "load_trace_file",
    "load_trace_iter",
    "make_subprocess_candidate",
    "merge_tracedbs",
    "normalize_trace_row",
    "parse_latest_from_payload",
    "parse_version_tuple",
    "probe_pipeline_stages",
    "profile_vm_architecture",
    "register_jni_mock",
    "register_objc_mock",
    "register_stub",
    "register_syscall",
    "register_vfs_file",
    "register_vmp_rule",
    "run_dual_upgrade",
    "sanitize_text",
    "scan_buffer_aes128_schedules",
    "scan_buffer_aes192_schedules",
    "scan_buffer_aes256_schedules",
    "scan_buffer_chacha20_states",
    "scan_buffer_crypto_schedules",
    "scan_buffer_sm4_schedules",
    "scan_crypto_and_whitebox",
    "scan_indirect_and_syscalls",
    "setup_bionic_tls",
    "should_allow_auto_upgrade",
    "slice_trace_rows",
    "snapshot_bundle_via_reader",
    "strip_arm64_pac",
    "verify_oracle_parity",
    "vmp_tool_definitions",
]
