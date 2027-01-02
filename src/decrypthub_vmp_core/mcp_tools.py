"""MCP Tool Definitions & Dispatcher for the DecryptHub PC-side VMP Workbench (`vmp_*`).

Exposed through ADH (`adh mcp`), IDH (`idh mcp`), and standalone `decrypthub_vmp_core.stdio_server`.

All 9 tools work cleanly offline on local ARM64 ELF/Mach-O binaries, traces, and `emu_bundle/`
snapshots, and seamlessly upgrade to live-assisted mode (`vmp_snapshot_for_emu`,
Lazy Live-Fetch during `vmp_emu_run`, and live secondary Oracle in `vmp_verify_oracle`)
when a host `LiveBridge` is provided.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .binary_vmp import analyze_binary_vmp, inspect_binary_vmp
from .cff_deflatten import deflatten_cff_function
from .emu_bundle import snapshot_bundle_via_reader
from .emu_stubs import SUPPORTED_EXTERNAL_STUB_BUILTINS, _HEAP_BASE, _HEAP_SIZE, _STACK_BASE, _STACK_SIZE
from .emu_workbench import DEFAULT_SESSION_MANAGER, Arm64EmuWorkbench, SessionManager
from .native_bridge import (
    get_native_status,
    run_native_decompile_from_tracedb,
    run_native_dfa_from_workbench,
    run_native_heatmap_from_workbench,
    run_native_l0_from_workbench,
    run_native_parallel_diff_from_workbench,
)
from .oracle_verifier import (
    generate_test_vectors,
    load_python_candidate,
    verify_oracle_parity,
)
from .os.android.linker import AndroidSysrootLinker
from .self_heal import collect_runtime_diagnostics
from .stage_profiler import detect_modified_crypto_tables, probe_pipeline_stages
from .trace_analysis import (
    analyze_vmp_rows,
    diff_trace_rows,
    export_tracedb,
    lift_trace_slice,
    load_trace_file,
    merge_tracedbs,
    profile_vm_architecture,
    slice_trace_rows,
)


@dataclass
class LiveBridge:
    """Live device callbacks injected by an ADH or IDH MCP host."""
    platform: str = "generic"
    read_mem: Callable[[int, int], bytes | None] | None = None
    live_oracle: Callable[[bytes, int, int, str], bytes] | None = None
    read_mem_batch: Callable[[list[tuple[int, int]]], list[bytes | None]] | None = None
    list_maps: Callable[[], list[dict[str, Any]]] | None = None
    rpc_call: Callable[[dict[str, Any]], dict[str, Any]] | None = None
    pull_module: Callable[[str], bytes | None] | None = None


VMP_TOOL_NAMES: tuple[str, ...] = (
    "vmp_analyze_binary",
    "vmp_disasm",
    "vmp_snapshot_for_emu",
    "vmp_emu_run",
    "vmp_emu_dispatch",
    "vmp_emu_diff",
    "vmp_analyze_trace",
    "vmp_probe_crypto",
    "vmp_verify_oracle",
)


def vmp_tool_definitions(*, platform: str | None = None) -> list[dict[str, Any]]:
    """Return MCP tool definitions for all 9 shared PC-side VMP analysis & emulation tools.

    Pass ``platform="android"`` (ADH) or ``platform="ios"`` (IDH) to attach host-specific
    target selection properties on ``vmp_snapshot_for_emu`` without leaking foreign schemas.
    """
    snapshot_properties: dict[str, Any] = {
        "output_dir": {"type": "string", "description": "Local directory path to create the emu_bundle/"},
        "regs": {"type": "object", "description": "Register map (x0..x30, sp, pc, tpidr_el0) as hex strings or ints"},
        "image_path": {"type": "string", "description": "Optional local pulled .so / Mach-O image path"},
        "image_base": {"type": ["string", "integer"], "description": "Runtime base VA of image (default 0x100000000)"},
        "stack_bytes": {"type": "integer", "minimum": 4096, "maximum": 262144, "description": "Stack window bytes to snapshot (default 32768)"},
        "pointer_window_bytes": {"type": "integer", "minimum": 4096, "maximum": 65536, "description": "Bytes around each pointer-like x0..x28 register (default 4096)"},
        "extra_ranges": {
            "type": "array",
            "maxItems": 32,
            "items": {
                "type": "object",
                "required": ["va", "size"],
                "properties": {
                    "va": {"type": ["string", "integer"]},
                    "size": {"type": "integer", "minimum": 1, "maximum": 1048576},
                    "label": {"type": "string"},
                },
            },
            "description": "Extra memory ranges to include (e.g., anonymous mmap VM bytecode or white-box table)",
        },
        "restore_patches": {
            "type": "array",
            "maxItems": 64,
            "items": {
                "type": "object",
                "properties": {
                    "va": {"type": ["string", "integer"]},
                    "address": {"type": ["string", "integer"]},
                    "bytes_hex": {"type": "string"},
                    "bytesHex": {"type": "string"},
                    "origBytesHex": {"type": "string"},
                    "label": {"type": "string"},
                    "hookId": {"type": "string"},
                    "symbol": {"type": "string"},
                },
            },
            "description": "Optional original prologue byte patches ([{va, bytes_hex}]) to overwrite live inline-hook trampolines (e.g. Dobby ldr x17,#8; br x17) in the snapshot and record restoredHooks in manifest.json",
        },
        "live_symbols": {
            "type": "object",
            "description": "Optional map of runtime library symbol name -> runtime VA (hex or int; ARM64e PAC bits stripped) stored as liveSymbols in manifest.json so vmp_emu_run auto-binds HLE stubs (malloc/free/memcpy/pthread/os_unfair_lock/CCCrypt/ObjC) even when imagePath is null",
        },
        "hit_buffers": {
            "type": "array",
            "maxItems": 32,
            "items": {
                "type": "object",
                "properties": {
                    "va": {"type": ["string", "integer"]},
                    "address": {"type": ["string", "integer"]},
                    "hex": {"type": "string"},
                    "bytes_hex": {"type": "string"},
                    "base64": {"type": "string"},
                    "label": {"type": "string"},
                },
            },
            "description": "Optional hit-time memory buffers (e.g. from hook_inline capture_multi / root_watch) overlaid into page-aligned snapshot segments overriding stale post-return live reads",
        },
        "stack_hex": {
            "type": "string",
            "description": "Optional hit-time stack bytes as hex (overlaid at stack_addr or regs['sp'])",
        },
        "stack_addr": {
            "type": ["string", "integer"],
            "description": "Optional base VA for stack_hex (defaults to regs['sp'])",
        },
    }
    emu_run_platform_properties: dict[str, Any] = {}
    if platform == "android":
        snapshot_properties["session"] = {
            "type": "string",
            "description": "Optional ADH session ID (when multiple Android sessions are active)",
        }
        emu_run_platform_properties["session"] = {
            "type": "string",
            "description": "Optional ADH session ID for lazy_live_fetch when multiple Android sessions are active",
        }
    elif platform == "ios":
        snapshot_properties["bundleId"] = {"type": "string", "description": "Optional IDH bundleId"}
        snapshot_properties["processGeneration"] = {"type": "string", "description": "Optional IDH processGeneration"}
        snapshot_properties["pid"] = {"type": "integer", "minimum": 2, "description": "Optional target PID for iOS Mode-0 out-of-process memory reads (no injection required)"}
        emu_run_platform_properties["bundleId"] = {"type": "string", "description": "Optional IDH bundleId for lazy_live_fetch"}
        emu_run_platform_properties["processGeneration"] = {"type": "string", "description": "Optional IDH processGeneration for lazy_live_fetch"}
        emu_run_platform_properties["pid"] = {"type": "integer", "minimum": 2, "description": "Optional target PID for iOS Mode-0 lazy_live_fetch"}
    elif platform is not None and platform != "generic":
        raise ValueError(f"Unsupported vmp_tool_definitions platform: {platform!r}")

    return [
        {
            "name": "vmp_analyze_binary",
            "description": (
                "PC-side high-speed ARM64 ELF/Mach-O VMP static analyzer with optional SQLite index cache. "
                "Lists sections & exported symbols, detects x30-relative inline jump-table dispatchers (+ BFS devirtualization), "
                "OLLVM/CFF register-indexed jump-table flattening hotspots (`cffJumpTableCandidates` grouped by function), "
                "indirect `br`/`braa` dispatchers, direct `svc #0/#0x80` syscalls (with syscall names), ARM64e PAC usage, "
                "ARMv8 crypto clusters, crypto constants, 8KB-512KB white-box LUT entropy spans, Mach-O __cfstring, "
                "and multi-program interpreter callsites."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "description": "Local path to ELF (.so) or Mach-O binary on PC"},
                    "use_cache": {"type": "boolean", "description": "Persist/reuse <binary>.dhidx.sqlite cache (default true)"},
                    "detail": {
                        "type": "boolean",
                        "description": (
                            "Include full per-block x30 callsite disassembly, full indirectBranches (up to 512 vs 24 compact), "
                            "and full imports (up to 2000 vs 48 compact) (default false, compact summary)"
                        ),
                    },
                    "cluster_interpreter": {"type": ["string", "integer"], "description": "Optional interpreter symbol or hex VA to cluster all bl callsites"},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_disasm",
            "description": (
                "Static ARM64 ELF/Mach-O binary inspector & disassembler. Supports six modes: "
                "`disasm` (annotated ARM64 disassembly resolving symbols, Mach-O __stubs/__auth_stubs/__objc_stubs & ELF .plt/.plt.sec imports, adrp+add/ldr/str & adr data/strings, and syscall names; "
                "auto-normalizes Unicorn runtime VAs like 0x100029464 to file VAs), "
                "`bytes` (hex + ASCII + u32/u64 word dump of rodata/tables/bytecode blobs), "
                "`symbols` (search/list defined symbols), "
                "`strings` (search printable ASCII strings in data sections), "
                "`functions` (parse & cache Mach-O LC_FUNCTION_STARTS or ELF symtab STT_FUNC to find enclosing function or list functions in a VA range), and "
                "`xrefs` (fast vectorized ARM64 data ADRP+ADD/LDR/STR + ADR and call BL/B xref scanner across 250MB+ binaries accepting hex VA(s)/symbol or one-shot string `query`)."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "description": "Local path to ELF (.so) or Mach-O binary"},
                    "mode": {"type": "string", "enum": ["disasm", "bytes", "symbols", "strings", "functions", "xrefs"], "description": "Inspection mode (default 'disasm')"},
                    "target": {"type": ["string", "integer"], "description": "Symbol name, hex VA, comma-separated hex VAs (for mode='xrefs'), or 0x100000000+ runtime VA; required for mode='disasm' or 'bytes'"},
                    "query": {"type": "string", "description": "String substring for one-shot mode='xrefs' (scans Mach-O __cstring/__const/__objc_methname/+__cfstring or ELF .rodata/.dynstr, then finds all code xrefs); also accepted as an alias for `filter` in mode='strings'/'symbols'/'functions'"},
                    "xref_kind": {"type": "string", "enum": ["all", "data", "call"], "description": "Xref filter for mode='xrefs': 'all' (default), 'data' (ADRP+ADD/LDR/STR + ADR), or 'call' (BL/B)"},
                    "kind": {"type": "string", "enum": ["all", "data", "call"], "description": "Alias for `xref_kind` in mode='xrefs'"},
                    "end_va": {"type": ["string", "integer"], "description": "Optional exclusive end VA for range listing in mode='functions'"},
                    "count": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Instruction count for mode='disasm' (default 80, max 400) or function count for mode='functions'"},
                    "size": {"type": "integer", "minimum": 1, "maximum": 4096, "description": "Byte length for mode='bytes' (default 256)"},
                    "filter": {"type": "string", "description": "Optional case-insensitive substring filter for mode='symbols', 'strings', or 'functions' (also accepted as an alias for `query` in mode='xrefs' when `target` is omitted)"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Max items returned (default: 200 for symbols/strings, 100 for functions, 80 for xrefs)"},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_snapshot_for_emu",
            "description": (
                "Freeze/capture live target registers, stack, register-pointed heap windows, and optional extra "
                "ranges from the connected device into a portable `emu_bundle/` directory for offline Unicorn emulation "
                "and Lazy Live-Fetch."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["output_dir", "regs"],
                "properties": snapshot_properties,
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True},
        },
        {
            "name": "vmp_emu_run",
            "description": (
                "Run an ARM64 function inside the built-in Unicorn emulation workbench over a local ELF/Mach-O "
                "binary and/or `emu_bundle/` snapshot. Supports configurable libc/JNI/syscall stubs, Lazy Live-Fetch "
                "(pulling unmapped pages from the live device on demand), instruction+memory trace export (JSONL), "
                "and automatic live heap+stack+pre-zeroize FIPS AES-128/256 key-schedule extraction."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["symbol"],
                "properties": {
                    "binary": {"type": "string", "description": "Local ELF/Mach-O path (optional if bundle provides imagePath)"},
                    "extra_binaries": {
                        "type": "array",
                        "maxItems": 8,
                        "items": {"type": "string"},
                        "description": "Optional companion .so/.dylib paths mounted alongside the primary binary (re-binds matching GOT imports and dlsym)",
                    },
                    "bundle": {"type": "string", "description": "Optional emu_bundle/ or .dhbox v2 directory captured via vmp_snapshot_for_emu / export_dhbox_dir"},
                    "export_dhbox_dir": {"type": "string", "description": "Optional output directory to automatically freeze image, VFS, properties, boundaries & Live-RPC recorded JNI/ObjC mocks into a portable .dhbox v2 offline bundle after this run"},
                    "export_harness_py": {"type": "string", "description": "Optional path to also generate a standalone offline Python CLI/HTTP blackbox runner script alongside export_dhbox_dir"},
                    "run_init_arrays": {"type": "boolean", "description": "Execute ELF .init_array / Mach-O __mod_init_func / __init_offsets constructors before invoking symbol (default false)"},
                    "run_jni_onload": {"type": "boolean", "description": "Invoke exported JNI_OnLoad(JavaVM*, NULL) before calling symbol to populate RegisterNatives bindings (default false)"},
                    "symbol": {"type": ["string", "integer"], "description": "Export symbol name, RegisterNatives method name, or hex VA to invoke"},
                    "va_space": {
                        "type": "string",
                        "enum": ["auto", "runtime", "file"],
                        "description": "Address space for hex `symbol` when `imageSlide != 0`: 'auto' (default: auto-slides VAs below imageBase and emits vaSpaceWarning on file-vs-runtime overlap), 'file' (always add imageSlide), or 'runtime' (use exact runtime VA without adding slide)",
                    },
                    "args": {
                        "type": "array",
                        "maxItems": 16,
                        "description": (
                            "Up to 16 call arguments (x0..x7 + AAPCS64 stack spill args[8:]). Each item may be an integer/hex int OR a typed object: "
                            "{type:'bytes', hex:'...'} | {type:'cstr', value:'...'} | {type:'outbuf', size:32} | {type:'jni_env'}"
                        ),
                    },
                    "tracer_pid": {"type": "integer", "minimum": 0, "description": "Simulated /proc/self/status TracerPid (default 0)"},
                    "fixed_time_sec": {"type": "integer", "description": "Deterministic unix timestamp for gettimeofday/clock_gettime"},
                    "max_insns": {"type": "integer", "minimum": 1, "maximum": 500000000, "description": "Instruction budget (default 25000000, max 500000000)"},
                    "record_trace": {"type": "boolean", "description": "Record ARM64 trace (default false; auto-enabled when trace_mode is 'edge', 'dispatcher', or 'heatmap')"},
                    "trace_mode": {
                        "type": "string",
                        "enum": ["full", "edge", "dispatcher", "heatmap"],
                        "description": (
                            "Tracing strategy: 'full' (per-insn disasm + optional record_mem), "
                            "'edge' (10x-30x faster UC_HOOK_BLOCK non-sequential edges covering millions of ARM64 insns), "
                            "'dispatcher' (targeted zero-overhead hooks at dispatcher_pcs capturing full x0..x30+sp+handlerPc per VM cycle), "
                            "or 'heatmap' (constant-memory edge counter + Jaccard phase segmentation scaling cleanly past 100M+ insns)."
                        ),
                    },
                    "dispatcher_pcs": {
                        "type": "array",
                        "maxItems": 16,
                        "items": {"type": ["string", "integer"]},
                        "description": "Optional dispatcher VA(s) for trace_mode='dispatcher' (auto-discovered from indirect `br` / `x30`-ret dispatchers when omitted!)",
                    },
                    "vpc_reg": {"type": "string", "description": "Optional explicit VPC register (e.g. 'x23') to capture live bytecode bytes on dispatch (auto-inferred when omitted)"},
                    "fold_loops": {"type": "boolean", "description": "Online loop folding for trace_mode='dispatcher': collapses repeating identical VPC loop cycles to prefix + exit iteration (default false)"},
                    "fold_loop_keep_iters": {"type": "integer", "minimum": 1, "maximum": 16, "description": "Leading iterations preserved before folding in fold_loops=true (default 2)"},
                    "checkpoint_seq": {"type": "integer", "minimum": 0, "maximum": 500000000, "description": "Bare-metal QEMU-JIT fast-forward N instructions (zero trace hooks) before enabling tracing/hooks (default 0)"},
                    "phase_bucket_insns": {"type": "integer", "minimum": 1000, "maximum": 100000000, "description": "Time-slice instruction bucket size for Jaccard phase segmentation in trace_mode='heatmap' (default 1000000)"},
                    "locate_io": {"type": "boolean", "description": "Run C-layer bare-metal I/O Watchpoint timeline locator on input/output args (or watch_*_ranges) to pinpoint active window without blind skip_insns (default false)"},
                    "chunk_insns": {"type": "integer", "minimum": 1000, "maximum": 50000000, "description": "Bare-metal chunk granularity for locate_io=true (default 1000000)"},
                    "watch_input_ranges": {
                        "type": "array",
                        "maxItems": 16,
                        "items": {
                            "type": "object",
                            "required": ["va", "size"],
                            "properties": {
                                "va": {"type": ["string", "integer"]},
                                "size": {"type": "integer", "minimum": 1},
                                "label": {"type": "string"},
                            },
                        },
                        "description": "Optional explicit input read watchpoint ranges for locate_io=true (auto-populated from bytes/cstr args if omitted)",
                    },
                    "watch_output_ranges": {
                        "type": "array",
                        "maxItems": 16,
                        "items": {
                            "type": "object",
                            "required": ["va", "size"],
                            "properties": {
                                "va": {"type": ["string", "integer"]},
                                "size": {"type": "integer", "minimum": 1},
                                "label": {"type": "string"},
                            },
                        },
                        "description": "Optional explicit output write watchpoint ranges for locate_io=true (auto-populated from outbuf args if omitted)",
                    },
                    "record_mem": {"type": "boolean", "description": "Include per-instruction memory reads/writes when trace_mode='full' and record_trace=true"},
                    "record_boundaries": {"type": "boolean", "description": "Record external libc/JNI/syscall boundaries (`xdec`-style ExternalBoundary log with outMemWrites)"},
                    "replay_boundaries": {
                        "type": ["boolean", "string"],
                        "description": "Deterministically replay recorded external boundaries (true -> load from bundle/boundaries.json, or pass explicit path to a boundaries JSON file)",
                    },
                    "scan_aes_schedules": {"type": "boolean", "description": "Scan live heap/stack for FIPS-197 AES-128/256 key schedules after run (default true)"},
                    "max_trace_rows": {"type": "integer", "minimum": 1, "maximum": 2000000, "description": "Max recorded trace rows (default 262144, max 2000000)"},
                    "skip_insns": {"type": "integer", "minimum": 0, "description": "Skip initial N instructions before recording trace rows (default 0)"},
                    "trace_out": {"type": "string", "description": "Optional local JSONL path to write recorded trace"},
                    "export_tracedb_dir": {"type": "string", "description": "Optional directory to directly export an xdec-compatible TraceDB (trace.row, flow.row, callgraph.row, manifest.json)"},
                    "lazy_live_fetch": {"type": "boolean", "description": "Fetch unmapped 4KB pages from connected live device on demand (default false)"},
                    "max_lazy_pages": {"type": "integer", "minimum": 0, "maximum": 65536, "description": "Max demand-paged 4KB data/code pages fetched via Lazy Live-Fetch (default 2048)"},
                    "session_id": {"type": "string", "description": "Persistent cross-call workbench session ID (cached via SessionManager LRU so images/init state survive across MCP calls)"},
                    "save_checkpoint_id": {"type": "string", "description": "Save a named COW sparse checkpoint of live session state after this run (requires session_id)"},
                    "resume_checkpoint_id": {"type": "string", "description": "Restore a previously saved named COW checkpoint before executing this run (requires session_id)"},
                    "close_session": {"type": "boolean", "description": "Close and evict `session_id` after completing this call (default false)"},
                    "use_native": {"type": "boolean", "description": "Prefer optional Rust `dh_vmp_native` backend when installed (default true, transparently falls back to Python Unicorn)"},
                    "enable_threading": {"type": "boolean", "description": "Force cooperative multi-threaded scheduling (Rust CooperativeScheduler / Python PthreadManager) for pthread_create/SYS_CLONE/futex binaries; omitted auto-detects pthread_create imports"},
                    "thread_quantum_insns": {"type": "integer", "minimum": 100, "maximum": 5000000, "description": "Per-thread instruction quantum for cooperative multi-threaded scheduling (default 20000)"},
                    "include_diagnostics": {"type": "boolean", "description": "Include runtime environment, native backend, and user patch overlay diagnostics in response (default false)"},
                    "sysroot_dir": {"type": "string", "description": "Optional Android sysroot directory for automatic recursive DT_NEEDED library loading"},
                    "android_api_level": {"type": "integer", "minimum": 21, "maximum": 40, "description": "Android API level for ~/.decrypthub/sysroot/android-api-<N>/ lookup (default 34)"},
                    "system_properties": {"type": "object", "description": "Optional Android system property overrides for __system_property_get/find/read"},
                    "vfs_mounts": {"type": "object", "description": "Optional map of guest path -> host directory or static text content mounted in VirtualFS"},
                    "objc_mocks": {"type": "object", "description": "Optional map of 'Class.selector' -> constant mock value for iOS ObjcRuntime"},
                    "live_symbols": {"type": "object", "description": "Optional map of runtime library symbol name -> runtime VA (hex or int) to auto-bind built-in libc/malloc/pthread/os_unfair_lock/CommonCrypto/ObjC HLE stubs (merges with bundle manifest.json liveSymbols)"},
                    "restore_patches": {
                        "type": "array",
                        "maxItems": 64,
                        "items": {
                            "type": "object",
                            "properties": {
                                "va": {"type": ["string", "integer"]},
                                "address": {"type": ["string", "integer"]},
                                "bytes_hex": {"type": "string"},
                                "bytesHex": {"type": "string"},
                                "origBytesHex": {"type": "string"},
                            },
                        },
                        "description": "Optional original prologue byte patches ([{va, bytes_hex}]) overlaid onto mapped and lazy-fetched pages",
                    },
                    **emu_run_platform_properties,
                    "jni_callbacks": {"type": "object", "description": "Optional map of 'Class.method' / 'Class.field' / 'method' -> constant string/int/bytes return values for JNIEnv stub"},
                    "external_stubs": {
                        "type": "object",
                        "description": (
                            "Optional map of external `.so` symbol name -> stub spec (`{return, returnCstr, returnBytesHex, outMemWrites, builtin}`; "
                            f"supported `builtin` values: {', '.join(SUPPORTED_EXTERNAL_STUB_BUILTINS)}), "
                            "patching GOT targets in-place and participating in `record_boundaries` / `replay_boundaries`."
                        ),
                    },
                    "patch_hex": {
                        "type": "object",
                        "properties": {
                            "target": {"type": ["string", "integer"]},
                            "hex": {"type": "string"},
                        },
                        "description": "Optional byte patch applied before execution (e.g., testing anti-tamper CRC trap)",
                    },
                    "hook_pcs": {
                        "type": "array",
                        "maxItems": 8,
                        "description": (
                            "Optional exact-PC breakpoints (zero slowdown elsewhere!) capturing registers and dereferenced "
                            "memory buffers on hit — ideal for dumping decrypted VM bytecode in heap or tracing host-bridge calls. "
                            "NOTE: Hooks fire BEFORE the instruction at `pc` executes (to inspect an instruction's output register, hook `pc + 4`)."
                        ),
                        "items": {
                            "type": "object",
                            "required": ["pc"],
                            "properties": {
                                "pc": {"type": ["string", "integer"], "description": "Symbol name, file VA, or runtime VA"},
                                "label": {"type": "string"},
                                "max_hits": {"type": "integer", "minimum": 1, "maximum": 128, "description": "Default 16"},
                                "regs": {"type": "array", "items": {"type": "string"}, "description": "Register names to log (default x0..x7,sp,lr)"},
                                "deref": {
                                    "type": "array",
                                    "maxItems": 6,
                                    "items": {
                                        "type": "object",
                                        "required": ["reg"],
                                        "properties": {
                                            "reg": {"type": "string", "description": "Pointer register to dereference (e.g. 'x0', 'x23')"},
                                            "size": {"type": "integer", "minimum": 1, "maximum": 4096, "description": "Bytes to read (default 64)"},
                                            "offset": {"type": "integer", "description": "Signed byte offset added to register (default 0)"},
                                        },
                                    },
                                },
                            },
                        },
                    },
                },
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_emu_dispatch",
            "description": (
                "Dispatcher analysis & OLLVM CFF deflattening inside Unicorn. Supports two modes: "
                "mode='dispatch' (default: trace a VMP indirect dispatcher at `dispatch_pc` to capture handler frequencies, "
                "observed opcode->handler mappings, and optionally snapshot at first hit to actively probe opcodes 0..255) and "
                "mode='deflatten' (hybrid static + force-branch micro-emulation OLLVM CFF deflattener: auto-detects the CFF "
                "dispatcher & switch spine, forks True/False outcomes at `csel`/conditional branches, collapses opaque "
                "predicates, and optionally writes `apply_deflatten_ida.py`)."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["symbol"],
                "properties": {
                    "mode": {"type": "string", "enum": ["dispatch", "deflatten"], "description": "Analysis mode: 'dispatch' (default) or 'deflatten' (OLLVM CFF micro-emulation CFG recovery)"},
                    "binary": {"type": "string", "description": "Local ELF/Mach-O path (required for mode='deflatten'; optional for mode='dispatch' when bundle provides imagePath)"},
                    "bundle": {"type": "string"},
                    "symbol": {"type": ["string", "integer"]},
                    "dispatch_pc": {"type": ["string", "integer"], "description": "Dispatcher VA (file VA or runtime VA; required for mode='dispatch', optional override for mode='deflatten')"},
                    "opcode_inject_pc": {"type": ["string", "integer"], "description": "Optional VA before table lookup where opcode_reg is mutated during probe_opcodes (auto-backtracked if omitted)"},
                    "args": {"type": "array", "maxItems": 16},
                    "opcode_reg": {"type": "string", "description": "Register holding opcode/state index at dispatch_pc (e.g. 'x0', 'x8')"},
                    "target_reg": {"type": "string", "description": "Optional branch target register at dispatch_pc (e.g. 'x13')"},
                    "probe_opcodes": {"type": "boolean", "description": "Actively snapshot at first hit and probe opcodes 0..probe_range-1 (default false)"},
                    "probe_range": {"type": "integer", "minimum": 1, "maximum": 256},
                    "max_insns": {"type": "integer", "minimum": 1, "maximum": 20000000},
                    "max_func_bytes": {"type": "integer", "minimum": 256, "maximum": 262144, "description": "Max byte span carved for mode='deflatten' (default 65536)"},
                    "max_blocks": {"type": "integer", "minimum": 4, "maximum": 2048, "description": "Max static basic blocks for mode='deflatten' (default 512)"},
                    "max_explored_states": {"type": "integer", "minimum": 4, "maximum": 512, "description": "Max micro-emulation BFS hops for mode='deflatten' (default 128)"},
                    "out_dir": {"type": "string", "description": "Optional output directory for mode='deflatten' to emit apply_deflatten_ida.py and deflatten_report.json"},
                    "lazy_live_fetch": {"type": "boolean", "description": "Fetch unmapped 4KB pages from connected live device on demand during mode='dispatch' (default false)"},
                    "max_lazy_pages": {"type": "integer", "minimum": 0, "maximum": 65536, "description": "Max demand-paged 4KB pages fetched via lazy_live_fetch in mode='dispatch' (default 2048)"},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_emu_diff",
            "description": (
                "Differential Unicorn execution on two inputs (args_a vs args_b): finds exact first PC divergence, "
                "first memory access divergence, and byte-level output diff."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["symbol", "args_a", "args_b"],
                "properties": {
                    "binary": {"type": "string"},
                    "bundle": {"type": "string", "description": "Optional emu_bundle/ or .dhbox directory"},
                    "extra_binaries": {
                        "type": "array",
                        "maxItems": 8,
                        "items": {"type": "string"},
                        "description": "Optional companion .so/.dylib paths mounted alongside the primary binary",
                    },
                    "run_init_arrays": {"type": "boolean", "description": "Execute .init_array / __mod_init_func constructors before diffing (default false)"},
                    "run_jni_onload": {"type": "boolean", "description": "Invoke JNI_OnLoad before diffing (default false)"},
                    "jni_callbacks": {"type": "object", "description": "Optional JNI callback mocks"},
                    "external_stubs": {
                        "type": "object",
                        "description": (
                            "Optional external symbol stub overrides (`{return, returnCstr, returnBytesHex, outMemWrites, builtin}`; "
                            f"supported `builtin` values: {', '.join(SUPPORTED_EXTERNAL_STUB_BUILTINS)})"
                        ),
                    },
                    "tracer_pid": {"type": "integer", "minimum": 0, "description": "Simulated /proc/self/status TracerPid (default 0)"},
                    "symbol": {"type": ["string", "integer"]},
                    "args_a": {"type": "array", "maxItems": 16},
                    "args_b": {"type": "array", "maxItems": 16},
                    "out_arg_index": {"type": "integer", "minimum": 0, "maximum": 15, "description": "Index of {type:'outbuf'} arg to compare (auto-detected if omitted)"},
                    "max_insns": {"type": "integer", "minimum": 1, "maximum": 10000000},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_analyze_trace",
            "description": (
                "Pure PC-side million-scale VMP trace analyzer over full/compact/edge/dispatcher JSONL traces. Supports "
                "mode='vmp' (x30-ret-table/br/edge/dispatcher folding + compact logical vmStream, 512KB white-box LUT "
                "detection, VM state regions, crypto hotspots), mode='profile' (xdec-inspired automated VMP skeleton profiler: "
                "VPC & VM-context register candidates, per-handler dynamic register deltas, Virtual Basic-Block CFG, "
                "automatic opcode-field correlation, Virtual Program Disassembly, and semantic ISA table with static binary disasm), "
                "mode='lift' (trace-to-SSA expression lifter with constant folding and linear-MBA algebraic simplification), "
                "mode='export_tracedb' (export xdec-compatible trace.row/flow.row/callgraph.row/manifest.json + IDA/Ghidra XREF scripts), "
                "mode='merge_tracedb' (merge multiple TraceDB directories for multi-run coverage union + differentialEdges + IDA/Ghidra scripts), "
                "mode='decompile_native' (Rust `NativeDecompiler`: TraceDB -> Specializer + Loop Widening + Linear/Affine/Polynomial SiMBA + 20-vector Bit-Exact Verification -> structured C), "
                "mode='slice' (memory+SIMD+flag backward taint slicing), and mode='diff' (dual-trace PC/data divergence)."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "path": {"type": "string", "description": "Path to JSONL trace or TraceDB directory (optional for mode='decompile_native' when `binary` + `symbol`/`entry_va` are provided)"},
                    "mode": {"type": "string", "enum": ["vmp", "profile", "lift", "export_tracedb", "merge_tracedb", "decompile_native", "slice", "diff"]},
                    "other_path": {"type": "string"},
                    "other_paths": {"type": "array", "items": {"type": "string"}, "description": "Additional TraceDB directories to merge with `path` when mode='merge_tracedb'"},
                    "binary": {"type": "string", "description": "Optional local ELF/Mach-O binary for handler disassembly in mode='profile' or direct/trace-guided decompilation in mode='decompile_native'"},
                    "symbol": {"type": ["string", "integer"], "description": "Optional export symbol name or VA for direct live stripped-binary decompilation in mode='decompile_native'"},
                    "image_base": {"type": ["string", "integer"], "description": "Optional runtime image base slide for mode='profile' or base VA for mode='decompile_native'"},
                    "entry_va": {"type": ["string", "integer"], "description": "Optional entry PC (hex VA, int, or symbol name) for mode='decompile_native'"},
                    "code_bytes_hex": {"type": "string", "description": "Optional raw ARM64 machine code hex bytes for mode='decompile_native' when not loading from `binary`"},
                    "sample_args": {"type": "array", "maxItems": 8, "items": {"type": ["integer", "string"]}, "description": "Optional sample concrete x0..x7 arguments for live stripped-binary decompilation in mode='decompile_native'"},
                    "name": {"type": "string", "description": "Optional emitted C function name for mode='decompile_native'"},
                    "max_steps": {"type": "integer", "minimum": 1000, "maximum": 5000000, "description": "Max specializer execution steps for mode='decompile_native' (default 500000)"},
                    "max_nodes": {"type": "integer", "minimum": 1000, "maximum": 5000000, "description": "Max SSA IR nodes for mode='decompile_native' (default 500000)"},
                    "verify_vectors": {"type": "integer", "minimum": 0, "maximum": 200, "description": "Number of concrete Unicorn bit-exact verification vectors for mode='decompile_native' (default 20)"},
                    "param_count": {"type": "integer", "minimum": 1, "maximum": 8, "description": "Function parameter count for mode='decompile_native' (default 4)"},
                    "buffer_specs": {
                        "type": "array",
                        "maxItems": 8,
                        "items": {"type": "object"},
                        "description": "Optional typed input/output buffer parameter descriptors [{reg, len, isOutput, lenReg, fixedStr/fixedHex}] for buffer-driven signature decompilation and byte-level 20-vector bit-exact verification",
                    },
                    "known_symbols": {
                        "type": "object",
                        "description": "Optional {va_hex: symbol_name} map for libc/crypto function summaries (memcpy/memset/strlen/SHA256/MD5/SM3/HMAC/CRC32/Base64/AES128)",
                    },
                    "emit_python_path": {
                        "type": "string",
                        "description": "Optional output .py file path to write the standalone executable pure-Python algorithm generated by mode='decompile_native'",
                    },
                    "run_init_arrays": {"type": "boolean", "description": "Execute .init_array / __mod_init_func constructors before live decompilation so decrypted VMP bytecode/LUTs are visible in memory (default false)"},
                    "max_handlers": {"type": "integer", "minimum": 1, "maximum": 256, "description": "Max handlers in mode='profile' ISA table (default 64)"},
                    "max_pseudo_lines": {"type": "integer", "minimum": 16, "maximum": 2000, "description": "Max lines returned for virtualPseudoC in mode='profile' (default 160)"},
                    "out_dir": {"type": "string", "description": "Output directory for mode='export_tracedb'"},
                    "module_base": {"type": ["string", "integer"], "description": "Optional module base for TraceDB address rebasing"},
                    "module_end": {"type": ["string", "integer"], "description": "Optional module end for TraceDB external-call classification"},
                    "register": {"type": "string"},
                    "mem_addr": {"type": "string"},
                    "mem_size": {"type": "integer", "minimum": 1, "maximum": 64},
                    "before_seq": {"type": "integer", "minimum": 0},
                    "max_scan": {"type": "integer", "minimum": 1, "maximum": 2000000},
                    "max_preview": {"type": "integer", "minimum": 8, "maximum": 256, "description": "Max entries in vmStream (default 64; sequencePreview capped at 32)"},
                    "include_address_deps": {"type": "boolean"},
                    "track_simd": {"type": "boolean", "description": "Track ARMv8 crypto/NEON v0..v31/q0..q31 taint (default false)"},
                },
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_probe_crypto",
            "description": (
                "Differential black-box/white-box crypto probe inside Unicorn: flips individual payload bytes to measure "
                "output avalanche/dependency matrix, classifies cipher structure (hash/block/stream), and captures all "
                "live AES-128/256 key schedules."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["binary", "symbol", "payload_hex"],
                "properties": {
                    "binary": {"type": "string"},
                    "symbol": {"type": ["string", "integer"]},
                    "payload_hex": {"type": "string", "description": "Base payload bytes as hex"},
                    "ts": {"type": "integer", "description": "Timestamp argument (default 1798300000)"},
                    "nonce": {"type": "integer", "description": "Nonce argument (default 0x11223344)"},
                    "device_id": {"type": "string", "description": "Device ID string argument (default 'probe_dev')"},
                    "out_size": {"type": "integer", "minimum": 1, "maximum": 1024, "description": "Output buffer length in bytes (default 32)"},
                    "max_probe_bytes": {"type": "integer", "minimum": 1, "maximum": 64, "description": "How many payload bytes to flip (default 16)"},
                    "probe_extra_args": {"type": "boolean", "description": "Also perturb ts (+1), nonce (^1), device_id, and tracer_pid (0 vs 4242) to detect silent anti-tamper (default true)"},
                    "probe_stages": {"type": "boolean", "description": "Run zero-disasm differential dataflow stage locator to segment plaintext assembly, crypto core, and encoding stages (default true)"},
                    "detect_modified_tables": {"type": "boolean", "description": "Scan static image and live heap for modified Base64 alphabets, modified AES S-Boxes/256B permutations, and modified MD5/SHA1/SHA256/SM3 IVs (default true)"},
                    "run_init_arrays": {"type": "boolean", "description": "Execute .init_array / __mod_init_func constructors before probing (default false)"},
                    "run_jni_onload": {"type": "boolean", "description": "Invoke exported JNI_OnLoad before probing (default false)"},
                    "start_after_seq": {"type": "integer", "minimum": 0, "maximum": 500000000, "description": "Bare-metal fast-forward N instructions before enabling stage memory-write hooks (default 0)"},
                    "max_insns": {"type": "integer", "minimum": 1, "maximum": 500000000, "description": "Per-run instruction budget for probing/stages (default 3000000)"},
                    "arg_template": {"type": "array", "maxItems": 16, "description": "Optional custom call ABI template using placeholders '$payload_ptr','$payload_len','$ts','$nonce','$device_id','$out_ptr' or normal typed args"},
                    "run_dfa": {"type": "boolean", "description": "Run Rust native parallel COW automated White-Box AES-128 or SM4-128 DFA master key recovery (default false)"},
                    "dfa_alg": {"type": "string", "enum": ["aes128", "sm4"], "description": "White-Box DFA cipher algorithm when run_dfa=true: 'aes128' (default) or 'sm4'"},
                    "dfa_fault_pc": {"type": ["string", "integer"], "description": "Optional target PC (file VA, runtime VA, or symbol) filter for DFA fault injection"},
                    "dfa_round_hook_pc": {"type": ["string", "integer"], "description": "Optional SM4/WB round-state write or hook PC (file VA, runtime VA, or symbol) for DFA fault injection"},
                    "dfa_state_offset": {"type": "integer", "description": "Optional byte offset of the 16-byte ciphertext inside the output/context buffer (or negative SP offset for stack state window) during DFA"},
                    "dfa_max_trials": {"type": "integer", "minimum": 16, "maximum": 4096, "description": "Maximum parallel COW fault injection trials for White-Box DFA (default 256)"},
                    "parallel_diff": {"type": "boolean", "description": "Use Rust native multi-core parallel COW differential stage locator (`diff_stages_parallel`) instead of single-threaded Python stage probing (default false)"},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_verify_oracle",
            "description": (
                "Closed-loop Stage-4 algorithm verifier: tests a candidate Python implementation file+function against "
                "N random vectors (default 100) comparing byte-for-byte against the local Unicorn ARM64 binary oracle "
                "(and optionally a live device RPC oracle), reporting exact parityRate and first diff."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["symbol", "candidate_script", "candidate_func"],
                "properties": {
                    "binary": {"type": "string", "description": "Local ELF/Mach-O target binary"},
                    "bundle": {"type": "string", "description": "Optional emu_bundle/ or .dhbox directory"},
                    "extra_binaries": {
                        "type": "array",
                        "maxItems": 8,
                        "items": {"type": "string"},
                        "description": "Optional companion .so/.dylib paths mounted alongside the primary binary",
                    },
                    "run_init_arrays": {"type": "boolean", "description": "Execute .init_array / __mod_init_func constructors before oracle runs (default false)"},
                    "run_jni_onload": {"type": "boolean", "description": "Invoke JNI_OnLoad before oracle runs (default false)"},
                    "jni_callbacks": {"type": "object", "description": "Optional JNI callback mocks"},
                    "external_stubs": {
                        "type": "object",
                        "description": (
                            "Optional external symbol stub overrides (`{return, returnCstr, returnBytesHex, outMemWrites, builtin}`; "
                            f"supported `builtin` values: {', '.join(SUPPORTED_EXTERNAL_STUB_BUILTINS)})"
                        ),
                    },
                    "tracer_pid": {"type": "integer", "minimum": 0, "description": "Simulated /proc/self/status TracerPid (default 0)"},
                    "symbol": {"type": ["string", "integer"], "description": "Target sign function symbol/VA (defaults to 6-arg ABI or custom arg_template)"},
                    "candidate_script": {"type": "string", "description": "Path to candidate Python re-implementation .py file"},
                    "candidate_func": {"type": "string", "description": "Callable name in candidate_script with signature (payload: bytes, ts: int, nonce: int, device_id: str) -> bytes|hex"},
                    "out_size": {"type": "integer", "minimum": 1, "maximum": 1024, "description": "Expected output length in bytes (default 32)"},
                    "count": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Number of test vectors (default 100)"},
                    "seed": {"type": "integer", "description": "Deterministic PRNG seed (default 20261227)"},
                    "arg_template": {"type": "array", "maxItems": 16, "description": "Optional custom call ABI template using placeholders '$payload_ptr','$payload_len','$ts','$nonce','$device_id','$out_ptr' or normal typed args"},
                    "preserve_state": {"type": "boolean", "description": "Skip resetting writable image segments/heap between vectors (default false)"},
                    "use_live_oracle": {"type": "boolean", "description": "Also compare against connected live device oracle if configured"},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
    ]


def _materialize_args(
    wb: Arm64EmuWorkbench,
    raw_args: list[Any] | None,
    *,
    inbufs_out: list[tuple[int, int, int]] | None = None,
) -> tuple[list[int], list[tuple[int, int, int]]]:
    """Convert typed MCP argument specs into emulator GPR values and track outbufs `(arg_idx, ptr, size)`."""
    vals: list[int] = []
    outbufs: list[tuple[int, int, int]] = []
    for idx, item in enumerate(raw_args or []):
        if isinstance(item, int):
            vals.append(item)
        elif isinstance(item, str):
            vals.append(int(item, 0))
        elif isinstance(item, dict):
            kind = str(item.get("type") or "").lower()
            if kind == "bytes":
                raw = bytes.fromhex(str(item.get("hex") or ""))
                ptr = wb.alloc_bytes(raw)
                vals.append(ptr)
                if inbufs_out is not None and len(raw) > 0:
                    inbufs_out.append((idx, ptr, len(raw)))
            elif kind == "cstr":
                s_val = str(item.get("value") or "")
                ptr = wb.alloc_cstr(s_val)
                vals.append(ptr)
                if inbufs_out is not None and s_val:
                    inbufs_out.append((idx, ptr, len(s_val.encode("utf-8"))))
            elif kind == "outbuf":
                sz = max(1, min(int(item.get("size", 32)), 1048576))
                ptr = wb.alloc_bytes(b"\x00" * sz)
                vals.append(ptr)
                outbufs.append((idx, ptr, sz))
            elif kind == "jni_env":
                vals.append(wb.setup_jni_env())
            elif kind == "jstring":
                wb.setup_jni_env()
                vals.append(wb.jni_register_object(str(item.get("value") or "")))
            elif kind == "jbytearray":
                wb.setup_jni_env()
                vals.append(wb.jni_register_object(bytearray(bytes.fromhex(str(item.get("hex") or "")))))
            elif kind == "jobject":
                wb.setup_jni_env()
                vals.append(wb.jni_register_object(dict(item.get("fields") or {})))
            elif kind == "int":
                v = item.get("value", 0)
                vals.append(int(v, 0) if isinstance(v, str) else int(v))
            else:
                raise ValueError(f"unsupported arg[{idx}] type: {kind!r}")
        else:
            raise ValueError(f"unsupported arg[{idx}] value: {item!r}")
    return vals, outbufs


def _standard_sign_call(
    wb: Arm64EmuWorkbench,
    payload: bytes,
    ts: int,
    nonce: int,
    device_id: str,
    out_size: int,
) -> tuple[list[int], Callable[[Arm64EmuWorkbench], bytes]]:
    p_ptr = wb.alloc_bytes(payload)
    d_ptr = wb.alloc_cstr(device_id)
    o_ptr = wb.alloc_bytes(b"\x00" * out_size)
    return [p_ptr, len(payload), ts, nonce, d_ptr, o_ptr], (lambda w: bytes(w.uc.mem_read(o_ptr, out_size)))


def _templated_sign_call_detailed(
    wb: Arm64EmuWorkbench,
    template: list[Any] | None,
    payload: bytes,
    ts: int,
    nonce: int,
    device_id: str,
    out_size: int,
    *,
    inplace_out_offset: int | None = None,
) -> tuple[list[int], Callable[[Arm64EmuWorkbench], bytes], int | None, int | None, int | None]:
    if not template:
        p_ptr = wb.alloc_bytes(payload)
        d_ptr = wb.alloc_cstr(device_id)
        o_ptr = wb.alloc_bytes(b"\x00" * out_size)
        return (
            [p_ptr, len(payload), ts, nonce, d_ptr, o_ptr],
            (lambda w, p=o_ptr, s=out_size: bytes(w.uc.mem_read(p, s))),
            p_ptr,
            d_ptr,
            o_ptr,
        )
    p_ptr: int | None = None
    d_ptr: int | None = None
    o_ptr: int | None = None
    resolved_spec: list[Any] = []
    for item in template:
        tok = item if isinstance(item, str) else (item.get("placeholder") if isinstance(item, dict) else None)
        if tok == "$payload_ptr":
            if p_ptr is None:
                p_ptr = wb.alloc_bytes(payload)
            resolved_spec.append(p_ptr)
        elif tok == "$payload_len":
            resolved_spec.append(len(payload))
        elif tok == "$ts":
            resolved_spec.append(ts)
        elif tok == "$nonce":
            resolved_spec.append(nonce)
        elif tok == "$device_id":
            if d_ptr is None:
                d_ptr = wb.alloc_cstr(device_id)
            resolved_spec.append(d_ptr)
        elif tok == "$out_ptr":
            if o_ptr is None:
                o_ptr = wb.alloc_bytes(b"\x00" * out_size)
            resolved_spec.append(o_ptr)
        else:
            resolved_spec.append(item)
    vals, outbufs = _materialize_args(wb, resolved_spec)
    if o_ptr is not None:
        return vals, (lambda w, p=o_ptr, s=out_size: bytes(w.uc.mem_read(p, s))), p_ptr, d_ptr, o_ptr
    if outbufs:
        _, ptr_b, sz_b = outbufs[-1]
        return vals, (lambda w, p=ptr_b, s=sz_b: bytes(w.uc.mem_read(p, s))), p_ptr, d_ptr, ptr_b
    if p_ptr is not None and inplace_out_offset is not None and inplace_out_offset >= 0:
        ip_ptr = p_ptr + int(inplace_out_offset)
        return vals, (lambda w, p=ip_ptr, s=out_size: bytes(w.uc.mem_read(p, s))), p_ptr, d_ptr, None
    return vals, (lambda _w: b""), p_ptr, d_ptr, None


def _templated_sign_call(
    wb: Arm64EmuWorkbench,
    template: list[Any] | None,
    payload: bytes,
    ts: int,
    nonce: int,
    device_id: str,
    out_size: int,
    *,
    inplace_out_offset: int | None = None,
) -> tuple[list[int], Callable[[Arm64EmuWorkbench], bytes]]:
    vals, reader, _p, _d, _o = _templated_sign_call_detailed(
        wb,
        template,
        payload,
        ts,
        nonce,
        device_id,
        out_size,
        inplace_out_offset=inplace_out_offset,
    )
    return vals, reader


def _configure_workbench_env(
    wb: Arm64EmuWorkbench,
    args: dict[str, Any],
    *,
    bridge: LiveBridge | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, dict[str, Any] | None]:
    """Apply shared bundle/extra_binaries/sysroot/properties/VFS/JNI/ObjC/stubs/init configuration."""
    binary = args.get("binary")
    bundle = args.get("bundle")
    if bundle:
        # Support both v1 EmuBundle and v2 .dhbox transparently
        from .dhbox import DhBox
        b_path = Path(bundle).expanduser().resolve()
        if (b_path / "env.json").is_file():
            DhBox.load(b_path).apply_to_workbench(wb, binary_override=binary)
        else:
            wb.load_snapshot_bundle(b_path, binary_override=binary)
    extra_bins_info: list[dict[str, Any]] = []
    for ex_path in args.get("extra_binaries") or []:
        extra_bins_info.append(wb.load_extra_image(ex_path))
    if args.get("sysroot_dir") or args.get("android_api_level"):
        linker = AndroidSysrootLinker(
            api_level=int(args.get("android_api_level", 34)),
            sysroot_dir=args.get("sysroot_dir"),
            pull_module=bridge.pull_module if bridge is not None else None,
        )
        sr_info = linker.load_needed_recursive(wb)
        extra_bins_info.extend(sr_info.get("loaded") or ())
    if isinstance(args.get("system_properties"), dict):
        wb.android_properties.update(args["system_properties"])
    if isinstance(args.get("vfs_mounts"), dict):
        for gpath, val in args["vfs_mounts"].items():
            if isinstance(val, str) and Path(val).expanduser().is_dir():
                wb.vfs.mount_dir(str(gpath), val)
            else:
                wb.vfs.mount_file(str(gpath), str(val))
    if isinstance(args.get("objc_mocks"), dict):
        for k, v in args["objc_mocks"].items():
            cls_n, _, sel_n = str(k).partition(".")
            if sel_n:
                wb.objc.mock_selector(cls_n, sel_n, v)
    if args.get("jni_callbacks"):
        wb.setup_jni_env(args["jni_callbacks"])
    if isinstance(args.get("external_stubs"), dict):
        for sname, sspec in args["external_stubs"].items():
            if isinstance(sspec, dict):
                wb.register_external_stub(str(sname), sspec)
    if isinstance(args.get("restore_patches"), list) and args["restore_patches"]:
        wb.register_restore_patches(args["restore_patches"])
    if isinstance(args.get("live_symbols"), dict) and args["live_symbols"]:
        wb.bind_live_symbols(args["live_symbols"])
    patch = args.get("patch_hex")
    if isinstance(patch, dict) and patch.get("target") is not None and patch.get("hex"):
        wb.patch_bytes(patch["target"], bytes.fromhex(str(patch["hex"])))
    init_array_report: dict[str, Any] | None = None
    jni_onload_report: dict[str, Any] | None = None
    if bool(args.get("run_init_arrays", False)):
        init_array_report = wb.run_init_arrays()
    if bool(args.get("run_jni_onload", False)):
        jni_onload_report = wb.run_jni_onload(jni_callbacks=args.get("jni_callbacks"))
    return extra_bins_info, init_array_report, jni_onload_report


def _maybe_attach_android_jni_hint(
    res: dict[str, Any],
    *,
    wb: Arm64EmuWorkbench,
    args: dict[str, Any],
    call_vals: list[int],
    bridge: LiveBridge | None,
) -> None:
    """Attach an actionable hint when an Android run crashes on a live heap/MTE `JNIEnv*` in `x0`."""
    if res.get("completed") or res.get("hint"):
        return
    is_android = (
        (wb.bundle is not None and wb.bundle.platform == "android")
        or (bridge is not None and bridge.platform == "android")
        or (wb.img is not None and wb.img.fmt == "elf")
    )
    if not is_android:
        return
    raw_args = args.get("args") or ()
    passed_jni_env = any(
        isinstance(item, dict) and str(item.get("type") or "").strip().lower() == "jni_env"
        for item in raw_args
    )
    if passed_jni_env:
        return
    stop_reason = str(res.get("stopReason") or "")
    err_upper = str(res.get("error") or "").upper()
    sig_val = res.get("signal")
    has_fault_sc = any(
        isinstance(sc, dict) and sc.get("abi") == "fault"
        for sc in (res.get("syscalls") or ())
    )
    is_crash = (
        stop_reason in {"signal_crash", "uc_error"}
        or sig_val in {4, 11}
        or any(tok in err_upper for tok in ("SIGILL", "SIGSEGV", "EXITCODE=132", "EXITCODE=139", "INSN_INVALID", "UNMAPPED"))
        or has_fault_sc
    )
    if not is_crash:
        return
    entry_x0: int | None = None
    if call_vals:
        entry_x0 = int(call_vals[0])
    elif getattr(wb, "_bundle_raw_regs", None) and "x0" in wb._bundle_raw_regs:
        entry_x0 = int(wb._bundle_raw_regs["x0"])
    elif wb._bundle_regs and "x0" in wb._bundle_regs:
        entry_x0 = int(wb._bundle_regs["x0"])
    if entry_x0 is None or entry_x0 == 0 or entry_x0 == wb._jni_env_ptr:
        return
    clean_x0 = entry_x0 & 0x0000FFFFFFFFFFFF
    if _HEAP_BASE <= clean_x0 < _HEAP_BASE + _HEAP_SIZE:
        return
    looks_live_ptr = ((entry_x0 >> 56) != 0 and clean_x0 >= 0x10000) or (
        0x10000000 <= clean_x0 < 0x0000800000000000
    )
    if not looks_live_ptr:
        return
    hint_msg = (
        f"Android emulation crashed (SIGILL/SIGSEGV) while x0={hex(entry_x0)} looks like a live "
        "heap/MTE pointer (likely a live libart.so JNIEnv*). Pass `args: [{\"type\": \"jni_env\"}, ...]` "
        "to `vmp_emu_run` to route JNI calls through Unicorn's built-in JNIEnv HLE bridge instead of "
        "executing live libart.so code."
    )
    res["hint"] = hint_msg
    if isinstance(res.get("actionableError"), dict):
        res["actionableError"]["hint"] = hint_msg


def dispatch_vmp_tool(
    name: str,
    arguments: dict[str, Any],
    *,
    bridge: LiveBridge | None = None,
    session_manager: SessionManager | None = None,
) -> dict[str, Any]:
    """Execute one `vmp_*` tool and return a structured JSON-serializable dict."""
    args = dict(arguments or {})
    sm = session_manager or DEFAULT_SESSION_MANAGER

    if name == "vmp_analyze_binary":
        return {
            "ok": True,
            **analyze_binary_vmp(
                args["path"],
                use_cache=bool(args.get("use_cache", True)),
                cluster_interpreter=args.get("cluster_interpreter"),
                detail=bool(args.get("detail", False)),
            ),
        }

    if name == "vmp_disasm":
        return {
            "ok": True,
            **inspect_binary_vmp(
                args["path"],
                mode=str(args.get("mode") or "disasm"),
                target=args.get("target"),
                query=args.get("query"),
                xref_kind=str(args.get("xref_kind") or args.get("kind") or "all"),
                end_va=args.get("end_va"),
                count=int(args["count"]) if args.get("count") is not None else None,
                size=int(args.get("size", 256)),
                filter_text=args.get("filter"),
                limit=int(args["limit"]) if args.get("limit") is not None else None,
            ),
        }

    if name == "vmp_snapshot_for_emu":
        if bridge is None or bridge.read_mem is None:
            raise RuntimeError("vmp_snapshot_for_emu requires an online live device bridge")
        raw_regs = args.get("regs") or {}
        norm_regs = {str(k).lower(): (int(v, 0) if isinstance(v, str) else int(v)) for k, v in raw_regs.items()}
        img_base_raw = args.get("image_base", 0x1_0000_0000)
        img_base = int(img_base_raw, 0) if isinstance(img_base_raw, str) else int(img_base_raw)
        extras: list[tuple[int, int, str]] = []
        for item in args.get("extra_ranges") or []:
            va = int(item["va"], 0) if isinstance(item["va"], str) else int(item["va"])
            extras.append((va, int(item["size"]), str(item.get("label") or "extra")))
        res = snapshot_bundle_via_reader(
            args["output_dir"],
            platform=bridge.platform,
            regs=norm_regs,
            read_mem=bridge.read_mem,
            image_path=args.get("image_path"),
            image_base=img_base,
            stack_bytes=int(args.get("stack_bytes", 32768)),
            pointer_window_bytes=int(args.get("pointer_window_bytes", 4096)),
            extra_ranges=extras,
            meta={"source": f"{bridge.platform}-mcp-snapshot"},
            restore_patches=args.get("restore_patches"),
            live_symbols=args.get("live_symbols"),
            hit_buffers=args.get("hit_buffers"),
            stack_hex=args.get("stack_hex"),
            stack_addr=args.get("stack_addr"),
        )
        consistency_note = (
            "Live memory segments are read at snapshot time while `regs` come from the caller's "
            "breakpoint hit; capture the snapshot immediately upon hitting the breakpoint "
            "(or while the target process/thread is paused) if stack or heap buffers mutate rapidly."
        )
        cap_errs = (res.get("meta") or {}).get("captureErrors") or []
        if res.get("segmentCount", 0) == 0 and cap_errs:
            return {
                "ok": False,
                "error": f"all {len(cap_errs)} requested live memory range(s) failed to read (see meta.captureErrors)",
                "consistencyNote": consistency_note,
                **res,
            }
        return {"ok": True, "consistencyNote": consistency_note, **res}

    if name == "vmp_emu_run":
        binary = args.get("binary")
        bundle = args.get("bundle")
        session_id = str(args["session_id"]).strip() if args.get("session_id") else None
        save_ckpt_id = str(args["save_checkpoint_id"]).strip() if args.get("save_checkpoint_id") else None
        resume_ckpt_id = str(args["resume_checkpoint_id"]).strip() if args.get("resume_checkpoint_id") else None
        close_session = bool(args.get("close_session", False))
        use_native = bool(args.get("use_native", True))
        include_diag = bool(args.get("include_diagnostics", False))

        use_lazy = bool(args.get("lazy_live_fetch", False))
        fetcher = bridge.read_mem if (use_lazy and bridge is not None) else None
        rpc_fn = bridge.rpc_call if bridge is not None else None

        reused_session = False
        extra_bins_info: list[dict[str, Any]] = []
        init_array_report: dict[str, Any] | None = None
        jni_onload_report: dict[str, Any] | None = None

        if session_id and sm.get(session_id) is not None:
            wb = sm.get(session_id)
            assert wb is not None
            reused_session = True
            if fetcher is not None:
                wb._page_fetcher = fetcher
            if rpc_fn is not None:
                wb._live_rpc_call = rpc_fn
            if "tracer_pid" in args:
                wb.tracer_pid = int(args["tracer_pid"])
            if "fixed_time_sec" in args:
                wb.fixed_time_sec = int(args["fixed_time_sec"])
            if isinstance(args.get("system_properties"), dict):
                wb.android_properties.update(args["system_properties"])
            if isinstance(args.get("vfs_mounts"), dict):
                for gpath, val in args["vfs_mounts"].items():
                    if isinstance(val, str) and Path(val).expanduser().is_dir():
                        wb.vfs.mount_dir(str(gpath), val)
                    else:
                        wb.vfs.mount_file(str(gpath), str(val))
            if isinstance(args.get("objc_mocks"), dict):
                for k, v in args["objc_mocks"].items():
                    cls_n, _, sel_n = str(k).partition(".")
                    if sel_n:
                        wb.objc.mock_selector(cls_n, sel_n, v)
            if args.get("jni_callbacks"):
                wb.setup_jni_env(args["jni_callbacks"])
            if isinstance(args.get("external_stubs"), dict):
                for sname, sspec in args["external_stubs"].items():
                    if isinstance(sspec, dict):
                        wb.register_external_stub(str(sname), sspec)
            if isinstance(args.get("restore_patches"), list) and args["restore_patches"]:
                wb.register_restore_patches(args["restore_patches"])
            if isinstance(args.get("live_symbols"), dict) and args["live_symbols"]:
                wb.bind_live_symbols(args["live_symbols"])
            patch = args.get("patch_hex")
            if isinstance(patch, dict) and patch.get("target") is not None and patch.get("hex"):
                wb.patch_bytes(patch["target"], bytes.fromhex(str(patch["hex"])))
        else:
            if not binary and not bundle:
                raise ValueError("vmp_emu_run requires at least one of `binary`, `bundle`, or an active `session_id`")
            wb = Arm64EmuWorkbench(
                None if bundle else binary,
                platform=(bridge.platform if (bridge is not None and bridge.platform != "generic") else None),
                tracer_pid=int(args.get("tracer_pid", 0)),
                fixed_time_sec=int(args.get("fixed_time_sec", 1798300000)),
                page_fetcher=fetcher,
                max_lazy_pages=int(args.get("max_lazy_pages", 2048)),
                rpc_call=rpc_fn,
            )
            extra_bins_info, init_array_report, jni_onload_report = _configure_workbench_env(wb, args, bridge=bridge)
            if session_id:
                sm.put(session_id, wb)

        if resume_ckpt_id:
            if not session_id:
                raise ValueError("resume_checkpoint_id requires `session_id`")
            sm.restore_checkpoint(session_id, resume_ckpt_id)

        backend_used = "python-unicorn"
        native_fallback_reason: str | None = None
        inbufs: list[tuple[int, int, int]] = []
        call_vals, outbufs = _materialize_args(wb, args.get("args"), inbufs_out=inbufs)
        if bool(args.get("locate_io", False)):
            w_in: list[Any] = list(args.get("watch_input_ranges") or [])
            if not w_in:
                w_in = [{"va": ptr, "size": sz, "label": f"arg[{idx}]"} for idx, ptr, sz in inbufs]
            w_out: list[Any] = list(args.get("watch_output_ranges") or [])
            if not w_out:
                w_out = [{"va": ptr, "size": sz, "label": f"outbuf[{idx}]"} for idx, ptr, sz in outbufs]
            loc_res = wb.locate_io_window(
                args["symbol"],
                call_vals,
                input_ranges=w_in,
                output_ranges=w_out,
                chunk_insns=int(args.get("chunk_insns", 1_000_000)),
                max_insns=int(args.get("max_insns", 200_000_000)),
            )
            if outbufs:
                loc_res["outbufs"] = [
                    {"argIndex": idx, "size": sz, "hex": bytes(wb.uc.mem_read(ptr, sz)).hex()}
                    for idx, ptr, sz in outbufs
                ]
            if extra_bins_info:
                loc_res["extraBinaries"] = extra_bins_info
            if init_array_report is not None:
                loc_res["initArrays"] = init_array_report
            if jni_onload_report is not None:
                loc_res["jniOnLoad"] = jni_onload_report
            if include_diag or "error" in loc_res:
                loc_res["diagnostics"] = collect_runtime_diagnostics()
            return {"ok": "error" not in loc_res, "mode": "locate_io", "backend": backend_used, **loc_res}
        replay_spec = args.get("replay_boundaries")
        replay_list: list[dict[str, Any]] | None = None
        if replay_spec is True:
            if wb.bundle is None:
                raise ValueError("replay_boundaries=true requires `bundle` with saved boundaries.json")
            replay_list = wb.bundle.load_boundaries()
        elif isinstance(replay_spec, str) and replay_spec.strip():
            raw_b = json.loads(Path(replay_spec).expanduser().read_text(encoding="utf-8"))
            replay_list = raw_b.get("boundaries", []) if isinstance(raw_b, dict) else list(raw_b)

        trace_mode = str(args.get("trace_mode") or "full")
        want_trace = (
            bool(args.get("record_trace", False))
            or bool(args.get("trace_out"))
            or trace_mode in {"edge", "dispatcher", "heatmap"}
            or bool(args.get("export_tracedb_dir"))
        )

        # Zero-fallback hybrid native execution via Rust `dh_vmp_native` (`set_syscall_handler` +
        # `set_stub_handler`): executes commercial SOs with `svc #0/#0x80`, VirtualFS, `__system_property_get`,
        # `mmap`/`munmap`, `JNIEnv`, `ObjcRuntime`, and user hot-patches at 100+ MIPS inside Rust!
        # Falls back to pure-Python Unicorn ONLY on unrecoverable native errors or missing DLL.
        native_eligible = (
            use_native
            and get_native_status().get("available")
            and not args.get("hook_pcs")
            and int(args.get("checkpoint_seq", 0)) == 0
            and int(args.get("skip_insns", 0)) == 0
            and not args.get("trace_out")
            and not args.get("export_tracedb_dir")
        )
        want_native_l1 = native_eligible and trace_mode == "heatmap"
        want_native_l0 = (
            native_eligible
            and not want_trace
            and not bool(args.get("record_mem", False))
            and trace_mode == "full"
        )
        want_export_dhbox = bool(args.get("export_dhbox_dir"))
        want_record_boundaries = bool(args.get("record_boundaries", False)) or want_export_dhbox

        def _maybe_export_dhbox(target_res: dict[str, Any]) -> None:
            if not want_export_dhbox:
                return
            from .dhbox import DhBox

            box = DhBox.from_workbench(
                wb,
                args["export_dhbox_dir"],
                target_symbol=args["symbol"],
                default_args=args.get("args"),
            )
            exp_info: dict[str, Any] = {
                "dhboxDir": str(box.root),
                "schemaVersion": box.schema_version,
                "recordedJniMocks": len(box.env.get("jniMocks") or {}),
                "recordedObjcMocks": len(box.env.get("objcMocks") or {}),
                "vfsFiles": len(box.vfs_files),
            }
            if args.get("export_harness_py"):
                hp = box.export_blackbox_harness(args["export_harness_py"])
                exp_info["harnessPy"] = str(hp)
            target_res["exportedDhBox"] = exp_info

        va_space = str(args.get("va_space") or "auto")
        if want_native_l1 or want_native_l0:
            prev_rec_b = wb._record_boundaries
            prev_rep_b = wb._replay_boundaries
            prev_rep_c = wb._replay_cursor
            prev_rep_s = wb._replay_stats
            wb._boundary_events = []
            wb._record_boundaries = want_record_boundaries
            wb._replay_boundaries = (
                [ev for ev in replay_list if wb._is_replayable_boundary_event(ev)]
                if replay_list is not None
                else None
            )
            wb._replay_cursor = 0
            wb._replay_stats = {"matched": 0, "missed": 0, "skipped": 0}
            try:
                if want_native_l1:
                    handled_nat, nat_res, fb_reason = run_native_heatmap_from_workbench(
                        wb,
                        args["symbol"],
                        call_vals,
                        max_insns=int(args.get("max_insns", 25_000_000)),
                        phase_bucket_insns=int(args.get("phase_bucket_insns", 1_000_000)),
                        outbufs=outbufs,
                        scan_aes_schedules=bool(args.get("scan_aes_schedules", True)),
                        va_space=va_space,
                    )
                else:
                    handled_nat, nat_res, fb_reason = run_native_l0_from_workbench(
                        wb,
                        args["symbol"],
                        call_vals,
                        max_insns=int(args.get("max_insns", 25_000_000)),
                        outbufs=outbufs,
                        scan_aes_schedules=bool(args.get("scan_aes_schedules", True)),
                        enable_threading=args.get("enable_threading"),
                        thread_quantum_insns=int(args.get("thread_quantum_insns", 20_000)),
                        va_space=va_space,
                    )
                if handled_nat and nat_res is not None:
                    if wb._last_va_space_warning:
                        nat_res["vaSpaceWarning"] = wb._last_va_space_warning
                    if args.get("record_boundaries"):
                        b_list = list(wb._boundary_events)
                        if wb.bundle is not None and b_list:
                            wb.bundle.save_boundaries(b_list)
                        if len(b_list) > 128:
                            nat_res["boundariesTotal"] = len(b_list)
                            nat_res["boundariesTruncated"] = True
                            nat_res["boundaries"] = b_list[:128]
                        else:
                            nat_res["boundaries"] = b_list
                    if wb._replay_boundaries is not None:
                        nat_res["boundaryReplay"] = dict(wb._replay_stats)
                    if extra_bins_info:
                        nat_res["extraBinaries"] = extra_bins_info
                    if init_array_report is not None:
                        nat_res["initArrays"] = init_array_report
                    if jni_onload_report is not None:
                        nat_res["jniOnLoad"] = jni_onload_report
                    if session_id:
                        nat_res["sessionId"] = session_id
                        nat_res["sessionReused"] = reused_session
                        if save_ckpt_id:
                            nat_res["savedCheckpoint"] = sm.save_checkpoint(session_id, save_ckpt_id)
                        if resume_ckpt_id:
                            nat_res["resumedCheckpointId"] = resume_ckpt_id
                        if close_session:
                            nat_res["sessionClosed"] = sm.close(session_id)
                    if include_diag or "error" in nat_res or nat_res.get("stopReason") == "signal_crash":
                        nat_res["diagnostics"] = collect_runtime_diagnostics()
                    _maybe_attach_android_jni_hint(nat_res, wb=wb, args=args, call_vals=call_vals, bridge=bridge)
                    _maybe_export_dhbox(nat_res)
                    ok_flag = ("error" not in nat_res) and (nat_res.get("stopReason") != "signal_crash")
                    return {"ok": ok_flag, **nat_res}
                native_fallback_reason = fb_reason
            finally:
                wb._record_boundaries = prev_rec_b
                wb._replay_boundaries = prev_rep_b
                wb._replay_cursor = prev_rep_c
                wb._replay_stats = prev_rep_s
        res = wb.run_call(
            args["symbol"],
            call_vals,
            max_insns=int(args.get("max_insns", 25_000_000)),
            record_trace=want_trace,
            record_mem=bool(args.get("record_mem", False)),
            trace_mode=trace_mode,
            dispatcher_pcs=args.get("dispatcher_pcs"),
            vpc_reg=args.get("vpc_reg"),
            fold_loops=bool(args.get("fold_loops", False)),
            fold_loop_keep_iters=int(args.get("fold_loop_keep_iters", 2)),
            checkpoint_seq=int(args.get("checkpoint_seq", 0)),
            phase_bucket_insns=int(args.get("phase_bucket_insns", 1_000_000)),
            record_boundaries=want_record_boundaries,
            enable_threading=args.get("enable_threading"),
            thread_quantum_insns=int(args.get("thread_quantum_insns", 20_000)),
            replay_boundaries=replay_list,
            scan_aes_schedules=bool(args.get("scan_aes_schedules", True)),
            max_trace_rows=int(args.get("max_trace_rows", 262144)),
            skip_insns=int(args.get("skip_insns", 0)),
            count_insns=True,
            hook_pcs=args.get("hook_pcs"),
            va_space=va_space,
        )
        trace_rows = res.pop("traceRows", [])
        if args.get("record_boundaries") and wb.bundle is not None and res.get("boundaries"):
            wb.bundle.save_boundaries(res["boundaries"])
        if args.get("trace_out"):
            out_p = Path(args["trace_out"]).resolve()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            with out_p.open("w", encoding="utf-8") as fh:
                for row in trace_rows:
                    fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            res["traceOut"] = str(out_p)
            res["traceRowCount"] = len(trace_rows)
            if not trace_rows:
                res["traceWarning"] = (
                    f"0 trace rows captured (trace_mode={trace_mode!r}, stopReason={res.get('stopReason')!r}); "
                    "wrote empty trace_out file. Verify dispatcher_pcs or use trace_mode='edge'/'full'."
                )
        elif trace_rows:
            res["traceRowCount"] = len(trace_rows)
            res["tracePreview"] = trace_rows[:24]
            res["traceHint"] = "Pass trace_out='/path/to/trace.jsonl' to persist all rows for vmp_analyze_trace."
        # Bound inline boundaries / hookHits to prevent MCP token blowup
        if isinstance(res.get("boundaries"), list) and len(res["boundaries"]) > 128:
            res["boundariesTotal"] = len(res["boundaries"])
            res["boundariesTruncated"] = True
            res["boundaries"] = res["boundaries"][:128]
        if isinstance(res.get("hookHits"), list) and len(res["hookHits"]) > 128:
            res["hookHitsTotal"] = len(res["hookHits"])
            res["hookHitsTruncated"] = True
            res["hookHits"] = res["hookHits"][:128]
        if args.get("export_tracedb_dir") and trace_rows:
            loadable_segs = (
                [s for s in wb.img.segments if s.memsz > 0 and s.name != "__PAGEZERO" and (s.filesz > 0 or s.readable or s.writable or s.executable)]
                if wb.img is not None
                else []
            )
            mod_lo = min((s.vaddr + wb.image_slide for s in loadable_segs), default=0)
            mod_hi = max((s.vaddr + s.memsz + wb.image_slide for s in loadable_segs), default=0)
            res["traceDb"] = export_tracedb(
                trace_rows,
                args["export_tracedb_dir"],
                module_base=mod_lo,
                module_end=mod_hi,
            )
        if outbufs:
            res["outbufs"] = [
                {"argIndex": idx, "size": sz, "hex": bytes(wb.uc.mem_read(ptr, sz)).hex()}
                for idx, ptr, sz in outbufs
            ]
        if extra_bins_info:
            res["extraBinaries"] = extra_bins_info
        if init_array_report is not None:
            res["initArrays"] = init_array_report
        if jni_onload_report is not None:
            res["jniOnLoad"] = jni_onload_report
        res["backend"] = backend_used
        res["nativeAccelerated"] = False
        res["nativeFallback"] = bool(native_fallback_reason)
        if native_fallback_reason:
            res["nativeFallbackReason"] = native_fallback_reason
        if session_id:
            res["sessionId"] = session_id
            res["sessionReused"] = reused_session
            if save_ckpt_id:
                res["savedCheckpoint"] = sm.save_checkpoint(session_id, save_ckpt_id)
            if resume_ckpt_id:
                res["resumedCheckpointId"] = resume_ckpt_id
            if close_session:
                res["sessionClosed"] = sm.close(session_id)
        if include_diag or "error" in res or res.get("stopReason") == "signal_crash":
            res["diagnostics"] = collect_runtime_diagnostics()
        _maybe_attach_android_jni_hint(res, wb=wb, args=args, call_vals=call_vals, bridge=bridge)
        _maybe_export_dhbox(res)
        return {"ok": ("error" not in res) and (res.get("stopReason") != "signal_crash"), **res}

    if name == "vmp_emu_dispatch":
        mode = str(args.get("mode") or "dispatch")
        if mode == "deflatten":
            if not args.get("binary"):
                raise ValueError("vmp_emu_dispatch(mode='deflatten') requires `binary`")
            rep = deflatten_cff_function(
                args["binary"],
                args["symbol"],
                dispatcher_pc=args.get("dispatch_pc"),
                max_func_bytes=int(args.get("max_func_bytes", 65536)),
                max_blocks=int(args.get("max_blocks", 512)),
                max_explored_states=int(args.get("max_explored_states", 128)),
                out_dir=args.get("out_dir"),
            )
            return {"ok": True, "mode": mode, **rep}
        if args.get("dispatch_pc") is None:
            raise ValueError("vmp_emu_dispatch(mode='dispatch') requires `dispatch_pc`")
        bundle = args.get("bundle")
        binary = args.get("binary")
        if not binary and not bundle:
            raise ValueError("vmp_emu_dispatch requires at least one of `binary` or `bundle`")
        use_lazy_d = bool(args.get("lazy_live_fetch", False))
        fetcher_d = bridge.read_mem if (use_lazy_d and bridge is not None) else None
        rpc_d = bridge.rpc_call if bridge is not None else None
        wb = Arm64EmuWorkbench(
            None if bundle else binary,
            platform=(bridge.platform if (bridge is not None and bridge.platform != "generic") else None),
            page_fetcher=fetcher_d,
            max_lazy_pages=int(args.get("max_lazy_pages", 2048)),
            rpc_call=rpc_d,
        )
        if bundle:
            wb.load_snapshot_bundle(bundle, binary_override=binary)
        call_vals, _ = _materialize_args(wb, args.get("args"))
        res = wb.trace_dispatch(
            args["symbol"],
            call_vals,
            dispatch_pc=args["dispatch_pc"],
            opcode_inject_pc=args.get("opcode_inject_pc"),
            target_reg=args.get("target_reg"),
            opcode_reg=args.get("opcode_reg"),
            probe_opcodes=bool(args.get("probe_opcodes", False)),
            probe_range=int(args.get("probe_range", 256)),
            max_insns=int(args.get("max_insns", 20_000_000)),
        )
        return {"ok": "error" not in res, "mode": mode, **res}

    if name == "vmp_emu_diff":
        if not args.get("binary") and not args.get("bundle"):
            raise ValueError("vmp_emu_diff requires at least one of `binary` or `bundle`")
        out_idx_opt = args.get("out_arg_index")

        def _make_wb() -> Arm64EmuWorkbench:
            wb_d = Arm64EmuWorkbench(
                None if args.get("bundle") else args["binary"],
                tracer_pid=int(args.get("tracer_pid", 0)),
                rpc_call=bridge.rpc_call if bridge is not None else None,
            )
            _configure_workbench_env(wb_d, args, bridge=bridge)
            return wb_d

        def _make_setup(raw_spec: list[Any]):
            def _setup(wb: Arm64EmuWorkbench):
                vals, outbufs = _materialize_args(wb, raw_spec)
                chosen = None
                if out_idx_opt is not None:
                    chosen = next((b for b in outbufs if b[0] == int(out_idx_opt)), None)
                elif outbufs:
                    chosen = outbufs[-1]
                if chosen is not None:
                    _, ptr, sz = chosen
                    return vals, (lambda w, p=ptr, s=sz: bytes(w.uc.mem_read(p, s)))
                return vals, (lambda _w: b"")
            return _setup

        res = Arm64EmuWorkbench.diff_calls(
            args.get("binary"),
            args["symbol"],
            _make_setup(args["args_a"]),
            _make_setup(args["args_b"]),
            max_insns=int(args.get("max_insns", 2_000_000)),
            wb_factory=_make_wb,
        )
        return {"ok": True, **res}

    if name == "vmp_analyze_trace":
        mode = str(args.get("mode") or "vmp")
        if mode != "decompile_native" and not args.get("path"):
            raise ValueError(f"vmp_analyze_trace(mode={mode!r}) requires `path`")
        max_scan = int(args.get("max_scan", 2_000_000 if mode in {"vmp", "profile", "export_tracedb"} else 16384))
        if mode == "profile":
            prof_base = args.get("image_base")
            if not prof_base:
                prof_base = args.get("module_base", 0)
            out = profile_vm_architecture(
                args["path"],
                binary_path=args.get("binary"),
                image_base=prof_base,
                max_handlers=int(args.get("max_handlers", 64)),
                max_rows=max_scan,
            )
            max_pl = int(args.get("max_pseudo_lines", 160))
            if isinstance(out.get("virtualPseudoC"), str) and out["virtualPseudoC"]:
                plines = out["virtualPseudoC"].splitlines()
                if len(plines) > max_pl:
                    out["virtualPseudoCTotalLines"] = len(plines)
                    out["virtualPseudoCTruncated"] = True
                    out["virtualPseudoC"] = "\n".join(plines[:max_pl]) + f"\n// ... ({len(plines) - max_pl} more lines; pass max_pseudo_lines={len(plines)} to view all)"
            return {"ok": True, "mode": mode, **out}
        if mode == "export_tracedb":
            if not args.get("out_dir"):
                raise ValueError("mode='export_tracedb' requires out_dir")
            out = export_tracedb(
                args["path"],
                args["out_dir"],
                module_base=args.get("module_base", 0),
                module_end=args.get("module_end", 0),
                max_rows=max_scan,
            )
            return {"ok": True, "mode": mode, **out}
        if mode == "merge_tracedb":
            if not args.get("out_dir"):
                raise ValueError("mode='merge_tracedb' requires out_dir")
            extra_dirs = list(args.get("other_paths") or [])
            if args.get("other_path"):
                extra_dirs.append(args["other_path"])
            out = merge_tracedbs([args["path"], *extra_dirs], args["out_dir"])
            return {"ok": True, "mode": mode, **out}
        if mode == "decompile_native":
            dec_out = run_native_decompile_from_tracedb(
                args.get("path"),
                binary=args.get("binary"),
                symbol=args.get("symbol"),
                code_bytes_hex=args.get("code_bytes_hex"),
                entry_va=args.get("entry_va"),
                image_base=args.get("image_base", 0),
                name=args.get("name"),
                param_count=int(args.get("param_count", 4)),
                sample_args=args.get("sample_args"),
                buffer_specs=args.get("buffer_specs"),
                known_symbols=args.get("known_symbols"),
                max_steps=int(args.get("max_steps", 500_000)),
                max_nodes=int(args.get("max_nodes", 500_000)),
                verify_vectors=int(args.get("verify_vectors", 20)),
                max_scan=max_scan,
                run_init_arrays=bool(args.get("run_init_arrays", False)),
            )
            if args.get("emit_python_path") and dec_out.get("pythonCode"):
                py_p = Path(args["emit_python_path"]).expanduser().resolve()
                py_p.parent.mkdir(parents=True, exist_ok=True)
                py_p.write_text(str(dec_out["pythonCode"]), encoding="utf-8")
                dec_out["emittedPythonPath"] = str(py_p)
            return dec_out
        if not args.get("path"):
            raise ValueError(f"vmp_analyze_trace(mode={mode!r}) requires `path`")
        rows = load_trace_file(args["path"], max_rows=max_scan)
        if mode == "vmp":
            vmp_base = args.get("module_base")
            if not vmp_base:
                vmp_base = args.get("image_base", 0)
            out = analyze_vmp_rows(
                rows,
                max_preview=int(args.get("max_preview", 64)),
                binary_path=args.get("binary"),
                module_base=vmp_base,
            )
        elif mode == "lift":
            out = lift_trace_slice(
                rows,
                register=args.get("register"),
                mem_addr=args.get("mem_addr"),
                mem_size=int(args.get("mem_size", 8)),
                before_seq=args.get("before_seq"),
                max_scan=max_scan,
                include_address_deps=bool(args.get("include_address_deps", False)),
                track_simd=bool(args.get("track_simd", False)),
            )
        elif mode == "slice":
            out = slice_trace_rows(
                rows,
                register=args.get("register"),
                mem_addr=args.get("mem_addr"),
                mem_size=int(args.get("mem_size", 8)),
                before_seq=args.get("before_seq"),
                max_scan=max_scan,
                include_address_deps=bool(args.get("include_address_deps", False)),
                track_simd=bool(args.get("track_simd", False)),
            )
        elif mode == "diff":
            if not args.get("other_path"):
                raise ValueError("mode='diff' requires other_path")
            other_rows = load_trace_file(args["other_path"], max_rows=max_scan)
            out = diff_trace_rows(rows, other_rows)
        else:
            raise ValueError(f"unknown trace analysis mode: {mode!r}")
        return {"ok": True, "mode": mode, **out}

    if name == "vmp_probe_crypto":
        payload = bytes.fromhex(str(args["payload_hex"]))
        ts = int(args.get("ts", 1798300000))
        nonce = int(args.get("nonce", 0x11223344))
        dev = str(args.get("device_id") or "probe_dev")
        out_sz = int(args.get("out_size", 32))
        arg_tpl = args.get("arg_template")
        probe_max_insns = int(args.get("max_insns", 3_000_000))
        stage_start_seq = int(args.get("start_after_seq", 0))
        dfa_state_offset = args.get("dfa_state_offset")
        inplace_off = int(dfa_state_offset) if (dfa_state_offset is not None and int(dfa_state_offset) >= 0) else None
        res = Arm64EmuWorkbench.probe_crypto_oracle(
            args["binary"],
            args["symbol"],
            payload,
            lambda wb, p: _templated_sign_call(wb, arg_tpl, p, ts, nonce, dev, out_sz, inplace_out_offset=inplace_off),
            max_probe_bytes=int(args.get("max_probe_bytes", 16)),
            max_insns=probe_max_insns,
            run_init_arrays=bool(args.get("run_init_arrays", False)),
            run_jni_onload=bool(args.get("run_jni_onload", False)),
        )
        if bool(args.get("probe_extra_args", True)):
            base_out = bytes.fromhex(res["baseOutputHex"])
            extra: dict[str, Any] = {}
            mut_dev = (("X" if not dev.startswith("X") else "Y") + dev[1:]) if dev else "X"
            cases = [
                ("ts_plus_1", ts + 1, nonce, dev, 0),
                ("nonce_xor_1", ts, nonce ^ 1, dev, 0),
                ("device_id_flip", ts, nonce, mut_dev, 0),
                ("tracer_pid_4242", ts, nonce, dev, 4242),
            ]
            wb_e = Arm64EmuWorkbench(args["binary"], tracer_pid=0)
            if bool(args.get("run_init_arrays", False)):
                wb_e.run_init_arrays()
            if bool(args.get("run_jni_onload", False)):
                wb_e.run_jni_onload()
            clean_e = wb_e.capture_clean_state()
            for label, c_ts, c_nonce, c_dev, c_tpid in cases:
                wb_e.restore_clean_state(clean_e)
                wb_e.tracer_pid = c_tpid
                c_args, c_read = _templated_sign_call(wb_e, arg_tpl, payload, c_ts, c_nonce, c_dev, out_sz, inplace_out_offset=inplace_off)
                wb_e.run_call(args["symbol"], c_args, max_insns=probe_max_insns, scan_aes_schedules=False)
                c_out = c_read(wb_e)
                diff_pos = [j for j in range(min(len(base_out), len(c_out))) if base_out[j] != c_out[j]]
                bit_flips = sum((base_out[j] ^ c_out[j]).bit_count() for j in diff_pos)
                extra[label] = {
                    "changedOutBytes": len(diff_pos),
                    "changedBitFlips": bit_flips,
                    "outputHex": c_out.hex(),
                }
            res["extraArgSensitivity"] = extra
            res["silentAntiTamperDetected"] = extra["tracer_pid_4242"]["changedOutBytes"] > 0

        want_stages = bool(args.get("probe_stages", True))
        want_tables = bool(args.get("detect_modified_tables", True))
        want_parallel_diff = bool(args.get("parallel_diff", False))
        if want_stages or want_tables or want_parallel_diff:
            wb_s = Arm64EmuWorkbench(args["binary"], tracer_pid=0)
            if bool(args.get("run_init_arrays", False)):
                wb_s.run_init_arrays()
            if bool(args.get("run_jni_onload", False)):
                wb_s.run_jni_onload()
            mut_dev_s = (("X" if not dev.startswith("X") else "Y") + dev[1:]) if dev else "X"
            parallel_done = False
            if (want_stages or want_parallel_diff) and want_parallel_diff and get_native_status().get("available") and stage_start_seq == 0:
                b_vals, _b_read, p_ptr, d_ptr, _o_ptr = _templated_sign_call_detailed(
                    wb_s, arg_tpl, payload, ts, nonce, dev, out_sz, inplace_out_offset=inplace_off
                )
                perturbed_specs: list[tuple[str, list[tuple[int, bytes]]]] = []
                if p_ptr is not None and len(payload) >= 1:
                    perturbed_specs.append(("payload_0", [(p_ptr, bytes([payload[0] ^ 0x01]))]))
                    if len(payload) >= 2:
                        perturbed_specs.append(("payload_last", [(p_ptr + len(payload) - 1, bytes([payload[-1] ^ 0x55]))]))
                    if len(payload) >= 16:
                        mid = len(payload) // 2
                        perturbed_specs.append(("payload_mid", [(p_ptr + mid, bytes([payload[mid] ^ 0xAA]))]))
                if d_ptr is not None and dev:
                    dev_raw = dev.encode("utf-8")
                    mut_raw = mut_dev_s.encode("utf-8")[: len(dev_raw)]
                    perturbed_specs.append(("device_id_flip", [(d_ptr, mut_raw)]))
                if perturbed_specs:
                    handled_pd, pd_rep, pd_err = run_native_parallel_diff_from_workbench(
                        wb_s,
                        args["symbol"],
                        b_vals,
                        base_patches=[],
                        perturbed=perturbed_specs,
                        max_insns=probe_max_insns,
                    )
                    if handled_pd and pd_rep is not None:
                        res["pipelineStages"] = pd_rep["stages"]
                        res["parallelDiff"] = pd_rep
                        res["nativeAccelerated"] = True
                        res["nativeBackend"] = "dh-vmp-native"
                        parallel_done = True
                        if want_tables:
                            res["cryptoTables"] = detect_modified_crypto_tables(wb_s)
                    elif pd_err:
                        res["parallelDiffFallbackReason"] = pd_err
            if not parallel_done and want_stages:
                mut_p0 = bytearray(payload)
                if mut_p0:
                    mut_p0[0] ^= 0x01
                stage_rep = probe_pipeline_stages(
                    wb_s,
                    args["symbol"],
                    lambda w: _templated_sign_call(w, arg_tpl, payload, ts, nonce, dev, out_sz, inplace_out_offset=inplace_off),
                    {
                        "payload_0": lambda w: _templated_sign_call(w, arg_tpl, bytes(mut_p0), ts, nonce, dev, out_sz, inplace_out_offset=inplace_off),
                        "ts_plus_1": lambda w: _templated_sign_call(w, arg_tpl, payload, ts + 1, nonce, dev, out_sz, inplace_out_offset=inplace_off),
                        "nonce_xor_1": lambda w: _templated_sign_call(w, arg_tpl, payload, ts, nonce ^ 1, dev, out_sz, inplace_out_offset=inplace_off),
                        "device_id_flip": lambda w: _templated_sign_call(w, arg_tpl, payload, ts, nonce, mut_dev_s, out_sz, inplace_out_offset=inplace_off),
                    },
                    max_insns=probe_max_insns,
                    start_after_seq=stage_start_seq,
                    include_modified_tables=want_tables,
                )
                res["pipelineStages"] = stage_rep["stages"]
                if "cryptoTables" in stage_rep:
                    res["cryptoTables"] = stage_rep["cryptoTables"]
            elif not parallel_done and want_tables:
                res["cryptoTables"] = detect_modified_crypto_tables(wb_s)

        if bool(args.get("run_dfa", False)):
            wb_d = Arm64EmuWorkbench(args["binary"], tracer_pid=0)
            if bool(args.get("run_init_arrays", False)):
                wb_d.run_init_arrays()
            if bool(args.get("run_jni_onload", False)):
                wb_d.run_jni_onload()
            d_vals, _d_read, p_ptr_d, _d_ptr_d, o_ptr_d = _templated_sign_call_detailed(
                wb_d, arg_tpl, payload, ts, nonce, dev, out_sz, inplace_out_offset=inplace_off
            )
            sp_frame = _STACK_BASE + _STACK_SIZE - 0x4000
            state_range_opt: tuple[int, int] | None = None
            if o_ptr_d is not None:
                if dfa_state_offset is not None:
                    off_i = int(dfa_state_offset)
                    if off_i < 0:
                        ct_addr = o_ptr_d
                        state_range_opt = (max(_STACK_BASE, sp_frame + off_i), sp_frame)
                    elif 0 <= off_i <= max(0, out_sz - 16):
                        ct_addr = o_ptr_d + off_i
                    else:
                        ct_addr = o_ptr_d
                        state_range_opt = (max(_STACK_BASE, sp_frame - off_i), sp_frame)
                else:
                    ct_addr = o_ptr_d
            elif p_ptr_d is not None:
                off_i = int(dfa_state_offset) if (dfa_state_offset is not None and int(dfa_state_offset) >= 0) else 0
                ct_addr = p_ptr_d + off_i
            else:
                raise ValueError("vmp_probe_crypto(run_dfa=True) requires an output or payload pointer buffer")

            known_pt = payload if len(payload) == 16 else None
            dfa_alg = str(args.get("dfa_alg") or "aes128")
            dfa_tpc = args.get("dfa_round_hook_pc") if args.get("dfa_round_hook_pc") is not None else args.get("dfa_fault_pc")
            handled_dfa, dfa_rep, dfa_err = run_native_dfa_from_workbench(
                wb_d,
                args["symbol"],
                d_vals,
                ct_addr,
                alg=dfa_alg,
                known_pt=known_pt,
                state_range=state_range_opt,
                target_pc=dfa_tpc,
                max_trials=int(args.get("dfa_max_trials", 256)),
                max_insns=probe_max_insns,
            )
            has_sbox_tables = bool((res.get("cryptoTables") or {}).get("sboxTables"))
            if not has_sbox_tables and "cryptoTables" not in res:
                try:
                    has_sbox_tables = bool(detect_modified_crypto_tables(args["binary"]).get("sboxTables"))
                except Exception:
                    has_sbox_tables = False
            if handled_dfa and dfa_rep is not None:
                if not dfa_rep.get("ok"):
                    raw_err = str(dfa_rep.get("error") or "")
                    faults_collected = int(dfa_rep.get("faultCiphertextsCollected") or dfa_rep.get("usableFaults") or 0)
                    if not has_sbox_tables and (
                        faults_collected == 0
                        or "UNMAPPED" in raw_err.upper()
                        or "unmapped" in raw_err.lower()
                    ):
                        dfa_rep = {
                            **dfa_rep,
                            "ok": False,
                            "reason": "no-whitebox-block-cipher-detected",
                            "hint": (
                                f"No AES/SM4 white-box S-box/round tables were detected and DFA did not collect usable "
                                f"fault ciphertexts ({raw_err or 'no fault ciphertexts'}). Verify the target implements "
                                f"a white-box {dfa_alg.upper()} block cipher and that `arg_template` matches its ABI."
                            ),
                        }
                    else:
                        dfa_rep = {
                            **dfa_rep,
                            "reason": dfa_rep.get("reason") or "dfa-execution-failed",
                            "hint": dfa_rep.get("hint") or (
                                f"White-box DFA ({dfa_alg}) failed ({raw_err or 'no key recovered'}). "
                                "Check `arg_template`, `dfa_state_offset`, or `dfa_fault_pc`."
                            ),
                        }
                res["dfa"] = dfa_rep
                res["nativeAccelerated"] = True
                res["nativeBackend"] = "dh-vmp-native"
            else:
                nat_avail = bool(get_native_status().get("available"))
                if not nat_avail:
                    res["dfa"] = {
                        "ok": False,
                        "reason": "native-backend-unavailable",
                        "error": dfa_err or "dh_vmp_native DFA unavailable",
                        "hint": (
                            "Build or install `dh_vmp_native` (`cargo build --release --manifest-path native/Cargo.toml`) "
                            "to enable parallel COW white-box DFA."
                        ),
                    }
                elif not has_sbox_tables:
                    res["dfa"] = {
                        "ok": False,
                        "reason": "no-whitebox-block-cipher-detected",
                        "error": dfa_err or "DFA failed before collecting fault ciphertexts",
                        "hint": (
                            f"No AES/SM4 white-box S-box/round tables were detected and DFA failed "
                            f"({dfa_err or 'unmapped/failed'}). Verify the target implements a white-box "
                            f"{dfa_alg.upper()} cipher and check `arg_template`."
                        ),
                    }
                else:
                    res["dfa"] = {
                        "ok": False,
                        "reason": "dfa-execution-failed",
                        "error": dfa_err or "dh_vmp_native DFA failed",
                        "hint": "Check `arg_template`, `dfa_state_offset`, or `dfa_fault_pc`.",
                    }
        return {"ok": True, **res}

    if name == "vmp_verify_oracle":
        binary = args.get("binary")
        bundle = args.get("bundle")
        if not binary and not bundle:
            raise ValueError("vmp_verify_oracle requires at least one of `binary` or `bundle`")
        symbol = args["symbol"]
        out_sz = int(args.get("out_size", 32))
        count = int(args.get("count", 100))
        seed = int(args.get("seed", 20261227))
        arg_tpl = args.get("arg_template")
        preserve_state = bool(args.get("preserve_state", False))
        if args.get("use_live_oracle") and (bridge is None or bridge.live_oracle is None):
            raise RuntimeError("use_live_oracle=True was requested, but the active host bridge has no live_oracle wired")
        candidate = load_python_candidate(args["candidate_script"], args["candidate_func"])
        vectors = generate_test_vectors(count, seed=seed)

        # Reusable Unicorn instance with full parity config (bundle/extra_binaries/init_arrays/jni_onload/stubs/tracer_pid)
        wb = Arm64EmuWorkbench(
            None if bundle else binary,
            tracer_pid=int(args.get("tracer_pid", 0)),
            rpc_call=bridge.rpc_call if bridge is not None else None,
        )
        _configure_workbench_env(wb, args, bridge=bridge)
        clean_snap = wb.capture_clean_state() if not preserve_state else None

        def _emu_oracle(payload: bytes, ts: int, nonce: int, dev: str) -> bytes:
            if clean_snap is not None:
                wb.restore_clean_state(clean_snap)
            call_args, reader = _templated_sign_call(wb, arg_tpl, payload, ts, nonce, dev, out_sz)
            run_res = wb.run_call(symbol, call_args, max_insns=5_000_000, scan_aes_schedules=False)
            out = reader(wb)
            if not run_res.get("completed"):
                raise RuntimeError(f"Unicorn oracle did not complete ({run_res.get('stopReason')}, error={run_res.get('error')})")
            return out

        sec_oracle = bridge.live_oracle if (args.get("use_live_oracle") and bridge is not None) else None
        res = verify_oracle_parity(
            candidate,
            _emu_oracle,
            vectors,
            secondary_oracle_fn=sec_oracle,
            secondary_label=f"{bridge.platform}-live" if bridge else "live",
        )
        return res

    raise ValueError(f"unknown vmp tool: {name!r}")
