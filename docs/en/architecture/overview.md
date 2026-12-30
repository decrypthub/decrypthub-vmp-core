# System Architecture & 18-Module Map

**English** | [简体中文](../../zh-CN/architecture/overview.md) · [English Index](../README.md)

`decrypthub-vmp-core` is designed as a **layered, platform-agnostic PC-side analysis core** shared by AndroidDecryptHub (ADH) and IOSDecryptHub (IDH). This document details the four-stage analysis pipeline, the exact dependency graph across all 18 modules, the emulator virtual address space layout, and the strict architectural boundaries that keep Android and iOS cleanly decoupled.

---

## Four-Stage Closed-Loop Pipeline

```mermaid
flowchart TD
    subgraph Stage1["Stage 1 · Static Triage & Indexing"]
        BL["binary_loader.py\nELF64 / Mach-O 64 · Relocations · PAC · CFString"]
        BV["binary_vmp.py\nx30/br Dispatchers · Crypto/LUT · SQLite Cache"]
        AS["aes_scanner.py\nAES-128/192/256 · SM4 · ChaCha20"]
        BL --> BV
    end

    subgraph Stage2["Stage 2 · Hybrid Emulation Workbench"]
        EB["emu_bundle.py\nemu_bundle/ v1 Snapshot · Lazy Page Cache"]
        EJ["emu_jni.py\n232-Slot JNIEnv Mixin"]
        ES["emu_stubs.py\nHeap/mmap · libc/C++/pthread · svc #0/#0x80"]
        EW["emu_workbench.py\nArm64EmuWorkbench (UC_CPU_ARM64_MAX)"]
        AS --> ES
        AS --> EW
        BL --> ES
        BV --> EW
        EB --> EW
        EJ --> EW
        ES --> EW
    end

    subgraph Stage3["Stage 3 · Trace Analysis & Symbolic Devirtualization"]
        TI["trace_io.py\nARM64 Canonicalizer · Streaming JSONL"]
        TS["trace_slicer.py\nMemory + SIMD Backward Taint · Diff"]
        TD["tracedb.py\nTraceDB v6-compat · Merger · IDA/Ghidra"]
        SE["ssa_expr.py\nSSA AST · w32 Zero-Ext · OLLVM MBA · CSE"]
        VL["vm_handler_lifter.py\nPrelude Bitfield Decoder · Handler Lifter"]
        VD["vm_devirt.py\nVirtual CFG · Opcode Recovery · Pseudo-C"]
        TA["trace_analysis.py\nOrchestrator · VMP Folding · Public Facade"]
        TI --> TS
        TI --> TD
        TI --> TA
        TS --> SE
        SE --> VL
        VL --> VD
        VD --> TA
        TD --> TA
        TS --> TA
    end

    subgraph Stage4["Stage 4 · Verification & MCP Interface"]
        OV["oracle_verifier.py\nN-Vector Byte-for-Byte Parity Verifier"]
        MT["mcp_tools.py\n9 vmp_* Tools · LiveBridge · Platform Isolation"]
        SS["stdio_server.py\nStandalone Offline MCP Server"]
        BV --> MT
        EB --> MT
        EW --> MT
        TA --> MT
        OV --> MT
        MT --> SS
    end
```

---

## Complete 18-Module Inventory

| Layer | Module | Responsibility |
| --- | --- | --- |
| **Package Entry** | `__init__.py` | Re-exports stable public API (`__all__`) and `__version__` (must match `pyproject.toml`). |
| **Stage 1 · Static** | `binary_loader.py` | Unified ELF64 & Mach-O 64 loader (`Segment`, `Section`, `LoadedImage`), `SHT_RELR`/`DT_RELR`, Android `APS2`, `R_AARCH64_IRELATIVE`, stripped `PT_DYNAMIC`, Mach-O `LC_DYLD_CHAINED_FIXUPS` (`ptr_fmt=9/12`), `LC_DYLD_INFO_ONLY`, `strip_arm64_pac`, `index_macho_cfstrings`, Linux & Darwin ARM64 syscall tables. |
| **Stage 1 · Static** | `binary_vmp.py` | `BinaryIndexCache` (SQLite), `x30` inline jump-table detection & BFS devirtualization, copied-LR & indirect `br`/`braa` scanner, ARMv8 crypto clusters, crypto constants, 8 KB–512 KB white-box LUT entropy scanner, interpreter callsite clustering, `inspect_binary_vmp` (`vmp_disasm`). |
| **Stage 1 · Static** | `aes_scanner.py` | Endianness-invariant (`le32`/`be32`) FIPS-197 AES-128/192/256, SM4 32-round, and ChaCha20 state matrix scanners with optional unaligned frame scanning. |
| **Stage 2 · Emulation** | `emu_bundle.py` | Portable `emu_bundle/` v1 creation/loading, atomic segment/JSON persistence, SHA-256 verification, overlapping-segment diff mapping, and `lazy_pages/` local cache. |
| **Stage 2 · Emulation** | `emu_jni.py` | `JniEnvMixin`: 232-slot ARM64 `JNINativeInterface*` (`JNIEnv*`) vtable, object handle registry, `GlobalRef`, `RegisterNatives`, `GetJavaVM`, `GetPrimitiveArrayCritical`, and configurable callback overrides. |
| **Stage 2 · Emulation** | `emu_stubs.py` | `PosixStubsMixin`: bump/freelist heap allocator, RWX `mmap`/`mprotect` (with TB invalidation), libc/Bionic/zlib/crypto/C++ `__cxa_guard_*`/`pthread` stubs, Linux `svc #0` & Darwin `svc #0x80` handlers, Darwin stack varargs ABI, pre-`free`/`memset` transient key capture, 4 KiB page-safe `read_cstr`, and deterministic boundary record/replay. |
| **Stage 2 · Emulation** | `emu_workbench.py` | `Arm64EmuWorkbench` (composing `JniEnvMixin` + `PosixStubsMixin`): Unicorn `UC_CPU_ARM64_MAX`, segment-wise loading & relocation patching, `capture_clean_state`/`restore_clean_state`, `hook_pcs` breakpoints, `trace_dispatch` opcode prober, `diff_calls`, `probe_crypto_oracle`, and rich `crashDiagnostics`. |
| **Stage 2 · Emulation** | `stage_profiler.py` | Zero-disasm differential `UC_HOOK_MEM_WRITE` pipeline stage locator (`probe_pipeline_stages`) and modified Base64/S-Box/Hash-IV differ (`detect_modified_crypto_tables`). |
| **Stage 2 · Emulation** | `cff_deflatten.py` | Hybrid static + force-branch Unicorn micro-emulation OLLVM CFF deflattener (`deflatten_cff_function`), opaque-predicate collapser, and IDAPython helper script generator. |
| **Stage 3 · Trace** | `trace_io.py` | Streaming JSONL trace loader (`load_trace_iter`, `load_trace_file`), ARM64 register/instruction canonicalization (`normalize_trace_row`), and indirect-target resolution from `PREINST` register snapshots. |
| **Stage 3 · Trace** | `trace_slicer.py` | Memory-aware (`str -> ldr`) and SIMD/NEON (`v0..v31`/`q0..q31`, `ld1`, `sha256su0`, `usra`) backward taint slicer (`slice_trace_rows`), `stub_call` taint barriers, and post-PC-divergence differential comparator (`diff_trace_rows`). |
| **Stage 3 · Trace** | `tracedb.py` | `adh-tracedb/v6-compat` TraceDB exporter (`trace.row`, `flow.row`, `callgraph.row`, `manifest.json`), multi-run merger (`merge_tracedbs`), and auto-generated IDA Pro & Ghidra XREF scripts. |
| **Stage 3 · Trace** | `ssa_expr.py` | DAG-safe Trace-to-SSA symbolic AST builder, constant folder, exact 32-bit `wN` zero-extension before shifts, OLLVM `-sub` linear-MBA algebraic simplifier, and CSE temporary-variable factoring (`factor_complex_expr_temps`). |
| **Stage 3 · Trace** | `vm_handler_lifter.py` | ARM64 VMP dispatcher-prelude bitfield/struct decoder and symbolic VM handler body lifter (supporting Register-VM `VRF`, Stack-VM `VSP`, and handlers containing internal opaque predicates). |
| **Stage 3 · Trace** | `vm_devirt.py` | Virtual Basic-Block CFG reconstruction (preserving straight-line variable-length bytecode blocks), opcode-field correlation, virtual program disassembly, and Virtual Pseudo-C decompiler. |
| **Stage 3 · Trace** | `trace_analysis.py` | High-level trace orchestrator & public facade (`analyze_vmp_rows`, `fold_vm_stream`, `profile_vm_architecture`, plus re-exports of slicer, lifter, and TraceDB APIs). |
| **Stage 4 · Verify & MCP** | `oracle_verifier.py` | Deterministic test vector generator (`generate_test_vectors`), Python/subprocess candidate loaders, and byte-for-byte primary + secondary live-device parity verifier (`verify_oracle_parity`). |
| **Stage 4 · Verify & MCP** | `mcp_tools.py` | `LiveBridge` dataclass, `VMP_TOOL_NAMES`, platform-scoped `vmp_tool_definitions(platform=...)`, typed argument materializer, and `dispatch_vmp_tool`. |
| **Stage 4 · Verify & MCP** | `stdio_server.py` | Standalone offline JSON-RPC 2.0 stdio MCP server (`decrypthub-vmp-mcp`, MCP protocol `2024-11-05`). |

---

## Unicorn Virtual Address Space Layout

`Arm64EmuWorkbench` establishes a deterministic 64-bit ARM64 memory map (defined in `emu_stubs.py`) designed to avoid collisions with typical Android/iOS runtime addresses while supporting snapshot rebasing:

| Region | Base VA | Size | Purpose |
| --- | --- | --- | --- |
| **Loaded Image (Default Slide)** | `0x0000_0001_0000_0000` | Per-segment | ELF64 / Mach-O 64 `PT_LOAD` / `LC_SEGMENT_64` segments mapped individually (excluding `__PAGEZERO`). |
| **Emulator Heap** | `0x0000_0004_0000_0000` | `64 MiB` (`0x0400_0000`) | Managed by `malloc`/`free`/freelist allocator, `alloc_bytes`, `alloc_cstr`, `JNIEnv*` vtable, and dynamic `mmap` allocations. |
| **Stub & Trampoline Region** | `0x0000_0006_0000_0000` | `1 MiB` (`0x0010_0000`) | Synthetic stubs for libc, Bionic, C++, pthread, JNI slots, and user-registered `external_stubs`. |
| **Return Sentinel** | `0x0000_0006_000F_FFF0` | 16 B | Initial `LR` (`X30`) value; reaching this address marks clean function return (`completed: true`). |
| **Call Stack** | `0x0000_0007_0000_0000` | `2 MiB` (`0x0020_0000`) | ARM64 stack space (SP initialized near top, supporting AAPCS64 stack spills for args 8..15 and Darwin stack varargs). |
| **TLS / Thread Pointer** | `0x0000_0007_8000_0000` | 4 KiB+ | `TPIDR_EL0` / `TPIDRRO_EL0` backing page (stack canary slot, pthread TLS slots, errno). |

---

## Architectural Boundaries

1. **Zero Host Coupling**: `decrypthub_vmp_core` must never import `adh`, `idh`, Frida, ADB, or iOS daemon clients. All live memory reads and live oracle invocations pass through `LiveBridge(platform, read_mem, live_oracle)`.
2. **Schema Isolation by Platform**: Calling `vmp_tool_definitions(platform="android")` exposes only Android's `session` selector; calling `vmp_tool_definitions(platform="ios")` exposes only `bundleId`, `processGeneration`, and `pid` (Mode-0 out-of-process reads); calling with `platform=None` or `"generic"` exposes pure offline schemas.
3. **Single Source of Truth**: Downstream hosts pin `decrypthub-vmp-core` in their `pyproject.toml` and never vendor copies of these 18 modules.
4. **Cross-Language Golden Contract**: Trace analysis and TraceDB outputs (`adh-tracedb/v6-compat`) are verified against ADH's TypeScript implementation via cross-language parity tests.
