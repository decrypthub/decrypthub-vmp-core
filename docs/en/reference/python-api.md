# Python Public API & Module Reference

**English** | [简体中文](../../zh-CN/reference/python-api.md) · [English Index](../README.md)

The top-level package `decrypthub_vmp_core` re-exports all stable public symbols via `__all__`. Consumers should import from `decrypthub_vmp_core` rather than relying on private (`_`-prefixed) internal helpers.

---

## Top-Level Public Exports (`decrypthub_vmp_core`)

### Metadata
- `__version__: str` — Current semantic version string (must match `pyproject.toml`, currently `"0.4.0"`).

### Static Binary Loading & VMP Triage
- `Segment`, `Section`, `LoadedImage` — Dataclasses representing parsed ELF64 / Mach-O 64 memory segments, sections, symbols, imports, and relocations.
- `load_binary(path) -> LoadedImage` — Unified ELF64 / Mach-O 64 ARM64 binary loader.
- `strip_arm64_pac(addr: int, *, va_bits: int = 48) -> int` — Strip ARM64e PAC / TBI upper tag bits from a user-space pointer.
- `index_macho_cfstrings(img: LoadedImage) -> list[dict]` — Index Mach-O `__cfstring` literals.
- `BinaryIndexCache` — Atomic SQLite index cache (`<binary>.dhidx.sqlite`).
- `analyze_binary_vmp(path, *, use_cache=True, cluster_interpreter=None, detail=False) -> dict` — Full static VMP, dispatcher, syscall, crypto, and white-box LUT analysis.
- `detect_x30_dispatchers(img, ...) -> list[dict]` — Detect `x30`-relative inline jump-table dispatchers.
- `scan_indirect_and_syscalls(img, ...) -> dict` — Scan indirect `br`/`braa` dispatchers, copied-LR patterns, `svc #0/#0x80`, PAC usage, and ARMv8 crypto pages.
- `scan_crypto_and_whitebox(img, ...) -> dict` — Detect standard crypto constants and 8 KB–512 KB white-box LUT entropy spans.
- `cluster_interpreter_calls(img, interpreter_target, ...) -> dict` — Cluster `bl` callsites targeting a multi-program VM interpreter.

### Cryptographic Schedule & State Scanners
- `scan_buffer_aes128_schedules(buf, base_va, ...)` — Endianness-invariant FIPS-197 AES-128 key-schedule scanner.
- `scan_buffer_aes192_schedules(buf, base_va, ...)` — AES-192 key-schedule scanner.
- `scan_buffer_aes256_schedules(buf, base_va, ...)` — AES-256 key-schedule scanner.
- `scan_buffer_sm4_schedules(buf, base_va, ...)` — SM4 32-round key-schedule scanner.
- `scan_buffer_chacha20_states(buf, base_va, ...)` — ChaCha20 state matrix (`expand 32-byte k`) scanner.
- `scan_buffer_crypto_schedules(buf, base_va, *, scan_unaligned=False)` — Unified multi-algorithm scanner across AES-128/192/256, SM4, and ChaCha20.

### Emulation Snapshots & Unicorn Workbench
- `BundleSegment`, `EmuBundle` — Portable `emu_bundle/` v1 snapshot dataclass and manager (`create`, `load`, `save_boundaries`, `load_boundaries`).
- `snapshot_bundle_via_reader(output_dir, *, platform, regs, read_mem, ...)` — Capture a live device snapshot via a memory-reader callback.
- `Arm64EmuWorkbench` — Composed ARM64 Unicorn emulator (`JniEnvMixin` + `PosixStubsMixin`):
  - Lifecycle: `load_extra_image()`, `run_init_arrays()`, `run_jni_onload()`, `load_snapshot_bundle()`, `capture_clean_state()`, `restore_clean_state()`, `patch_bytes()`
  - Memory & JNI: `malloc()`, `free()`, `alloc_bytes()`, `alloc_cstr()`, `read_cstr()`, `setup_jni_env()`, `setup_java_vm()`, `jni_register_object()`, `jni_get_object()`, `register_external_stub()`
  - Execution & probing: `run_call()`, `locate_io_window()`, `capture_checkpoint()`, `restore_checkpoint()`, `resume_from_checkpoint()`, `trace_dispatch()`, `diff_calls()`, `probe_crypto_oracle()`
- `probe_pipeline_stages(workbench_or_binary, target, make_base_call, perturbations, ...)` — Zero-disasm differential `UC_HOOK_MEM_WRITE` dataflow stage locator.
- `detect_modified_crypto_tables(target, *, extra_buffers=None)` — Scanner for modified Base64 alphabets, modified AES S-Boxes / 256-byte permutations, and standard/modified MD5/SHA-1/SHA-256/SM3 IVs.
- `deflatten_cff_function(workbench_or_binary, target, *, dispatcher_pc=None, out_dir=None, ...)` — Hybrid static + force-branch micro-emulation OLLVM CFF deflattener.

### Trace Analysis, Taint Slicing, SSA Lifting & TraceDB
- `normalize_trace_row(row)` — Canonicalize raw JSONL trace records.
- `load_trace_iter(path, *, max_rows=...)`, `load_trace_file(path, *, max_rows=...)` — Streaming and list-based JSONL trace loaders.
- `analyze_vmp_rows(rows, *, max_preview=64)` — Fold VMP traces into logical `vmStream`, dispatchers, LUTs, and crypto hotspots.
- `fold_vm_stream(rows, ...)` — Fold raw execution rows into compact virtual instruction streams.
- `profile_vm_architecture(rows_or_path, *, binary_path=None, image_base=0, max_handlers=64, max_rows=...)` — Recover VM skeleton, Virtual CFG, ISA table, and `virtualPseudoC`.
- `slice_trace_rows(rows, *, register=None, mem_addr=None, mem_size=8, before_seq=None, max_scan=..., include_address_deps=False, track_simd=False)` — Memory- and SIMD-aware backward taint slicer with `stub_call` barriers.
- `lift_trace_slice(rows, ...)` — Convert a backward slice into a simplified SSA/MBA expression (`finalExpr`).
- `diff_trace_rows(rows_a, rows_b)` — Dual-trace PC divergence and post-divergence memory-write comparator.
- `export_tracedb(rows_or_path, out_dir, *, module_base=0, module_end=0, max_rows=...)` — Export `adh-tracedb/v6-compat` TraceDB + IDA/Ghidra XREF scripts.
- `merge_tracedbs(tracedb_dirs, out_dir)` — Merge multiple TraceDB runs with coverage union and `differentialEdges`.

### Oracle Verification & MCP Interface
- `generate_test_vectors(count=100, *, seed=20261227)` — Deterministic pseudo-random test vector generator.
- `load_python_candidate(script_path, func_name)` — Load a candidate Python callable.
- `make_subprocess_candidate(command)` — Wrap an external CLI binary as a verification candidate.
- `verify_oracle_parity(candidate_fn, oracle_fn, vectors, *, secondary_oracle_fn=None, secondary_label="live-device")` — Byte-for-byte N-vector verifier.
- `LiveBridge` — Host callback bridge (`platform`, `read_mem`, `live_oracle`).
- `VMP_TOOL_NAMES` — Ordered tuple of all 9 `vmp_*` tool names.
- `vmp_tool_definitions(*, platform=None)` — Return platform-isolated MCP tool definitions (`"android"`, `"ios"`, `"generic"`, or `None`).
- `dispatch_vmp_tool(name, arguments, *, bridge=None)` — Dispatch a single MCP tool call and return a JSON-serializable result dict.

### Dual-Package Self-Updater & MCP Version-Skew Helper
- `CORE_PACKAGE_NAME`, `DEFAULT_VERSION_SOURCES` — Core package identifier and PyPI + China mirror (Tsinghua / Aliyun) source list.
- `parse_version_tuple()`, `compare_versions()`, `is_newer_version()`, `parse_latest_from_payload()` — SemVer comparison and PyPI JSON / PEP 691 / PEP 503 parser.
- `fetch_latest_package_version(package, *, timeout=4.0, sources=None)` — Query PyPI JSON with automatic PEP 503/691 mirror fallback.
- `detect_cli_install_method(cli_bin, *, env_var=None)` — Detect `uv`, `pipx`, or `pip` installation.
- `build_dual_upgrade_commands(method, main_package, ...)` & `run_dual_upgrade(...)` — Upgrade both the host CLI and `decrypthub-vmp-core` together (`uv --reinstall-package`, `pipx` + `pipx runpip`, `pip install --upgrade`).
- `check_dual_package_updates(...)` & `build_mcp_update_notice(...)` — Concurrent dual-package check and non-blocking structured `updateNotice` builder for MCP `initialize` / `quick_triage`.

---

## Standalone Entry Point

- **Console script**: `decrypthub-vmp-mcp` → `decrypthub_vmp_core.stdio_server:serve_stdio`
- **Module invocation**: `python -m decrypthub_vmp_core.stdio_server`
- **Programmatic handler**: `decrypthub_vmp_core.stdio_server.handle_mcp_request(msg: dict)`

---

## Submodule Quick Lookup (All 21 Files)

| File | Primary Exports / Role |
| --- | --- |
| `__init__.py` | Top-level public facade & `__version__` |
| `aes_scanner.py` | AES-128/192/256, SM4, ChaCha20 memory scanners |
| `binary_loader.py` | ELF64/Mach-O 64 loader, `RELR`/`APS2`/Chained Fixups, `.init_array`/`__init_offsets`, PAC, syscall tables |
| `binary_vmp.py` | `BinaryIndexCache`, `analyze_binary_vmp`, `inspect_binary_vmp`, `x30`/LUT/crypto triage |
| `cff_deflatten.py` | `deflatten_cff_function` (force-branch micro-emulation OLLVM CFF deflattener + IDA script) |
| `emu_bundle.py` | `EmuBundle`, `BundleSegment`, `snapshot_bundle_via_reader` |
| `emu_jni.py` | `JniEnvMixin` (232-slot `JNIEnv*` vtable + `setup_java_vm`) |
| `emu_stubs.py` | `PosixStubsMixin` (heap, `mmap`/`mprotect`, libc/C++/pthread/`dispatch_once`/`CCCrypt`/`CCHmac`/`dlopen`/`dlsym`, `svc #0`/`#0x80`, boundary replay) |
| `emu_workbench.py` | `Arm64EmuWorkbench` (`locate_io_window`, `capture_checkpoint`/`resume_from_checkpoint`, `heatmap`, `fold_loops`, `run_init_arrays`, `run_jni_onload`, `load_extra_image`) |
| `mcp_tools.py` | `LiveBridge`, `VMP_TOOL_NAMES`, `vmp_tool_definitions`, `dispatch_vmp_tool` |
| `oracle_verifier.py` | `generate_test_vectors`, `load_python_candidate`, `make_subprocess_candidate`, `verify_oracle_parity` |
| `pkg_updater.py` | Dual-package PyPI + mirror updater & MCP `updateNotice` builder shared by ADH/IDH CLIs |
| `ssa_expr.py` | `lift_trace_slice`, `factor_complex_expr_temps`, true algebraic SiMBA linear-MBA simplifier |
| `stage_profiler.py` | `probe_pipeline_stages`, `detect_modified_crypto_tables` |
| `stdio_server.py` | `handle_mcp_request`, `serve_stdio` |
| `trace_analysis.py` | `analyze_vmp_rows`, `fold_vm_stream`, `profile_vm_architecture` |
| `trace_io.py` | `normalize_trace_row`, `load_trace_iter`, `load_trace_file` |
| `trace_slicer.py` | `slice_trace_rows`, `diff_trace_rows` |
| `tracedb.py` | `export_tracedb`, `merge_tracedbs`, IDA/Ghidra XREF script generators |
| `vm_devirt.py` | `reconstruct_virtual_cfg_and_format`, `build_virtual_disasm_and_pseudo_c` (varlen & encrypted rolling-key bytecode) |
| `vm_handler_lifter.py` | Dispatcher-prelude bitfield decoder & symbolic handler lifter |
