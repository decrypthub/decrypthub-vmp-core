# MCP Tools Reference (9 `vmp_*` Tools)

**English** | [简体中文](../../zh-CN/reference/mcp-tools.md) · [English Index](../README.md)

This reference documents all 9 shared MCP tools exported by `vmp_tool_definitions()` and executed by `dispatch_vmp_tool()` (and served standalone by `decrypthub-vmp-mcp`).

All tool inputs enforce `"additionalProperties": false`. All responses are JSON objects containing `"ok": true | false`.

---

## Tool Index

1. [`vmp_analyze_binary`](#1-vmp_analyze_binary)
2. [`vmp_disasm`](#2-vmp_disasm)
3. [`vmp_snapshot_for_emu`](#3-vmp_snapshot_for_emu)
4. [`vmp_emu_run`](#4-vmp_emu_run)
5. [`vmp_emu_dispatch`](#5-vmp_emu_dispatch)
6. [`vmp_emu_diff`](#6-vmp_emu_diff)
7. [`vmp_analyze_trace`](#7-vmp_analyze_trace)
8. [`vmp_probe_crypto`](#8-vmp_probe_crypto)
9. [`vmp_verify_oracle`](#9-vmp_verify_oracle)

---

## 1. `vmp_analyze_binary`

High-speed PC-side ARM64 ELF/Mach-O VMP static analyzer with optional SQLite index cache (schema v3 storing full arrays up to 2000 `imports` and 512 `indirectBranches`). Supports ELF `DT_RELA`/TLS relocations, Mach-O `LC_DYLD_EXPORTS_TRIE` & `LC_ENCRYPTION_INFO_64`, OLLVM/CFF register-indexed jump-table flattening clustering (`cffJumpTableCandidates` / `cffJumpTableTotalFunctions` grouped by enclosing function), compact-by-default `detail=false` caps (24 `indirectBranches` with `indirectBranchesTotal`/`indirectBranchesTruncated`, 16 `cffJumpTableCandidates`, 48 `imports` with `importCount`/`importsTruncated`), `.eh_frame_hdr` function counts (`ehFrameHdr` / `ehFrameFunctionCount`), `.rela.dyn` 3-pointer `JNINativeMethod` table detection (`jniNativeTableCandidates`), and `.rodata` background-entropy/uniformity-calibrated `whiteboxLutCandidates` (`confidence: "high" | "medium" | "low"`, `rodataBackgroundEntropy`, `uniformityScore`).

- **Annotations**: `readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false`

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `path` | `string` | Yes | — | Local path to ELF (`.so`) or Mach-O binary on PC. |
| `use_cache` | `boolean` | No | `true` | Persist/reuse `<binary>.dhidx.sqlite` index cache. |
| `detail` | `boolean` | No | `false` | Include full per-block `x30` callsite disassembly, full `indirectBranches` (up to 512 vs. 24 compact), and full `imports` (up to 2000 vs. 48 compact). |
| `cluster_interpreter` | `string \| integer` | No | `null` | Optional interpreter symbol or hex VA to cluster all `bl` callsites. |

---

## 2. `vmp_disasm`

Static ARM64 ELF/Mach-O inspector, function-boundary browser, fast xref scanner, and annotated disassembler. Automatically normalizes Unicorn runtime VAs (e.g., `0x100029464`) to file VAs and annotates Mach-O `__stubs`/`__auth_stubs`/`__objc_stubs` and ELF `.plt`/`.plt.sec` calls.

- **Annotations**: `readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false`

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `path` | `string` | Yes | — | Local path to ELF (`.so`) or Mach-O binary. |
| `mode` | `"disasm" \| "bytes" \| "symbols" \| "strings" \| "functions" \| "xrefs"` | No | `"disasm"` | Inspection mode (`mode="functions"` parses Mach-O `LC_FUNCTION_STARTS`, ELF `.symtab`, and falls back to ELF `.eh_frame`/`.eh_frame_hdr` FDE boundaries with `source="elf_eh_frame"` on stripped `.so` binaries). |
| `target` | `string \| integer` | Conditional | — | Symbol name, file VA, comma-separated VAs (for `xrefs`), or `0x100000000+` runtime VA (required for `disasm` and `bytes`). |
| `query` | `string` | No | `null` | Substring for one-shot `mode="xrefs"` (scans Mach-O `__cstring`/`__const`/`__objc_methname` + `__cfstring` or ELF `.rodata`/`.dynstr`, then finds code xrefs). |
| `xref_kind` | `"all" \| "data" \| "call"` | No | `"all"` | Xref kind filter for `mode="xrefs"` (`ADRP+ADD/LDR/STR` + `ADR` vs. `BL`/`B`); also accepts alias `kind`. |
| `end_va` | `string \| integer` | No | `null` | Optional exclusive end VA for range listing in `mode="functions"`. |
| `count` | `integer` (`1..500`) | No | `80` (`disasm`) | Instruction count for `mode="disasm"` (max `400`) or function count for `mode="functions"`. |
| `size` | `integer` (`1..4096`) | No | `256` | Byte length for `mode="bytes"`. |
| `filter` | `string` | No | `null` | Case-insensitive substring filter for `symbols`, `strings`, or `functions`. |
| `limit` | `integer` (`1..500`) | No | `200` / `100` / `80` | Maximum items returned (`200` for `symbols`/`strings`, `100` for `functions`, `80` for `xrefs`). |

---

## 3. `vmp_snapshot_for_emu`

Captures live target registers, stack, register-pointed heap windows, and extra ranges from a connected device into a portable `emu_bundle/` directory. Requires an online `LiveBridge.read_mem` (automatically leverages `LiveBridge.read_mem_batch` when wired). Responses include a `consistencyNote` reminding callers that live memory is read at snapshot time while `regs` come from the breakpoint hit, automatically filter non-pointer values (such as printable 8-byte ASCII strings or small integers) from automatic `x0..x28` pointer-window reads, deduplicate overlapping page-aligned segments (emitting `segmentOverlapWarnings` if two non-hit segments differ on an overlapping range), overlay optional hit-time `hit_buffers` and `stack_hex`/`stack_addr` bytes LAST so they always win over stale live reads, automatically detect un-restored ARM64 inline-hook trampolines at `regs["pc"]` (`inlineHookTrampolineWarning`), apply optional `restore_patches` (`restoredHooks`), and persist optional runtime `liveSymbols` (with ARM64e PAC top-16 bits stripped) in `manifest.json`.

- **Annotations**: `readOnlyHint: false`, `destructiveHint: false`, `openWorldHint: true`

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `output_dir` | `string` | Yes | — | Local directory path to create the `emu_bundle/`. |
| `regs` | `object` | Yes | — | Register map (`x0..x30`, `sp`, `pc`, `tpidr_el0`, `nzcv`, `q0..q31`) as hex strings or integers. |
| `image_path` | `string` | No | `null` | Optional local pulled `.so` / Mach-O image path. |
| `image_base` | `string \| integer` | No | `0x100000000` | Runtime base VA of the image. |
| `stack_bytes` | `integer` (`4096..262144`) | No | `32768` | Stack window size in bytes. |
| `pointer_window_bytes` | `integer` (`4096..65536`) | No | `4096` | Window size around each pointer-like `x0..x28` register. |
| `extra_ranges` | `array<object>` (max 32) | No | `[]` | Extra memory ranges (`{va, size: 1..1048576, label?}`), e.g., anonymous `mmap` bytecode or LUTs. |
| `hit_buffers` | `array<object>` (max 64) | No | `[]` | Optional hit-time memory captures (`[{va, hex \| bytes_hex \| base64, label?}]`) overlaid onto page-aligned segments overriding stale post-hit live memory reads (and recorded as `hitBuffers` in `manifest.json`). |
| `stack_hex` | `string` | No | `null` | Optional hex-encoded stack bytes captured at hook hit time; overlaid at `stack_addr` (defaulting to `regs["sp"]`) overriding stale live stack reads. |
| `stack_addr` | `string \| integer` | No | `regs["sp"]` | Optional guest VA where `stack_hex` starts. |
| `restore_patches` | `array<object>` (max 64) | No | `[]` | Optional original prologue byte patches (`[{va, bytes_hex}]`) overwriting live inline-hook trampolines (e.g. Dobby `ldr x17, #8; br x17`) in captured segments and recording `restoredHooks` in `manifest.json`. |
| `live_symbols` | `object` | No | `null` | Optional map of runtime library symbol name -> runtime VA (hex or int; ARM64e PAC bits stripped) stored as `liveSymbols` in `manifest.json` so `vmp_emu_run` auto-binds HLE stubs (`malloc`, `free`, `memcpy`, `pthread_*`, `os_unfair_lock_*`, `CCCrypt`, `objc_*`) even when `imagePath` is `null`. |
| `session` *(Android only)* | `string` | No | `null` | Attached when `platform="android"` (ADH multi-session selector). |
| `bundleId`, `processGeneration`, `pid` *(iOS only)* | `string` / `integer` | No | `null` | Attached when `platform="ios"` (IDH target selector; `pid >= 2` enables Mode-0 out-of-process reads). |

---

## 4. `vmp_emu_run`

Executes an ARM64 function inside `Arm64EmuWorkbench` (or optional Rust `dh_vmp_native` accelerator) over a local binary, `emu_bundle/` v1 / `.dhbox` v2 snapshot, or persistent `session_id`. When a `bundle` with captured `regs` is loaded, mapped `sp`/`x29` and callee-saved/SIMD state are preserved (and `x0..x7` are preserved whenever `args` is omitted/empty), Android TBI top bytes (`0xb4...`) are stripped on loaded registers and aliased cleanly on runtime data accesses, iOS runs automatically map a read-only synthetic commpage at `0xFFFFFC000` (for `mach_continuous_time`) and provide `libc++` HLE stubs (`_Znwm`/`_Znam`/`_ZdlPv`/`_ZdaPv`, `std::__1::__call_once`, and Apple ARM64 SSO `std::__1::basic_string<char>`), `memoryMap.bundleSegmentsApplied` lists `{va, size, overlaysImage, overlaysGot?}` for every applied bundle segment and automatically re-patches Unicorn HLE import stubs into any overlaid ELF `.got`/`.got.plt` or Mach-O `__la_symbol_ptr`/`__got`/`__auth_got` import slots (`memoryMap.gotSlotsPreserved`), `manifest.json` `liveSymbols` and `restoredHooks` are automatically bound/re-applied (including across lazy-fetched pages), `crashDiagnostics` includes exact `faultAddr`, `faultAccess`, `faultSize`, and `lazyFetchError` on unmapped/prot faults, Android `SIGILL`/`SIGSEGV` crashes with live heap/MTE `x0` emit a `hint` recommending `args: [{"type": "jni_env"}, ...]`, and fatal native thread signals (`exitCode >= 128` off sentinel) report `ok: false`, `completed: false`, `stopReason: "signal_crash"`, and `signal`.

- **Annotations**: `readOnlyHint: false`, `destructiveHint: false`, `openWorldHint: false`

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `symbol` | `string \| integer` | Yes | — | Export symbol name, `RegisterNatives` method name, or hex VA to invoke. |
| `va_space` | `"auto" \| "runtime" \| "file"` | No | `"auto"` | How numeric/hex `symbol` addresses are interpreted when `imageSlide != 0`: `"file"` adds `imageSlide`, `"runtime"` uses the exact VA, and `"auto"` slides unslid VAs below `imageBase` while emitting `vaSpaceWarning` if an overlap-zone VA matches a file-VA function start. |
| `binary` | `string` | Conditional | `null` | Local ELF/Mach-O path (at least one of `binary`, `bundle`, or active `session_id` is required). |
| `extra_binaries` | `array<string>` (max 8) | No | `[]` | Companion `.so`/`.dylib` images mounted alongside the primary binary (re-binds matching GOT imports and `dlsym`). |
| `bundle` | `string` | Conditional | `null` | Path to an `emu_bundle/` v1 or `.dhbox` v2 directory. |
| `run_init_arrays` | `boolean` | No | `false` | Execute ELF `.init_array` / Mach-O `__mod_init_func` / `__init_offsets` constructors before calling `symbol`. |
| `run_jni_onload` | `boolean` | No | `false` | Invoke exported `JNI_OnLoad(JavaVM*, NULL)` before calling `symbol` to populate `RegisterNatives` bindings. |
| `args` | `array` (max 16) | No | `[]` | Call arguments (`x0..x7` + AAPCS64 stack spills `args[8:]`). Items may be ints/hex strings or typed specs: `{type:"bytes", hex}`, `{type:"cstr", value}`, `{type:"outbuf", size}`, `{type:"jni_env"}`, `{type:"jstring", value}`, `{type:"jbytearray", hex}`, `{type:"jobject", fields}`, `{type:"int", value}`. |
| `tracer_pid` | `integer` (`>=0`) | No | `0` | Simulated `/proc/self/status` `TracerPid`. |
| `fixed_time_sec` | `integer` | No | `1798300000` | Deterministic timestamp for `gettimeofday`/`clock_gettime`. |
| `max_insns` | `integer` (`1..500000000`) | No | `25000000` | Instruction execution budget. |
| `record_trace` | `boolean` | No | `false` | Record trace rows (auto-enabled by `trace_out`, `export_tracedb_dir`, or `trace_mode` in `{"edge", "dispatcher", "heatmap"}`). |
| `trace_mode` | `"full" \| "edge" \| "dispatcher" \| "heatmap"` | No | `"full"` | Tracing strategy (`"heatmap"` keeps constant memory with bounded edges + Jaccard phase segmentation). |
| `dispatcher_pcs` | `array<string \| integer>` (max 16) | No | Auto | Dispatcher VAs for `trace_mode="dispatcher"` (auto-discovered when omitted). |
| `vpc_reg` | `string` | No | Auto | Explicit VPC register (e.g., `"x23"`) to capture live bytecode bytes on dispatch. |
| `fold_loops` | `boolean` | No | `false` | Online loop folding in `trace_mode="dispatcher"`: collapses repeating identical VPC cycles into prefix + exit iterations. |
| `fold_loop_keep_iters` | `integer` (`1..16`) | No | `2` | Leading iterations preserved before folding when `fold_loops=true`. |
| `checkpoint_seq` | `integer` (`0..500000000`) | No | `0` | Bare-metal QEMU-JIT fast-forward N instructions (zero trace hooks) before enabling tracing/hooks. |
| `phase_bucket_insns` | `integer` (`1000..100000000`) | No | `1000000` | Time-slice bucket span for Jaccard phase segmentation in `trace_mode="heatmap"`. |
| `locate_io` | `boolean` | No | `false` | Run C-layer bare-metal I/O Watchpoint timeline locator on input/output buffers to return `recommendedWindow` without recording full traces. |
| `chunk_insns` | `integer` (`1000..50000000`) | No | `1000000` | Bare-metal chunk granularity for `locate_io=true`. |
| `watch_input_ranges`, `watch_output_ranges` | `array<{va, size, label?}>` | No | Auto | Explicit read/write watchpoint ranges for `locate_io=true` (auto-derived from `bytes`/`cstr`/`outbuf` args when omitted). |
| `record_mem` | `boolean` | No | `false` | Include per-instruction memory accesses in `trace_mode="full"`. |
| `record_boundaries` | `boolean` | No | `false` | Record external libc/JNI/syscall boundaries (`outMemWrites`). |
| `replay_boundaries` | `boolean \| string` | No | `false` | Replay boundaries from `bundle/boundaries.json` (`true`) or an explicit JSON file path. |
| `scan_aes_schedules` | `boolean` | No | `true` | Scan live heap/stack + pre-zeroize buffers for AES/SM4/ChaCha20 key schedules. |
| `max_trace_rows` | `integer` (`1..2000000`) | No | `262144` | Maximum recorded trace rows. |
| `skip_insns` | `integer` (`>=0`) | No | `0` | Skip initial N instructions before recording rows. |
| `trace_out` | `string` | No | `null` | Local JSONL output path for recorded trace rows. |
| `export_tracedb_dir` | `string` | No | `null` | Directly export an `adh-tracedb/v6-compat` TraceDB directory. |
| `export_dhbox_dir` | `string` | No | `null` | One-shot export of the executed workbench (including any Live-RPC JNI/ObjC responses auto-recorded during the run, VFS mounts, properties, and image) into a portable `.dhbox` v2 directory. |
| `export_harness_py` | `string` | No | `null` | Optional `.py` path to emit a standalone offline CLI / local HTTP blackbox harness from `export_dhbox_dir`. |
| `lazy_live_fetch` | `boolean` | No | `false` | Fetch unmapped 4 KiB data and code (`UC_HOOK_MEM_FETCH_UNMAPPED`) pages on-demand from `LiveBridge.read_mem`. |
| `max_lazy_pages` | `integer` (`0..65536`) | No | `2048` | Maximum demand-paged 4 KiB data/code pages fetched via `lazy_live_fetch`. |
| `session_id` | `string` | No | `null` | Persistent cross-call workbench session ID cached in `SessionManager` LRU so loaded images and init state survive across MCP calls. |
| `save_checkpoint_id` | `string` | No | `null` | Save a named COW sparse checkpoint of live session state after this run (requires `session_id`). |
| `resume_checkpoint_id` | `string` | No | `null` | Restore a previously saved named COW checkpoint before executing this run (requires `session_id`). |
| `close_session` | `boolean` | No | `false` | Close and evict `session_id` from `SessionManager` after completing this call. |
| `use_native` | `boolean` | No | `true` | Prefer optional Rust `dh_vmp_native` backend (with zero-fallback hybrid syscall/stub callbacks) when installed; transparently falls back to Python Unicorn if unavailable. |
| `enable_threading` | `boolean` | No | Auto | Force cooperative multi-threaded scheduling (Rust `CooperativeScheduler` / Python `PthreadManager`) for `pthread_create`/`SYS_CLONE`/`futex` binaries; omitted auto-detects `pthread_create` imports. |
| `thread_quantum_insns` | `integer` (`100..5000000`) | No | `20000` | Per-thread instruction quantum for cooperative multi-threaded scheduling (prevents lock-free spinlock starvation). |
| `include_diagnostics` | `boolean` | No | `false` | Include `collect_runtime_diagnostics()` (version, install method, native backend, user patch status) in the response (auto-included on errors). |
| `sysroot_dir` | `string` | No | `null` | Optional Android sysroot directory for recursive `DT_NEEDED` library loading (`AndroidSysrootLinker`). |
| `android_api_level` | `integer` (`21..40`) | No | `34` | Android API level used for `~/.decrypthub/sysroot/android-api-<N>/` lookup. |
| `system_properties` | `object` | No | `null` | Optional Android system property overrides for `__system_property_get/find/read/read_callback`. |
| `vfs_mounts` | `object` | No | `null` | Optional map of guest path -> host directory or static text content mounted in `VirtualFS`. |
| `objc_mocks` | `object` | No | `null` | Optional map of `"Class.selector"` -> constant mock value for iOS `ObjcRuntime`. |
| `live_symbols` | `object` | No | `null` | Optional map of runtime symbol name -> VA (merges with bundle `manifest.json` `liveSymbols`) to bind built-in HLE stubs even when `imagePath` is `null`. |
| `restore_patches` | `array<object>` (max 64) | No | `[]` | Optional original prologue byte patches (`[{va, bytes_hex}]`) overlaid onto mapped and lazy-fetched pages. |
| `jni_callbacks` | `object` | No | `null` | Map of `"Class.method"` / `"Class.field"` / `"method"` to constant return values. |
| `external_stubs` | `object` | No | `null` | Map of external symbol names to stub specs (`{return, returnCstr, returnBytesHex, outMemWrites, builtin}`; supported `builtin` values: `adler32`, `compress2`, `crc32`, `md5`, `noop`, `rand_bytes`, `sha256`, `uncompress`). |
| `patch_hex` | `{target, hex}` | No | `null` | Optional byte patch applied before execution (invalidates Unicorn TB cache). |
| `hook_pcs` | `array<object>` (max 8) | No | `[]` | Exact-PC breakpoints (`{pc, label?, max_hits?, regs?, deref?: [{reg, size?, offset?}]}`). Fires **before** `pc` executes. |
| Platform selectors | — | No | `null` | `session` (Android) or `bundleId` / `processGeneration` / `pid` (iOS) for `lazy_live_fetch`. |

---

## 5. `vmp_emu_dispatch`

Dispatcher analysis and OLLVM Control-Flow Flattening (CFF) deflattening inside Unicorn. Supports `mode="dispatch"` (trace a VMP indirect dispatcher at `dispatch_pc` with optional `lazy_live_fetch`, collect handler frequencies, report structured `crashDiagnostics` on faults, and optionally probe opcodes `0..probe_range-1`) and `mode="deflatten"` (hybrid static + force-branch micro-emulation OLLVM CFF deflattener supporting classic direct back-edge hubs, indirect jump-table `br` dispatchers, and `x30`-return-table dispatchers `cffStyle: "x30_ret_table"`, with opaque-predicate collapsing and optional IDA Pro script export).

- **Annotations**: `readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false`

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `mode` | `"dispatch" \| "deflatten"` | No | `"dispatch"` | Analysis mode: VMP dispatcher probing (`"dispatch"`) or OLLVM CFF deflattening (`"deflatten"`). |
| `binary` | `string` | Conditional | `null` | Local ELF/Mach-O binary path (required for `mode="deflatten"`; optional for `mode="dispatch"` when `bundle` provides `imagePath`). |
| `symbol` | `string \| integer` | Yes | — | Entry symbol name or hex VA. |
| `dispatch_pc` | `string \| integer` | Conditional | Auto | Dispatcher VA (required for `mode="dispatch"`; optional override for `mode="deflatten"`). |
| `bundle` | `string` | No | `null` | Optional `emu_bundle/` or `.dhbox` directory (`mode="dispatch"`). |
| `opcode_inject_pc` | `string \| integer` | No | Auto | Pre-lookup VA where `opcode_reg` is mutated during probing (auto-backtracked when omitted). |
| `args` | `array` (max 16) | No | `[]` | Typed call arguments (`mode="dispatch"`). |
| `opcode_reg` | `string` | No | Auto | Register holding opcode/state index at `dispatch_pc`. |
| `target_reg` | `string` | No | Auto | Branch target register at `dispatch_pc`. |
| `probe_opcodes` | `boolean` | No | `false` | Snapshot at first hit and actively probe opcodes `0..probe_range-1`. |
| `probe_range` | `integer` (`1..256`) | No | `256` | Number of opcode values to probe. |
| `max_insns` | `integer` (`1..20000000`) | No | `20000000` | Instruction budget (`mode="dispatch"`). |
| `lazy_live_fetch` | `boolean` | No | `false` | Fetch unmapped 4 KiB pages on-demand from `LiveBridge.read_mem` during `mode="dispatch"`. |
| `max_lazy_pages` | `integer` (`0..65536`) | No | `2048` | Maximum demand-paged 4 KiB pages fetched when `lazy_live_fetch=true` in `mode="dispatch"`. |
| `max_func_bytes` | `integer` (`256..262144`) | No | `65536` | Max byte span statically carved (`mode="deflatten"`). |
| `max_blocks` | `integer` (`4..2048`) | No | `512` | Max static basic blocks to carve (`mode="deflatten"`). |
| `max_explored_states` | `integer` (`4..512`) | No | `128` | Max BFS micro-emulation state hops (`mode="deflatten"`). |
| `out_dir` | `string` | No | `null` | Optional directory to emit `apply_deflatten_ida.py` and `deflatten_report.json` (`mode="deflatten"`). |

---

## 6. `vmp_emu_diff`

Runs differential Unicorn execution on two inputs (`args_a` vs. `args_b`), reporting first PC divergence, first memory access divergence, byte-level output comparison, `traceTruncated` (whether either trace hit `maxTraceRows`), and `memDiffNote` when memory divergence was not recorded or was truncated before output divergence.

- **Annotations**: `readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false`

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `symbol` | `string \| integer` | Yes | — | Target symbol or hex VA. |
| `args_a` | `array` (max 16) | Yes | — | First argument vector. |
| `args_b` | `array` (max 16) | Yes | — | Second argument vector. |
| `binary` | `string` | Conditional | `null` | Local ELF/Mach-O binary path (at least one of `binary` or `bundle` is required). |
| `bundle` | `string` | Conditional | `null` | Optional `emu_bundle/` v1 or `.dhbox` v2 directory. |
| `extra_binaries` | `array<string>` (max 8) | No | `[]` | Optional companion `.so`/`.dylib` paths mounted alongside the primary binary. |
| `run_init_arrays` | `boolean` | No | `false` | Execute `.init_array` / `__mod_init_func` constructors before diffing. |
| `run_jni_onload` | `boolean` | No | `false` | Invoke `JNI_OnLoad` before diffing. |
| `jni_callbacks` | `object` | No | `null` | Optional JNI callback mocks. |
| `external_stubs` | `object` | No | `null` | Optional external symbol stub overrides. |
| `tracer_pid` | `integer` (`>=0`) | No | `0` | Simulated `/proc/self/status` `TracerPid`. |
| `out_arg_index` | `integer` (`0..15`) | No | Auto | Index of `{type:"outbuf"}` arg to compare. |
| `max_insns` | `integer` (`1..10000000`) | No | `2000000` | Instruction budget per run. |

---

## 7. `vmp_analyze_trace`

Million-scale offline trace analyzer supporting eight specialized modes. Both `mode="vmp"` and `mode="profile"` detect indirect-branch / `x30`-ret dispatchers as well as commercial conditional-branch compare-tree dispatchers (`cmp`/`subs`/`tst` + `b.<cc>`/`cbz`/`cbnz`/`tbz`/`tbnz`, surfaced in `cmpTreeDispatchers` and `likelyVmpDispatchers` / `primaryDispatcher` with `kind: "cmp-tree"`, `dispatcherKind: "cmp-tree"`, and actionable `recommendations`). In `mode="vmp"` and `mode="profile"`, compact/PC-only traces automatically exclude ordinary ARM64 `ret` and PLT stub sites from `likelyVmpDispatchers` when `binary` + `module_base`/`image_base` are supplied (emitting `compactTraceNote` when no binary is passed), compact traces emit `cryptoAnalysisSkippedReason` instead of silent zeros, sparsely filtered traces (`only_at_pcs`) emit `traceFilteredSparse: true`, and `vpcCandidates` penalize low-cardinality pointer-like registers so high-cardinality monotonic VPC counters rank first. In `mode="decompile_native"`, ARM64 acquire/release loads and stores (`ldar`/`ldarh`/`ldarb`/`ldaxr`/`stlr`/`stlrh`/`stlrb`) are lifted as single-threaded memory ops, and responses include `"degraded": true` plus an explicit `"warning"` whenever `bitExactVerified` is `false`.

- **Annotations**: `readOnlyHint: false`, `destructiveHint: false`, `openWorldHint: false`

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `path` | `string` | Yes | — | Path to JSONL trace file (or TraceDB directory when `mode="merge_tracedb"` or `mode="decompile_native"`). |
| `mode` | `"vmp" \| "profile" \| "lift" \| "export_tracedb" \| "merge_tracedb" \| "decompile_native" \| "slice" \| "diff"` | No | `"vmp"` | Analysis mode (`"decompile_native"` delegates to Rust `NativeDecompiler`: TraceDB -> `Specializer` + Loop Widening + Linear/Affine/Polynomial SiMBA + 20-vector Bit-Exact Verification -> structured C). |
| `other_path` | `string` | Conditional | `null` | Second trace file (required for `diff`) or additional TraceDB dir (`merge_tracedb`). |
| `other_paths` | `array<string>` | No | `[]` | Additional TraceDB directories for `merge_tracedb`. |
| `binary` | `string` | No | `null` | Optional ELF/Mach-O binary for handler disassembly in `mode="profile"` or code loading in `mode="decompile_native"`. |
| `image_base` | `string \| integer` | No | `0` | Optional runtime image base slide for `mode="profile"` or base VA for `mode="decompile_native"`. |
| `entry_va` | `string \| integer` | No | Auto | Entry PC (hex VA, integer, or symbol name) for `mode="decompile_native"`. |
| `code_bytes_hex` | `string` | No | `null` | Optional raw ARM64 machine code bytes (hex) for `mode="decompile_native"` when not loading from `binary`. |
| `max_nodes` | `integer` (`1000..5000000`) | No | `500000` | Maximum SSA IR nodes for `mode="decompile_native"`. |
| `verify_vectors` | `integer` (`0..200`) | No | `20` | Number of concrete Unicorn bit-exact verification vectors for `mode="decompile_native"`. |
| `param_count` | `integer` (`1..8`) | No | `4` | Parameter count of the target function for `mode="decompile_native"`. |
| `buffer_specs` | `array<object>` | No | `[]` | Optional pointer buffer specs (`reg`, `len`, `lenReg`, `isOutput`, `fixedStr`/`fixedHex`) for buffer-driven full signature decompilation & byte-exact output buffer verification (`mode="decompile_native"`). |
| `emit_python_path` | `string` | No | `null` | Optional `.py` path to write the standalone executable pure-Python algorithm (`pythonCode`) emitted directly from simplified SSA IR (`mode="decompile_native"`). |
| `max_handlers` | `integer` (`1..256`) | No | `64` | Maximum handlers included in `mode="profile"` ISA table. |
| `max_pseudo_lines` | `integer` (`16..2000`) | No | `160` | Maximum returned lines of `virtualPseudoC` in `mode="profile"`. |
| `out_dir` | `string` | Conditional | `null` | Output directory (required for `export_tracedb` and `merge_tracedb`). |
| `module_base`, `module_end` | `string \| integer` | No | `0` | Module bounds for TraceDB rebasing and external-call classification. |
| `register`, `mem_addr`, `mem_size` | `string` / `integer` | Conditional | — | Backward taint target for `slice` and `lift` (`mem_size: 1..64`, default `8`). |
| `before_seq` | `integer` (`>=0`) | No | `null` | Slice/lift cutoff sequence number. |
| `max_scan` | `integer` (`1..2000000`) | No | Mode-dependent | Max trace rows scanned (`2000000` for `vmp`/`profile`/`export_tracedb`, `16384` for `slice`/`lift`/`diff`). |
| `max_preview` | `integer` (`8..256`) | No | `64` | Max entries in `vmStream` for `mode="vmp"`. |
| `include_address_deps` | `boolean` | No | `false` | Include address-calculation dependencies in `slice`/`lift`. |
| `track_simd` | `boolean` | No | `false` | Track ARMv8 NEON/crypto `v0..v31`/`q0..q31` taint in `slice`/`lift`. |

---

## 8. `vmp_probe_crypto`

Differential black-box/white-box cryptographic probe inside Unicorn, with optional Rust multi-core parallel COW differential stage segmentation and automated White-Box AES-128 & SM4-128 DFA key recovery. Returns `classification: "unknown"` plus a `warning` when `baseOutputHex` is unchanged/all-zero across perturbations, suppresses misaligned `modified-*-iv` false positives within +/- 16 bytes of an exact standard hash IV, and returns structured `"reason": "no-whitebox-block-cipher-detected"` / `"native-backend-unavailable"` with an actionable `hint` when `run_dfa=true` fails on non-whitebox targets or without `dh_vmp_native`.

- **Annotations**: `readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false`

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `binary` | `string` | Yes | — | Local ELF/Mach-O binary path. |
| `symbol` | `string \| integer` | Yes | — | Target symbol or hex VA. |
| `payload_hex` | `string` | Yes | — | Base payload bytes encoded as hex. |
| `ts` | `integer` | No | `1798300000` | Timestamp argument. |
| `nonce` | `integer` | No | `0x11223344` | Nonce argument. |
| `device_id` | `string` | No | `"probe_dev"` | Device ID string argument. |
| `out_size` | `integer` (`1..1024`) | No | `32` | Output buffer size in bytes. |
| `max_probe_bytes` | `integer` (`1..64`) | No | `16` | Number of payload bytes flipped individually. |
| `probe_extra_args` | `boolean` | No | `true` | Perturb `ts` (+1), `nonce` (^1), `device_id`, and `tracer_pid` (0 vs. 4242) to detect silent anti-tamper. |
| `probe_stages` | `boolean` | No | `true` | Run zero-disasm differential dataflow stage locator to segment plaintext assembly, crypto core, and encoding stages (`pipelineStages`). |
| `detect_modified_tables` | `boolean` | No | `true` | Scan static image and live heap for modified Base64 alphabets, modified AES S-Boxes / 256B permutations, and modified MD5/SHA-1/SHA-256/SM3 IVs (`cryptoTables`). |
| `run_init_arrays` | `boolean` | No | `false` | Execute `.init_array` / `__mod_init_func` constructors before probing. |
| `run_jni_onload` | `boolean` | No | `false` | Invoke exported `JNI_OnLoad` before probing. |
| `start_after_seq` | `integer` (`0..500000000`) | No | `0` | Bare-metal fast-forward N instructions before enabling differential stage write hooks. |
| `max_insns` | `integer` (`1..500000000`) | No | `3000000` | Per-run instruction budget for probing and stage localization. |
| `arg_template` | `array` (max 16) | No | `null` | Custom ABI template using `$payload_ptr`, `$payload_len`, `$ts`, `$nonce`, `$device_id`, `$out_ptr` or typed args. |
| `run_dfa` | `boolean` | No | `false` | Run Rust native parallel COW automated White-Box DFA master key recovery (`dfa`). |
| `dfa_alg` | `"aes128" \| "sm4"` | No | `"aes128"` | Target white-box cipher for `run_dfa=true`: `"aes128"` (Piret-Quisquater Round-9 DFA) or `"sm4"` (GB/T 32907-2016 4-round peel-back DFA). |
| `dfa_fault_pc` | `string \| integer` | No | `null` | Optional target PC (file VA, runtime VA, or symbol) filter for DFA fault injection. |
| `dfa_state_offset` | `integer` | No | `null` | Optional byte offset of the 16-byte ciphertext inside the output/context buffer (or negative SP offset for stack state window) during DFA. |
| `dfa_max_trials` | `integer` (`16..4096`) | No | `256` | Maximum parallel COW fault trials for White-Box DFA. |
| `parallel_diff` | `boolean` | No | `false` | Use Rust multi-core parallel COW differential stage locator (`diff_stages_parallel`) instead of single-threaded Python stage probing (`parallelDiff`). |

---

## 9. `vmp_verify_oracle`

Stage-4 closed-loop N-vector parity verifier comparing a candidate Python implementation byte-for-byte against the local Unicorn ARM64 oracle (and optionally a live-device secondary oracle).

- **Annotations**: `readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false`

| Parameter | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `symbol` | `string \| integer` | Yes | — | Target function symbol or hex VA. |
| `candidate_script` | `string` | Yes | — | Local path to candidate `.py` file. |
| `candidate_func` | `string` | Yes | — | Callable name `(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes \| hex`. |
| `binary` | `string` | Conditional | `null` | Local ELF/Mach-O target binary (at least one of `binary` or `bundle` is required). |
| `bundle` | `string` | Conditional | `null` | Optional `emu_bundle/` v1 or `.dhbox` v2 directory. |
| `extra_binaries` | `array<string>` (max 8) | No | `[]` | Optional companion `.so`/`.dylib` paths mounted alongside the primary binary. |
| `run_init_arrays` | `boolean` | No | `false` | Execute `.init_array` / `__mod_init_func` constructors before oracle runs. |
| `run_jni_onload` | `boolean` | No | `false` | Invoke `JNI_OnLoad` before oracle runs. |
| `jni_callbacks` | `object` | No | `null` | Optional JNI callback mocks. |
| `external_stubs` | `object` | No | `null` | Optional external symbol stub overrides. |
| `tracer_pid` | `integer` (`>=0`) | No | `0` | Simulated `/proc/self/status` `TracerPid`. |
| `out_size` | `integer` (`1..1024`) | No | `32` | Expected output length in bytes. |
| `count` | `integer` (`1..500`) | No | `100` | Number of randomized test vectors. |
| `seed` | `integer` | No | `20261227` | Deterministic PRNG seed. |
| `arg_template` | `array` (max 16) | No | `null` | Custom call ABI template. |
| `preserve_state` | `boolean` | No | `false` | Skip resetting writable image segments/heap between vectors. |
| `use_live_oracle` | `boolean` | No | `false` | Also compare against `LiveBridge.live_oracle` when wired. |
