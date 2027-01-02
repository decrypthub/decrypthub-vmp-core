# Changelog

All notable changes to `decrypthub-vmp-core` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.8.4] — 2027-01-02

### Added
- **Sub-second vectorized ARM64 `vmp_disasm(mode="xrefs"|"functions")` & stripped ELF `.eh_frame` FDE fallback (`binary_vmp.py`, `binary_loader.py`)**:
  - Scans 64M+ instructions (258 MB Mach-O `__text`) in ~0.13s–0.36s, annotates `__stubs`/`__auth_stubs`/`__objc_stubs`/`.plt` imports and unambiguous `cstr="..."` vs `bytes(16)=...` targets, continues past inline `.word`/`udf` traps, and falls back to DWARF `.eh_frame`/`.eh_frame_hdr` FDE function tables (`source="elf_eh_frame"`) for stripped ELFs in both `vmp_disasm(mode="functions")` and `vmp_analyze_binary` `cffJumpTableCandidates`.
- **Commercial OLLVM / CFF `deflatten` upgrades (`cff_deflatten.py`, `binary_vmp.py`)**:
  - Added vectorized register-indexed jump-table CFF detector (`cffJumpTableCandidates` mapped to FDE function starts), indirect jump-table / MBA / `csel` dispatcher resolution, Meituan-style `x30`-return-table (`x30_ret_table`) CFF detection, and false-positive guards preventing small `bl`/`memcpy` loops from being misclassified as CFF switch hubs.
- **iOS ARM64 LiveBridge completeness (`emu_workbench.py`, `emu_stubs.py`, `native_bridge.py`, `os/ios/{frameworks,syscalls}.py`)**:
  - Mapped synthetic read-only iOS commpage at `0xFFFFFC000` (`[0x90]=0, [0x91]=1, [0xA8..0xB0]=0`) in both Python Unicorn and Rust `dh_vmp_native`.
  - Added iOS `libc++` HLE stubs (`std::__1::__call_once`, Apple ARM64 ABI v1 SSO `std::__1::basic_string<char>`, `_Znwm`/`_Znam`/`_ZdlPv`/`_ZdaPv`), Darwin XNU Mach VM traps (`-10/-12/-14/-15/-16/-18/-19/-24/-25`), and `liveSymbols` HLE stub binding even when `imagePath=null`.
- **Hit-time snapshot precision, GOT/PLT preservation & Android TBI (`emu_bundle.py`, `dhbox.py`, `emu_workbench.py`, `mcp_tools.py`)**:
  - Added `hit_buffers` (`[{va, hex|bytes_hex|base64, label?}]`), `stack_hex`/`stack_addr`, `restore_patches` (with ARM64 inline-hook trampoline detection), and `va_space` (`"auto"|"runtime"|"file"`).
  - Deduplicates overlapping snapshot pages so hit-time `stack_hex`/`hit_buffers` ALWAYS apply last, filters printable ASCII / non-pointer registers out of automatic pointer-window reads, preserves ELF `.got`/`.got.plt` and Mach-O `__la_symbol_ptr`/`__got`/`__auth_got` HLE import stubs against snapshot overlay clobbering (`overlaysGot`, `gotSlotsPreserved`), and strips Android ARM64 TBI (`0xb4...`) tags transparently.
- **Rust `dh-vmp-native` ARM64 acquire/release decoding (`native/src/decompiler/arm64_decode.rs`)**:
  - Added `ldar`/`ldarh`/`ldarb`/`ldaxr`/`ldxr`/`stlr`/`stlrh`/`stlrb` decoding for `decompile_native` and honest `degraded: true` + warning whenever `bitExactVerified` is `false`.

### Fixed
- **Live-pulled ARM64e PAC ASLR slide inference (`binary_loader.py`)**: Fixed `_infer_live_dump_slide` for live-dumped Mach-O images so `__cfstring`, `__objc_selrefs`, and `__objc_stubs` xrefs resolve accurately.
- **LiveBridge telemetry, lazy fetch inside stubs & `vmp_emu_dispatch` (`emu_workbench.py`, `emu_stubs.py`, `native_bridge.py`, `mcp_tools.py`)**: Fixed empty `lazyPagesFetched`/`stubCallsSummary`/`jniCalls` across Python & Rust backends, enabled transparent lazy-page fetching inside HLE stubs via `_SwitchableUc`, wired `lazy_live_fetch`/`max_lazy_pages`/`crashDiagnostics` into `vmp_emu_dispatch(mode="dispatch")`, and surfaced `faultAddr`/`lazyFetchError`/Android `JNIEnv*` hints in `crashDiagnostics`.
- **Trace & crypto probe precision (`trace_analysis.py`, `stage_profiler.py`, `emu_workbench.py`)**: Excluded ARM64 `ret`/PLT callsites from compact-trace VMP dispatchers; rebalanced `vpcCandidates` to penalize low-cardinality `.data` pointers; added `cryptoAnalysisSkippedReason` and sparse `only_at_pcs` guards; added `vmp_probe_crypto` all-zero/unchanged ABI warning, structured `no-whitebox-block-cipher-detected` DFA skip, 4-byte aligned standard MD5/SHA1 IV precedence, and `vmp_emu_diff` `traceTruncated`/`memDiffNote`.
- **Hermetic test isolation (`tests/conftest.py`)**: Isolated `DECRYPTHUB_VMP_PATCH_DIR` in pytest so user global patches never pollute test runs.

---

## [0.8.3] — 2027-01-02

### Fixed
- **Automatic `uv tool` unpin/refresh fallback in `pkg_updater.py`**:
  - Added `find_uv_tool_receipt()`, `inspect_uv_tool_receipt()`, `build_uv_reinstall_upgrade_command()`, and `run_dual_upgrade()` so `adh update` / `idh update` no longer stall silently with `"Nothing to upgrade"` when `uv-receipt.toml` pins an exact version (`==ver`) or local wheel path or hits stale uv index caches.
  - Preserves original `--python`, `--default-index`, `--index`, and `--with` receipt options while keeping `build_dual_upgrade_commands("uv", ...)` 100% backward-compatible.

---

## [0.8.2] — 2027-01-02

### Fixed
- **Live-memory iOS 15/16+ Mach-O import & `__cfstring` recovery (`binary_loader.py`, `binary_vmp.py`)**:
  - Detected `dyld`-overwritten `LC_DYLD_CHAINED_FIXUPS` pointer chains before committing `img.relatives`, avoiding corruption and falling back to `LC_DYSYMTAB` + `section_64.reserved1/2` + `__stubs`/`__auth_stubs` decoding (`LDR x16, [x16, #off]` and arm64e `ADRP x17; ADD x17; LDR x16, [x17]; BRAA x16, x17`).
  - Stripped 40-bit ARM64e PAC and inferred uniform page-aligned runtime ASLR slides for `__cfstring` entries across both raw pointer slots (iOS 16+) and `LC_DYLD_INFO_ONLY`-populated `img.relatives` entries (iOS 15).
- **iOS `MH_EXECUTE` live snapshot ASLR slide (`emu_workbench.py`, `native_bridge.py`)**: Computed `image_slide = image_base - min_va` when `min_va >= 0x10000000` (e.g. `0x100000000`), fixing `UC_ERR_FETCH_UNMAPPED` / `UC_ERR_READ_UNMAPPED` on live-snapshotted iOS main executables.
- **Rust `dh-vmp-native` 8-page `_TLS_BASE` overlap, checkpoint truncation & dynamic `dlsym` stubs (`native_bridge.py`, `emu_workbench.py`, `stage_profiler.py`)**: Fixed custom-region skip bounds to `[_TLS_BASE - _PAGE, _TLS_BASE + 7*_PAGE)` (eliminating `UC_ERR_MAP` double-mapping / silent fallback to Python Unicorn), snapshotted/restored all 8 TLS pages in checkpoints, and expanded `stub_hook_hi` to `_NATIVE_LIBC_BASE - 4` so dynamically allocated `dlsym` stubs stay hooked.
- **Darwin `svc #0x80` 32-bit negative Mach traps (`emu_stubs.py`, `binary_loader.py`)**: Sign-extended 32-bit `w16` trap numbers (e.g. `0x00000000FFFFFFE4` → `-28` `task_self_trap`) and added a dedicated Mach trap name table instead of passing `abs(nr)` into the BSD syscall table.
- **ARM64e 40-bit PAC stripping & fault recovery (`binary_loader.py`, `emu_workbench.py`, `emu_stubs.py`, `os/ios/objc.py`)**: Stripped 40-bit PAC in `s_dispatch_once`, `ObjcRuntime`, and `UC_MEM_FETCH_UNMAPPED` recovery.
- **Android LiveBridge JNI RPC return/arg coercion (`os/android/jni_ext.py`)**: Handled `"false"` → `0`, `"true"` → `1`, `"null"` → `0` (`NULL` jobject), `byte[]` hex envelopes, and JNI descriptor-typed primitive arguments.
- **Mach-O `S_ZEROFILL`, truncated ELF/Mach-O guards, `BinaryIndexCache` invalidation & `trace_io` / `mcp_tools` hygiene (`binary_loader.py`, `binary_vmp.py`, `trace_io.py`, `mcp_tools.py`)**: Skipped `__bss`/`__common` zerofill sections at `fileoff=0`; guarded truncated ELF/Mach-O tables cleanly; keyed `BinaryIndexCache` on `_coreVersion` and skipped caching `partialImage=True`; concatenated split `x0_x15`+`x16_x30` rows and preserved `q0_q31`/`nzcv`/`flags` in `normalize_trace_row`; validated missing `path` before `profile`/`export_tracedb`/`merge_tracedb`, applied `objc_mocks`/`vfs_mounts`/`patch_hex` on session reuse, sliced/capped per-run call lists, made `binary` optional on `vmp_emu_dispatch`, and aligned `vmp_disasm(mode="strings")` limit to `500`.

---

## [0.8.1] — 2027-01-02

### Added
- **`cmp`-tree VMP dispatcher detection (`vm_devirt.py`, `trace_analysis.py`)**: Added `detect_cmp_tree_dispatchers()` (`cmpTreeDispatchers`, `kind: "cmp-tree"`) with automatic `primaryDispatcher` promotion producing `virtualCfg`, `handlerIsaTable`, and `virtualPseudoC` for compare-and-branch VM dispatch loops alongside indirect `br xN` and `x30`-ret dispatchers.
- **Bundle memory overlay & snapshot consistency visibility (`emu_stubs.py`, `emu_workbench.py`, `mcp_tools.py`)**: Added `memoryMap.bundleSegmentsApplied` (reporting exact VA, size, and `overlaysImage` per bundle segment) and `consistencyNote` on `vmp_snapshot_for_emu`.
- **Compact `vmp_analyze_binary` default view (`binary_vmp.py`, `mcp_tools.py`)**: Default `detail=false` bounds `indirectBranches` (24) and `imports` (48) to keep MCP payloads compact (~12 KiB), while `detail=true` returns full cached arrays (up to 2,000 imports / 512 indirect branches).

### Fixed
- **Truncated / `__TEXT`-only Mach-O crash (`binary_loader.py`, `binary_vmp.py`)**: Guarded `LC_SYMTAB`, `LC_SEGMENT_64`, section headers, and `__LINKEDIT` tables against out-of-bounds `struct.unpack_from` when analyzing partial/memory-dumped Mach-O binaries, emitting `partialImage: true`, `truncatedTables`, and an actionable `partialImageWarning` instead of crashing with `struct.error`.
- **Live bundle call-frame preservation (`emu_workbench.py`, `native_bridge.py`, `emu_stubs.py`)**: `vmp_emu_run(bundle=...)` now preserves snapshotted `x0..x7`, `sp`, and `x29` when mapped in an RW bundle stack segment instead of resetting them in `_setup_call_frame` / `run_native_threaded_from_workbench`, and verified AAPCS64 callee-saved safety across builtins.
- **Honest crash reporting for Rust `dh-vmp-native` (`native_bridge.py`, `mcp_tools.py`)**: Fatal signal terminations (`exitCode >= 128` or `finalPc != sentinel`, e.g., SIGSEGV `exitCode=139`) now accurately report `ok: false`, `completed: false`, `stopReason: "signal_crash"`, and `signal` instead of reporting `ok: true, stopReason: "returned"`.
- **External stub builtin validation (`emu_stubs.py`, `mcp_tools.py`)**: Unknown stub builtin names now enumerate `SUPPORTED_EXTERNAL_STUB_BUILTINS` directly in `ValueError` and MCP tool schemas.

---

## [0.8.0] — 2027-01-01

### Added
- **End-to-End Multi-Threaded POSIX (`pthread_*`) Emulation Wired to Rust `CooperativeScheduler` & Pure-Python Unicorn (`os/android/pthreads.py`, `native/src/{scheduler,observer,c_api}.rs`, `dh_vmp_native/{_ffi,session}.py`, `native_bridge.py`, `emu_workbench.py`, `mcp_tools.py`)**:
  - Upgraded Rust `CooperativeScheduler` with `BoundaryManager` hybrid stub & syscall callbacks, `ThreadState::{Joining, Parked}`, explicit `resume_pc` slice saving, `stopWhenMainExits` / `mainTid` controls, and 7 re-entrant C-ABI primitives (`dh_sched_current_tid`, `dh_sched_spawn`, `dh_sched_join`, `dh_sched_yield`, `dh_sched_exit`, `dh_sched_park_wait`, `dh_sched_wake`).
  - Added modular `PthreadManager` (`os/android/pthreads.py`) supporting `pthread_create`, `pthread_join` (with `void **retval` writeback), `pthread_detach`, `pthread_self`, `pthread_equal`, `pthread_exit`, `pthread_attr_*`, contended `pthread_mutex_*` (normal & recursive), 2-phase `pthread_cond_*` (`wait`/`timedwait`/`signal`/`broadcast`), `pthread_rwlock_*`, isolated per-thread `TPIDR_EL0` Bionic TLS pages + `pthread_key_*` (`create`/`delete`/`setspecific`/`getspecific`), `sched_yield`/`usleep`/`nanosleep`, `SYS_FUTEX`, lock-free atomic spinlock quantum preemption, and deterministic `pthread_deadlock` detection.
  - Added automatic `pthread_create` import detection + optional `enable_threading` and `thread_quantum_insns` parameters on `Arm64EmuWorkbench.run_call` and `vmp_emu_run`, with transparent pure-Python `uc.context_save`/`context_restore` cooperative fallback when `dh_vmp_native` is absent.

### Fixed
- **Custom-mapped RWX region sync in `native_bridge.py`**: `_sync_native_session_back_to_workbench` now syncs caller-mapped `wb.uc.mem_map(...)` regions back from `NativeEmuSession` into `wb.uc` alongside heap, writable segments, and anonymous mmap regions.

---

## [0.7.0] — 2027-01-01

### Added
- **Built-in Standard Java / Android JNI Class Library (`os/android/java_stdlib.py`)**:
  - Offline `unidbg`-style standard JNI runtime wired into `resolve_jni_invocation`, `NewObject`, and `Get*Field`: `java/security/MessageDigest` (`MD5`/`SHA-1`/`SHA-256`/`SHA-384`/`SHA-512`), `javax/crypto/Mac` (`Hmac*`) + `SecretKeySpec`, `javax/crypto/Cipher` (`AES/ECB|CBC/PKCS5|NoPadding` with automatic captured-key logging to `stub_calls`) + `IvParameterSpec`, `android/util/Base64` (`URL_SAFE`/`NO_PADDING`), `java/util/zip/CRC32`, `java/lang/{String,StringBuilder,System}`, `java/io/File`, `android/content/Context`, `PackageManager`/`PackageInfo`/`Signature`/`ApplicationInfo`, `Settings$Secure`, and `android/os/Build` + `Build$VERSION` static fields.
- **One-Shot Live-to-Offline Auto-Record `.dhbox` (`vmp_emu_run(export_dhbox_dir=..., export_harness_py=...)`, `dhbox.py`, `os/android/jni_ext.py`, `os/ios/objc.py`)**:
  - Automatically records resolved `LiveBridge.rpc_call` JNI & Objective-C responses alongside boundaries, VFS, properties, and initialized writable segments into a portable `.dhbox` v2 directory (and optional standalone runner script), enabling 100% zero-phone offline replay after a single live capture.
- **Commercial Crypto Summaries, ARM64 NEON/Crypto Lifting & Standalone Executable Python Codegen (`native/src/decompiler/{summaries,arm64_decode,specializer,ssa_ir}.rs`, `mcp_tools.py`)**:
  - Expanded semantic call summaries with GB/T 32905-2016 **SM3** (including stripped `.rodata`/immediate IV + `T_j` detection), RFC 4648 **Base64** (including stripped table detection), **HMAC-SHA256**, **CRC32**, and FIPS-197 **AES-128** block encryption.
  - Added full ARM64 NEON/Crypto specializer lifting for `LD1`/`ST1`, `EXT`, `TBL`/`TBX`, `REV64`/`REV32`/`REV16`, and single-round hardware `AESE`/`AESD`/`AESMC`/`AESIMC` (achieving 100% exhaustive coverage of all decoded `Arm64Op` variants).
  - Added `SsaFunction::emit_python()` (`pythonCode` on `vmp_analyze_trace(mode="decompile_native")` + optional `emit_python_path`) generating standalone, zero-dependency executable Python 3 algorithms directly from simplified SSA IR (verified 20/20 byte-exact against real NDK Clang `-O2 -s` stripped SM3 + MBA + Base64 binaries).
- **Prebuilt 4-Platform Real `dh_dynarmic` C++20 JIT Plugins (`native/dynarmic_bridge/`, `.github/workflows/build-dynarmic.yml`)**:
  - Switched `dynarmic_bridge` to actively maintained `lioncash/dynarmic` + `yuzu-mirror/ext-boost` (and Homebrew Boost/fmt + W^X on macOS arm64), fixed `NoExecuteFault` clean stop at `until_pc` and full `ClearHalt`, and verified real 4-platform builds (`win-x64`, `linux-x64`, `linux-arm64`, `macos-arm64`) plus live Windows `dh-vmp install-dynarmic` execution (**683.7 MIPS / 1.90x vs Unicorn 2**, bit-exact across 50M ARM64 instructions).

---

## [0.6.0] — 2027-01-01

### Added
- **Buffer-driven full signature function decompilation & semantic summaries (`native/src/decompiler/summaries.rs`, `specializer.rs`, `ssa_ir.rs`, `arm64_decode.rs`, `mcp_tools.py`)**:
  - Added `BufferParamSpec` (`buffer_specs` parameter on `vmp_analyze_trace(mode="decompile_native")`, `NativeDecompiler`, and `decompile_live_function`) so pointer-based signature functions (`int sign(const uint8_t *in, size_t len, uint8_t *out)`) decompile directly into typed C buffer signatures (`const uint8_t *in0`, `uint8_t *out3`, `out3[i] = ...`) with **20-vector bit-exact verification across BOTH `return X0` and every output buffer byte**.
  - Added semantic call summaries (`SummaryKind`: `memcpy`/`memmove`/`memset`/`strlen`/`strcmp` + FIPS 180-4 SHA-256 & RFC 1321 MD5 one-shot detection) covering both named symbols and conservative **stripped-binary constant-table/fingerprint detection** (emitting readable `dh_sha256(...)` / `dh_md5(...)` calls instead of exploding into 10,000+ unrolled compression nodes).
  - Expanded ARM64 NEON/SIMD decompiler coverage (`DUP.8B/16B/2D`, `MOVI.16B`, `ADD.2D`, `EOR.16B`, `AND.16B`, `ORR.16B`) so Clang `-O2` auto-vectorized post-mix loops decompile with `unknownInsnsCount == 0`.
- **AST-sandboxed community VMP patch packs (`patch_registry.py`, `patch_overlay.py`, `cli.py`)**:
  - Added fail-closed AST static security auditing (`audit_patch_source`, `audit_patch_path`) blocking disallowed imports (`subprocess`, `socket`, `os`, `ctypes`, internal modules), dangerous builtins (`open`, `eval`, `exec`, `__import__`), dunder sandbox escapes, credential leaks, zip path traversal, and SHA-256 manifest tampering — enforced on `export`, `install`, AND `PatchOverlayManager` load time.
  - Bundled 3 official ready-to-install environment packs (`android-device-profile`, `android-bionic-ext`, `ios-security-cf-ext`) with loose-file precedence over installed packs.
  - Added `dh-vmp patch {list,audit,install,uninstall,export}` CLI subcommands alongside existing `dh-vmp patches`.
- **Runtime-loadable optional Dynarmic ARM64 JIT C-ABI bridge (`native/src/backend.rs`, `native/src/c_api.rs`, `native/dynarmic_bridge/`, `cli.py`)**:
  - Upgraded `DynarmicBackendStub` into a full runtime-loadable `DynarmicBackend` implementing the 16-function `dh_dynarmic.h` C-ABI (ABI v1) via `LoadLibraryExW`/`dlopen` with **zero external Cargo dependencies** (`NativeEmuSession(backend="auto"|"unicorn"|"dynarmic")`, `init_dynarmic()`, `dh_native_backend_info()`, transparent fallback to Unicorn 2 when absent).
  - Added standalone C++20 CMake wrapper project `native/dynarmic_bridge/` + optional `.github/workflows/build-dynarmic.yml` + `dh-vmp install-dynarmic` CLI helper with SHA-256 verification.
- **CI/CD & Platform Expansion (`.github/workflows/ci.yml`, `.github/workflows/release.yml`)**:
  - Added native `linux-arm64` (`ubuntu-24.04-arm`, `manylinux_2_39_aarch64`) CI & Release wheels alongside `win_amd64`, `manylinux_x86_64`, `macos_arm64`, and `macos_x86_64`.
  - Upgraded all GitHub Actions to Node 24 native tags (`checkout@v7`, `setup-python@v7`, `upload-artifact@v7`, `download-artifact@v8`) and added PyPI OIDC Trusted Publisher support (`pypa/gh-action-pypi-publish@release/v1`) with `PYPI_API_TOKEN` fallback.

### Fixed
- **Overlay override on `br x16` trampoline stubs (`emu_stubs.py`)**: When a `@register_stub` patch overrides a trampoline stub (`pthread_once`, `dispatch_once`, `dl_iterate_phdr`) without modifying `X16`, `X16` now automatically defaults to `LR` so returning from the stub never jumps to address `0`.

---

## [0.5.0] — 2027-01-01

### Added
- **Zero-QEMU-recompile Rust + Unicorn 2 native accelerator bridge (`native_bridge.py` + optional `dh_vmp_native`)**:
  - Dynamically binds the already-installed Python `unicorn` shared library at runtime (zero build-time QEMU/C++ rebuilds across Python 3.10–3.14), auto-detecting `dh_vmp_native` and falling back transparently to pure-Python Unicorn when absent.
  - Supports runtime low-frequency **Syscall (`SVC #0` / `SVC #0x80`) & Stub (`UC_HOOK_CODE[stub_lo, stub_hi]`) callbacks** for zero-fallback hybrid execution at **100–1600+ MIPS** with zero overhead outside stub pages.
  - Exposes uncapped 4 KiB **COW sparse checkpoints (`< 0.1 ms`)**, cooperative multi-threading (`SYS_FUTEX`/`SYS_SCHED_YIELD`, per-thread `TPIDR_EL0`) + Linux AArch64 signal frames (`SIGSEGV`/`SIGILL`/`SIGTRAP` + `rt_sigreturn`), compact Delta+ZigZag+Varint **`DHDB`** + direct `adh-tracedb/v6-compat` export, and multi-core parallel differential stage segmentation (`vmp_probe_crypto(parallel_diff=True)`).
- **Automated White-Box AES-128 & SM4-128 DFA key recovery (`native_bridge.py`, `mcp_tools.py`)**:
  - Added `vmp_probe_crypto(run_dfa=True, dfa_alg="aes128"|"sm4", dfa_fault_pc=..., dfa_state_offset=..., dfa_max_trials=...)` delegating to parallel COW fault injection (covering both memory-write and `-O2` register-state targets) with noise-tolerant Piret-Quisquater AES-128 and GB/T 32907-2016 4-round SM4 peel-back master key recovery.
- **Native Rust ARM64 SSA Decompiler (`vmp_analyze_trace(mode="decompile_native")`)**:
  - Integrates the `xdec`-inspired native Rust ARM64 decompiler pipeline: TraceDB/JSONL-guided context-sensitive `Specializer` (with path-sensitive fork-and-merge and `BL` inlining), symbolic Loop Widening, Linear + Affine/Polynomial SiMBA & Hensel bijection cancellation, structured C emission, and **20-vector Bit-Exact Unicorn self-verification** (verified end-to-end against real NDK-compiled stripped Tier 1/2/3 VMP binaries).
- **Modular Python OS emulation layer (`os/vfs.py`, `os/android/*`, `os/ios/*`) & `.dhbox` v2 offline blackbox (`dhbox.py`)**:
  - Added `VirtualFS` (mounted directories, static/dynamic/stream files, clean `/proc/self/{maps,status,cmdline,stat}`, `/proc/cpuinfo`, `/system/build.prop`, seeded `/dev/urandom`, full POSIX virtual FD table).
  - Added `os/android/` (`LinuxSyscallDispatcher` covering 60+ ARM64 syscalls, `AndroidSystemProperties`, `AndroidSysrootLinker` + `setup_bionic_tls` for recursive `DT_NEEDED` sysroot loading & Bionic `TPIDR_EL0` slots, extended `JNIEnv` `Call*MethodV/A` + exception/frame slots, and streaming OpenSSL/BoringSSL/zlib/`FILE*`/`dl_iterate_phdr` hooks).
  - Added `os/ios/` (`DarwinSyscallDispatcher` for BSD syscalls & Mach traps, `ObjcRuntime` with `NSString`/`NSData`/`NSArray`/`NSDictionary`/`NSNumber`/`NSBundle`/`UIDevice`/`NSUUID`/`NSProcessInfo`/`NSUserDefaults`, and `IOSFrameworks` with streaming `CCCryptorCreate/Update/Final/Release`, Keychain, `MGCopyAnswer`, CoreFoundation, and `sysctl`/`sysctlbyname`).
  - Added `.dhbox` v2 (`DhBox.create_v2`, `DhBox.from_workbench`, `DhBox.load`, `apply_to_workbench`, `export_blackbox_harness` with optional local HTTP demo server), 100% backward compatible with `EmuBundle` v1.
- **`LiveBridge v2`, loader upgrades, persistent `SessionManager`, and lazy code paging**:
  - Extended `LiveBridge` with backward-compatible optional callbacks: `read_mem_batch`, `list_maps`, `rpc_call`, and `pull_module` (while preserving all 9 `VMP_TOOL_NAMES` and strict Android/iOS schema isolation).
  - Upgraded `binary_loader.py` with Mach-O `LC_DYLD_EXPORTS_TRIE` prefix-trie symbol parsing, `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` detection (`LoadedImage.encrypted`), and ELF `DT_RELA` + ARM64 TLS relocations (`R_AARCH64_TLS_TPREL64`/`TLSDESC`/`DTPMOD64`/`DTPREL64`).
  - Added LRU `SessionManager` (`DEFAULT_SESSION_MANAGER`) with cross-call `session_id`, `save_checkpoint_id`, `resume_checkpoint_id`, and `close_session` on `vmp_emu_run`, plus `UC_HOOK_MEM_FETCH_UNMAPPED` lazy code paging alongside data paging.
- **User-side AI Agent self-heal workflow & `dh-vmp` CLI (`patch_overlay.py`, `self_heal.py`, `pkg_updater.py`, `cli.py`)**:
  - Added crash-isolated, mtime-based hot-reload user patch overlay at `~/.decrypthub/vmp-patches/` (`register_syscall`, `register_stub`, `register_jni_mock`, `register_objc_mock`, `register_vfs_file`, `register_vmp_rule`) with zero MCP server restart required.
  - Added PEP 610 `direct_url.json` `editable` install detection (`is_package_editable`, `should_allow_auto_upgrade`) to protect developer checkouts from automatic PyPI overwrite.
  - Added structured actionable error diagnostics (`build_actionable_error`, `collect_runtime_diagnostics`, `vmp_emu_run(include_diagnostics=True)`) and the `dh-vmp` console CLI (`dh-vmp info`, `dh-vmp patches list|init-template|validate`, `dh-vmp dev-clone`, and strictly sanitized `dh-vmp report-issue` that automatically redacts secrets/paths and refuses binary/dump attachments).
- **Bilingual 1:1 documentation expansion (`docs/en/` <-> `docs/zh-CN/`)**:
  - Added mirrored guides for the native accelerator + `.dhbox` v2 workflow and the user-side AI Agent self-heal workflow, plus updated `LiveBridge v2` host wire specs (ADH `mode="snapshot"` / `read_batch` and IDH `native_call` / `oop_memory_read_batch` / `MH_DYLIB_IN_CACHE` repacking), MCP reference, and Python API reference.

---

## [0.4.0] — 2026-12-30

### Added
- **Billion-scale VMP anti-explosion toolkit (`emu_workbench.py`, `stage_profiler.py`, `mcp_tools.py`)**:
  - **C-layer I/O Watchpoint timeline locator (`locate_io_window()` + `vmp_emu_run(locate_io=True)`)**: Attaches address-range `UC_HOOK_MEM_READ`/`UC_HOOK_MEM_WRITE` (plus libc stub-level overlap notifications) and steps bare QEMU-JIT chunks with zero `UC_HOOK_CODE`/`UC_HOOK_BLOCK` overhead, pinpointing exact input/output windows across 100M–500M+ instructions without guessing `skip_insns`.
  - **Sparse dirty-page Checkpoint / Resume (`capture_checkpoint()`, `restore_checkpoint()`, `resume_from_checkpoint()`, `checkpoint_seq`)**: Bare-metal QEMU-JIT fast-forward to `target_seq` + 4 KiB sparse dirty-page snapshot for sub-10 ms repeated window resumes across `full+record_mem`, `dispatcher`, `edge`, `heatmap`, and `probe_pipeline_stages(..., start_after_seq=...)`.
  - **Constant-memory Execution Heatmap & Phase Segmentation (`trace_mode="heatmap"`)**: Bounded `(from_pc, to_pc) -> {hits, first_seq, last_seq}` edge table + time-bucket Jaccard similarity phase segmentation (`executionPhases`) with zero `traceRows` memory growth.
  - **Online Loop Folding (`fold_loops=True`, `fold_loop_keep_iters=2` in `trace_mode="dispatcher"`)**: Streaming period-P cycle detector collapses 50K+ repeating VM loop iterations into genuine leading + exit-iteration rows while preserving exact Virtual CFG and `virtualPseudoC` lifting.
- **Shared dual-package PyPI/mirror self-update & MCP version-skew helper (`pkg_updater.py`)**:
  - Eliminates `decrypthub-vmp-core` sub-dependency lag across `pip`, `uv tool upgrade --reinstall-package`, and `pipx` + `pipx runpip`.
  - Supports PyPI JSON API with automatic fallback to PEP 503/691 China mirrors (Tsinghua / Aliyun) and builds non-blocking structured `updateNotice` payloads for MCP `initialize` / `quick_triage`.
- **100M-instruction NDK stress suite (`tests/test_vmp_core_0_4_0.py`, `tests/fixtures/commercial_vmp/billion_scale_vmp.c`)**:
  - Verified against stripped Android NDK Clang ARM64 `-O2 RELR` binaries running ~100M multi-phase instructions and 300K-cycle VM loops.

---

## [0.3.0] — 2026-12-30

### Added
- **Zero-full-trace dataflow stage locator & modified crypto table differ (`stage_profiler.py`)**:
  - `probe_pipeline_stages()`: Lightweight differential `UC_HOOK_MEM_WRITE` clustering (zero instruction disassembly overhead) segments obfuscated functions into chronological intermediate stages (e.g., assembled plaintext → hash/cipher core → custom encoding) with exact writer file VAs, affected input labels, entropy, and printable previews.
  - `detect_modified_crypto_tables()`: Scans static binary sections and live emulator memory for modified Base64 alphabets, modified AES S-Boxes / custom 256-byte permutations, and standard/partially-modified MD5, SHA-1, SHA-256, and SM3 IVs.
  - Wired into `vmp_probe_crypto` (`probe_stages`, `detect_modified_tables`, `run_init_arrays`, `run_jni_onload`).
- **Hybrid micro-emulation OLLVM CFF deflattener (`cff_deflatten.py` + `vmp_emu_dispatch(mode="deflatten")`)**:
  - `deflatten_cff_function()` combines static dispatcher/switch-spine carving with Unicorn force-branch micro-emulation over ARM64 `csel`/`csinc`/`csinv`/`csneg` and conditional branches (`b.<cond>`, `cbz`/`cbnz`, `tbz`/`tbnz`), collapses opaque predicates (BCF), outputs clean real-block CFGs and linearized disassembly, and optionally generates `apply_deflatten_ida.py`.
  - Exposed via `vmp_emu_dispatch(mode="deflatten")` so the shared 9-tool MCP surface remains 100% drop-in compatible with existing ADH and IDH releases.
- **Offline initialization bootstrap & companion binaries (`binary_loader.py`, `emu_jni.py`, `emu_stubs.py`, `emu_workbench.py`)**:
  - Reconciles ELF `.init_array` entries against `RELA`/`APS2`/`RELR` relocations and parses modern iOS 16+ Mach-O `__init_offsets` (`S_INIT_FUNC_OFFSETS = 0x16`).
  - Added `Arm64EmuWorkbench.run_init_arrays()`, `run_jni_onload()` (capturing `RegisterNatives` bindings and allowing `resolve_symbol()` by registered Java method name), `load_extra_image()` (re-binding matching main GOT imports), and `setup_java_vm()`.
  - Added high-frequency offline stubs: `dispatch_once` / `dispatch_once_f`, pure-Python `CCCrypt` (AES-128/192/256 ECB/CBC + PKCS7 with automatic key logging), `CCHmac` / OpenSSL `HMAC` (`EVP_sha1`/`md5`/`sha256`/`sha512`), `CC_SHA1`/`SHA1`, `CC_SHA512`/`SHA512`, `SecRandomCopyBytes`, `bzero`/`explicit_bzero`/`memset_s` (with pre-zeroize transient key capture), `strnlen`, `strlcpy`, and `dlopen`/`dlsym`/`dlclose`.
  - Added `run_init_arrays`, `run_jni_onload`, and `extra_binaries` parameters to `vmp_emu_run`.
- **True algebraic SiMBA & encrypted/variable-length bytecode devirtualization (`ssa_expr.py`, `vm_devirt.py`)**:
  - Replaced hardcoded candidate enumeration in `_try_simba_simplify()` with true Boolean-lattice Möbius inversion over up to 4 atomic variables modulo $2^{64}$ / $2^{32}$, simplifying arbitrary-coefficient linear MBA expressions (e.g., `3*(a^b) + 6*(a&b) - 3*a -> 3*b`, `5*(a|b) - 5*(a&b) -> 5*(a^b)`) with full-width concrete probe verification.
  - Upgraded `vm_devirt.py` to iterate exact per-block `vpcs` (fixing variable-length and negative-stride Virtual Pseudo-C) and to render encrypted/rolling-key bytecode VMs directly from decrypted dispatch registers (`regs_v` + `field_to_reg`) instead of raw encrypted bytes.
- **Enterprise bilingual documentation & CI verification**:
  - Full 1:1 English (`README.md`, `docs/en/`) and Simplified Chinese (`README.zh-CN.md`, `docs/zh-CN/`) documentation architecture with automated CI verification (`scripts/check_docs.py`), `CONTRIBUTING.md`, `SECURITY.md`, and GitHub Issue/PR templates.
- **Commercial-grade real-compiler hardening & E2E verification (`tests/test_commercial_vmp_e2e.py`)**:
  - Verified against real Android NDK (Clang 17 & Clang 19 `-O2 -Wl,--pack-dyn-relocs=android+relr` stripped ARM64) fixtures plus `libadhvmp_bench_stripped.so`.
  - Hardened `cff_deflatten.py` for static & dynamic ARM64 jump-table CFF (`adr/ldrb/add/br xN`), LICM-hoisted prologue `csel`s, pre-header switch entries, libc-stub unmapped pointer auto-promotion, and algebraic BCF parity pruning across both Clang-17 (`madd`) and Clang-19 (`mvn + mul`).
  - Hardened `vm_handler_lifter.py`, `vm_devirt.py`, `trace_analysis.py`, and `emu_workbench.py` for stack-allocated VRF (`mov xK, sp`), rolling-key overfitting guards & decrypted composite prelude substitution (`expr_to_reg`), pipelined direct-threaded variable-length Stack-VMs (`add`/`ldurb` prefetch + narrow 32-bit `vsp` loads + indirect `DUP` + non-truncated variable-length operand bytes), `cset`, `ubfiz`, `adrp`/`adr`, `movk`, `bl` return clobbering, indirect `csel`-to-VPC branches, and static `tbz` BCF dead-block skipping.

---

## [0.2.0] — 2026-12-30

### Added
- **Mach-O & ELF loader upgrades (`binary_loader.py`)**:
  - Support for `arm64e` userland `LC_DYLD_CHAINED_FIXUPS` pointer formats `ptr_fmt=9` and `ptr_fmt=12` with PAC bit stripping (`strip_arm64_pac`).
  - Support for legacy iOS 12–14 `LC_DYLD_INFO_ONLY` rebase/bind streams and `__PAGEZERO` skipping.
  - Full `PT_DYNAMIC` symbol and relocation parsing for stripped ELF64 binaries (`e_shnum=0`) plus `R_AARCH64_IRELATIVE` handling.
- **Static & dynamic VMP detection (`binary_vmp.py`, `trace_analysis.py`)**:
  - Copied-LR `x30` inline jump-table detection (including `sxtw`/`ldrsw`), polymorphic `br x16/x17` dispatcher detection, ARMv8.2 crypto instruction page scanning (`pmull`, `sm4e`, etc.), and runtime-decrypted dynamic heap LUT classification (`dynamic-rw`).
- **Emulation & stub runtime (`emu_workbench.py`, `emu_stubs.py`, `emu_jni.py`, `emu_bundle.py`)**:
  - Active opcode probing (`trace_dispatch(..., probe_opcodes=True)`) with automatic injection-site backtracking prior to jump-table lookup.
  - RWX `mmap` + `mprotect` support with translation-block (TB) cache invalidation on `patch_bytes` and `mprotect`.
  - C++ runtime stubs (`__cxa_guard_acquire`, `__cxa_guard_release`, `new`/`delete`), expanded `snprintf` formatting, and `TPIDRRO_EL0` initialization.
  - Overlapping segment difference mapping and full `NZCV` / `Q0..Q31` restoration in `EmuBundle`.
  - Expanded 232-slot `JNIEnv` stubs (`GlobalRef`, `RegisterNatives`, `GetJavaVM`, `GetPrimitiveArrayCritical`).
  - Full crash diagnostics (`crashDiagnostics`) preserved alongside partial traces on `UcError`.
- **Trace slicing, SSA lifting & devirtualization (`trace_slicer.py`, `ssa_expr.py`, `vm_devirt.py`, `vm_handler_lifter.py`)**:
  - Multi-register NEON `ld1`/`sha256su0`/`usra` taint tracking (`track_simd=True`), `stub_call` taint barriers, and post-PC-divergence memory write tracking in `diff_trace_rows`.
  - Exact 32-bit `wN` zero-extension semantics before shifts in `lift_trace_slice`, OLLVM `-sub` linear-MBA algebraic simplification, and CSE temporary-variable factoring (`factor_complex_expr_temps`).
  - Direct-Threaded multi-dispatcher merging (`threaded-multi-dispatcher`), variable-length bytecode Virtual CFG reconstruction without shattering straight-line blocks, and handler lifting through internal opaque predicates.
- **Expanded cryptographic scanners (`aes_scanner.py`)**:
  - Added AES-192, SM4 32-round key schedule, and ChaCha20 state matrix scanners, plus unaligned stack/heap scanning (`scan_unaligned=True`) and unified `scan_buffer_crypto_schedules`.
- **MCP schema enhancements (`mcp_tools.py`)**:
  - Added `pid` support for iOS Mode-0 out-of-process memory reads on `vmp_snapshot_for_emu` and `vmp_emu_run`.
  - Expanded `args` capacity up to 16 arguments (AAPCS64 `x0..x7` + stack spills) and added custom `arg_template` support to `vmp_probe_crypto` and `vmp_verify_oracle`.
  - Honest `ok: false` reporting when all live snapshot memory ranges fail to read.
- **CI/CD & Packaging**:
  - Cross-OS GitHub Actions CI matrix (Ubuntu Python 3.10/3.12/3.13 + Windows Python 3.12), automated tag-aligned Release/PyPI workflow, LF `.gitattributes`, and PEP 639 license metadata.

---

## [0.1.1] — 2026-12-30

### Fixed
- **Android NDK 25–29 packed relocations (`binary_loader.py`, `emu_workbench.py`)**: Added `decode_elf64_relr` (`SHT_RELR` / `DT_RELR`) and `decode_android_rela_aps2` (`SHT_ANDROID_RELA` / `APS2`) with `PT_DYNAMIC` fallback for stripped binaries, eliminating `UC_ERR_FETCH_UNMAPPED` on `.data.rel.ro` jump tables.
- **Page-safe `read_cstr` (`emu_stubs.py`)**: Changed string reads to chunk along 4 KiB page boundaries so strings near segment tails never cross into unmapped holes (`UC_ERR_READ_UNMAPPED`).

---

## [0.1.0] — 2026-12-29

### Added
- Initial standalone extraction of the 18-module `decrypthub_vmp_core` package shared by AndroidDecryptHub (ADH) and IOSDecryptHub (IDH).
- Unified ELF64/Mach-O 64 ARM64 loader, `x30` dispatcher analyzer, SQLite index cache, Unicorn ARM64 workbench (`UC_CPU_ARM64_MAX`), 232-slot `JNIEnv` mixin, POSIX/Bionic/Darwin `svc #0`/`svc #0x80` stubs, transient AES-128/256 capture prior to `free`/`memset`, `adh-tracedb/v6-compat` TraceDB exporter/merger, DAG-safe SSA lifter, Oracle parity verifier, 9 shared `vmp_*` MCP tools with platform schema isolation, and standalone `decrypthub-vmp-mcp` stdio server.

[0.5.0]: https://github.com/decrypthub/decrypthub-vmp-core/releases/tag/v0.5.0
[0.4.0]: https://github.com/decrypthub/decrypthub-vmp-core/releases/tag/v0.4.0
[0.3.0]: https://github.com/decrypthub/decrypthub-vmp-core/releases/tag/v0.3.0
[0.2.0]: https://github.com/decrypthub/decrypthub-vmp-core/releases/tag/v0.2.0
[0.1.1]: https://github.com/decrypthub/decrypthub-vmp-core/releases/tag/v0.1.1
[0.1.0]: https://github.com/decrypthub/decrypthub-vmp-core/releases/tag/v0.1.0
