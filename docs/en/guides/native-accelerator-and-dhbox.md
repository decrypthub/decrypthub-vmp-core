# Native Accelerator (`dh_vmp_native`), Modular OS Layer & `.dhbox` v2 Guide

**English** | [简体中文](../../zh-CN/guides/native-accelerator-and-dhbox.md) · [English Index](../README.md)

`decrypthub-vmp-core 0.8.0` ships an optional zero-QEMU-recompile Rust acceleration layer (`dh_vmp_native`, plus a runtime-loadable optional `dh_dynarmic` ARM64 JIT plugin with 4-platform prebuilt releases), a modular `chomper`/`unidbg`-inspired Python OS emulation layer (`VirtualFS`, `os/android` including built-in offline `java_stdlib.py` and end-to-end multi-threaded `pthreads.py`, `os/ios`), self-contained `.dhbox` v2 offline blackbox bundles with one-shot Live-RPC Auto-Record, automated White-Box AES-128 & SM4-128 DFA key recovery, and a buffer-driven native Rust ARM64 SSA decompiler with commercial crypto summaries and direct executable Python 3 codegen.

All capabilities remain **strictly optional at install time**: when `dh_vmp_native` is not installed, `decrypthub-vmp-core` falls back cleanly to the pure-Python Unicorn backend without errors or build requirements.

---

## 1. Zero-QEMU-Recompile Native Accelerator (`dh_vmp_native`)

### Dynamic Unicorn 2 Binding

`decrypthub-vmp-native` (`dh_vmp_native`) compiles as a compact zero-Cargo-dependency Rust C-ABI shared library (`dh_vmp_native.dll` / `libdh_vmp_native.so` / `libdh_vmp_native.dylib`). At runtime it dynamically binds the `unicorn` shared library already shipped by the active Python `unicorn` wheel via `LoadLibraryExW` / `dlopen`, eliminating QEMU C/C++ rebuilds and supporting **Python 3.10–3.14** out of the box via `ctypes`.

Inspect availability and active capabilities at any time:

```python
from decrypthub_vmp_core import get_native_status

print(get_native_status())
# {
#   "available": True,
#   "backend": "dh-vmp-native",
#   "version": "0.8.0",
#   "unicornVersion": "2.1",
#   "capabilities": ["run_heatmap", "capture_checkpoint", "diff_runs", "run_dfa", "decompile_trace"],
#   ...
# }
```

Or from the terminal:

```bash
dh-vmp info
```

> You can point `decrypthub-vmp-core` to a local source build of `dh_vmp_native` by setting `DECRYPTHUB_VMP_NATIVE_PATH=/path/to/decrypthub-vmp-native/python`.

### Optional Runtime-Loadable Dynarmic ARM64 JIT Plugin (`dh_dynarmic`)

For ultra-high-throughput bare-metal L0 loops, `dh_vmp_native` implements a 16-function C-ABI (`native/dynarmic_bridge/include/dh_dynarmic.h`, ABI v1) that dynamically discovers and loads `dh_dynarmic.dll` / `libdh_dynarmic.so` / `libdh_dynarmic.dylib` from `DH_DYNARMIC_LIB` or `~/.decrypthub/native/` via `LoadLibraryExW` / `dlopen`:

```bash
# Preview platform release URL & install destination (or build from native/dynarmic_bridge/)
dh-vmp install-dynarmic --dry-run
```

```python
from dh_vmp_native import NativeEmuSession, native_backend_info

print(native_backend_info()["availableBackends"])
# "auto" routes pure L0 runs to Dynarmic when installed and falls back transparently to Unicorn 2
with NativeEmuSession(backend="auto") as sess:
    ...
```

### Zero-Fallback Hybrid Boundary Callbacks (100–1600+ MIPS)

Commercial VMP binaries frequently mix **100M+ instructions of pure obfuscated math** with **low-frequency OS syscalls, JNI calls, ObjC selectors, or libc/crypto stubs**. Rather than dropping the entire run back to slow Python hooks, `dh_vmp_native` executes inside native Unicorn 2 JIT and traps into Python only on low-frequency boundaries:

- **Syscall boundary (`UC_HOOK_INTR`)**: Intercepts ARM64 `SVC #0` (Linux) and `SVC #0x80` (Darwin), extracts `svc_imm`, performs single-call 35-register batch GPR I/O, supports re-entrant `mem_read`/`mem_write`/`mmap`, and returns `CALLBACK_CONTINUE` / `CALLBACK_STOP_OK` / `CALLBACK_UNHANDLED`.
- **Stub boundary (`UC_HOOK_CODE[stub_lo, stub_hi]`)**: Strictly address-filtered to the synthetic stub region (`0x6_0000_0000..`), imposing **zero hook overhead** on all VMP/application code outside the stub page. Pure memory/string libc helpers (`memset`, `memcpy`, `memmove`, `memcmp`, `strlen`, `strcmp`, `strncmp`, `memchr`, `strcpy`) are also mapped directly as native ARM64 leaf instructions for zero-callback JIT speed.
- **Runtime compatibility**: Hybrid callbacks work identically across **L0**, **L1**, **L2**, and COW checkpoints.

### L0–L3 Observation Modes, COW Checkpoints, Multi-Threading & Signals

| Tier | Engine Mode | Overhead & Speed | Key Capabilities |
| --- | --- | --- | --- |
| **L0** | Bare-Metal JIT (`run_l0`) | Zero hooks on non-stub code (**100–1600+ MIPS**) | Fast blackbox execution, oracle evaluation, and warm-up fast-forward. |
| **L1** | Native Heatmap (`trace_mode="heatmap"`, `run_heatmap`) | ~30–40x faster than Python Unicorn hooks | Fixed 5.2 MiB flat open-addressed edge table, Jaccard similarity phase segmentation, and C-layer range-filtered R/W I/O watchpoints. |
| **L2** | Breakpoints & TraceDB | Targeted hooks only | Conditional PC breakpoints, compact Delta+ZigZag+Varint **`DHDB`** trace storage, direct `adh-tracedb/v6-compat` export, single-call batch dispatcher snapshots, and $O(N)$ generalized loop folding (period up to 4096). |
| **L3 / COW** | Layered 4 KiB Sparse COW Memory | **`< 0.1 ms`** checkpoint restore; zero-copy `Arc` Layer 0 | Uncapped 4 KiB sparse dirty-page checkpoints, demand-paged Layer 1 (`READ\|WRITE\|FETCH_UNMAPPED`), multi-core parallel `diff_stages_parallel` (`parallel_diff=True`), `CooperativeScheduler` (`SYS_FUTEX`, `SYS_SCHED_YIELD`, per-thread `TPIDR_EL0`), and Linux AArch64 `SignalDispatcher` (`siginfo_t` + `ucontext_t` + `rt_sigreturn` for `SIGSEGV`/`SIGILL`/`SIGTRAP`). |

---

## 2. Modular Python OS Emulation Layer (`os/`)

Inspired by `chomper` and `unidbg`, `decrypthub-vmp-core` organizes OS environment simulation into clean, hackable Python modules automatically attached to `Arm64EmuWorkbench`:

### Programmable `VirtualFS` (`os/vfs.py`)

`VirtualFS` provides a snapshot-able POSIX virtual filesystem and FD table (`open`/`openat`, `read`, `pread64`, `write`, `lseek`, `stat`/`fstat`/`newfstatat`, `close`, `dup`, `readlinkat`, `faccessat`, `getdents64`) with clean anti-detection defaults:

- Synthesizes clean `/proc/self/maps` directly from live emulator segments (zero Frida/Zygisk/memfd artifacts).
- Provides `/proc/self/status` (configurable `tracer_pid`), `/proc/self/cmdline`, `/proc/self/stat`, `/proc/cpuinfo`, `/system/build.prop`, and deterministic SHA-256 CTR `/dev/urandom` & `/dev/random`.
- Mount custom static files, dynamic generators, streaming devices, or host directories:

```python
from decrypthub_vmp_core import Arm64EmuWorkbench

wb = Arm64EmuWorkbench("libtarget.so")
wb.vfs.mount_file("/data/local/tmp/license.dat", b"VALID-KEY-001")
wb.vfs.mount_dynamic("/proc/uptime", lambda: b"12345.67 98765.43\n")
wb.vfs.mount_dir("/data/data/com.example.app/files", "./extracted_app_files")
```

### Android Environment (`os/android/`)

- **`LinuxSyscallDispatcher` (`os/android/syscalls.py`)**: Table-driven dispatcher covering 60+ ARM64 `svc #0` syscalls wired to `VirtualFS` and `PatchOverlayManager`.
- **`AndroidSystemProperties` (`os/android/properties.py`)**: Configurable property store (`ro.build.version.sdk`, `ro.product.model`, `ro.debuggable=0`, `ro.secure=1`, `ro.boot.verifiedbootstate=green`, etc.) wired to `__system_property_get`, `property_get`, `__system_property_find`, `__system_property_read`, and zero-reentry trampoline `__system_property_read_callback`.
- **`AndroidSysrootLinker` & `setup_bionic_tls` (`os/android/linker.py`)**: Recursively resolves `DT_NEEDED` dependencies from `~/.decrypthub/sysroot/android-api-<N>/` (or custom `sysroot_dir`, with optional `LiveBridge.pull_module` auto-caching) and populates realistic Bionic `TPIDR_EL0` TLS slots (`TLS_SLOT_SELF`, `THREAD_ID`, `ERRNO`, `STACK_GUARD`) plus ELF `PT_TLS` / `R_AARCH64_TLS_TPREL64` / `R_AARCH64_TLSDESC` relocations.
- **Multi-Threaded POSIX Runtime (`os/android/pthreads.py` ↔ Rust `CooperativeScheduler`)**: Full end-to-end `pthread_create`, `pthread_join` (with `void **retval` writeback), `pthread_detach`, `pthread_self`, `pthread_exit`, contended `pthread_mutex_*` (normal & recursive), 2-phase `pthread_cond_*` (`wait`/`signal`/`broadcast`), `pthread_rwlock_*`, isolated per-thread `TPIDR_EL0` Bionic TLS pages & `pthread_key_*`, `sched_yield`/`usleep`/`nanosleep`, `SYS_FUTEX`, lock-free spinlock quantum preemption (`thread_quantum_insns`), and deterministic `pthread_deadlock` detection — auto-enabled whenever an image imports `pthread_create`, with transparent pure-Python fallback.
- **Extended JNI, Built-in Java/Android Stdlib & Streaming Library Hooks (`os/android/jni_ext.py`, `os/android/java_stdlib.py`, `os/android/hooks.py`)**: Adds `Call*MethodV/A`, `CallStatic*MethodV/A`, `NewObject*`, `IntArray`/`ObjectArray`, `Exception*`/`ThrowNew`, `Push/PopLocalFrame`, built-in offline Java/Android standard classes (`MessageDigest` MD5/SHA-1/SHA-256/SHA-384/SHA-512, `Mac` HMAC, `Cipher` AES/ECB|CBC with automatic key capture, `android/util/Base64`, `CRC32`, `String`/`StringBuilder`/`System`/`File`, `Context`/`PackageManager`/`PackageInfo`/`Signature`/`ApplicationInfo`, `Settings$Secure`, `Build`/`Build$VERSION`), `dl_iterate_phdr` (zero-reentry trampoline), `dladdr`, streaming OpenSSL/BoringSSL (`SHA*`/`MD5`/`EVP_MD_CTX_*`/`EVP_CIPHER_CTX_*` with automatic AES key capture), streaming `zlib` (`deflate*`/`inflate*`), and `VirtualFS`-backed `FILE*` streams.

### iOS Environment (`os/ios/`)

- **`DarwinSyscallDispatcher` (`os/ios/syscalls.py`)**: Extensible Darwin ARM64 `svc #0x80` BSD syscall (`x16 > 0`) and Mach trap (`x16 < 0`, e.g., `mach_task_self`, `mach_vm_allocate`, `mach_timebase_info`) dispatcher.
- **`ObjcRuntime` (`os/ios/objc.py`)**: Python-backed Objective-C runtime (`objc_getClass`, `sel_registerName`, `objc_msgSend`, `objc_msgSendSuper2`, `objc_alloc*`, ARC retain/release/autorelease pools, auto-decoding static Mach-O `CFConstantString` structs) supporting `NSString`, `NSMutableString`, `NSData`, `NSMutableData`, `NSArray`, `NSMutableArray`, `NSDictionary`, `NSMutableDictionary`, `NSNumber`, `NSBundle`, `UIDevice`, `NSUUID`, `NSProcessInfo`, `NSUserDefaults`, custom `mock_selector()`, user patch overlays, and automatic `LiveBridge.rpc_call` fallback.
- **`IOSFrameworks` (`os/ios/frameworks.py`)**: Streaming CommonCrypto (`CCCryptorCreate`/`Update`/`Final`/`Release`/`GetOutputLength` with automatic key capture), in-memory Keychain (`SecItemAdd`/`CopyMatching`/`Update`/`Delete`), MobileGestalt (`MGCopyAnswer`), CoreFoundation (`CFData*`/`CFString*`/`CFRetain`/`CFRelease`), and Darwin `sysctl`/`sysctlbyname` (including `CTL_KERN/KERN_PROC/KERN_PROC_PID` `P_TRACED` anti-debug synthesis).

---

## 3. `.dhbox` v2 Self-Contained Offline Blackbox (`DhBox`)

`.dhbox` v2 extends `EmuBundle` v1 (`schemaVersion: 2`) while staying **100% backward compatible** with v1 loaders. In addition to binary segments, registers, and recorded boundaries, a `.dhbox` directory snapshots:

- `image/<binary>` — Optional portable copy of the target ELF/Mach-O image;
- `env.json` — Platform, `tracerPid`, `fixedTimeSec`, `randomSeed`, Android properties, JNI/ObjC mocks (automatically merging any Live-RPC responses recorded during the run), `sysrootFiles`, `targetSymbol`, and `defaultArgs`;
- `vfs/` — `vfs_manifest.json` + SHA-256 verified VirtualFS file blobs;
- `sysroot/` — Optional companion/sysroot `.so`/`.dylib` images for zero-phone replay.

> **One-Shot Live-RPC Auto-Record via MCP**: Pass `export_dhbox_dir="out/sign.dhbox"` and optionally `export_harness_py="out/run_sign_offline.py"` directly to `vmp_emu_run` while connected to a live device — every JNI/ObjC Live-RPC response observed during the call is automatically captured and frozen into `env.json` for zero-phone offline replay.

### Export from Workbench & Generate a Standalone Harness

```python
from decrypthub_vmp_core import Arm64EmuWorkbench, DhBox

wb = Arm64EmuWorkbench("libtarget.so", tracer_pid=0)
wb.android_properties.set("ro.product.model", "Pixel 8 Pro")
wb.vfs.mount_file("/data/local/tmp/cfg.json", '{"env":"prod"}')
wb.run_init_arrays()

# 1. Freeze everything into a portable .dhbox directory
box = DhBox.from_workbench(
    wb,
    "out/sign.dhbox",
    target_symbol="sign_vmp",
    default_args=[
        {"type": "bytes", "hex": "68656c6c6f"},
        5,
        {"type": "outbuf", "size": 32},
    ],
)

# 2. Generate a standalone offline Python CLI / local HTTP demo runner
runner_py = box.export_blackbox_harness("out/run_sign_offline.py")
```

Run the exported blackbox anywhere without a phone attached:

```bash
# One-shot offline call with custom payload
python out/run_sign_offline.py --text "hello-world" --out-size 32

# Or start a local loopback HTTP blackbox server on 127.0.0.1:8787
python out/run_sign_offline.py --serve 8787
```

---

## 4. Automated White-Box AES-128 & SM4-128 DFA Workflow

When a binary embeds Chow-style or custom table-driven **White-Box AES-128** or **White-Box SM4-128** (so no plaintext key schedule exists in memory), invoke `vmp_probe_crypto` with `run_dfa=True` and `dfa_alg="aes128"` or `dfa_alg="sm4"`:

```python
from decrypthub_vmp_core import dispatch_vmp_tool

# Automated White-Box AES-128 Piret-Quisquater DFA
aes_dfa = dispatch_vmp_tool(
    "vmp_probe_crypto",
    {
        "binary": "libwhitebox.so",
        "symbol": "wb_aes_encrypt",
        "payload_hex": "00112233445566778899aabbccddeeff",
        "out_size": 16,
        "arg_template": ["$payload_ptr", "$out_ptr"],
        "run_dfa": True,
        "dfa_alg": "aes128",
        "dfa_max_trials": 256,
    },
)
print("Recovered AES-128 key:", aes_dfa["dfa"].get("masterKeyHex"))

# Automated White-Box SM4-128 (GB/T 32907-2016) 4-round peel-back DFA
sm4_dfa = dispatch_vmp_tool(
    "vmp_probe_crypto",
    {
        "binary": "libwhitebox_sm4.so",
        "symbol": "wb_sm4_encrypt",
        "payload_hex": "0123456789abcdeffedcba9876543210",
        "out_size": 16,
        "arg_template": ["$payload_ptr", "$out_ptr"],
        "run_dfa": True,
        "dfa_alg": "sm4",
        "dfa_max_trials": 512,
    },
)
print("Recovered SM4-128 key:", sm4_dfa["dfa"].get("masterKeyHex"))
```

How the native DFA engine handles real `-O2` binaries:
- **Dual fault injection**: Runs multi-core parallel COW Unicorn trials injecting single-byte faults into both **memory writes** (stack/heap state buffers) and **`-O2` register-resident states**.
- **AES-128 solver**: Noise-tolerant consensus Piret-Quisquater Round-9 DFA with automatic Round-10 -> Master Key inversion and verification.
- **SM4-128 solver**: Exact GB/T 32907-2016 $L^{-1}$ differential filtering with 4-round sequential peel-back (`rk[31] -> rk[30] -> rk[29] -> rk[28] -> MK`), supporting both ciphertext-only and known-plaintext verification.

> For large multi-stage obfuscated pipelines, combine `parallel_diff=True` first to locate the exact crypto-core stage VA and ciphertext offset (`dfa_state_offset` / `dfa_fault_pc`) before launching `run_dfa=True`.

---

## 5. Native Rust ARM64 SSA Decompiler (`mode="decompile_native"`)

When static VMP devirtualization or linear-MBA lifting hits heavily obfuscated handlers (e.g., nested Stack-VMs, per-slot encrypted VRF registers, polynomial/affine MBA, or `x30` trampolines), run the `xdec`-inspired Rust SSA decompiler via `vmp_analyze_trace(mode="decompile_native")`:

1. **Collect TraceDB or edge trace** with `vmp_emu_run(..., trace_mode="edge", export_tracedb_dir="out/tracedb")`.
2. **Decompile & Bit-Exact Verify** with `vmp_analyze_trace`:

```python
from decrypthub_vmp_core import dispatch_vmp_tool

dec = dispatch_vmp_tool(
    "vmp_analyze_trace",
    {
        "path": "out/tracedb",
        "mode": "decompile_native",
        "binary": "libvmp_stripped.so",
        "entry_va": "target_sign",
        "param_count": 4,
        "buffer_specs": [
            {"reg": 0, "lenReg": 1, "len": 16, "isOutput": False},
            {"reg": 3, "len": 32, "isOutput": True},
        ],
        "emit_python_path": "out/decompiled_sign.py",
        "max_nodes": 500000,
        "verify_vectors": 20,
    },
)
print("Bit-exact verified:", dec.get("verified"), dec.get("verifyPassed"), "/", dec.get("verifyTotal"))
print(dec.get("cCode", ""))
print(dec.get("pythonCode", ""))
```

### Inside the Native Decompiler Pipeline
- **Context-sensitive `Specializer` + Buffer Parameters (`buffer_specs`)**: Evaluates the binary along TraceDB-guided edges using a unified byte-addressed `ShadowMem`, maps pointer arguments (`in` / `out` / `inout`) into symbolic input/output buffers (`const uint8_t *in0`, `uint8_t *out3`), eagerly cancels Tier-3 encrypted VRF accesses, lifts exhaustive ARM64 NEON/Crypto (`LD1`/`ST1`, `EXT`, `TBL`/`TBX`, `REV64`/`REV32`/`REV16`, `DUP`/`MOVI`/`EOR`/`AND`/`ORR`/`ADD.2D`, `AESE`/`AESD`/`AESMC`/`AESIMC`), penetrates `BR_COND` / `if-else` diamonds via path-sensitive fork-and-merge, and inlines nested `BL` / `x30` trampolines.
- **Commercial Crypto & Libc Semantic Summaries (`summaries.rs`)**: Detects libc helpers (`memcpy`/`memmove`/`memset`/`strlen`/`strcmp`) and both named and **stripped** FIPS 180-4 SHA-256, RFC 1321 MD5, GB/T 32905-2016 **SM3**, RFC 4648 **Base64**, RFC 2104 **HMAC-SHA256**, IEEE **CRC32**, and FIPS-197 **AES-128** routines via instruction + `.rodata` constant-table fingerprinting, collapsing 10,000+ compression instructions into readable `dh_sm3(...)` / `dh_sha256(...)` / `dh_base64_encode(...)` statements.
- **Symbolic Loop Widening**: Prevents unbounded unrolling on counted loops while preserving symbolic induction structure.
- **Algebraic Deobfuscation Passes**: Constant folding, 64/32-bit VRF width narrowing, OLLVM BCF opaque-predicate elimination, Boolean-lattice Möbius **Linear SiMBA**, arbitrary-degree Ring-DAG **Affine/Polynomial SiMBA & 6-step Hensel bijection cancellation**, backward `DemandedBits`, and DCE.
- **Dual C + Standalone Executable Python 3 Codegen (`cCode` & `pythonCode`)**: Emits both structured C (`cCode`) and a zero-dependency executable Python 3 module (`pythonCode`, optionally written via `emit_python_path`) with inline pure-Python crypto helpers so the decompiled output can be imported or passed directly to `vmp_verify_oracle`.
- **20-Vector Bit-Exact Self-Verification**: Evaluates the emitted SSA IR (including all summary calls and every output buffer byte) against concrete Unicorn executions across `verify_vectors` randomized inputs to confirm exact bit-level equivalence.

---

## Related Guides

- [User-Side AI Agent Self-Heal & Patch Overlay Guide](./user-agent-self-heal.md)
- [Host Integration (`LiveBridge v2`) & Oracle Verification](./host-integration.md)
- [MCP Tools Reference](../reference/mcp-tools.md) · [Python API Reference](../reference/python-api.md)
