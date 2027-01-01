# Host Integration (`LiveBridge v2`) & Oracle Verification Guide

**English** | [简体中文](../../zh-CN/guides/host-integration.md) · [English Index](../README.md)

This guide is for host maintainers integrating `decrypthub-vmp-core` into an MCP gateway (such as **AndroidDecryptHub** or **IOSDecryptHub**) and for engineers running Stage-4 closed-loop Oracle verification.

---

## 1. Platform-Scoped MCP Tool Registration

Always pass the `platform` keyword argument to `vmp_tool_definitions()` so your host exposes only its own target-selection parameters and never leaks another platform's schema. The shared tool surface remains strictly fixed at **9 tools** (`VMP_TOOL_NAMES`) for drop-in compatibility across ADH and IDH:

```python
from decrypthub_vmp_core import VMP_TOOL_NAMES, vmp_tool_definitions

# AndroidDecryptHub (adds optional `session` on vmp_snapshot_for_emu & vmp_emu_run)
android_tools = vmp_tool_definitions(platform="android")

# IOSDecryptHub (adds optional `bundleId`, `processGeneration`, `pid` for Mode-0 reads)
ios_tools = vmp_tool_definitions(platform="ios")

# Standalone / offline generic host (no platform-specific target selectors)
generic_tools = vmp_tool_definitions(platform=None)
```

Passing an unsupported `platform` string raises `ValueError` immediately at startup to prevent silent misconfiguration.

---

## 2. Wiring `LiveBridge v2` for Online-Assisted Operations

`LiveBridge` is the sole interface through which `decrypthub-vmp-core` interacts with a live Android or iOS device. **`LiveBridge v2`** (0.5.0) adds four backward-compatible optional callbacks alongside the v1 callbacks (`read_mem`, `live_oracle`):

| Callback Field | Signature | Version | Purpose |
| --- | --- | --- | --- |
| `platform` | `"android" \| "ios" \| "generic"` | v1 | Platform identifier stored in bundle metadata and oracle labels. |
| `read_mem` | `(va: int, size: int) -> bytes \| None` | v1 | Single-range memory read (used for snapshots and demand-paged `lazy_live_fetch`, including `UC_HOOK_MEM_FETCH_UNMAPPED` lazy code paging). |
| `live_oracle` | `(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes` | v1 | Secondary live-device oracle for `vmp_verify_oracle(use_live_oracle=True)`. |
| `read_mem_batch` | `(ranges: list[tuple[int, int]]) -> list[bytes \| None]` | **v2** | Batched scatter-gather memory reads (falls back cleanly to per-range `read_mem` when omitted or unsupported). |
| `list_maps` | `() -> list[dict[str, Any]]` | **v2** | Enumerate target process virtual memory mappings (`start`, `end`, `perms`, `path`) for module discovery and canonical path lookup. |
| `rpc_call` | `(spec: dict[str, Any]) -> dict[str, Any]` | **v2** | Live RPC fallback for unmocked JNI (`kind="java"\|"jni"`), Objective-C (`kind="objc"`), or native calls (`kind="native"`), returning `{ok, ret, result, outMemWrites}`. |
| `pull_module` | `(name: str) -> bytes \| None` | **v2** | Pull a companion `.so` / `.dylib` / sysroot library by name and cache it locally for `AndroidSysrootLinker` or offline `.dhbox` bundling. |

```python
from decrypthub_vmp_core import LiveBridge, dispatch_vmp_tool

bridge = LiveBridge(
    platform="android",           # "android" | "ios" | "generic"
    read_mem=read_device_mem,
    read_mem_batch=read_device_mem_batch,
    list_maps=list_device_maps,
    rpc_call=invoke_device_rpc,
    pull_module=pull_device_module,
    live_oracle=invoke_device_oracle,
)

result = dispatch_vmp_tool(tool_name, arguments, bridge=bridge)
```

### Graceful Offline / Online Upgrade Matrix

| Tool | `bridge=None` (Offline) | `bridge` with `LiveBridge v2` (Online) |
| --- | --- | --- |
| `vmp_analyze_binary`, `vmp_disasm`, `vmp_emu_dispatch`, `vmp_emu_diff`, `vmp_analyze_trace`, `vmp_probe_crypto` | Fully supported offline | Same behavior (`vmp_emu_diff` also forwards `rpc_call` when wired) |
| `vmp_snapshot_for_emu` | Raises `RuntimeError` (requires `bridge.read_mem`) | Captures live memory into `emu_bundle/` (uses `read_mem_batch` when available; returns `ok: false` if all reads fail) |
| `vmp_emu_run` | Runs offline on `binary`, `bundle`/`.dhbox`, or `session_id` | Adds `lazy_live_fetch=True` (data + `UC_HOOK_MEM_FETCH_UNMAPPED` code paging), live `rpc_call` JNI/ObjC fallback, and `pull_module` sysroot auto-caching |
| `vmp_verify_oracle` | Verifies candidate against local Unicorn oracle | Adds optional `use_live_oracle=True` secondary live-device verification |

---

## 3. Host On-Device Wire Specifications (ADH & IDH)

### 3.1 AndroidDecryptHub (ADH) On-Device Wire Contracts

#### A. On-Device Lightweight `mode="snapshot"` (Zero-QBDI Entry Context Capture)

When capturing an entry snapshot on a live Android target to seed `.dhbox` / `emu_bundle/`, entering full QBDI dynamic binary instrumentation is unnecessary and easily triggers anti-instrumentation checks. ADH's on-device native hook supports a lightweight **`mode="snapshot"`** wire contract that traps once at function entry (without starting QBDI), copies the complete ARM64 architectural state + 32 KiB stack slice, and resumes the thread immediately:

- **Request parameters** (on-device hook / trace control payload):
  ```json
  {
    "mode": "snapshot",
    "module": "libtarget.so",
    "symbol": "sign_vmp",
    "offset": "0x12340",
    "stackBytes": 32768,
    "captureNeon": true,
    "once": true
  }
  ```
- **Response payload** (directly consumable by `vmp_snapshot_for_emu` / `DhBox.create_v2`):
  ```json
  {
    "ok": true,
    "mode": "snapshot",
    "qbdiEntered": false,
    "moduleBase": "0x7b42000000",
    "pc": "0x7b42012340",
    "regs": {
      "x0": "0x7a10001000",
      "x1": "0x20",
      "x29": "0x7fc8a02000",
      "x30": "0x7b4200abcd",
      "sp": "0x7fc8a01fc0",
      "nzcv": "0x60000000",
      "tpidr_el0": "0x7c90004000",
      "q0": "0x00000000000000000000000000000000"
    },
    "stack": {
      "va": "0x7fc8a01fc0",
      "size": 32768,
      "encoding": "base64",
      "data": "<base64-encoded-32KiB-stack>"
    }
  }
  ```
- **Mandatory captured fields**:
  - General-purpose registers: `x0`..`x30` (64-bit hex) and `sp`
  - Processor flags & TLS: `nzcv` (32-bit PSTATE flags) and `tpidr_el0` (Bionic TLS pointer)
  - SIMD/FP state: `q0`..`q31` (128-bit hex)
  - Stack snapshot: contiguous **32 KiB** (`32768` bytes) starting at `sp` (`[sp, sp + 0x8000)`), zero QBDI frames on stack.

#### B. On-Device Batched `read_batch` (<= 16 Ranges / <= 64 KiB)

To minimize USB/ADB round-trips when capturing pointer windows or prefetching pages for `LiveBridge.read_mem_batch`, the on-device `read_batch` contract accepts up to **16 ranges** whose combined byte length does not exceed **64 KiB (`65536` bytes)** per call:

- **Request**:
  ```json
  {
    "op": "read_batch",
    "ranges": [
      {"addr": "0x7a10001000", "size": 4096},
      {"addr": "0x7a10009000", "size": 4096}
    ],
    "encoding": "base64"
  }
  ```
- **Hard protocol limits**:
  - `1 <= len(ranges) <= 16`
  - `sum(r.size for r in ranges) <= 65536` (64 KiB total per RPC)
  - Individual unreadable/unmapped ranges MUST fail independently (`{"ok": false, "error": "EFAULT"}`) rather than aborting the entire batch.
- **Response**:
  ```json
  {
    "ok": true,
    "results": [
      {"ok": true, "addr": "0x7a10001000", "size": 4096, "base64": "..."},
      {"ok": false, "addr": "0x7a10009000", "size": 0, "error": "unmapped"}
    ]
  }
  ```
- **ADH CLI bridge behavior**: `adh/stdio.py` automatically sorts & coalesces nearby ranges when calling `memory_read`, falls back cleanly to Mode-0 out-of-process `runtime_diagnostics(action="oop_read")` if injected reads fail, and uses paginated `memory_maps` -> `oop_maps` fallback for `list_maps`.

#### C. ADH `pull_module` & `rpc_call` Mapping
- **`pull_module(name)`**: Checks the local Android sysroot cache (`~/.decrypthub/sysroot/android-api-<N>/`) first, then resolves the canonical backing path from `list_maps()` (e.g., `/apex/com.android.runtime/lib64/bionic/libc.so` instead of the `/system/lib64/libc.so` symlink so `O_NOFOLLOW` `fs_read(mode="artifact")` succeeds), falling back to `POST /api/module/dump`, and atomically caches pulled system libraries locally.
- **`rpc_call(spec)`**: Routes `kind="native"` to `script_eval` (`adh.call` with typed `bytes`/`cstr`/`outbuf` buffers) and `kind="java"|"jni"` to `object_invoke` / `java_call` (decoding `$bytesHex` return buffers).

---

### 3.2 IOSDecryptHub (IDH) On-Device Wire Contracts

#### A. Zero-QBDI `native_call` RPC

IDH wires `LiveBridge.rpc_call(kind="native")` and `LiveBridge.live_oracle` directly to its on-device **`native_call`** primitive (zero QBDI overhead, supporting up to 8 ARM64 register arguments, hex input/output buffer snapshotting, `sret_size`, and `return_float`):

- **Request**:
  ```json
  {
    "symbol": "sign_vmp",
    "args": [0, 16, 1798300000, 287454020, 0, 0],
    "buffers": [
      {"arg": 0, "hex": "00112233445566778899aabbccddeeff"},
      {"arg": 4, "hex": "70726f62655f64657600"},
      {"arg": 5, "hex": "0000000000000000000000000000000000000000000000000000000000000000"}
    ]
  }
  ```
- **Response** (normalized into `LiveBridge.rpc_call` format):
  ```json
  {
    "ok": true,
    "kind": "native",
    "ret": 0,
    "retvalHex": "0x0",
    "retX1": "0x0",
    "retD0": null,
    "outMemWrites": [
      {"arg": 5, "length": 32, "hex": "<32-byte-afterHex>"}
    ]
  }
  ```
  Objective-C targets matching `^[+-]\[Class selector\]$` route automatically through `rpc_call(kind="objc")`.

#### B. Mode-0 Out-of-Process `oop_memory_read_batch` (No Injection Required)

When `pid >= 2` is supplied on iOS, `LiveBridge.read_mem_batch` batches up to **<= 16 ranges / <= 64 KiB total** per call through **`oop_memory_read_batch`** (out-of-process Mach VM reads, zero injection into the target app) or injected **`read_memory_batch`** when attached:

- **Mode-0 request**:
  ```json
  {
    "pid": 4321,
    "ranges": [
      {"addr": "0x104000000", "size": 4096},
      {"addr": "0x16bd00000", "size": 16384}
    ]
  }
  ```
- **Injected request** (note strict key `"address"`):
  ```json
  {
    "bundleId": "com.example.app",
    "ranges": [
      {"address": "0x104000000", "size": 4096}
    ],
    "encoding": "base64"
  }
  ```
- Both return `{"results": [{"ok": true, "base64": "..."}, ...]}`. If an older daemon does not expose the batch endpoint, the IDH bridge marks batch unsupported for the call and transparently degrades to single-range `oop_memory_read` / `read_memory`.

#### C. `MH_DYLIB_IN_CACHE` Dyld Shared-Cache Repacking (`pull_module`)

On modern iOS, system libraries loaded from the dyld shared cache carry the Mach-O header flag `MH_DYLIB_IN_CACHE` (`0x80000000`) and sparse multi-gigabyte `__TEXT`/`__DATA`/`__LINKEDIT` `fileoff` gaps. IDH's `pull_module` (`pull_image(..., full_macho=True)`) automatically repacks shared-cache dylibs into compact standalone thin Mach-O 64 files:
1. Reads all loadable `LC_SEGMENT_64` segments from live memory (injected or Mode-0 `pid >= 2`).
2. Clears `MH_DYLIB_IN_CACHE` (`flags & ~0x80000000`) in the Mach-O 64 header (`offset +24`).
3. Packs captured segments contiguously and rewrites segment `fileoff`, section `offset`, and `LC_DYLD_EXPORTS_TRIE` / `LC_SYMTAB` / `LC_DYLD_CHAINED_FIXUPS` file offsets so `decrypthub-vmp-core`'s `load_binary()` loads the pulled dylib offline without errors.

---

## 4. Stage 4: Closed-Loop Oracle Verification

Once you have reverse-engineered a VMP-protected signature or encryption algorithm and implemented a clean Python re-implementation, prove **100% byte-for-byte parity** before shipping or publishing.

### 1. Candidate Script Signature

Create a standalone Python file (e.g., `candidate_sign.py`) exporting a callable matching:

```python
def sign(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes:
    # Return raw bytes OR a lowercase/uppercase hex string
    ...
```

> `load_python_candidate()` also tolerates candidates whose 4th parameter expects `bytes` (`device_id.encode("utf-8")`) via automatic `TypeError` fallback.

### 2. Running `vmp_verify_oracle` with Default or Custom ABIs

By default, `vmp_verify_oracle` invokes the standard 6-argument C ABI:
```c
void sign(const uint8_t *payload, size_t len, uint64_t ts, uint64_t nonce, const char *device_id, uint8_t *out);
```

For binaries with a **different calling convention** (e.g., JNI functions, `.dhbox` bundles, companion libraries, or `.init_array`/`JNI_OnLoad` bootstrapping), supply `arg_template` with placeholders (`$payload_ptr`, `$payload_len`, `$ts`, `$nonce`, `$device_id`, `$out_ptr`) mixed with typed argument objects:

```python
from decrypthub_vmp_core import dispatch_vmp_tool

report = dispatch_vmp_tool(
    "vmp_verify_oracle",
    {
        "binary": "libtarget.so",
        "extra_binaries": ["libhelper.so"],
        "run_init_arrays": True,
        "run_jni_onload": True,
        "symbol": "Java_com_example_Signer_nativeSign",
        "candidate_script": "candidate_sign.py",
        "candidate_func": "sign",
        "out_size": 32,
        "count": 100,
        "seed": 20261227,
        "arg_template": [
            {"type": "jni_env"},
            {"type": "int", "value": 0},
            "$payload_ptr",
            "$payload_len",
            "$ts",
            "$nonce",
            "$device_id",
            "$out_ptr",
        ],
    },
)
assert report["ok"] is True
assert report["parityRate"] == 1.0
```

### 3. Verifying Non-Python Candidates (`make_subprocess_candidate`)

If your re-implementation is written in Go, Rust, C++, or Node.js, wrap it using `make_subprocess_candidate()`:

```python
from decrypthub_vmp_core import (
    generate_test_vectors,
    make_subprocess_candidate,
    verify_oracle_parity,
)

candidate_fn = make_subprocess_candidate(["./target/release/sign-cli"])
vectors = generate_test_vectors(100, seed=20261227)
# Subprocess receives JSON {"payloadHex", "ts", "nonce", "deviceId"} on stdin
# and prints hex or {"outputHex": "..."} on stdout.
res = verify_oracle_parity(candidate_fn, my_emu_oracle, vectors)
```

### 4. Interpreting Verification Results

`verify_oracle_parity()` returns:
- `ok`: `True` only when 100% of vectors pass both the primary Unicorn oracle and (when enabled) the secondary live-device oracle.
- `passed`, `failed`, `total`, `parityRate`: Exact aggregate counts and 4-decimal parity ratio.
- `mismatches`: Up to the first 10 failing vectors with `expectedHex`, `actualHex`, `firstDiffByte`, and full input `vector` for immediate debugging.
- `secondaryOracle` (optional): Independent pass counts and `parityRate` for the live device.
