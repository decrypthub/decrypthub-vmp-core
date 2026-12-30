# Host Integration (`LiveBridge`) & Oracle Verification Guide

**English** | [简体中文](../../zh-CN/guides/host-integration.md) · [English Index](../README.md)

This guide is for host maintainers integrating `decrypthub-vmp-core` into an MCP gateway (such as **AndroidDecryptHub** or **IOSDecryptHub**) and for engineers running Stage-4 closed-loop Oracle verification.

---

## Integrating `decrypthub-vmp-core` into a Host Platform

### 1. Platform-Scoped MCP Tool Registration

Always pass the `platform` keyword argument to `vmp_tool_definitions()` so your host exposes only its own target-selection parameters and never leaks another platform's schema:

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

### 2. Wiring `LiveBridge` for Online-Assisted Operations

`LiveBridge` is the sole interface through which `decrypthub-vmp-core` interacts with a live Android or iOS device:

```python
from decrypthub_vmp_core import LiveBridge, dispatch_vmp_tool

def read_device_mem(va: int, size: int) -> bytes | None:
    # Delegate to ADH / IDH host daemon; return None on unreadable/unmapped pages
    return host_client.read_memory(session_id, va, size)

def invoke_device_oracle(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes:
    # Delegate to live native_call / java_call / objc_call on the connected device
    return host_client.call_sign(session_id, payload, ts, nonce, device_id)

bridge = LiveBridge(
    platform="android",           # "android" | "ios" | "generic"
    read_mem=read_device_mem,
    live_oracle=invoke_device_oracle,
)

result = dispatch_vmp_tool(tool_name, arguments, bridge=bridge)
```

### Graceful Offline Fallback Matrix

| Tool | `bridge=None` (Offline) | `bridge` with `read_mem` / `live_oracle` (Online) |
| --- | --- | --- |
| `vmp_analyze_binary`, `vmp_disasm`, `vmp_emu_dispatch`, `vmp_emu_diff`, `vmp_analyze_trace`, `vmp_probe_crypto` | Fully supported offline | Same behavior |
| `vmp_snapshot_for_emu` | Raises `RuntimeError` (requires `bridge.read_mem`) | Captures live memory into `emu_bundle/` (returns `ok: false` if all reads fail) |
| `vmp_emu_run` | Runs offline on `binary` and/or `bundle` | Adds `lazy_live_fetch=True` on-demand 4 KiB page fetching & caching |
| `vmp_verify_oracle` | Verifies candidate against local Unicorn oracle | Adds optional `use_live_oracle=True` secondary live-device verification |

---

## Stage 4: Closed-Loop Oracle Verification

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

For binaries with a **different calling convention** (e.g., JNI functions, extra context pointers, or swapped argument order), supply `arg_template` with placeholders (`$payload_ptr`, `$payload_len`, `$ts`, `$nonce`, `$device_id`, `$out_ptr`) mixed with typed argument objects:

```python
from decrypthub_vmp_core import dispatch_vmp_tool

report = dispatch_vmp_tool(
    "vmp_verify_oracle",
    {
        "binary": "libtarget.so",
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
