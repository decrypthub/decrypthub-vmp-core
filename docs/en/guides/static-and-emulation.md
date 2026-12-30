# Static Analysis & Hybrid Emulation Guide

**English** | [简体中文](../../zh-CN/guides/static-and-emulation.md) · [English Index](../README.md)

This guide covers Stage 1 (static binary triage) and Stage 2 (hybrid Unicorn ARM64 emulation) workflows — including SQLite index caching, portable snapshots, runtime stubs, zero-overhead `hook_pcs` breakpoints, active opcode probing, and transient cryptographic key recovery.

---

## Stage 1: Static Binary Triage

### Fast Triage with SQLite Index Cache

Use `analyze_binary_vmp()` (or MCP `vmp_analyze_binary`) as the entry point for any unfamiliar ARM64 ELF `.so` or Mach-O binary:

```python
from decrypthub_vmp_core import analyze_binary_vmp

report = analyze_binary_vmp(
    "libshield.so",
    use_cache=True,          # Persists <binary>.dhidx.sqlite atomically
    detail=False,            # Compact summary (set True for per-block x30 disasm)
    cluster_interpreter=None # Optional symbol or hex VA to cluster all `bl` callsites
)
```

What the analyzer extracts in a single pass:
- **Relocated sections & symbols**: Handles NDK 25–29 `SHT_RELR`/`DT_RELR`, Android `APS2`, `R_AARCH64_IRELATIVE`, stripped `PT_DYNAMIC`, Mach-O `LC_DYLD_CHAINED_FIXUPS` (`ptr_fmt=9/12`), and legacy `LC_DYLD_INFO_ONLY`.
- **`x30` inline jump-table dispatchers**: Detects `bl` + `x30`-relative jump tables (including `sxtw`/`ldrsw` and copied-LR `mov x16, x30` patterns) and performs BFS devirtualization.
- **Polymorphic indirect dispatchers**: Identifies `br xN` / `braa` dispatch sites (`x16`/`x17` and general-purpose registers).
- **Direct syscalls & PAC**: Locates `svc #0` (Linux) and `svc #0x80` (Darwin) with resolved syscall names, plus ARM64e PAC instructions.
- **Crypto & white-box indicators**: Scans ARMv8/ARMv8.2 crypto pages (`aese`, `pmull`, `sha256*`, `sm4e`), known crypto constants (AES, SM4, SM3, ChaCha20, MD5), and 8 KB–512 KB high-entropy white-box lookup table spans.
- **Mach-O `__cfstring`**: Indexes Objective-C/CoreFoundation string literals.

### Targeted Inspection (`vmp_disasm` / `inspect_binary_vmp`)

When you need to inspect a specific address or jump table without opening IDA/Ghidra:

- `mode="disasm"`: Annotated ARM64 disassembly resolving symbols, PLT stubs, `adrp+add/ldr` strings/data, and syscall names. Automatically normalizes Unicorn runtime VAs (e.g., `0x100029464`) back to file VAs.
- `mode="bytes"`: Hex + ASCII + little-endian `u32`/`u64` word dump for `.rodata`, `.data.rel.ro` jump tables, or bytecode blobs.
- `mode="symbols"` / `mode="strings"`: Substring-filtered symbol and ASCII string search.

---

## Stage 2: Hybrid Unicorn Emulation

### Initializing the Workbench

`Arm64EmuWorkbench` boots Unicorn with `UC_CPU_ARM64_MAX` (enabling ARMv8.1+ LSE atomics such as `ldaddal`/`casal` and ARMv8.3+ PAC emitted by modern Xcode/NDK toolchains) and maps segments individually with accurate page permissions.

```python
from decrypthub_vmp_core import Arm64EmuWorkbench

wb = Arm64EmuWorkbench(
    "libshield.so",
    tracer_pid=0,             # Simulated /proc/self/status TracerPid (anti-debug bypass)
    fixed_time_sec=1798300000 # Deterministic gettimeofday / clock_gettime
)
```

### Fast Multi-Run Reuse (`capture_clean_state` / `restore_clean_state`)

Instead of recreating the Unicorn instance for every test vector or probe, capture a clean baseline of writable segments and heap once and restore it between runs:

```python
clean = wb.capture_clean_state()
for payload in payloads:
    wb.restore_clean_state(clean)
    p = wb.alloc_bytes(payload)
    out = wb.alloc_bytes(b"\x00" * 32)
    wb.run_call("sign_vmp", [p, len(payload), out], max_insns=5_000_000)
```

### Working with `emu_bundle/` Snapshots & Lazy Live-Fetch

When a target relies on runtime-initialized globals, decrypted heap bytecode, or anonymous `mmap` tables:

1. Capture a portable snapshot from a live device via `vmp_snapshot_for_emu` (or `snapshot_bundle_via_reader()`).
2. Load it offline with `wb.load_snapshot_bundle("path/to/emu_bundle", binary_override="libshield.so")`.
3. Enable `lazy_live_fetch=True` (with a `LiveBridge.read_mem` callback) so any unmapped 4 KiB page accessed during emulation is fetched once from the live device and cached under `emu_bundle/lazy_pages/` for future fully-offline runs.

### Zero-Overhead Breakpoints (`hook_pcs`)

For inspecting decrypted VM bytecode buffers, intermediate hashes, or host-bridge calls without paying per-instruction tracing overhead, attach exact-PC hooks:

```python
res = wb.run_call(
    "sign_vmp",
    call_args,
    hook_pcs=[
        {
            "pc": "0x10002410",
            "label": "after_bytecode_decrypt",
            "max_hits": 4,
            "regs": ["x0", "x1", "x23", "sp", "lr"],
            "deref": [{"reg": "x23", "size": 256, "offset": 0}],
        }
    ],
)
```

> **Important timing rule**: Unicorn code hooks fire **before** the instruction at `pc` executes. To observe the output register written by an instruction at `pc`, place the hook at `pc + 4`.

### Stubs, JNIEnv, RWX Self-Modifying Code & Boundary Replay

- **Built-in runtime stubs (`emu_stubs.py`)**: Covers libc/Bionic memory/string/formatting (`snprintf`, `memcpy`, `memset`, `malloc`/`free`), RWX `mmap` + `mprotect` (with automatic QEMU translation-block cache invalidation), C++ `__cxa_guard_acquire`/`__cxa_guard_release` + `new`/`delete`, `pthread`, zlib, Linux `svc #0`, Darwin `svc #0x80`, and Darwin stack varargs ABI.
- **Custom GOT stubs (`external_stubs`)**: Override any imported `.so`/`.dylib` symbol in-place with `{return, returnCstr, returnBytesHex, outMemWrites, builtin}` — automatically participating in `record_boundaries` / `replay_boundaries`.
- **Android JNI (`emu_jni.py`)**: Pass `jni_callbacks={"com/example/App.getToken": "fixed_token"}` or typed args (`{"type": "jni_env"}`, `{"type": "jstring", "value": "..."}`, `{"type": "jbytearray", "hex": "..."}`, `{"type": "jobject", "fields": {...}}`) to emulate 232-slot `JNIEnv*` functions including `GlobalRef`, `RegisterNatives`, `GetJavaVM`, and `GetPrimitiveArrayCritical`.
- **Deterministic boundary replay**: Set `record_boundaries=True` on an initial run to save external libc/JNI/syscall side effects (`outMemWrites`) to `bundle/boundaries.json`, then pass `replay_boundaries=True` on subsequent runs for deterministic offline reproduction.

### Active Opcode Probing (`vmp_emu_dispatch` / `trace_dispatch`)

When analyzing an indirect VMP dispatcher (`br x9` / `br x16`):

```python
dispatch_info = wb.trace_dispatch(
    "sign_vmp",
    call_args,
    dispatch_pc="0x10002010",
    opcode_reg="x8",
    probe_opcodes=True,
    probe_range=256,
)
print(dispatch_info["probedOpcodeMap"])
```

If `opcode_inject_pc` is omitted and `dispatch_pc` points directly at the `br` instruction, `trace_dispatch` automatically backtracks to the preceding table-load instruction so mutating `opcode_reg` resolves every valid `opcode -> handler_va` mapping cleanly.

### Transient Cryptographic Key Capture & Crypto Probing

- **Live & pre-zeroize key capture**: `emu_stubs.py` scans buffers immediately **before** `free()` and `memset(..., 0, ...)` wipe sensitive state, and `emu_workbench.py` scans heap and stack after execution (`scan_aes_schedules=True`) for FIPS-197 AES-128/192/256, SM4 32-round, and ChaCha20 key schedules (including unaligned frames).
- **Differential crypto probe (`vmp_probe_crypto`)**: Flips individual payload bytes to build an avalanche/dependency matrix, classifies hash vs. block vs. stream behavior, and perturbs `ts`, `nonce`, `device_id`, and `tracer_pid` (`0` vs. `4242`) to detect silent anti-tamper output poisoning (`silentAntiTamperDetected`).

### Crash Diagnostics

If emulation hits an unhandled memory fault or illegal instruction (`UcError`), `run_call()` preserves both partial traces (`trace_out`) and a structured `crashDiagnostics` payload containing `crashPc`, disassembled `crashInsn`, nearby instructions, register state, and mapped memory context.
