# decrypthub-vmp-core

<p align="center">
  <strong>Shared PC-Side ARM64 VMP Static Analysis, Hybrid Emulation, Optional Rust Native Acceleration, Symbolic Devirtualization &amp; Oracle Verification Core</strong>
</p>

<p align="center">
  <a href="./README.md"><strong>English</strong></a> ·
  <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./docs/README.md">Documentation Portal</a>
</p>

<p align="center">
  <a href="https://github.com/decrypthub/decrypthub-vmp-core/actions/workflows/ci.yml"><img src="https://github.com/decrypthub/decrypthub-vmp-core/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://pypi.org/project/decrypthub-vmp-core/"><img src="https://img.shields.io/pypi/v/decrypthub-vmp-core.svg" alt="PyPI Version"></a>
  <a href="https://pypi.org/project/decrypthub-vmp-core/"><img src="https://img.shields.io/pypi/pyversions/decrypthub-vmp-core.svg" alt="Python Versions"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
</p>

---

`decrypthub-vmp-core` is the platform-agnostic, single-source-of-truth Python engine powering PC-side ARM64 VMP and OLLVM reverse engineering across the DecryptHub ecosystem — shared by both [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub) and [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub), and usable standalone as a Python library, an offline stdio MCP server (`decrypthub-vmp-mcp`), or via the `dh-vmp` self-heal diagnostics CLI.

In **`v0.8.0`**, `decrypthub-vmp-core` ships as a unified Python + Rust reverse-engineering repository:
- **Python Platform, Standard JNI Library, Multi-Threading, Patch Packs & Self-Heal Layer (`src/decrypthub_vmp_core/`)**: Zero-mandatory-native-build core with modular `os/android` (including built-in offline Java/Android JNI stdlib: `MessageDigest`/`Mac`/`Cipher`/`Base64`/`CRC32`/`Context`/`PackageManager`/`Build` and dual-backend `PthreadManager`: `pthread_create`/`join`/`mutex`/`cond`/`rwlock`/`key_*` + isolated per-thread `TPIDR_EL0` TLS), `os/ios`, and `VirtualFS` emulation, one-shot Live-RPC auto-recorded `.dhbox` v2 offline blackbox bundles (`export_dhbox_dir`), `LiveBridge v2`, persistent `SessionManager`, hot-reload user patch overlay (`~/.decrypthub/vmp-patches/`), AST-sandboxed community patch packs (`dh-vmp patch`), and `dh-vmp` CLI.
- **In-Repo Rust Accelerator, Prebuilt Dynarmic JIT Plugin & Buffer-to-Python Decompiler (`native/` + `src/dh_vmp_native/`)**: Zero-external-Cargo-dependency Rust + Unicorn 2 C-ABI engine (plus prebuilt 4-platform runtime-loadable `dh_dynarmic` ARM64 JIT plugin via `dh-vmp install-dynarmic`) with low-frequency hybrid syscall/stub callbacks (100–1600+ MIPS), `< 0.1 ms` 4 KiB COW checkpoints, end-to-end `pthread_*`-wired cooperative multi-threading (with `BoundaryManager` callbacks, quantum preemption for atomic spinlocks, `SYS_FUTEX`, and ARM64 signals), compact `DHDB`, parallel diff stages, automated White-Box AES-128 & SM4-128 DFA, and `xdec`-inspired native ARM64/ARM64e SSA decompilation (with buffer-driven `in[]`/`out[]` signature recovery, stripped SHA-256/MD5/SM3/Base64/HMAC/CRC32/AES/libc summaries, exhaustive NEON/Crypto SIMD lifting, stack-protector folding, iOS PAC support, standalone executable **Python 3 codegen** `pythonCode`, and 20-vector byte-exact verification). Bundled into platform-tagged wheels (`win_amd64`, `manylinux_x86_64`, `manylinux_aarch64`, `macos_arm64`, `macos_x86_64`) and falls back transparently to pure Python when absent.

## Why `decrypthub-vmp-core`

- **Single source of truth across Android & iOS**: Unified ELF64 and Mach-O 64-bit ARM64/ARM64e loader (including `LC_DYLD_EXPORTS_TRIE`, `LC_ENCRYPTION_INFO_64`, ELF `DT_RELA`/TLS), modular `os/` environment layer, `.dhbox` v2 offline blackboxes, and 9 shared `vmp_*` MCP tools.
- **Strict platform isolation (`LiveBridge v2`)**: Zero imports from `adh` or `idh`. Online device memory reads, batched reads (`read_mem_batch`), process maps (`list_maps`), live RPC (`rpc_call`), module pulls (`pull_module`), and secondary oracles (`live_oracle`) are injected via `LiveBridge`; host-specific MCP fields (`session` vs. `bundleId`/`processGeneration`/`pid`) are cleanly scoped via `vmp_tool_definitions(platform=...)`.
- **Billion-scale & White-Box ready**: Scales past 100M+ dynamic instructions with I/O watchpoints, COW sparse checkpoints, bounded native heatmaps, online loop folding, parallel COW diffing, White-Box AES-128 & SM4-128 DFA, and native ARM64 SSA decompilation.
- **User-side AI Agent self-heal loop**: Drop crash-isolated hot-reload syscall/stub/JNI/ObjC/VFS patches into `~/.decrypthub/vmp-patches/` with zero MCP restart, protect `editable` dev-clones via PEP 610 guards, and generate strictly sanitized GitHub issue reports via `dh-vmp report-issue`.
- **Cross-language Golden Contract**: Exports `adh-tracedb/v6-compat` TraceDB directories (with ready-to-run IDA Pro and Ghidra XREF scripts) verified against ADH's TypeScript engine.

## Architecture at a Glance

```mermaid
flowchart LR
    subgraph Hosts["MCP Hosts & Consumers"]
        ADH["AndroidDecryptHub (adh mcp)"]
        IDH["IOSDecryptHub (idh mcp)"]
        STDIO["Standalone MCP (decrypthub-vmp-mcp)"]
        CLI["Self-Heal CLI (dh-vmp)"]
        PY["Python SDK"]
    end

    subgraph Core["decrypthub_vmp_core (0.7.0)"]
        direction TB
        S1["Stage 1 · Static Triage\nbinary_loader · binary_vmp · aes_scanner"]
        S2["Stage 2 · Hybrid Emulation & Modular OS\nemu_workbench · SessionManager · dhbox (.dhbox v2)\nos/vfs · os/android/* · os/ios/* · stage_profiler · cff_deflatten"]
        S3["Stage 3 · Trace, Devirt & Native Bridge\ntrace_analysis · trace_slicer · tracedb · vm_devirt · ssa_expr\nnative_bridge -> optional dh_vmp_native (Rust + Unicorn 2)"]
        S4["Stage 4 · Verify, MCP & Self-Heal\noracle_verifier · mcp_tools (LiveBridge v2)\npatch_overlay · self_heal · pkg_updater · cli"]
        S1 --> S2 --> S3 --> S4
    end

    Hosts -->|LiveBridge v2 / Python API| Core
```

## Capabilities Matrix

| Stage | Modules | Key Capabilities |
| --- | --- | --- |
| **1. Static Triage & Disassembly** | `binary_loader`, `binary_vmp`, `aes_scanner` | ELF64 (`SHT_RELR`/`DT_RELR`, Android `APS2`, `DT_RELA`/TLS, `R_AARCH64_IRELATIVE`, stripped `PT_DYNAMIC`), Mach-O 64 (`LC_DYLD_EXPORTS_TRIE`, `LC_DYLD_CHAINED_FIXUPS`, `LC_ENCRYPTION_INFO_64`, `arm64e` PAC stripping, `LC_DYLD_INFO_ONLY`, `__cfstring`), `x30` inline jump-tables & `br x16/x17` dispatchers, white-box LUT & crypto schedule scanning (AES-128/192/256, SM4, ChaCha20), SQLite index cache |
| **2. Hybrid Emulation, OS Layer & `.dhbox` v2** | `emu_bundle`, `dhbox`, `emu_workbench`, `emu_jni`, `emu_stubs`, `os/*`, `stage_profiler`, `cff_deflatten` | `.dhbox` v2 offline blackbox bundles + standalone harness exporter, persistent `SessionManager` + COW checkpoints, `UC_HOOK_MEM_FETCH_UNMAPPED` lazy code paging, `VirtualFS`, `os/android/*` (60+ syscalls, `AndroidSystemProperties`, `AndroidSysrootLinker`, Bionic TLS, OpenSSL/zlib/`FILE*`), `os/ios/*` (`ObjcRuntime`, streaming `CCCryptor*`, Keychain, `MGCopyAnswer`, `sysctl`), I/O watchpoints, `heatmap`, online loop folding, OLLVM CFF micro-emulation deflattener |
| **3. Native Acceleration, DFA & Devirtualization** | `native_bridge`, `trace_io`, `trace_analysis`, `trace_slicer`, `tracedb`, `vm_handler_lifter`, `vm_devirt`, `ssa_expr` | Optional zero-QEMU-recompile Rust `dh_vmp_native` (100–1600+ MIPS hybrid syscall/stub callbacks, `< 0.1 ms` COW checkpoints, cooperative threads + ARM64 signals, `DHDB`, parallel COW diff stages), automated White-Box **AES-128 & SM4-128 DFA**, native Rust ARM64 SSA decompiler (`mode="decompile_native"`, Specializer + Loop Widening + Linear/Affine/Polynomial SiMBA + 20-vector Bit-Exact verification), `adh-tracedb/v6-compat` TraceDB + IDA/Ghidra scripts |
| **4. Oracle, MCP & User Self-Heal** | `oracle_verifier`, `mcp_tools`, `stdio_server`, `patch_overlay`, `self_heal`, `pkg_updater`, `cli` | Deterministic N-vector byte-for-byte `parityRate` verification, 9 shared `vmp_*` MCP tools with `LiveBridge v2` & platform isolation, crash-isolated `~/.decrypthub/vmp-patches/` hot-reload overlay, PEP 610 `editable` upgrade guard, `dh-vmp` CLI (`info`, `patches`, `dev-clone`, sanitized `report-issue`) |

## Quick Start

### 1. Install

Requires **Python 3.10+**.

```bash
pip install decrypthub-vmp-core
```

Inspect active version, optional `dh_vmp_native` status, and user patch overlay:

```bash
dh-vmp info
```

For local editable development (automatically protected from PyPI auto-upgrade overwrites):

```bash
dh-vmp dev-clone --dir ./decrypthub-vmp-core
```

### 2. Use as a Standalone Offline MCP Server

Start the JSON-RPC stdio MCP server directly:

```bash
decrypthub-vmp-mcp
```

Configure in Claude Desktop, Claude Code, Cursor, or any MCP-compatible client:

```json
{
  "mcpServers": {
    "decrypthub-vmp": {
      "command": "decrypthub-vmp-mcp"
    }
  }
}
```

### 3. Use via Python SDK

```python
from decrypthub_vmp_core import (
    Arm64EmuWorkbench,
    DhBox,
    analyze_binary_vmp,
    get_native_status,
    profile_vm_architecture,
)

# 0. Check optional Rust native accelerator status
print("Backend:", get_native_status()["backend"])

# 1. Static VMP & crypto triage (with SQLite index cache)
report = analyze_binary_vmp("libtarget.so", use_cache=True)
print("x30 dispatchers:", len(report["x30Dispatchers"]))

# 2. Emulate an ARM64 target function & record dispatcher cycles
wb = Arm64EmuWorkbench("libtarget.so")
in_ptr = wb.alloc_bytes(b"hello-world")
out_ptr = wb.alloc_bytes(b"\x00" * 32)
res = wb.run_call("sign_vmp", [in_ptr, 11, out_ptr], trace_mode="dispatcher", fold_loops=True)
print("completed:", res["completed"], "aes keys:", len(res["aesKeySchedules"]))

# 3. Export a portable .dhbox v2 offline blackbox & standalone runner
box = DhBox.from_workbench(wb, "out/sign.dhbox", target_symbol="sign_vmp")
box.export_blackbox_harness("out/run_sign_offline.py")

# 4. Profile VM architecture & lift virtual CFG / Pseudo-C
profile = profile_vm_architecture(res["traceRows"], binary_path="libtarget.so")
print(profile.get("virtualPseudoC", ""))
```

## MCP Tools Overview (9 Tools)

| Tool | Stage | Purpose |
| --- | --- | --- |
| `vmp_analyze_binary` | Static | Fast ELF/Mach-O VMP static triage (sections, symbols, `x30`/`br` dispatchers, syscalls, crypto, white-box LUTs, SQLite cache) |
| `vmp_disasm` | Static | Annotated ARM64 inspection (`disasm`, `bytes`, `symbols`, `strings`) with automatic runtime-to-file VA normalization |
| `vmp_snapshot_for_emu` | Hybrid | Capture live device registers, stack, pointer windows, and extra ranges into a portable `emu_bundle/` (uses `LiveBridge v2` batch reads) |
| `vmp_emu_run` | Emulation | Emulate an ARM64 function with `.init_array`/`JNI_OnLoad`, companion/sysroot libs, `VirtualFS`/`ObjcRuntime`, persistent `session_id` + COW checkpoints, `use_native`, `locate_io`, `heatmap`, `fold_loops`, `hook_pcs`, Lazy Live-Fetch (data + code), and `include_diagnostics` |
| `vmp_emu_dispatch` | Emulation & Deobfuscation | `mode="dispatch"` traces VMP dispatchers & probes opcodes `0..255`; `mode="deflatten"` performs force-branch micro-emulation OLLVM CFF deflattening & IDA script export |
| `vmp_emu_diff` | Emulation | Differential Unicorn execution on two inputs (`args_a` vs. `args_b`) over local binaries or `.dhbox` bundles to pinpoint first PC, memory, and output divergence |
| `vmp_analyze_trace` | Trace & Devirt | Million-scale trace analyzer (`vmp`, `profile`, `lift`, `export_tracedb`, `merge_tracedb`, `decompile_native`, `slice`, `diff`) |
| `vmp_probe_crypto` | Crypto, DFA & Stages | Avalanche matrix, zero-disasm or parallel COW (`parallel_diff`) stage locator, modified Base64/S-Box/IV differ, automated White-Box **AES-128 & SM4-128 DFA** (`run_dfa`, `dfa_alg`), and silent anti-tamper detection |
| `vmp_verify_oracle` | Verification | Byte-for-byte N-vector parity verification of a candidate Python implementation against Unicorn (and optional live-device oracle) |

See the complete schema and parameter reference in [docs/en/reference/mcp-tools.md](./docs/en/reference/mcp-tools.md).

## Documentation

Full bilingual documentation is organized under [`docs/`](./docs/README.md) with a strict 1:1 English and Simplified Chinese mirror (**12 EN <-> 12 zh-CN** documents):

| Category | English (`docs/en/`) | 简体中文 (`docs/zh-CN/`) |
| --- | --- | --- |
| **Portal** | [English Index](./docs/en/README.md) | [中文文档索引](./docs/zh-CN/README.md) |
| **Getting Started** | [Quickstart](./docs/en/getting-started/quickstart.md) | [快速上手](./docs/zh-CN/getting-started/quickstart.md) |
| **Architecture** | [System Overview](./docs/en/architecture/overview.md) · [Data Contracts](./docs/en/architecture/data-contracts.md) | [系统架构总览](./docs/zh-CN/architecture/overview.md) · [数据与跨语言契约](./docs/zh-CN/architecture/data-contracts.md) |
| **User Guides** | [Static Analysis & Emulation](./docs/en/guides/static-and-emulation.md) · [Trace & Devirtualization](./docs/en/guides/trace-and-devirt.md) · [Native Accelerator, OS Layer & `.dhbox` v2](./docs/en/guides/native-accelerator-and-dhbox.md) · [Host Integration (`LiveBridge v2`) & Oracle](./docs/en/guides/host-integration.md) · [User-Side AI Agent Self-Heal](./docs/en/guides/user-agent-self-heal.md) | [静态分析与混合仿真](./docs/zh-CN/guides/static-and-emulation.md) · [轨迹分析与反虚拟化](./docs/zh-CN/guides/trace-and-devirt.md) · [原生加速器、OS 层与 `.dhbox` v2](./docs/zh-CN/guides/native-accelerator-and-dhbox.md) · [宿主集成（`LiveBridge v2`）与 Oracle 验真](./docs/zh-CN/guides/host-integration.md) · [用户侧 AI Agent 自愈与热补丁](./docs/zh-CN/guides/user-agent-self-heal.md) |
| **Reference** | [MCP Tools Reference](./docs/en/reference/mcp-tools.md) · [Python API Reference](./docs/en/reference/python-api.md) | [MCP 工具完整参考](./docs/zh-CN/reference/mcp-tools.md) · [Python API 参考](./docs/zh-CN/reference/python-api.md) |
| **Development** | [Testing, Parity & Releases](./docs/en/development/release-and-testing.md) | [测试、对拍与发版指南](./docs/zh-CN/development/release-and-testing.md) |
| **Governance** | [CHANGELOG.md](./CHANGELOG.md) · [CONTRIBUTING.md](./CONTRIBUTING.md) · [SECURITY.md](./SECURITY.md) | [CHANGELOG.md](./CHANGELOG.md) · [CONTRIBUTING.md](./CONTRIBUTING.md) · [SECURITY.md](./SECURITY.md) |

## Testing & Verification

```bash
# Run the full test suite (use -p no:faulthandler on Windows to silence Unicorn QEMU SEH noise)
python -m pytest -p no:faulthandler -v

# Verify documentation mirror parity and internal links
python scripts/check_docs.py

# Build and validate sdist/wheel distributions
python -m build
python -m twine check dist/decrypthub_vmp_core-*.whl dist/decrypthub_vmp_core-*.tar.gz
```

## DecryptHub Ecosystem

- [DecryptHub Community](https://decrypthub.cn) · [GitHub Organization](https://github.com/decrypthub)
- [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub) — Android runtime analysis & Agent-first MCP platform
- [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub) — iOS jailbreak runtime analysis & MCP platform
- [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub) — Browser forensics & reverse-engineering MCP/CLI
- [DecryptHub CLI (`dh`)](https://github.com/decrypthub/dh) — Official community CLI and AI Skill manager

## License

Released under the [MIT License](./LICENSE).
