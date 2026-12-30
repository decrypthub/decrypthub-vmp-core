# decrypthub-vmp-core

<p align="center">
  <strong>Shared PC-Side ARM64 VMP Static Analysis, Unicorn Hybrid Emulation, Symbolic Devirtualization &amp; Oracle Verification Core</strong>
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

`decrypthub-vmp-core` is the platform-agnostic, single-source-of-truth Python engine powering PC-side ARM64 VMP and OLLVM reverse engineering across the DecryptHub ecosystem — shared by both [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub) and [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub), and usable standalone as a Python library or an offline stdio MCP server (`decrypthub-vmp-mcp`).

## Why `decrypthub-vmp-core`

- **Single source of truth across Android & iOS**: Unified ELF64 and Mach-O 64-bit ARM64/ARM64e loader, Unicorn emulation workbench, trace profiler, and MCP dispatcher — zero duplicated analysis code between ADH and IDH.
- **Strict platform isolation**: Zero imports from `adh` or `idh`. Online device memory reads and live oracles are injected via `LiveBridge`; host-specific MCP schema fields (`session` vs. `bundleId`/`processGeneration`/`pid`) are cleanly scoped through `vmp_tool_definitions(platform=...)`.
- **End-to-end 4-stage closed loop**: Moves seamlessly from static binary triage → hybrid Unicorn emulation & differential probing → million-scale trace folding, VMP devirtualization & SSA/MBA lifting → N-vector byte-for-byte Oracle parity verification.
- **Cross-language Golden Contract**: Exports `adh-tracedb/v6-compat` TraceDB directories (with ready-to-run IDA Pro and Ghidra XREF scripts) verified against ADH's TypeScript engine.

## Architecture at a Glance

```mermaid
flowchart LR
    subgraph Hosts["MCP Hosts & Consumers"]
        ADH["AndroidDecryptHub (adh mcp)"]
        IDH["IOSDecryptHub (idh mcp)"]
        STDIO["Standalone MCP (decrypthub-vmp-mcp)"]
        PY["Python SDK"]
    end

    subgraph Core["decrypthub_vmp_core (20 Modules)"]
        direction TB
        S1["Stage 1 · Static Triage\nbinary_loader · binary_vmp · aes_scanner"]
        S2["Stage 2 · Hybrid Emulation\nemu_bundle · emu_workbench · emu_jni · emu_stubs\nstage_profiler · cff_deflatten"]
        S3["Stage 3 · Trace & Devirtualization\ntrace_io · trace_analysis · trace_slicer · tracedb\nvm_handler_lifter · vm_devirt · ssa_expr"]
        S4["Stage 4 · Verification & MCP\noracle_verifier · mcp_tools · stdio_server"]
        S1 --> S2 --> S3 --> S4
    end

    Hosts -->|LiveBridge / Python API| Core
```

## Capabilities Matrix

| Stage | Modules | Key Capabilities |
| --- | --- | --- |
| **1. Static Triage & Disassembly** | `binary_loader`, `binary_vmp`, `aes_scanner` | ELF64 (`SHT_RELR`/`DT_RELR`, Android `APS2`, `R_AARCH64_IRELATIVE`, stripped `PT_DYNAMIC`), Mach-O 64 (`LC_DYLD_CHAINED_FIXUPS`, `arm64e` PAC stripping, `LC_DYLD_INFO_ONLY`, `__cfstring`), `x30` inline jump-tables & `br x16/x17` dispatchers, white-box LUT & crypto constant/schedule scanning (AES-128/192/256, SM4, ChaCha20), SQLite index cache |
| **2. Hybrid Emulation & Snapshots** | `emu_bundle`, `emu_workbench`, `emu_jni`, `emu_stubs`, `stage_profiler`, `cff_deflatten` | Portable `emu_bundle/` v1 snapshots, `.init_array`/`__mod_init_func`/`__init_offsets`/`JNI_OnLoad` bootstrapping, companion binary mounting, Unicorn `UC_CPU_ARM64_MAX`, Lazy Live-Fetch, 232-slot `JNIEnv` stubs, `dispatch_once`/`CCCrypt`/`CCHmac`/`dlopen`/`dlsym`, zero-disasm dataflow stage locator, modified Base64/S-Box/IV differ, micro-emulation OLLVM CFF deflattening |
| **3. Trace Analysis & Devirtualization** | `trace_io`, `trace_analysis`, `trace_slicer`, `tracedb`, `vm_handler_lifter`, `vm_devirt`, `ssa_expr` | `full` / `edge` / `dispatcher` tracing, Register-VM (`VRF`) / Stack-VM (`VSP`) / Direct-Threaded variable-length & encrypted rolling-key VM profiling, Virtual CFG & Pseudo-C decompilation, 32-bit `wN` SSA lifting, true algebraic SiMBA linear-MBA simplification (up to 4 vars mod $2^{64}$), memory+SIMD backward taint slicing, `adh-tracedb/v6-compat` TraceDB + IDA/Ghidra scripts |
| **4. Oracle Verification & MCP** | `oracle_verifier`, `mcp_tools`, `stdio_server` | Deterministic N-vector byte-for-byte `parityRate` verification (local Unicorn + optional live-device secondary oracle), 9 shared `vmp_*` MCP tools (zero-breakage contract across ADH/IDH), platform-isolated schemas, offline stdio MCP server |

## Quick Start

### 1. Install

Requires **Python 3.10+**.

```bash
pip install decrypthub-vmp-core
```

For local editable development (e.g., co-developing alongside ADH or IDH CLI):

```bash
git clone https://github.com/decrypthub/decrypthub-vmp-core.git
cd decrypthub-vmp-core
python -m pip install -e ".[dev]"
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
    analyze_binary_vmp,
    profile_vm_architecture,
)

# 1. Static VMP & crypto triage (with SQLite index cache)
report = analyze_binary_vmp("libtarget.so", use_cache=True)
print("x30 dispatchers:", len(report["x30Dispatchers"]))

# 2. Emulate an ARM64 target function & record dispatcher cycles
wb = Arm64EmuWorkbench("libtarget.so")
in_ptr = wb.alloc_bytes(b"hello-world")
out_ptr = wb.alloc_bytes(b"\x00" * 32)
res = wb.run_call("sign_vmp", [in_ptr, 11, out_ptr], trace_mode="dispatcher")
print("completed:", res["completed"], "aes keys:", len(res["aesKeySchedules"]))

# 3. Profile VM architecture & lift virtual CFG / Pseudo-C
profile = profile_vm_architecture(res["traceRows"], binary_path="libtarget.so")
print(profile.get("virtualPseudoC", ""))
```

## MCP Tools Overview (9 Tools)

| Tool | Stage | Purpose |
| --- | --- | --- |
| `vmp_analyze_binary` | Static | Fast ELF/Mach-O VMP static triage (sections, symbols, `x30`/`br` dispatchers, syscalls, crypto, white-box LUTs, SQLite cache) |
| `vmp_disasm` | Static | Annotated ARM64 inspection (`disasm`, `bytes`, `symbols`, `strings`) with automatic runtime-to-file VA normalization |
| `vmp_snapshot_for_emu` | Hybrid | Capture live device registers, stack, pointer windows, and extra ranges into a portable `emu_bundle/` (requires online `LiveBridge`) |
| `vmp_emu_run` | Emulation | Emulate an ARM64 function in Unicorn with `.init_array`/`JNI_OnLoad` bootstrapping, companion binaries, libc/JNI/CommonCrypto/syscall stubs, `hook_pcs`, Lazy Live-Fetch, boundary replay, trace & TraceDB export |
| `vmp_emu_dispatch` | Emulation & Deobfuscation | `mode="dispatch"` traces VMP dispatchers & probes opcodes `0..255`; `mode="deflatten"` performs force-branch micro-emulation OLLVM CFF deflattening & IDA script export |
| `vmp_emu_diff` | Emulation | Differential Unicorn execution on two inputs (`args_a` vs. `args_b`) to pinpoint first PC, memory, and output divergence |
| `vmp_analyze_trace` | Trace & Devirt | Million-scale trace analyzer (`vmp`, `profile`, `lift`, `export_tracedb`, `merge_tracedb`, `slice`, `diff`) |
| `vmp_probe_crypto` | Crypto & Stages | Avalanche/dependency matrix probe, zero-disasm dataflow stage locator, modified Base64/S-Box/IV differ, live key-schedule scan, and silent anti-tamper (`TracerPid`) detection |
| `vmp_verify_oracle` | Verification | Byte-for-byte N-vector parity verification of a candidate Python implementation against Unicorn (and optional live-device oracle) |

See the complete schema and parameter reference in [docs/en/reference/mcp-tools.md](./docs/en/reference/mcp-tools.md).

## Documentation

Full bilingual documentation is organized under [`docs/`](./docs/README.md) with a strict 1:1 English and Simplified Chinese mirror:

| Category | English (`docs/en/`) | 简体中文 (`docs/zh-CN/`) |
| --- | --- | --- |
| **Portal** | [English Index](./docs/en/README.md) | [中文文档索引](./docs/zh-CN/README.md) |
| **Getting Started** | [Quickstart](./docs/en/getting-started/quickstart.md) | [快速上手](./docs/zh-CN/getting-started/quickstart.md) |
| **Architecture** | [System Overview & 18-Module Map](./docs/en/architecture/overview.md) · [Data Contracts](./docs/en/architecture/data-contracts.md) | [系统架构与 18 模块地图](./docs/zh-CN/architecture/overview.md) · [数据与跨语言契约](./docs/zh-CN/architecture/data-contracts.md) |
| **User Guides** | [Static Analysis & Emulation](./docs/en/guides/static-and-emulation.md) · [Trace & Devirtualization](./docs/en/guides/trace-and-devirt.md) · [Host Integration & Oracle](./docs/en/guides/host-integration.md) | [静态分析与混合仿真](./docs/zh-CN/guides/static-and-emulation.md) · [轨迹分析与反虚拟化](./docs/zh-CN/guides/trace-and-devirt.md) · [宿主集成与 Oracle 验真](./docs/zh-CN/guides/host-integration.md) |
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
