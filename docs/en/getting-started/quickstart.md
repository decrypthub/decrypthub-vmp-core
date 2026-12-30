# Quickstart

**English** | [简体中文](../../zh-CN/getting-started/quickstart.md) · [English Index](../README.md)

This guide gets you from installation to running your first static VMP triage, Unicorn ARM64 emulation, and standalone MCP session in under five minutes.

---

## Requirements

- **Python**: `>= 3.10` (tested in CI on Python 3.10, 3.12, and 3.13 across Linux and Windows).
- **Runtime dependencies** (installed automatically with the package):
  - `capstone>=5.0` — ARM64 disassembly
  - `unicorn>=2.0.1` — ARM64 CPU emulation (`UC_CPU_ARM64_MAX`)
  - `pyelftools>=0.31` — ELF64 parsing fallback and metadata inspection

---

## Installation

### From PyPI (Recommended for Users)

```bash
pip install decrypthub-vmp-core
```

Verify the installation and version:

```bash
python -c "import decrypthub_vmp_core as v; print(v.__version__, len(v.VMP_TOOL_NAMES))"
```

### Editable Install (For Contributors or Co-Development with ADH / IDH)

```bash
git clone https://github.com/decrypthub/decrypthub-vmp-core.git
cd decrypthub-vmp-core
python -m pip install -e ".[dev]"
```

---

## Standalone Offline MCP Server

`decrypthub-vmp-core` ships with a built-in JSON-RPC stdio MCP server entry point (`decrypthub-vmp-mcp`, backed by `decrypthub_vmp_core.stdio_server:serve_stdio`). It exposes all 9 `vmp_*` tools completely offline without requiring a running Android or iOS host daemon.

### Client Configuration (Claude Desktop / Claude Code / Cursor)

```json
{
  "mcpServers": {
    "decrypthub-vmp": {
      "command": "decrypthub-vmp-mcp"
    }
  }
}
```

Or invoke directly through Python if you manage virtual environments explicitly:

```json
{
  "mcpServers": {
    "decrypthub-vmp": {
      "command": "/path/to/.venv/bin/python",
      "args": ["-m", "decrypthub_vmp_core.stdio_server"]
    }
  }
}
```

### Recommended 5-Step AI-Agent Workflow

When an AI agent connects to `decrypthub-vmp-mcp`, the server's `initialize` instructions guide it through this closed-loop workflow:

1. **Static triage**: Call `vmp_analyze_binary` on a local `.so` or Mach-O file to inventory symbols, `x30` inline jump-table dispatchers, `br xN` VMs, direct syscalls, crypto constants, and white-box LUT spans.
2. **Targeted inspection**: Call `vmp_disasm` (`disasm` / `bytes` / `symbols` / `strings`) to read ARM64 code, relocated `.data.rel.ro` jump tables, and strings.
3. **Fast dynamic probing**: Prefer iterative dynamic probes — `vmp_emu_run` (with zero-overhead `hook_pcs` breakpoints and pointer dereferencing), `vmp_emu_dispatch` (opcode-to-handler mapping), `vmp_emu_diff`, and `vmp_probe_crypto` — instead of mentally executing long obfuscated assembly.
4. **Trace folding & devirtualization**: Call `vmp_analyze_trace` (`vmp` / `profile` / `lift` / `slice` / `diff` / `export_tracedb`) to recover the VM skeleton, Virtual CFG, Pseudo-C, and simplified SSA/MBA expressions.
5. **Closed-loop Oracle verification**: Implement a clean candidate Python re-implementation and verify 100% byte-for-byte parity across 100+ randomized vectors with `vmp_verify_oracle`.

---

## First Python SDK Walkthrough

### 1. Static Binary Triage

```python
from decrypthub_vmp_core import analyze_binary_vmp

report = analyze_binary_vmp("path/to/libtarget.so", use_cache=True)
print("Format:", report["format"])
print("x30 dispatchers:", len(report["x30Dispatchers"]))
print("Indirect br dispatchers:", len(report["indirectBranches"]))
print("White-box LUT candidates:", len(report["whiteboxCandidates"]))
```

Setting `use_cache=True` persists an atomic SQLite cache at `<binary>.dhidx.sqlite` keyed by file size, mtime, and digest so subsequent inspections finish in milliseconds.

### 2. Emulate a Function & Scan Transient Crypto Keys

```python
from decrypthub_vmp_core import Arm64EmuWorkbench

wb = Arm64EmuWorkbench("path/to/libtarget.so", tracer_pid=0, fixed_time_sec=1798300000)

payload_ptr = wb.alloc_bytes(b"0123456789abcdef")
dev_ptr = wb.alloc_cstr("device_001")
out_ptr = wb.alloc_bytes(b"\x00" * 32)

res = wb.run_call(
    "sign_vmp",
    [payload_ptr, 16, 1798300000, 0x11223344, dev_ptr, out_ptr],
    max_insns=10_000_000,
    trace_mode="dispatcher",
    scan_aes_schedules=True,
)

sig = bytes(wb.uc.mem_read(out_ptr, 32))
print("Completed:", res["completed"], "Signature:", sig.hex())
print("Captured key schedules:", res.get("aesKeySchedules", []))
```

### 3. Profile VM Architecture & Export TraceDB

```python
from decrypthub_vmp_core import export_tracedb, profile_vm_architecture

profile = profile_vm_architecture(res["traceRows"], binary_path="path/to/libtarget.so")
print("Primary dispatcher:", profile.get("primaryDispatcher"))
print(profile.get("virtualPseudoC", ""))

db = export_tracedb(res["traceRows"], out_dir="out/tracedb_run1", module_base=wb.image_slide)
print("IDA script:", db["files"]["idaScript"])
print("Ghidra script:", db["files"]["ghidraScript"])
```

### 4. Verify a Candidate Implementation Against the Binary Oracle

```python
from decrypthub_vmp_core import dispatch_vmp_tool

result = dispatch_vmp_tool(
    "vmp_verify_oracle",
    {
        "binary": "path/to/libtarget.so",
        "symbol": "sign_vmp",
        "candidate_script": "candidate_sign.py",
        "candidate_func": "sign",
        "count": 100,
        "out_size": 32,
    },
)
print("Parity:", result["passed"], "/", result["total"], f"({result['parityRate'] * 100:.2f}%)")
```

---

## Next Steps

- Understand how the 18 modules fit together: [System Overview & 18-Module Map](../architecture/overview.md)
- Deep dive into snapshots, stubs, and `hook_pcs`: [Static Analysis & Hybrid Emulation](../guides/static-and-emulation.md)
- Inspect all 9 MCP tool schemas: [MCP Tools Reference](../reference/mcp-tools.md)
