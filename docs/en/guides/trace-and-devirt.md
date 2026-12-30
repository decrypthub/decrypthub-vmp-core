# Trace Analysis, Devirtualization & SSA/MBA Guide

**English** | [简体中文](../../zh-CN/guides/trace-and-devirt.md) · [English Index](../README.md)

This guide explains Stage 3 of the pipeline: collecting traces at the right granularity, folding and profiling virtual machine architectures, lifting handlers through opaque predicates, simplifying OLLVM MBA expressions via SSA, running memory/SIMD backward taint slices, and exporting/merging TraceDBs for IDA Pro and Ghidra.

---

## Choosing the Right Trace Strategy

Collecting every ARM64 instruction on a 100-million-instruction commercial VMP execution is rarely necessary. `vmp_emu_run` (and `Arm64EmuWorkbench.run_call`) supports four progressively lighter trace modes plus three billion-scale pruning primitives:

| `trace_mode` | Mechanism | Relative Speed | Best Use Case |
| --- | --- | --- | --- |
| `"heatmap"` | Constant-memory bounded `(from_pc, to_pc)` edge table + time-bucket Jaccard phase segmentation (zero `traceRows` growth) | **Constant-RAM (100M+ insns)** | Automatic phase segmentation, hot edge/dispatcher discovery on 100M+ instruction runs |
| `"dispatcher"` | Targeted zero-overhead hooks at VMP dispatcher PCs (auto-discovered if omitted) capturing `x0..x30`, `sp`, `handlerPc`, optional `vpc_reg` bytes, and optional `fold_loops=True` online loop compression | **Fastest structured VM trace** | VMP skeleton profiling (`mode="profile"`), virtual CFG & Pseudo-C recovery, 100K-iteration VM loop folding |
| `"edge"` | `UC_HOOK_BLOCK` non-sequential control-flow transitions (`from -> to`) | **10x–30x faster than `full`** | Million-instruction coverage mapping, dispatcher discovery, TraceDB export & multi-run merging |
| `"full"` | Per-instruction disassembly + optional `record_mem=True` memory read/write log | Slowest (highest detail) | Fine-grained backward taint slicing (`mode="slice"`), SSA/MBA expression lifting (`mode="lift"`), instruction-level `diff` |

### Billion-Scale VMP Workflow (100M+ Instructions)

1. **Locate the active I/O window (`locate_io_window` / `vmp_emu_run(locate_io=True)`)**: Runs bare-metal QEMU-JIT chunks with C-layer address-range read/write watchpoints (zero code/block hooks) to return `recommendedWindow: {checkpointSeq, windowInsns}` instead of guessing `skip_insns`.
2. **Bare-metal Checkpoint & Instant Window Resume (`capture_checkpoint` / `resume_from_checkpoint` / `checkpoint_seq`)**: Fast-forwards past tens of millions of setup/anti-debug instructions with zero trace hooks, saves a tiny sparse 4 KiB dirty-page snapshot, and resumes instantaneously into `trace_mode="full"` (`record_mem=True`), `trace_mode="dispatcher"`, or `probe_pipeline_stages(..., start_after_seq=...)`.
3. **Online Loop Folding (`fold_loops=True`)**: In `trace_mode="dispatcher"`, collapses repeating identical VPC loop cycles to the first `fold_loop_keep_iters` (default `2`) + final exit iteration, compressing 300,000+ VM dispatches into dozens of genuine rows while preserving exact Virtual CFG and `virtualPseudoC` lifting.

---

## VMP Folding & Architecture Profiling (`vmp_analyze_trace`)

### 1. Structural Folding (`mode="vmp"`)

`analyze_vmp_rows()` folds `x30`-ret-table, indirect `br`, `edge`, and `dispatcher` traces into a compact logical `vmStream`, surfaces `likelyVmpDispatchers` (including polymorphic `br x16/x17` dispatchers), identifies VM state memory regions, detects runtime-decrypted dynamic heap LUTs (`kind: "dynamic-rw"`), and highlights crypto hotspots.

### 2. Automated VMP Skeleton Profiling & Devirtualization (`mode="profile"`)

`profile_vm_architecture()` recovers the full virtual machine architecture from a trace (optionally enriched with the local ARM64 binary for static handler disassembly):

```python
from decrypthub_vmp_core import profile_vm_architecture

prof = profile_vm_architecture(
    "out/dispatcher_trace.jsonl",
    binary_path="libshield.so",
    max_handlers=64,
)
print(prof["primaryDispatcher"])
print(prof["virtualCfg"])
print(prof["virtualPseudoC"])
```

Supported VM architectures:
- **Register-VM (`VRF`)**: Automatically identifies the virtual register file base pointer and stride shift (`vr[i]`).
- **Stack-VM (`VSP`)**: Tracks virtual stack pointer push/pop/pair (`ldp`/`stp`) semantics.
- **Direct-Threaded Variable-Length Bytecode VMs**: Merges multiple threaded dispatchers sharing a handler pool (`kind: "threaded-multi-dispatcher"`) and reconstructs straight-line variable-length virtual basic blocks (`variableLength: true`) without shattering blocks on stride changes.
- **Opaque-Predicate Resilience**: `_lift_vm_handler_body()` in `vm_handler_lifter.py` lifts handler semantics cleanly even when handlers embed internal opaque predicates (`cmp` + conditional branch around real logic).

Outputs include:
- `primaryDispatcher` and VPC / VM-context register candidates
- Per-handler dynamic register deltas & semantic ISA table
- `virtualCfg` (Virtual Basic-Block Control-Flow Graph)
- Automatic opcode-field correlation & virtual bytecode disassembly
- `virtualPseudoC` (high-level readable Pseudo-C of the virtualized program)

---

## Backward Taint Slicing & Differential Trace Comparison

### Memory- and SIMD-Aware Backward Slicing (`mode="slice"`)

`slice_trace_rows()` traces backwards from a target register (`register="x0"` or `"v0"`) or memory range (`mem_addr="0x40001000"`, `mem_size=16`) before an optional `before_seq`:

- **Memory hops (`str -> ldr`)**: Tracks exact byte-overlap taint across stack and heap memory.
- **SIMD / NEON / ARMv8 Crypto (`track_simd=True`)**: Tracks `v0..v31` / `q0..q31` through multi-register `ld1`, `sha256su0`, `usra`, `aese`, `eor`, and vector lanes.
- **Explicit `stub_call` barriers**: When a slice hits a `kind: "stub_call"` row (e.g., `memcpy`), slicing stops honestly and populates `barrier` with the stub name and reason instead of fabricating dependencies.

### Differential Trace Comparison (`mode="diff"`)

`diff_trace_rows(rows_a, rows_b)` reports both `firstPcDivergence` and `divergentMemoryWrites` — **preserving post-PC-divergence memory writes** so you can still locate where output buffers diverge even if control flow branched earlier (e.g., due to variable-length padding or an opaque predicate).

---

## Trace-to-SSA Lifting & OLLVM MBA Simplification (`mode="lift"`)

`lift_trace_slice()` converts a backward slice into a simplified symbolic AST and readable expression:

- **DAG-safe canonicalization**: Prevents exponential expression blowup on heavily obfuscated arithmetic chains.
- **Exact 32-bit `wN` semantics**: Explicitly zero-extends 32-bit registers (`w0..w30`) before shifts and bitwise ops (e.g., `lsr w0, w0, #1` on `0x100000000` evaluates to `0`, never `0x80000000`).
- **OLLVM `-sub` linear-MBA simplification**: Algebraically collapses common Mixed Boolean-Arithmetic patterns, including:
  - `(~a & b) | (a & ~b)` → `a ^ b`
  - `((a + r) + b) - r` → `a + b`
- **CSE temporary factoring**: `factor_complex_expr_temps()` extracts repeated subexpressions into clean temporary assignments for readability.

---

## Exporting & Merging TraceDB for IDA Pro / Ghidra

### Single-Run Export (`mode="export_tracedb"`)

```python
from decrypthub_vmp_core import export_tracedb

res = export_tracedb(
    "out/edge_trace.jsonl",
    "out/tracedb_run1",
    module_base=0x1_0000_0000,
    module_end=0x1_0020_0000,
)
```

This creates `trace.row`, `flow.row`, `callgraph.row`, `manifest.json` (`"format": "adh-tracedb/v6-compat"`), and two ready-to-run disassembler scripts:
- `apply_tracedb_ida.py` — Run in IDA Pro via **File → Script file...** to add user code XREFs and hit-count comments to every indirect branch / VMP dispatcher.
- `apply_tracedb_ghidra.py` — Run in Ghidra's **Script Manager** to add `COMPUTED_JUMP` references and EOL comments.

### Multi-Run Coverage Union & Differential Edges (`mode="merge_tracedb"`)

When exploring multiple branches or inputs of a VMP binary, merge two or more TraceDB directories into one unified database:

```python
from decrypthub_vmp_core import merge_tracedbs

merged = merge_tracedbs(
    ["out/tracedb_run1", "out/tracedb_run2", "out/tracedb_run3"],
    "out/tracedb_merged",
)
print("Unique PCs:", merged["uniquePcs"])
print("Differential edges:", merged["differentialEdgeCount"])
```

`merged["differentialEdges"]` immediately surfaces branch edges present in some runs and absent in others — ideal for isolating anti-tamper checks, feature flags, or input-dependent handler paths.
