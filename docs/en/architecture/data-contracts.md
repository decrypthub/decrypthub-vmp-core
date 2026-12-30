# Binary, Snapshot & TraceDB Data Contracts

**English** | [简体中文](../../zh-CN/architecture/data-contracts.md) · [English Index](../README.md)

This specification defines the file formats, relocation contracts, snapshot schemas, and cross-language TraceDB structures produced and consumed by `decrypthub-vmp-core`.

---

## 1. Supported Binary & Relocation Formats (`binary_loader.py`)

### ELF64 (Android / Linux ARM64)
- **Segments & sections**: `PT_LOAD` segment-wise mapping (honoring R/W/X permissions and avoiding unmapped gap inflation).
- **Relocations**:
  - Standard `.rela.dyn` / `.rela.plt` (`R_AARCH64_RELATIVE`, `R_AARCH64_GLOB_DAT`, `R_AARCH64_JUMP_SLOT`, `R_AARCH64_ABS64`).
  - `R_AARCH64_IRELATIVE` indirect function relocations.
  - **Android NDK 25–29 packed relocations**:
    - `SHT_RELR` / `DT_RELR` (`decode_elf64_relr`)
    - `SHT_ANDROID_RELA` / `APS2` (`decode_android_rela_aps2`)
- **Stripped binaries (`e_shnum == 0`)**: Full fallback via `PT_DYNAMIC` (`DT_SYMTAB`, `DT_STRTAB`, `DT_HASH`/`DT_GNU_HASH`, `DT_RELA`, `DT_JMPREL`, `DT_RELR`, `DT_ANDROID_RELA`).

### Mach-O 64 (iOS / macOS `arm64` & `arm64e`)
- **Universal / Fat binaries**: Automatically selects the `arm64` / `arm64e` slice.
- **Segments**: Maps `LC_SEGMENT_64` segments while explicitly skipping `__PAGEZERO` so virtual addresses rebase cleanly without mapping 4 GiB of zero pages.
- **Fixups & bindings**:
  - Modern iOS 15+ `LC_DYLD_CHAINED_FIXUPS`, including `arm64e` userland pointer formats `ptr_fmt=9` and `ptr_fmt=12` (`decode_chained_ptr`) with PAC tag stripping (`strip_arm64_pac`).
  - Legacy iOS 12–14 `LC_DYLD_INFO_ONLY` compressed rebase/bind opcode streams.
- **Metadata**: `__cfstring` indexing (`index_macho_cfstrings`) and Darwin `svc #0x80` syscall name resolution (`lookup_arm64_syscall_name(..., darwin=True)`).

---

## 2. Emulation Snapshot Bundle Contract (`emu_bundle/` v1)

Created by `EmuBundle.create()`, `snapshot_bundle_via_reader()`, or the `vmp_snapshot_for_emu` MCP tool.

### Directory Layout

```text
<bundle_dir>/
├── manifest.json            # Schema v1 metadata, imagePath/imageBase, segment table & SHA-256
├── regs.json                # Architectural register state (x0..x30, sp, pc, nzcv, q0..q31, tpidr_el0)
├── boundaries.json          # (Optional) Recorded external libc/JNI/syscall boundaries for deterministic replay
├── segments/
│   ├── seg_000_<va>.bin     # Raw memory slices (stack, pointer windows, extra ranges)
│   └── ...
└── lazy_pages/
    └── page_<va>.bin        # 4 KiB pages fetched on-demand via Lazy Live-Fetch and cached locally
```

### `manifest.json` Schema (`schemaVersion: 1`)

```json
{
  "schemaVersion": 1,
  "createdAt": "2026-12-30T03:00:00Z",
  "platform": "android",
  "arch": "arm64",
  "imagePath": "/abs/path/to/libtarget.so",
  "imageBase": "0x100000000",
  "segments": [
    {
      "va": "0x7000000000",
      "size": 32768,
      "file": "segments/seg_000_0000007000000000.bin",
      "perms": "rw-",
      "label": "stack",
      "sha256": "<64-hex>"
    }
  ],
  "meta": {
    "source": "android-mcp-snapshot",
    "captureErrors": []
  }
}
```

### Key Behavioral Guarantees
- **Atomic writes**: Segment binaries and JSON manifests are written via `.tmp` + `os.replace()`.
- **Overlapping segments**: `load_snapshot_bundle()` computes page-level differences so overlapping captured ranges (for example, two pointer windows touching adjacent regions) map without `UC_ERR_MAP` collisions, and later segments overwrite earlier bytes cleanly.
- **Full state restore**: Restores `x0..x30`, `sp`, `pc`, `nzcv`, `q0..q31`, and `tpidr_el0`/`tpidrro_el0`.
- **Honest failure reporting**: If a live capture fails to read all requested ranges (`segmentCount == 0` with non-empty `meta.captureErrors`), `vmp_snapshot_for_emu` returns `ok: false`.

---

## 3. JSONL Trace Row Formats (`trace_io.py`)

`trace_io.py` normalizes four JSONL trace shapes consumed by `vmp_analyze_trace`:

1. **Full instruction trace** (`trace_mode="full"`):
   ```json
   {"seq": 42, "addr": "0x10001234", "text": "ldr x0, [x22, #8]", "mem": [{"op": "r", "addr": "0x40001008", "size": 8, "val": "0x1234"}]}
   ```
   Supports multi-access rows and 128-bit NEON `valHex` fields.
2. **Edge trace** (`trace_mode="edge"`):
   ```json
   {"seq": 100, "from": "0x10001200", "to": "0x10004800"}
   ```
   10x–30x faster `UC_HOOK_BLOCK` non-sequential control-flow edges for multi-million-instruction runs.
3. **Dispatcher trace** (`trace_mode="dispatcher"`):
   ```json
   {"seq": 5, "dispatchPc": "0x10002010", "handlerPc": "0x10002400", "vpcAddr": "0x40008004", "regs": ["0x0", "..."]}
   ```
   Zero-overhead targeted hooks at VMP dispatcher PCs capturing full `x0..x30` + `sp` + resolved `handlerPc` + optional live bytecode bytes at `vpc_reg`.
4. **Stub boundary event**:
   ```json
   {"seq": 88, "addr": "0x60000040", "text": "stub memcpy", "kind": "stub_call", "stub": "memcpy", "mem": [{"op": "w", "addr": "0x40002000", "size": 32, "val": "0x0"}]}
   ```
   Acts as an explicit taint barrier in `trace_slicer.py` so backward slices never falsely traverse unmodeled native stub side effects.

---

## 4. TraceDB Golden Contract (`adh-tracedb/v6-compat`)

Exported by `export_tracedb()` and merged across runs by `merge_tracedbs()`. This format is a **cross-language contract** shared with AndroidDecryptHub's TypeScript trace engine and guarded by `ADH/AndroidDecryptHub/cli/tests/test_cross_lang_trace_parity.py`.

### Output Directory Files

| File | Format | Contents |
| --- | --- | --- |
| `trace.row` | Plain text (1 PC per line) | Executed (optionally module-rebased) hex PCs. |
| `flow.row` | Tab-separated (`\t`) | Single run: `seq\tfrom\tto\tfromOff\ttoOff\tkind`. Merged run adds 7th column `weight` (hit count). |
| `callgraph.row` | JSONL | External calls, returns, and module-boundary crossings (`seq`, `from`, `to`, `fromOff`, `toOff`, `kind`). |
| `manifest.json` | JSON | Format identifier (`"adh-tracedb/v6-compat"` or `"adh-tracedb/v6-compat-merged"`), `rebased`, `moduleBase`, `moduleEnd`, counts, `topDispatchers`, and file paths. Merged manifests add `mergedRuns`, `differentialEdgeCount`, `differentialEdges`, and `perRunCoverage`. |
| `apply_tracedb_ida.py` | IDAPython script | Reads `flow.row` + `manifest.json`, applies computed-jump code XREFs (`ida_xref.fl_JN \| XREF_USER`) and hit-count comments in IDA Pro. |
| `apply_tracedb_ghidra.py` | Ghidra Python script | Reads `flow.row` + `manifest.json`, adds `RefType.COMPUTED_JUMP` memory references and EOL comments in Ghidra. |

> **Contract stability rule**: Do not rename `"adh-tracedb/v6-compat"`, reorder TSV columns in `flow.row`, or drop `rebased`/`moduleBase` metadata from `manifest.json` without coordinated updates across both `decrypthub-vmp-core` and ADH's TypeScript engine.
