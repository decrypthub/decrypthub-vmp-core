# 二进制、快照与 TraceDB 数据契约

[English](../../en/architecture/data-contracts.md) | **简体中文** · [中文文档索引](../README.md)

本文档规范了 `decrypthub-vmp-core` 支持的二进制重定位格式、便携仿真快照（`emu_bundle/` v1）、JSONL 轨迹行格式，以及与 AndroidDecryptHub 共享的 `adh-tracedb/v6-compat` 跨语言契约。

---

## 1. 支持的二进制与重定位契约（`binary_loader.py`）

### ELF64（Android / Linux ARM64）
- **段与节映射**：按 `PT_LOAD` 逐段映射（严格保留 R/W/X 权限，避免填充未映射空洞）。
- **重定位支持**：
  - 标准 `.rela.dyn` / `.rela.plt`（`R_AARCH64_RELATIVE`、`R_AARCH64_GLOB_DAT`、`R_AARCH64_JUMP_SLOT`、`R_AARCH64_ABS64`）。
  - `R_AARCH64_IRELATIVE` 间接函数重定位。
  - **Android NDK 25–29 压缩重定位**：
    - `SHT_RELR` / `DT_RELR`（`decode_elf64_relr`）
    - `SHT_ANDROID_RELA` / `APS2`（`decode_android_rela_aps2`）
- **剥离节表二进制（`e_shnum == 0`）**：完整回退至 `PT_DYNAMIC` 解析（`DT_SYMTAB`、`DT_STRTAB`、`DT_HASH`/`DT_GNU_HASH`、`DT_RELA`、`DT_JMPREL`、`DT_RELR`、`DT_ANDROID_RELA`）。

### Mach-O 64（iOS / macOS `arm64` 与 `arm64e`）
- **Universal / Fat 二进制**：自动选取 `arm64` / `arm64e` 架构切片。
- **段加载**：映射 `LC_SEGMENT_64` 并显式跳过 `__PAGEZERO`，确保镜像基址重定位干净，不会浪费 4 GiB 零页空间。
- **Fixups 与符号绑定**：
  - iOS 15+ 现代 `LC_DYLD_CHAINED_FIXUPS`，完整支持 `arm64e` 用户态 `ptr_fmt=9` 与 `ptr_fmt=12`（`decode_chained_ptr`）及 PAC 高位标签剥离（`strip_arm64_pac`）。
  - iOS 12–14 传统 `LC_DYLD_INFO_ONLY` 压缩 rebase/bind 操作码流。
- **元数据索引**：支持 `__cfstring` 字面量索引（`index_macho_cfstrings`）及 Darwin `svc #0x80` 系统调用名称解析（`lookup_arm64_syscall_name(..., darwin=True)`）。

---

## 2. 仿真快照包契约（`emu_bundle/` v1）

由 `EmuBundle.create()`、`snapshot_bundle_via_reader()` 或 MCP 工具 `vmp_snapshot_for_emu` 生成。

### 目录结构

```text
<bundle_dir>/
├── manifest.json            # Schema v1 元数据、imagePath/imageBase、段清单与 SHA-256 摘要
├── regs.json                # 架构寄存器快照（x0..x30、sp、pc、nzcv、q0..q31、tpidr_el0）
├── boundaries.json          # （可选）录制的外部 libc/JNI/syscall 边界日志，用于确定性回放
├── segments/
│   ├── seg_000_<va>.bin     # 原始内存切片（栈、指针邻域窗口、自定义区间）
│   └── ...
└── lazy_pages/
    └── page_<va>.bin        # Lazy Live-Fetch 按需拉取并落盘缓存的 4 KiB 内存页
```

### `manifest.json` 结构（`schemaVersion: 1`）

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

### 关键行为保障
- **原子持久化**：所有内存段二进制与 JSON 清单均通过 `.tmp` + `os.replace()` 原子写入。
- **重叠段差集映射**：`load_snapshot_bundle()` 自动计算页级差集，允许相邻或重叠的采集区间安全映射到 Unicorn 而不触发 `UC_ERR_MAP`，且靠后的段干净覆盖先前字节。
- **完整状态恢复**：恢复 `x0..x30`、`sp`、`pc`、`nzcv`、`q0..q31` 以及 `tpidr_el0`/`tpidrro_el0`。
- **诚实失败回报**：当真机抓取时所有请求内存区间均读取失败（`segmentCount == 0` 且 `meta.captureErrors` 非空）时，`vmp_snapshot_for_emu` 明确返回 `ok: false`。

---

## 3. JSONL 轨迹行格式（`trace_io.py`）

`trace_io.py` 统一规范化以下 4 类供 `vmp_analyze_trace` 消费的 JSONL 轨迹行：

1. **全指令轨迹（`trace_mode="full"`）**：
   ```json
   {"seq": 42, "addr": "0x10001234", "text": "ldr x0, [x22, #8]", "mem": [{"op": "r", "addr": "0x40001008", "size": 8, "val": "0x1234"}]}
   ```
   支持单指令多次访存与 NEON 128-bit `valHex` 字段。
2. **控制流边轨迹（`trace_mode="edge"`）**：
   ```json
   {"seq": 100, "from": "0x10001200", "to": "0x10004800"}
   ```
   基于 `UC_HOOK_BLOCK` 的非顺序跳转边，速度比 `full` 快 10–30 倍，适用于数百万指令级采样。
3. **分发器周期轨迹（`trace_mode="dispatcher"`）**：
   ```json
   {"seq": 5, "dispatchPc": "0x10002010", "handlerPc": "0x10002400", "vpcAddr": "0x40008004", "regs": ["0x0", "..."]}
   ```
   在 VMP 分发器 PC 上挂载零额外开销定点 Hook，逐周期记录 `x0..x30`、`sp`、`handlerPc` 以及可选 `vpc_reg` 指向的实时字节码。
4. **桩边界事件（`stub_call`）**：
   ```json
   {"seq": 88, "addr": "0x60000040", "text": "stub memcpy", "kind": "stub_call", "stub": "memcpy", "mem": [{"op": "w", "addr": "0x40002000", "size": 32, "val": "0x0"}]}
   ```
   在 `trace_slicer.py` 中作为显式污点屏障，防止逆向切片错误穿透未建模的本地库副作用。

---

## 4. TraceDB 跨语言契约（`adh-tracedb/v6-compat`）

由 `export_tracedb()` 导出并由 `merge_tracedbs()` 多轮合并。该格式是与 AndroidDecryptHub TypeScript 轨迹引擎共享的**跨语言 Golden Contract**，受 `ADH/AndroidDecryptHub/cli/tests/test_cross_lang_trace_parity.py` 门禁保护。

### 导出目录文件清单

| 文件名 | 格式 | 内容说明 |
| --- | --- | --- |
| `trace.row` | 纯文本（每行一个 PC） | 已执行（可选模块基址归一化）的十六进制 PC 序列。 |
| `flow.row` | 制表符分隔（TSV） | 单次导出：`seq\tfrom\tto\tfromOff\ttoOff\tkind`。多轮合并新增第 7 列 `weight`（边命中权重）。 |
| `callgraph.row` | JSONL | 外部调用、返回及跨模块边界事件（`seq`、`from`、`to`、`fromOff`、`toOff`、`kind`）。 |
| `manifest.json` | JSON | 格式标识（`"adh-tracedb/v6-compat"` 或 `"adh-tracedb/v6-compat-merged"`）、`rebased`、`moduleBase`、`moduleEnd`、统计计数、`topDispatchers` 与文件路径。合并清单额外包含 `mergedRuns`、`differentialEdgeCount`、`differentialEdges` 与 `perRunCoverage`。 |
| `apply_tracedb_ida.py` | IDAPython 脚本 | 读取 `flow.row` 与 `manifest.json`，在 IDA Pro 中为间接跳转与 VMP 分发器批量添加代码交叉引用（`ida_xref.fl_JN \| XREF_USER`）和命中次数注释。 |
| `apply_tracedb_ghidra.py` | Ghidra Python 脚本 | 读取 `flow.row` 与 `manifest.json`，在 Ghidra 中添加 `RefType.COMPUTED_JUMP` 引用与行尾注释。 |

> **契约稳定性约束**：严禁在未同步升级 ADH TypeScript 引擎的情况下更改 `"adh-tracedb/v6-compat"` 格式标识、调整 `flow.row` 列顺序或移除 `manifest.json` 中的 `rebased`/`moduleBase` 字段。
