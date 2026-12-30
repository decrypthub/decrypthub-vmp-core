# 轨迹分析、反虚拟化与 SSA/MBA 提升指南

[English](../../en/guides/trace-and-devirt.md) | **简体中文** · [中文文档索引](../README.md)

本指南阐述流水线阶段 3：按场景选择合适的轨迹采集粒度、自动折叠并画像虚拟机架构、穿透不透明谓词提升 Handler、通过 SSA 化简 OLLVM MBA 表达式、执行内存与 SIMD 逆向污点切片，以及面向 IDA Pro / Ghidra 导出和合并 TraceDB。

---

## 选择合适的轨迹采集策略

对一条长达数千万乃至上亿条 ARM64 指令的商业 VMP 执行流，通常没有必要从头到尾开启全指令采集。`vmp_emu_run`（及 `Arm64EmuWorkbench.run_call`）提供四种由轻到重的采集模式，以及三项面向亿级指令的抗爆炸原语：

| `trace_mode` | 底层机制 | 相对速度 | 最佳适用场景 |
| --- | --- | --- | --- |
| `"heatmap"` | 恒定内存有界 `(from_pc, to_pc)` 边计数表 + 时间片 Jaccard 阶段切分（零 `traceRows` 内存增长） | **恒定内存（1 亿+ 指令）** | 上亿条指令自动阶段划分、热点边与分发器快速发现 |
| `"dispatcher"` | 在 VMP 分发器 PC 上挂载零额外开销定点 Hook（省略时自动发现），记录 `x0..x30`、`sp`、`handlerPc`、可选 `vpc_reg` 字节码，并支持 `fold_loops=True` 在线循环折叠 | **最快结构化 VM 轨迹** | VMP 骨架画像（`mode="profile"`）、虚拟 CFG 与伪 C 反编译、数十万轮循环折叠 |
| `"edge"` | 基于 `UC_HOOK_BLOCK` 仅记录非顺序控制流跳转边（`from -> to`） | **比 `full` 快 10–30 倍** | 百万级指令覆盖测绘、分发器发现、TraceDB 导出与多轮合并 |
| `"full"` | 逐指令反汇编 + 可选 `record_mem=True` 逐条访存记录 | 最慢（细节最全） | 细粒度逆向污点切片（`mode="slice"`）、SSA/MBA 表达式提升（`mode="lift"`）、指令级 `diff` |

### 亿级 VMP 抗爆炸标准工作流（100M+ 指令）

1. **I/O 数据锚点定窗（`locate_io_window` / `vmp_emu_run(locate_io=True)`）**：零指令/块 Hook，仅在 C 层对输入读与输出写区间挂地址过滤 Watchpoint 并按分块裸跑 QEMU-JIT，直接定位精确窗口 `recommendedWindow: {checkpointSeq, windowInsns}`，彻底告别盲猜 `skip_insns`。
2. **裸跑快进 + 稀疏脏页快照恢复（`capture_checkpoint` / `resume_from_checkpoint` / `checkpoint_seq`）**：零 Hook 极速跳过数千万条环境检测/反调试噪声，仅保存变更的 4 KiB 稀疏脏页，随后毫秒级反复恢复到 `trace_mode="full"`（`record_mem=True`）、`dispatcher` 或 `probe_pipeline_stages(..., start_after_seq=...)`。
3. **在线循环折叠（`fold_loops=True`）**：在 `trace_mode="dispatcher"` 中实时检测重复 VPC 循环体，只保留前 `fold_loop_keep_iters` 轮（默认 `2`）与最终退出轮，将 30 万+ 次 VM 分发压缩为几十条真实行，且不破坏 `profile_vm_architecture` 的虚拟 CFG 与 `virtualPseudoC` 反编译。

---

## VMP 折叠与自动化架构画像（`vmp_analyze_trace`）

### 1. 结构折叠（`mode="vmp"`）

`analyze_vmp_rows()` 将 `x30`-ret-table、间接 `br`、`edge` 或 `dispatcher` 轨迹折叠为紧凑的逻辑 `vmStream`，输出 `likelyVmpDispatchers`（涵盖多态 `br x16/x17` 分发器）、VM 状态内存区、运行期动态解密的堆查表区（`kind: "dynamic-rw"`）与密码学热点。

### 2. 自动 VMP 骨架画像与反虚拟化（`mode="profile"`）

`profile_vm_architecture()` 可直接从轨迹中自动还原虚拟机架构（传入本地 ARM64 二进制时同时附加静态 Handler 反汇编）：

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

支持的虚拟机形态：
- **Register-VM（`VRF`）**：自动推断虚拟寄存器文件基址寄存器与索引移位步长（`vr[i]`）。
- **Stack-VM（`VSP`）**：自动追踪虚拟栈指针压栈/弹栈及成对访存（`ldp`/`stp`）语义。
- **Direct-Threaded 变长字节码 VM**：自动合并共享 Handler 池的多个线程化分发器（`kind: "threaded-multi-dispatcher"`），并在重建虚拟基本块 CFG 时识别变长字节码（`variableLength: true`），不会因指令步长变化把直线基本块切碎。
- **穿透不透明谓词**：`vm_handler_lifter.py` 中的 `_lift_vm_handler_body()` 能够在 Handler 内部存在不透明谓词（`cmp` + 条件分支包裹真实逻辑）时依然干净提取核心语义。

核心输出字段包括：
- `primaryDispatcher` 及 VPC / VM 上下文寄存器候选
- 每个 Handler 的动态寄存器增量与语义 ISA 表
- `virtualCfg`（虚拟基本块控制流图）
- 自动 Opcode 位域关联与虚拟字节码反汇编
- `virtualPseudoC`（高可读性的虚拟程序伪 C 代码）

---

## 逆向污点切片与差分轨迹对比

### 内存与 SIMD 感知的逆向切片（`mode="slice"`）

`slice_trace_rows()` 从目标寄存器（如 `register="x0"` 或 `"v0"`）或内存区间（`mem_addr="0x40001000"`、`mem_size=16`）在可选序号 `before_seq` 之前向后追溯完整数据流依赖：

- **跨内存污点跳（`str -> ldr`）**：精确按字节区间重叠追踪栈与堆上的数据传递。
- **SIMD / NEON / ARMv8 加密指令追踪（`track_simd=True`）**：覆盖 `v0..v31` / `q0..q31` 的多寄存器 `ld1`、`sha256su0`、`usra`、`aese`、`eor` 等向量操作。
- **显式 `stub_call` 污点屏障**：切片遇到 `kind: "stub_call"`（如 `memcpy`）时不会伪造跨桩依赖，而是诚实停止并在 `barrier` 中注明桩名称与原因。

### 双轨迹差分对比（`mode="diff"`）

`diff_trace_rows(rows_a, rows_b)` 同时输出 `firstPcDivergence` 与 `divergentMemoryWrites`——**在首个 PC 分叉之后仍继续追踪内存写差异**，即使因填充长度或控制流混淆导致提前分支，也能准确抓住输出缓冲区的实质性差异写。

---

## Trace-to-SSA 提升与 OLLVM MBA 化简（`mode="lift"`）

`lift_trace_slice()` 将逆向切片结果转换为化简后的符号 AST 与可读表达式：

- **防 DAG 指数爆炸**：对共享子表达式做规范化缓存，避免高度混淆的算术链引发节点数爆炸。
- **精确 32 位 `wN` 零扩展语义**：在移位与位运算前严格截断并零扩展 32 位寄存器（例如对 `0x100000000` 执行 `lsr w0, w0, #1` 精确求值为 `0`，绝不误算为 `0x80000000`）。
- **OLLVM `-sub` 线性 MBA 化简**：自动代数约简典型混合布尔算术模式，例如：
  - `(~a & b) | (a & ~b)` → `a ^ b`
  - `((a + r) + b) - r` → `a + b`
- **CSE 临时变量分解**：`factor_complex_expr_temps()` 将重复出现的复杂子表达式提取为临时变量赋值，显著提升人工与 AI 审阅可读性。

---

## 面向 IDA Pro / Ghidra 导出与合并 TraceDB

### 单轮导出（`mode="export_tracedb"`）

```python
from decrypthub_vmp_core import export_tracedb

res = export_tracedb(
    "out/edge_trace.jsonl",
    "out/tracedb_run1",
    module_base=0x1_0000_0000,
    module_end=0x1_0020_0000,
)
```

导出目录包含 `trace.row`、`flow.row`、`callgraph.row`、`manifest.json`（`"format": "adh-tracedb/v6-compat"`）以及两份开箱即用的反汇编脚本：
- `apply_tracedb_ida.py` — 在 IDA Pro 中通过 **File → Script file...** 执行，为所有间接跳转和 VMP 分发器添加代码交叉引用与命中统计注释。
- `apply_tracedb_ghidra.py` — 在 Ghidra **Script Manager** 中执行，批量写入 `COMPUTED_JUMP` 引用和行尾注释。

### 多轮覆盖合并与差分边发现（`mode="merge_tracedb"`）

探索多组不同输入或不同触发条件时，可将两份及以上 TraceDB 合并为一份统一覆盖库：

```python
from decrypthub_vmp_core import merge_tracedbs

merged = merge_tracedbs(
    ["out/tracedb_run1", "out/tracedb_run2", "out/tracedb_run3"],
    "out/tracedb_merged",
)
print("去重 PC 总数:", merged["uniquePcs"])
print("差分边数量:", merged["differentialEdgeCount"])
```

`merged["differentialEdges"]` 直接列出「仅在部分运行中出现、在另一些运行中缺失」的控制流边，非常适合定位反篡改分支、开关逻辑或输入敏感 Handler 路径。
