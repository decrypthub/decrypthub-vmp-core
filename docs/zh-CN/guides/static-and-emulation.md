# 静态分析与混合仿真指南

[English](../../en/guides/static-and-emulation.md) | **简体中文** · [中文文档索引](../README.md)

本指南覆盖流水线的阶段 1（静态体检）与阶段 2（Unicorn ARM64 混合仿真），重点介绍 SQLite 索引缓存、便携快照、运行期桩、零额外开销 `hook_pcs` 断点、Opcode 主动探测与瞬态密钥恢复。

---

## 阶段 1：静态二进制体检

### 带 SQLite 索引缓存的高速体检

面对任意陌生的 ARM64 ELF `.so` 或 Mach-O 二进制，建议第一步调用 `analyze_binary_vmp()`（或 MCP 工具 `vmp_analyze_binary`）：

```python
from decrypthub_vmp_core import analyze_binary_vmp

report = analyze_binary_vmp(
    "libshield.so",
    use_cache=True,          # 原子持久化 <binary>.dhidx.sqlite 索引缓存
    detail=False,            # 默认返回精简摘要（设为 True 可展开全部 x30 反汇编）
    cluster_interpreter=None # 可选：传入解释器符号或十六进制 VA 聚类全部 bl 调用点
)
```

单次扫描即可提取以下关键情报：
- **已重定位的节表与符号**：完整处理 NDK 25–29 `SHT_RELR`/`DT_RELR`、Android `APS2`、`R_AARCH64_IRELATIVE`、无节表 `PT_DYNAMIC`、Mach-O `LC_DYLD_CHAINED_FIXUPS`（`ptr_fmt=9/12`）与传统 `LC_DYLD_INFO_ONLY`。
- **`x30` 内联跳表分发器**：识别 `bl` + 相对 `x30` 跳表（含 `sxtw`/`ldrsw` 及 `mov x16, x30` copied-LR 变体）并自动做 BFS 反虚拟化。
- **多态间接分发器**：定位 `br xN` / `braa` 分发点（涵盖 `x16`/`x17` 及通用寄存器）。
- **直接系统调用与 PAC**：扫描 Linux `svc #0`、Darwin `svc #0x80`（自动解析系统调用名）以及 ARM64e PAC 指令分布。
- **密码与白盒特征**：定位 ARMv8/ARMv8.2 加密指令页（`aese`、`pmull`、`sha256*`、`sm4e`）、常见加密常量（AES、SM4、SM3、ChaCha20、MD5）以及 8 KB–512 KB 高熵白盒查找表区间。
- **Mach-O `__cfstring`**：提取 Objective-C / CoreFoundation 静态字符串字面量。

### 定点检视（`vmp_disasm` / `inspect_binary_vmp`）

无需启动重型反汇编工具即可快速查代码或跳表：

- `mode="disasm"`：带注释 ARM64 反汇编，自动解析符号、PLT 桩、`adrp+add/ldr` 字符串/数据引用与 syscall 名称，并自动把 Unicorn 运行期 VA（如 `0x100029464`）归一化为文件 VA。
- `mode="bytes"`：按 Hex + ASCII + 小端 `u32`/`u64` 格式转储 `.rodata`、`.data.rel.ro` 跳表或加密字节码块。
- `mode="symbols"` / `mode="strings"`：按不区分大小写的子串快速检索定义符号与可打印 ASCII 字符串。

---

## 阶段 2：Unicorn ARM64 混合仿真

### 初始化仿真工作台

`Arm64EmuWorkbench` 默认启用 `UC_CPU_ARM64_MAX`（完整支持现代 Xcode / NDK 生成的 ARMv8.1+ LSE 原子指令如 `ldaddal`/`casal` 以及 ARMv8.3+ PAC 指令），并按段精确设置页权限。

```python
from decrypthub_vmp_core import Arm64EmuWorkbench

wb = Arm64EmuWorkbench(
    "libshield.so",
    tracer_pid=0,             # 模拟 /proc/self/status 的 TracerPid（绕过反调试检测）
    fixed_time_sec=1798300000 # 固定 gettimeofday / clock_gettime 返回时间戳
)
```

### 高速多轮复用（`capture_clean_state` / `restore_clean_state`）

批量探测或验真时，无需为每组输入重建 Unicorn 实例——只需捕获一次可写段与堆的干净基线，并在每次调用前快速重置：

```python
clean = wb.capture_clean_state()
for payload in payloads:
    wb.restore_clean_state(clean)
    p = wb.alloc_bytes(payload)
    out = wb.alloc_bytes(b"\x00" * 32)
    wb.run_call("sign_vmp", [p, len(payload), out], max_insns=5_000_000)
```

### 结合 `emu_bundle/` 快照与 Lazy Live-Fetch

当目标函数依赖运行期初始化的全局变量、堆上解密后的字节码或匿名 `mmap` 查表区时：

1. 通过 `vmp_snapshot_for_emu`（或 `snapshot_bundle_via_reader()`）从在线设备冻结现场为便携 `emu_bundle/`。
2. 离线加载：`wb.load_snapshot_bundle("path/to/emu_bundle", binary_override="libshield.so")`。
3. 如首次回放仍缺页，可开启 `lazy_live_fetch=True`（配合 `LiveBridge.read_mem`）：仿真命中未映射 4 KiB 页时自动向真机拉取一次并落盘到 `emu_bundle/lazy_pages/`，后续复现即可彻底离线运行。

### 零额外开销定点断点（`hook_pcs`）

想要转储堆上刚解密的 VM 字节码、抓取中间哈希值或观察宿主桥接调用，又不想承受逐指令 trace 的性能损耗，请使用 `hook_pcs`：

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

> **重要触发时机提示**：Unicorn 代码 Hook 在 `pc` 处指令**执行之前**触发。若要观察 `pc` 处指令写入的目标寄存器值，请把断点设在 `pc + 4`。

### 运行期桩、JNIEnv、RWX 自修改代码与边界回放

- **内置运行期桩（`emu_stubs.py`）**：内置 libc/Bionic 常用内存、字符串与格式化函数（`snprintf`、`memcpy`、`memset`、`malloc`/`free`）、RWX `mmap` + `mprotect`（自动失效 QEMU TB 缓存以支持 JIT / 自解密代码）、C++ `__cxa_guard_acquire`/`__cxa_guard_release` + `new`/`delete`、`pthread`、zlib、Linux `svc #0`、Darwin `svc #0x80` 以及 Darwin 栈变参 ABI。
- **自定义外部桩（`external_stubs`）**：支持原地覆写任意导入符号的 GOT 项（`{return, returnCstr, returnBytesHex, outMemWrites, builtin}`），并自动纳入边界录制与回放。
- **Android JNI 支持（`emu_jni.py`）**：传入 `jni_callbacks={"com/example/App.getToken": "fixed_token"}` 或类型化参数（`jni_env`、`jstring`、`jbytearray`、`jobject`），即可仿真 232 槽 `JNIEnv*` 虚表（含 `GlobalRef`、`RegisterNatives`、`GetJavaVM`、`GetPrimitiveArrayCritical`）。
- **确定性边界回放**：首次执行开启 `record_boundaries=True` 将外部 libc/JNI/syscall 副作用（`outMemWrites`）保存至 `bundle/boundaries.json`；后续开启 `replay_boundaries=True` 即可实现完全确定性的离线复现。

### 主动 Opcode 探测（`vmp_emu_dispatch` / `trace_dispatch`）

分析间接分发器（如 `br x9` / `br x16`）时，可直接在首次命中处快照并枚举全部 Opcode：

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

当未显式指定 `opcode_inject_pc` 且 `dispatch_pc` 指向 `br` 指令本身时，`trace_dispatch` 会自动向上回溯定位到查表加载指令前，使修改 `opcode_reg` 能准确解析出每一个合法的 `opcode -> handler_va` 映射。

### 瞬态密钥捕获与差分加密探测

- **清零前瞬态密钥捕获**：`emu_stubs.py` 会在 `free()` 与 `memset(..., 0, ...)` 抹除内存**之前**立即扫描缓冲区；同时 `emu_workbench.py` 在执行结束后扫描堆与栈（`scan_aes_schedules=True`），捕获 FIPS-197 AES-128/192/256、SM4 32 轮与 ChaCha20 密钥状态（支持非对齐栈帧）。
- **差分加密探测（`vmp_probe_crypto`）**：逐字节翻转输入 payload 构建输出雪崩/依赖矩阵，自动归类哈希/分组/流密码结构，并额外扰动 `ts`、`nonce`、`device_id` 及 `tracer_pid`（`0` vs. `4242`）以识别静默反篡改投毒（`silentAntiTamperDetected`）。

### 完整崩溃诊断

当仿真因未映射访存或非法指令触发 `UcError` 时，`run_call()` 会保留已采集的部分轨迹（`trace_out`），并在返回值中附带结构化 `crashDiagnostics`（含 `crashPc`、崩溃指令反汇编 `crashInsn`、邻近指令上下文、寄存器快照与映射段信息）。
