# 系统架构与 18 模块地图

[English](../../en/architecture/overview.md) | **简体中文** · [中文文档索引](../README.md)

`decrypthub-vmp-core` 定位为 **AndroidDecryptHub（ADH）** 与 **IOSDecryptHub（IDH）** 共用的**分层、平台无关 PC 侧分析核心**。本文档阐述四阶段闭环流水线、18 个模块的精确依赖关系、Unicorn 虚拟地址空间布局，以及保障 Android 与 iOS 彻底解耦的架构边界。

---

## 四阶段闭环流水线

```mermaid
flowchart TD
    subgraph Stage1["阶段 1 · 静态体检与索引"]
        BL["binary_loader.py\nELF64 / Mach-O 64 · 重定位 · PAC · CFString"]
        BV["binary_vmp.py\nx30/br 分发器 · 加密/LUT · SQLite 缓存"]
        AS["aes_scanner.py\nAES-128/192/256 · SM4 · ChaCha20"]
        BL --> BV
    end

    subgraph Stage2["阶段 2 · 混合仿真工作台"]
        EB["emu_bundle.py\nemu_bundle/ v1 快照 · 懒加载页缓存"]
        EJ["emu_jni.py\n232 槽 JNIEnv Mixin"]
        ES["emu_stubs.py\n堆/mmap · libc/C++/pthread · svc #0/#0x80"]
        EW["emu_workbench.py\nArm64EmuWorkbench (UC_CPU_ARM64_MAX)"]
        AS --> ES
        AS --> EW
        BL --> ES
        BV --> EW
        EB --> EW
        EJ --> EW
        ES --> EW
    end

    subgraph Stage3["阶段 3 · 轨迹分析与符号反虚拟化"]
        TI["trace_io.py\nARM64 规范化 · 流式 JSONL"]
        TS["trace_slicer.py\n内存+SIMD 逆向污点切片 · 差分"]
        TD["tracedb.py\nTraceDB v6-compat · 多轮合并 · IDA/Ghidra"]
        SE["ssa_expr.py\nSSA AST · w32 零扩展 · OLLVM MBA · CSE"]
        VL["vm_handler_lifter.py\n前导位域解码 · Handler 语义提升"]
        VD["vm_devirt.py\n虚拟 CFG · Opcode 还原 · 伪 C 反编译"]
        TA["trace_analysis.py\n总控编排 · VMP 折叠 · 统一外观"]
        TI --> TS
        TI --> TD
        TI --> TA
        TS --> SE
        SE --> VL
        VL --> VD
        VD --> TA
        TD --> TA
        TS --> TA
    end

    subgraph Stage4["阶段 4 · 验真与 MCP 接口"]
        OV["oracle_verifier.py\nN 向量逐字节 Oracle 验真"]
        MT["mcp_tools.py\n9 项 vmp_* 工具 · LiveBridge · 平台隔离"]
        SS["stdio_server.py\n独立离线 MCP 服务"]
        BV --> MT
        EB --> MT
        EW --> MT
        TA --> MT
        OV --> MT
        MT --> SS
    end
```

---

## 18 个模块完整清册

| 分层 | 模块 | 核心职责 |
| --- | --- | --- |
| **包入口** | `__init__.py` | 统一导出稳定公开 API（`__all__`）与版本号 `__version__`（须与 `pyproject.toml` 严格对齐）。 |
| **阶段 1 · 静态** | `binary_loader.py` | ELF64 / Mach-O 64 统一加载器（`Segment`、`Section`、`LoadedImage`）；支持 `SHT_RELR`/`DT_RELR`、Android `APS2`、`R_AARCH64_IRELATIVE`、无节表 `PT_DYNAMIC`；支持 Mach-O `LC_DYLD_CHAINED_FIXUPS`（含 `arm64e` `ptr_fmt=9/12`）、`LC_DYLD_INFO_ONLY`、`strip_arm64_pac`、`index_macho_cfstrings` 及 Linux/Darwin ARM64 syscall 表。 |
| **阶段 1 · 静态** | `binary_vmp.py` | `BinaryIndexCache`（SQLite 原子缓存）、`x30` 内联跳表识别与 BFS 反虚拟化、copied-LR 与 `br`/`braa` 间接跳转扫描、ARMv8 加密指令簇、加密常量与 8 KB–512 KB 白盒 LUT 熵扫描、解释器调用点聚类与 `inspect_binary_vmp`（`vmp_disasm`）。 |
| **阶段 1 · 静态** | `aes_scanner.py` | 字节序无关（`le32`/`be32`）的 FIPS-197 AES-128/192/256、SM4 32 轮与 ChaCha20 状态矩阵扫描器（支持非对齐栈帧扫）。 |
| **阶段 2 · 仿真** | `emu_bundle.py` | 便携式 `emu_bundle/` v1 创建与加载、原子写盘与 SHA-256 校验、重叠段差集映射以及 `lazy_pages/` 本地页缓存。 |
| **阶段 2 · 仿真** | `emu_jni.py` | `JniEnvMixin`：232 槽 ARM64 `JNINativeInterface*`（`JNIEnv*`）虚表桩、对象句柄注册、`GlobalRef`、`RegisterNatives`、`GetJavaVM`、`GetPrimitiveArrayCritical` 与自定义回调覆盖。 |
| **阶段 2 · 仿真** | `emu_stubs.py` | `PosixStubsMixin`：堆/空闲链表分配器、RWX `mmap`/`mprotect`（带 TB 缓存失效）、libc/Bionic/zlib/crypto/C++ `__cxa_guard_*`/`pthread` 桩、Linux `svc #0` 与 Darwin `svc #0x80` 系统调用、Darwin 栈变参 ABI、`free`/`memset` 前瞬态密钥捕获、4 KiB 页安全 `read_cstr` 与确定性边界录制/回放。 |
| **阶段 2 · 仿真** | `emu_workbench.py` | `Arm64EmuWorkbench`（组合 `JniEnvMixin` + `PosixStubsMixin`）：Unicorn `UC_CPU_ARM64_MAX`、逐段映射与重定位修补、`capture_clean_state`/`restore_clean_state` 复用、`hook_pcs` 断点、`trace_dispatch` Opcode 探测、`diff_calls`、`probe_crypto_oracle` 及崩溃完整诊断。 |
| **阶段 2 · 仿真** | `stage_profiler.py` | 零指令反汇编差分 `UC_HOOK_MEM_WRITE` 阶段定界器（`probe_pipeline_stages`）与魔改 Base64 / AES S-Box / Hash IV 扫描对比器（`detect_modified_crypto_tables`）。 |
| **阶段 2 · 仿真** | `cff_deflatten.py` | 基于静态骨架 + Unicorn 强制双分支微仿真的 OLLVM CFF 反平坦化引擎（`deflatten_cff_function`）、不透明谓词折叠与 IDAPython 注释脚本生成。 |
| **阶段 3 · 轨迹** | `trace_io.py` | 流式 JSONL 轨迹加载器（`load_trace_iter`、`load_trace_file`）、ARM64 指令/寄存器规范化（`normalize_trace_row`）及基于 `PREINST` 寄存器快照的间接跳转目标解析。 |
| **阶段 3 · 轨迹** | `trace_slicer.py` | 内存感知（`str -> ldr`）与 SIMD/NEON（`v0..v31`/`q0..q31`、`ld1`、`sha256su0`、`usra`）逆向污点切片器（`slice_trace_rows`）、`stub_call` 污点屏障与分叉后内存写差分比较器（`diff_trace_rows`）。 |
| **阶段 3 · 轨迹** | `tracedb.py` | `adh-tracedb/v6-compat` TraceDB 导出器（`trace.row`、`flow.row`、`callgraph.row`、`manifest.json`）、多轮覆盖合并器（`merge_tracedbs`）及自动生成的 IDA Pro / Ghidra XREF 脚本。 |
| **阶段 3 · 轨迹** | `ssa_expr.py` | 防 DAG 指数爆炸的 Trace-to-SSA 符号 AST、常量折叠、32 位 `wN` 精确零扩展、OLLVM `-sub` 线性 MBA 代数化简与 CSE 临时变量分解（`factor_complex_expr_temps`）。 |
| **阶段 3 · 轨迹** | `vm_handler_lifter.py` | ARM64 VMP 分发器前导位域/结构体解码器与符号化 VM Handler 语义提升器（支持 Register-VM `VRF`、Stack-VM `VSP` 及含不透明谓词的 Handler）。 |
| **阶段 3 · 轨迹** | `vm_devirt.py` | 虚拟基本块 CFG 重建（完整保留变长字节码直线基本块）、Opcode 位域关联、虚拟指令反汇编与虚拟伪 C 反编译器。 |
| **阶段 3 · 轨迹** | `trace_analysis.py` | 高层轨迹分析编排器与统一公开外观（`analyze_vmp_rows`、`fold_vm_stream`、`profile_vm_architecture`，并聚合导出切片、提升与 TraceDB 接口）。 |
| **阶段 4 · 验真与 MCP** | `oracle_verifier.py` | 确定性测试向量生成器（`generate_test_vectors`）、Python/子进程候选加载器与一阶本机 + 二阶真机逐字节验真器（`verify_oracle_parity`）。 |
| **阶段 4 · 验真与 MCP** | `mcp_tools.py` | `LiveBridge` 回调桥、`VMP_TOOL_NAMES`、平台隔离 `vmp_tool_definitions(platform=...)`、类型化参数物化与 `dispatch_vmp_tool`。 |
| **阶段 4 · 验真与 MCP** | `stdio_server.py` | 独立离线 JSON-RPC 2.0 stdio MCP 服务（`decrypthub-vmp-mcp`，协议版本 `2024-11-05`）。 |

---

## Unicorn 虚拟地址空间布局

`Arm64EmuWorkbench` 在 `emu_stubs.py` 中定义了确定性的 64 位 ARM64 地址空间划分，既避免与常规 Android/iOS 运行期地址冲突，又兼容快照重定位：

| 内存区域 | 基址（VA） | 大小 | 用途 |
| --- | --- | --- | --- |
| **目标镜像（默认基址）** | `0x0000_0001_0000_0000` | 按段映射 | 按 `PT_LOAD` / `LC_SEGMENT_64` 逐段映射 ELF64 / Mach-O 64（跳过 `__PAGEZERO`）。 |
| **仿真器堆空间** | `0x0000_0004_0000_0000` | `64 MiB`（`0x0400_0000`） | 承载 `malloc`/`free`、空闲链表复用、`alloc_bytes`/`alloc_cstr`、`JNIEnv*` 虚表与动态 `mmap`。 |
| **桩与跳板区** | `0x0000_0006_0000_0000` | `1 MiB`（`0x0010_0000`） | 合成的 libc、Bionic、C++、pthread、JNI 槽位及用户注册的 `external_stubs` 入口。 |
| **返回哨兵地址** | `0x0000_0006_000F_FFF0` | 16 B | 初始 `LR`（`X30`）值；PC 命中此地址表示函数正常返回（`completed: true`）。 |
| **调用栈** | `0x0000_0007_0000_0000` | `2 MiB`（`0x0020_0000`） | ARM64 栈空间（SP 指向高端，支持 AAPCS64 第 8..15 栈溢参数与 Darwin 栈变参）。 |
| **TLS / 线程指针页** | `0x0000_0007_8000_0000` | 4 KiB+ | `TPIDR_EL0` / `TPIDRRO_EL0` 支撑页（栈金丝雀、pthread TLS 槽位、errno）。 |

---

## 核心架构边界

1. **零宿主耦合**：`decrypthub_vmp_core` 严禁导入 `adh`、`idh`、Frida、ADB 或 iOS 守护进程客户端。所有真机内存读取与在线 Oracle 统一通过 `LiveBridge(platform, read_mem, live_oracle)` 注入。
2. **按平台隔离 Schema**：`vmp_tool_definitions(platform="android")` 仅暴露 Android 的 `session` 参数；`platform="ios"` 仅暴露 `bundleId`、`processGeneration` 与 `pid`（支持 iOS Mode-0 无注入跨进程读内存）；`platform=None` 或 `"generic"` 仅暴露纯离线 Schema。
3. **单一真源**：下游产品仓通过 `pyproject.toml` 声明依赖，严禁将这 18 个模块再次拷贝回产品仓。
4. **跨语言 Golden Contract**：轨迹分析与 TraceDB（`adh-tracedb/v6-compat`）须与 ADH TypeScript 引擎保持语义一致并持续通过双语对拍测试。
