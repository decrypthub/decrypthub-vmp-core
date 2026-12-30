# decrypthub-vmp-core

<p align="center">
  <strong>DecryptHub 生态共用的 PC 侧 ARM64 VMP 静态体检、Unicorn 混合仿真、符号反虚拟化与 Oracle 验真核心引擎</strong>
</p>

<p align="center">
  <a href="./README.md">English</a> ·
  <a href="./README.zh-CN.md"><strong>简体中文</strong></a> ·
  <a href="./docs/README.md">文档总入口</a>
</p>

<p align="center">
  <a href="https://github.com/decrypthub/decrypthub-vmp-core/actions/workflows/ci.yml"><img src="https://github.com/decrypthub/decrypthub-vmp-core/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://pypi.org/project/decrypthub-vmp-core/"><img src="https://img.shields.io/pypi/v/decrypthub-vmp-core.svg" alt="PyPI Version"></a>
  <a href="https://pypi.org/project/decrypthub-vmp-core/"><img src="https://img.shields.io/pypi/pyversions/decrypthub-vmp-core.svg" alt="Python Versions"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
</p>

---

`decrypthub-vmp-core` 是 DecryptHub 生态中面向 ARM64 VMP 与 OLLVM 逆向分析的平台无关单一真源核心库，由 [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub) 与 [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub) 共同依赖；同时支持作为独立 Python SDK 或离线 stdio MCP 服务（`decrypthub-vmp-mcp`）直接运行。

## 核心设计原则

- **Android 与 iOS 唯一真源**：统一承载 ELF64 与 Mach-O 64 位 ARM64/ARM64e 加载、Unicorn 混合仿真、百万级轨迹画像与 MCP 工具分发，彻底消除 ADH 与 IDH 之间的重复分析代码。
- **严格平台隔离**：核心代码零导入 `adh` 或 `idh`。在线设备内存读取与真机 Oracle 通过 `LiveBridge` 回调注入；宿主专属 MCP 参数（如 Android `session` 与 iOS `bundleId`/`processGeneration`/`pid`）由 `vmp_tool_definitions(platform=...)` 严格隔离。
- **端到端四阶段闭环**：打通「静态体检 → Unicorn 混合仿真与差分探测 → 百万级轨迹折叠、VMP 反虚拟化与 SSA/MBA 提升 → N 向量逐字节 Oracle 验真」全链路。
- **跨语言 Golden Contract**：导出 `adh-tracedb/v6-compat` 格式的 TraceDB（自动附带可直接运行的 IDA Pro / Ghidra XREF 脚本），并受 ADH TypeScript 引擎双语对拍测试门禁约束。

## 系统架构总览

```mermaid
flowchart LR
    subgraph Hosts["MCP 宿主与调用方"]
        ADH["AndroidDecryptHub (adh mcp)"]
        IDH["IOSDecryptHub (idh mcp)"]
        STDIO["独立离线 MCP (decrypthub-vmp-mcp)"]
        PY["Python SDK"]
    end

    subgraph Core["decrypthub_vmp_core（20 个模块）"]
        direction TB
        S1["阶段 1 · 静态体检\nbinary_loader · binary_vmp · aes_scanner"]
        S2["阶段 2 · 混合仿真\nemu_bundle · emu_workbench · emu_jni · emu_stubs\nstage_profiler · cff_deflatten"]
        S3["阶段 3 · 轨迹与反虚拟化\ntrace_io · trace_analysis · trace_slicer · tracedb\nvm_handler_lifter · vm_devirt · ssa_expr"]
        S4["阶段 4 · 验真与 MCP 接口\noracle_verifier · mcp_tools · stdio_server"]
        S1 --> S2 --> S3 --> S4
    end

    Hosts -->|LiveBridge / Python API| Core
```

## 能力矩阵

| 阶段 | 核心模块 | 关键能力 |
| --- | --- | --- |
| **1. 静态体检与反汇编** | `binary_loader`, `binary_vmp`, `aes_scanner` | ELF64（`SHT_RELR`/`DT_RELR`、Android `APS2`、`R_AARCH64_IRELATIVE`、无节表 `PT_DYNAMIC`）、Mach-O 64（`LC_DYLD_CHAINED_FIXUPS`、`arm64e` PAC 剥离、`LC_DYLD_INFO_ONLY`、`__cfstring`）、`x30` 内联跳表与 `br x16/x17` 分发器识别、白盒 LUT 与加密常量/密钥扩展扫描（AES-128/192/256、SM4、ChaCha20）、SQLite 原子索引缓存 |
| **2. 混合仿真与快照** | `emu_bundle`, `emu_workbench`, `emu_jni`, `emu_stubs`, `stage_profiler`, `cff_deflatten` | 便携式 `emu_bundle/` v1 快照、`.init_array`/`__mod_init_func`/`__init_offsets`/`JNI_OnLoad` 自动引导、伴生镜像挂载、Unicorn `UC_CPU_ARM64_MAX`、Lazy Live-Fetch 按需拉页、232 槽 `JNIEnv` 桩、`dispatch_once`/`CCCrypt`/`CCHmac`/`dlopen`/`dlsym`、零反汇编数据流阶段定界器、魔改 Base64/S-Box/IV 对比、微仿真 OLLVM CFF 反平坦化 |
| **3. 轨迹分析与反虚拟化** | `trace_io`, `trace_analysis`, `trace_slicer`, `tracedb`, `vm_handler_lifter`, `vm_devirt`, `ssa_expr` | `full` / `edge` / `dispatcher` 三种轨迹策略、Register-VM（`VRF`）/ Stack-VM（`VSP`）/ Direct-Threaded 变长与加密滚动字节码 VM 画像、虚拟 CFG 与伪 C 反编译、32 位 `wN` 精确 SSA 提升、真·代数级 SiMBA 线性 MBA 化简（≤ 4 变量模 $2^{64}$）、内存+SIMD 逆向污点切片、`adh-tracedb/v6-compat` TraceDB 与 IDA/Ghidra 脚本 |
| **4. 验真与 MCP 接口** | `oracle_verifier`, `mcp_tools`, `stdio_server` | 确定性 N 向量逐字节 `parityRate` 验真（本机 Unicorn + 可选真机二阶 Oracle）、9 项共享 `vmp_*` MCP 工具（与 ADH/IDH 零破坏兼容）、平台隔离 Schema、独立离线 stdio MCP 服务 |

## 快速开始

### 1. 安装

要求 **Python 3.10+**。

```bash
pip install decrypthub-vmp-core
```

本地可编辑开发安装（推荐在同机与 ADH / IDH CLI 联调时使用）：

```bash
git clone https://github.com/decrypthub/decrypthub-vmp-core.git
cd decrypthub-vmp-core
python -m pip install -e ".[dev]"
```

### 2. 启动独立离线 MCP 服务

直接启动 JSON-RPC stdio MCP 服务：

```bash
decrypthub-vmp-mcp
```

在 Claude Desktop、Claude Code、Cursor 等 MCP 客户端中配置：

```json
{
  "mcpServers": {
    "decrypthub-vmp": {
      "command": "decrypthub-vmp-mcp"
    }
  }
}
```

### 3. 通过 Python SDK 调用

```python
from decrypthub_vmp_core import (
    Arm64EmuWorkbench,
    analyze_binary_vmp,
    profile_vm_architecture,
)

# 1. 静态 VMP 与加密特征体检（带 SQLite 索引缓存）
report = analyze_binary_vmp("libtarget.so", use_cache=True)
print("x30 dispatchers:", len(report["x30Dispatchers"]))

# 2. Unicorn 仿真 ARM64 目标函数并按分发器周期采集轨迹
wb = Arm64EmuWorkbench("libtarget.so")
in_ptr = wb.alloc_bytes(b"hello-world")
out_ptr = wb.alloc_bytes(b"\x00" * 32)
res = wb.run_call("sign_vmp", [in_ptr, 11, out_ptr], trace_mode="dispatcher")
print("completed:", res["completed"], "aes keys:", len(res["aesKeySchedules"]))

# 3. 识别 VM 架构骨架并生成虚拟 CFG / 伪 C
profile = profile_vm_architecture(res["traceRows"], binary_path="libtarget.so")
print(profile.get("virtualPseudoC", ""))
```

## 9 项 MCP 工具总览

| 工具名 | 所属阶段 | 核心用途 |
| --- | --- | --- |
| `vmp_analyze_binary` | 静态分析 | 高速 ELF/Mach-O 静态体检（节表、符号、`x30`/`br` 分发器、syscall、加密特征、白盒 LUT、SQLite 缓存） |
| `vmp_disasm` | 静态分析 | 带符号/字符串/syscall 注释的 ARM64 检视器（`disasm`/`bytes`/`symbols`/`strings`），自动归一化运行期 VA |
| `vmp_snapshot_for_emu` | 混合取证 | 冻结真机寄存器、栈、指针邻域与自定义内存区间为便携 `emu_bundle/`（需在线 `LiveBridge`） |
| `vmp_emu_run` | 动态仿真 | Unicorn ARM64 仿真执行，支持 `.init_array`/`JNI_OnLoad` 引导、伴生镜像、libc/JNI/CommonCrypto/syscall 桩、`hook_pcs`、Lazy Live-Fetch、边界回放、轨迹与 TraceDB 导出 |
| `vmp_emu_dispatch` | 动态仿真与反混淆 | `mode="dispatch"` 追踪 VMP 分发器并主动探测 `0..255` Opcode；`mode="deflatten"` 执行强制双分支微仿真 OLLVM CFF 反平坦化并导出 IDA 脚本 |
| `vmp_emu_diff` | 动态仿真 | 对两组输入（`args_a` vs. `args_b`）做差分仿真，精确定位首个 PC 分叉、访存分叉与输出字节差异 |
| `vmp_analyze_trace` | 轨迹与反虚拟化 | 百万级轨迹分析器（`vmp`、`profile`、`lift`、`export_tracedb`、`merge_tracedb`、`slice`、`diff`） |
| `vmp_probe_crypto` | 加密与阶段探测 | 雪崩效应/字节依赖矩阵、零反汇编数据流阶段定界器、魔改 Base64/S-Box/IV 对比、实时密钥扩展扫描与静默反调试检测 |
| `vmp_verify_oracle` | 闭环验真 | 对候选 Python 还原实现做 N 向量逐字节 Oracle 验真（本机 Unicorn + 可选真机二阶 Oracle） |

完整参数与返回字段定义见 [docs/zh-CN/reference/mcp-tools.md](./docs/zh-CN/reference/mcp-tools.md)。

## 文档导航

完整的中英文对照文档按受众与主题组织于 [`docs/`](./docs/README.md)，`docs/en/` 与 `docs/zh-CN/` 严格保持 1:1 结构对等：

| 分类 | 简体中文 (`docs/zh-CN/`) | English (`docs/en/`) |
| --- | --- | --- |
| **总入口** | [中文文档索引](./docs/zh-CN/README.md) | [English Index](./docs/en/README.md) |
| **快速上手** | [安装与快速开始](./docs/zh-CN/getting-started/quickstart.md) | [Quickstart](./docs/en/getting-started/quickstart.md) |
| **架构设计** | [系统架构与 18 模块地图](./docs/zh-CN/architecture/overview.md) · [数据与跨语言契约](./docs/zh-CN/architecture/data-contracts.md) | [System Overview & 18-Module Map](./docs/en/architecture/overview.md) · [Data Contracts](./docs/en/architecture/data-contracts.md) |
| **专题指南** | [静态分析与混合仿真](./docs/zh-CN/guides/static-and-emulation.md) · [轨迹分析与反虚拟化](./docs/zh-CN/guides/trace-and-devirt.md) · [宿主集成与 Oracle 验真](./docs/zh-CN/guides/host-integration.md) | [Static Analysis & Emulation](./docs/en/guides/static-and-emulation.md) · [Trace & Devirtualization](./docs/en/guides/trace-and-devirt.md) · [Host Integration & Oracle](./docs/en/guides/host-integration.md) |
| **参考手册** | [MCP 工具完整参考](./docs/zh-CN/reference/mcp-tools.md) · [Python API 参考](./docs/zh-CN/reference/python-api.md) | [MCP Tools Reference](./docs/en/reference/mcp-tools.md) · [Python API Reference](./docs/en/reference/python-api.md) |
| **研发与发版** | [测试、对拍与发版指南](./docs/zh-CN/development/release-and-testing.md) | [Testing, Parity & Releases](./docs/en/development/release-and-testing.md) |
| **项目治理** | [CHANGELOG.md](./CHANGELOG.md) · [CONTRIBUTING.md](./CONTRIBUTING.md) · [SECURITY.md](./SECURITY.md) | [CHANGELOG.md](./CHANGELOG.md) · [CONTRIBUTING.md](./CONTRIBUTING.md) · [SECURITY.md](./SECURITY.md) |

## 测试与校验

```bash
# 运行完整测试（Windows 下建议加 -p no:faulthandler 以消除 Unicorn QEMU SEH 噪声）
python -m pytest -p no:faulthandler -v

# 校验中英文文档 1:1 对等性与内部链接完整性
python scripts/check_docs.py

# 构建并校验 sdist / wheel 分发包
python -m build
python -m twine check dist/decrypthub_vmp_core-*.whl dist/decrypthub_vmp_core-*.tar.gz
```

## DecryptHub 生态

- [DecryptHub 社区](https://decrypthub.cn) · [GitHub 组织](https://github.com/decrypthub)
- [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub) — Android 运行时分析与 Agent-First MCP 平台
- [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub) — iOS 越狱运行时分析与 MCP 平台
- [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub) — 浏览器取证与逆向分析 MCP / CLI
- [DecryptHub CLI (`dh`)](https://github.com/decrypthub/dh) — 官方社区 CLI 与 AI Skill 管理器

## 开源协议

本项目基于 [MIT License](./LICENSE) 开源。
