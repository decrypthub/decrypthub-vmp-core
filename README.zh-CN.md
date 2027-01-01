# decrypthub-vmp-core

<p align="center">
  <strong>DecryptHub 生态共用的 PC 侧 ARM64 VMP 静态体检、混合仿真、可选 Rust 原生加速、符号反虚拟化与 Oracle 验真核心引擎</strong>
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

`decrypthub-vmp-core` 是 DecryptHub 生态中面向 ARM64 VMP 与 OLLVM 逆向分析的平台无关单一真源核心库，由 [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub) 与 [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub) 共同依赖；同时支持作为独立 Python SDK、离线 stdio MCP 服务（`decrypthub-vmp-mcp`）以及自愈诊断命令行工具（`dh-vmp`）直接运行。

在 **`v0.8.0`** 中，`decrypthub-vmp-core` 采用 Python + Rust 一体化单仓反编译与仿真架构：
- **Python 补环境、标准 Java/Android JNI 库、多线程、补丁包与自愈层（`src/decrypthub_vmp_core/`）**：零强制原生编译依赖，内置模块化 `os/android`（含离线标准 JNI 类库：`MessageDigest`/`Mac`/`Cipher`/`Base64`/`CRC32`/`Context`/`PackageManager`/`Build` 及双后端 `PthreadManager`：`pthread_create`/`join`/`mutex`/`cond`/`rwlock`/`key_*` 与每线程独立 `TPIDR_EL0` TLS）、`os/ios` 与 `VirtualFS` 补环境层、一键真机录包转离线 `.dhbox` v2 黑盒（`export_dhbox_dir`）、`LiveBridge v2`、持久 `SessionManager`、崩溃隔离热加载补丁叠加层（`~/.decrypthub/vmp-patches/`）、AST 静态安全审计社区补丁包（`dh-vmp patch`）及 `dh-vmp` CLI。
- **仓内 Rust 加速核、预编译 Dynarmic JIT 插件与全自动出 Python 反编译器（`native/` + `src/dh_vmp_native/`）**：零外部 Cargo 依赖的 Rust + Unicorn 2 C-ABI 引擎（支持通过 `dh-vmp install-dynarmic` 安装 4 平台预编译 `dh_dynarmic` ARM64 JIT 插件），提供低频混合 syscall/stub 回调（100–1600+ MIPS）、`< 0.1 ms` 4 KiB 稀疏 COW 检查点、端到端打通 `pthread_*` 与混合回调的协作式多线程（含原子自旋锁时间片抢占、`SYS_FUTEX` 与 ARM64 信号帧）、紧凑 `DHDB`、多核并行差分阶段、自动化白盒 AES-128 & SM4-128 DFA 以及受 `xdec` 启发的原生 ARM64/ARM64e SSA 反编译器（支持缓冲区指针参数 `in[]`/`out[]` 全函数还原、去符号 SHA-256/MD5/SM3/Base64/HMAC/CRC32/AES/libc 语义摘要、全覆盖 NEON/Crypto SIMD 提升、Android 栈保护折叠、iOS PAC 指令、独立可执行 **Python 3 算法代码生成** `pythonCode` 与 20 向量逐字节精确自验真）。随平台 wheel 预编译分发（`win_amd64`、`manylinux_x86_64`、`manylinux_aarch64`、`macos_arm64`、`macos_x86_64`），缺失时透明回退纯 Python 后端。

## 核心设计原则

- **Android 与 iOS 唯一真源**：统一承载 ELF64 与 Mach-O 64 位 ARM64/ARM64e 加载（含 `LC_DYLD_EXPORTS_TRIE`、`LC_ENCRYPTION_INFO_64`、ELF `DT_RELA`/TLS）、模块化 `os/` 补环境层、`.dhbox` v2 离线黑盒与 9 项共享 `vmp_*` MCP 工具。
- **严格平台隔离（`LiveBridge v2`）**：核心代码零导入 `adh` 或 `idh`。在线设备读内存、批量读内存（`read_mem_batch`）、内存映射（`list_maps`）、活体 RPC（`rpc_call`）、模块拉取（`pull_module`）与二阶 Oracle（`live_oracle`）统一通过 `LiveBridge` 回调注入；宿主专属 MCP 参数（Android `session` vs. iOS `bundleId`/`processGeneration`/`pid`）由 `vmp_tool_definitions(platform=...)` 严格隔离。
- **亿级指令与白盒实战就绪**：集成 I/O Watchpoint、COW 稀疏检查点、恒定内存原生热力图、在线循环折叠、多核 COW 并行差分、自动化白盒 AES-128 & SM4-128 DFA 以及原生 ARM64 SSA 反编译。
- **用户侧 AI Agent 自愈闭环**：向 `~/.decrypthub/vmp-patches/` 投放崩溃隔离的热加载 syscall/stub/JNI/ObjC/VFS 补丁无需重启 MCP；通过 PEP 610 防护保护 `editable` 源码开发仓；通过 `dh-vmp report-issue` 强制脱敏并拦截二进制/Dump 附件。
- **跨语言 Golden Contract**：导出 `adh-tracedb/v6-compat` 格式的 TraceDB（自动附带可直接运行的 IDA Pro / Ghidra XREF 脚本），并受 ADH TypeScript 引擎双语对拍测试门禁约束。

## 系统架构总览

```mermaid
flowchart LR
    subgraph Hosts["MCP 宿主与调用方"]
        ADH["AndroidDecryptHub (adh mcp)"]
        IDH["IOSDecryptHub (idh mcp)"]
        STDIO["独立离线 MCP (decrypthub-vmp-mcp)"]
        CLI["自愈诊断 CLI (dh-vmp)"]
        PY["Python SDK"]
    end

    subgraph Core["decrypthub_vmp_core (0.7.0)"]
        direction TB
        S1["阶段 1 · 静态体检\nbinary_loader · binary_vmp · aes_scanner"]
        S2["阶段 2 · 混合仿真与模块化 OS 层\nemu_workbench · SessionManager · dhbox (.dhbox v2)\nos/vfs · os/android/* · os/ios/* · stage_profiler · cff_deflatten"]
        S3["阶段 3 · 轨迹、反虚拟化与原生加速桥\ntrace_analysis · trace_slicer · tracedb · vm_devirt · ssa_expr\nnative_bridge -> 可选 dh_vmp_native (Rust + Unicorn 2)"]
        S4["阶段 4 · 验真、MCP 与用户自愈\noracle_verifier · mcp_tools (LiveBridge v2)\npatch_overlay · self_heal · pkg_updater · cli"]
        S1 --> S2 --> S3 --> S4
    end

    Hosts -->|LiveBridge v2 / Python API| Core
```

## 能力矩阵

| 阶段 | 核心模块 | 关键能力 |
| --- | --- | --- |
| **1. 静态体检与反汇编** | `binary_loader`, `binary_vmp`, `aes_scanner` | ELF64（`SHT_RELR`/`DT_RELR`、Android `APS2`、`DT_RELA`/TLS、`R_AARCH64_IRELATIVE`、无节表 `PT_DYNAMIC`）、Mach-O 64（`LC_DYLD_EXPORTS_TRIE`、`LC_DYLD_CHAINED_FIXUPS`、`LC_ENCRYPTION_INFO_64`、`arm64e` PAC 剥离、`LC_DYLD_INFO_ONLY`、`__cfstring`）、`x30` 内联跳表与 `br x16/x17` 分发器、白盒 LUT 与加密轮密钥扫描（AES-128/192/256、SM4、ChaCha20）、SQLite 索引缓存 |
| **2. 混合仿真、OS 层与 `.dhbox` v2** | `emu_bundle`, `dhbox`, `emu_workbench`, `emu_jni`, `emu_stubs`, `os/*`, `stage_profiler`, `cff_deflatten` | `.dhbox` v2 离线黑盒包与独立运行脚本导出、持久 `SessionManager` + COW 检查点、`UC_HOOK_MEM_FETCH_UNMAPPED` 懒加载代码页、`VirtualFS`、`os/android/*`（60+ syscall、`AndroidSystemProperties`、`AndroidSysrootLinker`、Bionic TLS、OpenSSL/zlib/`FILE*`）、`os/ios/*`（`ObjcRuntime`、流式 `CCCryptor*`、Keychain、`MGCopyAnswer`、`sysctl`）、I/O Watchpoint、`heatmap`、在线循环折叠、微仿真 OLLVM CFF 反平坦化 |
| **3. 原生加速、DFA 与反虚拟化** | `native_bridge`, `trace_io`, `trace_analysis`, `trace_slicer`, `tracedb`, `vm_handler_lifter`, `vm_devirt`, `ssa_expr` | 可选零重编译 Rust `dh_vmp_native`（100–1600+ MIPS 混合 syscall/stub 回调、`< 0.1 ms` COW 检查点、协作式多线程 + ARM64 信号帧、`DHDB`、多核并行 COW 差分阶段）、自动化白盒 **AES-128 & SM4-128 DFA**、原生 Rust ARM64 SSA 反编译器（`mode="decompile_native"`，特化器 + 循环加宽 + 线性/仿射/多项式 SiMBA + 20 向量比特精确自验真）、`adh-tracedb/v6-compat` TraceDB 与 IDA/Ghidra 脚本 |
| **4. 验真、MCP 与用户自愈** | `oracle_verifier`, `mcp_tools`, `stdio_server`, `patch_overlay`, `self_heal`, `pkg_updater`, `cli` | 确定性 N 向量逐字节 `parityRate` 验真、9 项共享 `vmp_*` MCP 工具（`LiveBridge v2` 与平台隔离）、崩溃隔离 `~/.decrypthub/vmp-patches/` 热加载叠加层、PEP 610 `editable` 防覆写保护、`dh-vmp` CLI（`info`、`patches`、`dev-clone`、强制脱敏 `report-issue`） |

## 快速开始

### 1. 安装

要求 **Python 3.10+**。

```bash
pip install decrypthub-vmp-core
```

查看当前版本、可选 `dh_vmp_native` 加速器状态与用户热补丁目录：

```bash
dh-vmp info
```

本地可编辑源码开发（自动受 PEP 610 防护，避免被自动升级覆写）：

```bash
dh-vmp dev-clone --dir ./decrypthub-vmp-core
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
    DhBox,
    analyze_binary_vmp,
    get_native_status,
    profile_vm_architecture,
)

# 0. 检查可选 Rust 原生加速后端状态
print("Backend:", get_native_status()["backend"])

# 1. 静态 VMP 与加密特征体检（带 SQLite 索引缓存）
report = analyze_binary_vmp("libtarget.so", use_cache=True)
print("x30 dispatchers:", len(report["x30Dispatchers"]))

# 2. Unicorn 仿真 ARM64 目标函数并按分发器周期采集（含在线循环折叠）
wb = Arm64EmuWorkbench("libtarget.so")
in_ptr = wb.alloc_bytes(b"hello-world")
out_ptr = wb.alloc_bytes(b"\x00" * 32)
res = wb.run_call("sign_vmp", [in_ptr, 11, out_ptr], trace_mode="dispatcher", fold_loops=True)
print("completed:", res["completed"], "aes keys:", len(res["aesKeySchedules"]))

# 3. 导出便携式 .dhbox v2 离线黑盒包与独立运行脚本
box = DhBox.from_workbench(wb, "out/sign.dhbox", target_symbol="sign_vmp")
box.export_blackbox_harness("out/run_sign_offline.py")

# 4. 识别 VM 架构骨架并生成虚拟 CFG / 伪 C
profile = profile_vm_architecture(res["traceRows"], binary_path="libtarget.so")
print(profile.get("virtualPseudoC", ""))
```

## 9 项 MCP 工具总览

| 工具名 | 所属阶段 | 核心用途 |
| --- | --- | --- |
| `vmp_analyze_binary` | 静态分析 | 高速 ELF/Mach-O 静态体检（节表、符号、`x30`/`br` 分发器、syscall、加密特征、白盒 LUT、SQLite 缓存） |
| `vmp_disasm` | 静态分析 | 带符号/字符串/syscall 注释的 ARM64 检视器（`disasm`/`bytes`/`symbols`/`strings`），自动归一化运行期 VA |
| `vmp_snapshot_for_emu` | 混合取证 | 冻结真机寄存器、栈、指针邻域与自定义内存区间为便携 `emu_bundle/`（支持 `LiveBridge v2` 批量读内存） |
| `vmp_emu_run` | 动态仿真 | 仿真执行目标 ARM64 函数，支持 `.init_array`/`JNI_OnLoad`、伴生/sysroot 库、`VirtualFS`/`ObjcRuntime`、持久 `session_id` + COW 检查点、`use_native`、`locate_io`、`heatmap`、`fold_loops`、`hook_pcs`、Lazy Live-Fetch（数据 + 代码页）与 `include_diagnostics` |
| `vmp_emu_dispatch` | 动态仿真与反混淆 | `mode="dispatch"` 追踪 VMP 分发器并主动探测 `0..255` Opcode；`mode="deflatten"` 执行强制双分支微仿真 OLLVM CFF 反平坦化并导出 IDA 脚本 |
| `vmp_emu_diff` | 动态仿真 | 对两组输入（`args_a` vs. `args_b`）在本地二进制或 `.dhbox` 包上执行差分仿真，精确定位首个 PC、访存与输出差异 |
| `vmp_analyze_trace` | 轨迹与反虚拟化 | 百万级轨迹分析器（`vmp`、`profile`、`lift`、`export_tracedb`、`merge_tracedb`、`decompile_native`、`slice`、`diff`） |
| `vmp_probe_crypto` | 加密、DFA 与阶段探测 | 雪崩矩阵、零反汇编或多核并行 COW（`parallel_diff`）阶段定界、魔改 Base64/S-Box/IV 对比、自动化白盒 **AES-128 & SM4-128 DFA**（`run_dfa`、`dfa_alg`）与静默反调试检测 |
| `vmp_verify_oracle` | 闭环验真 | 对候选 Python 还原实现做 N 向量逐字节 Oracle 验真（本机 Unicorn + 可选真机二阶 Oracle） |

完整参数与返回字段定义见 [docs/zh-CN/reference/mcp-tools.md](./docs/zh-CN/reference/mcp-tools.md)。

## 文档导航

完整的中英文对照文档按受众与主题组织于 [`docs/`](./docs/README.md)，`docs/en/` 与 `docs/zh-CN/` 严格保持 1:1 结构对等（**12 篇英文 <-> 12 篇简体中文**）：

| 分类 | 简体中文 (`docs/zh-CN/`) | English (`docs/en/`) |
| --- | --- | --- |
| **总入口** | [中文文档索引](./docs/zh-CN/README.md) | [English Index](./docs/en/README.md) |
| **快速上手** | [安装与快速开始](./docs/zh-CN/getting-started/quickstart.md) | [Quickstart](./docs/en/getting-started/quickstart.md) |
| **架构设计** | [系统架构总览](./docs/zh-CN/architecture/overview.md) · [数据与跨语言契约](./docs/zh-CN/architecture/data-contracts.md) | [System Overview](./docs/en/architecture/overview.md) · [Data Contracts](./docs/en/architecture/data-contracts.md) |
| **专题指南** | [静态分析与混合仿真](./docs/zh-CN/guides/static-and-emulation.md) · [轨迹分析与反虚拟化](./docs/zh-CN/guides/trace-and-devirt.md) · [原生加速器、OS 层与 `.dhbox` v2](./docs/zh-CN/guides/native-accelerator-and-dhbox.md) · [宿主集成（`LiveBridge v2`）与 Oracle 验真](./docs/zh-CN/guides/host-integration.md) · [用户侧 AI Agent 自愈与热补丁](./docs/zh-CN/guides/user-agent-self-heal.md) | [Static Analysis & Emulation](./docs/en/guides/static-and-emulation.md) · [Trace & Devirtualization](./docs/en/guides/trace-and-devirt.md) · [Native Accelerator, OS Layer & `.dhbox` v2](./docs/en/guides/native-accelerator-and-dhbox.md) · [Host Integration (`LiveBridge v2`) & Oracle](./docs/en/guides/host-integration.md) · [User-Side AI Agent Self-Heal](./docs/en/guides/user-agent-self-heal.md) |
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
