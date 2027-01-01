# `decrypthub-vmp-core` 文档索引（简体中文）

[English](../en/README.md) | **简体中文** · [文档总入口](../README.md) · [仓库首页](../../README.zh-CN.md)

---

## 按角色推荐阅读路径

- **逆向工程师 / 新用户**：从[安装与快速开始](./getting-started/quickstart.md)入手，再依次阅读[静态分析与混合仿真](./guides/static-and-emulation.md)、[原生加速器、模块化 OS 层与 `.dhbox` v2](./guides/native-accelerator-and-dhbox.md)及[轨迹分析、反虚拟化与 SSA/MBA 提升](./guides/trace-and-devirt.md)。
- **AI Agent / MCP 用户**：查看[独立离线 MCP 服务配置](./getting-started/quickstart.md#独立离线-mcp-服务)，掌握[用户侧 AI Agent 自愈与热补丁](./guides/user-agent-self-heal.md)，并将[MCP 工具完整参考](./reference/mcp-tools.md)加入书签。
- **ADH / IDH 宿主维护者**：重点阅读[系统架构总览](./architecture/overview.md)、[二进制、快照与 TraceDB 数据契约](./architecture/data-contracts.md)及[宿主集成（`LiveBridge v2`）与 Oracle 验真](./guides/host-integration.md)。
- **核心贡献者与发版工程师**：阅读[测试、跨语言对拍与发版指南](./development/release-and-testing.md)以及 [CONTRIBUTING.md](../../CONTRIBUTING.md)。

---

## 文档目录结构

### 快速上手（Getting Started）
- [安装与快速开始](./getting-started/quickstart.md) — 运行环境要求、PyPI/本地可编辑安装、独立 stdio MCP 配置与首个端到端 Python 示例。

### 架构与契约（Architecture）
- [系统架构与模块地图](./architecture/overview.md) — 四阶段分析流水线、模块分层依赖关系、Unicorn 虚拟地址空间布局与跨平台隔离边界。
- [二进制、快照与 TraceDB 数据契约](./architecture/data-contracts.md) — ELF64/Mach-O 重定位规范、`emu_bundle/` v1 结构、JSONL 轨迹格式与 `adh-tracedb/v6-compat` 跨语言契约。

### 专题指南（User Guides）
- [静态分析与混合仿真](./guides/static-and-emulation.md) — 静态体检与 SQLite 缓存、`emu_bundle/` 快照、Lazy Live-Fetch、零开销 `hook_pcs` 断点、Opcode 主动探测与瞬态密钥捕获。
- [轨迹分析、反虚拟化与 SSA/MBA 提升](./guides/trace-and-devirt.md) — `full` / `edge` / `dispatcher` 采集策略、VMP 架构画像、虚拟 CFG 与伪 C 反编译、内存/SIMD 逆向污点切片及 TraceDB 导出与合并。
- [原生加速器（`dh_vmp_native`）、模块化 OS 层与 `.dhbox` v2](./guides/native-accelerator-and-dhbox.md) — 零回退混合 Rust 原生加速（100–1600+ MIPS）、L0–L3 观测模式、`VirtualFS` / `os/android` / `os/ios`、`.dhbox` v2 离线黑盒、白盒 AES-128 & SM4-128 DFA 以及 `decompile_native`。
- [宿主集成（`LiveBridge v2`）与 Oracle 验真](./guides/host-integration.md) — 在 ADH/IDH 中接入 `LiveBridge v2`、端侧 `mode="snapshot"` / `read_batch` / `native_call` / `oop_memory_read_batch` / `MH_DYLIB_IN_CACHE` 线协议、平台 Schema 隔离与 Stage-4 N 向量闭环验真。
- [用户侧 AI Agent 自愈、热补丁叠加层与脱敏上报](./guides/user-agent-self-heal.md) — `dh-vmp` CLI、崩溃隔离 `~/.decrypthub/vmp-patches/` 热加载补丁、PEP 610 `editable` 防覆写保护与强制脱敏 GitHub Issue/PR 上报。

### 参考手册（Reference）
- [MCP 工具完整参考（9 项 `vmp_*` 工具）](./reference/mcp-tools.md) — 全部 9 项共享 MCP 工具的参数 Schema、运行模式、注解与输出契约。
- [Python 公开 API 与模块参考](./reference/python-api.md) — `decrypthub_vmp_core.__all__` 全部公开导出项、CLI 入口与完整子模块速查表。

### 研发与发版（Development）
- [测试、跨语言对拍与发版指南](./development/release-and-testing.md) — 本地测试（含 Windows `faulthandler` 说明）、ADH TypeScript 跨语言对拍门禁、CI 矩阵与 PyPI 先行发版流程。
