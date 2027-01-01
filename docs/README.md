# Documentation Portal · 文档总入口

Welcome to the official documentation for **`decrypthub-vmp-core 0.5.0`** — the shared PC-side ARM64 VMP static analysis, hybrid emulation, optional Rust native acceleration (`dh_vmp_native`), symbolic devirtualization, and Oracle verification core for [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub) and [IOSDecryptHub (IDH)](https://github.com/decrypthub/IOSDecryptHub).

Documentation is organized using a structured engineering layout (Getting Started, Architecture, Guides, Reference, Development) with a strict **1:1 English and Simplified Chinese mirror (12 EN <-> 12 zh-CN)** verified automatically by [`scripts/check_docs.py`](../scripts/check_docs.py).

## Choose Your Language · 选择语言

- **[English Documentation (`docs/en/`)](./en/README.md)** — [Root README (EN)](../README.md)
- **[简体中文文档 (`docs/zh-CN/`)](./zh-CN/README.md)** — [根目录 README (简体中文)](../README.zh-CN.md)

## Documentation Map · 文档全景地图

| Section | English | 简体中文 |
| --- | --- | --- |
| **Index** | [English Index](./en/README.md) | [中文文档索引](./zh-CN/README.md) |
| **Getting Started** | [Quickstart](./en/getting-started/quickstart.md) | [安装与快速开始](./zh-CN/getting-started/quickstart.md) |
| **Architecture** | [System Overview & Module Architecture](./en/architecture/overview.md) | [系统架构与模块地图](./zh-CN/architecture/overview.md) |
| **Architecture** | [Binary, Snapshot & TraceDB Data Contracts](./en/architecture/data-contracts.md) | [二进制、快照与 TraceDB 数据契约](./zh-CN/architecture/data-contracts.md) |
| **User Guides** | [Static Analysis & Hybrid Emulation](./en/guides/static-and-emulation.md) | [静态分析与混合仿真](./zh-CN/guides/static-and-emulation.md) |
| **User Guides** | [Trace Analysis, Devirtualization & SSA/MBA](./en/guides/trace-and-devirt.md) | [轨迹分析、反虚拟化与 SSA/MBA 提升](./zh-CN/guides/trace-and-devirt.md) |
| **User Guides** | [Native Accelerator (`dh_vmp_native`), Modular OS Layer & `.dhbox` v2](./en/guides/native-accelerator-and-dhbox.md) | [原生加速器（`dh_vmp_native`）、模块化 OS 层与 `.dhbox` v2](./zh-CN/guides/native-accelerator-and-dhbox.md) |
| **User Guides** | [Host Integration (`LiveBridge v2`) & Oracle Verification](./en/guides/host-integration.md) | [宿主集成（`LiveBridge v2`）与 Oracle 验真](./zh-CN/guides/host-integration.md) |
| **User Guides** | [User-Side AI Agent Self-Heal, Hot Patch Overlay & Sanitized Reporting](./en/guides/user-agent-self-heal.md) | [用户侧 AI Agent 自愈、热补丁叠加层与脱敏上报](./zh-CN/guides/user-agent-self-heal.md) |
| **Reference** | [MCP Tools Reference (9 `vmp_*` Tools)](./en/reference/mcp-tools.md) | [MCP 工具完整参考（9 项 `vmp_*` 工具）](./zh-CN/reference/mcp-tools.md) |
| **Reference** | [Python Public API & Module Reference](./en/reference/python-api.md) | [Python 公开 API 与模块参考](./zh-CN/reference/python-api.md) |
| **Development** | [Testing, Cross-Language Parity & Releases](./en/development/release-and-testing.md) | [测试、跨语言对拍与发版指南](./zh-CN/development/release-and-testing.md) |

## Repository Governance · 项目治理文档

- [CHANGELOG.md](../CHANGELOG.md) — Release history (`v0.5.0`, `v0.4.0`, `v0.3.0`, `v0.2.0`, `v0.1.1`, `v0.1.0`)
- [CONTRIBUTING.md](../CONTRIBUTING.md) — Architectural guardrails, local setup, and PR checklist
- [SECURITY.md](../SECURITY.md) — Vulnerability reporting and execution trust boundaries
- [AGENTS.md](../AGENTS.md) — Workspace rules for AI coding agents
