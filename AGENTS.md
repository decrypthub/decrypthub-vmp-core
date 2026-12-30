# AGENTS.md — decrypthub-vmp-core

本仓是 **AndroidDecryptHub（ADH）** 与 **IOSDecryptHub（IDH）** 共用的 PC 侧 ARM64 VMP 分析、仿真、符号提升与 Oracle 验真唯一真源包（PyPI 包名 `decrypthub-vmp-core`，导入名 `decrypthub_vmp_core`）。

## 架构边界

1. **保持平台无关核心**：不得引入 `adh` 或 `idh` 宿主导入，也不得把平台特定连接/传输逻辑写进本仓。在线取证统一通过 `LiveBridge` 回调注入；MCP schema 差异通过 `vmp_tool_definitions(platform="android" | "ios" | None)` 隔离，防止跨平台字段泄漏。
2. **契约兼容**：`tracedb.py` / `trace_analysis.py` / `trace_slicer.py` 与 ADH Host TypeScript 引擎共享 Golden Contract（见 `ADH/AndroidDecryptHub/cli/tests/test_cross_lang_trace_parity.py`，保留 `adh-tracedb/v6-compat` 格式标识）。修改轨迹分析、污点切片或 `TraceDB` 输出语义后，必须同时跑本仓 `pytest` 与 ADH 的跨语言对拍测试。
3. **不保留双份拷贝**：ADH 与 IDH 通过依赖 `decrypthub-vmp-core` 消费本仓能力，严禁再把这 18 个模块复制回产品仓。
4. **发版顺序**：若 ADH 或 IDH 的新版本依赖本仓的新语义或修复，**必须先发布 `decrypthub-vmp-core` 至 PyPI** 并核验可用，再推送 ADH/IDH 的发布标签（确保下游 GitHub Actions `pip install -e ".[dev]"` 可拉取目标版本）。

## 验证命令

```powershell
python -m pytest -p no:faulthandler -v
python scripts/check_docs.py
python -m build
python -m twine check dist/decrypthub_vmp_core-*.whl dist/decrypthub_vmp_core-*.tar.gz
```

## 文档规范

对外公开文档采用双语 1:1 镜像结构（`README.md` + `docs/en/` 英文主文档，`README.zh-CN.md` + `docs/zh-CN/` 简体中文镜像，入口见 `docs/README.md`）。修改公开 API、MCP 工具 Schema、数据契约或发版流程时，须同步更新中英文文档并运行 `python scripts/check_docs.py` 校验对等性与内部链接。

修改公共语义后，联调验证下游消费方：
- `ADH/AndroidDecryptHub/cli`：`PYTHONPATH=src pytest -p no:faulthandler -q`（含 `test_cross_lang_trace_parity.py`）
- `IDH/IOSDecryptHub/cli`：`PYTHONPATH=src pytest -p no:faulthandler -q`

## 本仓记忆

本机记忆指针 `MEMORY.md` 指向工作区记忆仓 `../../memory/repos/vmp-core/MEMORY.md`（通过 `.git/info/exclude` 本地排除，严禁提交进本仓 Git）。
