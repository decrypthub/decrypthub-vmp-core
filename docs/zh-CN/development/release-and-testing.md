# 测试、跨语言对拍与发版指南

[English](../../en/development/release-and-testing.md) | **简体中文** · [中文文档索引](../README.md)

本文档规定开发与发布 `decrypthub-vmp-core` 时的本地测试命令、文档与包校验门禁、跨语言对拍验证、GitHub Actions CI 矩阵以及下游联调发版顺序。

---

## 1. 本地测试套件

先以可编辑方式安装开发依赖：

```bash
python -m pip install -e ".[dev]"
```

运行完整测试：

```bash
python -m pytest -p no:faulthandler -v
```

### 为什么 Windows 下推荐加 `-p no:faulthandler`？

在 Windows 上，Unicorn 2.1.x 的 QEMU JIT 在正常执行时会通过 SEH（结构化异常处理）lazy-commit guard page 提交内存页。`pytest` 默认启用的 `faulthandler` 插件会将其打印为误导性的 `Windows fatal exception: access violation`（实际进程并未崩溃且全部用例通过）。传入 `-p no:faulthandler` 即可消除该噪声，并与 `.github/workflows/ci.yml` 保持一致。

### 测试文件清单

- `tests/test_vmp_core.py` — 核心静态分析、Unicorn 仿真、轨迹折叠、污点切片与 MCP 分发基础测试。
- `tests/test_audit_fixes_20261229.py` — 发版前审计回归套件，覆盖 Mach-O Chained Fixups、Darwin `svc #0x80`、瞬态 AES 捕获、DAG 防爆、TraceDB 加权、ELF64 `SHT_RELR`/`APS2` 压缩重定位与页安全 `read_cstr`。
- `tests/test_ollvm_vmp_0_2_0.py` — `v0.2.0` 全套回归测试（`F01`–`F15`：`arm64e` `ptr_fmt=9/12`、`LC_DYLD_INFO_ONLY`、copied-LR `br x16`、主动 Opcode 探测、RWX `mprotect` 与 TB 缓存失效、重叠快照段、SIMD/NEON 切片、`w32` 零扩展、OLLVM `-sub` MBA、Direct-Threaded 变长字节码 VM、AES-192/SM4/ChaCha20 扫描及快照全失败诚实回报）。

---

## 2. 文档与分发包校验

提交文档变更或准备发版前请运行：

```bash
# 校验中英文文档 1:1 镜像结构与所有内部 Markdown 链接
python scripts/check_docs.py

# 静态代码检查
ruff check src tests

# 构建 sdist/wheel 并校验 PyPI 元数据（PEP 639）
python -m build
python -m twine check dist/decrypthub_vmp_core-*.whl dist/decrypthub_vmp_core-*.tar.gz
```

---

## 3. 下游跨语言对拍门禁

凡修改公共轨迹折叠、逆向污点切片、`TraceDB` 输出语义（`adh-tracedb/v6-compat`）或 MCP Schema，**必须**同步联跑下游回归套件：

- **AndroidDecryptHub（`ADH/AndroidDecryptHub/cli`）**（含校验 ADH TypeScript 引擎一致性的 `tests/test_cross_lang_trace_parity.py`）：
  ```bash
  PYTHONPATH=src pytest -p no:faulthandler -q
  ```
- **IOSDecryptHub（`IDH/IOSDecryptHub/cli`）**：
  ```bash
  PYTHONPATH=src pytest -p no:faulthandler -q
  ```

---

## 4. CI 矩阵（`.github/workflows/ci.yml`）

每次推送 `main` 或发起 Pull Request 均在 4 组跨平台环境中执行：

| Runner | Python 版本 | 校验项 |
| --- | --- | --- |
| `ubuntu-latest` | `3.10` | 版本号对齐（`pyproject.toml` == `__version__`）、`pytest`、`build`、`twine check` |
| `ubuntu-latest` | `3.12` | 同上 |
| `ubuntu-latest` | `3.13` | 同上 |
| `windows-latest` | `3.12` | 同上（统一 `shell: bash` + `-p no:faulthandler`） |

---

## 5. 发版流程与下游顺序红线

### 强制先行发版规则

若 **ADH** 或 **IDH** 的新版本依赖本仓的新语义或修复：

1. **必须先将 `decrypthub-vmp-core` 发布到 PyPI** 并核验目标版本可正常拉取；
2. 确认 PyPI 可用**之后**，再推送 ADH / IDH 的发布标签（确保下游 GitHub Actions 执行 `pip install -e ".[dev]"` 时不会出现找不到依赖版本的故障）。

### 标准发版检查清单

1. 同步更新两处版本号并保持完全一致：
   - `pyproject.toml`（`version = "X.Y.Z"`）
   - `src/decrypthub_vmp_core/__init__.py`（`__version__ = "X.Y.Z"`）
2. 更新 `CHANGELOG.md`，并运行 `python scripts/check_docs.py` 确保中英文文档对等且无死链。
3. 本地跑通全套校验（`pytest`、`build`、`twine check` 及下游 ADH/IDH 对拍测试）。
4. 提交并推送 `main` 与同名附注标签 `vX.Y.Z`：
   ```bash
   git tag -a vX.Y.Z -m "release: vX.Y.Z"
   git push origin main --follow-tags
   ```
5. `.github/workflows/release.yml` 自动完成：
   - 校验 `tag == pyproject.toml == __version__`
   - 运行完整测试并构建 wheel/sdist
   - 创建或更新 GitHub Release `vX.Y.Z` 并上传产物
   - 在配置了 `PYPI_API_TOKEN` Secret 时自动发布至 PyPI
