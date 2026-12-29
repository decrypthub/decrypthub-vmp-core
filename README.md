# decrypthub-vmp-core

DecryptHub 生态共用的 PC 侧 ARM64 VMP 静态体检、Unicorn 混合仿真、轨迹分析/符号提升与 Oracle 验真核心库（由 [AndroidDecryptHub](https://github.com/decrypthub/AndroidDecryptHub) 与 [IOSDecryptHub](https://github.com/decrypthub/IOSDecryptHub) 共同依赖，单一真源）。

## 核心能力与模块结构（18 个模块）

- **静态体检与反汇编**：
  - `binary_loader.py`：ELF64 / Mach-O 64 统一加载，支持 ELF64 `SHT_RELR`/`DT_RELR` 与 Android `APS2`（`SHT_ANDROID_RELA`）压缩重定位、Mach-O `LC_DYLD_CHAINED_FIXUPS` 与 `__PAGEZERO` 跳过、Linux/Darwin ARM64 syscall 表及 PAC/TBI 去标签；
  - `binary_vmp.py`：`x30` 内联跳表（含 `sxtw`/`ldrsw`）/ 间接分发器 / 白盒 LUT 扫描 + SQLite 原子索引缓存；
  - `aes_scanner.py`：FIPS-197 AES-128/256 密钥调度表字节序无关扫描。
- **混合仿真与快照**：
  - `emu_bundle.py`：`emu_bundle/` 便携快照与路径穿越防线 + Lazy Live-Fetch；
  - `emu_workbench.py`：Unicorn ARM64 工作台（`UC_CPU_ARM64_MAX`、逐段映射、`hook_pcs` 零开销断点、ELF/Mach-O 重定位与 `binary_override`）；
  - `emu_jni.py`：232 槽 `JNIEnv` 桩与确定性输入/输出边界回放；
  - `emu_stubs.py`：libc / Linux `svc #0` / Darwin `svc #0x80` / Darwin 栈变参 ABI / 瞬态 `free()` & `memset()` 前 AES 密钥捕获与 4 KiB 页安全 `read_cstr()`。
- **轨迹分析与符号提升**：
  - `trace_io.py`、`trace_analysis.py`、`trace_slicer.py`、`tracedb.py`（`adh-tracedb/v6-compat` 兼容 `TraceDB`、第 7 列权重 `cnt` 合并与 IDA/Ghidra XREF 脚本）；
  - `vm_handler_lifter.py`、`vm_devirt.py`、`ssa_expr.py`：Register-VM（`VRF`）与 Stack-VM（`VSP`，含 `ldp`/`stp`）Handler 语义提升、有界防 DAG 爆炸 SSA 常量折叠、线性 MBA 化简、CSE 临时变量分解与伪 C 生成。
- **验真与 MCP 接口**：
  - `oracle_verifier.py`：候选实现 N 向量逐字节 `parityRate` 验真；
  - `mcp_tools.py`：9 项 `vmp_*` 工具定义与分发、`LiveBridge` 平台回调抽象与 `vmp_tool_definitions(platform="android" | "ios" | None)` 隔离；
  - `stdio_server.py`：独立离线 stdio MCP 服务（`decrypthub-vmp-mcp`）。

## 9 项 MCP 工具

`vmp_analyze_binary` · `vmp_disasm` · `vmp_snapshot_for_emu` · `vmp_emu_run` · `vmp_emu_dispatch` · `vmp_emu_diff` · `vmp_analyze_trace` · `vmp_probe_crypto` · `vmp_verify_oracle`

## 安装与开发

```bash
# 从 PyPI 安装
pip install decrypthub-vmp-core

# 本地开发可编辑安装（供同机 ADH / IDH CLI 联调）
python -m pip install -e ".[dev]"

# 运行完整测试（Windows 下推荐加 -p no:faulthandler 避免 Unicorn QEMU SEH 噪声）
python -m pytest -p no:faulthandler -v

# 构建并校验分发包
python -m build && python -m twine check dist/decrypthub_vmp_core-*.whl dist/decrypthub_vmp_core-*.tar.gz

# 启动独立离线 MCP 服务器
decrypthub-vmp-mcp
```

## 许可证

MIT（见 `LICENSE`）。
