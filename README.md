# decrypthub-vmp-core

DecryptHub 生态共用的 PC 侧 ARM64 VMP 静态体检、Unicorn 混合仿真、轨迹分析/符号提升与 Oracle 验真核心库（由 [AndroidDecryptHub](https://github.com/decrypthub/AndroidDecryptHub) 与 [IOSDecryptHub](https://github.com/decrypthub/IOSDecryptHub) 共同依赖）。

## 模块结构（18 个模块）

- **静态体检与反汇编**：`binary_loader.py`（ELF64 / Mach-O 64 统一加载、Linux/Darwin ARM64 syscall 表、PAC/TBI 去标签）、`binary_vmp.py`（`x30` 跳表/间接分发器/白盒 LUT 扫描 + SQLite 索引缓存）、`aes_scanner.py`（FIPS-197 AES-128/256 密钥调度表扫描）
- **混合仿真与快照**：`emu_bundle.py`（`emu_bundle/` 便携快照 + Lazy Live-Fetch）、`emu_workbench.py`（Unicorn ARM64 工作台 + `hook_pcs` 零开销断点）、`emu_jni.py`（232 槽 `JNIEnv` 桩）、`emu_stubs.py`（libc / syscall / 外部库有界前瞻桩）
- **轨迹分析与符号提升**：`trace_io.py`、`trace_analysis.py`、`trace_slicer.py`、`tracedb.py`（`xdec` 兼容 `TraceDB` + IDA/Ghidra XREF 脚本）、`vm_handler_lifter.py`（Register-VM `VRF` / Stack-VM `VSP` Handler 语义提升）、`vm_devirt.py`（虚拟基本块 CFG 重建与伪 C 生成）、`ssa_expr.py`（SSA 符号表达式、常量折叠、线性 MBA 化简与 CSE 临时变量分解）
- **验真与 MCP 接口**：`oracle_verifier.py`（候选实现逐字节 `parityRate` 验真）、`mcp_tools.py`（9 项 `vmp_*` 工具定义与分发、`LiveBridge` 抽象）、`stdio_server.py`（独立离线 stdio MCP 服务）

## 9 项 MCP 工具

`vmp_analyze_binary` · `vmp_disasm` · `vmp_snapshot_for_emu` · `vmp_emu_run` · `vmp_emu_dispatch` · `vmp_emu_diff` · `vmp_analyze_trace` · `vmp_probe_crypto` · `vmp_verify_oracle`

宿主通过 `vmp_tool_definitions(platform="android" | "ios")` 注入平台专属的目标选择参数（`session` 或 `bundleId`/`processGeneration`），并传入 `LiveBridge` 回调接入实时内存读取。

## 安装与开发

```bash
# 本地开发可编辑安装（供同机 ADH / IDH CLI 直接引用）
python -m pip install --no-deps --no-build-isolation -e .

# 运行核心单元测试
python -m pytest -q

# 启动独立离线 MCP 服务器
decrypthub-vmp-mcp
```

## 许可证

MIT（见 `LICENSE`）。
