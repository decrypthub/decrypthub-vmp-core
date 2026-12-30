# decrypthub-vmp-core

DecryptHub 生态共用的 PC 侧 ARM64 VMP 静态体检、Unicorn 混合仿真、轨迹分析/符号提升与 Oracle 验真核心库（由 [AndroidDecryptHub](https://github.com/decrypthub/AndroidDecryptHub) 与 [IOSDecryptHub](https://github.com/decrypthub/IOSDecryptHub) 共同依赖，单一真源）。

## 核心能力与模块结构（18 个模块）

- **静态体检与反汇编**：
  - `binary_loader.py`：ELF64 / Mach-O 64 统一加载，支持 ELF64 `SHT_RELR`/`DT_RELR`、Android `APS2`、`R_AARCH64_IRELATIVE` 与无节表（`e_shnum=0`）`PT_DYNAMIC` 完整符号/重定位解析，Mach-O `LC_DYLD_CHAINED_FIXUPS`（含 `arm64e` 现代 `ptr_fmt=9/12` 与 PAC 剥离）、`LC_DYLD_INFO_ONLY`（iOS 12–14）与 `__PAGEZERO` 跳过、Linux/Darwin ARM64 syscall 表；
  - `binary_vmp.py`：`x30` 内联跳表（含 `sxtw`/`ldrsw` 及 copied-LR 识别）/ 多态 `br x16/x17` 分发器 / 白盒与动态堆 LUT / SM4·SM3·ChaCha20·MD5 常量与 ARMv8.2 Crypto 扫描 + SQLite 原子索引缓存；
  - `aes_scanner.py`：AES-128/192/256、SM4 32 轮与 ChaCha20 状态矩阵扫描（支持对齐与非对齐栈帧扫）。
- **混合仿真与快照**：
  - `emu_bundle.py`：`emu_bundle/` 便携快照、重叠段差集映射、完整 `NZCV`/`Q0..Q31`/`TPIDRRO_EL0` 恢复与 Lazy Live-Fetch；
  - `emu_workbench.py`：Unicorn ARM64 工作台（`UC_CPU_ARM64_MAX`、逐段映射、`hook_pcs` 零开销断点、带自动回溯的 `trace_dispatch` Opcode 探测、`capture_clean_state`/`restore_clean_state` 复用、崩溃完整诊断）；
  - `emu_jni.py`：232 槽 `JNIEnv` 桩（含 `GlobalRef`、`RegisterNatives`、`GetJavaVM`、`GetPrimitiveArrayCritical`）与确定性输入/输出边界回放；
  - `emu_stubs.py`：libc / RWX `mmap`+`mprotect`（带 TB 缓存失效）/ C++ `__cxa_guard_*`+`new`/`delete` / `pthread` / Linux `svc #0` / Darwin `svc #0x80` / Darwin 栈变参 ABI / 瞬态 `free()` & `memset()` 前 AES·SM4·ChaCha20 密钥捕获与 4 KiB 页安全 `read_cstr()`。
- **轨迹分析与符号提升**：
  - `trace_io.py`、`trace_analysis.py`、`trace_slicer.py`、`tracedb.py`（`adh-tracedb/v6-compat` 兼容 `TraceDB`、多访存/NEON 128-bit `valHex`、`stub_call` 污点屏障、分叉后差异写追踪与 IDA/Ghidra XREF 脚本）；
  - `vm_handler_lifter.py`、`vm_devirt.py`、`ssa_expr.py`：Register-VM（`VRF`）、Stack-VM（`VSP`）与 Direct-Threaded 变长字节码 VM 多分发器合并、含不透明谓词的 Handler 语义提升、32 位 `wN` 精确零扩展、OLLVM `-sub` 线性 MBA 化简、CSE 临时变量分解与伪 C 生成。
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
