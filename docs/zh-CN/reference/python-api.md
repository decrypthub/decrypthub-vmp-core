# Python 公开 API 与模块参考

[English](../../en/reference/python-api.md) | **简体中文** · [中文文档索引](../README.md)

顶层包 `decrypthub_vmp_core` 通过 `__all__` 统一导出全部稳定公开符号。调用方应直接从 `decrypthub_vmp_core` 导入，避免依赖带下划线前缀（`_`）的内部实现细节。

---

## 顶层公开导出清单（`decrypthub_vmp_core`）

### 版本元数据
- `__version__: str` — 当前语义化版本号（须与 `pyproject.toml` 一致，当前为 `"0.4.0"`）。

### 静态二进制加载与 VMP 体检
- `Segment`、`Section`、`LoadedImage` — 表示已解析 ELF64 / Mach-O 64 内存段、节、符号、导入表与重定位的数据类。
- `load_binary(path) -> LoadedImage` — ELF64 / Mach-O 64 ARM64 统一加载器。
- `strip_arm64_pac(addr: int, *, va_bits: int = 48) -> int` — 剥离 ARM64e 用户态指针的 PAC / TBI 高位标签。
- `index_macho_cfstrings(img: LoadedImage) -> list[dict]` — 索引 Mach-O `__cfstring` 字面量。
- `BinaryIndexCache` — SQLite 原子索引缓存（`<binary>.dhidx.sqlite`）。
- `analyze_binary_vmp(path, *, use_cache=True, cluster_interpreter=None, detail=False) -> dict` — 完整静态 VMP、分发器、syscall、密码常量与白盒 LUT 体检。
- `detect_x30_dispatchers(img, ...) -> list[dict]` — 识别 `x30` 相对内联跳表分发器。
- `scan_indirect_and_syscalls(img, ...) -> dict` — 扫描间接 `br`/`braa`、copied-LR、`svc #0/#0x80`、PAC 指令与 ARMv8 加密指令页。
- `scan_crypto_and_whitebox(img, ...) -> dict` — 扫描常见密码常量与 8 KB–512 KB 白盒 LUT 高熵区间。
- `cluster_interpreter_calls(img, interpreter_target, ...) -> dict` — 聚类指向多程序 VM 解释器的全部 `bl` 调用点。

### 密钥扩展与密码状态扫描器
- `scan_buffer_aes128_schedules(buf, base_va, ...)` — 字节序无关的 FIPS-197 AES-128 轮密钥扫描。
- `scan_buffer_aes192_schedules(buf, base_va, ...)` — AES-192 轮密钥扫描。
- `scan_buffer_aes256_schedules(buf, base_va, ...)` — AES-256 轮密钥扫描。
- `scan_buffer_sm4_schedules(buf, base_va, ...)` — SM4 32 轮密钥扩展扫描。
- `scan_buffer_chacha20_states(buf, base_va, ...)` — ChaCha20 状态矩阵（`expand 32-byte k`）扫描。
- `scan_buffer_crypto_schedules(buf, base_va, *, scan_unaligned=False)` — 聚合扫描 AES-128/192/256、SM4 与 ChaCha20（支持非对齐扫）。

### 仿真快照与 Unicorn 工作台
- `BundleSegment`、`EmuBundle` — 便携 `emu_bundle/` v1 快照数据类与管理器（`create`、`load`、`save_boundaries`、`load_boundaries`）。
- `snapshot_bundle_via_reader(output_dir, *, platform, regs, read_mem, ...)` — 通过内存读取回调抓取真机快照。
- `Arm64EmuWorkbench` — 组合 `JniEnvMixin` + `PosixStubsMixin` 的 ARM64 Unicorn 仿真工作台：
  - 生命周期：`load_extra_image()`、`run_init_arrays()`、`run_jni_onload()`、`load_snapshot_bundle()`、`capture_clean_state()`、`restore_clean_state()`、`patch_bytes()`
  - 内存与 JNI：`malloc()`、`free()`、`alloc_bytes()`、`alloc_cstr()`、`read_cstr()`、`setup_jni_env()`、`setup_java_vm()`、`jni_register_object()`、`jni_get_object()`、`register_external_stub()`
  - 执行与探测：`run_call()`、`locate_io_window()`、`capture_checkpoint()`、`restore_checkpoint()`、`resume_from_checkpoint()`、`trace_dispatch()`、`diff_calls()`、`probe_crypto_oracle()`
- `probe_pipeline_stages(workbench_or_binary, target, make_base_call, perturbations, ...)` — 零指令反汇编开销的差分 `UC_HOOK_MEM_WRITE` 数据流阶段定界器。
- `detect_modified_crypto_tables(target, *, extra_buffers=None)` — 魔改 Base64 字母表、魔改 AES S-Box / 256 字节置换表与标准/魔改 MD5/SHA-1/SHA-256/SM3 IV 自动对比扫描器。
- `deflatten_cff_function(workbench_or_binary, target, *, dispatcher_pc=None, out_dir=None, ...)` — 基于静态骨架 + 强制双分支微仿真的 OLLVM CFF 反平坦化引擎。

### 轨迹分析、污点切片、SSA 提升与 TraceDB
- `normalize_trace_row(row)` — 规范化原始 JSONL 轨迹行。
- `load_trace_iter(path, *, max_rows=...)`、`load_trace_file(path, *, max_rows=...)` — 流式与列表式 JSONL 轨迹加载器。
- `analyze_vmp_rows(rows, *, max_preview=64)` — 折叠 VMP 轨迹，提取 `vmStream`、分发器、动态 LUT 与密码热点。
- `fold_vm_stream(rows, ...)` — 将原始执行行折叠为紧凑虚拟指令流。
- `profile_vm_architecture(rows_or_path, *, binary_path=None, image_base=0, max_handlers=64, max_rows=...)` — 自动还原 VM 骨架、虚拟 CFG、ISA 表与 `virtualPseudoC`。
- `slice_trace_rows(rows, *, register=None, mem_addr=None, mem_size=8, before_seq=None, max_scan=..., include_address_deps=False, track_simd=False)` — 带 `stub_call` 屏障的内存与 SIMD 逆向污点切片器。
- `lift_trace_slice(rows, ...)` — 将逆向切片提升为化简后的 SSA/MBA 符号表达式（`finalExpr`）。
- `diff_trace_rows(rows_a, rows_b)` — 双轨迹 PC 分叉与分叉后内存写对比器。
- `export_tracedb(rows_or_path, out_dir, *, module_base=0, module_end=0, max_rows=...)` — 导出 `adh-tracedb/v6-compat` TraceDB 及 IDA/Ghidra XREF 脚本。
- `merge_tracedbs(tracedb_dirs, out_dir)` — 合并多轮 TraceDB 并计算覆盖并集与 `differentialEdges`。

### Oracle 验真与 MCP 接口
- `generate_test_vectors(count=100, *, seed=20261227)` — 确定性伪随机测试向量生成器。
- `load_python_candidate(script_path, func_name)` — 加载 Python 候选实现函数。
- `make_subprocess_candidate(command)` — 将外部可执行文件包装为验真候选。
- `verify_oracle_parity(candidate_fn, oracle_fn, vectors, *, secondary_oracle_fn=None, secondary_label="live-device")` — N 向量逐字节验真器。
- `LiveBridge` — 宿主在线回调桥（`platform`、`read_mem`、`live_oracle`）。
- `VMP_TOOL_NAMES` — 全部 9 项 `vmp_*` 工具名的有序元组。
- `vmp_tool_definitions(*, platform=None)` — 返回按平台隔离的 MCP 工具 Schema（`"android"`、`"ios"`、`"generic"` 或 `None`）。
- `dispatch_vmp_tool(name, arguments, *, bridge=None)` — 分发执行单次 MCP 工具调用并返回可 JSON 序列化的字典。

### 双包自更新与 MCP 版本偏差感知
- `CORE_PACKAGE_NAME`、`DEFAULT_VERSION_SOURCES` — 核心包名与 PyPI + 国内镜像（清华 / 阿里云）探测源。
- `parse_version_tuple()`、`compare_versions()`、`is_newer_version()`、`parse_latest_from_payload()` — SemVer 比较与 PyPI JSON / PEP 691 / PEP 503 解析器。
- `fetch_latest_package_version(package, *, timeout=4.0, sources=None)` — PyPI JSON 优先、超时自动回退 PEP 503/691 镜像。
- `detect_cli_install_method(cli_bin, *, env_var=None)` — 自动识别 `uv`、`pipx` 或 `pip` 安装方式。
- `build_dual_upgrade_commands(method, main_package, ...)` 与 `run_dual_upgrade(...)` — 同步升级主 CLI 与 `decrypthub-vmp-core`（`uv --reinstall-package`、`pipx` + `pipx runpip`、`pip install --upgrade`）。
- `check_dual_package_updates(...)` 与 `build_mcp_update_notice(...)` — 并发双包版本检查与零阻塞结构化 `updateNotice` 构造器（供 MCP `initialize` / `quick_triage` 透传）。

---

## 独立离线服务入口

- **命令行入口**：`decrypthub-vmp-mcp` → `decrypthub_vmp_core.stdio_server:serve_stdio`
- **Python 模块启动**：`python -m decrypthub_vmp_core.stdio_server`
- **编程式请求处理**：`decrypthub_vmp_core.stdio_server.handle_mcp_request(msg: dict)`

---

## 21 个子模块速查表

| 模块文件 | 主要职责 / 核心导出 |
| --- | --- |
| `__init__.py` | 顶层公开外观与 `__version__` |
| `aes_scanner.py` | AES-128/192/256、SM4、ChaCha20 内存扫描器 |
| `binary_loader.py` | ELF64/Mach-O 64 加载、`RELR`/`APS2`/Chained Fixups、`.init_array`/`__init_offsets`、PAC、syscall 表 |
| `binary_vmp.py` | `BinaryIndexCache`、`analyze_binary_vmp`、`inspect_binary_vmp`、`x30`/LUT/加密体检 |
| `cff_deflatten.py` | `deflatten_cff_function`（强制双分支微仿真 OLLVM CFF 反平坦化 + IDA 脚本） |
| `emu_bundle.py` | `EmuBundle`、`BundleSegment`、`snapshot_bundle_via_reader` |
| `emu_jni.py` | `JniEnvMixin`（232 槽 `JNIEnv*` 虚表 + `setup_java_vm`） |
| `emu_stubs.py` | `PosixStubsMixin`（堆、`mmap`/`mprotect`、libc/C++/pthread/`dispatch_once`/`CCCrypt`/`CCHmac`/`dlopen`/`dlsym`、`svc #0`/`#0x80`、边界回放） |
| `emu_workbench.py` | `Arm64EmuWorkbench`（`locate_io_window`、`capture_checkpoint`/`resume_from_checkpoint`、`heatmap`、`fold_loops`、`run_init_arrays`、`run_jni_onload`、`load_extra_image`） |
| `mcp_tools.py` | `LiveBridge`、`VMP_TOOL_NAMES`、`vmp_tool_definitions`、`dispatch_vmp_tool` |
| `oracle_verifier.py` | `generate_test_vectors`、`load_python_candidate`、`make_subprocess_candidate`、`verify_oracle_parity` |
| `pkg_updater.py` | ADH/IDH 共享双包 PyPI+镜像自更新与 MCP `updateNotice` 构造器 |
| `ssa_expr.py` | `lift_trace_slice`、`factor_complex_expr_temps`、真·代数级 SiMBA 线性 MBA 化简 |
| `stage_profiler.py` | `probe_pipeline_stages`、`detect_modified_crypto_tables` |
| `stdio_server.py` | `handle_mcp_request`、`serve_stdio` |
| `trace_analysis.py` | `analyze_vmp_rows`、`fold_vm_stream`、`profile_vm_architecture` |
| `trace_io.py` | `normalize_trace_row`、`load_trace_iter`、`load_trace_file` |
| `trace_slicer.py` | `slice_trace_rows`、`diff_trace_rows` |
| `tracedb.py` | `export_tracedb`、`merge_tracedbs`、IDA/Ghidra XREF 脚本生成 |
| `vm_devirt.py` | `reconstruct_virtual_cfg_and_format`、`build_virtual_disasm_and_pseudo_c`（支持变长与加密滚动字节码） |
| `vm_handler_lifter.py` | 分发器前导位域解码器与符号化 Handler 提升器 |
