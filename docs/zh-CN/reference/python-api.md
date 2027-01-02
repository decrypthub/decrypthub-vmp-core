# Python 公开 API 与模块参考

[English](../../en/reference/python-api.md) | **简体中文** · [中文文档索引](../README.md)

顶层包 `decrypthub_vmp_core` 通过 `__all__` 统一导出全部稳定公开符号。调用方应直接从 `decrypthub_vmp_core` 导入，避免依赖带下划线前缀（`_`）的内部实现细节。

---

## 顶层公开导出清单（`decrypthub_vmp_core`）

### 版本元数据
- `__version__: str` — 当前语义化版本号（须与 `pyproject.toml` 一致，当前为 `"0.5.0"`）。

### 静态二进制加载与 VMP 体检
- `Segment`、`Section`、`LoadedImage` — 表示已解析 ELF64 / Mach-O 64 内存段、节、符号、导入表、TLS 重定位（`tls_relocs`）、加密标志（`encrypted`）与重定位的数据类。
- `load_binary(path) -> LoadedImage` — ELF64 / Mach-O 64 ARM64 统一加载器（完整支持 ELF `DT_RELA`/TLS/`RELR`/`APS2` 与 Mach-O `LC_DYLD_EXPORTS_TRIE` / `LC_DYLD_CHAINED_FIXUPS` / `LC_ENCRYPTION_INFO_64`）。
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

### 仿真快照、`.dhbox` v2、持久会话与 Unicorn 工作台
- `BundleSegment`、`EmuBundle` — 便携 `emu_bundle/` v1 快照数据类与管理器（`create`、`load`、`save_boundaries`、`load_boundaries`）。
- `DhBox` — 自包含 `.dhbox` v2 离线黑盒包，继承并 100% 向后兼容 `EmuBundle` v1（`create_v2`、`from_workbench`、`load`、`apply_to_workbench`、`export_blackbox_harness(..., with_http_server=...)`）。
- `snapshot_bundle_via_reader(output_dir, *, platform, regs, read_mem, restore_patches=None, live_symbols=None, ...)` — 通过内存读取回调抓取真机快照，支持应用可选 `restore_patches`（`restoredHooks`）、持久化剥离 PAC 位的 `liveSymbols` 并在 `regs["pc"]` 仍命中内联 Hook 跳板时输出 `inlineHookTrampolineWarning`。
- `detect_arm64_inline_hook_trampoline(code: bytes, pc: int) -> dict | None` — 检测目标 PC 处的 ARM64 内联 Hook 跳板（`ldr x16/x17, #8; br x16/x17`、`adrp+add+br`、`adrp+ldr+br`）。
- `SessionManager`、`DEFAULT_SESSION_MANAGER` — LRU 跨调用持久工作台会话管理器，支持 `get()`、`put()`、`save_checkpoint()`、`restore_checkpoint()` 与 `close()`。
- `Arm64EmuWorkbench` — 组合 `JniEnvMixin` + `PosixStubsMixin` + 模块化 `os/` 层 + `PatchOverlayManager` 的 ARM64 Unicorn 仿真工作台：
  - 生命周期：`load_extra_image()`、`run_init_arrays()`、`run_jni_onload()`、`load_snapshot_bundle()`、`bind_live_symbols()`、`register_restore_patches()`、`capture_clean_state()`、`restore_clean_state()`、`patch_bytes()`
  - 内存与 JNI：`malloc()`、`free()`、`alloc_bytes()`、`alloc_cstr()`、`read_cstr()`、`setup_jni_env()`、`setup_java_vm()`、`jni_register_object()`、`jni_get_object()`、`register_external_stub()`，以及 `UC_HOOK_MEM_FETCH_UNMAPPED` 懒加载代码页
  - 执行与探测：`run_call()`、`locate_io_window()`、`capture_checkpoint()`、`restore_checkpoint()`、`resume_from_checkpoint()`、`trace_dispatch()`、`diff_calls()`、`probe_crypto_oracle()`
- `probe_pipeline_stages(workbench_or_binary, target, make_base_call, perturbations, ...)` — 零指令反汇编开销的差分 `UC_HOOK_MEM_WRITE` 数据流阶段定界器。
- `detect_modified_crypto_tables(target, *, extra_buffers=None)` — 魔改 Base64 字母表、魔改 AES S-Box / 256 字节置换表与标准/魔改 MD5/SHA-1/SHA-256/SM3 IV 自动对比扫描器。
- `deflatten_cff_function(workbench_or_binary, target, *, dispatcher_pc=None, out_dir=None, ...)` — 基于静态骨架 + 强制双分支微仿真的 OLLVM CFF 反平坦化引擎。

### 可选 Rust 原生加速器桥接（`native_bridge.py`）
- `get_native_status(*, force_refresh=False) -> dict` — 查询可选 `dh_vmp_native` 的可用性、动态库路径、Unicorn 版本、后端版本与能力集（`run_heatmap`、`capture_checkpoint`、`diff_runs`、`run_dfa`、`decompile_trace`）；未安装时返回 `backend="python-unicorn"`。

### 模块化 OS 补环境层（`os/`）
- `VirtualFS` — 可编程、可快照恢复的 POSIX 虚拟文件系统（`mount_file`、`mount_dynamic`、`mount_stream`、`mount_dir`、`mount_symlink`、`open`、`read`、`pread`、`write`、`lseek`、`stat`、`fstat`、`getdents64`、`snapshot`、`restore`），内置干净的 `/proc/self/*`、`/system/build.prop` 与确定性 `/dev/urandom`。
- `AndroidSysrootLinker`、`setup_bionic_tls(wb, img=None)` — 递归 `DT_NEEDED` sysroot 链接器（支持 `~/.decrypthub/sysroot/android-api-<N>/` 与可选 `LiveBridge.pull_module` 自动缓存）及 Bionic ARM64 `TPIDR_EL0` TLS 槽位与 `PT_TLS` 重定位初始化。
- `AndroidSystemProperties` — 可定制 Android 系统属性库（`get`、`set`、`update`、`as_build_prop`），挂接 `__system_property_get`/`find`/`read`/`read_callback`。
- `ObjcRuntime` — Python 实现的 iOS Objective-C 运行时（`get_class`、`register_selector`、`new_object`、`new_nsstring`、`new_nsdata`、`new_nsarray`、`new_nsdict`、`new_nsnumber`、`mock_selector`），支持 Foundation/UIKit 内置 Mock、用户热补丁与自动 `LiveBridge.rpc_call` 回退。
- `IOSFrameworks` — 流式 CommonCrypto（`CCCryptorCreate`/`Update`/`Final`/`Release`）、内存 Keychain（`SecItem*`）、MobileGestalt（`MGCopyAnswer`）、CoreFoundation（`CFData*`/`CFString*`）与 Darwin `sysctl`/`sysctlbyname` 钩子。

### 用户侧热补丁叠加层与自愈诊断（`patch_overlay.py`、`self_heal.py`）
- `PatchOverlayManager`、`get_default_overlay(patch_dir=None)` — 面向 `~/.decrypthub/vmp-patches/` 的崩溃隔离 mtime 热加载管理器（`reload_if_changed`、`list_loaded_patches`、`get_errors`、`validate`、`init_template`）。
- `register_syscall(nr, handler=None, *, abi="linux")`、`register_stub(name, handler=None)`、`register_jni_mock(cls, method, handler=None, *, sig=None)`、`register_objc_mock(cls, selector, handler=None)`、`register_vfs_file(guest_path, content)`、`register_vmp_rule(name, rule=None)` — 供用户补丁文件使用的注册装饰器与辅助函数。
- `collect_runtime_diagnostics(*, patch_dir=None) -> dict` — 采集核心版本、安装方式、原生后端状态、Python 路径、`coreSourceDir`、`userPatchDir`、已加载补丁及 `patchErrors`。
- `build_actionable_error(kind, detail, *, symbol=None, syscall_nr=None, abi="linux", ...)` — 生成面向 AI Agent 的结构化自愈建议（`exactSourceFile`、`suggestedPatchPath`、`suggestedPatchCode`、`reportIssueCommand`）。
- `sanitize_text(text) -> tuple[str, list[str]]` — 自动脱敏宿主机路径、JWT、API/GitHub Token、敏感键值对、UUID 及长十六进制/Base64 片段。
- `build_sanitized_issue_report(*, title=None, error_category=..., error_message=..., repro_insns=None, repro_registers=None, include_patches=True, include_git_diff=False, attachments=None, ...)` — 生成严格脱敏的 Markdown GitHub Issue 报告、`gh` 命令与预填网页链接，并强拒绝二进制/Dump 附件。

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
- `LiveBridge` — 宿主在线回调桥（`platform`、`read_mem`、`live_oracle`，以及 v2 新增 `read_mem_batch`、`list_maps`、`rpc_call`、`pull_module`）。
- `VMP_TOOL_NAMES` — 全部 9 项 `vmp_*` 工具名的有序元组。
- `vmp_tool_definitions(*, platform=None)` — 返回按平台隔离的 MCP 工具 Schema（`"android"`、`"ios"`、`"generic"` 或 `None`）。
- `dispatch_vmp_tool(name, arguments, *, bridge=None)` — 分发执行单次 MCP 工具调用并返回可 JSON 序列化的字典。

### 双包自更新、Editable 防护与 MCP 版本偏差感知
- `CORE_PACKAGE_NAME`、`DEFAULT_VERSION_SOURCES` — 核心包名与 PyPI + 国内镜像（清华 / 阿里云）探测源。
- `parse_version_tuple()`、`compare_versions()`、`is_newer_version()`、`parse_latest_from_payload()` — SemVer 比较与 PyPI JSON / PEP 691 / PEP 503 解析器。
- `fetch_latest_package_version(package, *, timeout=4.0, sources=None)` — PyPI JSON 优先、超时自动回退 PEP 503/691 镜像。
- `is_package_editable(package_name)` — 通过 PEP 610 `direct_url.json` 检测可编辑源码开发模式。
- `detect_cli_install_method(cli_bin, *, env_var=None, package_name=None)` — 自动识别 `editable`、`uv`、`pipx` 或 `pip` 安装方式。
- `should_allow_auto_upgrade(install_method, *, package_name=CORE_PACKAGE_NAME, force=False)` — 保护可编辑源码仓免遭自动 PyPI 升级覆写，并保留 `~/.decrypthub/vmp-patches/`。
- `build_dual_upgrade_commands(method, main_package, *, refresh_install=False, ...)` 与 `run_dual_upgrade(...)` — 同步升级主 CLI 与 `decrypthub-vmp-core`（`uv --reinstall-package`，遇到 `uv-receipt.toml` 版本钉死或 `"Nothing to upgrade"` 时自动回退 `uv tool install --upgrade --refresh` 并保留自定义镜像/Python 选项；`pipx` + `pipx runpip`；`pip install --upgrade`）。
- `find_uv_tool_receipt(main_package, ...)`、`inspect_uv_tool_receipt(main_package, ...)` 与 `build_uv_reinstall_upgrade_command(main_package, ...)` — 解析 `uv-receipt.toml` 中的版本钉死/本地包来源/镜像配置并构造刷新缓存、解除钉死的 `uv tool install --upgrade --refresh` 命令。
- `check_dual_package_updates(...)` 与 `build_mcp_update_notice(...)` — 并发双包版本检查与零阻塞结构化 `updateNotice` 构造器（供 MCP `initialize` / `quick_triage` 透传）。

---

## 独立命令行入口

- **离线 MCP stdio 服务**：`decrypthub-vmp-mcp` → `decrypthub_vmp_core.stdio_server:serve_stdio`（亦支持 `python -m decrypthub_vmp_core.stdio_server` 与编程式 `handle_mcp_request(msg: dict)`）
- **诊断与自愈 CLI**：`dh-vmp` → `decrypthub_vmp_core.cli:main`（`info`、`patches list|init-template|validate`、`dev-clone`、`report-issue`）

---

## 子模块速查表

| 模块文件 | 主要职责 / 核心导出 |
| --- | --- |
| `__init__.py` | 顶层公开外观与 `__version__`（`0.5.0`） |
| `aes_scanner.py` | AES-128/192/256、SM4、ChaCha20 内存扫描器 |
| `binary_loader.py` | ELF64/Mach-O 64 加载、`RELR`/`APS2`/`DT_RELA`/TLS、`LC_DYLD_EXPORTS_TRIE`、`LC_ENCRYPTION_INFO_64`、Chained Fixups、`.init_array`/`__init_offsets`、PAC、syscall 表 |
| `binary_vmp.py` | `BinaryIndexCache`、`analyze_binary_vmp`、`inspect_binary_vmp`、`x30`/LUT/加密体检 |
| `cff_deflatten.py` | `deflatten_cff_function`（强制双分支微仿真 OLLVM CFF 反平坦化 + IDA 脚本） |
| `cli.py` | `dh-vmp` 命令行入口（`info`、`patches`、`dev-clone`、`report-issue`） |
| `dhbox.py` | `DhBox`（`.dhbox` v2 自包含离线黑盒包与独立运行脚本导出器） |
| `emu_bundle.py` | `EmuBundle`、`BundleSegment`、`snapshot_bundle_via_reader` |
| `emu_jni.py` | `JniEnvMixin`（232 槽 `JNIEnv*` 虚表 + `setup_java_vm`） |
| `emu_stubs.py` | `PosixStubsMixin`（堆、`mmap`/`mprotect`、libc/C++/pthread/`dispatch_once`/`CCCrypt`/`CCHmac`/`dlopen`/`dlsym`、`svc #0`/`#0x80`、边界回放） |
| `emu_workbench.py` | `Arm64EmuWorkbench`、`SessionManager`、`DEFAULT_SESSION_MANAGER`、代码/数据按需拉页、Watchpoint、检查点、Heatmap、循环折叠 |
| `mcp_tools.py` | `LiveBridge`（v2）、`VMP_TOOL_NAMES`、`vmp_tool_definitions`、`dispatch_vmp_tool` |
| `native_bridge.py` | 可选 Rust `dh_vmp_native` 桥接层（`get_native_status`、混合 L0/L1/并行差分/AES-128 & SM4-128 DFA/`decompile_native`） |
| `oracle_verifier.py` | `generate_test_vectors`、`load_python_candidate`、`make_subprocess_candidate`、`verify_oracle_parity` |
| `patch_overlay.py` | `PatchOverlayManager`、`get_default_overlay`、崩溃隔离热加载 `~/.decrypthub/vmp-patches/` 注册装饰器（对已安装补丁包执行加载期 AST 审计） |
| `patch_registry.py` | `BUILTIN_PATCH_PACKS`、`ALLOWED_PATCH_IMPORTS`、`audit_patch_source`、`audit_patch_path`、`list_patch_packs`、`install_patch_pack`、`uninstall_patch_pack`、`export_patch_pack` |
| `pkg_updater.py` | 双包 PyPI+镜像自更新、PEP 610 `editable` 保护与 MCP `updateNotice` 构造器 |
| `self_heal.py` | `collect_runtime_diagnostics`、`build_actionable_error`、`sanitize_text`、`check_attachment_allowed`、`build_sanitized_issue_report` |
| `ssa_expr.py` | `lift_trace_slice`、`factor_complex_expr_temps`、真·代数级 SiMBA 线性 MBA 化简 |
| `stage_profiler.py` | `probe_pipeline_stages`、`detect_modified_crypto_tables` |
| `stdio_server.py` | `handle_mcp_request`、`serve_stdio` |
| `trace_analysis.py` | `analyze_vmp_rows`、`fold_vm_stream`、`profile_vm_architecture` |
| `trace_io.py` | `normalize_trace_row`、`load_trace_iter`、`load_trace_file` |
| `trace_slicer.py` | `slice_trace_rows`、`diff_trace_rows` |
| `tracedb.py` | `export_tracedb`、`merge_tracedbs`、IDA/Ghidra XREF 脚本生成 |
| `vm_devirt.py` | `reconstruct_virtual_cfg_and_format`、`build_virtual_disasm_and_pseudo_c`（支持变长与加密滚动字节码） |
| `vm_handler_lifter.py` | 分发器前导位域解码器与符号化 Handler 提升器 |
| `os/vfs.py` | `VirtualFS`、`DeterministicPrng`、Linux/Darwin `stat` 打包器 |
| `os/android/*` | `syscalls.py`（`LinuxSyscallDispatcher`）、`properties.py`（`AndroidSystemProperties`）、`linker.py`（`AndroidSysrootLinker`、`setup_bionic_tls`）、`pthreads.py`（`PthreadManager`，双端对接 Rust `CooperativeScheduler` 与纯 Python Unicorn）、`jni_ext.py`、`java_stdlib.py`（离线 `MessageDigest`/`Mac`/`Cipher`/`Base64`/`CRC32`/`Context`/`PackageManager`/`Build`）、`hooks.py`（OpenSSL/zlib/`FILE*`/`dl_iterate_phdr`） |
| `os/ios/*` | `syscalls.py`（`DarwinSyscallDispatcher`）、`objc.py`（`ObjcRuntime`）、`frameworks.py`（`IOSFrameworks` 流式 `CCCryptor*`/Keychain/`MGCopyAnswer`/`sysctl`） |
