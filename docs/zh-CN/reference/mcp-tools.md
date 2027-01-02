# MCP 工具完整参考（9 项 `vmp_*` 工具）

[English](../../en/reference/mcp-tools.md) | **简体中文** · [中文文档索引](../README.md)

本参考手册列出 `vmp_tool_definitions()` 导出、由 `dispatch_vmp_tool()` 执行（并由独立离线服务 `decrypthub-vmp-mcp` 暴露）的全部 9 项共享 MCP 工具。

所有工具输入 Schema 均开启 `"additionalProperties": false`；所有返回值均为包含 `"ok": true | false` 的 JSON 对象。

---

## 工具目录

1. [`vmp_analyze_binary`](#1-vmp_analyze_binary)
2. [`vmp_disasm`](#2-vmp_disasm)
3. [`vmp_snapshot_for_emu`](#3-vmp_snapshot_for_emu)
4. [`vmp_emu_run`](#4-vmp_emu_run)
5. [`vmp_emu_dispatch`](#5-vmp_emu_dispatch)
6. [`vmp_emu_diff`](#6-vmp_emu_diff)
7. [`vmp_analyze_trace`](#7-vmp_analyze_trace)
8. [`vmp_probe_crypto`](#8-vmp_probe_crypto)
9. [`vmp_verify_oracle`](#9-vmp_verify_oracle)

---

## 1. `vmp_analyze_binary`

PC 侧高速 ARM64 ELF/Mach-O VMP 静态分析器，支持可选 SQLite 索引缓存（Schema v3 完整保存最多 2000 条 `imports` 与 512 条 `indirectBranches`），完整支持 ELF `DT_RELA`/TLS 重定位、Mach-O `LC_DYLD_EXPORTS_TRIE` / `LC_ENCRYPTION_INFO_64`、按所属函数聚类的 OLLVM/CFF 寄存器索引跳表平坦化热点识别（`cffJumpTableCandidates` / `cffJumpTableTotalFunctions`）、默认精简视图 `detail=false` 截断上限（`indirectBranches` 上限 24 并返回 `indirectBranchesTotal`/`indirectBranchesTruncated`，`cffJumpTableCandidates` 上限 16，`imports` 上限 48 并返回 `importCount`/`importsTruncated`）、`.eh_frame_hdr` 函数计数（`ehFrameHdr` / `ehFrameFunctionCount`）、`.rela.dyn` 三指针 `JNINativeMethod` 表识别（`jniNativeTableCandidates`），以及基于 `.rodata` 背景熵中位数与均匀度校准的 `whiteboxLutCandidates`（`confidence: "high" | "medium" | "low"`、`rodataBackgroundEntropy`、`uniformityScore`）。

- **工具注解**：`readOnlyHint: true`，`destructiveHint: false`，`openWorldHint: false`

| 参数 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `path` | `string` | 是 | — | 本地 ELF（`.so`）或 Mach-O 文件路径。 |
| `use_cache` | `boolean` | 否 | `true` | 是否持久化并复用 `<binary>.dhidx.sqlite` 索引缓存。 |
| `detail` | `boolean` | 否 | `false` | 是否展开每处 `x30` 调用点的完整反汇编、完整 `indirectBranches`（最多 512 条，精简模式 24 条）与完整 `imports`（最多 2000 条，精简模式 48 条）。 |
| `cluster_interpreter` | `string \| integer` | 否 | `null` | 可选：传入解释器符号或十六进制 VA，聚类全部 `bl` 调用点。 |

---

## 2. `vmp_disasm`

静态 ARM64 ELF/Mach-O 检视、函数边界索引、高速交叉引用扫描与注释反汇编工具，自动把 Unicorn 运行期 VA（如 `0x100029464`）归一化为文件 VA，并自动标注 Mach-O `__stubs`/`__auth_stubs`/`__objc_stubs` 与 ELF `.plt`/`.plt.sec` 导入调用。

- **工具注解**：`readOnlyHint: true`，`destructiveHint: false`，`openWorldHint: false`

| 参数 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `path` | `string` | 是 | — | 本地 ELF（`.so`）或 Mach-O 文件路径。 |
| `mode` | `"disasm" \| "bytes" \| "symbols" \| "strings" \| "functions" \| "xrefs"` | 否 | `"disasm"` | 检视模式（`mode="functions"` 解析 Mach-O `LC_FUNCTION_STARTS`、ELF `.symtab`，并在剥离符号的 ELF 上自动回退至 `.eh_frame`/`.eh_frame_hdr` FDE 表并标注 `source="elf_eh_frame"`）。 |
| `target` | `string \| integer` | 条件必填 | — | 符号名、文件 VA、逗号分隔 VA 列表（`xrefs` 模式）或 `0x100000000+` 运行期 VA（`disasm` 与 `bytes` 模式必填）。 |
| `query` | `string` | 否 | `null` | `mode="xrefs"` 一键字符串查询子串（自动扫描 Mach-O `__cstring`/`__const`/`__objc_methname` + `__cfstring` 或 ELF `.rodata`/`.dynstr` 并定位代码交叉引用）。 |
| `xref_kind` | `"all" \| "data" \| "call"` | 否 | `"all"` | `mode="xrefs"` 交叉引用类型过滤（`ADRP+ADD/LDR/STR` + `ADR` 或 `BL`/`B`）；同时支持别名 `kind`。 |
| `end_va` | `string \| integer` | 否 | `null` | `mode="functions"` 范围列举的可选结束 VA（不含）。 |
| `count` | `integer`（`1..500`） | 否 | `80`（`disasm`） | `mode="disasm"` 反汇编指令条数（上限 `400`）或 `mode="functions"` 函数条数。 |
| `size` | `integer`（`1..4096`） | 否 | `256` | `mode="bytes"` 转储字节长度。 |
| `filter` | `string` | 否 | `null` | `symbols`、`strings` 或 `functions` 模式的不区分大小写子串过滤条件。 |
| `limit` | `integer`（`1..500`） | 否 | `200` / `100` / `80` | 最大返回条目数（`symbols`/`strings` 默认 `200`，`functions` 默认 `100`，`xrefs` 默认 `80`）。 |

---

## 3. `vmp_snapshot_for_emu`

从在线设备冻结目标寄存器、调用栈、寄存器指针邻域和自定义内存区间，打包为便携 `emu_bundle/`。需宿主注入在线 `LiveBridge.read_mem`（接入 `LiveBridge.read_mem_batch` 时自动批量读取）。返回值附带 `consistencyNote`（提示活体内存是在快照时刻读取而 `regs` 来自断点命中时刻），自动过滤非指针值（如 8 字节可打印 ASCII 字符串或小整数）不纳入 `x0..x28` 指针抓取，对重叠的页对齐段自动去重（非命中段在重叠区间内容不一致时输出 `segmentOverlapWarnings`），并确保命中瞬间捕获的 `hit_buffers` 与 `stack_hex`/`stack_addr` 始终**最后**叠加从而覆盖陈旧活体读数，自动检测 `regs["pc"]` 处未还原的 ARM64 内联 Hook 跳板并输出 `inlineHookTrampolineWarning`，支持应用可选 `restore_patches`（记录 `restoredHooks`）并在 `manifest.json` 持久化剥离 ARM64e PAC 高 16 位的运行时 `liveSymbols`。

- **工具注解**：`readOnlyHint: false`，`destructiveHint: false`，`openWorldHint: true`

| 参数 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `output_dir` | `string` | 是 | — | 输出 `emu_bundle/` 的本地目录路径。 |
| `regs` | `object` | 是 | — | 寄存器映射（`x0..x30`、`sp`、`pc`、`tpidr_el0`、`nzcv`、`q0..q31`），支持十六进制字符串或整数。 |
| `image_path` | `string` | 否 | `null` | 可选：本地已拉取的 `.so` / Mach-O 镜像路径。 |
| `image_base` | `string \| integer` | 否 | `0x100000000` | 目标镜像运行期基址 VA。 |
| `stack_bytes` | `integer`（`4096..262144`） | 否 | `32768` | 栈快照窗口大小（字节）。 |
| `pointer_window_bytes` | `integer`（`4096..65536`） | 否 | `4096` | 每个指针型 `x0..x28` 寄存器的抓取窗口大小。 |
| `extra_ranges` | `array<object>`（最多 32 项） | 否 | `[]` | 额外内存区间（`{va, size: 1..1048576, label?}`），如匿名 `mmap` 字节码或白盒表。 |
| `hit_buffers` | `array<object>`（最多 64 项） | 否 | `[]` | 可选断点命中瞬间抓取的内存缓冲列表（`[{va, hex \| bytes_hex \| base64, label?}]`），按页叠加并覆盖命中后陈旧的活体内存读数（在 `manifest.json` 中记录 `hitBuffers`）。 |
| `stack_hex` | `string` | 否 | `null` | 可选断点命中瞬间抓取的十六进制栈字节，叠加至 `stack_addr`（默认 `regs["sp"]`）覆盖陈旧活体栈读数。 |
| `stack_addr` | `string \| integer` | 否 | `regs["sp"]` | `stack_hex` 对应的可选起始客体 VA。 |
| `restore_patches` | `array<object>`（最多 64 项） | 否 | `[]` | 可选原始序言字节补丁（`[{va, bytes_hex}]`），覆盖快照段中的活体内联 Hook 跳板（如 Dobby `ldr x17, #8; br x17`）并在 `manifest.json` 记录 `restoredHooks`。 |
| `live_symbols` | `object` | 否 | `null` | 可选运行时库符号到地址映射（十六进制或整数，自动剥离 ARM64e PAC 高 16 位），以 `liveSymbols` 存入 `manifest.json`，令 `vmp_emu_run` 在 `imagePath=null` 时也能自动挂接内置 HLE 桩（`malloc`/`free`/`memcpy`/`pthread_*`/`os_unfair_lock_*`/`CCCrypt`/`objc_*`）。 |
| `session` *(仅 Android)* | `string` | 否 | `null` | `platform="android"` 时附加（ADH 多会话选择器）。 |
| `bundleId`、`processGeneration`、`pid` *(仅 iOS)* | `string` / `integer` | 否 | `null` | `platform="ios"` 时附加（IDH 目标选择器；`pid >= 2` 启用 Mode-0 跨进程读内存）。 |

---

## 4. `vmp_emu_run`

在 `Arm64EmuWorkbench`（或可选 Rust `dh_vmp_native` 原生加速器）中基于本地二进制、`emu_bundle/` v1 / `.dhbox` v2 快照或持久 `session_id` 仿真执行目标 ARM64 函数。加载含 `regs` 的 `bundle` 时会保留已映射的 `sp`/`x29` 与被调用者保存/SIMD 寄存器（未传 `args` 时同时保留 `x0..x7`），Android 平台会自动剥离加载寄存器的 TBI 高字节（`0xb4...`）并在运行时对带标签数据访问做页别名映射，iOS 平台会自动在 `0xFFFFFC000` 映射只读合成 commpage（支持 `mach_continuous_time`）并提供 `libc++` HLE 桩（`_Znwm`/`_Znam`/`_ZdlPv`/`_ZdaPv`、`std::__1::__call_once` 与 Apple ARM64 SSO `std::__1::basic_string<char>`），并在 `memoryMap.bundleSegmentsApplied` 列出每个已叠加段 `{va, size, overlaysImage, overlaysGot?}`，若快照段覆盖了镜像 ELF `.got`/`.got.plt` 或 Mach-O `__la_symbol_ptr`/`__got`/`__auth_got` 导入槽会自动回填 Unicorn HLE 导入桩（`memoryMap.gotSlotsPreserved`）；自动绑定 `manifest.json` 中的 `liveSymbols` 并叠加 `restoredHooks`（覆盖后续按需懒加载页）；发生未映射/权限异常时 `crashDiagnostics` 精确输出 `faultAddr`/`faultAccess`/`faultSize`/`lazyFetchError`；Android 下若携带活体堆/MTE `x0` 发生 `SIGILL`/`SIGSEGV` 崩溃且未传 `{"type":"jni_env"}` 时自动给出 `hint`；原生线程因致命信号退出（非 sentinel 处的 `exitCode >= 128`）会准确返回 `ok: false`、`completed: false`、`stopReason: "signal_crash"` 与 `signal`。

- **工具注解**：`readOnlyHint: false`，`destructiveHint: false`，`openWorldHint: false`

| 参数 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `symbol` | `string \| integer` | 是 | — | 待调用导出符号名、`RegisterNatives` 动态注册方法名或十六进制 VA。 |
| `va_space` | `"auto" \| "runtime" \| "file"` | 否 | `"auto"` | 当 `imageSlide != 0` 时如何解释数值/十六进制 `symbol`：`"file"` 自动加 `imageSlide`，`"runtime"` 按原值执行，`"auto"` 对低于 `imageBase` 的地址自动加滑移，且当重叠区地址命中文件 VA 函数入口时输出 `vaSpaceWarning`。 |
| `binary` | `string` | 条件必填 | `null` | 本地 ELF/Mach-O 路径（`binary`、`bundle` 与活跃 `session_id` 至少提供一项）。 |
| `extra_binaries` | `array<string>`（最多 8 项） | 否 | `[]` | 可选伴生 `.so`/`.dylib` 镜像列表，挂载后自动重绑主镜像匹配的 GOT 导入与 `dlsym`。 |
| `bundle` | `string` | 条件必填 | `null` | `emu_bundle/` v1 或 `.dhbox` v2 快照目录路径。 |
| `run_init_arrays` | `boolean` | 否 | `false` | 调用 `symbol` 前先执行 ELF `.init_array` / Mach-O `__mod_init_func` / `__init_offsets` 构造函数。 |
| `run_jni_onload` | `boolean` | 否 | `false` | 调用 `symbol` 前先执行导出的 `JNI_OnLoad(JavaVM*, NULL)` 捕获 `RegisterNatives` 映射。 |
| `args` | `array`（最多 16 项） | 否 | `[]` | 调用参数（`x0..x7` + AAPCS64 栈溢参数 `args[8:]`）。支持整数/十六进制或类型化对象：`{type:"bytes", hex}`、`{type:"cstr", value}`、`{type:"outbuf", size}`、`{type:"jni_env"}`、`{type:"jstring", value}`、`{type:"jbytearray", hex}`、`{type:"jobject", fields}`、`{type:"int", value}`。 |
| `tracer_pid` | `integer`（`>=0`） | 否 | `0` | 模拟 `/proc/self/status` 中的 `TracerPid`。 |
| `fixed_time_sec` | `integer` | 否 | `1798300000` | `gettimeofday`/`clock_gettime` 固定 Unix 时间戳。 |
| `max_insns` | `integer`（`1..500000000`） | 否 | `25000000` | 最大执行指令预算。 |
| `record_trace` | `boolean` | 否 | `false` | 是否录制轨迹（传入 `trace_out`、`export_tracedb_dir` 或 `trace_mode` 为 `"edge"`/`"dispatcher"`/`"heatmap"` 时自动开启）。 |
| `trace_mode` | `"full" \| "edge" \| "dispatcher" \| "heatmap"` | 否 | `"full"` | 轨迹采集策略（`"heatmap"` 维持恒定内存有界边表并按 Jaccard 相似度自动分段）。 |
| `dispatcher_pcs` | `array<string \| integer>`（最多 16 项） | 否 | 自动发现 | `trace_mode="dispatcher"` 的分发器 VA 列表（省略时自动发现）。 |
| `vpc_reg` | `string` | 否 | 自动推断 | 可选显式 VPC 寄存器名（如 `"x23"`），用于在分发器处抓取实时字节码字节。 |
| `fold_loops` | `boolean` | 否 | `false` | `trace_mode="dispatcher"` 在线循环折叠：将同构重复 VPC 循环自动压缩为前导轮次 + 退出轮次。 |
| `fold_loop_keep_iters` | `integer`（`1..16`） | 否 | `2` | `fold_loops=true` 时折叠前保留的前导完整轮数。 |
| `checkpoint_seq` | `integer`（`0..500000000`） | 否 | `0` | 开启追踪/Hook 前先零 Hook 裸跑快进 N 条指令（QEMU-JIT 极速跳过前置噪声）。 |
| `phase_bucket_insns` | `integer`（`1000..100000000`） | 否 | `1000000` | `trace_mode="heatmap"` 的时间片分桶指令数（用于 Jaccard 阶段切分）。 |
| `locate_io` | `boolean` | 否 | `false` | 运行 C 层裸跑 I/O Watchpoint 时间轴定位，免盲猜 `skip_insns` 直接输出 `recommendedWindow`。 |
| `chunk_insns` | `integer`（`1000..50000000`） | 否 | `1000000` | `locate_io=true` 的裸跑分块精度。 |
| `watch_input_ranges`、`watch_output_ranges` | `array<{va, size, label?}>` | 否 | 自动推导 | `locate_io=true` 的显式读写监控区间（省略时自动使用 `bytes`/`cstr`/`outbuf` 参数）。 |
| `record_mem` | `boolean` | 否 | `false` | `trace_mode="full"` 下是否同时记录逐指令内存读写。 |
| `record_boundaries` | `boolean` | 否 | `false` | 是否录制外部 libc/JNI/syscall 边界（含 `outMemWrites`）。 |
| `replay_boundaries` | `boolean \| string` | 否 | `false` | 传 `true` 从 `bundle/boundaries.json` 回放，或传显式边界 JSON 文件路径。 |
| `scan_aes_schedules` | `boolean` | 否 | `true` | 是否在执行后及 `free`/`memset` 前扫描 AES/SM4/ChaCha20 密钥扩展。 |
| `max_trace_rows` | `integer`（`1..2000000`） | 否 | `262144` | 最大轨迹录制行数。 |
| `skip_insns` | `integer`（`>=0`） | 否 | `0` | 开始录制前跳过的前置指令条数。 |
| `trace_out` | `string` | 否 | `null` | 将录制轨迹写入本地 JSONL 的路径。 |
| `export_tracedb_dir` | `string` | 否 | `null` | 直接导出 `adh-tracedb/v6-compat` TraceDB 的目录路径。 |
| `export_dhbox_dir` | `string` | 否 | `null` | 一键将本次执行后的完整工作台（含执行期间自动录制的全部真机 Live-RPC JNI/ObjC 返回值、VFS 挂载、系统属性与镜像）导出为自包含 `.dhbox` v2 离线包目录。 |
| `export_harness_py` | `string` | 否 | `null` | 可选 `.py` 输出路径，基于 `export_dhbox_dir` 同步生成零真机可运行的独立 CLI / 本地 HTTP 黑盒脚本。 |
| `lazy_live_fetch` | `boolean` | 否 | `false` | 命中未映射数据页或代码页（`UC_HOOK_MEM_FETCH_UNMAPPED`）时通过 `LiveBridge.read_mem` 按需拉取 4 KiB 页。 |
| `max_lazy_pages` | `integer`（`0..65536`） | 否 | `2048` | `lazy_live_fetch` 单次调用允许按需拉取的 4 KiB 数据/代码页上限。 |
| `session_id` | `string` | 否 | `null` | 跨 MCP 调用持久工作台会话 ID（缓存于 `SessionManager` LRU，复用已加载镜像与初始化状态）。 |
| `save_checkpoint_id` | `string` | 否 | `null` | 本次执行完成后为 `session_id` 保存命名 COW 稀疏检查点（需配合 `session_id`）。 |
| `resume_checkpoint_id` | `string` | 否 | `null` | 本次执行前从已保存的命名 COW 检查点恢复状态（需配合 `session_id`）。 |
| `close_session` | `boolean` | 否 | `false` | 本次调用结束后关闭并驱逐 `session_id` 对应会话。 |
| `use_native` | `boolean` | 否 | `true` | 优先使用可选 Rust `dh_vmp_native` 后端（支持零回退混合 syscall/stub 回调）；未安装或不可用时自动透明回退至 Python Unicorn。 |
| `enable_threading` | `boolean` | 否 | 自动检测 | 强制启用协作式多线程调度（Rust `CooperativeScheduler` / Python `PthreadManager`），支持 `pthread_create`/`SYS_CLONE`/`futex`；省略时自动检测镜像是否导入 `pthread_create`。 |
| `thread_quantum_insns` | `integer`（`100..5000000`） | 否 | `20000` | 协作式多线程单线程时间片指令预算（确保无锁原子自旋锁平滑切换）。 |
| `include_diagnostics` | `boolean` | 否 | `false` | 在返回值中附带 `collect_runtime_diagnostics()` 运行环境、原生后端与用户补丁状态（出错时自动附带）。 |
| `sysroot_dir` | `string` | 否 | `null` | 可选 Android sysroot 目录，用于 `AndroidSysrootLinker` 自动递归加载 `DT_NEEDED` 依赖库。 |
| `android_api_level` | `integer`（`21..40`） | 否 | `34` | `~/.decrypthub/sysroot/android-api-<N>/` 缓存查找使用的 Android API 级别。 |
| `system_properties` | `object` | 否 | `null` | 可选 Android 系统属性覆写映射，供 `__system_property_get/find/read/read_callback` 返回。 |
| `vfs_mounts` | `object` | 否 | `null` | 可选 `VirtualFS` 挂载表（客体路径 -> 宿主机目录路径或静态文本内容）。 |
| `objc_mocks` | `object` | 否 | `null` | 可选 iOS `ObjcRuntime` 常量 Mock 表（`"Class.selector"` -> 返回值）。 |
| `live_symbols` | `object` | 否 | `null` | 可选运行时符号到 VA 映射（与快照 `manifest.json` `liveSymbols` 合并），在 `imagePath=null` 时自动挂接内置 HLE 桩。 |
| `restore_patches` | `array<object>`（最多 64 项） | 否 | `[]` | 可选原始序言字节补丁（`[{va, bytes_hex}]`），叠加至已映射页与后续懒加载页。 |
| `jni_callbacks` | `object` | 否 | `null` | `"Class.method"` / `"Class.field"` / `"method"` 到常量返回值的映射表。 |
| `external_stubs` | `object` | 否 | `null` | 外部导入符号到自定义桩配置的映射（`{return, returnCstr, returnBytesHex, outMemWrites, builtin}`；支持的 `builtin` 取值：`adler32`、`compress2`、`crc32`、`md5`、`noop`、`rand_bytes`、`sha256`、`uncompress`）。 |
| `patch_hex` | `{target, hex}` | 否 | `null` | 执行前应用的字节补丁（自动失效 Unicorn TB 缓存）。 |
| `hook_pcs` | `array<object>`（最多 8 项） | 否 | `[]` | 精确 PC 断点（`{pc, label?, max_hits?, regs?, deref?: [{reg, size?, offset?}]}`），在 `pc` 指令**执行前**触发。 |
| 平台专属参数 | — | 否 | `null` | 用于 `lazy_live_fetch` 的 `session`（Android）或 `bundleId` / `processGeneration` / `pid`（iOS）。 |

---

## 5. `vmp_emu_dispatch`

在 Unicorn 中执行分发器追踪与 OLLVM 控制流平坦化（CFF）反平坦化。支持两种模式：`mode="dispatch"`（追踪指定间接分发器 `dispatch_pc` 的 Handler 命中频率、支持可选 `lazy_live_fetch` 并在故障时输出结构化 `crashDiagnostics`，可主动探测 `0..probe_range-1` Opcode 映射）与 `mode="deflatten"`（基于静态骨架 + Unicorn 强制双分支微仿真自动识别经典直接回边枢纽、间接跳表 `br` 分发器及 `x30` 返回表分发器 `cffStyle: "x30_ret_table"`，在 `csel`/条件分支处双路分叉恢复干净 CFG、折叠不透明谓词并可选生成 IDA 脚本）。

- **工具注解**：`readOnlyHint: true`，`destructiveHint: false`，`openWorldHint: false`

| 参数 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `mode` | `"dispatch" \| "deflatten"` | 否 | `"dispatch"` | 运行模式：VMP 分发器探测（`"dispatch"`）或 OLLVM CFF 反平坦化（`"deflatten"`）。 |
| `binary` | `string` | 条件必填 | `null` | 本地 ELF/Mach-O 文件路径（`mode="deflatten"` 必填；`mode="dispatch"` 且 `bundle` 提供 `imagePath` 时可选）。 |
| `symbol` | `string \| integer` | 是 | — | 入口符号名或十六进制 VA。 |
| `dispatch_pc` | `string \| integer` | 条件必填 | 自动发现 | 分发器 VA（`mode="dispatch"` 必填；`mode="deflatten"` 可选覆写）。 |
| `bundle` | `string` | 否 | `null` | 可选 `emu_bundle/` 或 `.dhbox` 快照目录（`mode="dispatch"`）。 |
| `opcode_inject_pc` | `string \| integer` | 否 | 自动回溯 | 主动探测时修改 `opcode_reg` 的查表前 VA（省略时自动回溯）。 |
| `args` | `array`（最多 16 项） | 否 | `[]` | 类型化调用参数（`mode="dispatch"`）。 |
| `opcode_reg` | `string` | 否 | 自动推断 | 在 `dispatch_pc` 承载 Opcode/状态索引的寄存器名。 |
| `target_reg` | `string` | 否 | 自动推断 | 在 `dispatch_pc` 承载间接跳转目标的寄存器名。 |
| `probe_opcodes` | `boolean` | 否 | `false` | 是否在首次命中时快照并主动遍历探测 `0..probe_range-1`。 |
| `probe_range` | `integer`（`1..256`） | 否 | `256` | 主动探测的 Opcode 范围上限。 |
| `max_insns` | `integer`（`1..20000000`） | 否 | `20000000` | 指令执行预算（`mode="dispatch"`）。 |
| `lazy_live_fetch` | `boolean` | 否 | `false` | `mode="dispatch"` 下命中未映射 4 KiB 页时通过 `LiveBridge.read_mem` 按需拉取。 |
| `max_lazy_pages` | `integer`（`0..65536`） | 否 | `2048` | `mode="dispatch"` 下 `lazy_live_fetch=true` 的最大按需拉取页数上限。 |
| `max_func_bytes` | `integer`（`256..262144`） | 否 | `65536` | 静态切块最大扫描字节范围（`mode="deflatten"`）。 |
| `max_blocks` | `integer`（`4..2048`） | 否 | `512` | 最大静态基本块数量上限（`mode="deflatten"`）。 |
| `max_explored_states` | `integer`（`4..512`） | 否 | `128` | 微仿真 BFS 最大状态探索跳数（`mode="deflatten"`）。 |
| `out_dir` | `string` | 否 | `null` | 可选输出目录，用于生成 `apply_deflatten_ida.py` 与 `deflatten_report.json`（`mode="deflatten"`）。 |

---

## 6. `vmp_emu_diff`

对两组输入参数（`args_a` vs. `args_b`）执行差分 Unicorn 仿真，精确定位首个 PC 分叉、首个访存分叉与输出字节差异，同时返回 `traceTruncated`（指示轨迹是否触及 `maxTraceRows` 上限）及 `memDiffNote`（未开启内存记录或提前截断时的说明）。

- **工具注解**：`readOnlyHint: true`，`destructiveHint: false`，`openWorldHint: false`

| 参数 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `symbol` | `string \| integer` | 是 | — | 目标符号名或十六进制 VA。 |
| `args_a` | `array`（最多 16 项） | 是 | — | 第一组调用参数。 |
| `args_b` | `array`（最多 16 项） | 是 | — | 第二组调用参数。 |
| `binary` | `string` | 条件必填 | `null` | 本地 ELF/Mach-O 文件路径（`binary` 与 `bundle` 至少提供一项）。 |
| `bundle` | `string` | 条件必填 | `null` | 可选 `emu_bundle/` v1 或 `.dhbox` v2 快照目录。 |
| `extra_binaries` | `array<string>`（最多 8 项） | 否 | `[]` | 可选伴生 `.so`/`.dylib` 镜像列表。 |
| `run_init_arrays` | `boolean` | 否 | `false` | 差分前是否执行 `.init_array` / `__mod_init_func` 构造函数。 |
| `run_jni_onload` | `boolean` | 否 | `false` | 差分前是否执行 `JNI_OnLoad`。 |
| `jni_callbacks` | `object` | 否 | `null` | 可选 JNI 回调 Mock。 |
| `external_stubs` | `object` | 否 | `null` | 可选外部符号桩覆写。 |
| `tracer_pid` | `integer`（`>=0`） | 否 | `0` | 模拟 `/proc/self/status` 中的 `TracerPid`。 |
| `out_arg_index` | `integer`（`0..15`） | 否 | 自动选择 | 待对比的 `{type:"outbuf"}` 参数索引。 |
| `max_insns` | `integer`（`1..10000000`） | 否 | `2000000` | 单轮最大指令预算。 |

---

## 7. `vmp_analyze_trace`

纯 PC 侧百万级轨迹分析器，支持 8 种专用分析模式。`mode="vmp"` 与 `mode="profile"` 除识别间接跳转与 `x30`-ret 分发器外，亦支持识别商业 VMP 条件比较树分发器（`cmp`/`subs`/`tst` + `b.<cc>`/`cbz`/`cbnz`/`tbz`/`tbnz`，通过 `cmpTreeDispatchers` 以及 `likelyVmpDispatchers` / `primaryDispatcher` 中的 `kind: "cmp-tree"`、`dispatcherKind: "cmp-tree"` 和可执行 `recommendations` 输出）。在 `mode="vmp"` 与 `mode="profile"` 下，若提供 `binary` 与 `module_base`/`image_base`，紧凑/仅 PC 轨迹会自动从 `likelyVmpDispatchers` 中排除普通 ARM64 `ret` 与 PLT 桩（未传 `binary` 时输出 `compactTraceNote`），紧凑轨迹还会输出 `cryptoAnalysisSkippedReason` 而非静默归零，稀疏过滤轨迹（`only_at_pcs`）会标记 `traceFilteredSparse: true`，且 `vpcCandidates` 评分会惩罚低基数指针型寄存器以优先选出高基数单调递增 VPC。`mode="decompile_native"` 支持将 ARM64 原子获取/释放读写指令（`ldar`/`ldarh`/`ldarb`/`ldaxr`/`stlr`/`stlrh`/`stlrb`）按单线程访存语义提升，并在 `bitExactVerified` 为 `false` 时显式输出 `"degraded": true` 与 `"warning"`。

- **工具注解**：`readOnlyHint: false`，`destructiveHint: false`，`openWorldHint: false`

| 参数 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `path` | `string` | 是 | — | JSONL 轨迹文件路径（`mode="merge_tracedb"` 或 `mode="decompile_native"` 时为 TraceDB 目录）。 |
| `mode` | `"vmp" \| "profile" \| "lift" \| "export_tracedb" \| "merge_tracedb" \| "decompile_native" \| "slice" \| "diff"` | 否 | `"vmp"` | 分析模式（`"decompile_native"` 调用 Rust `NativeDecompiler`：TraceDB 引导 `Specializer` + 循环加宽 + 线性/仿射/多项式 SiMBA + 20 向量比特精确验真并输出结构化 C）。 |
| `other_path` | `string` | 条件必填 | `null` | 第二份轨迹文件（`diff` 必填）或待合并的 TraceDB 目录（`merge_tracedb`）。 |
| `other_paths` | `array<string>` | 否 | `[]` | `merge_tracedb` 模式下额外待合并的 TraceDB 目录列表。 |
| `binary` | `string` | 否 | `null` | `mode="profile"` 可选传入的本地 ELF/Mach-O（反汇编 Handler），或 `mode="decompile_native"` 下的目标镜像路径。 |
| `image_base` | `string \| integer` | 否 | `0` | `mode="profile"` 可选镜像基址偏移，或 `mode="decompile_native"` 下的基址 VA。 |
| `entry_va` | `string \| integer` | 否 | 自动推断 | `mode="decompile_native"` 的入口 PC（十六进制 VA、整数或符号名）。 |
| `code_bytes_hex` | `string` | 否 | `null` | `mode="decompile_native"` 可选原始 ARM64 机器码十六进制字节（不依赖 `binary` 时使用）。 |
| `max_nodes` | `integer`（`1000..5000000`） | 否 | `500000` | `mode="decompile_native"` 的 SSA IR 最大节点数预算。 |
| `verify_vectors` | `integer`（`0..200`） | 否 | `20` | `mode="decompile_native"` 的 Unicorn 比特精确校验向量数。 |
| `param_count` | `integer`（`1..8`） | 否 | `4` | `mode="decompile_native"` 的目标函数参数个数。 |
| `buffer_specs` | `array<object>` | 否 | `[]` | `mode="decompile_native"` 可选指针缓冲区参数描述（`reg`、`len`、`lenReg`、`isOutput`、`fixedStr`/`fixedHex`），用于完整签名函数反编译与输出缓冲逐字节精确验真。 |
| `emit_python_path` | `string` | 否 | `null` | `mode="decompile_native"` 可选 `.py` 输出路径，将简化 SSA IR 直接生成的零依赖可执行纯 Python 算法（`pythonCode`）落盘。 |
| `max_handlers` | `integer`（`1..256`） | 否 | `64` | `mode="profile"` ISA 表最大输出 Handler 数。 |
| `max_pseudo_lines` | `integer`（`16..2000`） | 否 | `160` | `mode="profile"` 返回 `virtualPseudoC` 的最大行数。 |
| `out_dir` | `string` | 条件必填 | `null` | 输出目录（`export_tracedb` 与 `merge_tracedb` 必填）。 |
| `module_base`、`module_end` | `string \| integer` | 否 | `0` | TraceDB 基址归一化与外部调用边界范围。 |
| `register`、`mem_addr`、`mem_size` | `string` / `integer` | 条件必填 | — | `slice` 与 `lift` 的逆向污点目标（`mem_size: 1..64`，默认 `8`）。 |
| `before_seq` | `integer`（`>=0`） | 否 | `null` | 切片/提升截止序号。 |
| `max_scan` | `integer`（`1..2000000`） | 否 | 按模式决定 | 最大扫描轨迹行数（`vmp`/`profile`/`export_tracedb` 默认 `2000000`；`slice`/`lift`/`diff` 默认 `16384`）。 |
| `max_preview` | `integer`（`8..256`） | 否 | `64` | `mode="vmp"` 返回 `vmStream` 最大条目数。 |
| `include_address_deps` | `boolean` | 否 | `false` | `slice`/`lift` 是否追踪访存地址计算依赖。 |
| `track_simd` | `boolean` | 否 | `false` | `slice`/`lift` 是否追踪 ARMv8 NEON/加密寄存器 `v0..v31`/`q0..q31`。 |

---

## 8. `vmp_probe_crypto`

基于 Unicorn 的黑盒/白盒差分密码学探测工具，支持可选 Rust 多核并行 COW 差分阶段定位以及自动化白盒 AES-128 & SM4-128 DFA 主密钥恢复。当输出在全部扰动下均未变化或全零时返回 `classification: "unknown"` 与 `warning`；在 4 字节对齐且距离标准哈希 IV +/- 16 字节内自动抑制错位 `modified-*-iv` 误报；当 `run_dfa=true` 在非白盒目标或缺少 `dh_vmp_native` 时失败，返回结构化 `"reason": "no-whitebox-block-cipher-detected"` / `"native-backend-unavailable"` 与可执行 `hint`。

- **工具注解**：`readOnlyHint: true`，`destructiveHint: false`，`openWorldHint: false`

| 参数 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `binary` | `string` | 是 | — | 本地 ELF/Mach-O 文件路径。 |
| `symbol` | `string \| integer` | 是 | — | 目标符号名或十六进制 VA。 |
| `payload_hex` | `string` | 是 | — | 基准输入 payload 的十六进制编码。 |
| `ts` | `integer` | 否 | `1798300000` | 时间戳参数。 |
| `nonce` | `integer` | 否 | `0x11223344` | 随机数参数。 |
| `device_id` | `string` | 否 | `"probe_dev"` | 设备标识字符串参数。 |
| `out_size` | `integer`（`1..1024`） | 否 | `32` | 输出缓冲区字节数。 |
| `max_probe_bytes` | `integer`（`1..64`） | 否 | `16` | 逐字节翻转探测的 payload 字节数上限。 |
| `probe_extra_args` | `boolean` | 否 | `true` | 是否额外扰动 `ts`（+1）、`nonce`（^1）、`device_id` 及 `tracer_pid`（0 vs. 4242）以检测静默反篡改。 |
| `probe_stages` | `boolean` | 否 | `true` | 是否运行零指令反汇编的差分数据流阶段定界器，输出拼串/加密/编码各中间阶段与写入点（`pipelineStages`）。 |
| `detect_modified_tables` | `boolean` | 否 | `true` | 是否扫描静态镜像与活体堆内存，识别魔改 Base64 字母表、魔改 AES S-Box / 256B 置换表及魔改 MD5/SHA1/SHA256/SM3 IV（`cryptoTables`）。 |
| `run_init_arrays` | `boolean` | 否 | `false` | 探测前是否执行 `.init_array` / `__mod_init_func` 构造函数。 |
| `run_jni_onload` | `boolean` | 否 | `false` | 探测前是否执行导出的 `JNI_OnLoad`。 |
| `start_after_seq` | `integer`（`0..500000000`） | 否 | `0` | 挂载阶段写监控前先零 Hook 裸跑快进 N 条指令。 |
| `max_insns` | `integer`（`1..500000000`） | 否 | `3000000` | 单轮探测与阶段定界的指令预算。 |
| `arg_template` | `array`（最多 16 项） | 否 | `null` | 自定义调用 ABI 模板，支持 `$payload_ptr`、`$payload_len`、`$ts`、`$nonce`、`$device_id`、`$out_ptr` 及类型化参数。 |
| `run_dfa` | `boolean` | 否 | `false` | 是否启用 Rust 原生并行 COW 自动化白盒差分故障分析（DFA）主密钥恢复（`dfa`）。 |
| `dfa_alg` | `"aes128" \| "sm4"` | 否 | `"aes128"` | `run_dfa=true` 时的目标白盒算法：`"aes128"`（Piret-Quisquater 第 9 轮 DFA）或 `"sm4"`（GB/T 32907-2016 四轮剥离 DFA）。 |
| `dfa_fault_pc` | `string \| integer` | 否 | `null` | 可选 DFA 故障注入目标 PC 过滤（文件 VA、运行期 VA 或符号名）。 |
| `dfa_state_offset` | `integer` | 否 | `null` | 可选 DFA 16 字节密文在输出/上下文缓冲中的字节偏移（或负 SP 偏移指定栈状态扫描窗口）。 |
| `dfa_max_trials` | `integer`（`16..4096`） | 否 | `256` | 白盒 DFA 最大并行 COW 故障注入试验次数。 |
| `parallel_diff` | `boolean` | 否 | `false` | 是否启用 Rust 原生多核并行 COW 差分数据流阶段定位器（`diff_stages_parallel`，`parallelDiff`）替代单线程 Python 阶段探测。 |

---

## 9. `vmp_verify_oracle`

阶段 4 闭环 N 向量算法验真工具：将候选 Python 还原实现与本机 Unicorn ARM64 Oracle（及可选真机二阶 Oracle）逐字节比对。

- **工具注解**：`readOnlyHint: true`，`destructiveHint: false`，`openWorldHint: false`

| 参数 | 类型 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `symbol` | `string \| integer` | 是 | — | 目标签名函数符号或十六进制 VA。 |
| `candidate_script` | `string` | 是 | — | 本地候选 `.py` 脚本路径。 |
| `candidate_func` | `string` | 是 | — | 候选函数名，签名 `(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes \| hex`。 |
| `binary` | `string` | 条件必填 | `null` | 本地 ELF/Mach-O 目标二进制（`binary` 与 `bundle` 至少提供一项）。 |
| `bundle` | `string` | 条件必填 | `null` | 可选 `emu_bundle/` v1 或 `.dhbox` v2 快照目录。 |
| `extra_binaries` | `array<string>`（最多 8 项） | 否 | `[]` | 可选伴生 `.so`/`.dylib` 镜像列表。 |
| `run_init_arrays` | `boolean` | 否 | `false` | 验真前是否执行 `.init_array` / `__mod_init_func` 构造函数。 |
| `run_jni_onload` | `boolean` | 否 | `false` | 验真前是否执行 `JNI_OnLoad`。 |
| `jni_callbacks` | `object` | 否 | `null` | 可选 JNI 回调 Mock。 |
| `external_stubs` | `object` | 否 | `null` | 可选外部符号桩覆写。 |
| `tracer_pid` | `integer`（`>=0`） | 否 | `0` | 模拟 `/proc/self/status` 中的 `TracerPid`。 |
| `out_size` | `integer`（`1..1024`） | 否 | `32` | 预期输出长度（字节）。 |
| `count` | `integer`（`1..500`） | 否 | `100` | 测试向量组数。 |
| `seed` | `integer` | 否 | `20261227` | 确定性伪随机种子。 |
| `arg_template` | `array`（最多 16 项） | 否 | `null` | 自定义调用 ABI 模板。 |
| `preserve_state` | `boolean` | 否 | `false` | 是否跳过向量间的可写段/堆状态重置。 |
| `use_live_oracle` | `boolean` | 否 | `false` | 若宿主已接通 `LiveBridge.live_oracle`，是否同时执行真机二阶验真。 |
