# 宿主集成（`LiveBridge v2`）与 Oracle 验真指南

[English](../../en/guides/host-integration.md) | **简体中文** · [中文文档索引](../README.md)

本指南面向两类读者：将 `decrypthub-vmp-core` 接入 MCP 网关的宿主维护者（如 **AndroidDecryptHub** 与 **IOSDecryptHub**），以及执行阶段 4 闭环 Oracle 验真的逆向工程师。

---

## 1. 按平台隔离注册 MCP 工具

调用 `vmp_tool_definitions()` 时务必显式传入 `platform` 参数，确保宿主仅暴露自身的目标选择字段，绝不把异构平台 Schema 泄漏给 AI Agent。共享工具面严格锁定为 **9 项工具（`VMP_TOOL_NAMES`）**，保证与 ADH / IDH 零破坏兼容：

```python
from decrypthub_vmp_core import VMP_TOOL_NAMES, vmp_tool_definitions

# AndroidDecryptHub（为 vmp_snapshot_for_emu 与 vmp_emu_run 附加可选 `session`）
android_tools = vmp_tool_definitions(platform="android")

# IOSDecryptHub（附加可选 `bundleId`、`processGeneration` 与 Mode-0 无注入读内存用的 `pid`）
ios_tools = vmp_tool_definitions(platform="ios")

# 独立离线 / 通用宿主（不附加平台专属目标参数）
generic_tools = vmp_tool_definitions(platform=None)
```

传入不受支持的 `platform` 值会立即抛出 `ValueError`，避免静默配置错误。

---

## 2. 通过 `LiveBridge v2` 注入在线真机能力

`LiveBridge` 是 `decrypthub-vmp-core` 与在线 Android / iOS 设备交互的唯一回调桥。**`LiveBridge v2`**（0.5.0）在完全向后兼容 v1（`read_mem`、`live_oracle`）的基础上新增 4 个可选回调：

| 回调字段 | 签名 | 版本 | 用途 |
| --- | --- | --- | --- |
| `platform` | `"android" \| "ios" \| "generic"` | v1 | 平台标识，写入快照元数据与 Oracle 标签。 |
| `read_mem` | `(va: int, size: int) -> bytes \| None` | v1 | 单区间读内存（用于快照抓取及按需拉页 `lazy_live_fetch`，含 `UC_HOOK_MEM_FETCH_UNMAPPED` 懒加载代码页）。 |
| `live_oracle` | `(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes` | v1 | `vmp_verify_oracle(use_live_oracle=True)` 使用的真机二阶 Oracle。 |
| `read_mem_batch` | `(ranges: list[tuple[int, int]]) -> list[bytes \| None]` | **v2** | 批量离散区间读内存（未提供或设备不支持时自动平滑降级为逐段 `read_mem`）。 |
| `list_maps` | `() -> list[dict[str, Any]]` | **v2** | 枚举目标进程内存映射（`start`、`end`、`perms`、`path`），用于模块发现与规范路径定位。 |
| `rpc_call` | `(spec: dict[str, Any]) -> dict[str, Any]` | **v2** | 面向未 Mock 的 JNI（`kind="java"\|"jni"`）、Objective-C（`kind="objc"`）或 Native 函数（`kind="native"`）的活体 RPC 回退，返回 `{ok, ret, result, outMemWrites}`。 |
| `pull_module` | `(name: str) -> bytes \| None` | **v2** | 按库名拉取伴生 `.so` / `.dylib` / sysroot 系统库并本地缓存，供 `AndroidSysrootLinker` 或离线 `.dhbox` 打包使用。 |

```python
from decrypthub_vmp_core import LiveBridge, dispatch_vmp_tool

bridge = LiveBridge(
    platform="android",           # "android" | "ios" | "generic"
    read_mem=read_device_mem,
    read_mem_batch=read_device_mem_batch,
    list_maps=list_device_maps,
    rpc_call=invoke_device_rpc,
    pull_module=pull_device_module,
    live_oracle=invoke_device_oracle,
)

result = dispatch_vmp_tool(tool_name, arguments, bridge=bridge)
```

### 离线与在线平滑升级矩阵

| 工具 | `bridge=None`（纯离线） | 注入 `LiveBridge v2`（在线协同） |
| --- | --- | --- |
| `vmp_analyze_binary`、`vmp_disasm`、`vmp_emu_dispatch`、`vmp_emu_diff`、`vmp_analyze_trace`、`vmp_probe_crypto` | 完整离线可用 | 行为一致（`vmp_emu_diff` 亦可透传 `rpc_call`） |
| `vmp_snapshot_for_emu` | 抛出 `RuntimeError`（依赖 `bridge.read_mem`） | 抓取真机内存生成 `emu_bundle/`（优先使用 `read_mem_batch`；全部读取失败时返回 `ok: false`） |
| `vmp_emu_run` | 基于本地 `binary`、`bundle`/`.dhbox` 或 `session_id` 离线执行 | 解锁 `lazy_live_fetch=True`（数据页 + `UC_HOOK_MEM_FETCH_UNMAPPED` 代码页懒加载）、活体 `rpc_call` JNI/ObjC 回退与 `pull_module` sysroot 自动缓存 |
| `vmp_verify_oracle` | 对比本机 Unicorn 仿真 Oracle 验真 | 解锁 `use_live_oracle=True`，叠加真机二阶 Oracle 双重验真 |

---

## 3. 宿主设备侧线协议规范（ADH 与 IDH）

### 3.1 AndroidDecryptHub（ADH）设备侧线协议

#### A. 端侧轻量入口快照 `mode="snapshot"`（零 QBDI 侵入上下文抓取）

在真机 Android 上为 `.dhbox` / `emu_bundle/` 抓取目标函数入口现场时，无需进入重型 QBDI 动态插桩（避免触发反插桩检测与性能开销）。ADH 端侧原生 Hook 定义了轻量级 **`mode="snapshot"`** 线协议：仅在目标函数入口命中一次（不启动 QBDI），一次性捕获完整 ARM64 架构上下文与 32 KiB 栈切片并立即恢复线程：

- **请求参数**（端侧 Hook / Trace 控制载荷）：
  ```json
  {
    "mode": "snapshot",
    "module": "libtarget.so",
    "symbol": "sign_vmp",
    "offset": "0x12340",
    "stackBytes": 32768,
    "captureNeon": true,
    "once": true
  }
  ```
- **响应载荷**（可直接喂给 `vmp_snapshot_for_emu` / `DhBox.create_v2`）：
  ```json
  {
    "ok": true,
    "mode": "snapshot",
    "qbdiEntered": false,
    "moduleBase": "0x7b42000000",
    "pc": "0x7b42012340",
    "regs": {
      "x0": "0x7a10001000",
      "x1": "0x20",
      "x29": "0x7fc8a02000",
      "x30": "0x7b4200abcd",
      "sp": "0x7fc8a01fc0",
      "nzcv": "0x60000000",
      "tpidr_el0": "0x7c90004000",
      "q0": "0x00000000000000000000000000000000"
    },
    "stack": {
      "va": "0x7fc8a01fc0",
      "size": 32768,
      "encoding": "base64",
      "data": "<base64-encoded-32KiB-stack>"
    }
  }
  ```
- **必选采集字段清单**：
  - 通用寄存器：`x0`..`x30`（64 位十六进制）与 `sp`
  - 标志与线程局部存储：`nzcv`（32 位 PSTATE 标志）与 `tpidr_el0`（Bionic TLS 指针）
  - SIMD/浮点寄存器：`q0`..`q31`（128 位十六进制）
  - 栈切片：自 `sp` 起的连续 **32 KiB**（`32768` 字节，`[sp, sp + 0x8000)`），栈上无 QBDI 污帧。

#### B. 端侧批量内存读 `read_batch`（<= 16 区间 / <= 64 KiB）

为大幅减少抓取寄存器指针邻域及按需预取页的 USB/ADB 往返次数，端侧 `read_batch` 协议允许单次请求读取最多 **16 个区间**、总计不超过 **64 KiB（`65536` 字节）**：

- **请求格式**：
  ```json
  {
    "op": "read_batch",
    "ranges": [
      {"addr": "0x7a10001000", "size": 4096},
      {"addr": "0x7a10009000", "size": 4096}
    ],
    "encoding": "base64"
  }
  ```
- **硬协议约束**：
  - `1 <= len(ranges) <= 16`
  - `sum(r.size for r in ranges) <= 65536`（单次 RPC 上限 64 KiB）
  - 单个未映射或不可读区间必须独立标记失败（`{"ok": false, "error": "EFAULT"}`），不得导致整批失败。
- **响应格式**：
  ```json
  {
    "ok": true,
    "results": [
      {"ok": true, "addr": "0x7a10001000", "size": 4096, "base64": "..."},
      {"ok": false, "addr": "0x7a10009000", "size": 0, "error": "unmapped"}
    ]
  }
  ```
- **ADH CLI 桥接策略**：`adh/stdio.py` 在 `read_mem_batch` 中自动排序合并邻近区间，在注入式 `memory_read` 不可用时自动降级到 Mode-0 跨进程 `runtime_diagnostics(action="oop_read")`，且 `list_maps` 同样支持分页 `memory_maps` -> `oop_maps` 自动回退。

#### C. ADH `pull_module` 与 `rpc_call` 映射
- **`pull_module(name)`**：优先命中本地 Android sysroot 缓存（`~/.decrypthub/sysroot/android-api-<N>/`）；未命中时先通过 `list_maps()` 解析真实后备路径（例如将 `/system/lib64/libc.so` 软链解析为 `/apex/com.android.runtime/lib64/bionic/libc.so` 以绕过 `fs_read(mode="artifact")` 的 `O_NOFOLLOW` 限制），再降级至 `POST /api/module/dump`，并对拉回的系统库执行原子本地缓存。
- **`rpc_call(spec)`**：将 `kind="native"` 路由至 `script_eval`（`adh.call`，支持类型化 `bytes`/`cstr`/`outbuf`），将 `kind="java"|"jni"` 路由至 `object_invoke` / `java_call`（自动解码 `$bytesHex` 返回缓冲）。

---

### 3.2 IOSDecryptHub（IDH）设备侧线协议

#### A. 零 QBDI 原生调用 `native_call`

IDH 将 `LiveBridge.rpc_call(kind="native")` 与 `LiveBridge.live_oracle` 直接映射到端侧 **`native_call`** 原语（零 QBDI 开销，支持最多 8 个 ARM64 寄存器参数、十六进制输入/输出缓冲快照、`sret_size` 与 `return_float`）：

- **请求格式**：
  ```json
  {
    "symbol": "sign_vmp",
    "args": [0, 16, 1798300000, 287454020, 0, 0],
    "buffers": [
      {"arg": 0, "hex": "00112233445566778899aabbccddeeff"},
      {"arg": 4, "hex": "70726f62655f64657600"},
      {"arg": 5, "hex": "0000000000000000000000000000000000000000000000000000000000000000"}
    ]
  }
  ```
- **响应格式**（归一化为 `LiveBridge.rpc_call` 契约）：
  ```json
  {
    "ok": true,
    "kind": "native",
    "ret": 0,
    "retvalHex": "0x0",
    "retX1": "0x0",
    "retD0": null,
    "outMemWrites": [
      {"arg": 5, "length": 32, "hex": "<32-byte-afterHex>"}
    ]
  }
  ```
  符合 `^[+-]\[Class selector\]$` 格式的 Objective-C 目标会自动通过 `rpc_call(kind="objc")` 分发。

#### B. Mode-0 无注入跨进程批量读 `oop_memory_read_batch`

在 iOS 上提供 `pid >= 2` 时，`LiveBridge.read_mem_batch` 按每批 **<= 16 区间 / <= 64 KiB 总字节** 调用 **`oop_memory_read_batch`**（基于 Mach VM 跨进程读取，无需向目标 App 注入）；注入模式下则调用 **`read_memory_batch`**：

- **Mode-0 请求**：
  ```json
  {
    "pid": 4321,
    "ranges": [
      {"addr": "0x104000000", "size": 4096},
      {"addr": "0x16bd00000", "size": 16384}
    ]
  }
  ```
- **注入模式请求**（注意字段名严格为 `"address"`）：
  ```json
  {
    "bundleId": "com.example.app",
    "ranges": [
      {"address": "0x104000000", "size": 4096}
    ],
    "encoding": "base64"
  }
  ```
- 二者均返回 `{"results": [{"ok": true, "base64": "..."}, ...]}`；若连接的是旧版守护进程，IDH 桥接层自动标记不支持批量并无缝降级为单区间 `oop_memory_read` / `read_memory`。

#### C. `MH_DYLIB_IN_CACHE` Dyld 共享缓存紧凑重排（`pull_module`）

现代 iOS 的系统动态库位于 dyld shared cache 中，其 Mach-O 头带有 `MH_DYLIB_IN_CACHE`（`0x80000000`）标志，且 `__TEXT`/`__DATA`/`__LINKEDIT` 之间存在数 GB 的稀疏 `fileoff` 空洞。IDH 的 `pull_module`（`pull_image(..., full_macho=True)`）自动将其重排为紧凑的本地独立 thin Mach-O 64 文件：
1. 从在线进程（注入或 Mode-0 `pid >= 2`）读取所有可加载 `LC_SEGMENT_64` 段。
2. 清除 Mach-O 64 头部（偏移 `+24`）中的 `MH_DYLIB_IN_CACHE` 标志位（`flags & ~0x80000000`）。
3. 紧凑拼接各段字节并重映射所有段 `fileoff`、节 `offset` 及 `LC_DYLD_EXPORTS_TRIE` / `LC_SYMTAB` / `LC_DYLD_CHAINED_FIXUPS` 文件偏移，确保 `decrypthub-vmp-core` 的 `load_binary()` 可直接离线无报错加载。

---

## 4. 阶段 4：闭环 Oracle 验真

当你完成 VMP 保护的签名或加密算法逆向并写出干净的还原代码后，请在交付前执行 **100% 逐字节一致性验真**。

### 1. 候选 Python 脚本签名约定

编写独立的 Python 文件（例如 `candidate_sign.py`），导出如下签名的可调用对象：

```python
def sign(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes:
    # 返回原始 bytes，或十六进制字符串均可
    ...
```

> `load_python_candidate()` 也兼容第 4 参数期望 `bytes`（`device_id.encode("utf-8")`）的实现，遇到 `TypeError` 时会自动转换重试。

### 2. 使用默认 ABI 或自定义 `arg_template` 运行 `vmp_verify_oracle`

默认情况下，`vmp_verify_oracle` 按标准 6 参数 C ABI 调用目标符号：
```c
void sign(const uint8_t *payload, size_t len, uint64_t ts, uint64_t nonce, const char *device_id, uint8_t *out);
```

如果目标二进制采用**自定义调用约定**（例如 JNI 函数、`.dhbox` 快照包、伴生动态库或需要 `.init_array`/`JNI_OnLoad` 引导），请通过 `arg_template` 组合占位符（`$payload_ptr`、`$payload_len`、`$ts`、`$nonce`、`$device_id`、`$out_ptr`）与类型化参数对象：

```python
from decrypthub_vmp_core import dispatch_vmp_tool

report = dispatch_vmp_tool(
    "vmp_verify_oracle",
    {
        "binary": "libtarget.so",
        "extra_binaries": ["libhelper.so"],
        "run_init_arrays": True,
        "run_jni_onload": True,
        "symbol": "Java_com_example_Signer_nativeSign",
        "candidate_script": "candidate_sign.py",
        "candidate_func": "sign",
        "out_size": 32,
        "count": 100,
        "seed": 20261227,
        "arg_template": [
            {"type": "jni_env"},
            {"type": "int", "value": 0},
            "$payload_ptr",
            "$payload_len",
            "$ts",
            "$nonce",
            "$device_id",
            "$out_ptr",
        ],
    },
)
assert report["ok"] is True
assert report["parityRate"] == 1.0
```

### 3. 验真非 Python 候选实现（`make_subprocess_candidate`）

如果还原实现由 Go、Rust、C++ 或 Node.js 编写，可用 `make_subprocess_candidate()` 包装为外部可执行候选：

```python
from decrypthub_vmp_core import (
    generate_test_vectors,
    make_subprocess_candidate,
    verify_oracle_parity,
)

candidate_fn = make_subprocess_candidate(["./target/release/sign-cli"])
vectors = generate_test_vectors(100, seed=20261227)
# 子进程从 stdin 接收 JSON {"payloadHex", "ts", "nonce", "deviceId"}
# 并在 stdout 输出 hex 字符串或 {"outputHex": "..."}
res = verify_oracle_parity(candidate_fn, my_emu_oracle, vectors)
```

### 4. 解读验真报告

`verify_oracle_parity()` 返回结构化字典：
- `ok`：仅当主 Unicorn Oracle 及（若启用）二阶真机 Oracle 均达到 **100% 通过** 时为 `True`。
- `passed`、`failed`、`total`、`parityRate`：精确通过数、失败数、总数与 4 位小数通过率。
- `mismatches`：最多保留前 10 条失败样例，包含 `expectedHex`、`actualHex`、`firstDiffByte` 及完整输入向量 `vector`，便于立即定位差异。
- `secondaryOracle`（可选）：独立展示真机二阶 Oracle 的通过数与 `parityRate`。
