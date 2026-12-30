# 宿主集成（`LiveBridge`）与 Oracle 验真指南

[English](../../en/guides/host-integration.md) | **简体中文** · [中文文档索引](../README.md)

本指南面向两类读者：将 `decrypthub-vmp-core` 接入 MCP 网关的宿主维护者（如 **AndroidDecryptHub** 与 **IOSDecryptHub**），以及执行阶段 4 闭环 Oracle 验真的逆向工程师。

---

## 将 `decrypthub-vmp-core` 接入宿主平台

### 1. 按平台隔离注册 MCP 工具

调用 `vmp_tool_definitions()` 时务必显式传入 `platform` 参数，确保宿主仅暴露自身的目标选择字段，绝不把异构平台 Schema 泄漏给 AI Agent：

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

### 2. 通过 `LiveBridge` 注入在线真机能力

`LiveBridge` 是 `decrypthub-vmp-core` 与在线 Android / iOS 设备交互的唯一回调桥：

```python
from decrypthub_vmp_core import LiveBridge, dispatch_vmp_tool

def read_device_mem(va: int, size: int) -> bytes | None:
    # 委托 ADH / IDH 宿主守护进程读内存；不可读或未映射页返回 None
    return host_client.read_memory(session_id, va, size)

def invoke_device_oracle(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes:
    # 委托真机 native_call / java_call / objc_call 执行真机参照计算
    return host_client.call_sign(session_id, payload, ts, nonce, device_id)

bridge = LiveBridge(
    platform="android",           # "android" | "ios" | "generic"
    read_mem=read_device_mem,
    live_oracle=invoke_device_oracle,
)

result = dispatch_vmp_tool(tool_name, arguments, bridge=bridge)
```

### 离线与在线平滑升级矩阵

| 工具 | `bridge=None`（纯离线） | 注入 `read_mem` / `live_oracle`（在线协同） |
| --- | --- | --- |
| `vmp_analyze_binary`、`vmp_disasm`、`vmp_emu_dispatch`、`vmp_emu_diff`、`vmp_analyze_trace`、`vmp_probe_crypto` | 完整离线可用 | 行为一致 |
| `vmp_snapshot_for_emu` | 抛出 `RuntimeError`（依赖 `bridge.read_mem`） | 抓取真机内存生成 `emu_bundle/`（若全部区间读取失败则返回 `ok: false`） |
| `vmp_emu_run` | 基于本地 `binary` 和/或 `bundle` 离线执行 | 解锁 `lazy_live_fetch=True`，按需拉取未映射 4 KiB 页并本地缓存 |
| `vmp_verify_oracle` | 对比本机 Unicorn 仿真 Oracle 验真 | 解锁 `use_live_oracle=True`，叠加真机二阶 Oracle 双重验真 |

---

## 阶段 4：闭环 Oracle 验真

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

如果目标二进制采用**自定义调用约定**（例如 JNI 函数、附加环境指针或参数顺序不同），请通过 `arg_template` 组合占位符（`$payload_ptr`、`$payload_len`、`$ts`、`$nonce`、`$device_id`、`$out_ptr`）与类型化参数对象：

```python
from decrypthub_vmp_core import dispatch_vmp_tool

report = dispatch_vmp_tool(
    "vmp_verify_oracle",
    {
        "binary": "libtarget.so",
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
