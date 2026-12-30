# 安装与快速开始

[English](../../en/getting-started/quickstart.md) | **简体中文** · [中文文档索引](../README.md)

本指南帮助你在 5 分钟内完成安装，并跑通第一次静态 VMP 体检、Unicorn ARM64 混合仿真与独立离线 MCP 会话。

---

## 环境要求

- **Python**：`>= 3.10`（CI 已覆盖 Linux Python 3.10 / 3.12 / 3.13 与 Windows Python 3.12）。
- **核心运行依赖**（安装本包时自动拉取）：
  - `capstone>=5.0` — ARM64 反汇编引擎
  - `unicorn>=2.0.1` — ARM64 CPU 仿真引擎（启用 `UC_CPU_ARM64_MAX`）
  - `pyelftools>=0.31` — ELF64 解析与元数据检查

---

## 安装方式

### 从 PyPI 安装（推荐普通用户）

```bash
pip install decrypthub-vmp-core
```

验证安装版本与导出工具数量：

```bash
python -c "import decrypthub_vmp_core as v; print(v.__version__, len(v.VMP_TOOL_NAMES))"
```

### 本地可编辑安装（推荐贡献者或同机联调 ADH / IDH）

```bash
git clone https://github.com/decrypthub/decrypthub-vmp-core.git
cd decrypthub-vmp-core
python -m pip install -e ".[dev]"
```

---

## 独立离线 MCP 服务

`decrypthub-vmp-core` 内置独立的 JSON-RPC stdio MCP 服务入口 `decrypthub-vmp-mcp`（对应 `decrypthub_vmp_core.stdio_server:serve_stdio`）。无需连接 Android 或 iOS 真机守护进程，即可在纯离线环境下提供全部 9 项 `vmp_*` 工具。

### 客户端配置（Claude Desktop / Claude Code / Cursor）

```json
{
  "mcpServers": {
    "decrypthub-vmp": {
      "command": "decrypthub-vmp-mcp"
    }
  }
}
```

如需指定虚拟环境内的 Python 解释器，可改用模块启动方式：

```json
{
  "mcpServers": {
    "decrypthub-vmp": {
      "command": "/path/to/.venv/bin/python",
      "args": ["-m", "decrypthub_vmp_core.stdio_server"]
    }
  }
}
```

### 推荐的 5 步 AI Agent 闭环工作流

当 AI Agent 接入 `decrypthub-vmp-mcp` 时，服务端的 `initialize` 指令会引导其遵循以下 5 步工作流：

1. **静态体检**：对本地 `.so` 或 Mach-O 调用 `vmp_analyze_binary`，快速盘点符号、`x30` 内联跳表、`br xN` 分发器、直接系统调用、加密常量与白盒 LUT 区间。
2. **定点检视**：调用 `vmp_disasm`（`disasm` / `bytes` / `symbols` / `strings`）阅读带注释的 ARM64 代码、已重定位的 `.data.rel.ro` 跳表和字符串。
3. **快速动态探测**：优先使用高频迭代的动态探测——`vmp_emu_run`（配合零额外开销 `hook_pcs` 断点与指针解引用）、`vmp_emu_dispatch`（Opcode 映射表探测）、`vmp_emu_diff` 和 `vmp_probe_crypto`——而非人肉推导大段混淆汇编。
4. **轨迹折叠与反虚拟化**：调用 `vmp_analyze_trace`（`vmp` / `profile` / `lift` / `slice` / `diff` / `export_tracedb`）还原 VM 架构骨架、虚拟 CFG、伪 C 与化简后的 SSA/MBA 表达式。
5. **闭环 Oracle 验真**：编写干净的候选 Python 还原算法，使用 `vmp_verify_oracle` 对 100+ 组随机向量做逐字节 100% 一致性验真。

---

## 首个 Python SDK 完整示例

### 1. 静态二进制体检

```python
from decrypthub_vmp_core import analyze_binary_vmp

report = analyze_binary_vmp("path/to/libtarget.so", use_cache=True)
print("格式:", report["format"])
print("x30 分发器数量:", len(report["x30Dispatchers"]))
print("间接跳转分发器:", len(report["indirectBranches"]))
print("白盒 LUT 候选:", len(report["whiteboxCandidates"]))
```

开启 `use_cache=True` 后，会在目标同级目录原子写入 `<binary>.dhidx.sqlite` 索引缓存（按文件大小、修改时间与摘要失效），二次分析可在毫秒级返回。

### 2. Unicorn 仿真执行并捕获瞬态密钥

```python
from decrypthub_vmp_core import Arm64EmuWorkbench

wb = Arm64EmuWorkbench("path/to/libtarget.so", tracer_pid=0, fixed_time_sec=1798300000)

payload_ptr = wb.alloc_bytes(b"0123456789abcdef")
dev_ptr = wb.alloc_cstr("device_001")
out_ptr = wb.alloc_bytes(b"\x00" * 32)

res = wb.run_call(
    "sign_vmp",
    [payload_ptr, 16, 1798300000, 0x11223344, dev_ptr, out_ptr],
    max_insns=10_000_000,
    trace_mode="dispatcher",
    scan_aes_schedules=True,
)

sig = bytes(wb.uc.mem_read(out_ptr, 32))
print("执行完成:", res["completed"], "输出签名:", sig.hex())
print("捕获的密钥扩展:", res.get("aesKeySchedules", []))
```

### 3. 识别 VM 架构骨架并导出 TraceDB

```python
from decrypthub_vmp_core import export_tracedb, profile_vm_architecture

profile = profile_vm_architecture(res["traceRows"], binary_path="path/to/libtarget.so")
print("主分发器:", profile.get("primaryDispatcher"))
print(profile.get("virtualPseudoC", ""))

db = export_tracedb(res["traceRows"], out_dir="out/tracedb_run1", module_base=wb.image_slide)
print("IDA 脚本:", db["files"]["idaScript"])
print("Ghidra 脚本:", db["files"]["ghidraScript"])
```

### 4. 对候选实现执行闭环 Oracle 验真

```python
from decrypthub_vmp_core import dispatch_vmp_tool

result = dispatch_vmp_tool(
    "vmp_verify_oracle",
    {
        "binary": "path/to/libtarget.so",
        "symbol": "sign_vmp",
        "candidate_script": "candidate_sign.py",
        "candidate_func": "sign",
        "count": 100,
        "out_size": 32,
    },
)
print("验真通过率:", result["passed"], "/", result["total"], f"({result['parityRate'] * 100:.2f}%)")
```

---

## 下一步阅读

- 深入理解 18 模块分层设计：[系统架构与 18 模块地图](../architecture/overview.md)
- 掌握快照、运行时桩与 `hook_pcs` 技巧：[静态分析与混合仿真](../guides/static-and-emulation.md)
- 查阅 9 项 MCP 工具完整参数：[MCP 工具完整参考](../reference/mcp-tools.md)
