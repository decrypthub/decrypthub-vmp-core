# Security Policy

[English](#reporting-a-vulnerability) · [简体中文](#漏洞报告与安全边界)

## Reporting a Vulnerability

If you discover a security vulnerability in `decrypthub-vmp-core` (for example, path traversal in snapshot/TraceDB handling, unintended host execution, or parser denial-of-service on untrusted binaries), please report it privately via [GitHub Security Advisories](https://github.com/decrypthub/decrypthub-vmp-core/security/advisories/new) rather than opening a public issue.

Please include:
- A minimal reproduction script or sample artifact.
- Affected version (`decrypthub_vmp_core.__version__`) and Python/OS environment.
- Impact assessment and suggested remediation if available.

---

## Execution & Trust Boundaries

`decrypthub-vmp-core` is designed for reverse engineering and security research on untrusted ARM64 binaries and traces. Please observe the following trust boundaries when deploying it in automated or AI-agent workflows:

1. **Offline by default**: When run standalone (`decrypthub-vmp-mcp` or Python API without a `LiveBridge`), the engine makes **zero network connections** and performs no live device RPCs.
2. **Emulation isolation is not an OS sandbox**: Unicorn emulates ARM64 instructions in software with bounded memory regions (`_HEAP_SIZE = 64 MiB`, `_STACK_SIZE = 2 MiB`, bounded `max_insns` budgets) and simulated POSIX/JNI/syscall stubs. However, Unicorn and Capstone are native C libraries running inside the host Python process — treat malformed/adversarial binary inputs accordingly and isolate sensitive workloads in containers or VMs when required.
3. **Candidate verification executes host Python (`vmp_verify_oracle`)**: `load_python_candidate()` imports and executes the specified `candidate_script` in the local Python process, and `make_subprocess_candidate()` runs the configured command. Only pass trusted candidate implementations you authored or audited.
4. **Live-assisted mode (`LiveBridge`)**: When integrated into ADH or IDH, `vmp_snapshot_for_emu`, `lazy_live_fetch`, and `use_live_oracle` delegate memory reads and invocations to the host-provided `LiveBridge` callbacks. Authorization, target scoping, and transport security are enforced by the host platform.
5. **Sensitive artifacts**: Captured `emu_bundle/` directories, JSONL traces, TraceDB exports, and `.dhidx.sqlite` caches may contain extracted cryptographic keys (AES/SM4/ChaCha20) or application memory contents. Store them outside Git repositories and clean up temporary directories after analysis.

---

## 漏洞报告与安全边界

如发现 `decrypthub-vmp-core` 的安全漏洞（例如快照/TraceDB 路径穿越、非预期宿主代码执行或解析畸形二进制导致的拒绝服务），请通过 [GitHub Security Advisories](https://github.com/decrypthub/decrypthub-vmp-core/security/advisories/new) 私密报告，请勿直接公开提交 Issue。

### 使用与部署安全边界

1. **默认完全离线**：独立使用（`decrypthub-vmp-mcp` 或不注入 `LiveBridge` 的 Python API）时，核心库**不发起任何网络连接**，也不会触发真机 RPC。
2. **仿真隔离不等同于操作系统沙箱**：Unicorn 在软件层以受限内存与 `max_insns` 指令预算模拟 ARM64 执行，但 Unicorn/Capstone 底层仍运行在宿主 Python 进程内；处理不可信或恶意样本时请在容器/虚拟机中隔离运行。
3. **Oracle 验真会执行本地候选脚本（`vmp_verify_oracle`）**：`load_python_candidate()` 会在当前 Python 进程导入并执行指定的 `candidate_script`，`make_subprocess_candidate()` 会执行配置的外部命令；仅传入您自己编写或审计过的候选脚本。
4. **在线协同模式（`LiveBridge`）**：接入 ADH / IDH 后，在线快照、按需拉页（Lazy Live-Fetch）与真机 Oracle 均委托宿主回调执行，鉴权与目标隔离由宿主平台负责。
5. **敏感产物保护**：`emu_bundle/` 快照、轨迹 JSONL、TraceDB 导出目录及 `.dhidx.sqlite` 缓存可能包含提取出的密钥或目标进程内存，请勿提交至 Git 仓库并在分析完成后及时清理。
