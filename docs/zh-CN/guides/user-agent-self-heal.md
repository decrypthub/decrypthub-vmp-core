# 用户侧 AI Agent 自愈、热补丁叠加层与脱敏上报指南

[English](../../en/guides/user-agent-self-heal.md) | **简体中文** · [中文文档索引](../README.md)

在真实 Android / iOS 目标逆向分析中，经常会遇到目标私有的系统调用、自定义 JNI / Objective-C 类或业务专属辅助桩函数。`decrypthub-vmp-core 0.5.0` 提供了一整套**用户侧 AI Agent 自愈闭环**：无需重启常驻 `adh mcp` / `idh mcp` 进程，即可查看运行期诊断、投放崩溃隔离的热加载补丁、安全克隆可编辑源码仓库，并按强制脱敏规范提交上游 Issue / PR。

---

## 1. `dh-vmp` 命令行工具

安装 `decrypthub-vmp-core` 后，除离线 MCP 服务 `decrypthub-vmp-mcp` 外，还会自动注册 `dh-vmp` CLI：

| 子命令 | 核心用途 |
| --- | --- |
| `dh-vmp info [--json]` | 输出 `coreVersion`、`installMethod`（`pip`/`uv`/`pipx`/`editable`）、`nativeBackend` 状态与能力集、Python 路径、`coreSourceDir`、`userPatchDir`、已加载补丁及 `patchErrors`。 |
| `dh-vmp patches list [--json]` | 列出 `~/.decrypthub/vmp-patches/` 下所有已加载补丁及其加载/运行期报错。 |
| `dh-vmp patches init-template <kind> <name> [--force]` | 在 `<patch_dir>/<kind>/<name>.py` 生成最小补丁模板（`kind` 支持 `syscalls`、`jni`、`ios`、`vfs`、`stubs`、`vmp_rules`）。 |
| `dh-vmp patches validate [--json]` | 强制重载并校验全部用户补丁的语法与可加载性（全部通过返回退出码 `0`，有错误返回 `1`）。 |
| `dh-vmp patch list [--json]` | 列出已安装的 AST 安全审计补丁包及内置官方目录（`android-device-profile`、`android-bionic-ext`、`ios-security-cf-ext`）。 |
| `dh-vmp patch audit <path> [--json]` | 对单个 `.py`、目录或 `.zip` 补丁包执行严格失败关闭 AST 静态安全审计（安全返回 `0`，违规返回 `1`）。 |
| `dh-vmp patch install <source> [--force]` | 通过强制 AST 与 SHA-256 校验后，安装内置官方包名、本地目录或 `.zip` 补丁包到 `~/.decrypthub/vmp-patches/packs/`。 |
| `dh-vmp patch uninstall <name>` | 卸载指定已安装补丁包。 |
| `dh-vmp patch export <src_dir> --out <zip> --name <name>` | 审计、计算 SHA-256 清单并将本地补丁目录打包导出为可分享的 `.zip` 补丁包。 |
| `dh-vmp install-dynarmic [--dry-run] [--tag TAG]` | 下载并校验 SHA-256 安装可选 `dh_dynarmic` ARM64 JIT 插件到 `~/.decrypthub/native/`。 |
| `dh-vmp dev-clone [--dir PATH] [--dry-run]` | 克隆 `decrypthub/decrypthub-vmp-core` 并以 PEP 610 可编辑模式安装到当前 Python（`pip install -e "<dir>[dev]"`）。 |
| `dh-vmp report-issue [options]` | 生成严格脱敏的 Markdown GitHub Issue 报告、`gh issue create` 命令及预填网页链接（支持 `--submit` 一键提交）。 |

可通过 `--patch-dir <PATH>` 或环境变量 `DECRYPTHUB_VMP_PATCH_DIR` 覆写默认补丁目录 `~/.decrypthub/vmp-patches/`。

---

## 2. 沙盒隔离热加载补丁叠加层（`~/.decrypthub/vmp-patches/`）

### 目录结构与运行保障

```text
~/.decrypthub/vmp-patches/
├── syscalls/     # @register_syscall(nr, abi="linux"|"darwin")
├── stubs/        # @register_stub("symbol_name")
├── jni/          # @register_jni_mock("com/pkg/Class", "method", sig=...)
├── ios/          # @register_objc_mock("ClassName", "selector:")
├── vfs/          # register_vfs_file("/guest/path", b"..." | callable)
└── vmp_rules/    # @register_vmp_rule("rule_name")
```

核心设计保障（`patch_overlay.py`）：
1. **零重启热加载**：每次仿真执行前，`PatchOverlayManager.reload_if_changed()` 自动比对每个 `.py` 文件的 `(st_mtime_ns, st_size)`。新增、修改或删除补丁文件后，下一次 `vmp_emu_run` 立即生效，**无需重启** `adh mcp`、`idh mcp` 或 `decrypthub-vmp-mcp`。
2. **严格崩溃隔离**：用户补丁中的 `SyntaxError`、`ImportError` 或运行期异常都会被隔离捕获，记录精确的 `file`、`line`、`phase`（`"load"` 或 `"runtime"`）、`hookKind`、`hookName` 与 `traceback` 到 `patchErrors`，并自动回退到内置实现——**绝不拖垮常驻 MCP 进程**。
3. **跨升级持久化**：`~/.decrypthub/vmp-patches/` 位于 Python 虚拟环境之外，`pip` / `uv` / `pipx` 升级包时完全保留用户的本地补环境补丁。
4. **最高优先级**：用户热补丁优先于内置 syscall / stub / JNI / ObjC / VFS 生效；以下划线 `_` 开头的文件（如 `_disabled.py`）会被自动跳过。

### 常见补丁编写示例

#### Linux / Darwin 系统调用覆写（`syscalls/fix_linux_svc_172.py`）

```python
from decrypthub_vmp_core.patch_overlay import register_syscall

@register_syscall(172, abi="linux")  # getpid()
def patch_getpid(wb, args):
    # args = [x0, x1, x2, x3, x4, x5]
    # 返回整数，或返回 (ret_int, out_mem_writes_list) 以参与边界录制
    return 12345
```

#### 原生函数桩覆写（`stubs/fix_vendor_crc.py`）

```python
from unicorn import arm64_const as A
from decrypthub_vmp_core.patch_overlay import register_stub

@register_stub("vendor_fast_crc32")
def stub_vendor_fast_crc32(wb):
    buf_ptr = int(wb.uc.reg_read(A.UC_ARM64_REG_X0))
    length = int(wb.uc.reg_read(A.UC_ARM64_REG_X1))
    data = bytes(wb.uc.mem_read(buf_ptr, min(length, 4096)))
    import zlib
    return zlib.crc32(data) & 0xFFFFFFFF
```

#### Android JNI 方法 Mock（`jni/fix_device_token.py`）

```python
from decrypthub_vmp_core.patch_overlay import register_jni_mock

@register_jni_mock("com/example/security/DeviceInfo", "getToken", sig="()Ljava/lang/String;")
def mock_get_token(wb, target_handle, raw_args):
    return "mock-device-token-001"
```

#### iOS Objective-C Selector Mock（`ios/fix_idfv.py`）

```python
from decrypthub_vmp_core.patch_overlay import register_objc_mock

@register_objc_mock("UIDevice", "identifierForVendor")
def mock_idfv(wb, runtime, receiver_ptr, raw_args):
    return runtime.new_object("NSUUID", "11111111-2222-3333-4444-555555555555")
```

#### VirtualFS 静态文件与动态生成器（`vfs/app_config.py`）

```python
from decrypthub_vmp_core.patch_overlay import register_vfs_file

# 挂载静态文本/字节文件
register_vfs_file("/data/local/tmp/channel.cfg", "channel=release\n")

# 挂载动态生成器（每次 open() 时实时求值）
register_vfs_file("/proc/sys/kernel/random/boot_id", lambda: b"00000000-0000-0000-0000-000000000001\n")
```

保存后立即执行语法与加载自检：

```bash
dh-vmp patches validate
```

### AST 安全审计社区补丁包（`~/.decrypthub/vmp-patches/packs/`）

除散装本地补丁文件外，`decrypthub-vmp-core 0.6.0` 支持安装与分享带清单校验的**社区补丁包**（位于 `~/.decrypthub/vmp-patches/packs/<pack-name>/`），并在 `export`、`install` 及 `PatchOverlayManager` **加载期**全链路强制执行**失败关闭（fail-closed）AST 静态安全审计**（`audit_patch_source` / `audit_patch_path`）：

- **默认拦截项**：白名单外导入（`subprocess`、`socket`、`os`、`ctypes` 及 `decrypthub_vmp_core.patch_overlay` 以外的内部模块）、危险内置函数（`open`、`eval`、`exec`、`__import__`、`compile`）、双下划线沙盒逃逸（`__builtins__`、`__subclasses__`、`getattr(..., "__...")`）、疑似凭据/密钥明文、非 `.py` 附件、Zip 路径穿越及 SHA-256 清单篡改。
- **内置官方高频补丁包**：`android-device-profile`、`android-bionic-ext`、`ios-security-cf-ext`。
- **优先级规则**：`~/.decrypthub/vmp-patches/` 下的用户散装文件始终优先覆盖已安装的社区补丁包。

```bash
dh-vmp patch list
dh-vmp patch install android-bionic-ext
dh-vmp patch export ./my-pack --out ./my-pack.zip --name my-pack --platform android
dh-vmp patch audit ./my-pack.zip
```

---

## 3. 可行动错误诊断与 AI Agent 闭环自愈流程

当 `vmp_emu_run` 发生报错（或显式传入 `include_diagnostics=True`）时，`decrypthub-vmp-core` 会自动附加结构化环境诊断（`collect_runtime_diagnostics()`）与可行动修复提示（`build_actionable_error()`）：

- `errorCategory`：精确分类为 `"unhandled_stub"`、`"unhandled_syscall"`、`"jni_missing_mock"`、`"objc_missing_selector"`、`"unmapped_memory"`、`"patch_error"` 或 `"emulation_error"`。
- `exactSourceFile`：指向核心包对应的源码绝对路径（如 `emu_stubs.py`、`os/android/syscalls.py`、`os/ios/objc.py`）。
- `suggestedPatchPath` 与 `suggestedPatchCode`：直接给出 `~/.decrypthub/vmp-patches/` 下的推荐补丁路径与最小可运行装饰器代码片段。
- `reportIssueCommand`：给出预填命令 `dh-vmp report-issue --include-patches`。

推荐的 AI Agent 自治自愈循环：
1. 调用 `vmp_emu_run(..., include_diagnostics=True)`。
2. 检查返回的 `unhandledStubs`、`patchErrors`、`crashDiagnostics` 或 `actionableError`。
3. 按 `suggestedPatchPath` 落盘最小定向补丁，并运行 `dh-vmp patches validate`。
4. 直接重跑 `vmp_emu_run`（自动热加载生效，无需重启 MCP）。
5. 仅当问题属于核心引擎深层缺陷（如缺失重定位类型或指令解码器缺陷）时，再升级为 `dev-clone` 可编辑开发或脱敏上报上游 Issue。

---

## 4. 可编辑源码开发与防自动升级覆写保护

如需直接修改 `decrypthub-vmp-core` 核心源码并提交上游 PR：

```bash
# 先预览将执行的命令
dh-vmp dev-clone --dry-run

# 克隆并以可编辑模式安装至当前 Python 环境
dh-vmp dev-clone --dir ./decrypthub-vmp-core
```

`pkg_updater.py` 通过解析 PEP 610 `direct_url.json`（`is_package_editable()`）并在 `should_allow_auto_upgrade()` 中强制守护：
- 当检测到 `decrypthub-vmp-core`（或 `android-decrypt-hub` / `ios-decrypt-hub`）处于 **`editable`** 源码开发模式时，自动 PyPI 升级会被**默认拦截**，确保本地未提交修改绝不会被覆盖（仅在显式传入 `force=True` 时放行）。
- 对于常规 `pip`、`uv`、`pipx` 安装，升级流程正常执行，且不会触碰 `~/.decrypthub/vmp-patches/` 中的用户补丁。

---

## 5. 强制脱敏的 GitHub Issue / PR 上报规范

严禁向公开 GitHub Issue 上传任何商业 `.so`/`.dylib` 二进制、`.dhbox` 包、内存 dump、API 密钥、Token 或个人宿主机用户名路径。`dh-vmp report-issue`（底层为 `build_sanitized_issue_report()`）内置强制脱敏门禁：

### 自动隐私与二进制拦截机制
1. **二进制与 Dump 强拒绝（`check_attachment_allowed`）**：严格拒收禁止扩展名（`.so`、`.dylib`、`.dll`、`.exe`、`.bin`、`.dmp`、`.dump`、`.apk`、`.ipa`、`.dex`、`.dhbox`、`.sqlite`、`.db`、`.zip`、`.tar`、`.gz`、`.pcap`、`.har` 等）、超过 **128 KiB** 的文本附件、含 NUL（`\x00`）字节的文件以及可执行/压缩魔数头（`\x7fELF`、Mach-O、`PK\x03\x04`）。
2. **敏感文本自动脱敏（`sanitize_text`）**：自动脱敏 Windows/macOS/Linux 用户目录（`<USER_HOME>`）、JWT（`<REDACTED_JWT>`）、GitHub/OpenAI/AWS/Google Token（`<REDACTED_TOKEN>`）、含 `key/secret/password/cookie/imei/udid/idfa` 的键值对（`<REDACTED_SECRET>`）、UUID（`<REDACTED_UUID>`）、长十六进制串（`>=32` 字符 -> `<REDACTED_HEX>`）及长 Base64 串（`>=44` 字符 -> `<REDACTED_B64>`）。
3. **最小匿名化复现片段**：指令复现窗口强制截断至 **<= 16 条 ARM64 指令**，匿名化高地址 VA（`>= 0x100000`）与 `<symbol>` 名称，并将寄存器快照中的大指针脱敏为低 12 位页内偏移（`<ptr+0xNNN>`）。

### 生成与提交脱敏报告

```bash
# 从保存的 MCP/工作台报错 JSON 生成脱敏 Markdown 报告
dh-vmp report-issue \
  --from-json last_emu_error.json \
  --include-patches \
  --out issue_report.md

# 复核 issue_report.md 内容后，通过 GitHub CLI 直接提交（或打开输出的网页链接）
dh-vmp report-issue \
  --from-json last_emu_error.json \
  --include-patches \
  --include-git-diff \
  --out issue_report.md \
  --submit
```

---

## 相关指南

- [原生加速器（`dh_vmp_native`）、模块化 OS 层与 `.dhbox` v2](./native-accelerator-and-dhbox.md)
- [宿主集成（`LiveBridge v2`）与 Oracle 验真](./host-integration.md)
- [Python API 参考](../reference/python-api.md) · [CONTRIBUTING.md](../../../CONTRIBUTING.md)
