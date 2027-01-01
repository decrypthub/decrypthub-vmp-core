# User-Side AI Agent Self-Heal, Hot Patch Overlay & Sanitized Reporting Guide

**English** | [简体中文](../../zh-CN/guides/user-agent-self-heal.md) · [English Index](../README.md)

Reverse-engineering real-world Android and iOS targets frequently runs into target-specific syscalls, custom JNI/Objective-C classes, or proprietary native helper stubs. `decrypthub-vmp-core 0.5.0` ships a complete **user-side AI Agent self-heal loop** so users and AI agents can inspect diagnostics, drop crash-isolated hot-reload patches without restarting long-lived `adh mcp` / `idh mcp` servers, safely clone editable checkouts when deep core fixes are needed, and file privacy-sanitized GitHub issues.

---

## 1. The `dh-vmp` CLI

Installing `decrypthub-vmp-core` registers the `dh-vmp` console command alongside `decrypthub-vmp-mcp`:

| Command | Purpose |
| --- | --- |
| `dh-vmp info [--json]` | Print `coreVersion`, `installMethod` (`pip`/`uv`/`pipx`/`editable`), `nativeBackend` status & capabilities, Python executable, `coreSourceDir`, `userPatchDir`, loaded patches, and any `patchErrors`. |
| `dh-vmp patches list [--json]` | List all currently discovered user patches under `~/.decrypthub/vmp-patches/` and any load/runtime errors. |
| `dh-vmp patches init-template <kind> <name> [--force]` | Scaffold a starter Python patch under `<patch_dir>/<kind>/<name>.py` (`kind` in `syscalls`, `jni`, `ios`, `vfs`, `stubs`, `vmp_rules`). |
| `dh-vmp patches validate [--json]` | Force-reload and syntax/load-validate all user patches (returns exit code `0` when valid, `1` when errors exist). |
| `dh-vmp patch list [--json]` | List installed AST-audited community patch packs and the built-in official catalog (`android-device-profile`, `android-bionic-ext`, `ios-security-cf-ext`). |
| `dh-vmp patch audit <path> [--json]` | Run strict fail-closed AST static security audit on a `.py` file, folder, or `.zip` patch pack (returns `0` if safe, `1` if violations found). |
| `dh-vmp patch install <source> [--force]` | Install a built-in official pack name, local folder, or `.zip` archive into `~/.decrypthub/vmp-patches/packs/` after mandatory AST & SHA-256 verification. |
| `dh-vmp patch uninstall <name>` | Remove an installed patch pack. |
| `dh-vmp patch export <src_dir> --out <zip> --name <name>` | Audit, SHA-256 hash, and bundle a local patch folder into a shareable `.zip` patch pack. |
| `dh-vmp install-dynarmic [--dry-run] [--tag TAG]` | Download and SHA-256-verify the optional `dh_dynarmic` ARM64 JIT plugin into `~/.decrypthub/native/`. |
| `dh-vmp dev-clone [--dir PATH] [--dry-run]` | Clone `decrypthub/decrypthub-vmp-core` and install it in PEP 610 editable mode (`pip install -e "<dir>[dev]"`). |
| `dh-vmp report-issue [options]` | Build a strictly sanitized Markdown GitHub issue report, `gh issue create` command, and pre-filled GitHub URL (with optional `--submit`). |

Pass `--patch-dir <PATH>` (or set `DECRYPTHUB_VMP_PATCH_DIR`) to override the default `~/.decrypthub/vmp-patches/` directory.

---

## 2. Sandboxed Hot-Reload Patch Overlay (`~/.decrypthub/vmp-patches/`)

### Directory Layout & Execution Guarantees

```text
~/.decrypthub/vmp-patches/
├── syscalls/     # @register_syscall(nr, abi="linux"|"darwin")
├── stubs/        # @register_stub("symbol_name")
├── jni/          # @register_jni_mock("com/pkg/Class", "method", sig=...)
├── ios/          # @register_objc_mock("ClassName", "selector:")
├── vfs/          # register_vfs_file("/guest/path", b"..." | callable)
└── vmp_rules/    # @register_vmp_rule("rule_name")
```

Key design guarantees (`patch_overlay.py`):
1. **Zero-restart hot reload**: `PatchOverlayManager.reload_if_changed()` tracks each file's `(st_mtime_ns, st_size)` before every emulation run. Adding, editing, or deleting a `.py` file takes effect on the very next `vmp_emu_run` call without restarting `adh mcp`, `idh mcp`, or `decrypthub-vmp-mcp`.
2. **Strict crash isolation**: `SyntaxError`, `ImportError`, and runtime exceptions inside user patches are caught, formatted with exact `file`, `line`, `phase` (`"load"` or `"runtime"`), `hookKind`, `hookName`, and `traceback` into `patchErrors`, and cleanly fall back to built-in handlers — **never crashing the MCP server**.
3. **Preserved across package upgrades**: Because `~/.decrypthub/vmp-patches/` lives outside Python virtualenvs, `pip`, `uv`, and `pipx` upgrades never erase your local environment patches.
4. **Precedence**: User patches run ahead of built-in syscall/stub/JNI/ObjC/VFS defaults. Files starting with `_` (such as `_disabled.py`) are ignored.

### Concrete Patch Examples

#### Linux / Darwin Syscall Override (`syscalls/fix_linux_svc_172.py`)

```python
from decrypthub_vmp_core.patch_overlay import register_syscall

@register_syscall(172, abi="linux")  # getpid()
def patch_getpid(wb, args):
    # args = [x0, x1, x2, x3, x4, x5]
    # Return int, or (ret_int, out_mem_writes_list) for boundary recording
    return 12345
```

#### Native Function Stub (`stubs/fix_vendor_crc.py`)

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

#### Android JNI Method Mock (`jni/fix_device_token.py`)

```python
from decrypthub_vmp_core.patch_overlay import register_jni_mock

@register_jni_mock("com/example/security/DeviceInfo", "getToken", sig="()Ljava/lang/String;")
def mock_get_token(wb, target_handle, raw_args):
    return "mock-device-token-001"
```

#### iOS Objective-C Selector Mock (`ios/fix_idfv.py`)

```python
from decrypthub_vmp_core.patch_overlay import register_objc_mock

@register_objc_mock("UIDevice", "identifierForVendor")
def mock_idfv(wb, runtime, receiver_ptr, raw_args):
    return runtime.new_object("NSUUID", "11111111-2222-3333-4444-555555555555")
```

#### VirtualFS File / Dynamic Generator (`vfs/app_config.py`)

```python
from decrypthub_vmp_core.patch_overlay import register_vfs_file

# Static byte/string mount
register_vfs_file("/data/local/tmp/channel.cfg", "channel=release\n")

# Dynamic byte generator evaluated on open()
register_vfs_file("/proc/sys/kernel/random/boot_id", lambda: b"00000000-0000-0000-0000-000000000001\n")
```

Validate after saving:

```bash
dh-vmp patches validate
```

### AST-Sandboxed Community Patch Packs (`~/.decrypthub/vmp-patches/packs/`)

In addition to loose user files, `decrypthub-vmp-core 0.6.0` supports shareable, checksum-verified **patch packs** installed under `~/.decrypthub/vmp-patches/packs/<pack-name>/` with mandatory **fail-closed AST security auditing** (`audit_patch_source` / `audit_patch_path`) enforced both on `install`/`export` and at `PatchOverlayManager` load time:

- **Blocked by default**: Disallowed imports (`subprocess`, `socket`, `os`, `ctypes`, internal modules outside `decrypthub_vmp_core.patch_overlay`), dangerous builtins (`open`, `eval`, `exec`, `__import__`, `compile`), dunder sandbox escapes (`__builtins__`, `__subclasses__`, `getattr(..., "__...")`), credential/secret strings, non-`.py` files, zip path traversal, and SHA-256 manifest mismatches.
- **Built-in official packs**: `android-device-profile`, `android-bionic-ext`, and `ios-security-cf-ext`.
- **Precedence**: Loose files in `~/.decrypthub/vmp-patches/` always override installed packs.

```bash
dh-vmp patch list
dh-vmp patch install android-bionic-ext
dh-vmp patch export ./my-pack --out ./my-pack.zip --name my-pack --platform android
dh-vmp patch audit ./my-pack.zip
```

---

## 3. Actionable Error Diagnostics & AI Agent Self-Heal Loop

When `vmp_emu_run` fails (or when `include_diagnostics=True` is passed), `decrypthub-vmp-core` attaches structured runtime diagnostics (`collect_runtime_diagnostics()`) and actionable self-heal hints (`build_actionable_error()`):

- `errorCategory`: `"unhandled_stub"`, `"unhandled_syscall"`, `"jni_missing_mock"`, `"objc_missing_selector"`, `"unmapped_memory"`, `"patch_error"`, or `"emulation_error"`.
- `exactSourceFile`: Absolute path to the relevant core source file (e.g., `emu_stubs.py`, `os/android/syscalls.py`, `os/ios/objc.py`).
- `suggestedPatchPath` & `suggestedPatchCode`: Ready-to-write patch path and minimal decorator snippet for `~/.decrypthub/vmp-patches/`.
- `reportIssueCommand`: Pre-filled `dh-vmp report-issue --include-patches` command.

Recommended autonomous Agent loop:
1. Run `vmp_emu_run(..., include_diagnostics=True)`.
2. Inspect `unhandledStubs`, `patchErrors`, `crashDiagnostics`, or `actionableError`.
3. Drop a minimal targeted patch at `suggestedPatchPath` and run `dh-vmp patches validate`.
4. Re-run `vmp_emu_run` immediately (hot-reloads automatically, zero MCP restart).
5. Only if the issue is a deeper core engine bug (e.g., missing relocation type or decoder bug), escalate to an editable dev-clone or file a sanitized upstream issue.

---

## 4. Editable Developer Checkouts & Auto-Upgrade Protection

When you want to hack directly on `decrypthub-vmp-core` source code:

```bash
# Preview commands first
dh-vmp dev-clone --dry-run

# Clone & install editable into the active Python environment
dh-vmp dev-clone --dir ./decrypthub-vmp-core
```

`pkg_updater.py` inspects PEP 610 `direct_url.json` via `is_package_editable()` and enforces `should_allow_auto_upgrade()`:
- If `decrypthub-vmp-core` (or `android-decrypt-hub` / `ios-decrypt-hub`) is installed in **`editable`** mode, automatic PyPI upgrades are **blocked by default** so local source edits are never silently overwritten (pass `force=True` only when intentionally overriding).
- For standard `pip`, `uv`, and `pipx` installs, upgrades run normally while leaving `~/.decrypthub/vmp-patches/` untouched.

---

## 5. Strictly Sanitized GitHub Issue & PR Workflow

Never upload proprietary `.so`/`.dylib` binaries, `.dhbox` archives, memory dumps, API keys, tokens, or personal host paths to public GitHub issues. `dh-vmp report-issue` (`build_sanitized_issue_report()`) enforces strict sanitization automatically:

### Automatic Privacy & Binary Safety Guardrails
1. **Binary & dump hard rejection (`check_attachment_allowed`)**: Refuses attachments with disallowed extensions (`.so`, `.dylib`, `.dll`, `.exe`, `.bin`, `.dmp`, `.dump`, `.apk`, `.ipa`, `.dex`, `.dhbox`, `.sqlite`, `.db`, `.zip`, `.tar`, `.gz`, `.pcap`, `.har`, etc.), files larger than **128 KiB**, files containing NUL (`\x00`) bytes, or executable/archive magic headers (`\x7fELF`, Mach-O, `PK\x03\x04`).
2. **Automatic text redaction (`sanitize_text`)**: Redacts Windows/macOS/Linux user home paths (`<USER_HOME>`), JWTs (`<REDACTED_JWT>`), GitHub/OpenAI/AWS/Google tokens (`<REDACTED_TOKEN>`), key/secret/password/cookie/IMEI/UDID/IDFA key-value pairs (`<REDACTED_SECRET>`), UUIDs (`<REDACTED_UUID>`), long hex blobs (`>=32` hex chars -> `<REDACTED_HEX>`), and long Base64 blobs (`>=44` chars -> `<REDACTED_B64>`).
3. **Minimal anonymized repro**: Caps instruction repro snippets at **<= 16 ARM64 words**, anonymizes high VAs (`>= 0x100000`) and `<symbol>` annotations, and masks large heap/image pointers in register snapshots to their low 12 page-offset bits (`<ptr+0xNNN>`).

### Generating & Submitting a Sanitized Report

```bash
# Generate a sanitized Markdown report from a saved MCP/workbench JSON output
dh-vmp report-issue \
  --from-json last_emu_error.json \
  --include-patches \
  --out issue_report.md

# Review issue_report.md, then submit via GitHub CLI (or open the printed GitHub Web URL)
dh-vmp report-issue \
  --from-json last_emu_error.json \
  --include-patches \
  --include-git-diff \
  --out issue_report.md \
  --submit
```

---

## Related Guides

- [Native Accelerator (`dh_vmp_native`), Modular OS Layer & `.dhbox` v2](./native-accelerator-and-dhbox.md)
- [Host Integration (`LiveBridge v2`) & Oracle Verification](./host-integration.md)
- [Python API Reference](../reference/python-api.md) · [CONTRIBUTING.md](../../../CONTRIBUTING.md)
