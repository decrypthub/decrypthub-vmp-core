"""Sandboxed Hot-Reload User Patch Overlay (`~/.decrypthub/vmp-patches/`).

Allows users and AI agents to drop small Python patch files under:
  ~/.decrypthub/vmp-patches/
    syscalls/   # @register_syscall(nr, abi="linux"|"darwin")
    jni/        # @register_jni_mock("com/foo/Bar", "getToken")
    ios/        # @register_objc_mock("UIDevice", "identifierForVendor")
    vfs/        # register_vfs_file("/data/local/tmp/cfg.json", b"{}")
    stubs/      # @register_stub("my_native_helper")
    vmp_rules/  # @register_vmp_rule("custom_dispatcher")

Design guarantees:
- Hot-reload by file mtime/size before every emulation run — zero MCP server restart needed.
- Strict crash isolation: `SyntaxError`, `ImportError`, and runtime exceptions inside user
  patches are caught, recorded with exact file/line/traceback into `patchErrors`, and fall
  back cleanly so long-lived `adh mcp` / `idh mcp` processes NEVER crash.
"""
from __future__ import annotations

import os
import re
import threading
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

PATCH_KINDS: tuple[str, ...] = ("syscalls", "jni", "ios", "vfs", "stubs", "vmp_rules")

_THREAD_STATE = threading.local()
_MANAGERS_LOCK = threading.Lock()
_MANAGERS: dict[str, "PatchOverlayManager"] = {}


def default_patch_dir() -> Path:
    env_dir = os.environ.get("DECRYPTHUB_VMP_PATCH_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.home() / ".decrypthub" / "vmp-patches").resolve()


@dataclass
class _PatchFileBundle:
    path: str
    mtime_ns: int
    size: int
    syscalls: dict[tuple[str, int], Callable[..., Any]] = field(default_factory=dict)
    stubs: dict[str, Callable[..., Any] | dict[str, Any]] = field(default_factory=dict)
    jni_mocks: dict[tuple[str, str, str | None], Callable[..., Any] | Any] = field(default_factory=dict)
    objc_mocks: dict[tuple[str, str], Callable[..., Any] | Any] = field(default_factory=dict)
    vfs_files: dict[str, bytes | Callable[[], bytes]] = field(default_factory=dict)
    vmp_rules: dict[str, Any] = field(default_factory=dict)

    def hook_summary(self) -> dict[str, Any]:
        return {
            "file": self.path,
            "syscalls": [f"{abi}:{nr}" for (abi, nr) in sorted(self.syscalls)],
            "stubs": sorted(self.stubs),
            "jniMocks": [f"{c}.{m}{s or ''}" for (c, m, s) in sorted(self.jni_mocks, key=lambda k: (k[0], k[1], k[2] or ""))],
            "objcMocks": [f"[{c} {s}]" for (c, s) in sorted(self.objc_mocks)],
            "vfsFiles": sorted(self.vfs_files),
            "vmpRules": sorted(self.vmp_rules),
        }


def _active_bundle() -> _PatchFileBundle:
    bundle = getattr(_THREAD_STATE, "bundle", None)
    if bundle is None:
        raise RuntimeError(
            "Patch registration helpers must be called while loading a patch file through PatchOverlayManager."
        )
    return bundle


def register_syscall(
    nr: int,
    handler: Callable[..., Any] | None = None,
    *,
    abi: str = "linux",
) -> Callable[..., Any]:
    """Register a custom Linux (`svc #0`) or Darwin (`svc #0x80`) syscall handler.

    Handler signature: `handler(wb, args)` where `args` is `[x0, x1, x2, x3, x4, x5]`,
    returning an integer return value (or `(ret_int, out_mem_writes_list)`).
    """
    norm_abi = (abi or "linux").strip().lower()
    if norm_abi not in {"linux", "darwin"}:
        raise ValueError(f"Unsupported syscall abi: {abi!r}")

    def _decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        _active_bundle().syscalls[(norm_abi, int(nr))] = fn
        return fn

    if handler is not None:
        return _decorator(handler)
    return _decorator


def register_stub(
    name: str,
    handler: Callable[..., Any] | dict[str, Any] | None = None,
) -> Any:
    """Register or override a native function stub by symbol name (e.g. `my_helper`).

    `handler` may be a callable `fn(wb) -> int | str | bytes | None` or a declarative spec dict.
    """
    sym = str(name).strip()
    if not sym:
        raise ValueError("stub symbol name must not be empty")

    def _decorator(fn: Callable[..., Any] | dict[str, Any]) -> Any:
        _active_bundle().stubs[sym] = fn
        return fn

    if handler is not None:
        return _decorator(handler)
    return _decorator


def register_jni_mock(
    cls: str,
    method: str,
    handler: Any = None,
    *,
    sig: str | None = None,
) -> Any:
    """Register a Java class/method JNI mock (callable `fn(wb, target_h, args)` or constant value)."""
    key = (str(cls).strip(), str(method).strip(), str(sig).strip() if sig else None)

    def _decorator(fn: Any) -> Any:
        _active_bundle().jni_mocks[key] = fn
        return fn

    if handler is not None:
        return _decorator(handler)
    return _decorator


def register_objc_mock(
    cls: str,
    selector: str,
    handler: Any = None,
) -> Any:
    """Register an Objective-C `[Class selector]` mock (callable `fn(wb, runtime, recv, args)` or constant)."""
    key = (str(cls).strip(), str(selector).strip())

    def _decorator(fn: Any) -> Any:
        _active_bundle().objc_mocks[key] = fn
        return fn

    if handler is not None:
        return _decorator(handler)
    return _decorator


def register_vfs_file(
    guest_path: str,
    content: bytes | str | Callable[[], bytes],
) -> None:
    """Mount a static byte/string file or dynamic generator into `VirtualFS`."""
    val: bytes | Callable[[], bytes]
    if callable(content):
        val = content
    elif isinstance(content, str):
        val = content.encode("utf-8")
    elif isinstance(content, (bytes, bytearray)):
        val = bytes(content)
    else:
        raise TypeError("register_vfs_file content must be bytes, str, or callable")
    _active_bundle().vfs_files[str(guest_path)] = val


def register_vmp_rule(name: str, rule: Any = None) -> Any:
    """Register a custom VMP analysis/deobfuscation heuristic rule."""
    key = str(name).strip()

    def _decorator(obj: Any) -> Any:
        _active_bundle().vmp_rules[key] = obj
        return obj

    if rule is not None:
        return _decorator(rule)
    return _decorator


def _format_patch_error(
    file_path: str,
    exc: BaseException,
    *,
    phase: str,
    hook_kind: str | None = None,
    hook_name: str | None = None,
) -> dict[str, Any]:
    line_no: int | None = None
    offset: int | None = None
    if isinstance(exc, SyntaxError):
        line_no = exc.lineno
        offset = exc.offset
    else:
        tb = exc.__traceback__
        while tb is not None:
            if tb.tb_frame.f_code.co_filename == file_path:
                line_no = tb.tb_lineno
            tb = tb.tb_next
    err: dict[str, Any] = {
        "file": file_path,
        "phase": phase,
        "errorType": type(exc).__name__,
        "message": str(exc),
        "line": line_no,
        "traceback": "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))[-2000:],
    }
    if offset is not None:
        err["offset"] = offset
    if hook_kind:
        err["hookKind"] = hook_kind
    if hook_name:
        err["hookName"] = hook_name
    return err


class PatchOverlayManager:
    """Manages hot-reloading and crash-isolated execution of user patch files."""

    def __init__(self, patch_dir: str | Path | None = None) -> None:
        self.patch_dir = Path(patch_dir).expanduser().resolve() if patch_dir else default_patch_dir()
        self._lock = threading.RLock()
        self._bundles: dict[str, _PatchFileBundle] = {}
        self._load_errors: dict[str, dict[str, Any]] = {}
        self._runtime_errors: list[dict[str, Any]] = []
        self._file_sigs: dict[str, tuple[int, int]] = {}

        # Merged lookup tables rebuilt on change: value is (file_path, handler)
        self._syscalls: dict[tuple[str, int], tuple[str, Callable[..., Any]]] = {}
        self._stubs: dict[str, tuple[str, Callable[..., Any] | dict[str, Any]]] = {}
        self._jni_mocks: dict[tuple[str, str, str | None], tuple[str, Any]] = {}
        self._objc_mocks: dict[tuple[str, str], tuple[str, Any]] = {}
        self._vfs_files: dict[str, tuple[str, bytes | Callable[[], bytes]]] = {}
        self._vmp_rules: dict[str, tuple[str, Any]] = {}

    def _packs_root(self) -> Path:
        return (self.patch_dir / "packs").resolve()

    def _is_pack_file(self, path: Path) -> bool:
        try:
            path.resolve().relative_to(self._packs_root())
            return True
        except ValueError:
            return False

    def _discover_patch_files(self) -> list[Path]:
        if not self.patch_dir.is_dir():
            return []
        found: list[Path] = []
        # 1. Installed patch packs under `<patch_dir>/packs/<pack_name>/` (lower precedence)
        packs_dir = self.patch_dir / "packs"
        if packs_dir.is_dir():
            for pack in sorted(p for p in packs_dir.iterdir() if p.is_dir() and not p.name.startswith("_")):
                for kind in PATCH_KINDS:
                    sub = pack / kind
                    if sub.is_dir():
                        found.extend(sorted(p for p in sub.glob("*.py") if not p.name.startswith("_")))
                found.extend(sorted(p for p in pack.glob("*.py") if not p.name.startswith("_")))
        # 2. User loose patch files under `<patch_dir>/` (higher precedence — override installed packs)
        for kind in PATCH_KINDS:
            sub = self.patch_dir / kind
            if sub.is_dir():
                found.extend(sorted(p for p in sub.glob("*.py") if not p.name.startswith("_")))
        found.extend(sorted(p for p in self.patch_dir.glob("*.py") if not p.name.startswith("_")))
        return found

    def _rebuild_indices(self) -> None:
        self._syscalls.clear()
        self._stubs.clear()
        self._jni_mocks.clear()
        self._objc_mocks.clear()
        self._vfs_files.clear()
        self._vmp_rules.clear()
        ordered = sorted(
            self._bundles,
            key=lambda fp: (0 if self._is_pack_file(Path(fp)) else 1, fp),
        )
        for fpath in ordered:
            b = self._bundles[fpath]
            for k, v in b.syscalls.items():
                self._syscalls[k] = (fpath, v)
            for k, v in b.stubs.items():
                self._stubs[k] = (fpath, v)
            for k, v in b.jni_mocks.items():
                self._jni_mocks[k] = (fpath, v)
            for k, v in b.objc_mocks.items():
                self._objc_mocks[k] = (fpath, v)
            for k, v in b.vfs_files.items():
                self._vfs_files[k] = (fpath, v)
            for k, v in b.vmp_rules.items():
                self._vmp_rules[k] = (fpath, v)

    def _load_one_file(self, path: Path, sig: tuple[int, int]) -> None:
        fpath = str(path.resolve())
        bundle = _PatchFileBundle(path=fpath, mtime_ns=sig[0], size=sig[1])
        prev_bundle = getattr(_THREAD_STATE, "bundle", None)
        _THREAD_STATE.bundle = bundle
        try:
            src = path.read_text(encoding="utf-8")
            if self._is_pack_file(path):
                from .patch_registry import audit_patch_source

                audit = audit_patch_source(src, filename=fpath)
                if not audit["safe"]:
                    summary = "; ".join(
                        f"L{f.get('line', 1)} [{f.get('rule')}]: {f.get('detail')}"
                        for f in audit.get("findings", [])[:5]
                    )
                    raise PermissionError(f"Sandboxed patch pack AST security audit failed: {summary}")
            code = compile(src, fpath, "exec")
            ns: dict[str, Any] = {
                "__name__": f"decrypthub_user_patch_{path.stem}",
                "__file__": fpath,
                "__package__": None,
                "register_syscall": register_syscall,
                "register_stub": register_stub,
                "register_jni_mock": register_jni_mock,
                "register_objc_mock": register_objc_mock,
                "register_vfs_file": register_vfs_file,
                "register_vmp_rule": register_vmp_rule,
            }
            exec(code, ns, ns)  # noqa: S102 - intentionally loading user-authored local patches in isolated ns
        except (KeyboardInterrupt, SystemExit):
            raise
        except BaseException as exc:  # noqa: BLE001
            self._load_errors[fpath] = _format_patch_error(fpath, exc, phase="load")
            self._bundles.pop(fpath, None)
        else:
            self._load_errors.pop(fpath, None)
            self._bundles[fpath] = bundle
        finally:
            _THREAD_STATE.bundle = prev_bundle

    def reload_if_changed(self, *, force: bool = False) -> bool:
        """Scan `patch_dir`, hot-reloading any added/modified/deleted `.py` patch files."""
        with self._lock:
            files = self._discover_patch_files()
            cur_sigs: dict[str, tuple[int, int]] = {}
            for p in files:
                try:
                    st = p.stat()
                    cur_sigs[str(p.resolve())] = (st.st_mtime_ns, st.st_size)
                except OSError:
                    continue

            changed = force or (set(cur_sigs) != set(self._file_sigs))
            # Remove deleted files
            for removed in list(self._file_sigs):
                if removed not in cur_sigs:
                    self._file_sigs.pop(removed, None)
                    self._bundles.pop(removed, None)
                    self._load_errors.pop(removed, None)
                    changed = True

            # Load new or modified files
            for p in files:
                fpath = str(p.resolve())
                sig = cur_sigs.get(fpath)
                if sig is None:
                    continue
                if force or self._file_sigs.get(fpath) != sig:
                    self._file_sigs[fpath] = sig
                    self._load_one_file(p, sig)
                    changed = True

            if changed:
                self._rebuild_indices()
            return changed

    def clear_runtime_errors(self) -> None:
        with self._lock:
            self._runtime_errors.clear()

    def get_errors(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._load_errors.values()) + list(self._runtime_errors)

    def list_loaded_patches(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._bundles[k].hook_summary() for k in sorted(self._bundles)]

    def has_stub(self, name: str) -> bool:
        with self._lock:
            base = name.split("@", 1)[0]
            return name in self._stubs or base in self._stubs or (base.startswith("_") and base[1:] in self._stubs)

    def get_stub_names(self) -> list[str]:
        with self._lock:
            return sorted(self._stubs)

    def get_stub_entry(self, name: str) -> tuple[str, Callable[..., Any] | dict[str, Any]] | None:
        with self._lock:
            if name in self._stubs:
                return self._stubs[name]
            base = name.split("@", 1)[0]
            if base in self._stubs:
                return self._stubs[base]
            if base.startswith("_") and base[1:] in self._stubs:
                return self._stubs[base[1:]]
            return None

    def invoke_syscall(
        self,
        abi: str,
        nr: int,
        wb: Any,
        args: list[int],
    ) -> tuple[bool, Any]:
        with self._lock:
            entry = self._syscalls.get((abi.lower(), int(nr)))
        if entry is None:
            return False, None
        fpath, fn = entry
        try:
            return True, fn(wb, args)
        except Exception as exc:  # noqa: BLE001
            err = _format_patch_error(fpath, exc, phase="runtime", hook_kind="syscall", hook_name=f"{abi}:{nr}")
            with self._lock:
                if len(self._runtime_errors) < 64:
                    self._runtime_errors.append(err)
            if hasattr(wb, "patch_errors"):
                wb.patch_errors.append(err)
            return False, None

    def invoke_stub(self, name: str, wb: Any) -> tuple[bool, Any]:
        entry = self.get_stub_entry(name)
        if entry is None:
            return False, None
        fpath, handler = entry
        try:
            if isinstance(handler, dict):
                return True, handler
            return True, handler(wb)
        except Exception as exc:  # noqa: BLE001
            err = _format_patch_error(fpath, exc, phase="runtime", hook_kind="stub", hook_name=name)
            with self._lock:
                if len(self._runtime_errors) < 64:
                    self._runtime_errors.append(err)
            if hasattr(wb, "patch_errors"):
                wb.patch_errors.append(err)
            return False, None

    def invoke_jni_mock(
        self,
        cls: str,
        method: str,
        sig: str | None,
        wb: Any,
        target_h: int,
        raw_args: list[int],
    ) -> tuple[bool, Any]:
        with self._lock:
            entry = (
                self._jni_mocks.get((cls, method, sig))
                or self._jni_mocks.get((cls, method, None))
                or self._jni_mocks.get(("*", method, sig))
                or self._jni_mocks.get(("*", method, None))
            )
        if entry is None:
            return False, None
        fpath, handler = entry
        try:
            if callable(handler):
                return True, handler(wb, target_h, raw_args)
            return True, handler
        except Exception as exc:  # noqa: BLE001
            err = _format_patch_error(fpath, exc, phase="runtime", hook_kind="jni", hook_name=f"{cls}.{method}")
            with self._lock:
                if len(self._runtime_errors) < 64:
                    self._runtime_errors.append(err)
            if hasattr(wb, "patch_errors"):
                wb.patch_errors.append(err)
            return False, None

    def invoke_objc_mock(
        self,
        cls: str,
        selector: str,
        wb: Any,
        runtime: Any,
        receiver_ptr: int,
        raw_args: list[int],
    ) -> tuple[bool, Any]:
        with self._lock:
            entry = (
                self._objc_mocks.get((cls, selector))
                or self._objc_mocks.get(("*", selector))
            )
        if entry is None:
            return False, None
        fpath, handler = entry
        try:
            if callable(handler):
                return True, handler(wb, runtime, receiver_ptr, raw_args)
            return True, handler
        except Exception as exc:  # noqa: BLE001
            err = _format_patch_error(fpath, exc, phase="runtime", hook_kind="ios", hook_name=f"[{cls} {selector}]")
            with self._lock:
                if len(self._runtime_errors) < 64:
                    self._runtime_errors.append(err)
            if hasattr(wb, "patch_errors"):
                wb.patch_errors.append(err)
            return False, None

    def apply_vfs_overlays(self, vfs: Any) -> int:
        applied = 0
        with self._lock:
            items = list(self._vfs_files.items())
        for gpath, (fpath, val) in items:
            try:
                if callable(val):
                    def _safe_gen(_fn: Callable[[], bytes] = val, _fp: str = fpath, _gp: str = gpath) -> bytes:
                        try:
                            out = _fn()
                            return out.encode("utf-8") if isinstance(out, str) else bytes(out)
                        except Exception as exc:  # noqa: BLE001
                            err = _format_patch_error(_fp, exc, phase="runtime", hook_kind="vfs", hook_name=_gp)
                            with self._lock:
                                if len(self._runtime_errors) < 64:
                                    self._runtime_errors.append(err)
                            return b""
                    vfs.mount_dynamic(gpath, _safe_gen)
                else:
                    vfs.mount_file(gpath, val)
                applied += 1
            except Exception as exc:  # noqa: BLE001
                err = _format_patch_error(fpath, exc, phase="runtime", hook_kind="vfs", hook_name=gpath)
                with self._lock:
                    if len(self._runtime_errors) < 64:
                        self._runtime_errors.append(err)
        return applied

    def get_vmp_rules(self) -> dict[str, Any]:
        with self._lock:
            return {k: v for k, (_, v) in self._vmp_rules.items()}

    def validate(self) -> dict[str, Any]:
        self.clear_runtime_errors()
        self.reload_if_changed(force=True)
        errs = self.get_errors()
        return {
            "patchDir": str(self.patch_dir),
            "valid": len(errs) == 0,
            "loadedPatches": self.list_loaded_patches(),
            "patchErrors": errs,
        }

    def init_template(self, kind: str, name: str, *, overwrite: bool = False) -> Path:
        k = (kind or "").strip().lower()
        if k not in PATCH_KINDS:
            raise ValueError(f"Unsupported patch kind {kind!r}; expected one of {', '.join(PATCH_KINDS)}")
        safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", name.strip()).strip("._") or "custom_patch"
        if not safe_name.endswith(".py"):
            safe_name += ".py"
        target_dir = self.patch_dir / k
        target_dir.mkdir(parents=True, exist_ok=True)
        out_path = target_dir / safe_name
        if out_path.exists() and not overwrite:
            raise FileExistsError(f"Patch template already exists: {out_path}")

        stem = Path(safe_name).stem
        templates: dict[str, str] = {
            "syscalls": (
                f'"""Custom ARM64 syscall patch: {stem}."""\n'
                "from decrypthub_vmp_core.patch_overlay import register_syscall\n\n"
                "# Example: override Linux ARM64 syscall 172 (getpid)\n"
                "@register_syscall(172, abi=\"linux\")\n"
                f"def patch_{stem}(wb, args):\n"
                "    # args = [x0, x1, x2, x3, x4, x5]\n"
                "    return 12345\n"
            ),
            "stubs": (
                f'"""Custom native function stub patch: {stem}."""\n'
                "from decrypthub_vmp_core.patch_overlay import register_stub\n\n"
                f'@register_stub("{stem}")\n'
                f"def stub_{stem}(wb):\n"
                "    # Read ARM64 args via wb.uc.reg_read(...), return int/str/bytes\n"
                "    return 0\n"
            ),
            "jni": (
                f'"""Custom Android JNI mock patch: {stem}."""\n'
                "from decrypthub_vmp_core.patch_overlay import register_jni_mock\n\n"
                f'@register_jni_mock("com/example/App", "{stem}")\n'
                f"def mock_{stem}(wb, target_handle, raw_args):\n"
                '    return "mock_value"\n'
            ),
            "ios": (
                f'"""Custom iOS Objective-C selector mock patch: {stem}."""\n'
                "from decrypthub_vmp_core.patch_overlay import register_objc_mock\n\n"
                f'@register_objc_mock("UIDevice", "{stem}")\n'
                f"def mock_{stem}(wb, runtime, receiver_ptr, raw_args):\n"
                '    return "mock_ios_value"\n'
            ),
            "vfs": (
                f'"""Custom VirtualFS file overlay: {stem}."""\n'
                "from decrypthub_vmp_core.patch_overlay import register_vfs_file\n\n"
                f'register_vfs_file("/data/local/tmp/{stem}.txt", "custom-overlay-content\\n")\n'
            ),
            "vmp_rules": (
                f'"""Custom VMP analysis rule: {stem}."""\n'
                "from decrypthub_vmp_core.patch_overlay import register_vmp_rule\n\n"
                f'@register_vmp_rule("{stem}")\n'
                f"def rule_{stem}(context):\n"
                "    return context\n"
            ),
        }
        out_path.write_text(templates[k], encoding="utf-8")
        return out_path


def get_default_overlay(patch_dir: str | Path | None = None) -> PatchOverlayManager:
    """Return a cached `PatchOverlayManager` for `patch_dir` (or the env/home default)."""
    resolved = str((Path(patch_dir).expanduser().resolve() if patch_dir else default_patch_dir()))
    with _MANAGERS_LOCK:
        mgr = _MANAGERS.get(resolved)
        if mgr is None:
            mgr = PatchOverlayManager(resolved)
            _MANAGERS[resolved] = mgr
        return mgr


__all__ = [
    "PATCH_KINDS",
    "PatchOverlayManager",
    "default_patch_dir",
    "get_default_overlay",
    "register_jni_mock",
    "register_objc_mock",
    "register_stub",
    "register_syscall",
    "register_vfs_file",
    "register_vmp_rule",
]
