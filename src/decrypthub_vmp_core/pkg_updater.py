"""Shared dual-package PyPI/mirror self-update and MCP version-skew helper for ADH and IDH CLIs.

Solves two cross-repo maintenance gaps in one zero-dependency module:
1. Sub-dependency lag: upgrading `android-decrypt-hub` or `ios-decrypt-hub` alone under `pip`
   (`only-if-needed`), `uv tool upgrade`, or `pipx upgrade` will NOT pull a newly published
   `decrypthub-vmp-core` release unless both packages are checked and upgraded together.
2. Mirror resilience & MCP visibility: supports PyPI JSON API with automatic fallback to PEP 503/691
   mirrors (e.g., Tsinghua / Aliyun) and constructs non-blocking structured `updateNotice` payloads
   so AI agents surface PC-vs-phone and CLI/core version skew even when MCP hosts swallow `stderr`.
"""
from __future__ import annotations

import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

CORE_PACKAGE_NAME = "decrypthub-vmp-core"

_CLI_TO_PACKAGE: dict[str, str] = {
    "adh": "android-decrypt-hub",
    "idh": "ios-decrypt-hub",
    "dh-vmp": CORE_PACKAGE_NAME,
    "decrypthub-vmp-mcp": CORE_PACKAGE_NAME,
}

DEFAULT_VERSION_SOURCES: tuple[str, ...] = (
    "https://pypi.org/pypi/{package}/json",
    "https://pypi.tuna.tsinghua.edu.cn/simple/{package}/",
    "https://mirrors.aliyun.com/pypi/simple/{package}/",
)

_PEP503_VER_RE = re.compile(
    r"(?:^|[\s/>\"'=])([a-z0-9][a-z0-9._-]*?)-(\d+\.\d+(?:\.\d+)*)(?:-py\d|\.tar\.gz|\.whl)",
    re.IGNORECASE | re.MULTILINE,
)

# Restrictive PEP 440 operators that prevent `uv tool upgrade` from crossing a pinned version.
_UV_PINNED_SPECIFIER_RE = re.compile(r"(?:===|==|<=|<|~=)")

# Output markers emitted by `uv tool upgrade` when it exits 0 without upgrading the main tool
# (e.g., pinned `uv-receipt.toml` `specifier = "==X.Y.Z"`, local wheel `path = ...`, or stale cache).
_UV_NOOP_OR_PINNED_MARKERS: tuple[str, ...] = (
    "nothing to upgrade",
    "is pinned to",
    "exact version pin",
)

# Locale-independent Rust/Windows error markers when the running CLI `.exe` locks itself during upgrade.
_WINDOWS_EXE_LOCK_MARKERS: tuple[str, ...] = (
    "os error 5",
    "os error 32",
    "access is denied",
    "being used by another process",
)

_TOML_INLINE_TABLE_RE = re.compile(r"\{([^{}]*)\}")
_TOML_KV_STR_RE = re.compile(r'\b([a-zA-Z0-9_-]+)\s*=\s*"((?:[^"\\]|\\.)*)"')
_TOML_KV_BOOL_RE = re.compile(r"\b([a-zA-Z0-9_-]+)\s*=\s*(true|false)\b")


def parse_version_tuple(value: str | None) -> tuple[int, ...]:
    """Convert a version string like 'v3.8.0' or '0.4.0' to a comparable integer tuple."""
    if not value:
        return (0,)
    nums = [int(p) for p in re.findall(r"\d+", str(value))]
    return tuple(nums) if nums else (0,)


def compare_versions(left: str | None, right: str | None) -> int:
    """Return 1 if left > right, -1 if left < right, 0 if equal."""
    lt = parse_version_tuple(left)
    rt = parse_version_tuple(right)
    n = max(len(lt), len(rt))
    lt = lt + (0,) * (n - len(lt))
    rt = rt + (0,) * (n - len(rt))
    if lt > rt:
        return 1
    if lt < rt:
        return -1
    return 0


def is_newer_version(latest: str | None, current: str | None) -> bool:
    if not latest or not current:
        return False
    return compare_versions(latest, current) > 0


def _norm_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "_", name.strip().lower())


def parse_latest_from_payload(package: str, raw: str) -> str | None:
    """Extract the highest stable release version from either PyPI JSON, PEP 691 JSON, or PEP 503 HTML."""
    text = raw.strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            # Standard PyPI /pypi/<pkg>/json
            info = obj.get("info")
            if isinstance(info, dict) and isinstance(info.get("version"), str) and info["version"].strip():
                return info["version"].strip()
            # PEP 691 Simple API JSON (`files: [{"filename": "..."}]`)
            files = obj.get("files")
            if isinstance(files, list):
                text = "\n".join(str(f.get("filename") or "") for f in files if isinstance(f, dict))

    want = _norm_pkg(package)
    best: str | None = None
    for m in _PEP503_VER_RE.finditer(text):
        pkg_part, ver_part = m.group(1), m.group(2)
        if _norm_pkg(pkg_part) != want:
            continue
        if best is None or compare_versions(ver_part, best) > 0:
            best = ver_part
    return best


def fetch_latest_package_version(
    package: str,
    *,
    timeout: float = 4.0,
    sources: tuple[str, ...] | list[str] | None = None,
    opener: Callable[..., Any] | None = None,
) -> str | None:
    """Query PyPI JSON API and fall back cleanly to PEP 503/691 mirrors on timeout/error."""
    urls = tuple(sources) if sources is not None else DEFAULT_VERSION_SOURCES
    open_fn = opener or urllib.request.urlopen
    for template in urls:
        url = template.format(package=package)
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "Accept": "application/vnd.pypi.simple.v1+json, application/json;q=0.9, text/html;q=0.8",
                    "User-Agent": f"decrypthub-updater/{package}",
                },
            )
            with open_fn(req, timeout=timeout) as resp:
                raw_bytes = resp.read()
            raw_text = raw_bytes.decode("utf-8", "replace") if isinstance(raw_bytes, (bytes, bytearray)) else str(raw_bytes)
            ver = parse_latest_from_payload(package, raw_text)
            if ver:
                return ver
        except Exception:
            continue
    return None


def is_package_editable(package_name: str) -> bool:
    """Return True if `package_name` is installed in PEP 610 editable mode (`direct_url.json`)."""
    if not package_name:
        return False
    try:
        dist = importlib.metadata.distribution(package_name)
    except importlib.metadata.PackageNotFoundError:
        return False
    except Exception:
        return False
    try:
        raw = dist.read_text("direct_url.json")
        if not raw:
            return False
        data = json.loads(raw)
        if isinstance(data, dict):
            dir_info = data.get("dir_info")
            if isinstance(dir_info, dict) and dir_info.get("editable") is True:
                return True
    except Exception:
        return False
    return False


def detect_cli_install_method(
    cli_bin: str,
    *,
    env_var: str | None = None,
    package_name: str | None = None,
) -> str:
    """Detect whether a DecryptHub CLI was installed as `editable`, `uv`, `pipx`, or `pip`."""
    if env_var:
        override = os.environ.get(env_var)
        if override and override.strip():
            return override.strip().casefold()
    pkg = package_name or _CLI_TO_PACKAGE.get((cli_bin or "").strip().casefold())
    if pkg and is_package_editable(pkg):
        return "editable"
    candidates = [Path(sys.executable).resolve()]
    script = shutil.which(cli_bin)
    if script:
        candidates.append(Path(script).resolve())
    for cand in candidates:
        low = str(cand).casefold()
        if "uv" in low and "tools" in low:
            return "uv"
        if "pipx" in low:
            return "pipx"
    return "pip"


def should_allow_auto_upgrade(
    install_method: str,
    *,
    package_name: str = CORE_PACKAGE_NAME,
    force: bool = False,
) -> tuple[bool, str]:
    """Protect editable developer checkouts from being overwritten by automatic PyPI upgrades.

    Note: user patches under `~/.decrypthub/vmp-patches/` live outside Python virtualenvs and
    are preserved across upgrades.
    """
    m = (install_method or "pip").strip().casefold()
    if m == "editable" and not force:
        return (
            False,
            f"Auto-upgrade blocked: '{package_name}' is installed in editable (source-checkout) mode. "
            "Pull/update your local git repository directly (or pass force=True) so local edits are not overwritten.",
        )
    return (
        True,
        "Auto-upgrade allowed; user patches in ~/.decrypthub/vmp-patches/ live outside the virtualenv and are preserved.",
    )


def _norm_uv_tool_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _unescape_toml_basic_string(raw: str) -> str:
    return raw.replace('\\"', '"').replace("\\\\", "\\")


def _parse_inline_tables(section_text: str, key: str) -> list[dict[str, Any]]:
    """Minimal Python 3.10 fallback extractor for `key = [{ ... }, ...]` TOML arrays."""
    m = re.search(rf"(?m)^\s*{re.escape(key)}\s*=\s*\[(.*?)\]", section_text, re.DOTALL)
    if not m:
        return []
    out: list[dict[str, Any]] = []
    for table_m in _TOML_INLINE_TABLE_RE.finditer(m.group(1)):
        body = table_m.group(1)
        item: dict[str, Any] = {}
        for km in _TOML_KV_STR_RE.finditer(body):
            item[km.group(1)] = _unescape_toml_basic_string(km.group(2))
        for bm in _TOML_KV_BOOL_RE.finditer(body):
            if bm.group(1) not in item:
                item[bm.group(1)] = bm.group(2) == "true"
        if item:
            out.append(item)
    return out


def _parse_uv_receipt_fallback(raw: str) -> dict[str, Any]:
    """Zero-dependency fallback parser for `uv-receipt.toml` on Python 3.10 (where `tomllib` is absent)."""
    sections: dict[str, list[str]] = {}
    current = ""
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current = stripped[1:-1].strip()
            sections.setdefault(current, [])
            continue
        sections.setdefault(current, []).append(line)

    tool_text = "\n".join(sections.get("tool", []))
    opts_text = "\n".join(sections.get("tool.options", []))
    tool_dict: dict[str, Any] = {}
    reqs = _parse_inline_tables(tool_text, "requirements")
    if reqs:
        tool_dict["requirements"] = reqs
    py_m = re.search(r'(?m)^\s*python\s*=\s*"((?:[^"\\]|\\.)*)"', tool_text)
    if py_m:
        tool_dict["python"] = _unescape_toml_basic_string(py_m.group(1))
    indexes = _parse_inline_tables(opts_text, "index")
    if indexes:
        tool_dict["options"] = {"index": indexes}
    return {"tool": tool_dict} if tool_dict else {}


def _parse_uv_receipt_toml(raw: str) -> dict[str, Any]:
    try:
        import tomllib  # type: ignore[import-not-found]
    except ImportError:
        return _parse_uv_receipt_fallback(raw)
    try:
        parsed = tomllib.loads(raw)
    except Exception:
        return _parse_uv_receipt_fallback(raw)
    return parsed if isinstance(parsed, dict) else {}


def _find_receipt_in_dir(base_dir: Path, main_package: str) -> Path | None:
    if not base_dir.is_dir():
        return None
    want_norm = _norm_uv_tool_name(main_package)
    for cand_name in dict.fromkeys((main_package, want_norm, main_package.lower())):
        cand = base_dir / cand_name / "uv-receipt.toml"
        if cand.is_file():
            return cand
    try:
        for child in base_dir.iterdir():
            if child.is_dir() and _norm_uv_tool_name(child.name) == want_norm:
                cand = child / "uv-receipt.toml"
                if cand.is_file():
                    return cand
    except OSError:
        return None
    return None


def find_uv_tool_receipt(
    main_package: str,
    *,
    tool_dir: str | Path | None = None,
    python_executable: str | None = None,
) -> Path | None:
    """Locate `uv-receipt.toml` for `main_package` without spawning `uv`.

    Respects explicit `tool_dir` and `UV_TOOL_DIR` strictly so unit tests and custom tool
    roots never leak ambient host tool state.
    """
    if not main_package or not main_package.strip():
        return None
    if tool_dir is not None:
        return _find_receipt_in_dir(Path(tool_dir).expanduser(), main_package)

    env_tool_dir = os.environ.get("UV_TOOL_DIR", "").strip()
    if env_tool_dir:
        return _find_receipt_in_dir(Path(env_tool_dir).expanduser(), main_package)

    want_norm = _norm_uv_tool_name(main_package)
    py_path = python_executable or sys.executable
    if py_path:
        try:
            venv_root = Path(py_path).resolve().parent.parent
            cand = venv_root / "uv-receipt.toml"
            if cand.is_file() and _norm_uv_tool_name(venv_root.name) == want_norm:
                return cand
        except OSError:
            pass

    default_dirs: list[Path] = []
    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg_data:
        default_dirs.append(Path(xdg_data).expanduser() / "uv" / "tools")
    if os.name == "nt" or sys.platform == "win32":
        appdata = os.environ.get("APPDATA", "").strip()
        if appdata:
            default_dirs.append(Path(appdata) / "uv" / "tools")
    else:
        default_dirs.append(Path.home() / ".local" / "share" / "uv" / "tools")

    for base in default_dirs:
        found = _find_receipt_in_dir(base, main_package)
        if found is not None:
            return found
    return None


def inspect_uv_tool_receipt(
    main_package: str,
    *,
    tool_dir: str | Path | None = None,
    python_executable: str | None = None,
) -> dict[str, Any] | None:
    """Parse `uv-receipt.toml` for `main_package` and report pin/local-source/index metadata."""
    receipt_path = find_uv_tool_receipt(
        main_package,
        tool_dir=tool_dir,
        python_executable=python_executable,
    )
    if receipt_path is None:
        return None
    try:
        raw = receipt_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    data = _parse_uv_receipt_toml(raw)
    tool = data.get("tool")
    if not isinstance(tool, dict):
        return None

    want = _norm_pkg(main_package)
    specifier: str | None = None
    local_source: str | None = None
    editable = False
    pinned = False
    extra_with: list[str] = []

    reqs = tool.get("requirements")
    if isinstance(reqs, list):
        for req in reqs:
            if not isinstance(req, dict):
                continue
            rname = str(req.get("name") or "").strip()
            if not rname:
                continue
            if _norm_pkg(rname) == want:
                if req.get("editable") is True:
                    editable = True
                spec = req.get("specifier")
                if isinstance(spec, str) and spec.strip():
                    specifier = spec.strip()
                    if _UV_PINNED_SPECIFIER_RE.search(specifier):
                        pinned = True
                for src_key in ("path", "url", "git"):
                    src_val = req.get(src_key)
                    if isinstance(src_val, str) and src_val.strip():
                        local_source = src_val.strip()
                        if not editable:
                            pinned = True
                        break
            else:
                if not any(req.get(k) for k in ("path", "url", "git", "editable")):
                    extra_spec = str(req.get("specifier") or "").strip()
                    extra_with.append(f"{rname}{extra_spec}")

    py_ver = tool.get("python")
    python_str = py_ver.strip() if isinstance(py_ver, str) and py_ver.strip() else None

    default_index: str | None = None
    extra_indexes: list[str] = []
    opts = tool.get("options")
    if isinstance(opts, dict):
        idx_list = opts.get("index")
        if isinstance(idx_list, list):
            for entry in idx_list:
                if not isinstance(entry, dict):
                    continue
                url = entry.get("url")
                if not isinstance(url, str) or not url.strip():
                    continue
                if entry.get("default") is True and default_index is None:
                    default_index = url.strip()
                else:
                    extra_indexes.append(url.strip())

    return {
        "path": str(receipt_path),
        "pinned": pinned,
        "editable": editable,
        "specifier": specifier,
        "localSource": local_source,
        "python": python_str,
        "defaultIndex": default_index,
        "extraIndexes": extra_indexes,
        "extraWith": extra_with,
    }


def build_uv_reinstall_upgrade_command(
    main_package: str,
    *,
    upgrade_core: bool = True,
    core_package: str = CORE_PACKAGE_NAME,
    python_version: str | None = None,
    default_index: str | None = None,
    extra_indexes: list[str] | tuple[str, ...] | None = None,
    with_packages: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    """Build a `uv tool install --upgrade --refresh` command that clears pinned receipts and stale caches."""
    cmd = ["uv", "tool", "install", "--upgrade", "--refresh"]
    if upgrade_core and core_package and core_package != main_package:
        cmd.extend(["--reinstall-package", core_package])
    if python_version:
        cmd.extend(["--python", python_version])
    if default_index:
        cmd.extend(["--default-index", default_index])
    for idx_url in extra_indexes or ():
        if idx_url:
            cmd.extend(["--index", idx_url])
    for dep in with_packages or ():
        if dep:
            cmd.extend(["--with", dep])
    cmd.append(main_package)
    return cmd


def _uv_output_needs_reinstall_fallback(output: str) -> bool:
    low = (output or "").casefold()
    return any(marker in low for marker in _UV_NOOP_OR_PINNED_MARKERS)


def _uv_reinstall_cmd_from_receipt(
    main_package: str,
    *,
    upgrade_core: bool,
    core_package: str,
    receipt: dict[str, Any] | None,
) -> list[str]:
    py_ver: str | None = None
    default_idx: str | None = None
    extra_idxs: list[str] = []
    extra_with: list[str] = []
    if isinstance(receipt, dict):
        py_ver = receipt.get("python") or None
        if not os.environ.get("UV_DEFAULT_INDEX") and not os.environ.get("UV_INDEX_URL"):
            default_idx = receipt.get("defaultIndex") or None
        if not os.environ.get("UV_INDEX") and not os.environ.get("UV_EXTRA_INDEX_URL"):
            extra_idxs = list(receipt.get("extraIndexes") or ())
        extra_with = list(receipt.get("extraWith") or ())
    return build_uv_reinstall_upgrade_command(
        main_package,
        upgrade_core=upgrade_core,
        core_package=core_package,
        python_version=py_ver,
        default_index=default_idx,
        extra_indexes=extra_idxs,
        with_packages=extra_with,
    )


def _combine_process_output(res: subprocess.CompletedProcess[str]) -> str:
    parts = [p.strip() for p in (res.stdout or "", res.stderr or "") if p and p.strip()]
    return "\n".join(parts)


def build_dual_upgrade_commands(
    method: str,
    main_package: str,
    *,
    upgrade_core: bool = True,
    core_package: str = CORE_PACKAGE_NAME,
    python_executable: str | None = None,
    refresh_install: bool = False,
) -> list[list[str]]:
    """Return one or more subprocess commands that upgrade both the CLI package and `decrypthub-vmp-core`.

    For `uv`, default `refresh_install=False` emits `uv tool upgrade <main> [--reinstall-package <core>]`
    to preserve exact command-shape compatibility with downstream callers/tests. Pass `refresh_install=True`
    (or call `run_dual_upgrade`, which detects pinned `uv-receipt.toml` entries and silent
    `"Nothing to upgrade"` / `"is pinned to"` responses automatically) to emit
    `uv tool install --upgrade --refresh [--reinstall-package <core>] <main>`, which clears exact
    `==ver` / local-wheel pins in `uv-receipt.toml` and refreshes index caches for both packages.
    """
    py = python_executable or sys.executable
    m = (method or "pip").strip().casefold()
    if m == "uv":
        if refresh_install:
            return [
                build_uv_reinstall_upgrade_command(
                    main_package,
                    upgrade_core=upgrade_core,
                    core_package=core_package,
                )
            ]
        cmd = ["uv", "tool", "upgrade", main_package]
        if upgrade_core and core_package and core_package != main_package:
            cmd.extend(["--reinstall-package", core_package])
        return [cmd]
    if m == "pipx":
        cmds: list[list[str]] = [["pipx", "upgrade", main_package]]
        if upgrade_core and core_package and core_package != main_package:
            cmds.append(["pipx", "runpip", main_package, "install", "--upgrade", core_package])
        return cmds
    pkgs = [main_package]
    if upgrade_core and core_package and core_package != main_package:
        pkgs.append(core_package)
    return [[py, "-m", "pip", "install", "--upgrade", *pkgs]]


def run_dual_upgrade(
    method: str,
    main_package: str,
    *,
    upgrade_core: bool = True,
    core_package: str = CORE_PACKAGE_NAME,
    capture: bool = True,
    python_executable: str | None = None,
    force: bool = False,
    uv_tool_dir: str | Path | None = None,
) -> tuple[bool, str]:
    """Execute the install-method-aware upgrade command(s) for both CLI and `decrypthub-vmp-core`.

    For `uv`, inspects `uv-receipt.toml` and `uv tool upgrade` output so pinned exact-version
    receipts (`specifier = "==..."`), local-wheel receipts (`path = "..."`), and stale index
    caches never fail silently with `"Nothing to upgrade"`: automatically runs
    `uv tool install --upgrade --refresh [--reinstall-package <core>] <main>` while preserving
    saved `python`, custom `index`, and `--with` receipt options.
    """
    allowed, reason = should_allow_auto_upgrade(method, package_name=main_package, force=force)
    if not allowed:
        return False, reason

    m = (method or "pip").strip().casefold()
    uv_receipt: dict[str, Any] | None = None
    used_uv_reinstall = False
    if m == "uv":
        uv_receipt = inspect_uv_tool_receipt(
            main_package,
            tool_dir=uv_tool_dir,
            python_executable=python_executable,
        )
        if uv_receipt and uv_receipt.get("editable") and not force:
            return should_allow_auto_upgrade("editable", package_name=main_package, force=False)
        if uv_receipt and uv_receipt.get("pinned"):
            commands = [
                _uv_reinstall_cmd_from_receipt(
                    main_package,
                    upgrade_core=upgrade_core,
                    core_package=core_package,
                    receipt=uv_receipt,
                )
            ]
            used_uv_reinstall = True
        else:
            commands = build_dual_upgrade_commands(
                m,
                main_package,
                upgrade_core=upgrade_core,
                core_package=core_package,
                python_executable=python_executable,
            )
    else:
        commands = build_dual_upgrade_commands(
            m,
            main_package,
            upgrade_core=upgrade_core,
            core_package=core_package,
            python_executable=python_executable,
        )

    outputs: list[str] = []
    for cmd in commands:
        try:
            res = subprocess.run(cmd, check=False, capture_output=capture, text=True)
        except OSError as exc:
            return False, str(exc)
        out = _combine_process_output(res) if capture else ""
        if out:
            outputs.append(out)
        if res.returncode != 0:
            combined = "\n".join(outputs).strip() or f"command failed: {' '.join(cmd)}"
            if m == "uv" and any(mk in combined.casefold() for mk in _WINDOWS_EXE_LOCK_MARKERS):
                hint_cmd = " ".join(
                    _uv_reinstall_cmd_from_receipt(
                        main_package,
                        upgrade_core=upgrade_core,
                        core_package=core_package,
                        receipt=uv_receipt,
                    )
                )
                combined += f"\nHint: executable is in use; close the CLI and run: {hint_cmd}"
            return False, combined

    if m == "uv" and not used_uv_reinstall and capture:
        combined_so_far = "\n".join(outputs)
        if _uv_output_needs_reinstall_fallback(combined_so_far):
            fallback_cmd = _uv_reinstall_cmd_from_receipt(
                main_package,
                upgrade_core=upgrade_core,
                core_package=core_package,
                receipt=uv_receipt,
            )
            try:
                fb_res = subprocess.run(fallback_cmd, check=False, capture_output=capture, text=True)
            except OSError as exc:
                return False, str(exc)
            fb_out = _combine_process_output(fb_res)
            if fb_out:
                outputs.append(fb_out)
            if fb_res.returncode != 0:
                combined = "\n".join(outputs).strip() or f"command failed: {' '.join(fallback_cmd)}"
                if any(mk in combined.casefold() for mk in _WINDOWS_EXE_LOCK_MARKERS):
                    combined += f"\nHint: executable is in use; close the CLI and run: {' '.join(fallback_cmd)}"
                return False, combined

    return True, "\n".join(outputs).strip()


def check_dual_package_updates(
    main_package: str,
    current_main: str,
    *,
    current_core: str | None = None,
    core_package: str = CORE_PACKAGE_NAME,
    timeout: float = 4.0,
    sources: tuple[str, ...] | list[str] | None = None,
    fetcher: Callable[[str, float], str | None] | None = None,
) -> dict[str, Any]:
    """Concurrently check PyPI/mirrors for both the host CLI package and `decrypthub-vmp-core`."""
    if current_core is None:
        from . import __version__ as _core_ver
        current_core = _core_ver

    def _query(pkg: str) -> str | None:
        if fetcher is not None:
            return fetcher(pkg, timeout)
        return fetch_latest_package_version(pkg, timeout=timeout, sources=sources)

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_main = pool.submit(_query, main_package)
        f_core = pool.submit(_query, core_package)
        latest_main = f_main.result()
        latest_core = f_core.result()

    main_avail = is_newer_version(latest_main, current_main)
    core_avail = is_newer_version(latest_core, current_core)
    return {
        "mainPackage": {
            "name": main_package,
            "current": current_main,
            "latest": latest_main,
            "updateAvailable": main_avail,
        },
        "corePackage": {
            "name": core_package,
            "current": current_core,
            "latest": latest_core,
            "updateAvailable": core_avail,
        },
        "anyUpdateAvailable": bool(main_avail or core_avail),
    }


def build_mcp_update_notice(
    *,
    cli_name: str,
    cli_version: str,
    core_version: str | None = None,
    cached_cli_latest: str | None = None,
    cached_core_latest: str | None = None,
    device_version: str | None = None,
    host_version: str | None = None,
    host_latest: str | None = None,
    host_release_url: str | None = None,
) -> dict[str, Any] | None:
    """Build a compact, non-blocking structured `updateNotice` dict for MCP `initialize` / `quick_triage`.

    Returns `None` when every observed component is aligned and up to date.
    Never performs network I/O.
    """
    if core_version is None:
        from . import __version__ as _core_ver
        core_version = _core_ver

    cli_avail = is_newer_version(cached_cli_latest, cli_version)
    core_avail = is_newer_version(cached_core_latest, core_version)
    host_avail = is_newer_version(host_latest, host_version) if (host_latest and host_version) else False

    skew_direction: str | None = None
    if device_version and host_version:
        cmp_dh = compare_versions(device_version, host_version)
        if cmp_dh > 0:
            skew_direction = "host_behind_device"
        elif cmp_dh < 0:
            skew_direction = "device_behind_host"

    if not (cli_avail or core_avail or host_avail or skew_direction):
        return None

    actions: list[str] = []
    messages: list[str] = []
    if cli_avail or core_avail:
        parts = []
        if cli_avail:
            parts.append(f"{cli_name} CLI {cli_version} -> {cached_cli_latest}")
        if core_avail:
            parts.append(f"{CORE_PACKAGE_NAME} {core_version} -> {cached_core_latest}")
        messages.append("Desktop Python update available: " + ", ".join(parts) + ".")
        actions.append(f"{cli_name} update")
    if skew_direction == "host_behind_device":
        messages.append(
            f"Phone plugin ({device_version}) is newer than PC Host ({host_version}); upgrade the PC Host to match."
        )
        actions.append(f"{cli_name} host update")
    elif skew_direction == "device_behind_host":
        messages.append(
            f"Phone plugin ({device_version}) is older than PC Host ({host_version}); update the phone module and reboot."
        )
    elif host_avail:
        messages.append(f"PC Host update available: {host_version} -> {host_latest}.")
        actions.append(f"{cli_name} host update")

    notice: dict[str, Any] = {
        "updateAvailable": True,
        "cli": {"name": cli_name, "current": cli_version, "latest": cached_cli_latest, "updateAvailable": cli_avail},
        "vmpCore": {"name": CORE_PACKAGE_NAME, "current": core_version, "latest": cached_core_latest, "updateAvailable": core_avail},
        "summary": " ".join(messages),
        "recommendedCommands": actions,
    }
    if host_version is not None:
        notice["host"] = {
            "current": host_version,
            "latest": host_latest,
            "updateAvailable": host_avail,
            **({"releaseUrl": host_release_url} if host_release_url else {}),
        }
    if device_version is not None:
        notice["deviceVersion"] = device_version
    if skew_direction is not None:
        notice["versionSkew"] = skew_direction
    return notice
