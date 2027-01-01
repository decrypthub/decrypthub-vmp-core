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


def build_dual_upgrade_commands(
    method: str,
    main_package: str,
    *,
    upgrade_core: bool = True,
    core_package: str = CORE_PACKAGE_NAME,
    python_executable: str | None = None,
) -> list[list[str]]:
    """Return one or more subprocess commands that upgrade both the CLI package and `decrypthub-vmp-core`."""
    py = python_executable or sys.executable
    m = (method or "pip").strip().casefold()
    if m == "uv":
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
) -> tuple[bool, str]:
    """Execute the install-method-aware upgrade command(s) for both CLI and `decrypthub-vmp-core`."""
    allowed, reason = should_allow_auto_upgrade(method, package_name=main_package, force=force)
    if not allowed:
        return False, reason
    commands = build_dual_upgrade_commands(
        method,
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
        out = ((res.stdout or "") + (res.stderr or "")).strip() if capture else ""
        if out:
            outputs.append(out)
        if res.returncode != 0:
            return False, "\n".join(outputs).strip() or f"command failed: {' '.join(cmd)}"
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
