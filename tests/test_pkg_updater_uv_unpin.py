"""Unit and real-uv integration tests for `pkg_updater.py` uv unpinning & cache-refresh fallback.

Guards against the silent `"Nothing to upgrade"` / pinned `uv-receipt.toml` bug where
`uv tool upgrade <pkg> --reinstall-package decrypthub-vmp-core` exits 0 without upgrading
a tool installed with `==X.Y.Z` or a local wheel path, while preserving exact command-shape
compatibility for downstream ADH/IDH callers of `build_dual_upgrade_commands("uv", ...)`.
"""
from __future__ import annotations

import http.server
import os
import shutil
import subprocess
import threading
import zipfile
from pathlib import Path
from typing import Any

import pytest

from decrypthub_vmp_core import (
    CORE_PACKAGE_NAME,
    build_dual_upgrade_commands,
    build_uv_reinstall_upgrade_command,
    find_uv_tool_receipt,
    inspect_uv_tool_receipt,
    run_dual_upgrade,
)
from decrypthub_vmp_core.pkg_updater import _parse_uv_receipt_fallback, _parse_uv_receipt_toml


def _write_receipt(tool_dir: Path, pkg: str, content: str) -> Path:
    path = tool_dir / pkg / "uv-receipt.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_build_dual_upgrade_commands_preserves_default_and_supports_refresh_install() -> None:
    # Default command shape MUST stay exact for ADH & IDH downstream test compatibility
    assert build_dual_upgrade_commands("uv", "android-decrypt-hub") == [
        ["uv", "tool", "upgrade", "android-decrypt-hub", "--reinstall-package", CORE_PACKAGE_NAME]
    ]
    assert build_dual_upgrade_commands("uv", "ios-decrypt-hub", upgrade_core=False) == [
        ["uv", "tool", "upgrade", "ios-decrypt-hub"]
    ]

    # Opt-in refresh_install=True emits `uv tool install --upgrade --refresh ...`
    assert build_dual_upgrade_commands("uv", "android-decrypt-hub", refresh_install=True) == [
        [
            "uv",
            "tool",
            "install",
            "--upgrade",
            "--refresh",
            "--reinstall-package",
            CORE_PACKAGE_NAME,
            "android-decrypt-hub",
        ]
    ]
    assert build_dual_upgrade_commands("uv", CORE_PACKAGE_NAME, refresh_install=True) == [
        ["uv", "tool", "install", "--upgrade", "--refresh", CORE_PACKAGE_NAME]
    ]

    # Custom receipt options preserved cleanly in build_uv_reinstall_upgrade_command
    cmd = build_uv_reinstall_upgrade_command(
        "android-decrypt-hub",
        python_version="3.13",
        default_index="https://pypi.tuna.tsinghua.edu.cn/simple",
        extra_indexes=["https://mirrors.aliyun.com/pypi/simple"],
        with_packages=["rich>=13"],
    )
    assert cmd == [
        "uv",
        "tool",
        "install",
        "--upgrade",
        "--refresh",
        "--reinstall-package",
        CORE_PACKAGE_NAME,
        "--python",
        "3.13",
        "--default-index",
        "https://pypi.tuna.tsinghua.edu.cn/simple",
        "--index",
        "https://mirrors.aliyun.com/pypi/simple",
        "--with",
        "rich>=13",
        "android-decrypt-hub",
    ]


def test_uv_receipt_inspection_and_py310_fallback_parity(tmp_path: Path) -> None:
    pinned_toml = (
        "[tool]\n"
        'requirements = [{ name = "android-decrypt-hub", specifier = "==0.7.0" }, { name = "rich", specifier = ">=13" }]\n'
        'python = "3.12"\n'
        "entrypoints = [\n"
        '    { name = "adh", install-path = "/bin/adh", from = "android-decrypt-hub" },\n'
        "]\n\n"
        "[tool.options]\n"
        'index = [{ url = "https://pypi.tuna.tsinghua.edu.cn/simple", explicit = false, default = true, format = "simple" }, '
        '{ url = "https://mirrors.aliyun.com/pypi/simple", explicit = false, default = false }]\n'
    )
    # Parity between stdlib tomllib (Py 3.11+) and regex fallback (Py 3.10)
    parsed_primary = _parse_uv_receipt_toml(pinned_toml)
    parsed_fallback = _parse_uv_receipt_fallback(pinned_toml)
    assert parsed_fallback["tool"]["python"] == parsed_primary["tool"]["python"] == "3.12"
    assert len(parsed_fallback["tool"]["requirements"]) == len(parsed_primary["tool"]["requirements"]) == 2
    assert parsed_fallback["tool"]["requirements"][0]["specifier"] == "==0.7.0"
    assert parsed_fallback["tool"]["options"]["index"][0]["default"] is True
    assert parsed_fallback["tool"]["options"]["index"][1]["default"] is False

    tool_dir = tmp_path / "uv-tools"
    _write_receipt(tool_dir, "android-decrypt-hub", pinned_toml)
    info = inspect_uv_tool_receipt("android-decrypt-hub", tool_dir=tool_dir)
    assert info is not None
    assert info["pinned"] is True
    assert info["editable"] is False
    assert info["specifier"] == "==0.7.0"
    assert info["python"] == "3.12"
    assert info["defaultIndex"] == "https://pypi.tuna.tsinghua.edu.cn/simple"
    assert info["extraIndexes"] == ["https://mirrors.aliyun.com/pypi/simple"]
    assert info["extraWith"] == ["rich>=13"]

    # Unpinned lower-bound specifier is NOT considered pinned
    _write_receipt(
        tool_dir,
        "ios-decrypt-hub",
        '[tool]\nrequirements = [{ name = "ios-decrypt-hub", specifier = ">=2.2.0" }]\n',
    )
    info_unpinned = inspect_uv_tool_receipt("ios-decrypt-hub", tool_dir=tool_dir)
    assert info_unpinned is not None
    assert info_unpinned["pinned"] is False
    assert info_unpinned["specifier"] == ">=2.2.0"

    # Local wheel path IS treated as pinned (uv tool upgrade prints "Nothing to upgrade")
    _write_receipt(
        tool_dir,
        "local-whl-tool",
        '[tool]\nrequirements = [{ name = "local-whl-tool", path = "/tmp/local_whl_tool-1.0.0-py3-none-any.whl" }]\n',
    )
    info_whl = inspect_uv_tool_receipt("local-whl-tool", tool_dir=tool_dir)
    assert info_whl is not None
    assert info_whl["pinned"] is True
    assert info_whl["localSource"] == "/tmp/local_whl_tool-1.0.0-py3-none-any.whl"

    # Editable uv tool receipt is flagged editable (not pinned)
    _write_receipt(
        tool_dir,
        "editable-tool",
        '[tool]\nrequirements = [{ name = "editable-tool", path = "/src/editable-tool", editable = true }]\n',
    )
    info_ed = inspect_uv_tool_receipt("editable-tool", tool_dir=tool_dir)
    assert info_ed is not None
    assert info_ed["editable"] is True
    assert info_ed["pinned"] is False

    # Missing tool in explicit tool_dir returns None (never leaks host APPDATA)
    assert find_uv_tool_receipt("nonexistent-pkg-xyz", tool_dir=tool_dir) is None


def test_run_dual_upgrade_uv_pinned_receipt_unpins_and_preserves_options(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tool_dir = tmp_path / "uv-tools"
    _write_receipt(
        tool_dir,
        "android-decrypt-hub",
        "[tool]\n"
        'requirements = [{ name = "android-decrypt-hub", specifier = "==0.7.0" }]\n'
        'python = "3.12"\n'
        "[tool.options]\n"
        'index = [{ url = "https://pypi.tuna.tsinghua.edu.cn/simple", default = true }]\n',
    )
    monkeypatch.delenv("UV_DEFAULT_INDEX", raising=False)
    monkeypatch.delenv("UV_INDEX_URL", raising=False)

    calls: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="Installed 1 executable: adh\n", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)

    ok, out = run_dual_upgrade("uv", "android-decrypt-hub", uv_tool_dir=tool_dir)
    assert ok is True
    assert "Installed 1 executable" in out
    assert calls == [
        [
            "uv",
            "tool",
            "install",
            "--upgrade",
            "--refresh",
            "--reinstall-package",
            CORE_PACKAGE_NAME,
            "--python",
            "3.12",
            "--default-index",
            "https://pypi.tuna.tsinghua.edu.cn/simple",
            "android-decrypt-hub",
        ]
    ]

    # Env UV_DEFAULT_INDEX takes precedence over saved receipt defaultIndex
    calls.clear()
    monkeypatch.setenv("UV_DEFAULT_INDEX", "https://custom.example/simple")
    ok2, _ = run_dual_upgrade("uv", "android-decrypt-hub", uv_tool_dir=tool_dir)
    assert ok2 is True
    assert "--default-index" not in calls[0]


def test_run_dual_upgrade_uv_editable_receipt_blocked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tool_dir = tmp_path / "uv-tools"
    _write_receipt(
        tool_dir,
        "android-decrypt-hub",
        '[tool]\nrequirements = [{ name = "android-decrypt-hub", path = "/src/adh", editable = true }]\n',
    )
    called = False

    def _should_not_run(*_a: Any, **_kw: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("subprocess.run must not be called for editable uv tool")

    monkeypatch.setattr(subprocess, "run", _should_not_run)
    ok, msg = run_dual_upgrade("uv", "android-decrypt-hub", uv_tool_dir=tool_dir)
    assert ok is False
    assert "editable" in msg.lower()
    assert called is False


@pytest.mark.parametrize(
    "noop_output",
    [
        "Nothing to upgrade",
        "Modified android-decrypt-hub environment\n ~ decrypthub-vmp-core==0.8.1\nNothing to upgrade",
        (
            "Modified android-decrypt-hub environment\n"
            " - decrypthub-vmp-core==0.8.1\n"
            " + decrypthub-vmp-core==0.8.2\n\n"
            "hint: `android-decrypt-hub` is pinned to `0.7.0` (installed with an exact version pin); "
            "reinstall with `uv tool install android-decrypt-hub@latest` to upgrade to a new version."
        ),
    ],
)
def test_run_dual_upgrade_uv_falls_back_on_noop_or_pinned_hint(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, noop_output: str
) -> None:
    empty_tool_dir = tmp_path / "empty-uv-tools"
    empty_tool_dir.mkdir()

    calls: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        if len(calls) == 1:
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr=noop_output)
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="",
            stderr=" - android-decrypt-hub==0.7.0\n + android-decrypt-hub==0.12.1\n",
        )

    monkeypatch.setattr(subprocess, "run", _fake_run)
    ok, out = run_dual_upgrade("uv", "android-decrypt-hub", uv_tool_dir=empty_tool_dir)
    assert ok is True
    assert len(calls) == 2
    assert calls[0] == ["uv", "tool", "upgrade", "android-decrypt-hub", "--reinstall-package", CORE_PACKAGE_NAME]
    assert calls[1] == [
        "uv",
        "tool",
        "install",
        "--upgrade",
        "--refresh",
        "--reinstall-package",
        CORE_PACKAGE_NAME,
        "android-decrypt-hub",
    ]
    assert "android-decrypt-hub==0.12.1" in out


def test_run_dual_upgrade_uv_normal_upgrade_skips_redundant_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tool_dir = tmp_path / "uv-tools"
    _write_receipt(tool_dir, "ios-decrypt-hub", '[tool]\nrequirements = [{ name = "ios-decrypt-hub" }]\n')

    calls: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="Updated ios-decrypt-hub v2.4.0 -> v2.4.1\n")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    ok, out = run_dual_upgrade("uv", "ios-decrypt-hub", uv_tool_dir=tool_dir)
    assert ok is True
    assert "v2.4.1" in out
    assert calls == [["uv", "tool", "upgrade", "ios-decrypt-hub", "--reinstall-package", CORE_PACKAGE_NAME]]


def test_run_dual_upgrade_uv_windows_lock_appends_manual_hint(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    empty_tool_dir = tmp_path / "empty-uv-tools"
    empty_tool_dir.mkdir()

    def _fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd,
            1,
            stdout="",
            stderr="error: failed to copy file to adh.exe: (os error 32)",
        )

    monkeypatch.setattr(subprocess, "run", _fake_run)
    ok, out = run_dual_upgrade("uv", "android-decrypt-hub", uv_tool_dir=empty_tool_dir)
    assert ok is False
    assert "os error 32" in out
    assert "uv tool install --upgrade --refresh --reinstall-package decrypthub-vmp-core android-decrypt-hub" in out


def _make_dummy_wheel(
    out_dir: Path,
    name: str,
    version: str,
    *,
    requires: list[str] | None = None,
    entry: str | None = None,
) -> Path:
    norm = name.replace("-", "_")
    whl = out_dir / f"{norm}-{version}-py3-none-any.whl"
    dist_info = f"{norm}-{version}.dist-info"
    meta = ["Metadata-Version: 2.1", f"Name: {name}", f"Version: {version}"]
    for req in requires or ():
        meta.append(f"Requires-Dist: {req}")
    with zipfile.ZipFile(whl, "w") as zf:
        zf.writestr(f"{norm}/__init__.py", f"__version__ = {version!r}\n")
        if entry:
            zf.writestr(f"{norm}/cli.py", f"def main(): print({version!r})\n")
            zf.writestr(f"{dist_info}/entry_points.txt", f"[console_scripts]\n{entry} = {norm}.cli:main\n")
        zf.writestr(f"{dist_info}/METADATA", "\n".join(meta) + "\n")
        zf.writestr(
            f"{dist_info}/WHEEL",
            "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        )
        zf.writestr(f"{dist_info}/RECORD", "")
    return whl


def test_real_uv_pinned_and_local_wheel_dual_upgrade_end_to_end(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    if shutil.which("uv") is None:
        pytest.skip("uv binary not installed on PATH")

    wheels = tmp_path / "wheels"
    wheels.mkdir()
    _make_dummy_wheel(wheels, "dh-utest-core", "1.0.0")
    _make_dummy_wheel(wheels, "dh-utest-core", "1.1.0")
    w10 = _make_dummy_wheel(
        wheels,
        "dh-utest-cli",
        "1.0.0",
        requires=["dh-utest-core>=1.0.0"],
        entry="dh-utest-cli-bin",
    )
    _make_dummy_wheel(
        wheels,
        "dh-utest-cli",
        "1.1.0",
        requires=["dh-utest-core>=1.0.0"],
        entry="dh-utest-cli-bin",
    )

    state: dict[str, list[str]] = {"tool": ["1.0.0"], "core": ["1.0.0"]}

    class _SimpleIndexHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args: Any) -> None:
            return None

        def _serve(self, head: bool = False) -> None:
            path = self.path.strip("/")
            if path.startswith("simple/"):
                pkg = path.split("/")[1]
                vers = state["tool"] if pkg == "dh-utest-cli" else (state["core"] if pkg == "dh-utest-core" else [])
                if not vers:
                    self.send_response(404)
                    self.end_headers()
                    return
                norm = pkg.replace("-", "_")
                links = "".join(
                    f'<a href="/wheels/{norm}-{v}-py3-none-any.whl">{norm}-{v}-py3-none-any.whl</a>'
                    for v in vers
                )
                body = f"<html><body>{links}</body></html>".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Cache-Control", "public, max-age=86400")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if not head:
                    self.wfile.write(body)
            elif path.startswith("wheels/"):
                fp = wheels / path.split("/", 1)[1]
                data = fp.read_bytes()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if not head:
                    self.wfile.write(data)
            else:
                self.send_response(404)
                self.end_headers()

        def do_GET(self) -> None:
            self._serve(False)

        def do_HEAD(self) -> None:
            self._serve(True)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SimpleIndexHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    idx_url = f"http://127.0.0.1:{port}/simple"

    def _installed_versions(tool_dir: Path) -> tuple[str, str]:
        py = tool_dir / "dh-utest-cli" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        res = subprocess.run(
            [str(py), "-c", "import dh_utest_cli, dh_utest_core; print(dh_utest_cli.__version__, dh_utest_core.__version__)"],
            check=True,
            capture_output=True,
            text=True,
        )
        parts = res.stdout.strip().split()
        return parts[0], parts[1]

    try:
        # Case 1: Pinned `==1.0.0` + saved `--default-index` + stale 24h Cache-Control header
        c1 = tmp_path / "case_pinned"
        monkeypatch.setenv("UV_TOOL_DIR", str(c1 / "tools"))
        monkeypatch.setenv("UV_TOOL_BIN_DIR", str(c1 / "bin"))
        monkeypatch.setenv("UV_CACHE_DIR", str(c1 / "cache"))
        monkeypatch.delenv("UV_DEFAULT_INDEX", raising=False)
        monkeypatch.delenv("UV_INDEX_URL", raising=False)

        subprocess.run(
            ["uv", "tool", "install", "--default-index", idx_url, "dh-utest-cli==1.0.0"],
            check=True,
            capture_output=True,
            text=True,
        )
        before_receipt = inspect_uv_tool_receipt("dh-utest-cli")
        assert before_receipt is not None and before_receipt["pinned"] is True
        assert before_receipt["defaultIndex"] == idx_url

        state["tool"] = ["1.0.0", "1.1.0"]
        state["core"] = ["1.0.0", "1.1.0"]

        ok, _out = run_dual_upgrade("uv", "dh-utest-cli", core_package="dh-utest-core")
        assert ok is True
        assert _installed_versions(c1 / "tools") == ("1.1.0", "1.1.0")
        after_receipt = inspect_uv_tool_receipt("dh-utest-cli")
        assert after_receipt is not None and after_receipt["pinned"] is False
        assert after_receipt["defaultIndex"] == idx_url

        # Case 2: Installed from a local `.whl` path (`uv tool upgrade` prints "Nothing to upgrade")
        c2 = tmp_path / "case_local_wheel"
        monkeypatch.setenv("UV_TOOL_DIR", str(c2 / "tools"))
        monkeypatch.setenv("UV_TOOL_BIN_DIR", str(c2 / "bin"))
        monkeypatch.setenv("UV_CACHE_DIR", str(c2 / "cache"))
        monkeypatch.setenv("UV_DEFAULT_INDEX", idx_url)

        subprocess.run(
            ["uv", "tool", "install", str(w10)],
            check=True,
            capture_output=True,
            text=True,
        )
        whl_receipt = inspect_uv_tool_receipt("dh-utest-cli")
        assert whl_receipt is not None and whl_receipt["pinned"] is True

        ok2, _out2 = run_dual_upgrade("uv", "dh-utest-cli", core_package="dh-utest-core")
        assert ok2 is True
        assert _installed_versions(c2 / "tools") == ("1.1.0", "1.1.0")
        whl_after = inspect_uv_tool_receipt("dh-utest-cli")
        assert whl_after is not None and whl_after["pinned"] is False
    finally:
        srv.shutdown()
        srv.server_close()
