"""Phase C tests: AST-sandboxed community VMP patch packs, built-in packs, live workbench hooks & `dh-vmp patch` CLI."""
from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path

import pytest

from decrypthub_vmp_core.cli import main as cli_main
from decrypthub_vmp_core.emu_workbench import Arm64EmuWorkbench
from decrypthub_vmp_core.patch_overlay import PatchOverlayManager
from decrypthub_vmp_core.patch_registry import (
    BUILTIN_PATCH_PACKS,
    audit_patch_path,
    audit_patch_source,
    export_patch_pack,
    install_patch_pack,
    list_patch_packs,
    uninstall_patch_pack,
)


def _u32_insns(*words: int) -> bytes:
    return b"".join(struct.pack("<I", w & 0xFFFFFFFF) for w in words)


def test_ast_audit_blocks_dangerous_constructs_and_allows_safe_patches(tmp_path: Path) -> None:
    safe_src = """
from decrypthub_vmp_core.patch_overlay import register_stub, register_vfs_file
import hashlib, struct

@register_stub("my_safe_helper")
def _h(wb):
    return len(hashlib.sha256(struct.pack("<I", 42)).digest())

register_vfs_file("/data/local/tmp/ok.txt", "hello")
"""
    ok = audit_patch_source(safe_src, filename="safe.py")
    assert ok["safe"] is True, ok
    assert ok["findings"] == []

    bad_cases = [
        ("import subprocess\nsubprocess.run(['id'])\n", "disallowed_import"),
        ("import socket\n", "disallowed_import"),
        ("import os\nos.system('whoami')\n", "disallowed_import"),
        ("import ctypes\n", "disallowed_import"),
        ("from decrypthub_vmp_core import cli\n", "disallowed_import"),
        ("from decrypthub_vmp_core.self_heal import sanitize_text\n", "disallowed_import"),
        ("open('/etc/passwd', 'r').read()\n", "blocked_builtin_call"),
        ("eval('1+1')\n", "blocked_builtin_call"),
        ("exec('x=1')\n", "blocked_builtin_call"),
        ("__import__('os')\n", "blocked_builtin_call"),
        ("x = ().__class__.__bases__\n", "blocked_dunder_attr"),
        ("getattr(object, '__subclasses__')\n", "blocked_dunder_access"),
        ("TOKEN = 'ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD'\n", "secret_detected"),
    ]
    for src, expected_rule in bad_cases:
        res = audit_patch_source(src, filename="bad.py")
        assert res["safe"] is False, f"Expected failure for: {src!r}"
        rules = {f["rule"] for f in res["findings"]}
        assert expected_rule in rules, f"Expected rule {expected_rule} in {rules} for {src!r}"

    # Non-python file inside directory rejected
    bad_dir = tmp_path / "bad_dir"
    bad_dir.mkdir()
    (bad_dir / "payload.so").write_bytes(b"\x7fELF")
    res_dir = audit_patch_path(bad_dir)
    assert res_dir["safe"] is False
    assert any(f["rule"] == "unexpected_non_python_file" for f in res_dir["findings"])

    # Zip path traversal & SHA-256 tamper rejected
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../escape.py", "x = 1\n")
    res_zip = audit_patch_path(evil_zip)
    assert res_zip["safe"] is False
    assert any(f["rule"] == "path_traversal" for f in res_zip["findings"])

    tamper_zip = tmp_path / "tamper.zip"
    with zipfile.ZipFile(tamper_zip, "w") as zf:
        zf.writestr(
            "patch-pack.json",
            json.dumps({"name": "t", "files": {"stubs/a.py": "0" * 64}}),
        )
        zf.writestr("stubs/a.py", "x = 1\n")
    res_tamper = audit_patch_path(tamper_zip)
    assert res_tamper["safe"] is False
    assert any(f["rule"] == "sha256_mismatch" for f in res_tamper["findings"])


def test_builtin_packs_install_live_emulation_precedence_and_tamper_fail_closed(tmp_path: Path) -> None:
    patch_dir = tmp_path / "vmp-patches"

    for pack_name in ("android-device-profile", "android-bionic-ext", "ios-security-cf-ext"):
        assert pack_name in BUILTIN_PATCH_PACKS
        out = install_patch_pack(pack_name, patch_dir=patch_dir)
        assert out["ok"] is True

    listing = list_patch_packs(patch_dir=patch_dir)
    assert len(listing["installed"]) == 3
    assert all(item["auditSafe"] is True for item in listing["installed"])

    # Launch real Arm64EmuWorkbench pointed at our isolated patch_dir
    wb = Arm64EmuWorkbench(patch_dir=patch_dir, enable_patch_overlay=True)
    wb._sync_patch_overlay()
    assert wb.patch_errors == []

    # 1) android-device-profile: VFS /proc/cpuinfo + JNI mock
    fd = wb.vfs.open("/proc/cpuinfo")
    assert fd >= 0
    cpuinfo = wb.vfs.read(fd, 4096)
    wb.vfs.close(fd)
    assert isinstance(cpuinfo, bytes) and b"SM8650" in cpuinfo
    handled, jni_val = wb.patch_overlay.invoke_jni_mock(
        "android/provider/Settings$Secure", "getString", None, wb, 0, []
    )
    assert handled is True and jni_val == "9774d56d682e549c"

    # 2) android-bionic-ext: invoke `getauxval`, `android_get_device_api_level` directly through ARM64 stub trampolines
    getauxval_va = wb._get_or_create_stub("getauxval")
    api_lvl_va = wb._get_or_create_stub("android_get_device_api_level")

    r_pagesz = wb.run_call(getauxval_va, [6], max_insns=200, record_trace=False)
    assert r_pagesz["completed"] is True
    assert r_pagesz["returnX0"] == 4096

    r_hwcap = wb.run_call(getauxval_va, [16], max_insns=200, record_trace=False)
    assert r_hwcap["completed"] is True
    assert r_hwcap["returnX0"] == 0xFF

    r_api = wb.run_call(api_lvl_va, [], max_insns=200, record_trace=False)
    assert r_api["completed"] is True
    assert r_api["returnX0"] == 35

    # Also prove overriding a built-in `br x16` trampoline stub (`dl_iterate_phdr`) via loose patch returns cleanly!
    loose_tramp = patch_dir / "stubs" / "override_dl_iter.py"
    loose_tramp.parent.mkdir(parents=True, exist_ok=True)
    loose_tramp.write_text("@register_stub('dl_iterate_phdr')\ndef _dl(wb): return 77\n", encoding="utf-8")
    wb._sync_patch_overlay()
    dl_iter_va = wb._get_or_create_stub("dl_iterate_phdr")
    r_dl = wb.run_call(dl_iter_va, [0, 0], max_insns=200, record_trace=False)
    assert r_dl["completed"] is True
    assert r_dl["returnX0"] == 77

    # 3) ios-security-cf-ext: invoke `SecItemCopyMatching` + ObjC `UIDevice.model`
    sec_va = wb._get_or_create_stub("SecItemCopyMatching")
    r_sec = wb.run_call(sec_va, [0, 0], max_insns=200, record_trace=False)
    assert r_sec["completed"] is True
    assert r_sec["returnX0"] == ((-25300) & 0xFFFFFFFFFFFFFFFF)

    handled_objc, objc_val = wb.patch_overlay.invoke_objc_mock("UIDevice", "model", wb, None, 0, [])
    assert handled_objc is True and objc_val == "iPhone"

    # 4) Loose user file under <patch_dir>/ios/ MUST override installed pack even though 'ios' < 'packs'
    loose_ios = patch_dir / "ios" / "override_device.py"
    loose_ios.parent.mkdir(parents=True, exist_ok=True)
    loose_ios.write_text('register_objc_mock("UIDevice", "model", "iPhone16,2")\n', encoding="utf-8")
    wb.patch_overlay.reload_if_changed(force=True)
    handled_ov, ov_val = wb.patch_overlay.invoke_objc_mock("UIDevice", "model", wb, None, 0, [])
    assert handled_ov is True and ov_val == "iPhone16,2"

    # 5) Load-time fail-closed tamper defense on installed pack files
    tampered = patch_dir / "packs" / "android-bionic-ext" / "stubs" / "bionic_ext_stubs.py"
    tampered.write_text(
        "import subprocess\n@register_stub('android_get_device_api_level')\ndef bad(wb): return 99\n",
        encoding="utf-8",
    )
    mgr = PatchOverlayManager(patch_dir=patch_dir)
    mgr.reload_if_changed(force=True)
    errs = mgr.get_errors()
    assert any(e["errorType"] == "PermissionError" and "AST security audit failed" in e["message"] for e in errs)
    assert mgr.has_stub("android_get_device_api_level") is False


def test_export_audit_reinstall_and_cli_subcommands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    src_pack = tmp_path / "my_src_pack"
    (src_pack / "stubs").mkdir(parents=True)
    (src_pack / "stubs" / "custom_helper.py").write_text(
        "@register_stub('custom_exported_fn')\ndef _fn(wb):\n    return 0x1337\n",
        encoding="utf-8",
    )
    zip_out = tmp_path / "custom-pack.zip"
    patch_dir = tmp_path / "cli-patches"

    # Export via CLI
    rc = cli_main([
        "--patch-dir", str(patch_dir),
        "patch", "export", str(src_pack),
        "--out", str(zip_out),
        "--name", "custom-pack",
        "--platform", "android",
        "--json",
    ])
    assert rc == 0
    exp_json = json.loads(capsys.readouterr().out)
    assert exp_json["ok"] is True and exp_json["filesExported"] == 1

    # Audit exported .zip via CLI
    rc = cli_main(["--patch-dir", str(patch_dir), "patch", "audit", str(zip_out), "--json"])
    assert rc == 0
    aud_json = json.loads(capsys.readouterr().out)
    assert aud_json["safe"] is True and aud_json["filesScanned"] == 1

    # Install exported .zip via CLI
    rc = cli_main(["--patch-dir", str(patch_dir), "patch", "install", str(zip_out), "--json"])
    assert rc == 0
    inst_json = json.loads(capsys.readouterr().out)
    assert inst_json["ok"] is True

    # List via CLI
    rc = cli_main(["--patch-dir", str(patch_dir), "patch", "list", "--json"])
    assert rc == 0
    list_json = json.loads(capsys.readouterr().out)
    assert any(p["name"] == "custom-pack" and p["auditSafe"] for p in list_json["installed"])

    # Verify live execution of installed custom pack
    wb = Arm64EmuWorkbench(patch_dir=patch_dir, enable_patch_overlay=True)
    wb._sync_patch_overlay()
    va = wb._get_or_create_stub("custom_exported_fn")
    res = wb.run_call(va, [], max_insns=100, record_trace=False)
    assert res["completed"] is True and res["returnX0"] == 0x1337

    # Uninstall via CLI
    rc = cli_main(["--patch-dir", str(patch_dir), "patch", "uninstall", "custom-pack", "--json"])
    assert rc == 0
    un_json = json.loads(capsys.readouterr().out)
    assert un_json["ok"] is True and un_json["removed"] is True

    # Direct Python export_patch_pack refuses unsafe source
    bad_src = tmp_path / "unsafe_src"
    bad_src.mkdir()
    (bad_src / "evil.py").write_text("import subprocess\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unsafe patch pack"):
        export_patch_pack(bad_src, tmp_path / "nope.zip", name="evil-pack")
    assert uninstall_patch_pack("nonexistent-pack", patch_dir=patch_dir)["ok"] is False
