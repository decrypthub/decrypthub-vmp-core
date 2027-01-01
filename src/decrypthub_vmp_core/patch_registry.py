"""Security-Audited Community VMP Patch Pack Registry, AST Sandbox Scanner & Pack Exporter.

Manages shareable, checksum-verified environment patch packs installed into:
  ~/.decrypthub/vmp-patches/packs/<pack-name>/
    patch-pack.json
    syscalls/ | stubs/ | jni/ | ios/ | vfs/ | vmp_rules/

Every pack file passes mandatory AST static security auditing (blocking subprocess, network,
ctypes, eval/exec, host file I/O, and dunder sandbox escapes) both on `install`/`export`
and on `PatchOverlayManager` load.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
import shutil
import zipfile
from pathlib import Path
from typing import Any

from .patch_overlay import PATCH_KINDS, default_patch_dir
from .self_heal import check_attachment_allowed, sanitize_text

ALLOWED_PATCH_IMPORTS: frozenset[str] = frozenset({
    "base64",
    "binascii",
    "collections",
    "dataclasses",
    "decrypthub_vmp_core",
    "enum",
    "functools",
    "hashlib",
    "hmac",
    "itertools",
    "json",
    "math",
    "re",
    "struct",
    "time",
    "typing",
    "zlib",
})

BLOCKED_CALL_NAMES: frozenset[str] = frozenset({
    "__import__",
    "breakpoint",
    "compile",
    "delattr",
    "eval",
    "exec",
    "globals",
    "input",
    "locals",
    "open",
    "vars",
})

BLOCKED_DUNDER_ATTRS: frozenset[str] = frozenset({
    "__bases__",
    "__builtins__",
    "__class__",
    "__closure__",
    "__code__",
    "__dict__",
    "__func__",
    "__globals__",
    "__import__",
    "__loader__",
    "__mro__",
    "__spec__",
    "__subclasses__",
})

_PACK_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def audit_patch_source(source: str, *, filename: str = "<patch>") -> dict[str, Any]:
    """Run strict fail-closed AST static security audit on a single patch Python source."""
    findings: list[dict[str, Any]] = []
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        findings.append({
            "file": filename,
            "line": int(exc.lineno or 1),
            "rule": "syntax_error",
            "detail": str(exc.msg or exc),
        })
        return {"safe": False, "filesScanned": 1, "findings": findings}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".", 1)[0]
                allowed = root_mod in ALLOWED_PATCH_IMPORTS
                if root_mod == "decrypthub_vmp_core" and alias.name != "decrypthub_vmp_core.patch_overlay":
                    allowed = False
                if not allowed:
                    findings.append({
                        "file": filename,
                        "line": int(getattr(node, "lineno", 1)),
                        "rule": "disallowed_import",
                        "detail": f"Import `{alias.name}` is not in the sandboxed patch allowlist",
                    })
        elif isinstance(node, ast.ImportFrom):
            full_mod = node.module or ""
            mod = full_mod.split(".", 1)[0]
            allowed = node.level == 0 and mod in ALLOWED_PATCH_IMPORTS
            if mod == "decrypthub_vmp_core" and full_mod != "decrypthub_vmp_core.patch_overlay":
                allowed = False
            if not allowed:
                findings.append({
                    "file": filename,
                    "line": int(getattr(node, "lineno", 1)),
                    "rule": "disallowed_import",
                    "detail": f"Import from `{node.module or '.'}` is not in the sandboxed patch allowlist",
                })
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in BLOCKED_CALL_NAMES:
                findings.append({
                    "file": filename,
                    "line": int(getattr(node, "lineno", 1)),
                    "rule": "blocked_builtin_call",
                    "detail": f"Call to `{node.func.id}()` is forbidden in sandboxed patch packs",
                })
            elif isinstance(node.func, ast.Name) and node.func.id in {"getattr", "setattr"}:
                if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                    if node.args[1].value.startswith("__"):
                        findings.append({
                            "file": filename,
                            "line": int(getattr(node, "lineno", 1)),
                            "rule": "blocked_dunder_access",
                            "detail": f"Dunder reflection `{node.func.id}(..., {node.args[1].value!r})` is forbidden",
                        })
        elif isinstance(node, ast.Attribute):
            if node.attr in BLOCKED_DUNDER_ATTRS:
                findings.append({
                    "file": filename,
                    "line": int(getattr(node, "lineno", 1)),
                    "rule": "blocked_dunder_attr",
                    "detail": f"Attribute access `.{node.attr}` is forbidden in sandboxed patch packs",
                })

    # Secret leak check via self_heal sanitizer
    sanitized, redactions = sanitize_text(source)
    if redactions and sanitized != source:
        findings.append({
            "file": filename,
            "line": 1,
            "rule": "secret_detected",
            "detail": f"Source contains redactable credentials/secrets ({', '.join(redactions)})",
        })

    return {"safe": len(findings) == 0, "filesScanned": 1, "findings": findings}


def audit_patch_path(target: str | Path) -> dict[str, Any]:
    """Audit a single `.py` patch file, a patch pack directory, or a `.zip` pack archive."""
    p = Path(target).expanduser().resolve()
    all_findings: list[dict[str, Any]] = []
    files_scanned = 0

    if p.is_file() and p.suffix.lower() == ".py":
        res = audit_patch_source(p.read_text(encoding="utf-8", errors="replace"), filename=str(p))
        return res

    if p.is_file() and p.suffix.lower() == ".zip":
        with zipfile.ZipFile(p, "r") as zf:
            manifest_data: dict[str, Any] | None = None
            file_blobs: dict[str, bytes] = {}
            for info in zf.infolist():
                if info.is_dir():
                    continue
                norm = info.filename.replace("\\", "/").lstrip("/")
                if ".." in Path(norm).parts:
                    all_findings.append({
                        "file": norm,
                        "line": 1,
                        "rule": "path_traversal",
                        "detail": f"Zip member `{norm}` attempts path traversal",
                    })
                    continue
                blob = zf.read(info.filename)
                file_blobs[norm] = blob
                if norm == "patch-pack.json":
                    try:
                        manifest_data = json.loads(blob.decode("utf-8"))
                    except Exception as exc:
                        all_findings.append({
                            "file": norm,
                            "line": 1,
                            "rule": "invalid_manifest",
                            "detail": str(exc),
                        })
                elif norm.endswith(".py"):
                    files_scanned += 1
                    r = audit_patch_source(blob.decode("utf-8", errors="replace"), filename=norm)
                    all_findings.extend(r["findings"])
                else:
                    all_findings.append({
                        "file": norm,
                        "line": 1,
                        "rule": "unexpected_non_python_file",
                        "detail": f"Only `patch-pack.json` and `*.py` are allowed in a patch pack (got `{norm}`)",
                    })
            if isinstance(manifest_data, dict) and isinstance(manifest_data.get("files"), dict):
                for rel_name, expected_sha in manifest_data["files"].items():
                    actual = file_blobs.get(rel_name)
                    if actual is None:
                        all_findings.append({
                            "file": rel_name,
                            "line": 1,
                            "rule": "missing_manifest_file",
                            "detail": f"File `{rel_name}` listed in manifest is missing from archive",
                        })
                    elif _sha256_bytes(actual) != str(expected_sha).lower():
                        all_findings.append({
                            "file": rel_name,
                            "line": 1,
                            "rule": "sha256_mismatch",
                            "detail": f"SHA-256 mismatch for `{rel_name}`",
                        })
        return {"safe": len(all_findings) == 0, "filesScanned": files_scanned, "findings": all_findings}

    if p.is_dir():
        for f in sorted(p.rglob("*")):
            if not f.is_file() or "__pycache__" in f.parts:
                continue
            rel = f.relative_to(p).as_posix()
            if rel == "patch-pack.json":
                continue
            if f.suffix.lower() != ".py":
                allowed, reason = check_attachment_allowed(f)
                all_findings.append({
                    "file": rel,
                    "line": 1,
                    "rule": "unexpected_non_python_file",
                    "detail": reason or f"Non-Python file `{rel}` is not allowed inside a patch pack",
                })
                continue
            files_scanned += 1
            r = audit_patch_source(f.read_text(encoding="utf-8", errors="replace"), filename=rel)
            all_findings.extend(r["findings"])
        return {"safe": len(all_findings) == 0, "filesScanned": files_scanned, "findings": all_findings}

    return {
        "safe": False,
        "filesScanned": 0,
        "findings": [{"file": str(p), "line": 1, "rule": "not_found", "detail": f"Target does not exist: {p}"}],
    }


# =============================================================================
# Built-in Official High-Frequency Android / iOS Environment Patch Packs
# =============================================================================

BUILTIN_PATCH_PACKS: dict[str, dict[str, Any]] = {
    "android-device-profile": {
        "name": "android-device-profile",
        "version": "1.0.0",
        "platform": "android",
        "description": "Realistic Android ARM64 /proc/cpuinfo, CPU topology, Build, PackageManager & Settings.Secure JNI mocks",
        "files": {
            "vfs/android_proc_sys.py": '''"""Realistic ARM64 Android /proc & /sys VirtualFS entries."""
register_vfs_file(
    "/proc/cpuinfo",
    (
        "processor\\t: 0\\n"
        "BogoMIPS\\t: 38.40\\n"
        "Features\\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp\\n"
        "CPU implementer\\t: 0x41\\n"
        "CPU architecture: 8\\n"
        "CPU variant\\t: 0x1\\n"
        "CPU part\\t: 0xd44\\n"
        "Hardware\\t: Qualcomm Technologies, Inc SM8650\\n"
    ).encode("utf-8"),
)
register_vfs_file("/sys/devices/system/cpu/present", b"0-7\\n")
register_vfs_file("/sys/devices/system/cpu/online", b"0-7\\n")
''',
            "jni/android_device_mocks.py": '''"""Common Android Settings.Secure & PackageManager JNI mocks."""
register_jni_mock("android/provider/Settings$Secure", "getString", "9774d56d682e549c")
register_jni_mock("android/content/Context", "getPackageName", "com.decrypthub.sandbox")
register_jni_mock("android/os/Build", "getSerial", "DH0000000001")
''',
        },
    },
    "android-bionic-ext": {
        "name": "android-bionic-ext",
        "version": "1.0.0",
        "platform": "android",
        "description": "High-frequency Bionic/POSIX stubs: getauxval, android_get_device_api_level, prctl, pthread_rwlock_*",
        "files": {
            "stubs/bionic_ext_stubs.py": '''"""Extended Android Bionic native stubs for complex commercial .so libraries."""
import struct


@register_stub("getauxval")
def _stub_getauxval(wb):
    key = int(wb.uc.reg_read(199))  # X0
    # AT_PAGESZ=6 -> 4096, AT_HWCAP=16 -> basic FP/ASIMD/AES/SHA2, AT_HWCAP2=26 -> 0
    if key == 6:
        return 4096
    if key == 16:
        return 0xFF
    return 0


@register_stub("android_get_device_api_level")
def _stub_android_get_device_api_level(wb):
    return 35


@register_stub("prctl")
def _stub_prctl(wb):
    return 0


@register_stub("pthread_rwlock_init")
def _stub_rwlock_init(wb):
    return 0


@register_stub("pthread_rwlock_rdlock")
def _stub_rwlock_rdlock(wb):
    return 0


@register_stub("pthread_rwlock_wrlock")
def _stub_rwlock_wrlock(wb):
    return 0


@register_stub("pthread_rwlock_unlock")
def _stub_rwlock_unlock(wb):
    return 0


@register_stub("pthread_rwlock_destroy")
def _stub_rwlock_destroy(wb):
    return 0
''',
        },
    },
    "ios-security-cf-ext": {
        "name": "ios-security-cf-ext",
        "version": "1.0.0",
        "platform": "ios",
        "description": "High-frequency iOS Keychain (SecItem*), UIDevice, and NSBundle Objective-C/Security.framework mocks",
        "files": {
            "stubs/ios_security_stubs.py": '''"""In-memory iOS Keychain stubs (SecItemAdd / SecItemCopyMatching / SecItemUpdate / SecItemDelete)."""
_KEYCHAIN_OK = 0
_ERR_SEC_ITEM_NOT_FOUND = -25300


@register_stub("SecItemAdd")
def _stub_sec_item_add(wb):
    return _KEYCHAIN_OK


@register_stub("SecItemCopyMatching")
def _stub_sec_item_copy_matching(wb):
    return _ERR_SEC_ITEM_NOT_FOUND


@register_stub("SecItemUpdate")
def _stub_sec_item_update(wb):
    return _KEYCHAIN_OK


@register_stub("SecItemDelete")
def _stub_sec_item_delete(wb):
    return _KEYCHAIN_OK
''',
            "ios/ios_device_mocks.py": '''"""Common iOS UIDevice & NSBundle ObjC selector mocks."""
_SYNTHETIC_VENDOR_ID = "-".join(("00000000", "1111", "2222", "3333", "444444444444"))
register_objc_mock("UIDevice", "model", "iPhone")
register_objc_mock("UIDevice", "systemName", "iOS")
register_objc_mock("UIDevice", "systemVersion", "17.4")
register_objc_mock("UIDevice", "identifierForVendor", _SYNTHETIC_VENDOR_ID)
register_objc_mock("NSBundle", "bundleIdentifier", "com.decrypthub.ios.sandbox")
''',
        },
    },
}


def _packs_root(patch_dir: str | Path | None = None) -> Path:
    base = Path(patch_dir).expanduser().resolve() if patch_dir else default_patch_dir()
    return base / "packs"


def list_patch_packs(patch_dir: str | Path | None = None) -> dict[str, Any]:
    """List installed patch packs and available built-in official packs."""
    proot = _packs_root(patch_dir)
    installed: list[dict[str, Any]] = []
    if proot.is_dir():
        for d in sorted(proot.iterdir()):
            if not d.is_dir():
                continue
            mf = d / "patch-pack.json"
            meta: dict[str, Any] = {"name": d.name, "path": str(d)}
            if mf.is_file():
                try:
                    loaded = json.loads(mf.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        meta.update(loaded)
                except Exception:
                    meta["manifestError"] = "invalid JSON"
            audit = audit_patch_path(d)
            meta["auditSafe"] = audit["safe"]
            meta["filesScanned"] = audit["filesScanned"]
            installed.append(meta)

    installed_names = {x["name"] for x in installed}
    builtins = [
        {
            "name": spec["name"],
            "version": spec["version"],
            "platform": spec["platform"],
            "description": spec["description"],
            "fileCount": len(spec["files"]),
            "installed": spec["name"] in installed_names,
        }
        for spec in BUILTIN_PATCH_PACKS.values()
    ]
    return {
        "packsDir": str(proot),
        "installed": installed,
        "builtinCatalog": builtins,
    }


def install_patch_pack(
    source: str | Path,
    *,
    patch_dir: str | Path | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Install a built-in official pack, local `.zip` pack, or local pack directory after AST audit."""
    src_str = str(source).strip()
    proot = _packs_root(patch_dir)
    proot.mkdir(parents=True, exist_ok=True)

    # Case 1: Built-in pack name
    if src_str in BUILTIN_PATCH_PACKS:
        spec = BUILTIN_PATCH_PACKS[src_str]
        dest = proot / spec["name"]
        if dest.exists() and not force:
            raise FileExistsError(f"Patch pack `{spec['name']}` already installed at {dest} (pass force=True to overwrite)")
        file_hashes: dict[str, str] = {}
        for rel, content in spec["files"].items():
            audit = audit_patch_source(content, filename=rel)
            if not audit["safe"]:
                raise ValueError(f"Built-in pack `{spec['name']}` failed AST audit: {audit['findings']}")
            file_hashes[rel] = _sha256_bytes(content.encode("utf-8"))
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True, exist_ok=True)
        for rel, content in spec["files"].items():
            out_f = dest / rel
            out_f.parent.mkdir(parents=True, exist_ok=True)
            out_f.write_text(content, encoding="utf-8")
        manifest = {
            "schemaVersion": "1.0",
            "name": spec["name"],
            "version": spec["version"],
            "platform": spec["platform"],
            "description": spec["description"],
            "source": "builtin",
            "files": file_hashes,
        }
        (dest / "patch-pack.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
        return {"ok": True, "installed": manifest, "path": str(dest)}

    # Case 2: Local .zip or directory -> mandatory AST & SHA-256 audit before installation!
    p = Path(src_str).expanduser().resolve()
    audit = audit_patch_path(p)
    if not audit["safe"]:
        raise ValueError(f"Patch pack security audit FAILED ({len(audit['findings'])} finding(s)): {audit['findings']}")

    if p.is_file() and p.suffix.lower() == ".zip":
        with zipfile.ZipFile(p, "r") as zf:
            manifest = {}
            if "patch-pack.json" in zf.namelist():
                manifest = json.loads(zf.read("patch-pack.json").decode("utf-8"))
            pack_name = str(manifest.get("name") or p.stem).strip().lower()
            if not _PACK_NAME_RE.match(pack_name):
                raise ValueError(f"Invalid patch pack name: {pack_name!r}")
            dest = proot / pack_name
            if dest.exists() and not force:
                raise FileExistsError(f"Patch pack `{pack_name}` already installed at {dest}")
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(parents=True, exist_ok=True)
            for info in zf.infolist():
                if info.is_dir():
                    continue
                norm = info.filename.replace("\\", "/").lstrip("/")
                target_f = dest / norm
                target_f.parent.mkdir(parents=True, exist_ok=True)
                target_f.write_bytes(zf.read(info.filename))
        return {"ok": True, "installed": manifest or {"name": pack_name}, "path": str(dest)}

    if p.is_dir():
        mf = p / "patch-pack.json"
        manifest = json.loads(mf.read_text(encoding="utf-8")) if mf.is_file() else {}
        pack_name = str(manifest.get("name") or p.name).strip().lower()
        if not _PACK_NAME_RE.match(pack_name):
            raise ValueError(f"Invalid patch pack name: {pack_name!r}")
        dest = proot / pack_name
        if dest.exists() and not force:
            raise FileExistsError(f"Patch pack `{pack_name}` already installed at {dest}")
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(p, dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        return {"ok": True, "installed": manifest or {"name": pack_name}, "path": str(dest)}

    raise FileNotFoundError(f"Unknown patch pack name or path: {source!r}")


def uninstall_patch_pack(pack_name: str, *, patch_dir: str | Path | None = None) -> dict[str, Any]:
    name = str(pack_name).strip().lower()
    if not _PACK_NAME_RE.match(name):
        raise ValueError(f"Invalid patch pack name: {pack_name!r}")
    dest = _packs_root(patch_dir) / name
    if not dest.is_dir():
        return {"ok": False, "removed": False, "error": f"Patch pack `{name}` is not installed"}
    shutil.rmtree(dest)
    return {"ok": True, "removed": True, "name": name}


def export_patch_pack(
    src_dir: str | Path,
    out_zip: str | Path,
    *,
    name: str,
    version: str = "1.0.0",
    platform: str = "all",
    description: str = "",
) -> dict[str, Any]:
    """Audit, hash, and bundle a local patch directory into a shareable sanitized `.zip` pack."""
    pack_name = str(name).strip().lower()
    if not _PACK_NAME_RE.match(pack_name):
        raise ValueError(f"Invalid patch pack name: {name!r} (expected lowercase [a-z0-9_-])")
    src = Path(src_dir).expanduser().resolve()
    audit = audit_patch_path(src)
    if not audit["safe"]:
        raise ValueError(f"Refusing to export unsafe patch pack: {audit['findings']}")

    py_files: list[tuple[str, bytes]] = []
    for f in sorted(src.rglob("*.py")):
        if "__pycache__" in f.parts:
            continue
        rel = f.relative_to(src).as_posix()
        parts = Path(rel).parts
        if len(parts) < 2 or parts[0] not in PATCH_KINDS:
            rel = f"stubs/{f.name}"
        py_files.append((rel, f.read_bytes()))

    if not py_files:
        raise ValueError(f"No .py patch files found in {src}")

    file_hashes = {rel: _sha256_bytes(blob) for rel, blob in py_files}
    manifest = {
        "schemaVersion": "1.0",
        "name": pack_name,
        "version": str(version),
        "platform": str(platform),
        "description": str(description or f"Sanitized DecryptHub VMP patch pack `{pack_name}`"),
        "files": file_hashes,
    }
    out_p = Path(out_zip).expanduser().resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_p, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("patch-pack.json", json.dumps(manifest, indent=2, ensure_ascii=False))
        for rel, blob in py_files:
            zf.writestr(rel, blob)
    return {
        "ok": True,
        "outZip": str(out_p),
        "manifest": manifest,
        "filesExported": len(py_files),
    }


__all__ = [
    "ALLOWED_PATCH_IMPORTS",
    "BUILTIN_PATCH_PACKS",
    "audit_patch_path",
    "audit_patch_source",
    "export_patch_pack",
    "install_patch_pack",
    "list_patch_packs",
    "uninstall_patch_pack",
]
