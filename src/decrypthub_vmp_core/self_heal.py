"""User-side AI Agent self-heal diagnostics, actionable errors & sanitized GitHub Issue builder."""
from __future__ import annotations

import platform
import re
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any

from .native_bridge import get_native_status
from .patch_overlay import PatchOverlayManager, get_default_overlay
from .pkg_updater import CORE_PACKAGE_NAME, detect_cli_install_method

REPO_SLUG = "decrypthub/decrypthub-vmp-core"
REPO_URL = f"https://github.com/{REPO_SLUG}"
ISSUES_URL = f"{REPO_URL}/issues"

_CORE_SRC_DIR = Path(__file__).resolve().parent

_DISALLOWED_BINARY_EXTS = {
    ".so", ".dylib", ".dll", ".exe", ".bin", ".dmp", ".dump", ".raw", ".apk", ".ipa",
    ".dex", ".oat", ".vdex", ".art", ".elf", ".macho", ".o", ".a", ".lib", ".dhbox",
    ".sqlite", ".sqlite3", ".db", ".zip", ".tar", ".gz", ".xz", ".7z", ".rar",
    ".pcap", ".pcapng", ".har", ".img", ".iso", ".png", ".jpg", ".jpeg", ".pdf",
}

_WIN_USER_PATH_RE = re.compile(r"(?i)[A-Z]:[\\/]+Users[\\/]+[^\\/\s'\"`]+")
_MAC_USER_PATH_RE = re.compile(r"/Users/[^/\s'\"`]+")
_LINUX_USER_PATH_RE = re.compile(r"/home/[^/\s'\"`]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_KNOWN_TOKEN_RE = re.compile(
    r"\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})\b"
)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|password|passwd|authorization|bearer|cookie|"
    r"session[_-]?id|private[_-]?key|access[_-]?key|imei|imsi|android[_-]?id|udid|idfa)\b"
    r"(\s*[:=]\s*['\"]?)([^\s'\"&,;}{]{6,})"
)
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_LONG_HEX_RE = re.compile(r"(?<!0x)(?<![0-9a-fA-F])[0-9a-fA-F]{32,}(?![0-9a-fA-F])")
_LONG_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{44,}={0,2}(?![A-Za-z0-9+/=])")


def collect_runtime_diagnostics(*, patch_dir: str | Path | None = None) -> dict[str, Any]:
    """Return structured environment, native backend, install method, and user-patch status."""
    from . import __version__

    mgr = get_default_overlay(patch_dir)
    mgr.reload_if_changed()
    return {
        "coreVersion": __version__,
        "nativeBackend": get_native_status(),
        "pythonExecutable": sys.executable,
        "pythonVersion": platform.python_version(),
        "platform": platform.platform(),
        "installMethod": detect_cli_install_method("dh-vmp", package_name=CORE_PACKAGE_NAME),
        "coreSourceDir": str(_CORE_SRC_DIR),
        "userPatchDir": str(mgr.patch_dir),
        "loadedPatches": mgr.list_loaded_patches(),
        "patchErrors": mgr.get_errors(),
        "repoUrl": REPO_URL,
        "issuesUrl": ISSUES_URL,
    }


def _safe_filename_stem(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]+", "_", raw).strip("_")
    return (cleaned[:48] or "custom")


def build_actionable_error(
    kind: str,
    detail: str,
    *,
    symbol: str | None = None,
    syscall_nr: int | None = None,
    abi: str = "linux",
    patch_dir: str | Path | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct a structured, AI-Agent-actionable self-heal hint with exact source file & patch snippet."""
    mgr = get_default_overlay(patch_dir)
    pdir = mgr.patch_dir
    cat = (kind or "emulation_error").strip().lower()

    source_map = {
        "unhandled_stub": _CORE_SRC_DIR / "emu_stubs.py",
        "unhandled_syscall": _CORE_SRC_DIR / "os" / ("ios" if abi == "darwin" else "android") / "syscalls.py",
        "jni_missing_mock": _CORE_SRC_DIR / "os" / "android" / "jni_ext.py",
        "objc_missing_selector": _CORE_SRC_DIR / "os" / "ios" / "objc.py",
        "unmapped_memory": _CORE_SRC_DIR / "emu_workbench.py",
        "patch_error": _CORE_SRC_DIR / "patch_overlay.py",
        "emulation_error": _CORE_SRC_DIR / "emu_workbench.py",
    }
    exact_src = str(source_map.get(cat, _CORE_SRC_DIR / "emu_workbench.py"))

    if cat == "unhandled_stub":
        sym = symbol or "missing_symbol"
        stem = _safe_filename_stem(sym)
        suggested_path = str(pdir / "stubs" / f"fix_{stem}.py")
        suggested_code = (
            "from decrypthub_vmp_core.patch_overlay import register_stub\n\n"
            f'@register_stub("{sym}")\n'
            f"def stub_{stem}(wb):\n"
            "    # Inspect args with wb.uc.reg_read(...) and return int/str/bytes\n"
            "    return 0\n"
        )
    elif cat == "unhandled_syscall":
        nr = int(syscall_nr) if syscall_nr is not None else 0
        suggested_path = str(pdir / "syscalls" / f"fix_{abi}_svc_{nr}.py")
        suggested_code = (
            "from decrypthub_vmp_core.patch_overlay import register_syscall\n\n"
            f'@register_syscall({nr}, abi="{abi}")\n'
            f"def svc_{abi}_{nr}(wb, args):\n"
            "    # args = [x0, x1, x2, x3, x4, x5]\n"
            "    return 0\n"
        )
    elif cat == "jni_missing_mock":
        sym = symbol or "com/example/Class.method"
        cls_p, _, meth_p = sym.partition(".")
        if not meth_p:
            cls_p, meth_p = "*", cls_p
        stem = _safe_filename_stem(meth_p)
        suggested_path = str(pdir / "jni" / f"fix_{stem}.py")
        suggested_code = (
            "from decrypthub_vmp_core.patch_overlay import register_jni_mock\n\n"
            f'@register_jni_mock("{cls_p}", "{meth_p}")\n'
            f"def mock_{stem}(wb, target_handle, raw_args):\n"
            '    return ""\n'
        )
    elif cat == "objc_missing_selector":
        sym = symbol or "NSObject.selector"
        cls_p, _, sel_p = sym.partition(".")
        if not sel_p:
            cls_p, sel_p = "*", cls_p
        stem = _safe_filename_stem(sel_p)
        suggested_path = str(pdir / "ios" / f"fix_{stem}.py")
        suggested_code = (
            "from decrypthub_vmp_core.patch_overlay import register_objc_mock\n\n"
            f'@register_objc_mock("{cls_p}", "{sel_p}")\n'
            f"def mock_{stem}(wb, runtime, receiver_ptr, raw_args):\n"
            "    return 0\n"
        )
    elif cat == "unmapped_memory":
        suggested_path = str(pdir / "vfs" / "fix_memory_or_env.py")
        suggested_code = (
            "# Unmapped memory access usually means missing companion .so (pass extra_binaries),\n"
            "# missing .init_array / JNI_OnLoad (pass run_init_arrays=True), or missing live page\n"
            "# (enable lazy_live_fetch=True or capture a snapshot via vmp_snapshot_for_emu).\n"
        )
    else:
        suggested_path = str(pdir / "stubs" / "fix_custom.py")
        suggested_code = (
            "from decrypthub_vmp_core.patch_overlay import register_stub\n\n"
            '# Drop a targeted stub/syscall patch here and re-run (hot-reloads automatically).\n'
        )

    out: dict[str, Any] = {
        "errorCategory": cat,
        "message": detail,
        "exactSourceFile": exact_src,
        "userPatchDir": str(pdir),
        "suggestedPatchPath": suggested_path,
        "suggestedPatchCode": suggested_code,
        "reportIssueCommand": "dh-vmp report-issue --include-patches",
    }
    if extra:
        out["details"] = extra
    return out


def sanitize_text(text: str) -> tuple[str, list[str]]:
    """Redact user home paths, tokens, secrets, UUIDs, IMEIs, and long hex/base64 blobs."""
    if not text:
        return "", []
    warnings: list[str] = []
    cur = str(text)

    def _sub(pattern: re.Pattern[str], repl: Any, label: str) -> None:
        nonlocal cur
        new_cur, count = pattern.subn(repl, cur)
        if count > 0:
            cur = new_cur
            warnings.append(f"Redacted {count} occurrence(s) of {label}.")

    _sub(_WIN_USER_PATH_RE, "<USER_HOME>", "Windows user path")
    _sub(_MAC_USER_PATH_RE, "<USER_HOME>", "macOS user path")
    _sub(_LINUX_USER_PATH_RE, "<USER_HOME>", "Linux user path")
    _sub(_JWT_RE, "<REDACTED_JWT>", "JWT token")
    _sub(_KNOWN_TOKEN_RE, "<REDACTED_TOKEN>", "API/GitHub token")
    _sub(_KV_SECRET_RE, r"\1\2<REDACTED_SECRET>", "key/secret/IMEI/credential value")
    _sub(_UUID_RE, "<REDACTED_UUID>", "UUID")
    _sub(_LONG_HEX_RE, "<REDACTED_HEX>", "long hex blob (>=32 hex chars)")
    _sub(_LONG_B64_RE, "<REDACTED_B64>", "long base64 blob (>=44 chars)")
    return cur, warnings


def check_attachment_allowed(path: str | Path) -> tuple[bool, str]:
    """Reject binary artifacts, dumps, databases, and archives from ever entering issue reports."""
    p = Path(path).expanduser()
    suffix = p.suffix.lower()
    if suffix in _DISALLOWED_BINARY_EXTS:
        return (
            False,
            f"Refused attachment '{p.name}': binary/dump file type '{suffix}' is strictly forbidden in GitHub issue reports.",
        )
    if p.is_file():
        try:
            size = p.stat().st_size
            if size > 128 * 1024:
                return (
                    False,
                    f"Refused attachment '{p.name}': file size ({size} bytes) exceeds 128 KiB text limit.",
                )
            sample = p.read_bytes()[:4096]
            if b"\x00" in sample:
                return (
                    False,
                    f"Refused attachment '{p.name}': binary content (NUL bytes detected) is strictly forbidden in GitHub issue reports.",
                )
            if sample[:4] in (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"PK\x03\x04"):
                return (
                    False,
                    f"Refused attachment '{p.name}': executable/archive magic header detected.",
                )
        except OSError as exc:
            return False, f"Refused attachment '{p.name}': unreadable ({exc})."
    return True, "allowed"


def _sanitize_repro_insns(repro_insns: list[int | str] | None) -> tuple[list[str], list[str]]:
    """Keep at most 16 ARM64 instruction words and anonymize any symbol/address metadata."""
    if not repro_insns:
        return [], []
    warnings: list[str] = []
    trimmed = list(repro_insns)
    if len(trimmed) > 16:
        warnings.append(f"Truncated repro instruction snippet from {len(trimmed)} to 16 ARM64 words.")
        trimmed = trimmed[:16]
    cleaned: list[str] = []
    for idx, item in enumerate(trimmed):
        if isinstance(item, int):
            cleaned.append(f"0x{idx * 4:04x}: .word 0x{item & 0xFFFFFFFF:08x}")
        else:
            s = str(item).strip()
            # Replace absolute VAs >= 0x100000 with anonymized relative offset + strip symbol names
            s = re.sub(r"\b0x[0-9a-fA-F]{6,}\b", f"0x{0x1000 + idx * 4:x}", s)
            s = re.sub(r"<[^>]+>", "<anon_sym>", s)
            cleaned.append(f"0x{idx * 4:04x}: {s}")
    return cleaned, warnings


def _collect_git_diff_if_editable(core_src_dir: Path) -> str | None:
    repo_root = core_src_dir.parent.parent
    if not (repo_root / ".git").exists():
        return None
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_root), "diff", "--no-color"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout[:12000]
    except Exception:
        return None
    return None


def build_sanitized_issue_report(
    *,
    title: str | None = None,
    error_category: str = "emulation_error",
    error_message: str = "",
    repro_insns: list[int | str] | None = None,
    repro_registers: dict[str, Any] | None = None,
    include_patches: bool = True,
    include_git_diff: bool = False,
    attachments: list[str | Path] | None = None,
    patch_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Build a strictly sanitized Markdown GitHub issue report, `gh` CLI command, and web URL."""
    diag = collect_runtime_diagnostics(patch_dir=patch_dir)
    all_warnings: list[str] = []

    raw_title = title or f"[{error_category}] {error_message[:64] or 'VMP core issue report'}"
    clean_title, w_title = sanitize_text(raw_title)
    all_warnings.extend(w_title)
    clean_title = clean_title.replace("\n", " ").strip()[:120]

    clean_msg, w_msg = sanitize_text(error_message)
    all_warnings.extend(w_msg)

    repro_lines, w_repro = _sanitize_repro_insns(repro_insns)
    all_warnings.extend(w_repro)

    # Anonymize register snapshot (mask large heap/image pointers to low 12 bits)
    anon_regs: dict[str, str] = {}
    if isinstance(repro_registers, dict):
        for k, v in list(repro_registers.items())[:16]:
            rk = re.sub(r"[^A-Za-z0-9_]", "", str(k).lower())[:12]
            try:
                iv = int(v, 0) if isinstance(v, str) else int(v)
                anon_regs[rk] = f"<ptr+0x{iv & 0xFFF:03x}>" if iv >= 0x100000 else hex(iv)
            except Exception:
                anon_regs[rk] = "<val>"

    # Inspect requested attachments and reject any binary/dump files
    accepted_attachments: list[tuple[str, str]] = []
    rejected_attachments: list[str] = []
    for att in attachments or ():
        ok_att, msg_att = check_attachment_allowed(att)
        if not ok_att:
            rejected_attachments.append(msg_att)
            all_warnings.append(msg_att)
            continue
        p = Path(att).expanduser()
        if p.is_file():
            raw_txt = p.read_text(encoding="utf-8", errors="replace")[:8000]
            clean_txt, w_att = sanitize_text(raw_txt)
            all_warnings.extend(w_att)
            accepted_attachments.append((p.name, clean_txt))

    # Optionally include sanitized user patch files
    patch_snippets: list[tuple[str, str]] = []
    if include_patches:
        mgr = PatchOverlayManager(diag["userPatchDir"])
        for pfile in mgr._discover_patch_files()[:8]:
            ok_p, msg_p = check_attachment_allowed(pfile)
            if not ok_p:
                all_warnings.append(msg_p)
                continue
            try:
                raw_p = pfile.read_text(encoding="utf-8", errors="replace")[:8000]
                clean_p, w_p = sanitize_text(raw_p)
                all_warnings.extend(w_p)
                rel = pfile.relative_to(mgr.patch_dir).as_posix()
                patch_snippets.append((rel, clean_p))
            except OSError:
                continue

    diff_text = ""
    if include_git_diff:
        raw_diff = _collect_git_diff_if_editable(_CORE_SRC_DIR)
        if raw_diff:
            diff_text, w_d = sanitize_text(raw_diff)
            all_warnings.extend(w_d)

    # Sanitize diagnostics strings before embedding
    diag_py_exe, _ = sanitize_text(str(diag["pythonExecutable"]))
    diag_patch_dir, _ = sanitize_text(str(diag["userPatchDir"]))
    nb = diag["nativeBackend"]
    nb_caps = ", ".join(nb.get("capabilities") or ()) or "none"
    nb_lib_clean, _ = sanitize_text(str(nb.get("nativeLibPath") or ""))

    md_lines: list[str] = [
        f"## Summary ({error_category})",
        "",
        clean_msg or "_Describe the issue and expected behavior._",
        "",
        "## Environment Diagnostics",
        f"- **decrypthub-vmp-core**: `{diag['coreVersion']}`",
        f"- **Install Method**: `{diag['installMethod']}`",
        f"- **Native Backend**: `{nb['backend']}` (available={nb['available']}, version={nb.get('version')}, capabilities=[{nb_caps}])",
        *([f"- **Native Library**: `{nb_lib_clean}`"] if nb_lib_clean else []),
        f"- **Python**: `{diag['pythonVersion']}` (`{diag_py_exe}`)",
        f"- **OS**: `{diag['platform']}`",
        f"- **User Patch Dir**: `{diag_patch_dir}` (loaded={len(diag['loadedPatches'])}, errors={len(diag['patchErrors'])})",
        "",
    ]

    if repro_lines:
        md_lines.extend([
            "## Sanitized Minimal Repro (<= 16 ARM64 Instructions)",
            "```text",
            *repro_lines,
            "```",
            "",
        ])

    if anon_regs:
        md_lines.extend([
            "## Anonymized Register State",
            "```json",
            "{" + ", ".join(f'"{k}": "{v}"' for k, v in anon_regs.items()) + "}",
            "```",
            "",
        ])

    if patch_snippets:
        md_lines.append("## User Patch Overlay Snippet(s)")
        for rel, body in patch_snippets:
            md_lines.extend([f"### `{rel}`", "```python", body.rstrip(), "```", ""])

    if diff_text:
        md_lines.extend(["## Local `git diff` (Sanitized)", "```diff", diff_text.rstrip(), "```", ""])

    if accepted_attachments:
        md_lines.append("## Sanitized Text Attachments")
        for aname, abody in accepted_attachments:
            md_lines.extend([f"### `{aname}`", "```text", abody.rstrip(), "```", ""])

    if all_warnings:
        md_lines.extend([
            "## Privacy & Sanitization Notes",
            *[f"- {w}" for w in dict.fromkeys(all_warnings)],
            "",
        ])

    markdown = "\n".join(md_lines).rstrip() + "\n"
    # Pre-filled GitHub web URL (keep query string <= 4000 chars for browser safety)
    url_body = markdown if len(markdown) <= 3200 else (markdown[:3100] + "\n\n...(truncated for URL; attach full report file)...")
    query = urllib.parse.urlencode({"title": clean_title, "body": url_body})
    issue_url = f"{ISSUES_URL}/new?{query}"

    gh_argv = [
        "gh", "issue", "create",
        "--repo", REPO_SLUG,
        "--title", clean_title,
        "--body-file", "<REPORT_MD_PATH>",
    ]
    gh_cmd_str = (
        f'gh issue create --repo {REPO_SLUG} '
        f'--title "{clean_title.replace(chr(34), chr(39))}" '
        "--body-file issue_report.md"
    )

    return {
        "title": clean_title,
        "errorCategory": error_category,
        "markdown": markdown,
        "warnings": list(dict.fromkeys(all_warnings)),
        "rejectedAttachments": rejected_attachments,
        "ghCommand": gh_cmd_str,
        "ghArgv": gh_argv,
        "issueUrl": issue_url,
        "repoUrl": REPO_URL,
    }


__all__ = [
    "ISSUES_URL",
    "REPO_SLUG",
    "REPO_URL",
    "build_actionable_error",
    "build_sanitized_issue_report",
    "check_attachment_allowed",
    "collect_runtime_diagnostics",
    "sanitize_text",
]
