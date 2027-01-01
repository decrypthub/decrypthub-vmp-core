"""`dh-vmp` CLI entrypoint for runtime diagnostics, user patch overlay, editable dev-clone, and sanitized GitHub issue reporting."""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from .patch_overlay import PATCH_KINDS, get_default_overlay
from .patch_registry import (
    audit_patch_path,
    export_patch_pack,
    install_patch_pack,
    list_patch_packs,
    uninstall_patch_pack,
)
from .self_heal import (
    REPO_SLUG,
    REPO_URL,
    build_sanitized_issue_report,
    collect_runtime_diagnostics,
)


def _cmd_info(args: argparse.Namespace) -> int:
    diag = collect_runtime_diagnostics(patch_dir=args.patch_dir)
    if args.json:
        print(json.dumps(diag, ensure_ascii=False, indent=2))
        return 0
    nb = diag["nativeBackend"]
    ver_s = f" v{nb['version']}" if nb.get("version") else ""
    print(f"decrypthub-vmp-core : {diag['coreVersion']} ({diag['installMethod']})")
    print(f"Native backend      : {nb['backend']}{ver_s} (available={nb['available']})")
    if nb.get("nativeLibPath"):
        print(f"Native library      : {nb['nativeLibPath']}")
    if nb.get("available"):
        dyn_avail = bool(nb.get("dynarmicAvailable", False))
        dyn_path = nb.get("dynarmicPath")
        print(f"Dynarmic JIT plugin : available={dyn_avail}" + (f" ({dyn_path})" if dyn_path else " (optional; run `dh-vmp install-dynarmic`)"))
    if nb.get("capabilities"):
        print(f"Native capabilities : {', '.join(nb['capabilities'])}")
    elif nb.get("reason"):
        print(f"Native fallback     : {nb['reason']}")
    print(f"Python              : {diag['pythonVersion']} ({diag['pythonExecutable']})")
    print(f"Core source dir     : {diag['coreSourceDir']}")
    print(f"User patch dir      : {diag['userPatchDir']}")
    print(f"Loaded patches      : {len(diag['loadedPatches'])} (errors={len(diag['patchErrors'])})")
    print(f"Repository          : {diag['repoUrl']}")
    return 0


def _cmd_patches(args: argparse.Namespace) -> int:
    mgr = get_default_overlay(args.patch_dir)
    action = args.patches_action

    if action == "list":
        mgr.reload_if_changed(force=True)
        payload = {
            "patchDir": str(mgr.patch_dir),
            "loadedPatches": mgr.list_loaded_patches(),
            "patchErrors": mgr.get_errors(),
        }
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"Patch directory: {payload['patchDir']}")
            if not payload["loadedPatches"]:
                print("  (no patches loaded)")
            for item in payload["loadedPatches"]:
                print(f"  - {item['file']}")
            if payload["patchErrors"]:
                print(f"Errors ({len(payload['patchErrors'])}):")
                for err in payload["patchErrors"]:
                    print(f"  ! {err['file']}:{err.get('line')} {err['errorType']}: {err['message']}")
        return 0

    if action == "init-template":
        out_path = mgr.init_template(args.kind, args.name, overwrite=bool(args.force))
        if args.json:
            print(json.dumps({"ok": True, "path": str(out_path)}, ensure_ascii=False, indent=2))
        else:
            print(f"Created patch template: {out_path}")
        return 0

    if action == "validate":
        res = mgr.validate()
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            status = "VALID" if res["valid"] else "ERRORS_FOUND"
            print(f"[{status}] {res['patchDir']} (loaded={len(res['loadedPatches'])}, errors={len(res['patchErrors'])})")
            for err in res["patchErrors"]:
                print(f"  ! {err['file']}:{err.get('line')} {err['errorType']}: {err['message']}")
        return 0 if res["valid"] else 1

    return 2


def _cmd_patch(args: argparse.Namespace) -> int:
    action = args.patch_action
    try:
        if action == "list":
            res = list_patch_packs(patch_dir=args.patch_dir)
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                print(f"Packs directory: {res['packsDir']}")
                print("Installed packs:")
                if not res["installed"]:
                    print("  (none)")
                for item in res["installed"]:
                    safe_tag = "SAFE" if item.get("auditSafe") else "UNSAFE"
                    print(
                        f"  - {item['name']} v{item.get('version', '?')} [{item.get('platform', 'all')}] "
                        f"({safe_tag}, files={item.get('filesScanned', 0)})"
                    )
                print("Built-in official catalog:")
                for item in res["builtinCatalog"]:
                    mark = "[installed]" if item["installed"] else "[available]"
                    print(
                        f"  - {item['name']} v{item['version']} [{item['platform']}] {mark}: {item['description']}"
                    )
            return 0

        if action == "audit":
            res = audit_patch_path(args.target)
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                tag = "SAFE" if res["safe"] else "UNSAFE"
                print(f"[{tag}] scanned={res['filesScanned']} findings={len(res['findings'])}")
                for f in res["findings"]:
                    print(f"  ! {f['file']}:{f['line']} [{f['rule']}] {f['detail']}")
            return 0 if res["safe"] else 1

        if action == "install":
            res = install_patch_pack(args.source, patch_dir=args.patch_dir, force=bool(args.force))
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                meta = res.get("installed", {})
                print(f"Installed patch pack `{meta.get('name', args.source)}` -> {res['path']}")
            return 0

        if action == "uninstall":
            res = uninstall_patch_pack(args.name, patch_dir=args.patch_dir)
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                if res.get("ok"):
                    print(f"Uninstalled patch pack `{res['name']}`")
                else:
                    print(f"Error: {res.get('error')}")
            return 0 if res.get("ok") else 1

        if action == "export":
            res = export_patch_pack(
                args.src_dir,
                args.out,
                name=args.name,
                version=args.version,
                platform=args.platform,
                description=args.description or "",
            )
            if args.json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                print(f"Exported sanitized patch pack `{args.name}` ({res['filesExported']} files) -> {res['outZip']}")
            return 0
    except Exception as exc:
        err_payload = {"ok": False, "error": str(exc)}
        if args.json:
            print(json.dumps(err_payload, ensure_ascii=False, indent=2))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 2


def _detect_dynarmic_platform_asset() -> tuple[str, str]:
    mach = platform.machine().lower()
    is_arm64 = mach in {"arm64", "aarch64"}
    if sys.platform == "win32":
        return "win-x64", "dh_dynarmic.dll"
    if sys.platform == "darwin":
        return ("macos-arm64" if is_arm64 else "macos-x64"), "libdh_dynarmic.dylib"
    return ("linux-arm64" if is_arm64 else "linux-x64"), "libdh_dynarmic.so"


def _cmd_install_dynarmic(args: argparse.Namespace) -> int:
    label, lib_name = _detect_dynarmic_platform_asset()
    dest_dir = Path(args.dest).expanduser().resolve() if args.dest else (Path.home() / ".decrypthub" / "native").resolve()
    asset_name = f"dh_dynarmic-{label}.zip"
    if args.tag:
        base_url = f"{REPO_URL}/releases/download/{args.tag}"
    else:
        base_url = f"{REPO_URL}/releases/latest/download"
    zip_url = f"{base_url}/{asset_name}"
    sha_url = f"{base_url}/{asset_name}.sha256"
    target_lib = dest_dir / lib_name

    if args.dry_run:
        payload = {
            "dryRun": True,
            "platformLabel": label,
            "libraryName": lib_name,
            "assetUrl": zip_url,
            "sha256Url": sha_url,
            "installPath": str(target_lib),
            "localBuildDocs": "native/dynarmic_bridge/README.md",
        }
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"Platform asset : {asset_name} ({lib_name})")
            print(f"Download URL   : {zip_url}")
            print(f"Checksum URL   : {sha_url}")
            print(f"Install target : {target_lib}")
        return 0

    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(sha_url, timeout=30) as resp:
            sha_text = resp.read().decode("utf-8", errors="replace").strip()
        expected_sha = sha_text.split()[0].lower() if sha_text else ""
        if len(expected_sha) != 64:
            raise ValueError(f"Invalid SHA-256 manifest content from {sha_url}: {sha_text!r}")

        tmp_zip = dest_dir / f".{asset_name}.download"
        with urllib.request.urlopen(zip_url, timeout=120) as resp:
            blob = resp.read()
        actual_sha = hashlib.sha256(blob).hexdigest().lower()
        if actual_sha != expected_sha:
            raise ValueError(f"SHA-256 mismatch for {asset_name}: expected {expected_sha}, got {actual_sha}")
        tmp_zip.write_bytes(blob)
        try:
            with zipfile.ZipFile(tmp_zip, "r") as zf:
                member = next((m for m in zf.namelist() if Path(m).name == lib_name), None)
                if member is None:
                    raise FileNotFoundError(f"Archive {asset_name} does not contain {lib_name}")
                target_lib.write_bytes(zf.read(member))
        finally:
            tmp_zip.unlink(missing_ok=True)

        payload = {
            "ok": True,
            "installedPath": str(target_lib),
            "sha256": actual_sha,
            "assetUrl": zip_url,
        }
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"Installed Dynarmic JIT plugin ({actual_sha[:12]}...) -> {target_lib}")
        return 0
    except Exception as exc:
        err = {
            "ok": False,
            "error": str(exc),
            "hint": "If prebuilt release assets are not yet published for this tag, build locally from `native/dynarmic_bridge/` (see README.md).",
        }
        if args.json:
            print(json.dumps(err, ensure_ascii=False, indent=2))
        else:
            print(f"Error installing dh_dynarmic: {exc}", file=sys.stderr)
            print(f"Hint: {err['hint']}", file=sys.stderr)
        return 1


def _cmd_dev_clone(args: argparse.Namespace) -> int:
    target_dir = Path(args.dir).expanduser().resolve() if args.dir else (Path.cwd() / "decrypthub-vmp-core").resolve()
    clone_cmd = ["git", "clone", f"{REPO_URL}.git", str(target_dir)]
    install_cmd = [sys.executable, "-m", "pip", "install", "-e", f"{target_dir}[dev]"]

    if args.dry_run:
        payload = {
            "dryRun": True,
            "targetDir": str(target_dir),
            "commands": [clone_cmd, install_cmd],
        }
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print("Dry-run commands:")
            print("  " + " ".join(clone_cmd))
            print("  " + " ".join(install_cmd))
        return 0

    if not target_dir.exists():
        res = subprocess.run(clone_cmd, check=False)
        if res.returncode != 0:
            return res.returncode
    res_pip = subprocess.run(install_cmd, check=False)
    return res_pip.returncode


def _cmd_report_issue(args: argparse.Namespace) -> int:
    from_data: dict[str, Any] = {}
    if args.from_json:
        raw = json.loads(Path(args.from_json).expanduser().read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            from_data = raw

    err_cat = args.category or (from_data.get("actionableError") or {}).get("errorCategory") or from_data.get("errorCategory") or "emulation_error"
    err_msg = args.message or from_data.get("error") or (from_data.get("actionableError") or {}).get("message") or ""
    crash = from_data.get("crashDiagnostics") or {}
    repro_regs = crash.get("regs") if isinstance(crash, dict) else from_data.get("regs")
    repro_insns = from_data.get("reproInsns")
    if not repro_insns and isinstance(crash, dict) and crash.get("crashInsn"):
        repro_insns = [crash["crashInsn"]]

    rep = build_sanitized_issue_report(
        title=args.title,
        error_category=str(err_cat),
        error_message=str(err_msg),
        repro_insns=repro_insns,
        repro_registers=repro_regs,
        include_patches=bool(args.include_patches),
        include_git_diff=bool(args.include_git_diff),
        attachments=list(args.attach or ()),
        patch_dir=args.patch_dir,
    )

    out_file: Path | None = None
    if args.out:
        out_file = Path(args.out).expanduser().resolve()
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(rep["markdown"], encoding="utf-8")
        rep["outFile"] = str(out_file)
        rep["ghCommand"] = rep["ghCommand"].replace("issue_report.md", str(out_file))

    if args.submit:
        body_path = out_file or (Path.cwd() / "decrypthub_vmp_issue_report.md")
        if out_file is None:
            body_path.write_text(rep["markdown"], encoding="utf-8")
        cmd = [
            "gh", "issue", "create",
            "--repo", REPO_SLUG,
            "--title", rep["title"],
            "--body-file", str(body_path),
        ]
        res = subprocess.run(cmd, check=False, capture_output=True, text=True)
        rep["submitted"] = (res.returncode == 0)
        rep["submitOutput"] = ((res.stdout or "") + (res.stderr or "")).strip()

    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(rep["markdown"])
        print("---")
        print(f"gh CLI command : {rep['ghCommand']}")
        print(f"GitHub Web URL : {rep['issueUrl']}")
        if rep["warnings"]:
            print("Sanitizer notes:")
            for w in rep["warnings"]:
                print(f"  * {w}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dh-vmp", description="DecryptHub VMP Core diagnostics, patch overlay & issue reporter")
    p.add_argument("--patch-dir", default=None, help="Override user patch overlay directory (default ~/.decrypthub/vmp-patches)")
    sub = p.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="Show core version, install method, native backend, and user patch diagnostics")
    p_info.add_argument("--json", action="store_true", help="Output JSON")
    p_info.set_defaults(func=_cmd_info)

    p_patches = sub.add_parser("patches", help="Manage sandboxed hot-reload user patches")
    psub = p_patches.add_subparsers(dest="patches_action", required=True)

    pp_list = psub.add_parser("list", help="List loaded user patches and errors")
    pp_list.add_argument("--json", action="store_true")
    pp_list.set_defaults(func=_cmd_patches)

    pp_init = psub.add_parser("init-template", help="Create a starter patch file template")
    pp_init.add_argument("kind", choices=list(PATCH_KINDS))
    pp_init.add_argument("name")
    pp_init.add_argument("--force", action="store_true", help="Overwrite existing template file")
    pp_init.add_argument("--json", action="store_true")
    pp_init.set_defaults(func=_cmd_patches)

    pp_val = psub.add_parser("validate", help="Validate syntax and loadability of all user patches")
    pp_val.add_argument("--json", action="store_true")
    pp_val.set_defaults(func=_cmd_patches)

    p_pack = sub.add_parser("patch", help="Install, audit, list, uninstall & export AST-sandboxed community patch packs")
    pksub = p_pack.add_subparsers(dest="patch_action", required=True)

    pk_list = pksub.add_parser("list", help="List installed patch packs and built-in official catalog")
    pk_list.add_argument("--json", action="store_true")
    pk_list.set_defaults(func=_cmd_patch)

    pk_audit = pksub.add_parser("audit", help="Run strict fail-closed AST security audit on a file, folder, or .zip pack")
    pk_audit.add_argument("target", help="Path to .py file, directory, or .zip pack")
    pk_audit.add_argument("--json", action="store_true")
    pk_audit.set_defaults(func=_cmd_patch)

    pk_inst = pksub.add_parser("install", help="Install a built-in pack name, local folder, or .zip archive after AST audit")
    pk_inst.add_argument("source", help="Built-in pack name (e.g. android-bionic-ext), directory, or .zip path")
    pk_inst.add_argument("--force", action="store_true", help="Overwrite an already installed pack")
    pk_inst.add_argument("--json", action="store_true")
    pk_inst.set_defaults(func=_cmd_patch)

    pk_un = pksub.add_parser("uninstall", help="Uninstall an installed patch pack")
    pk_un.add_argument("name", help="Installed pack name")
    pk_un.add_argument("--json", action="store_true")
    pk_un.set_defaults(func=_cmd_patch)

    pk_exp = pksub.add_parser("export", help="Audit, hash, and export a local patch directory to a shareable .zip pack")
    pk_exp.add_argument("src_dir", help="Source patch directory")
    pk_exp.add_argument("--out", required=True, help="Output .zip path")
    pk_exp.add_argument("--name", required=True, help="Pack name ([a-z0-9_-])")
    pk_exp.add_argument("--version", default="1.0.0", help="Pack semver")
    pk_exp.add_argument("--platform", default="all", choices=["all", "android", "ios"], help="Target platform")
    pk_exp.add_argument("--description", default="", help="Pack description")
    pk_exp.add_argument("--json", action="store_true")
    pk_exp.set_defaults(func=_cmd_patch)

    p_dyn = sub.add_parser("install-dynarmic", help="Download and SHA-256-verify the optional dh_dynarmic ARM64 JIT plugin")
    p_dyn.add_argument("--tag", default=None, help="Release tag (e.g. dynarmic-v0.6.0); defaults to latest")
    p_dyn.add_argument("--dest", default=None, help="Install directory (default ~/.decrypthub/native)")
    p_dyn.add_argument("--dry-run", action="store_true", help="Show resolved platform URL & destination without downloading")
    p_dyn.add_argument("--json", action="store_true")
    p_dyn.set_defaults(func=_cmd_install_dynarmic)

    p_clone = sub.add_parser("dev-clone", help="Clone decrypthub-vmp-core and install editable into active Python")
    p_clone.add_argument("--dir", default=None, help="Target clone directory")
    p_clone.add_argument("--dry-run", action="store_true", help="Print commands without executing")
    p_clone.add_argument("--json", action="store_true")
    p_clone.set_defaults(func=_cmd_dev_clone)

    p_rep = sub.add_parser("report-issue", help="Generate a strictly sanitized GitHub issue report")
    p_rep.add_argument("--from-json", default=None, help="Optional MCP/workbench JSON result file to extract error context from")
    p_rep.add_argument("--title", default=None, help="Custom issue title")
    p_rep.add_argument("--category", default=None, help="Error category")
    p_rep.add_argument("--message", default=None, help="Error message summary")
    p_rep.add_argument("--include-patches", action="store_true", help="Include sanitized user patch files")
    p_rep.add_argument("--include-git-diff", action="store_true", help="Include sanitized local git diff (editable installs)")
    p_rep.add_argument("--attach", action="append", default=[], help="Attach sanitized text file (binary/dumps are strictly rejected)")
    p_rep.add_argument("--out", default=None, help="Write Markdown report to file")
    p_rep.add_argument("--submit", action="store_true", help="Submit issue via GitHub CLI (`gh issue create`)")
    p_rep.add_argument("--json", action="store_true", help="Output structured JSON")
    p_rep.set_defaults(func=_cmd_report_issue)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    ns = parser.parse_args(argv)
    return int(ns.func(ns))


if __name__ == "__main__":
    raise SystemExit(main())
