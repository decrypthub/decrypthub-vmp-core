"""`dh-vmp` CLI entrypoint for runtime diagnostics, user patch overlay, editable dev-clone, and sanitized GitHub issue reporting."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from .patch_overlay import PATCH_KINDS, get_default_overlay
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
