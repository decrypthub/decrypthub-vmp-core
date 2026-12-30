#!/usr/bin/env python3
"""Verify bilingual documentation structure, EN/zh-CN 1:1 mirror parity, internal links, and MCP tool coverage."""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = ROOT / "docs"
EN_DIR = DOCS_DIR / "en"
ZH_DIR = DOCS_DIR / "zh-CN"

REQUIRED_ROOT_DOCS = (
    "README.md",
    "README.zh-CN.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "docs/README.md",
)

MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
HTML_HREF_RE = re.compile(r'href="([^"]+)"')
CODE_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)


def _strip_code_blocks(text: str) -> str:
    return CODE_FENCE_RE.sub("", text)


def _check_relative_links(md_path: Path, errors: list[str]) -> None:
    content = _strip_code_blocks(md_path.read_text(encoding="utf-8"))
    targets = MD_LINK_RE.findall(content) + HTML_HREF_RE.findall(content)
    for raw in targets:
        target = raw.strip().split()[0].strip("<>")
        if (
            not target
            or target.startswith(("http://", "https://", "mailto:", "#"))
        ):
            continue
        rel_path = target.split("#", 1)[0]
        if not rel_path:
            continue
        resolved = (md_path.parent / rel_path).resolve()
        if not resolved.exists():
            errors.append(f"Broken link in {md_path.relative_to(ROOT)}: {raw!r} -> {resolved}")


def main() -> int:
    errors: list[str] = []

    # 1. Check required root governance and portal documents
    for rel in REQUIRED_ROOT_DOCS:
        if not (ROOT / rel).is_file():
            errors.append(f"Missing required document: {rel}")

    if not EN_DIR.is_dir() or not ZH_DIR.is_dir():
        errors.append("Both docs/en/ and docs/zh-CN/ directories must exist.")
        for err in errors:
            print(f"[ERROR] {err}", file=sys.stderr)
        return 1

    # 2. Check strict 1:1 EN / zh-CN mirror parity
    en_files = sorted(p.relative_to(EN_DIR).as_posix() for p in EN_DIR.rglob("*.md"))
    zh_files = sorted(p.relative_to(ZH_DIR).as_posix() for p in ZH_DIR.rglob("*.md"))

    only_en = sorted(set(en_files) - set(zh_files))
    only_zh = sorted(set(zh_files) - set(en_files))
    if only_en:
        errors.append(f"Docs missing Simplified Chinese mirror in docs/zh-CN/: {only_en}")
    if only_zh:
        errors.append(f"Docs missing English mirror in docs/en/: {only_zh}")

    # 3. Verify internal relative links across root docs and docs/**
    all_md = [ROOT / r for r in REQUIRED_ROOT_DOCS if (ROOT / r).is_file()]
    all_md.extend(sorted(EN_DIR.rglob("*.md")))
    all_md.extend(sorted(ZH_DIR.rglob("*.md")))
    for md in all_md:
        _check_relative_links(md, errors)

    # 4. Verify each EN/zh-CN mirrored page links to its bilingual twin
    for rel in sorted(set(en_files) & set(zh_files)):
        en_text = (EN_DIR / rel).read_text(encoding="utf-8")
        zh_text = (ZH_DIR / rel).read_text(encoding="utf-8")
        if "zh-CN/" not in en_text:
            errors.append(f"docs/en/{rel} is missing a language-switcher link to docs/zh-CN/{rel}")
        if "en/" not in zh_text:
            errors.append(f"docs/zh-CN/{rel} is missing a language-switcher link to docs/en/{rel}")

    # 5. Verify all 9 VMP_TOOL_NAMES are documented in both MCP reference files
    sys.path.insert(0, str(ROOT / "src"))
    from decrypthub_vmp_core.mcp_tools import VMP_TOOL_NAMES  # noqa: PLC0415

    for lang in ("en", "zh-CN"):
        mcp_doc = DOCS_DIR / lang / "reference" / "mcp-tools.md"
        if mcp_doc.is_file():
            text = mcp_doc.read_text(encoding="utf-8")
            for tool_name in VMP_TOOL_NAMES:
                if tool_name not in text:
                    errors.append(f"MCP tool {tool_name!r} is missing from {mcp_doc.relative_to(ROOT)}")

    if errors:
        for err in errors:
            print(f"[ERROR] {err}", file=sys.stderr)
        return 1

    print(
        f"DOCS_OK: {len(en_files)} EN <-> {len(zh_files)} zh-CN mirrored docs, "
        f"{len(all_md)} markdown files link-checked, {len(VMP_TOOL_NAMES)} MCP tools verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
