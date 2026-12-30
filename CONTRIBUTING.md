# Contributing to `decrypthub-vmp-core`

[English](./docs/en/development/release-and-testing.md) · [简体中文](./docs/zh-CN/development/release-and-testing.md)

Thank you for your interest in contributing to `decrypthub-vmp-core`! Because this library is the single source of truth shared by both **AndroidDecryptHub (ADH)** and **IOSDecryptHub (IDH)**, we enforce strict architectural boundaries, cross-language contract verification, and bilingual documentation parity.

---

## Architectural Guardrails

Before submitting a pull request, please ensure your change respects these core invariants:

1. **Platform-agnostic core**: Never import `adh` or `idh` modules or hardcode host transport/RPC logic inside `decrypthub_vmp_core`. Live device capabilities must flow through `LiveBridge` callbacks.
2. **Scoped MCP schemas**: Platform-specific MCP fields (e.g., `session` for Android; `bundleId`, `processGeneration`, `pid` for iOS) must only be attached inside `vmp_tool_definitions(platform=...)` so foreign schemas never leak across hosts.
3. **TraceDB Golden Contract**: `tracedb.py`, `trace_analysis.py`, and `trace_slicer.py` share the `adh-tracedb/v6-compat` contract with ADH's TypeScript engine. Any change to trace folding, backward taint slicing, or TraceDB output semantics must preserve compatibility and pass ADH's cross-language parity tests.
4. **No duplicate copies downstream**: Do not copy modules back into ADH or IDH; all shared PC-side VMP capabilities belong here.
5. **Bilingual documentation parity**: User-facing changes to public APIs, MCP tools, data formats, or release behavior must update both `docs/en/` and `docs/zh-CN/` (and `README.md` / `README.zh-CN.md` when applicable) in the same pull request.

---

## Local Development Setup

Requires **Python 3.10+**.

```bash
git clone https://github.com/decrypthub/decrypthub-vmp-core.git
cd decrypthub-vmp-core
python -m pip install -e ".[dev]"
```

### Verification Commands

Run all checks before opening a PR:

```bash
# 1. Unit and regression tests
# (On Windows, pass -p no:faulthandler to silence benign Unicorn QEMU SEH guard-page noise)
python -m pytest -p no:faulthandler -v

# 2. Documentation parity and link integrity check
python scripts/check_docs.py

# 3. Code lint check
ruff check src tests

# 4. Distribution build and metadata validation
python -m build
python -m twine check dist/decrypthub_vmp_core-*.whl dist/decrypthub_vmp_core-*.tar.gz
```

If you modified shared trace/slicing/TraceDB semantics or public MCP schemas, also run downstream regression tests when working inside the DecryptHub multi-repo workspace:
- **ADH CLI**: `PYTHONPATH=src pytest -p no:faulthandler -q` (including `tests/test_cross_lang_trace_parity.py`)
- **IDH CLI**: `PYTHONPATH=src pytest -p no:faulthandler -q`

---

## Code & Commit Conventions

- **Line endings**: LF (`\n`) enforced via `.gitattributes`.
- **Encoding**: UTF-8 without BOM.
- **Formatting**: Line length 100, Python 3.10+ typing (`from __future__ import annotations`), managed via `ruff`.
- **Commits**: Prefer [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `ci:`, `refactor:`, `test:`).
- **Release ordering**: Whenever ADH or IDH depends on new semantics from `decrypthub-vmp-core`, release `decrypthub-vmp-core` to PyPI **first**, verify installation, and only then tag the downstream ADH/IDH release.

For full testing matrices and release procedures, see:
- English: [docs/en/development/release-and-testing.md](./docs/en/development/release-and-testing.md)
- 简体中文：[docs/zh-CN/development/release-and-testing.md](./docs/zh-CN/development/release-and-testing.md)
