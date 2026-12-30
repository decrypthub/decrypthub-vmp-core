## Summary / 变更摘要

Describe what this PR changes and why.

## Architectural & Contract Checklist / 架构与契约自检

- [ ] **Platform-agnostic core**: No `adh` or `idh` imports; live capabilities use `LiveBridge`.
- [ ] **Scoped MCP schemas**: Any Android/iOS-specific fields are isolated via `vmp_tool_definitions(platform=...)`.
- [ ] **TraceDB Golden Contract**: `adh-tracedb/v6-compat` compatibility preserved (or downstream ADH parity tests verified).
- [ ] **Bilingual docs synced**: Updated both `docs/en/` and `docs/zh-CN/` (and `README.md` / `README.zh-CN.md` if user-facing).

## Verification / 验证记录

- [ ] `python -m pytest -p no:faulthandler -v`
- [ ] `python scripts/check_docs.py`
- [ ] `python -m build && python -m twine check dist/decrypthub_vmp_core-*.whl dist/decrypthub_vmp_core-*.tar.gz`
- [ ] Downstream ADH / IDH regression tests (required when modifying trace/slicer/TraceDB/MCP semantics)
