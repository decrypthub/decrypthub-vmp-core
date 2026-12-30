# Testing, Cross-Language Parity & Release Guide

**English** | [简体中文](../../zh-CN/development/release-and-testing.md) · [English Index](../README.md)

This guide defines the verification gates, CI matrix, and ordered release workflow required when developing or publishing `decrypthub-vmp-core`.

---

## 1. Local Test Suite

Install editable development dependencies first:

```bash
python -m pip install -e ".[dev]"
```

Run the full test suite:

```bash
python -m pytest -p no:faulthandler -v
```

### Why `-p no:faulthandler` on Windows?

On Windows, Unicorn 2.1.x's QEMU JIT uses Structured Exception Handling (SEH) lazy-commit guard pages during normal emulation. When Python's `faulthandler` plugin is enabled by default in `pytest`, it prints benign `Windows fatal exception: access violation` lines to stderr even though all tests pass cleanly. Passing `-p no:faulthandler` suppresses that false-positive noise and matches `.github/workflows/ci.yml`.

### Test Suites Included

- `tests/test_vmp_core.py` — Core static analysis, emulation, trace folding, slicing, and MCP dispatch tests.
- `tests/test_audit_fixes_20261229.py` — Regression suite covering Mach-O Chained Fixups, Darwin `svc #0x80`, transient AES capture, DAG explosion guards, TraceDB weighting, ELF64 `SHT_RELR`/`APS2` relocations, and page-safe `read_cstr`.
- `tests/test_ollvm_vmp_0_2_0.py` — Comprehensive `v0.2.0` regression suite (`F01`–`F15`: `arm64e` `ptr_fmt=9/12`, `LC_DYLD_INFO_ONLY`, copied-LR `br x16`, active opcode probing, RWX `mprotect` + TB cache invalidation, overlapping snapshot segments, SIMD/NEON slicing, `w32` zero-extension, OLLVM `-sub` MBA, variable-length Direct-Threaded VMs, AES-192/SM4/ChaCha20 scanners, and honest snapshot failure reporting).

---

## 2. Documentation & Packaging Verification

Always run before committing documentation or release changes:

```bash
# Verify 1:1 EN/zh-CN mirror parity and internal Markdown links
python scripts/check_docs.py

# Lint source and tests
ruff check src tests

# Build sdist and wheel, then check PyPI metadata (PEP 639)
python -m build
python -m twine check dist/decrypthub_vmp_core-*.whl dist/decrypthub_vmp_core-*.tar.gz
```

---

## 3. Downstream Cross-Language Parity Gate

Whenever you modify shared trace folding, backward taint slicing, `TraceDB` output formats (`adh-tracedb/v6-compat`), or MCP schemas, you **must** also run downstream integration tests:

- **AndroidDecryptHub (`ADH/AndroidDecryptHub/cli`)** — includes `tests/test_cross_lang_trace_parity.py` verifying parity with ADH's TypeScript trace engine:
  ```bash
  PYTHONPATH=src pytest -p no:faulthandler -q
  ```
- **IOSDecryptHub (`IDH/IOSDecryptHub/cli`)**:
  ```bash
  PYTHONPATH=src pytest -p no:faulthandler -q
  ```

---

## 4. CI Matrix (`.github/workflows/ci.yml`)

Every push to `main` and every pull request runs across four OS/Python environments:

| Runner | Python Version | Checks |
| --- | --- | --- |
| `ubuntu-latest` | `3.10` | Version alignment (`pyproject.toml` == `__version__`), `pytest`, `build`, `twine check` |
| `ubuntu-latest` | `3.12` | Same |
| `ubuntu-latest` | `3.13` | Same |
| `windows-latest` | `3.12` | Same (with `shell: bash` and `-p no:faulthandler`) |

---

## 5. Release Procedure & Downstream Ordering

### Critical Release Order Rule

If an upcoming **ADH** or **IDH** release depends on new semantics or bug fixes in `decrypthub-vmp-core`:

1. **Release `decrypthub-vmp-core` to PyPI first** and confirm the new version is installable from PyPI.
2. Only **after** PyPI publication succeeds, push the downstream ADH / IDH release tags (ensuring downstream GitHub Actions `pip install -e ".[dev]"` resolves the required version cleanly).

### Step-by-Step Release Checklist

1. Bump the version identically in both:
   - `pyproject.toml` (`version = "X.Y.Z"`)
   - `src/decrypthub_vmp_core/__init__.py` (`__version__ = "X.Y.Z"`)
2. Update `CHANGELOG.md` and verify bilingual documentation with `python scripts/check_docs.py`.
3. Run full local verification (`pytest`, `build`, `twine check`, and downstream ADH/IDH parity tests).
4. Commit, push to `main`, and push the matching annotated tag `vX.Y.Z`:
   ```bash
   git tag -a vX.Y.Z -m "release: vX.Y.Z"
   git push origin main --follow-tags
   ```
5. `.github/workflows/release.yml` automatically:
   - Verifies `tag == pyproject.toml == __version__`
   - Runs the full test suite and builds wheel/sdist
   - Creates/updates GitHub Release `vX.Y.Z` with attached artifacts
   - Publishes to PyPI when `PYPI_API_TOKEN` secret is configured
