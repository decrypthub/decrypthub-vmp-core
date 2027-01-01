"""v0.4.0 tests: dual-package updater + 100M-insn Watchpoint/Checkpoint/Heatmap/Loop-Folding.

Part 1 runs deterministically on every CI platform (no NDK required).
Part 2 compiles `tests/fixtures/commercial_vmp/billion_scale_vmp.c` with real Android NDK Clang
(`-O2 -Wl,--pack-dyn-relocs=android+relr` + `llvm-strip --strip-all`) and validates 100M-insn
multi-phase I/O watchpoint localization, sparse dirty-page checkpoint resume, constant-memory
heatmap phase segmentation, and 300K-cycle online loop folding + Virtual CFG/Pseudo-C lifting.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from decrypthub_vmp_core import (
    Arm64EmuWorkbench,
    CORE_PACKAGE_NAME,
    VMP_TOOL_NAMES,
    __version__,
    build_dual_upgrade_commands,
    build_mcp_update_notice,
    check_dual_package_updates,
    compare_versions,
    dispatch_vmp_tool,
    fetch_latest_package_version,
    parse_latest_from_payload,
    profile_vm_architecture,
    vmp_tool_definitions,
)

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "commercial_vmp"


def _find_ndk_clang_and_strip() -> tuple[Path, Path] | None:
    roots: list[Path] = []
    for env_key in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "NDK_HOME"):
        v = os.environ.get(env_key)
        if v:
            roots.append(Path(v))
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        ndk_parent = Path(local_app) / "Android" / "Sdk" / "ndk"
        if ndk_parent.is_dir():
            roots.extend(sorted(ndk_parent.iterdir(), reverse=True))
    home = Path.home()
    for cand_parent in (home / "Android" / "Sdk" / "ndk", home / "Library" / "Android" / "sdk" / "ndk"):
        if cand_parent.is_dir():
            roots.extend(sorted(cand_parent.iterdir(), reverse=True))
    is_win = sys.platform == "win32"
    host_tag = "windows-x86_64" if is_win else ("darwin-x86_64" if sys.platform == "darwin" else "linux-x86_64")
    clang_suffix = ".cmd" if is_win else ""
    strip_name = "llvm-strip.exe" if is_win else "llvm-strip"
    for root in roots:
        bin_dir = root / "toolchains" / "llvm" / "prebuilt" / host_tag / "bin"
        strip_bin = bin_dir / strip_name
        if not strip_bin.is_file():
            continue
        for api in (29, 30, 31, 33, 34, 28, 26, 24):
            clang_bin = bin_dir / f"aarch64-linux-android{api}-clang{clang_suffix}"
            if clang_bin.is_file():
                return clang_bin, strip_bin
    return None


def _compile_stripped_arm64_so(clang: Path, strip: Path, c_src: Path, out_so: Path) -> Path:
    unstripped = out_so.with_name(out_so.stem + "_unstripped.so")
    res = subprocess.run(
        [str(clang), "-O2", "-fPIC", "-shared", "-Wl,--pack-dyn-relocs=android+relr", str(c_src), "-o", str(unstripped)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"NDK clang failed: {res.stderr or res.stdout}")
    shutil.copy2(unstripped, out_so)
    res_s = subprocess.run([str(strip), "--strip-all", str(out_so)], capture_output=True, text=True, check=False)
    if res_s.returncode != 0:
        raise RuntimeError(f"llvm-strip failed: {res_s.stderr or res_s.stdout}")
    return out_so


# =============================================================================
# PART 1: Deterministic CI-Always-On Unit Tests (no NDK required)
# =============================================================================


def test_version_and_mcp_tool_count_stability() -> None:
    assert __version__ == "0.7.0"
    assert len(VMP_TOOL_NAMES) == 9
    for plat in (None, "generic", "android", "ios"):
        defs = vmp_tool_definitions(platform=plat)
        assert [d["name"] for d in defs] == list(VMP_TOOL_NAMES)
        emu_run = next(d for d in defs if d["name"] == "vmp_emu_run")
        props = emu_run["inputSchema"]["properties"]
        assert "heatmap" in props["trace_mode"]["enum"]
        for key in ("fold_loops", "checkpoint_seq", "locate_io", "phase_bucket_insns", "chunk_insns"):
            assert key in props


def test_pkg_updater_payload_parsing_and_mirror_fallback() -> None:
    # 1. PyPI JSON API
    pypi_json = json.dumps({"info": {"version": "0.4.0"}})
    assert parse_latest_from_payload("decrypthub-vmp-core", pypi_json) == "0.4.0"

    # 2. PEP 691 Simple JSON API
    pep691 = json.dumps({
        "files": [
            {"filename": "decrypthub_vmp_core-0.2.0-py3-none-any.whl"},
            {"filename": "decrypthub_vmp_core-0.4.1-py3-none-any.whl"},
            {"filename": "decrypthub_vmp_core-0.3.0.tar.gz"},
            {"filename": "other_pkg-9.9.9-py3-none-any.whl"},
        ]
    })
    assert parse_latest_from_payload("decrypthub-vmp-core", pep691) == "0.4.1"

    # 3. PEP 503 HTML index (Tsinghua / Aliyun)
    pep503_html = (
        '<html><body>'
        '<a href="../../packages/android_decrypt_hub-3.7.0-py3-none-any.whl">android_decrypt_hub-3.7.0-py3-none-any.whl</a>'
        '<a href="../../packages/android_decrypt_hub-3.8.2-py3-none-any.whl">android_decrypt_hub-3.8.2-py3-none-any.whl</a>'
        '<a href="../../packages/android_decrypt_hub-3.8.1.tar.gz">android_decrypt_hub-3.8.1.tar.gz</a>'
        '</body></html>'
    )
    assert parse_latest_from_payload("android-decrypt-hub", pep503_html) == "3.8.2"

    # 4. Automatic mirror fallback when pypi.org times out
    calls: list[str] = []

    class _FakeResp:
        def __init__(self, body: bytes) -> None:
            self._buf = io.BytesIO(body)

        def read(self) -> bytes:
            return self._buf.read()

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *_: Any) -> None:
            return None

    def _fake_open(req: Any, timeout: float = 4.0) -> _FakeResp:
        url = req.full_url if hasattr(req, "full_url") else str(req)
        calls.append(url)
        if "pypi.org" in url:
            raise TimeoutError("simulated pypi.org timeout")
        return _FakeResp(pep503_html.encode("utf-8"))

    ver = fetch_latest_package_version("android-decrypt-hub", timeout=1.0, opener=_fake_open)
    assert ver == "3.8.2"
    assert len(calls) == 2
    assert "pypi.org" in calls[0]
    assert "tsinghua" in calls[1]


def test_pkg_updater_dual_upgrade_commands_and_check() -> None:
    assert compare_versions("v3.8.0", "3.7.9") == 1
    assert compare_versions("3.8.0", "3.8") == 0
    assert compare_versions("0.3.0", "0.4.0") == -1

    uv_cmds = build_dual_upgrade_commands("uv", "android-decrypt-hub")
    assert uv_cmds == [["uv", "tool", "upgrade", "android-decrypt-hub", "--reinstall-package", CORE_PACKAGE_NAME]]

    pipx_cmds = build_dual_upgrade_commands("pipx", "ios-decrypt-hub")
    assert pipx_cmds == [
        ["pipx", "upgrade", "ios-decrypt-hub"],
        ["pipx", "runpip", "ios-decrypt-hub", "install", "--upgrade", CORE_PACKAGE_NAME],
    ]

    pip_cmds = build_dual_upgrade_commands("pip", "android-decrypt-hub", python_executable="/usr/bin/py3")
    assert pip_cmds == [["/usr/bin/py3", "-m", "pip", "install", "--upgrade", "android-decrypt-hub", CORE_PACKAGE_NAME]]

    # Core-only update is surfaced even when main CLI package is already current
    chk = check_dual_package_updates(
        "ios-decrypt-hub",
        "2.2.0",
        current_core="0.3.0",
        fetcher=lambda pkg, _t: "2.2.0" if pkg == "ios-decrypt-hub" else "0.4.0",
    )
    assert chk["mainPackage"]["updateAvailable"] is False
    assert chk["corePackage"]["updateAvailable"] is True
    assert chk["anyUpdateAvailable"] is True


def test_build_mcp_update_notice_bidirectional_skew() -> None:
    # Fully aligned -> None
    assert (
        build_mcp_update_notice(
            cli_name="adh",
            cli_version="3.8.0",
            core_version="0.4.0",
            cached_cli_latest="3.8.0",
            cached_core_latest="0.4.0",
            device_version="3.8.0",
            host_version="3.8.0",
            host_latest="3.8.0",
        )
        is None
    )

    # Phone plugin newer than PC Host -> host_behind_device + `adh host update`
    n_behind = build_mcp_update_notice(
        cli_name="adh",
        cli_version="3.7.0",
        core_version="0.3.0",
        cached_cli_latest="3.8.0",
        cached_core_latest="0.4.0",
        device_version="3.8.0",
        host_version="3.7.0",
        host_latest="3.8.0",
    )
    assert n_behind is not None
    assert n_behind["versionSkew"] == "host_behind_device"
    assert "adh update" in n_behind["recommendedCommands"]
    assert "adh host update" in n_behind["recommendedCommands"]
    assert n_behind["vmpCore"]["updateAvailable"] is True

    # Phone plugin older than PC Host -> device_behind_host (no bogus host downgrade command!)
    n_older_phone = build_mcp_update_notice(
        cli_name="adh",
        cli_version="3.8.0",
        core_version="0.4.0",
        device_version="3.6.0",
        host_version="3.8.0",
    )
    assert n_older_phone is not None
    assert n_older_phone["versionSkew"] == "device_behind_host"
    assert "adh host update" not in n_older_phone["recommendedCommands"]


def test_synthetic_arm64_watchpoint_checkpoint_and_heatmap() -> None:
    """Zero-NDK raw ARM64 machine-code test verifying locate_io_window, capture/resume_checkpoint,
    checkpoint_seq fast-forward, and heatmap phase segmentation on every CI runner.
    """
    from unicorn import UC_PROT_ALL

    wb = Arm64EmuWorkbench()
    code_va = 0x1_0001_0000
    wb.uc.mem_map(code_va, 0x1000, UC_PROT_ALL)
    # ARM64 function f(x0=in_ptr, x1=out_ptr, x2=spin_iters):
    #   0x00: mov x3, x2             ; spin loop 1 (2000 iters -> 4000 insns)
    #   0x04: subs x3, x3, #1
    #   0x08: b.ne -4
    #   0x0c: ldr w4, [x0]           ; READ input buffer
    #   0x10: eor w4, w4, #0x55      ; transform
    #   0x14: str w4, [x1]           ; WRITE output buffer
    #   0x18: mov x3, x2             ; spin loop 2 (2000 iters -> 4000 insns)
    #   0x1c: subs x3, x3, #1
    #   0x20: b.ne -4
    #   0x24: mov w0, w4
    #   0x28: ret
    insns = [
        0xAA0203E3,  # mov x3, x2
        0xF1000463,  # subs x3, x3, #1
        0x54FFFFE1,  # b.ne -4
        0xB9400004,  # ldr w4, [x0]
        0x52000084,  # eor w4, w4, #1  (wait: immediate bitmask 0x55 is complex; use add w4, w4, #0x55 -> 0x11015484)
        0xB9000024,  # str w4, [x1]
        0xAA0203E3,  # mov x3, x2
        0xF1000463,  # subs x3, x3, #1
        0x54FFFFE1,  # b.ne -4
        0x2A0403E0,  # mov w0, w4
        0xD65F03C0,  # ret
    ]
    insns[4] = 0x11015484  # add w4, w4, #0x55
    wb.uc.mem_write(code_va, struct.pack(f"<{len(insns)}I", *insns))

    in_ptr = wb.alloc_bytes(struct.pack("<I", 0x12345600))
    out_ptr = wb.alloc_bytes(b"\x00" * 4)
    clean = wb.capture_clean_state()

    # 1. Watchpoint I/O locator with 2000-insn chunks over ~20K insns
    loc = wb.locate_io_window(
        code_va,
        [in_ptr, out_ptr, 5000],
        input_ranges=[(in_ptr, 4, "in")],
        output_ranges=[(out_ptr, 4, "out")],
        chunk_insns=2000,
        max_insns=100_000,
    )
    assert loc["completed"] is True
    assert loc["returnX0"] == 0x12345655
    assert struct.unpack("<I", bytes(wb.uc.mem_read(out_ptr, 4)))[0] == 0x12345655
    assert loc["inputHitCount"] == 1
    assert loc["outputHitCount"] == 1
    assert loc["inputFirstReadSeq"] >= 8000  # after 5000 * 2 insns spin
    rec = loc["recommendedWindow"]
    assert rec is not None
    assert rec["checkpointSeq"] == loc["inputFirstReadSeq"]

    # 2. Sparse dirty-page checkpoint + repeated deterministic resume
    wb.restore_clean_state(clean)
    ckpt = wb.capture_checkpoint(code_va, [in_ptr, out_ptr, 5000], target_seq=rec["checkpointSeq"], base_snapshot=clean)
    assert ckpt["completed"] is False
    assert ckpt["dirtyPageCount"] <= 16

    r1 = wb.resume_from_checkpoint(ckpt, max_insns=rec["windowInsns"] + 20_000, trace_mode="full", record_mem=True)
    assert r1["completed"] is True
    assert r1["returnX0"] == 0x12345655
    assert struct.unpack("<I", bytes(wb.uc.mem_read(out_ptr, 4)))[0] == 0x12345655
    assert any("add w4, w4, #0x55" in row["text"] for row in r1["traceRows"])

    # Second resume from SAME checkpoint must be bit-identical
    r2 = wb.resume_from_checkpoint(ckpt, max_insns=rec["windowInsns"] + 20_000, trace_mode="full", record_mem=False)
    assert r2["completed"] is True
    assert r2["returnX0"] == 0x12345655
    assert len(r2["traceRows"]) == len(r1["traceRows"])

    # 3. `checkpoint_seq` direct fast-forward inside `run_call`
    wb.restore_clean_state(clean)
    r_ff = wb.run_call(
        code_va,
        [in_ptr, out_ptr, 5000],
        checkpoint_seq=rec["checkpointSeq"],
        max_insns=rec["windowInsns"] + 20_000,
        record_trace=True,
        trace_mode="full",
    )
    assert r_ff["completed"] is True
    assert r_ff["checkpointSeq"] == rec["checkpointSeq"]
    assert r_ff["returnX0"] == 0x12345655
    assert len(r_ff["traceRows"]) == len(r1["traceRows"])

    # 4. Constant-memory heatmap mode
    wb.restore_clean_state(clean)
    r_hm = wb.run_call(code_va, [in_ptr, out_ptr, 5000], trace_mode="heatmap", phase_bucket_insns=1000)
    assert r_hm["completed"] is True
    assert r_hm["traceRows"] == []
    assert r_hm["heatmap"]["uniqueEdges"] >= 1
    assert r_hm["heatmap"]["uniqueBlocks"] >= 2


# =============================================================================
# PART 2: Real Android NDK Clang ARM64 -O2 RELR Stripped 100M-Insn Benchmarks
# =============================================================================


@pytest.fixture(scope="module")
def billion_scale_ndk_so(tmp_path_factory: pytest.TempPathFactory) -> Path:
    tc = _find_ndk_clang_and_strip()
    if tc is None:
        pytest.skip("Android NDK ARM64 Clang not installed on this runner; skipping 100M-insn NDK stress tests.")
    clang, strip = tc
    out_dir = tmp_path_factory.mktemp("billion_scale_vmp_ndk")
    return _compile_stripped_arm64_so(
        clang, strip, FIXTURE_DIR / "billion_scale_vmp.c", out_dir / "libbillion_scale_vmp.so"
    )


def test_real_ndk_100m_insn_watchpoint_checkpoint_and_heatmap(billion_scale_ndk_so: Path) -> None:
    """Real stripped ARM64 NDK binary running ~100,000,000 instructions across 3 disjoint phases:
    Phase 1 (~60M anti-debug noise) -> Phase 2 (VMP core sign) -> Phase 3 (~40M post-noise).
    """
    payload = b"decrypthub-v0.4.0-100m-scale-test"
    noise_iters = 10_000_000  # ~60M insns Phase 1 + ~40M insns Phase 3 = ~100M total

    wb = Arm64EmuWorkbench(billion_scale_ndk_so)
    p_ptr = wb.alloc_bytes(payload)
    o_ptr = wb.alloc_bytes(b"\x00" * 32)
    clean = wb.capture_clean_state()

    # 1. C-layer bare-metal Watchpoint locator over ~100M instructions
    t0 = time.perf_counter()
    loc = wb.locate_io_window(
        "billion_phase_sign",
        [p_ptr, len(payload), noise_iters, o_ptr],
        input_ranges=[(p_ptr, len(payload), "payload")],
        output_ranges=[(o_ptr, 32, "out32")],
        chunk_insns=2_000_000,
        max_insns=250_000_000,
    )
    elapsed_loc = time.perf_counter() - t0
    golden_out = bytes(wb.uc.mem_read(o_ptr, 32))
    golden_ret = loc["returnX0"]

    assert loc["completed"] is True
    assert loc["totalApproxInsns"] >= 80_000_000, f"expected >=80M insns, got {loc['totalApproxInsns']}"
    assert elapsed_loc < 45.0, f"100M watchpoint locator took too long: {elapsed_loc:.2f}s"
    assert loc["inputHitCount"] >= len(payload)
    assert loc["outputHitCount"] >= 8
    # Phase 1 noise is skipped completely: first input read occurs well after 40M insns!
    assert loc["inputFirstReadSeq"] >= 40_000_000
    assert loc["outputLastWriteSeq"] <= loc["totalApproxInsns"] - 20_000_000
    rec = loc["recommendedWindow"]
    assert rec is not None
    assert rec["checkpointSeq"] == loc["inputFirstReadSeq"]
    assert rec["windowInsns"] <= 10_000_000

    # 2. Sparse dirty-page Checkpoint + instant resume into fine-grained dispatcher & full traces
    wb.restore_clean_state(clean)
    ckpt = wb.capture_checkpoint(
        "billion_phase_sign",
        [p_ptr, len(payload), noise_iters, o_ptr],
        target_seq=rec["checkpointSeq"],
        base_snapshot=clean,
    )
    assert ckpt["completed"] is False
    assert ckpt["dirtyPageCount"] <= 32  # < 128 KiB sparse dirty state!

    # Resume #1: dispatcher trace strictly inside Phase 2 window (stops well before Phase 3 finishes)
    r_disp = wb.resume_from_checkpoint(
        ckpt,
        max_insns=rec["windowInsns"],
        trace_mode="dispatcher",
        scan_aes_schedules=False,
    )
    assert bytes(wb.uc.mem_read(o_ptr, 32)) == golden_out
    assert len(r_disp["traceRows"]) >= 400  # 64 rounds * 7 ops = 448 dispatches!

    # Resume #2: full + record_mem window trace from the exact same checkpoint
    r_full = wb.resume_from_checkpoint(
        ckpt,
        max_insns=rec["windowInsns"],
        trace_mode="full",
        record_mem=True,
        max_trace_rows=100_000,
        scan_aes_schedules=False,
    )
    assert bytes(wb.uc.mem_read(o_ptr, 32)) == golden_out
    assert any(row.get("mem") for row in r_full["traceRows"])

    # 3. Constant-memory Heatmap mode across all 3 phases (~20M insns for snappy test runtime)
    wb.restore_clean_state(clean)
    hm_res = wb.run_call(
        "billion_phase_sign",
        [p_ptr, len(payload), 2_000_000, o_ptr],
        max_insns=50_000_000,
        trace_mode="heatmap",
        phase_bucket_insns=500_000,
        scan_aes_schedules=False,
    )
    assert hm_res["completed"] is True
    assert hm_res["returnX0"] == golden_ret
    assert bytes(wb.uc.mem_read(o_ptr, 32)) == golden_out
    assert hm_res["traceRows"] == []
    hm = hm_res["heatmap"]
    assert hm["uniqueEdges"] >= 8
    assert hm["edgeTableOverflow"] == 0
    assert len(hm["topDispatchers"]) >= 1
    assert len(hm["executionPhases"]) >= 3, f"expected >=3 segmented phases, got {hm['executionPhases']}"

    # 4. MCP `vmp_emu_run(locate_io=True)` + `checkpoint_seq` end-to-end
    mcp_loc = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "binary": str(billion_scale_ndk_so),
            "symbol": "billion_phase_sign",
            "args": [
                {"type": "bytes", "hex": payload.hex()},
                len(payload),
                1_000_000,
                {"type": "outbuf", "size": 32},
            ],
            "locate_io": True,
            "chunk_insns": 500_000,
            "max_insns": 30_000_000,
        },
    )
    assert mcp_loc["ok"] is True
    assert mcp_loc["completed"] is True
    assert mcp_loc["outbufs"][0]["hex"] == golden_out.hex()
    assert mcp_loc["recommendedWindow"] is not None
    assert mcp_loc["recommendedWindow"]["checkpointSeq"] >= 4_000_000


def test_real_ndk_300k_vm_cycle_online_loop_folding_and_devirt(billion_scale_ndk_so: Path) -> None:
    """50,000 VM loop iterations (~300,000 VM dispatch cycles) folded online into <100 rows
    while preserving 100% accurate output, Virtual CFG, and lifted Pseudo-C.
    """
    payload = b"loop-fold-300k-cycles"
    vm_iters = 50_000  # 50,000 * 6 VM ops = 300,000+ VM dispatches!

    wb = Arm64EmuWorkbench(billion_scale_ndk_so)
    p_ptr = wb.alloc_bytes(payload)
    o_ptr = wb.alloc_bytes(b"\x00" * 32)
    clean = wb.capture_clean_state()

    # Reference bare-metal run (zero trace hooks)
    ref = wb.run_call("heavy_loop_vmp", [p_ptr, len(payload), vm_iters, o_ptr], max_insns=50_000_000, scan_aes_schedules=False)
    assert ref["completed"] is True
    golden_out = bytes(wb.uc.mem_read(o_ptr, 32))

    # Folded dispatcher run over all 300,000+ VM cycles
    wb.restore_clean_state(clean)
    folded = wb.run_call(
        "heavy_loop_vmp",
        [p_ptr, len(payload), vm_iters, o_ptr],
        max_insns=50_000_000,
        trace_mode="dispatcher",
        fold_loops=True,
        fold_loop_keep_iters=2,
        scan_aes_schedules=False,
    )
    assert folded["completed"] is True
    assert folded["returnX0"] == ref["returnX0"]
    assert bytes(wb.uc.mem_read(o_ptr, 32)) == golden_out

    lf = folded["loopFolding"]
    assert lf["enabled"] is True
    assert lf["foldedLoopsCount"] >= 1
    assert lf["totalFoldedIterations"] >= vm_iters - 5
    assert lf["suppressedRows"] >= (vm_iters - 5) * 6
    # Compressed 300,000+ rows down to < 64 genuine dispatcher rows!
    assert 15 <= len(folded["traceRows"]) <= 64
    assert any(r.get("foldedPrecedingIters", 0) >= vm_iters - 5 for r in folded["traceRows"])

    # Feed folded rows directly into `profile_vm_architecture` — must still recover full CFG & Pseudo-C!
    prof = profile_vm_architecture(
        folded["traceRows"],
        binary_path=billion_scale_ndk_so,
        image_base=wb.image_slide,
    )
    assert prof["primaryDispatcher"] is not None
    assert prof["virtualCfg"] is not None
    assert prof["virtualCfg"]["blockCount"] >= 2
    assert prof["virtualPseudoC"]
    assert "goto " in prof["virtualPseudoC"]
