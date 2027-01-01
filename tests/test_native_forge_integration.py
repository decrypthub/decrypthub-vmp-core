"""Phase 4+ End-to-End 3-Package Integration, Zero-Fallback Hybrid Native Execution,
Commercial "Hell-SO" Gauntlet, Dual AES/SM4 DFA, and Tier 1-3 Stripped VMP Decompilation Suite.

Combines:
- `decrypthub-vmp-forge` (NDK Clang 19 + `llvm-strip` -> Tier 1/2/3 VMP, Hell-SO, Chow WB-AES/WB-SM4 `.so`)
- `decrypthub-vmp-native` (Rust Unicorn 2 L0/L1/L2 + Hybrid Boundary Callbacks + Multi-Core COW Diff + AES/SM4 DFA + SSA Decompiler)
- `decrypthub-vmp-core` (MCP 9-tool workbench, `native_bridge`, `.dhbox` v2, hot-patch overlay, self-heal, `dh-vmp` CLI, `TraceDB`)
"""
from __future__ import annotations

import json
import os
import random
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

VMP_ROOT = Path(__file__).resolve().parents[2]
FORGE_SRC = VMP_ROOT / "decrypthub-vmp-forge" / "src"
if FORGE_SRC.is_dir() and str(FORGE_SRC) not in sys.path:
    sys.path.insert(0, str(FORGE_SRC))

BENCH_SO_STRIPPED = (
    VMP_ROOT.parent
    / "ADH"
    / "AndroidDecryptHub"
    / "vmp-benchmark"
    / "build"
    / "libadhvmp_bench_stripped.so"
)

from decrypthub_vmp_core import (
    Arm64EmuWorkbench,
    DhBox,
    VMP_TOOL_NAMES,
    __version__,
    build_sanitized_issue_report,
    dispatch_vmp_tool,
    get_native_status,
    vmp_tool_definitions,
)
from decrypthub_vmp_core.cli import main as dh_vmp_main

try:
    from dh_vmp_forge import (
        VmpBuildConfig,
        compile_vmp_c_source,
        find_ndk_toolchain,
    )
    from dh_vmp_forge.algorithms import get_algorithm_path

    _FORGE_AVAILABLE = True
    try:
        find_ndk_toolchain()
        _NDK_AVAILABLE = True
    except Exception:
        _NDK_AVAILABLE = False
except Exception:
    _FORGE_AVAILABLE = False
    _NDK_AVAILABLE = False


def _make_minimal_arm64_elf(
    code_va: int,
    code_bytes: bytes,
    *,
    symbols: dict[str, int] | None = None,
) -> bytes:
    """Build a minimal valid ARM64 ELF64 shared object exporting `symbols`."""
    code_off = 0x1000
    meta_off = 0x2000
    dynstr = bytearray(b"\x00")
    sym_entries = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)]
    for sname, sva in (symbols or {}).items():
        name_off = len(dynstr)
        dynstr.extend(sname.encode("utf-8") + b"\x00")
        sym_entries.append(struct.pack("<IBBHQQ", name_off, 0x12, 0, 1, sva, len(code_bytes)))
    dynsym_bytes = b"".join(sym_entries)
    dynstr_bytes = bytes(dynstr)

    shstrtab = b"\x00.text\x00.dynsym\x00.dynstr\x00.shstrtab\x00"
    dynstr_off = meta_off
    dynsym_off = (dynstr_off + len(dynstr_bytes) + 7) & ~7
    shstr_off = (dynsym_off + len(dynsym_bytes) + 7) & ~7
    shdr_off = (shstr_off + len(shstrtab) + 7) & ~7

    ehdr = struct.pack(
        "<4sBBBB8sHHIQQQIHHHHHH",
        b"\x7fELF", 2, 1, 1, 0, b"\x00" * 8,
        3, 183, 1, code_va, 64, shdr_off, 0, 64, 56, 1, 64, 5, 4,
    )
    ph_code = struct.pack(
        "<IIQQQQQQ",
        1, 5, code_off, code_va, code_va, len(code_bytes), max(len(code_bytes), 0x1000), 0x1000,
    )

    def _shdr(
        name_o: int, stype: int, flags: int, addr: int, off: int, sz: int,
        link: int = 0, info: int = 0, align: int = 8, entsz: int = 0,
    ) -> bytes:
        return struct.pack("<IIQQQQIIQQ", name_o, stype, flags, addr, off, sz, link, info, align, entsz)

    shdrs = b"".join(
        [
            _shdr(0, 0, 0, 0, 0, 0),
            _shdr(shstrtab.index(b".text"), 1, 6, code_va, code_off, len(code_bytes), align=4),
            _shdr(shstrtab.index(b".dynsym"), 11, 2, 0, dynsym_off, len(dynsym_bytes), link=3, info=1, align=8, entsz=24),
            _shdr(shstrtab.index(b".dynstr"), 3, 2, 0, dynstr_off, len(dynstr_bytes), align=1),
            _shdr(shstrtab.index(b".shstrtab"), 3, 0, 0, shstr_off, len(shstrtab), align=1),
        ]
    )

    blob = bytearray(shdr_off + len(shdrs))
    blob[0:64] = ehdr
    blob[64:120] = ph_code
    blob[code_off : code_off + len(code_bytes)] = code_bytes
    blob[dynstr_off : dynstr_off + len(dynstr_bytes)] = dynstr_bytes
    blob[dynsym_off : dynsym_off + len(dynsym_bytes)] = dynsym_bytes
    blob[shstr_off : shstr_off + len(shstrtab)] = shstrtab
    blob[shdr_off : shdr_off + len(shdrs)] = shdrs
    return bytes(blob)


# =============================================================================
# Test 1: Native Discovery, Full Capabilities, Schema Invariants & `dh-vmp info`
# =============================================================================


def test_01_native_discovery_capabilities_and_cli_info(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    st = get_native_status(force_refresh=True)
    print(f"\n[Test 1 Native Status] {json.dumps(st, indent=2)}")

    expected_caps = [
        "run_heatmap",
        "capture_checkpoint",
        "diff_runs",
        "run_dfa",
        "decompile_trace",
        "dfa_attack_sm4",
        "decompile_live_function",
        "hybrid_callbacks",
    ]
    if st["available"]:
        assert st["backend"] == "dh-vmp-native"
        assert st["version"] == __version__
        assert st["nativeLibPath"] and Path(st["nativeLibPath"]).is_file()
        assert st["capabilities"] == expected_caps
    else:
        assert st["backend"] == "python-unicorn"

    # Compatibility invariants: strictly 9 tools, strict Android/iOS isolation, additionalProperties=False
    ver_parts = tuple(int(p) for p in __version__.split(".")[:2])
    assert ver_parts >= (0, 4)
    assert len(VMP_TOOL_NAMES) == 9
    for plat in (None, "android", "ios"):
        defs = vmp_tool_definitions(platform=plat)
        assert len(defs) == 9
        by_name = {d["name"]: d for d in defs}
        for d in defs:
            assert d["inputSchema"]["additionalProperties"] is False
        trace_props = by_name["vmp_analyze_trace"]["inputSchema"]["properties"]
        assert "decompile_native" in trace_props["mode"]["enum"]
        for k in ("symbol", "sample_args", "max_steps", "name"):
            assert k in trace_props
        probe_props = by_name["vmp_probe_crypto"]["inputSchema"]["properties"]
        for k in ("run_dfa", "dfa_alg", "dfa_fault_pc", "dfa_round_hook_pc", "dfa_state_offset", "dfa_max_trials", "parallel_diff"):
            assert k in probe_props
        assert probe_props["dfa_alg"]["enum"] == ["aes128", "sm4"]
        emu_props = by_name["vmp_emu_run"]["inputSchema"]["properties"]
        if plat == "android":
            assert "session" in emu_props and "bundleId" not in emu_props and "pid" not in emu_props
        elif plat == "ios":
            assert "bundleId" in emu_props and "pid" in emu_props and "session" not in emu_props
        else:
            assert "session" not in emu_props and "bundleId" not in emu_props

    # CLI `dh-vmp info --json` and human-readable `dh-vmp info`
    capsys.readouterr()
    rc_json = dh_vmp_main(["--patch-dir", str(tmp_path / "p"), "info", "--json"])
    assert rc_json == 0
    info_json = json.loads(capsys.readouterr().out)
    nb = info_json["nativeBackend"]
    assert nb["available"] == st["available"]
    assert nb["backend"] == st["backend"]
    if st["available"]:
        assert nb["capabilities"] == expected_caps
        assert nb["nativeLibPath"] == st["nativeLibPath"]

    rc_txt = dh_vmp_main(["--patch-dir", str(tmp_path / "p"), "info"])
    assert rc_txt == 0
    txt_out = capsys.readouterr().out
    if st["available"]:
        assert "dh-vmp-native" in txt_out
        assert "dfa_attack_sm4" in txt_out
        assert "decompile_live_function" in txt_out
        assert str(Path(st["nativeLibPath"]).name) in txt_out
    else:
        assert "python-unicorn" in txt_out


# =============================================================================
# Test 2: Real 213M Genuine Instruction Tier-3 Commercial VMP `.so` Benchmark
# =============================================================================


@pytest.mark.skipif(
    not (_FORGE_AVAILABLE and _NDK_AVAILABLE),
    reason="decrypthub-vmp-forge or Android NDK toolchain unavailable",
)
def test_02_real_200m_insn_tier3_forge_vmp_native_heatmap_and_l0(tmp_path: Path) -> None:
    """Compile `real_aes_sha_sign.c` at Tier 3 (seed=4343) via `dh_vmp_forge` and execute a
    512B x 4-round signing call (~213,000,000 genuine data-dependent ARM64 instructions!) through
    MCP `vmp_emu_run(trace_mode='heatmap', use_native=True)` AND L0 bare-metal comparison.
    """
    src = get_algorithm_path("real_aes_sha_sign")
    cfg = VmpBuildConfig(tier=3, seed=4343, virtualize_functions=["real_aes_sha_sign"])
    build_res = compile_vmp_c_source(src, tmp_path / "tier3_s4343", cfg)
    assert build_res.ref_so_path and build_res.ref_so_path.is_file()
    assert build_res.vmp_so_path and build_res.vmp_so_path.is_file()

    rng = random.Random(20260401)
    payload_512 = bytes(rng.randrange(256) for _ in range(512))
    call_args = [
        {"type": "bytes", "hex": payload_512.hex()},
        len(payload_512),
        4,  # 4 full chained SHA-256 + AES-128-CBC rounds (~213M ARM64 insns!)
        1798300123,
        0xCAFEBABE,
        {"type": "outbuf", "size": 65},
    ]

    # 1. Native compiled reference `.so` ground-truth output
    ref_res = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "binary": str(build_res.ref_so_path),
            "symbol": "real_aes_sha_sign",
            "args": call_args,
            "max_insns": 50_000_000,
            "scan_aes_schedules": False,
            "use_native": True,
        },
    )
    assert ref_res["ok"] is True and ref_res["completed"] is True
    assert ref_res["returnX0"] == 64
    ref_out = bytes.fromhex(ref_res["outbufs"][0]["hex"])[:64]

    # 2. Tier-3 Commercial VMP `.so` via MCP `vmp_emu_run(trace_mode="heatmap", use_native=True)`
    t_hm0 = time.perf_counter()
    hm_res = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "binary": str(build_res.vmp_so_path),
            "symbol": "real_aes_sha_sign",
            "args": call_args,
            "trace_mode": "heatmap",
            "phase_bucket_insns": 2_000_000,
            "max_insns": 500_000_000,
            "scan_aes_schedules": False,
            "use_native": True,
        },
    )
    hm_wall_s = time.perf_counter() - t_hm0
    assert hm_res["ok"] is True, hm_res
    assert hm_res["completed"] is True, hm_res
    assert hm_res["nativeAccelerated"] is True
    assert hm_res["nativeFallback"] is False
    assert hm_res["nativeBackend"] == "dh-vmp-native"
    assert hm_res["returnX0"] == 64
    hm_out = bytes.fromhex(hm_res["outbufs"][0]["hex"])[:64]
    assert hm_out == ref_out, f"Parity mismatch: vmp={hm_out!r} vs ref={ref_out!r}"

    insns = int(hm_res["executedInsns"])
    assert insns >= 150_000_000, f"Expected >= 150M genuine Tier-3 insns, got {insns:,}"
    hm = hm_res["heatmap"]
    hm_native_s = float(hm_res["elapsedMs"]) / 1000.0
    hm_mips = (insns / 1e6) / max(hm_native_s, 1e-6)
    hm_ram_mb = int(hm["edgeTableRamBytes"]) / (1024 * 1024)
    assert hm_native_s < 5.0, f"213M L1 native heatmap exceeded 5s budget: {hm_native_s:.3f}s"
    assert int(hm["edgeTableRamBytes"]) < 16 * 1024 * 1024
    assert int(hm["uniqueEdges"]) >= 20

    # 3. Tier-3 Commercial VMP `.so` L0 bare-metal comparison via `vmp_emu_run(record_trace=False, use_native=True)`
    t_l0 = time.perf_counter()
    l0_res = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "binary": str(build_res.vmp_so_path),
            "symbol": "real_aes_sha_sign",
            "args": call_args,
            "record_trace": False,
            "max_insns": 500_000_000,
            "scan_aes_schedules": False,
            "use_native": True,
        },
    )
    l0_wall_s = time.perf_counter() - t_l0
    assert l0_res["ok"] is True and l0_res["completed"] is True
    assert l0_res["nativeAccelerated"] is True
    assert l0_res["nativeFallback"] is False
    assert l0_res["nativeBackend"] == "dh-vmp-native"
    assert l0_res["nativeTier"] == "L0"
    assert l0_res["returnX0"] == 64
    l0_out = bytes.fromhex(l0_res["outbufs"][0]["hex"])[:64]
    assert l0_out == ref_out
    l0_native_s = float(l0_res["elapsedMs"]) / 1000.0
    l0_mips = (insns / 1e6) / max(l0_native_s, 1e-6)
    assert l0_native_s < 3.0, f"213M L0 native run exceeded 3s budget: {l0_native_s:.3f}s"

    print(
        f"\n[Test 2 | Tier-3 Forge VMP 512B x 4 rounds | PARITY=100% sig={hm_out.decode()}]\n"
        f"  L1 Native Heatmap : {insns:,} insns | native={hm_native_s:.3f}s (wall={hm_wall_s:.3f}s) | "
        f"{hm_mips:.1f} MIPS | uniqueEdges={hm['uniqueEdges']} | blocks={hm['totalBlocks']:,} | "
        f"phases={len(hm['executionPhases'])} | edgeTableRAM={hm_ram_mb:.2f} MB\n"
        f"  L0 Native BareMtl : {insns:,} insns | native={l0_native_s:.3f}s (wall={l0_wall_s:.3f}s) | "
        f"{l0_mips:.1f} MIPS"
    )


# =============================================================================
# Test 3: Multi-Core Native Parallel Differential Stage Segmentation on Tier-2 Forge VMP
# =============================================================================


@pytest.mark.skipif(
    not (_FORGE_AVAILABLE and _NDK_AVAILABLE),
    reason="decrypthub-vmp-forge or Android NDK toolchain unavailable",
)
def test_03_parallel_diff_stage_segmentation_on_tier2_forge_vmp(tmp_path: Path) -> None:
    """Compile `real_aes_sha_sign.c` at Tier 2 (seed=77) and run multi-core native
    `diff_stages_parallel` via `vmp_probe_crypto(parallel_diff=True)`.
    """
    src = get_algorithm_path("real_aes_sha_sign")
    cfg = VmpBuildConfig(tier=2, seed=77, virtualize_functions=["real_aes_sha_sign"])
    build_res = compile_vmp_c_source(src, tmp_path / "tier2_s77", cfg)
    assert build_res.vmp_so_path and build_res.vmp_so_path.is_file()

    payload = bytes(range(32))
    probe = dispatch_vmp_tool(
        "vmp_probe_crypto",
        {
            "binary": str(build_res.vmp_so_path),
            "symbol": "real_aes_sha_sign",
            "payload_hex": payload.hex(),
            "arg_template": ["$payload_ptr", "$payload_len", 1, "$ts", "$nonce", "$out_ptr"],
            "out_size": 64,
            "max_probe_bytes": 2,
            "probe_extra_args": False,
            "probe_stages": True,
            "parallel_diff": True,
            "detect_modified_tables": True,
            "max_insns": 30_000_000,
        },
    )
    assert probe["ok"] is True, probe
    assert probe.get("nativeAccelerated") is True
    assert probe.get("nativeBackend") == "dh-vmp-native"
    pdiff = probe["parallelDiff"]
    assert pdiff["ok"] is True
    assert pdiff["workersUsed"] >= 3
    stages = probe["pipelineStages"]
    assert len(stages) >= 2, f"Expected >= 2 chronological dataflow stages, got {stages}"
    seqs = [int(s["firstWriteSeq"]) for s in stages]
    assert seqs == sorted(seqs), f"Stages not chronologically ordered: {seqs}"
    all_labels = {lbl for s in stages for lbl in s.get("affectedLabels", ())}
    assert "payload_0" in all_labels
    assert "payload_last" in all_labels or "payload_mid" in all_labels
    print(
        f"\n[Test 3 | Tier-2 Forge VMP Parallel Diff] workers={pdiff['workersUsed']}, "
        f"elapsed={pdiff['elapsedMs']:.2f}ms, stages={len(stages)}, labels={sorted(all_labels)}, "
        f"firstStage={stages[0]['baseVa']}({stages[0]['size']}B, ent={stages[0]['entropy']:.2f}), "
        f"lastStage={stages[-1]['baseVa']}({stages[-1]['size']}B, ent={stages[-1]['entropy']:.2f})"
    )


# =============================================================================
# Test 4: ZERO-Fallback Hybrid Native Execution (`vmp_l3_sign` + `l4_sign_dynamic_impl`)
# =============================================================================


def test_04_zero_fallback_hybrid_native_l3_svc_mmap_and_l4_jni_callbacks() -> None:
    """Prove ZERO-fallback Rust hybrid execution (`nativeAccelerated=True`, `nativeFallback=False`)
    on BOTH:
      A. `vmp_l3_sign` (`svc #0` `/proc/self/status` + anonymous `mmap`/`munmap` VM bytecode!)
      B. `l4_sign_dynamic_impl` (`JNI_OnLoad` -> `RegisterNatives` `signL4Dynamic` + full `JNIEnv`
         callbacks: `GetByteArrayElements`/`CallStaticObjectMethod`/`GetStringUTFChars`/`NewByteArray`)
    with 100% byte-for-byte parity against pure-Python Unicorn!
    """
    if not BENCH_SO_STRIPPED.is_file():
        pytest.skip(f"External benchmark fixture not present: {BENCH_SO_STRIPPED}")

    # ---- Part A: `vmp_l3_sign` (direct `svc #0` + `mmap`) via MCP `vmp_emu_run` ----
    l3_args = [
        {"type": "bytes", "hex": b"hybrid-l3-payload".hex()},
        17,
        1798300100,
        0x12345678,
        {"type": "cstr", "value": "dev_hybrid"},
        {"type": "outbuf", "size": 32},
    ]
    py_l3 = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "binary": str(BENCH_SO_STRIPPED),
            "symbol": "vmp_l3_sign",
            "args": l3_args,
            "max_insns": 25_000_000,
            "use_native": False,
        },
    )
    assert py_l3["ok"] is True and py_l3["completed"] is True and py_l3["returnX0"] == 32
    py_l3_out = py_l3["outbufs"][0]["hex"]

    nat_l3_l0 = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "binary": str(BENCH_SO_STRIPPED),
            "symbol": "vmp_l3_sign",
            "args": l3_args,
            "max_insns": 25_000_000,
            "use_native": True,
        },
    )
    assert nat_l3_l0["ok"] is True and nat_l3_l0["completed"] is True, nat_l3_l0
    assert nat_l3_l0["nativeAccelerated"] is True
    assert nat_l3_l0["nativeFallback"] is False
    assert nat_l3_l0["returnX0"] == 32
    assert nat_l3_l0["syscallCallbacksInvoked"] >= 3
    assert nat_l3_l0["outbufs"][0]["hex"] == py_l3_out

    nat_l3_l1 = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "binary": str(BENCH_SO_STRIPPED),
            "symbol": "vmp_l3_sign",
            "args": l3_args,
            "trace_mode": "heatmap",
            "max_insns": 25_000_000,
            "use_native": True,
        },
    )
    assert nat_l3_l1["ok"] is True and nat_l3_l1["completed"] is True, nat_l3_l1
    assert nat_l3_l1["nativeAccelerated"] is True
    assert nat_l3_l1["nativeFallback"] is False
    assert nat_l3_l1["returnX0"] == 32
    assert nat_l3_l1["syscallCallbacksInvoked"] >= 3
    assert nat_l3_l1["outbufs"][0]["hex"] == py_l3_out

    # ---- Part B: `l4_sign_dynamic_impl` (`signL4Dynamic` with full `JNIEnv` callbacks!) ----
    jni_mocks = {"com/adh/sandbox/VmpBenchHost.getRuntimeSalt": "HYBRID_SALT_2026"}
    wb_py = Arm64EmuWorkbench(BENCH_SO_STRIPPED, enable_patch_overlay=False)
    env_py = wb_py.setup_jni_env(jni_mocks)
    onload_py = wb_py.run_jni_onload()
    assert onload_py["found"] is True and any(rn["name"] == "signL4Dynamic" for rn in onload_py["registeredNatives"])
    jp_py = wb_py.jni_register_object(bytearray(b"hybrid-l4-jni-payload"))
    jd_py = wb_py.jni_register_object("dev_l4_jni")
    jseed_py = wb_py.jni_register_object(bytearray(b"l4-session-seed!"))
    r_reg_py = wb_py.run_call("registerL4Dynamic", [env_py, 0, jseed_py], max_insns=5_000_000, scan_aes_schedules=False, use_native=False)
    assert r_reg_py["completed"] is True and r_reg_py["returnX0"] != 0
    jtok_py = r_reg_py["returnX0"]
    r_l4_py = wb_py.run_call(
        "signL4Dynamic",
        [env_py, 0, jp_py, 1798300200, 0xCAFEBABE, jd_py, jtok_py],
        max_insns=25_000_000,
        scan_aes_schedules=False,
        use_native=False,
    )
    assert r_l4_py["completed"] is True and r_l4_py["returnX0"] != 0
    l4_py_out = bytes(wb_py.jni_get_object(r_l4_py["returnX0"]))
    assert len(l4_py_out) == 32

    wb_nat = Arm64EmuWorkbench(BENCH_SO_STRIPPED, enable_patch_overlay=False)
    env_nat = wb_nat.setup_jni_env(jni_mocks)
    onload_nat = wb_nat.run_jni_onload()
    assert onload_nat["found"] is True and any(rn["name"] == "signL4Dynamic" for rn in onload_nat["registeredNatives"])
    jp_nat = wb_nat.jni_register_object(bytearray(b"hybrid-l4-jni-payload"))
    jd_nat = wb_nat.jni_register_object("dev_l4_jni")
    jseed_nat = wb_nat.jni_register_object(bytearray(b"l4-session-seed!"))
    r_reg_nat = wb_nat.run_call("registerL4Dynamic", [env_nat, 0, jseed_nat], max_insns=5_000_000, scan_aes_schedules=False, use_native=True)
    assert r_reg_nat["completed"] is True and r_reg_nat["nativeAccelerated"] is True and r_reg_nat["nativeFallback"] is False
    assert r_reg_nat["returnX0"] != 0
    jtok_nat = r_reg_nat["returnX0"]

    r_l4_nat = wb_nat.run_call(
        "signL4Dynamic",
        [env_nat, 0, jp_nat, 1798300200, 0xCAFEBABE, jd_nat, jtok_nat],
        max_insns=25_000_000,
        scan_aes_schedules=False,
        use_native=True,
    )
    assert r_l4_nat["completed"] is True, r_l4_nat
    assert r_l4_nat["nativeAccelerated"] is True
    assert r_l4_nat["nativeFallback"] is False
    assert r_l4_nat["syscallCallbacksInvoked"] >= 3
    assert r_l4_nat["stubCallbacksInvoked"] >= 5
    l4_nat_out = bytes(wb_nat.jni_get_object(r_l4_nat["returnX0"]))
    assert l4_nat_out == l4_py_out, f"L4 JNI parity mismatch: {l4_nat_out.hex()} vs {l4_py_out.hex()}"

    # Also verify L1 Heatmap mode on `l4_sign_dynamic_impl` with ZERO fallback!
    r_l4_hm = wb_nat.run_call(
        "signL4Dynamic",
        [env_nat, 0, jp_nat, 1798300200, 0xCAFEBABE, jd_nat, jtok_nat],
        trace_mode="heatmap",
        max_insns=25_000_000,
        scan_aes_schedules=False,
        use_native=True,
    )
    assert r_l4_hm["completed"] is True and r_l4_hm["nativeAccelerated"] is True and r_l4_hm["nativeFallback"] is False
    assert r_l4_hm["stubCallbacksInvoked"] >= 5
    assert bytes(wb_nat.jni_get_object(r_l4_hm["returnX0"])) == l4_py_out

    print(
        f"\n[Test 4 | ZERO-Fallback Hybrid Native Execution (libadhvmp_bench_stripped.so)]\n"
        f"  vmp_l3_sign (L0)    : native={nat_l3_l0['elapsedMs']:.2f}ms | syscalls={nat_l3_l0['syscallCallbacksInvoked']} | "
        f"stubs={nat_l3_l0['stubCallbacksInvoked']} | sig={py_l3_out[:24]}...\n"
        f"  vmp_l3_sign (L1 HM) : native={nat_l3_l1['elapsedMs']:.2f}ms | insns={nat_l3_l1['executedInsns']:,} | "
        f"syscalls={nat_l3_l1['syscallCallbacksInvoked']} | stubs={nat_l3_l1['stubCallbacksInvoked']}\n"
        f"  signL4Dynamic (L0)  : native={r_l4_nat['elapsedMs']:.2f}ms | syscalls={r_l4_nat['syscallCallbacksInvoked']} | "
        f"stubs={r_l4_nat['stubCallbacksInvoked']} | jniCalls={len(r_l4_nat['jniCalls'])} | sig={l4_nat_out.hex()[:24]}...\n"
        f"  signL4Dynamic (L1)  : native={r_l4_hm['elapsedMs']:.2f}ms | insns={r_l4_hm['executedInsns']:,} | "
        f"syscalls={r_l4_hm['syscallCallbacksInvoked']} | stubs={r_l4_hm['stubCallbacksInvoked']}"
    )


# =============================================================================
# Test 5: Full-Stack Commercial "Hell-SO" (`commercial_hell_so.c`, Tier 2 VMP) Gauntlet
# =============================================================================


@pytest.mark.skipif(
    not (_FORGE_AVAILABLE and _NDK_AVAILABLE),
    reason="decrypthub-vmp-forge or Android NDK toolchain unavailable",
)
def test_05_commercial_hell_so_full_stack_gauntlet(tmp_path: Path) -> None:
    """Full-Stack Adversarial Commercial "Hell-SO" Gauntlet:
      - Compile `commercial_hell_so.c` at Tier 2 VMP (NDK Clang 19 + `llvm-strip --strip-all`);
      - Boot `.init_array` + `JNI_OnLoad` -> resolve hidden `signHell` & direct `hell_sign_direct`;
      - Step A: `flags=1` hits unknown custom `svc #0 x8=0x7777` -> drop 10-line hot-patch ->
                re-run WITHOUT restart in `use_native=True` (L0 + L1 Heatmap) -> ZERO fallback & 100% parity vs ref `.so`!
      - Step B: `tracer_pid=4242` anti-debug silent poison verified;
      - Step C: `.dhbox` v2 offline export + standalone Python blackbox harness executed in clean subprocess;
      - Step D: `build_sanitized_issue_report` secret/path redaction & `.so` binary rejection!
    """
    src = get_algorithm_path("commercial_hell_so")
    cfg = VmpBuildConfig(
        tier=2,
        seed=2026,
        virtualize_functions=["hell_vmp_core_mix", "hell_vmp_compress"],
    )
    build_res = compile_vmp_c_source(src, tmp_path / "hell_tier2", cfg)
    assert build_res.ref_so_path and build_res.ref_so_path.is_file()
    assert build_res.vmp_so_path and build_res.vmp_so_path.is_file()

    patch_dir = tmp_path / "hell_patches"
    jni_mocks = {"com/commercial/HellHost.getDynamicSalt": "HELL_DYN_SALT_999"}
    sys_props = {"ro.product.model": "Pixel 8 Pro"}
    payload = b"commercial-hell-so-payload-2026!"
    rounds = 4
    ts = 1798300555
    nonce = 0xDEADC0DE

    def _boot_hell_wb(so_path: Path) -> tuple[Arm64EmuWorkbench, int]:
        wb = Arm64EmuWorkbench(
            so_path,
            tracer_pid=0,
            random_seed=777777,
            patch_dir=patch_dir,
            enable_patch_overlay=True,
            system_properties=sys_props,
        )
        env_p = wb.setup_jni_env(jni_mocks)
        ia = wb.run_init_arrays()
        assert ia["executed"] >= 1 and ia["succeeded"] == ia["executed"], ia
        jo = wb.run_jni_onload()
        assert jo["found"] is True and jo["completed"] is True, jo
        assert any(rn["name"] == "signHell" for rn in jo["registeredNatives"])
        return wb, env_p

    wb_vmp, env_vmp = _boot_hell_wb(build_res.vmp_so_path)
    p_ptr = wb_vmp.alloc_bytes(payload)
    o_ptr = wb_vmp.alloc_bytes(b"\x00" * 32)
    direct_args = [p_ptr, len(payload), rounds, ts, nonce, 1, env_vmp, o_ptr]  # flags=1 -> triggers custom svc 0x7777!

    # ---- Step A1: Before hot-patch -> custom svc #0 x8=0x7777 fails with -38 (-ENOSYS) & actionableError ----
    r_fail = wb_vmp.run_call("hell_sign_direct", direct_args, max_insns=50_000_000, scan_aes_schedules=False, use_native=True)
    assert r_fail["completed"] is True
    assert r_fail["nativeAccelerated"] is True and r_fail["nativeFallback"] is False
    assert (r_fail["returnX0"] & 0xFFFFFFFF) == ((-38) & 0xFFFFFFFF)
    assert r_fail.get("actionableError", {}).get("errorCategory") == "unhandled_syscall"
    assert str(0x7777) in r_fail["actionableError"]["suggestedPatchCode"]

    # ---- Step A2: Drop 10-line hot-patch WITHOUT restarting workbench! ----
    sc_patch = patch_dir / "syscalls" / "fix_hell_0x7777.py"
    sc_patch.parent.mkdir(parents=True, exist_ok=True)
    sc_patch.write_text(
        '"""Hot-patch for commercial_hell_so custom syscall 0x7777."""\n'
        "from decrypthub_vmp_core.patch_overlay import register_syscall\n\n"
        '@register_syscall(0x7777, abi="linux")\n'
        "def handle_custom_0x7777(wb, args):\n"
        "    return 0x5A3C9911\n",
        encoding="utf-8",
    )

    # Boot native ref `.so` with the same hot-patch to get ground-truth 32-byte signature
    wb_ref, env_ref = _boot_hell_wb(build_res.ref_so_path)
    p_ref = wb_ref.alloc_bytes(payload)
    o_ref = wb_ref.alloc_bytes(b"\x00" * 32)
    r_ref = wb_ref.run_call(
        "hell_sign_direct",
        [p_ref, len(payload), rounds, ts, nonce, 1, env_ref, o_ref],
        max_insns=50_000_000,
        scan_aes_schedules=False,
        use_native=True,
    )
    assert r_ref["completed"] is True and r_ref["returnX0"] == 32
    ref_sig = bytes(wb_ref.uc.mem_read(o_ref, 32))

    # Re-run Tier-2 VMP `wb_vmp` WITHOUT restart in L0 (`use_native=True`)
    wb_vmp.uc.mem_write(o_ptr, b"\x00" * 32)
    r_l0 = wb_vmp.run_call(
        "hell_sign_direct",
        direct_args,
        max_insns=100_000_000,
        scan_aes_schedules=False,
        use_native=True,
    )
    assert r_l0["completed"] is True, r_l0
    assert r_l0["returnX0"] == 32
    assert r_l0["nativeAccelerated"] is True and r_l0["nativeFallback"] is False
    assert r_l0["syscallCallbacksInvoked"] >= 5
    assert r_l0["stubCallbacksInvoked"] >= 4
    vmp_l0_sig = bytes(wb_vmp.uc.mem_read(o_ptr, 32))
    assert vmp_l0_sig == ref_sig, f"Hell-SO L0 parity mismatch: {vmp_l0_sig.hex()} vs {ref_sig.hex()}"

    # Re-run Tier-2 VMP `wb_vmp` in L1 Native Heatmap (`trace_mode="heatmap", use_native=True`)
    wb_vmp.uc.mem_write(o_ptr, b"\x00" * 32)
    r_l1 = wb_vmp.run_call(
        "hell_sign_direct",
        direct_args,
        trace_mode="heatmap",
        phase_bucket_insns=500_000,
        max_insns=100_000_000,
        scan_aes_schedules=False,
        use_native=True,
    )
    assert r_l1["completed"] is True, r_l1
    assert r_l1["returnX0"] == 32
    assert r_l1["nativeAccelerated"] is True and r_l1["nativeFallback"] is False
    assert r_l1["syscallCallbacksInvoked"] >= 5
    assert r_l1["stubCallbacksInvoked"] >= 4
    vmp_l1_sig = bytes(wb_vmp.uc.mem_read(o_ptr, 32))
    assert vmp_l1_sig == ref_sig

    # Also verify hidden JNI `signHell` (`RegisterNatives`) executes natively with 100% parity!
    jpayload = wb_vmp.jni_register_object(bytearray(payload))
    r_jni = wb_vmp.run_call(
        "signHell",
        [env_vmp, 0, jpayload, rounds, ts, nonce, 1],
        max_insns=100_000_000,
        scan_aes_schedules=False,
        use_native=True,
    )
    assert r_jni["completed"] is True and r_jni["nativeAccelerated"] is True and r_jni["nativeFallback"] is False
    assert r_jni["syscallCallbacksInvoked"] >= 5 and r_jni["stubCallbacksInvoked"] >= 6
    assert bytes(wb_vmp.jni_get_object(r_jni["returnX0"])) == ref_sig

    # ---- Step B: Anti-Debug Poison Verification (`tracer_pid=4242`) ----
    wb_vmp.tracer_pid = 4242
    wb_vmp.uc.mem_write(o_ptr, b"\x00" * 32)
    r_poison = wb_vmp.run_call(
        "hell_sign_direct",
        direct_args,
        max_insns=100_000_000,
        scan_aes_schedules=False,
        use_native=True,
    )
    assert r_poison["completed"] is True and r_poison["returnX0"] == 32
    assert r_poison["nativeAccelerated"] is True and r_poison["nativeFallback"] is False
    poison_sig = bytes(wb_vmp.uc.mem_read(o_ptr, 32))
    assert poison_sig != ref_sig, "Expected TracerPid=4242 silent anti-debug poison to alter output!"

    # ---- Step C: `.dhbox` v2 Offline Blackbox Export & Clean Subprocess Execution ----
    wb_vmp.tracer_pid = 0
    box_dir = tmp_path / "hell_shield.dhbox"
    harness_py = tmp_path / "run_hell_offline.py"
    box = DhBox.from_workbench(
        wb_vmp,
        box_dir,
        target_symbol="hell_sign_direct",
        default_args=[
            {"type": "bytes", "hex": payload.hex()},
            len(payload),
            rounds,
            ts,
            nonce,
            1,
            {"type": "jni_env"},
            {"type": "outbuf", "size": 32},
        ],
    )
    box.export_blackbox_harness(harness_py)
    assert harness_py.is_file()

    sub_env = dict(os.environ)
    core_src_dir = str(Path(__file__).resolve().parents[1] / "src")
    sub_env["PYTHONPATH"] = core_src_dir + (os.pathsep + sub_env["PYTHONPATH"] if sub_env.get("PYTHONPATH") else "")
    proc = subprocess.run(
        [sys.executable, str(harness_py), "--patch-dir", str(patch_dir)],
        capture_output=True,
        text=True,
        env=sub_env,
        check=False,
    )
    assert proc.returncode == 0, f"Offline .dhbox harness failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
    sub_out = json.loads(proc.stdout)
    assert sub_out["completed"] is True
    assert sub_out["returnX0"] == 32
    assert sub_out["nativeAccelerated"] is True
    assert sub_out["outbufs"][0]["hex"] == ref_sig.hex()

    # ---- Step D: Sanitized GitHub Issue Report (secret/path redaction + `.so` rejection) ----
    issue_rep = build_sanitized_issue_report(
        title=r"Unhandled custom syscall 0x7777 in C:\Users\alice\corp\hell.so",
        error_category="unhandled_syscall",
        error_message=(
            r"Hit syscall 0x7777 from C:\Users\alice\Downloads\secret.so with "
            "ghp_1234567890abcdefghij1234567890ABCD and api_key=TOP_SECRET_CORP_KEY_999"
        ),
        repro_insns=[0xD28EEF08, 0xD4000001, 0xD65F03C0],
        repro_registers={"x8": 0x7777, "x0": 0x7B4C201234},
        include_patches=True,
        attachments=[build_res.vmp_so_path],
        patch_dir=patch_dir,
    )
    assert "alice" not in issue_rep["title"]
    assert "alice" not in issue_rep["markdown"]
    assert "ghp_123456" not in issue_rep["markdown"]
    assert "TOP_SECRET_CORP_KEY_999" not in issue_rep["markdown"]
    assert "<USER_HOME>" in issue_rep["markdown"]
    assert "<REDACTED_TOKEN>" in issue_rep["markdown"]
    assert "<REDACTED_SECRET>" in issue_rep["markdown"]
    assert len(issue_rep["rejectedAttachments"]) == 1
    assert "fix_hell_0x7777.py" in issue_rep["markdown"]
    assert issue_rep["ghCommand"].startswith("gh issue create --repo decrypthub/decrypthub-vmp-core")

    print(
        f"\n[Test 5 | Commercial Hell-SO Tier-2 Full-Stack Gauntlet | PARITY=100% sig={ref_sig.hex()[:24]}...]\n"
        f"  L0 Hybrid Native  : {r_l0['elapsedMs']:.2f}ms | syscalls={r_l0['syscallCallbacksInvoked']} | stubs={r_l0['stubCallbacksInvoked']}\n"
        f"  L1 Hybrid Heatmap : {r_l1['elapsedMs']:.2f}ms | insns={r_l1['executedInsns']:,} | syscalls={r_l1['syscallCallbacksInvoked']} | stubs={r_l1['stubCallbacksInvoked']}\n"
        f"  JNI signHell (L0) : {r_jni['elapsedMs']:.2f}ms | syscalls={r_jni['syscallCallbacksInvoked']} | stubs={r_jni['stubCallbacksInvoked']}\n"
        f"  Poison (tpid=4242): {poison_sig.hex()[:24]}... != clean\n"
        f"  .dhbox Subprocess : ok=True, nativeAccelerated={sub_out['nativeAccelerated']}, parity=100%\n"
        f"  Sanitized Issue   : rejectedAttachments={len(issue_rep['rejectedAttachments'])}, warnings={len(issue_rep['warnings'])}"
    )


# =============================================================================
# Test 6: Dual-Algorithm Automated White-Box DFA via MCP (AES-128 + SM4-128)
# =============================================================================


def test_06_dual_algorithm_automated_whitebox_aes128_and_sm4_dfa_via_mcp(tmp_path: Path) -> None:
    """Recover exact 128-bit master keys via MCP `vmp_probe_crypto(run_dfa=True)`:
    Part A (AES-128): Real stripped `libadhvmp_bench_stripped.so` (`l2_step_wb_rounds` at 0x28ca0)
                      -> exact key `3c8f1a72d409b5e671c28e4a0f936b25`
    Part B (AES-128): `dh_vmp_forge` non-linear 4-bit-encoded Chow White-Box AES-128
                      (`wb_aes128_encrypt_block`) -> exact key `2b7e151628aed2a6abf7158809cf4f3c`
    Part C (SM4-128): `dh_vmp_forge` 32-round non-linear 4-bit-encoded Chow White-Box SM4-128
                      (`real_whitebox_sm4_sign.c`, `wb_sm4_encrypt_block`) via `dfa_alg="sm4"`
                      -> exact master key `0123456789abcdeffedcba9876543210` & verifiedWithPlaintext=True!
    """
    # ---- Part A: Stripped benchmark binary `libadhvmp_bench_stripped.so` (AES-128) ----
    if not BENCH_SO_STRIPPED.is_file() and not (_FORGE_AVAILABLE and _NDK_AVAILABLE):
        pytest.skip("Neither external benchmark fixture nor local decrypthub-vmp-forge toolchain present")
    if BENCH_SO_STRIPPED.is_file():
        expected_bench_key = "3c8f1a72d409b5e671c28e4a0f936b25"
        pt_a = bytes.fromhex("00112233445566778899aabbccddeeff")
        ctx_buf = bytes(48) + pt_a + bytes(64)

        res_a = dispatch_vmp_tool(
            "vmp_probe_crypto",
            {
                "binary": str(BENCH_SO_STRIPPED),
                "symbol": "0x28ca0",
                "payload_hex": ctx_buf.hex(),
                "arg_template": ["$payload_ptr"],
                "out_size": 16,
                "dfa_state_offset": 68,
                "run_dfa": True,
                "dfa_alg": "aes128",
                "dfa_max_trials": 256,
                "max_probe_bytes": 1,
                "probe_extra_args": False,
                "probe_stages": False,
                "detect_modified_tables": False,
                "max_insns": 5_000_000,
            },
        )
        assert res_a["ok"] is True, res_a
        dfa_a = res_a["dfa"]
        assert dfa_a["ok"] is True, dfa_a
        assert dfa_a["k0Hex"] == expected_bench_key
        print(
            f"\n[Test 6A | libadhvmp_bench_stripped.so WB-AES-128 DFA] "
            f"K0={dfa_a['k0Hex']} | trials={dfa_a.get('trialsExecuted')} | "
            f"validPQ={dfa_a.get('validPqFaultsCollected')} | elapsed={dfa_a.get('elapsedMs', 0):.2f}ms"
        )

    if not (_FORGE_AVAILABLE and _NDK_AVAILABLE):
        pytest.skip("decrypthub-vmp-forge / Android NDK unavailable for Parts B & C")

    # ---- Part B: `dh_vmp_forge` Commercial Chow Non-Linear 4-Bit-Encoded White-Box AES-128 ----
    expected_forge_aes = "2b7e151628aed2a6abf7158809cf4f3c"
    wb_aes_src = get_algorithm_path("real_whitebox_aes_sign")
    wb_aes_build = compile_vmp_c_source(
        wb_aes_src,
        tmp_path / "forge_wb_aes",
        VmpBuildConfig(tier=1, seed=9001, virtualize_functions=["real_whitebox_aes_sign"]),
    )
    assert wb_aes_build.ref_so_path and wb_aes_build.ref_so_path.is_file()

    pt_b = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    res_b = dispatch_vmp_tool(
        "vmp_probe_crypto",
        {
            "binary": str(wb_aes_build.ref_so_path),
            "symbol": "wb_aes128_encrypt_block",
            "payload_hex": pt_b.hex(),
            "arg_template": ["$payload_ptr", "$out_ptr"],
            "out_size": 16,
            "run_dfa": True,
            "dfa_alg": "aes128",
            "dfa_max_trials": 512,
            "max_probe_bytes": 1,
            "probe_extra_args": False,
            "probe_stages": False,
            "detect_modified_tables": False,
            "max_insns": 5_000_000,
        },
    )
    assert res_b["ok"] is True, res_b
    dfa_b = res_b["dfa"]
    assert dfa_b["ok"] is True, dfa_b
    assert dfa_b["k0Hex"] == expected_forge_aes
    assert dfa_b["verifiedWithPlaintext"] is True
    assert dfa_b["cleanCtHex"] == "3925841d02dc09fbdc118597196a0b32"
    print(
        f"[Test 6B | dh_vmp_forge Chow Non-Linear 4-bit WB-AES-128 DFA] "
        f"K0={dfa_b['k0Hex']} | verified={dfa_b['verifiedWithPlaintext']} | "
        f"trials={dfa_b.get('trialsExecuted')} | validPQ={dfa_b.get('validPqFaultsCollected')} | "
        f"elapsed={dfa_b.get('elapsedMs', 0):.2f}ms"
    )

    # ---- Part C: `dh_vmp_forge` 32-Round Non-Linear 4-Bit-Encoded Chow White-Box SM4-128 ----
    expected_sm4_mk = "0123456789abcdeffedcba9876543210"
    wb_sm4_src = get_algorithm_path("real_whitebox_sm4_sign")
    wb_sm4_build = compile_vmp_c_source(
        wb_sm4_src,
        tmp_path / "forge_wb_sm4",
        VmpBuildConfig(tier=1, seed=9002, virtualize_functions=["real_whitebox_sm4_sign"]),
    )
    assert wb_sm4_build.vmp_so_path and wb_sm4_build.vmp_so_path.is_file()

    pt_c = bytes.fromhex("0123456789abcdeffedcba9876543210")
    res_c = dispatch_vmp_tool(
        "vmp_probe_crypto",
        {
            "binary": str(wb_sm4_build.vmp_so_path),
            "symbol": "wb_sm4_encrypt_block",
            "payload_hex": pt_c.hex(),
            "arg_template": ["$payload_ptr", "$out_ptr"],
            "out_size": 16,
            "run_dfa": True,
            "dfa_alg": "sm4",
            "dfa_max_trials": 512,
            "max_probe_bytes": 1,
            "probe_extra_args": False,
            "probe_stages": False,
            "detect_modified_tables": False,
            "max_insns": 5_000_000,
        },
    )
    assert res_c["ok"] is True, res_c
    dfa_c = res_c["dfa"]
    assert dfa_c["ok"] is True, dfa_c
    assert dfa_c["alg"] == "sm4"
    assert dfa_c["mkHex"] == expected_sm4_mk, f"SM4 MK mismatch: got {dfa_c.get('mkHex')}, expected {expected_sm4_mk}"
    assert dfa_c["k0Hex"] == expected_sm4_mk
    assert dfa_c["verifiedWithPlaintext"] is True
    assert dfa_c["cleanCtHex"] == "681edf34d206965e86b3e94f536e4246"
    print(
        f"[Test 6C | dh_vmp_forge 32-Round Non-Linear 4-bit Chow WB-SM4-128 DFA (stripped .so)] "
        f"MK={dfa_c['mkHex']} | verified={dfa_c['verifiedWithPlaintext']} | "
        f"trials={dfa_c.get('trialsExecuted')} | rounds={dfa_c.get('validFaultsPerRound')} | "
        f"elapsed={dfa_c.get('elapsedMs', 0):.2f}ms"
    )


# =============================================================================
# Test 7: End-to-End MCP `vmp_analyze_trace(mode="decompile_native")`
#         (TraceDB MBA Loop + REAL Forged Stripped Tier 1, Tier 2, Tier 3 VMP!)
# =============================================================================


def test_07_native_decompiler_tracedb_and_real_tier1_tier2_tier3_stripped_vmp(tmp_path: Path) -> None:
    """End-to-end MCP `vmp_analyze_trace(mode='decompile_native')`:
    Part A: TraceDB (`adh-tracedb/v6-compat`) + raw `code_bytes_hex` OLLVM MBA loop -> 20/20 bit-exact C!
    Part B: REAL Forged Stripped Tier 1, Tier 2 (107 Polymorphic CFF/BCF/MBA), AND Tier 3 (Encrypted VRF +
            Encoded VPC + Rivest Poly MBA + Nested Stack-VM + `x30` Trampoline) `real_devirt_kernel.c`
            (`devirt_branch_sign` multi-branch keyed transform) -> clean structured C & 20/20 bit-exact verified!
    """
    if not get_native_status().get("available"):
        pytest.skip("dh_vmp_native compiled library not built (pure-Python fallback CI run)")
    # ---- Part A: TraceDB -> Native Rust Decompiler (Loop Widening + SiMBA + 20/20 Bit-Exact) ----
    mba_loop_code = b"".join(
        struct.pack("<I", w)
        for w in [
            0xD280_0002,  # mov x2, #0
            0xCA00_0043,  # eor x3, x2, x0
            0x8A00_0044,  # and x4, x2, x0
            0x8B04_0462,  # add x2, x3, x4, lsl #1
            0xF100_0421,  # subs x1, x1, #1
            0x54FF_FF81,  # b.ne -16
            0xAA02_03E0,  # mov x0, x2
            0xD65F_03C0,  # ret
        ]
    )
    so_path = tmp_path / "libmba_loop.so"
    so_path.write_bytes(_make_minimal_arm64_elf(0x10000, mba_loop_code, symbols={"mba_mul_loop": 0x10000}))

    tracedb_dir = tmp_path / "tracedb_mba"
    emu = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "binary": str(so_path),
            "symbol": "mba_mul_loop",
            "args": [0x123456, 32],
            "record_trace": True,
            "trace_mode": "edge",
            "export_tracedb_dir": str(tracedb_dir),
            "scan_aes_schedules": False,
        },
    )
    assert emu["ok"] is True and emu["completed"] is True
    assert emu["returnX0"] == 0x123456 * 32
    assert (tracedb_dir / "manifest.json").is_file()
    assert (tracedb_dir / "flow.row").is_file()
    manifest = json.loads((tracedb_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["format"] == "adh-tracedb/v6-compat"

    dec_bin = dispatch_vmp_tool(
        "vmp_analyze_trace",
        {
            "path": str(tracedb_dir),
            "mode": "decompile_native",
            "binary": str(so_path),
            "entry_va": "mba_mul_loop",
            "param_count": 2,
            "max_nodes": 500_000,
            "verify_vectors": 20,
        },
    )
    assert dec_bin["ok"] is True, dec_bin
    assert dec_bin["nativeAccelerated"] is True
    assert dec_bin["loopsWidened"] == 1
    assert dec_bin["simbaLinearRewrites"] >= 1
    assert dec_bin["bitExactVerified"] is True
    assert dec_bin["vectorsPassed"] == 20 and dec_bin["vectorsTotal"] == 20
    assert dec_bin["verify"]["bitExact"] is True and dec_bin["verify"]["vectorsPassed"] == 20
    assert "(arg0 + v_l0_x2)" in dec_bin["cCode"] or "(v_l0_x2 + arg0)" in dec_bin["cCode"]

    dec_hex = dispatch_vmp_tool(
        "vmp_analyze_trace",
        {
            "path": str(tracedb_dir),
            "mode": "decompile_native",
            "entry_va": "0x10000",
            "code_bytes_hex": mba_loop_code.hex(),
            "param_count": 2,
            "verify_vectors": 20,
        },
    )
    assert dec_hex["ok"] is True and dec_hex["loopsWidened"] == 1
    assert dec_hex["bitExactVerified"] is True and dec_hex["vectorsPassed"] == 20

    # ---- Part B: Direct Live Decompilation of REAL Forged Stripped Tier 1, Tier 2, Tier 3 VMP! ----
    if not (_FORGE_AVAILABLE and _NDK_AVAILABLE):
        pytest.skip("decrypthub-vmp-forge / Android NDK unavailable for Tier 1-3 live decompile")

    devirt_src = get_algorithm_path("real_devirt_kernel")
    for tier in (1, 2, 3):
        out_dir = tmp_path / f"devirt_t{tier}"
        build_res = compile_vmp_c_source(
            devirt_src,
            out_dir,
            VmpBuildConfig(
                tier=tier,
                seed=3100 + tier,
                virtualize_functions=["devirt_branch_sign"],
            ),
        )
        assert build_res.vmp_so_path and build_res.vmp_so_path.is_file()

        dec_live = dispatch_vmp_tool(
            "vmp_analyze_trace",
            {
                "mode": "decompile_native",
                "binary": str(build_res.vmp_so_path),
                "symbol": "devirt_branch_sign",
                "name": f"devirt_branch_sign_t{tier}",
                "param_count": 3,
                "sample_args": [0x1234_5678_9ABC_DEF0, 0x0FED_CBA9_8765_4321, 2],
                "max_steps": 1_000_000,
                "max_nodes": 1_000_000,
                "verify_vectors": 20,
            },
        )
        c_code = dec_live.get("cCode", "")
        c_lines = c_code.strip().splitlines()
        print(
            f"\n[Test 7B | Tier-{tier} Stripped `devirt_branch_sign` via MCP decompile_native]\n"
            f"  handlers={build_res.meta.get('handlerCount')} | vinsts={build_res.meta.get('totalVirtualInsts')} | "
            f"steps={dec_live.get('stepsSpecialized')} | C_lines={len(c_lines)} | "
            f"linearSiMBA={dec_live.get('simbaLinearRewrites')} | polySiMBA={dec_live.get('simbaAffinePolyRewrites')} | "
            f"verified={dec_live.get('vectorsPassed')}/{dec_live.get('vectorsTotal')} (bitExact={dec_live.get('bitExactVerified')})\n"
            f"{c_code}"
        )
        assert dec_live["ok"] is True, dec_live
        assert dec_live["nativeAccelerated"] is True
        assert dec_live["traceSourceKind"] == "live-binary"
        assert dec_live["bitExactVerified"] is True, dec_live.get("verify")
        assert dec_live["vectorsPassed"] == 20 and dec_live["vectorsTotal"] == 20
        assert "_vmp_" not in c_code and "goto" not in c_code
        if tier == 3:
            assert dec_live["simbaAffinePolyRewrites"] >= 1
            assert dec_live["simbaLinearRewrites"] >= 1
