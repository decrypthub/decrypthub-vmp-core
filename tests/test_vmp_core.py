"""Core unit tests for standalone `decrypthub_vmp_core`."""
from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from decrypthub_vmp_core import (
    Arm64EmuWorkbench,
    EmuBundle,
    LiveBridge,
    VMP_TOOL_NAMES,
    __version__,
    analyze_vmp_rows,
    diff_trace_rows,
    dispatch_vmp_tool,
    export_tracedb,
    profile_vm_architecture,
    scan_buffer_aes256_schedules,
    slice_trace_rows,
    strip_arm64_pac,
    vmp_tool_definitions,
)
from decrypthub_vmp_core.emu_workbench import _AES_RCON, _rotword, _subword
from decrypthub_vmp_core.ssa_expr import _bin_e, _const_e, _sym_e, factor_complex_expr_temps
from decrypthub_vmp_core.stdio_server import handle_mcp_request


def test_tool_definitions_platform_isolation() -> None:
    generic = {t["name"]: t for t in vmp_tool_definitions()}
    android = {t["name"]: t for t in vmp_tool_definitions(platform="android")}
    ios = {t["name"]: t for t in vmp_tool_definitions(platform="ios")}

    assert set(generic) == set(VMP_TOOL_NAMES)
    assert len(generic) == len(VMP_TOOL_NAMES)

    g_props = generic["vmp_snapshot_for_emu"]["inputSchema"]["properties"]
    assert "session" not in g_props
    assert "bundleId" not in g_props
    assert "processGeneration" not in g_props

    a_props = android["vmp_snapshot_for_emu"]["inputSchema"]["properties"]
    assert "session" in a_props
    assert "bundleId" not in a_props and "processGeneration" not in a_props

    i_props = ios["vmp_snapshot_for_emu"]["inputSchema"]["properties"]
    assert "bundleId" in i_props and "processGeneration" in i_props
    assert "session" not in i_props

    with pytest.raises(ValueError):
        vmp_tool_definitions(platform="windows")


def test_pac_strip_and_aes256_schedule_scan() -> None:
    assert strip_arm64_pac(0x0082_0001_0002_3456) == 0x0000_0001_0002_3456

    key32 = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    words = list(struct.unpack(">8I", key32))
    for i in range(8, 60):
        prev = words[i - 1]
        if i % 8 == 0:
            prev = _subword(_rotword(prev)) ^ _AES_RCON[i // 8 - 1]
        elif i % 8 == 4:
            prev = _subword(prev)
        words.append(words[i - 8] ^ prev)
    sched = b"\x00" * 12 + struct.pack("<60I", *words) + b"\xFF" * 16
    hits = scan_buffer_aes256_schedules(sched, 0x4000_0000)
    assert any(h["keyHex"] == key32.hex() and h["keyBits"] == 256 for h in hits)


def test_lazy_live_fetch_and_jni_stub(tmp_path: Path) -> None:
    fetched: list[int] = []
    target_page = 0x55550000
    secret_val = 0xCAFE_BABE_1234_5678
    page_blob = struct.pack("<Q", secret_val) + b"\x00" * (4096 - 8)

    def _fetcher(page: int, size: int) -> bytes | None:
        fetched.append(page)
        return page_blob if page == target_page else None

    bundle_dir = tmp_path / "lazy_bundle"
    code = struct.pack("<II", 0xF9400000, 0xD65F03C0)
    EmuBundle.create(
        bundle_dir,
        platform="generic",
        raw_segments=[{"va": 0x20000000, "data": code, "perms": "r-x", "label": "code"}],
        regs={"pc": 0x20000000},
    )
    wb = Arm64EmuWorkbench(page_fetcher=_fetcher)
    wb.load_snapshot_bundle(bundle_dir)
    res = wb.run_call(0x20000000, [target_page])
    assert res["returnX0"] == secret_val
    assert fetched == [target_page]

    wb_offline = Arm64EmuWorkbench(page_fetcher=None)
    wb_offline.load_snapshot_bundle(bundle_dir)
    assert wb_offline.run_call(0x20000000, [target_page])["returnX0"] == secret_val

    jni_code = struct.pack("<III", 0xF9400009, 0xF9401129, 0xD61F0120)
    wb_jni = Arm64EmuWorkbench()
    wb_jni.uc.mem_map(0x21000000, 4096)
    wb_jni.uc.mem_write(0x21000000, jni_code)
    env_ptr = wb_jni.setup_jni_env({"Demo.getToken": "TOK_999"})
    assert wb_jni.run_call(0x21000000, [env_ptr])["returnX0"] == 0x00010006


def test_stack_vm_lifting_ssa_cse_and_trace_ops(tmp_path: Path) -> None:
    def _enc_arm64_elf(code_va: int, insn_words: list[int]) -> bytes:
        code_bytes = b"".join(struct.pack("<I", w) for w in insn_words)
        ehdr_sz, phdr_sz, file_off = 64, 56, 0x1000
        ehdr = struct.pack(
            "<4sBBBB8sHHIQQQIHHHHHH",
            b"\x7fELF", 2, 1, 1, 0, b"\x00" * 8,
            3, 183, 1, code_va, ehdr_sz, 0, 0, ehdr_sz, phdr_sz, 1, 0, 0, 0,
        )
        phdr = struct.pack(
            "<IIQQQQQQ",
            1, 5, file_off, code_va, code_va, len(code_bytes), len(code_bytes), 0x1000,
        )
        return ehdr + phdr + b"\x00" * (file_off - len(ehdr) - len(phdr)) + code_bytes

    words = [0xD503201F] * (0x200 // 4)
    words[0:5] = [0x39400289, 0xF940068A, 0x91004294, 0xF8695ACD, 0xD61F01A0]
    words[0x100 // 4 : 0x100 // 4 + 2] = [0xF80086AA, 0x17FFFFBF]
    words[0x120 // 4 : 0x120 // 4 + 5] = [0xF85F8EA8, 0xF85F8EA9, 0xCA080128, 0xF80086A8, 0x17FFFFB7]
    words[0x140 // 4 : 0x140 // 4 + 5] = [0xF85F8EA8, 0xF85F8EA9, 0x8B080128, 0xF80086A8, 0x17FFFFAF]
    words[0x160 // 4 : 0x160 // 4 + 2] = [0xF85F8EA0, 0xD65F03C0]

    stack_so = tmp_path / "libstack_vm.so"
    stack_so.write_bytes(_enc_arm64_elf(0x20000, words))

    events_spec = [
        (0x500000, "0x20100", 0, 0x1122334455667788, 0x600000),
        (0x500010, "0x20100", 0, 0x9E3779B97F4A7C15, 0x600008),
        (0x500020, "0x20120", 1, 0, 0x600010),
        (0x500030, "0x20100", 0, 0xCAFEBABE12345678, 0x600008),
        (0x500040, "0x20140", 2, 0, 0x600010),
        (0x500050, "0x20160", 3, 0, 0x600008),
    ]
    rows = []
    for idx, (vpc, hpc, op_v, imm_v, vsp_v) in enumerate(events_spec):
        regs = ["0x0"] * 31
        regs[9] = hex(op_v)
        regs[10] = hex(imm_v)
        regs[13] = hpc
        regs[20] = hex(vpc + 16)
        regs[21] = hex(vsp_v)
        regs[22] = "0x700000"
        rows.append({
            "seq": idx * 6,
            "dispatchPc": "0x20010",
            "handlerPc": hpc,
            "vpcAddr": hex(vpc),
            "vpcBytesHex": struct.pack("<B7xQ", op_v, imm_v).hex(),
            "regs": regs,
        })

    prof = profile_vm_architecture(rows, binary_path=stack_so)
    assert prof["dispatcherPrelude"]["vspBaseReg"] == "x21"
    assert "vsp[-2] = vsp[-1] ^ vsp[-2]; vsp -= 1;" in prof["virtualPseudoC"]

    mba = [0]
    shared = _bin_e("^", _bin_e("+", _sym_e("vr[0]"), _sym_e("vr[1]"), mba), _const_e(0x9E3779B97F4A7C15), mba)
    jumbo = _bin_e(
        "+",
        _bin_e("rol", shared, _const_e(17), mba),
        _bin_e("*", shared, _bin_e("^", _sym_e("vr[2]"), _bin_e(">>", _sym_e("vr[3]"), _const_e(11), mba), mba), mba),
        mba,
    )
    binds, _ = factor_complex_expr_temps(jumbo, [0])
    assert len(binds) >= 2 and binds[0][0] == "t0"

    trace = [
        {"seq": 0, "addr": "0x1000", "text": "mov x1, #0x41"},
        {"seq": 1, "addr": "0x1004", "text": "eor x0, x1, #0x1a"},
        {"seq": 2, "addr": "0x1008", "text": "add x2, x0, #0x5"},
    ]
    sl = slice_trace_rows(trace, register="x2")
    assert [r["seq"] for r in sl["selected"]] == [0, 1, 2]
    df = diff_trace_rows(trace, [{**r, "addr": "0x1999"} if i == 1 else r for i, r in enumerate(trace)])
    assert df["firstPcDivergence"]["index"] == 1
    tr_file = tmp_path / "trace.jsonl"
    tr_file.write_text("\n".join(json.dumps(r) for r in trace) + "\n", encoding="utf-8")
    db = export_tracedb(tr_file, tmp_path / "db", module_base="0x1000", module_end="0x2000")
    assert db["ok"] is True
    assert analyze_vmp_rows(trace)["totalInstructions"] == 3


def test_stdio_server_and_snapshot_bridge(tmp_path: Path) -> None:
    init = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init is not None and init["result"]["serverInfo"]["version"] == __version__
    listed = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert listed is not None and len(listed["result"]["tools"]) == len(VMP_TOOL_NAMES)

    with pytest.raises(RuntimeError, match="online live device bridge"):
        dispatch_vmp_tool("vmp_snapshot_for_emu", {"output_dir": str(tmp_path / "x"), "regs": {}}, bridge=None)

    pages = {0x70000000: b"\x33" * 4096}
    bridge = LiveBridge(platform="ios", read_mem=lambda va, sz: pages.get(va & ~0xFFF, b"\x00" * 4096)[:sz])
    snap = dispatch_vmp_tool(
        "vmp_snapshot_for_emu",
        {"output_dir": str(tmp_path / "snap"), "regs": {"sp": "0x70000100"}, "stack_bytes": 4096},
        bridge=bridge,
    )
    assert snap["ok"] is True and snap["platform"] == "ios"
