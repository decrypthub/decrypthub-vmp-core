"""Regression tests for Wave-3A fixes (2027-01-02) discovered during live Android 15 stress testing.

Covers all 6 fixes:
1. Bundle register/SP/X29 preservation across Python Unicorn & Rust native (`L0` + `CooperativeScheduler`)
   plus AAPCS64 callee-saved register preservation (`x19..x28`, `x29`, `sp`) across `malloc`/`memset`/`memcpy`.
2. Rust `CooperativeScheduler` fatal signal crash detection (`exitCode=139` -> `ok=False`, `completed=False`,
   `stopReason="signal_crash"`, `signal=11`) without breaking clean returns whose `returnX0 >= 128`.
3. `vmp_analyze_binary` compact `detail=False` caps (24 `indirectBranches`, 48 `imports`) vs full
   `detail=True` (up to 512 / 2000) backed by SQLite v3 full cache.
4. `external_stubs.builtin` discoverability in both `ValueError` messages and MCP schemas.
5. Compare-tree (`cmp`/`subs`/`tst` + `b.<cc>`/`cbz`/`cbnz`) VMP dispatcher detection in
   `analyze_vmp_rows` and `profile_vm_architecture` with zero false positives on plain loops/helpers.
6. `vmp_emu_run` `memoryMap.bundleSegmentsApplied` overlay reporting and `vmp_snapshot_for_emu` `consistencyNote`.
"""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

import pytest

from decrypthub_vmp_core import binary_vmp, native_bridge
from decrypthub_vmp_core.binary_loader import LoadedImage, Section, Segment
from decrypthub_vmp_core.emu_bundle import EmuBundle
from decrypthub_vmp_core.emu_stubs import (
    SUPPORTED_EXTERNAL_STUB_BUILTINS,
    _SENTINEL,
    _STACK_BASE,
    _STACK_SIZE,
)
from decrypthub_vmp_core.emu_workbench import Arm64EmuWorkbench
from decrypthub_vmp_core.mcp_tools import LiveBridge, dispatch_vmp_tool, vmp_tool_definitions
from decrypthub_vmp_core.native_bridge import get_native_status
from decrypthub_vmp_core.trace_analysis import analyze_vmp_rows, profile_vm_architecture

_HAS_NATIVE = bool(get_native_status().get("available", False))


def _mov_imm64(reg: int, val: int) -> list[int]:
    out: list[int] = []
    v = val & 0xFFFFFFFFFFFFFFFF
    out.append(0xD2800000 | (((v >> 0) & 0xFFFF) << 5) | reg)
    for shift_i in (1, 2, 3):
        part = (v >> (shift_i * 16)) & 0xFFFF
        if part:
            out.append(0xF2800000 | (shift_i << 21) | (part << 5) | reg)
    return out


def _call_abs(addr: int) -> list[int]:
    return _mov_imm64(16, addr) + [0xD63F0200]


def _make_minimal_arm64_elf(path: Path, code_bytes: bytes, data_bytes: bytes) -> Path:
    """Build a tiny valid PIE AArch64 ELF64 with PT_LOAD RX (.text at 0x1000) and RW (.data at 0x2000)."""
    page = 0x1000
    text_va = 0x1000
    data_va = 0x2000
    ehdr_size = 64
    phdr_size = 56
    phnum = 2

    buf = bytearray(page * 3)
    # ELF64 header (ET_DYN=3, EM_AARCH64=183)
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,              # e_type = ET_DYN
        183,            # e_machine = EM_AARCH64
        1,              # e_version
        text_va,        # e_entry
        ehdr_size,      # e_phoff
        0,              # e_shoff
        0,              # e_flags
        ehdr_size,      # e_ehsize
        phdr_size,      # e_phentsize
        phnum,          # e_phnum
        64,             # e_shentsize
        0,              # e_shnum
        0,              # e_shstrndx
    )
    # PT_LOAD 0: RX text at offset 0x1000, vaddr 0x1000
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        ehdr_size,
        1,              # PT_LOAD
        5,              # PF_R | PF_X
        page,           # p_offset
        text_va,        # p_vaddr
        text_va,        # p_paddr
        len(code_bytes),
        max(len(code_bytes), 0x100),
        page,
    )
    # PT_LOAD 1: RW data at offset 0x2000, vaddr 0x2000
    struct.pack_into(
        "<IIQQQQQQ",
        buf,
        ehdr_size + phdr_size,
        1,              # PT_LOAD
        6,              # PF_R | PF_W
        page * 2,       # p_offset
        data_va,        # p_vaddr
        data_va,        # p_paddr
        len(data_bytes),
        max(len(data_bytes), 0x100),
        page,
    )
    buf[page : page + len(code_bytes)] = code_bytes
    buf[page * 2 : page * 2 + len(data_bytes)] = data_bytes
    path.write_bytes(bytes(buf))
    return path


# ---------------------------------------------------------------------------
# Item 1: Bundle x0..x7 / x19..x28 / x29 / mapped SP preservation + stub ABI
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["python", "native_l0", "native_threaded"])
def test_bundle_preserves_x0_x7_callee_saved_sp_and_stack_contents(
    tmp_path: Path, mode: str
) -> None:
    if mode != "python" and not _HAS_NATIVE:
        pytest.skip("dh_vmp_native shared library not available")

    code_va = 0x2000_0000
    stack_seg_va = 0x7F_C000_0000
    snap_sp = stack_seg_va + 0x2000
    snap_x29 = snap_sp + 0x40
    stack_qword = 0xABCD_0001_0002_0003

    # Build ARM64 routine:
    #   x0 = ((x0 + x1 + ... + x7 + x19 + ... + x28 + [sp, #0]) ^ sp)
    #   (also adds x29 on non-threaded paths where Rust CooperativeScheduler doesn't rebind fp=sp)
    insns: list[int] = []
    for r in (*range(1, 8), *range(19, 29)):
        insns.append(0x8B000000 | (r << 16) | (0 << 5) | 0)  # add x0, x0, x<r>
    if mode != "native_threaded":
        insns.append(0x8B000000 | (29 << 16) | (0 << 5) | 0)  # add x0, x0, x29
    insns.extend([
        0xF94003E9,  # ldr x9, [sp, #0]
        0x8B090000,  # add x0, x0, x9
        0x910003E9,  # mov x9, sp
        0xCA090000,  # eor x0, x0, x9
        0xD65F03C0,  # ret
    ])
    code_blob = struct.pack(f"<{len(insns)}I", *insns)

    stack_blob = bytearray(0x4000)
    struct.pack_into("<Q", stack_blob, snap_sp - stack_seg_va, stack_qword)

    regs: dict[str, int] = {
        **{f"x{i}": 0x100 + i + 1 for i in range(8)},
        **{f"x{i}": 0x2000 + i for i in range(19, 29)},
        "x29": snap_x29,
        "sp": snap_sp,
        "pc": code_va,
    }
    bdir = tmp_path / f"bundle_{mode}"
    EmuBundle.create(
        bdir,
        platform="android",
        regs=regs,
        raw_segments=[
            {"va": code_va, "data": code_blob, "perms": "r-x", "label": "code"},
            {"va": stack_seg_va, "data": bytes(stack_blob), "perms": "rw-", "label": "stack"},
        ],
    )

    expected_sum = (
        sum(regs[f"x{i}"] for i in range(8))
        + sum(regs[f"x{i}"] for i in range(19, 29))
        + (snap_x29 if mode != "native_threaded" else 0)
        + stack_qword
    ) & 0xFFFFFFFFFFFFFFFF
    expected_ret = (expected_sum ^ snap_sp) & 0xFFFFFFFFFFFFFFFF

    # 1) Omitted `args` -> preserves snapshotted x0..x7, x19..x28, x29, mapped SP, and stack memory
    res = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "bundle": str(bdir),
            "symbol": hex(code_va),
            "use_native": mode != "python",
            "enable_threading": mode == "native_threaded",
            "scan_aes_schedules": False,
        },
    )
    assert res["ok"] is True, res
    assert res["completed"] is True, res
    assert res["returnX0"] == expected_ret, res

    # 2) Explicit non-empty `args` -> writes args[0..7] while STILL preserving x19..x28, x29, and mapped SP
    explicit_args = [0x5001, 0x5002]
    expected_sum_override = (
        sum(explicit_args)
        + sum(regs[f"x{i}"] for i in range(19, 29))
        + (snap_x29 if mode != "native_threaded" else 0)
        + stack_qword
    ) & 0xFFFFFFFFFFFFFFFF
    expected_ret_override = (expected_sum_override ^ snap_sp) & 0xFFFFFFFFFFFFFFFF

    res2 = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "bundle": str(bdir),
            "symbol": hex(code_va),
            "args": explicit_args,
            "use_native": mode != "python",
            "enable_threading": mode == "native_threaded",
            "scan_aes_schedules": False,
        },
    )
    assert res2["ok"] is True, res2
    assert res2["completed"] is True, res2
    assert res2["returnX0"] == expected_ret_override, res2


def test_bundle_with_unmapped_sp_falls_back_to_synthetic_stack(tmp_path: Path) -> None:
    code_va = 0x2010_0000
    # Push onto stack and pop back, return SP in x0
    insns = [
        0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
        0x910003E0,  # mov x0, sp
        0xA8C17BFD,  # ldp x29, x30, [sp], #16
        0xD65F03C0,  # ret
    ]
    bdir = tmp_path / "unmapped_sp_bundle"
    EmuBundle.create(
        bdir,
        platform="android",
        regs={"sp": 0xDEAD_BEEF_0000, "x0": 0x1234, "pc": code_va},
        raw_segments=[{"va": code_va, "data": struct.pack("<4I", *insns), "perms": "r-x"}],
    )
    res = dispatch_vmp_tool(
        "vmp_emu_run",
        {"bundle": str(bdir), "symbol": hex(code_va), "use_native": False, "scan_aes_schedules": False},
    )
    assert res["ok"] is True and res["completed"] is True
    assert res["returnX0"] == (_STACK_BASE + _STACK_SIZE - 0x4000 - 16)


def test_malloc_memset_memcpy_stubs_preserve_callee_saved_x19_x28() -> None:
    from unicorn import UC_PROT_ALL, arm64_const as A

    wb = Arm64EmuWorkbench()
    code_va = 0x2020_0000
    wb.uc.mem_map(code_va, 0x4000, UC_PROT_ALL)

    s_malloc = wb._stub_by_name["malloc"]
    s_memset = wb._stub_by_name["memset"]
    s_memcpy = wb._stub_by_name["memcpy"]

    # Reserve 32 bytes on stack for saving (x29, x30) and two heap pointers;
    # call malloc(64), memset(p1, 0x5A, 64), malloc(64), memcpy(p2, p1, 64),
    # then return *(uint64_t*)p2 in x0 without touching x19..x28!
    insns: list[int] = [
        0xA9BE7BFD,  # stp x29, x30, [sp, #-32]!
    ]
    insns += _mov_imm64(0, 64)
    insns += _call_abs(s_malloc)
    insns += [0xF9000BE0]  # str x0, [sp, #16]
    insns += _mov_imm64(1, 0x5A)
    insns += _mov_imm64(2, 64)
    insns += _call_abs(s_memset)
    insns += _mov_imm64(0, 64)
    insns += _call_abs(s_malloc)
    insns += [0xF9000FE0]  # str x0, [sp, #24]
    insns += [0xF9400BE1]  # ldr x1, [sp, #16]
    insns += _mov_imm64(2, 64)
    insns += _call_abs(s_memcpy)
    insns += [
        0xF9400FE9,  # ldr x9, [sp, #24]
        0xF9400120,  # ldr x0, [x9]
        0xA8C27BFD,  # ldp x29, x30, [sp], #32
        0xD65F03C0,  # ret
    ]
    wb.uc.mem_write(code_va, struct.pack(f"<{len(insns)}I", *insns))

    sentinels = {i: (0xCAFE_0000_0000_0000 | (i << 8) | i) for i in range(19, 29)}
    for i, val in sentinels.items():
        wb.uc.reg_write(getattr(A, f"UC_ARM64_REG_X{i}"), val)

    res = wb.run_call(code_va, (), use_native=False, scan_aes_schedules=False)
    assert res["completed"] is True, res
    assert res["returnX0"] == 0x5A5A5A5A5A5A5A5A
    for i, expected in sentinels.items():
        actual = int(wb.uc.reg_read(getattr(A, f"UC_ARM64_REG_X{i}")))
        assert actual == expected, f"x{i} clobbered: got {hex(actual)}, expected {hex(expected)}"
    assert int(wb.uc.reg_read(A.UC_ARM64_REG_SP)) == _STACK_BASE + _STACK_SIZE - 0x4000
    assert int(wb.uc.reg_read(A.UC_ARM64_REG_X29)) == _STACK_BASE + _STACK_SIZE - 0x4000


# ---------------------------------------------------------------------------
# Item 2: Rust CooperativeScheduler SIGSEGV (exitCode=139) -> signal_crash
# ---------------------------------------------------------------------------


def test_native_threaded_sigsegv_exitcode_139_reports_signal_crash_and_ok_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code_va = 0x2030_0000
    bdir = tmp_path / "sigsegv_mock_bundle"
    EmuBundle.create(
        bdir,
        platform="android",
        regs={"pc": code_va},
        raw_segments=[{"va": code_va, "data": struct.pack("<I", 0xD65F03C0), "perms": "r-x"}],
    )

    class _FakeNativeSession:
        def __init__(self, rep_payload: dict[str, Any]) -> None:
            self._rep = rep_payload
            self._dh_call_frame = {
                "sp": _STACK_BASE + _STACK_SIZE - 0x4000,
                "x29": _STACK_BASE + _STACK_SIZE - 0x4000,
                "x0_x7": [0] * 8,
                "spill_args": [],
            }

        def run_threaded(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            return dict(self._rep)

        def mem_read(self, addr: int, size: int) -> bytes:
            return b"\x00" * size

        def reg_read(self, reg: Any) -> int:
            return 0

        def set_syscall_handler(self, _cb: Any) -> None:
            pass

        def set_stub_handler(self, _lo: int, _hi: int, _cb: Any) -> None:
            pass

        def close(self) -> None:
            pass

    crash_rep = {
        "ok": True,
        "completed": True,
        "deadlocked": False,
        "finalPc": 0x75E43A3B04,
        "mainReturnX0": 139,
        "returnX0": 139,
        "totalSlices": 4,
        "totalEstInsns": 1500,
        "syscallsHandled": 0,
        "signalsDelivered": 0,
        "stopReason": "unhandled SIGSEGV (addr=0x0): UC_ERR_READ_UNMAPPED",
        "threads": [{"tid": 12345, "state": "exited", "exitCode": 139, "estInsns": 1500}],
    }
    monkeypatch.setattr(native_bridge, "load_native_module", lambda **_kw: object())
    monkeypatch.setattr(
        "decrypthub_vmp_core.mcp_tools.get_native_status",
        lambda **_kw: {"available": True, "backend": "dh-vmp-native"},
    )
    monkeypatch.setattr(
        native_bridge,
        "build_native_session_from_workbench",
        lambda wb, target, call_args=(), **_kw: (
            _FakeNativeSession(crash_rep),
            code_va,
            _SENTINEL,
            _STACK_BASE + _STACK_SIZE - 0x4000,
        ),
    )

    res = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "bundle": str(bdir),
            "symbol": hex(code_va),
            "use_native": True,
            "enable_threading": True,
            "scan_aes_schedules": False,
        },
    )
    assert res["ok"] is False, res
    assert res["completed"] is False, res
    assert res["stopReason"] == "signal_crash", res
    assert res["signal"] == 11, res
    assert "0x75e43a3b04" in res["error"].lower()
    assert "139" in res["error"]

    # Non-regression: clean return at _SENTINEL with returnX0 = 200 (exitCode = 200 >= 128) is STILL ok=True!
    clean_rep = {
        "ok": True,
        "completed": True,
        "deadlocked": False,
        "finalPc": _SENTINEL,
        "mainReturnX0": 200,
        "returnX0": 200,
        "totalSlices": 1,
        "totalEstInsns": 12,
        "syscallsHandled": 0,
        "signalsDelivered": 0,
        "stopReason": "completed",
        "threads": [{"tid": 12345, "state": "exited", "exitCode": 200, "estInsns": 12}],
    }
    monkeypatch.setattr(
        native_bridge,
        "build_native_session_from_workbench",
        lambda wb, target, call_args=(), **_kw: (
            _FakeNativeSession(clean_rep),
            code_va,
            _SENTINEL,
            _STACK_BASE + _STACK_SIZE - 0x4000,
        ),
    )
    res_ok = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "bundle": str(bdir),
            "symbol": hex(code_va),
            "use_native": True,
            "enable_threading": True,
            "scan_aes_schedules": False,
        },
    )
    assert res_ok["ok"] is True, res_ok
    assert res_ok["completed"] is True, res_ok
    assert res_ok["stopReason"] == "returned", res_ok
    assert res_ok["returnX0"] == 200
    assert "signal" not in res_ok


@pytest.mark.skipif(not _HAS_NATIVE, reason="dh_vmp_native shared library not available")
def test_real_native_threaded_sigsegv_reports_signal_crash(tmp_path: Path) -> None:
    code_va = 0x2040_0000
    # ldr x0, [xzr] (null deref -> real SIGSEGV inside Rust CooperativeScheduler)
    code_blob = struct.pack("<II", 0xD2800009, 0xF9400120)  # mov x9, #0; ldr x0, [x9]
    bdir = tmp_path / "real_sigsegv_bundle"
    EmuBundle.create(
        bdir,
        platform="android",
        regs={"pc": code_va},
        raw_segments=[{"va": code_va, "data": code_blob, "perms": "r-x"}],
    )
    res = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "bundle": str(bdir),
            "symbol": hex(code_va),
            "use_native": True,
            "enable_threading": True,
            "scan_aes_schedules": False,
        },
    )
    assert res["ok"] is False, res
    assert res["completed"] is False, res
    assert res["stopReason"] == "signal_crash", res
    assert res["signal"] == 11, res


# ---------------------------------------------------------------------------
# Item 3: vmp_analyze_binary compact detail=False vs full detail=True + cache
# ---------------------------------------------------------------------------


def test_vmp_analyze_binary_compact_detail_false_and_full_detail_true_with_v3_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Build synthetic LoadedImage with 80 non-veneer `br x8` branches, 120 GOT imports,
    # .eh_frame_hdr (fdeCount=512), and a JNINativeMethod table entry.
    n_br = 80
    text_words: list[int] = []
    for _ in range(n_br):
        text_words.extend([0xD503201F, 0xD61F0100])  # nop; br x8
    text_bytes = struct.pack(f"<{len(text_words)}I", *text_words)
    ro_bytes = b"signNative\x00([B)[B\x00"
    eh_hdr = struct.pack("<BBBBiI", 1, 0x1B, 0x03, 0x3B, 0x100, 512)
    raw = text_bytes + ro_bytes + eh_hdr
    ro_off = len(text_bytes)
    eh_off = ro_off + len(ro_bytes)

    bin_path = tmp_path / "synthetic_vmp.so"
    bin_path.write_bytes(raw)

    imports = {0x9000 + i * 8: f"ext_sym_{i:03d}" for i in range(120)}
    fake_img = LoadedImage(
        path=str(bin_path),
        fmt="elf",
        data=raw,
        segments=[Segment("LOAD", 0x1000, len(raw), 0, len(raw), True, False, True)],
        sections=[
            Section(".text", "", 0x1000, len(text_bytes), 0, True, False),
            Section(".rodata", "", 0x4000, len(ro_bytes), ro_off, False, False),
            Section(".eh_frame_hdr", "", 0x5000, len(eh_hdr), eh_off, False, False),
        ],
        symbols={"native_sign": 0x1000},
        addr_to_sym={0x1000: "native_sign"},
        imports=imports,
        relatives={0x8000: 0x4000, 0x8008: 0x400B, 0x8010: 0x1000},
    )
    monkeypatch.setattr(binary_vmp, "load_binary", lambda _p: fake_img)

    compact = dispatch_vmp_tool(
        "vmp_analyze_binary",
        {"path": str(bin_path), "use_cache": True, "detail": False},
    )
    assert compact["ok"] is True
    assert compact["fromCache"] is False
    assert len(compact["indirectBranches"]) == 24
    assert compact["indirectBranchesTotal"] == 80
    assert compact["indirectBranchesTruncated"] is True
    assert len(compact["imports"]) == 48
    assert compact["importCount"] == 120
    assert compact["importsTruncated"] is True
    assert compact["ehFrameFunctionCount"] == 512
    assert len(compact["jniNativeTableCandidates"]) == 1

    # Second call with detail=True hits the v3 full cache and returns full arrays!
    full = dispatch_vmp_tool(
        "vmp_analyze_binary",
        {"path": str(bin_path), "use_cache": True, "detail": True},
    )
    assert full["ok"] is True
    assert full["fromCache"] is True
    assert len(full["indirectBranches"]) == 80
    assert full["indirectBranchesTotal"] == 80
    assert full["indirectBranchesTruncated"] is False
    assert len(full["imports"]) == 120
    assert full["importCount"] == 120
    assert full["importsTruncated"] is False
    assert full["ehFrameFunctionCount"] == 512
    assert len(full["jniNativeTableCandidates"]) == 1

    # Cached compact call also stays compact
    compact_cached = dispatch_vmp_tool(
        "vmp_analyze_binary",
        {"path": str(bin_path), "use_cache": True, "detail": False},
    )
    assert compact_cached["fromCache"] is True
    assert len(compact_cached["indirectBranches"]) == 24
    assert len(compact_cached["imports"]) == 48


# ---------------------------------------------------------------------------
# Item 4: external_stubs.builtin discoverability
# ---------------------------------------------------------------------------


def test_external_stub_builtin_error_and_mcp_schema_list_all_supported_builtins() -> None:
    wb = Arm64EmuWorkbench()
    with pytest.raises(ValueError) as exc_info:
        wb.register_external_stub("custom_fn", {"builtin": "does_not_exist"})
    msg = str(exc_info.value)
    assert "unknown external stub builtin" in msg
    expected_csv = ", ".join(SUPPORTED_EXTERNAL_STUB_BUILTINS)
    assert expected_csv in msg
    for name in ("adler32", "compress2", "crc32", "md5", "noop", "rand_bytes", "sha256", "uncompress"):
        assert name in SUPPORTED_EXTERNAL_STUB_BUILTINS

    defs = {d["name"]: d for d in vmp_tool_definitions()}
    for tool_name in ("vmp_emu_run", "vmp_emu_diff", "vmp_verify_oracle"):
        desc = defs[tool_name]["inputSchema"]["properties"]["external_stubs"]["description"]
        assert expected_csv in desc, f"{tool_name} external_stubs schema missing builtins: {desc}"


# ---------------------------------------------------------------------------
# Item 5: Compare-tree (`cmp`/`subs`/`tst` + conditional branch) VMP detection
# ---------------------------------------------------------------------------


def _build_shopee_style_cmp_tree_trace(*, include_mem: bool = True) -> list[dict[str, Any]]:
    """Generate a realistic ARM64 binary-search compare-tree VMP trace (6 handlers, 18 cycles)."""
    rows: list[dict[str, Any]] = []
    seq = 0
    header_pc = 0x352944
    bytecode_base = 0x500000
    # 6 distinct opcodes dispatched via a binary-search cmp/subs/cbz tree
    program = [0x00, 0x10, 0x20, 0x50, 0x70, 0x90] * 3

    def _add(pc: int, text: str, mem: list[dict[str, Any]] | None = None) -> None:
        nonlocal seq
        r: dict[str, Any] = {"seq": seq, "addr": hex(pc), "text": text}
        if mem and include_mem:
            r["mem"] = mem
        rows.append(r)
        seq += 1

    for idx, op in enumerate(program):
        bc_addr = bytecode_base + idx
        # Fetch next opcode byte from bytecode LUT via post-indexed ldrb
        _add(header_pc, "ldrb w8, [x19], #1", [{"op": "r", "addr": hex(bc_addr), "size": 1, "val": hex(op)}])
        # Root binary-search split: cmp w8, #0x40 ; b.gt #0x352a00
        _add(0x352948, "cmp w8, #0x40")
        _add(0x35294C, "b.gt #0x352a00")
        if op <= 0x40:
            # Left subtree: cbz w8, #0x353100 ; cmp w8, #0x10 ; b.eq #0x353200 ; b #0x353300
            _add(0x352950, "cbz w8, #0x353100")
            if op == 0x00:
                _add(0x353100, "ldr x9, [x21, #0x8]")
                _add(0x353104, "eor x9, x9, #0x5a")
                _add(0x353108, "str x9, [x21, #0x8]")
                _add(0x35310C, "b #0x352944")
            else:
                _add(0x352954, "cmp w8, #0x10")
                _add(0x352958, "b.eq #0x353200")
                if op == 0x10:
                    _add(0x353200, "add x10, x10, #0x7")
                    _add(0x353204, "str x10, [x21, #0x10]")
                    _add(0x353208, "b #0x352944")
                else:
                    # Fallthrough handler for 0x20
                    _add(0x353300, "sub x11, x11, #0x3")
                    _add(0x353304, "str x11, [x21, #0x18]")
                    _add(0x353308, "b #0x352944")
        else:
            # Right subtree: subs w9, w8, #0x50 ; b.eq #0x353400 ; cmp w8, #0x70 ; b.eq #0x353500 ; b.gt #0x353600
            _add(0x352A00, "subs w9, w8, #0x50")
            _add(0x352A04, "b.eq #0x353400")
            if op == 0x50:
                _add(0x353400, "orr x12, x12, #0xf")
                _add(0x353404, "str x12, [x21, #0x20]")
                _add(0x353408, "b #0x352944")
            else:
                _add(0x352A08, "cmp w8, #0x70")
                _add(0x352A0C, "b.eq #0x353500")
                if op == 0x70:
                    _add(0x353500, "lsl x13, x13, #1")
                    _add(0x353504, "str x13, [x21, #0x28]")
                    _add(0x353508, "b #0x352944")
                else:
                    _add(0x352A10, "b.gt #0x353600")
                    _add(0x353600, "eor x14, x14, x10")
                    _add(0x353604, "str x14, [x21, #0x30]")
                    _add(0x353608, "b #0x352944")
    return rows


@pytest.mark.parametrize("include_mem", [True, False])
def test_cmp_tree_dispatcher_detection_in_analyze_and_profile(include_mem: bool) -> None:
    rows = _build_shopee_style_cmp_tree_trace(include_mem=include_mem)

    rep = analyze_vmp_rows(rows)
    assert len(rep["cmpTreeDispatchers"]) >= 1, rep
    ct = rep["cmpTreeDispatchers"][0]
    assert ct["pc"] == "0x352944"
    assert ct["kind"] == "cmp-tree"
    assert ct["dispatcherKind"] == "cmp-tree"
    assert ct["uniqueTargets"] == 6
    assert ct["hits"] >= 16
    assert ct["cmpTreeNodeCount"] >= 4
    assert ct["opcodeReg"] == "x8"
    assert any(d["pc"] == "0x352944" and d["kind"] == "cmp-tree" for d in rep["likelyVmpDispatchers"])
    assert rep["foldedHandlers"] is not None
    assert rep["foldedHandlers"]["dispatcherPc"] == "0x352944"
    assert rep["foldedHandlers"]["dispatcherKind"] == "cmp-tree"
    assert len(rep["vmStream"]) > 0

    prof = profile_vm_architecture(rows)
    assert prof["dispatcherKind"] == "cmp-tree"
    assert prof["primaryDispatcher"] is not None
    assert prof["primaryDispatcher"]["pc"] == "0x352944"
    assert prof["primaryDispatcher"]["kind"] == "cmp-tree"
    assert prof["primaryDispatcher"]["dispatcherKind"] == "cmp-tree"
    assert prof["primaryDispatcher"]["uniqueHandlers"] == 6
    assert len(prof["cmpTreeDispatchers"]) >= 1
    assert len(prof["handlerIsaTable"]) == 6
    assert any("cmp-tree" in r for r in prof["recommendations"])


def test_cmp_tree_detector_does_not_false_positive_on_simple_loop() -> None:
    rows: list[dict[str, Any]] = []
    seq = 0
    for i in range(25):
        rows.append({"seq": seq, "addr": "0x1000", "text": "ldrb w8, [x19], #1"}); seq += 1
        rows.append({"seq": seq, "addr": "0x1004", "text": "add w0, w0, w8"}); seq += 1
        rows.append({"seq": seq, "addr": "0x1008", "text": "subs x1, x1, #1"}); seq += 1
        rows.append({"seq": seq, "addr": "0x100c", "text": "b.ne #0x1000"}); seq += 1
    rep = analyze_vmp_rows(rows)
    assert rep["cmpTreeDispatchers"] == []
    assert rep["likelyVmpDispatchers"] == []
    prof = profile_vm_architecture(rows)
    assert prof["cmpTreeDispatchers"] == []
    assert prof["primaryDispatcher"] is None


# ---------------------------------------------------------------------------
# Item 6: vmp_emu_run memoryMap.bundleSegmentsApplied + vmp_snapshot_for_emu consistencyNote
# ---------------------------------------------------------------------------


def test_snapshot_consistency_note_and_bundle_segments_applied_summary(tmp_path: Path) -> None:
    # 1) vmp_snapshot_for_emu returns concise consistencyNote
    mem_pages = {
        0x7F_D000_0000: b"\x11" * 0x8000,
    }

    def _read_mem(va: int, sz: int) -> bytes | None:
        base = va & ~0xFFF
        for k, blob in mem_pages.items():
            if k <= va and va + sz <= k + len(blob):
                off = va - k
                return blob[off : off + sz]
        return None

    bridge = LiveBridge(platform="android", read_mem=_read_mem)
    snap_out = dispatch_vmp_tool(
        "vmp_snapshot_for_emu",
        {
            "output_dir": str(tmp_path / "snap_bundle"),
            "regs": {"sp": "0x7fd0001000", "pc": "0x100001000"},
            "stack_bytes": 4096,
        },
        bridge=bridge,
    )
    assert snap_out["ok"] is True
    assert "consistencyNote" in snap_out
    note_l = snap_out["consistencyNote"].lower()
    assert "snapshot time" in note_l and "regs" in note_l

    # 2) vmp_emu_run memoryMap.bundleSegmentsApplied reports overlaysImage=True for ELF .data overlay
    #    and overlaysImage=False for non-overlapping stack segment
    img_base = 0x1_0000_0000
    # Code at file VA 0x1000: loads uint64 from PC+0x1000 (.data at file VA 0x2000) and returns it
    # adrp x9, #0x2000 (1 page forward from 0x1000 -> imm=1 -> 0xB0000009); ldr x0, [x9]; ret
    code_bytes = struct.pack("<III", 0xB0000009, 0xF9400120, 0xD65F03C0)
    static_data = struct.pack("<Q", 0x1111_1111_1111_1111)
    elf_path = _make_minimal_arm64_elf(tmp_path / "overlay_test.so", code_bytes, static_data)

    runtime_data_va = img_base + 0x2000
    runtime_data = struct.pack("<Q", 0x9999_8888_7777_6666)
    stack_va = 0x7F_E000_0000
    bdir = tmp_path / "overlay_bundle"
    EmuBundle.create(
        bdir,
        platform="android",
        image_path=elf_path,
        image_base=img_base,
        regs={"sp": stack_va + 0x1000, "pc": img_base + 0x1000},
        raw_segments=[
            {"va": runtime_data_va, "data": runtime_data, "perms": "rw-", "label": "runtime_data"},
            {"va": stack_va, "data": b"\x00" * 0x2000, "perms": "rw-", "label": "live_stack"},
        ],
    )

    for use_nat in ([False, True] if _HAS_NATIVE else [False]):
        res = dispatch_vmp_tool(
            "vmp_emu_run",
            {
                "bundle": str(bdir),
                "symbol": hex(img_base + 0x1000),
                "use_native": use_nat,
                "scan_aes_schedules": False,
            },
        )
        assert res["ok"] is True and res["completed"] is True, res
        # Must read the runtime-overlaid .data value, not the static ELF value!
        assert res["returnX0"] == 0x9999_8888_7777_6666, res
        applied = res["memoryMap"].get("bundleSegmentsApplied")
        assert isinstance(applied, list) and len(applied) == 2, res["memoryMap"]
        by_va = {item["va"]: item for item in applied}
        assert by_va[hex(runtime_data_va)] == {
            "va": hex(runtime_data_va),
            "size": 8,
            "overlaysImage": True,
        }
        assert by_va[hex(stack_va)] == {
            "va": hex(stack_va),
            "size": 0x2000,
            "overlaysImage": False,
        }


# ---------------------------------------------------------------------------
# Item 7 (iOS Sandbox Dogfooding 2027-01-02): Truncated / __TEXT-only Mach-O
# must NOT crash load_binary / analyze_binary_vmp with struct.error!
# ---------------------------------------------------------------------------


def test_truncated_text_only_macho_does_not_crash_and_emits_partial_warning(tmp_path: Path) -> None:
    """Reproduces struct.error when LC_SYMTAB / __LINKEDIT fileoff exceeds __TEXT-only dump size."""
    # Construct a minimal valid Mach-O 64 ARM64 header with __TEXT (fileoff=0, filesize=0x4000),
    # __DATA_CONST (fileoff=0x4000, filesize=0x4000, truncated past EOF), and LC_SYMTAB pointing
    # to symoff=0x14CE8 (past EOF of our 0x4000-byte __TEXT-only buffer).
    seg_text = struct.pack(
        "<II16sQQQQIIII",
        0x19, 72 + 80, b"__TEXT".ljust(16, b"\x00"),
        0x100000000, 0x4000, 0, 0x4000, 5, 5, 1, 0,
    ) + struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"),
        0x100001000, 16, 0x1000, 2, 0, 0, 0x80000400, 0, 0, 0,
    )
    seg_data = struct.pack(
        "<II16sQQQQIIII",
        0x19, 72, b"__DATA_CONST".ljust(16, b"\x00"),
        0x100004000, 0x4000, 0x4000, 0x4000, 3, 3, 0, 0,
    )
    lc_symtab = struct.pack("<IIIIII", 0x2, 24, 0x14CE8, 128, 0x154E8, 4096)
    lc_fixups = struct.pack("<IIII", 0x80000034, 16, 0x14000, 512)
    cmds = seg_text + seg_data + lc_symtab + lc_fixups
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 4, len(cmds), 0, 0)

    buf = bytearray(0x4000)
    buf[:len(hdr)] = hdr
    buf[len(hdr):len(hdr) + len(cmds)] = cmds
    # Put 4 ARM64 ret instructions in __text at 0x1000
    buf[0x1000:0x1010] = struct.pack("<4I", 0xD65F03C0, 0xD65F03C0, 0xD65F03C0, 0xD65F03C0)

    macho_path = tmp_path / "text_only_truncated.macho"
    macho_path.write_bytes(bytes(buf))

    rep = dispatch_vmp_tool("vmp_analyze_binary", {"path": str(macho_path), "use_cache": False})
    assert rep["ok"] is True, rep
    assert rep["format"] == "macho"
    assert rep.get("partialImage") is True
    trunc = rep.get("truncatedTables") or []
    assert "LC_SYMTAB" in trunc
    assert "segment:__DATA_CONST" in trunc
    assert "LC_DYLD_CHAINED_FIXUPS" in trunc
    assert "full_macho=true" in (rep.get("partialImageWarning") or "")
