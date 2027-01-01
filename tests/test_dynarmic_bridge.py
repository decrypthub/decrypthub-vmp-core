"""Phase D tests: runtime-loadable optional Dynarmic ARM64 JIT C-ABI bridge & `dh-vmp install-dynarmic`."""
from __future__ import annotations

import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from decrypthub_vmp_core.cli import main as cli_main
from decrypthub_vmp_core.native_bridge import get_native_status

try:
    from dh_vmp_native import (
        ARM64_REGS,
        UC_PROT_ALL,
        UC_PROT_READ,
        UC_PROT_WRITE,
        NativeEmuSession,
        init_dynarmic,
        native_backend_info,
    )
    from dh_vmp_native._ffi import unload_dynarmic
    _HAS_NATIVE = bool(get_native_status().get("available", False))
except Exception:
    _HAS_NATIVE = False


_MOCK_DYNARMIC_RS = r"""
use std::collections::HashMap;
use std::os::raw::{c_int, c_void};

struct MockEngine {
    pages: HashMap<u64, [u8; 4096]>,
    regs: [u64; 35],
    stopped: bool,
}

impl MockEngine {
    fn new() -> Self {
        Self { pages: HashMap::new(), regs: [0u64; 35], stopped: false }
    }
    fn read_bytes(&self, addr: u64, out: &mut [u8]) -> bool {
        for (i, b) in out.iter_mut().enumerate() {
            let cur = addr.wrapping_add(i as u64);
            let pva = cur & !0xFFF;
            let off = (cur & 0xFFF) as usize;
            let Some(page) = self.pages.get(&pva) else { return false; };
            *b = page[off];
        }
        true
    }
    fn write_bytes(&mut self, addr: u64, data: &[u8]) -> bool {
        for (i, &b) in data.iter().enumerate() {
            let cur = addr.wrapping_add(i as u64);
            let pva = cur & !0xFFF;
            let off = (cur & 0xFFF) as usize;
            let Some(page) = self.pages.get_mut(&pva) else { return false; };
            page[off] = b;
        }
        true
    }
    fn reg_idx(reg_id: c_int) -> Option<usize> {
        if (199..=227).contains(&reg_id) { return Some((reg_id - 199) as usize); }
        match reg_id {
            1 => Some(29),
            2 => Some(30),
            3 => Some(33),
            4 => Some(31),
            260 => Some(32),
            262 => Some(34),
            _ => None,
        }
    }
}

#[no_mangle]
pub extern "C" fn dh_dyn_version() -> u32 { 1 }

#[no_mangle]
pub extern "C" fn dh_dyn_open(_flags: u32) -> *mut c_void {
    Box::into_raw(Box::new(MockEngine::new())) as *mut c_void
}

#[no_mangle]
pub extern "C" fn dh_dyn_close(eng: *mut c_void) {
    if !eng.is_null() {
        unsafe { drop(Box::from_raw(eng as *mut MockEngine)); }
    }
}

#[no_mangle]
pub extern "C" fn dh_dyn_map(eng: *mut c_void, base: u64, size: u64, _perms: u32) -> c_int {
    if eng.is_null() || size == 0 { return -1; }
    let st = unsafe { &mut *(eng as *mut MockEngine) };
    let lo = base & !0xFFF;
    let hi = (base.wrapping_add(size).wrapping_add(0xFFF)) & !0xFFF;
    let mut p = lo;
    while p < hi {
        st.pages.entry(p).or_insert([0u8; 4096]);
        p = p.wrapping_add(4096);
    }
    0
}

#[no_mangle]
pub extern "C" fn dh_dyn_unmap(eng: *mut c_void, base: u64, size: u64) -> c_int {
    if eng.is_null() { return -1; }
    let st = unsafe { &mut *(eng as *mut MockEngine) };
    let lo = base & !0xFFF;
    let hi = (base.wrapping_add(size).wrapping_add(0xFFF)) & !0xFFF;
    let mut p = lo;
    while p < hi {
        st.pages.remove(&p);
        p = p.wrapping_add(4096);
    }
    0
}

#[no_mangle]
pub extern "C" fn dh_dyn_protect(_eng: *mut c_void, _base: u64, _size: u64, _perms: u32) -> c_int { 0 }

#[no_mangle]
pub extern "C" fn dh_dyn_mem_read(eng: *mut c_void, addr: u64, out: *mut u8, len: usize) -> c_int {
    if eng.is_null() || (out.is_null() && len > 0) { return -1; }
    let st = unsafe { &*(eng as *const MockEngine) };
    let slice = if len == 0 { &mut [] } else { unsafe { std::slice::from_raw_parts_mut(out, len) } };
    if st.read_bytes(addr, slice) { 0 } else { -2 }
}

#[no_mangle]
pub extern "C" fn dh_dyn_mem_write(eng: *mut c_void, addr: u64, data: *const u8, len: usize) -> c_int {
    if eng.is_null() || (data.is_null() && len > 0) { return -1; }
    let st = unsafe { &mut *(eng as *mut MockEngine) };
    let slice = if len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(data, len) } };
    if st.write_bytes(addr, slice) { 0 } else { -2 }
}

#[no_mangle]
pub extern "C" fn dh_dyn_reg_read(eng: *mut c_void, reg_id: c_int, out_val: *mut u64) -> c_int {
    if eng.is_null() || out_val.is_null() { return -1; }
    let st = unsafe { &*(eng as *const MockEngine) };
    let Some(idx) = MockEngine::reg_idx(reg_id) else { return -3; };
    unsafe { *out_val = st.regs[idx]; }
    0
}

#[no_mangle]
pub extern "C" fn dh_dyn_reg_write(eng: *mut c_void, reg_id: c_int, val: u64) -> c_int {
    if eng.is_null() { return -1; }
    let st = unsafe { &mut *(eng as *mut MockEngine) };
    let Some(idx) = MockEngine::reg_idx(reg_id) else { return -3; };
    st.regs[idx] = val;
    0
}

#[no_mangle]
pub extern "C" fn dh_dyn_read_gprs(eng: *mut c_void, out_35: *mut u64) -> c_int {
    if eng.is_null() || out_35.is_null() { return -1; }
    let st = unsafe { &*(eng as *const MockEngine) };
    unsafe { std::ptr::copy_nonoverlapping(st.regs.as_ptr(), out_35, 35); }
    0
}

#[no_mangle]
pub extern "C" fn dh_dyn_write_gprs(eng: *mut c_void, in_35: *const u64) -> c_int {
    if eng.is_null() || in_35.is_null() { return -1; }
    let st = unsafe { &mut *(eng as *mut MockEngine) };
    unsafe { std::ptr::copy_nonoverlapping(in_35, st.regs.as_mut_ptr(), 35); }
    0
}

#[no_mangle]
pub extern "C" fn dh_dyn_run(
    eng: *mut c_void,
    begin: u64,
    until: u64,
    max_insns: u64,
    out_executed: *mut u64,
) -> c_int {
    if eng.is_null() { return -1; }
    let st = unsafe { &mut *(eng as *mut MockEngine) };
    st.stopped = false;
    let mut pc = begin;
    let mut executed = 0u64;
    let limit = if max_insns == 0 { 10000 } else { max_insns };
    while !st.stopped && executed < limit {
        if until != 0 && pc == until {
            break;
        }
        let mut raw = [0u8; 4];
        if !st.read_bytes(pc, &mut raw) {
            st.regs[32] = pc;
            if !out_executed.is_null() { unsafe { *out_executed = executed; } }
            return -13;
        }
        let insn = u32::from_le_bytes(raw);
        executed += 1;
        match insn {
            0x8B01_0000 => {
                // ADD X0, X0, X1
                st.regs[0] = st.regs[0].wrapping_add(st.regs[1]);
                pc = pc.wrapping_add(4);
            }
            0xF900_0040 => {
                // STR X0, [X2]
                let dst = st.regs[2];
                let bytes = st.regs[0].to_le_bytes();
                if !st.write_bytes(dst, &bytes) {
                    st.regs[32] = pc;
                    if !out_executed.is_null() { unsafe { *out_executed = executed; } }
                    return -12;
                }
                pc = pc.wrapping_add(4);
            }
            0xD65F_03C0 => {
                // RET (branch to X30)
                pc = st.regs[30];
            }
            _ => {
                st.regs[32] = pc;
                if !out_executed.is_null() { unsafe { *out_executed = executed; } }
                return -20;
            }
        }
    }
    st.regs[32] = pc;
    if !out_executed.is_null() {
        unsafe { *out_executed = executed; }
    }
    0
}

#[no_mangle]
pub extern "C" fn dh_dyn_stop(eng: *mut c_void) -> c_int {
    if eng.is_null() { return -1; }
    unsafe { (*(eng as *mut MockEngine)).stopped = true; }
    0
}

#[no_mangle]
pub extern "C" fn dh_dyn_clear_cache(_eng: *mut c_void, _begin: u64, _end: u64) -> c_int { 0 }

#[no_mangle]
pub extern "C" fn dh_dyn_set_callbacks(
    _eng: *mut c_void,
    _svc_cb: *const c_void,
    _unmapped_cb: *const c_void,
    _user_data: *mut c_void,
) -> c_int { 0 }
"""


def _compile_mock_dynarmic_lib(tmp_path: Path) -> Path | None:
    rustc = shutil.which("rustc")
    if not rustc:
        return None
    src = tmp_path / "mock_dynarmic.rs"
    src.write_text(_MOCK_DYNARMIC_RS, encoding="utf-8")
    ext = ".dll" if sys.platform == "win32" else (".dylib" if sys.platform == "darwin" else ".so")
    out_lib = tmp_path / f"dh_dynarmic_test{ext}"
    proc = subprocess.run(
        [rustc, "--crate-type", "cdylib", "-O", str(src), "-o", str(out_lib)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"rustc failed compiling mock dh_dynarmic:\n{proc.stderr}"
    assert out_lib.is_file()
    return out_lib


def _arm64_add_str_ret() -> bytes:
    # ADD X0, X0, X1; STR X0, [X2]; RET
    return struct.pack("<III", 0x8B010000, 0xF9000040, 0xD65F03C0)


def test_cli_install_dynarmic_dry_run_and_info(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli_main(["install-dynarmic", "--dry-run", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["dryRun"] is True
    assert "dh_dynarmic-" in payload["assetUrl"]
    assert payload["sha256Url"].endswith(".sha256")
    assert payload["libraryName"] in {"dh_dynarmic.dll", "libdh_dynarmic.so", "libdh_dynarmic.dylib"}

    rc_info = cli_main(["info", "--json"])
    assert rc_info == 0
    info = json.loads(capsys.readouterr().out)
    assert "nativeBackend" in info
    assert "dynarmicAvailable" in info["nativeBackend"]


@pytest.mark.skipif(not _HAS_NATIVE, reason="dh_vmp_native shared library not built")
def test_dynarmic_fallback_and_real_dynamic_cdylib_e2e(tmp_path: Path) -> None:
    # 1) Baseline: before any dh_dynarmic plugin is loaded, Unicorn 2 works and explicit dynarmic errors cleanly
    info0 = native_backend_info()
    assert info0["unicornAvailable"] is True
    assert "unicorn2-arm64" in info0["availableBackends"]
    assert info0["dynarmicExpectedAbiVersion"] == 1

    if not info0.get("dynarmicAvailable"):
        with pytest.raises(RuntimeError, match="dh-vmp install-dynarmic|DH_DYNARMIC_LIB"):
            NativeEmuSession(backend="dynarmic")

    code = _arm64_add_str_ret()
    code_base = 0x1000_0000
    data_base = 0x2000_0000
    sentinel = 0x1000_0F00

    # Pure Unicorn execution works identically under backend="unicorn"
    with NativeEmuSession(backend="unicorn") as sess:
        assert sess.backend_name == "unicorn2-arm64"
        sess.map_segment(code_base, 0x1000, UC_PROT_ALL, code)
        sess.map_segment(data_base, 0x1000, UC_PROT_READ | UC_PROT_WRITE, b"\x00" * 64)
        sess.reg_write("X0", 123)
        sess.reg_write("X1", 456)
        sess.reg_write("X2", data_base)
        sess.reg_write("LR", sentinel)
        r_uc = sess.run_l0(code_base, until=sentinel, max_insns=100)
        assert r_uc["ok"] is True
        assert r_uc["backend"] == "unicorn2-arm64"
        assert r_uc["returnX0"] == 579
        assert struct.unpack("<Q", sess.mem_read(data_base, 8))[0] == 579

    # 2) Compile and dynamically load a REAL native 16-symbol C-ABI dh_dynarmic shared library!
    mock_lib = _compile_mock_dynarmic_lib(tmp_path)
    if mock_lib is None:
        pytest.skip("rustc not available on PATH to compile native mock dh_dynarmic plugin")

    init_res = init_dynarmic(str(mock_lib))
    assert init_res["ok"] is True, init_res
    assert init_res["dynarmicAvailable"] is True
    assert init_res["dynarmicAbiVersion"] == 1
    assert Path(init_res["dynarmicPath"]).resolve() == mock_lib.resolve()

    try:
        # Backend info & native_bridge status now reflect live Dynarmic availability
        info1 = native_backend_info()
        assert info1["dynarmicAvailable"] is True
        assert "dynarmic-arm64" in info1["availableBackends"]
        status = get_native_status(force_refresh=True)
        assert status["dynarmicAvailable"] is True
        assert status["rustBackend"] == "dynarmic-arm64"

        # Explicit backend="dynarmic": executes through dynamically loaded native shared library & syncs memory/regs
        with NativeEmuSession(backend="dynarmic") as sess:
            assert sess.backend_name == "dynarmic-arm64"
            sess.map_segment(code_base, 0x1000, UC_PROT_ALL, code)
            sess.map_segment(data_base, 0x1000, UC_PROT_READ | UC_PROT_WRITE, b"\x00" * 64)
            sess.reg_write("X0", 123)
            sess.reg_write("X1", 456)
            sess.reg_write("X2", data_base)
            sess.reg_write("LR", sentinel)
            r_dyn = sess.run_l0(code_base, until=sentinel, max_insns=100)
            assert r_dyn["ok"] is True, r_dyn
            assert r_dyn["backend"] == "dynarmic-arm64"
            assert r_dyn["returnX0"] == 579
            assert r_dyn["executedInsns"] == 3
            assert sess.read_gprs()["x"][0] == 579
            assert struct.unpack("<Q", sess.mem_read(data_base, 8))[0] == 579

        # backend="auto" automatically routes L0 to Dynarmic once installed
        with NativeEmuSession(backend="auto") as sess:
            assert sess.backend_name == "dynarmic-arm64"
            sess.map_segment(code_base, 0x1000, UC_PROT_ALL, code)
            sess.map_segment(data_base, 0x1000, UC_PROT_READ | UC_PROT_WRITE, b"\x00" * 64)
            sess.reg_write("X0", 1000)
            sess.reg_write("X1", 2345)
            sess.reg_write("X2", data_base)
            sess.reg_write("LR", sentinel)
            r_auto = sess.run_l0(code_base, until=sentinel, max_insns=100)
            assert r_auto["ok"] is True
            assert r_auto["backend"] == "dynarmic-arm64"
            assert r_auto["returnX0"] == 3345
            assert struct.unpack("<Q", sess.mem_read(data_base, 8))[0] == 3345

        # backend="unicorn" STILL honors explicit Unicorn selection even when Dynarmic is loaded!
        with NativeEmuSession(backend="unicorn") as sess:
            assert sess.backend_name == "unicorn2-arm64"
            sess.map_segment(code_base, 0x1000, UC_PROT_ALL, code)
            sess.map_segment(data_base, 0x1000, UC_PROT_READ | UC_PROT_WRITE, b"\x00" * 64)
            sess.reg_write("X0", 10)
            sess.reg_write("X1", 20)
            sess.reg_write("X2", data_base)
            sess.reg_write("LR", sentinel)
            r_uc2 = sess.run_l0(code_base, until=sentinel, max_insns=100)
            assert r_uc2["ok"] is True
            assert r_uc2["backend"] == "unicorn2-arm64"
            assert r_uc2["returnX0"] == 30
    finally:
        unload_dynarmic()
        get_native_status(force_refresh=True)
