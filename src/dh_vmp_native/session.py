"""High-level Pythonic wrappers for NativeEmuSession, differential stages, and AES-128 DFA."""
from __future__ import annotations

import ctypes
import json
from typing import Any, Callable

from ._ffi import (
    ARM64_REGS,
    CALLBACK_CONTINUE,
    CALLBACK_STOP_OK,
    CALLBACK_UNHANDLED,
    PAGE_FETCHER_CFUNC,
    STUB_CALLBACK_CFUNC,
    SYSCALL_CALLBACK_CFUNC,
    UC_PROT_ALL,
    UC_PROT_READ,
    UC_PROT_WRITE,
    get_lib,
    take_json,
    take_string,
)

_REG_FRAME_INDEX: dict[str, int] = {
    **{f"x{i}": i for i in range(31)},
    "fp": 29,
    "lr": 30,
    "sp": 31,
    "pc": 32,
    "nzcv": 33,
    "tpidr_el0": 34,
}


class RegFrame:
    """Zero-allocation mutable view over the 35-register `uint64_t[35]` callback buffer.

    Supports both subscript (`regs['x0']`, `regs[0]`, `regs['pc']`) and attribute
    (`regs.x0`, `regs.x8`, `regs.sp`, `regs.pc`, `regs.lr`, `regs.nzcv`, `regs.tpidr_el0`) access.
    """

    __slots__ = ("_ptr",)

    def __init__(self, ptr: Any) -> None:
        object.__setattr__(self, "_ptr", ptr)

    @staticmethod
    def _idx(key: str | int) -> int:
        if isinstance(key, int):
            if 0 <= key < 35:
                return key
            raise KeyError(f"Register index out of range: {key}")
        k = key.strip().lower()
        if k in _REG_FRAME_INDEX:
            return _REG_FRAME_INDEX[k]
        raise KeyError(f"Unknown ARM64 register name: {key!r}")

    def __getitem__(self, key: str | int) -> int:
        return int(self._ptr[self._idx(key)])

    def __setitem__(self, key: str | int, value: int) -> None:
        self._ptr[self._idx(key)] = int(value) & 0xFFFF_FFFF_FFFF_FFFF

    def __getattr__(self, name: str) -> int:
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def __setattr__(self, name: str, value: int) -> None:
        if name == "_ptr":
            object.__setattr__(self, name, value)
            return
        try:
            self[name] = value
        except KeyError as exc:
            raise AttributeError(name) from exc

    def get(self, key: str | int, default: int = 0) -> int:
        try:
            return self[key]
        except KeyError:
            return default

    def to_dict(self) -> dict[str, int]:
        p = self._ptr
        d = {f"x{i}": int(p[i]) for i in range(31)}
        d["sp"] = int(p[31])
        d["pc"] = int(p[32])
        d["nzcv"] = int(p[33])
        d["tpidr_el0"] = int(p[34])
        return d


def _reg_id(reg: str | int) -> int:
    if isinstance(reg, int):
        return reg
    key = reg.strip().upper()
    if key not in ARM64_REGS:
        raise ValueError(f"Unknown ARM64 register: {reg!r}")
    return ARM64_REGS[key]


class NativeEmuSession:
    """Zero-Python-crossing native Rust ARM64 emulation, observation, diffing, DFA & decompilation session."""

    def __init__(
        self,
        *,
        enable_max_cpu: bool = True,
        map_default_stack: bool = True,
        stack_base: int = 0x7F00_0000,
        stack_size: int = 0x0040_0000,
        quantum_insns: int = 50_000,
        unicorn_path: str | None = None,
        backend: str = "auto",
        dynarmic_path: str | None = None,
    ) -> None:
        self._lib = get_lib(unicorn_path)
        cfg_dict: dict[str, Any] = {
            "enableMaxCpu": enable_max_cpu,
            "mapDefaultStack": map_default_stack,
            "stackBase": stack_base,
            "stackSize": stack_size,
            "quantumInsns": quantum_insns,
            "backend": backend,
        }
        if dynarmic_path:
            cfg_dict["dynarmicPath"] = dynarmic_path
        cfg = json.dumps(cfg_dict).encode("utf-8")
        self._handle: int = int(self._lib.dh_session_create(cfg))
        if not self._handle:
            err = take_string(self._lib, self._lib.dh_last_error())
            raise RuntimeError(f"dh_session_create failed: {err}")
        self._page_fetcher_ref: Any = None  # Keep ctypes callback alive!
        self._syscall_cb_ref: Any = None
        self._stub_cb_ref: Any = None

    @property
    def handle(self) -> int:
        return self._handle

    @property
    def backend_name(self) -> str:
        if self._handle and hasattr(self._lib, "dh_session_backend_name"):
            return take_string(self._lib, self._lib.dh_session_backend_name(self._handle))
        return "unicorn2-arm64"

    def close(self) -> None:
        if getattr(self, "_handle", 0):
            self._lib.dh_session_destroy(self._handle)
            self._handle = 0
            self._page_fetcher_ref = None
            self._syscall_cb_ref = None
            self._stub_cb_ref = None

    def __enter__(self) -> "NativeEmuSession":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _check_rc(self, rc: int, op: str) -> None:
        if rc != 0:
            err = take_string(self._lib, self._lib.dh_last_error())
            raise RuntimeError(f"{op} failed (rc={rc}): {err}")

    # ---- Memory & Demand Paging ----

    def map_segment(
        self, base: int, size: int, perms: int = UC_PROT_ALL, data: bytes = b""
    ) -> None:
        buf = ctypes.create_string_buffer(data, len(data)) if data else None
        rc = self._lib.dh_session_map_segment(
            self._handle, base, size, perms, buf, len(data)
        )
        self._check_rc(rc, "map_segment")

    def mem_read(self, addr: int, size: int) -> bytes:
        if size <= 0:
            return b""
        buf = ctypes.create_string_buffer(size)
        rc = self._lib.dh_session_mem_read(self._handle, addr, buf, size)
        self._check_rc(rc, "mem_read")
        return buf.raw

    def mem_write(self, addr: int, data: bytes) -> None:
        if not data:
            return
        buf = ctypes.create_string_buffer(data, len(data))
        rc = self._lib.dh_session_mem_write(self._handle, addr, buf, len(data))
        self._check_rc(rc, "mem_write")

    def mmap(
        self, size: int, prot: int = UC_PROT_READ | UC_PROT_WRITE, hint: int = 0, fixed: bool = False
    ) -> int:
        addr = int(self._lib.dh_session_mmap(self._handle, hint, size, prot, int(fixed)))
        if addr == 0:
            err = take_string(self._lib, self._lib.dh_last_error())
            raise RuntimeError(f"mmap failed: {err}")
        return addr

    def munmap(self, addr: int, size: int) -> None:
        rc = self._lib.dh_session_munmap(self._handle, addr, size)
        self._check_rc(rc, "munmap")

    def mprotect(self, addr: int, size: int, prot: int) -> None:
        rc = self._lib.dh_session_mprotect(self._handle, addr, size, prot)
        self._check_rc(rc, "mprotect")

    def set_page_fetcher(
        self,
        callback: Callable[[int, int], bytes | None] | None,
        *,
        budget: int = 0,
    ) -> None:
        """Register a Layer 1 demand page fetcher `callback(page_va, 4096) -> bytes | None`."""
        if callback is None:
            self._page_fetcher_ref = None
            rc = self._lib.dh_session_set_page_fetcher(self._handle, None, None, budget)
            self._check_rc(rc, "set_page_fetcher(None)")
            return

        @PAGE_FETCHER_CFUNC
        def _trampoline(va: int, length: int, out_ptr: Any, _ud: Any) -> int:
            try:
                data = callback(va, length)
                if data is None:
                    return -1
                n = min(len(data), length)
                if n > 0:
                    ctypes.memmove(out_ptr, data, n)
                return n
            except Exception:
                return -1

        self._page_fetcher_ref = _trampoline
        rc = self._lib.dh_session_set_page_fetcher(
            self._handle, ctypes.cast(_trampoline, ctypes.c_void_p), None, budget
        )
        self._check_rc(rc, "set_page_fetcher")

    def demand_stats(self) -> dict[str, Any]:
        return take_json(self._lib, self._lib.dh_session_demand_stats(self._handle))

    # ---- Runtime Low-Frequency Boundary Callbacks (Zero-Fallback Hybrid Execution) ----

    def set_syscall_handler(
        self,
        callback: Callable[[int, int, RegFrame], int | None] | None,
    ) -> None:
        """Register a low-frequency ARM64 SVC syscall callback `(intno, svc_imm, regs) -> action`.

        Action codes: `0 = CALLBACK_CONTINUE`, `1 = CALLBACK_STOP_OK`, `2 = CALLBACK_UNHANDLED`
        (returning `None` defaults to `CALLBACK_CONTINUE`). Re-entrant `mem_read`/`mem_write`/`mmap`
        are safe inside the callback.
        """
        if callback is None:
            self._syscall_cb_ref = None
            rc = self._lib.dh_session_set_syscall_callback(self._handle, None, None)
            self._check_rc(rc, "set_syscall_handler(None)")
            return

        @SYSCALL_CALLBACK_CFUNC
        def _trampoline(_ud: Any, _sid: int, intno: int, svc_imm: int, regs_ptr: Any) -> int:
            try:
                res = callback(int(intno), int(svc_imm), RegFrame(regs_ptr))
                return CALLBACK_CONTINUE if res is None else int(res)
            except Exception:
                return CALLBACK_UNHANDLED

        self._syscall_cb_ref = _trampoline
        rc = self._lib.dh_session_set_syscall_callback(
            self._handle, ctypes.cast(_trampoline, ctypes.c_void_p), None
        )
        self._check_rc(rc, "set_syscall_handler")

    def set_stub_handler(
        self,
        stub_lo: int,
        stub_hi: int,
        callback: Callable[[int, RegFrame], int | None] | None,
    ) -> None:
        """Register an address-filtered `[stub_lo, stub_hi]` stub callback `(pc, regs) -> action`.

        Zero overhead on instructions outside `[stub_lo, stub_hi]`. Mutating `regs.pc = regs.lr`
        returns seamlessly (fast-path zero-stop if stub slot contains ARM64 `RET` 0xD65F03C0),
        and mutating `regs.pc = target_va` jumps deterministically to any trampoline target!
        """
        if callback is None:
            self._stub_cb_ref = None
            rc = self._lib.dh_session_set_stub_callback(self._handle, 0, 0, None, None)
            self._check_rc(rc, "set_stub_handler(None)")
            return

        @STUB_CALLBACK_CFUNC
        def _trampoline(_ud: Any, _sid: int, pc: int, regs_ptr: Any) -> int:
            try:
                res = callback(int(pc), RegFrame(regs_ptr))
                return CALLBACK_CONTINUE if res is None else int(res)
            except Exception:
                return CALLBACK_UNHANDLED

        self._stub_cb_ref = _trampoline
        rc = self._lib.dh_session_set_stub_callback(
            self._handle,
            int(stub_lo),
            int(stub_hi),
            ctypes.cast(_trampoline, ctypes.c_void_p),
            None,
        )
        self._check_rc(rc, "set_stub_handler")

    # ---- Registers ----

    def reg_read(self, reg: str | int) -> int:
        rid = _reg_id(reg)
        if (104 <= rid < 136 or 228 <= rid < 260) and hasattr(self._lib, "dh_session_reg_read_u128"):
            return self.reg_read_u128(rid)
        out = ctypes.c_uint64(0)
        rc = self._lib.dh_session_reg_read(self._handle, rid, ctypes.byref(out))
        self._check_rc(rc, f"reg_read({reg})")
        return int(out.value)

    def reg_write(self, reg: str | int, value: int) -> None:
        rid = _reg_id(reg)
        if (104 <= rid < 136 or 228 <= rid < 260) and hasattr(self._lib, "dh_session_reg_write_u128"):
            self.reg_write_u128(rid, value)
            return
        rc = self._lib.dh_session_reg_write(self._handle, rid, value & 0xFFFF_FFFF_FFFF_FFFF)
        self._check_rc(rc, f"reg_write({reg})")

    def reg_read_u128(self, reg: str | int) -> int:
        rid = _reg_id(reg)
        lo = ctypes.c_uint64(0)
        hi = ctypes.c_uint64(0)
        rc = self._lib.dh_session_reg_read_u128(self._handle, rid, ctypes.byref(lo), ctypes.byref(hi))
        self._check_rc(rc, f"reg_read_u128({reg})")
        return int(lo.value) | (int(hi.value) << 64)

    def reg_write_u128(self, reg: str | int, value: int) -> None:
        rid = _reg_id(reg)
        v = int(value) & ((1 << 128) - 1)
        rc = self._lib.dh_session_reg_write_u128(self._handle, rid, v & 0xFFFF_FFFF_FFFF_FFFF, (v >> 64) & 0xFFFF_FFFF_FFFF_FFFF)
        self._check_rc(rc, f"reg_write_u128({reg})")

    def read_gprs(self) -> dict[str, Any]:
        return take_json(self._lib, self._lib.dh_session_read_gprs(self._handle))

    # ---- Uncapped Sparse COW Checkpoints ----

    def capture_checkpoint(self) -> dict[str, Any]:
        res = take_json(self._lib, self._lib.dh_session_checkpoint_capture(self._handle))
        if not res.get("ok"):
            raise RuntimeError(f"capture_checkpoint failed: {res}")
        return res

    def restore_checkpoint(self, cp_id: int) -> dict[str, Any]:
        res = take_json(self._lib, self._lib.dh_session_checkpoint_restore(self._handle, cp_id))
        if not res.get("ok"):
            raise RuntimeError(f"restore_checkpoint failed: {res}")
        return res

    def free_checkpoint(self, cp_id: int) -> None:
        self._lib.dh_session_checkpoint_free(self._handle, cp_id)

    # ---- Four-Tier Native Execution ----

    def run_l0(
        self, entry: int, until: int, *, max_insns: int = 100_000_000, timeout_us: int = 0
    ) -> dict[str, Any]:
        return take_json(
            self._lib,
            self._lib.dh_session_run_l0(self._handle, entry, until, max_insns, timeout_us),
        )

    def run_l1(
        self,
        entry: int,
        until: int,
        *,
        max_insns: int = 100_000_000,
        timeout_us: int = 0,
        chunk_insns: int = 0,
        bucket_blocks: int = 4096,
        jaccard_threshold: float = 0.35,
        watch_ranges: list[dict[str, Any]] | None = None,
        max_watch_events: int = 16_384,
    ) -> dict[str, Any]:
        cfg = json.dumps(
            {
                "entry": entry,
                "until": until,
                "maxInsns": max_insns,
                "timeoutUs": timeout_us,
                "chunkInsns": chunk_insns,
                "bucketBlocks": bucket_blocks,
                "jaccardThreshold": jaccard_threshold,
                "watchRanges": watch_ranges or [],
                "maxWatchEvents": max_watch_events,
            }
        ).encode("utf-8")
        return take_json(self._lib, self._lib.dh_session_run_l1(self._handle, cfg))

    def run_l2(
        self,
        entry: int,
        until: int,
        *,
        max_insns: int = 10_000_000,
        timeout_us: int = 0,
        breakpoints: list[dict[str, Any]] | None = None,
        watch_ranges: list[dict[str, Any]] | None = None,
        dispatcher_pcs: list[int] | None = None,
        max_dispatcher_snapshots: int = 4096,
        max_loop_period: int = 4096,
        module_base: int = 0,
        module_end: int = 0,
        tracedb_out_dir: str | None = None,
        dhdb_out_path: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "entry": entry,
            "until": until,
            "maxInsns": max_insns,
            "timeoutUs": timeout_us,
            "breakpoints": breakpoints or [],
            "watchRanges": watch_ranges or [],
            "dispatcherPcs": dispatcher_pcs or [],
            "maxDispatcherSnapshots": max_dispatcher_snapshots,
            "maxLoopPeriod": max_loop_period,
            "moduleBase": module_base,
            "moduleEnd": module_end,
        }
        if tracedb_out_dir:
            payload["tracedbOutDir"] = str(tracedb_out_dir)
        if dhdb_out_path:
            payload["dhdbOutPath"] = str(dhdb_out_path)
        return take_json(
            self._lib, self._lib.dh_session_run_l2(self._handle, json.dumps(payload).encode("utf-8"))
        )

    # ---- Cooperative Multi-Threading & Signal Handlers ----

    def register_sigaction(self, signo: int, handler: int, flags: int = 4) -> None:
        rc = self._lib.dh_session_register_sigaction(self._handle, signo, handler, flags)
        self._check_rc(rc, "register_sigaction")

    def run_threaded(
        self,
        threads: list[dict[str, Any]],
        *,
        sigactions: list[dict[str, Any]] | None = None,
        quantum_insns: int = 50_000,
        max_total_insns: int = 10_000_000,
        exit_sentinel: int = 0x7FFF_8000,
        stop_when_main_exits: bool = False,
        main_tid: int | None = None,
        use_boundary: bool = True,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "threads": threads,
            "sigactions": sigactions or [],
            "quantumInsns": quantum_insns,
            "maxTotalInsns": max_total_insns,
            "exitSentinel": exit_sentinel,
            "stopWhenMainExits": bool(stop_when_main_exits),
            "useBoundary": bool(use_boundary),
        }
        if main_tid is not None:
            payload["mainTid"] = int(main_tid)
        return take_json(
            self._lib,
            self._lib.dh_session_run_threaded(self._handle, json.dumps(payload).encode("utf-8")),
        )

    def sched_current_tid(self) -> int:
        if hasattr(self._lib, "dh_sched_current_tid"):
            return int(self._lib.dh_sched_current_tid(self._handle))
        return 0

    def sched_spawn(
        self,
        entry_pc: int,
        arg0: int,
        stack_base: int,
        stack_size: int,
        tpidr_el0: int,
        exit_sentinel: int,
    ) -> int:
        if not hasattr(self._lib, "dh_sched_spawn"):
            return 0
        return int(
            self._lib.dh_sched_spawn(
                self._handle,
                int(entry_pc),
                int(arg0),
                int(stack_base),
                int(stack_size),
                int(tpidr_el0),
                int(exit_sentinel),
            )
        )

    def sched_join(self, target_tid: int, retval_ptr: int = 0, resume_pc: int = 0) -> int:
        if not hasattr(self._lib, "dh_sched_join"):
            return -1
        return int(self._lib.dh_sched_join(self._handle, int(target_tid), int(retval_ptr), int(resume_pc)))

    def sched_yield(self, resume_pc: int = 0) -> int:
        if not hasattr(self._lib, "dh_sched_yield"):
            return -1
        return int(self._lib.dh_sched_yield(self._handle, int(resume_pc)))

    def sched_exit(self, retval: int = 0) -> int:
        if not hasattr(self._lib, "dh_sched_exit"):
            return -1
        return int(self._lib.dh_sched_exit(self._handle, int(retval) & 0xFFFF_FFFF_FFFF_FFFF))

    def sched_park_wait(self, wait_key: int, resume_pc: int = 0) -> int:
        if not hasattr(self._lib, "dh_sched_park_wait"):
            return -1
        return int(self._lib.dh_sched_park_wait(self._handle, int(wait_key), int(resume_pc)))

    def sched_wake(self, wait_key: int, max_wake: int = 1) -> int:
        if not hasattr(self._lib, "dh_sched_wake"):
            return 0
        return int(self._lib.dh_sched_wake(self._handle, int(wait_key), int(max_wake)))

    # ---- Multi-Core Parallel Differential Stage Locator ----

    def diff_stages_parallel(
        self,
        entry: int,
        until: int,
        *,
        base_patches: list[tuple[int, bytes]] | None = None,
        perturbed: list[tuple[str, list[tuple[int, bytes]]]] | None = None,
        max_insns: int = 5_000_000,
    ) -> dict[str, Any]:
        payload = {
            "entry": entry,
            "until": until,
            "maxInsns": max_insns,
            "basePatches": [{"addr": a, "hex": b.hex()} for a, b in (base_patches or [])],
            "perturbed": [
                {
                    "label": lbl,
                    "patches": [{"addr": a, "hex": b.hex()} for a, b in patches],
                }
                for lbl, patches in (perturbed or [])
            ],
        }
        return take_json(
            self._lib,
            self._lib.dh_session_diff_stages(self._handle, json.dumps(payload).encode("utf-8")),
        )

    # ---- Automated Live Parallel COW White-Box AES-128 DFA ----

    def dfa_attack_aes128_live(
        self,
        entry: int,
        until: int,
        ct_addr: int,
        *,
        known_pt: bytes | None = None,
        state_range: tuple[int, int] = (0, 0),
        target_pc: int = 0,
        max_trials: int = 256,
        max_insns: int = 5_000_000,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "entry": entry,
            "until": until,
            "ctAddr": ct_addr,
            "stateRangeBegin": state_range[0],
            "stateRangeEnd": state_range[1],
            "targetPc": target_pc,
            "maxTrials": max_trials,
            "maxInsns": max_insns,
        }
        if known_pt is not None:
            payload["knownPtHex"] = known_pt.hex()
        return take_json(
            self._lib,
            self._lib.dh_session_dfa_attack_aes128(
                self._handle, json.dumps(payload).encode("utf-8")
            ),
        )

    # ---- Automated Live Parallel COW White-Box SM4-128 DFA ----

    def dfa_attack_sm4_live(
        self,
        entry: int,
        until: int,
        ct_addr: int,
        *,
        known_pt: bytes | None = None,
        state_range: tuple[int, int] = (0, 0),
        target_pc: int = 0,
        max_trials: int = 256,
        max_insns: int = 5_000_000,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "entry": entry,
            "until": until,
            "ctAddr": ct_addr,
            "stateRangeBegin": state_range[0],
            "stateRangeEnd": state_range[1],
            "targetPc": target_pc,
            "maxTrials": max_trials,
            "maxInsns": max_insns,
        }
        if known_pt is not None:
            payload["knownPtHex"] = known_pt.hex()
        return take_json(
            self._lib,
            self._lib.dh_session_dfa_attack_sm4(
                self._handle, json.dumps(payload).encode("utf-8")
            ),
        )

    # ---- Trace-Guided SSA Decompiler ----

    def decompile_trace(
        self,
        entry_pc: int,
        *,
        name: str = "decompiled_fn",
        param_count: int = 4,
        concrete_init_regs: dict[str | int, int] | None = None,
        buffer_params: list[dict[str, Any]] | None = None,
        known_symbols: dict[int | str, str] | None = None,
        trace_edges: list[tuple[int, int]] | None = None,
        max_steps: int = 250_000,
        max_nodes: int = 500_000,
        widening_threshold: int = 2,
        verify_vectors: int = 20,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": name,
            "entryPc": entry_pc,
            "paramCount": param_count,
            "maxSteps": max_steps,
            "maxNodes": max_nodes,
            "wideningThreshold": widening_threshold,
            "verifyVectors": verify_vectors,
        }
        if concrete_init_regs:
            payload["concreteInitRegs"] = {str(k): v for k, v in concrete_init_regs.items()}
        if buffer_params:
            payload["bufferParams"] = list(buffer_params)
        if known_symbols:
            payload["knownSymbols"] = {
                (hex(k) if isinstance(k, int) else str(k)): str(v)
                for k, v in known_symbols.items()
            }
        if trace_edges:
            payload["traceEdges"] = [{"fromPc": f, "toPc": t} for f, t in trace_edges]
        return take_json(
            self._lib,
            self._lib.dh_decompile_trace(self._handle, json.dumps(payload).encode("utf-8")),
        )

    def decompile_live_function(
        self,
        entry_pc: int,
        *,
        name: str = "decompiled_fn",
        param_count: int = 4,
        sample_args: list[int] | None = None,
        concrete_init_regs: dict[str | int, int] | None = None,
        buffer_params: list[dict[str, Any]] | None = None,
        known_symbols: dict[int | str, str] | None = None,
        max_steps: int = 250_000,
        max_nodes: int = 500_000,
        widening_threshold: int = 2,
        verify_vectors: int = 20,
    ) -> dict[str, Any]:
        """Concrete-guided live function decompiler: captures concrete path edges on `sample_args`,
        lifts & simplifies through VMP/CFF/BCF/VRF/Hensel-MBA/Mini-VM + buffer/crypto summaries, and verifies bit-exact."""
        payload: dict[str, Any] = {
            "name": name,
            "entryPc": entry_pc,
            "paramCount": param_count,
            "maxSteps": max_steps,
            "maxNodes": max_nodes,
            "wideningThreshold": widening_threshold,
            "verifyVectors": verify_vectors,
        }
        if sample_args:
            payload["sampleArgs"] = [int(a) & 0xFFFF_FFFF_FFFF_FFFF for a in sample_args]
        if concrete_init_regs:
            payload["concreteInitRegs"] = {str(k): v for k, v in concrete_init_regs.items()}
        if buffer_params:
            payload["bufferParams"] = list(buffer_params)
        if known_symbols:
            payload["knownSymbols"] = {
                (hex(k) if isinstance(k, int) else str(k)): str(v)
                for k, v in known_symbols.items()
            }
        return take_json(
            self._lib,
            self._lib.dh_decompile_live_function(self._handle, json.dumps(payload).encode("utf-8")),
        )


def dfa_attack_aes128(
    clean_ct: bytes | str,
    faulted_cts: list[bytes | str],
    *,
    known_pt: bytes | str | None = None,
) -> dict[str, Any]:
    """Offline Piret-Quisquater AES-128 DFA solver: recovers K10 & master key K0 in Rust."""
    lib = get_lib()
    to_hex = lambda x: x.hex() if isinstance(x, (bytes, bytearray)) else str(x)
    payload: dict[str, Any] = {
        "cleanCtHex": to_hex(clean_ct),
        "faultedCtsHex": [to_hex(f) for f in faulted_cts],
    }
    if known_pt is not None:
        payload["knownPtHex"] = to_hex(known_pt)
    return take_json(lib, lib.dh_dfa_attack_aes128(json.dumps(payload).encode("utf-8")))


def dfa_attack_sm4(
    clean_ct: bytes | str,
    faulted_cts: list[bytes | str],
    *,
    known_pt: bytes | str | None = None,
) -> dict[str, Any]:
    """Offline 4-round sequential SM4-128 DFA solver: recovers rk[28..31] & master key MK in Rust."""
    lib = get_lib()
    to_hex = lambda x: x.hex() if isinstance(x, (bytes, bytearray)) else str(x)
    payload: dict[str, Any] = {
        "cleanCtHex": to_hex(clean_ct),
        "faultedCtsHex": [to_hex(f) for f in faulted_cts],
    }
    if known_pt is not None:
        payload["knownPtHex"] = to_hex(known_pt)
    return take_json(lib, lib.dh_dfa_attack_sm4(json.dumps(payload).encode("utf-8")))


def diff_stages_parallel(
    session: NativeEmuSession,
    entry: int,
    until: int,
    *,
    base_patches: list[tuple[int, bytes]] | None = None,
    perturbed: list[tuple[str, list[tuple[int, bytes]]]] | None = None,
    max_insns: int = 5_000_000,
) -> dict[str, Any]:
    """Top-level helper delegating to `NativeEmuSession.diff_stages_parallel`."""
    return session.diff_stages_parallel(
        entry,
        until,
        base_patches=base_patches,
        perturbed=perturbed,
        max_insns=max_insns,
    )


def run_heatmap(
    session: NativeEmuSession,
    entry: int,
    until: int,
    *,
    max_insns: int = 100_000_000,
    timeout_us: int = 0,
    chunk_insns: int = 0,
    bucket_blocks: int = 4096,
    jaccard_threshold: float = 0.35,
    watch_ranges: list[dict[str, Any]] | None = None,
    max_watch_events: int = 16_384,
) -> dict[str, Any]:
    """High-level L1 native heatmap + Jaccard phase segmentation entrypoint."""
    return session.run_l1(
        entry,
        until,
        max_insns=max_insns,
        timeout_us=timeout_us,
        chunk_insns=chunk_insns,
        bucket_blocks=bucket_blocks,
        jaccard_threshold=jaccard_threshold,
        watch_ranges=watch_ranges,
        max_watch_events=max_watch_events,
    )


def capture_checkpoint(session: NativeEmuSession) -> dict[str, Any]:
    """High-level uncapped sparse 4 KiB COW checkpoint capture entrypoint."""
    return session.capture_checkpoint()


def diff_runs(
    session: NativeEmuSession,
    entry: int,
    until: int,
    *,
    base_patches: list[tuple[int, bytes]] | None = None,
    perturbed: list[tuple[str, list[tuple[int, bytes]]]] | None = None,
    max_insns: int = 5_000_000,
) -> dict[str, Any]:
    """High-level multi-core parallel differential stage locator entrypoint."""
    return diff_stages_parallel(
        session,
        entry,
        until,
        base_patches=base_patches,
        perturbed=perturbed,
        max_insns=max_insns,
    )


def run_dfa(
    session_or_clean_ct: NativeEmuSession | bytes | str,
    *args: Any,
    alg: str = "aes128",
    **kwargs: Any,
) -> dict[str, Any]:
    """High-level White-Box DFA entrypoint supporting `alg='aes128'` and `alg='sm4'`
    (both live `NativeEmuSession` and offline ciphertexts)."""
    alg_norm = alg.strip().lower().replace("-", "").replace("_", "")
    if alg_norm in ("sm4", "sm4128"):
        if isinstance(session_or_clean_ct, NativeEmuSession):
            return session_or_clean_ct.dfa_attack_sm4_live(*args, **kwargs)
        return dfa_attack_sm4(session_or_clean_ct, *args, **kwargs)
    if alg_norm in ("aes", "aes128"):
        if isinstance(session_or_clean_ct, NativeEmuSession):
            return session_or_clean_ct.dfa_attack_aes128_live(*args, **kwargs)
        return dfa_attack_aes128(session_or_clean_ct, *args, **kwargs)
    raise ValueError(f"Unsupported DFA algorithm: {alg!r} (expected 'aes128' or 'sm4')")
