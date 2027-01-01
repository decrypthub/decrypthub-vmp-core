"""POSIX Threading (`pthread_*`) manager wired to Rust `CooperativeScheduler` and pure-Python Unicorn.

Provides realistic, hackable multi-threaded ARM64 POSIX emulation supporting:
- Thread lifecycle: `pthread_create`, `pthread_join`, `pthread_detach`, `pthread_self`,
  `pthread_equal`, `pthread_exit`, `pthread_attr_*`, `sched_yield`, `usleep`, `nanosleep`, `gettid`
- Synchronization: `pthread_mutex_*` (normal & recursive, contended blocking/wakeup),
  `pthread_cond_*` (2-phase unlock -> wait -> mutex re-acquisition, signal & broadcast),
  `pthread_rwlock_*` (shared readers & exclusive writer)
- Per-thread TLS: isolated per-thread `TPIDR_EL0` Bionic TLS pages (`TLS_SLOT_SELF`,
  `TLS_SLOT_THREAD_ID`, `bionic_tls*` at `-0x08`, `TLS_SLOT_STACK_GUARD` at `+0x28`)
  and per-thread `pthread_key_create` / `pthread_key_delete` / `pthread_setspecific` / `pthread_getspecific`
- Dual backend:
  1. When running inside Rust `dh_vmp_native` `CooperativeScheduler`, delegates dynamically
     via re-entrant `dh_sched_*` C-ABI primitives (with `BoundaryManager` hybrid callbacks,
     `SYS_FUTEX`, `SignalDispatcher`, and quantum preemption for lock-free atomic spinlocks).
  2. When running in pure-Python Unicorn (`use_native=False` or no Rust shared library),
     keeps zero overhead on single-threaded runs and automatically upgrades into a
     `uc.context_save`/`context_restore` cooperative round-robin scheduler on the first
     `pthread_create` call.
"""
from __future__ import annotations

from collections import deque
import struct
from typing import TYPE_CHECKING, Any, Callable

try:
    from unicorn import UcError, arm64_const as A
    _XREGS = [getattr(A, f"UC_ARM64_REG_X{i}") for i in range(31)]
except ImportError:  # pragma: no cover
    UcError = Exception  # type: ignore[misc,assignment]
    A = None  # type: ignore[assignment]
    _XREGS = []

from ...emu_stubs import _SENTINEL

if TYPE_CHECKING:
    from ...emu_workbench import Arm64EmuWorkbench

_DEFAULT_THREAD_STACK_SIZE = 0x10000  # 64 KiB
_PTHREAD_MUTEX_RECURSIVE = 1
_PTHREAD_CREATE_DETACHED = 1
_EBUSY = 16
_EINVAL = 22
_ESRCH = 3
_EAGAIN = 11


class PthreadManager:
    """Dual-backend POSIX threading runtime attached to `Arm64EmuWorkbench`."""

    def __init__(self, wb: "Arm64EmuWorkbench", *, main_tid: int = 12345) -> None:
        self.wb = wb
        self.main_tid: int = int(main_tid)
        self.next_tid: int = self.main_tid + 1
        self._native_session: Any | None = None
        self._native_sentinel: int = _SENTINEL

        # Pure-Python cooperative scheduler state (only activated on first `pthread_create`)
        self._py_active: bool = False
        self._py_threads: dict[int, dict[str, Any]] = {}
        self._py_run_queue: deque[int] = deque()
        self._py_current_tid: int = self.main_tid
        self._py_slice_action: tuple[str, Any] | None = None
        self._py_slice_resume_pc: int = 0
        self._py_total_slices: int = 0

        # Shared POSIX synchronization & TLS state
        self._mutex_owners: dict[int, tuple[int, int]] = {}  # mutex_ptr -> (owner_tid, recursion_count)
        self._mutex_types: dict[int, int] = {}               # mutex_ptr -> mutex_type
        self._mutex_attrs: dict[int, int] = {}               # attr_ptr -> mutex_type
        self._rwlocks: dict[int, dict[str, Any]] = {}        # rwlock_ptr -> {"readers": {tid: cnt}, "writer": tid|None}
        self._cond_reacquire: dict[int, int] = {}            # tid -> mutex_ptr (phase-2 cond_wait re-lock)
        self._thread_attrs: dict[int, dict[str, Any]] = {}   # attr_ptr -> {"stack_size": int, "detached": bool}
        self._tls_keys: dict[int, dict[int, int]] = {}       # tid -> {key: val}
        self._next_key: int = 1
        self._key_destructors: dict[int, int] = {}
        self._detached_tids: set[int] = set()
        self._thread_meta: dict[int, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []

    def reset_run_state(self) -> None:
        """Reset transient run-scoped thread/scheduler state before a new top-level `run_call`."""
        self._native_session = None
        self._py_active = False
        self._py_threads.clear()
        self._py_run_queue.clear()
        self._py_current_tid = self.main_tid
        self._py_slice_action = None
        self._py_slice_resume_pc = 0
        self._py_total_slices = 0
        self._mutex_owners.clear()
        self._rwlocks.clear()
        self._cond_reacquire.clear()
        self._detached_tids.clear()
        self._thread_meta.clear()
        self.next_tid = self.main_tid + 1

    def bind_native_session(self, session: Any | None, *, exit_sentinel: int = _SENTINEL) -> None:
        """Attach or detach an active Rust `NativeEmuSession` running `CooperativeScheduler`."""
        self._native_session = session
        self._native_sentinel = int(exit_sentinel)

    def current_tid(self) -> int:
        if self._native_session is not None:
            tid = self._native_session.sched_current_tid()
            if tid > 0:
                return int(tid)
        if self._py_active:
            return int(self._py_current_tid)
        return int(self.main_tid)

    def is_multithreaded_active(self) -> bool:
        return self._native_session is not None or self._py_active

    def _alloc_thread_tls(self, tid: int) -> int:
        """Allocate an isolated 8 KiB Bionic/Darwin TLS region with `TPIDR_EL0` at +0x1000."""
        wb = self.wb
        uc = wb.uc
        tls_base = wb.mmap_alloc(0x2000, prot=3)
        tpidr = tls_base + 0x1000
        blob = bytearray(0x2000)
        # [tpidr - 8] = bionic_tls* (AOSP Android 10-15 TLS_SLOT_BIONIC_TLS)
        struct.pack_into("<Q", blob, 0x1000 - 0x08, tls_base)
        # [tpidr + 0x00] = self pointer (TLS_SLOT_SELF)
        struct.pack_into("<Q", blob, 0x1000 + 0x00, tpidr)
        # [tpidr + 0x08] = tid (TLS_SLOT_THREAD_ID)
        struct.pack_into("<Q", blob, 0x1000 + 0x08, int(tid))
        errno_p = int(getattr(wb, "_errno_ptr", 0) or 0)
        if errno_p:
            struct.pack_into("<Q", blob, 0x1000 + 0x10, errno_p)
        struct.pack_into("<Q", blob, 0x1000 + 0x18, tls_base)
        # [tpidr + 0x28] = stack guard canary (TLS_SLOT_STACK_GUARD)
        struct.pack_into("<Q", blob, 0x1000 + 0x28, 0x5A5A_CAFE_BABE_1337)
        uc.mem_write(tls_base, bytes(blob))
        return tpidr

    # ---- Unified Scheduler Primitives (Rust Native OR Pure-Python Unicorn) ----

    def _sched_spawn(
        self,
        entry_pc: int,
        arg0: int,
        stack_base: int,
        stack_size: int,
        tpidr_el0: int,
        caller_lr: int,
    ) -> int:
        if self._native_session is not None:
            tid = self._native_session.sched_spawn(
                entry_pc, arg0, stack_base, stack_size, tpidr_el0, self._native_sentinel
            )
            return int(tid)

        # Pure-Python cooperative scheduler path
        new_tid = self.next_tid
        self.next_tid += 1
        sp_top = (stack_base + stack_size) & ~0xF
        if not self._py_active:
            self._py_active = True
            self._py_current_tid = self.main_tid
            self._py_threads = {
                self.main_tid: {
                    "tid": self.main_tid,
                    "initialized": True,
                    "ctx": None,
                    "pc": caller_lr,
                    "state": "runnable",
                    "target_tid": 0,
                    "retval_ptr": 0,
                    "wait_key": 0,
                    "uaddr": 0,
                    "expected": 0,
                    "retval": 0,
                    "exit_sentinel": _SENTINEL,
                    "slices": 0,
                }
            }
            self._py_run_queue = deque()
            # Transition initial single-threaded `emu_start` into cooperative scheduler loop
            self._py_slice_action = ("yield", None)
            self._py_slice_resume_pc = caller_lr
            self.wb.uc.emu_stop()

        self._py_threads[new_tid] = {
            "tid": new_tid,
            "initialized": False,
            "entry": entry_pc,
            "arg0": arg0,
            "sp": sp_top,
            "tpidr_el0": tpidr_el0,
            "ctx": None,
            "pc": entry_pc,
            "state": "runnable",
            "target_tid": 0,
            "retval_ptr": 0,
            "wait_key": 0,
            "uaddr": 0,
            "expected": 0,
            "retval": 0,
            "exit_sentinel": _SENTINEL,
            "slices": 0,
        }
        self._py_run_queue.append(new_tid)
        return new_tid

    def _sched_join(self, target_tid: int, retval_ptr: int, caller_lr: int) -> int:
        """Returns 0 if already exited, 1 if parked waiting, -1 if invalid tid."""
        if self._native_session is not None:
            return int(self._native_session.sched_join(target_tid, retval_ptr, caller_lr))
        if not self._py_active:
            return -1
        target = self._py_threads.get(target_tid)
        if target is None or target_tid == self._py_current_tid:
            return -1
        if target["state"] == "exited":
            if retval_ptr >= 0x10000:
                self.wb.uc.mem_write(retval_ptr, struct.pack("<Q", int(target["retval"]) & 0xFFFFFFFFFFFFFFFF))
            return 0
        cur = self._py_threads[self._py_current_tid]
        cur["state"] = "joining"
        cur["target_tid"] = target_tid
        cur["retval_ptr"] = retval_ptr
        self._py_slice_action = ("park", None)
        self._py_slice_resume_pc = caller_lr
        return 1

    def _sched_yield(self, caller_lr: int) -> None:
        if self._native_session is not None:
            self._native_session.sched_yield(caller_lr)
            return
        if self._py_active:
            self._py_slice_action = ("yield", None)
            self._py_slice_resume_pc = caller_lr

    def _sched_exit(self, retval: int) -> None:
        if self._native_session is not None:
            self._native_session.sched_exit(retval)
            return
        if self._py_active:
            self._py_slice_action = ("exit", retval)
            self._py_slice_resume_pc = _SENTINEL

    def _sched_park_wait(self, wait_key: int, resume_pc: int) -> None:
        if self._native_session is not None:
            self._native_session.sched_park_wait(wait_key, resume_pc)
            return
        if self._py_active:
            cur = self._py_threads[self._py_current_tid]
            cur["state"] = "parked"
            cur["wait_key"] = wait_key
            self._py_slice_action = ("park", None)
            self._py_slice_resume_pc = resume_pc

    def _sched_wake(self, wait_key: int, max_wake: int = 1) -> int:
        if self._native_session is not None:
            return int(self._native_session.sched_wake(wait_key, max_wake))
        if not self._py_active:
            return 0
        woken = 0
        for tid, t in self._py_threads.items():
            if woken >= max_wake:
                break
            if t["state"] == "parked" and t["wait_key"] == wait_key:
                t["state"] = "runnable"
                self._py_run_queue.append(tid)
                woken += 1
        return woken

    def python_futex(self, uaddr: int, op: int, val: int, resume_pc: int) -> int:
        """Cooperative `SYS_FUTEX` support for pure-Python Unicorn multi-threaded mode."""
        if not self._py_active:
            return 0
        cmd = op & 0x7F
        if cmd == 0:  # FUTEX_WAIT
            if uaddr < 0x10000:
                return -_EINVAL
            cur_val = struct.unpack("<I", bytes(self.wb.uc.mem_read(uaddr, 4)))[0]
            if cur_val != (val & 0xFFFFFFFF):
                return -_EAGAIN
            cur = self._py_threads[self._py_current_tid]
            cur["state"] = "futex_wait"
            cur["uaddr"] = uaddr
            cur["expected"] = val & 0xFFFFFFFF
            self._py_slice_action = ("park", None)
            self._py_slice_resume_pc = resume_pc
            self.wb.uc.emu_stop()
            return 0
        if cmd == 1:  # FUTEX_WAKE
            woken = 0
            limit = max(1, int(val) & 0xFFFFFFFF)
            for tid, t in self._py_threads.items():
                if woken >= limit:
                    break
                if t["state"] == "futex_wait" and t["uaddr"] == uaddr:
                    t["state"] = "runnable"
                    self._py_run_queue.append(tid)
                    woken += 1
            return woken
        return 0

    def _py_finish_thread(self, tid: int, exit_code: int) -> None:
        t = self._py_threads.get(tid)
        if t is None:
            return
        t["state"] = "exited"
        t["retval"] = int(exit_code) & 0xFFFFFFFFFFFFFFFF
        for jtid, jt in self._py_threads.items():
            if jt["state"] == "joining" and jt["target_tid"] == tid:
                rp = int(jt["retval_ptr"])
                if rp >= 0x10000:
                    self.wb.uc.mem_write(rp, struct.pack("<Q", t["retval"]))
                jt["state"] = "runnable"
                jt["join_done"] = True
                self._py_run_queue.append(jtid)

    def run_python_scheduler_loop(
        self,
        *,
        max_insns: int = 25_000_000,
        quantum_insns: int = 20_000,
    ) -> dict[str, Any]:
        """Run the pure-Python cooperative round-robin scheduler after initial `pthread_create` upgrade."""
        uc = self.wb.uc
        q = max(100, int(quantum_insns))
        budget = max(q, int(max_insns))
        est_insns = 0
        deadlocked = False
        stop_reason = "completed"

        # Finalize main thread's initial slice context (captured right after `BL pthread_create`)
        main_t = self._py_threads[self.main_tid]
        main_t["pc"] = self._py_slice_resume_pc or int(uc.reg_read(A.UC_ARM64_REG_LR))
        uc.reg_write(A.UC_ARM64_REG_PC, main_t["pc"])
        main_t["ctx"] = uc.context_save()
        self._py_run_queue.append(self.main_tid)
        self._py_slice_action = None
        self._py_slice_resume_pc = 0

        while self._py_run_queue and est_insns < budget:
            tid = self._py_run_queue.popleft()
            t = self._py_threads.get(tid)
            if t is None or t["state"] != "runnable":
                continue

            self._py_current_tid = tid
            self._py_slice_action = None
            self._py_slice_resume_pc = 0

            if not t["initialized"]:
                sp_top = int(t["sp"])
                uc.reg_write(A.UC_ARM64_REG_SP, sp_top)
                uc.reg_write(A.UC_ARM64_REG_FP, sp_top)
                uc.reg_write(A.UC_ARM64_REG_LR, int(t["exit_sentinel"]))
                uc.reg_write(A.UC_ARM64_REG_X0, int(t["arg0"]) & 0xFFFFFFFFFFFFFFFF)
                for ri in range(1, 8):
                    uc.reg_write(_XREGS[ri], 0)
                uc.reg_write(A.UC_ARM64_REG_NZCV, 0)
                uc.reg_write(A.UC_ARM64_REG_TPIDR_EL0, int(t["tpidr_el0"]))
                start_pc = int(t["entry"])
                t["initialized"] = True
            else:
                uc.context_restore(t["ctx"])
                if t.pop("join_done", False):
                    uc.reg_write(A.UC_ARM64_REG_X0, 0)
                start_pc = int(t["pc"])

            slice_count = min(q, budget - est_insns)
            uc.emu_start(start_pc, int(t["exit_sentinel"]), count=slice_count)

            self._py_total_slices += 1
            t["slices"] += 1
            est_insns += slice_count

            action = self._py_slice_action
            resume_override = self._py_slice_resume_pc
            requeue = True

            if action is not None:
                kind, payload = action
                if kind == "exit":
                    self._py_finish_thread(tid, int(payload or 0))
                    requeue = False
                elif kind == "park":
                    requeue = False
                elif kind == "yield":
                    requeue = True
            else:
                cur_pc = int(uc.reg_read(A.UC_ARM64_REG_PC))
                if cur_pc == int(t["exit_sentinel"]):
                    x0 = int(uc.reg_read(A.UC_ARM64_REG_X0))
                    self._py_finish_thread(tid, x0)
                    requeue = False

            next_pc = resume_override if resume_override else int(uc.reg_read(A.UC_ARM64_REG_PC))
            t["pc"] = next_pc
            uc.reg_write(A.UC_ARM64_REG_PC, next_pc)
            t["ctx"] = uc.context_save()

            if tid == self.main_tid and t["state"] == "exited":
                stop_reason = "returned"
                break

            if requeue and t["state"] == "runnable":
                self._py_run_queue.append(tid)

        # Restore main thread context so caller sees main thread's final X0 & PC
        main_final = self._py_threads[self.main_tid]
        if main_final.get("ctx") is not None:
            uc.context_restore(main_final["ctx"])
            uc.reg_write(A.UC_ARM64_REG_PC, int(main_final["pc"]))
            if main_final["state"] == "exited":
                uc.reg_write(A.UC_ARM64_REG_X0, int(main_final["retval"]))

        if main_final["state"] != "exited":
            if est_insns >= budget:
                stop_reason = "max_insns_reached"
            elif not self._py_run_queue:
                deadlocked = True
                stop_reason = "pthread_deadlock"

        self._py_current_tid = self.main_tid
        return {
            "completed": main_final["state"] == "exited",
            "deadlocked": deadlocked,
            "totalSlices": self._py_total_slices,
            "stopReason": stop_reason,
            "threads": [
                {
                    "tid": td["tid"],
                    "state": td["state"],
                    **({"exitCode": td["retval"]} if td["state"] == "exited" else {}),
                    "slices": td["slices"],
                }
                for td in self._py_threads.values()
            ],
        }

    # ---- POSIX Stub Implementations ----

    def register_stubs(self, wb: "Arm64EmuWorkbench") -> None:
        """Install or replace all `pthread_*` / `sched_yield` / `gettid` stubs on `wb`."""
        uc = wb.uc

        def _put_stub(name: str, fn: Callable[[], None]) -> None:
            if name in wb._stub_by_name:
                addr = wb._stub_by_name[name]
                wb._stubs[addr] = (name, fn)
                # Ensure standard RET instruction at slot
                uc.mem_write(addr, struct.pack("<I", 0xD65F03C0))
            else:
                wb._register_stub(name, fn)

        def s_pthread_create() -> None:
            tid_out_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            attr_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            start_fn = int(uc.reg_read(A.UC_ARM64_REG_X2))
            arg0 = int(uc.reg_read(A.UC_ARM64_REG_X3))
            caller_lr = int(uc.reg_read(A.UC_ARM64_REG_LR))

            if start_fn < 0x10000:
                uc.reg_write(A.UC_ARM64_REG_X0, _EINVAL)
                return

            attr = self._thread_attrs.get(attr_p, {})
            stack_sz = max(0x8000, int(attr.get("stack_size", _DEFAULT_THREAD_STACK_SIZE)))
            stack_sz = (stack_sz + 0xFFF) & ~0xFFF
            stack_base = wb.mmap_alloc(stack_sz, prot=3)
            # Pre-allocate TLS with provisional tid (updated if Rust scheduler returns a different tid)
            prov_tid = self.next_tid
            tpidr = self._alloc_thread_tls(prov_tid)

            new_tid = self._sched_spawn(start_fn, arg0, stack_base, stack_sz, tpidr, caller_lr)
            if new_tid <= 0:
                uc.reg_write(A.UC_ARM64_REG_X0, _EAGAIN)
                return

            if new_tid != prov_tid:
                try:
                    uc.mem_write(tpidr + 0x08, struct.pack("<Q", new_tid))
                except Exception:
                    pass

            if attr.get("detached"):
                self._detached_tids.add(new_tid)
            self._thread_meta[new_tid] = {
                "tid": new_tid,
                "entry": hex(start_fn),
                "arg": hex(arg0),
                "stackBase": hex(stack_base),
                "stackSize": stack_sz,
                "tpidrEl0": hex(tpidr),
                "detached": bool(attr.get("detached", False)),
            }
            self.events.append({
                "op": "pthread_create",
                "callerTid": self.current_tid(),
                "newTid": new_tid,
                "entry": hex(start_fn),
                "arg": hex(arg0),
            })
            if tid_out_p >= 0x10000:
                uc.mem_write(tid_out_p, struct.pack("<Q", new_tid))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_join() -> None:
            target_tid = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            retval_ptr = int(uc.reg_read(A.UC_ARM64_REG_X1))
            caller_lr = int(uc.reg_read(A.UC_ARM64_REG_LR))
            self.events.append({
                "op": "pthread_join",
                "callerTid": self.current_tid(),
                "targetTid": target_tid,
            })
            rc = self._sched_join(target_tid, retval_ptr, caller_lr)
            if rc < 0:
                uc.reg_write(A.UC_ARM64_REG_X0, _ESRCH)
                return
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            if rc == 1:
                # Parked waiting for `target_tid` to exit; resume right after BL pthread_join
                uc.reg_write(A.UC_ARM64_REG_PC, caller_lr)
                uc.emu_stop()

        def s_pthread_detach() -> None:
            target_tid = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            self._detached_tids.add(target_tid)
            if target_tid in self._thread_meta:
                self._thread_meta[target_tid]["detached"] = True
            self.events.append({"op": "pthread_detach", "targetTid": target_tid})
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_self() -> None:
            uc.reg_write(A.UC_ARM64_REG_X0, self.current_tid())

        def s_pthread_equal() -> None:
            t1 = int(uc.reg_read(A.UC_ARM64_REG_X0))
            t2 = int(uc.reg_read(A.UC_ARM64_REG_X1))
            uc.reg_write(A.UC_ARM64_REG_X0, 1 if t1 == t2 else 0)

        def s_pthread_exit() -> None:
            retval = int(uc.reg_read(A.UC_ARM64_REG_X0))
            self.events.append({"op": "pthread_exit", "tid": self.current_tid(), "retval": hex(retval)})
            self._sched_exit(retval)
            uc.emu_stop()

        # --- Thread attributes ---
        def s_pthread_attr_init() -> None:
            ap = int(uc.reg_read(A.UC_ARM64_REG_X0))
            self._thread_attrs[ap] = {"stack_size": _DEFAULT_THREAD_STACK_SIZE, "detached": False}
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_attr_destroy() -> None:
            ap = int(uc.reg_read(A.UC_ARM64_REG_X0))
            self._thread_attrs.pop(ap, None)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_attr_setdetachstate() -> None:
            ap = int(uc.reg_read(A.UC_ARM64_REG_X0))
            st = int(uc.reg_read(A.UC_ARM64_REG_X1)) & 0xFFFFFFFF
            self._thread_attrs.setdefault(ap, {"stack_size": _DEFAULT_THREAD_STACK_SIZE, "detached": False})["detached"] = (st == _PTHREAD_CREATE_DETACHED)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_attr_getdetachstate() -> None:
            ap = int(uc.reg_read(A.UC_ARM64_REG_X0))
            out_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            det = bool(self._thread_attrs.get(ap, {}).get("detached", False))
            if out_p >= 0x10000:
                uc.mem_write(out_p, struct.pack("<I", _PTHREAD_CREATE_DETACHED if det else 0))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_attr_setstacksize() -> None:
            ap = int(uc.reg_read(A.UC_ARM64_REG_X0))
            sz = int(uc.reg_read(A.UC_ARM64_REG_X1))
            self._thread_attrs.setdefault(ap, {"stack_size": _DEFAULT_THREAD_STACK_SIZE, "detached": False})["stack_size"] = max(0x8000, min(sz, 0x200000))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_attr_getstacksize() -> None:
            ap = int(uc.reg_read(A.UC_ARM64_REG_X0))
            out_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            sz = int(self._thread_attrs.get(ap, {}).get("stack_size", _DEFAULT_THREAD_STACK_SIZE))
            if out_p >= 0x10000:
                uc.mem_write(out_p, struct.pack("<Q", sz))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        # --- Mutexes ---
        def s_pthread_mutexattr_init() -> None:
            ap = int(uc.reg_read(A.UC_ARM64_REG_X0))
            self._mutex_attrs[ap] = 0
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_mutexattr_destroy() -> None:
            ap = int(uc.reg_read(A.UC_ARM64_REG_X0))
            self._mutex_attrs.pop(ap, None)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_mutexattr_settype() -> None:
            ap = int(uc.reg_read(A.UC_ARM64_REG_X0))
            tp = int(uc.reg_read(A.UC_ARM64_REG_X1)) & 0xFFFFFFFF
            self._mutex_attrs[ap] = tp
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_mutexattr_gettype() -> None:
            ap = int(uc.reg_read(A.UC_ARM64_REG_X0))
            out_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if out_p >= 0x10000:
                uc.mem_write(out_p, struct.pack("<I", self._mutex_attrs.get(ap, 0)))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_mutex_init() -> None:
            mp = int(uc.reg_read(A.UC_ARM64_REG_X0))
            ap = int(uc.reg_read(A.UC_ARM64_REG_X1))
            self._mutex_owners.pop(mp, None)
            self._mutex_types[mp] = self._mutex_attrs.get(ap, 0) if ap else 0
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_mutex_destroy() -> None:
            mp = int(uc.reg_read(A.UC_ARM64_REG_X0))
            self._mutex_owners.pop(mp, None)
            self._mutex_types.pop(mp, None)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_mutex_lock() -> None:
            mp = int(uc.reg_read(A.UC_ARM64_REG_X0))
            stub_pc = int(uc.reg_read(A.UC_ARM64_REG_PC))
            tid = self.current_tid()
            cur = self._mutex_owners.get(mp)
            if cur is None:
                self._mutex_owners[mp] = (tid, 1)
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
                return
            owner_tid, cnt = cur
            if owner_tid == tid:
                self._mutex_owners[mp] = (tid, cnt + 1)
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
                return
            if self.is_multithreaded_active():
                # Contended: park on `mp` and re-execute `pthread_mutex_lock` when woken!
                self._sched_park_wait(mp, stub_pc)
                uc.reg_write(A.UC_ARM64_REG_PC, stub_pc)
                uc.emu_stop()
                return
            self._mutex_owners[mp] = (tid, 1)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_mutex_trylock() -> None:
            mp = int(uc.reg_read(A.UC_ARM64_REG_X0))
            tid = self.current_tid()
            cur = self._mutex_owners.get(mp)
            if cur is None:
                self._mutex_owners[mp] = (tid, 1)
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
                return
            owner_tid, cnt = cur
            if owner_tid == tid and self._mutex_types.get(mp, 0) == _PTHREAD_MUTEX_RECURSIVE:
                self._mutex_owners[mp] = (tid, cnt + 1)
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
                return
            uc.reg_write(A.UC_ARM64_REG_X0, _EBUSY)

        def s_pthread_mutex_unlock() -> None:
            mp = int(uc.reg_read(A.UC_ARM64_REG_X0))
            tid = self.current_tid()
            cur = self._mutex_owners.get(mp)
            if cur is not None:
                owner_tid, cnt = cur
                if owner_tid == tid:
                    if cnt > 1:
                        self._mutex_owners[mp] = (owner_tid, cnt - 1)
                    else:
                        self._mutex_owners.pop(mp, None)
                        self._sched_wake(mp, 1)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        # --- Condition Variables ---
        def s_pthread_cond_wait() -> None:
            cp = int(uc.reg_read(A.UC_ARM64_REG_X0))
            mp = int(uc.reg_read(A.UC_ARM64_REG_X1))
            stub_pc = int(uc.reg_read(A.UC_ARM64_REG_PC))
            tid = self.current_tid()
            if not self.is_multithreaded_active():
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
                return
            if tid in self._cond_reacquire:
                # Phase 2: woken from condvar; must re-acquire `mp` before returning
                need_mp = self._cond_reacquire[tid]
                cur = self._mutex_owners.get(need_mp)
                if cur is None or cur[0] == tid:
                    self._mutex_owners[need_mp] = (tid, 1 if cur is None else cur[1])
                    self._cond_reacquire.pop(tid, None)
                    uc.reg_write(A.UC_ARM64_REG_X0, 0)
                    return
                self._sched_park_wait(need_mp, stub_pc)
                uc.reg_write(A.UC_ARM64_REG_PC, stub_pc)
                uc.emu_stop()
                return
            # Phase 1: atomically release `mp`, wake one mutex waiter, and park on `cp`
            self._cond_reacquire[tid] = mp
            cur = self._mutex_owners.get(mp)
            if cur is not None and cur[0] == tid:
                self._mutex_owners.pop(mp, None)
                self._sched_wake(mp, 1)
            self._sched_park_wait(cp, stub_pc)
            uc.reg_write(A.UC_ARM64_REG_PC, stub_pc)
            uc.emu_stop()

        def s_pthread_cond_signal() -> None:
            cp = int(uc.reg_read(A.UC_ARM64_REG_X0))
            self._sched_wake(cp, 1)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_cond_broadcast() -> None:
            cp = int(uc.reg_read(A.UC_ARM64_REG_X0))
            self._sched_wake(cp, 0xFFFF)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        # --- Read-Write Locks ---
        def _rw_state(rp: int) -> dict[str, Any]:
            return self._rwlocks.setdefault(rp, {"readers": {}, "writer": None})

        def s_pthread_rwlock_rdlock() -> None:
            rp = int(uc.reg_read(A.UC_ARM64_REG_X0))
            stub_pc = int(uc.reg_read(A.UC_ARM64_REG_PC))
            tid = self.current_tid()
            st = _rw_state(rp)
            if st["writer"] is None or st["writer"] == tid:
                st["readers"][tid] = st["readers"].get(tid, 0) + 1
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
                return
            if self.is_multithreaded_active():
                self._sched_park_wait(rp, stub_pc)
                uc.reg_write(A.UC_ARM64_REG_PC, stub_pc)
                uc.emu_stop()
                return
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_rwlock_wrlock() -> None:
            rp = int(uc.reg_read(A.UC_ARM64_REG_X0))
            stub_pc = int(uc.reg_read(A.UC_ARM64_REG_PC))
            tid = self.current_tid()
            st = _rw_state(rp)
            other_readers = [rt for rt in st["readers"] if rt != tid]
            if (st["writer"] is None or st["writer"] == tid) and not other_readers:
                st["writer"] = tid
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
                return
            if self.is_multithreaded_active():
                self._sched_park_wait(rp, stub_pc)
                uc.reg_write(A.UC_ARM64_REG_PC, stub_pc)
                uc.emu_stop()
                return
            st["writer"] = tid
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_rwlock_unlock() -> None:
            rp = int(uc.reg_read(A.UC_ARM64_REG_X0))
            tid = self.current_tid()
            st = self._rwlocks.get(rp)
            if st is not None:
                if st["writer"] == tid:
                    st["writer"] = None
                    self._sched_wake(rp, 0xFFFF)
                elif tid in st["readers"]:
                    if st["readers"][tid] > 1:
                        st["readers"][tid] -= 1
                    else:
                        st["readers"].pop(tid, None)
                    if not st["readers"]:
                        self._sched_wake(rp, 1)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        # --- Per-Thread TLS Keys (`pthread_key_*`) ---
        def _thread_key_map() -> dict[int, int]:
            tid = self.current_tid()
            if tid == self.main_tid:
                if not hasattr(wb, "_pthread_keys"):
                    wb._pthread_keys = {}
                self._tls_keys[tid] = wb._pthread_keys
                return wb._pthread_keys
            return self._tls_keys.setdefault(tid, {})

        def s_pthread_key_create() -> None:
            key_ptr = int(uc.reg_read(A.UC_ARM64_REG_X0))
            dtor = int(uc.reg_read(A.UC_ARM64_REG_X1))
            k = self._next_key
            self._next_key += 1
            self._key_destructors[k] = dtor
            _thread_key_map()[k] = 0
            if key_ptr >= 0x10000:
                uc.mem_write(key_ptr, struct.pack("<I", k))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_key_delete() -> None:
            k = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            self._key_destructors.pop(k, None)
            for km in self._tls_keys.values():
                km.pop(k, None)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_setspecific() -> None:
            k = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            v = int(uc.reg_read(A.UC_ARM64_REG_X1))
            _thread_key_map()[k] = v
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_getspecific() -> None:
            k = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            v = _thread_key_map().get(k, 0)
            uc.reg_write(A.UC_ARM64_REG_X0, v)

        # --- Yield / Sleep / Thread ID ---
        def s_yield_sleep() -> None:
            caller_lr = int(uc.reg_read(A.UC_ARM64_REG_LR))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            if self.is_multithreaded_active():
                self._sched_yield(caller_lr)
                uc.reg_write(A.UC_ARM64_REG_PC, caller_lr)
                uc.emu_stop()

        def s_gettid() -> None:
            uc.reg_write(A.UC_ARM64_REG_X0, self.current_tid())

        noop_zero = lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)
        for nm, fn in [
            ("pthread_create", s_pthread_create),
            ("pthread_join", s_pthread_join),
            ("pthread_detach", s_pthread_detach),
            ("pthread_self", s_pthread_self),
            ("pthread_equal", s_pthread_equal),
            ("pthread_exit", s_pthread_exit),
            ("pthread_attr_init", s_pthread_attr_init),
            ("pthread_attr_destroy", s_pthread_attr_destroy),
            ("pthread_attr_setdetachstate", s_pthread_attr_setdetachstate),
            ("pthread_attr_getdetachstate", s_pthread_attr_getdetachstate),
            ("pthread_attr_setstacksize", s_pthread_attr_setstacksize),
            ("pthread_attr_getstacksize", s_pthread_attr_getstacksize),
            ("pthread_mutexattr_init", s_pthread_mutexattr_init),
            ("pthread_mutexattr_destroy", s_pthread_mutexattr_destroy),
            ("pthread_mutexattr_settype", s_pthread_mutexattr_settype),
            ("pthread_mutexattr_gettype", s_pthread_mutexattr_gettype),
            ("pthread_mutex_init", s_pthread_mutex_init),
            ("pthread_mutex_destroy", s_pthread_mutex_destroy),
            ("pthread_mutex_lock", s_pthread_mutex_lock),
            ("pthread_mutex_trylock", s_pthread_mutex_trylock),
            ("pthread_mutex_unlock", s_pthread_mutex_unlock),
            ("pthread_condattr_init", noop_zero),
            ("pthread_condattr_destroy", noop_zero),
            ("pthread_condattr_setclock", noop_zero),
            ("pthread_cond_init", noop_zero),
            ("pthread_cond_destroy", noop_zero),
            ("pthread_cond_wait", s_pthread_cond_wait),
            ("pthread_cond_timedwait", s_pthread_cond_wait),
            ("pthread_cond_signal", s_pthread_cond_signal),
            ("pthread_cond_broadcast", s_pthread_cond_broadcast),
            ("pthread_rwlock_init", noop_zero),
            ("pthread_rwlock_destroy", noop_zero),
            ("pthread_rwlock_rdlock", s_pthread_rwlock_rdlock),
            ("pthread_rwlock_tryrdlock", s_pthread_rwlock_rdlock),
            ("pthread_rwlock_wrlock", s_pthread_rwlock_wrlock),
            ("pthread_rwlock_trywrlock", s_pthread_rwlock_wrlock),
            ("pthread_rwlock_unlock", s_pthread_rwlock_unlock),
            ("pthread_key_create", s_pthread_key_create),
            ("pthread_key_delete", s_pthread_key_delete),
            ("pthread_setspecific", s_pthread_setspecific),
            ("pthread_getspecific", s_pthread_getspecific),
            ("sched_yield", s_yield_sleep),
            ("usleep", s_yield_sleep),
            ("nanosleep", s_yield_sleep),
            ("sleep", s_yield_sleep),
            ("gettid", s_gettid),
        ]:
            _put_stub(nm, fn)


__all__ = ["PthreadManager"]
