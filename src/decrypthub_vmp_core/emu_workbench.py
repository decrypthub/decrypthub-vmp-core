"""Snapshot-to-Unicorn ARM64 Hybrid Emulation Workbench (DecryptHub PC-side VMP engine).

Composes:
- `aes_scanner.py`: FIPS-197 AES-128 / AES-256 endianness-invariant live memory key-schedule scanner
- `emu_jni.py`: 232-slot ARM64 `JNINativeInterface*` (`JNIEnv*`) callback & array/string vtable mixin
- `emu_stubs.py`: Heap/mmap allocator, libc/Bionic/crypto/zlib stubs, `svc #0` syscalls & boundary replay mixin
"""
from __future__ import annotations

import bisect
import hashlib
import json
import re
import struct
import threading
import zlib
from collections import Counter, OrderedDict
from pathlib import Path
from typing import Any, Callable

try:
    from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
    from unicorn import (
        UC_ARCH_ARM64,
        UC_HOOK_BLOCK,
        UC_HOOK_CODE,
        UC_HOOK_INTR,
        UC_HOOK_MEM_FETCH_PROT,
        UC_HOOK_MEM_FETCH_UNMAPPED,
        UC_HOOK_MEM_READ,
        UC_HOOK_MEM_READ_PROT,
        UC_HOOK_MEM_READ_UNMAPPED,
        UC_HOOK_MEM_WRITE,
        UC_HOOK_MEM_WRITE_PROT,
        UC_HOOK_MEM_WRITE_UNMAPPED,
        UC_MEM_FETCH_PROT,
        UC_MEM_FETCH_UNMAPPED,
        UC_MEM_READ_PROT,
        UC_MEM_READ_UNMAPPED,
        UC_MEM_WRITE,
        UC_MEM_WRITE_PROT,
        UC_MEM_WRITE_UNMAPPED,
        UC_MODE_ARM,
        UC_PROT_ALL,
        UC_PROT_EXEC,
        UC_PROT_READ,
        UC_PROT_WRITE,
        Uc,
        UcError,
        arm64_const as A,
    )
    _XREGS = [getattr(A, f"UC_ARM64_REG_X{i}") for i in range(31)]
    _QREGS = [getattr(A, f"UC_ARM64_REG_Q{i}") for i in range(32)]
except ImportError:  # pragma: no cover
    CS_ARCH_ARM64 = CS_MODE_ARM = Cs = None  # type: ignore[assignment]
    UC_ARCH_ARM64 = UC_HOOK_BLOCK = UC_HOOK_CODE = UC_HOOK_INTR = 0
    UC_HOOK_MEM_FETCH_PROT = UC_HOOK_MEM_FETCH_UNMAPPED = UC_HOOK_MEM_READ = UC_HOOK_MEM_READ_PROT = UC_HOOK_MEM_READ_UNMAPPED = 0
    UC_HOOK_MEM_WRITE = UC_HOOK_MEM_WRITE_PROT = UC_HOOK_MEM_WRITE_UNMAPPED = 0
    UC_MEM_READ_UNMAPPED = 19
    UC_MEM_WRITE_UNMAPPED = 20
    UC_MEM_FETCH_UNMAPPED = 21
    UC_MEM_READ_PROT = 22
    UC_MEM_WRITE_PROT = 23
    UC_MEM_FETCH_PROT = 24
    UC_MEM_WRITE = 17
    UC_MODE_ARM = UC_PROT_ALL = UC_PROT_EXEC = UC_PROT_READ = UC_PROT_WRITE = 0
    Uc = A = None  # type: ignore[assignment]
    UcError = Exception  # type: ignore[assignment,misc]
    _XREGS = []
    _QREGS = []

from .aes_scanner import (
    _AES_RCON,
    _AES_SBOX,
    _rotword,
    _subword,
    scan_buffer_aes128_schedules,
    scan_buffer_aes256_schedules,
    scan_buffer_crypto_schedules,
)
from .binary_vmp import (
    LoadedImage,
    _get_function_table,
    detect_x30_dispatchers,
    load_binary,
    lookup_arm64_syscall_name,
    scan_indirect_and_syscalls,
    strip_arm64_pac,
)
from .emu_bundle import EmuBundle, _normalize_live_symbols, _normalize_restore_patches
from .emu_jni import JniEnvMixin, _s32, _u32
from .emu_stubs import (
    PosixStubsMixin,
    _HEAP_BASE,
    _HEAP_INITIAL_MAP,
    _HEAP_SIZE,
    _IMG_BASE,
    _MMAP_BASE,
    _MMAP_LIMIT,
    _PAGE,
    _SENTINEL,
    _STACK_BASE,
    _STACK_SIZE,
    _STUB_BASE,
    _STUB_SIZE,
    _TLS_BASE,
    _ZERO_CHUNK,
    _align_down,
    _align_up,
)
from .os.android.hooks import register_android_hooks
from .os.android.linker import setup_bionic_tls
from .os.android.properties import AndroidSystemProperties
from .os.android.pthreads import PthreadManager
from .os.android.syscalls import LinuxSyscallDispatcher
from .os.ios.frameworks import IOSFrameworks
from .os.ios.objc import ObjcRuntime
from .os.ios.syscalls import DarwinSyscallDispatcher
from .os.vfs import VirtualFS
from .patch_overlay import PatchOverlayManager, get_default_overlay
from .self_heal import build_actionable_error


_IOS_COMMPAGE_BASE = 0x0000_000F_FFFF_C000
_IOS_COMMPAGE_SIZE = 0x4000


def _build_ios_commpage_bytes() -> bytes:
    """Build a synthetic 16 KiB Apple ARM64 Commpage at `0xFFFFFC000`.

    Initializes `[0x90]=0`, `[0x91]=1`, `[0xA8..0xB0]=0` so `mach_continuous_time+0x18`
    cleanly takes the `isb; mrs x9, cntvct_el0` user-timebase fast path without faulting.
    """
    buf = bytearray(_IOS_COMMPAGE_SIZE)
    buf[0x00:0x10] = b"commpage 64-bit\x00"
    struct.pack_into("<H", buf, 0x1E, 13)  # _COMM_PAGE_VERSION
    buf[0x22] = 6  # _COMM_PAGE_NCPUS
    buf[0x25] = 6  # _COMM_PAGE_ACTIVE_CPUS
    buf[0x26] = 6  # _COMM_PAGE_PHYSICAL_CPUS
    buf[0x27] = 6  # _COMM_PAGE_LOGICAL_CPUS
    buf[0x34] = 14  # page shift (16 KiB)
    struct.pack_into("<Q", buf, 0x38, 6 * 1024 * 1024 * 1024)  # memory size
    buf[0x90] = 0  # _COMM_PAGE_CONT_HWCLOCK / timebase flag
    buf[0x91] = 1  # _COMM_PAGE_USER_TIMEBASE = 1 (use cntvct_el0 directly)
    struct.pack_into("<Q", buf, 0xA8, 0)  # _COMM_PAGE_CONT_TIMEBASE offset = 0
    return bytes(buf)


def _strip_android_tbi(val: int) -> int:
    """Strip Android ARM64 Top-Byte Ignore (TBI / Scudo / MTE) tag byte `[63:56]`."""
    v = int(val) & 0xFFFFFFFFFFFFFFFF
    top = (v >> 56) & 0xFF
    byte6 = (v >> 48) & 0xFF
    low48 = v & 0x0000FFFFFFFFFFFF
    if top not in (0x00, 0xFF) and byte6 == 0x00 and low48 >= 0x10000:
        return low48
    return v


class _SwitchableUc:
    """Transparent delegating proxy over a Unicorn `Uc` instance.

    Allows `native_bridge` to temporarily route all `self.uc` / `wb.uc` accesses —
    including closures captured at workbench init time in `emu_stubs.py`, `emu_jni.py`,
    and `os/{android,ios}/*` — to `_NativeUcAdapter` during Rust `dh_vmp_native`
    low-frequency boundary callbacks, and restore the raw Unicorn engine in `finally`.

    Also transparently demand-fetches missing live 4 KiB pages on host-side stub
    `mem_read` / `mem_write` calls (`memcpy`, `memset`, `memcmp`, `read_cstr`, `CCCrypt`,
    etc.) when `lazy_live_fetch` / `bundle` is active, with zero overhead on mapped pages.
    """

    __slots__ = ("_raw_uc", "_active", "_wb")

    def __init__(self, raw_uc: Any, wb: Any = None) -> None:
        object.__setattr__(self, "_raw_uc", raw_uc)
        object.__setattr__(self, "_active", raw_uc)
        object.__setattr__(self, "_wb", wb)

    def _set_active(self, target: Any) -> Any:
        prev = object.__getattribute__(self, "_active")
        object.__setattr__(self, "_active", target)
        return prev

    def _get_raw(self) -> Any:
        return object.__getattribute__(self, "_raw_uc")

    def mem_read(self, addr: int, size: int) -> bytearray:
        active = object.__getattribute__(self, "_active")
        try:
            return active.mem_read(addr, size)
        except UcError:
            wb = object.__getattribute__(self, "_wb")
            if wb is not None and (wb._page_fetcher is not None or wb.bundle is not None):
                if wb._lazy_fetch_range_for_stub(addr, size, active=active):
                    return active.mem_read(addr, size)
            raise

    def mem_write(self, addr: int, data: bytes | bytearray) -> None:
        active = object.__getattribute__(self, "_active")
        try:
            active.mem_write(addr, data)
        except UcError:
            wb = object.__getattribute__(self, "_wb")
            if wb is not None and (wb._page_fetcher is not None or wb.bundle is not None):
                if wb._lazy_fetch_range_for_stub(addr, len(data), active=active):
                    active.mem_write(addr, data)
                    return
            raise

    def __getattr__(self, name: str) -> Any:
        return getattr(object.__getattribute__(self, "_active"), name)


class Arm64EmuWorkbench(JniEnvMixin, PosixStubsMixin):
    """Self-contained ARM64 Unicorn emulator with realistic Android/iOS JNI, libc & syscall stubs."""

    def __init__(
        self,
        binary_path: str | Path | None = None,
        *,
        image_base: int = _IMG_BASE,
        platform: str | None = None,
        tracer_pid: int = 0,
        fixed_time_sec: int = 1798300000,
        page_fetcher: Callable[[int, int], bytes | None] | None = None,
        max_lazy_pages: int = 2048,
        patch_dir: str | Path | None = None,
        enable_patch_overlay: bool = True,
        random_seed: int = 20261231,
        system_properties: dict[str, str] | None = None,
        rpc_call: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        if Uc is None or Cs is None:
            raise RuntimeError(
                "ARM64 VMP emulation requires 'unicorn' and 'capstone' "
                "(install with: pip install capstone unicorn pyelftools)"
            )
        self.uc: Any = _SwitchableUc(Uc(UC_ARCH_ARM64, UC_MODE_ARM), self)
        # Enable ARMv8.1+ LSE atomics (ldaddal/casal) & ARMv8.3+ PAC emitted by Xcode for iOS/macOS arm64/arm64e
        if hasattr(A, "UC_CPU_ARM64_MAX") and hasattr(self.uc, "ctl_set_cpu_model"):
            try:
                self.uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
            except Exception:
                pass
        self.md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        self.image_base = image_base
        self.platform: str | None = str(platform).strip().lower() if platform else None
        self._ios_commpage_mapped: bool = False
        self.tracer_pid = tracer_pid
        self.fixed_time_sec = fixed_time_sec
        self.img: LoadedImage | None = None
        self.image_slide = 0
        self.extra_images: list[tuple[LoadedImage, int]] = []
        self._resolved_ifuncs: dict[int, int] = {}
        self._next_extra_slide = _IMG_BASE + 0x4000_0000
        self.bundle: EmuBundle | None = None
        self._bundle_loaded: bool = False
        self._bundle_regs: dict[str, int] | None = None
        self._bundle_raw_regs: dict[str, int] | None = None
        self._last_va_space_warning: str | None = None
        self._bundle_mapped_ranges: list[tuple[int, int]] = []
        self._bundle_segments_applied: list[dict[str, Any]] = []
        self._page_fetcher = page_fetcher
        self._max_lazy_pages = max(0, int(max_lazy_pages))
        self.lazy_pages_fetched: list[dict[str, Any]] = []
        self._lazy_failed_pages: dict[int, str] = {}
        self._lazy_page_cache: dict[int, bytes] = {}
        self._last_mem_fault: dict[str, Any] | None = None
        self._live_symbol_stubs: dict[int, tuple[str, bytes]] = {}
        self._live_symbol_hooks: dict[int, int] = {}
        self._live_symbols_bound: list[dict[str, Any]] = []
        self._restored_hooks: list[tuple[int, bytes]] = []
        self._pac_fetch_resume_pc: int | None = None
        self._live_rpc_call = rpc_call

        # Memory allocator state (bump + coalescing free-list + dedicated mmap region)
        self._heap_cursor = _HEAP_BASE
        self._heap_mapped_end = _HEAP_BASE + _HEAP_INITIAL_MAP
        self._allocs: dict[int, int] = {}
        self._free_list: list[tuple[int, int]] = []
        self._mmap_cursor = _MMAP_BASE
        self._mmap_free_list: list[tuple[int, int]] = []
        self._mmap_regions: dict[int, int] = {}
        self._fds: dict[int, tuple[bytes, int]] = {}
        self._next_fd = 32
        self._pthread_once_done: set[int] = set()
        self._trampoline_ret_stack: list[tuple[int, int | None]] = []
        self._trampoline_ret_addr: int = 0
        self._errno_ptr: int = 0

        # JNI stub state (allocated lazily via setup_jni_env)
        self._jni_env_ptr: int = 0
        self._jni_objects: dict[int, Any] = {}
        self._jni_next_handle: int = 0x1001
        self._jni_callbacks: dict[str, Callable[..., Any]] = {}
        self._jni_typed_mocks: dict[tuple[str, str, str | None], Any] = {}
        self._jni_pending_exception: int = 0
        self._jni_local_frames: list[int] = []
        self._jni_calls: list[dict[str, Any]] = []

        # External stub dispatch table
        self._stubs: dict[int, tuple[str, Callable[[], None]]] = {}
        self._stub_by_name: dict[str, int] = {}
        self._external_stub_names: set[str] = set()
        self._external_stub_out_specs: dict[str, list[tuple[int, int]]] = {}
        self._last_stub_ret_blob: tuple[str, Any] | None = None
        self._stub_cursor = _STUB_BASE

        # Observable event logs
        self.syscalls: list[dict[str, Any]] = []
        self.stub_calls: list[dict[str, Any]] = []
        self._stub_call_counts: Counter[str] = Counter()
        self.aes_schedules_captured: list[dict[str, Any]] = []
        self._seen_keys: set[str] = set()
        self._record_boundaries: bool = False
        self._max_boundaries: int = 4096
        self._boundary_events: list[dict[str, Any]] = []
        self._replay_boundaries: list[dict[str, Any]] | None = None
        self._replay_cursor: int = 0
        self._replay_stats: dict[str, int] = {"matched": 0, "missed": 0, "skipped": 0}
        self._active_seq_ref: list[int] | None = None
        self._capture_ephemeral: bool = False
        self.ephemeral_buffers: list[dict[str, Any]] = []
        self._watch_hook_cb: Callable[[bool, int, int, int], None] | None = None
        self.patch_errors: list[dict[str, Any]] = []

        # Map stack, TLS (1 page below _TLS_BASE for AOSP Bionic negative slots like [tpidr_el0, #-8]
        # + 7 pages at/above _TLS_BASE for slots, stack canary at +0x28, Darwin tpidrro_el0 at +0x1000,
        # bionic_tls at +0x2000, and PT_TLS static template at +0x4000), initial heap, and stub pages
        self.uc.mem_map(_STACK_BASE, _STACK_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        self.uc.mem_map(_TLS_BASE - _PAGE, _PAGE * 8, UC_PROT_READ | UC_PROT_WRITE)
        self.uc.mem_write(_TLS_BASE + 0x28, struct.pack("<Q", 0x5A5A_CAFE_BABE_1337))
        self.uc.reg_write(A.UC_ARM64_REG_TPIDR_EL0, _TLS_BASE)
        if hasattr(A, "UC_ARM64_REG_TPIDRRO_EL0"):
            self.uc.reg_write(A.UC_ARM64_REG_TPIDRRO_EL0, _TLS_BASE + _PAGE)
        self.uc.mem_map(_HEAP_BASE, _HEAP_INITIAL_MAP, UC_PROT_READ | UC_PROT_WRITE)
        self.uc.mem_map(_STUB_BASE, _STUB_SIZE, UC_PROT_ALL)
        self._active_trace_rows: list[dict[str, Any]] | None = None
        self._active_max_trace_rows: int = 262144
        self._disasm_cache: dict[int, str] = {}
        self.registered_natives: list[dict[str, Any]] = []
        # Sentinel RET instruction at _SENTINEL
        self.uc.mem_write(_SENTINEL, struct.pack("<I", 0xD65F03C0))

        # Modular hackable OS platform layer (VirtualFS, Android, iOS, Patch Overlay)
        self.vfs = VirtualFS(self, random_seed=random_seed)
        self.android_properties = AndroidSystemProperties(system_properties)
        self.linux_syscalls = LinuxSyscallDispatcher()
        self.darwin_syscalls = DarwinSyscallDispatcher()
        self.pthreads = PthreadManager(self)
        self.objc = ObjcRuntime(self)
        self.ios_frameworks = IOSFrameworks(self)
        self.patch_overlay: PatchOverlayManager | None = (
            get_default_overlay(patch_dir) if enable_patch_overlay else None
        )

        self._register_default_stubs()
        self.android_properties.register_stubs(self)
        register_android_hooks(self)
        self.pthreads.register_stubs(self)
        self.objc.register_stubs(self)
        self.ios_frameworks.register_stubs(self)
        setup_bionic_tls(self, None)

        self.uc.hook_add(UC_HOOK_CODE, self._on_stub_code, begin=_STUB_BASE, end=_STUB_BASE + _STUB_SIZE - 1)
        self.uc.hook_add(UC_HOOK_INTR, self._on_intr)
        self.uc.hook_add(
            UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED,
            self._on_mem_unmapped,
        )
        self.uc.hook_add(
            UC_HOOK_MEM_READ_PROT | UC_HOOK_MEM_WRITE_PROT | UC_HOOK_MEM_FETCH_PROT,
            self._on_mem_prot,
        )

        if self.platform == "ios":
            self._ensure_ios_commpage()

        if binary_path is not None:
            self.load_image(binary_path)

    def _ensure_ios_commpage(self) -> None:
        """Map the read-only 16 KiB Apple ARM64 synthetic Commpage at `0xFFFFFC000` (idempotent)."""
        if self._ios_commpage_mapped:
            return
        try:
            self._map_missing_range(_IOS_COMMPAGE_BASE, _IOS_COMMPAGE_BASE + _IOS_COMMPAGE_SIZE, UC_PROT_READ)
            raw_uc = object.__getattribute__(self.uc, "_raw_uc")
            raw_uc.mem_write(_IOS_COMMPAGE_BASE, _build_ios_commpage_bytes())
            self._ios_commpage_mapped = True
        except Exception:
            pass

    def _sync_patch_overlay(self) -> None:
        """Hot-reload any modified user patches and apply VFS overlays before execution."""
        if self.patch_overlay is None:
            return
        self.patch_overlay.reload_if_changed()
        self.patch_overlay.apply_vfs_overlays(self.vfs)
        self.patch_errors = list(self.patch_overlay.get_errors())

    def _mem_access_name(self, access: int) -> str:
        return {
            UC_MEM_READ_UNMAPPED: "read",
            UC_MEM_WRITE_UNMAPPED: "write",
            UC_MEM_FETCH_UNMAPPED: "fetch",
            UC_MEM_READ_PROT: "read_prot",
            UC_MEM_WRITE_PROT: "write_prot",
            UC_MEM_FETCH_PROT: "fetch_prot",
        }.get(int(access), f"access_{int(access)}")

    def _on_mem_prot(self, _uc: Uc, access: int, address: int, size: int, _value: int, _u: Any) -> bool:
        va_bits = 40 if (self.img is not None and self.img.fmt == "macho") else 48
        clean_addr = strip_arm64_pac(address, va_bits=va_bits)
        self._last_mem_fault = {
            "faultAddr": hex(address),
            **({"faultAddrClean": hex(clean_addr)} if clean_addr != address else {}),
            "faultPage": hex(_align_down(clean_addr)),
            "faultAccess": self._mem_access_name(access),
            "faultSize": int(size),
            "lazyFetchError": f"memory protection fault ({self._mem_access_name(access)}) at {hex(address)}",
        }
        return False

    def _apply_restored_hooks_to_page(self, page: int, blob: bytes) -> bytes:
        if not self._restored_hooks:
            return blob
        page_end = page + len(blob)
        patched: bytearray | None = None
        for pva, pbytes in self._restored_hooks:
            pend = pva + len(pbytes)
            ov_lo = max(page, pva)
            ov_hi = min(page_end, pend)
            if ov_lo < ov_hi:
                if patched is None:
                    patched = bytearray(blob)
                patched[ov_lo - page : ov_hi - page] = pbytes[ov_lo - pva : ov_hi - pva]
        return bytes(patched) if patched is not None else blob

    def _apply_live_symbol_trampolines_to_page(self, page: int, blob: bytes) -> bytes:
        if not self._live_symbol_stubs:
            return blob
        page_end = page + len(blob)
        patched: bytearray | None = None
        for sva, (_cname, insn_b) in self._live_symbol_stubs.items():
            if page <= sva and sva + len(insn_b) <= page_end:
                if patched is None:
                    patched = bytearray(blob)
                patched[sva - page : sva - page + len(insn_b)] = insn_b
        return bytes(patched) if patched is not None else blob

    def register_restore_patches(self, restore_patches: list[dict[str, Any]] | None) -> int:
        """Register original prologue byte patches to overlay onto mapped and lazy-fetched pages."""
        norm = _normalize_restore_patches(restore_patches)
        if not norm:
            return 0
        count = 0
        for item in norm:
            pva: int = item["va"]
            pbytes: bytes = item["bytes"]
            self._restored_hooks.append((pva, pbytes))
            count += 1
            if self._find_mapped_region(pva) is not None:
                try:
                    self.uc.mem_write(pva, pbytes)
                    self.uc.ctl_remove_cache(pva, pva + len(pbytes))
                except Exception:
                    pass
        return count

    def bind_live_symbols(self, live_symbols: dict[str, int | str] | None) -> list[dict[str, Any]]:
        """Bind runtime dyld/libc/ObjC/CommonCrypto symbol VAs to built-in HLE stubs even when `imagePath=null`."""
        norm = _normalize_live_symbols(live_symbols)
        if not norm:
            return []
        bound: list[dict[str, Any]] = []
        for sym_name, clean_va in norm.items():
            stub_addr = self._resolve_registered_stub_addr(sym_name)
            if stub_addr is None or stub_addr not in self._stubs:
                continue
            canon_name, fn = self._stubs[stub_addr]
            try:
                insn_bytes = bytes(self.uc.mem_read(stub_addr, 4))
            except Exception:
                insn_bytes = struct.pack("<I", 0xD65F03C0)
            if len(insn_bytes) != 4:
                insn_bytes = struct.pack("<I", 0xD65F03C0)
            self._stubs[clean_va] = (canon_name, fn)
            self._live_symbol_stubs[clean_va] = (canon_name, insn_bytes)
            if clean_va not in self._live_symbol_hooks:
                h = self.uc.hook_add(UC_HOOK_CODE, self._on_stub_code, begin=clean_va, end=clean_va)
                self._live_symbol_hooks[clean_va] = h
            if self._find_mapped_region(clean_va) is not None:
                try:
                    self.uc.mem_write(clean_va, insn_bytes)
                    self.uc.ctl_remove_cache(clean_va, clean_va + len(insn_bytes))
                except Exception:
                    pass
            rec = {"name": sym_name, "stub": canon_name, "va": hex(clean_va)}
            bound.append(rec)
            self._live_symbols_bound.append(rec)
        if bound:
            self._flush_tb_cache()
        return bound

    def _lazy_fetch_page_for_stub(self, addr: int, *, active: Any = None) -> bool:
        """Demand-fetch a single 4 KiB page during a Python HLE stub `mem_read` / `mem_write`."""
        va_bits = 40 if (self.img is not None and self.img.fmt == "macho") else 48
        clean_addr = strip_arm64_pac(int(addr), va_bits=va_bits)
        if clean_addr < 0x10000:
            return False
        page = _align_down(clean_addr)
        if page in self._lazy_failed_pages:
            return False
        blob: bytes | None = None
        source = "bundle-cache"
        if page in self._lazy_page_cache:
            blob = self._lazy_page_cache[page]
            source = "mem-cache"
        if blob is None and self.bundle is not None:
            blob = self.bundle.get_lazy_page(page)
            if blob is not None:
                source = "bundle-cache"
        if blob is None and self._page_fetcher is not None:
            live_fetched = sum(1 for e in self.lazy_pages_fetched if e.get("source") == "live-device")
            if live_fetched >= self._max_lazy_pages:
                return False
            source = "live-device"
            try:
                blob = self._page_fetcher(page, _PAGE)
                if not blob:
                    self._lazy_failed_pages[page] = f"live read_mem({hex(page)}, {_PAGE}) returned None/empty"
                    return False
            except Exception as exc:  # noqa: BLE001
                self._lazy_failed_pages[page] = f"live page_fetcher raised {type(exc).__name__}: {exc}"
                return False
        if blob is None:
            return False
        clean_page = self._apply_restored_hooks_to_page(page, blob[:_PAGE].ljust(_PAGE, b"\x00"))
        self._lazy_page_cache[page] = clean_page
        if source == "live-device" and self.bundle is not None:
            self.bundle.cache_lazy_page(page, clean_page)
        write_blob = self._apply_live_symbol_trampolines_to_page(page, clean_page)
        target_uc = active if active is not None else object.__getattribute__(self.uc, "_active")
        try:
            target_uc.mem_map(page, _PAGE, UC_PROT_ALL)
        except Exception:
            pass
        try:
            target_uc.mem_write(page, write_blob)
        except Exception:
            return False
        self.lazy_pages_fetched.append({
            "page": hex(page),
            "accessAddr": hex(addr),
            "size": _PAGE,
            "op": "stub-read",
            "source": source,
        })
        return True

    def _lazy_fetch_range_for_stub(self, addr: int, size: int, *, active: Any = None) -> bool:
        """Ensure every unmapped 4 KiB page in `[addr, addr + size)` is demand-fetched for a host stub."""
        if size <= 0 or size > 0x4000000:
            return False
        va_bits = 40 if (self.img is not None and self.img.fmt == "macho") else 48
        clean_addr = strip_arm64_pac(int(addr), va_bits=va_bits)
        if clean_addr < 0x10000:
            return False
        target_uc = active if active is not None else object.__getattribute__(self.uc, "_active")
        lo = _align_down(clean_addr)
        hi = _align_up(clean_addr + int(size))
        fetched_any = False
        for pg in range(lo, hi, _PAGE):
            try:
                target_uc.mem_read(pg, 1)
                continue
            except UcError:
                pass
            if not self._lazy_fetch_page_for_stub(pg, active=target_uc):
                return False
            fetched_any = True
        return fetched_any

    def _on_mem_unmapped(self, uc: Uc, access: int, address: int, size: int, value: int, _u: Any) -> bool:
        """Lazy Live-Fetch, live-symbol HLE stub paging, & ARM64e PAC-fetch recovery hook."""
        va_bits = 40 if (self.img is not None and self.img.fmt == "macho") else 48
        clean_addr = strip_arm64_pac(address, va_bits=va_bits)
        if va_bits != 40 and (address >> 40) != 0 and self._find_mapped_region(clean_addr) is None:
            cand40 = strip_arm64_pac(address, va_bits=40)
            if cand40 >= 0x10000 and self._find_mapped_region(cand40) is not None:
                clean_addr = cand40
        access_name = self._mem_access_name(access)

        def _record_fault(reason: str) -> bool:
            self._last_mem_fault = {
                "faultAddr": hex(address),
                **({"faultAddrClean": hex(clean_addr)} if clean_addr != address else {}),
                "faultPage": hex(_align_down(clean_addr)),
                "faultAccess": access_name,
                "faultSize": int(size),
                "lazyFetchError": reason,
            }
            return False

        if clean_addr < 0x10000:
            return _record_fault(f"unmapped null/low-page {access_name} (< 0x10000) at {hex(address)}")
        if clean_addr != address and access == UC_MEM_FETCH_UNMAPPED and self._find_mapped_region(clean_addr) is not None:
            uc.reg_write(A.UC_ARM64_REG_PC, clean_addr)
            self._pac_fetch_resume_pc = clean_addr
            self._last_mem_fault = None
            return True
        # Handle Android ARM64 TBI-tagged data reads/writes (e.g. 0xb4000075dab613e0):
        # map a tagged-page alias backed by the canonical untagged page so Scudo/MTE pointers work cleanly.
        top_byte = (address >> 56) & 0xFF
        byte6 = (address >> 48) & 0xFF
        tbi_clean = address & 0x0000FFFFFFFFFFFF
        is_tbi_data = (
            access in (UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED)
            and top_byte not in (0x00, 0xFF)
            and byte6 == 0x00
            and tbi_clean >= 0x10000
        )
        if is_tbi_data:
            clean_addr = tbi_clean
        page = _align_down(clean_addr)
        tagged_page = _align_down(address) if is_tbi_data else page
        if is_tbi_data and tagged_page != page and self._find_mapped_region(page) is not None:
            try:
                existing_blob = bytes(uc.mem_read(page, _PAGE))
                uc.mem_map(tagged_page, _PAGE, UC_PROT_ALL)
                uc.mem_write(tagged_page, existing_blob)
                self._last_mem_fault = None
                self.lazy_pages_fetched.append({
                    "page": hex(tagged_page),
                    "aliasOf": hex(page),
                    "accessAddr": hex(address),
                    "size": int(size),
                    "op": "tbi-alias",
                    "source": "tbi-alias",
                    "pc": hex(uc.reg_read(A.UC_ARM64_REG_PC)),
                })
                return True
            except Exception:
                pass
        has_live_sym_on_page = any(page <= sva < page + _PAGE for sva in self._live_symbol_stubs)
        if page in self._lazy_failed_pages and not has_live_sym_on_page:
            return _record_fault(self._lazy_failed_pages[page])

        blob: bytes | None = None
        source = "bundle-cache"
        lazy_err: str | None = None
        if page in self._lazy_page_cache:
            blob = self._lazy_page_cache[page]
            source = "mem-cache"
        if blob is None and self.bundle is not None:
            blob = self.bundle.get_lazy_page(page)
            if blob is not None:
                source = "bundle-cache"
        if blob is None and self._page_fetcher is not None:
            live_fetched = sum(1 for e in self.lazy_pages_fetched if e.get("source") == "live-device")
            if live_fetched >= self._max_lazy_pages and not has_live_sym_on_page:
                return _record_fault(f"max_lazy_pages budget exhausted ({self._max_lazy_pages})")
            if live_fetched < self._max_lazy_pages:
                source = "live-device"
                try:
                    blob = self._page_fetcher(page, _PAGE)
                    if blob is None or len(blob) == 0:
                        blob = None
                        lazy_err = f"live read_mem({hex(page)}, {_PAGE}) returned None/empty (page unmapped or unreadable on device)"
                except Exception as exc:  # noqa: BLE001
                    blob = None
                    lazy_err = f"live page_fetcher raised {type(exc).__name__}: {exc}"
            else:
                lazy_err = f"max_lazy_pages budget exhausted ({self._max_lazy_pages})"
        elif blob is None:
            lazy_err = "lazy_live_fetch disabled (no live page_fetcher attached)"

        if blob is not None:
            clean_page = self._apply_restored_hooks_to_page(page, blob[:_PAGE].ljust(_PAGE, b"\x00"))
            self._lazy_page_cache[page] = clean_page
            if source == "live-device" and self.bundle is not None:
                self.bundle.cache_lazy_page(page, clean_page)
            write_blob = self._apply_live_symbol_trampolines_to_page(page, clean_page)
        elif has_live_sym_on_page:
            source = "live-symbol-stub"
            write_blob = self._apply_live_symbol_trampolines_to_page(page, b"\x00" * _PAGE)
        else:
            err_msg = lazy_err or f"failed to fetch page {hex(page)}"
            self._lazy_failed_pages[page] = err_msg
            return _record_fault(err_msg)

        try:
            uc.mem_map(page, _PAGE, UC_PROT_ALL)
        except Exception:
            pass
        uc.mem_write(page, write_blob)
        if is_tbi_data and tagged_page != page:
            try:
                uc.mem_map(tagged_page, _PAGE, UC_PROT_ALL)
            except Exception:
                pass
            try:
                uc.mem_write(tagged_page, write_blob)
            except Exception:
                pass
        if access == UC_MEM_FETCH_UNMAPPED:
            if clean_addr != address:
                uc.reg_write(A.UC_ARM64_REG_PC, clean_addr)
                self._pac_fetch_resume_pc = clean_addr
            try:
                uc.ctl_remove_cache(page, page + _PAGE)
            except Exception:
                pass
            op_name = "fetch"
        elif access == UC_MEM_WRITE_UNMAPPED:
            op_name = "write"
        else:
            op_name = "read"
        self._last_mem_fault = None
        self.lazy_pages_fetched.append({
            "page": hex(page),
            "accessAddr": hex(address),
            "size": int(size),
            "op": op_name,
            "source": source,
            "pc": hex(uc.reg_read(A.UC_ARM64_REG_PC)),
        })
        return True

    def _emu_start_pac_safe(self, start_pc: int, until: int, *, count: int) -> None:
        """Invoke `self.uc.emu_start`, transparently resuming at the stripped PC after a PAC-tagged fetch fault."""
        cur_pc = int(start_pc)
        for _ in range(4096):
            self._pac_fetch_resume_pc = None
            try:
                self.uc.emu_start(cur_pc, until, count=count)
                return
            except UcError:
                resume_pc = self._pac_fetch_resume_pc
                if resume_pc is not None and resume_pc != cur_pc:
                    self._pac_fetch_resume_pc = None
                    cur_pc = resume_pc
                    continue
                raise

    def _apply_file_va_slide(self, va: int, *, va_space: str = "auto") -> int:
        space = str(va_space or "auto").strip().lower()
        if space not in {"auto", "runtime", "file"}:
            raise ValueError(f"va_space must be 'auto', 'runtime', or 'file' (got {va_space!r})")
        self._last_va_space_warning = None
        if self.img is not None and self.image_slide:
            loadable = [seg for seg in self.img.segments if seg.memsz > 0 and seg.name != "__PAGEZERO"]
            min_va = min((seg.vaddr for seg in loadable), default=0)
            min_guest_va = min_va + self.image_slide
            in_file_seg = any(seg.vaddr <= va < seg.vaddr + seg.memsz for seg in loadable)
            if space == "runtime":
                return va
            if space == "file":
                return (va + self.image_slide) if in_file_seg else va
            if 0 <= va < min_guest_va and in_file_seg:
                return va + self.image_slide
            if va >= min_guest_va and in_file_seg:
                bundle_pc = self._bundle_regs.get("pc") if self._bundle_regs else None
                if bundle_pc != va:
                    try:
                        ft = _get_function_table(self.img)
                        ft_starts = ft.starts
                        sym_vas = set(self.img.symbols.values())
                        def _is_known_func(fva: int) -> bool:
                            if fva in sym_vas:
                                return True
                            if ft_starts:
                                idx = bisect.bisect_left(ft_starts, fva)
                                if idx < len(ft_starts) and ft_starts[idx] == fva:
                                    return True
                            return False
                        as_runtime_fva = va - self.image_slide
                        if _is_known_func(va) and not _is_known_func(as_runtime_fva):
                            self._last_va_space_warning = (
                                f"Ambiguous VA {hex(va)} with imageSlide={hex(self.image_slide)}: "
                                f"{hex(va)} matches a known file-VA function start (slid runtime VA would be "
                                f"{hex(va + self.image_slide)}), while interpreting {hex(va)} as a runtime VA "
                                f"lands at file VA {hex(as_runtime_fva)} (not a function start). "
                                f"Pass va_space='file' to execute runtime VA {hex(va + self.image_slide)} "
                                "or va_space='runtime' to silence this warning."
                            )
                    except Exception:
                        pass
        return va

    def _resolve_ifunc(self, resolver_guest_va: int) -> int:
        """Invoke an ARM64 `STT_GNU_IFUNC` / `R_AARCH64_IRELATIVE` resolver with Bionic `__ifunc_arg_t`.

        Android Bionic AArch64 IFUNC resolvers expect `(x0 = hwcap, x1 = &__ifunc_arg_t)` where
        `__ifunc_arg_t = { u64 _size (32), u64 _hwcap, u64 _hwcap2, u64 _hwcap3 }`.
        """
        cached = self._resolved_ifuncs.get(resolver_guest_va)
        if cached is not None:
            return cached
        saved_sp = int(self.uc.reg_read(A.UC_ARM64_REG_SP))
        saved_lr = int(self.uc.reg_read(A.UC_ARM64_REG_LR))
        saved_x0 = int(self.uc.reg_read(A.UC_ARM64_REG_X0))
        saved_x1 = int(self.uc.reg_read(A.UC_ARM64_REG_X1))
        saved_x8 = int(self.uc.reg_read(A.UC_ARM64_REG_X8))
        saved_x9 = int(self.uc.reg_read(A.UC_ARM64_REG_X9))
        try:
            ifunc_sp = _STACK_BASE + _STACK_SIZE - 0x2000
            arg_va = ifunc_sp - 0x40
            # Bionic __ifunc_arg_t: _size=32, _hwcap=0 (generic baseline ARM64), _hwcap2=0, _hwcap3=0
            self.uc.mem_write(arg_va, struct.pack("<QQQQ", 32, 0, 0, 0))
            self.uc.reg_write(A.UC_ARM64_REG_SP, ifunc_sp - 0x80)
            self.uc.reg_write(A.UC_ARM64_REG_LR, _SENTINEL)
            self.uc.reg_write(A.UC_ARM64_REG_X0, 0)
            self.uc.reg_write(A.UC_ARM64_REG_X1, arg_va)
            self.uc.emu_start(resolver_guest_va, _SENTINEL, count=200_000)
            resolved_fn = int(self.uc.reg_read(A.UC_ARM64_REG_X0))
            if resolved_fn >= 0x10000:
                self._resolved_ifuncs[resolver_guest_va] = resolved_fn
                return resolved_fn
        except Exception:
            pass
        finally:
            self.uc.reg_write(A.UC_ARM64_REG_SP, saved_sp)
            self.uc.reg_write(A.UC_ARM64_REG_LR, saved_lr)
            self.uc.reg_write(A.UC_ARM64_REG_X0, saved_x0)
            self.uc.reg_write(A.UC_ARM64_REG_X1, saved_x1)
            self.uc.reg_write(A.UC_ARM64_REG_X8, saved_x8)
            self.uc.reg_write(A.UC_ARM64_REG_X9, saved_x9)
        return resolver_guest_va

    def _resolve_sym_in_image(self, img_obj: LoadedImage, slide: int, sym_name: str) -> int | None:
        raw_name = sym_name if sym_name in img_obj.symbols else (("_" + sym_name) if ("_" + sym_name) in img_obj.symbols else None)
        if raw_name is None:
            return None
        guest_va = img_obj.symbols[raw_name] + slide
        if raw_name in getattr(img_obj, "ifunc_symbols", ()):
            return self._resolve_ifunc(guest_va)
        return guest_va

    def resolve_symbol(self, name_or_addr: str | int, *, va_space: str = "auto") -> int:
        self._last_va_space_warning = None
        if isinstance(name_or_addr, int):
            return self._apply_file_va_slide(name_or_addr, va_space=va_space)
        if name_or_addr.startswith(("0x", "0X")):
            return self._apply_file_va_slide(int(name_or_addr, 16), va_space=va_space)
        if self.img is not None:
            hit = self._resolve_sym_in_image(self.img, self.image_slide, name_or_addr)
            if hit is not None:
                return hit
        for ex_img, ex_slide in self.extra_images:
            hit = self._resolve_sym_in_image(ex_img, ex_slide, name_or_addr)
            if hit is not None:
                return hit
        for rn in reversed(self.registered_natives):
            if rn.get("name") == name_or_addr or f"{rn.get('class')}.{rn.get('name')}" == name_or_addr:
                return int(rn["fnPtr"], 16)
        if self.img is None and not self.extra_images:
            raise ValueError("No binary image loaded")
        raise KeyError(f"Symbol not found: {name_or_addr}")

    def load_extra_image(self, path: str | Path, *, slide: int | None = None) -> dict[str, Any]:
        """Mount a companion `.so`/`.dylib` (e.g., `libc++_shared.so`) into a non-overlapping slide
        and re-patch any main-image GOT imports now satisfied by the companion image."""
        ex_img = load_binary(path)
        loadable = [
            seg for seg in ex_img.segments
            if seg.memsz > 0
            and seg.name != "__PAGEZERO"
            and (seg.filesz > 0 or seg.readable or seg.writable or seg.executable)
        ]
        if not loadable:
            raise ValueError(f"Companion binary image contains no loadable segments: {path}")
        min_va = min(seg.vaddr for seg in loadable)
        max_va = max(seg.vaddr + seg.memsz for seg in loadable)
        ex_slide = slide if slide is not None else (self._next_extra_slide if min_va < 0x10000000 else 0)
        if slide is None and ex_slide:
            span = _align_up(max(max_va - min_va, 0x0100_0000), 0x0100_0000)
            self._next_extra_slide = _align_up(ex_slide + span + 0x0100_0000, 0x0100_0000)
        for seg in loadable:
            lo = _align_down(seg.vaddr + ex_slide)
            hi = _align_up(seg.vaddr + seg.memsz + ex_slide)
            self._map_missing_range(lo, hi, UC_PROT_ALL)
            if seg.filesz > 0:
                blob = ex_img.data[seg.fileoff:seg.fileoff + seg.filesz]
                self.uc.mem_write(seg.vaddr + ex_slide, blob)
        for slot_va, addend in ex_img.relatives.items():
            hi8 = (addend & (0xFF << 56)) if ex_img.fmt == "macho" else 0
            lo_a = (addend & 0x00FFFFFFFFFFFFFF) if ex_img.fmt == "macho" else addend
            self.uc.mem_write(slot_va + ex_slide, struct.pack("<Q", (hi8 | ((lo_a + ex_slide) & 0x00FFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF))
        self.extra_images.append((ex_img, ex_slide))
        for slot_va, sym_name in ex_img.imports.items():
            addend = ex_img.import_addends.get(slot_va, 0)
            if sym_name in ("__stack_chk_guard", "___stack_chk_guard"):
                target = _TLS_BASE + 0x28 + addend
            else:
                try:
                    target = self.resolve_symbol(sym_name) + addend
                except KeyError:
                    target = self._get_or_create_stub(sym_name) + addend
            self.uc.mem_write(slot_va + ex_slide, struct.pack("<Q", target & 0xFFFFFFFFFFFFFFFF))
        for slot_va, resolver_va in ex_img.irelatives.items():
            resolved_fn = self._resolve_ifunc(resolver_va + ex_slide)
            self.uc.mem_write(slot_va + ex_slide, struct.pack("<Q", resolved_fn & 0xFFFFFFFFFFFFFFFF))
        # Re-bind main image GOT slots that previously fell back to generic stubs if companion exports them
        rebound = 0
        if self.img is not None:
            for slot_va, sym_name in self.img.imports.items():
                resolved_target = self._resolve_sym_in_image(ex_img, ex_slide, sym_name)
                if resolved_target is not None:
                    addend = self.img.import_addends.get(slot_va, 0)
                    self.uc.mem_write(slot_va + self.image_slide, struct.pack("<Q", (resolved_target + addend) & 0xFFFFFFFFFFFFFFFF))
                    rebound += 1
        return {
            "path": str(path),
            "format": ex_img.fmt,
            "slide": hex(ex_slide),
            "symbolCount": len(ex_img.symbols),
            "reboundMainImports": rebound,
        }

    def run_init_arrays(self, *, max_insns_per_ctor: int = 2_000_000) -> dict[str, Any]:
        """Execute ELF `.init_array` / Mach-O `__mod_init_func` / `__init_offsets` constructors
        to populate decrypted strings, global LUTs, and static initializers before target invocation."""
        if self.img is None:
            return {"executed": 0, "constructors": []}
        ctors = list(self.img.init_array)
        results: list[dict[str, Any]] = []
        saved_bundle_ctx = self.uc.context_save() if self._bundle_regs else None
        try:
            for idx, raw_va in enumerate(ctors):
                fn_va = self._apply_file_va_slide(raw_va)
                r = self.run_call(
                    fn_va,
                    [],
                    max_insns=max_insns_per_ctor,
                    record_trace=False,
                    scan_aes_schedules=False,
                    count_insns=True,
                    preserve_bundle_regs=False,
                )
                results.append({
                    "index": idx,
                    "va": hex(fn_va),
                    "fileVa": hex(raw_va),
                    "completed": bool(r.get("completed")),
                    "stopReason": r.get("stopReason"),
                    "executedInsns": r.get("executedInsns"),
                    **({"error": r["error"]} if "error" in r else {}),
                })
        finally:
            if saved_bundle_ctx is not None:
                self.uc.context_restore(saved_bundle_ctx)
        return {
            "executed": len(results),
            "succeeded": sum(1 for c in results if c["completed"]),
            "constructors": results,
            "registeredNatives": list(self.registered_natives),
        }

    def run_jni_onload(self, *, max_insns: int = 5_000_000, jni_callbacks: dict[str, Any] | None = None) -> dict[str, Any]:
        """Invoke exported `JNI_OnLoad(JavaVM *vm, void *reserved)` to capture `RegisterNatives`
        bindings and initialize JNI-dependent global tables."""
        if self.img is None:
            return {"found": False, "registeredNatives": []}
        sym_name = "JNI_OnLoad" if "JNI_OnLoad" in self.img.symbols else ("_JNI_OnLoad" if "_JNI_OnLoad" in self.img.symbols else None)
        if sym_name is None:
            return {"found": False, "registeredNatives": list(self.registered_natives)}
        if jni_callbacks:
            self.setup_jni_env(jni_callbacks)
        vm_ptr = self.setup_java_vm()
        saved_bundle_ctx = self.uc.context_save() if self._bundle_regs else None
        try:
            r = self.run_call(
                sym_name,
                [vm_ptr, 0],
                max_insns=max_insns,
                record_trace=False,
                scan_aes_schedules=False,
                count_insns=True,
                preserve_bundle_regs=False,
            )
        finally:
            if saved_bundle_ctx is not None:
                self.uc.context_restore(saved_bundle_ctx)
        return {
            "found": True,
            "symbol": sym_name,
            "returnX0": r.get("returnX0"),
            "completed": bool(r.get("completed")),
            "stopReason": r.get("stopReason"),
            "executedInsns": r.get("executedInsns"),
            **({"error": r["error"]} if "error" in r else {}),
            "registeredNatives": list(self.registered_natives),
        }

    # ------------------------------------------------------------------
    # Image / Snapshot Loading
    # ------------------------------------------------------------------
    def load_image(self, path: str | Path) -> None:
        self.img = load_binary(path)
        loadable = [
            seg for seg in self.img.segments
            if seg.memsz > 0
            and seg.name != "__PAGEZERO"
            and (seg.filesz > 0 or seg.readable or seg.writable or seg.executable)
        ]
        if not loadable:
            raise ValueError(f"Binary image contains no loadable segments: {path}")
        min_va = min(seg.vaddr for seg in loadable)
        # Relocate PIE ELF / Mach-O dylib starting near 0 to self.image_base;
        # honor runtime ASLR slide on Mach-O MH_EXECUTE when self.image_base > min_va (e.g. live iOS snapshots)
        self.image_slide = (
            self.image_base
            if min_va < 0x10000000
            else (self.image_base - min_va if self.image_base > min_va else 0)
        )
        # Map merged page-aligned segment intervals individually so huge Mach-O gaps never cause OOM or collide with heap/stubs
        intervals = sorted(
            (_align_down(seg.vaddr + self.image_slide), _align_up(seg.vaddr + seg.memsz + self.image_slide))
            for seg in loadable
        )
        merged: list[list[int]] = []
        for lo, hi in intervals:
            if merged and lo <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], hi)
            else:
                merged.append([lo, hi])
        for lo, hi in merged:
            if hi > lo:
                self.uc.mem_map(lo, hi - lo, UC_PROT_ALL)
        for seg in loadable:
            if seg.filesz > 0:
                blob = self.img.data[seg.fileoff:seg.fileoff + seg.filesz]
                self.uc.mem_write(seg.vaddr + self.image_slide, blob)

        # Apply ELF or Mach-O chained fixup relocations & imports
        if self.img.fmt == "elf":
            self._apply_elf_relocations(Path(path))
            setup_bionic_tls(self, self.img)
        elif self.img.fmt == "macho":
            if self.platform is None:
                self.platform = "ios"
            self._ensure_ios_commpage()
            self._apply_macho_relocations()

    def _apply_macho_relocations(self) -> None:
        assert self.img is not None
        for slot_va, target_va in self.img.relatives.items():
            hi8 = target_va & (0xFF << 56)
            lo = (target_va & 0x00FFFFFFFFFFFFFF) + self.image_slide
            resolved = hi8 | (lo & 0x00FFFFFFFFFFFFFF)
            self.uc.mem_write(slot_va + self.image_slide, struct.pack("<Q", resolved & 0xFFFFFFFFFFFFFFFF))
        for slot_va, sym_name in self.img.imports.items():
            addend = self.img.import_addends.get(slot_va, 0)
            if sym_name in ("___stack_chk_guard", "__stack_chk_guard"):
                target = _TLS_BASE + 0x28 + addend
            elif sym_name in self.img.symbols:
                target = self.img.symbols[sym_name] + self.image_slide + addend
            else:
                target = self._get_or_create_stub(sym_name) + addend
            self.uc.mem_write(slot_va + self.image_slide, struct.pack("<Q", target & 0xFFFFFFFFFFFFFFFF))

    def _map_missing_range(self, lo: int, hi: int, prot: int = UC_PROT_ALL) -> None:
        """Map only unmapped page sub-intervals in [lo, hi) so partially overlapping segments never crash."""
        lo = _align_down(lo)
        hi = _align_up(max(hi, lo + 1))
        existing = sorted((r_lo, r_hi + 1) for r_lo, r_hi, _ in self.uc.mem_regions() if r_hi + 1 > lo and r_lo < hi)
        cur = lo
        for e_lo, e_hi in existing:
            if e_lo > cur:
                self.uc.mem_map(cur, e_lo - cur, prot)
            if e_hi > cur:
                cur = e_hi
        if cur < hi:
            self.uc.mem_map(cur, hi - cur, prot)

    def _apply_elf_relocations(self, path: Path) -> None:
        """Apply all ELF relocations directly from LoadedImage (supports normal + stripped e_shnum==0 ELFs + IFUNC)."""
        _ = path
        assert self.img is not None
        # 1) Apply all relative relocations (covers .rela.dyn, .relr.dyn SHT_RELR/DT_RELR, APS2, and PT_DYNAMIC fallback)
        for slot_va, addend in self.img.relatives.items():
            self.uc.mem_write(
                slot_va + self.image_slide,
                struct.pack("<Q", (self.image_slide + addend) & 0xFFFFFFFFFFFFFFFF),
            )
        # 2) Apply all symbolic imports / ABS64 / GLOB_DAT / JUMP_SLOT from LoadedImage
        for slot_va, sym_name in self.img.imports.items():
            addend = self.img.import_addends.get(slot_va, 0)
            if sym_name in ("__stack_chk_guard", "___stack_chk_guard"):
                target = _TLS_BASE + 0x28 + addend
            elif sym_name in self.img.symbols:
                sym_target = self._resolve_sym_in_image(self.img, self.image_slide, sym_name)
                target = (sym_target if sym_target is not None else (self.img.symbols[sym_name] + self.image_slide)) + addend
            else:
                target = self._get_or_create_stub(sym_name) + addend
            self.uc.mem_write(
                slot_va + self.image_slide,
                struct.pack("<Q", target & 0xFFFFFFFFFFFFFFFF),
            )
        # 3) Apply R_AARCH64_IRELATIVE (1032) IFUNC resolvers safely with Bionic __ifunc_arg_t
        for slot_va, resolver_va in self.img.irelatives.items():
            resolved_fn = self._resolve_ifunc(resolver_va + self.image_slide)
            self.uc.mem_write(slot_va + self.image_slide, struct.pack("<Q", resolved_fn & 0xFFFFFFFFFFFFFFFF))

    def load_snapshot_bundle(
        self,
        bundle_dir: str | Path,
        *,
        binary_override: str | Path | None = None,
        live_symbols: dict[str, int | str] | None = None,
        restore_patches: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Load a standardized `emu_bundle/` captured from a live device (including cached lazy pages)."""
        root = Path(bundle_dir).expanduser().resolve()
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        bundle: EmuBundle | None = None
        applied_segments: list[dict[str, Any]] = []
        mapped_ranges: list[tuple[int, int]] = []

        def _collect_image_ranges() -> list[tuple[int, int]]:
            ranges: list[tuple[int, int]] = []
            if self.img is not None:
                for iseg in self.img.segments:
                    if iseg.memsz > 0 and iseg.name != "__PAGEZERO":
                        ranges.append((iseg.vaddr + self.image_slide, iseg.vaddr + iseg.memsz + self.image_slide))
            for ex_img, ex_slide in self.extra_images:
                for iseg in ex_img.segments:
                    if iseg.memsz > 0 and iseg.name != "__PAGEZERO":
                        ranges.append((iseg.vaddr + ex_slide, iseg.vaddr + iseg.memsz + ex_slide))
            return ranges

        _GOT_SEC_NAMES = {".got", ".got.plt", "__la_symbol_ptr", "__nl_symbol_ptr", "__got", "__auth_got"}

        def _collect_got_ranges() -> list[tuple[int, int]]:
            ranges: list[tuple[int, int]] = []
            imgs_with_slides: list[tuple[LoadedImage, int]] = []
            if self.img is not None:
                imgs_with_slides.append((self.img, self.image_slide))
            imgs_with_slides.extend(self.extra_images)
            for im, sl in imgs_with_slides:
                for sec in im.sections:
                    if sec.size > 0 and sec.name in _GOT_SEC_NAMES:
                        ranges.append((sec.vaddr + sl, sec.vaddr + sec.size + sl))
                for slot_va in im.imports:
                    s_g = slot_va + sl
                    ranges.append((s_g, s_g + 8))
                for slot_va in im.irelatives:
                    s_g = slot_va + sl
                    ranges.append((s_g, s_g + 8))
            return ranges

        def _reapply_import_got_stubs(seg_spans: list[tuple[int, int]]) -> int:
            if not seg_spans:
                return 0
            imgs_with_slides: list[tuple[LoadedImage, int]] = []
            if self.img is not None:
                imgs_with_slides.append((self.img, self.image_slide))
            imgs_with_slides.extend(self.extra_images)
            restored = 0
            for im, sl in imgs_with_slides:
                for slot_va, sym_name in im.imports.items():
                    g_va = slot_va + sl
                    if not any(s_lo <= g_va and g_va + 8 <= s_hi for s_lo, s_hi in seg_spans):
                        continue
                    addend = im.import_addends.get(slot_va, 0)
                    if sym_name in ("__stack_chk_guard", "___stack_chk_guard"):
                        target = _TLS_BASE + 0x28 + addend
                    else:
                        resolved_t: int | None = None
                        if sym_name in im.symbols:
                            st = self._resolve_sym_in_image(im, sl, sym_name)
                            resolved_t = (st if st is not None else (im.symbols[sym_name] + sl)) + addend
                        if resolved_t is None:
                            for ex_im, ex_sl in self.extra_images:
                                if ex_im is im:
                                    continue
                                st_ex = self._resolve_sym_in_image(ex_im, ex_sl, sym_name)
                                if st_ex is not None:
                                    resolved_t = st_ex + addend
                                    break
                        target = resolved_t if resolved_t is not None else (self._get_or_create_stub(sym_name) + addend)
                    self.uc.mem_write(g_va, struct.pack("<Q", target & 0xFFFFFFFFFFFFFFFF))
                    restored += 1
                for slot_va, resolver_va in im.irelatives.items():
                    g_va = slot_va + sl
                    if not any(s_lo <= g_va and g_va + 8 <= s_hi for s_lo, s_hi in seg_spans):
                        continue
                    resolved_fn = self._resolve_ifunc(resolver_va + sl)
                    self.uc.mem_write(g_va, struct.pack("<Q", resolved_fn & 0xFFFFFFFFFFFFFFFF))
                    restored += 1
            return restored

        written_seg_blobs: list[tuple[int, int, str, bytes]] = []
        runtime_overlap_warnings: list[str] = []
        overlaid_seg_spans: list[tuple[int, int]] = []

        def _record_and_write_seg(va: int, seg_bytes: bytes, seg_sz: int, label: str, img_ranges: list[tuple[int, int]], got_ranges: list[tuple[int, int]]) -> None:
            for prev_lo, prev_hi, prev_lbl, prev_blob in written_seg_blobs:
                ov_lo = max(va, prev_lo)
                ov_hi = min(va + len(seg_bytes), prev_hi)
                if ov_lo < ov_hi:
                    if seg_bytes[ov_lo - va : ov_hi - va] != prev_blob[ov_lo - prev_lo : ov_hi - prev_lo]:
                        runtime_overlap_warnings.append(
                            f"Bundle segments '{prev_lbl}' and '{label or hex(va)}' overlap with differing bytes on {hex(ov_lo)}..{hex(ov_hi)}."
                        )
            self._map_missing_range(va, va + max(seg_sz, 1), UC_PROT_ALL)
            self.uc.mem_write(va, seg_bytes)
            written_seg_blobs.append((va, va + len(seg_bytes), label or hex(va), seg_bytes))
            overlaid_seg_spans.append((va, va + max(seg_sz, len(seg_bytes))))
            overlays = any(va < i_hi and (va + seg_sz) > i_lo for i_lo, i_hi in img_ranges)
            overlays_got = any(va < g_hi and (va + seg_sz) > g_lo for g_lo, g_hi in got_ranges)
            entry_seg: dict[str, Any] = {
                "va": hex(va),
                "size": int(seg_sz),
                "overlaysImage": bool(overlays),
            }
            if overlays_got:
                entry_seg["overlaysGot"] = True
            applied_segments.append(entry_seg)

        if manifest.get("schemaVersion"):
            bundle = EmuBundle.load(root)
            self.bundle = bundle
            img_src = binary_override or (bundle.image_path if (bundle.image_path and Path(bundle.image_path).is_file()) else None)
            if img_src is not None and self.img is None:
                self.image_base = bundle.image_base
                self.load_image(img_src)
            img_ranges = _collect_image_ranges()
            got_ranges = _collect_got_ranges()
            if bundle.segment_overlap_warnings:
                runtime_overlap_warnings.extend(bundle.segment_overlap_warnings)
            for seg in bundle.segments:
                seg_bytes = bundle.read_segment_bytes(seg)
                seg_sz = max(int(seg.size), len(seg_bytes))
                lo = _align_down(seg.va)
                hi = _align_up(seg.va + max(seg_sz, 1))
                _record_and_write_seg(seg.va, seg_bytes, seg_sz, seg.label, img_ranges, got_ranges)
                mapped_ranges.append((lo, hi))
            for page_va, blob in bundle.list_lazy_pages():
                self._map_missing_range(page_va, page_va + _PAGE, UC_PROT_ALL)
                self.uc.mem_write(page_va, blob[:_PAGE].ljust(_PAGE, b"\x00"))
                overlaid_seg_spans.append((page_va, page_va + _PAGE))
                p_lo = _align_down(page_va)
                mapped_ranges.append((p_lo, p_lo + _PAGE))
            regs = bundle.regs
        else:
            if binary_override is not None and self.img is None:
                if manifest.get("imageBase"):
                    ib = manifest["imageBase"]
                    self.image_base = int(ib, 0) if isinstance(ib, str) else int(ib)
                self.load_image(binary_override)
            img_ranges = _collect_image_ranges()
            got_ranges = _collect_got_ranges()
            for seg in manifest.get("segments", []):
                va_raw = seg.get("va") if "va" in seg else seg["base"]
                va = int(va_raw, 0) if isinstance(va_raw, str) else int(va_raw)
                seg_path = (root / str(seg["file"])).resolve()
                if not seg_path.is_relative_to(root):
                    raise ValueError(f"emu_bundle segment escapes bundle root: {seg['file']}")
                seg_bytes = seg_path.read_bytes()
                size = max(int(seg["size"]), len(seg_bytes), 1)
                _record_and_write_seg(va, seg_bytes, size, str(seg.get("label") or ""), img_ranges, got_ranges)
                mapped_ranges.append((_align_down(va), _align_up(va + size)))
            regs_raw = json.loads((root / "regs.json").read_text(encoding="utf-8")) if (root / "regs.json").is_file() else {}
            regs = {str(k).lower(): (int(v, 0) if isinstance(v, str) else int(v)) for k, v in regs_raw.items()}

        # Preserve Unicorn HLE import stubs if any snapshot overlay segment covered image `.got` / `__la_symbol_ptr`!
        got_slots_preserved = _reapply_import_got_stubs(overlaid_seg_spans)
        self._bundle_got_slots_preserved = got_slots_preserved
        self._bundle_overlap_warnings = list(dict.fromkeys(runtime_overlap_warnings))
        if got_slots_preserved > 0:
            self._flush_tb_cache()

        if "fp" in regs and "x29" not in regs:
            regs["x29"] = regs["fp"]
        if "lr" in regs and "x30" not in regs:
            regs["x30"] = regs["lr"]

        bundle_platform = str(manifest.get("platform") or self.platform or "").strip().lower()
        if bundle_platform:
            self.platform = bundle_platform
        if bundle_platform == "ios":
            self._ensure_ios_commpage()

        self._bundle_raw_regs = dict(regs) if regs else None
        if bundle_platform == "android" and regs:
            for i in range(31):
                k = f"x{i}"
                if k in regs:
                    regs[k] = _strip_android_tbi(regs[k])
            if "sp" in regs:
                regs["sp"] = _strip_android_tbi(regs["sp"])
            if "fp" in regs:
                regs["fp"] = _strip_android_tbi(regs["fp"])
            if "lr" in regs:
                regs["lr"] = _strip_android_tbi(regs["lr"])

        for i in range(31):
            k = f"x{i}"
            if k in regs:
                self.uc.reg_write(_XREGS[i], regs[k] & 0xFFFFFFFFFFFFFFFF)
        if "sp" in regs:
            self.uc.reg_write(A.UC_ARM64_REG_SP, regs["sp"] & 0xFFFFFFFFFFFFFFFF)
        if "pc" in regs:
            self.uc.reg_write(A.UC_ARM64_REG_PC, regs["pc"] & 0xFFFFFFFFFFFFFFFF)
        if "nzcv" in regs:
            self.uc.reg_write(A.UC_ARM64_REG_NZCV, regs["nzcv"] & 0xFFFFFFFF)
        if "tpidr_el0" in regs:
            self.uc.reg_write(A.UC_ARM64_REG_TPIDR_EL0, regs["tpidr_el0"] & 0xFFFFFFFFFFFFFFFF)
        if "tpidrro_el0" in regs and hasattr(A, "UC_ARM64_REG_TPIDRRO_EL0"):
            self.uc.reg_write(A.UC_ARM64_REG_TPIDRRO_EL0, regs["tpidrro_el0"] & 0xFFFFFFFFFFFFFFFF)
        for qi in range(min(32, len(_QREGS))):
            qval = regs.get(f"q{qi}") if f"q{qi}" in regs else regs.get(f"v{qi}")
            if qval is not None:
                self.uc.reg_write(_QREGS[qi], int(qval) & ((1 << 128) - 1))

        self._bundle_loaded = True
        self._bundle_regs = dict(regs) if regs else None
        self._bundle_mapped_ranges = mapped_ranges
        self._bundle_segments_applied = applied_segments

        manifest_restored = manifest.get("restoredHooks")
        if isinstance(manifest_restored, list) and manifest_restored:
            self.register_restore_patches(manifest_restored)
        if restore_patches:
            self.register_restore_patches(restore_patches)

        merged_live_syms: dict[str, int | str] = {}
        manifest_live_syms = manifest.get("liveSymbols")
        if isinstance(manifest_live_syms, dict):
            merged_live_syms.update(manifest_live_syms)
        if isinstance(live_symbols, dict):
            merged_live_syms.update(live_symbols)
        if merged_live_syms:
            self.bind_live_symbols(merged_live_syms)
        return manifest

    def _decode_branch_target_reg(self, va: int) -> int | None:
        """Inspect the ARM64 instruction at `va` to find the target register for br/blr/ret."""
        try:
            raw = bytes(self.uc.mem_read(va, 4))
            dis = list(self.md.disasm(raw, va))
            if not dis:
                return None
            mnem = dis[0].mnemonic.lower()
            op = dis[0].op_str.strip().lower()
            if mnem in {"ret", "retaa", "retab"}:
                if op and op.startswith("x") and op[1:].isdigit():
                    idx = int(op[1:])
                    if 0 <= idx <= 30:
                        return _XREGS[idx]
                return A.UC_ARM64_REG_LR
            if mnem in {"br", "blr", "braa", "braaz", "brab", "brabz", "blraa", "blraaz", "blrab", "blrabz"}:
                first = op.split(",", 1)[0].strip()
                if first.startswith("x") and first[1:].isdigit():
                    idx = int(first[1:])
                    if 0 <= idx <= 30:
                        return _XREGS[idx]
                if first == "lr":
                    return A.UC_ARM64_REG_LR
        except Exception:
            return None
        return None

    def _infer_pre_dispatch_vpc_hint(self, va: int) -> tuple[int | None, int]:
        """Inspect up to 20 ARM64 instructions preceding a dispatcher `br`/`ret` to find a
        pre-incremented or loaded VPC pointer register `(reg_idx, pre_increment_bytes)`.
        Stops backward scan at any prior branch so unrelated handlers are never scanned.
        """
        try:
            start = max(0, va - 88)
            raw = bytes(self.uc.mem_read(start, va - start))
            insns = list(self.md.disasm(raw, start))
        except Exception:
            return None, 0
        window: list[Any] = []
        for ins in reversed(insns[-22:]):
            m = ins.mnemonic.lower()
            if m in {"b", "br", "ret", "retaa", "retab", "braa", "brab"}:
                break
            window.append(ins)
        # 1. Strongest signal: `ldr wN, [xVPC], #imm` or `add xVPC, xVPC, #imm` before `br`
        # Detect pipelined direct-threaded prefetch in both Clang-17 (`add xTmp, xVPC, #opLen; ldr ..., [xVPC], #(opLen+1)`)
        # and Clang-19 (`ldurb/ldrb wTmp, [xVPC, #opLen]; ldr ..., [xVPC], #(opLen+1)`):
        # in that layout `xVPC` after post-increment points to NEXT operand, while NEXT opcode sits at `xVPC - (delta - opLen)`!
        add_offs_by_base: dict[int, list[int]] = {}
        for ins in window:
            im = ins.mnemonic.lower()
            iop = ins.op_str.strip().lower()
            if im == "add":
                mm_a = re.match(r"^x(\d+),\s*x(\d+),\s*#(0x[0-9a-f]+|\d+)$", iop)
                if mm_a and mm_a.group(1) != mm_a.group(2):
                    b_idx = int(mm_a.group(2))
                    off_c = int(mm_a.group(3), 0)
                    if 0 <= b_idx <= 28 and 1 <= off_c <= 32:
                        add_offs_by_base.setdefault(b_idx, []).append(off_c)
            elif im in {"ldrb", "ldurb", "ldrh", "ldurh", "ldr", "ldur"} and "]!" not in iop and "]," not in iop:
                mm_l = re.search(r"\[x(\d+),\s*#(0x[0-9a-f]+|\d+)\]$", iop)
                if mm_l:
                    b_idx = int(mm_l.group(1))
                    off_c = int(mm_l.group(2), 0)
                    if 0 <= b_idx <= 28 and 1 <= off_c <= 32:
                        add_offs_by_base.setdefault(b_idx, []).append(off_c)
        for ins in window:
            m = ins.mnemonic.lower()
            op = ins.op_str.strip().lower()
            if m.startswith("ldr"):
                mm = re.search(r"\[x(\d+)\],\s*#(0x[0-9a-f]+|\d+)", op)
                if mm:
                    idx = int(mm.group(1))
                    delta = int(mm.group(2), 0)
                    if 0 <= idx <= 28 and 1 <= delta <= 64:
                        for c_off in add_offs_by_base.get(idx, ()):
                            if 0 < c_off < delta and (delta - c_off) in {1, 2, 4}:
                                return idx, delta - c_off
                        return idx, delta
            if m == "add":
                mm = re.match(r"^x(\d+),\s*x(\d+),\s*#(0x[0-9a-f]+|\d+)$", op)
                if mm and mm.group(1) == mm.group(2):
                    idx = int(mm.group(1))
                    delta = int(mm.group(3), 0)
                    if 0 <= idx <= 28 and 1 <= delta <= 64:
                        return idx, delta
            # Also handle `add xVPC, xTmp, #1` (e.g. direct-threaded JNZ handler updating VPC past prefetched opcode)
            if m == "add":
                mm2 = re.match(r"^x(\d+),\s*x(\d+),\s*#(1|2|4)$", op)
                if mm2 and mm2.group(1) != mm2.group(2):
                    dst_i, src_i, step_i = int(mm2.group(1)), int(mm2.group(2)), int(mm2.group(3))
                    if 0 <= dst_i <= 28 and any(
                        wi.mnemonic.lower().startswith("ldr") and f"[x{src_i}]" in wi.op_str.lower()
                        for wi in window
                    ):
                        return dst_i, step_i
        # 2. Fallback: base register loaded multiple times in pre-dispatch window
        base_counts: dict[int, int] = {}
        for ins in window[:10]:
            if ins.mnemonic.lower().startswith("ldr"):
                mm = re.search(r"\[x(\d+)\b", ins.op_str.lower())
                if mm:
                    idx = int(mm.group(1))
                    if 0 <= idx <= 28:
                        base_counts[idx] = base_counts.get(idx, 0) + 1
        if base_counts:
            best = max(base_counts.items(), key=lambda kv: kv[1])
            if best[1] >= 2:
                return best[0], 0
        return None, 0

    def _auto_discover_dispatcher_pcs(self) -> list[int]:
        """Auto-discover indirect `br` and `x30`-ret VMP dispatchers from the loaded image (works stripped!)."""
        if self.img is None:
            return []
        found: list[int] = []
        try:
            ind_rep = scan_indirect_and_syscalls(self.img)
            for item in ind_rep.get("indirectBranches") or ():
                va_raw = item.get("va")
                if va_raw:
                    va = int(va_raw, 0) + self.image_slide
                    if va not in found:
                        found.append(va)
        except Exception:
            pass
        try:
            for d in detect_x30_dispatchers(self.img):
                # Hook the `ret` inside the x30 dispatcher where x30 already holds the computed target VA!
                ret_va: int | None = None
                for ln in d.get("disasm") or ():
                    parts = ln.split(":", 1)
                    if len(parts) == 2 and parts[1].strip().lower().startswith("ret"):
                        ret_va = int(parts[0].strip(), 0) + self.image_slide
                        break
                if ret_va is not None and ret_va not in found:
                    found.append(ret_va)
        except Exception:
            pass
        return found[:64]

    def _flush_tb_cache(self) -> None:
        """Invalidate Unicorn's QEMU TCG translation-block cache so newly added/removed hooks
        (especially `UC_HOOK_BLOCK` after bare-metal execution) take effect immediately.
        """
        if hasattr(self.uc, "ctl_flush_tb"):
            try:
                self.uc.ctl_flush_tb()
            except Exception:
                pass

    def _is_mapped_rw_sp(self, sp_val: int) -> bool:
        """Return True iff `sp_val` points into (or at top edge of) a readable+writable Unicorn region."""
        if sp_val < 0x10000:
            return False
        rw = UC_PROT_READ | UC_PROT_WRITE
        for r_lo, r_hi, r_perm in self.uc.mem_regions():
            if (r_perm & rw) == rw:
                if r_lo <= sp_val <= r_hi:
                    return True
                if sp_val == r_hi + 1 and r_lo <= (sp_val - 16) <= r_hi:
                    return True
        return False

    def _find_mapped_region(self, addr: int) -> tuple[int, int] | None:
        """Return `(base, size)` of the mapped Unicorn region containing `addr` (or its top edge)."""
        for r_lo, r_hi, _r_perm in self.uc.mem_regions():
            if r_lo <= addr <= r_hi:
                return (int(r_lo), int(r_hi - r_lo + 1))
            if addr == r_hi + 1 and r_lo <= (addr - 16) <= r_hi:
                return (int(r_lo), int(r_hi - r_lo + 1))
        return None

    def _resolve_call_frame(
        self,
        args: list[int] | tuple[int, ...] | None = None,
        *,
        preserve_bundle_regs: bool | None = None,
    ) -> tuple[int, int, list[int], list[int]]:
        """Resolve `(sp, x29, x0_x7, spill_args)` honoring snapshotted bundle registers.

        When a bundle with captured `regs` is loaded (`preserve_bundle_regs` defaults to True):
        - Keep `bundle.regs["sp"]` if it points into a mapped RW segment (else fall back to synthetic stack).
        - Keep `bundle.regs["x29"]` (or `"fp"`) when present alongside a mapped bundle `sp` (else `sp`).
        - When `args` is None or empty, preserve `bundle.regs["x0"]..["x7"]` (never zeroing them).
        - When non-empty `args` are supplied, populate `x0..x7` from `args` (and stack spills for `args[8:]`)
          while still preserving `x8..x29` and mapped `sp`.
        """
        synth_sp = _STACK_BASE + _STACK_SIZE - 0x4000
        b_regs = self._bundle_regs
        use_bundle = bool(b_regs) if preserve_bundle_regs is None else (bool(preserve_bundle_regs) and bool(b_regs))
        arg_list = list(args) if args is not None else []
        has_explicit_args = len(arg_list) > 0

        if use_bundle and b_regs is not None:
            b_sp = b_regs.get("sp")
            if b_sp is not None and self._is_mapped_rw_sp(b_sp):
                sp = b_sp & 0xFFFFFFFFFFFFFFFF
                if "x29" in b_regs:
                    x29 = b_regs["x29"] & 0xFFFFFFFFFFFFFFFF
                elif "fp" in b_regs:
                    x29 = b_regs["fp"] & 0xFFFFFFFFFFFFFFFF
                else:
                    cur_x29 = int(self.uc.reg_read(A.UC_ARM64_REG_X29))
                    x29 = cur_x29 if cur_x29 else sp
            else:
                sp = synth_sp
                x29 = sp
            x0_x7: list[int] = []
            if has_explicit_args:
                for i in range(8):
                    x0_x7.append((int(arg_list[i]) if i < len(arg_list) else 0) & 0xFFFFFFFFFFFFFFFF)
            else:
                for i in range(8):
                    if f"x{i}" in b_regs:
                        x0_x7.append(b_regs[f"x{i}"] & 0xFFFFFFFFFFFFFFFF)
                    else:
                        x0_x7.append(int(self.uc.reg_read(_XREGS[i])) & 0xFFFFFFFFFFFFFFFF)
            spill = [int(a) & 0xFFFFFFFFFFFFFFFF for a in arg_list[8:]]
            return sp, x29, x0_x7, spill

        x0_x7 = [(int(arg_list[i]) if i < len(arg_list) else 0) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
        spill = [int(a) & 0xFFFFFFFFFFFFFFFF for a in arg_list[8:]]
        return synth_sp, synth_sp, x0_x7, spill

    def _setup_call_frame(
        self,
        target: str | int,
        args: list[int] | tuple[int, ...] | None = (),
        *,
        preserve_bundle_regs: bool | None = None,
        va_space: str = "auto",
    ) -> int:
        addr = self.resolve_symbol(target, va_space=va_space)
        sp, x29, x0_x7, spill_args = self._resolve_call_frame(
            args, preserve_bundle_regs=preserve_bundle_regs
        )
        self.uc.reg_write(A.UC_ARM64_REG_SP, sp)
        self.uc.reg_write(A.UC_ARM64_REG_X29, x29)
        self.uc.reg_write(A.UC_ARM64_REG_LR, _SENTINEL)
        for i in range(8):
            self.uc.reg_write(_XREGS[i], x0_x7[i])
        for idx, val in enumerate(spill_args):
            self.uc.mem_write(sp + idx * 8, struct.pack("<Q", val))
        return addr

    def locate_io_window(
        self,
        target: str | int,
        args: list[int] | tuple[int, ...] = (),
        *,
        input_ranges: list[tuple[int, int] | dict[str, Any]] | tuple[tuple[int, int] | dict[str, Any], ...] = (),
        output_ranges: list[tuple[int, int] | dict[str, Any]] | tuple[tuple[int, int] | dict[str, Any], ...] = (),
        chunk_insns: int = 1_000_000,
        max_insns: int = 500_000_000,
        max_hits_per_kind: int = 512,
    ) -> dict[str, Any]:
        """C-layer bare-metal I/O Watchpoint timeline locator (zero code/block hook overhead).

        Attaches address-filtered `UC_HOOK_MEM_READ` on `input_ranges` and `UC_HOOK_MEM_WRITE`
        on `output_ranges` (plus stub-level range checks for libc `memcpy`/`SHA256`), then steps
        bare QEMU-JIT chunks of `chunk_insns` up to `max_insns` to pinpoint the exact instruction
        window where input bytes are consumed and output bytes are produced — eliminating blind
        `skip_insns` guessing on 50M-500M+ instruction commercial VMP functions.
        """
        def _norm_ranges(raw_list: Any) -> list[tuple[int, int, str]]:
            out_r: list[tuple[int, int, str]] = []
            for idx, item in enumerate(raw_list or ()):
                if isinstance(item, dict):
                    va_raw = item.get("va", item.get("addr", 0))
                    va = int(va_raw, 0) if isinstance(va_raw, str) else int(va_raw)
                    sz = max(1, int(item.get("size", 1)))
                    lbl = str(item.get("label") or f"range_{idx}")
                else:
                    va = int(item[0])
                    sz = max(1, int(item[1]))
                    lbl = str(item[2]) if len(item) > 2 else f"range_{idx}"
                if va >= 0x10000:
                    out_r.append((va, va + sz - 1, lbl))
            return out_r

        in_ranges = _norm_ranges(input_ranges)
        out_ranges = _norm_ranges(output_ranges)
        chunk_sz = max(1000, min(int(chunk_insns), 50_000_000))
        budget = max(1, int(max_insns))
        max_hits = max(1, min(int(max_hits_per_kind), 4096))

        addr = self._setup_call_frame(target, args)
        chunk_start = [0]
        chunk_end = [min(chunk_sz, budget)]
        input_hits: list[dict[str, Any]] = []
        output_hits: list[dict[str, Any]] = []
        in_total = [0]
        out_total = [0]
        in_first: list[int | None] = [None]
        in_last: list[int | None] = [None]
        out_first: list[int | None] = [None]
        out_last: list[int | None] = [None]

        def _record_hit(is_write: bool, r_idx: int, label: str, maddr: int, msize: int, pc_val: int, source: str) -> None:
            cs = chunk_start[0]
            ce = chunk_end[0]
            fva = pc_val - self.image_slide if (self.image_slide and pc_val >= self.image_slide) else pc_val
            if is_write:
                out_total[0] += 1
                if out_first[0] is None:
                    out_first[0] = cs
                out_last[0] = ce
                if len(output_hits) < max_hits:
                    output_hits.append({
                        "rangeIndex": r_idx,
                        "label": label,
                        "addr": hex(maddr),
                        "size": int(msize),
                        "pc": hex(pc_val),
                        "fileVa": hex(fva),
                        "chunkStartSeq": cs,
                        "chunkEndSeq": ce,
                        "source": source,
                    })
            else:
                in_total[0] += 1
                if in_first[0] is None:
                    in_first[0] = cs
                in_last[0] = ce
                if len(input_hits) < max_hits:
                    input_hits.append({
                        "rangeIndex": r_idx,
                        "label": label,
                        "addr": hex(maddr),
                        "size": int(msize),
                        "pc": hex(pc_val),
                        "fileVa": hex(fva),
                        "chunkStartSeq": cs,
                        "chunkEndSeq": ce,
                        "source": source,
                    })

        hooks: list[int] = []
        for idx_r, (lo, hi, lbl) in enumerate(in_ranges):
            def _make_r(_i: int = idx_r, _l: str = lbl) -> Callable[..., None]:
                def _on_r(uc_r: Uc, _acc: int, maddr: int, msize: int, _val: int, _u: Any) -> None:
                    _record_hit(False, _i, _l, maddr, msize, int(uc_r.reg_read(A.UC_ARM64_REG_PC)), "cpu-read")
                return _on_r
            hooks.append(self.uc.hook_add(UC_HOOK_MEM_READ, _make_r(), begin=lo, end=hi))

        for idx_r, (lo, hi, lbl) in enumerate(out_ranges):
            def _make_w(_i: int = idx_r, _l: str = lbl) -> Callable[..., None]:
                def _on_w(uc_w: Uc, _acc: int, maddr: int, msize: int, _val: int, _u: Any) -> None:
                    _record_hit(True, _i, _l, maddr, msize, int(uc_w.reg_read(A.UC_ARM64_REG_PC)), "cpu-write")
                return _on_w
            hooks.append(self.uc.hook_add(UC_HOOK_MEM_WRITE, _make_w(), begin=lo, end=hi))

        def _on_stub_watch(is_write: bool, maddr: int, msize: int, caller_pc: int) -> None:
            mhi = maddr + max(1, msize) - 1
            ranges = out_ranges if is_write else in_ranges
            for idx_r, (lo, hi, lbl) in enumerate(ranges):
                if maddr <= hi and mhi >= lo:
                    _record_hit(is_write, idx_r, lbl, max(maddr, lo), min(mhi, hi) - max(maddr, lo) + 1, caller_pc, "stub")

        prev_watch_cb = self._watch_hook_cb
        self._watch_hook_cb = _on_stub_watch
        self._flush_tb_cache()

        cur_pc = addr
        executed_upper = 0
        chunks_executed = 0
        emu_err_msg: str | None = None
        completed = False
        try:
            while executed_upper < budget:
                step = min(chunk_sz, budget - executed_upper)
                chunk_start[0] = executed_upper
                chunk_end[0] = executed_upper + step
                self.uc.emu_start(cur_pc, _SENTINEL, count=step)
                chunks_executed += 1
                cur_pc = int(self.uc.reg_read(A.UC_ARM64_REG_PC))
                executed_upper += step
                if cur_pc == _SENTINEL:
                    completed = True
                    break
        except UcError as exc:
            emu_err_msg = str(exc)
            cur_pc = int(self.uc.reg_read(A.UC_ARM64_REG_PC))
        finally:
            self._watch_hook_cb = prev_watch_cb
            for h in hooks:
                self.uc.hook_del(h)
            self._flush_tb_cache()

        starts = [v for v in (in_first[0], out_first[0]) if v is not None]
        ends = [v for v in (in_last[0], out_last[0]) if v is not None]
        rec_window: dict[str, Any] | None = None
        if starts and ends:
            w_start = min(starts)
            w_end = max(ends)
            rec_window = {
                "checkpointSeq": w_start,
                "windowInsns": max(chunk_sz, w_end - w_start),
                "firstIoChunkStart": w_start,
                "lastIoChunkEnd": w_end,
                "rationale": (
                    f"Fast-forward bare-metal to checkpoint_seq={w_start} and capture max_insns={max(chunk_sz, w_end - w_start)} "
                    "to focus fine-grained trace/slicing strictly on the active I/O window."
                ),
            }

        return {
            "target": hex(addr),
            "completed": completed,
            "stopReason": "uc_error" if emu_err_msg else ("returned" if completed else "max_insns_reached"),
            **({"error": emu_err_msg} if emu_err_msg else {}),
            "endPc": hex(cur_pc),
            "returnX0": int(self.uc.reg_read(A.UC_ARM64_REG_X0)),
            "chunkInsns": chunk_sz,
            "chunksExecuted": chunks_executed,
            "totalApproxInsns": executed_upper,
            "inputRanges": [{"label": lbl, "va": hex(lo), "size": hi - lo + 1} for lo, hi, lbl in in_ranges],
            "outputRanges": [{"label": lbl, "va": hex(lo), "size": hi - lo + 1} for lo, hi, lbl in out_ranges],
            "inputHitCount": in_total[0],
            "outputHitCount": out_total[0],
            "inputFirstReadSeq": in_first[0],
            "inputLastReadSeq": in_last[0],
            "outputFirstWriteSeq": out_first[0],
            "outputLastWriteSeq": out_last[0],
            "recommendedWindow": rec_window,
            "inputHits": input_hits,
            "outputHits": output_hits,
        }

    def capture_checkpoint(
        self,
        target: str | int,
        args: list[int] | tuple[int, ...] = (),
        *,
        target_seq: int,
        base_snapshot: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Bare-metal QEMU-JIT fast-forward `target_seq` instructions (zero trace hooks), then
        capture a reusable sparse 4 KiB dirty-page + CPU-context checkpoint for instant window resume.
        """
        seq_goal = max(0, int(target_seq))
        base_snap = base_snapshot if base_snapshot is not None else self.capture_clean_state()
        addr = self._setup_call_frame(target, args)

        emu_err_msg: str | None = None
        if seq_goal > 0:
            try:
                self.uc.emu_start(addr, _SENTINEL, count=seq_goal)
            except UcError as exc:
                emu_err_msg = str(exc)

        cur_pc = int(self.uc.reg_read(A.UC_ARM64_REG_PC))
        cur_sp = int(self.uc.reg_read(A.UC_ARM64_REG_SP))
        cpu_ctx = self.uc.context_save()
        zero_page = b"\x00" * _PAGE
        dirty_pages: dict[int, bytes] = {}

        # 1. Sparse non-zero stack pages (from max(_STACK_BASE, sp - 64 KiB) to stack top)
        st_top = _STACK_BASE + _STACK_SIZE
        st_lo = max(_STACK_BASE, _align_down(cur_sp - 0x10000))
        st_blob = bytes(self.uc.mem_read(st_lo, st_top - st_lo))
        for off in range(0, len(st_blob), _PAGE):
            pg = st_blob[off:off + _PAGE]
            if pg != zero_page:
                dirty_pages[st_lo + off] = pg

        # 2. Writable image segments diffed against base_snap
        base_wr_map = {va: blob for va, blob in base_snap.get("wr_segs", ())}
        for va, base_blob in base_wr_map.items():
            try:
                cur_blob = bytes(self.uc.mem_read(va, len(base_blob)))
            except Exception:
                continue
            if cur_blob == base_blob:
                continue
            p_start = _align_down(va)
            p_end = _align_up(va + len(base_blob))
            for pva in range(p_start, p_end, _PAGE):
                try:
                    cur_pg = bytes(self.uc.mem_read(pva, _PAGE))
                except Exception:
                    continue
                ov_lo = max(pva, va)
                ov_hi = min(pva + _PAGE, va + len(base_blob))
                if cur_pg[ov_lo - pva:ov_hi - pva] != base_blob[ov_lo - va:ov_hi - va]:
                    dirty_pages[pva] = cur_pg

        # 3. Active heap diffed against base_snap heap prefix (no silent 16 MiB cap!)
        base_heap = base_snap.get("heap_prefix") or b""
        heap_end = _align_up(max(self._heap_cursor, _HEAP_BASE + len(base_heap)))
        heap_len = max(0, heap_end - _HEAP_BASE)
        chunk_sz = 1024 * 1024
        for c_off in range(0, heap_len, chunk_sz):
            step = min(chunk_sz, heap_len - c_off)
            try:
                cur_chunk = bytes(self.uc.mem_read(_HEAP_BASE + c_off, step))
            except Exception:
                continue
            for p_off in range(0, len(cur_chunk), _PAGE):
                off = c_off + p_off
                cur_pg = cur_chunk[p_off:p_off + _PAGE]
                if len(cur_pg) < _PAGE:
                    cur_pg = cur_pg.ljust(_PAGE, b"\x00")
                if off < len(base_heap):
                    base_pg = base_heap[off:off + _PAGE].ljust(_PAGE, b"\x00")
                    if cur_pg != base_pg:
                        dirty_pages[_HEAP_BASE + off] = cur_pg
                elif cur_pg != zero_page:
                    dirty_pages[_HEAP_BASE + off] = cur_pg

        # 4. TLS (all 8 pages: [_TLS_BASE - _PAGE, _TLS_BASE + 7*_PAGE)) + anonymous mmap regions
        tls_lo = _TLS_BASE - _PAGE
        tls_blob = bytes(self.uc.mem_read(tls_lo, _PAGE * 8))
        for off in range(0, len(tls_blob), _PAGE):
            pg = tls_blob[off:off + _PAGE]
            if pg != zero_page:
                dirty_pages[tls_lo + off] = pg
        for m_va, m_sz in self._mmap_regions.items():
            for c_off in range(0, int(m_sz), chunk_sz):
                step = min(chunk_sz, int(m_sz) - c_off)
                try:
                    m_blob = bytes(self.uc.mem_read(m_va + c_off, step))
                except Exception:
                    continue
                for p_off in range(0, len(m_blob), _PAGE):
                    pg = m_blob[p_off:p_off + _PAGE]
                    if len(pg) == _PAGE and pg != zero_page:
                        dirty_pages[m_va + c_off + p_off] = pg

        cur_fva = cur_pc - self.image_slide if (self.image_slide and cur_pc >= self.image_slide) else cur_pc
        return {
            "target": hex(addr),
            "seq": seq_goal,
            "pc": cur_pc,
            "pcHex": hex(cur_pc),
            "fileVa": hex(cur_fva),
            "sp": cur_sp,
            "completed": (emu_err_msg is None) and (cur_pc == _SENTINEL),
            **({"error": emu_err_msg} if emu_err_msg else {}),
            "dirtyPageCount": len(dirty_pages),
            "dirtyBytes": len(dirty_pages) * _PAGE,
            "cpu_ctx": cpu_ctx,
            "dirty_pages": dirty_pages,
            "base_snapshot": base_snap,
            "heap_cursor": self._heap_cursor,
            "allocs": dict(self._allocs),
            "free_list": list(self._free_list),
            "mmap_cursor": self._mmap_cursor,
            "mmap_free_list": list(self._mmap_free_list),
            "mmap_regions": dict(self._mmap_regions),
            "pthread_once": set(self._pthread_once_done),
            "pthread_keys": dict(getattr(self, "_pthread_keys", {})),
            "fds": dict(self._fds),
            "next_fd": self._next_fd,
            "vfs_snap": self.vfs.snapshot(),
            "jni_objects": dict(self._jni_objects),
            "jni_next_handle": self._jni_next_handle,
        }

    def capture_live_checkpoint(self, *, base_snapshot: dict[str, Any] | None = None) -> dict[str, Any]:
        """Capture a COW sparse dirty-page + CPU-context checkpoint of the workbench's CURRENT live state."""
        base_snap = base_snapshot if base_snapshot is not None else self.capture_clean_state()
        cur_pc = int(self.uc.reg_read(A.UC_ARM64_REG_PC))
        cur_sp = int(self.uc.reg_read(A.UC_ARM64_REG_SP))
        cpu_ctx = self.uc.context_save()
        zero_page = b"\x00" * _PAGE
        dirty_pages: dict[int, bytes] = {}
        chunk_sz = 1024 * 1024

        # Stack
        st_top = _STACK_BASE + _STACK_SIZE
        st_lo = max(_STACK_BASE, _align_down(cur_sp - 0x10000))
        st_blob = bytes(self.uc.mem_read(st_lo, st_top - st_lo))
        for off in range(0, len(st_blob), _PAGE):
            pg = st_blob[off:off + _PAGE]
            if pg != zero_page:
                dirty_pages[st_lo + off] = pg

        # Writable image segments diffed against base_snap (exact even when zeroed)
        base_wr_map = {va: blob for va, blob in base_snap.get("wr_segs", ())}
        for va, base_blob in base_wr_map.items():
            try:
                cur_blob = bytes(self.uc.mem_read(va, len(base_blob)))
            except Exception:
                continue
            if cur_blob == base_blob:
                continue
            p_start = _align_down(va)
            p_end = _align_up(va + len(base_blob))
            for pva in range(p_start, p_end, _PAGE):
                try:
                    cur_pg = bytes(self.uc.mem_read(pva, _PAGE))
                except Exception:
                    continue
                ov_lo = max(pva, va)
                ov_hi = min(pva + _PAGE, va + len(base_blob))
                if cur_pg[ov_lo - pva:ov_hi - pva] != base_blob[ov_lo - va:ov_hi - va]:
                    dirty_pages[pva] = cur_pg

        # Active heap diffed against base_snap heap prefix
        base_heap = base_snap.get("heap_prefix") or b""
        heap_end = _align_up(max(self._heap_cursor, _HEAP_BASE + len(base_heap)))
        heap_len = max(0, heap_end - _HEAP_BASE)
        for c_off in range(0, heap_len, chunk_sz):
            step = min(chunk_sz, heap_len - c_off)
            try:
                cur_chunk = bytes(self.uc.mem_read(_HEAP_BASE + c_off, step))
            except Exception:
                continue
            for p_off in range(0, len(cur_chunk), _PAGE):
                off = c_off + p_off
                pg = cur_chunk[p_off:p_off + _PAGE]
                if len(pg) < _PAGE:
                    pg = pg.ljust(_PAGE, b"\x00")
                if off < len(base_heap):
                    base_pg = base_heap[off:off + _PAGE].ljust(_PAGE, b"\x00")
                    if pg != base_pg:
                        dirty_pages[_HEAP_BASE + off] = pg
                elif pg != zero_page:
                    dirty_pages[_HEAP_BASE + off] = pg

        # TLS (all 8 pages: [_TLS_BASE - _PAGE, _TLS_BASE + 7*_PAGE)) + mmap regions
        tls_lo = _TLS_BASE - _PAGE
        tls_blob = bytes(self.uc.mem_read(tls_lo, _PAGE * 8))
        for off in range(0, len(tls_blob), _PAGE):
            pg = tls_blob[off:off + _PAGE]
            if pg != zero_page:
                dirty_pages[tls_lo + off] = pg
        for m_va, m_sz in self._mmap_regions.items():
            for c_off in range(0, int(m_sz), chunk_sz):
                step = min(chunk_sz, int(m_sz) - c_off)
                try:
                    m_blob = bytes(self.uc.mem_read(m_va + c_off, step))
                except Exception:
                    continue
                for p_off in range(0, len(m_blob), _PAGE):
                    pg = m_blob[p_off:p_off + _PAGE]
                    if len(pg) == _PAGE and pg != zero_page:
                        dirty_pages[m_va + c_off + p_off] = pg

        return {
            "target": hex(cur_pc),
            "seq": 0,
            "pc": cur_pc,
            "pcHex": hex(cur_pc),
            "sp": cur_sp,
            "completed": True,
            "dirtyPageCount": len(dirty_pages),
            "dirtyBytes": len(dirty_pages) * _PAGE,
            "cpu_ctx": cpu_ctx,
            "dirty_pages": dirty_pages,
            "base_snapshot": base_snap,
            "heap_cursor": self._heap_cursor,
            "allocs": dict(self._allocs),
            "free_list": list(self._free_list),
            "mmap_cursor": self._mmap_cursor,
            "mmap_free_list": list(self._mmap_free_list),
            "mmap_regions": dict(self._mmap_regions),
            "pthread_once": set(self._pthread_once_done),
            "pthread_keys": dict(getattr(self, "_pthread_keys", {})),
            "fds": dict(self._fds),
            "next_fd": self._next_fd,
            "vfs_snap": self.vfs.snapshot(),
            "jni_objects": dict(self._jni_objects),
            "jni_next_handle": self._jni_next_handle,
        }

    def restore_checkpoint(self, ckpt: dict[str, Any]) -> None:
        """Restore CPU registers and sparse dirty memory pages from `capture_checkpoint()`."""
        prev_heap_cursor = self._heap_cursor
        prev_sp = int(self.uc.reg_read(A.UC_ARM64_REG_SP))
        base_snap = ckpt.get("base_snapshot")
        if base_snap is not None:
            self.restore_clean_state(base_snap)

        # Zero any stack/heap/TLS tail dirtied by a prior post-checkpoint run
        st_top = _STACK_BASE + _STACK_SIZE
        clr_lo = max(_STACK_BASE, _align_down(min(prev_sp, int(ckpt["sp"])) - 0x10000))
        if st_top > clr_lo:
            self._zero_mem_chunked(clr_lo, st_top - clr_lo)
        if base_snap is None or not base_snap.get("tls_blob"):
            self._zero_mem_chunked(_TLS_BASE - _PAGE, _PAGE * 8)
        ckpt_heap = int(ckpt["heap_cursor"])
        self._ensure_heap_mapped(max(prev_heap_cursor, ckpt_heap))
        if prev_heap_cursor > ckpt_heap:
            self._zero_mem_chunked(ckpt_heap, prev_heap_cursor - ckpt_heap)

        for m_va, m_sz in (ckpt.get("mmap_regions") or {}).items():
            self._map_missing_range(int(m_va), int(m_va) + max(int(m_sz), _PAGE), UC_PROT_ALL)
        for pva, pg_bytes in (ckpt.get("dirty_pages") or {}).items():
            if _HEAP_BASE <= int(pva) < _HEAP_BASE + _HEAP_SIZE:
                self._ensure_heap_mapped(int(pva) + len(pg_bytes))
            else:
                self._map_missing_range(int(pva), int(pva) + len(pg_bytes), UC_PROT_ALL)
            self.uc.mem_write(int(pva), pg_bytes)

        self._heap_cursor = ckpt_heap
        self._allocs = dict(ckpt.get("allocs") or {})
        self._free_list = list(ckpt.get("free_list") or [])
        if "mmap_cursor" in ckpt:
            self._mmap_cursor = int(ckpt["mmap_cursor"])
        if "mmap_free_list" in ckpt:
            self._mmap_free_list = list(ckpt["mmap_free_list"])
        self._mmap_regions = dict(ckpt.get("mmap_regions") or {})
        self._pthread_once_done = set(ckpt.get("pthread_once") or set())
        if hasattr(self, "_pthread_keys"):
            self._pthread_keys = dict(ckpt.get("pthread_keys") or {})
        self._fds = dict(ckpt.get("fds") or {})
        self._next_fd = int(ckpt.get("next_fd", 32))
        if ckpt.get("vfs_snap") is not None:
            self.vfs.restore(ckpt["vfs_snap"])
        self._jni_objects = dict(ckpt.get("jni_objects") or {})
        self._jni_next_handle = int(ckpt.get("jni_next_handle", 0x1001))
        self.uc.context_restore(ckpt["cpu_ctx"])
        self.syscalls.clear()
        self.stub_calls.clear()
        self._jni_calls.clear()
        self.objc.objc_calls.clear()

    def resume_from_checkpoint(
        self,
        ckpt: dict[str, Any],
        *,
        max_insns: int = 2_000_000,
        record_trace: bool = True,
        record_mem: bool = False,
        trace_mode: str = "full",
        dispatcher_pcs: list[int | str] | None = None,
        vpc_reg: str | None = None,
        vpc_bytes_len: int = 32,
        fold_loops: bool = False,
        fold_loop_keep_iters: int = 2,
        max_heatmap_edges: int = 65536,
        phase_bucket_insns: int = 1_000_000,
        record_boundaries: bool = False,
        replay_boundaries: list[dict[str, Any]] | None = None,
        capture_ephemeral_buffers: bool | None = None,
        scan_aes_schedules: bool = True,
        max_trace_rows: int = 262144,
        skip_insns: int = 0,
        count_insns: bool = True,
        hook_pcs: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Restore a sparse checkpoint and resume execution with full tracing/analysis hooks."""
        self.restore_checkpoint(ckpt)
        stub_start_idx = len(self.stub_calls)
        stub_counts_start = Counter(self._stub_call_counts)
        sc_start_idx = len(self.syscalls)
        jni_start_idx = len(self._jni_calls)
        objc_start_idx = len(self.objc.objc_calls)
        lazy_start_idx = len(self.lazy_pages_fetched)
        res = self._execute_with_hooks(
            start_pc=int(ckpt["pc"]),
            target_hex=str(ckpt.get("target") or hex(int(ckpt["pc"]))),
            initial_seq=int(ckpt.get("seq", 0)),
            max_insns=max_insns,
            record_trace=record_trace,
            record_mem=record_mem,
            trace_mode=trace_mode,
            dispatcher_pcs=dispatcher_pcs,
            vpc_reg=vpc_reg,
            vpc_bytes_len=vpc_bytes_len,
            fold_loops=fold_loops,
            fold_loop_keep_iters=fold_loop_keep_iters,
            max_heatmap_edges=max_heatmap_edges,
            phase_bucket_insns=phase_bucket_insns,
            record_boundaries=record_boundaries,
            replay_boundaries=replay_boundaries,
            capture_ephemeral_buffers=capture_ephemeral_buffers,
            scan_aes_schedules=scan_aes_schedules,
            max_trace_rows=max_trace_rows,
            skip_insns=skip_insns,
            count_insns=count_insns,
            hook_pcs=hook_pcs,
            stub_start_idx=stub_start_idx,
            stub_counts_start=stub_counts_start,
            sc_start_idx=sc_start_idx,
            jni_start_idx=jni_start_idx,
            objc_start_idx=objc_start_idx,
            lazy_start_idx=lazy_start_idx,
        )
        res["resumedFromCheckpointSeq"] = int(ckpt.get("seq", 0))
        return res

    def run_call(
        self,
        target: str | int,
        args: list[int] | tuple[int, ...] | None = (),
        *,
        max_insns: int = 25_000_000,
        record_trace: bool = False,
        record_mem: bool = False,
        trace_mode: str = "full",
        dispatcher_pcs: list[int | str] | None = None,
        vpc_reg: str | None = None,
        vpc_bytes_len: int = 32,
        fold_loops: bool = False,
        fold_loop_keep_iters: int = 2,
        max_heatmap_edges: int = 65536,
        phase_bucket_insns: int = 1_000_000,
        checkpoint_seq: int = 0,
        record_boundaries: bool = False,
        replay_boundaries: list[dict[str, Any]] | None = None,
        capture_ephemeral_buffers: bool | None = None,
        scan_aes_schedules: bool = True,
        max_trace_rows: int = 262144,
        skip_insns: int = 0,
        count_insns: bool = False,
        hook_pcs: list[dict[str, Any]] | None = None,
        stub_start_idx: int = 0,
        sc_start_idx: int = 0,
        jni_start_idx: int = 0,
        objc_start_idx: int = 0,
        lazy_start_idx: int = 0,
        use_native: bool = False,
        enable_threading: bool | None = None,
        thread_quantum_insns: int = 20_000,
        preserve_bundle_regs: bool | None = None,
        va_space: str = "auto",
    ) -> dict[str, Any]:
        self._sync_patch_overlay()
        stub_start_idx = len(self.stub_calls)
        stub_counts_start = Counter(self._stub_call_counts)
        sc_start_idx = len(self.syscalls)
        jni_start_idx = len(self._jni_calls)
        objc_start_idx = len(self.objc.objc_calls)
        lazy_start_idx = len(self.lazy_pages_fetched)
        self._last_mem_fault = None
        native_fallback_reason: str | None = None
        if (
            use_native
            and int(checkpoint_seq) == 0
            and int(skip_insns) == 0
            and not hook_pcs
        ):
            mode_norm = (trace_mode or "full").strip().lower()
            want_native_l1 = mode_norm == "heatmap"
            want_native_l0 = (not record_trace and not record_mem and mode_norm == "full")
            if want_native_l1 or want_native_l0:
                prev_rec_b = self._record_boundaries
                prev_rep_b = self._replay_boundaries
                prev_rep_c = self._replay_cursor
                prev_rep_s = self._replay_stats
                self._boundary_events = []
                self._record_boundaries = bool(record_boundaries)
                self._replay_boundaries = (
                    [ev for ev in replay_boundaries if self._is_replayable_boundary_event(ev)]
                    if replay_boundaries is not None
                    else None
                )
                self._replay_cursor = 0
                self._replay_stats = {"matched": 0, "missed": 0, "skipped": 0}
                try:
                    if want_native_l1:
                        from .native_bridge import run_native_heatmap_from_workbench

                        handled_nat, nat_res, fb_reason = run_native_heatmap_from_workbench(
                            self,
                            target,
                            args or (),
                            max_insns=max_insns,
                            phase_bucket_insns=phase_bucket_insns,
                            scan_aes_schedules=scan_aes_schedules,
                            preserve_bundle_regs=preserve_bundle_regs,
                            va_space=va_space,
                        )
                    else:
                        from .native_bridge import run_native_l0_from_workbench

                        handled_nat, nat_res, fb_reason = run_native_l0_from_workbench(
                            self,
                            target,
                            args or (),
                            max_insns=max_insns,
                            scan_aes_schedules=scan_aes_schedules,
                            enable_threading=enable_threading,
                            thread_quantum_insns=thread_quantum_insns,
                            preserve_bundle_regs=preserve_bundle_regs,
                            va_space=va_space,
                        )
                    if handled_nat and nat_res is not None:
                        if record_boundaries:
                            nat_res["boundaries"] = list(self._boundary_events)
                        if self._replay_boundaries is not None:
                            nat_res["boundaryReplay"] = dict(self._replay_stats)
                        if self._last_va_space_warning:
                            nat_res["vaSpaceWarning"] = self._last_va_space_warning
                        return nat_res
                    native_fallback_reason = fb_reason
                finally:
                    self._record_boundaries = prev_rec_b
                    self._replay_boundaries = prev_rep_b
                    self._replay_cursor = prev_rep_c
                    self._replay_stats = prev_rep_s
        addr = self._setup_call_frame(target, args, preserve_bundle_regs=preserve_bundle_regs, va_space=va_space)
        va_space_warn = self._last_va_space_warning
        ff_seq = max(0, int(checkpoint_seq))
        start_pc = addr
        if ff_seq > 0:
            try:
                self.uc.emu_start(addr, _SENTINEL, count=ff_seq)
            except UcError as exc:
                end_pc = int(self.uc.reg_read(A.UC_ARM64_REG_PC))
                err_s = f"checkpoint fast-forward failed: {exc}"
                unhandled_stubs, stub_summary = self._summarize_stub_calls(stub_start_idx, stub_counts_start)
                crash_diag_ff: dict[str, Any] = {
                    "error": err_s,
                    "crashPc": hex(end_pc),
                    "lr": hex(int(self.uc.reg_read(A.UC_ARM64_REG_LR))),
                    "sp": hex(int(self.uc.reg_read(A.UC_ARM64_REG_SP))),
                }
                if self._last_mem_fault is not None:
                    crash_diag_ff.update(self._last_mem_fault)
                return {
                    "target": hex(addr),
                    "returnX0": int(self.uc.reg_read(A.UC_ARM64_REG_X0)),
                    "completed": False,
                    "endPc": hex(end_pc),
                    "stopReason": "uc_error",
                    "error": err_s,
                    "crashDiagnostics": crash_diag_ff,
                    "actionableError": build_actionable_error(
                        "unmapped_memory" if "UNMAPPED" in err_s.upper() else "emulation_error",
                        err_s,
                        patch_dir=self.patch_overlay.patch_dir if self.patch_overlay else None,
                        extra=crash_diag_ff,
                    ),
                    "checkpointSeq": ff_seq,
                    "traceMode": "none",
                    "executedInsns": ff_seq,
                    "memoryMap": self.memory_map_summary(),
                    **self._run_obs_lists(
                        sc_start_idx=sc_start_idx,
                        jni_start_idx=jni_start_idx,
                        objc_start_idx=objc_start_idx,
                        lazy_start_idx=lazy_start_idx,
                    ),
                    "unhandledStubs": unhandled_stubs,
                    "stubCallsSummary": stub_summary,
                    **({"patchErrors": list(self.patch_errors)} if self.patch_errors else {}),
                    "aesSchedules": self.scan_live_aes_schedules() if scan_aes_schedules else list(self.aes_schedules_captured),
                    "traceRows": [],
                }
            start_pc = int(self.uc.reg_read(A.UC_ARM64_REG_PC))
            if start_pc == _SENTINEL:
                live_scheds = self.scan_live_aes_schedules() if scan_aes_schedules else list(self.aes_schedules_captured)
                unhandled_stubs, stub_summary = self._summarize_stub_calls(stub_start_idx, stub_counts_start)
                return {
                    "target": hex(addr),
                    "returnX0": int(self.uc.reg_read(A.UC_ARM64_REG_X0)),
                    "completed": True,
                    "endPc": hex(start_pc),
                    "stopReason": "returned_during_checkpoint_fast_forward",
                    "checkpointSeq": ff_seq,
                    "traceMode": (trace_mode or "full").strip().lower() if record_trace else "none",
                    "executedInsns": ff_seq,
                    "memoryMap": self.memory_map_summary(),
                    **self._run_obs_lists(
                        sc_start_idx=sc_start_idx,
                        jni_start_idx=jni_start_idx,
                        objc_start_idx=objc_start_idx,
                        lazy_start_idx=lazy_start_idx,
                    ),
                    "unhandledStubs": unhandled_stubs,
                    "stubCallsSummary": stub_summary,
                    **({"patchErrors": list(self.patch_errors)} if self.patch_errors else {}),
                    "aesSchedules": live_scheds,
                    "traceRows": [],
                }

        res = self._execute_with_hooks(
            start_pc=start_pc,
            target_hex=hex(addr),
            initial_seq=ff_seq,
            max_insns=max_insns,
            record_trace=record_trace,
            record_mem=record_mem,
            trace_mode=trace_mode,
            dispatcher_pcs=dispatcher_pcs,
            vpc_reg=vpc_reg,
            vpc_bytes_len=vpc_bytes_len,
            fold_loops=fold_loops,
            fold_loop_keep_iters=fold_loop_keep_iters,
            max_heatmap_edges=max_heatmap_edges,
            phase_bucket_insns=phase_bucket_insns,
            record_boundaries=record_boundaries,
            replay_boundaries=replay_boundaries,
            capture_ephemeral_buffers=capture_ephemeral_buffers,
            scan_aes_schedules=scan_aes_schedules,
            max_trace_rows=max_trace_rows,
            skip_insns=skip_insns,
            count_insns=count_insns,
            hook_pcs=hook_pcs,
            stub_start_idx=stub_start_idx,
            stub_counts_start=stub_counts_start,
            sc_start_idx=sc_start_idx,
            jni_start_idx=jni_start_idx,
            objc_start_idx=objc_start_idx,
            lazy_start_idx=lazy_start_idx,
            thread_quantum_insns=thread_quantum_insns,
        )
        if ff_seq > 0:
            res["checkpointSeq"] = ff_seq
        if va_space_warn:
            res["vaSpaceWarning"] = va_space_warn
        if native_fallback_reason is not None:
            res["nativeAccelerated"] = False
            res["nativeFallback"] = True
            res["nativeFallbackReason"] = native_fallback_reason
        return res

    @staticmethod
    def _format_capped_obs(
        items: list[dict[str, Any]],
        start_idx: int,
        key: str,
        *,
        cap: int = 128,
    ) -> dict[str, Any]:
        sliced = list(items[start_idx:])
        total = len(sliced)
        if total > cap:
            return {
                f"{key}Total": total,
                f"{key}Truncated": True,
                key: sliced[:cap],
            }
        return {key: sliced}

    def _summarize_stub_calls(
        self,
        stub_start_idx: int,
        stub_counts_start: Counter[str] | None = None,
    ) -> tuple[list[str], dict[str, int]]:
        run_stubs = self.stub_calls[stub_start_idx:]
        unhandled_stubs = sorted({str(c["name"]) for c in run_stubs if c.get("unhandled") and c.get("name")})
        merged: Counter[str] = Counter()
        if stub_counts_start is not None:
            for nm, total_c in self._stub_call_counts.items():
                delta = int(total_c) - int(stub_counts_start.get(nm, 0))
                if delta > 0:
                    merged[nm] = delta
        detail_counts = Counter(str(c.get("name") or "?") for c in run_stubs)
        for nm, dc in detail_counts.items():
            if dc > merged.get(nm, 0):
                merged[nm] = dc
        return unhandled_stubs, dict(merged.most_common(128))

    def _run_obs_lists(
        self,
        *,
        sc_start_idx: int,
        jni_start_idx: int,
        objc_start_idx: int,
        lazy_start_idx: int,
    ) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out.update(self._format_capped_obs(self.syscalls, sc_start_idx, "syscalls"))
        out.update(self._format_capped_obs(self._jni_calls, jni_start_idx, "jniCalls"))
        out.update(self._format_capped_obs(self.objc.objc_calls, objc_start_idx, "objcCalls"))
        out.update(self._format_capped_obs(self.lazy_pages_fetched, lazy_start_idx, "lazyPagesFetched"))
        return out

    def _execute_with_hooks(
        self,
        *,
        start_pc: int,
        target_hex: str,
        initial_seq: int = 0,
        max_insns: int = 25_000_000,
        record_trace: bool = False,
        record_mem: bool = False,
        trace_mode: str = "full",
        dispatcher_pcs: list[int | str] | None = None,
        vpc_reg: str | None = None,
        vpc_bytes_len: int = 32,
        fold_loops: bool = False,
        fold_loop_keep_iters: int = 2,
        max_heatmap_edges: int = 65536,
        phase_bucket_insns: int = 1_000_000,
        record_boundaries: bool = False,
        replay_boundaries: list[dict[str, Any]] | None = None,
        capture_ephemeral_buffers: bool | None = None,
        scan_aes_schedules: bool = True,
        max_trace_rows: int = 262144,
        skip_insns: int = 0,
        count_insns: bool = False,
        hook_pcs: list[dict[str, Any]] | None = None,
        stub_start_idx: int = 0,
        stub_counts_start: Counter[str] | None = None,
        sc_start_idx: int = 0,
        jni_start_idx: int = 0,
        objc_start_idx: int = 0,
        lazy_start_idx: int = 0,
        thread_quantum_insns: int = 20_000,
    ) -> dict[str, Any]:
        mode = (trace_mode or "full").strip().lower()
        if mode not in {"full", "edge", "dispatcher", "heatmap"}:
            raise ValueError(f"trace_mode must be 'full', 'edge', 'dispatcher', or 'heatmap' (got {trace_mode!r})")
        if mode in {"edge", "dispatcher", "heatmap"} or record_mem:
            record_trace = True
        max_trace_rows = max(1, min(int(max_trace_rows), 2_000_000))
        want_ephemeral = (mode == "dispatcher") if capture_ephemeral_buffers is None else bool(capture_ephemeral_buffers)

        trace_rows: list[dict[str, Any]] = []
        hook_hits: list[dict[str, Any]] = []
        hooks: list[int] = []
        insn_count = [int(initial_seq)]
        heatmap_state: dict[str, Any] | None = None
        loop_fold_state: dict[str, Any] | None = None

        prev_rec_boundaries = self._record_boundaries
        prev_replay = self._replay_boundaries
        prev_replay_cur = self._replay_cursor
        prev_replay_stats = self._replay_stats
        prev_seq_ref = self._active_seq_ref
        prev_cap_eph = self._capture_ephemeral
        self._boundary_events = []
        self._record_boundaries = bool(record_boundaries)
        self._replay_boundaries = (
            [ev for ev in replay_boundaries if self._is_replayable_boundary_event(ev)]
            if replay_boundaries is not None
            else None
        )
        self._replay_cursor = 0
        self._replay_stats = {"matched": 0, "missed": 0, "skipped": 0}
        self._active_seq_ref = insn_count
        self._capture_ephemeral = want_ephemeral
        self.ephemeral_buffers = []

        def _reg_id(rname: str) -> int | None:
            rn = rname.strip().lower()
            if rn == "sp":
                return A.UC_ARM64_REG_SP
            if rn in ("lr", "x30"):
                return A.UC_ARM64_REG_LR
            if rn == "pc":
                return A.UC_ARM64_REG_PC
            if rn.startswith(("x", "w")) and rn[1:].isdigit():
                idx = int(rn[1:])
                if 0 <= idx <= 30:
                    return _XREGS[idx]
            return None

        if hook_pcs:
            for spec in hook_pcs[:8]:
                raw_pc = spec.get("pc")
                if raw_pc is None:
                    continue
                if isinstance(raw_pc, str) and not raw_pc.startswith(("0x", "0X")) and not raw_pc.isdigit():
                    hpc = self.resolve_symbol(raw_pc)
                else:
                    hpc = int(raw_pc, 0) if isinstance(raw_pc, str) else int(raw_pc)
                    if hpc < _IMG_BASE and self.image_slide:
                        hpc += self.image_slide
                max_h = max(1, min(int(spec.get("max_hits", 16)), 128))
                reg_names = [str(r).lower() for r in (spec.get("regs") or ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "sp", "lr"])]
                derefs = list(spec.get("deref") or [])[:6]
                label = str(spec.get("label") or raw_pc)
                hit_ctr = [0]

                def _make_bp(
                    _hpc: int = hpc,
                    _label: str = label,
                    _max_h: int = max_h,
                    _regs: list[str] = reg_names,
                    _derefs: list[dict[str, Any]] = derefs,
                    _ctr: list[int] = hit_ctr,
                ) -> Callable[..., None]:
                    def _on_bp(uc_b: Uc, pc_b: int, _sz: int, _u: Any) -> None:
                        if _ctr[0] >= _max_h:
                            return
                        _ctr[0] += 1
                        reg_vals: dict[str, str] = {}
                        for rn in _regs:
                            rid = _reg_id(rn)
                            if rid is not None:
                                v = int(uc_b.reg_read(rid))
                                if rn.startswith("w"):
                                    v &= 0xFFFFFFFF
                                reg_vals[rn] = hex(v)
                        deref_out: list[dict[str, Any]] = []
                        for d in _derefs:
                            dr = str(d.get("reg") or "").lower()
                            rid = _reg_id(dr)
                            dsz = max(1, min(int(d.get("size", 64)), 4096))
                            doff = int(d.get("offset", 0))
                            if rid is None:
                                continue
                            ptr = (int(uc_b.reg_read(rid)) + doff) & 0xFFFFFFFFFFFFFFFF
                            try:
                                raw_b = bytes(uc_b.mem_read(ptr, dsz))
                                asc = "".join(chr(b) if 32 <= b < 127 else "." for b in raw_b[:256])
                                deref_out.append({
                                    "reg": dr,
                                    "addr": hex(ptr),
                                    "region": self._classify_addr_region(ptr),
                                    "size": len(raw_b),
                                    "hex": raw_b.hex(),
                                    "asciiPreview": asc,
                                })
                            except Exception as exc:
                                deref_out.append({"reg": dr, "addr": hex(ptr), "error": str(exc)})
                        entry: dict[str, Any] = {
                            "label": _label,
                            "hit": _ctr[0],
                            "pc": hex(pc_b),
                            "fileVa": hex(pc_b - self.image_slide) if self.image_slide and pc_b >= self.image_slide else hex(pc_b),
                            "regs": reg_vals,
                        }
                        if deref_out:
                            entry["deref"] = deref_out
                        hook_hits.append(entry)
                    return _on_bp

                hooks.append(self.uc.hook_add(UC_HOOK_CODE, _make_bp(), begin=hpc, end=hpc))

        if record_trace and mode == "heatmap":
            hm_cap = max(256, min(int(max_heatmap_edges), 262144))
            bucket_span = max(1000, int(phase_bucket_insns))
            prev_block_end_h: list[int | None] = [None]
            edge_tbl: dict[tuple[int, int], list[int]] = {}
            block_hits: dict[int, int] = {}
            hm_meta = {"transitions": 0, "overflow": 0, "bucket_span": bucket_span}
            buckets: list[tuple[int, int, set[int]]] = []
            cur_bucket_idx = [-1]

            def _on_heatmap_block(_uc: Uc, pc: int, size: int, _u: Any) -> None:
                if _STUB_BASE <= pc < _STUB_BASE + _STUB_SIZE:
                    return
                block_insns = max(1, size // 4)
                seq = insn_count[0]
                insn_count[0] = seq + block_insns
                prev_end = prev_block_end_h[0]
                prev_block_end_h[0] = pc + size
                if seq < skip_insns:
                    return
                if pc in block_hits:
                    block_hits[pc] += 1
                elif len(block_hits) < hm_cap:
                    block_hits[pc] = 1
                b_idx = (seq - skip_insns) // bucket_span
                if b_idx != cur_bucket_idx[0] and len(buckets) < 512:
                    cur_bucket_idx[0] = b_idx
                    buckets.append((seq, seq + block_insns, {pc}))
                elif buckets:
                    b_s, _b_e, b_set = buckets[-1]
                    if len(b_set) < 4096:
                        b_set.add(pc)
                    buckets[-1] = (b_s, seq + block_insns, b_set)
                if prev_end is not None and prev_end != pc:
                    hm_meta["transitions"] += 1
                    ek = (prev_end - 4, pc)
                    rec_e = edge_tbl.get(ek)
                    if rec_e is not None:
                        rec_e[0] += 1
                        rec_e[2] = seq
                    elif len(edge_tbl) < hm_cap:
                        edge_tbl[ek] = [1, seq, seq]
                    else:
                        hm_meta["overflow"] += 1

            hooks.append(self.uc.hook_add(UC_HOOK_BLOCK, _on_heatmap_block))
            heatmap_state = {
                "edge_tbl": edge_tbl,
                "block_hits": block_hits,
                "buckets": buckets,
                "meta": hm_meta,
            }
        elif record_trace and mode == "edge":
            prev_block_end: list[int | None] = [None]
            edge_idx = [0]

            def _on_edge_block(_uc: Uc, pc: int, size: int, _u: Any) -> None:
                if _STUB_BASE <= pc < _STUB_BASE + _STUB_SIZE:
                    return
                block_insns = max(1, size // 4)
                seq = insn_count[0]
                insn_count[0] = seq + block_insns
                prev_end = prev_block_end[0]
                prev_block_end[0] = pc + size
                if prev_end is not None and prev_end != pc and seq >= skip_insns and len(trace_rows) < max_trace_rows:
                    from_pc = prev_end - 4
                    e_i = edge_idx[0]
                    edge_idx[0] = e_i + 1
                    trace_rows.append({
                        "seq": seq,
                        "edgeIndex": e_i,
                        "from": hex(from_pc),
                        "to": hex(pc),
                        "addr": hex(pc),
                        "blockSize": int(size),
                        "blockInsns": block_insns,
                        "text": "",
                    })

            hooks.append(self.uc.hook_add(UC_HOOK_BLOCK, _on_edge_block))
        elif record_trace and mode == "dispatcher":
            resolved_dpcs: list[int] = []
            for raw_dpc in (dispatcher_pcs or [])[:16]:
                if isinstance(raw_dpc, str) and not raw_dpc.startswith(("0x", "0X")) and not raw_dpc.isdigit():
                    dva = self.resolve_symbol(raw_dpc)
                else:
                    dva = int(raw_dpc, 0) if isinstance(raw_dpc, str) else int(raw_dpc)
                    if dva < _IMG_BASE and self.image_slide:
                        dva += self.image_slide
                if dva not in resolved_dpcs:
                    resolved_dpcs.append(dva)
            if not resolved_dpcs:
                resolved_dpcs = self._auto_discover_dispatcher_pcs()
            if not resolved_dpcs:
                raise ValueError("trace_mode='dispatcher' could not auto-discover any dispatcher; pass dispatcher_pcs explicitly")

            explicit_vpc_idx: int | None = None
            if vpc_reg:
                rn = vpc_reg.strip().lower()
                if rn.startswith(("x", "w")) and rn[1:].isdigit():
                    idx_v = int(rn[1:])
                    if 0 <= idx_v <= 28:
                        explicit_vpc_idx = idx_v
            v_bytes_len = max(8, min(int(vpc_bytes_len), 64))

            # Block counter keeps accurate instruction seq with minimal overhead.
            def _on_disp_block(_uc: Uc, pc: int, size: int, _u: Any) -> None:
                if _STUB_BASE <= pc < _STUB_BASE + _STUB_SIZE:
                    return
                insn_count[0] += max(1, size // 4)

            hooks.append(self.uc.hook_add(UC_HOOK_BLOCK, _on_disp_block))

            keep_iters = max(1, min(int(fold_loop_keep_iters), 16))
            max_period = 64
            recent_sigs: list[tuple[str, str]] = []
            folded_loops: list[dict[str, Any]] = []
            fold_totals = {"iters": 0, "suppressed": 0}
            active_loop: list[dict[str, Any] | None] = [None]
            if fold_loops:
                loop_fold_state = {
                    "keep_iters": keep_iters,
                    "active_loop": active_loop,
                    "folded_loops": folded_loops,
                    "totals": fold_totals,
                }

            def _flush_active_loop() -> None:
                al = active_loop[0]
                if al is None:
                    return
                active_loop[0] = None
                iters_f = int(al["iters_folded"])
                if iters_f > 0:
                    fold_totals["iters"] += iters_f
                    fold_totals["suppressed"] += int(al["suppressed_rows"])
                    folded_loops.append({
                        "startVpc": al["pattern"][0][0],
                        "period": al["period"],
                        "keptPrefixIters": keep_iters,
                        "foldedIterations": iters_f,
                        "suppressedRows": int(al["suppressed_rows"]),
                        "firstFoldedSeq": al["first_seq"],
                        "lastFoldedSeq": al["last_seq"],
                    })
                    last_rows = al["last_iter_rows"]
                    if last_rows:
                        last_rows[0]["foldedPrecedingIters"] = iters_f
                        for lr_row in last_rows:
                            if len(trace_rows) < max_trace_rows:
                                lr_row["dispatchIndex"] = len(trace_rows)
                                trace_rows.append(lr_row)
                for pr_row in al["partial_rows"]:
                    if len(trace_rows) < max_trace_rows:
                        pr_row["dispatchIndex"] = len(trace_rows)
                        trace_rows.append(pr_row)

            def _append_disp_row(row_d: dict[str, Any]) -> None:
                if not fold_loops:
                    if len(trace_rows) < max_trace_rows:
                        row_d["dispatchIndex"] = len(trace_rows)
                        trace_rows.append(row_d)
                    return
                sig = (str(row_d.get("vpcAddr") or row_d["dispatchPc"]), str(row_d["handlerPc"]))
                al = active_loop[0]
                if al is not None:
                    pat = al["pattern"]
                    pos = al["pos"]
                    if sig == pat[pos]:
                        al["partial_rows"].append(row_d)
                        pos += 1
                        if pos == al["period"]:
                            al["pos"] = 0
                            al["iters_folded"] += 1
                            al["suppressed_rows"] += al["period"]
                            al["last_seq"] = row_d["seq"]
                            al["last_iter_rows"] = al["partial_rows"]
                            al["partial_rows"] = []
                        else:
                            al["pos"] = pos
                        return
                    _flush_active_loop()
                    recent_sigs.clear()

                if len(trace_rows) < max_trace_rows:
                    row_d["dispatchIndex"] = len(trace_rows)
                    trace_rows.append(row_d)
                recent_sigs.append(sig)
                if len(recent_sigs) > max_period * (keep_iters + 1):
                    del recent_sigs[:-max_period * (keep_iters + 1)]
                n_s = len(recent_sigs)
                for p in range(1, min(max_period, n_s // keep_iters) + 1):
                    if recent_sigs[n_s - 1] != recent_sigs[n_s - 1 - p]:
                        continue
                    tail_p = recent_sigs[n_s - p:n_s]
                    if all(
                        recent_sigs[n_s - (k + 1) * p:n_s - k * p] == tail_p
                        for k in range(1, keep_iters)
                    ):
                        active_loop[0] = {
                            "pattern": tuple(tail_p),
                            "period": p,
                            "pos": 0,
                            "iters_folded": 0,
                            "suppressed_rows": 0,
                            "first_seq": row_d["seq"],
                            "last_seq": row_d["seq"],
                            "last_iter_rows": [],
                            "partial_rows": [],
                        }
                        break

            if loop_fold_state is not None:
                loop_fold_state["flush"] = _flush_active_loop

            for dpc in resolved_dpcs:
                tgt_reg = self._decode_branch_target_reg(dpc)
                hint_idx, hint_pre_delta = self._infer_pre_dispatch_vpc_hint(dpc)
                use_vpc_idx = explicit_vpc_idx if explicit_vpc_idx is not None else hint_idx
                use_pre_delta = 0 if (explicit_vpc_idx is not None and explicit_vpc_idx != hint_idx) else hint_pre_delta

                def _make_disp_hook(
                    _dpc: int = dpc,
                    _tgt_reg: int | None = tgt_reg,
                    _vpc_idx: int | None = use_vpc_idx,
                    _pre_delta: int = use_pre_delta,
                ) -> Callable[..., None]:
                    dpc_hex = hex(_dpc)

                    def _on_disp(uc_d: Uc, _pc: int, _sz: int, _u: Any) -> None:
                        seq = insn_count[0]
                        if seq < skip_insns:
                            return
                        if not fold_loops and len(trace_rows) >= max_trace_rows:
                            return
                        raw_regs = [int(uc_d.reg_read(rc)) for rc in _XREGS]
                        regs_list = [hex(v) for v in raw_regs]
                        sp_val = hex(int(uc_d.reg_read(A.UC_ARM64_REG_SP)))
                        h_pc = int(uc_d.reg_read(_tgt_reg)) if _tgt_reg is not None else _dpc
                        h_hex = hex(h_pc)
                        row_d: dict[str, Any] = {
                            "seq": seq,
                            "dispatchIndex": len(trace_rows),
                            "dispatchPc": dpc_hex,
                            "from": dpc_hex,
                            "to": h_hex,
                            "handlerPc": h_hex,
                            "addr": h_hex,
                            "text": "",
                            "sp": sp_val,
                            "regs": regs_list,
                        }
                        if _vpc_idx is not None:
                            v_ptr = raw_regs[_vpc_idx]
                            word_va = v_ptr - _pre_delta if (v_ptr >= _pre_delta + 0x10000) else v_ptr
                            if word_va >= 0x10000:
                                try:
                                    v_raw = bytes(uc_d.mem_read(word_va, v_bytes_len))
                                    row_d["vpcReg"] = f"x{_vpc_idx}"
                                    row_d["vpcAddr"] = hex(word_va)
                                    row_d["vpcPreDelta"] = _pre_delta
                                    row_d["vpcBytesHex"] = v_raw.hex()
                                except Exception:
                                    pass
                        _append_disp_row(row_d)
                    return _on_disp

                hooks.append(self.uc.hook_add(UC_HOOK_CODE, _make_disp_hook(), begin=dpc, end=dpc))
        elif record_trace:
            dis_cache = self._disasm_cache
            active_row_flag = [False]
            self._active_trace_rows = trace_rows
            self._active_max_trace_rows = max_trace_rows

            def _on_insn(uc: Uc, pc: int, size: int, _u: Any) -> None:
                if _STUB_BASE <= pc < _STUB_BASE + _STUB_SIZE:
                    active_row_flag[0] = False
                    return
                seq = insn_count[0]
                insn_count[0] = seq + 1
                if seq < skip_insns or len(trace_rows) >= max_trace_rows:
                    active_row_flag[0] = False
                    return
                text = dis_cache.get(pc)
                if text is None:
                    raw = bytes(uc.mem_read(pc, 4))
                    dis = list(self.md.disasm(raw, pc))
                    text = f"{dis[0].mnemonic} {dis[0].op_str}".strip() if dis else f".word {struct.unpack('<I', raw)[0]:#x}"
                    if len(dis_cache) < 262144:
                        dis_cache[pc] = text
                trace_rows.append({
                    "seq": seq,
                    "addr": hex(pc),
                    "text": text,
                    "sp": hex(uc.reg_read(A.UC_ARM64_REG_SP)),
                })
                active_row_flag[0] = True

            hooks.append(self.uc.hook_add(UC_HOOK_CODE, _on_insn))

            if record_mem:
                def _on_mem(uc: Uc, access: int, maddr: int, msize: int, value: int, _u: Any) -> None:
                    if not active_row_flag[0] or not trace_rows:
                        return
                    row = trace_rows[-1]
                    mem_list = row.setdefault("mem", [])
                    if len(mem_list) >= 4:
                        return
                    is_write = access == UC_MEM_WRITE
                    val_hex_full: str | None = None
                    if not is_write:
                        try:
                            raw_v = bytes(uc.mem_read(maddr, min(msize, 16)))
                            val_int = int.from_bytes(raw_v[:min(len(raw_v), 8)], "little")
                            if msize > 8:
                                val_hex_full = raw_v.hex()
                        except Exception:
                            val_int = 0
                    else:
                        val_int = value & ((1 << (min(msize, 8) * 8)) - 1)
                        if msize > 8:
                            try:
                                val_hex_full = bytes(uc.mem_read(maddr, min(msize, 16))).hex()
                            except Exception:
                                pass
                    m_rec: dict[str, Any] = {
                        "op": "w" if is_write else "r",
                        "addr": hex(maddr),
                        "size": int(msize),
                        "val": hex(val_int),
                    }
                    if val_hex_full:
                        m_rec["valHex"] = val_hex_full
                    mem_list.append(m_rec)

                hooks.append(self.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, _on_mem))
        elif count_insns:
            def _on_block(_uc: Uc, pc: int, size: int, _u: Any) -> None:
                if _STUB_BASE <= pc < _STUB_BASE + _STUB_SIZE:
                    return
                insn_count[0] += max(1, size // 4)

            hooks.append(self.uc.hook_add(UC_HOOK_BLOCK, _on_block))

        emu_err_msg: str | None = None
        crash_diag: dict[str, Any] | None = None
        py_threading_report: dict[str, Any] | None = None
        self._last_mem_fault = None
        if stub_counts_start is None:
            stub_counts_start = Counter(self._stub_call_counts)
        self.pthreads.reset_run_state()
        if hooks:
            self._flush_tb_cache()
        try:
            self._emu_start_pac_safe(start_pc, _SENTINEL, count=max_insns)
            if self.pthreads._py_active:
                py_threading_report = self.pthreads.run_python_scheduler_loop(
                    max_insns=max_insns,
                    quantum_insns=thread_quantum_insns,
                )
        except UcError as exc:
            emu_err_msg = str(exc)
            crash_pc = int(self.uc.reg_read(A.UC_ARM64_REG_PC))
            crash_fva = crash_pc - self.image_slide if (self.image_slide and crash_pc >= self.image_slide) else crash_pc
            crash_insn = ""
            try:
                raw_c = bytes(self.uc.mem_read(crash_pc, 4))
                dis_c = list(self.md.disasm(raw_c, crash_pc))
                crash_insn = f"{dis_c[0].mnemonic} {dis_c[0].op_str}".strip() if dis_c else raw_c.hex()
            except Exception:
                crash_insn = "<unreadable>"
            crash_diag = {
                "error": emu_err_msg,
                "crashPc": hex(crash_pc),
                "crashFileVa": hex(crash_fva),
                "crashInsn": crash_insn,
                "lr": hex(int(self.uc.reg_read(A.UC_ARM64_REG_LR))),
                "sp": hex(int(self.uc.reg_read(A.UC_ARM64_REG_SP))),
                **(dict(self._last_mem_fault) if self._last_mem_fault is not None else {}),
                "regs": {f"x{ri}": hex(int(self.uc.reg_read(_XREGS[ri]))) for ri in range(16)},
                "lastTraceTail": [
                    {k: v for k, v in r.items() if k in {"seq", "addr", "text", "from", "to", "stub"}}
                    for r in trace_rows[-8:]
                ],
            }
        finally:
            if loop_fold_state is not None and "flush" in loop_fold_state:
                loop_fold_state["flush"]()
            for h in hooks:
                self.uc.hook_del(h)
            if hooks:
                self._flush_tb_cache()
            replay_summary = dict(self._replay_stats) if self._replay_boundaries is not None else None
            self._record_boundaries = prev_rec_boundaries
            self._replay_boundaries = prev_replay
            self._replay_cursor = prev_replay_cur
            self._replay_stats = prev_replay_stats
            self._active_seq_ref = prev_seq_ref
            self._capture_ephemeral = prev_cap_eph
            self._active_trace_rows = None

        # Scan active heap & stack for live AES-128/192/256, SM4, and ChaCha20 schedules
        end_pc = int(self.uc.reg_read(A.UC_ARM64_REG_PC))
        completed = (
            (emu_err_msg is None)
            and (
                bool(py_threading_report.get("completed", False))
                if py_threading_report is not None
                else (end_pc == _SENTINEL)
            )
        )
        live_scheds = self.scan_live_aes_schedules() if scan_aes_schedules else list(self.aes_schedules_captured)

        unhandled_stubs, stub_summary = self._summarize_stub_calls(stub_start_idx, stub_counts_start)
        run_syscalls = self.syscalls[sc_start_idx:]
        unhandled_sc = next((s for s in run_syscalls if s.get("unhandled")), None)
        pdir_opt = self.patch_overlay.patch_dir if self.patch_overlay else None

        actionable_err: dict[str, Any] | None = None
        if emu_err_msg:
            cat = "unmapped_memory" if "UNMAPPED" in emu_err_msg.upper() else "emulation_error"
            actionable_err = build_actionable_error(cat, emu_err_msg, patch_dir=pdir_opt, extra=crash_diag)
        elif unhandled_stubs:
            actionable_err = build_actionable_error(
                "unhandled_stub",
                f"Encountered {len(unhandled_stubs)} unhandled external stub(s): {', '.join(unhandled_stubs[:8])}",
                symbol=unhandled_stubs[0],
                patch_dir=pdir_opt,
                extra={"unhandledStubs": unhandled_stubs},
            )
        elif unhandled_sc is not None:
            actionable_err = build_actionable_error(
                "unhandled_syscall",
                f"Encountered unhandled {unhandled_sc.get('abi', 'linux')} syscall #{unhandled_sc.get('nr')} ({unhandled_sc.get('name')})",
                syscall_nr=int(unhandled_sc.get("nr", 0)),
                abi=str(unhandled_sc.get("abi") or "linux"),
                patch_dir=pdir_opt,
            )

        out: dict[str, Any] = {
            "target": target_hex,
            "returnX0": int(self.uc.reg_read(A.UC_ARM64_REG_X0)),
            "completed": completed,
            "endPc": hex(end_pc),
            "stopReason": (
                "uc_error"
                if emu_err_msg
                else (
                    "returned"
                    if completed
                    else (
                        str(py_threading_report.get("stopReason") or "max_insns_reached")
                        if py_threading_report is not None
                        else "max_insns_reached"
                    )
                )
            ),
            **({"error": emu_err_msg, "crashDiagnostics": crash_diag} if emu_err_msg else {}),
            **({"actionableError": actionable_err} if actionable_err is not None else {}),
            **(
                {
                    "threading": {
                        "engine": "python-cooperative-scheduler",
                        "quantumInsns": int(thread_quantum_insns),
                        **py_threading_report,
                    },
                    "threadEvents": list(self.pthreads.events),
                }
                if py_threading_report is not None
                else {}
            ),
            "traceMode": mode if record_trace else "none",
            "executedInsns": insn_count[0] if (record_trace or count_insns) else None,
            **(
                {
                    "executedInsnsAccuracy": "block-hook-lower-bound (QEMU TCG chains tight direct loops; all indirect/VMP branches are captured)"
                }
                if (record_trace and mode in {"edge", "dispatcher", "heatmap"}) or (not record_trace and count_insns)
                else {}
            ),
            "memoryMap": self.memory_map_summary(),
            **self._run_obs_lists(
                sc_start_idx=sc_start_idx,
                jni_start_idx=jni_start_idx,
                objc_start_idx=objc_start_idx,
                lazy_start_idx=lazy_start_idx,
            ),
            "unhandledStubs": unhandled_stubs,
            "stubCallsSummary": stub_summary,
            **({"patchErrors": list(self.patch_errors)} if self.patch_errors else {}),
            **({"registeredNatives": list(self.registered_natives)} if self.registered_natives else {}),
            "aesSchedules": live_scheds,
            "traceRows": trace_rows,
        }
        if heatmap_state is not None:
            edge_tbl = heatmap_state["edge_tbl"]
            block_hits = heatmap_state["block_hits"]
            buckets = heatmap_state["buckets"]
            hm_meta = heatmap_state["meta"]
            slide = self.image_slide

            def _fva(v: int) -> str:
                return hex(v - slide) if (slide and v >= slide) else hex(v)

            sorted_edges = sorted(edge_tbl.items(), key=lambda kv: (-kv[1][0], kv[1][1]))
            top_edges = [
                {
                    "from": hex(fk),
                    "to": hex(tk),
                    "fromFileVa": _fva(fk),
                    "toFileVa": _fva(tk),
                    "hits": vals[0],
                    "firstSeq": vals[1],
                    "lastSeq": vals[2],
                }
                for (fk, tk), vals in sorted_edges[:64]
            ]
            by_src: dict[int, list[tuple[int, int, int, int]]] = {}
            for (fk, tk), vals in edge_tbl.items():
                by_src.setdefault(fk, []).append((tk, vals[0], vals[1], vals[2]))
            disp_cands: list[dict[str, Any]] = []
            for src_pc, tgts in by_src.items():
                out_deg = len(tgts)
                if out_deg < 2:
                    continue
                is_indirect_br = False
                if out_deg == 2:
                    try:
                        raw_br = bytes(self.uc.mem_read(src_pc, 4))
                        dis_br = list(self.md.disasm(raw_br, src_pc))
                        if dis_br and dis_br[0].mnemonic.lower() in {"br", "braa", "braaz", "brab", "brabz"}:
                            is_indirect_br = True
                    except Exception:
                        pass
                if out_deg >= 3 or is_indirect_br:
                    tot_h = sum(t[1] for t in tgts)
                    disp_cands.append({
                        "pc": hex(src_pc),
                        "fileVa": _fva(src_pc),
                        "kind": "centralized-dispatcher" if out_deg >= 3 else "threaded-indirect-br",
                        "outDegree": out_deg,
                        "totalHits": tot_h,
                        "firstSeq": min(t[2] for t in tgts),
                        "lastSeq": max(t[3] for t in tgts),
                        "sampleTargets": [hex(t[0]) for t in sorted(tgts, key=lambda x: -x[1])[:8]],
                    })
            disp_cands.sort(key=lambda d: (-d["totalHits"] * d["outDegree"], -d["outDegree"]))

            phases: list[dict[str, Any]] = []
            for b_s, b_e, b_set in buckets:
                if not phases:
                    phases.append({
                        "startSeq": b_s,
                        "endSeq": b_e,
                        "_blocks": set(b_set),
                        "_last_bucket": set(b_set),
                        "jaccardFromPrev": None,
                    })
                    continue
                prev_b = phases[-1]["_last_bucket"]
                union_sz = len(prev_b | b_set)
                jac = (len(prev_b & b_set) / union_sz) if union_sz else 1.0
                if jac < 0.35:
                    phases.append({
                        "startSeq": b_s,
                        "endSeq": b_e,
                        "_blocks": set(b_set),
                        "_last_bucket": set(b_set),
                        "jaccardFromPrev": round(jac, 3),
                    })
                else:
                    phases[-1]["endSeq"] = b_e
                    phases[-1]["_blocks"].update(b_set)
                    phases[-1]["_last_bucket"] = set(b_set)

            exec_phases = []
            for idx_p, ph in enumerate(phases[:64]):
                blks = ph["_blocks"]
                hot_b = sorted(blks, key=lambda b: -block_hits.get(b, 0))[:6]
                exec_phases.append({
                    "phaseIndex": idx_p,
                    "startSeq": ph["startSeq"],
                    "endSeq": ph["endSeq"],
                    "uniqueBlocks": len(blks),
                    "jaccardFromPrev": ph["jaccardFromPrev"],
                    "sampleHotBlocks": [{"va": hex(b), "fileVa": _fva(b), "hits": block_hits.get(b, 0)} for b in hot_b],
                })

            out["heatmap"] = {
                "uniqueEdges": len(edge_tbl),
                "uniqueBlocks": len(block_hits),
                "totalEdgeTransitions": hm_meta["transitions"],
                "edgeTableOverflow": hm_meta["overflow"],
                "phaseBucketInsns": hm_meta["bucket_span"],
                "topEdges": top_edges,
                "topDispatchers": disp_cands[:16],
                "executionPhases": exec_phases,
            }
        if loop_fold_state is not None:
            out["loopFolding"] = {
                "enabled": True,
                "keepIters": loop_fold_state["keep_iters"],
                "foldedLoopsCount": len(loop_fold_state["folded_loops"]),
                "totalFoldedIterations": loop_fold_state["totals"]["iters"],
                "suppressedRows": loop_fold_state["totals"]["suppressed"],
                "loops": loop_fold_state["folded_loops"][:32],
            }
        if record_boundaries:
            out["boundaries"] = list(self._boundary_events)
        if replay_summary is not None:
            out["boundaryReplay"] = replay_summary
        if self.ephemeral_buffers:
            out["ephemeralBuffers"] = [
                {k: v for k, v in b.items() if k != "_raw"}
                for b in self.ephemeral_buffers
            ]
        if hook_pcs:
            out["hookHits"] = hook_hits
        return out

    def scan_live_aes_schedules(self) -> list[dict[str, Any]]:
        found = list(self.aes_schedules_captured)
        seen = {(h.get("algo", "AES"), h["keyHex"]) for h in found}

        def _collect(buf: bytes, base: int, source: str, *, unaligned: bool = False) -> None:
            for h in scan_buffer_crypto_schedules(buf, base, scan_unaligned=unaligned):
                sig = (h.get("algo", "AES"), h["keyHex"])
                if sig not in seen:
                    seen.add(sig)
                    found.append({
                        **h,
                        "region": self._classify_addr_region(int(h["addr"], 16)),
                        "source": source,
                    })

        # 1. Scan active heap
        used = self._heap_cursor - _HEAP_BASE
        if used >= 64:
            heap_bytes = bytes(self.uc.mem_read(_HEAP_BASE, min(used, 4 * 1024 * 1024)))
            _collect(heap_bytes, _HEAP_BASE, "live-heap-scan", unaligned=(len(heap_bytes) <= 262144))
        # 2. Scan active stack frame window (catches stack-allocated transient key schedules, incl. unaligned)
        stack_top = _STACK_BASE + _STACK_SIZE
        stack_lo = max(_STACK_BASE, stack_top - 0x20000)
        stack_bytes = bytes(self.uc.mem_read(stack_lo, stack_top - stack_lo))
        _collect(stack_bytes, stack_lo, "live-stack-scan", unaligned=True)
        # Also scan active bundle stack if SP points outside the synthetic stack region
        try:
            cur_sp = int(self.uc.reg_read(A.UC_ARM64_REG_SP))
            if not (_STACK_BASE <= cur_sp <= stack_top):
                sp_reg = self._find_mapped_region(cur_sp)
                if sp_reg is not None:
                    r_lo, r_sz = sp_reg
                    scan_lo = max(r_lo, _align_down(cur_sp - 0x20000))
                    scan_hi = min(r_lo + r_sz, _align_up(cur_sp + 0x20000))
                    if scan_hi > scan_lo:
                        b_stack = bytes(self.uc.mem_read(scan_lo, min(scan_hi - scan_lo, 0x40000)))
                        _collect(b_stack, scan_lo, "live-bundle-stack-scan", unaligned=True)
        except Exception:
            pass
        return found

    def trace_dispatch(
        self,
        target: str | int,
        args: list[int] | tuple[int, ...] = (),
        *,
        dispatch_pc: int | str,
        opcode_inject_pc: int | str | None = None,
        target_reg: str | None = None,
        opcode_reg: str | None = None,
        max_insns: int = 5_000_000,
        max_events: int = 4096,
        probe_opcodes: bool = False,
        probe_range: int = 256,
        probe_steps: int = 40,
    ) -> dict[str, Any]:
        """Observe dynamic VMP dispatch hits at `dispatch_pc` using targeted zero-overhead PC hooks
        and optionally snapshot CPU state at `opcode_inject_pc` (auto-backtracked before table lookup)
        to actively probe `0..probe_range-1` opcodes -> exact handler targets.
        """
        entry_addr = self.resolve_symbol(target)
        disp_va = int(dispatch_pc, 0) if isinstance(dispatch_pc, str) else int(dispatch_pc)
        if disp_va < _IMG_BASE and self.image_slide:
            disp_va += self.image_slide

        def _reg_const(name: str | None) -> int | None:
            if not name:
                return None
            n = name.strip().lower()
            if n.startswith(("x", "w")) and n[1:].isdigit():
                idx = int(n[1:])
                if 0 <= idx <= 30:
                    return _XREGS[idx]
            return None

        tgt_rc = _reg_const(target_reg)
        op_rc = _reg_const(opcode_reg)

        # Resolve (inject_va, branch_va):
        # - If dispatch_pc is already a `br`/`braa`/`ret`, branch_va = dispatch_pc and inject_va backtracks
        #   up to 6 instructions to the prelude instruction that first reads `opcode_reg`.
        # - If dispatch_pc is the `ldr`/prelude before `br`, inject_va = dispatch_pc and branch_va scans
        #   forward up to 8 instructions for the `br`/`braa`/`ret`.
        branch_va = disp_va
        branch_tgt_rc = tgt_rc or self._decode_branch_target_reg(branch_va)
        if branch_tgt_rc is None:
            for step_f in range(4, 36, 4):
                cand_rc = self._decode_branch_target_reg(disp_va + step_f)
                if cand_rc is not None:
                    branch_va = disp_va + step_f
                    branch_tgt_rc = cand_rc
                    break

        if opcode_inject_pc is not None:
            inject_va = int(opcode_inject_pc, 0) if isinstance(opcode_inject_pc, str) else int(opcode_inject_pc)
            if inject_va < _IMG_BASE and self.image_slide:
                inject_va += self.image_slide
        elif branch_va != disp_va:
            inject_va = disp_va
        else:
            inject_va = disp_va
            if opcode_reg:
                op_num = opcode_reg.strip().lower().lstrip("xw")
                op_re = re.compile(rf"\b[xw]{re.escape(op_num)}\b")
                _NON_DST_MNEMS = {"str", "strb", "strh", "stur", "stp", "st1", "st2", "st3", "st4", "cmp", "cmn", "tst", "cbz", "cbnz", "tbz", "tbnz"}
                try:
                    lo_scan = max(0, branch_va - 24)
                    raw_pre = bytes(self.uc.mem_read(lo_scan, branch_va - lo_scan))
                    pre_ins = list(self.md.disasm(raw_pre, lo_scan))
                    for ins in reversed(pre_ins):
                        mn = ins.mnemonic.lower()
                        if mn in {"b", "br", "ret", "bl", "blr"} or mn.startswith("b."):
                            break
                        ops_l = ins.op_str.lower()
                        parts = ops_l.split(",", 1)
                        if mn in _NON_DST_MNEMS:
                            writes_op = False
                            reads_op = bool(op_re.search(ops_l))
                        else:
                            writes_op = bool(op_re.search(parts[0]))
                            reads_op = bool(op_re.search(parts[1])) if len(parts) > 1 else False
                        if writes_op and not reads_op:
                            # Pure producer of opcode_reg (e.g. `ldrb w8, [x20]` or `mov x8, x0`):
                            # stop BEFORE it so injecting opcode_reg isn't immediately clobbered!
                            break
                        if reads_op:
                            inject_va = ins.address
                except Exception:
                    pass

        entry_addr = self._setup_call_frame(target, args)

        events: list[dict[str, Any]] = []
        handler_counts: dict[str, int] = {}
        opcode_to_handler: dict[str, str] = {}
        snapshot_ctx: list[Any] = []
        snapshot_stack: list[tuple[int, bytes]] = []
        last_inject_opcode: list[int | None] = [None]

        def _capture_snapshot(uc: Uc) -> None:
            snapshot_ctx.append(uc.context_save())
            sp_hit = int(uc.reg_read(A.UC_ARM64_REG_SP))
            st_lo = max(_STACK_BASE, _align_down(sp_hit - 0x4000))
            st_hi = min(_STACK_BASE + _STACK_SIZE, st_lo + 0x10000)
            if st_hi > st_lo:
                snapshot_stack.append((st_lo, bytes(uc.mem_read(st_lo, st_hi - st_lo))))

        def _on_inject(uc: Uc, _pc: int, _sz: int, _u: Any) -> None:
            if op_rc is not None:
                last_inject_opcode[0] = int(uc.reg_read(op_rc)) & 0xFFFF
            if probe_opcodes and not snapshot_ctx:
                _capture_snapshot(uc)

        def _on_branch(uc: Uc, pc: int, _sz: int, _u: Any) -> None:
            if probe_opcodes and inject_va == branch_va and not snapshot_ctx:
                _capture_snapshot(uc)
            h_pc = int(uc.reg_read(branch_tgt_rc)) if branch_tgt_rc is not None else pc
            h_hex = hex(h_pc)
            handler_counts[h_hex] = handler_counts.get(h_hex, 0) + 1
            op_val = last_inject_opcode[0] if (inject_va != branch_va and last_inject_opcode[0] is not None) else (
                (int(uc.reg_read(op_rc)) & 0xFFFF) if op_rc is not None else None
            )
            if op_val is not None:
                opcode_to_handler[str(op_val)] = h_hex
            if len(events) < max_events:
                ev: dict[str, Any] = {"hit": len(events), "pc": hex(pc), "handlerPc": h_hex}
                if op_val is not None:
                    ev["opcode"] = op_val
                if tgt_rc is not None:
                    ev["targetRegVal"] = hex(int(uc.reg_read(tgt_rc)))
                events.append(ev)

        active_hooks: list[int] = []
        if inject_va != branch_va:
            active_hooks.append(self.uc.hook_add(UC_HOOK_CODE, _on_inject, begin=inject_va, end=inject_va))
        active_hooks.append(self.uc.hook_add(UC_HOOK_CODE, _on_branch, begin=branch_va, end=branch_va))
        self._last_mem_fault = None
        lazy_start_idx = len(self.lazy_pages_fetched)
        emu_err_msg: str | None = None
        crash_diag: dict[str, Any] | None = None
        try:
            self._emu_start_pac_safe(entry_addr, _SENTINEL, count=max_insns)
        except UcError as exc:
            emu_err_msg = str(exc)
            crash_pc = int(self.uc.reg_read(A.UC_ARM64_REG_PC))
            crash_fva = crash_pc - self.image_slide if (self.image_slide and crash_pc >= self.image_slide) else crash_pc
            crash_insn = ""
            try:
                raw_c = bytes(self.uc.mem_read(crash_pc, 4))
                dis_c = list(self.md.disasm(raw_c, crash_pc))
                crash_insn = f"{dis_c[0].mnemonic} {dis_c[0].op_str}".strip() if dis_c else raw_c.hex()
            except Exception:
                crash_insn = "<unreadable>"
            crash_diag = {
                "error": emu_err_msg,
                "crashPc": hex(crash_pc),
                "crashFileVa": hex(crash_fva),
                "crashInsn": crash_insn,
                "lr": hex(int(self.uc.reg_read(A.UC_ARM64_REG_LR))),
                "sp": hex(int(self.uc.reg_read(A.UC_ARM64_REG_SP))),
                **(dict(self._last_mem_fault) if self._last_mem_fault is not None else {}),
                "regs": {f"x{ri}": hex(int(self.uc.reg_read(_XREGS[ri]))) for ri in range(16)},
            }
        finally:
            for h in active_hooks:
                self.uc.hook_del(h)

        end_pc = int(self.uc.reg_read(A.UC_ARM64_REG_PC))
        ret_x0 = int(self.uc.reg_read(A.UC_ARM64_REG_X0))
        completed = (emu_err_msg is None) and (end_pc == _SENTINEL)
        probed_map: dict[str, str] = {}
        if probe_opcodes and snapshot_ctx and op_rc is not None:
            saved_ctx = snapshot_ctx[0]
            for cand in range(max(1, min(probe_range, 256))):
                self.uc.context_restore(saved_ctx)
                if snapshot_stack:
                    st_lo, saved_stack = snapshot_stack[0]
                    self.uc.mem_write(st_lo, saved_stack)
                self.uc.reg_write(op_rc, cand)
                landing: list[int] = []

                if branch_tgt_rc is not None and inject_va != branch_va:
                    def _probe_br(uc_p: Uc, _pc_p: int, _sz: int, _u: Any) -> None:
                        if not landing:
                            landing.append(int(uc_p.reg_read(branch_tgt_rc)))
                            uc_p.emu_stop()
                    ph = self.uc.hook_add(UC_HOOK_CODE, _probe_br, begin=branch_va, end=branch_va)
                else:
                    def _probe_cb(uc_p: Uc, pc_p: int, _sz: int, _u: Any) -> None:
                        if pc_p != branch_va and pc_p != inject_va and not landing:
                            landing.append(pc_p)
                            uc_p.emu_stop()
                    ph = self.uc.hook_add(UC_HOOK_CODE, _probe_cb)
                try:
                    self.uc.emu_start(inject_va, _SENTINEL, count=probe_steps)
                except Exception:
                    pass
                finally:
                    self.uc.hook_del(ph)
                if landing:
                    probed_map[str(cand)] = hex(landing[0])
            self.uc.context_restore(saved_ctx)
            if snapshot_stack:
                st_lo, saved_stack = snapshot_stack[0]
                self.uc.mem_write(st_lo, saved_stack)

        handler_disasm: dict[str, list[str]] = {}
        ordered_handlers: list[str] = [h for h, _ in sorted(handler_counts.items(), key=lambda kv: -kv[1])]
        for hv in probed_map.values():
            if hv not in ordered_handlers:
                ordered_handlers.append(hv)
        for h_hex in ordered_handlers[:32]:
            try:
                h_va = int(h_hex, 16)
                code = bytes(self.uc.mem_read(h_va, 48))
                lines: list[str] = []
                for ins in self.md.disasm(code, h_va):
                    fva = ins.address - self.image_slide if (self.image_slide and ins.address >= self.image_slide) else ins.address
                    lines.append(f"{fva:#x}: {ins.mnemonic} {ins.op_str}".strip())
                    if ins.mnemonic in {"b", "br", "ret", "retaa", "retab"} and len(lines) >= 2:
                        break
                handler_disasm[h_hex] = lines
            except Exception:
                pass

        out_td: dict[str, Any] = {
            "target": hex(entry_addr),
            "dispatchPc": hex(disp_va),
            "imageSlide": hex(self.image_slide),
            "completed": completed,
            "endPc": hex(end_pc),
            "stopReason": "uc_error" if emu_err_msg else ("returned" if completed else "max_insns_reached"),
            **({"error": emu_err_msg, "crashDiagnostics": crash_diag} if emu_err_msg else {}),
            "returnX0": ret_x0,
            "totalDispatchHits": len(events),
            "uniqueHandlers": len(handler_counts),
            "handlerCounts": dict(sorted(handler_counts.items(), key=lambda kv: -kv[1])[:64]),
            "observedOpcodeMap": opcode_to_handler,
            "probedOpcodeMap": probed_map,
            "handlerDisasm": handler_disasm,
            "sampleEvents": events[:64],
            **self._format_capped_obs(self.lazy_pages_fetched, lazy_start_idx, "lazyPagesFetched"),
            "aesSchedules": self.scan_live_aes_schedules(),
        }
        return out_td

    @classmethod
    def diff_calls(
        cls,
        binary_path: str | Path | None,
        target: str | int,
        setup_a: Callable[["Arm64EmuWorkbench"], tuple[list[int], Callable[["Arm64EmuWorkbench"], bytes]]],
        setup_b: Callable[["Arm64EmuWorkbench"], tuple[list[int], Callable[["Arm64EmuWorkbench"], bytes]]],
        *,
        max_insns: int = 2_000_000,
        max_trace_rows: int = 32768,
        record_mem: bool = True,
        image_base: int = _IMG_BASE,
        wb_factory: Callable[[], "Arm64EmuWorkbench"] | None = None,
    ) -> dict[str, Any]:
        """Run two isolated emulations on different inputs and locate the exact first PC & memory divergence."""
        wb_a = wb_factory() if wb_factory is not None else cls(binary_path, image_base=image_base)
        args_a, read_a = setup_a(wb_a)
        res_a = wb_a.run_call(
            target,
            args_a,
            max_insns=max_insns,
            record_trace=True,
            record_mem=record_mem,
            max_trace_rows=max_trace_rows,
        )
        out_a = read_a(wb_a)

        wb_b = wb_factory() if wb_factory is not None else cls(binary_path, image_base=image_base)
        args_b, read_b = setup_b(wb_b)
        res_b = wb_b.run_call(
            target,
            args_b,
            max_insns=max_insns,
            record_trace=True,
            record_mem=record_mem,
            max_trace_rows=max_trace_rows,
        )
        out_b = read_b(wb_b)

        rows_a, rows_b = res_a["traceRows"], res_b["traceRows"]
        first_pc_div: dict[str, Any] | None = None
        first_mem_div: dict[str, Any] | None = None
        for i in range(min(len(rows_a), len(rows_b))):
            ra, rb = rows_a[i], rows_b[i]
            if first_pc_div is None and ra["addr"] != rb["addr"]:
                first_pc_div = {"seq": i, "pcA": ra["addr"], "textA": ra["text"], "pcB": rb["addr"], "textB": rb["text"]}
            if record_mem and first_mem_div is None:
                ma = ra.get("mem") or []
                mb = rb.get("mem") or []
                if ma != mb:
                    first_mem_div = {"seq": i, "pc": ra["addr"], "text": ra["text"], "memA": ma, "memB": mb}
            if first_pc_div and (first_mem_div or not record_mem):
                break

        diff_bytes = [i for i in range(min(len(out_a), len(out_b))) if out_a[i] != out_b[i]]
        trace_truncated = (len(rows_a) >= max_trace_rows) or (len(rows_b) >= max_trace_rows)
        mem_diff_note: str | None = None
        if not record_mem:
            mem_diff_note = "memory access recording was disabled (record_mem=False); firstMemDivergence not collected"
        elif first_mem_div is None:
            has_mem_a = any(bool(r.get("mem")) for r in rows_a)
            has_mem_b = any(bool(r.get("mem")) for r in rows_b)
            if trace_truncated and diff_bytes:
                mem_diff_note = (
                    f"trace hit max_trace_rows={max_trace_rows} cap before memory/output divergence occurred; "
                    "increase max_trace_rows or skip prologue"
                )
            elif not (has_mem_a or has_mem_b):
                mem_diff_note = "no memory accesses were recorded in the captured trace window"

        out_diff: dict[str, Any] = {
            "target": res_a["target"],
            "returnA": res_a["returnX0"],
            "returnB": res_b["returnX0"],
            "outputAHex": out_a.hex(),
            "outputBHex": out_b.hex(),
            "outputByteDiffCount": len(diff_bytes),
            "outputDiffIndices": diff_bytes[:64],
            "traceLenA": len(rows_a),
            "traceLenB": len(rows_b),
            "maxTraceRows": int(max_trace_rows),
            "traceTruncated": trace_truncated,
            "firstPcDivergence": first_pc_div,
            "firstMemDivergence": first_mem_div,
        }
        if mem_diff_note is not None:
            out_diff["memDiffNote"] = mem_diff_note
        return out_diff

    def capture_clean_state(self) -> dict[str, Any]:
        """Snapshot writable image segments + initialized heap & mmap state (zero silent size caps)
        so repeated probes/oracle calls run cleanly on ONE loaded Unicorn instance.
        """
        wr_segs: list[tuple[int, bytes]] = []
        all_imgs: list[tuple[LoadedImage, int]] = []
        if self.img is not None:
            all_imgs.append((self.img, self.image_slide))
        all_imgs.extend(self.extra_images)
        for img_obj, slide in all_imgs:
            for seg in img_obj.segments:
                if seg.writable and seg.memsz > 0:
                    va = seg.vaddr + slide
                    try:
                        wr_segs.append((va, bytes(self.uc.mem_read(va, seg.memsz))))
                    except Exception:
                        pass
        heap_used = max(0, self._heap_cursor - _HEAP_BASE)
        heap_prefix = bytes(self.uc.mem_read(_HEAP_BASE, heap_used)) if heap_used > 0 else b""
        mmap_blobs: list[tuple[int, bytes]] = []
        for m_va, m_sz in self._mmap_regions.items():
            try:
                mmap_blobs.append((m_va, bytes(self.uc.mem_read(m_va, m_sz))))
            except Exception:
                pass
        tls_blob = bytes(self.uc.mem_read(_TLS_BASE - _PAGE, _PAGE * 8))
        return {
            "wr_segs": wr_segs,
            "tls_blob": tls_blob,
            "heap_prefix": heap_prefix,
            "heap_cursor": self._heap_cursor,
            "allocs": dict(self._allocs),
            "free_list": list(self._free_list),
            "mmap_cursor": self._mmap_cursor,
            "mmap_free_list": list(self._mmap_free_list),
            "mmap_regions": dict(self._mmap_regions),
            "mmap_blobs": mmap_blobs,
            "pthread_once": set(self._pthread_once_done),
            "pthread_keys": dict(getattr(self, "_pthread_keys", {})),
            "vfs_snap": self.vfs.snapshot(),
        }

    def restore_clean_state(self, snap: dict[str, Any]) -> None:
        """Restore writable image segments, TLS, heap, mmap, and VFS state captured by `capture_clean_state`."""
        for va, blob in snap["wr_segs"]:
            self.uc.mem_write(va, blob)
        if snap.get("tls_blob"):
            self.uc.mem_write(_TLS_BASE - _PAGE, snap["tls_blob"])
        self._ensure_heap_mapped(int(snap["heap_cursor"]))
        if snap.get("heap_prefix"):
            self.uc.mem_write(_HEAP_BASE, snap["heap_prefix"])
        self._heap_cursor = snap["heap_cursor"]
        self._allocs = dict(snap["allocs"])
        self._free_list = list(snap["free_list"])
        if "mmap_cursor" in snap:
            self._mmap_cursor = int(snap["mmap_cursor"])
        if "mmap_free_list" in snap:
            self._mmap_free_list = list(snap["mmap_free_list"])
        if "mmap_regions" in snap:
            self._mmap_regions = dict(snap["mmap_regions"])
        for m_va, m_blob in snap.get("mmap_blobs", ()):
            self._map_missing_range(m_va, m_va + max(len(m_blob), _PAGE), UC_PROT_ALL)
            self.uc.mem_write(m_va, m_blob)
        self._pthread_once_done = set(snap["pthread_once"])
        if hasattr(self, "_pthread_keys"):
            self._pthread_keys = dict(snap["pthread_keys"])
        if snap.get("vfs_snap") is not None:
            self.vfs.restore(snap["vfs_snap"])
        self.syscalls.clear()
        self.stub_calls.clear()
        self._jni_calls.clear()
        self.objc.objc_calls.clear()

    @classmethod
    def probe_crypto_oracle(
        cls,
        binary_path: str | Path,
        target: str | int,
        base_payload: bytes,
        make_call: Callable[["Arm64EmuWorkbench", bytes], tuple[list[int], Callable[["Arm64EmuWorkbench"], bytes]]],
        *,
        max_probe_bytes: int = 16,
        max_insns: int = 3_000_000,
        image_base: int = _IMG_BASE,
        run_init_arrays: bool = False,
        run_jni_onload: bool = False,
    ) -> dict[str, Any]:
        """Differential byte-flip avalanche & live crypto-schedule probe over a single loaded binary."""
        wb = cls(binary_path, image_base=image_base)
        if run_init_arrays:
            wb.run_init_arrays()
        if run_jni_onload:
            wb.run_jni_onload()
        clean_snap = wb.capture_clean_state()
        args0, read0 = make_call(wb, base_payload)
        res0 = wb.run_call(target, args0, max_insns=max_insns, record_trace=True, record_mem=True, max_trace_rows=16384)
        base_out = read0(wb)
        base_aes = list(res0["aesSchedules"])
        base_syscalls = list(res0["syscalls"])

        probe_n = min(len(base_payload), max(1, max_probe_bytes))
        byte_influence: list[dict[str, Any]] = []
        total_changed_ratio = 0.0
        for idx in range(probe_n):
            mut = bytearray(base_payload)
            mut[idx] ^= 0x01
            wb.restore_clean_state(clean_snap)
            args_m, read_m = make_call(wb, bytes(mut))
            wb.run_call(target, args_m, max_insns=max_insns, scan_aes_schedules=False)
            out_m = read_m(wb)
            changed_positions = [j for j in range(min(len(base_out), len(out_m))) if base_out[j] != out_m[j]]
            bit_flips = sum((base_out[j] ^ out_m[j]).bit_count() for j in changed_positions)
            ratio = len(changed_positions) / max(1, len(base_out))
            total_changed_ratio += ratio
            byte_influence.append({
                "inputByte": idx,
                "changedOutBytes": len(changed_positions),
                "changedBitFlips": bit_flips,
                "firstOutByte": changed_positions[0] if changed_positions else None,
                "lastOutByte": changed_positions[-1] if changed_positions else None,
            })

        avg_spread = total_changed_ratio / probe_n if probe_n else 0.0
        all_zero_out = (len(base_out) == 0) or all(b == 0 for b in base_out)
        unchanged_out = (avg_spread == 0.0) and all(bi["changedOutBytes"] == 0 for bi in byte_influence)
        probe_warning: str | None = None
        if unchanged_out:
            classification = "unknown"
            probe_warning = (
                "output buffer unchanged/all-zero; check arg_template and calling convention ABI"
                if all_zero_out
                else "output buffer unchanged across all payload perturbations; check arg_template and calling convention ABI"
            )
        elif avg_spread >= 0.85:
            classification = "full-avalanche-hash-or-wide-cipher"
        elif avg_spread >= 0.35:
            classification = "block-cipher-or-partial-mix"
        else:
            classification = "stream-cipher-or-byte-local-transform"

        out_probe: dict[str, Any] = {
            "target": res0["target"],
            "baseOutputHex": base_out.hex(),
            "outputLen": len(base_out),
            "probedInputBytes": probe_n,
            "avgOutputByteSpread": round(avg_spread, 3),
            "classification": classification,
            "byteInfluence": byte_influence,
            "aesSchedules": base_aes,
            "syscalls": base_syscalls,
        }
        if probe_warning is not None:
            out_probe["warning"] = probe_warning
        return out_probe

    def patch_bytes(self, target: str | int, data: bytes) -> bytes:
        addr = self.resolve_symbol(target)
        orig = bytes(self.uc.mem_read(addr, len(data)))
        self.uc.mem_write(addr, data)
        # Invalidate QEMU TCG translation block cache + local Capstone disasm cache
        try:
            self.uc.ctl_remove_cache(addr, addr + max(4, len(data)))
        except Exception:
            pass
        for pc_off in range(0, len(data) + 4, 4):
            self._disasm_cache.pop((addr + pc_off) & ~3, None)
        return orig


class SessionManager:
    """Thread-safe LRU cache of persistent `Arm64EmuWorkbench` sessions and named COW checkpoints."""

    def __init__(self, *, max_sessions: int = 8, max_checkpoints_per_session: int = 16) -> None:
        self.max_sessions = max(1, int(max_sessions))
        self.max_checkpoints_per_session = max(1, int(max_checkpoints_per_session))
        self._lock = threading.RLock()
        self._sessions: "OrderedDict[str, dict[str, Any]]" = OrderedDict()

    def get(self, session_id: str) -> Arm64EmuWorkbench | None:
        with self._lock:
            ent = self._sessions.get(session_id)
            if ent is None:
                return None
            self._sessions.move_to_end(session_id)
            return ent["wb"]

    def put(self, session_id: str, wb: Arm64EmuWorkbench, *, base_snapshot: dict[str, Any] | None = None) -> None:
        with self._lock:
            self._sessions[session_id] = {
                "wb": wb,
                "base_snapshot": base_snapshot if base_snapshot is not None else wb.capture_clean_state(),
                "checkpoints": OrderedDict(),
            }
            self._sessions.move_to_end(session_id)
            while len(self._sessions) > self.max_sessions:
                self._sessions.popitem(last=False)

    def save_checkpoint(self, session_id: str, checkpoint_id: str) -> dict[str, Any]:
        with self._lock:
            ent = self._sessions.get(session_id)
            if ent is None:
                raise KeyError(f"Unknown emulation session_id: {session_id!r}")
            wb: Arm64EmuWorkbench = ent["wb"]
            ckpt = wb.capture_live_checkpoint(base_snapshot=ent["base_snapshot"])
            ckpts: OrderedDict[str, dict[str, Any]] = ent["checkpoints"]
            ckpts[checkpoint_id] = ckpt
            ckpts.move_to_end(checkpoint_id)
            while len(ckpts) > self.max_checkpoints_per_session:
                ckpts.popitem(last=False)
            return {
                "sessionId": session_id,
                "checkpointId": checkpoint_id,
                "dirtyPageCount": ckpt["dirtyPageCount"],
                "dirtyBytes": ckpt["dirtyBytes"],
            }

    def restore_checkpoint(self, session_id: str, checkpoint_id: str) -> None:
        with self._lock:
            ent = self._sessions.get(session_id)
            if ent is None:
                raise KeyError(f"Unknown emulation session_id: {session_id!r}")
            ckpts: OrderedDict[str, dict[str, Any]] = ent["checkpoints"]
            ckpt = ckpts.get(checkpoint_id)
            if ckpt is None:
                raise KeyError(f"Unknown checkpoint_id {checkpoint_id!r} in session {session_id!r}")
            ckpts.move_to_end(checkpoint_id)
            ent["wb"].restore_checkpoint(ckpt)

    def list_checkpoints(self, session_id: str) -> list[str]:
        with self._lock:
            ent = self._sessions.get(session_id)
            return list(ent["checkpoints"].keys()) if ent is not None else []

    def close(self, session_id: str) -> bool:
        with self._lock:
            return self._sessions.pop(session_id, None) is not None

    def list_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "sessionId": sid,
                    "checkpoints": list(ent["checkpoints"].keys()),
                    "image": ent["wb"].img.path if ent["wb"].img else None,
                }
                for sid, ent in self._sessions.items()
            ]

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()


DEFAULT_SESSION_MANAGER = SessionManager()
