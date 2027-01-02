"""Optional zero-mandatory-dependency bridge to the Rust `dh_vmp_native` accelerator & decompiler.

Auto-detects `dh_vmp_native` bundled in the same `decrypthub-vmp-core` package (`src/dh_vmp_native`
+ `native/target/release/` or prebuilt platform-wheel shared library), or via `DECRYPTHUB_VMP_NATIVE_PATH`.
When the compiled shared library is absent, every helper degrades cleanly so `decrypthub-vmp-core`
falls back to the pure-Python Unicorn backend without errors or Rust toolchain requirements.
"""
from __future__ import annotations

import ctypes
import importlib
import json
import os
import struct
import sys
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any, Sequence

from .aes_scanner import scan_buffer_crypto_schedules
from .binary_loader import LoadedImage, load_binary
from .emu_stubs import (
    _HEAP_BASE,
    _HEAP_INITIAL_MAP,
    _IMG_BASE,
    _PAGE,
    _SENTINEL,
    _STACK_BASE,
    _STACK_SIZE,
    _STUB_BASE,
    _STUB_SIZE,
    _TLS_BASE,
    _align_down,
    _align_up,
)

if TYPE_CHECKING:
    from .emu_workbench import Arm64EmuWorkbench

_CAPABILITY_ATTRS: tuple[str, ...] = (
    "run_heatmap",
    "capture_checkpoint",
    "diff_runs",
    "run_dfa",
    "decompile_trace",
    "dfa_attack_sm4",
)

_CACHED_LOADED: bool = False
_CACHED_MODULE: Any | None = None
_CACHED_STATUS: dict[str, Any] | None = None


def _candidate_native_paths() -> list[Path]:
    paths: list[Path] = []
    env_p = os.environ.get("DECRYPTHUB_VMP_NATIVE_PATH", "").strip()
    if env_p:
        p = Path(env_p).expanduser().resolve()
        if p.is_dir():
            paths.append(p)
    # Check sibling VMP/decrypthub-vmp-native/python when running from a monorepo checkout
    pkg_dir = Path(__file__).resolve().parent
    for parent in pkg_dir.parents:
        cand = parent / "decrypthub-vmp-native" / "python"
        if cand.is_dir():
            paths.append(cand.resolve())
            break
    return paths


def load_native_module(*, force_refresh: bool = False) -> Any | None:
    """Import and cache `dh_vmp_native` if installed or discoverable, else return `None`."""
    global _CACHED_LOADED, _CACHED_MODULE, _CACHED_STATUS
    if _CACHED_LOADED and not force_refresh:
        return _CACHED_MODULE

    _CACHED_LOADED = True
    _CACHED_MODULE = None
    reason: str | None = None
    mod: Any | None = None

    try:
        mod = importlib.import_module("dh_vmp_native")
    except ImportError as exc:
        reason = str(exc)
        for cand in _candidate_native_paths():
            cand_str = str(cand)
            added = False
            if cand_str not in sys.path:
                sys.path.insert(0, cand_str)
                added = True
            try:
                mod = importlib.import_module("dh_vmp_native")
                reason = None
                break
            except ImportError as exc2:
                reason = str(exc2)
                if added and cand_str in sys.path:
                    sys.path.remove(cand_str)
            except Exception as exc2:  # noqa: BLE001
                reason = f"failed loading sibling dh_vmp_native: {exc2}"
                if added and cand_str in sys.path:
                    sys.path.remove(cand_str)
    except Exception as exc:  # noqa: BLE001
        reason = f"failed importing dh_vmp_native: {exc}"

    if mod is not None:
        # Verify the compiled Rust shared library (.dll/.so/.dylib) actually loads and initializes Unicorn 2.
        backend_info: dict[str, Any] = {}
        info_fn = getattr(mod, "native_backend_info", None)
        if callable(info_fn):
            try:
                backend_info = dict(info_fn() or {})
                if backend_info.get("ok") is False:
                    reason = f"dh_vmp_native backend init returned ok=False: {backend_info}"
                    mod = None
            except Exception as exc:  # noqa: BLE001
                reason = f"dh_vmp_native shared library unavailable: {exc}"
                mod = None

    if mod is not None:
        _CACHED_MODULE = mod
        caps = [attr for attr in _CAPABILITY_ATTRS if callable(getattr(mod, attr, None))]
        sess_cls = getattr(mod, "NativeEmuSession", None)
        if callable(getattr(mod, "decompile_live_function", None)) or (
            sess_cls is not None and callable(getattr(sess_cls, "decompile_live_function", None))
        ):
            caps.append("decompile_live_function")
        if (
            sess_cls is not None
            and callable(getattr(sess_cls, "set_syscall_handler", None))
            and callable(getattr(sess_cls, "set_stub_handler", None))
        ):
            caps.append("hybrid_callbacks")
        uc_maj = backend_info.get("unicornMajor")
        uc_min = backend_info.get("unicornMinor")
        uc_ver = f"{uc_maj}.{uc_min}" if (uc_maj is not None and uc_min is not None) else None
        _CACHED_STATUS = {
            "available": True,
            "backend": "dh-vmp-native",
            "modulePath": str(getattr(mod, "__file__", "") or ""),
            "nativeLibPath": str(backend_info.get("nativeLibPath") or "") or None,
            "unicornPath": str(backend_info.get("unicornPath") or "") or None,
            "unicornVersion": uc_ver,
            "rustBackend": str(backend_info.get("defaultBackend") or backend_info.get("backend") or "unicorn2-arm64"),
            "dynarmicAvailable": bool(backend_info.get("dynarmicAvailable", False)),
            "dynarmicPath": str(backend_info.get("dynarmicPath") or "") or None,
            "dynarmicAbiVersion": int(backend_info.get("dynarmicAbiVersion") or 0),
            "availableBackends": list(backend_info.get("availableBackends") or ["unicorn2-arm64"]),
            "version": str(getattr(mod, "__version__", backend_info.get("version", "unknown"))),
            "capabilities": caps,
            "reason": None,
        }
    else:
        _CACHED_STATUS = {
            "available": False,
            "backend": "python-unicorn",
            "modulePath": None,
            "nativeLibPath": None,
            "unicornPath": None,
            "unicornVersion": None,
            "rustBackend": None,
            "dynarmicAvailable": False,
            "dynarmicPath": None,
            "dynarmicAbiVersion": 0,
            "availableBackends": [],
            "version": None,
            "capabilities": [],
            "reason": reason or "dh_vmp_native not installed (using pure-Python Unicorn backend)",
        }
    return _CACHED_MODULE


def get_native_status(*, force_refresh: bool = False) -> dict[str, Any]:
    """Return structured availability and capability metadata for `dh_vmp_native`."""
    load_native_module(force_refresh=force_refresh)
    assert _CACHED_STATUS is not None
    return dict(_CACHED_STATUS)


def _try_call(attr: str, *args: Any, **kwargs: Any) -> tuple[bool, Any]:
    mod = load_native_module()
    if mod is None:
        return False, None
    fn = getattr(mod, attr, None)
    if not callable(fn):
        return False, None
    try:
        return True, fn(*args, **kwargs)
    except NotImplementedError:
        return False, None


def try_native_heatmap(*args: Any, **kwargs: Any) -> tuple[bool, Any]:
    """Delegate L0/L1 heatmap profiling to `dh_vmp_native.run_heatmap` if available."""
    return _try_call("run_heatmap", *args, **kwargs)


def try_native_checkpoint(*args: Any, **kwargs: Any) -> tuple[bool, Any]:
    """Delegate COW checkpoint capture/resume to `dh_vmp_native.capture_checkpoint` if available."""
    return _try_call("capture_checkpoint", *args, **kwargs)


def try_native_diff(*args: Any, **kwargs: Any) -> tuple[bool, Any]:
    """Delegate differential execution to `dh_vmp_native.diff_runs` if available."""
    return _try_call("diff_runs", *args, **kwargs)


def try_native_dfa(*args: Any, **kwargs: Any) -> tuple[bool, Any]:
    """Delegate white-box DFA analysis to `dh_vmp_native.run_dfa` if available."""
    return _try_call("run_dfa", *args, **kwargs)


def try_native_decompile(*args: Any, **kwargs: Any) -> tuple[bool, Any]:
    """Delegate fast trace lifting/decompilation to `dh_vmp_native.decompile_trace` if available."""
    return _try_call("decompile_trace", *args, **kwargs)


# =============================================================================
# ELF/Mach-O / Arm64EmuWorkbench -> Rust NativeEmuSession Bridge Helpers
# =============================================================================


def _merge_perm_intervals(raw_intervals: list[tuple[int, int, int]]) -> list[tuple[int, int, int]]:
    """Convert possibly overlapping `(lo, hi, perms)` page-aligned intervals into disjoint
    coalesced `(lo, hi, union_perms)` intervals so read-only pages stay non-writable while
    overlapping segment boundaries receive exact union permissions.
    """
    if not raw_intervals:
        return []
    pts = sorted({p for lo, hi, _ in raw_intervals if hi > lo for p in (lo, hi)})
    if len(pts) < 2:
        return []
    out: list[tuple[int, int, int]] = []
    for i in range(len(pts) - 1):
        a, b = pts[i], pts[i + 1]
        if b <= a:
            continue
        union_p = 0
        for lo, hi, perm in raw_intervals:
            if lo < b and hi > a:
                union_p |= perm
        if union_p == 0:
            continue
        if out and out[-1][1] == a and out[-1][2] == union_p:
            out[-1] = (out[-1][0], b, union_p)
        else:
            out.append((a, b, union_p))
    return out


def _ranges_overlap(lo: int, hi: int, mapped: list[tuple[int, int]]) -> bool:
    for m_lo, m_hi in mapped:
        if lo < m_hi and hi > m_lo:
            return True
    return False


def _segment_perms(seg: Any, mod: Any) -> int:
    p = 0
    if getattr(seg, "readable", True):
        p |= int(mod.UC_PROT_READ)
    if getattr(seg, "writable", False):
        p |= int(mod.UC_PROT_WRITE)
    if getattr(seg, "executable", False):
        p |= int(mod.UC_PROT_EXEC)
    return p or int(mod.UC_PROT_READ)


# Pure zero-callback ARM64 leaf stubs for common compiler-emitted libc memory/string helpers
# (e.g., Clang LoopIdiomRecognize `memset`/`memcpy`/`memmove`/`memcmp`/`strlen`).
# Mapped into Layer 0 at `_NATIVE_LIBC_BASE` so both single-thread L0/L1 and multi-core COW
# workers execute them at 100% native JIT speed while OS/JNI/heap stubs remain unmapped
# (triggering clean transparent fallback to Python Unicorn when needed).
_NATIVE_LIBC_BASE = _align_down(_SENTINEL) - _PAGE


def _build_native_libc_page() -> tuple[bytes, dict[str, int]]:
    page = bytearray(_PAGE)
    syms: dict[str, int] = {}
    cursor = 0

    def _emit(names: Sequence[str], words: Sequence[int], *, entry_offset: int = 0) -> int:
        nonlocal cursor
        base_off = cursor
        for w in words:
            struct.pack_into("<I", page, cursor, w)
            cursor += 4
        for nm in names:
            addr = _NATIVE_LIBC_BASE + base_off + entry_offset
            syms[nm] = addr
            if not nm.startswith("_"):
                syms["_" + nm] = addr
        return _NATIVE_LIBC_BASE + base_off

    # bzero(dst=x0, n=x1) falls through into memset(dst=x0, c=w1, n=x2) -> x0
    bzero_base = _emit(
        ("bzero", "__bzero"),
        (
            0xAA0103E2,  # 0x00: mov x2, x1
            0x52800001,  # 0x04: mov w1, #0
            0xAA0003E9,  # 0x08: mov x9, x0
            0xB4000082,  # 0x0C: cbz x2, +16 (0x1C)
            0x38001521,  # 0x10: strb w1, [x9], #1
            0xF1000442,  # 0x14: subs x2, x2, #1
            0x54FFFFC1,  # 0x18: b.ne -8 (0x10)
            0xD65F03C0,  # 0x1C: ret
        ),
    )
    memset_va = bzero_base + 8
    for nm in ("memset", "_memset", "__memset_chk", "___memset_chk"):
        syms[nm] = memset_va

    # memmove/memcpy(dst=x0, src=x1, n=x2) -> x0 (overlap-safe forward/backward copy)
    _emit(
        ("memmove", "__memmove_chk", "memcpy", "__memcpy_chk"),
        (
            0xB4000222,  # 0x00: cbz x2, +68 (0x44)
            0xEB01001F,  # 0x04: cmp x0, x1
            0x540001E0,  # 0x08: b.eq +60 (0x44)
            0x54000108,  # 0x0C: b.hi +32 (0x2C)
            0xAA0003E9,  # 0x10: mov x9, x0
            0xAA0103EA,  # 0x14: mov x10, x1
            0x3840154B,  # 0x18: ldrb w11, [x10], #1
            0x3800152B,  # 0x1C: strb w11, [x9], #1
            0xF1000442,  # 0x20: subs x2, x2, #1
            0x54FFFFA1,  # 0x24: b.ne -12 (0x18)
            0xD65F03C0,  # 0x28: ret
            0x8B020009,  # 0x2C: add x9, x0, x2
            0x8B02002A,  # 0x30: add x10, x1, x2
            0x385FFD4B,  # 0x34: ldrb w11, [x10, #-1]!
            0x381FFD2B,  # 0x38: strb w11, [x9, #-1]!
            0xF1000442,  # 0x3C: subs x2, x2, #1
            0x54FFFFA1,  # 0x40: b.ne -12 (0x34)
            0xD65F03C0,  # 0x44: ret
        ),
    )

    # memcmp(a=x0, b=x1, n=x2) -> w0
    _emit(
        ("memcmp", "bcmp"),
        (
            0xAA0003E9,  # 0x00: mov x9, x0
            0xAA0103EA,  # 0x04: mov x10, x1
            0x52800000,  # 0x08: mov w0, #0
            0xB4000102,  # 0x0C: cbz x2, +32 (0x2C)
            0x3840152B,  # 0x10: ldrb w11, [x9], #1
            0x3840154C,  # 0x14: ldrb w12, [x10], #1
            0x6B0C0160,  # 0x18: subs w0, w11, w12
            0x54000081,  # 0x1C: b.ne +16 (0x2C)
            0xF1000442,  # 0x20: subs x2, x2, #1
            0x54FFFF61,  # 0x24: b.ne -20 (0x10)
            0x52800000,  # 0x28: mov w0, #0
            0xD65F03C0,  # 0x2C: ret
        ),
    )

    # strlen(s=x0) -> x0
    _emit(
        ("strlen", "__strlen_chk"),
        (
            0xAA0003E9,  # 0x00: mov x9, x0
            0x3840152A,  # 0x04: ldrb w10, [x9], #1
            0x35FFFFEA,  # 0x08: cbnz w10, -4 (0x04)
            0xD1000529,  # 0x0C: sub x9, x9, #1
            0xCB000120,  # 0x10: sub x0, x9, x0
            0xD65F03C0,  # 0x14: ret
        ),
    )

    # strcmp(a=x0, b=x1) -> w0
    _emit(
        ("strcmp",),
        (
            0xAA0003E9,  # 0x00: mov x9, x0
            0xAA0103EA,  # 0x04: mov x10, x1
            0x3840152B,  # 0x08: ldrb w11, [x9], #1
            0x3840154C,  # 0x0C: ldrb w12, [x10], #1
            0x6B0C0160,  # 0x10: subs w0, w11, w12
            0x54000061,  # 0x14: b.ne +12 (0x20)
            0x35FFFF8B,  # 0x18: cbnz w11, -16 (0x08)
            0x52800000,  # 0x1C: mov w0, #0
            0xD65F03C0,  # 0x20: ret
        ),
    )

    # strncmp(a=x0, b=x1, n=x2) -> w0
    _emit(
        ("strncmp",),
        (
            0xAA0003E9,  # 0x00: mov x9, x0
            0xAA0103EA,  # 0x04: mov x10, x1
            0x52800000,  # 0x08: mov w0, #0
            0xB4000122,  # 0x0C: cbz x2, +36 (0x30)
            0x3840152B,  # 0x10: ldrb w11, [x9], #1
            0x3840154C,  # 0x14: ldrb w12, [x10], #1
            0x6B0C0160,  # 0x18: subs w0, w11, w12
            0x540000A1,  # 0x1C: b.ne +20 (0x30)
            0x3400008B,  # 0x20: cbz w11, +16 (0x30)
            0xF1000442,  # 0x24: subs x2, x2, #1
            0x54FFFF41,  # 0x28: b.ne -24 (0x10)
            0x52800000,  # 0x2C: mov w0, #0
            0xD65F03C0,  # 0x30: ret
        ),
    )

    # memchr(s=x0, c=w1, n=x2) -> x0
    _emit(
        ("memchr",),
        (
            0x12001C21,  # 0x00: and w1, w1, #0xff
            0xB40000E2,  # 0x04: cbz x2, +28 (0x20)
            0x3940000A,  # 0x08: ldrb w10, [x0]
            0x6B01015F,  # 0x0C: cmp w10, w1
            0x540000A0,  # 0x10: b.eq +20 (0x24)
            0x91000400,  # 0x14: add x0, x0, #1
            0xF1000442,  # 0x18: subs x2, x2, #1
            0x54FFFF61,  # 0x1C: b.ne -20 (0x08)
            0xD2800000,  # 0x20: mov x0, #0
            0xD65F03C0,  # 0x24: ret
        ),
    )

    # strcpy(dst=x0, src=x1) -> x0
    _emit(
        ("strcpy", "__strcpy_chk"),
        (
            0xAA0003E9,  # 0x00: mov x9, x0
            0xAA0103EA,  # 0x04: mov x10, x1
            0x3840154B,  # 0x08: ldrb w11, [x10], #1
            0x3800152B,  # 0x0C: strb w11, [x9], #1
            0x35FFFFCB,  # 0x10: cbnz w11, -8 (0x08)
            0xD65F03C0,  # 0x14: ret
        ),
    )

    return bytes(page), syms


_NATIVE_LIBC_PAGE, _NATIVE_LIBC_SYMS = _build_native_libc_page()


def build_native_session_from_image(
    img_or_path: LoadedImage | str | Path,
    target: str | int,
    call_args: Sequence[int] = (),
    *,
    image_base: int = _IMG_BASE,
    stack_window_bytes: int = 0x80000,
    heap_bytes: int = 0x10000,
) -> tuple[Any, int, int, int, int]:
    """Create a Rust `NativeEmuSession` directly from a `LoadedImage` or ELF/Mach-O path.

    Maps loadable segments with exact permissions, applies relative relocations and internal
    symbol GOT bindings (plus `__stack_chk_guard` -> TLS canary), maps TLS/stack/heap/sentinel,
    and populates AAPCS64 call arguments.

    Returns `(session, entry_va, sentinel_va, sp, image_slide)`.
    """
    mod = load_native_module()
    if mod is None:
        raise RuntimeError("dh_vmp_native is not available")

    img = img_or_path if isinstance(img_or_path, LoadedImage) else load_binary(img_or_path)
    loadable = [
        seg
        for seg in img.segments
        if seg.memsz > 0
        and seg.name != "__PAGEZERO"
        and (seg.filesz > 0 or seg.readable or seg.writable or seg.executable)
    ]
    if not loadable:
        raise ValueError(f"Binary image contains no loadable segments: {img.path}")

    min_va = min(seg.vaddr for seg in loadable)
    image_slide = (
        image_base
        if min_va < 0x10000000
        else (image_base - min_va if image_base > min_va else 0)
    )

    raw_intervals = [
        (_align_down(seg.vaddr + image_slide), _align_up(seg.vaddr + seg.memsz + image_slide), _segment_perms(seg, mod))
        for seg in loadable
    ]
    merged = _merge_perm_intervals(raw_intervals)

    # Materialize image bytes in memory so relocations can be patched cleanly before mapping Layer 0
    bufs: list[tuple[int, int, int, bytearray]] = [
        (lo, hi, perm, bytearray(hi - lo)) for lo, hi, perm in merged
    ]

    def _write_img_bytes(va: int, data: bytes) -> None:
        end = va + len(data)
        for lo, hi, _perm, arr in bufs:
            ov_lo = max(va, lo)
            ov_hi = min(end, hi)
            if ov_lo < ov_hi:
                arr[ov_lo - lo : ov_hi - lo] = data[ov_lo - va : ov_hi - va]

    for seg in loadable:
        if seg.filesz > 0:
            _write_img_bytes(seg.vaddr + image_slide, img.data[seg.fileoff : seg.fileoff + seg.filesz])

    # Apply relative relocations and internal symbol GOT bindings
    for slot_va, addend in img.relatives.items():
        if img.fmt == "macho":
            hi8 = addend & (0xFF << 56)
            resolved = hi8 | (((addend & 0x00FFFFFFFFFFFFFF) + image_slide) & 0x00FFFFFFFFFFFFFF)
        else:
            resolved = (image_slide + addend) & 0xFFFFFFFFFFFFFFFF
        _write_img_bytes(slot_va + image_slide, struct.pack("<Q", resolved))

    for slot_va, sym_name in img.imports.items():
        addend = img.import_addends.get(slot_va, 0)
        if sym_name in ("__stack_chk_guard", "___stack_chk_guard"):
            resolved = (_TLS_BASE + 0x28 + addend) & 0xFFFFFFFFFFFFFFFF
            _write_img_bytes(slot_va + image_slide, struct.pack("<Q", resolved))
        elif sym_name in img.symbols:
            resolved = (img.symbols[sym_name] + image_slide + addend) & 0xFFFFFFFFFFFFFFFF
            _write_img_bytes(slot_va + image_slide, struct.pack("<Q", resolved))
        elif ("_" + sym_name) in img.symbols:
            resolved = (img.symbols["_" + sym_name] + image_slide + addend) & 0xFFFFFFFFFFFFFFFF
            _write_img_bytes(slot_va + image_slide, struct.pack("<Q", resolved))
        elif sym_name in _NATIVE_LIBC_SYMS:
            resolved = (_NATIVE_LIBC_SYMS[sym_name] + addend) & 0xFFFFFFFFFFFFFFFF
            _write_img_bytes(slot_va + image_slide, struct.pack("<Q", resolved))

    # Resolve target entry VA
    min_guest_va = min_va + image_slide
    if isinstance(target, int):
        entry_va = target + image_slide if (image_slide and 0 <= target < min_guest_va) else target
    elif str(target).startswith(("0x", "0X")):
        raw_va = int(str(target), 16)
        entry_va = raw_va + image_slide if (image_slide and 0 <= raw_va < min_guest_va) else raw_va
    elif target in img.symbols:
        entry_va = img.symbols[target] + image_slide
    elif ("_" + str(target)) in img.symbols:
        entry_va = img.symbols["_" + str(target)] + image_slide
    else:
        raise KeyError(f"Symbol not found in {img.path}: {target!r}")

    rw = int(mod.UC_PROT_READ | mod.UC_PROT_WRITE)
    rx = int(mod.UC_PROT_READ | mod.UC_PROT_EXEC)
    sess = mod.NativeEmuSession(enable_max_cpu=True, map_default_stack=False)
    try:
        for lo, hi, perm, arr in bufs:
            sess.map_segment(lo, hi - lo, perm, bytes(arr))

        # Heap (Layer 0 so parallel workers also share any caller buffers)
        heap_sz = _align_up(max(int(heap_bytes), 0x10000))
        sess.map_segment(_HEAP_BASE, heap_sz, rw, b"\x00" * heap_sz)

        # TLS (8 pages: 1 page below _TLS_BASE for Bionic slot -1 + 7 pages at/above _TLS_BASE)
        tls_buf = bytearray(_PAGE * 8)
        struct.pack_into("<Q", tls_buf, _PAGE - 0x08, _TLS_BASE + 0x2000)
        struct.pack_into("<Q", tls_buf, _PAGE + 0x00, _TLS_BASE)
        struct.pack_into("<Q", tls_buf, _PAGE + 0x28, 0x5A5A_CAFE_BABE_1337)
        sess.map_segment(_TLS_BASE - _PAGE, _PAGE * 8, rw, bytes(tls_buf))

        # Apple ARM64 synthetic Commpage at 0xFFFFFC000 for Mach-O images (mach_continuous_time)
        if img.fmt == "macho":
            from .emu_workbench import _IOS_COMMPAGE_BASE, _IOS_COMMPAGE_SIZE, _build_ios_commpage_bytes

            sess.map_segment(_IOS_COMMPAGE_BASE, _IOS_COMMPAGE_SIZE, int(mod.UC_PROT_READ), _build_ios_commpage_bytes())

        # Generous stack window in Layer 0 so multi-core workers never fault on deep VMP frames
        sp = _STACK_BASE + _STACK_SIZE - 0x4000
        st_lo = max(_STACK_BASE, _align_down(sp - max(0x10000, int(stack_window_bytes))))
        st_hi = _STACK_BASE + _STACK_SIZE
        sess.map_segment(st_lo, st_hi - st_lo, rw, b"\x00" * (st_hi - st_lo))

        # Single 4 KiB native mini-libc page (memset/memcpy/memmove/memcmp/strlen/etc.) + sentinel page
        sess.map_segment(_NATIVE_LIBC_BASE, _PAGE, rx, _NATIVE_LIBC_PAGE)
        sent_page = _align_down(_SENTINEL)
        sent_blob = bytearray(_PAGE)
        struct.pack_into("<I", sent_blob, _SENTINEL - sent_page, 0xD65F03C0)
        sess.map_segment(sent_page, _PAGE, rx, bytes(sent_blob))

        # Registers & AAPCS64 call frame
        sess.reg_write("SP", sp)
        sess.reg_write("X29", sp)
        sess.reg_write("X30", _SENTINEL)
        sess.reg_write("TPIDR_EL0", _TLS_BASE)
        sess.reg_write("TPIDRRO_EL0", _TLS_BASE + _PAGE)
        for i in range(8):
            sess.reg_write(f"X{i}", int(call_args[i]) if i < len(call_args) else 0)
        for i in range(8, len(call_args)):
            sess.mem_write(sp + (i - 8) * 8, struct.pack("<Q", int(call_args[i]) & 0xFFFFFFFFFFFFFFFF))
    except Exception:
        sess.close()
        raise

    return sess, entry_va, _SENTINEL, sp, image_slide


# =============================================================================
# Zero-Fallback Hybrid Native Execution: Unicorn-Compatible Callback Adapter
# =============================================================================

_UC_REG_MAPS_CACHE: tuple[dict[int, int], dict[int, int]] | None = None


def _get_uc_reg_maps() -> tuple[dict[int, int], dict[int, int]]:
    """Build cached Unicorn ARM64 register-ID -> Rust `RegFrame` index maps."""
    global _UC_REG_MAPS_CACHE
    if _UC_REG_MAPS_CACHE is not None:
        return _UC_REG_MAPS_CACHE
    from unicorn import arm64_const as A

    reg64: dict[int, int] = {getattr(A, f"UC_ARM64_REG_X{i}"): i for i in range(31)}
    reg64[A.UC_ARM64_REG_FP] = 29
    reg64[A.UC_ARM64_REG_LR] = 30
    reg64[A.UC_ARM64_REG_SP] = 31
    reg64[A.UC_ARM64_REG_PC] = 32
    reg64[A.UC_ARM64_REG_NZCV] = 33
    reg64[A.UC_ARM64_REG_TPIDR_EL0] = 34

    reg32: dict[int, int] = {getattr(A, f"UC_ARM64_REG_W{i}"): i for i in range(31)}
    if hasattr(A, "UC_ARM64_REG_WSP"):
        reg32[A.UC_ARM64_REG_WSP] = 31

    _UC_REG_MAPS_CACHE = (reg64, reg32)
    return _UC_REG_MAPS_CACHE


class _NativeUcAdapter:
    """Minimal Unicorn-compatible adapter backed directly by an active Rust `NativeEmuSession`
    and mutable `RegFrame` during a low-frequency syscall (`svc #0/#0x80`) or stub callback.
    """

    __slots__ = ("_session", "_regs", "_mapped_regions", "stopped")

    def __init__(
        self,
        session: Any,
        regs: Any,
        mapped_regions: list[tuple[int, int, int]],
    ) -> None:
        self._session = session
        self._regs = regs
        self._mapped_regions = mapped_regions
        self.stopped = False

    def reg_read(self, reg_id: int) -> int:
        from unicorn import UcError

        reg64, reg32 = _get_uc_reg_maps()
        idx = reg64.get(reg_id)
        if idx is not None:
            return int(self._regs[idx])
        idx32 = reg32.get(reg_id)
        if idx32 is not None:
            return int(self._regs[idx32]) & 0xFFFFFFFF
        out = ctypes.c_uint64(0)
        rc = self._session._lib.dh_session_reg_read(
            self._session._handle, int(reg_id), ctypes.byref(out)
        )
        if rc != 0:
            raise UcError(10)  # UC_ERR_ARG (never call dh_last_error inside active Rust callback!)
        return int(out.value)

    def reg_write(self, reg_id: int, value: int) -> None:
        from unicorn import UcError

        reg64, reg32 = _get_uc_reg_maps()
        idx = reg64.get(reg_id)
        if idx is not None:
            self._regs[idx] = int(value) & 0xFFFF_FFFF_FFFF_FFFF
            return
        idx32 = reg32.get(reg_id)
        if idx32 is not None:
            self._regs[idx32] = int(value) & 0xFFFFFFFF
            return
        rc = self._session._lib.dh_session_reg_write(
            self._session._handle, int(reg_id), int(value) & 0xFFFF_FFFF_FFFF_FFFF
        )
        if rc != 0:
            raise UcError(10)

    def mem_read(self, addr: int, size: int) -> bytearray:
        from unicorn import UcError

        n = int(size)
        if n <= 0:
            return bytearray()
        buf = ctypes.create_string_buffer(n)
        rc = self._session._lib.dh_session_mem_read(
            self._session._handle, int(addr), buf, n
        )
        if rc != 0:
            raise UcError(6)  # UC_ERR_READ_UNMAPPED (avoid dh_last_error mutex re-entry)
        return bytearray(buf.raw)

    def mem_write(self, addr: int, data: bytes | bytearray) -> None:
        from unicorn import UcError

        if not data:
            return
        raw = bytes(data)
        buf = ctypes.create_string_buffer(raw, len(raw))
        rc = self._session._lib.dh_session_mem_write(
            self._session._handle, int(addr), buf, len(raw)
        )
        if rc != 0:
            raise UcError(7)  # UC_ERR_WRITE_UNMAPPED (avoid dh_last_error mutex re-entry)

    def mem_map(self, addr: int, size: int, perms: int = 7) -> None:
        from unicorn import UcError

        lo = _align_down(int(addr))
        sz = _align_up(max(int(size), _PAGE))
        hi = lo + sz
        prot = int(perms) or 7
        ret = int(
            self._session._lib.dh_session_mmap(
                self._session._handle, lo, sz, prot, 1
            )
        )
        if ret == 0:
            raise UcError(11)  # UC_ERR_MAP (avoid dh_last_error mutex re-entry)
        updated: list[tuple[int, int, int]] = []
        for r_lo, r_hi, r_perm in self._mapped_regions:
            if r_hi <= lo or r_lo >= hi:
                updated.append((r_lo, r_hi, r_perm))
            else:
                if r_lo < lo:
                    updated.append((r_lo, lo, r_perm))
                if r_hi > hi:
                    updated.append((hi, r_hi, r_perm))
        updated.append((lo, hi, prot))
        self._mapped_regions[:] = updated

    def mem_unmap(self, addr: int, size: int) -> None:
        from unicorn import UcError

        lo = _align_down(int(addr))
        sz = _align_up(max(int(size), _PAGE))
        hi = lo + sz
        rc = self._session._lib.dh_session_munmap(self._session._handle, lo, sz)
        if rc != 0:
            raise UcError(11)
        updated: list[tuple[int, int, int]] = []
        for r_lo, r_hi, r_perm in self._mapped_regions:
            if r_hi <= lo or r_lo >= hi:
                updated.append((r_lo, r_hi, r_perm))
            else:
                if r_lo < lo:
                    updated.append((r_lo, lo, r_perm))
                if r_hi > hi:
                    updated.append((hi, r_hi, r_perm))
        self._mapped_regions[:] = updated

    def mem_protect(self, addr: int, size: int, perms: int) -> None:
        from unicorn import UcError

        lo = _align_down(int(addr))
        sz = _align_up(max(int(size), _PAGE))
        rc = self._session._lib.dh_session_mprotect(
            self._session._handle, lo, sz, int(perms)
        )
        if rc != 0:
            raise UcError(11)

    def mem_regions(self) -> list[tuple[int, int, int]]:
        return [(lo, hi - 1, perm) for lo, hi, perm in self._mapped_regions if hi > lo]

    def ctl_remove_cache(self, _begin: int, _end: int) -> None:
        pass

    def ctl_flush_tb(self) -> None:
        pass

    def emu_stop(self) -> None:
        self.stopped = True


def _activate_wb_uc(wb: Arm64EmuWorkbench, adapter: Any) -> tuple[bool, Any]:
    """Temporarily bind `adapter` onto `wb.uc` (supporting both `_SwitchableUc` proxy and plain attribute)."""
    set_active = getattr(wb.uc, "_set_active", None)
    if callable(set_active):
        return True, set_active(adapter)
    prev = wb.uc
    wb.uc = adapter
    return False, prev


def _restore_wb_uc(wb: Arm64EmuWorkbench, used_proxy: bool, prev: Any) -> None:
    if used_proxy:
        wb.uc._set_active(prev)
    else:
        wb.uc = prev


def _sync_native_session_back_to_workbench(
    sess: Any,
    wb: Arm64EmuWorkbench,
    outbufs: Sequence[tuple[int, int, int]],
    *,
    final_pc: int,
    return_x0: int,
) -> list[dict[str, Any]]:
    """Sync modified heap, writable image segments, anonymous mmap regions, explicit `outbufs`,
    and return registers from a completed Rust `NativeEmuSession` back into `wb.uc`.
    """
    from unicorn import UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, arm64_const as A

    # 1. Active heap (ensure raw Unicorn has any heap growth mapped first)
    heap_mapped_end = max(int(getattr(wb, "_heap_mapped_end", _HEAP_BASE + _HEAP_INITIAL_MAP)), wb._heap_cursor)
    if heap_mapped_end > _HEAP_BASE:
        wb._map_missing_range(_HEAP_BASE, heap_mapped_end, UC_PROT_READ | UC_PROT_WRITE)
    heap_used = max(0, wb._heap_cursor - _HEAP_BASE)
    if heap_used > 0:
        chunk = 1024 * 1024
        for off in range(0, heap_used, chunk):
            step = min(chunk, heap_used - off)
            try:
                wb.uc.mem_write(_HEAP_BASE + off, sess.mem_read(_HEAP_BASE + off, step))
            except Exception:
                pass

    # 2. Writable image segments (preserves `.init_array` / stateful `.data`/`.bss` updates,
    #    while preserving `wb.uc`'s original stub GOT pointers for slots redirected to `_NATIVE_LIBC_BASE`)
    redirected_got: dict[int, tuple[bytes, bytes]] = getattr(sess, "_dh_redirected_got", {})
    all_imgs: list[tuple[LoadedImage, int]] = []
    if wb.img is not None:
        all_imgs.append((wb.img, wb.image_slide))
    all_imgs.extend(wb.extra_images)
    for img_obj, slide in all_imgs:
        for seg in img_obj.segments:
            if seg.writable and seg.memsz > 0 and seg.name != "__PAGEZERO":
                va = seg.vaddr + slide
                try:
                    buf = bytearray(sess.mem_read(va, seg.memsz))
                    if redirected_got:
                        va_end = va + seg.memsz
                        for g_va, (orig_b, patched_b) in redirected_got.items():
                            if va <= g_va and g_va + 8 <= va_end:
                                off = g_va - va
                                if bytes(buf[off : off + 8]) == patched_b:
                                    buf[off : off + 8] = orig_b
                    wb.uc.mem_write(va, bytes(buf))
                except Exception:
                    pass

    # 3. Active anonymous mmap regions & reusable mmap free-list pages (so `wb.uc` stays mapped in sync!)
    for m_va, m_sz in list(wb._mmap_regions.items()):
        m_lo = int(m_va)
        m_len = max(int(m_sz), _PAGE)
        wb._map_missing_range(m_lo, m_lo + m_len, UC_PROT_ALL)
        try:
            wb.uc.mem_write(m_lo, sess.mem_read(m_lo, m_len))
        except Exception:
            pass
    for f_va, f_sz in list(getattr(wb, "_mmap_free_list", ())):
        f_lo = _align_down(int(f_va))
        f_len = _align_up(max(int(f_sz), _PAGE))
        wb._map_missing_range(f_lo, f_lo + f_len, UC_PROT_ALL)

    # 3b. Custom-mapped and non-image bundle regions (e.g., caller `wb.uc.mem_map(...)` buffers or bundle stack/heap)
    for c_lo, c_sz in (*getattr(sess, "_dh_custom_regions", ()), *getattr(sess, "_dh_bundle_regions", ())):
        try:
            wb.uc.mem_write(c_lo, sess.mem_read(c_lo, c_sz))
        except Exception:
            pass

    # 3c. TLS region (8 pages: [_TLS_BASE - _PAGE, _TLS_BASE + 7*_PAGE)) & dynamically allocated stubs
    try:
        wb.uc.mem_write(_TLS_BASE - _PAGE, sess.mem_read(_TLS_BASE - _PAGE, _PAGE * 8))
    except Exception:
        pass
    stub_used = max(0, min(int(wb._stub_cursor) - _STUB_BASE, _NATIVE_LIBC_BASE - _STUB_BASE))
    if stub_used > 0:
        try:
            wb.uc.mem_write(_STUB_BASE, sess.mem_read(_STUB_BASE, stub_used))
        except Exception:
            pass

    # 4. Explicit output buffers (even if located on stack or custom ranges)
    out_records: list[dict[str, Any]] = []
    for idx, ptr, sz in outbufs:
        raw_out = sess.mem_read(ptr, sz)
        wb.uc.mem_write(ptr, raw_out)
        out_records.append({"argIndex": idx, "size": sz, "hex": raw_out.hex()})

    # 5. Return registers (GPR X0/PC + AAPCS64 floating-point D0..D7)
    try:
        wb.uc.reg_write(A.UC_ARM64_REG_X0, int(return_x0) & 0xFFFF_FFFF_FFFF_FFFF)
        wb.uc.reg_write(A.UC_ARM64_REG_PC, int(final_pc) & 0xFFFF_FFFF_FFFF_FFFF)
        for fi in range(8):
            d_id = getattr(A, f"UC_ARM64_REG_D{fi}", None)
            if d_id is not None:
                wb.uc.reg_write(d_id, int(sess.reg_read(int(d_id))) & 0xFFFF_FFFF_FFFF_FFFF)
    except Exception:
        pass
    return out_records


def _build_wb_observability_fields(
    wb: Arm64EmuWorkbench,
    *,
    stub_start_idx: int,
    stub_counts_start: Counter[str] | None = None,
    sc_start_idx: int,
    jni_start_idx: int = 0,
    objc_start_idx: int = 0,
    lazy_start_idx: int = 0,
) -> dict[str, Any]:
    """Assemble workbench stub/syscall/JNI/ObjC/lazy/patch/actionableError fields matching pure-Python runs."""
    from .self_heal import build_actionable_error

    unhandled_stubs, stub_summary = wb._summarize_stub_calls(stub_start_idx, stub_counts_start)
    run_syscalls = wb.syscalls[sc_start_idx:]
    unhandled_sc = next((s for s in run_syscalls if s.get("unhandled")), None)
    pdir_opt = wb.patch_overlay.patch_dir if wb.patch_overlay else None

    actionable_err: dict[str, Any] | None = None
    if unhandled_stubs:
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

    fields: dict[str, Any] = {
        **wb._run_obs_lists(
            sc_start_idx=sc_start_idx,
            jni_start_idx=jni_start_idx,
            objc_start_idx=objc_start_idx,
            lazy_start_idx=lazy_start_idx,
        ),
        "unhandledStubs": unhandled_stubs,
        "stubCallsSummary": stub_summary,
    }
    if actionable_err is not None:
        fields["actionableError"] = actionable_err
    if wb.patch_errors:
        fields["patchErrors"] = list(wb.patch_errors)
    if wb.registered_natives:
        fields["registeredNatives"] = list(wb.registered_natives)
    return fields


def build_native_session_from_workbench(
    wb: Arm64EmuWorkbench,
    target: str | int,
    call_args: Sequence[int] | None = (),
    *,
    stack_window_bytes: int = 0x100000,
    enable_hybrid_callbacks: bool = False,
    preserve_bundle_regs: bool | None = None,
    va_space: str = "auto",
) -> tuple[Any, int, int, int]:
    """Mirror an initialized `Arm64EmuWorkbench` into a Rust `NativeEmuSession`.

    Preserves all already-applied ELF/Mach-O relocations, `extra_binaries`, `patch_hex`,
    `.init_array` / `JNI_OnLoad` state, allocated heap/arg buffers, JNI vtables/objects,
    TLS canary, anonymous mmap regions, and stack (including snapshotted bundle registers/SP).

    When `enable_hybrid_callbacks=True`, ALSO maps the workbench's stub page (`_STUB_BASE.._NATIVE_LIBC_BASE`)
    and attaches low-frequency Rust runtime boundary callbacks (`set_syscall_handler` + `set_stub_handler`)
    bridging `svc #0/#0x80` (full `VirtualFS`, 60+ Linux/Darwin syscalls, hot-reload user patches) and
    all Python stubs (`malloc`/`mmap`/`__system_property_get`/`JNIEnv`/`ObjcRuntime`/`CCCrypt`/user patches)
    directly into the live Rust session with ZERO fallback to slow Python Unicorn!

    When `enable_hybrid_callbacks=False` (used by multi-core COW diff/DFA workers), omits `_STUB_BASE`
    so worker threads stay 100% lock-free native.

    Returns `(session, entry_va, sentinel_va, sp)`.
    """
    mod = load_native_module()
    if mod is None:
        raise RuntimeError("dh_vmp_native is not available")

    if enable_hybrid_callbacks:
        wb._sync_patch_overlay()

    entry_va = wb.resolve_symbol(target, va_space=va_space)
    sp, x29, x0_x7, spill_args = wb._resolve_call_frame(
        call_args, preserve_bundle_regs=preserve_bundle_regs
    )
    rw = int(mod.UC_PROT_READ | mod.UC_PROT_WRITE)
    rx = int(mod.UC_PROT_READ | mod.UC_PROT_EXEC)
    rwx = int(mod.UC_PROT_ALL)

    sess = mod.NativeEmuSession(enable_max_cpu=True, map_default_stack=False)
    try:
        mapped_ranges: list[tuple[int, int]] = []
        mapped_regions_with_perms: list[tuple[int, int, int]] = []

        def _record_mapped(lo: int, hi: int, perm: int) -> None:
            mapped_ranges.append((lo, hi))
            mapped_regions_with_perms.append((lo, hi, perm))

        def _map_missing_from_wb(lo: int, hi: int, perm: int, *, zero_fill: bool = False) -> list[tuple[int, int]]:
            lo_a = _align_down(lo)
            hi_a = _align_up(max(hi, lo_a + 1))
            overlaps = sorted((m_lo, m_hi) for m_lo, m_hi in mapped_ranges if m_hi > lo_a and m_lo < hi_a)
            added: list[tuple[int, int]] = []
            cur = lo_a
            for o_lo, o_hi in overlaps:
                if o_lo > cur:
                    sz_s = o_lo - cur
                    blob_s = (b"\x00" * sz_s) if zero_fill else bytes(wb.uc.mem_read(cur, sz_s))
                    sess.map_segment(cur, sz_s, perm, blob_s)
                    _record_mapped(cur, o_lo, perm)
                    added.append((cur, sz_s))
                if o_hi > cur:
                    cur = o_hi
            if cur < hi_a:
                sz_s = hi_a - cur
                blob_s = (b"\x00" * sz_s) if zero_fill else bytes(wb.uc.mem_read(cur, sz_s))
                sess.map_segment(cur, sz_s, perm, blob_s)
                _record_mapped(cur, hi_a, perm)
                added.append((cur, sz_s))
            return added

        # 1. Primary + extra images (read already-relocated bytes directly from wb.uc!)
        raw_img_intervals: list[tuple[int, int, int]] = []
        all_imgs: list[tuple[LoadedImage, int]] = []
        if wb.img is not None:
            all_imgs.append((wb.img, wb.image_slide))
        all_imgs.extend(wb.extra_images)
        for img_obj, slide in all_imgs:
            for seg in img_obj.segments:
                if seg.memsz <= 0 or seg.name == "__PAGEZERO":
                    continue
                if not (seg.filesz > 0 or seg.readable or seg.writable or seg.executable):
                    continue
                lo = _align_down(seg.vaddr + slide)
                hi = _align_up(seg.vaddr + seg.memsz + slide)
                raw_img_intervals.append((lo, hi, _segment_perms(seg, mod)))

        merged_img_bufs: list[tuple[int, int, int, bytearray]] = []
        for lo, hi, perm in _merge_perm_intervals(raw_img_intervals):
            blob = bytearray(wb.uc.mem_read(lo, hi - lo))
            merged_img_bufs.append((lo, hi, perm, blob))

        # Redirect pure memory/string libc GOT slots (`memset`/`memcpy`/`memmove`/`memcmp`/`strlen`/...)
        # directly into `_NATIVE_LIBC_BASE` BEFORE mapping Layer 0 so even RELRO read-only `.got` works
        # seamlessly at native JIT speed (skipping any symbol overridden by external stubs or user patches).
        ext_overrides = set(getattr(wb, "_external_stub_names", ()))
        overlay = getattr(wb, "patch_overlay", None)
        redirected_got: dict[int, tuple[bytes, bytes]] = {}
        for img_obj, slide in all_imgs:
            for slot_va, sym_name in img_obj.imports.items():
                if sym_name in ext_overrides or sym_name not in _NATIVE_LIBC_SYMS:
                    continue
                if overlay is not None and overlay.has_stub(sym_name):
                    continue
                if sym_name in img_obj.symbols or ("_" + sym_name) in img_obj.symbols:
                    continue
                addend = img_obj.import_addends.get(slot_va, 0)
                target_va = (_NATIVE_LIBC_SYMS[sym_name] + addend) & 0xFFFFFFFFFFFFFFFF
                patch_bytes = struct.pack("<Q", target_va)
                g_va = slot_va + slide
                for lo, hi, _perm, arr in merged_img_bufs:
                    if lo <= g_va and g_va + 8 <= hi:
                        orig_bytes = bytes(arr[g_va - lo : g_va - lo + 8])
                        arr[g_va - lo : g_va - lo + 8] = patch_bytes
                        redirected_got[g_va] = (orig_bytes, patch_bytes)
                        break
        sess._dh_redirected_got = redirected_got

        for lo, hi, perm, arr in merged_img_bufs:
            sess.map_segment(lo, hi - lo, perm, bytes(arr))
            _record_mapped(lo, hi, perm)

        # 2. Bundle segments / cached lazy pages (maps any non-overlapping sub-intervals cleanly;
        #    image-overlaying bytes were already copied via `wb.uc.mem_read` in step 1!)
        bundle_regions: list[tuple[int, int]] = []
        if wb.bundle is not None:
            for seg in wb.bundle.segments:
                lo = _align_down(seg.va)
                hi = _align_up(seg.va + max(seg.size, 1))
                bundle_regions.extend(_map_missing_from_wb(lo, hi, rwx))
            for page_va, _blob in wb.bundle.list_lazy_pages():
                lo = _align_down(page_va)
                bundle_regions.extend(_map_missing_from_wb(lo, lo + _PAGE, rwx))
        sess._dh_bundle_regions = bundle_regions

        # 3. Active heap region (map full `_heap_mapped_end` when hybrid callbacks enabled so
        #    `wb.malloc` inside Python stubs never touches an unmapped tail page in Rust!)
        heap_used_end = _align_up(max(wb._heap_cursor, _HEAP_BASE + 0x10000))
        if enable_hybrid_callbacks:
            heap_map_end = _align_up(max(heap_used_end, int(getattr(wb, "_heap_mapped_end", _HEAP_BASE + _HEAP_INITIAL_MAP))))
        else:
            heap_map_end = heap_used_end
        heap_used_blob = bytes(wb.uc.mem_read(_HEAP_BASE, heap_used_end - _HEAP_BASE))
        if heap_map_end > heap_used_end:
            heap_blob = heap_used_blob + b"\x00" * (heap_map_end - heap_used_end)
        else:
            heap_blob = heap_used_blob
        sess.map_segment(_HEAP_BASE, heap_map_end - _HEAP_BASE, rw, heap_blob)
        _record_mapped(_HEAP_BASE, heap_map_end, rw)

        # 4. Anonymous mmap regions & reusable mmap free-list pages
        for m_va, m_sz in wb._mmap_regions.items():
            lo = _align_down(int(m_va))
            hi = _align_up(int(m_va) + max(int(m_sz), _PAGE))
            if not _ranges_overlap(lo, hi, mapped_ranges):
                sess.map_segment(lo, hi - lo, rwx, bytes(wb.uc.mem_read(lo, hi - lo)))
                _record_mapped(lo, hi, rwx)
        if enable_hybrid_callbacks:
            for f_va, f_sz in getattr(wb, "_mmap_free_list", ()):
                lo = _align_down(int(f_va))
                hi = _align_up(int(f_va) + max(int(f_sz), _PAGE))
                if not _ranges_overlap(lo, hi, mapped_ranges):
                    sess.map_segment(lo, hi - lo, rwx, b"\x00" * (hi - lo))
                    _record_mapped(lo, hi, rwx)

        # 5. Any remaining custom-mapped code/data regions on wb.uc (excluding stack/heap/tls/stubs)
        from .emu_workbench import _IOS_COMMPAGE_BASE, _IOS_COMMPAGE_SIZE

        custom_regions: list[tuple[int, int]] = []
        for r_lo, r_hi, _r_perm in wb.uc.mem_regions():
            lo = _align_down(int(r_lo))
            hi = _align_up(int(r_hi) + 1)
            if _STUB_BASE <= lo < _STUB_BASE + _STUB_SIZE:
                continue
            if _STACK_BASE <= lo < _STACK_BASE + _STACK_SIZE:
                continue
            if _HEAP_BASE <= lo < _HEAP_BASE + 0x1000_0000:
                continue
            if _TLS_BASE - _PAGE <= lo < _TLS_BASE + _PAGE * 7:
                continue
            if hi - lo > 64 * 1024 * 1024:
                continue
            if not _ranges_overlap(lo, hi, mapped_ranges):
                seg_perm = int(mod.UC_PROT_READ) if (lo == _IOS_COMMPAGE_BASE and hi == _IOS_COMMPAGE_BASE + _IOS_COMMPAGE_SIZE) else rwx
                sess.map_segment(lo, hi - lo, seg_perm, bytes(wb.uc.mem_read(lo, hi - lo)))
                _record_mapped(lo, hi, seg_perm)
                if seg_perm != int(mod.UC_PROT_READ):
                    custom_regions.append((lo, hi - lo))
        sess._dh_custom_regions = custom_regions

        # 6. TLS region (8 pages: [_TLS_BASE - _PAGE, _TLS_BASE + 7*_PAGE), Bionic slot -1 + canary + PT_TLS)
        tls_lo = _TLS_BASE - _PAGE
        tls_sz = _PAGE * 8
        tls_blob = bytes(wb.uc.mem_read(tls_lo, tls_sz))
        sess.map_segment(tls_lo, tls_sz, rw, tls_blob)
        _record_mapped(tls_lo, tls_lo + tls_sz, rw)

        # 7. Generous synthetic stack window in Layer 0 (safely handles non-default bundle SPs too!)
        synth_sp = _STACK_BASE + _STACK_SIZE - 0x4000
        st_lo = max(_STACK_BASE, _align_down(synth_sp - max(0x10000, int(stack_window_bytes))))
        if _STACK_BASE <= sp <= _STACK_BASE + _STACK_SIZE:
            st_lo = min(st_lo, max(_STACK_BASE, _align_down(sp - 0x10000)))
        st_hi = _STACK_BASE + _STACK_SIZE
        _map_missing_from_wb(st_lo, st_hi, rw)

        # 8. Stub page (when hybrid callbacks enabled) + pure-ARM64 native mini-libc + sentinel page
        # Note address layout inside `_STUB_BASE.._STUB_BASE+_STUB_SIZE`:
        #   [_STUB_BASE, _NATIVE_LIBC_BASE)       -> RWX Python-bridged stubs (hooked by `set_stub_handler`)
        #   [_NATIVE_LIBC_BASE, sent_page)        -> RX native mini-libc (`memset`/`memcpy`/`strlen`, NOT hooked!)
        #   [sent_page, _STUB_BASE + _STUB_SIZE)  -> RX `_SENTINEL` (`RET`, NOT hooked!)
        sent_page = _align_down(_SENTINEL)
        if enable_hybrid_callbacks:
            stub_span = _NATIVE_LIBC_BASE - _STUB_BASE
            # Preserve ALL live non-zero bytes in [_STUB_BASE, _NATIVE_LIBC_BASE) (including both
            # registered stub slots AND any user-injected ARM64 helper code such as qsort comparators),
            # filling only zero slots with ARM64 `RET` (0xD65F03C0) for zero-stop fast returns.
            stub_blob = bytearray(b"\xc0\x03\x5f\xd6" * (stub_span // 4))
            live_stub_bytes = bytes(wb.uc.mem_read(_STUB_BASE, stub_span))
            for slot_off in range(0, stub_span, 4):
                w = struct.unpack_from("<I", live_stub_bytes, slot_off)[0]
                if w != 0:
                    struct.pack_into("<I", stub_blob, slot_off, w)
            sess.map_segment(_STUB_BASE, stub_span, rwx, bytes(stub_blob))
            _record_mapped(_STUB_BASE, _NATIVE_LIBC_BASE, rwx)

        sess.map_segment(_NATIVE_LIBC_BASE, _PAGE, rx, _NATIVE_LIBC_PAGE)
        _record_mapped(_NATIVE_LIBC_BASE, _NATIVE_LIBC_BASE + _PAGE, rx)
        sent_blob = bytearray(_PAGE)
        struct.pack_into("<I", sent_blob, _SENTINEL - sent_page, 0xD65F03C0)
        sess.map_segment(sent_page, _PAGE, rx, bytes(sent_blob))
        _record_mapped(sent_page, sent_page + _PAGE, rx)

        # 9. Attach zero-fallback low-frequency Rust runtime boundary callbacks when requested
        if enable_hybrid_callbacks and callable(getattr(sess, "set_syscall_handler", None)) and callable(getattr(sess, "set_stub_handler", None)):
            cb_continue = int(getattr(mod, "CALLBACK_CONTINUE", 0))
            cb_stop_ok = int(getattr(mod, "CALLBACK_STOP_OK", 1))
            cb_unhandled = int(getattr(mod, "CALLBACK_UNHANDLED", 2))

            def _on_native_syscall(intno: int, _svc_imm: int, regs: Any) -> int:
                adapter = _NativeUcAdapter(sess, regs, mapped_regions_with_perms)
                used_proxy, prev_uc = _activate_wb_uc(wb, adapter)
                try:
                    wb._on_intr(adapter, intno, None)
                    return cb_stop_ok if adapter.stopped else cb_continue
                except Exception:
                    return cb_unhandled
                finally:
                    _restore_wb_uc(wb, used_proxy, prev_uc)

            def _on_native_stub(pc: int, regs: Any) -> int:
                if pc == _SENTINEL:
                    return cb_stop_ok
                adapter = _NativeUcAdapter(sess, regs, mapped_regions_with_perms)
                used_proxy, prev_uc = _activate_wb_uc(wb, adapter)
                try:
                    wb._on_stub_code(adapter, pc, 4, None)
                    return cb_stop_ok if adapter.stopped else cb_continue
                except Exception:
                    return cb_unhandled
                finally:
                    _restore_wb_uc(wb, used_proxy, prev_uc)

            sess.set_syscall_handler(_on_native_syscall)
            stub_hook_hi = _NATIVE_LIBC_BASE - 4
            sess.set_stub_handler(_STUB_BASE, stub_hook_hi, _on_native_stub)

        # 10. Registers & AAPCS64 call frame (copy ALL restored x0..x30, sp, x29, nzcv, tpidr, q0..q31)
        from unicorn import arm64_const as A

        for ri in range(8, 29):
            reg_id = getattr(A, f"UC_ARM64_REG_X{ri}")
            sess.reg_write(f"X{ri}", int(wb.uc.reg_read(reg_id)) & 0xFFFF_FFFF_FFFF_FFFF)
        sess.reg_write("SP", sp)
        sess.reg_write("X29", x29)
        sess.reg_write("X30", _SENTINEL)
        try:
            sess.reg_write("NZCV", int(wb.uc.reg_read(A.UC_ARM64_REG_NZCV)) & 0xFFFF_FFFF)
        except Exception:
            pass
        sess.reg_write("TPIDR_EL0", int(wb.uc.reg_read(A.UC_ARM64_REG_TPIDR_EL0)))
        if hasattr(A, "UC_ARM64_REG_TPIDRRO_EL0"):
            try:
                sess.reg_write("TPIDRRO_EL0", int(wb.uc.reg_read(A.UC_ARM64_REG_TPIDRRO_EL0)))
            except Exception:
                pass
        for qi in range(32):
            q_id = getattr(A, f"UC_ARM64_REG_Q{qi}", None)
            if q_id is not None:
                try:
                    q_val = int(wb.uc.reg_read(q_id)) & ((1 << 128) - 1)
                    if q_val != 0 or qi < 8:
                        sess.reg_write(f"Q{qi}", q_val)
                    continue
                except Exception:
                    pass
            if qi < 8:
                d_id = getattr(A, f"UC_ARM64_REG_D{qi}", None)
                if d_id is not None:
                    try:
                        sess.reg_write(int(d_id), int(wb.uc.reg_read(d_id)) & 0xFFFF_FFFF_FFFF_FFFF)
                    except Exception:
                        pass
        for i in range(8):
            sess.reg_write(f"X{i}", x0_x7[i])
        for idx_s, val_s in enumerate(spill_args):
            sess.mem_write(sp + idx_s * 8, struct.pack("<Q", val_s))
        sess._dh_call_frame = {
            "sp": sp,
            "x29": x29,
            "x0_x7": list(x0_x7),
            "spill_args": list(spill_args),
        }

        if wb._page_fetcher is not None:
            def _native_page_fetcher(page_va: int, length: int) -> bytes | None:
                page = _align_down(int(page_va))
                req_len = max(_PAGE, int(length))
                blob: bytes | None = None
                source = "bundle-cache"
                if page in wb._lazy_page_cache:
                    blob = wb._lazy_page_cache[page]
                    source = "mem-cache"
                if blob is None and wb.bundle is not None:
                    blob = wb.bundle.get_lazy_page(page)
                    if blob is not None:
                        source = "bundle-cache"
                if blob is None:
                    source = "live-device"
                    try:
                        blob = wb._page_fetcher(page, req_len)
                        if not blob:
                            wb._last_mem_fault = {
                                "faultAddr": hex(page_va),
                                "faultPage": hex(page),
                                "faultAccess": "lazy",
                                "faultSize": int(length),
                                "lazyFetchError": f"live read_mem({hex(page)}, {req_len}) returned None/empty",
                            }
                            return None
                    except Exception as exc:  # noqa: BLE001
                        wb._last_mem_fault = {
                            "faultAddr": hex(page_va),
                            "faultPage": hex(page),
                            "faultAccess": "lazy",
                            "faultSize": int(length),
                            "lazyFetchError": f"live page_fetcher raised {type(exc).__name__}: {exc}",
                        }
                        return None
                clean_page = wb._apply_restored_hooks_to_page(page, blob[:_PAGE].ljust(_PAGE, b"\x00"))
                wb._lazy_page_cache[page] = clean_page
                if source == "live-device" and wb.bundle is not None:
                    wb.bundle.cache_lazy_page(page, clean_page)
                wb.lazy_pages_fetched.append({
                    "page": hex(page),
                    "accessAddr": hex(page_va),
                    "size": int(length),
                    "op": "lazy",
                    "source": source,
                })
                return clean_page

            sess.set_page_fetcher(_native_page_fetcher, budget=wb._max_lazy_pages)
    except Exception:
        sess.close()
        raise

    return sess, entry_va, _SENTINEL, sp


def _scan_native_session_crypto_schedules(
    sess: Any,
    wb: Arm64EmuWorkbench,
    sp: int,
) -> list[dict[str, Any]]:
    """Scan active heap and stack inside a `NativeEmuSession` for FIPS AES/SM4/ChaCha20 schedules."""
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def _collect(buf: bytes, base: int, source: str, *, unaligned: bool = False) -> None:
        for h in scan_buffer_crypto_schedules(buf, base, scan_unaligned=unaligned):
            sig = (h.get("algo", "AES"), h["keyHex"])
            if sig not in seen:
                seen.add(sig)
                found.append(
                    {
                        **h,
                        "region": wb._classify_addr_region(int(h["addr"], 16)),
                        "source": source,
                    }
                )

    heap_used = max(0, wb._heap_cursor - _HEAP_BASE)
    if heap_used >= 64:
        try:
            heap_bytes = sess.mem_read(_HEAP_BASE, min(heap_used, 4 * 1024 * 1024))
            _collect(heap_bytes, _HEAP_BASE, "native-live-heap-scan", unaligned=(len(heap_bytes) <= 262144))
        except Exception:
            pass
    stack_top = _STACK_BASE + _STACK_SIZE
    if _STACK_BASE <= sp <= stack_top:
        stack_lo = max(_STACK_BASE, _align_down(sp - 0x20000))
        if stack_top > stack_lo:
            try:
                stack_bytes = sess.mem_read(stack_lo, min(stack_top - stack_lo, 0x40000))
                _collect(stack_bytes, stack_lo, "native-live-stack-scan", unaligned=True)
            except Exception:
                pass
    else:
        sp_reg = wb._find_mapped_region(sp)
        if sp_reg is not None:
            r_lo, r_sz = sp_reg
            scan_lo = max(r_lo, _align_down(sp - 0x20000))
            scan_hi = min(r_lo + r_sz, _align_up(sp + 0x20000))
            if scan_hi > scan_lo:
                try:
                    stack_bytes = sess.mem_read(scan_lo, min(scan_hi - scan_lo, 0x40000))
                    _collect(stack_bytes, scan_lo, "native-live-bundle-stack-scan", unaligned=True)
                except Exception:
                    pass
    return found


def _workbench_imports_pthreads(wb: Arm64EmuWorkbench) -> bool:
    """Return True if the primary or any extra loaded image imports `pthread_create`."""
    imgs: list[LoadedImage] = []
    if wb.img is not None:
        imgs.append(wb.img)
    imgs.extend(img_obj for img_obj, _ in wb.extra_images)
    for img_obj in imgs:
        for sym_name in img_obj.imports.values():
            base = sym_name.split("@", 1)[0]
            if base in ("pthread_create", "_pthread_create"):
                return True
    return False


def run_native_threaded_from_workbench(
    wb: Arm64EmuWorkbench,
    target: str | int,
    call_args: Sequence[int] | None = (),
    *,
    max_insns: int = 25_000_000,
    quantum_insns: int = 20_000,
    outbufs: Sequence[tuple[int, int, int]] = (),
    scan_aes_schedules: bool = True,
    enable_hybrid_callbacks: bool = True,
    preserve_bundle_regs: bool | None = None,
    va_space: str = "auto",
) -> tuple[bool, dict[str, Any] | None, str | None]:
    """Run multi-threaded ARM64 code inside Rust `CooperativeScheduler` with full hybrid
    `BoundaryManager` callbacks (`pthread_create`/`pthread_join`/`pthread_mutex_*`/`pthread_cond_*`,
    per-thread `TPIDR_EL0` TLS, `SYS_FUTEX`, `SignalDispatcher`, and quantum preemption).
    """
    mod = load_native_module()
    if mod is None:
        return False, None, "dh_vmp_native unavailable"
    if getattr(wb, "_live_symbol_stubs", None):
        return False, None, "live_symbols HLE hooks require Python Unicorn workbench"

    sess = None
    stub_start_idx = len(wb.stub_calls)
    stub_counts_start = Counter(wb._stub_call_counts)
    sc_start_idx = len(wb.syscalls)
    jni_start_idx = len(wb._jni_calls)
    objc_start_idx = len(wb.objc.objc_calls)
    lazy_start_idx = len(wb.lazy_pages_fetched)
    pm = getattr(wb, "pthreads", None)
    if pm is not None:
        pm.reset_run_state()
    try:
        from unicorn import arm64_const as A
        from .self_heal import build_actionable_error

        sess, entry_va, sentinel, sp = build_native_session_from_workbench(
            wb,
            target,
            call_args,
            enable_hybrid_callbacks=enable_hybrid_callbacks,
            preserve_bundle_regs=preserve_bundle_regs,
            va_space=va_space,
        )
        frame = getattr(sess, "_dh_call_frame", None)
        if isinstance(frame, dict):
            eff_args = list(frame.get("x0_x7") or ()) + list(frame.get("spill_args") or ())
            eff_x29 = int(frame.get("x29", sp))
        else:
            _sp_f, eff_x29, x0_x7_f, spill_f = wb._resolve_call_frame(
                call_args, preserve_bundle_regs=preserve_bundle_regs
            )
            eff_args = list(x0_x7_f) + list(spill_f)
        t_stack_base, t_stack_size = wb._find_mapped_region(sp) or (_STACK_BASE, _STACK_SIZE)
        main_tpidr = int(wb.uc.reg_read(A.UC_ARM64_REG_TPIDR_EL0))
        if pm is not None:
            pm.bind_native_session(sess, exit_sentinel=sentinel)

        main_tid_eff = pm.main_tid if pm is not None else 12345
        rep = sess.run_threaded(
            [
                {
                    "entry": entry_va,
                    "args": [int(a) & 0xFFFF_FFFF_FFFF_FFFF for a in eff_args],
                    "sp": sp,
                    "x29": eff_x29,
                    "stackBase": t_stack_base,
                    "stackSize": t_stack_size,
                    "tpidrEl0": main_tpidr,
                    "exitSentinel": sentinel,
                }
            ],
            quantum_insns=max(100, int(quantum_insns)),
            max_total_insns=int(max_insns),
            exit_sentinel=sentinel,
            stop_when_main_exits=True,
            main_tid=main_tid_eff,
            use_boundary=enable_hybrid_callbacks,
        )
        if not rep.get("ok") and not rep.get("completed") and rep.get("error"):
            return False, None, str(rep.get("error"))

        threads_list = list(rep.get("threads") or [])
        main_thread = next(
            (t for t in threads_list if isinstance(t, dict) and t.get("tid") == main_tid_eff),
            threads_list[0] if (threads_list and isinstance(threads_list[0], dict)) else None,
        )
        main_exit_code = (
            int(main_thread["exitCode"])
            if (main_thread is not None and main_thread.get("exitCode") is not None)
            else None
        )
        final_pc = int(rep.get("finalPc", 0))
        return_x0 = int(rep.get("mainReturnX0", rep.get("returnX0", 0)))
        completed = bool(rep.get("completed", False))
        deadlocked = bool(rep.get("deadlocked", False))
        raw_stop_reason = str(rep.get("stopReason") or "")
        raw_stop_low = raw_stop_reason.strip().lower()
        is_clean_stop = raw_stop_low in {"", "completed", "returned"}

        crash_signal: int | None = None
        crash_error: str | None = None
        if deadlocked:
            completed = False
            stop_reason = "pthread_deadlock"
        elif final_pc != sentinel and main_exit_code is not None and 128 <= main_exit_code < 255:
            crash_signal = main_exit_code - 128
            completed = False
            stop_reason = "signal_crash"
            crash_error = (
                f"Native emulator thread exited with fatal signal {crash_signal} "
                f"(exitCode={main_exit_code}) at {hex(final_pc)}"
            )
            if raw_stop_reason and not is_clean_stop:
                crash_error = f"{crash_error}: {raw_stop_reason}"
        elif final_pc != sentinel and not is_clean_stop and raw_stop_low != "max_insns_reached":
            completed = False
            stop_reason = "signal_crash" if ("sig" in raw_stop_low or "intr" in raw_stop_low) else "uc_error"
            crash_error = (
                f"Native emulator thread stopped abnormally ({raw_stop_reason}) at {hex(final_pc)}"
                + (f" (exitCode={main_exit_code})" if main_exit_code is not None else "")
            )
        else:
            stop_reason = "returned" if completed else (raw_stop_reason or "max_insns_reached")

        out_records = _sync_native_session_back_to_workbench(
            sess, wb, outbufs, final_pc=final_pc, return_x0=return_x0
        )

        aes_scheds = _scan_native_session_crypto_schedules(sess, wb, sp) if scan_aes_schedules else list(wb.aes_schedules_captured)
        obs_fields = _build_wb_observability_fields(
            wb,
            stub_start_idx=stub_start_idx,
            stub_counts_start=stub_counts_start,
            sc_start_idx=sc_start_idx,
            jni_start_idx=jni_start_idx,
            objc_start_idx=objc_start_idx,
            lazy_start_idx=lazy_start_idx,
        )
        res: dict[str, Any] = {
            "target": hex(entry_va),
            "returnX0": return_x0,
            "completed": completed,
            "endPc": hex(final_pc),
            "stopReason": stop_reason,
            **({"signal": crash_signal} if crash_signal is not None else {}),
            **({"error": crash_error} if crash_error is not None else {}),
            "traceMode": "none",
            "nativeAccelerated": True,
            "nativeFallback": False,
            "nativeBackend": "dh-vmp-native",
            "nativeTier": "CooperativeScheduler",
            "backend": "dh-vmp-native",
            "threading": {
                "engine": "rust-cooperative-scheduler",
                "quantumInsns": max(100, int(quantum_insns)),
                "totalSlices": int(rep.get("totalSlices", 0)),
                "totalEstInsns": int(rep.get("totalEstInsns", 0)),
                "syscallsHandled": int(rep.get("syscallsHandled", 0)),
                "signalsDelivered": int(rep.get("signalsDelivered", 0)),
                "deadlocked": deadlocked,
                "threads": threads_list,
            },
            "threadEvents": list(pm.events) if pm is not None else [],
            "elapsedMs": float(rep.get("elapsedMs", 0.0)),
            "syscallCallbacksInvoked": int(rep.get("syscallCallbacksInvoked", 0)),
            "stubCallbacksInvoked": int(rep.get("stubCallbacksInvoked", 0)),
            "executedInsns": int(rep.get("totalEstInsns", 0)),
            "memoryMap": wb.memory_map_summary(),
            **obs_fields,
            "aesSchedules": aes_scheds,
            "traceRows": [],
        }
        if crash_error is not None:
            pdir_opt = wb.patch_overlay.patch_dir if wb.patch_overlay else None
            cat = "unmapped_memory" if ("SIGSEGV" in crash_error.upper() or "UNMAPPED" in crash_error.upper()) else "emulation_error"
            res["actionableError"] = build_actionable_error(
                cat,
                crash_error,
                patch_dir=pdir_opt,
                extra={"crashPc": hex(final_pc), "exitCode": main_exit_code, "signal": crash_signal},
            )
        if out_records:
            res["outbufs"] = out_records
        return True, res, None
    except Exception as exc:  # noqa: BLE001
        return False, None, f"native threaded scheduler fallback: {exc}"
    finally:
        if pm is not None:
            pm.bind_native_session(None)
        if sess is not None:
            try:
                sess.set_syscall_handler(None)
                sess.set_stub_handler(0, 0, None)
            except Exception:
                pass
            sess.close()


def run_native_l0_from_workbench(
    wb: Arm64EmuWorkbench,
    target: str | int,
    call_args: Sequence[int] | None = (),
    *,
    max_insns: int = 25_000_000,
    timeout_us: int = 0,
    outbufs: Sequence[tuple[int, int, int]] = (),
    scan_aes_schedules: bool = True,
    enable_hybrid_callbacks: bool = True,
    enable_threading: bool | None = None,
    thread_quantum_insns: int = 20_000,
    preserve_bundle_regs: bool | None = None,
    va_space: str = "auto",
) -> tuple[bool, dict[str, Any] | None, str | None]:
    """Run L0 bare-metal ARM64 execution in Rust `NativeEmuSession` with optional zero-fallback
    hybrid syscall + stub callbacks. Automatically upgrades to Rust `CooperativeScheduler` when
    `enable_threading=True` or when the loaded image imports `pthread_create`.

    Returns `(handled, result_dict, fallback_reason)`. Falls back cleanly ONLY if `dh_vmp_native`
    is unavailable or an unrecoverable native runtime error occurs.
    """
    if getattr(wb, "_live_symbol_stubs", None):
        return False, None, "live_symbols HLE hooks require Python Unicorn workbench"
    use_threaded = (
        bool(enable_threading)
        if enable_threading is not None
        else _workbench_imports_pthreads(wb)
    )
    if use_threaded:
        return run_native_threaded_from_workbench(
            wb,
            target,
            call_args,
            max_insns=max_insns,
            quantum_insns=thread_quantum_insns,
            outbufs=outbufs,
            scan_aes_schedules=scan_aes_schedules,
            enable_hybrid_callbacks=enable_hybrid_callbacks,
            preserve_bundle_regs=preserve_bundle_regs,
            va_space=va_space,
        )

    mod = load_native_module()
    if mod is None:
        return False, None, "dh_vmp_native unavailable"

    sess = None
    stub_start_idx = len(wb.stub_calls)
    stub_counts_start = Counter(wb._stub_call_counts)
    sc_start_idx = len(wb.syscalls)
    jni_start_idx = len(wb._jni_calls)
    objc_start_idx = len(wb.objc.objc_calls)
    lazy_start_idx = len(wb.lazy_pages_fetched)
    try:
        sess, entry_va, sentinel, sp = build_native_session_from_workbench(
            wb,
            target,
            call_args,
            enable_hybrid_callbacks=enable_hybrid_callbacks,
            preserve_bundle_regs=preserve_bundle_regs,
            va_space=va_space,
        )
        r0 = sess.run_l0(entry_va, sentinel, max_insns=int(max_insns), timeout_us=int(timeout_us))
        if not r0.get("ok") or r0.get("error"):
            return False, None, str(r0.get("error") or "native L0 returned ok=False")

        final_pc = int(r0.get("finalPc", 0))
        return_x0 = int(r0.get("returnX0", 0))
        completed = final_pc == sentinel
        out_records = _sync_native_session_back_to_workbench(
            sess, wb, outbufs, final_pc=final_pc, return_x0=return_x0
        )

        aes_scheds = _scan_native_session_crypto_schedules(sess, wb, sp) if scan_aes_schedules else list(wb.aes_schedules_captured)
        obs_fields = _build_wb_observability_fields(
            wb,
            stub_start_idx=stub_start_idx,
            stub_counts_start=stub_counts_start,
            sc_start_idx=sc_start_idx,
            jni_start_idx=jni_start_idx,
            objc_start_idx=objc_start_idx,
            lazy_start_idx=lazy_start_idx,
        )
        res: dict[str, Any] = {
            "target": hex(entry_va),
            "returnX0": return_x0,
            "completed": completed,
            "endPc": hex(final_pc),
            "stopReason": "returned" if completed else "max_insns_reached",
            "traceMode": "none",
            "nativeAccelerated": True,
            "nativeFallback": False,
            "nativeBackend": "dh-vmp-native",
            "nativeTier": "L0",
            "backend": "dh-vmp-native",
            "elapsedMs": float(r0.get("elapsedMs", 0.0)),
            "syscallCallbacksInvoked": int(r0.get("syscallCallbacksInvoked", 0)),
            "stubCallbacksInvoked": int(r0.get("stubCallbacksInvoked", 0)),
            "executedInsns": None,
            "memoryMap": wb.memory_map_summary(),
            **obs_fields,
            "aesSchedules": aes_scheds,
            "traceRows": [],
        }
        if out_records:
            res["outbufs"] = out_records
        return True, res, None
    except Exception as exc:  # noqa: BLE001
        return False, None, f"native L0 bridge fallback: {exc}"
    finally:
        if sess is not None:
            try:
                sess.set_syscall_handler(None)
                sess.set_stub_handler(0, 0, None)
            except Exception:
                pass
            sess.close()


def run_native_heatmap_from_workbench(
    wb: Arm64EmuWorkbench,
    target: str | int,
    call_args: Sequence[int] | None = (),
    *,
    max_insns: int = 25_000_000,
    timeout_us: int = 0,
    phase_bucket_insns: int = 1_000_000,
    jaccard_threshold: float = 0.35,
    outbufs: Sequence[tuple[int, int, int]] = (),
    scan_aes_schedules: bool = True,
    watch_ranges: list[dict[str, Any]] | None = None,
    enable_hybrid_callbacks: bool = True,
    preserve_bundle_regs: bool | None = None,
    va_space: str = "auto",
) -> tuple[bool, dict[str, Any] | None, str | None]:
    """Run L1 Rust native heatmap + Jaccard phase segmentation in `NativeEmuSession` with
    zero-fallback hybrid syscall + stub callbacks.

    Returns `(handled, result_dict, fallback_reason)`. Falls back cleanly ONLY if `dh_vmp_native`
    is unavailable or an unrecoverable native runtime error occurs.
    """
    mod = load_native_module()
    if mod is None:
        return False, None, "dh_vmp_native unavailable"
    if getattr(wb, "_live_symbol_stubs", None):
        return False, None, "live_symbols HLE hooks require Python Unicorn workbench"

    sess = None
    stub_start_idx = len(wb.stub_calls)
    stub_counts_start = Counter(wb._stub_call_counts)
    sc_start_idx = len(wb.syscalls)
    jni_start_idx = len(wb._jni_calls)
    objc_start_idx = len(wb.objc.objc_calls)
    lazy_start_idx = len(wb.lazy_pages_fetched)
    try:
        sess, entry_va, sentinel, sp = build_native_session_from_workbench(
            wb,
            target,
            call_args,
            enable_hybrid_callbacks=enable_hybrid_callbacks,
            preserve_bundle_regs=preserve_bundle_regs,
            va_space=va_space,
        )
        bucket_blocks = max(64, int(phase_bucket_insns) // 8)
        r1 = mod.run_heatmap(
            sess,
            entry_va,
            sentinel,
            max_insns=int(max_insns),
            timeout_us=int(timeout_us),
            bucket_blocks=bucket_blocks,
            jaccard_threshold=float(jaccard_threshold),
            watch_ranges=watch_ranges,
        )
        if not r1.get("ok") or r1.get("error"):
            return False, None, str(r1.get("error") or "native L1 heatmap returned ok=False")

        final_pc = int(r1.get("finalPc", 0))
        return_x0 = int(r1.get("returnX0", 0))
        completed = final_pc == sentinel
        slide = wb.image_slide

        def _fva(v: int) -> str:
            return hex(v - slide) if (slide and v >= slide) else hex(v)

        raw_top_edges = r1.get("topEdges") or []
        top_edges: list[dict[str, Any]] = []
        by_src: dict[int, list[tuple[int, int, int, int]]] = {}
        for e in raw_top_edges:
            fk = int(e["fromPc"])
            tk = int(e["toPc"])
            hits = int(e["hits"])
            fseq = int(e["firstSeq"])
            lseq = int(e["lastSeq"])
            top_edges.append(
                {
                    "from": hex(fk),
                    "to": hex(tk),
                    "fromFileVa": _fva(fk),
                    "toFileVa": _fva(tk),
                    "hits": hits,
                    "firstSeq": fseq,
                    "lastSeq": lseq,
                }
            )
            by_src.setdefault(fk, []).append((tk, hits, fseq, lseq))

        disp_cands: list[dict[str, Any]] = []
        for src_pc, tgts in by_src.items():
            out_deg = len(tgts)
            if out_deg < 2:
                continue
            is_indirect_br = False
            if out_deg == 2:
                try:
                    raw_br = bytes(wb.uc.mem_read(src_pc, 4))
                    dis_br = list(wb.md.disasm(raw_br, src_pc))
                    if dis_br and dis_br[0].mnemonic.lower() in {"br", "braa", "braaz", "brab", "brabz"}:
                        is_indirect_br = True
                except Exception:
                    pass
            if out_deg >= 3 or is_indirect_br:
                tot_h = sum(t[1] for t in tgts)
                disp_cands.append(
                    {
                        "pc": hex(src_pc),
                        "fileVa": _fva(src_pc),
                        "kind": "centralized-dispatcher" if out_deg >= 3 else "threaded-indirect-br",
                        "outDegree": out_deg,
                        "totalHits": tot_h,
                        "firstSeq": min(t[2] for t in tgts),
                        "lastSeq": max(t[3] for t in tgts),
                        "sampleTargets": [hex(t[0]) for t in sorted(tgts, key=lambda x: -x[1])[:8]],
                    }
                )
        disp_cands.sort(key=lambda d: (-d["totalHits"] * d["outDegree"], -d["outDegree"]))

        exec_phases: list[dict[str, Any]] = []
        for ph in (r1.get("phases") or [])[:64]:
            top_pc_i = int(ph.get("topPc", 0))
            exec_phases.append(
                {
                    "phaseIndex": int(ph.get("phaseIndex", len(exec_phases))),
                    "startSeq": int(ph.get("startInsnEst", 0)),
                    "endSeq": int(ph.get("endInsnEst", 0)),
                    "startBlockSeq": int(ph.get("startBlockSeq", 0)),
                    "endBlockSeq": int(ph.get("endBlockSeq", 0)),
                    "uniqueBlocks": int(ph.get("uniquePcs", 0)),
                    "jaccardFromPrev": round(float(ph.get("jaccardFromPrev", 0.0)), 3),
                    "topPc": hex(top_pc_i),
                    "topFileVa": _fva(top_pc_i),
                }
            )

        out_records = _sync_native_session_back_to_workbench(
            sess, wb, outbufs, final_pc=final_pc, return_x0=return_x0
        )

        aes_scheds = _scan_native_session_crypto_schedules(sess, wb, sp) if scan_aes_schedules else list(wb.aes_schedules_captured)
        obs_fields = _build_wb_observability_fields(
            wb,
            stub_start_idx=stub_start_idx,
            stub_counts_start=stub_counts_start,
            sc_start_idx=sc_start_idx,
            jni_start_idx=jni_start_idx,
            objc_start_idx=objc_start_idx,
            lazy_start_idx=lazy_start_idx,
        )
        total_insns = int(r1.get("totalInsnsEst", 0))
        elapsed_ms = float(r1.get("elapsedMs", 0.0))

        res: dict[str, Any] = {
            "target": hex(entry_va),
            "returnX0": return_x0,
            "completed": completed,
            "endPc": hex(final_pc),
            "stopReason": "returned" if completed else "max_insns_reached",
            "traceMode": "heatmap",
            "nativeAccelerated": True,
            "nativeFallback": False,
            "nativeBackend": "dh-vmp-native",
            "nativeTier": "L1",
            "backend": "dh-vmp-native",
            "elapsedMs": elapsed_ms,
            "syscallCallbacksInvoked": int(r1.get("syscallCallbacksInvoked", 0)),
            "stubCallbacksInvoked": int(r1.get("stubCallbacksInvoked", 0)),
            "executedInsns": total_insns,
            "executedInsnsAccuracy": "native-rust-block-hook (bounded 5.2 MiB native edge table; low-frequency boundary callbacks)",
            "heatmap": {
                "uniqueEdges": int(r1.get("uniqueEdges", 0)),
                "totalBlocks": int(r1.get("totalBlocks", 0)),
                "totalInsnsEst": total_insns,
                "edgeTableOverflow": int(r1.get("overflowDrops", 0)),
                "edgeTableRamBytes": int(r1.get("edgeTableRamBytes", 0)),
                "phaseBucketInsns": int(phase_bucket_insns),
                "elapsedMs": elapsed_ms,
                "topEdges": top_edges,
                "topDispatchers": disp_cands[:16],
                "executionPhases": exec_phases,
            },
            "memoryMap": wb.memory_map_summary(),
            **obs_fields,
            "aesSchedules": aes_scheds,
            "traceRows": [],
        }
        if out_records:
            res["outbufs"] = out_records
        return True, res, None
    except Exception as exc:  # noqa: BLE001
        return False, None, f"native L1 heatmap bridge fallback: {exc}"
    finally:
        if sess is not None:
            try:
                sess.set_syscall_handler(None)
                sess.set_stub_handler(0, 0, None)
            except Exception:
                pass
            sess.close()


def run_native_parallel_diff_from_workbench(
    wb: Arm64EmuWorkbench,
    target: str | int,
    call_args: Sequence[int],
    *,
    base_patches: list[tuple[int, bytes]] | None = None,
    perturbed: list[tuple[str, list[tuple[int, bytes]]]] | None = None,
    max_insns: int = 5_000_000,
) -> tuple[bool, dict[str, Any] | None, str | None]:
    """Run Rust multi-core parallel COW differential stage segmentation (`diff_stages_parallel`)."""
    mod = load_native_module()
    if mod is None:
        return False, None, "dh_vmp_native unavailable"

    sess = None
    try:
        sess, entry_va, sentinel, _sp = build_native_session_from_workbench(wb, target, call_args)
        rep = mod.diff_runs(
            sess,
            entry_va,
            sentinel,
            base_patches=base_patches,
            perturbed=perturbed,
            max_insns=int(max_insns),
        )
        if not rep.get("ok"):
            return False, None, str(rep.get("error") or "native diff_stages_parallel failed")

        slide = wb.image_slide

        def _fva(v: int) -> str:
            return hex(v - slide) if (slide and v >= slide) else hex(v)

        enriched_stages: list[dict[str, Any]] = []
        for st in (rep.get("stages") or [])[:64]:
            addr_i = int(st.get("addr", 0))
            fpc = int(st.get("firstWriterPc", 0))
            lpc = int(st.get("lastWriterPc", 0))
            writer_fvas = sorted({_fva(p) for p in (fpc, lpc) if p})
            labels = list(st.get("affectedLabels") or [])
            enriched_stages.append(
                {
                    **st,
                    "baseVa": hex(addr_i),
                    "region": wb._classify_addr_region(addr_i),
                    "affectedBy": sorted(labels),
                    "writerFileVas": writer_fvas,
                    "firstWriteOrder": int(st.get("firstWriteSeq", 0)),
                    "lastWriteOrder": int(st.get("lastWriteSeq", 0)),
                    "basePreviewHex": st.get("baseHexPreview", ""),
                    "basePreviewAscii": st.get("asciiPreview", ""),
                }
            )
        out = {
            "ok": True,
            "nativeAccelerated": True,
            "nativeBackend": "dh-vmp-native",
            "workersUsed": int(rep.get("workersUsed", 0)),
            "elapsedMs": float(rep.get("elapsedMs", 0.0)),
            "baselineDirtyPages": int(rep.get("baselineDirtyPages", 0)),
            "stageCount": len(enriched_stages),
            "stages": enriched_stages,
        }
        return True, out, None
    except Exception as exc:  # noqa: BLE001
        return False, None, f"native parallel diff fallback: {exc}"
    finally:
        if sess is not None:
            sess.close()


def run_native_dfa_from_workbench(
    wb: Arm64EmuWorkbench,
    target: str | int,
    call_args: Sequence[int],
    ct_addr: int,
    *,
    alg: str = "aes128",
    known_pt: bytes | None = None,
    state_range: tuple[int, int] | None = None,
    target_pc: int | str | None = None,
    max_trials: int = 256,
    max_insns: int = 5_000_000,
) -> tuple[bool, dict[str, Any] | None, str | None]:
    """Run Rust automated parallel COW White-Box AES-128 or SM4-128 DFA master key recovery."""
    mod = load_native_module()
    if mod is None:
        return False, None, "dh_vmp_native unavailable"

    alg_norm = (alg or "aes128").strip().lower().replace("-", "").replace("_", "")
    if alg_norm in ("sm4", "sm4128"):
        alg_key = "sm4"
    elif alg_norm in ("aes", "aes128"):
        alg_key = "aes128"
    else:
        return False, None, f"Unsupported DFA algorithm: {alg!r} (expected 'aes128' or 'sm4')"

    resolved_tpc = 0
    tpc_was_symbol = False
    if target_pc is not None:
        if isinstance(target_pc, str) and not target_pc.startswith(("0x", "0X")) and not target_pc.isdigit():
            resolved_tpc = wb.resolve_symbol(target_pc)
            tpc_was_symbol = True
        else:
            resolved_tpc = int(target_pc, 0) if isinstance(target_pc, str) else int(target_pc)
            if 0 < resolved_tpc < _IMG_BASE and wb.image_slide:
                resolved_tpc += wb.image_slide

    sess = None
    try:
        sess, entry_va, sentinel, sp = build_native_session_from_workbench(
            wb, target, call_args, enable_hybrid_callbacks=False
        )
        # Try focused stack state range first when no explicit range is provided, then widen to all writes.
        attempts: list[tuple[tuple[int, int], int]] = []
        base_ranges = (
            [state_range]
            if state_range is not None
            else [(max(_STACK_BASE, sp - 0x400), sp), (0, 0)]
        )
        for sr in base_ranges:
            attempts.append((sr, resolved_tpc))
        # If a function symbol was passed for target_pc (e.g. `wb_sm4_round_state_hook`) and matched 0 writes,
        # also allow automatic full-stack write profiling fallback.
        if tpc_was_symbol and resolved_tpc != 0:
            for sr in base_ranges:
                attempts.append((sr, 0))

        last_rep: dict[str, Any] | None = None
        for sr, tpc in attempts:
            if alg_key == "sm4":
                rep = sess.dfa_attack_sm4_live(
                    entry_va,
                    sentinel,
                    int(ct_addr),
                    known_pt=known_pt,
                    state_range=sr,
                    target_pc=tpc,
                    max_trials=int(max_trials),
                    max_insns=int(max_insns),
                )
            else:
                rep = mod.run_dfa(
                    sess,
                    entry_va,
                    sentinel,
                    int(ct_addr),
                    alg="aes128",
                    known_pt=known_pt,
                    state_range=sr,
                    target_pc=tpc,
                    max_trials=int(max_trials),
                    max_insns=int(max_insns),
                )
            last_rep = rep
            if rep.get("ok"):
                return (
                    True,
                    {
                        "nativeAccelerated": True,
                        "nativeBackend": "dh-vmp-native",
                        "alg": alg_key,
                        "stateRangeUsed": [hex(sr[0]), hex(sr[1])],
                        **rep,
                    },
                    None,
                )
        assert last_rep is not None
        return (
            True,
            {
                "nativeAccelerated": True,
                "nativeBackend": "dh-vmp-native",
                "alg": alg_key,
                **last_rep,
            },
            None,
        )
    except Exception as exc:  # noqa: BLE001
        return False, None, f"native DFA bridge failed: {exc}"
    finally:
        if sess is not None:
            sess.close()


def _extract_edges_from_trace_path(path: str | Path, *, max_scan: int = 200_000) -> tuple[list[tuple[int, int]], dict[str, Any]]:
    """Extract deduplicated `(from_pc, to_pc)` edges from a TraceDB directory (`flow.row`) or JSONL trace."""
    p = Path(path).expanduser().resolve()
    edges: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    meta: dict[str, Any] = {"sourceKind": "none", "manifest": None}

    if p.is_dir():
        flow_f = p / "flow.row"
        man_f = p / "manifest.json"
        if man_f.is_file():
            try:
                meta["manifest"] = json.loads(man_f.read_text(encoding="utf-8"))
            except Exception:
                pass
        if flow_f.is_file():
            meta["sourceKind"] = "tracedb"
            with flow_f.open("r", encoding="utf-8") as fh:
                for idx, line in enumerate(fh):
                    if idx >= max_scan:
                        break
                    parts = line.rstrip("\n").split("\t")
                    if len(parts) < 3:
                        continue
                    try:
                        f_va = int(parts[1], 16)
                        t_va = int(parts[2], 16)
                    except ValueError:
                        continue
                    k = (f_va, t_va)
                    if k not in seen:
                        seen.add(k)
                        edges.append(k)
        return edges, meta

    if p.is_file():
        from .trace_io import load_trace_file

        meta["sourceKind"] = "jsonl"
        rows = load_trace_file(p, max_rows=max_scan)
        prev_pc: int | None = None
        for r in rows:
            src_s = r.get("from") or r.get("dispatchPc")
            dst_s = r.get("to") or r.get("handlerPc")
            if src_s and dst_s:
                f_va = int(str(src_s), 0)
                t_va = int(str(dst_s), 0)
                k = (f_va, t_va)
                if k not in seen:
                    seen.add(k)
                    edges.append(k)
                prev_pc = t_va
                continue
            addr_s = r.get("addr")
            if addr_s:
                cur_pc = int(str(addr_s), 0)
                if prev_pc is not None and (prev_pc + 4) != cur_pc:
                    k = (prev_pc, cur_pc)
                    if k not in seen:
                        seen.add(k)
                        edges.append(k)
                prev_pc = cur_pc
    return edges, meta


def _format_decompile_response(
    rep: dict[str, Any],
    *,
    entry_va: int,
    trace_source_kind: str,
    trace_edges_count: int,
    base_va: int | None = None,
) -> dict[str, Any]:
    pass_stats = rep.get("passStats") or {}
    verify_obj = rep.get("verify") or {}
    bit_exact = bool(verify_obj.get("bitExact", False))
    passed = int(verify_obj.get("vectorsPassed", 0))
    tested = int(verify_obj.get("vectorsTested", 0))
    out: dict[str, Any] = {
        "ok": bool(rep.get("ok")),
        "mode": "decompile_native",
        "nativeAccelerated": True,
        "nativeBackend": "dh-vmp-native",
        "entryVa": hex(entry_va),
        "traceSourceKind": trace_source_kind,
        "traceEdgesCount": int(trace_edges_count),
        "simbaLinearRewrites": int(pass_stats.get("simbaLinearRewrites", 0)),
        "simbaAffinePolyRewrites": int(pass_stats.get("simbaAffinePolyRewrites", 0)),
        "bitExactVerified": bit_exact,
        "degraded": not bit_exact,
        "vectorsPassed": passed,
        "vectorsTotal": tested,
        **rep,
    }
    if not bit_exact:
        reason = verify_obj.get("reason") or rep.get("error") or ("0 vectors tested" if tested == 0 else "output mismatch")
        if tested > 0 and passed == 0:
            out["warning"] = (
                f"DEGRADED DECOMPILATION: bit-exact verification failed (0/{tested} vectors passed; "
                f"reason={reason}). Emitted C/Python is incomplete or approximate and must NOT be "
                "treated as verified parity."
            )
        elif tested > 0:
            out["warning"] = (
                f"DEGRADED DECOMPILATION: partial verification ({passed}/{tested} vectors passed, "
                f"bitExactVerified=False; reason={reason}). Inspect unmodeled instructions or side effects."
            )
        else:
            out["warning"] = (
                f"DEGRADED DECOMPILATION: bit-exact verification did not verify any vectors "
                f"(vectorsTested=0; reason={reason})."
            )
    if base_va is not None:
        out["baseVa"] = hex(base_va)
    return out


def _normalize_buffer_specs(buffer_specs: Sequence[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
    if not buffer_specs:
        return None
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(buffer_specs):
        reg = int(item["reg"])
        entry: dict[str, Any] = {
            "reg": reg,
            "len": int(item.get("len", item.get("size", 16))),
            "isOutput": bool(item.get("isOutput", item.get("is_output", False))),
        }
        if item.get("baseVa") is not None or item.get("base_va") is not None:
            bv = item.get("baseVa", item.get("base_va"))
            entry["baseVa"] = int(bv, 0) if isinstance(bv, str) else int(bv)
        else:
            entry["baseVa"] = 0x6000_0000 + idx * 0x10000
        lr = item.get("lenReg", item.get("len_reg"))
        if lr is not None:
            entry["lenReg"] = int(lr)
        if item.get("fixedHex") or item.get("fixed_hex"):
            entry["fixedHex"] = str(item.get("fixedHex") or item.get("fixed_hex"))
        elif item.get("fixedStr") is not None or item.get("fixed_str") is not None:
            entry["fixedHex"] = str(item.get("fixedStr") if item.get("fixedStr") is not None else item.get("fixed_str")).encode("utf-8").hex()
        out.append(entry)
    return out


def _collect_known_symbols(img: LoadedImage | None, slide: int, extra: dict[int | str, str] | None = None) -> dict[int, str]:
    syms: dict[int, str] = {va: name for name, va in _NATIVE_LIBC_SYMS.items()}
    if img is not None:
        for sname, sva in img.symbols.items():
            syms[sva + slide] = sname
    if extra:
        for k, v in extra.items():
            va = int(k, 0) if isinstance(k, str) else int(k)
            syms[va] = str(v)
    return syms


def run_native_decompile_live_function(
    binary: str | Path,
    target: str | int,
    *,
    image_base: int | str = 0,
    name: str | None = None,
    param_count: int = 4,
    sample_args: Sequence[int | str] | None = None,
    buffer_specs: Sequence[dict[str, Any]] | None = None,
    known_symbols: dict[int | str, str] | None = None,
    max_steps: int = 500_000,
    max_nodes: int = 500_000,
    widening_threshold: int = 2,
    verify_vectors: int = 20,
    run_init_arrays: bool = False,
) -> dict[str, Any]:
    """Direct concrete-guided live stripped-binary decompilation via Rust `decompile_live_function`.

    Loads the ELF/Mach-O via `build_native_session_from_image` (or via `Arm64EmuWorkbench` when
    `run_init_arrays=True` so `.init_array`-decrypted VMP bytecode/LUTs are live in memory),
    runs a fast concrete pass on `sample_args`, lifts through VMP/CFF/BCF/VRF/Hensel-MBA/Mini-VM
    with loop widening + SiMBA + buffer/crypto summaries, and performs 20-vector bit-exact verification.
    """
    mod = load_native_module()
    if mod is None:
        raise RuntimeError(
            "mode='decompile_native' requires the Rust `dh_vmp_native` backend, which is not available"
        )
    base_va_i = int(image_base, 0) if isinstance(image_base, str) and image_base.strip() else int(image_base or 0)
    fn_name = name or (str(target) if isinstance(target, str) and not str(target).startswith(("0x", "0X")) else "decompiled_fn")
    parsed_samples: list[int] | None = None
    if sample_args:
        parsed_samples = [
            int(a, 0) if isinstance(a, str) else int(a)
            for a in sample_args
        ]
    norm_bufs = _normalize_buffer_specs(buffer_specs)
    if run_init_arrays:
        from .emu_workbench import Arm64EmuWorkbench

        wb = Arm64EmuWorkbench(binary, image_base=base_va_i or _IMG_BASE)
        wb.run_init_arrays()
        ep = wb.resolve_symbol(target)
        ks = _collect_known_symbols(wb.img, wb.image_slide, known_symbols)
        sess, resolved_ep, _sent, _sp = build_native_session_from_workbench(
            wb, ep, enable_hybrid_callbacks=False
        )
    else:
        img_obj = load_binary(binary)
        sess, resolved_ep, _sent, _sp, slide = build_native_session_from_image(
            img_obj,
            target,
            image_base=base_va_i or _IMG_BASE,
        )
        ks = _collect_known_symbols(img_obj, slide, known_symbols)
    try:
        rep = sess.decompile_live_function(
            entry_pc=resolved_ep,
            name=fn_name,
            param_count=int(param_count),
            sample_args=parsed_samples,
            buffer_params=norm_bufs,
            known_symbols=ks,
            max_steps=int(max_steps),
            max_nodes=int(max_nodes),
            widening_threshold=int(widening_threshold),
            verify_vectors=int(verify_vectors),
        )
    finally:
        sess.close()

    return _format_decompile_response(
        rep,
        entry_va=resolved_ep,
        trace_source_kind="live-binary-post-init" if run_init_arrays else "live-binary",
        trace_edges_count=0,
    )


def run_native_decompile_from_tracedb(
    path: str | Path | None = None,
    *,
    binary: str | Path | None = None,
    symbol: str | int | None = None,
    code_bytes_hex: str | None = None,
    entry_va: int | str | None = None,
    image_base: int | str = 0,
    name: str | None = None,
    param_count: int = 4,
    sample_args: Sequence[int | str] | None = None,
    buffer_specs: Sequence[dict[str, Any]] | None = None,
    known_symbols: dict[int | str, str] | None = None,
    max_steps: int = 500_000,
    max_nodes: int = 500_000,
    widening_threshold: int = 2,
    verify_vectors: int = 20,
    max_scan: int = 200_000,
    run_init_arrays: bool = False,
) -> dict[str, Any]:
    """Run Rust `NativeDecompiler` (`Specializer` + Loop Widening + Linear/Affine/Poly SiMBA +
    Bit-Exact Verifier) either guided by a TraceDB/JSONL `path` OR directly against a live
    stripped ELF/Mach-O `binary` + (`symbol` or `entry_va`) via `decompile_live_function`."""
    mod = load_native_module()
    if mod is None:
        raise RuntimeError(
            "mode='decompile_native' requires the Rust `dh_vmp_native` backend, which is not available"
        )

    effective_entry = entry_va if entry_va is not None else symbol
    fn_name = name or (
        str(effective_entry)
        if isinstance(effective_entry, str) and not str(effective_entry).startswith(("0x", "0X")) and not str(effective_entry).isdigit()
        else "decompiled_fn"
    )
    edges, trace_meta = (
        _extract_edges_from_trace_path(path, max_scan=max_scan)
        if str(path or "").strip()
        else ([], {"sourceKind": "none", "manifest": None})
    )

    base_va_i = int(image_base, 0) if isinstance(image_base, str) and image_base.strip() else int(image_base or 0)

    norm_bufs = _normalize_buffer_specs(buffer_specs)
    if code_bytes_hex:
        cleaned_hex = "".join(str(code_bytes_hex).split())
        code_bytes = bytes.fromhex(cleaned_hex)
        if effective_entry is not None:
            ep = int(effective_entry, 0) if isinstance(effective_entry, str) else int(effective_entry)
        elif edges:
            ep = edges[0][0]
        elif base_va_i:
            ep = base_va_i
        else:
            ep = 0x10_0000
        bva = base_va_i if base_va_i else ep
        ks_raw = {
            (int(k, 0) if isinstance(k, str) else int(k)): str(v)
            for k, v in (known_symbols or {}).items()
        } or None
        rep = mod.decompile_trace(
            code_bytes,
            entry_pc=ep,
            base_va=bva,
            name=fn_name,
            param_count=int(param_count),
            buffer_params=norm_bufs,
            known_symbols=ks_raw,
            trace_edges=edges or None,
            max_steps=int(max_steps),
            max_nodes=int(max_nodes),
            widening_threshold=int(widening_threshold),
            verify_vectors=int(verify_vectors),
        )
        return _format_decompile_response(
            rep,
            entry_va=ep,
            base_va=bva,
            trace_source_kind=trace_meta["sourceKind"],
            trace_edges_count=len(edges),
        )

    if binary:
        # Direct live stripped-binary decompilation when no TraceDB edges are provided (or sample_args explicitly passed)
        if (not edges or sample_args is not None) and effective_entry is not None:
            return run_native_decompile_live_function(
                binary,
                effective_entry,
                image_base=base_va_i,
                name=fn_name,
                param_count=int(param_count),
                sample_args=sample_args,
                buffer_specs=buffer_specs,
                known_symbols=known_symbols,
                max_steps=int(max_steps),
                max_nodes=int(max_nodes),
                widening_threshold=int(widening_threshold),
                verify_vectors=int(verify_vectors),
                run_init_arrays=bool(run_init_arrays),
            )

        from .emu_workbench import Arm64EmuWorkbench

        wb = Arm64EmuWorkbench(binary, image_base=base_va_i or _IMG_BASE)
        if run_init_arrays:
            wb.run_init_arrays()
        if effective_entry is not None:
            if isinstance(effective_entry, str) and not effective_entry.startswith(("0x", "0X")) and not effective_entry.isdigit():
                ep = wb.resolve_symbol(effective_entry)
            else:
                raw_ep = int(effective_entry, 0) if isinstance(effective_entry, str) else int(effective_entry)
                ep = raw_ep + wb.image_slide if (raw_ep < _IMG_BASE and wb.image_slide) else raw_ep
        elif edges:
            raw_ep = edges[0][0]
            ep = raw_ep + wb.image_slide if (raw_ep < _IMG_BASE and wb.image_slide) else raw_ep
        else:
            raise ValueError("mode='decompile_native' with `binary` requires `symbol`/`entry_va` or non-empty trace edges")

        aligned_edges: list[tuple[int, int]] = []
        for f_va, t_va in edges:
            af = f_va + wb.image_slide if (f_va < _IMG_BASE and wb.image_slide) else f_va
            at = t_va + wb.image_slide if (t_va < _IMG_BASE and wb.image_slide) else t_va
            aligned_edges.append((af, at))

        ks = _collect_known_symbols(wb.img, wb.image_slide, known_symbols)
        sess, resolved_ep, _sent, _sp = build_native_session_from_workbench(
            wb, ep, enable_hybrid_callbacks=False
        )
        try:
            rep = mod.decompile_trace(
                sess,
                entry_pc=resolved_ep,
                name=fn_name,
                param_count=int(param_count),
                buffer_params=norm_bufs,
                known_symbols=ks,
                trace_edges=aligned_edges or None,
                max_steps=int(max_steps),
                max_nodes=int(max_nodes),
                widening_threshold=int(widening_threshold),
                verify_vectors=int(verify_vectors),
            )
        finally:
            sess.close()

        return _format_decompile_response(
            rep,
            entry_va=resolved_ep,
            trace_source_kind=trace_meta["sourceKind"],
            trace_edges_count=len(aligned_edges),
        )

    raise ValueError("mode='decompile_native' requires either `code_bytes_hex` or `binary`")


__all__ = [
    "build_native_session_from_image",
    "build_native_session_from_workbench",
    "get_native_status",
    "load_native_module",
    "run_native_decompile_from_tracedb",
    "run_native_decompile_live_function",
    "run_native_dfa_from_workbench",
    "run_native_heatmap_from_workbench",
    "run_native_l0_from_workbench",
    "run_native_parallel_diff_from_workbench",
    "try_native_checkpoint",
    "try_native_decompile",
    "try_native_dfa",
    "try_native_diff",
    "try_native_heatmap",
]
