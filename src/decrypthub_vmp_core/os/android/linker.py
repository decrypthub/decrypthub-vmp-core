"""Android Sysroot Linker (`AndroidSysrootLinker`) & Bionic `PT_TLS` / `TPIDR_EL0` setup.

Supports loading real device-pulled `libc.so`, `libm.so`, `libc++_shared.so`, `libz.so`, etc.
with per-API-level caching in `~/.decrypthub/sysroot/android-api-<N>/` (or custom directory),
recursive `DT_NEEDED` resolution, optional `LiveBridge.pull_module` fetching, and Bionic
ARM64 TLS slot initialization (`TPIDR_EL0` + `R_AARCH64_TLS_TPREL64` / `R_AARCH64_TLSDESC`).
"""
from __future__ import annotations

import io
import os
import struct
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    from ...binary_loader import LoadedImage
    from ...emu_workbench import Arm64EmuWorkbench

DEFAULT_ANDROID_API_LEVEL = 34


def default_sysroot_dir(api_level: int = DEFAULT_ANDROID_API_LEVEL) -> Path:
    env_dir = os.environ.get("DECRYPTHUB_SYSROOT_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.home() / ".decrypthub" / "sysroot" / f"android-api-{int(api_level)}").resolve()


def setup_bionic_tls(
    wb: "Arm64EmuWorkbench",
    img: "LoadedImage | None" = None,
    *,
    tls_base: int | None = None,
) -> dict[str, Any]:
    """Initialize realistic Android Bionic ARM64 `TPIDR_EL0` TLS slots and optional `PT_TLS` template.

    Bionic ARM64 TLS layout around `TPIDR_EL0` (AOSP Android 10-15):
      slot -1 (-0x08): TLS_SLOT_BIONIC_TLS  -> bionic_tls* (pthread_key_data_t key_data[128] etc.)
      slot  0 (+0x00): TLS_SLOT_SELF        -> tls_base
      slot  1 (+0x08): TLS_SLOT_THREAD_ID   -> pthread_internal_t* (tid stored at common offsets)
      slot  2 (+0x10): TLS_SLOT_ERRNO       -> int* errno_ptr
      slot  3 (+0x18): TLS_SLOT_BIONIC_TLS  -> bionic_tls* (legacy alias)
      slot  4 (+0x20): TLS_SLOT_DTV         -> dtv*
      slot  5 (+0x28): TLS_SLOT_STACK_GUARD -> stack protector canary (0x5A5A_CAFE_BABE_1337)
    """
    from ...emu_stubs import _TLS_BASE

    base = tls_base if tls_base is not None else _TLS_BASE
    uc = wb.uc
    if hasattr(wb, "_map_missing_range"):
        wb._map_missing_range(base - 0x1000, base + 0x7000)

    pthread_struct = base + 0x200
    errno_ptr = base + 0x180
    dtv_ptr = base + 0x600
    bionic_tls_ptr = base + 0x2000  # 8 KiB dedicated bionic_tls (key_data[128], buffers)
    static_tls_data = base + 0x4000  # 12 KiB PT_TLS static template area

    # Populate Bionic TLS slot pointers (including negative slot -1 at [TPIDR_EL0, #-8])
    uc.mem_write(base - 0x08, struct.pack("<Q", bionic_tls_ptr))
    uc.mem_write(base + 0x00, struct.pack("<QQQQQ", base, pthread_struct, errno_ptr, bionic_tls_ptr, dtv_ptr))
    uc.mem_write(base + 0x28, struct.pack("<Q", 0x5A5A_CAFE_BABE_1337))
    uc.mem_write(errno_ptr, struct.pack("<i", 0))
    # Populate pid/tid in synthetic pthread_internal_t header so Bionic inline accessors see valid tid
    pid_val = int(wb.vfs.pid) if hasattr(wb, "vfs") else 12345
    uc.mem_write(pthread_struct, struct.pack("<QQII", pthread_struct, 0, pid_val, pid_val))

    wb._errno_ptr = errno_ptr
    pt_tls_info: dict[str, Any] | None = None

    if img is not None and img.fmt == "elf":
        try:
            from elftools.elf.elffile import ELFFile

            elf = ELFFile(io.BytesIO(img.data))
            for seg in elf.iter_segments():
                if seg["p_type"] != "PT_TLS":
                    continue
                filesz = int(seg["p_filesz"])
                memsz = int(seg["p_memsz"])
                foff = int(seg["p_offset"])
                cap = min(memsz, 0x3000)
                if filesz > 0 and foff + filesz <= len(img.data):
                    uc.mem_write(static_tls_data, img.data[foff:foff + min(filesz, cap)])
                if cap > filesz:
                    uc.mem_write(static_tls_data + filesz, b"\x00" * (cap - filesz))
                pt_tls_info = {"filesz": filesz, "memsz": memsz, "base": hex(static_tls_data)}
                break
        except Exception:
            pt_tls_info = None

        # Resolve ARM64 TLS relocations (R_AARCH64_TLS_TPREL64 / R_AARCH64_TLSDESC)
        tprel_base_off = static_tls_data - base  # offset relative to TPIDR_EL0
        for slot_va, rinfo in (img.tls_relocs or {}).items():
            r_type = int(rinfo.get("r_type", 0))
            addend = int(rinfo.get("addend", 0))
            guest_slot = slot_va + wb.image_slide
            if r_type == 1030:  # R_AARCH64_TLS_TPREL64
                uc.mem_write(guest_slot, struct.pack("<Q", (tprel_base_off + addend) & 0xFFFFFFFFFFFFFFFF))
            elif r_type == 1028:  # R_AARCH64_TLS_DTPMOD64
                uc.mem_write(guest_slot, struct.pack("<Q", 1))
            elif r_type == 1029:  # R_AARCH64_TLS_DTPREL64
                uc.mem_write(guest_slot, struct.pack("<Q", addend & 0xFFFFFFFFFFFFFFFF))
            elif r_type == 1031:  # R_AARCH64_TLSDESC: pair (resolver_fn, arg) -> returns offset in x0
                resolver_stub = wb._get_or_create_stub("__tlsdesc_return")
                uc.mem_write(guest_slot, struct.pack("<QQ", resolver_stub, (tprel_base_off + addend) & 0xFFFFFFFFFFFFFFFF))

    return {
        "tlsBase": hex(base),
        "errnoPtr": hex(errno_ptr),
        "pthreadStruct": hex(pthread_struct),
        "ptTls": pt_tls_info,
        "tlsRelocsPatched": len(img.tls_relocs) if (img is not None and img.tls_relocs) else 0,
    }


class AndroidSysrootLinker:
    """Recursive `DT_NEEDED` sysroot linker with per-API caching & optional live `pull_module`."""

    def __init__(
        self,
        *,
        api_level: int = DEFAULT_ANDROID_API_LEVEL,
        sysroot_dir: str | Path | None = None,
        extra_search_dirs: list[str | Path] | None = None,
        pull_module: Callable[[str], bytes | None] | None = None,
    ) -> None:
        self.api_level = int(api_level)
        self.sysroot_dir = Path(sysroot_dir).expanduser().resolve() if sysroot_dir else default_sysroot_dir(self.api_level)
        self.extra_search_dirs = [Path(d).expanduser().resolve() for d in (extra_search_dirs or [])]
        self.pull_module = pull_module
        self.loaded_names: set[str] = set()

    def _find_library(self, lib_name: str) -> Path | None:
        base_name = Path(lib_name).name
        for d in [*self.extra_search_dirs, self.sysroot_dir]:
            cand = d / base_name
            if cand.is_file():
                return cand
            cand_lib64 = d / "system" / "lib64" / base_name
            if cand_lib64.is_file():
                return cand_lib64
        # Optional online pull + cache into sysroot_dir
        if self.pull_module is not None:
            try:
                blob = self.pull_module(base_name)
            except Exception:
                blob = None
            if blob and len(blob) >= 64 and blob[:4] == b"\x7fELF":
                self.sysroot_dir.mkdir(parents=True, exist_ok=True)
                dest = self.sysroot_dir / base_name
                dest.write_bytes(blob)
                return dest
        return None

    def load_needed_recursive(
        self,
        wb: "Arm64EmuWorkbench",
        root_img: "LoadedImage | None" = None,
        *,
        skip_libs: set[str] | None = None,
        max_depth: int = 4,
    ) -> dict[str, Any]:
        """Recursively resolve and mount `DT_NEEDED` dependencies available in sysroot."""
        img = root_img or wb.img
        if img is None:
            return {"loaded": [], "missing": [], "sysrootDir": str(self.sysroot_dir)}
        skips = set(skip_libs or ())
        self.loaded_names.add(Path(img.path).name)
        loaded: list[dict[str, Any]] = []
        missing: list[str] = []

        queue: list[tuple[str, int]] = [(lib, 0) for lib in (img.needed_libs or ())]
        seen_missing: set[str] = set()

        while queue:
            lib_name, depth = queue.pop(0)
            base_name = Path(lib_name).name
            if base_name in self.loaded_names or base_name in skips or depth > max_depth:
                continue
            found_path = self._find_library(base_name)
            if found_path is None:
                if base_name not in seen_missing:
                    seen_missing.add(base_name)
                    missing.append(base_name)
                continue
            self.loaded_names.add(base_name)
            info = wb.load_extra_image(found_path)
            loaded.append({"name": base_name, **info})
            # Enqueue transitive DT_NEEDED from the newly loaded companion image
            if wb.extra_images:
                child_img = wb.extra_images[-1][0]
                for child_need in (child_img.needed_libs or ()):
                    cn = Path(child_need).name
                    if cn not in self.loaded_names and cn not in skips:
                        queue.append((cn, depth + 1))

        tls_info = setup_bionic_tls(wb, img)
        return {
            "sysrootDir": str(self.sysroot_dir),
            "apiLevel": self.api_level,
            "loaded": loaded,
            "missing": missing,
            "tls": tls_info,
        }


__all__ = [
    "AndroidSysrootLinker",
    "DEFAULT_ANDROID_API_LEVEL",
    "default_sysroot_dir",
    "setup_bionic_tls",
]
