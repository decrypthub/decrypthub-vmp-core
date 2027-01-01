"""Android Bionic system properties (`__system_property_get/find/read/read_callback`)."""
from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

try:
    from unicorn import arm64_const as A
except ImportError:  # pragma: no cover
    A = None  # type: ignore[assignment]

if TYPE_CHECKING:
    from ..emu_workbench import Arm64EmuWorkbench

DEFAULT_ANDROID_PROPERTIES: dict[str, str] = {
    "ro.build.version.sdk": "34",
    "ro.build.version.release": "14",
    "ro.build.version.security_patch": "2024-08-05",
    "ro.build.id": "AP2A.240805.005",
    "ro.build.display.id": "AP2A.240805.005",
    "ro.build.type": "user",
    "ro.build.tags": "release-keys",
    "ro.build.fingerprint": "google/shiba/shiba:14/AP2A.240805.005/12025142:user/release-keys",
    "ro.product.model": "Pixel 8",
    "ro.product.brand": "google",
    "ro.product.name": "shiba",
    "ro.product.device": "shiba",
    "ro.product.manufacturer": "Google",
    "ro.product.cpu.abi": "arm64-v8a",
    "ro.product.cpu.abilist": "arm64-v8a,armeabi-v7a,armeabi",
    "ro.product.cpu.abilist64": "arm64-v8a",
    "ro.arch": "arm64",
    "ro.hardware": "shiba",
    "ro.board.platform": "zuma",
    "ro.debuggable": "0",
    "ro.secure": "1",
    "ro.boot.verifiedbootstate": "green",
    "ro.boot.flash.locked": "1",
    "ro.boot.vbmeta.device_state": "locked",
    "ro.kernel.qemu": "0",
    "init.svc.adbd": "stopped",
    "sys.usb.state": "none",
    "persist.sys.timezone": "Asia/Shanghai",
    "persist.sys.locale": "zh-CN",
    "gsm.version.baseband": "g5300q-240418-240621-B-12000123",
}


class AndroidSystemProperties:
    """Configurable Android system property store wired to Bionic `__system_property_*` hooks."""

    def __init__(self, overrides: dict[str, str] | None = None) -> None:
        self.props: dict[str, str] = dict(DEFAULT_ANDROID_PROPERTIES)
        if overrides:
            for k, v in overrides.items():
                self.props[str(k)] = str(v)
        # Map guest prop_info* address -> property name (and reverse cache)
        self._prop_info_by_name: dict[str, int] = {}
        self._prop_name_by_ptr: dict[int, str] = {}
        self._prop_cstr_cache: dict[str, tuple[int, int]] = {}  # name -> (name_ptr, val_ptr)

    def get(self, name: str, default: str | None = None) -> str | None:
        return self.props.get(name, default)

    def set(self, name: str, value: str) -> None:
        self.props[str(name)] = str(value)
        self._prop_cstr_cache.pop(str(name), None)

    def update(self, mapping: dict[str, str]) -> None:
        for k, v in mapping.items():
            self.set(k, v)

    def as_build_prop(self) -> bytes:
        lines = [f"{k}={v}" for k, v in sorted(self.props.items())]
        return ("\n".join(lines) + "\n").encode("utf-8")

    def _ensure_prop_info(self, wb: "Arm64EmuWorkbench", name: str) -> int:
        val = self.props.get(name)
        if val is None:
            return 0
        ptr = self._prop_info_by_name.get(name)
        if ptr is None:
            # Allocate a realistic 128-byte Bionic `prop_info` layout:
            # offset 0: serial(u32), offset 4: value[92], offset 96: name[32+]
            ptr = wb.malloc(256)
            self._prop_info_by_name[name] = ptr
            self._prop_name_by_ptr[ptr] = name
        raw_val = val.encode("utf-8")[:91] + b"\x00"
        raw_name = name.encode("utf-8")[:155] + b"\x00"
        wb.uc.mem_write(ptr, struct.pack("<I", 1))
        wb.uc.mem_write(ptr + 4, raw_val)
        wb.uc.mem_write(ptr + 96, raw_name)
        return ptr

    def register_stubs(self, wb: "Arm64EmuWorkbench") -> None:
        uc = wb.uc

        def s_prop_get() -> None:
            name_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            val_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            name = wb.read_cstr(name_p, 256).decode("utf-8", "replace") if name_p >= 0x10000 else ""
            val = self.props.get(name)
            wb.stub_calls.append({"name": "__system_property_get", "key": name, "found": val is not None})
            if val is None:
                if val_p >= 0x10000:
                    uc.mem_write(val_p, b"\x00")
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
                return
            raw = val.encode("utf-8")[:91]
            if val_p >= 0x10000:
                uc.mem_write(val_p, raw + b"\x00")
            uc.reg_write(A.UC_ARM64_REG_X0, len(raw))

        def s_property_get() -> None:
            # libcutils property_get(key, value, default_value)
            name_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            val_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            def_p = int(uc.reg_read(A.UC_ARM64_REG_X2))
            name = wb.read_cstr(name_p, 256).decode("utf-8", "replace") if name_p >= 0x10000 else ""
            val = self.props.get(name)
            if val is None and def_p >= 0x10000:
                val = wb.read_cstr(def_p, 256).decode("utf-8", "replace")
            raw = (val or "").encode("utf-8")[:91]
            if val_p >= 0x10000:
                uc.mem_write(val_p, raw + b"\x00")
            uc.reg_write(A.UC_ARM64_REG_X0, len(raw))

        def s_prop_find() -> None:
            name_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            name = wb.read_cstr(name_p, 256).decode("utf-8", "replace") if name_p >= 0x10000 else ""
            ptr = self._ensure_prop_info(wb, name)
            wb.stub_calls.append({"name": "__system_property_find", "key": name, "found": ptr != 0})
            uc.reg_write(A.UC_ARM64_REG_X0, ptr)

        def s_prop_read() -> None:
            pi = int(uc.reg_read(A.UC_ARM64_REG_X0))
            name_out = int(uc.reg_read(A.UC_ARM64_REG_X1))
            val_out = int(uc.reg_read(A.UC_ARM64_REG_X2))
            name = self._prop_name_by_ptr.get(pi)
            if name is None or name not in self.props:
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
                return
            val = self.props[name]
            raw_v = val.encode("utf-8")[:91]
            if name_out >= 0x10000:
                uc.mem_write(name_out, name.encode("utf-8")[:155] + b"\x00")
            if val_out >= 0x10000:
                uc.mem_write(val_out, raw_v + b"\x00")
            uc.reg_write(A.UC_ARM64_REG_X0, len(raw_v))

        def s_prop_read_callback() -> None:
            # void __system_property_read_callback(const prop_info* pi, callback, void* cookie)
            # callback signature: void (*)(void* cookie, const char* name, const char* value, uint32_t serial)
            pi = int(uc.reg_read(A.UC_ARM64_REG_X0))
            cb_fn = int(uc.reg_read(A.UC_ARM64_REG_X1))
            cookie = int(uc.reg_read(A.UC_ARM64_REG_X2))
            name = self._prop_name_by_ptr.get(pi)
            caller_lr = int(uc.reg_read(A.UC_ARM64_REG_LR))
            if name is None or name not in self.props or cb_fn < 0x10000:
                uc.reg_write(A.UC_ARM64_REG_X16, caller_lr)
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
                return
            val = self.props[name]
            cached = self._prop_cstr_cache.get(name)
            if cached is None:
                n_ptr = wb.alloc_cstr(name)
                v_ptr = wb.alloc_cstr(val)
                cached = (n_ptr, v_ptr)
                self._prop_cstr_cache[name] = cached
            n_ptr, v_ptr = cached
            # Redirect cleanly to guest callback via trampoline (no recursive emu_start!)
            wb._redirect_via_trampoline(
                target_fn=cb_fn,
                caller_lr=caller_lr,
                arg_regs={0: cookie, 1: n_ptr, 2: v_ptr, 3: 1},
                return_x0=0,
            )

        wb._register_stub("__system_property_get", s_prop_get)
        wb._register_stub("property_get", s_property_get)
        wb._register_stub("__system_property_find", s_prop_find)
        wb._register_stub("__system_property_read", s_prop_read)
        wb._register_trampoline_stub("__system_property_read_callback", s_prop_read_callback)


__all__ = ["AndroidSystemProperties", "DEFAULT_ANDROID_PROPERTIES"]
