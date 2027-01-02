"""Chomper-inspired Python Objective-C Runtime (`ObjcRuntime`) for ARM64 iOS emulation.

Manages:
- `objc_getClass` / `objc_lookUpClass` / `objc_getMetaClass` / `object_getClass` / `class_getName`
- `sel_registerName` / `sel_getName`
- `objc_alloc` / `objc_alloc_init` / `objc_allocWithZone` / `objc_retain` / `objc_release` /
  `objc_autorelease` / `objc_autoreleaseReturnValue` / `objc_retainAutoreleasedReturnValue` /
  `objc_storeStrong` / `objc_autoreleasePoolPush` / `objc_autoreleasePoolPop`
- `objc_msgSend` dispatching Python-backed Foundation/UIKit mocks:
  `NSString`, `NSMutableString`, `NSData`, `NSMutableData`, `NSArray`, `NSMutableArray`,
  `NSDictionary`, `NSMutableDictionary`, `NSNumber`, `NSBundle`, `UIDevice`,
  `NSProcessInfo`, `NSUserDefaults`, `NSUUID`, `NSObject`
- Custom selector mocks (`mock_selector`), `PatchOverlayManager` hooks, and automatic
  `LiveBridge.rpc_call` fallback & boundary recording for unmocked selectors!
"""
from __future__ import annotations

import base64
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable

try:
    from unicorn import arm64_const as A
    _XREGS = [getattr(A, f"UC_ARM64_REG_X{i}") for i in range(31)]
except ImportError:  # pragma: no cover
    A = None  # type: ignore[assignment]
    _XREGS = []

from ...binary_loader import strip_arm64_pac
from ...emu_jni import _s32


def _strip_ios_ptr(ptr: int) -> int:
    return strip_arm64_pac(ptr, va_bits=40)

if TYPE_CHECKING:
    from ...emu_workbench import Arm64EmuWorkbench


@dataclass
class ObjcObject:
    cls_name: str
    value: Any = None
    is_class: bool = False
    refcount: int = 1
    cstr_ptr: int = 0
    bytes_ptr: int = 0


class ObjcRuntime:
    """Self-contained, hackable Objective-C runtime backed by real heap pointers in Unicorn."""

    def __init__(
        self,
        wb: "Arm64EmuWorkbench",
        *,
        bundle_id: str = "com.example.iosapp",
        bundle_path: str = "/var/containers/Bundle/Application/00000000-0000-0000-0000-000000000001/App.app",
        device_model: str = "iPhone",
        system_version: str = "17.5",
        idfv: str = "11111111-2222-3333-4444-555555555555",
    ) -> None:
        self.wb = wb
        self.bundle_id = bundle_id
        self.bundle_path = bundle_path
        self.device_model = device_model
        self.system_version = system_version
        self.idfv = idfv

        self._classes: dict[str, int] = {}
        self._selectors: dict[str, int] = {}
        self._sel_by_ptr: dict[int, str] = {}
        self._objects: dict[int, ObjcObject] = {}
        self._custom_mocks: dict[tuple[str, str], Any] = {}
        self._user_defaults: dict[str, Any] = {}
        self._info_plist: dict[str, Any] = {
            "CFBundleIdentifier": bundle_id,
            "CFBundleShortVersionString": "1.0.0",
            "CFBundleVersion": "100",
            "CFBundleName": "App",
        }
        self._pool_stack: list[list[int]] = []
        self.objc_calls: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Object / Class / Selector Allocation Helpers
    # ------------------------------------------------------------------
    def get_class(self, cls_name: str) -> int:
        if cls_name in self._classes:
            return self._classes[cls_name]
        ptr = self.wb.malloc(32)
        self.wb.uc.mem_write(ptr, struct.pack("<QQ", ptr, 0))
        self._classes[cls_name] = ptr
        self._objects[ptr] = ObjcObject(cls_name=cls_name, value=cls_name, is_class=True)
        return ptr

    def register_selector(self, sel_name: str) -> int:
        if sel_name in self._selectors:
            return self._selectors[sel_name]
        ptr = self.wb.alloc_cstr(sel_name)
        self._selectors[sel_name] = ptr
        self._sel_by_ptr[ptr] = sel_name
        return ptr

    def selector_name(self, sel_ptr: int) -> str:
        sel_ptr = _strip_ios_ptr(sel_ptr)
        if sel_ptr in self._sel_by_ptr:
            return self._sel_by_ptr[sel_ptr]
        if sel_ptr >= 0x10000:
            nm = self.wb.read_cstr(sel_ptr, 256).decode("utf-8", "replace")
            if nm:
                self._sel_by_ptr[sel_ptr] = nm
                return nm
        return ""

    def new_object(self, cls_name: str, value: Any = None) -> int:
        isa = self.get_class(cls_name)
        ptr = self.wb.malloc(32)
        self.wb.uc.mem_write(ptr, struct.pack("<QQ", isa, 0))
        self._objects[ptr] = ObjcObject(cls_name=cls_name, value=value, is_class=False)
        return ptr

    def new_nsstring(self, text: str) -> int:
        return self.new_object("NSString", str(text))

    def new_nsdata(self, data: bytes | bytearray, *, mutable: bool = False) -> int:
        return self.new_object("NSMutableData" if mutable else "NSData", bytearray(data))

    def new_nsnumber(self, num: int | float | bool) -> int:
        return self.new_object("NSNumber", num)

    def new_nsarray(self, items: list[Any], *, mutable: bool = False) -> int:
        return self.new_object("NSMutableArray" if mutable else "NSArray", list(items))

    def new_nsdict(self, mapping: dict[str, Any], *, mutable: bool = False) -> int:
        return self.new_object("NSMutableDictionary" if mutable else "NSDictionary", dict(mapping))

    def get_object(self, ptr: int) -> ObjcObject | None:
        ptr = _strip_ios_ptr(ptr)
        if ptr in self._objects:
            return self._objects[ptr]
        # Auto-recognize static Mach-O CFConstantString structs in memory: [isa, flags, data_ptr, length]
        if ptr >= 0x10000:
            try:
                _isa, flags, raw_data_ptr, length = struct.unpack("<QQQQ", bytes(self.wb.uc.mem_read(ptr, 32)))
                data_ptr = _strip_ios_ptr(raw_data_ptr)
                if 0 <= length <= 4096 and data_ptr >= 0x10000 and (flags & 0xFF0) in (0x7C0, 0x7D0):
                    is_u16 = bool(flags & 0x10)
                    raw = bytes(self.wb.uc.mem_read(data_ptr, length * (2 if is_u16 else 1)))
                    txt = raw.decode("utf-16-le" if is_u16 else "utf-8", "replace")
                    obj = ObjcObject(cls_name="NSString", value=txt, cstr_ptr=(0 if is_u16 else data_ptr))
                    self._objects[ptr] = obj
                    return obj
            except Exception:
                pass
        return None

    def unwrap_python(self, ptr: int) -> Any:
        obj = self.get_object(_strip_ios_ptr(ptr))
        if obj is None:
            return None
        return obj.value

    def wrap_python(self, val: Any) -> int:
        if val is None:
            return 0
        if isinstance(val, int) and val in self._objects:
            return val
        if isinstance(val, bool):
            return self.new_nsnumber(val)
        if isinstance(val, int):
            return val
        if isinstance(val, str):
            return self.new_nsstring(val)
        if isinstance(val, (bytes, bytearray)):
            return self.new_nsdata(val)
        if isinstance(val, list):
            return self.new_nsarray([self.wrap_python(x) for x in val])
        if isinstance(val, dict):
            return self.new_nsdict({str(k): self.wrap_python(v) for k, v in val.items()})
        return self.new_object("NSObject", val)

    def mock_selector(self, cls_name: str, selector: str, handler: Any) -> None:
        """Register a custom Python mock or constant value for `[cls_name selector]`."""
        self._custom_mocks[(str(cls_name), str(selector))] = handler

    # ------------------------------------------------------------------
    # Message Dispatch Core
    # ------------------------------------------------------------------
    def _dispatch_msg(self, recv_ptr: int, sel_name: str, args: list[int]) -> int:
        recv_ptr = _strip_ios_ptr(recv_ptr)
        if recv_ptr == 0:
            return 0  # Objective-C nil-messaging safely returns 0

        obj = self.get_object(recv_ptr)
        cls_name = obj.cls_name if obj is not None else "NSObject"
        is_cls = obj.is_class if obj is not None else False
        rec: dict[str, Any] = {
            "class": cls_name,
            "selector": sel_name,
            "isClassMethod": is_cls,
            "receiver": hex(recv_ptr),
        }
        self.objc_calls.append(rec)

        # 1. Explicit custom mock on this runtime
        custom = self._custom_mocks.get((cls_name, sel_name)) or self._custom_mocks.get(("*", sel_name))
        if custom is not None:
            rv = custom(self.wb, self, recv_ptr, args) if callable(custom) else custom
            return self.wrap_python(rv)

        # 2. User hot-patch overlay ObjC mocks (crash-isolated)
        overlay = getattr(self.wb, "patch_overlay", None)
        if overlay is not None:
            handled, rv = overlay.invoke_objc_mock(cls_name, sel_name, self.wb, self, recv_ptr, args)
            if handled:
                rec["patchedByOverlay"] = True
                return self.wrap_python(rv)

        # 3. Built-in Foundation / UIKit mock dispatch
        handled, rv_int = self._dispatch_builtin(obj, cls_name, is_cls, recv_ptr, sel_name, args)
        if handled:
            return rv_int

        # 4. Automatic Live RPC fallback when LiveBridge.rpc_call is attached
        rpc_fn = getattr(self.wb, "_live_rpc_call", None)
        if callable(rpc_fn):
            try:
                rpc_resp = rpc_fn({
                    "kind": "objc",
                    "class": cls_name,
                    "selector": sel_name,
                    "isClassMethod": is_cls,
                    "receiver": obj.value if (obj is not None and isinstance(obj.value, (str, int, float, bool))) else hex(recv_ptr),
                    "args": [self.unwrap_python(a) if a in self._objects else a for a in args[:6]],
                })
                if isinstance(rpc_resp, dict) and rpc_resp.get("ok", True):
                    rec["resolvedVia"] = "live-rpc"
                    rpc_val = rpc_resp.get("result")
                    if isinstance(rpc_val, (str, int, float, bool)) or rpc_val is None:
                        if not hasattr(self.wb, "_recorded_rpc_objc_mocks"):
                            self.wb._recorded_rpc_objc_mocks = {}
                        self.wb._recorded_rpc_objc_mocks[f"{cls_name}.{sel_name}"] = rpc_val
                    return self.wrap_python(rpc_val)
            except Exception as exc:  # noqa: BLE001
                rec["rpcError"] = str(exc)

        rec["unhandled"] = True
        self.wb.stub_calls.append({"name": f"objc_msgSend[{cls_name} {sel_name}]", "unhandled": True})
        return 0

    def _dispatch_builtin(
        self,
        obj: ObjcObject | None,
        cls_name: str,
        is_cls: bool,
        recv_ptr: int,
        sel: str,
        args: list[int],
    ) -> tuple[bool, int]:
        uc = self.wb.uc

        # Universal NSObject lifecycle / introspection
        if sel in ("alloc", "allocWithZone:"):
            init_val: Any = None
            if cls_name in ("NSString", "NSMutableString"):
                init_val = ""
            elif cls_name in ("NSData", "NSMutableData"):
                init_val = bytearray()
            elif cls_name in ("NSArray", "NSMutableArray"):
                init_val = []
            elif cls_name in ("NSDictionary", "NSMutableDictionary"):
                init_val = {}
            return True, self.new_object(cls_name, init_val)
        if sel == "init":
            return True, recv_ptr
        if sel == "new":
            inst = self._dispatch_builtin(obj, cls_name, True, recv_ptr, "alloc", [])[1]
            return True, inst
        if sel in ("retain", "autorelease", "copy", "mutableCopy"):
            if obj is not None:
                obj.refcount += 1
            return True, recv_ptr
        if sel == "release":
            if obj is not None and obj.refcount > 0:
                obj.refcount -= 1
            return True, 0
        if sel == "class":
            return True, self.get_class(cls_name)
        if sel == "description":
            txt = str(obj.value) if obj is not None else cls_name
            return True, self.new_nsstring(txt)
        if sel == "isKindOfClass:":
            other = self.get_object(args[0]) if args else None
            return True, (1 if (other is not None and other.cls_name == cls_name) else 0)
        if sel == "respondsToSelector:":
            return True, 1

        # NSString / NSMutableString
        if cls_name in ("NSString", "NSMutableString"):
            if sel in ("stringWithUTF8String:", "stringWithCString:encoding:"):
                s = self.wb.read_cstr(args[0]).decode("utf-8", "replace") if args else ""
                return True, self.new_object(cls_name, s)
            if sel in ("initWithUTF8String:", "initWithCString:encoding:"):
                s = self.wb.read_cstr(args[0]).decode("utf-8", "replace") if args else ""
                if obj is not None:
                    obj.value = s
                    obj.cstr_ptr = 0
                return True, recv_ptr
            if sel in ("initWithData:encoding:", "stringWithString:"):
                src = self.get_object(args[0]) if args else None
                if src is not None:
                    txt = bytes(src.value).decode("utf-8", "replace") if isinstance(src.value, (bytes, bytearray)) else str(src.value or "")
                    if is_cls:
                        return True, self.new_object(cls_name, txt)
                    if obj is not None:
                        obj.value = txt
                        obj.cstr_ptr = 0
                return True, recv_ptr
            if sel == "string":
                return True, self.new_object(cls_name, "")
            if sel in ("UTF8String", "cStringUsingEncoding:"):
                if obj is None:
                    return True, 0
                if not obj.cstr_ptr:
                    obj.cstr_ptr = self.wb.alloc_cstr(str(obj.value or ""))
                return True, obj.cstr_ptr
            if sel == "length":
                return True, len(str(obj.value or "")) if obj is not None else 0
            if sel == "lengthOfBytesUsingEncoding:":
                return True, len(str(obj.value or "").encode("utf-8")) if obj is not None else 0
            if sel == "dataUsingEncoding:":
                raw = str(obj.value or "").encode("utf-8") if obj is not None else b""
                return True, self.new_nsdata(raw)
            if sel == "isEqualToString:":
                other = self.get_object(args[0]) if args else None
                eq = (obj is not None and other is not None and str(obj.value) == str(other.value))
                return True, (1 if eq else 0)
            if sel == "stringByAppendingString:":
                other = self.get_object(args[0]) if args else None
                base_s = str(obj.value or "") if obj is not None else ""
                add_s = str(other.value or "") if other is not None else ""
                return True, self.new_nsstring(base_s + add_s)
            if sel == "appendString:":
                other = self.get_object(args[0]) if args else None
                if obj is not None and other is not None:
                    obj.value = str(obj.value or "") + str(other.value or "")
                    obj.cstr_ptr = 0
                return True, 0
            if sel == "substringWithRange:":
                loc = int(args[0]) if len(args) > 0 else 0
                ln = int(args[1]) if len(args) > 1 else 0
                base_s = str(obj.value or "") if obj is not None else ""
                return True, self.new_nsstring(base_s[loc:loc + ln])
            if sel == "intValue":
                try:
                    return True, int(str(obj.value or "0").strip()) & 0xFFFFFFFF
                except ValueError:
                    return True, 0

        # NSData / NSMutableData
        if cls_name in ("NSData", "NSMutableData"):
            if sel in ("dataWithBytes:length:", "dataWithBytesNoCopy:length:", "dataWithBytesNoCopy:length:freeWhenDone:"):
                ptr_b, ln = (args[0], int(args[1])) if len(args) >= 2 else (0, 0)
                raw = bytes(uc.mem_read(ptr_b, min(ln, 4 * 1024 * 1024))) if (ptr_b >= 0x10000 and ln > 0) else b""
                return True, self.new_nsdata(raw, mutable=(cls_name == "NSMutableData"))
            if sel == "data":
                return True, self.new_nsdata(b"", mutable=(cls_name == "NSMutableData"))
            if sel == "dataWithCapacity:":
                return True, self.new_nsdata(b"", mutable=True)
            if sel in ("initWithBytes:length:", "initWithBytesNoCopy:length:"):
                ptr_b, ln = (args[0], int(args[1])) if len(args) >= 2 else (0, 0)
                raw = bytes(uc.mem_read(ptr_b, min(ln, 4 * 1024 * 1024))) if (ptr_b >= 0x10000 and ln > 0) else b""
                if obj is not None:
                    obj.value = bytearray(raw)
                    obj.bytes_ptr = 0
                return True, recv_ptr
            if sel in ("bytes", "mutableBytes"):
                if obj is None:
                    return True, 0
                raw = bytes(obj.value) if isinstance(obj.value, (bytes, bytearray)) else b""
                if not obj.bytes_ptr or len(raw) > self.wb._allocs.get(obj.bytes_ptr, 0):
                    obj.bytes_ptr = self.wb.alloc_bytes(raw if raw else b"\x00")
                elif raw:
                    uc.mem_write(obj.bytes_ptr, raw)
                return True, obj.bytes_ptr
            if sel == "length":
                return True, len(obj.value) if (obj is not None and isinstance(obj.value, (bytes, bytearray))) else 0
            if sel == "appendBytes:length:":
                ptr_b, ln = (args[0], int(args[1])) if len(args) >= 2 else (0, 0)
                if obj is not None and ptr_b >= 0x10000 and ln > 0:
                    if not isinstance(obj.value, bytearray):
                        obj.value = bytearray(obj.value or b"")
                    obj.value.extend(bytes(uc.mem_read(ptr_b, min(ln, 4 * 1024 * 1024))))
                    obj.bytes_ptr = 0
                return True, 0
            if sel == "appendData:":
                other = self.get_object(args[0]) if args else None
                if obj is not None and other is not None and isinstance(other.value, (bytes, bytearray)):
                    if not isinstance(obj.value, bytearray):
                        obj.value = bytearray(obj.value or b"")
                    obj.value.extend(other.value)
                    obj.bytes_ptr = 0
                return True, 0
            if sel == "subdataWithRange:":
                loc = int(args[0]) if len(args) > 0 else 0
                ln = int(args[1]) if len(args) > 1 else 0
                raw = bytes(obj.value)[loc:loc + ln] if (obj is not None and isinstance(obj.value, (bytes, bytearray))) else b""
                return True, self.new_nsdata(raw)
            if sel == "base64EncodedStringWithOptions:":
                raw = bytes(obj.value) if (obj is not None and isinstance(obj.value, (bytes, bytearray))) else b""
                return True, self.new_nsstring(base64.b64encode(raw).decode("ascii"))
            if sel == "getBytes:length:":
                dst, ln = (args[0], int(args[1])) if len(args) >= 2 else (0, 0)
                raw = bytes(obj.value)[:ln] if (obj is not None and isinstance(obj.value, (bytes, bytearray))) else b""
                if dst >= 0x10000 and raw:
                    uc.mem_write(dst, raw)
                return True, 0

        # NSArray / NSMutableArray
        if cls_name in ("NSArray", "NSMutableArray"):
            if sel == "array":
                return True, self.new_nsarray([], mutable=(cls_name == "NSMutableArray"))
            if sel == "arrayWithObject:":
                return True, self.new_nsarray([args[0]] if args else [], mutable=(cls_name == "NSMutableArray"))
            if sel == "count":
                return True, len(obj.value) if (obj is not None and isinstance(obj.value, list)) else 0
            if sel in ("objectAtIndex:", "objectAtIndexedSubscript:"):
                idx = int(args[0]) if args else 0
                if obj is not None and isinstance(obj.value, list) and 0 <= idx < len(obj.value):
                    return True, int(obj.value[idx])
                return True, 0
            if sel == "addObject:":
                if obj is not None and isinstance(obj.value, list) and args:
                    obj.value.append(args[0])
                return True, 0

        # NSDictionary / NSMutableDictionary
        if cls_name in ("NSDictionary", "NSMutableDictionary"):
            if sel == "dictionary":
                return True, self.new_nsdict({}, mutable=(cls_name == "NSMutableDictionary"))
            if sel == "dictionaryWithObject:forKey:":
                val_p = args[0] if len(args) > 0 else 0
                key_s = str(self.unwrap_python(args[1]) or "") if len(args) > 1 else ""
                return True, self.new_nsdict({key_s: val_p}, mutable=(cls_name == "NSMutableDictionary"))
            if sel in ("objectForKey:", "objectForKeyedSubscript:"):
                key_s = str(self.unwrap_python(args[0]) or "") if args else ""
                if obj is not None and isinstance(obj.value, dict):
                    v = obj.value.get(key_s, 0)
                    return True, self.wrap_python(v) if not isinstance(v, int) else v
                return True, 0
            if sel in ("setObject:forKey:", "setObject:forKeyedSubscript:"):
                if obj is not None and isinstance(obj.value, dict) and len(args) >= 2:
                    key_s = str(self.unwrap_python(args[1]) or "")
                    obj.value[key_s] = args[0]
                return True, 0
            if sel == "count":
                return True, len(obj.value) if (obj is not None and isinstance(obj.value, dict)) else 0
            if sel == "allKeys":
                if obj is not None and isinstance(obj.value, dict):
                    return True, self.new_nsarray([self.new_nsstring(k) for k in obj.value])
                return True, self.new_nsarray([])

        # NSNumber
        if cls_name == "NSNumber":
            if sel in ("numberWithInt:", "numberWithInteger:", "numberWithLong:", "numberWithLongLong:"):
                v = _s32(args[0]) if sel == "numberWithInt:" else (args[0] if args else 0)
                return True, self.new_nsnumber(v)
            if sel == "numberWithBool:":
                return True, self.new_nsnumber(bool(args[0]) if args else False)
            if sel in ("intValue", "integerValue", "longLongValue", "unsignedLongLongValue"):
                return True, int(obj.value or 0) & 0xFFFFFFFFFFFFFFFF if obj is not None else 0
            if sel == "boolValue":
                return True, 1 if (obj is not None and obj.value) else 0
            if sel == "stringValue":
                return True, self.new_nsstring(str(obj.value if obj is not None else 0))

        # NSBundle
        if cls_name == "NSBundle":
            if sel == "mainBundle":
                return True, self.new_object("NSBundle", "main")
            if sel == "bundleIdentifier":
                return True, self.new_nsstring(self.bundle_id)
            if sel == "bundlePath":
                return True, self.new_nsstring(self.bundle_path)
            if sel == "infoDictionary":
                return True, self.new_nsdict({k: self.wrap_python(v) for k, v in self._info_plist.items()})
            if sel == "objectForInfoDictionaryKey:":
                k = str(self.unwrap_python(args[0]) or "") if args else ""
                return True, self.wrap_python(self._info_plist.get(k))

        # UIDevice
        if cls_name == "UIDevice":
            if sel == "currentDevice":
                return True, self.new_object("UIDevice", "current")
            if sel == "systemVersion":
                return True, self.new_nsstring(self.system_version)
            if sel == "systemName":
                return True, self.new_nsstring("iOS")
            if sel == "model":
                return True, self.new_nsstring(self.device_model)
            if sel == "name":
                return True, self.new_nsstring("iPhone")
            if sel == "identifierForVendor":
                return True, self.new_object("NSUUID", self.idfv)

        # NSUUID
        if cls_name == "NSUUID":
            if sel == "UUID":
                return True, self.new_object("NSUUID", self.idfv)
            if sel == "UUIDString":
                return True, self.new_nsstring(str(obj.value or self.idfv) if obj is not None else self.idfv)

        # NSProcessInfo
        if cls_name == "NSProcessInfo":
            if sel == "processInfo":
                return True, self.new_object("NSProcessInfo", "info")
            if sel == "processName":
                return True, self.new_nsstring(self.wb.vfs.proc_name if hasattr(self.wb, "vfs") else "App")
            if sel == "operatingSystemVersionString":
                return True, self.new_nsstring(f"Version {self.system_version} (Build 21F79)")
            if sel == "processIdentifier":
                return True, int(self.wb.vfs.pid) if hasattr(self.wb, "vfs") else 12345

        # NSUserDefaults
        if cls_name == "NSUserDefaults":
            if sel == "standardUserDefaults":
                return True, self.new_object("NSUserDefaults", self._user_defaults)
            if sel in ("objectForKey:", "stringForKey:", "dataForKey:"):
                k = str(self.unwrap_python(args[0]) or "") if args else ""
                return True, self.wrap_python(self._user_defaults.get(k))
            if sel == "setObject:forKey:":
                if len(args) >= 2:
                    k = str(self.unwrap_python(args[1]) or "")
                    self._user_defaults[k] = self.unwrap_python(args[0]) if args[0] in self._objects else args[0]
                return True, 0
            if sel == "synchronize":
                return True, 1

        return False, 0

    # ------------------------------------------------------------------
    # Stub Registration onto Arm64EmuWorkbench
    # ------------------------------------------------------------------
    def register_stubs(self, wb: "Arm64EmuWorkbench") -> None:
        uc = wb.uc

        def s_objc_get_class() -> None:
            nm_p = _strip_ios_ptr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            nm = wb.read_cstr(nm_p, 256).decode("utf-8", "replace") if nm_p >= 0x10000 else ""
            uc.reg_write(A.UC_ARM64_REG_X0, self.get_class(nm) if nm else 0)

        def s_object_get_class() -> None:
            obj = self.get_object(_strip_ios_ptr(int(uc.reg_read(A.UC_ARM64_REG_X0))))
            uc.reg_write(A.UC_ARM64_REG_X0, self.get_class(obj.cls_name) if obj is not None else 0)

        def s_class_get_name() -> None:
            obj = self.get_object(_strip_ios_ptr(int(uc.reg_read(A.UC_ARM64_REG_X0))))
            uc.reg_write(A.UC_ARM64_REG_X0, wb.alloc_cstr(obj.cls_name) if obj is not None else wb.alloc_cstr("nil"))

        def s_sel_register_name() -> None:
            nm_p = _strip_ios_ptr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            nm = wb.read_cstr(nm_p, 256).decode("utf-8", "replace") if nm_p >= 0x10000 else ""
            uc.reg_write(A.UC_ARM64_REG_X0, self.register_selector(nm) if nm else 0)

        def s_sel_get_name() -> None:
            sel_p = _strip_ios_ptr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            nm = self.selector_name(sel_p)
            uc.reg_write(A.UC_ARM64_REG_X0, self.register_selector(nm) if nm else 0)

        def s_objc_msg_send() -> None:
            recv = _strip_ios_ptr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            sel_p = _strip_ios_ptr(int(uc.reg_read(A.UC_ARM64_REG_X1)))
            sel_nm = self.selector_name(sel_p)
            args = [int(uc.reg_read(_XREGS[i])) for i in range(2, 8)]
            rv = self._dispatch_msg(recv, sel_nm, args)
            uc.reg_write(A.UC_ARM64_REG_X0, rv & 0xFFFFFFFFFFFFFFFF)

        def s_objc_msg_send_super2() -> None:
            sup_p = _strip_ios_ptr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            sel_p = _strip_ios_ptr(int(uc.reg_read(A.UC_ARM64_REG_X1)))
            recv = _strip_ios_ptr(struct.unpack("<Q", bytes(uc.mem_read(sup_p, 8)))[0]) if sup_p >= 0x10000 else 0
            sel_nm = self.selector_name(sel_p)
            args = [int(uc.reg_read(_XREGS[i])) for i in range(2, 8)]
            rv = self._dispatch_msg(recv, sel_nm, args)
            uc.reg_write(A.UC_ARM64_REG_X0, rv & 0xFFFFFFFFFFFFFFFF)

        def s_objc_alloc() -> None:
            cls_p = _strip_ios_ptr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            obj = self.get_object(cls_p)
            cname = obj.cls_name if obj is not None else "NSObject"
            uc.reg_write(A.UC_ARM64_REG_X0, self._dispatch_msg(cls_p if cls_p else self.get_class(cname), "alloc", []))

        def s_objc_alloc_init() -> None:
            s_objc_alloc()
            inst = _strip_ios_ptr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            uc.reg_write(A.UC_ARM64_REG_X0, self._dispatch_msg(inst, "init", []))

        def s_objc_retain() -> None:
            p = _strip_ios_ptr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            obj = self.get_object(p)
            if obj is not None:
                obj.refcount += 1
            uc.reg_write(A.UC_ARM64_REG_X0, p)

        def s_objc_release() -> None:
            p = _strip_ios_ptr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            obj = self.get_object(p)
            if obj is not None and obj.refcount > 0:
                obj.refcount -= 1
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_objc_autorelease() -> None:
            p = _strip_ios_ptr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            if self._pool_stack and p:
                self._pool_stack[-1].append(p)
            uc.reg_write(A.UC_ARM64_REG_X0, p)

        def s_objc_store_strong() -> None:
            loc_p = _strip_ios_ptr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            val_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if loc_p >= 0x10000:
                uc.mem_write(loc_p, struct.pack("<Q", val_p & 0xFFFFFFFFFFFFFFFF))

        def s_pool_push() -> None:
            self._pool_stack.append([])
            uc.reg_write(A.UC_ARM64_REG_X0, 0xA000_0000 + len(self._pool_stack))

        def s_pool_pop() -> None:
            if self._pool_stack:
                self._pool_stack.pop()
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        for nm, fn in [
            ("objc_getClass", s_objc_get_class),
            ("objc_lookUpClass", s_objc_get_class),
            ("objc_getMetaClass", s_objc_get_class),
            ("object_getClass", s_object_get_class),
            ("class_getName", s_class_get_name),
            ("sel_registerName", s_sel_register_name),
            ("sel_getName", s_sel_get_name),
            ("objc_msgSend", s_objc_msg_send),
            ("objc_msgSendSuper2", s_objc_msg_send_super2),
            ("objc_alloc", s_objc_alloc),
            ("objc_alloc_init", s_objc_alloc_init),
            ("objc_allocWithZone", s_objc_alloc),
            ("objc_retain", s_objc_retain),
            ("objc_release", s_objc_release),
            ("objc_autorelease", s_objc_autorelease),
            ("objc_autoreleaseReturnValue", s_objc_autorelease),
            ("objc_retainAutoreleasedReturnValue", s_objc_retain),
            ("objc_claimAutoreleasedReturnValue", s_objc_retain),
            ("objc_storeStrong", s_objc_store_strong),
            ("objc_autoreleasePoolPush", s_pool_push),
            ("objc_autoreleasePoolPop", s_pool_pop),
        ]:
            wb._register_stub(nm, fn)


__all__ = ["ObjcObject", "ObjcRuntime"]
