"""Android ARM64 `JNINativeInterface*` / `JNIEnv*` vtable emulation mixin for `Arm64EmuWorkbench`."""
from __future__ import annotations

import struct
from typing import Any, Callable

try:
    from unicorn import arm64_const as A
    _XREGS = [getattr(A, f"UC_ARM64_REG_X{i}") for i in range(31)]
except ImportError:  # pragma: no cover
    A = None  # type: ignore[assignment]
    _XREGS = []


def _u32(v: int) -> int:
    """Mask an ARM64 64-bit GPR read down to its AAPCS64 32-bit `wN` unsigned value."""
    return int(v) & 0xFFFFFFFF


def _s32(v: int) -> int:
    """Sign-extend an ARM64 64-bit GPR read from its AAPCS64 32-bit `wN` signed (`int`/`jint`/`jsize`) value."""
    u = int(v) & 0xFFFFFFFF
    return u - 0x1_0000_0000 if (u & 0x80000000) else u


class JniEnvMixin:
    """Configurable 232-slot ARM64 `JNINativeInterface` stub table with boundary recording support."""

    def mock_java_method(
        self,
        cls: str,
        method: str,
        sig: str | None = None,
        handler: Any = None,
    ) -> None:
        """Register a declarative Java class/method mock (callable `(wb, target_h, raw_args)` or constant)."""
        if not hasattr(self, "_jni_typed_mocks"):
            self._jni_typed_mocks: dict[tuple[str, str, str | None], Any] = {}
        self._jni_typed_mocks[(str(cls), str(method), str(sig) if sig else None)] = handler

    def jni_register_object(self, value: Any) -> int:
        handle = self._jni_next_handle
        self._jni_next_handle += 8
        self._jni_objects[handle] = value
        return handle

    def jni_get_object(self, handle: int) -> Any:
        return self._jni_objects.get(handle)

    def setup_java_vm(self) -> int:
        """Allocate a reusable ARM64 `JavaVM*` (`JNIInvokeInterface`) wired to this workbench's `JNIEnv*`."""
        self.setup_jni_env()
        if getattr(self, "_java_vm_ptr", 0):
            return self._java_vm_ptr
        uc = self.uc
        vm_tbl = self.malloc(8 * 8)
        vm_obj = self.malloc(8)
        uc.mem_write(vm_obj, struct.pack("<Q", vm_tbl))

        def _vm_get_env() -> None:
            penv = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if penv >= 0x10000:
                uc.mem_write(penv, struct.pack("<Q", self._jni_env_ptr))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def _vm_attach() -> None:
            penv = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if penv >= 0x10000:
                uc.mem_write(penv, struct.pack("<Q", self._jni_env_ptr))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def _vm_ok() -> None:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        for slot_i, (nm, fn_s) in (
            (3, ("JavaVM::DestroyJavaVM", _vm_ok)),
            (4, ("JavaVM::AttachCurrentThread", _vm_attach)),
            (5, ("JavaVM::DetachCurrentThread", _vm_ok)),
            (6, ("JavaVM::GetEnv", _vm_get_env)),
            (7, ("JavaVM::AttachCurrentThreadAsDaemon", _vm_attach)),
        ):
            s_addr = self._register_stub(nm, fn_s)
            uc.mem_write(vm_tbl + slot_i * 8, struct.pack("<Q", s_addr))
        self._java_vm_ptr = vm_obj
        return self._java_vm_ptr

    def setup_jni_env(self, callbacks: dict[str, Any] | None = None) -> int:
        """Allocate a realistic 232-slot ARM64 JNINativeInterface + JNIEnv* for emulating JNI functions."""
        if callbacks:
            for k, v in callbacks.items():
                self._jni_callbacks[k] = v if callable(v) else (lambda *_a, _v=v: _v)
        if self._jni_env_ptr:
            return self._jni_env_ptr

        uc = self.uc
        vtable_slots = 232
        vtable_ptr = self.malloc(vtable_slots * 8)
        env_ptr = self.malloc(16)
        uc.mem_write(env_ptr, struct.pack("<Q", vtable_ptr))

        def _reg_jni(slot: int, name: str, fn: Callable[[], None]) -> None:
            stub_addr = self._register_stub(f"JNIEnv::{name}", fn)
            uc.mem_write(vtable_ptr + slot * 8, struct.pack("<Q", stub_addr))

        def _default_jni(slot: int) -> Callable[[], None]:
            def _fn() -> None:
                self._jni_calls.append({"slot": slot, "unhandled": True})
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
            return _fn

        # Populate default no-op for all 232 slots first
        unhandled_stub = self._register_stub("JNIEnv::unhandled", _default_jni(-1))
        uc.mem_write(vtable_ptr, struct.pack(f"<{vtable_slots}Q", *([unhandled_stub] * vtable_slots)))

        # Key JNI slot indices (standard NDK jni.h JNINativeInterface)
        def j_get_version() -> None:
            uc.reg_write(A.UC_ARM64_REG_X0, 0x00010006)  # JNI_VERSION_1_6

        def j_find_class() -> None:
            cname = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X1))).decode("utf-8", "replace")
            h = self.jni_register_object(("class", cname))
            self._jni_calls.append({"op": "FindClass", "name": cname, "handle": h})
            uc.reg_write(A.UC_ARM64_REG_X0, h)

        def j_get_object_class() -> None:
            obj_h = int(uc.reg_read(A.UC_ARM64_REG_X1))
            obj = self._jni_objects.get(obj_h)
            cb = self._jni_callbacks.get("GetObjectClass")
            if cb:
                cname = str(cb(self, obj_h, []) or "java/lang/Object")
            elif isinstance(obj, dict) and "__class__" in obj:
                cname = str(obj["__class__"])
            elif isinstance(obj, tuple) and len(obj) >= 2 and obj[0] == "object":
                cname = str(obj[1])
            elif isinstance(obj, str):
                cname = "java/lang/String"
            elif isinstance(obj, (bytes, bytearray)):
                cname = "[B"
            else:
                cname = "java/lang/Object"
            h = self.jni_register_object(("class", cname))
            self._jni_calls.append({"op": "GetObjectClass", "target": obj_h, "name": cname, "handle": h})
            uc.reg_write(A.UC_ARM64_REG_X0, h)

        def j_delete_local_ref() -> None:
            pass

        def j_get_method_id(is_static: bool = False) -> Callable[[], None]:
            def _fn() -> None:
                cls_h = int(uc.reg_read(A.UC_ARM64_REG_X1))
                mname = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X2))).decode("utf-8", "replace")
                msig = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X3))).decode("utf-8", "replace")
                cls_obj = self._jni_objects.get(cls_h, ("class", "?"))
                cname = cls_obj[1] if isinstance(cls_obj, tuple) and len(cls_obj) > 1 else str(cls_obj)
                mid = self.jni_register_object(("method", cname, mname, msig, is_static))
                self._jni_calls.append({"op": "GetStaticMethodID" if is_static else "GetMethodID", "class": cname, "name": mname, "sig": msig, "id": mid})
                uc.reg_write(A.UC_ARM64_REG_X0, mid)
            return _fn

        def j_get_field_id(is_static: bool = False) -> Callable[[], None]:
            def _fn() -> None:
                cls_h = int(uc.reg_read(A.UC_ARM64_REG_X1))
                fname = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X2))).decode("utf-8", "replace")
                fsig = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X3))).decode("utf-8", "replace")
                cls_obj = self._jni_objects.get(cls_h, ("class", "?"))
                cname = cls_obj[1] if isinstance(cls_obj, tuple) and len(cls_obj) > 1 else str(cls_obj)
                fid = self.jni_register_object(("field", cname, fname, fsig, is_static))
                self._jni_calls.append({"op": "GetStaticFieldID" if is_static else "GetFieldID", "class": cname, "name": fname, "sig": fsig, "id": fid})
                uc.reg_write(A.UC_ARM64_REG_X0, fid)
            return _fn

        def _invoke_jni_method(kind: str) -> Callable[[], None]:
            def _fn() -> None:
                target_h = int(uc.reg_read(A.UC_ARM64_REG_X1))
                mid = int(uc.reg_read(A.UC_ARM64_REG_X2))
                meta = self._jni_objects.get(mid)
                cname, mname = ("?", "?")
                if isinstance(meta, tuple) and len(meta) >= 3:
                    cname, mname = str(meta[1]), str(meta[2])
                raw_args = [int(uc.reg_read(_XREGS[i])) for i in range(3, 8)]
                self._jni_calls.append({"op": kind, "class": cname, "method": mname, "target": target_h})
                cb = (
                    self._jni_callbacks.get(f"{cname}.{mname}")
                    or self._jni_callbacks.get(mname)
                )
                val = cb(self, target_h, raw_args) if cb else None
                if kind in ("CallBooleanMethod", "CallStaticBooleanMethod"):
                    uc.reg_write(A.UC_ARM64_REG_X0, 1 if val else 0)
                elif kind in ("CallIntMethod", "CallStaticIntMethod", "CallLongMethod", "CallStaticLongMethod"):
                    uc.reg_write(A.UC_ARM64_REG_X0, int(val or 0) & 0xFFFFFFFFFFFFFFFF)
                else:
                    if val is None:
                        uc.reg_write(A.UC_ARM64_REG_X0, 0)
                    elif isinstance(val, int) and val in self._jni_objects:
                        uc.reg_write(A.UC_ARM64_REG_X0, val)
                    elif isinstance(val, bytes):
                        uc.reg_write(A.UC_ARM64_REG_X0, self.jni_register_object(bytearray(val)))
                    else:
                        uc.reg_write(A.UC_ARM64_REG_X0, self.jni_register_object(val))
            return _fn

        def _read_jni_field(kind: str) -> Callable[[], None]:
            def _fn() -> None:
                target_h = int(uc.reg_read(A.UC_ARM64_REG_X1))
                fid = int(uc.reg_read(A.UC_ARM64_REG_X2))
                meta = self._jni_objects.get(fid)
                cname, fname = ("?", "?")
                if isinstance(meta, tuple) and len(meta) >= 3:
                    cname, fname = str(meta[1]), str(meta[2])
                self._jni_calls.append({"op": kind, "class": cname, "field": fname, "target": target_h})
                target_obj = self._jni_objects.get(target_h)
                cb = self._jni_callbacks.get(f"{cname}.{fname}") or self._jni_callbacks.get(fname)
                if cb:
                    val = cb(self, target_h, [])
                elif isinstance(target_obj, dict) and fname in target_obj:
                    val = target_obj[fname]
                else:
                    from .os.android.java_stdlib import dispatch_java_stdlib_field

                    f_ok, f_val = dispatch_java_stdlib_field(self, cname, fname, target_h)
                    val = f_val if f_ok else None
                if kind in ("GetIntField", "GetStaticIntField", "GetLongField", "GetStaticLongField"):
                    uc.reg_write(A.UC_ARM64_REG_X0, int(val or 0) & 0xFFFFFFFFFFFFFFFF)
                else:
                    if val is None:
                        uc.reg_write(A.UC_ARM64_REG_X0, 0)
                    elif isinstance(val, int) and val in self._jni_objects:
                        uc.reg_write(A.UC_ARM64_REG_X0, val)
                    elif isinstance(val, bytes):
                        uc.reg_write(A.UC_ARM64_REG_X0, self.jni_register_object(bytearray(val)))
                    else:
                        uc.reg_write(A.UC_ARM64_REG_X0, self.jni_register_object(val))
            return _fn

        def j_new_string_utf() -> None:
            s = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X1))).decode("utf-8", "replace")
            uc.reg_write(A.UC_ARM64_REG_X0, self.jni_register_object(s))

        def j_get_string_utf_chars() -> None:
            obj = self._jni_objects.get(int(uc.reg_read(A.UC_ARM64_REG_X1)), "")
            text = obj if isinstance(obj, str) else str(obj)
            ptr = self.alloc_cstr(text)
            is_copy = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if is_copy >= 0x10000:
                uc.mem_write(is_copy, b"\x01")
            uc.reg_write(A.UC_ARM64_REG_X0, ptr)

        def j_get_string_length() -> None:
            obj = self._jni_objects.get(int(uc.reg_read(A.UC_ARM64_REG_X1)), "")
            uc.reg_write(A.UC_ARM64_REG_X0, len(str(obj).encode("utf-16-le")) // 2)

        def j_get_string_chars() -> None:
            obj = self._jni_objects.get(int(uc.reg_read(A.UC_ARM64_REG_X1)), "")
            raw = str(obj).encode("utf-16-le") + b"\x00\x00"
            ptr = self.alloc_bytes(raw)
            is_copy = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if is_copy >= 0x10000:
                uc.mem_write(is_copy, b"\x01")
            uc.reg_write(A.UC_ARM64_REG_X0, ptr)

        def j_release_string_chars() -> None:
            self.free(int(uc.reg_read(A.UC_ARM64_REG_X2)))

        def j_new_global_ref() -> None:
            uc.reg_write(A.UC_ARM64_REG_X0, int(uc.reg_read(A.UC_ARM64_REG_X1)))

        def j_is_same_object() -> None:
            a = int(uc.reg_read(A.UC_ARM64_REG_X1))
            b = int(uc.reg_read(A.UC_ARM64_REG_X2))
            uc.reg_write(A.UC_ARM64_REG_X0, 1 if a == b else 0)

        def j_get_object_array_element() -> None:
            arr = self._jni_objects.get(int(uc.reg_read(A.UC_ARM64_REG_X1)))
            idx = _s32(uc.reg_read(A.UC_ARM64_REG_X2))
            if isinstance(arr, list) and 0 <= idx < len(arr):
                v = arr[idx]
                uc.reg_write(A.UC_ARM64_REG_X0, v if (isinstance(v, int) and v in self._jni_objects) else self.jni_register_object(v))
            else:
                uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def j_set_object_array_element() -> None:
            arr = self._jni_objects.get(int(uc.reg_read(A.UC_ARM64_REG_X1)))
            idx = _s32(uc.reg_read(A.UC_ARM64_REG_X2))
            val = int(uc.reg_read(A.UC_ARM64_REG_X3))
            if isinstance(arr, list) and 0 <= idx < len(arr):
                arr[idx] = val

        def j_register_natives() -> None:
            cls_h = int(uc.reg_read(A.UC_ARM64_REG_X1))
            methods_ptr = int(uc.reg_read(A.UC_ARM64_REG_X2))
            n_methods = _s32(uc.reg_read(A.UC_ARM64_REG_X3))
            cls_name = str(self._jni_objects.get(cls_h, f"class_{cls_h:#x}"))
            if not hasattr(self, "registered_natives"):
                self.registered_natives = []
            if methods_ptr >= 0x10000 and 0 < n_methods <= 1024:
                for i in range(n_methods):
                    try:
                        name_p, sig_p, fn_p = struct.unpack("<QQQ", bytes(uc.mem_read(methods_ptr + i * 24, 24)))
                    except Exception:
                        break
                    m_name = self.read_cstr(name_p, 256).decode("utf-8", "replace")
                    m_sig = self.read_cstr(sig_p, 512).decode("utf-8", "replace")
                    fva = fn_p - self.image_slide if (self.image_slide and fn_p >= self.image_slide) else fn_p
                    rec = {"class": cls_name, "name": m_name, "sig": m_sig, "fnPtr": hex(fn_p), "fileVa": hex(fva)}
                    self.registered_natives.append(rec)
                    self._jni_calls.append({"op": "RegisterNatives", **rec})
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def j_get_java_vm() -> None:
            out_vm_ptr = int(uc.reg_read(A.UC_ARM64_REG_X1))
            vm_ptr = self.setup_java_vm()
            if out_vm_ptr >= 0x10000:
                uc.mem_write(out_vm_ptr, struct.pack("<Q", vm_ptr))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def j_get_primitive_array_critical() -> None:
            j_get_byte_array_elements()

        def j_release_primitive_array_critical() -> None:
            j_release_byte_array_elements()

        def j_release_string_utf_chars() -> None:
            self.free(int(uc.reg_read(A.UC_ARM64_REG_X2)))

        def j_get_string_utf_length() -> None:
            obj = self._jni_objects.get(int(uc.reg_read(A.UC_ARM64_REG_X1)), "")
            uc.reg_write(A.UC_ARM64_REG_X0, len(str(obj).encode("utf-8")))

        def j_get_string_region() -> None:
            obj = self._jni_objects.get(int(uc.reg_read(A.UC_ARM64_REG_X1)), "")
            start = max(0, _s32(uc.reg_read(A.UC_ARM64_REG_X2)))
            ln = _s32(uc.reg_read(A.UC_ARM64_REG_X3))
            dst = int(uc.reg_read(A.UC_ARM64_REG_X4))
            if dst >= 0x10000 and ln > 0:
                sub = str(obj)[start:start + ln].encode("utf-16le")
                if sub:
                    uc.mem_write(dst, sub)

        def j_get_string_utf_region() -> None:
            obj = self._jni_objects.get(int(uc.reg_read(A.UC_ARM64_REG_X1)), "")
            start = max(0, _s32(uc.reg_read(A.UC_ARM64_REG_X2)))
            ln = _s32(uc.reg_read(A.UC_ARM64_REG_X3))
            dst = int(uc.reg_read(A.UC_ARM64_REG_X4))
            if dst >= 0x10000 and ln >= 0:
                sub = str(obj)[start:start + ln].encode("utf-8") + b"\x00"
                uc.mem_write(dst, sub)

        def j_get_array_length() -> None:
            obj = self._jni_objects.get(int(uc.reg_read(A.UC_ARM64_REG_X1)), b"")
            uc.reg_write(A.UC_ARM64_REG_X0, len(obj) if isinstance(obj, (bytes, bytearray, list)) else 0)

        def j_new_byte_array() -> None:
            ln = _s32(uc.reg_read(A.UC_ARM64_REG_X1))
            if ln < 0 or ln > 16 * 1024 * 1024:
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
                return
            uc.reg_write(A.UC_ARM64_REG_X0, self.jni_register_object(bytearray(ln)))

        def j_get_byte_array_elements() -> None:
            h = int(uc.reg_read(A.UC_ARM64_REG_X1))
            raw = bytes(self._jni_objects.get(h, b""))
            ptr = self.alloc_bytes(raw)
            is_copy = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if is_copy >= 0x10000:
                uc.mem_write(is_copy, b"\x01")
            uc.reg_write(A.UC_ARM64_REG_X0, ptr)

        def j_release_byte_array_elements() -> None:
            h = int(uc.reg_read(A.UC_ARM64_REG_X1))
            ptr = int(uc.reg_read(A.UC_ARM64_REG_X2))
            mode = _s32(uc.reg_read(A.UC_ARM64_REG_X3))
            cur = self._jni_objects.get(h)
            if isinstance(cur, bytearray) and ptr >= 0x10000 and mode != 2:  # not JNI_ABORT
                cur[:] = bytes(uc.mem_read(ptr, len(cur)))
            if ptr >= 0x10000 and mode != 1:  # not JNI_COMMIT
                self.free(ptr)

        def j_get_byte_array_region() -> None:
            h = int(uc.reg_read(A.UC_ARM64_REG_X1))
            start = max(0, _s32(uc.reg_read(A.UC_ARM64_REG_X2)))
            ln = _s32(uc.reg_read(A.UC_ARM64_REG_X3))
            dst = int(uc.reg_read(A.UC_ARM64_REG_X4))
            raw = bytes(self._jni_objects.get(h, b""))
            if dst >= 0x10000 and ln > 0:
                chunk = raw[start:start + ln]
                if chunk:
                    uc.mem_write(dst, chunk)

        def j_set_byte_array_region() -> None:
            h = int(uc.reg_read(A.UC_ARM64_REG_X1))
            start = max(0, _s32(uc.reg_read(A.UC_ARM64_REG_X2)))
            ln = _s32(uc.reg_read(A.UC_ARM64_REG_X3))
            src = int(uc.reg_read(A.UC_ARM64_REG_X4))
            cur = self._jni_objects.get(h)
            if isinstance(cur, bytearray) and src >= 0x10000 and ln > 0:
                cur[start:start + ln] = bytes(uc.mem_read(src, ln))

        def j_exception_check() -> None:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def j_exception_clear() -> None:
            pass

        _reg_jni(4, "GetVersion", j_get_version)
        _reg_jni(6, "FindClass", j_find_class)
        _reg_jni(16, "ExceptionClear", j_exception_clear)
        _reg_jni(21, "NewGlobalRef", j_new_global_ref)
        _reg_jni(22, "DeleteGlobalRef", j_delete_local_ref)
        _reg_jni(23, "DeleteLocalRef", j_delete_local_ref)
        _reg_jni(24, "IsSameObject", j_is_same_object)
        _reg_jni(31, "GetObjectClass", j_get_object_class)
        _reg_jni(33, "GetMethodID", j_get_method_id(False))
        _reg_jni(34, "CallObjectMethod", _invoke_jni_method("CallObjectMethod"))
        _reg_jni(37, "CallBooleanMethod", _invoke_jni_method("CallBooleanMethod"))
        _reg_jni(49, "CallIntMethod", _invoke_jni_method("CallIntMethod"))
        _reg_jni(52, "CallLongMethod", _invoke_jni_method("CallLongMethod"))
        _reg_jni(61, "CallVoidMethod", _invoke_jni_method("CallVoidMethod"))
        _reg_jni(94, "GetFieldID", j_get_field_id(False))
        _reg_jni(95, "GetObjectField", _read_jni_field("GetObjectField"))
        _reg_jni(100, "GetIntField", _read_jni_field("GetIntField"))
        _reg_jni(101, "GetLongField", _read_jni_field("GetLongField"))
        _reg_jni(113, "GetStaticMethodID", j_get_method_id(True))
        _reg_jni(114, "CallStaticObjectMethod", _invoke_jni_method("CallStaticObjectMethod"))
        _reg_jni(117, "CallStaticBooleanMethod", _invoke_jni_method("CallStaticBooleanMethod"))
        _reg_jni(129, "CallStaticIntMethod", _invoke_jni_method("CallStaticIntMethod"))
        _reg_jni(132, "CallStaticLongMethod", _invoke_jni_method("CallStaticLongMethod"))
        _reg_jni(141, "CallStaticVoidMethod", _invoke_jni_method("CallStaticVoidMethod"))
        _reg_jni(144, "GetStaticFieldID", j_get_field_id(True))
        _reg_jni(145, "GetStaticObjectField", _read_jni_field("GetStaticObjectField"))
        _reg_jni(150, "GetStaticIntField", _read_jni_field("GetStaticIntField"))
        _reg_jni(151, "GetStaticLongField", _read_jni_field("GetStaticLongField"))
        _reg_jni(164, "GetStringLength", j_get_string_length)
        _reg_jni(165, "GetStringChars", j_get_string_chars)
        _reg_jni(166, "ReleaseStringChars", j_release_string_chars)
        _reg_jni(167, "NewStringUTF", j_new_string_utf)
        _reg_jni(168, "GetStringUTFLength", j_get_string_utf_length)
        _reg_jni(169, "GetStringUTFChars", j_get_string_utf_chars)
        _reg_jni(170, "ReleaseStringUTFChars", j_release_string_utf_chars)
        _reg_jni(171, "GetArrayLength", j_get_array_length)
        _reg_jni(173, "GetObjectArrayElement", j_get_object_array_element)
        _reg_jni(174, "SetObjectArrayElement", j_set_object_array_element)
        _reg_jni(176, "NewByteArray", j_new_byte_array)
        _reg_jni(184, "GetByteArrayElements", j_get_byte_array_elements)
        _reg_jni(192, "ReleaseByteArrayElements", j_release_byte_array_elements)
        _reg_jni(200, "GetByteArrayRegion", j_get_byte_array_region)
        _reg_jni(208, "SetByteArrayRegion", j_set_byte_array_region)
        _reg_jni(215, "RegisterNatives", j_register_natives)
        _reg_jni(219, "GetJavaVM", j_get_java_vm)
        _reg_jni(220, "GetStringRegion", j_get_string_region)
        _reg_jni(221, "GetStringUTFRegion", j_get_string_utf_region)
        _reg_jni(222, "GetPrimitiveArrayCritical", j_get_primitive_array_critical)
        _reg_jni(223, "ReleasePrimitiveArrayCritical", j_release_primitive_array_critical)
        _reg_jni(228, "ExceptionCheck", j_exception_check)

        # Install extended JNI slots (Call*MethodV/A, NewObject*, IntArray*, Exceptions, LocalFrames, Live RPC fallback)
        from .os.android.jni_ext import install_extended_jni_slots

        install_extended_jni_slots(self, vtable_ptr, _reg_jni)

        self._jni_env_ptr = env_ptr
        return env_ptr
