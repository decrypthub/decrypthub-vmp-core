"""Extended Android ARM64 JNI vtable slots, declarative Java mock registry & Live RPC fallback.

Extends `emu_jni.py` with:
- `Call*MethodV` (AAPCS64 `va_list`) & `Call*MethodA` (`jvalue*` array) for Object/Boolean/Byte/Char/Short/Int/Long/Void
- `CallStatic*MethodV` & `CallStatic*MethodA`
- `NewObject` / `NewObjectV` / `NewObjectA` / `AllocObject`
- `NewIntArray` / `GetIntArrayElements` / `ReleaseIntArrayElements` / `GetIntArrayRegion` / `SetIntArrayRegion`
- `NewObjectArray`
- `ExceptionOccurred` / `ExceptionDescribe` / `ExceptionClear` / `ExceptionCheck` / `ThrowNew`
- `PushLocalFrame` / `PopLocalFrame` / `NewLocalRef` / `EnsureLocalCapacity`
- Declarative `mock_java_method(cls, method, sig, handler)` + `PatchOverlayManager` JNI mocks
- Automatic `LiveBridge.rpc_call` fallback & boundary recording when an unmocked JNI call occurs
"""
from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any, Callable

try:
    from unicorn import arm64_const as A
    _XREGS = [getattr(A, f"UC_ARM64_REG_X{i}") for i in range(31)]
except ImportError:  # pragma: no cover
    A = None  # type: ignore[assignment]
    _XREGS = []

from ...emu_jni import _s32
from .java_stdlib import dispatch_java_stdlib, dispatch_java_stdlib_ctor

if TYPE_CHECKING:
    from ...emu_workbench import Arm64EmuWorkbench


def _read_aapcs64_va_list_vals(wb: "Arm64EmuWorkbench", ap_ptr: int, max_args: int = 8) -> list[int]:
    if ap_ptr < 0x10000:
        return []
    try:
        stack_p, gr_top, _vr_top, gr_offs, _vr_offs = struct.unpack("<QQQii", bytes(wb.uc.mem_read(ap_ptr, 32)))
    except Exception:
        return []
    vals: list[int] = []
    while len(vals) < max_args:
        if gr_offs < 0:
            addr = gr_top + gr_offs
            gr_offs += 8
        else:
            addr = stack_p
            stack_p += 8
        try:
            vals.append(struct.unpack("<Q", bytes(wb.uc.mem_read(addr, 8)))[0])
        except Exception:
            break
    return vals


def _read_jvalue_array(wb: "Arm64EmuWorkbench", arr_ptr: int, max_args: int = 8) -> list[int]:
    if arr_ptr < 0x10000:
        return []
    vals: list[int] = []
    for i in range(max_args):
        try:
            vals.append(struct.unpack("<Q", bytes(wb.uc.mem_read(arr_ptr + i * 8, 8)))[0])
        except Exception:
            break
    return vals


def _parse_jni_param_types(msig: str) -> list[str] | None:
    """Parse JNI method descriptor parameter types, e.g. '(ZISBLjava/lang/String;[B)V'."""
    if not msig or "(" not in msig or ")" not in msig:
        return None
    inner = msig[msig.find("(") + 1 : msig.find(")")]
    out: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch in "ZBSCIJFD":
            out.append(ch)
            i += 1
        elif ch == "L":
            end = inner.find(";", i + 1)
            if end < 0:
                return None
            out.append(inner[i : end + 1])
            i = end + 1
        elif ch == "[":
            start = i
            while i < n and inner[i] == "[":
                i += 1
            if i >= n:
                return None
            if inner[i] == "L":
                end = inner.find(";", i + 1)
                if end < 0:
                    return None
                i = end + 1
            elif inner[i] in "ZBSCIJFD":
                i += 1
            else:
                return None
            out.append(inner[start:i])
        else:
            return None
    return out


def _decode_jni_arg_for_rpc(
    wb: "Arm64EmuWorkbench",
    raw_val: int,
    jni_type: str | None = None,
) -> Any:
    if jni_type == "Z":
        return bool(int(raw_val) & 0xFF)
    if jni_type == "B":
        v = int(raw_val) & 0xFF
        return v - 256 if (v & 0x80) else v
    if jni_type == "S":
        v = int(raw_val) & 0xFFFF
        return v - 65536 if (v & 0x8000) else v
    if jni_type == "C":
        return int(raw_val) & 0xFFFF
    if jni_type == "I":
        return _s32(raw_val)
    if jni_type == "J":
        u = int(raw_val) & 0xFFFFFFFFFFFFFFFF
        return u - (1 << 64) if (u & (1 << 63)) else u
    if jni_type == "F":
        return struct.unpack("<f", struct.pack("<I", int(raw_val) & 0xFFFFFFFF))[0]
    if jni_type == "D":
        return struct.unpack("<d", struct.pack("<Q", int(raw_val) & 0xFFFFFFFFFFFFFFFF))[0]
    if jni_type is not None and jni_type.startswith(("L", "[")) and int(raw_val) == 0:
        return None
    obj = wb._jni_objects.get(raw_val)
    if obj is None:
        return raw_val
    if isinstance(obj, (bytes, bytearray)):
        return {"type": "bytes", "hex": bytes(obj).hex()}
    if isinstance(obj, (str, int, float, bool)):
        return obj
    return str(obj)


def _coerce_bool_return(val: Any) -> int:
    if isinstance(val, bool):
        return 1 if val else 0
    if isinstance(val, str):
        s = val.strip().lower()
        if s in ("false", "0", "", "null", "none", "no"):
            return 0
        if s in ("true", "1", "yes"):
            return 1
        try:
            return 1 if int(s, 0) != 0 else 0
        except ValueError:
            return 1
    if isinstance(val, (int, float)):
        return 1 if val != 0 else 0
    return 1 if val else 0


def _coerce_int_return(kind_low: str, val: Any) -> int:
    if val is None:
        return 0
    if isinstance(val, bool):
        return 1 if val else 0
    if isinstance(val, str):
        s = val.strip()
        if not s or s.lower() in ("null", "none"):
            return 0
        if "char" in kind_low and len(val) == 1 and not val.isdigit():
            return ord(val)
        try:
            return int(s, 0)
        except ValueError:
            try:
                return int(float(s))
            except ValueError:
                return 0
    return int(val)


def _extract_bytes_hex(val: Any) -> bytes | None:
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    if isinstance(val, dict):
        if val.get("type") == "bytes" and "hex" in val:
            return bytes.fromhex(str(val["hex"]))
        if "$bytesHex" in val:
            return bytes.fromhex(str(val["$bytesHex"]))
        if isinstance(val.get("resultHex"), str):
            return bytes.fromhex(val["resultHex"])
    return None


def _marshal_return_value(
    wb: "Arm64EmuWorkbench",
    kind: str,
    val: Any,
    *,
    msig: str = "",
    from_rpc: bool = False,
) -> None:
    uc = wb.uc
    low = kind.lower()
    if "void" in low:
        return
    if "boolean" in low:
        uc.reg_write(A.UC_ARM64_REG_X0, _coerce_bool_return(val))
        return
    if any(t in low for t in ("byte", "char", "short", "int", "long")):
        uc.reg_write(A.UC_ARM64_REG_X0, _coerce_int_return(low, val) & 0xFFFFFFFFFFFFFFFF)
        return
    # Object return
    ret_sig = msig.rsplit(")", 1)[1] if ")" in msig else ""
    if val is None:
        uc.reg_write(A.UC_ARM64_REG_X0, 0)
        return
    if isinstance(val, dict) and (val.get("null") is True or val.get("type") == "null"):
        uc.reg_write(A.UC_ARM64_REG_X0, 0)
        return
    if isinstance(val, str) and val.strip() == "null" and (from_rpc or ret_sig != "Ljava/lang/String;"):
        uc.reg_write(A.UC_ARM64_REG_X0, 0)
        return
    if isinstance(val, int) and val in wb._jni_objects:
        uc.reg_write(A.UC_ARM64_REG_X0, val)
        return
    raw_bytes = _extract_bytes_hex(val)
    if raw_bytes is not None:
        uc.reg_write(A.UC_ARM64_REG_X0, wb.jni_register_object(bytearray(raw_bytes)))
        return
    uc.reg_write(A.UC_ARM64_REG_X0, wb.jni_register_object(val))


def resolve_jni_invocation(
    wb: "Arm64EmuWorkbench",
    kind: str,
    target_h: int,
    mid: int,
    raw_args: list[int],
) -> None:
    """Unified JNI method dispatch checking declarative mocks -> legacy callbacks -> patch overlay -> Live RPC."""
    meta = wb._jni_objects.get(mid)
    cname, mname, msig = ("?", "?", "")
    if isinstance(meta, tuple) and len(meta) >= 3:
        cname = str(meta[1])
        mname = str(meta[2])
        if len(meta) >= 4:
            msig = str(meta[3])

    call_rec: dict[str, Any] = {
        "op": kind,
        "class": cname,
        "method": mname,
        "sig": msig,
        "target": target_h,
    }
    wb._jni_calls.append(call_rec)

    # 1. Declarative signature-aware mocks registered via wb.mock_java_method(...)
    typed_mocks: dict[tuple[str, str, str | None], Any] = getattr(wb, "_jni_typed_mocks", {})
    handler = (
        typed_mocks.get((cname, mname, msig))
        or typed_mocks.get((cname, mname, None))
        or typed_mocks.get(("*", mname, msig))
        or typed_mocks.get(("*", mname, None))
    )
    if handler is not None:
        val = handler(wb, target_h, raw_args) if callable(handler) else handler
        _marshal_return_value(wb, kind, val, msig=msig)
        return

    # 2. User patch overlay JNI mocks (crash-isolated)
    overlay = getattr(wb, "patch_overlay", None)
    if overlay is not None:
        handled, val = overlay.invoke_jni_mock(cname, mname, msig or None, wb, target_h, raw_args)
        if handled:
            call_rec["patchedByOverlay"] = True
            _marshal_return_value(wb, kind, val, msig=msig)
            return

    # 3. Existing `jni_callbacks` dict (Class.method or method)
    cb = (
        wb._jni_callbacks.get(f"{cname}.{mname}{msig}")
        or wb._jni_callbacks.get(f"{cname}.{mname}")
        or wb._jni_callbacks.get(mname)
    )
    if cb is not None:
        val = cb(wb, target_h, raw_args)
        _marshal_return_value(wb, kind, val, msig=msig)
        return

    # 3.5 Built-in offline Standard Java / Android JNI class library
    std_ok, std_val = dispatch_java_stdlib(wb, kind, cname, mname, msig, target_h, raw_args)
    if std_ok:
        call_rec["resolvedVia"] = "java-stdlib"
        _marshal_return_value(wb, kind, std_val, msig=msig)
        return

    # 4. Automatic Live RPC fallback when LiveBridge.rpc_call is attached
    rpc_fn = getattr(wb, "_live_rpc_call", None)
    if callable(rpc_fn):
        try:
            param_types = _parse_jni_param_types(msig)
            if param_types is not None:
                rpc_args = [
                    _decode_jni_arg_for_rpc(wb, raw_args[i], pt)
                    for i, pt in enumerate(param_types)
                    if i < len(raw_args)
                ]
            else:
                rpc_args = [_decode_jni_arg_for_rpc(wb, a) for a in raw_args]
            rpc_resp = rpc_fn({
                "kind": "jni",
                "op": kind,
                "class": cname,
                "method": mname,
                "sig": msig,
                "target": _decode_jni_arg_for_rpc(wb, target_h),
                "args": rpc_args,
            })
            if isinstance(rpc_resp, dict) and rpc_resp.get("ok", True):
                call_rec["resolvedVia"] = "live-rpc"
                if isinstance(rpc_resp.get("resultHex"), str) and rpc_resp["resultHex"]:
                    rpc_val: Any = {"type": "bytes", "hex": rpc_resp["resultHex"]}
                else:
                    rpc_val = rpc_resp.get("result")
                    if isinstance(rpc_val, dict) and "$bytesHex" in rpc_val:
                        rpc_val = {"type": "bytes", "hex": str(rpc_val["$bytesHex"])}
                rec_val: Any = rpc_val
                if isinstance(rec_val, (bytes, bytearray)):
                    rec_val = {"type": "bytes", "hex": bytes(rec_val).hex()}
                elif isinstance(rec_val, str) and rec_val.strip() == "null":
                    rec_val = None
                if isinstance(rec_val, (str, int, float, bool, dict)) or rec_val is None:
                    if not hasattr(wb, "_recorded_rpc_jni_mocks"):
                        wb._recorded_rpc_jni_mocks = {}
                    wb._recorded_rpc_jni_mocks[f"{cname}.{mname}{msig}" if msig else f"{cname}.{mname}"] = rec_val
                    wb._recorded_rpc_jni_mocks.setdefault(f"{cname}.{mname}", rec_val)
                _marshal_return_value(wb, kind, rpc_val, msig=msig, from_rpc=True)
                return
        except Exception as exc:  # noqa: BLE001
            call_rec["rpcError"] = str(exc)

    call_rec["unmocked"] = True
    _marshal_return_value(wb, kind, None, msig=msig)


def install_extended_jni_slots(
    wb: "Arm64EmuWorkbench",
    vtable_ptr: int,
    reg_jni: Callable[[int, str, Callable[[], None]], None],
) -> None:
    """Populate extended NDK `JNINativeInterface` slots on top of the base vtable."""
    _ = vtable_ptr
    uc = wb.uc
    if not hasattr(wb, "_jni_typed_mocks"):
        wb._jni_typed_mocks: dict[tuple[str, str, str | None], Any] = {}
    if not hasattr(wb, "_jni_pending_exception"):
        wb._jni_pending_exception: int = 0
    if not hasattr(wb, "_jni_local_frames"):
        wb._jni_local_frames: list[int] = []

    def _make_invoke(kind: str, mode: str) -> Callable[[], None]:
        def _fn() -> None:
            target_h = int(uc.reg_read(A.UC_ARM64_REG_X1))
            mid = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if mode == "varargs":
                raw_args = [int(uc.reg_read(_XREGS[i])) for i in range(3, 8)]
                # Read up to 3 AAPCS64 stack spill args when method signature has >5 params
                meta_i = wb._jni_objects.get(mid)
                msig_i = str(meta_i[3]) if isinstance(meta_i, tuple) and len(meta_i) >= 4 else ""
                ptypes_i = _parse_jni_param_types(msig_i)
                if ptypes_i and len(ptypes_i) > 5:
                    sp_v = int(uc.reg_read(A.UC_ARM64_REG_SP))
                    for si in range(min(len(ptypes_i) - 5, 3)):
                        try:
                            raw_args.append(struct.unpack("<Q", bytes(uc.mem_read(sp_v + si * 8, 8)))[0])
                        except Exception:
                            break
            elif mode == "valist":
                raw_args = _read_aapcs64_va_list_vals(wb, int(uc.reg_read(A.UC_ARM64_REG_X3)))
            else:  # "array" (jvalue*)
                raw_args = _read_jvalue_array(wb, int(uc.reg_read(A.UC_ARM64_REG_X3)))
            resolve_jni_invocation(wb, kind, target_h, mid, raw_args)
        return _fn

    def _make_new_object(mode: str) -> Callable[[], None]:
        def _fn() -> None:
            cls_h = int(uc.reg_read(A.UC_ARM64_REG_X1))
            mid = int(uc.reg_read(A.UC_ARM64_REG_X2))
            cls_obj = wb._jni_objects.get(cls_h, ("class", "java/lang/Object"))
            cname = cls_obj[1] if isinstance(cls_obj, tuple) and len(cls_obj) > 1 else str(cls_obj)
            if mode == "varargs":
                raw_args = [int(uc.reg_read(_XREGS[i])) for i in range(3, 8)]
                # Read up to 3 AAPCS64 stack spill args when method signature has >5 params
                meta_i = wb._jni_objects.get(mid)
                msig_i = str(meta_i[3]) if isinstance(meta_i, tuple) and len(meta_i) >= 4 else ""
                ptypes_i = _parse_jni_param_types(msig_i)
                if ptypes_i and len(ptypes_i) > 5:
                    sp_v = int(uc.reg_read(A.UC_ARM64_REG_SP))
                    for si in range(min(len(ptypes_i) - 5, 3)):
                        try:
                            raw_args.append(struct.unpack("<Q", bytes(uc.mem_read(sp_v + si * 8, 8)))[0])
                        except Exception:
                            break
            elif mode == "valist":
                raw_args = _read_aapcs64_va_list_vals(wb, int(uc.reg_read(A.UC_ARM64_REG_X3)))
            else:
                raw_args = _read_jvalue_array(wb, int(uc.reg_read(A.UC_ARM64_REG_X3)))
            wb._jni_calls.append({"op": f"NewObject({mode})", "class": cname, "ctorId": mid})
            # Check custom <init> mock first, then built-in Java stdlib ctors
            typed_mocks: dict[tuple[str, str, str | None], Any] = getattr(wb, "_jni_typed_mocks", {})
            handler = typed_mocks.get((cname, "<init>", None)) or wb._jni_callbacks.get(f"{cname}.<init>")
            if handler is not None:
                val = handler(wb, cls_h, raw_args) if callable(handler) else handler
                _marshal_return_value(wb, "NewObject", val)
                return
            std_ok, std_val = dispatch_java_stdlib_ctor(wb, cname, raw_args)
            if std_ok:
                _marshal_return_value(wb, "NewObject", std_val)
                return
            inst = {"__class__": cname, "__ctor_args__": raw_args}
            uc.reg_write(A.UC_ARM64_REG_X0, wb.jni_register_object(inst))
        return _fn

    # Exceptions (slots 14, 15, 16, 17, 228)
    def j_throw_new() -> None:
        cls_h = int(uc.reg_read(A.UC_ARM64_REG_X1))
        msg_p = int(uc.reg_read(A.UC_ARM64_REG_X2))
        cls_obj = wb._jni_objects.get(cls_h, ("class", "java/lang/Exception"))
        cname = cls_obj[1] if isinstance(cls_obj, tuple) and len(cls_obj) > 1 else str(cls_obj)
        msg = wb.read_cstr(msg_p, 512).decode("utf-8", "replace") if msg_p >= 0x10000 else ""
        ex_h = wb.jni_register_object({"__class__": cname, "message": msg, "__exception__": True})
        wb._jni_pending_exception = ex_h
        wb._jni_calls.append({"op": "ThrowNew", "class": cname, "message": msg, "handle": ex_h})
        uc.reg_write(A.UC_ARM64_REG_X0, 0)

    def j_exception_occurred() -> None:
        uc.reg_write(A.UC_ARM64_REG_X0, wb._jni_pending_exception)

    def j_exception_describe() -> None:
        pass

    def j_exception_clear() -> None:
        wb._jni_pending_exception = 0

    def j_exception_check() -> None:
        uc.reg_write(A.UC_ARM64_REG_X0, 1 if wb._jni_pending_exception else 0)

    # Local frame management (slots 19, 20, 25, 26, 27)
    def j_push_local_frame() -> None:
        cap = _s32(uc.reg_read(A.UC_ARM64_REG_X1))
        wb._jni_local_frames.append(cap)
        uc.reg_write(A.UC_ARM64_REG_X0, 0)

    def j_pop_local_frame() -> None:
        res_ref = int(uc.reg_read(A.UC_ARM64_REG_X1))
        if wb._jni_local_frames:
            wb._jni_local_frames.pop()
        uc.reg_write(A.UC_ARM64_REG_X0, res_ref)

    def j_new_local_ref() -> None:
        uc.reg_write(A.UC_ARM64_REG_X0, int(uc.reg_read(A.UC_ARM64_REG_X1)))

    def j_ensure_local_capacity() -> None:
        uc.reg_write(A.UC_ARM64_REG_X0, 0)

    def j_alloc_object() -> None:
        cls_h = int(uc.reg_read(A.UC_ARM64_REG_X1))
        cls_obj = wb._jni_objects.get(cls_h, ("class", "java/lang/Object"))
        cname = cls_obj[1] if isinstance(cls_obj, tuple) and len(cls_obj) > 1 else str(cls_obj)
        uc.reg_write(A.UC_ARM64_REG_X0, wb.jni_register_object({"__class__": cname}))

    # Arrays: NewObjectArray (172) & IntArray family (179, 187, 195, 203, 211)
    def j_new_object_array() -> None:
        ln = max(0, min(_s32(uc.reg_read(A.UC_ARM64_REG_X1)), 1_000_000))
        init_elem = int(uc.reg_read(A.UC_ARM64_REG_X3))
        uc.reg_write(A.UC_ARM64_REG_X0, wb.jni_register_object([init_elem] * ln))

    def j_new_int_array() -> None:
        ln = _s32(uc.reg_read(A.UC_ARM64_REG_X1))
        if ln < 0 or ln > 4 * 1024 * 1024:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            return
        uc.reg_write(A.UC_ARM64_REG_X0, wb.jni_register_object([0] * ln))

    def j_get_int_array_elements() -> None:
        h = int(uc.reg_read(A.UC_ARM64_REG_X1))
        arr = wb._jni_objects.get(h)
        if not isinstance(arr, list):
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            return
        raw = b"".join(struct.pack("<i", _s32(int(x))) for x in arr)
        ptr = wb.alloc_bytes(raw)
        is_copy = int(uc.reg_read(A.UC_ARM64_REG_X2))
        if is_copy >= 0x10000:
            uc.mem_write(is_copy, b"\x01")
        uc.reg_write(A.UC_ARM64_REG_X0, ptr)

    def j_release_int_array_elements() -> None:
        h = int(uc.reg_read(A.UC_ARM64_REG_X1))
        ptr = int(uc.reg_read(A.UC_ARM64_REG_X2))
        mode = _s32(uc.reg_read(A.UC_ARM64_REG_X3))
        arr = wb._jni_objects.get(h)
        if isinstance(arr, list) and ptr >= 0x10000 and mode != 2:  # not JNI_ABORT
            raw = bytes(uc.mem_read(ptr, len(arr) * 4))
            arr[:] = list(struct.unpack(f"<{len(arr)}i", raw))
        if ptr >= 0x10000 and mode != 1:  # not JNI_COMMIT
            wb.free(ptr)

    def j_get_int_array_region() -> None:
        h = int(uc.reg_read(A.UC_ARM64_REG_X1))
        start = max(0, _s32(uc.reg_read(A.UC_ARM64_REG_X2)))
        ln = _s32(uc.reg_read(A.UC_ARM64_REG_X3))
        dst = int(uc.reg_read(A.UC_ARM64_REG_X4))
        arr = wb._jni_objects.get(h)
        if isinstance(arr, list) and dst >= 0x10000 and ln > 0:
            sub = arr[start:start + ln]
            if sub:
                uc.mem_write(dst, struct.pack(f"<{len(sub)}i", *(_s32(int(x)) for x in sub)))

    def j_set_int_array_region() -> None:
        h = int(uc.reg_read(A.UC_ARM64_REG_X1))
        start = max(0, _s32(uc.reg_read(A.UC_ARM64_REG_X2)))
        ln = _s32(uc.reg_read(A.UC_ARM64_REG_X3))
        src = int(uc.reg_read(A.UC_ARM64_REG_X4))
        arr = wb._jni_objects.get(h)
        if isinstance(arr, list) and src >= 0x10000 and ln > 0:
            raw = bytes(uc.mem_read(src, ln * 4))
            arr[start:start + ln] = list(struct.unpack(f"<{ln}i", raw))

    # Register extended exception & local frame slots
    reg_jni(14, "ThrowNew", j_throw_new)
    reg_jni(15, "ExceptionOccurred", j_exception_occurred)
    reg_jni(16, "ExceptionDescribe", j_exception_describe)
    reg_jni(17, "ExceptionClear", j_exception_clear)
    reg_jni(19, "PushLocalFrame", j_push_local_frame)
    reg_jni(20, "PopLocalFrame", j_pop_local_frame)
    reg_jni(25, "NewLocalRef", j_new_local_ref)
    reg_jni(26, "EnsureLocalCapacity", j_ensure_local_capacity)
    reg_jni(27, "AllocObject", j_alloc_object)
    reg_jni(28, "NewObject", _make_new_object("varargs"))
    reg_jni(29, "NewObjectV", _make_new_object("valist"))
    reg_jni(30, "NewObjectA", _make_new_object("array"))

    # Upgrade Call*Method + add Call*MethodV / Call*MethodA across instance & static methods
    for base_slot, base_name in (
        (34, "CallObjectMethod"),
        (37, "CallBooleanMethod"),
        (40, "CallByteMethod"),
        (43, "CallCharMethod"),
        (46, "CallShortMethod"),
        (49, "CallIntMethod"),
        (52, "CallLongMethod"),
        (61, "CallVoidMethod"),
        (114, "CallStaticObjectMethod"),
        (117, "CallStaticBooleanMethod"),
        (120, "CallStaticByteMethod"),
        (123, "CallStaticCharMethod"),
        (126, "CallStaticShortMethod"),
        (129, "CallStaticIntMethod"),
        (132, "CallStaticLongMethod"),
        (141, "CallStaticVoidMethod"),
    ):
        reg_jni(base_slot, base_name, _make_invoke(base_name, "varargs"))
        reg_jni(base_slot + 1, f"{base_name}V", _make_invoke(f"{base_name}V", "valist"))
        reg_jni(base_slot + 2, f"{base_name}A", _make_invoke(f"{base_name}A", "array"))

    # Arrays
    reg_jni(172, "NewObjectArray", j_new_object_array)
    reg_jni(179, "NewIntArray", j_new_int_array)
    reg_jni(187, "GetIntArrayElements", j_get_int_array_elements)
    reg_jni(195, "ReleaseIntArrayElements", j_release_int_array_elements)
    reg_jni(203, "GetIntArrayRegion", j_get_int_array_region)
    reg_jni(211, "SetIntArrayRegion", j_set_int_array_region)
    reg_jni(228, "ExceptionCheck", j_exception_check)


__all__ = ["install_extended_jni_slots", "resolve_jni_invocation"]
