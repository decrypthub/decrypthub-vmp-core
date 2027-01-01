"""Built-in Standard Java & Android JNI Class Library (`unidbg`-style offline `AbstractJni`).

Automatically satisfies the high-frequency standard Java/Android APIs invoked over JNI by
commercial Android native libraries without requiring manual per-method mocks:
- `java/security/MessageDigest` (MD5, SHA-1, SHA-256, SHA-384, SHA-512)
- `javax/crypto/Mac`, `javax/crypto/Cipher` (AES ECB/CBC + PKCS5/PKCS7/NoPadding),
  `javax/crypto/spec/SecretKeySpec`, `javax/crypto/spec/IvParameterSpec`
- `android/util/Base64`, `java/util/Base64`, `java/util/zip/CRC32`
- `java/lang/String`, `java/lang/StringBuilder`, `java/lang/System`, `java/io/File`
- `android/content/Context`, `android/content/pm/{PackageManager,PackageInfo,Signature,ApplicationInfo}`,
  `android/provider/Settings$Secure`, `android/os/Build`

Precedence in `resolve_jni_invocation`:
  explicit `mock_java_method` > user `PatchOverlayManager` > `jni_callbacks` > `java_stdlib` > `LiveBridge.rpc_call`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac as _hmac
import zlib
from typing import TYPE_CHECKING, Any

from ...emu_stubs import _aes_decrypt_block, _aes_encrypt_block, _aes_expand_key

if TYPE_CHECKING:
    from ...emu_workbench import Arm64EmuWorkbench

_HASH_ALG_MAP: dict[str, str] = {
    "md5": "md5",
    "sha1": "sha1",
    "sha-1": "sha1",
    "sha256": "sha256",
    "sha-256": "sha256",
    "sha384": "sha384",
    "sha-384": "sha384",
    "sha512": "sha512",
    "sha-512": "sha512",
}

_HMAC_ALG_MAP: dict[str, str] = {
    "hmacmd5": "md5",
    "hmacsha1": "sha1",
    "hmacsha256": "sha256",
    "hmacsha384": "sha384",
    "hmacsha512": "sha512",
}


def _arg_obj(wb: "Arm64EmuWorkbench", raw_args: list[int], idx: int) -> Any:
    if idx >= len(raw_args):
        return None
    h = int(raw_args[idx])
    return wb._jni_objects.get(h, h)


def _as_bytes(val: Any) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    if isinstance(val, str):
        return val.encode("utf-8")
    return b""


def _as_str(val: Any) -> str:
    if isinstance(val, str):
        return val
    if isinstance(val, (bytes, bytearray)):
        return bytes(val).decode("utf-8", "replace")
    return "" if val is None else str(val)


def _s32(v: int) -> int:
    u = int(v) & 0xFFFFFFFF
    return u - 0x1_0000_0000 if (u & 0x80000000) else u


def _pkcs7_pad(data: bytes, block: int = 16) -> bytes:
    pad = block - (len(data) % block)
    return data + bytes([pad]) * pad


def _pkcs7_unpad(data: bytes, block: int = 16) -> bytes:
    if not data or len(data) % block != 0:
        return data
    pad = data[-1]
    if 1 <= pad <= block and data.endswith(bytes([pad]) * pad):
        return data[:-pad]
    return data


def _aes_cipher_dofinal(
    opmode: int,
    xform: str,
    key: bytes,
    iv: bytes | None,
    data: bytes,
) -> bytes:
    parts = [p.strip().upper() for p in xform.split("/")]
    mode = parts[1] if len(parts) > 1 else "ECB"
    padding = parts[2] if len(parts) > 2 else "PKCS5PADDING"
    rks = _aes_expand_key(key)
    use_pad = "NOPADDING" not in padding

    if opmode == 1:  # ENCRYPT_MODE
        plain = _pkcs7_pad(data, 16) if use_pad else data
        if len(plain) % 16 != 0:
            plain = plain + b"\x00" * (16 - (len(plain) % 16))
        out = bytearray()
        prev = (iv or (b"\x00" * 16))[:16].ljust(16, b"\x00")
        for off in range(0, len(plain), 16):
            blk = plain[off:off + 16]
            if mode == "CBC":
                blk = bytes(a ^ b for a, b in zip(blk, prev))
                ct = _aes_encrypt_block(blk, rks)
                prev = ct
            else:
                ct = _aes_encrypt_block(blk, rks)
            out.extend(ct)
        return bytes(out)

    # DECRYPT_MODE (2)
    out = bytearray()
    prev = (iv or (b"\x00" * 16))[:16].ljust(16, b"\x00")
    for off in range(0, len(data) - (len(data) % 16), 16):
        ct = data[off:off + 16]
        pt = _aes_decrypt_block(ct, rks)
        if mode == "CBC":
            pt = bytes(a ^ b for a, b in zip(pt, prev))
            prev = ct
        out.extend(pt)
    raw = bytes(out)
    return _pkcs7_unpad(raw, 16) if use_pad else raw


def _default_signature_bytes(wb: "Arm64EmuWorkbench") -> bytes:
    props = getattr(wb, "android_properties", None)
    sig_hex = props.get("dh.app.signature_hex", "") if props is not None else ""
    if sig_hex:
        try:
            return bytes.fromhex(sig_hex)
        except ValueError:
            pass
    pkg = props.get("dh.app.package", "com.decrypthub.sandbox") if props is not None else "com.decrypthub.sandbox"
    return hashlib.sha256(f"DECRYPTHUB-SANDBOX-CERT:{pkg}".encode("utf-8")).digest()


def dispatch_java_stdlib_ctor(
    wb: "Arm64EmuWorkbench",
    cname: str,
    raw_args: list[int],
) -> tuple[bool, Any]:
    """Handle `NewObject` constructors for standard Java classes."""
    if cname == "javax/crypto/spec/SecretKeySpec":
        key_b = _as_bytes(_arg_obj(wb, raw_args, 0))
        alg = _as_str(_arg_obj(wb, raw_args, 1))
        return True, {"__class__": cname, "key": key_b, "alg": alg}

    if cname == "javax/crypto/spec/IvParameterSpec":
        iv_b = _as_bytes(_arg_obj(wb, raw_args, 0))
        return True, {"__class__": cname, "iv": iv_b}

    if cname == "java/lang/StringBuilder":
        init_s = _as_str(_arg_obj(wb, raw_args, 0)) if raw_args and raw_args[0] in wb._jni_objects else ""
        return True, {"__class__": cname, "buf": [init_s] if init_s else []}

    if cname == "java/util/zip/CRC32":
        return True, {"__class__": cname, "crc": 0}

    if cname == "java/io/File":
        p0 = _as_str(_arg_obj(wb, raw_args, 0))
        if len(raw_args) >= 2 and raw_args[1] in wb._jni_objects:
            p1 = _as_str(_arg_obj(wb, raw_args, 1))
            path = f"{p0.rstrip('/')}/{p1.lstrip('/')}" if p0 else p1
        else:
            path = p0
        return True, {"__class__": cname, "path": path}

    if cname == "java/lang/String":
        raw0 = _arg_obj(wb, raw_args, 0)
        if isinstance(raw0, (bytes, bytearray)):
            return True, bytes(raw0).decode("utf-8", "replace")
        return True, _as_str(raw0)

    return False, None


def dispatch_java_stdlib(
    wb: "Arm64EmuWorkbench",
    kind: str,
    cname: str,
    mname: str,
    msig: str,
    target_h: int,
    raw_args: list[int],
) -> tuple[bool, Any]:
    """Handle standard Java / Android JNI method calls offline with real cryptographic & runtime semantics."""
    _ = (kind, msig)
    target = wb._jni_objects.get(target_h)
    eff_cls = cname
    if (eff_cls in {"?", "", "java/lang/Object"}) and isinstance(target, dict) and "__class__" in target:
        eff_cls = str(target["__class__"])
    elif (eff_cls in {"?", "", "java/lang/Object"}) and isinstance(target, str):
        eff_cls = "java/lang/String"

    # ---- java/security/MessageDigest ----
    if eff_cls == "java/security/MessageDigest":
        if mname == "getInstance":
            alg_in = _as_str(_arg_obj(wb, raw_args, 0)).strip().lower()
            py_alg = _HASH_ALG_MAP.get(alg_in)
            if py_alg is None:
                return False, None
            return True, {"__class__": "java/security/MessageDigest", "alg": py_alg, "hasher": hashlib.new(py_alg)}
        if isinstance(target, dict) and "hasher" in target:
            if mname == "update":
                raw0 = _arg_obj(wb, raw_args, 0)
                if isinstance(raw0, (bytes, bytearray)):
                    data = bytes(raw0)
                    if len(raw_args) >= 3 and "([BII)" in msig:
                        off = max(0, _s32(raw_args[1]))
                        ln = max(0, _s32(raw_args[2]))
                        data = data[off:off + ln]
                    target["hasher"].update(data)
                else:
                    target["hasher"].update(bytes([int(raw_args[0]) & 0xFF]))
                return True, None
            if mname == "digest":
                if raw_args and raw_args[0] in wb._jni_objects:
                    raw0 = _arg_obj(wb, raw_args, 0)
                    if isinstance(raw0, (bytes, bytearray)):
                        target["hasher"].update(bytes(raw0))
                dig = target["hasher"].digest()
                target["hasher"] = hashlib.new(target["alg"])
                return True, bytearray(dig)
            if mname == "reset":
                target["hasher"] = hashlib.new(target["alg"])
                return True, None
            if mname == "getDigestLength":
                return True, int(target["hasher"].digest_size)

    # ---- javax/crypto/Mac ----
    if eff_cls == "javax/crypto/Mac":
        if mname == "getInstance":
            alg_in = _as_str(_arg_obj(wb, raw_args, 0)).strip().lower().replace("-", "")
            py_alg = _HMAC_ALG_MAP.get(alg_in)
            if py_alg is None:
                return False, None
            return True, {"__class__": "javax/crypto/Mac", "alg": py_alg, "key": b"", "mac": None}
        if isinstance(target, dict) and target.get("__class__") == "javax/crypto/Mac":
            if mname == "init":
                key_obj = _arg_obj(wb, raw_args, 0)
                key_b = key_obj.get("key", b"") if isinstance(key_obj, dict) else _as_bytes(key_obj)
                target["key"] = bytes(key_b)
                target["mac"] = _hmac.new(target["key"], digestmod=target["alg"])
                return True, None
            if mname == "update":
                if target.get("mac") is None:
                    target["mac"] = _hmac.new(target.get("key", b""), digestmod=target["alg"])
                raw0 = _arg_obj(wb, raw_args, 0)
                data = _as_bytes(raw0)
                if len(raw_args) >= 3 and "([BII)" in msig:
                    off = max(0, _s32(raw_args[1]))
                    ln = max(0, _s32(raw_args[2]))
                    data = data[off:off + ln]
                target["mac"].update(data)
                return True, None
            if mname == "doFinal":
                if target.get("mac") is None:
                    target["mac"] = _hmac.new(target.get("key", b""), digestmod=target["alg"])
                if raw_args and raw_args[0] in wb._jni_objects:
                    raw0 = _arg_obj(wb, raw_args, 0)
                    if isinstance(raw0, (bytes, bytearray)):
                        target["mac"].update(bytes(raw0))
                out = target["mac"].digest()
                target["mac"] = _hmac.new(target.get("key", b""), digestmod=target["alg"])
                return True, bytearray(out)
            if mname == "reset":
                target["mac"] = _hmac.new(target.get("key", b""), digestmod=target["alg"])
                return True, None

    # ---- javax/crypto/Cipher ----
    if eff_cls == "javax/crypto/Cipher":
        if mname == "getInstance":
            xform = _as_str(_arg_obj(wb, raw_args, 0)).strip()
            if not xform.upper().startswith("AES"):
                return False, None
            return True, {"__class__": "javax/crypto/Cipher", "xform": xform, "opmode": 1, "key": b"", "iv": None}
        if isinstance(target, dict) and target.get("__class__") == "javax/crypto/Cipher":
            if mname == "init":
                opmode = _s32(raw_args[0]) if raw_args else 1
                key_obj = _arg_obj(wb, raw_args, 1)
                key_b = key_obj.get("key", b"") if isinstance(key_obj, dict) else _as_bytes(key_obj)
                iv_obj = _arg_obj(wb, raw_args, 2) if len(raw_args) >= 3 else None
                iv_b = iv_obj.get("iv") if isinstance(iv_obj, dict) else (_as_bytes(iv_obj) if isinstance(iv_obj, (bytes, bytearray)) else None)
                target["opmode"] = opmode
                target["key"] = bytes(key_b)
                target["iv"] = bytes(iv_b) if iv_b is not None else None
                # Surface captured key into workbench stub_calls crypto findings!
                if hasattr(wb, "stub_calls") and len(target["key"]) in (16, 24, 32):
                    wb.stub_calls.append({
                        "name": f"JNI::{target['xform']}.init",
                        "alg": f"JNI-{target['xform']}",
                        "keyHex": target["key"].hex(),
                        **({"ivHex": target["iv"].hex()} if target["iv"] else {}),
                        "opmode": "encrypt" if opmode == 1 else "decrypt",
                    })
                return True, None
            if mname == "doFinal":
                data = _as_bytes(_arg_obj(wb, raw_args, 0)) if raw_args else b""
                if len(raw_args) >= 3 and "([BII)" in msig:
                    off = max(0, _s32(raw_args[1]))
                    ln = max(0, _s32(raw_args[2]))
                    data = data[off:off + ln]
                res = _aes_cipher_dofinal(
                    int(target.get("opmode", 1)),
                    str(target.get("xform", "AES/ECB/PKCS5Padding")),
                    bytes(target.get("key", b"")),
                    target.get("iv"),
                    data,
                )
                return True, bytearray(res)

    # ---- android/util/Base64 ----
    if eff_cls == "android/util/Base64":
        flags = _s32(raw_args[1]) if len(raw_args) >= 2 else 0
        url_safe = bool(flags & 8)
        no_pad = bool(flags & 1)
        if mname in {"encodeToString", "encode"}:
            data = _as_bytes(_arg_obj(wb, raw_args, 0))
            enc = base64.urlsafe_b64encode(data) if url_safe else base64.b64encode(data)
            if no_pad:
                enc = enc.rstrip(b"=")
            return True, (enc.decode("ascii") if mname == "encodeToString" else bytearray(enc))
        if mname == "decode":
            raw0 = _as_bytes(_arg_obj(wb, raw_args, 0)).strip()
            rem = len(raw0) % 4
            if rem:
                raw0 = raw0 + b"=" * (4 - rem)
            dec = base64.urlsafe_b64decode(raw0) if url_safe else base64.b64decode(raw0)
            return True, bytearray(dec)

    # ---- java/util/zip/CRC32 ----
    if eff_cls == "java/util/zip/CRC32" and isinstance(target, dict):
        if mname == "update":
            raw0 = _arg_obj(wb, raw_args, 0)
            data = _as_bytes(raw0) if isinstance(raw0, (bytes, bytearray)) else bytes([int(raw_args[0]) & 0xFF])
            target["crc"] = zlib.crc32(data, int(target.get("crc", 0))) & 0xFFFFFFFF
            return True, None
        if mname == "getValue":
            return True, int(target.get("crc", 0)) & 0xFFFFFFFF
        if mname == "reset":
            target["crc"] = 0
            return True, None

    # ---- java/lang/String ----
    if eff_cls == "java/lang/String":
        if mname == "valueOf":
            return True, _as_str(_arg_obj(wb, raw_args, 0))
        if isinstance(target, str):
            if mname == "getBytes":
                cs = _as_str(_arg_obj(wb, raw_args, 0)) if (raw_args and raw_args[0] in wb._jni_objects) else "utf-8"
                try:
                    return True, bytearray(target.encode(cs or "utf-8"))
                except LookupError:
                    return True, bytearray(target.encode("utf-8"))
            if mname == "length":
                return True, len(target)
            if mname == "equals":
                return True, target == _as_str(_arg_obj(wb, raw_args, 0))
            if mname == "toLowerCase":
                return True, target.lower()
            if mname == "toUpperCase":
                return True, target.upper()
            if mname == "trim":
                return True, target.strip()
            if mname == "substring":
                s_i = max(0, _s32(raw_args[0])) if raw_args else 0
                if len(raw_args) >= 2 and "(II)" in msig:
                    e_i = max(s_i, _s32(raw_args[1]))
                    return True, target[s_i:e_i]
                return True, target[s_i:]

    # ---- java/lang/StringBuilder ----
    if eff_cls == "java/lang/StringBuilder" and isinstance(target, dict):
        if mname == "append":
            target.setdefault("buf", []).append(_as_str(_arg_obj(wb, raw_args, 0)))
            return True, target_h
        if mname == "toString":
            return True, "".join(target.get("buf") or [])

    # ---- java/lang/System ----
    if eff_cls == "java/lang/System":
        if mname == "currentTimeMillis":
            return True, int(getattr(wb, "fixed_time_sec", 1798300000)) * 1000
        if mname == "nanoTime":
            return True, int(getattr(wb, "fixed_time_sec", 1798300000)) * 1_000_000_000
        if mname == "getProperty":
            key = _as_str(_arg_obj(wb, raw_args, 0))
            defaults = {
                "os.arch": "aarch64",
                "os.name": "Linux",
                "java.vm.name": "Dalvik",
                "http.agent": "Dalvik/2.1.0 (Linux; U; Android 14)",
            }
            return True, defaults.get(key, "")

    # ---- java/io/File ----
    if eff_cls == "java/io/File" and isinstance(target, dict):
        if mname in {"getAbsolutePath", "getPath", "getCanonicalPath"}:
            return True, str(target.get("path", "/data/local/tmp"))

    # ---- Android Context / PackageManager / PackageInfo / Signature / Settings$Secure ----
    props = getattr(wb, "android_properties", None)
    pkg_name = props.get("dh.app.package", "com.decrypthub.sandbox") if props is not None else "com.decrypthub.sandbox"

    if eff_cls in {"android/content/Context", "android/content/ContextWrapper", "android/app/Application", "android/app/Activity"}:
        if mname == "getPackageName":
            return True, pkg_name
        if mname == "getApplicationContext":
            return True, target_h if target_h in wb._jni_objects else {"__class__": "android/content/Context", "packageName": pkg_name}
        if mname == "getPackageManager":
            return True, {"__class__": "android/content/pm/PackageManager", "packageName": pkg_name}
        if mname == "getApplicationInfo":
            return True, {
                "__class__": "android/content/pm/ApplicationInfo",
                "packageName": pkg_name,
                "sourceDir": f"/data/app/{pkg_name}/base.apk",
                "dataDir": f"/data/user/0/{pkg_name}",
                "flags": 0x3888BE44,
            }
        if mname == "getFilesDir":
            return True, {"__class__": "java/io/File", "path": f"/data/user/0/{pkg_name}/files"}
        if mname == "getCacheDir":
            return True, {"__class__": "java/io/File", "path": f"/data/user/0/{pkg_name}/cache"}
        if mname == "getContentResolver":
            return True, {"__class__": "android/content/ContentResolver"}

    if eff_cls == "android/content/pm/PackageManager":
        if mname == "getPackageInfo":
            req_pkg = _as_str(_arg_obj(wb, raw_args, 0)) or pkg_name
            sig_obj = {"__class__": "android/content/pm/Signature", "bytes": _default_signature_bytes(wb)}
            sig_h = wb.jni_register_object(sig_obj)
            sigs_arr_h = wb.jni_register_object([sig_h])
            return True, {
                "__class__": "android/content/pm/PackageInfo",
                "packageName": req_pkg,
                "versionName": props.get("dh.app.version_name", "1.0.0") if props is not None else "1.0.0",
                "versionCode": int(props.get("dh.app.version_code", "100") if props is not None else "100"),
                "signatures": sigs_arr_h,
            }

    if eff_cls == "android/content/pm/Signature" and isinstance(target, dict):
        sig_b = bytes(target.get("bytes") or _default_signature_bytes(wb))
        if mname == "toByteArray":
            return True, bytearray(sig_b)
        if mname == "toCharsString":
            return True, sig_b.hex()
        if mname == "hashCode":
            return True, int.from_bytes(sig_b[:4], "big", signed=True)

    if eff_cls == "android/provider/Settings$Secure":
        if mname == "getString":
            key = _as_str(_arg_obj(wb, raw_args, 1)) if len(raw_args) >= 2 else _as_str(_arg_obj(wb, raw_args, 0))
            if key == "android_id":
                return True, (props.get("dh.android_id", "9774d56d682e549c") if props is not None else "9774d56d682e549c")
            return True, ""

    if eff_cls == "android/os/Build":
        if mname == "getSerial":
            return True, "DH0000000001"

    return False, None


def dispatch_java_stdlib_field(
    wb: "Arm64EmuWorkbench",
    cname: str,
    fname: str,
    target_h: int,
) -> tuple[bool, Any]:
    """Handle common static/instance fields on `android/os/Build` & `android/os/Build$VERSION`."""
    _ = target_h
    props = getattr(wb, "android_properties", None)
    pget = (lambda k, d: props.get(k, d)) if props is not None else (lambda _k, d: d)

    if cname == "android/os/Build":
        build_fields: dict[str, Any] = {
            "MODEL": pget("ro.product.model", "Pixel 8 Pro"),
            "MANUFACTURER": pget("ro.product.manufacturer", "Google"),
            "BRAND": pget("ro.product.brand", "google"),
            "DEVICE": pget("ro.product.device", "husky"),
            "PRODUCT": pget("ro.product.name", "husky"),
            "BOARD": pget("ro.product.board", "husky"),
            "HARDWARE": pget("ro.hardware", "husky"),
            "FINGERPRINT": pget("ro.build.fingerprint", "google/husky/husky:15/AP3A.241005.015/12345678:user/release-keys"),
            "CPU_ABI": "arm64-v8a",
            "CPU_ABI2": "armeabi-v7a",
            "TYPE": "user",
            "TAGS": "release-keys",
            "SERIAL": "DH0000000001",
        }
        if fname in build_fields:
            return True, build_fields[fname]

    if cname == "android/os/Build$VERSION":
        sdk_str = pget("ro.build.version.sdk", "35")
        try:
            sdk_int = int(sdk_str)
        except ValueError:
            sdk_int = 35
        ver_fields: dict[str, Any] = {
            "SDK_INT": sdk_int,
            "RELEASE": pget("ro.build.version.release", "15"),
            "CODENAME": "REL",
            "SECURITY_PATCH": "2026-12-05",
            "SDK": str(sdk_int),
        }
        if fname in ver_fields:
            return True, ver_fields[fname]

    return False, None


__all__ = ["dispatch_java_stdlib", "dispatch_java_stdlib_ctor", "dispatch_java_stdlib_field"]
