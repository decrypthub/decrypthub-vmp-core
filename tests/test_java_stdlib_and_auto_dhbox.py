"""v0.7.0 Feature 1 tests: Built-in Standard Java/Android JNI Library & Live-to-Offline Auto-Record `.dhbox`."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import zlib
from pathlib import Path
from typing import Any

from decrypthub_vmp_core.dhbox import DhBox
from decrypthub_vmp_core.emu_workbench import Arm64EmuWorkbench
from decrypthub_vmp_core.mcp_tools import LiveBridge, dispatch_vmp_tool
from decrypthub_vmp_core.os.android.java_stdlib import (
    dispatch_java_stdlib,
    dispatch_java_stdlib_ctor,
    dispatch_java_stdlib_field,
)


def _jni_call(wb: Arm64EmuWorkbench, cls: str, method: str, sig: str, target_h: int, args: list[Any]) -> Any:
    """Invoke `resolve_jni_invocation` via workbench JNI table helper."""
    from decrypthub_vmp_core.os.android.jni_ext import resolve_jni_invocation
    from unicorn import arm64_const as A

    mid = wb.jni_register_object(("method", cls, method, sig, False))
    raw_args: list[int] = []
    for a in args:
        if isinstance(a, int):
            raw_args.append(a)
        elif isinstance(a, (bytes, bytearray)):
            raw_args.append(wb.jni_register_object(bytearray(a)))
        else:
            raw_args.append(wb.jni_register_object(a))
    wb.uc.reg_write(A.UC_ARM64_REG_X0, 0)
    resolve_jni_invocation(wb, "CallObjectMethod", target_h, mid, raw_args)
    ret_h = int(wb.uc.reg_read(A.UC_ARM64_REG_X0))
    return ret_h, wb.jni_get_object(ret_h)


def test_java_stdlib_crypto_base64_crc32_and_android_context() -> None:
    wb = Arm64EmuWorkbench()
    wb.setup_jni_env()
    wb.android_properties.set("dh.app.package", "com.test.commercial")
    wb.android_properties.set("ro.product.model", "Pixel 9 Pro")
    wb.android_properties.set("ro.build.version.sdk", "35")

    # 1) MessageDigest SHA-256 & MD5
    md_h, _ = _jni_call(wb, "java/security/MessageDigest", "getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;", 0, ["SHA-256"])
    _jni_call(wb, "java/security/MessageDigest", "update", "([B)V", md_h, [b"hello-"])
    _, dig_obj = _jni_call(wb, "java/security/MessageDigest", "digest", "([B)[B", md_h, [b"decrypthub"])
    assert bytes(dig_obj) == hashlib.sha256(b"hello-decrypthub").digest()

    # 2) Mac HmacSHA256 + SecretKeySpec ctor
    key_bytes = b"0123456789abcdef"
    key_h = wb.jni_register_object(bytearray(key_bytes))
    alg_h = wb.jni_register_object("HmacSHA256")
    ok_sk, sk_obj = dispatch_java_stdlib_ctor(wb, "javax/crypto/spec/SecretKeySpec", [key_h, alg_h])
    assert ok_sk
    sk_h = wb.jni_register_object(sk_obj)

    mac_h, _ = _jni_call(wb, "javax/crypto/Mac", "getInstance", "(Ljava/lang/String;)Ljavax/crypto/Mac;", 0, ["HmacSHA256"])
    _jni_call(wb, "javax/crypto/Mac", "init", "(Ljava/security/Key;)V", mac_h, [sk_h])
    _, mac_out = _jni_call(wb, "javax/crypto/Mac", "doFinal", "([B)[B", mac_h, [b"payload-body"])
    assert bytes(mac_out) == hmac.new(key_bytes, b"payload-body", "sha256").digest()

    # 3) Cipher AES/CBC/PKCS5Padding encrypt + decrypt round-trip + automatic key capture
    iv_bytes = b"fedcba9876543210"
    ok_iv, iv_obj = dispatch_java_stdlib_ctor(wb, "javax/crypto/spec/IvParameterSpec", [wb.jni_register_object(bytearray(iv_bytes))])
    assert ok_iv
    iv_h = wb.jni_register_object(iv_obj)

    c_h, _ = _jni_call(wb, "javax/crypto/Cipher", "getInstance", "(Ljava/lang/String;)Ljavax/crypto/Cipher;", 0, ["AES/CBC/PKCS5Padding"])
    _jni_call(wb, "javax/crypto/Cipher", "init", "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V", c_h, [1, sk_h, iv_h])
    _, ct = _jni_call(wb, "javax/crypto/Cipher", "doFinal", "([B)[B", c_h, [b"top-secret-sign-input"])
    assert len(ct) == 32 and bytes(ct) != b"top-secret-sign-input"
    assert any(k.get("keyHex") == key_bytes.hex() for k in wb.stub_calls)

    _jni_call(wb, "javax/crypto/Cipher", "init", "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V", c_h, [2, sk_h, iv_h])
    _, pt = _jni_call(wb, "javax/crypto/Cipher", "doFinal", "([B)[B", c_h, [bytes(ct)])
    assert bytes(pt) == b"top-secret-sign-input"

    # 4) android/util/Base64 (URL_SAFE | NO_PADDING) & CRC32
    _, b64_s = _jni_call(wb, "android/util/Base64", "encodeToString", "([BI)Ljava/lang/String;", 0, [b"\xfb\xff\xfe", 8 | 1])
    assert b64_s == base64.urlsafe_b64encode(b"\xfb\xff\xfe").rstrip(b"=").decode("ascii")
    _, b64_dec = _jni_call(wb, "android/util/Base64", "decode", "(Ljava/lang/String;I)[B", 0, [b64_s, 8 | 1])
    assert bytes(b64_dec) == b"\xfb\xff\xfe"

    ok_crc, crc_obj = dispatch_java_stdlib_ctor(wb, "java/util/zip/CRC32", [])
    assert ok_crc
    crc_h = wb.jni_register_object(crc_obj)
    _jni_call(wb, "java/util/zip/CRC32", "update", "([B)V", crc_h, [b"abc123"])
    ok_v, crc_v = dispatch_java_stdlib(wb, "CallLongMethod", "java/util/zip/CRC32", "getValue", "()J", crc_h, [])
    assert ok_v and crc_v == (zlib.crc32(b"abc123") & 0xFFFFFFFF)

    # 5) Context -> PackageManager -> PackageInfo -> Signature + Build fields
    ctx_h = wb.jni_register_object({"__class__": "android/content/Context"})
    _, pkg_s = _jni_call(wb, "android/content/Context", "getPackageName", "()Ljava/lang/String;", ctx_h, [])
    assert pkg_s == "com.test.commercial"
    pm_h, _ = _jni_call(wb, "android/content/Context", "getPackageManager", "()Landroid/content/pm/PackageManager;", ctx_h, [])
    pi_h, pi_obj = _jni_call(wb, "android/content/pm/PackageManager", "getPackageInfo", "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;", pm_h, ["com.test.commercial", 64])
    assert isinstance(pi_obj, dict) and "signatures" in pi_obj
    sigs_arr = wb.jni_get_object(pi_obj["signatures"])
    assert isinstance(sigs_arr, list) and len(sigs_arr) == 1
    _, cert_bytes = _jni_call(wb, "android/content/pm/Signature", "toByteArray", "()[B", sigs_arr[0], [])
    assert len(bytes(cert_bytes)) == 32

    ok_m, model = dispatch_java_stdlib_field(wb, "android/os/Build", "MODEL", 0)
    ok_sdk, sdk_int = dispatch_java_stdlib_field(wb, "android/os/Build$VERSION", "SDK_INT", 0)
    assert ok_m and model == "Pixel 9 Pro"
    assert ok_sdk and sdk_int == 35


def test_live_rpc_auto_record_to_dhbox_offline_replay(tmp_path: Path) -> None:
    """Verify `export_dhbox_dir` captures Live-RPC JNI responses and replays 100% offline with bridge=None."""
    # Build a tiny ELF-like ARM64 workbench snippet or use an existing test fixture + custom JNI call
    from unicorn import UC_PROT_ALL

    rpc_calls: list[dict[str, Any]] = []

    def fake_rpc(req: dict[str, Any]) -> dict[str, Any]:
        rpc_calls.append(req)
        if req.get("class") == "com/vendor/Sec" and req.get("method") == "getVendorSalt":
            return {"ok": True, "result": "SALT-42"}
        return {"ok": False}

    # Verify DhBox.from_workbench freezes recorded Live-RPC JNI & ObjC mocks
    wb = Arm64EmuWorkbench(rpc_call=fake_rpc)
    wb.setup_jni_env()
    _, val = _jni_call(wb, "com/vendor/Sec", "getVendorSalt", "()Ljava/lang/String;", 0, [])
    assert val == "SALT-42"
    assert len(rpc_calls) == 1

    # Also test iOS Live-RPC ObjC recording
    objc_h = wb.objc._dispatch_msg(wb.objc.get_class("VendorDevice"), "secretHardwareTag", [])
    assert objc_h == 0  # fake_rpc returned ok=False for objc

    def fake_objc_rpc(req: dict[str, Any]) -> dict[str, Any]:
        if req.get("kind") == "objc" and req.get("selector") == "secretHardwareTag":
            return {"ok": True, "result": "HW-TAG-777"}
        return {"ok": False}

    wb._live_rpc_call = fake_objc_rpc
    objc_h2 = wb.objc._dispatch_msg(wb.objc.get_class("VendorDevice"), "secretHardwareTag", [])
    assert wb.objc.unwrap_python(objc_h2) == "HW-TAG-777"

    dhbox_dir = tmp_path / "auto_recorded.dhbox"
    box = DhBox.from_workbench(wb, dhbox_dir, target_symbol="0x100000000")
    assert box.env["jniMocks"].get("com/vendor/Sec.getVendorSalt") == "SALT-42"
    assert box.env["objcMocks"].get("VendorDevice.secretHardwareTag") == "HW-TAG-777"

    # Reload into a brand-new 100% OFFLINE workbench (rpc_call=None!) -> still returns recorded values!
    wb_off = Arm64EmuWorkbench(rpc_call=None)
    DhBox.load(dhbox_dir).apply_to_workbench(wb_off)
    _, off_val = _jni_call(wb_off, "com/vendor/Sec", "getVendorSalt", "()Ljava/lang/String;", 0, [])
    assert off_val == "SALT-42"
    off_objc = wb_off.objc._dispatch_msg(wb_off.objc.get_class("VendorDevice"), "secretHardwareTag", [])
    assert wb_off.objc.unwrap_python(off_objc) == "HW-TAG-777"

    # Also verify `vmp_emu_run(..., export_dhbox_dir=..., export_harness_py=...)` schema & execution
    fixture_so = Path(__file__).resolve().parent / "fixtures" / "commercial_vmp" / "billion_scale_vmp.c"
    _ = fixture_so
    wb_code = tmp_path / "simple_ret.dhbox"
    code_va = 0x1000_0000
    # ADD X0, X0, #10; RET
    code_bytes = struct.pack("<II", 0x91002800, 0xD65F03C0)
    DhBox.create_v2(
        wb_code,
        image_path=None,
        image_base=code_va,
        raw_segments=[{"va": code_va, "data": code_bytes, "label": "text", "perms": "rwx"}],
        env={"targetSymbol": hex(code_va)},
    )
    out_dhbox = tmp_path / "exported_via_mcp.dhbox"
    out_harness = tmp_path / "run_offline.py"
    res = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "bundle": str(wb_code),
            "symbol": hex(code_va),
            "args": [32],
            "export_dhbox_dir": str(out_dhbox),
            "export_harness_py": str(out_harness),
        },
        bridge=LiveBridge(rpc_call=fake_rpc),
    )
    assert res["ok"] is True and res["returnX0"] == 42
    assert "exportedDhBox" in res
    assert Path(res["exportedDhBox"]["dhboxDir"]).is_dir()
    assert out_harness.is_file()
