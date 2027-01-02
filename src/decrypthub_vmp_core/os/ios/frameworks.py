"""iOS Framework Hooks: streaming CommonCrypto (`CCCryptor*`), Keychain, `MGCopyAnswer`, CoreFoundation & `sysctl`."""
from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

try:
    from unicorn import arm64_const as A
except ImportError:  # pragma: no cover
    A = None  # type: ignore[assignment]

from ...emu_stubs import _aes_crypt_pure

if TYPE_CHECKING:
    from ...emu_workbench import Arm64EmuWorkbench

DEFAULT_IOS_GESTALT: dict[str, str] = {
    "UniqueDeviceID": "00008120-0011223344556677",
    "ProductType": "iPhone15,2",
    "ProductVersion": "17.5",
    "BuildVersion": "21F79",
    "SerialNumber": "F2LZK000N72J",
    "DeviceClass": "iPhone",
    "ModelNumber": "MQ0G3CH/A",
    "HardwarePlatform": "t8120",
    "CPUArchitecture": "arm64e",
    "MarketingProductName": "iPhone 14 Pro",
}

DEFAULT_SYSCTL_MAP: dict[str, str | int] = {
    "hw.machine": "iPhone15,2",
    "hw.model": "D73AP",
    "kern.ostype": "Darwin",
    "kern.osrelease": "23.5.0",
    "kern.osversion": "21F79",
    "kern.version": "Darwin Kernel Version 23.5.0: arm64",
    "hw.ncpu": 6,
    "hw.activecpu": 6,
    "hw.pagesize": 16384,
    "hw.memsize": 6 * 1024 * 1024 * 1024,
}


class IOSFrameworks:
    """Stateful iOS CommonCrypto, Keychain, MobileGestalt, CoreFoundation, and sysctl hooks."""

    def __init__(
        self,
        wb: "Arm64EmuWorkbench",
        *,
        gestalt_overrides: dict[str, str] | None = None,
        sysctl_overrides: dict[str, str | int] | None = None,
    ) -> None:
        self.wb = wb
        self.gestalt: dict[str, str] = dict(DEFAULT_IOS_GESTALT)
        if gestalt_overrides:
            self.gestalt.update({str(k): str(v) for k, v in gestalt_overrides.items()})
        self.sysctl_table: dict[str, str | int] = dict(DEFAULT_SYSCTL_MAP)
        if sysctl_overrides:
            self.sysctl_table.update(sysctl_overrides)

        self._cryptors: dict[int, dict[str, Any]] = {}
        self._keychain: list[dict[str, Any]] = []

    def register_stubs(self, wb: "Arm64EmuWorkbench") -> None:
        uc = wb.uc

        # ------------------------------------------------------------------
        # 1. Streaming CommonCrypto (`CCCryptorCreate/Update/Final/Release`)
        # ------------------------------------------------------------------
        def s_cccryptor_create() -> None:
            op = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            alg = int(uc.reg_read(A.UC_ARM64_REG_X1)) & 0xFFFFFFFF
            opts = int(uc.reg_read(A.UC_ARM64_REG_X2)) & 0xFFFFFFFF
            key_p = int(uc.reg_read(A.UC_ARM64_REG_X3))
            key_len = int(uc.reg_read(A.UC_ARM64_REG_X4))
            iv_p = int(uc.reg_read(A.UC_ARM64_REG_X5))
            ref_out = int(uc.reg_read(A.UC_ARM64_REG_X6))
            if alg != 0 or key_len not in (16, 24, 32) or key_p < 0x10000 or ref_out < 0x10000:
                uc.reg_write(A.UC_ARM64_REG_X0, (-4300) & 0xFFFFFFFF)  # kCCParamError
                return
            kbytes = bytes(uc.mem_read(key_p, key_len))
            iv_bytes = bytes(uc.mem_read(iv_p, 16)) if iv_p >= 0x10000 else (b"\x00" * 16)
            handle = wb.malloc(64)
            self._cryptors[handle] = {
                "decrypt": (op == 1),
                "ecb": bool(opts & 2),
                "pkcs7": bool(opts & 1),
                "key": kbytes,
                "iv": iv_bytes,
                "buf": bytearray(),
                "emitted": False,
            }
            uc.mem_write(ref_out, struct.pack("<Q", handle))
            if kbytes.hex() not in wb._seen_keys:
                wb._seen_keys.add(kbytes.hex())
                wb.aes_schedules_captured.append({
                    "algo": "AES",
                    "keyBits": key_len * 8,
                    "keyHex": kbytes.hex(),
                    "ivHex": iv_bytes.hex(),
                    "addr": hex(key_p),
                    "region": wb._classify_addr_region(key_p),
                    "source": "CCCryptorCreate-stub",
                })
            wb.stub_calls.append({"name": "CCCryptorCreate", "op": "decrypt" if op == 1 else "encrypt", "keyHex": kbytes.hex()})
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_cccryptor_update() -> None:
            ref = int(uc.reg_read(A.UC_ARM64_REG_X0))
            in_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            in_len = int(uc.reg_read(A.UC_ARM64_REG_X2))
            _out_p = int(uc.reg_read(A.UC_ARM64_REG_X3))
            _out_avail = int(uc.reg_read(A.UC_ARM64_REG_X4))
            out_moved_p = int(uc.reg_read(A.UC_ARM64_REG_X5))
            st = self._cryptors.get(ref)
            if st is None:
                uc.reg_write(A.UC_ARM64_REG_X0, (-4300) & 0xFFFFFFFF)
                return
            if in_p >= 0x10000 and 0 < in_len <= 4 * 1024 * 1024:
                st["buf"].extend(bytes(uc.mem_read(in_p, in_len)))
            # Buffer all input until CCCryptorFinal for exact PKCS7/CBC parity
            if out_moved_p >= 0x10000:
                uc.mem_write(out_moved_p, struct.pack("<Q", 0))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_cccryptor_final() -> None:
            ref = int(uc.reg_read(A.UC_ARM64_REG_X0))
            out_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            out_avail = int(uc.reg_read(A.UC_ARM64_REG_X2))
            out_moved_p = int(uc.reg_read(A.UC_ARM64_REG_X3))
            st = self._cryptors.get(ref)
            if st is None:
                uc.reg_write(A.UC_ARM64_REG_X0, (-4300) & 0xFFFFFFFF)
                return
            res = _aes_crypt_pure(
                bytes(st["buf"]),
                st["key"],
                st["iv"],
                decrypt=st["decrypt"],
                ecb=st["ecb"],
                pkcs7=st["pkcs7"],
            )
            if res is None:
                uc.reg_write(A.UC_ARM64_REG_X0, (-4304) & 0xFFFFFFFF)  # kCCDecodeError
                return
            if out_moved_p >= 0x10000:
                uc.mem_write(out_moved_p, struct.pack("<Q", len(res)))
            if len(res) > out_avail or out_p < 0x10000:
                uc.reg_write(A.UC_ARM64_REG_X0, (-4301) & 0xFFFFFFFF)  # kCCBufferTooSmall
                return
            uc.mem_write(out_p, res)
            st["buf"].clear()
            st["emitted"] = True
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_cccryptor_release() -> None:
            ref = int(uc.reg_read(A.UC_ARM64_REG_X0))
            if ref in self._cryptors:
                self._cryptors.pop(ref, None)
                wb.free(ref)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_cccryptor_get_out_len() -> None:
            ref = int(uc.reg_read(A.UC_ARM64_REG_X0))
            in_len = int(uc.reg_read(A.UC_ARM64_REG_X1))
            st = self._cryptors.get(ref)
            cur_len = len(st["buf"]) if st is not None else 0
            uc.reg_write(A.UC_ARM64_REG_X0, ((cur_len + in_len + 16) // 16) * 16)

        # ------------------------------------------------------------------
        # 2. In-Memory Keychain Mock (`SecItemAdd` / `SecItemCopyMatching`)
        # ------------------------------------------------------------------
        def _extract_dict(ptr: int) -> dict[str, Any]:
            obj = wb.objc.get_object(ptr)
            if obj is None or not isinstance(obj.value, dict):
                return {}
            out: dict[str, Any] = {}
            for k, v in obj.value.items():
                if isinstance(v, int) and v in wb.objc._objects:
                    out[str(k)] = wb.objc.unwrap_python(v)
                else:
                    out[str(k)] = v
            return out

        def s_sec_item_add() -> None:
            attrs = _extract_dict(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            res_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            self._keychain.append(dict(attrs))
            if res_p >= 0x10000:
                uc.mem_write(res_p, struct.pack("<Q", wb.objc.wrap_python(attrs.get("v_Data", attrs))))
            wb.stub_calls.append({"name": "SecItemAdd", "keys": sorted(attrs)})
            uc.reg_write(A.UC_ARM64_REG_X0, 0)  # errSecSuccess

        def s_sec_item_copy_matching() -> None:
            query = _extract_dict(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            res_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            match_keys = {k: v for k, v in query.items() if k not in {"r_Data", "r_Attributes", "m_Limit", "returnData"}}
            matched: dict[str, Any] | None = None
            for item in reversed(self._keychain):
                if all(item.get(k) == v for k, v in match_keys.items()):
                    matched = item
                    break
            wb.stub_calls.append({"name": "SecItemCopyMatching", "found": matched is not None})
            if matched is None:
                uc.reg_write(A.UC_ARM64_REG_X0, (-25300) & 0xFFFFFFFF)  # errSecItemNotFound
                return
            payload = matched.get("v_Data", matched.get("value", matched))
            if res_p >= 0x10000:
                uc.mem_write(res_p, struct.pack("<Q", wb.objc.wrap_python(payload)))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_sec_item_delete() -> None:
            query = _extract_dict(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            before = len(self._keychain)
            self._keychain = [it for it in self._keychain if not all(it.get(k) == v for k, v in query.items())]
            uc.reg_write(A.UC_ARM64_REG_X0, 0 if len(self._keychain) < before else ((-25300) & 0xFFFFFFFF))

        # ------------------------------------------------------------------
        # 3. MobileGestalt (`MGCopyAnswer`) & CoreFoundation (`CFData`/`CFString`)
        # ------------------------------------------------------------------
        def s_mg_copy_answer() -> None:
            key_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            key = str(wb.objc.unwrap_python(key_p) or "")
            if not key and key_p >= 0x10000:
                key = wb.read_cstr(key_p, 128).decode("utf-8", "replace")
            val = self.gestalt.get(key)
            wb.stub_calls.append({"name": "MGCopyAnswer", "key": key, "found": val is not None})
            uc.reg_write(A.UC_ARM64_REG_X0, wb.objc.new_nsstring(val) if val is not None else 0)

        def s_cfdata_create() -> None:
            bytes_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            ln = int(uc.reg_read(A.UC_ARM64_REG_X2))
            raw = bytes(uc.mem_read(bytes_p, min(ln, 4 * 1024 * 1024))) if (bytes_p >= 0x10000 and ln > 0) else b""
            uc.reg_write(A.UC_ARM64_REG_X0, wb.objc.new_nsdata(raw))

        def s_cfdata_get_byte_ptr() -> None:
            ref = int(uc.reg_read(A.UC_ARM64_REG_X0))
            uc.reg_write(A.UC_ARM64_REG_X0, wb.objc._dispatch_msg(ref, "bytes", []))

        def s_cfdata_get_length() -> None:
            ref = int(uc.reg_read(A.UC_ARM64_REG_X0))
            uc.reg_write(A.UC_ARM64_REG_X0, wb.objc._dispatch_msg(ref, "length", []))

        def s_cfstring_create_with_cstr() -> None:
            cstr_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            s = wb.read_cstr(cstr_p).decode("utf-8", "replace") if cstr_p >= 0x10000 else ""
            uc.reg_write(A.UC_ARM64_REG_X0, wb.objc.new_nsstring(s))

        def s_cfstring_get_cstr() -> None:
            ref = int(uc.reg_read(A.UC_ARM64_REG_X0))
            buf = int(uc.reg_read(A.UC_ARM64_REG_X1))
            cap = int(uc.reg_read(A.UC_ARM64_REG_X2))
            val = str(wb.objc.unwrap_python(ref) or "")
            raw = val.encode("utf-8") + b"\x00"
            if buf >= 0x10000 and cap >= len(raw):
                uc.mem_write(buf, raw)
                uc.reg_write(A.UC_ARM64_REG_X0, 1)
            else:
                uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_cfstring_get_cstr_ptr() -> None:
            ref = int(uc.reg_read(A.UC_ARM64_REG_X0))
            uc.reg_write(A.UC_ARM64_REG_X0, wb.objc._dispatch_msg(ref, "UTF8String", []))

        def s_cfstring_get_length() -> None:
            ref = int(uc.reg_read(A.UC_ARM64_REG_X0))
            uc.reg_write(A.UC_ARM64_REG_X0, wb.objc._dispatch_msg(ref, "length", []))

        def s_cf_retain() -> None:
            ref = int(uc.reg_read(A.UC_ARM64_REG_X0))
            obj = wb.objc.get_object(ref)
            if obj is not None:
                obj.refcount += 1
            uc.reg_write(A.UC_ARM64_REG_X0, ref)

        def s_cf_release() -> None:
            ref = int(uc.reg_read(A.UC_ARM64_REG_X0))
            obj = wb.objc.get_object(ref)
            if obj is not None and obj.refcount > 0:
                obj.refcount -= 1
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        # ------------------------------------------------------------------
        # 4. Darwin `sysctl` / `sysctlbyname`
        # ------------------------------------------------------------------
        def s_sysctlbyname() -> None:
            name = wb.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0)), 256).decode("utf-8", "replace")
            oldp = int(uc.reg_read(A.UC_ARM64_REG_X1))
            oldlenp = int(uc.reg_read(A.UC_ARM64_REG_X2))
            wb.stub_calls.append({"name": "sysctlbyname", "key": name})
            if name not in self.sysctl_table:
                uc.reg_write(A.UC_ARM64_REG_X0, (-1) & 0xFFFFFFFFFFFFFFFF)
                return
            val = self.sysctl_table[name]
            raw = (val.encode("utf-8") + b"\x00") if isinstance(val, str) else struct.pack("<Q" if val > 0xFFFFFFFF else "<I", int(val))
            if oldp >= 0x10000:
                avail = struct.unpack("<Q", bytes(uc.mem_read(oldlenp, 8)))[0] if oldlenp >= 0x10000 else len(raw)
                uc.mem_write(oldp, raw[:avail])
            if oldlenp >= 0x10000:
                uc.mem_write(oldlenp, struct.pack("<Q", len(raw)))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_sysctl() -> None:
            mib_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            namelen = int(uc.reg_read(A.UC_ARM64_REG_X1))
            oldp = int(uc.reg_read(A.UC_ARM64_REG_X2))
            oldlenp = int(uc.reg_read(A.UC_ARM64_REG_X3))
            if mib_p >= 0x10000 and namelen >= 2:
                mib = struct.unpack(f"<{min(namelen, 4)}I", bytes(uc.mem_read(mib_p, min(namelen, 4) * 4)))
                if len(mib) >= 3 and mib[:3] == (1, 14, 1):  # CTL_KERN, KERN_PROC, KERN_PROC_PID
                    req_len = struct.unpack("<Q", bytes(uc.mem_read(oldlenp, 8)))[0] if oldlenp >= 0x10000 else 648
                    buf_len = min(max(64, int(req_len)), 648)
                    kp = bytearray(buf_len)
                    if wb.tracer_pid and buf_len >= 36:
                        struct.pack_into("<I", kp, 32, 0x800)  # P_TRACED
                    if oldp >= 0x10000:
                        uc.mem_write(oldp, bytes(kp))
                    if oldlenp >= 0x10000:
                        uc.mem_write(oldlenp, struct.pack("<Q", buf_len))
                    uc.reg_write(A.UC_ARM64_REG_X0, 0)
                    return
                mib_key_map = {
                    (6, 1): "hw.machine",
                    (6, 2): "hw.model",
                    (6, 3): "hw.ncpu",
                    (6, 7): "hw.pagesize",
                    (1, 1): "kern.ostype",
                    (1, 2): "kern.osrelease",
                    (1, 65): "kern.osversion",
                }
                k = mib_key_map.get(mib[:2])
                if k and k in self.sysctl_table:
                    val = self.sysctl_table[k]
                    raw = (val.encode("utf-8") + b"\x00") if isinstance(val, str) else struct.pack("<I", int(val))
                    if oldp >= 0x10000:
                        uc.mem_write(oldp, raw)
                    if oldlenp >= 0x10000:
                        uc.mem_write(oldlenp, struct.pack("<Q", len(raw)))
                    uc.reg_write(A.UC_ARM64_REG_X0, 0)
                    return
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        # ------------------------------------------------------------------
        # 5. Darwin Locks (`os_unfair_lock_*` / `OSSpinLock*`), GCD Semaphores & Random
        # ------------------------------------------------------------------
        def s_unfair_lock_lock() -> None:
            lock_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            if lock_p >= 0x10000:
                try:
                    uc.mem_write(lock_p, struct.pack("<I", 1))
                except Exception:
                    pass
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_unfair_lock_trylock() -> None:
            lock_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            if lock_p >= 0x10000:
                try:
                    uc.mem_write(lock_p, struct.pack("<I", 1))
                except Exception:
                    pass
            uc.reg_write(A.UC_ARM64_REG_X0, 1)

        def s_unfair_lock_unlock() -> None:
            lock_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            if lock_p >= 0x10000:
                try:
                    uc.mem_write(lock_p, struct.pack("<I", 0))
                except Exception:
                    pass
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_dispatch_semaphore_create() -> None:
            val = int(uc.reg_read(A.UC_ARM64_REG_X0))
            ptr = wb.malloc(16)
            uc.mem_write(ptr, struct.pack("<Qq", val, 0))
            uc.reg_write(A.UC_ARM64_REG_X0, ptr)

        def s_arc4random_buf() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            n = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if dst >= 0x10000 and 0 < n <= 65536:
                uc.mem_write(dst, bytes((i * 37 + 11) & 0xFF for i in range(n)))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_arc4random_uniform() -> None:
            upper = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            uc.reg_write(A.UC_ARM64_REG_X0, (0x13579BDF % upper) if upper > 0 else 0)

        for nm, fn in [
            ("CCCryptorCreate", s_cccryptor_create),
            ("CCCryptorUpdate", s_cccryptor_update),
            ("CCCryptorFinal", s_cccryptor_final),
            ("CCCryptorRelease", s_cccryptor_release),
            ("CCCryptorGetOutputLength", s_cccryptor_get_out_len),
            ("SecItemAdd", s_sec_item_add),
            ("SecItemCopyMatching", s_sec_item_copy_matching),
            ("SecItemUpdate", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)),
            ("SecItemDelete", s_sec_item_delete),
            ("MGCopyAnswer", s_mg_copy_answer),
            ("CFDataCreate", s_cfdata_create),
            ("CFDataGetBytePtr", s_cfdata_get_byte_ptr),
            ("CFDataGetLength", s_cfdata_get_length),
            ("CFStringCreateWithCString", s_cfstring_create_with_cstr),
            ("CFStringGetCString", s_cfstring_get_cstr),
            ("CFStringGetCStringPtr", s_cfstring_get_cstr_ptr),
            ("CFStringGetLength", s_cfstring_get_length),
            ("CFRetain", s_cf_retain),
            ("CFRelease", s_cf_release),
            ("sysctl", s_sysctl),
            ("sysctlbyname", s_sysctlbyname),
            ("os_unfair_lock_lock", s_unfair_lock_lock),
            ("os_unfair_lock_lock_with_options", s_unfair_lock_lock),
            ("os_unfair_lock_trylock", s_unfair_lock_trylock),
            ("os_unfair_lock_unlock", s_unfair_lock_unlock),
            ("os_unfair_lock_assert_owner", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)),
            ("os_unfair_lock_assert_not_owner", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)),
            ("OSSpinLockLock", s_unfair_lock_lock),
            ("OSSpinLockTry", s_unfair_lock_trylock),
            ("OSSpinLockUnlock", s_unfair_lock_unlock),
            ("dispatch_semaphore_create", s_dispatch_semaphore_create),
            ("dispatch_semaphore_wait", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)),
            ("dispatch_semaphore_signal", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)),
            ("arc4random_buf", s_arc4random_buf),
            ("arc4random_uniform", s_arc4random_uniform),
        ]:
            wb._register_stub(nm, fn)


__all__ = ["DEFAULT_IOS_GESTALT", "DEFAULT_SYSCTL_MAP", "IOSFrameworks"]
