"""Heap/mmap allocator, POSIX/Bionic/crypto/zlib stubs, Linux ARM64 `svc #0` syscalls & deterministic boundary replay."""
from __future__ import annotations

import hashlib
import hmac as _hmac
import re
import struct
import zlib
from typing import TYPE_CHECKING, Any, Callable

try:
    from unicorn import UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError, arm64_const as A
    _XREGS = [getattr(A, f"UC_ARM64_REG_X{i}") for i in range(31)]
except ImportError:  # pragma: no cover
    UC_PROT_ALL = UC_PROT_READ = UC_PROT_WRITE = 0
    Uc = A = None  # type: ignore[assignment]
    UcError = Exception  # type: ignore[assignment,misc]
    _XREGS = []

from .aes_scanner import (
    _AES_RCON,
    _AES_SBOX,
    _rotword,
    _subword,
    scan_buffer_aes128_schedules,
    scan_buffer_aes256_schedules,
    scan_buffer_crypto_schedules,
)
from .binary_loader import lookup_arm64_syscall_name, strip_arm64_pac
from .emu_jni import _s32, _u32

if TYPE_CHECKING:
    from .emu_workbench import Arm64EmuWorkbench

_PAGE = 0x1000
_IMG_BASE = 0x0000_0001_0000_0000
_STACK_BASE = 0x0000_0007_0000_0000
_STACK_SIZE = 0x0020_0000  # 2 MiB
_TLS_BASE = 0x0000_0007_8000_0000
_HEAP_BASE = 0x0000_0004_0000_0000
_HEAP_SIZE = 0x1000_0000   # 256 MiB virtual capacity (grown lazily in 4 MiB chunks)
_HEAP_INITIAL_MAP = 0x0040_0000  # 4 MiB initial host commit
_MMAP_BASE = 0x0000_0005_0000_0000
_MMAP_LIMIT = 0x0000_0005_F000_0000
_STUB_BASE = 0x0000_0006_0000_0000
_STUB_SIZE = 0x0010_0000   # 1 MiB
_SENTINEL = 0x0000_0006_000F_FFF0
_ZERO_CHUNK = b"\x00" * 65536

_EXTERNAL_STUB_BUILTIN_MAP: dict[str, str] = {
    "adler32": "adler32",
    "compress2": "compress2",
    "crc32": "crc32",
    "md5": "MD5",
    "rand_bytes": "RAND_bytes",
    "sha256": "SHA256",
    "uncompress": "uncompress",
}
SUPPORTED_EXTERNAL_STUB_BUILTINS: tuple[str, ...] = tuple(
    sorted(["noop", *_EXTERNAL_STUB_BUILTIN_MAP.keys()])
)


def _align_down(v: int, a: int = _PAGE) -> int:
    return v & ~(a - 1)


def _align_up(v: int, a: int = _PAGE) -> int:
    return (v + a - 1) & ~(a - 1)


_AES_INV_SBOX = bytes(
    next(i for i in range(256) if _AES_SBOX[i] == v) for v in range(256)
)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else ((a << 1) & 0xFF)


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


def _aes_expand_key(key: bytes) -> list[bytes]:
    nk = len(key) // 4
    nr = {4: 10, 6: 12, 8: 14}.get(nk)
    if nr is None:
        raise ValueError(f"Unsupported AES key length: {len(key)}")
    w = list(struct.unpack(f">{nk}I", key))
    total = 4 * (nr + 1)
    for i in range(nk, total):
        temp = w[i - 1]
        if i % nk == 0:
            temp = _subword(_rotword(temp)) ^ _AES_RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            temp = _subword(temp)
        w.append((w[i - nk] ^ temp) & 0xFFFFFFFF)
    return [struct.pack(">4I", *w[r * 4:r * 4 + 4]) for r in range(nr + 1)]


def _aes_encrypt_block(block: bytes, rks: list[bytes]) -> bytes:
    s = bytearray(b ^ k for b, k in zip(block, rks[0]))
    nr = len(rks) - 1
    for r in range(1, nr + 1):
        for i in range(16):
            s[i] = _AES_SBOX[s[i]]
        # ShiftRows (column-major state)
        s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[3], s[7], s[11], s[15] = s[15], s[3], s[7], s[11]
        if r < nr:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[c] ^= t ^ _xtime(a0 ^ a1)
                s[c + 1] ^= t ^ _xtime(a1 ^ a2)
                s[c + 2] ^= t ^ _xtime(a2 ^ a3)
                s[c + 3] ^= t ^ _xtime(a3 ^ a0)
        rk = rks[r]
        for i in range(16):
            s[i] ^= rk[i]
    return bytes(s)


def _aes_decrypt_block(block: bytes, rks: list[bytes]) -> bytes:
    nr = len(rks) - 1
    s = bytearray(b ^ k for b, k in zip(block, rks[nr]))
    for r in range(nr - 1, -1, -1):
        # InvShiftRows
        s[1], s[5], s[9], s[13] = s[13], s[1], s[5], s[9]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[3], s[7], s[11], s[15] = s[7], s[11], s[15], s[3]
        for i in range(16):
            s[i] = _AES_INV_SBOX[s[i]]
        rk = rks[r]
        for i in range(16):
            s[i] ^= rk[i]
        if r > 0:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                s[c] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
                s[c + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
                s[c + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
                s[c + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
    return bytes(s)


def _aes_crypt_pure(
    data: bytes,
    key: bytes,
    iv: bytes,
    *,
    decrypt: bool,
    ecb: bool,
    pkcs7: bool,
) -> bytes | None:
    rks = _aes_expand_key(key)
    iv_b = (iv[:16] if iv else b"\x00" * 16).ljust(16, b"\x00")
    if not decrypt:
        if pkcs7:
            pad = 16 - (len(data) % 16)
            buf = data + bytes([pad]) * pad
        else:
            if len(data) % 16 != 0:
                return None
            buf = data
        out = bytearray()
        prev = iv_b
        for i in range(0, len(buf), 16):
            blk = buf[i:i + 16]
            if not ecb:
                blk = bytes(a ^ b for a, b in zip(blk, prev))
            enc = _aes_encrypt_block(blk, rks)
            out.extend(enc)
            prev = enc
        return bytes(out)
    if len(data) % 16 != 0 or (pkcs7 and len(data) == 0):
        return None
    out = bytearray()
    prev = iv_b
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        dec = _aes_decrypt_block(blk, rks)
        if not ecb:
            dec = bytes(a ^ b for a, b in zip(dec, prev))
        out.extend(dec)
        prev = blk
    if pkcs7:
        pad = out[-1]
        if pad < 1 or pad > 16 or any(b != pad for b in out[-pad:]):
            return None
        return bytes(out[:-pad])
    return bytes(out)


class PosixStubsMixin:
    """Allocator, libc/crypto/zlib stubs, `svc #0` handler, and bounded-lookahead boundary replay."""

    def _zero_mem_chunked(self, addr: int, size: int) -> None:
        rem = int(size)
        cur = int(addr)
        while rem > 0:
            step = min(rem, len(_ZERO_CHUNK))
            self.uc.mem_write(cur, _ZERO_CHUNK[:step])
            cur += step
            rem -= step

    def _ensure_heap_mapped(self, end_addr: int) -> None:
        mapped_end = getattr(self, "_heap_mapped_end", _HEAP_BASE + _HEAP_INITIAL_MAP)
        if end_addr <= mapped_end:
            return
        target_end = min(_HEAP_BASE + _HEAP_SIZE, _align_up(max(end_addr, mapped_end + _HEAP_INITIAL_MAP), _HEAP_INITIAL_MAP))
        if target_end < end_addr:
            target_end = _align_up(end_addr, _PAGE)
        if target_end > _HEAP_BASE + _HEAP_SIZE:
            raise MemoryError("Emulator heap exhausted")
        self.uc.mem_map(mapped_end, target_end - mapped_end, UC_PROT_READ | UC_PROT_WRITE)
        self._heap_mapped_end = target_end

    def malloc(self, size: int) -> int:
        if size < 0 or size > _HEAP_SIZE:
            raise MemoryError(f"Invalid or oversized emulator malloc request: {size}")
        sz = max(16, _align_up(size, 16))
        for i, (addr, cap) in enumerate(self._free_list):
            if cap >= sz:
                self._free_list.pop(i)
                rem = cap - sz
                if rem >= 32:
                    self._free_list.append((addr + sz, rem))
                    self._free_list.sort(key=lambda x: x[0])
                    self._allocs[addr] = sz
                else:
                    self._allocs[addr] = cap
                return addr
        addr = self._heap_cursor
        if addr + sz > _HEAP_BASE + _HEAP_SIZE:
            raise MemoryError("Emulator heap exhausted")
        self._ensure_heap_mapped(addr + sz)
        self._heap_cursor += sz
        self._allocs[addr] = sz
        return addr

    def free(self, addr: int) -> None:
        if addr == 0:
            return
        cap = self._allocs.pop(addr, None)
        if cap is None:
            return
        self._free_list.append((addr, cap))
        self._free_list.sort(key=lambda x: x[0])
        merged: list[tuple[int, int]] = []
        for a, c in self._free_list:
            if merged and merged[-1][0] + merged[-1][1] == a:
                merged[-1] = (merged[-1][0], merged[-1][1] + c)
            else:
                merged.append((a, c))
        self._free_list = merged

    def mmap_alloc(self, size: int, *, prot: int = 7, hint: int = 0) -> int:
        """Allocate pages in the dedicated mmap region (`0x5_0000_0000+`), isolated from malloc heap."""
        _ = hint
        sz = _align_up(max(_PAGE, int(size)), _PAGE)
        uc_prot = UC_PROT_ALL if (prot & 4) else (UC_PROT_READ | UC_PROT_WRITE)
        free_list: list[tuple[int, int]] = getattr(self, "_mmap_free_list", [])
        for i, (m_addr, m_cap) in enumerate(free_list):
            if m_cap >= sz:
                free_list.pop(i)
                if m_cap > sz:
                    free_list.append((m_addr + sz, m_cap - sz))
                    free_list.sort(key=lambda x: x[0])
                self._zero_mem_chunked(m_addr, sz)
                try:
                    self.uc.mem_protect(m_addr, sz, uc_prot)
                    if prot & 4:
                        self.uc.ctl_remove_cache(m_addr, m_addr + sz)
                except Exception:
                    pass
                self._mmap_regions[m_addr] = sz
                return m_addr

        cur = getattr(self, "_mmap_cursor", _MMAP_BASE)
        if cur + sz > _MMAP_LIMIT:
            raise MemoryError("Emulator mmap address space exhausted")
        self._map_missing_range(cur, cur + sz, uc_prot)
        self._zero_mem_chunked(cur, sz)
        if prot & 4:
            try:
                self.uc.ctl_remove_cache(cur, cur + sz)
            except Exception:
                pass
        self._mmap_cursor = cur + sz
        self._mmap_regions[cur] = sz
        return cur

    def mmap_free(self, addr: int, size: int = 0, *, reason: str = "munmap") -> None:
        """Release a dedicated mmap region (snapping ephemeral contents & coalescing reusable pages)."""
        if addr == 0:
            return
        sz = self._mmap_regions.pop(addr, 0)
        if sz:
            self._snapshot_ephemeral(addr, sz, reason)
            free_list: list[tuple[int, int]] = getattr(self, "_mmap_free_list", [])
            free_list.append((addr, sz))
            free_list.sort(key=lambda x: x[0])
            merged: list[tuple[int, int]] = []
            for a, c in free_list:
                if merged and merged[-1][0] + merged[-1][1] == a:
                    merged[-1] = (merged[-1][0], merged[-1][1] + c)
                else:
                    merged.append((a, c))
            self._mmap_free_list = merged
            return
        if _HEAP_BASE <= addr < _HEAP_BASE + _HEAP_SIZE:
            hsz = self._allocs.get(addr, size)
            if hsz:
                self._snapshot_ephemeral(addr, hsz, reason)
            self.free(addr)

    def alloc_bytes(self, data: bytes) -> int:
        addr = self.malloc(len(data) + 16)
        self.uc.mem_write(addr, data)
        return addr

    def alloc_cstr(self, text: str | bytes) -> int:
        raw = text.encode("utf-8") if isinstance(text, str) else text
        return self.alloc_bytes(raw + b"\x00")

    def read_cstr(self, addr: int, max_len: int = 4096) -> bytes:
        if addr == 0 or max_len <= 0:
            return b""
        limit = min(max_len, 4096)
        out = bytearray()
        cur = addr
        while len(out) < limit:
            to_page_end = 0x1000 - (cur & 0xFFF)
            chunk_len = min(limit - len(out), to_page_end)
            try:
                chunk = bytes(self.uc.mem_read(cur, chunk_len))
            except UcError:
                lazy_fn = getattr(self, "_lazy_fetch_page_for_stub", None)
                if callable(lazy_fn) and lazy_fn(cur):
                    try:
                        chunk = bytes(self.uc.mem_read(cur, chunk_len))
                    except UcError:
                        break
                else:
                    break
            nul = chunk.find(b"\x00")
            if nul >= 0:
                out.extend(chunk[:nul])
                break
            out.extend(chunk)
            cur += chunk_len
        return bytes(out)

    def _register_stub(self, name: str, fn: Callable[[], None]) -> int:
        addr = self._stub_cursor
        self._stub_cursor += 8
        # Emit `ret` at stub addr; UC_HOOK_CODE intercepts before executing `ret`
        self.uc.mem_write(addr, struct.pack("<I", 0xD65F03C0))
        self._stubs[addr] = (name, fn)
        self._stub_by_name[name] = addr
        return addr

    def _register_trampoline_stub(self, name: str, fn: Callable[[], None]) -> int:
        """Register a stub that ends with `br x16` instead of `ret`, enabling zero-reentry
        guest callback redirection (for `pthread_once`, `dispatch_once`, `dl_iterate_phdr`, etc.)
        without ever calling recursive `uc.emu_start()` inside `UC_HOOK_CODE`.
        """
        addr = self._stub_cursor
        self._stub_cursor += 8
        # ARM64 `br x16` = 0xD61F0200
        self.uc.mem_write(addr, struct.pack("<I", 0xD61F0200))
        self._stubs[addr] = (name, fn)
        self._stub_by_name[name] = addr
        return addr

    def _redirect_via_trampoline(
        self,
        *,
        target_fn: int,
        caller_lr: int,
        arg_regs: dict[int, int] | None = None,
        return_x0: int | None = 0,
    ) -> None:
        """Redirect execution to a guest function via `br x16` and resume cleanly to `caller_lr` on return."""
        uc = self.uc
        self._trampoline_ret_stack.append((caller_lr, return_x0))
        for r_idx, r_val in (arg_regs or {}).items():
            if 0 <= r_idx <= 7:
                uc.reg_write(_XREGS[r_idx], int(r_val) & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(A.UC_ARM64_REG_LR, self._trampoline_ret_addr)
        uc.reg_write(A.UC_ARM64_REG_X16, int(target_fn) & 0xFFFFFFFFFFFFFFFF)

    _DARWIN_PLATFORM_STUB_ALIASES: dict[str, str] = {
        "_platform_memmove": "memmove",
        "_platform_memcpy": "memcpy",
        "_platform_memset": "memset",
        "_platform_bzero": "bzero",
        "_platform_memcmp": "memcmp",
        "_platform_memchr": "memchr",
        "_platform_strlen": "strlen",
        "_platform_strnlen": "strnlen",
        "_platform_strcmp": "strcmp",
        "_platform_strncmp": "strncmp",
        "_platform_strchr": "strchr",
        "_platform_strcpy": "strcpy",
        "_platform_strncpy": "strncpy",
        "_platform_strlcpy": "strlcpy",
        "__bzero": "bzero",
        "___bzero": "bzero",
        "___memcpy_chk": "__memcpy_chk",
        "___memmove_chk": "__memmove_chk",
        "___memset_chk": "__memset_chk",
        "___snprintf_chk": "__snprintf_chk",
        "___sprintf_chk": "__sprintf_chk",
        "___vsnprintf_chk": "__vsnprintf_chk",
        "___strcpy_chk": "__strcpy_chk",
        "___strncpy_chk": "__strncpy_chk",
        "___strlen_chk": "__strlen_chk",
    }

    def _resolve_registered_stub_addr(self, name: str) -> int | None:
        """Resolve an existing built-in/OS HLE stub address by symbol name (handles ELF `@VER`,
        Mach-O leading `_`, C++ `_Z...`, and Darwin `_platform_*` aliases) without creating a noop."""
        if not name:
            return None
        if name in self._stub_by_name:
            return self._stub_by_name[name]
        base = name.split("@", 1)[0]
        if base in self._stub_by_name:
            return self._stub_by_name[base]
        alias = self._DARWIN_PLATFORM_STUB_ALIASES.get(base)
        if alias and alias in self._stub_by_name:
            return self._stub_by_name[alias]
        if base.startswith("_"):
            stripped = base[1:]
            if stripped in self._stub_by_name:
                return self._stub_by_name[stripped]
            alias2 = self._DARWIN_PLATFORM_STUB_ALIASES.get(stripped)
            if alias2 and alias2 in self._stub_by_name:
                return self._stub_by_name[alias2]
        elif ("_" + base) in self._stub_by_name:
            return self._stub_by_name["_" + base]
        return None

    def _get_or_create_stub(self, name: str) -> int:
        found = self._resolve_registered_stub_addr(name)
        if found is not None:
            return found

        def _default_noop() -> None:
            self.stub_calls.append({"name": name, "unhandled": True})
            self.uc.reg_write(A.UC_ARM64_REG_X0, 0)

        return self._register_stub(name, _default_noop)

    _REPLAYABLE_STUBS = {
        "gettimeofday", "getauxval", "clock_gettime", "time", "getpid", "gettid",
        "arc4random", "RAND_bytes", "SHA256", "MD5",
    }
    _NON_REPLAYED_JNI = {
        "JNIEnv::NewByteArray", "JNIEnv::SetByteArrayRegion", "JNIEnv::NewStringUTF",
        "JNIEnv::ReleaseStringUTFChars", "JNIEnv::ReleaseByteArrayElements",
        "JNIEnv::DeleteLocalRef", "JNIEnv::ExceptionCheck", "JNIEnv::ExceptionClear",
    }

    def register_external_stub(
        self,
        name: str,
        handler: Callable[["Arm64EmuWorkbench"], Any] | dict[str, Any],
        *,
        out_arg_specs: list[tuple[int, int]] | None = None,
    ) -> int:
        """Register or override an external `.so` symbol stub (e.g. libcrypto/libz/companion .so)
        in-place so already-relocated GOT entries immediately invoke it and participate in
        deterministic `record_boundaries` / `replay_boundaries`.
        """
        uc = self.uc
        if isinstance(handler, dict):
            spec = dict(handler)
            builtin_k = str(spec.get("builtin") or "").strip().lower()
            if builtin_k:
                if builtin_k == "noop":
                    def _fn() -> None:
                        uc.reg_write(A.UC_ARM64_REG_X0, 0)
                else:
                    target_bn = _EXTERNAL_STUB_BUILTIN_MAP.get(builtin_k)
                    if not target_bn or target_bn not in self._stub_by_name:
                        supported = ", ".join(SUPPORTED_EXTERNAL_STUB_BUILTINS)
                        raise ValueError(
                            f"unknown external stub builtin: {builtin_k!r} (supported: {supported})"
                        )
                    _fn = self._stubs[self._stub_by_name[target_bn]][1]
            else:
                def _fn() -> None:
                    self.stub_calls.append({"name": name, "externalStub": True})
                    applied_writes: list[dict[str, Any]] = []
                    for mw in spec.get("outMemWrites") or ():
                        raw_hex = mw.get("hex")
                        if not raw_hex:
                            continue
                        blob = bytes.fromhex(str(raw_hex))
                        arg_i = int(mw.get("argIndex", 0))
                        off = int(mw.get("offset", 0) or 0)
                        if 0 <= arg_i <= 7:
                            dst_ptr = int(uc.reg_read(_XREGS[arg_i])) + off
                            if dst_ptr >= 0x10000 and blob:
                                uc.mem_write(dst_ptr, blob)
                                applied_writes.append({"argIndex": arg_i, "offset": off, "hex": blob.hex()})
                    if "returnCstr" in spec:
                        raw_s = str(spec["returnCstr"]).encode("utf-8") + b"\x00"
                        ptr = self.alloc_bytes(raw_s)
                        uc.reg_write(A.UC_ARM64_REG_X0, ptr)
                        self._last_stub_ret_blob = ("cstr", raw_s, applied_writes)
                    elif "returnBytesHex" in spec:
                        raw_b = bytes.fromhex(str(spec["returnBytesHex"]))
                        ptr = self.alloc_bytes(raw_b)
                        uc.reg_write(A.UC_ARM64_REG_X0, ptr)
                        self._last_stub_ret_blob = ("buf", raw_b, applied_writes)
                    else:
                        rv = spec.get("return", 0)
                        rv_i = int(rv, 0) if isinstance(rv, str) else int(rv)
                        uc.reg_write(A.UC_ARM64_REG_X0, rv_i & 0xFFFFFFFFFFFFFFFF)
                        if applied_writes:
                            self._last_stub_ret_blob = ("writes", b"", applied_writes)
        else:
            user_fn = handler

            def _fn() -> None:
                self.stub_calls.append({"name": name, "externalStub": True})
                rv = user_fn(self)
                if isinstance(rv, int):
                    uc.reg_write(A.UC_ARM64_REG_X0, rv & 0xFFFFFFFFFFFFFFFF)
                elif isinstance(rv, str):
                    raw_s = rv.encode("utf-8") + b"\x00"
                    ptr = self.alloc_bytes(raw_s)
                    uc.reg_write(A.UC_ARM64_REG_X0, ptr)
                    self._last_stub_ret_blob = ("cstr", raw_s, [])
                elif isinstance(rv, (bytes, bytearray)):
                    raw_b = bytes(rv)
                    ptr = self.alloc_bytes(raw_b)
                    uc.reg_write(A.UC_ARM64_REG_X0, ptr)
                    self._last_stub_ret_blob = ("buf", raw_b, [])

        self._external_stub_names.add(name)
        if out_arg_specs:
            self._external_stub_out_specs[name] = list(out_arg_specs)
        # Patch ALL matching GOT stubs in-place (including versioned `sym@VER` aliases) if load_image() already bound them
        matched_addrs: list[int] = []
        for k, v in list(self._stub_by_name.items()):
            if k == name or k.split("@", 1)[0] == name:
                self._external_stub_names.add(k)
                if out_arg_specs:
                    self._external_stub_out_specs[k] = list(out_arg_specs)
                self._stubs[v] = (name, _fn)
                if v not in matched_addrs:
                    matched_addrs.append(v)
        if matched_addrs:
            self._stub_by_name[name] = matched_addrs[0]
            return matched_addrs[0]
        return self._register_stub(name, _fn)

    _MAX_REPLAY_LOOKAHEAD = 6

    def _is_replayable_boundary_event(self, ev: dict[str, Any]) -> bool:
        """Return True iff `ev` represents an external boundary consumed during deterministic replay
        (filtering out internal allocator/memory/release stubs like `malloc`, `memcpy`, `Release*`).
        """
        k = ev.get("kind")
        n = str(ev.get("name") or "")
        if k in {"syscall", "external_stub"}:
            return True
        if k == "jni":
            return n not in self._NON_REPLAYED_JNI
        if k == "libc_stub":
            base = n.split("@", 1)[0]
            return base in self._REPLAYABLE_STUBS or n in self._external_stub_names or base in self._external_stub_names
        return False

    def _try_replay_boundary(self, kind: str, name: str | None) -> bool:
        """Consume the next matching recorded ExternalBoundary within a bounded lookahead window.

        Checks the queue head first (preventing runaway cursor jumps across skipped code paths)
        and tracks any skipped events in `_replay_stats["skipped"]`.
        """
        if not self._replay_boundaries or not name:
            return False
        base_name = name.split("@", 1)[0]
        caller_lr = int(self.uc.reg_read(A.UC_ARM64_REG_LR))
        caller_fva = hex(caller_lr - self.image_slide if (self.image_slide and caller_lr >= self.image_slide) else caller_lr)

        def _matches(ev: dict[str, Any]) -> bool:
            ev_k = ev.get("kind")
            ev_n = str(ev.get("name") or "")
            if ev_n != name and ev_n.split("@", 1)[0] != base_name:
                return False
            if ev_k == kind:
                return True
            # Allow seamless replay when a built-in stub (e.g. SHA256) was overridden via register_external_stub
            return {ev_k, kind} <= {"libc_stub", "external_stub"} and base_name in self._REPLAYABLE_STUBS

        hi = min(len(self._replay_boundaries), self._replay_cursor + self._MAX_REPLAY_LOOKAHEAD)
        chosen: int | None = None
        if self._replay_cursor < hi and _matches(self._replay_boundaries[self._replay_cursor]):
            chosen = self._replay_cursor
        else:
            # Prefer exact callerFileVa match inside the bounded lookahead window, else nearest match
            for idx in range(self._replay_cursor + 1, hi):
                ev_c = self._replay_boundaries[idx]
                if _matches(ev_c) and ev_c.get("callerFileVa") == caller_fva:
                    chosen = idx
                    break
            if chosen is None:
                for idx in range(self._replay_cursor + 1, hi):
                    if _matches(self._replay_boundaries[idx]):
                        chosen = idx
                        break

        if chosen is not None:
            ev = self._replay_boundaries[chosen]
            skipped = chosen - self._replay_cursor
            if skipped > 0:
                self._replay_stats["skipped"] = self._replay_stats.get("skipped", 0) + skipped
            self._replay_cursor = chosen + 1
            self._replay_stats["matched"] += 1
            for mw in ev.get("outMemWrites") or ():
                raw_hex = mw.get("hex")
                if not raw_hex:
                    continue
                blob = bytes.fromhex(raw_hex)
                arg_i = mw.get("argIndex")
                off = int(mw.get("offset", 0) or 0)
                if isinstance(arg_i, int) and 0 <= arg_i <= 7:
                    dst_ptr = int(self.uc.reg_read(_XREGS[arg_i])) + off
                elif mw.get("addr"):
                    dst_ptr = int(str(mw["addr"]), 0) + off
                else:
                    continue
                if dst_ptr >= 0x10000 and blob:
                    self.uc.mem_write(dst_ptr, blob)
            if "returnCstrHex" in ev:
                ptr = self.alloc_bytes(bytes.fromhex(ev["returnCstrHex"]))
                self.uc.reg_write(A.UC_ARM64_REG_X0, ptr)
                return True
            if "returnBufHex" in ev:
                ptr = self.alloc_bytes(bytes.fromhex(ev["returnBufHex"]))
                self.uc.reg_write(A.UC_ARM64_REG_X0, ptr)
                return True
            if "returnJniObject" in ev:
                jobj = ev["returnJniObject"]
                jtype = jobj.get("type")
                if jtype == "str":
                    val_o: Any = str(jobj.get("value", ""))
                elif jtype == "bytes":
                    val_o = bytearray(bytes.fromhex(str(jobj.get("hex", ""))))
                elif jtype == "tuple":
                    val_o = tuple(jobj.get("items") or ())
                else:
                    val_o = jobj.get("value")
                orig_h = int(str(ev.get("returnX0", "0")), 0)
                if orig_h > 0 and orig_h not in self._jni_objects:
                    self._jni_objects[orig_h] = val_o
                    if orig_h >= self._jni_next_handle:
                        self._jni_next_handle = orig_h + 8
                    h_out = orig_h
                else:
                    h_out = self.jni_register_object(val_o)
                self.uc.reg_write(A.UC_ARM64_REG_X0, h_out)
                return True
            ret_raw = ev.get("returnX0", 0)
            ret_val = int(ret_raw, 0) if isinstance(ret_raw, str) else int(ret_raw)
            self.uc.reg_write(A.UC_ARM64_REG_X0, ret_val & 0xFFFFFFFFFFFFFFFF)
            return True
        self._replay_stats["missed"] += 1
        return False

    def _scan_ephemeral_aes(self, addr: int, size: int, source: str) -> None:
        try:
            raw = bytes(self.uc.mem_read(addr, min(int(size), 65536)))
            for h in scan_buffer_crypto_schedules(raw, addr, scan_unaligned=True):
                if h["keyHex"] not in self._seen_keys:
                    self._seen_keys.add(h["keyHex"])
                    self.aes_schedules_captured.append({
                        **h,
                        "region": self._classify_addr_region(int(h["addr"], 16)),
                        "source": source,
                    })
        except (UcError, ValueError):
            pass

    def _snapshot_ephemeral(self, addr: int, size: int, kind: str) -> None:
        """Preserve decrypted-then-unmapped/freed heap buffers (e.g. L3 anonymous mmap VM bytecode)."""
        if not self._capture_ephemeral or len(self.ephemeral_buffers) >= 16:
            return
        cap = min(max(0, int(size)), 262144)
        if cap < 32:
            return
        try:
            blob = bytes(self.uc.mem_read(addr, cap))
        except Exception:
            return
        # Trim trailing zero padding for cleaner hashes/previews while recording real mapped size
        trimmed = blob.rstrip(b"\x00")
        if len(trimmed) < 16:
            return
        sha = hashlib.sha256(trimmed).hexdigest()
        if any(b["sha256"] == sha and b["addr"] == hex(addr) for b in self.ephemeral_buffers):
            return
        caller_lr = int(self.uc.reg_read(A.UC_ARM64_REG_LR))
        caller_fva = caller_lr - self.image_slide if (self.image_slide and caller_lr >= self.image_slide) else caller_lr
        self.ephemeral_buffers.append({
            "addr": hex(addr),
            "mappedSize": int(size),
            "nonZeroBytes": len(trimmed),
            "kind": kind,
            "callerPc": hex(caller_lr),
            "callerFileVa": hex(caller_fva),
            "sha256": sha,
            "previewHex": trimmed[:128].hex(),
            "_raw": trimmed,
        })

    def _on_stub_code(self, uc: Uc, addr: int, size: int, user_data: Any) -> None:
        if addr == _SENTINEL:
            uc.emu_stop()
            return
        entry = self._stubs.get(addr)
        if entry is not None:
            name, fn = entry
            if name not in {"__vmp_trampoline_return", "__dl_iterate_phdr_step"}:
                counts = getattr(self, "_stub_call_counts", None)
                if counts is not None:
                    counts[name] += 1
            kind = (
                "jni"
                if name.startswith("JNIEnv::")
                else ("external_stub" if name in self._external_stub_names else "libc_stub")
            )
            should_replay = (
                self._replay_boundaries is not None
                and (
                    (kind == "jni" and name not in self._NON_REPLAYED_JNI)
                    or kind == "external_stub"
                    or name in self._REPLAYABLE_STUBS
                )
            )
            if should_replay and self._try_replay_boundary(kind, name):
                if kind == "jni" and len(self._jni_calls) < 8192:
                    self._jni_calls.append({
                        "op": name.split("::", 1)[1],
                        "replayed": True,
                        "ret": hex(int(uc.reg_read(A.UC_ARM64_REG_X0))),
                    })
                return
            rec = self._record_boundaries and len(self._boundary_events) < self._max_boundaries
            raw_in_args: list[int] = []
            in_args: list[str] = []
            caller_lr = 0
            seq = 0
            if rec:
                caller_lr = int(uc.reg_read(A.UC_ARM64_REG_LR))
                raw_in_args = [int(uc.reg_read(_XREGS[i])) for i in range(6)]
                in_args = [hex(v) for v in raw_in_args]
                seq = self._active_seq_ref[0] if self._active_seq_ref else len(self._boundary_events)
            self._last_stub_ret_blob = None
            pre_dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            pre_src = int(uc.reg_read(A.UC_ARM64_REG_X1))
            pre_n = int(uc.reg_read(A.UC_ARM64_REG_X2))

            # Check crash-isolated user patch overlay before invoking built-in/default stub
            overlay = getattr(self, "patch_overlay", None)
            overlay_handled = False
            if (
                overlay is not None
                and not name.startswith(("JNIEnv::", "JavaVM::"))
                and name not in {"__vmp_trampoline_return", "__dl_iterate_phdr_step"}
                and overlay.has_stub(name)
            ):
                pre_x16 = int(uc.reg_read(A.UC_ARM64_REG_X16))
                overlay_handled, ov_rv = overlay.invoke_stub(name, self)
                if overlay_handled:
                    self.stub_calls.append({"name": name, "patchedByOverlay": True})
                    if isinstance(ov_rv, dict):
                        for mw in ov_rv.get("outMemWrites") or ():
                            raw_hex = mw.get("hex")
                            if not raw_hex:
                                continue
                            blob = bytes.fromhex(str(raw_hex))
                            arg_i = int(mw.get("argIndex", 0))
                            off = int(mw.get("offset", 0) or 0)
                            if 0 <= arg_i <= 7:
                                dst_ptr = int(uc.reg_read(_XREGS[arg_i])) + off
                                if dst_ptr >= 0x10000 and blob:
                                    uc.mem_write(dst_ptr, blob)
                        if "returnCstr" in ov_rv:
                            uc.reg_write(A.UC_ARM64_REG_X0, self.alloc_cstr(str(ov_rv["returnCstr"])))
                        elif "returnBytesHex" in ov_rv:
                            uc.reg_write(A.UC_ARM64_REG_X0, self.alloc_bytes(bytes.fromhex(str(ov_rv["returnBytesHex"]))))
                        elif "return" in ov_rv:
                            rv_raw = ov_rv["return"]
                            rv_i = int(rv_raw, 0) if isinstance(rv_raw, str) else int(rv_raw)
                            uc.reg_write(A.UC_ARM64_REG_X0, rv_i & 0xFFFFFFFFFFFFFFFF)
                    elif isinstance(ov_rv, int):
                        uc.reg_write(A.UC_ARM64_REG_X0, ov_rv & 0xFFFFFFFFFFFFFFFF)
                    elif isinstance(ov_rv, str):
                        uc.reg_write(A.UC_ARM64_REG_X0, self.alloc_cstr(ov_rv))
                    elif isinstance(ov_rv, (bytes, bytearray)):
                        uc.reg_write(A.UC_ARM64_REG_X0, self.alloc_bytes(bytes(ov_rv)))
                    # Trampoline stubs execute `br x16` (0xD61F0200) instead of `ret`;
                    # if the overlay didn't redirect X16, point X16 to LR so return works cleanly.
                    try:
                        if (
                            bytes(uc.mem_read(addr, 4)) == b"\x00\x02\x1f\xd6"
                            and int(uc.reg_read(A.UC_ARM64_REG_X16)) == pre_x16
                        ):
                            uc.reg_write(A.UC_ARM64_REG_X16, int(uc.reg_read(A.UC_ARM64_REG_LR)))
                    except Exception:
                        pass
            jni_calls_before = len(self._jni_calls) if kind == "jni" else 0
            if not overlay_handled:
                fn()
            if kind == "jni" and len(self._jni_calls) == jni_calls_before and len(self._jni_calls) < 8192:
                self._jni_calls.append({
                    "op": name.split("::", 1)[1],
                    "arg1": hex(pre_src),
                    "ret": hex(int(uc.reg_read(A.UC_ARM64_REG_X0))),
                })
            watch_cb = getattr(self, "_watch_hook_cb", None)
            if watch_cb is not None:
                w_lr = int(uc.reg_read(A.UC_ARM64_REG_LR))
                if name in {"memcpy", "__memcpy_chk", "memmove", "__memmove_chk"} and pre_n > 0:
                    w_sz = min(pre_n, 1048576)
                    if pre_src >= 0x10000:
                        watch_cb(False, pre_src, w_sz, w_lr)
                    if pre_dst >= 0x10000:
                        watch_cb(True, pre_dst, w_sz, w_lr)
                elif name in {"memset", "__memset_chk"} and pre_dst >= 0x10000 and pre_n > 0:
                    watch_cb(True, pre_dst, min(pre_n, 1048576), w_lr)
                elif name in {"strcpy", "strncpy"}:
                    w_sz = min(pre_n, 65536) if (name == "strncpy" and pre_n > 0) else 64
                    if pre_src >= 0x10000:
                        watch_cb(False, pre_src, w_sz, w_lr)
                    if pre_dst >= 0x10000:
                        watch_cb(True, pre_dst, w_sz, w_lr)
                elif name in {"strlen", "strnlen", "strcmp", "strncmp", "memcmp"}:
                    w_sz = min(pre_n, 65536) if (name in {"strnlen", "strncmp", "memcmp"} and pre_n > 0) else 64
                    if pre_dst >= 0x10000:
                        watch_cb(False, pre_dst, w_sz, w_lr)
                    if name in {"strcmp", "strncmp", "memcmp"} and pre_src >= 0x10000:
                        watch_cb(False, pre_src, w_sz, w_lr)
                elif name in {"SHA256", "CC_SHA256", "MD5", "CC_MD5"}:
                    if pre_dst >= 0x10000 and pre_src > 0:
                        watch_cb(False, pre_dst, min(pre_src, 1048576), w_lr)
                    if pre_n >= 0x10000:
                        watch_cb(True, pre_n, 32 if "SHA" in name else 16, w_lr)
            # Emit lightweight stub_call marker into full traces so backward taint slicing never
            # silently walks past PLT -> stub memory writes (e.g. memcpy/memset/SHA256).
            active_tr = getattr(self, "_active_trace_rows", None)
            if active_tr is not None and len(active_tr) < getattr(self, "_active_max_trace_rows", 262144):
                seq_s = self._active_seq_ref[0] if self._active_seq_ref else len(active_tr)
                stub_mem: list[dict[str, Any]] = []
                if name in {"memcpy", "__memcpy_chk", "memmove", "__memmove_chk", "memset", "__memset_chk"} and pre_dst >= 0x10000 and 0 < pre_n <= 65536:
                    stub_mem.append({"op": "w", "addr": hex(pre_dst), "size": min(pre_n, 64), "val": "0x0"})
                elif name in {"SHA256", "CC_SHA256", "MD5", "CC_MD5"} and pre_n >= 0x10000:
                    stub_mem.append({"op": "w", "addr": hex(pre_n), "size": 32 if "SHA" in name else 16, "val": "0x0"})
                active_tr.append({
                    "seq": seq_s,
                    "addr": hex(addr),
                    "text": f"stub {name}",
                    "kind": "stub_call",
                    "stub": name,
                    **({"mem": stub_mem} if stub_mem else {}),
                })
            if rec:
                ret_x0 = int(uc.reg_read(A.UC_ARM64_REG_X0))
                caller_fva = caller_lr - self.image_slide if (self.image_slide and caller_lr >= self.image_slide) else caller_lr
                out_writes: list[dict[str, Any]] = []
                extra_fields: dict[str, Any] = {}
                if name == "gettimeofday" and raw_in_args[0] >= 0x10000:
                    try:
                        out_writes.append({"argIndex": 0, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[0], 16)).hex()})
                    except Exception:
                        pass
                elif name == "clock_gettime" and raw_in_args[1] >= 0x10000:
                    try:
                        out_writes.append({"argIndex": 1, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[1], 16)).hex()})
                    except Exception:
                        pass
                elif name == "time" and raw_in_args[0] >= 0x10000:
                    try:
                        out_writes.append({"argIndex": 0, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[0], 8)).hex()})
                    except Exception:
                        pass
                elif name == "RAND_bytes" and raw_in_args[0] >= 0x10000 and 0 < raw_in_args[1] <= 4096:
                    try:
                        out_writes.append({"argIndex": 0, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[0], raw_in_args[1])).hex()})
                    except Exception:
                        pass
                elif name in {"SHA256", "MD5"} and raw_in_args[2] >= 0x10000:
                    dlen = 32 if name == "SHA256" else 16
                    try:
                        out_writes.append({"argIndex": 2, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[2], dlen)).hex()})
                    except Exception:
                        pass
                elif name == "JNIEnv::GetByteArrayRegion" and raw_in_args[4] >= 0x10000 and 0 < _s32(raw_in_args[3]) <= 65536:
                    try:
                        out_writes.append({"argIndex": 4, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[4], _s32(raw_in_args[3]))).hex()})
                    except Exception:
                        pass
                elif name == "JNIEnv::GetStringRegion" and raw_in_args[4] >= 0x10000 and 0 < _s32(raw_in_args[3]) <= 32768:
                    try:
                        out_writes.append({"argIndex": 4, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[4], _s32(raw_in_args[3]) * 2)).hex()})
                    except Exception:
                        pass
                elif name == "JNIEnv::GetStringUTFRegion" and raw_in_args[4] >= 0x10000 and 0 <= _s32(raw_in_args[3]) <= 65536:
                    try:
                        out_writes.append({"argIndex": 4, "offset": 0, "hex": (self.read_cstr(raw_in_args[4]) + b"\x00").hex()})
                    except Exception:
                        pass
                elif name == "JNIEnv::GetStringUTFChars":
                    if raw_in_args[2] >= 0x10000:
                        try:
                            out_writes.append({"argIndex": 2, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[2], 1)).hex()})
                        except Exception:
                            pass
                    if ret_x0 >= 0x10000:
                        try:
                            extra_fields["returnCstrHex"] = (self.read_cstr(ret_x0) + b"\x00").hex()
                        except Exception:
                            pass
                elif name == "JNIEnv::GetByteArrayElements":
                    if raw_in_args[2] >= 0x10000:
                        try:
                            out_writes.append({"argIndex": 2, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[2], 1)).hex()})
                        except Exception:
                            pass
                    if ret_x0 >= 0x10000:
                        jobj = self._jni_objects.get(raw_in_args[1])
                        blen = len(jobj) if isinstance(jobj, (bytes, bytearray)) else self._allocs.get(ret_x0, 0)
                        if 0 < blen <= 65536:
                            try:
                                extra_fields["returnBufHex"] = bytes(uc.mem_read(ret_x0, blen)).hex()
                            except Exception:
                                pass
                elif kind == "jni" and name not in self._NON_REPLAYED_JNI and ret_x0 in self._jni_objects:
                    jobj = self._jni_objects[ret_x0]
                    if isinstance(jobj, str):
                        extra_fields["returnJniObject"] = {"type": "str", "value": jobj}
                    elif isinstance(jobj, (bytes, bytearray)):
                        extra_fields["returnJniObject"] = {"type": "bytes", "hex": bytes(jobj).hex()}
                    elif isinstance(jobj, tuple):
                        extra_fields["returnJniObject"] = {"type": "tuple", "items": [x if isinstance(x, bool) else str(x) for x in jobj]}

                if kind == "external_stub":
                    for arg_i, sz_w in self._external_stub_out_specs.get(name) or ():
                        if 0 <= arg_i < len(raw_in_args) and raw_in_args[arg_i] >= 0x10000 and 0 < sz_w <= 65536:
                            try:
                                out_writes.append({"argIndex": arg_i, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[arg_i], sz_w)).hex()})
                            except Exception:
                                pass
                    if self._last_stub_ret_blob is not None:
                        bkind, bdata, bwrites = self._last_stub_ret_blob
                        if bkind == "cstr":
                            extra_fields["returnCstrHex"] = bdata.hex()
                        elif bkind == "buf":
                            extra_fields["returnBufHex"] = bdata.hex()
                        if bwrites:
                            out_writes.extend(bwrites)

                ev: dict[str, Any] = {
                    "seq": seq,
                    "kind": kind,
                    "name": name,
                    "callerPc": hex(caller_lr),
                    "callerFileVa": hex(caller_fva),
                    "args": in_args,
                    "returnX0": hex(ret_x0),
                    **extra_fields,
                }
                if out_writes:
                    ev["outMemWrites"] = out_writes
                self._boundary_events.append(ev)

    def _register_default_stubs(self) -> None:
        uc = self.uc

        def s_malloc() -> None:
            sz = uc.reg_read(A.UC_ARM64_REG_X0)
            uc.reg_write(A.UC_ARM64_REG_X0, self.malloc(int(sz)))

        def s_calloc() -> None:
            nm = int(uc.reg_read(A.UC_ARM64_REG_X0))
            sz = int(uc.reg_read(A.UC_ARM64_REG_X1))
            total = max(1, nm * sz)
            p = self.malloc(total)
            self._zero_mem_chunked(p, total)
            uc.reg_write(A.UC_ARM64_REG_X0, p)

        def s_free() -> None:
            p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            # Scan buffer right before free for ephemeral AES-128/192/256, SM4, ChaCha20 schedules
            cap = self._allocs.get(p)
            if cap and cap >= 64:
                self._snapshot_ephemeral(p, cap, "free")
                try:
                    raw = bytes(uc.mem_read(p, min(cap, 65536)))
                    hits = scan_buffer_crypto_schedules(raw, p, scan_unaligned=True)
                    for h in hits:
                        if h["keyHex"] not in self._seen_keys:
                            self._seen_keys.add(h["keyHex"])
                            self.aes_schedules_captured.append({
                                **h,
                                "region": self._classify_addr_region(int(h["addr"], 16)),
                                "source": "pre-free-scan",
                            })
                except (UcError, ValueError):
                    pass
            self.free(p)

        def s_memcpy() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            src = int(uc.reg_read(A.UC_ARM64_REG_X1))
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if 0 < n <= _HEAP_SIZE:
                uc.mem_write(dst, bytes(uc.mem_read(src, n)))
            uc.reg_write(A.UC_ARM64_REG_X0, dst)

        def s_memset() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            val = int(uc.reg_read(A.UC_ARM64_REG_X1)) & 0xFF
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if 64 <= n <= _HEAP_SIZE and val == 0:
                # Capture any AES/SM4/ChaCha20 key schedule right before it gets zeroized!
                try:
                    raw = bytes(uc.mem_read(dst, min(n, 65536)))
                    hits = scan_buffer_crypto_schedules(raw, dst, scan_unaligned=True)
                    for h in hits:
                        if h["keyHex"] not in self._seen_keys:
                            self._seen_keys.add(h["keyHex"])
                            self.aes_schedules_captured.append({
                                **h,
                                "region": self._classify_addr_region(int(h["addr"], 16)),
                                "source": "pre-zeroize-scan",
                            })
                except (UcError, ValueError):
                    pass
            if 0 < n <= _HEAP_SIZE:
                uc.mem_write(dst, bytes([val]) * n)
            uc.reg_write(A.UC_ARM64_REG_X0, dst)

        def s_strlen() -> None:
            s = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            uc.reg_write(A.UC_ARM64_REG_X0, len(s))

        def s_strstr() -> None:
            hay_ptr = int(uc.reg_read(A.UC_ARM64_REG_X0))
            hay = self.read_cstr(hay_ptr)
            ndl = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X1)))
            idx = hay.find(ndl)
            uc.reg_write(A.UC_ARM64_REG_X0, (hay_ptr + idx) if idx >= 0 else 0)

        def s_atoi() -> None:
            s = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0))).decode("ascii", "ignore").strip()
            val = 0
            sign = 1
            if s.startswith("-"):
                sign = -1
                s = s[1:]
            digits = ""
            for ch in s:
                if ch.isdigit():
                    digits += ch
                else:
                    break
            if digits:
                val = sign * int(digits)
            uc.reg_write(A.UC_ARM64_REG_X0, val & 0xFFFFFFFF)

        def _format_from_args(dst: int, cap: int, fmt_ptr: int, var_regs: list[int]) -> None:
            fmt = self.read_cstr(fmt_ptr).decode("latin1")
            vi = 0
            out = []
            i = 0
            while i < len(fmt):
                if fmt[i] == "%" and i + 1 < len(fmt):
                    j = i + 1
                    while j < len(fmt) and fmt[j] in "0123456789.-+ #llz":
                        j += 1
                    spec = fmt[i + 1:j + 1] if j < len(fmt) else ""
                    conv = fmt[j] if j < len(fmt) else ""
                    if conv == "%":
                        out.append("%")
                    elif conv in ("d", "i", "u"):
                        v = var_regs[vi] if vi < len(var_regs) else 0
                        vi += 1
                        is_long = "ll" in spec or "l" in spec or "z" in spec
                        if conv == "u":
                            if not is_long:
                                v &= 0xFFFFFFFF
                        else:
                            if is_long:
                                v &= 0xFFFFFFFFFFFFFFFF
                                if v >= (1 << 63):
                                    v -= (1 << 64)
                            else:
                                v = _s32(v)
                        body_spec = spec[:-1]
                        width_part, _, prec_part = body_spec.partition(".")
                        # Strip length modifiers (`l`, `z`) before extracting width digits
                        w_clean = width_part.replace("l", "").replace("z", "")
                        left_align = "-" in w_clean
                        width_digits = "".join(c for c in w_clean if c.isdigit())
                        prec_digits = "".join(c for c in prec_part if c.isdigit())
                        pad_zero = (not left_align) and (w_clean.lstrip("+ #").startswith("0") or bool(prec_digits))
                        width = max(int(prec_digits) if prec_digits else 0, int(width_digits) if width_digits else 0)
                        sign_prefix = "-" if v < 0 else ""
                        digits_s = str(abs(v))
                        if width > len(sign_prefix) + len(digits_s):
                            pad_n = width - len(sign_prefix) - len(digits_s)
                            if left_align:
                                formatted = sign_prefix + digits_s + (" " * pad_n)
                            elif pad_zero:
                                formatted = sign_prefix + ("0" * pad_n) + digits_s
                            else:
                                formatted = (" " * pad_n) + sign_prefix + digits_s
                        else:
                            formatted = sign_prefix + digits_s
                        out.append(formatted)
                    elif conv in ("x", "X"):
                        v = var_regs[vi] if vi < len(var_regs) else 0
                        vi += 1
                        if "ll" not in spec and "l" not in spec and "z" not in spec:
                            v &= 0xFFFFFFFF
                        body_spec = spec[:-1]
                        width_part, _, prec_part = body_spec.partition(".")
                        width_str = "".join(c for c in width_part if c.isdigit())
                        prec_str = "".join(c for c in prec_part if c.isdigit())
                        pad_zero = width_part.startswith("0") or bool(prec_str)
                        width = int(prec_str) if prec_str else (int(width_str) if width_str else 0)
                        s_val = format(v, f"{'0' if pad_zero else ''}{width}{conv}")
                        out.append(s_val)
                    elif conv == "p":
                        v = var_regs[vi] if vi < len(var_regs) else 0
                        vi += 1
                        out.append(f"0x{v:x}")
                    elif conv == "c":
                        v = var_regs[vi] if vi < len(var_regs) else 0
                        vi += 1
                        out.append(chr(v & 0xFF))
                    elif conv == "s":
                        ptr = var_regs[vi] if vi < len(var_regs) else 0
                        vi += 1
                        out.append(self.read_cstr(ptr).decode("latin1"))
                    i = j + 1
                else:
                    out.append(fmt[i])
                    i += 1
            rendered = "".join(out).encode("latin1")
            if cap > 0:
                trimmed = rendered[:cap - 1]
                uc.mem_write(dst, trimmed + b"\x00")
            uc.reg_write(A.UC_ARM64_REG_X0, len(rendered))

        def _read_aapcs64_va_list(ap_ptr: int, max_args: int = 8) -> list[int]:
            """Read GP integer/pointer args from an ARM64 AAPCS64 va_list struct."""
            stack_p, gr_top, _vr_top, gr_offs, _vr_offs = struct.unpack("<QQQii", bytes(uc.mem_read(ap_ptr, 32)))
            args: list[int] = []
            while len(args) < max_args:
                if gr_offs < 0:
                    addr = gr_top + gr_offs
                    gr_offs += 8
                else:
                    addr = stack_p
                    stack_p += 8
                try:
                    args.append(struct.unpack("<Q", bytes(uc.mem_read(addr, 8)))[0])
                except Exception:
                    break
            return args

        def _read_darwin_stack_varargs(base_ptr: int, max_args: int = 10) -> list[int]:
            """Read Darwin ARM64 variadic args (passed on stack at 8-byte slots, never in X-regs)."""
            args: list[int] = []
            for idx in range(max_args):
                try:
                    args.append(struct.unpack("<Q", bytes(uc.mem_read(base_ptr + idx * 8, 8)))[0])
                except Exception:
                    break
            return args

        def _is_macho_abi() -> bool:
            return self.img is not None and self.img.fmt == "macho"

        def s_snprintf() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            cap = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fmt_ptr = int(uc.reg_read(A.UC_ARM64_REG_X2))
            sp_val = int(uc.reg_read(A.UC_ARM64_REG_SP))
            if _is_macho_abi():
                var_args = _read_darwin_stack_varargs(sp_val)
            else:
                var_args = [int(uc.reg_read(_XREGS[i])) for i in range(3, 8)] + _read_darwin_stack_varargs(sp_val, max_args=8)
            _format_from_args(dst, cap, fmt_ptr, var_args)

        def s_sprintf() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            fmt_ptr = int(uc.reg_read(A.UC_ARM64_REG_X1))
            sp_val = int(uc.reg_read(A.UC_ARM64_REG_SP))
            if _is_macho_abi():
                var_args = _read_darwin_stack_varargs(sp_val)
            else:
                var_args = [int(uc.reg_read(_XREGS[i])) for i in range(2, 8)] + _read_darwin_stack_varargs(sp_val, max_args=8)
            _format_from_args(dst, 65536, fmt_ptr, var_args)

        def s_sprintf_chk() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            cap = int(uc.reg_read(A.UC_ARM64_REG_X2)) or 65536
            fmt_ptr = int(uc.reg_read(A.UC_ARM64_REG_X3))
            sp_val = int(uc.reg_read(A.UC_ARM64_REG_SP))
            if _is_macho_abi():
                var_args = _read_darwin_stack_varargs(sp_val)
            else:
                var_args = [int(uc.reg_read(_XREGS[i])) for i in range(4, 8)] + _read_darwin_stack_varargs(sp_val, max_args=8)
            _format_from_args(dst, min(cap, 65536), fmt_ptr, var_args)

        prng_state = [1]

        def s_srand() -> None:
            prng_state[0] = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF

        def s_rand() -> None:
            prng_state[0] = (prng_state[0] * 1103515245 + 12345) & 0x7FFFFFFF
            uc.reg_write(A.UC_ARM64_REG_X0, prng_state[0])

        def s_exit() -> None:
            code = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            self.stub_calls.append({"name": "_Exit", "code": code})
            uc.reg_write(A.UC_ARM64_REG_X0, code)
            uc.emu_stop()

        def s_snprintf_chk() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            cap = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fmt_ptr = int(uc.reg_read(A.UC_ARM64_REG_X4))
            sp_val = int(uc.reg_read(A.UC_ARM64_REG_SP))
            if _is_macho_abi():
                var_args = _read_darwin_stack_varargs(sp_val)
            else:
                var_args = [int(uc.reg_read(_XREGS[i])) for i in range(5, 8)] + _read_darwin_stack_varargs(sp_val, max_args=8)
            _format_from_args(dst, cap, fmt_ptr, var_args)

        def s_vsnprintf() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            cap = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fmt_ptr = int(uc.reg_read(A.UC_ARM64_REG_X2))
            ap_ptr = int(uc.reg_read(A.UC_ARM64_REG_X3))
            var_args = _read_darwin_stack_varargs(ap_ptr) if _is_macho_abi() else _read_aapcs64_va_list(ap_ptr)
            _format_from_args(dst, cap, fmt_ptr, var_args)

        def s_vsnprintf_chk() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            cap = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fmt_ptr = int(uc.reg_read(A.UC_ARM64_REG_X4))
            ap_ptr = int(uc.reg_read(A.UC_ARM64_REG_X5))
            var_args = _read_darwin_stack_varargs(ap_ptr) if _is_macho_abi() else _read_aapcs64_va_list(ap_ptr)
            _format_from_args(dst, cap, fmt_ptr, var_args)

        def s_gettimeofday() -> None:
            tv = int(uc.reg_read(A.UC_ARM64_REG_X0))
            if tv:
                uc.mem_write(tv, struct.pack("<QQ", self.fixed_time_sec, 123456))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def _apply_mem_prot(addr: int, sz: int, prot: int) -> None:
            lo = _align_down(addr)
            hi = _align_up(addr + max(1, sz))
            uc_prot = 0
            if prot & 1:
                uc_prot |= 1  # UC_PROT_READ
            if prot & 2:
                uc_prot |= 2  # UC_PROT_WRITE
            if prot & 4:
                uc_prot |= 4  # UC_PROT_EXEC
            if uc_prot == 0:
                uc_prot = UC_PROT_ALL
            try:
                uc.mem_protect(lo, hi - lo, uc_prot)
            except Exception:
                pass
            if uc_prot & 4:
                try:
                    uc.ctl_remove_cache(lo, hi)
                except Exception:
                    pass

        def s_mmap() -> None:
            hint = int(uc.reg_read(A.UC_ARM64_REG_X0))
            sz = _align_up(max(4096, int(uc.reg_read(A.UC_ARM64_REG_X1))))
            prot = int(uc.reg_read(A.UC_ARM64_REG_X2))
            p = self.mmap_alloc(sz, prot=prot, hint=hint)
            uc.reg_write(A.UC_ARM64_REG_X0, p)

        def s_mprotect() -> None:
            addr = int(uc.reg_read(A.UC_ARM64_REG_X0))
            sz = int(uc.reg_read(A.UC_ARM64_REG_X1))
            prot = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if addr >= 0x10000 and sz > 0:
                _apply_mem_prot(addr, sz, prot)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_cxa_guard_acquire() -> None:
            guard_ptr = int(uc.reg_read(A.UC_ARM64_REG_X0))
            if guard_ptr < 0x10000:
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
                return
            try:
                b0 = bytes(uc.mem_read(guard_ptr, 1))[0]
            except Exception:
                b0 = 1
            uc.reg_write(A.UC_ARM64_REG_X0, 0 if (b0 & 1) else 1)

        def s_cxa_guard_release() -> None:
            guard_ptr = int(uc.reg_read(A.UC_ARM64_REG_X0))
            if guard_ptr >= 0x10000:
                try:
                    uc.mem_write(guard_ptr, b"\x01")
                except Exception:
                    pass
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_key_create() -> None:
            key_ptr = int(uc.reg_read(A.UC_ARM64_REG_X0))
            if not hasattr(self, "_pthread_keys"):
                self._pthread_keys: dict[int, int] = {}
                self._next_pthread_key = 1
            k = self._next_pthread_key
            self._next_pthread_key += 1
            self._pthread_keys[k] = 0
            if key_ptr >= 0x10000:
                uc.mem_write(key_ptr, struct.pack("<I", k))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_setspecific() -> None:
            k = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            v = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if not hasattr(self, "_pthread_keys"):
                self._pthread_keys = {}
            self._pthread_keys[k] = v
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_pthread_getspecific() -> None:
            k = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            v = getattr(self, "_pthread_keys", {}).get(k, 0)
            uc.reg_write(A.UC_ARM64_REG_X0, v)

        def s_munmap() -> None:
            p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            sz = int(uc.reg_read(A.UC_ARM64_REG_X1))
            self.mmap_free(p, sz, reason="munmap")
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_getauxval() -> None:
            kind = int(uc.reg_read(A.UC_ARM64_REG_X0))
            # Realistic ARM64 HWCAP (AES + PMULL + SHA1 + SHA2) — fixes DroidGuard vpaes mismatch!
            val = {16: 0x1FFC7FFF, 26: 0x1F, 6: 4096, 17: 100}.get(kind, 0)
            uc.reg_write(A.UC_ARM64_REG_X0, val)

        def s_stack_chk_fail() -> None:
            uc.emu_stop()
            raise RuntimeError("__stack_chk_fail triggered inside emulator")

        def s_trampoline_return() -> None:
            if self._trampoline_ret_stack:
                saved_lr, ret_x0 = self._trampoline_ret_stack.pop()
                uc.reg_write(A.UC_ARM64_REG_LR, saved_lr)
                if ret_x0 is not None:
                    uc.reg_write(A.UC_ARM64_REG_X0, ret_x0 & 0xFFFFFFFFFFFFFFFF)

        self._trampoline_ret_addr = self._register_stub("__vmp_trampoline_return", s_trampoline_return)

        def s_pthread_once() -> None:
            once_ptr = int(uc.reg_read(A.UC_ARM64_REG_X0))
            init_fn = int(uc.reg_read(A.UC_ARM64_REG_X1))
            caller_lr = int(uc.reg_read(A.UC_ARM64_REG_LR))
            if once_ptr not in self._pthread_once_done and init_fn >= 0x10000:
                self._pthread_once_done.add(once_ptr)
                if once_ptr >= 0x10000:
                    try:
                        uc.mem_write(once_ptr, struct.pack("<I", 1))
                    except Exception:
                        pass
                self._redirect_via_trampoline(target_fn=init_fn, caller_lr=caller_lr, arg_regs={}, return_x0=0)
                return
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            uc.reg_write(A.UC_ARM64_REG_X16, caller_lr)

        def s_realloc() -> None:
            old_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            new_sz = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if old_p == 0:
                uc.reg_write(A.UC_ARM64_REG_X0, self.malloc(new_sz))
                return
            if new_sz == 0:
                self.free(old_p)
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
                return
            old_cap = self._allocs.get(old_p, 0)
            if old_cap >= new_sz:
                uc.reg_write(A.UC_ARM64_REG_X0, old_p)
                return
            new_p = self.malloc(new_sz)
            if old_cap > 0:
                uc.mem_write(new_p, bytes(uc.mem_read(old_p, old_cap)))
            elif old_p >= 0x10000:
                # Pointer originated from a loaded snapshot bundle heap segment: copy readable prefix
                copy_cap = min(new_sz, _PAGE - (old_p & (_PAGE - 1)))
                try:
                    uc.mem_write(new_p, bytes(uc.mem_read(old_p, copy_cap)))
                except Exception:
                    pass
            self.free(old_p)
            uc.reg_write(A.UC_ARM64_REG_X0, new_p)

        def s_strcpy() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            src = int(uc.reg_read(A.UC_ARM64_REG_X1))
            s = self.read_cstr(src)
            uc.mem_write(dst, s + b"\x00")
            uc.reg_write(A.UC_ARM64_REG_X0, dst)

        def s_strncpy() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            src = int(uc.reg_read(A.UC_ARM64_REG_X1))
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            s = self.read_cstr(src, max_len=n)
            if len(s) < n:
                s = s + b"\x00" * (n - len(s))
            else:
                s = s[:n]
            if n > 0:
                uc.mem_write(dst, s)
            uc.reg_write(A.UC_ARM64_REG_X0, dst)

        def s_strcmp() -> None:
            a = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            b = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X1)))
            uc.reg_write(A.UC_ARM64_REG_X0, 0 if a == b else (1 if a > b else 0xFFFFFFFF))

        def s_strncmp() -> None:
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            a = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0)), max_len=n)[:n]
            b = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X1)), max_len=n)[:n]
            uc.reg_write(A.UC_ARM64_REG_X0, 0 if a == b else (1 if a > b else 0xFFFFFFFF))

        def s_memcmp() -> None:
            p1 = int(uc.reg_read(A.UC_ARM64_REG_X0))
            p2 = int(uc.reg_read(A.UC_ARM64_REG_X1))
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            a = bytes(uc.mem_read(p1, n)) if n > 0 else b""
            b = bytes(uc.mem_read(p2, n)) if n > 0 else b""
            uc.reg_write(A.UC_ARM64_REG_X0, 0 if a == b else (1 if a > b else 0xFFFFFFFF))

        def s_strchr() -> None:
            p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            ch = int(uc.reg_read(A.UC_ARM64_REG_X1)) & 0xFF
            s = self.read_cstr(p)
            if ch == 0:
                uc.reg_write(A.UC_ARM64_REG_X0, p + len(s))
                return
            idx = s.find(bytes([ch]))
            uc.reg_write(A.UC_ARM64_REG_X0, (p + idx) if idx >= 0 else 0)

        def s_memchr() -> None:
            p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            ch = int(uc.reg_read(A.UC_ARM64_REG_X1)) & 0xFF
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            buf = bytes(uc.mem_read(p, n)) if n > 0 else b""
            idx = buf.find(bytes([ch]))
            uc.reg_write(A.UC_ARM64_REG_X0, (p + idx) if idx >= 0 else 0)

        def s_clock_gettime() -> None:
            ts = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if ts >= 0x10000:
                uc.mem_write(ts, struct.pack("<QQ", self.fixed_time_sec, 123456000))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_time() -> None:
            ptr = int(uc.reg_read(A.UC_ARM64_REG_X0))
            if ptr >= 0x10000:
                uc.mem_write(ptr, struct.pack("<Q", self.fixed_time_sec))
            uc.reg_write(A.UC_ARM64_REG_X0, self.fixed_time_sec)

        def s_rand_bytes() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            n = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if dst >= 0x10000 and 0 < n <= 65536:
                uc.mem_write(dst, bytes((i * 37 + 11) & 0xFF for i in range(n)))
            uc.reg_write(A.UC_ARM64_REG_X0, 1)

        def s_sha256() -> None:
            src = int(uc.reg_read(A.UC_ARM64_REG_X0))
            n = int(uc.reg_read(A.UC_ARM64_REG_X1))
            md_ptr = int(uc.reg_read(A.UC_ARM64_REG_X2))
            data = bytes(uc.mem_read(src, n)) if (src >= 0x10000 and n > 0) else b""
            digest = hashlib.sha256(data).digest()
            if md_ptr < 0x10000:
                md_ptr = self.malloc(32)
            uc.mem_write(md_ptr, digest)
            uc.reg_write(A.UC_ARM64_REG_X0, md_ptr)

        def s_md5() -> None:
            src = int(uc.reg_read(A.UC_ARM64_REG_X0))
            n = int(uc.reg_read(A.UC_ARM64_REG_X1))
            md_ptr = int(uc.reg_read(A.UC_ARM64_REG_X2))
            data = bytes(uc.mem_read(src, n)) if (src >= 0x10000 and n > 0) else b""
            digest = hashlib.md5(data).digest()
            if md_ptr < 0x10000:
                md_ptr = self.malloc(16)
            uc.mem_write(md_ptr, digest)
            uc.reg_write(A.UC_ARM64_REG_X0, md_ptr)

        def s_crc32() -> None:
            crc = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            src = int(uc.reg_read(A.UC_ARM64_REG_X1))
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if src < 0x10000 or n == 0:
                uc.reg_write(A.UC_ARM64_REG_X0, 0 if src < 0x10000 else crc)
                return
            data = bytes(uc.mem_read(src, n))
            uc.reg_write(A.UC_ARM64_REG_X0, zlib.crc32(data, crc) & 0xFFFFFFFF)

        def s_adler32() -> None:
            ad = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            src = int(uc.reg_read(A.UC_ARM64_REG_X1))
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if src < 0x10000 or n == 0:
                uc.reg_write(A.UC_ARM64_REG_X0, 1 if src < 0x10000 else ad)
                return
            data = bytes(uc.mem_read(src, n))
            uc.reg_write(A.UC_ARM64_REG_X0, zlib.adler32(data, ad) & 0xFFFFFFFF)

        def s_compress2() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            dst_len_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            src = int(uc.reg_read(A.UC_ARM64_REG_X2))
            src_len = int(uc.reg_read(A.UC_ARM64_REG_X3))
            lvl = int(uc.reg_read(A.UC_ARM64_REG_X4))
            cap = struct.unpack("<Q", bytes(uc.mem_read(dst_len_p, 8)))[0] if dst_len_p >= 0x10000 else 0
            raw = bytes(uc.mem_read(src, src_len)) if (src >= 0x10000 and src_len > 0) else b""
            comp = zlib.compress(raw, lvl if 0 <= lvl <= 9 else 6)
            if len(comp) > cap:
                uc.reg_write(A.UC_ARM64_REG_X0, (-5) & 0xFFFFFFFF)  # Z_BUF_ERROR
                return
            uc.mem_write(dst, comp)
            uc.mem_write(dst_len_p, struct.pack("<Q", len(comp)))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_uncompress() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            dst_len_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            src = int(uc.reg_read(A.UC_ARM64_REG_X2))
            src_len = int(uc.reg_read(A.UC_ARM64_REG_X3))
            cap = struct.unpack("<Q", bytes(uc.mem_read(dst_len_p, 8)))[0] if dst_len_p >= 0x10000 else 0
            raw = bytes(uc.mem_read(src, src_len)) if (src >= 0x10000 and src_len > 0) else b""
            try:
                out_b = zlib.decompress(raw)
            except Exception:
                uc.reg_write(A.UC_ARM64_REG_X0, (-3) & 0xFFFFFFFF)  # Z_DATA_ERROR
                return
            if len(out_b) > cap:
                uc.reg_write(A.UC_ARM64_REG_X0, (-5) & 0xFFFFFFFF)  # Z_BUF_ERROR
                return
            uc.mem_write(dst, out_b)
            uc.mem_write(dst_len_p, struct.pack("<Q", len(out_b)))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_android_log() -> None:
            tag_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fmt_p = int(uc.reg_read(A.UC_ARM64_REG_X2))
            self.stub_calls.append({
                "name": "__android_log_print",
                "tag": self.read_cstr(tag_p, 128).decode("utf-8", "replace") if tag_p >= 0x10000 else "",
                "fmt": self.read_cstr(fmt_p, 256).decode("utf-8", "replace") if fmt_p >= 0x10000 else "",
            })
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_dispatch_once() -> None:
            va_bits = 40 if (self.img is not None and self.img.fmt == "macho") else 48
            pred = strip_arm64_pac(int(uc.reg_read(A.UC_ARM64_REG_X0)), va_bits=va_bits)
            blk = strip_arm64_pac(int(uc.reg_read(A.UC_ARM64_REG_X1)), va_bits=va_bits)
            caller_lr = strip_arm64_pac(int(uc.reg_read(A.UC_ARM64_REG_LR)), va_bits=va_bits)
            if pred >= 0x10000 and pred not in self._pthread_once_done and blk >= 0x10000:
                self._pthread_once_done.add(pred)
                try:
                    raw_invoke = struct.unpack("<Q", bytes(uc.mem_read(blk + 16, 8)))[0]
                    invoke_fn = strip_arm64_pac(raw_invoke, va_bits=40)
                    uc.mem_write(pred, struct.pack("<q", -1))
                    if invoke_fn >= 0x10000:
                        self._redirect_via_trampoline(
                            target_fn=invoke_fn,
                            caller_lr=caller_lr,
                            arg_regs={0: blk},
                            return_x0=0,
                        )
                        return
                except Exception:
                    pass
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            uc.reg_write(A.UC_ARM64_REG_X16, caller_lr)

        def s_dispatch_once_f() -> None:
            va_bits = 40 if (self.img is not None and self.img.fmt == "macho") else 48
            pred = strip_arm64_pac(int(uc.reg_read(A.UC_ARM64_REG_X0)), va_bits=va_bits)
            ctx = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fn_va = strip_arm64_pac(int(uc.reg_read(A.UC_ARM64_REG_X2)), va_bits=40)
            caller_lr = strip_arm64_pac(int(uc.reg_read(A.UC_ARM64_REG_LR)), va_bits=va_bits)
            if pred >= 0x10000 and pred not in self._pthread_once_done and fn_va >= 0x10000:
                self._pthread_once_done.add(pred)
                try:
                    uc.mem_write(pred, struct.pack("<q", -1))
                    self._redirect_via_trampoline(
                        target_fn=fn_va,
                        caller_lr=caller_lr,
                        arg_regs={0: ctx},
                        return_x0=0,
                    )
                    return
                except Exception:
                    pass
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            uc.reg_write(A.UC_ARM64_REG_X16, caller_lr)

        def _make_hash_stub(algo_name: str, digest_sz: int) -> Callable[[], None]:
            def _fn() -> None:
                src = int(uc.reg_read(A.UC_ARM64_REG_X0))
                n = int(uc.reg_read(A.UC_ARM64_REG_X1))
                md_ptr = int(uc.reg_read(A.UC_ARM64_REG_X2))
                data = bytes(uc.mem_read(src, n)) if (src >= 0x10000 and n > 0) else b""
                digest = hashlib.new(algo_name, data).digest()
                if md_ptr < 0x10000:
                    md_ptr = self.malloc(digest_sz)
                uc.mem_write(md_ptr, digest)
                uc.reg_write(A.UC_ARM64_REG_X0, md_ptr)
            return _fn

        def s_cchmac() -> None:
            alg = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            key_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            key_len = int(uc.reg_read(A.UC_ARM64_REG_X2))
            data_p = int(uc.reg_read(A.UC_ARM64_REG_X3))
            data_len = int(uc.reg_read(A.UC_ARM64_REG_X4))
            out_p = int(uc.reg_read(A.UC_ARM64_REG_X5))
            alg_map = {0: "sha1", 1: "md5", 2: "sha256", 3: "sha384", 4: "sha512", 5: "sha224"}
            hname = alg_map.get(alg, "sha256")
            k_bytes = bytes(uc.mem_read(key_p, min(key_len, 4096))) if (key_p >= 0x10000 and key_len > 0) else b""
            d_bytes = bytes(uc.mem_read(data_p, min(data_len, 1048576))) if (data_p >= 0x10000 and data_len > 0) else b""
            mac = _hmac.new(k_bytes, d_bytes, hname).digest()
            if out_p >= 0x10000:
                uc.mem_write(out_p, mac)
            self.stub_calls.append({"name": "CCHmac", "algo": hname, "keyHex": k_bytes.hex(), "dataLen": len(d_bytes)})
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_openssl_hmac() -> None:
            evp = int(uc.reg_read(A.UC_ARM64_REG_X0))
            key_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            key_len = _s32(uc.reg_read(A.UC_ARM64_REG_X2))
            data_p = int(uc.reg_read(A.UC_ARM64_REG_X3))
            data_len = int(uc.reg_read(A.UC_ARM64_REG_X4))
            md_p = int(uc.reg_read(A.UC_ARM64_REG_X5))
            md_len_p = int(uc.reg_read(A.UC_ARM64_REG_X6))
            hname = {0x501: "sha1", 0x502: "md5", 0x503: "sha256", 0x504: "sha512"}.get(evp, "sha256")
            k_bytes = bytes(uc.mem_read(key_p, min(max(0, key_len), 4096))) if (key_p >= 0x10000 and key_len > 0) else b""
            d_bytes = bytes(uc.mem_read(data_p, min(data_len, 1048576))) if (data_p >= 0x10000 and data_len > 0) else b""
            mac = _hmac.new(k_bytes, d_bytes, hname).digest()
            if md_p < 0x10000:
                md_p = self.malloc(len(mac))
            uc.mem_write(md_p, mac)
            if md_len_p >= 0x10000:
                uc.mem_write(md_len_p, struct.pack("<I", len(mac)))
            self.stub_calls.append({"name": "HMAC", "algo": hname, "keyHex": k_bytes.hex(), "dataLen": len(d_bytes)})
            uc.reg_write(A.UC_ARM64_REG_X0, md_p)

        def s_cccrypt() -> None:
            op = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            alg = int(uc.reg_read(A.UC_ARM64_REG_X1)) & 0xFFFFFFFF
            opts = int(uc.reg_read(A.UC_ARM64_REG_X2)) & 0xFFFFFFFF
            key_p = int(uc.reg_read(A.UC_ARM64_REG_X3))
            key_len = int(uc.reg_read(A.UC_ARM64_REG_X4))
            iv_p = int(uc.reg_read(A.UC_ARM64_REG_X5))
            in_p = int(uc.reg_read(A.UC_ARM64_REG_X6))
            in_len = int(uc.reg_read(A.UC_ARM64_REG_X7))
            sp_now = int(uc.reg_read(A.UC_ARM64_REG_SP))
            try:
                out_p, out_avail, out_moved_p = struct.unpack("<QQQ", bytes(uc.mem_read(sp_now, 24)))
            except Exception:
                uc.reg_write(A.UC_ARM64_REG_X0, (-4300) & 0xFFFFFFFF)
                return
            if alg != 0 or key_len not in (16, 24, 32) or key_p < 0x10000:
                uc.reg_write(A.UC_ARM64_REG_X0, (-4300) & 0xFFFFFFFF)  # kCCParamError
                return
            k_bytes = bytes(uc.mem_read(key_p, key_len))
            iv_bytes = bytes(uc.mem_read(iv_p, 16)) if iv_p >= 0x10000 else (b"\x00" * 16)
            d_bytes = bytes(uc.mem_read(in_p, min(in_len, 1048576))) if (in_p >= 0x10000 and in_len > 0) else b""
            res_b = _aes_crypt_pure(
                d_bytes,
                k_bytes,
                iv_bytes,
                decrypt=(op == 1),
                ecb=bool(opts & 2),
                pkcs7=bool(opts & 1),
            )
            if res_b is None:
                uc.reg_write(A.UC_ARM64_REG_X0, (-4304) & 0xFFFFFFFF)  # kCCDecodeError
                return
            if out_moved_p >= 0x10000:
                uc.mem_write(out_moved_p, struct.pack("<Q", len(res_b)))
            if len(res_b) > out_avail or out_p < 0x10000:
                uc.reg_write(A.UC_ARM64_REG_X0, (-4301) & 0xFFFFFFFF)  # kCCBufferTooSmall
                return
            uc.mem_write(out_p, res_b)
            # Record key directly so key extraction never misses CommonCrypto calls
            if k_bytes.hex() not in self._seen_keys:
                self._seen_keys.add(k_bytes.hex())
                self.aes_schedules_captured.append({
                    "algo": "AES",
                    "keyBits": key_len * 8,
                    "keyHex": k_bytes.hex(),
                    "ivHex": iv_bytes.hex(),
                    "addr": hex(key_p),
                    "region": self._classify_addr_region(key_p),
                    "source": "CCCrypt-stub",
                })
            self.stub_calls.append({
                "name": "CCCrypt",
                "op": "decrypt" if op == 1 else "encrypt",
                "mode": "ECB" if (opts & 2) else "CBC",
                "pkcs7": bool(opts & 1),
                "keyHex": k_bytes.hex(),
                "ivHex": iv_bytes.hex(),
                "inLen": len(d_bytes),
                "outLen": len(res_b),
            })
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_sec_random_copy_bytes() -> None:
            cnt = int(uc.reg_read(A.UC_ARM64_REG_X1))
            dst = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if dst >= 0x10000 and 0 < cnt <= 65536:
                uc.mem_write(dst, bytes((i * 37 + 11) & 0xFF for i in range(cnt)))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_bzero() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            n = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if dst >= 0x10000 and 0 < n <= 4 * 1024 * 1024:
                if n >= 64:
                    self._scan_ephemeral_aes(dst, n, "pre-bzero")
                self._snapshot_ephemeral(dst, n, "pre-bzero")
                self._zero_mem_chunked(dst, n)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_memset_s() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            dstmax = int(uc.reg_read(A.UC_ARM64_REG_X1))
            val = int(uc.reg_read(A.UC_ARM64_REG_X2)) & 0xFF
            n = min(int(uc.reg_read(A.UC_ARM64_REG_X3)), dstmax)
            if dst >= 0x10000 and 0 < n <= 4 * 1024 * 1024:
                if val == 0 and n >= 64:
                    self._scan_ephemeral_aes(dst, n, "pre-memset_s")
                    self._snapshot_ephemeral(dst, n, "pre-memset_s")
                uc.mem_write(dst, bytes([val]) * n)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_strnlen() -> None:
            p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            maxlen = int(uc.reg_read(A.UC_ARM64_REG_X1))
            uc.reg_write(A.UC_ARM64_REG_X0, len(self.read_cstr(p, max_len=maxlen)))

        def s_strlcpy() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            src = int(uc.reg_read(A.UC_ARM64_REG_X1))
            sz = int(uc.reg_read(A.UC_ARM64_REG_X2))
            s = self.read_cstr(src)
            if dst >= 0x10000 and sz > 0:
                cp = s[:sz - 1]
                uc.mem_write(dst, cp + b"\x00")
            uc.reg_write(A.UC_ARM64_REG_X0, len(s))

        def s_dlopen() -> None:
            path_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            pname = self.read_cstr(path_p, 256).decode("utf-8", "replace") if path_p >= 0x10000 else "<self>"
            self.stub_calls.append({"name": "dlopen", "path": pname})
            uc.reg_write(A.UC_ARM64_REG_X0, 0xD100_0001)

        def s_dlsym() -> None:
            sym_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            sname = self.read_cstr(sym_p, 256).decode("utf-8", "replace") if sym_p >= 0x10000 else ""
            addr = 0
            if sname:
                try:
                    addr = self.resolve_symbol(sname)
                except KeyError:
                    addr = self._get_or_create_stub(sname)
            self.stub_calls.append({"name": "dlsym", "symbol": sname, "resolved": hex(addr)})
            uc.reg_write(A.UC_ARM64_REG_X0, addr)

        def s_libcxx_call_once() -> None:
            va_bits = 40 if (self.img is not None and self.img.fmt == "macho") else 48
            flag_p = strip_arm64_pac(int(uc.reg_read(A.UC_ARM64_REG_X0)), va_bits=va_bits)
            arg_val = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fn_va = strip_arm64_pac(int(uc.reg_read(A.UC_ARM64_REG_X2)), va_bits=va_bits)
            caller_lr = strip_arm64_pac(int(uc.reg_read(A.UC_ARM64_REG_LR)), va_bits=va_bits)
            done_marker = 0xFFFFFFFFFFFFFFFF
            already_done = flag_p in self._pthread_once_done
            if not already_done and flag_p >= 0x10000:
                try:
                    cur_flag = struct.unpack("<Q", bytes(uc.mem_read(flag_p, 8)))[0]
                    if cur_flag == done_marker:
                        already_done = True
                except Exception:
                    pass
            if not already_done and flag_p >= 0x10000 and fn_va >= 0x10000:
                self._pthread_once_done.add(flag_p)
                try:
                    uc.mem_write(flag_p, struct.pack("<Q", done_marker))
                except Exception:
                    pass
                self._redirect_via_trampoline(
                    target_fn=fn_va,
                    caller_lr=caller_lr,
                    arg_regs={0: arg_val},
                    return_x0=0,
                )
                return
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            uc.reg_write(A.UC_ARM64_REG_X16, caller_lr)

        def _read_libcxx_string(this_ptr: int) -> bytes:
            va_bits = 40 if (self.img is not None and self.img.fmt == "macho") else 48
            ptr = strip_arm64_pac(this_ptr, va_bits=va_bits)
            if ptr < 0x10000:
                return b""
            try:
                raw24 = bytes(uc.mem_read(ptr, 24))
            except Exception:
                return b""
            b0 = raw24[0]
            if (b0 & 1) == 0:
                # Apple ARM64 libc++ ABI v1 SSO short mode: byte0 = len << 1, data at +1..+22
                slen = min(b0 >> 1, 22)
                return raw24[1 : 1 + slen]
            # Long mode: {cap|1, size, data_ptr}
            _cap_raw, slen, raw_dp = struct.unpack("<QQQ", raw24)
            data_p = strip_arm64_pac(raw_dp, va_bits=va_bits)
            if data_p < 0x10000 or slen == 0:
                return b""
            try:
                return bytes(uc.mem_read(data_p, min(slen, 4 * 1024 * 1024)))
            except Exception:
                return b""

        def _free_libcxx_string_if_long(this_ptr: int) -> None:
            va_bits = 40 if (self.img is not None and self.img.fmt == "macho") else 48
            ptr = strip_arm64_pac(this_ptr, va_bits=va_bits)
            if ptr < 0x10000:
                return
            try:
                raw24 = bytes(uc.mem_read(ptr, 24))
            except Exception:
                return
            if raw24[0] & 1:
                _cap_raw, _slen, raw_dp = struct.unpack("<QQQ", raw24)
                data_p = strip_arm64_pac(raw_dp, va_bits=va_bits)
                if data_p in self._allocs:
                    self.free(data_p)

        def _write_libcxx_string(this_ptr: int, data: bytes, *, free_old: bool = False) -> None:
            va_bits = 40 if (self.img is not None and self.img.fmt == "macho") else 48
            ptr = strip_arm64_pac(this_ptr, va_bits=va_bits)
            if ptr < 0x10000:
                return
            if free_old:
                _free_libcxx_string_if_long(ptr)
            slen = len(data)
            if slen <= 22:
                buf = bytearray(24)
                buf[0] = (slen << 1) & 0xFE
                buf[1 : 1 + slen] = data
                buf[1 + slen] = 0
                uc.mem_write(ptr, bytes(buf))
                return
            cap = _align_up(slen + 1, 16)
            data_p = self.malloc(cap)
            uc.mem_write(data_p, data + b"\x00")
            uc.mem_write(ptr, struct.pack("<QQQ", cap | 1, slen, data_p))

        def s_libcxx_str_init_ptr_len() -> None:
            this_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            src_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            data = bytes(uc.mem_read(src_p, min(n, 4 * 1024 * 1024))) if (src_p >= 0x10000 and n > 0) else b""
            _write_libcxx_string(this_p, data, free_old=False)
            uc.reg_write(A.UC_ARM64_REG_X0, this_p)

        def s_libcxx_str_init_fill() -> None:
            this_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            n = min(max(0, int(uc.reg_read(A.UC_ARM64_REG_X1))), 4 * 1024 * 1024)
            ch = int(uc.reg_read(A.UC_ARM64_REG_X2)) & 0xFF
            _write_libcxx_string(this_p, bytes([ch]) * n, free_old=False)
            uc.reg_write(A.UC_ARM64_REG_X0, this_p)

        def s_libcxx_str_assign_cstr() -> None:
            this_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            src_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            data = self.read_cstr(src_p) if src_p >= 0x10000 else b""
            _write_libcxx_string(this_p, data, free_old=True)
            uc.reg_write(A.UC_ARM64_REG_X0, this_p)

        def s_libcxx_str_assign_ptr_len() -> None:
            this_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            src_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            data = bytes(uc.mem_read(src_p, min(n, 4 * 1024 * 1024))) if (src_p >= 0x10000 and n > 0) else b""
            _write_libcxx_string(this_p, data, free_old=True)
            uc.reg_write(A.UC_ARM64_REG_X0, this_p)

        def s_libcxx_str_copy_ctor() -> None:
            this_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            other_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            data = _read_libcxx_string(other_p)
            _write_libcxx_string(this_p, data, free_old=False)
            uc.reg_write(A.UC_ARM64_REG_X0, this_p)

        def s_libcxx_str_copy_assign() -> None:
            this_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            other_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if this_p != other_p:
                data = _read_libcxx_string(other_p)
                _write_libcxx_string(this_p, data, free_old=True)
            uc.reg_write(A.UC_ARM64_REG_X0, this_p)

        def s_libcxx_str_dtor() -> None:
            this_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            _free_libcxx_string_if_long(this_p)
            uc.reg_write(A.UC_ARM64_REG_X0, this_p)

        def s_libcxx_str_append_cstr() -> None:
            this_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            src_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            cur = _read_libcxx_string(this_p)
            add_b = self.read_cstr(src_p) if src_p >= 0x10000 else b""
            _write_libcxx_string(this_p, cur + add_b, free_old=True)
            uc.reg_write(A.UC_ARM64_REG_X0, this_p)

        def s_libcxx_str_append_ptr_len() -> None:
            this_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            src_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            cur = _read_libcxx_string(this_p)
            add_b = bytes(uc.mem_read(src_p, min(n, 4 * 1024 * 1024))) if (src_p >= 0x10000 and n > 0) else b""
            _write_libcxx_string(this_p, cur + add_b, free_old=True)
            uc.reg_write(A.UC_ARM64_REG_X0, this_p)

        def s_libcxx_str_push_back() -> None:
            this_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            ch = int(uc.reg_read(A.UC_ARM64_REG_X1)) & 0xFF
            cur = _read_libcxx_string(this_p)
            _write_libcxx_string(this_p, cur + bytes([ch]), free_old=True)
            uc.reg_write(A.UC_ARM64_REG_X0, this_p)

        def s_libcxx_str_reserve() -> None:
            this_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            req = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if req > 22:
                cur = _read_libcxx_string(this_p)
                cap = _align_up(max(req, len(cur)) + 1, 16)
                _free_libcxx_string_if_long(this_p)
                data_p = self.malloc(cap)
                uc.mem_write(data_p, cur + b"\x00")
                uc.mem_write(this_p, struct.pack("<QQQ", cap | 1, len(cur), data_p))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_libcxx_str_resize() -> None:
            this_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            new_n = min(max(0, int(uc.reg_read(A.UC_ARM64_REG_X1))), 4 * 1024 * 1024)
            ch = int(uc.reg_read(A.UC_ARM64_REG_X2)) & 0xFF
            cur = _read_libcxx_string(this_p)
            if new_n <= len(cur):
                nxt = cur[:new_n]
            else:
                nxt = cur + bytes([ch]) * (new_n - len(cur))
            _write_libcxx_string(this_p, nxt, free_old=True)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        for name, fn in [
            ("malloc", s_malloc),
            ("calloc", s_calloc),
            ("realloc", s_realloc),
            ("free", s_free),
            ("memcpy", s_memcpy),
            ("__memcpy_chk", s_memcpy),
            ("memmove", s_memcpy),
            ("__memmove_chk", s_memcpy),
            ("memset", s_memset),
            ("__memset_chk", s_memset),
            ("memcmp", s_memcmp),
            ("memchr", s_memchr),
            ("strlen", s_strlen),
            ("__strlen_chk", s_strlen),
            ("strcpy", s_strcpy),
            ("__strcpy_chk", s_strcpy),
            ("strncpy", s_strncpy),
            ("__strncpy_chk", s_strncpy),
            ("strcmp", s_strcmp),
            ("strncmp", s_strncmp),
            ("strchr", s_strchr),
            ("strstr", s_strstr),
            ("atoi", s_atoi),
            ("snprintf", s_snprintf),
            ("__snprintf_chk", s_snprintf_chk),
            ("sprintf", s_sprintf),
            ("__sprintf_chk", s_sprintf_chk),
            ("rand", s_rand),
            ("srand", s_srand),
            ("random", s_rand),
            ("srandom", s_srand),
            ("_Exit", s_exit),
            ("_exit", s_exit),
            ("exit", s_exit),
            ("vsnprintf", s_vsnprintf),
            ("__vsnprintf_chk", s_vsnprintf_chk),
            ("gettimeofday", s_gettimeofday),
            ("clock_gettime", s_clock_gettime),
            ("time", s_time),
            ("getpid", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 12345)),
            ("gettid", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 12345)),
            ("usleep", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)),
            ("arc4random", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0x13579BDF)),
            ("RAND_bytes", s_rand_bytes),
            ("SHA256", s_sha256),
            ("CC_SHA256", s_sha256),
            ("SHA1", _make_hash_stub("sha1", 20)),
            ("CC_SHA1", _make_hash_stub("sha1", 20)),
            ("SHA512", _make_hash_stub("sha512", 64)),
            ("CC_SHA512", _make_hash_stub("sha512", 64)),
            ("MD5", s_md5),
            ("CC_MD5", s_md5),
            ("CCHmac", s_cchmac),
            ("HMAC", s_openssl_hmac),
            ("EVP_sha1", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0x501)),
            ("EVP_md5", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0x502)),
            ("EVP_sha256", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0x503)),
            ("EVP_sha512", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0x504)),
            ("CCCrypt", s_cccrypt),
            ("SecRandomCopyBytes", s_sec_random_copy_bytes),
            ("bzero", s_bzero),
            ("explicit_bzero", s_bzero),
            ("memset_s", s_memset_s),
            ("strnlen", s_strnlen),
            ("strlcpy", s_strlcpy),
            ("dlopen", s_dlopen),
            ("dlsym", s_dlsym),
            ("dlclose", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)),
            ("crc32", s_crc32),
            ("adler32", s_adler32),
            ("compress2", s_compress2),
            ("uncompress", s_uncompress),
            ("__android_log_print", s_android_log),
            ("__android_log_vprint", s_android_log),
            ("__android_log_write", s_android_log),
            ("mmap", s_mmap),
            ("mprotect", s_mprotect),
            ("munmap", s_munmap),
            ("__cxa_guard_acquire", s_cxa_guard_acquire),
            ("__cxa_guard_release", s_cxa_guard_release),
            ("__cxa_guard_abort", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)),
            ("_Znwm", s_malloc),
            ("_Znam", s_malloc),
            ("_ZnwmRKSt9nothrow_t", s_malloc),
            ("_ZnamRKSt9nothrow_t", s_malloc),
            ("_ZdlPv", s_free),
            ("_ZdaPv", s_free),
            ("_ZdlPvm", s_free),
            ("_ZdaPvm", s_free),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEPKcm", s_libcxx_str_init_ptr_len),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6__initEmc", s_libcxx_str_init_fill),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE25__init_copy_ctor_externalEPKcm", s_libcxx_str_init_ptr_len),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKc", s_libcxx_str_assign_cstr),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKcm", s_libcxx_str_assign_ptr_len),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC1ERKS5_", s_libcxx_str_copy_ctor),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2ERKS5_", s_libcxx_str_copy_ctor),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEaSERKS5_", s_libcxx_str_copy_assign),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEaSEPKc", s_libcxx_str_assign_cstr),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED1Ev", s_libcxx_str_dtor),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED2Ev", s_libcxx_str_dtor),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKc", s_libcxx_str_append_cstr),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKcm", s_libcxx_str_append_ptr_len),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE9push_backEc", s_libcxx_str_push_back),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7reserveEm", s_libcxx_str_reserve),
            ("_ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6resizeEmc", s_libcxx_str_resize),
            ("pthread_mutex_init", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)),
            ("pthread_mutex_lock", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)),
            ("pthread_mutex_unlock", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)),
            ("pthread_mutex_destroy", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)),
            ("pthread_key_create", s_pthread_key_create),
            ("pthread_setspecific", s_pthread_setspecific),
            ("pthread_getspecific", s_pthread_getspecific),
            ("getauxval", s_getauxval),
            ("__stack_chk_fail", s_stack_chk_fail),
            ("__cxa_atexit", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)),
        ]:
            self._register_stub(name, fn)

        # Register trampoline-redirected once-initializers (zero recursive uc.emu_start)
        self._register_trampoline_stub("pthread_once", s_pthread_once)
        self._register_trampoline_stub("dispatch_once", s_dispatch_once)
        self._register_trampoline_stub("dispatch_once_f", s_dispatch_once_f)
        self._register_trampoline_stub("_ZNSt3__111__call_onceERVmPvPFvS2_E", s_libcxx_call_once)

    def _classify_addr_region(self, addr: int) -> str:
        if _HEAP_BASE <= addr < _HEAP_BASE + _HEAP_SIZE:
            return "heap"
        if _MMAP_BASE <= addr < _MMAP_LIMIT:
            return "mmap"
        if _STACK_BASE <= addr < _STACK_BASE + _STACK_SIZE:
            return "stack"
        if _TLS_BASE - _PAGE <= addr < _TLS_BASE + _PAGE * 7:
            return "tls"
        if _STUB_BASE <= addr < _STUB_BASE + _STUB_SIZE:
            return "stub"
        if self.img is not None:
            for seg in self.img.segments:
                lo = seg.vaddr + self.image_slide
                if lo <= addr < lo + seg.memsz:
                    return "image"
        return "other"

    def memory_map_summary(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "imageBase": hex(self.image_base),
            "imageSlide": hex(self.image_slide),
            "heapBase": hex(_HEAP_BASE),
            "heapSize": _HEAP_SIZE,
            "mmapBase": hex(_MMAP_BASE),
            "stackBase": hex(_STACK_BASE),
            "stackTop": hex(_STACK_BASE + _STACK_SIZE),
            "tlsBase": hex(_TLS_BASE),
        }
        if getattr(self, "_bundle_loaded", False):
            out["bundleSegmentsApplied"] = list(getattr(self, "_bundle_segments_applied", ()))
            if getattr(self, "_bundle_got_slots_preserved", 0) > 0:
                out["gotSlotsPreserved"] = int(self._bundle_got_slots_preserved)
            if getattr(self, "_bundle_overlap_warnings", None):
                out["bundleOverlapWarnings"] = list(self._bundle_overlap_warnings)
        if getattr(self, "_live_symbols_bound", None):
            out["liveSymbolsBound"] = list(self._live_symbols_bound)
        return out

    # ------------------------------------------------------------------
    # ARM64 Direct Syscall Handler: Linux (`svc #0`, X8) & iOS Darwin (`svc #0x80`, X16)
    # ------------------------------------------------------------------
    def _is_darwin_svc(self, uc: Uc) -> bool:
        pc = int(uc.reg_read(A.UC_ARM64_REG_PC))
        for probe in (pc - 4, pc):
            if probe >= 0x1000:
                try:
                    w = struct.unpack("<I", bytes(uc.mem_read(probe, 4)))[0]
                    if w == 0xD4001001:  # svc #0x80
                        return True
                    if w == 0xD4000001:  # svc #0
                        return False
                except Exception:
                    pass
        return self.img is not None and self.img.fmt == "macho"

    def _on_intr(self, uc: Uc, intno: int, user_data: Any) -> None:
        # In Unicorn ARM64, EXCP_SWI (svc #imm) is intno == 2 with PC advanced past the SVC.
        # Non-SVC traps (e.g. EXCP_UDEF=1, EXCP_BKPT=7) leave PC at the faulting instruction;
        # treating them as syscalls would infinite-loop, so stop cleanly instead.
        if intno != 2:
            pc_fault = int(uc.reg_read(A.UC_ARM64_REG_PC))
            self.syscalls.append({
                "nr": -int(intno),
                "name": f"intr_{intno}",
                "abi": "fault",
                "pc": hex(pc_fault),
                "ret": -1,
            })
            uc.emu_stop()
            return
        is_darwin = self._is_darwin_svc(uc)
        nr = int(uc.reg_read(A.UC_ARM64_REG_X16 if is_darwin else A.UC_ARM64_REG_X8))
        if is_darwin:
            if (nr >> 32) == 0:
                lo32 = nr & 0xFFFFFFFF
                if lo32 & 0x80000000:
                    nr = lo32 - (1 << 32)
            elif nr >= (1 << 63):
                nr -= (1 << 64)
        sc_args = [int(uc.reg_read(_XREGS[i])) for i in range(6)]
        x0, x1, x2 = sc_args[0], sc_args[1], sc_args[2]
        sc_name = lookup_arm64_syscall_name(nr, darwin=is_darwin) or f"svc_{nr}"
        detail: dict[str, Any] = {
            "nr": nr,
            "name": sc_name,
            "abi": "darwin" if is_darwin else "linux",
            "pc": hex(uc.reg_read(A.UC_ARM64_REG_PC)),
        }
        if self._replay_boundaries is not None and self._try_replay_boundary("syscall", sc_name):
            detail["ret"] = int(uc.reg_read(A.UC_ARM64_REG_X0))
            detail["replayed"] = True
            self.syscalls.append(detail)
            return

        darwin_err = False
        out_writes: list[dict[str, Any]] = []
        if is_darwin:
            ret, darwin_err = self.darwin_syscalls.dispatch(self, nr, sc_args, detail, out_writes)
        else:
            ret = self.linux_syscalls.dispatch(self, nr, sc_args, detail, out_writes)

        detail["ret"] = ret
        self.syscalls.append(detail)
        if self._record_boundaries and len(self._boundary_events) < self._max_boundaries:
            seq = self._active_seq_ref[0] if self._active_seq_ref else len(self._boundary_events)
            pc_i = int(uc.reg_read(A.UC_ARM64_REG_PC))
            fva = pc_i - self.image_slide if (self.image_slide and pc_i >= self.image_slide) else pc_i
            ev_b: dict[str, Any] = {
                "seq": seq,
                "kind": "syscall",
                "name": detail.get("name", sc_name),
                "nr": nr,
                "callerPc": hex(pc_i),
                "callerFileVa": hex(fva),
                "args": [hex(x0), hex(x1), hex(x2)],
                **({"path": detail["path"]} if "path" in detail else {}),
                "returnX0": hex(ret & 0xFFFFFFFFFFFFFFFF),
            }
            if out_writes:
                ev_b["outMemWrites"] = out_writes
            self._boundary_events.append(ev_b)
        if is_darwin:
            nzcv = int(uc.reg_read(A.UC_ARM64_REG_NZCV))
            nzcv = (nzcv | (1 << 29)) if darwin_err else (nzcv & ~(1 << 29))
            uc.reg_write(A.UC_ARM64_REG_NZCV, nzcv)
        uc.reg_write(A.UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)
