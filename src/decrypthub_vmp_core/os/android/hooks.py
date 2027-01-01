"""Modular Android/POSIX library hooks for `Arm64EmuWorkbench`.

Provides realistic, hackable Python implementations of high-frequency C/Bionic/OpenSSL/zlib
functions:
- Dynamic loader introspection: `dl_iterate_phdr` (zero-reentry trampoline!), `dladdr`, `syscall`
- Streaming OpenSSL/BoringSSL hashes: `SHA256_Init/Update/Final`, `SHA1_*`, `SHA512_*`, `MD5_*`,
  and `EVP_MD_CTX_*` (`new`/`free`/`DigestInit_ex`/`DigestUpdate`/`DigestFinal_ex`)
- Streaming OpenSSL/BoringSSL AES cipher: `EVP_CIPHER_CTX_*`, `EVP_aes_128/256_cbc/ecb`,
  `EVP_Encrypt*`/`EVP_Decrypt*`/`EVP_Cipher*` (with automatic AES key capture!)
- Streaming zlib: `deflateInit_`/`deflateInit2_`/`deflate`/`deflateEnd`,
  `inflateInit_`/`inflateInit2_`/`inflate`/`inflateEnd`
- `VirtualFS`-backed `FILE*` (`fopen`/`fread`/`fwrite`/`fseek`/`ftell`/`feof`/`fclose`/`fgets`)
  and POSIX libc wrappers (`open`/`openat`/`read`/`write`/`close`/`lseek`/`stat`/`lstat`/`fstat`/`access`/`readlink`)
- Common libc helpers (`strdup`, `strndup`, `strtol`, `strtoul`, `strtoll`, `strtoull`, `strrchr`,
  `strcat`, `strncat`, `posix_memalign`, `aligned_alloc`, `__errno`, `sysconf`, `getenv`)
"""
from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

try:
    from unicorn import arm64_const as A
    _XREGS = [getattr(A, f"UC_ARM64_REG_X{i}") for i in range(31)]
except ImportError:  # pragma: no cover
    A = None  # type: ignore[assignment]
    _XREGS = []

from ...emu_jni import _s32
from ...emu_stubs import _aes_crypt_pure
from ..vfs import AT_FDCWD, pack_linux_arm64_stat

if TYPE_CHECKING:
    from ...emu_workbench import Arm64EmuWorkbench

_EVP_MD_MAP: dict[int, str] = {
    0x501: "sha1",
    0x502: "md5",
    0x503: "sha256",
    0x504: "sha512",
}

_EVP_CIPHER_MAP: dict[int, tuple[int, bool]] = {
    0x601: (16, False),  # AES-128-CBC
    0x602: (16, True),   # AES-128-ECB
    0x603: (32, False),  # AES-256-CBC
    0x604: (32, True),   # AES-256-ECB
    0x605: (24, False),  # AES-192-CBC
    0x606: (24, True),   # AES-192-ECB
}


def register_android_hooks(wb: "Arm64EmuWorkbench") -> None:
    """Attach Android/Bionic/OpenSSL/zlib/FILE hooks to `wb`."""
    uc = wb.uc

    # Per-workbench stateful contexts for streaming crypto, zlib, FILE*, and dl_iterate_phdr
    hash_ctxs: dict[int, Any] = {}
    evp_md_ctxs: dict[int, Any] = {}
    evp_cipher_ctxs: dict[int, dict[str, Any]] = {}
    zlib_streams: dict[int, dict[str, Any]] = {}
    file_streams: dict[int, dict[str, Any]] = {}  # FILE* ptr -> {"fd": int, "eof": bool, "mode": str}
    dl_iter_state: list[dict[str, Any]] = []

    wb._android_hook_state = {
        "hash_ctxs": hash_ctxs,
        "evp_md_ctxs": evp_md_ctxs,
        "evp_cipher_ctxs": evp_cipher_ctxs,
        "zlib_streams": zlib_streams,
        "file_streams": file_streams,
    }

    # ------------------------------------------------------------------
    # 1. Dynamic Loader Introspection & Direct syscall()
    # ------------------------------------------------------------------
    def _next_dl_iterate_step() -> None:
        if not dl_iter_state:
            uc.reg_write(A.UC_ARM64_REG_X16, int(uc.reg_read(A.UC_ARM64_REG_LR)))
            return
        frame = dl_iter_state[-1]
        last_ret = _s32(int(uc.reg_read(A.UC_ARM64_REG_X0)))
        if frame["started"] and last_ret != 0:
            dl_iter_state.pop()
            uc.reg_write(A.UC_ARM64_REG_X0, last_ret & 0xFFFFFFFF)
            uc.reg_write(A.UC_ARM64_REG_X16, frame["caller_lr"])
            return
        if frame["index"] >= len(frame["items"]):
            dl_iter_state.pop()
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            uc.reg_write(A.UC_ARM64_REG_X16, frame["caller_lr"])
            return
        info_ptr = frame["items"][frame["index"]]
        frame["index"] += 1
        frame["started"] = True
        uc.reg_write(A.UC_ARM64_REG_X0, info_ptr)
        uc.reg_write(A.UC_ARM64_REG_X1, 40)  # sizeof(struct dl_phdr_info)
        uc.reg_write(A.UC_ARM64_REG_X2, frame["user_data"])
        uc.reg_write(A.UC_ARM64_REG_LR, dl_iter_step_addr)
        uc.reg_write(A.UC_ARM64_REG_X16, frame["cb_fn"])

    dl_iter_step_addr = wb._register_trampoline_stub("__dl_iterate_phdr_step", _next_dl_iterate_step)

    def s_dl_iterate_phdr() -> None:
        cb_fn = int(uc.reg_read(A.UC_ARM64_REG_X0))
        user_data = int(uc.reg_read(A.UC_ARM64_REG_X1))
        caller_lr = int(uc.reg_read(A.UC_ARM64_REG_LR))
        if cb_fn < 0x10000:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            uc.reg_write(A.UC_ARM64_REG_X16, caller_lr)
            return
        imgs: list[tuple[Any, int]] = []
        if wb.img is not None:
            imgs.append((wb.img, wb.image_slide))
        imgs.extend(wb.extra_images)
        items: list[int] = []
        for img_obj, slide in imgs:
            name_ptr = wb.alloc_cstr(f"/data/app/lib/arm64/{Path(img_obj.path).name}")
            # struct dl_phdr_info { Elf64_Addr dlpi_addr; const char *dlpi_name; const Elf64_Phdr *dlpi_phdr; Elf64_Half dlpi_phnum; }
            phdrs_ptr = wb.malloc(max(56, len(img_obj.segments) * 56))
            for idx_s, seg in enumerate(img_obj.segments):
                p_flags = (4 if seg.readable else 0) | (2 if seg.writable else 0) | (1 if seg.executable else 0)
                uc.mem_write(
                    phdrs_ptr + idx_s * 56,
                    struct.pack("<IIQQQQQQ", 1, p_flags, seg.fileoff, seg.vaddr, seg.vaddr, seg.filesz, seg.memsz, 0x1000),
                )
            info_p = wb.malloc(64)
            uc.mem_write(info_p, struct.pack("<QQQH6x", slide, name_ptr, phdrs_ptr, len(img_obj.segments)))
            items.append(info_p)
        if not items:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            uc.reg_write(A.UC_ARM64_REG_X16, caller_lr)
            return
        dl_iter_state.append({"cb_fn": cb_fn, "user_data": user_data, "caller_lr": caller_lr, "items": items, "index": 0, "started": False})
        _next_dl_iterate_step()

    def s_dladdr() -> None:
        addr = int(uc.reg_read(A.UC_ARM64_REG_X0))
        info_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
        imgs: list[tuple[Any, int]] = []
        if wb.img is not None:
            imgs.append((wb.img, wb.image_slide))
        imgs.extend(wb.extra_images)
        for img_obj, slide in imgs:
            for seg in img_obj.segments:
                lo = seg.vaddr + slide
                if lo <= addr < lo + seg.memsz:
                    fname_p = wb.alloc_cstr(f"/data/app/lib/arm64/{Path(img_obj.path).name}")
                    fbase = min((s.vaddr + slide for s in img_obj.segments if s.memsz > 0), default=slide)
                    rel_va = addr - slide
                    best_sym = ""
                    best_va = 0
                    for s_va, s_nm in img_obj.addr_to_sym.items():
                        if s_va <= rel_va and s_va >= best_va:
                            best_va = s_va
                            best_sym = s_nm
                    sname_p = wb.alloc_cstr(best_sym) if best_sym else 0
                    saddr = (best_va + slide) if best_sym else 0
                    if info_p >= 0x10000:
                        uc.mem_write(info_p, struct.pack("<QQQQ", fname_p, fbase, sname_p, saddr))
                    uc.reg_write(A.UC_ARM64_REG_X0, 1)
                    return
        uc.reg_write(A.UC_ARM64_REG_X0, 0)

    def s_libc_syscall() -> None:
        nr = _s32(uc.reg_read(A.UC_ARM64_REG_X0))
        sc_args = [int(uc.reg_read(_XREGS[i])) for i in range(1, 7)]
        detail: dict[str, Any] = {"nr": nr, "name": f"libc_syscall_{nr}", "abi": "linux", "viaLibc": True}
        out_w: list[dict[str, Any]] = []
        ret = wb.linux_syscalls.dispatch(wb, nr, sc_args, detail, out_w)
        detail["ret"] = ret
        wb.syscalls.append(detail)
        if ret < 0 and getattr(wb, "_errno_ptr", 0):
            try:
                uc.mem_write(wb._errno_ptr, struct.pack("<i", -ret))
            except Exception:
                pass
            uc.reg_write(A.UC_ARM64_REG_X0, (-1) & 0xFFFFFFFFFFFFFFFF)
        else:
            uc.reg_write(A.UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

    # ------------------------------------------------------------------
    # 2. Streaming Hash Stubs (SHA256 / SHA1 / SHA512 / MD5 / EVP_MD_CTX)
    # ------------------------------------------------------------------
    def _make_stream_hash(algo: str) -> tuple[Callable[[], None], Callable[[], None], Callable[[], None]]:
        def _init() -> None:
            ctx_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            hash_ctxs[ctx_p] = hashlib.new(algo)
            uc.reg_write(A.UC_ARM64_REG_X0, 1)

        def _update() -> None:
            ctx_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            data_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            ln = int(uc.reg_read(A.UC_ARM64_REG_X2))
            h = hash_ctxs.get(ctx_p)
            if h is None:
                h = hashlib.new(algo)
                hash_ctxs[ctx_p] = h
            if data_p >= 0x10000 and 0 < ln <= 16 * 1024 * 1024:
                h.update(bytes(uc.mem_read(data_p, ln)))
            uc.reg_write(A.UC_ARM64_REG_X0, 1)

        def _final() -> None:
            md_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            ctx_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            h = hash_ctxs.pop(ctx_p, None) or hashlib.new(algo)
            digest = h.digest()
            if md_p >= 0x10000:
                uc.mem_write(md_p, digest)
            wb.stub_calls.append({"name": f"{algo.upper()}_Final", "digestHex": digest.hex()})
            uc.reg_write(A.UC_ARM64_REG_X0, 1)

        return _init, _update, _final

    sha256_i, sha256_u, sha256_f = _make_stream_hash("sha256")
    sha1_i, sha1_u, sha1_f = _make_stream_hash("sha1")
    sha512_i, sha512_u, sha512_f = _make_stream_hash("sha512")
    md5_i, md5_u, md5_f = _make_stream_hash("md5")

    def s_evp_md_ctx_new() -> None:
        p = wb.malloc(64)
        evp_md_ctxs[p] = None
        uc.reg_write(A.UC_ARM64_REG_X0, p)

    def s_evp_md_ctx_free() -> None:
        p = int(uc.reg_read(A.UC_ARM64_REG_X0))
        evp_md_ctxs.pop(p, None)
        wb.free(p)
        uc.reg_write(A.UC_ARM64_REG_X0, 0)

    def s_evp_digest_init() -> None:
        ctx_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
        md_id = int(uc.reg_read(A.UC_ARM64_REG_X1))
        algo = _EVP_MD_MAP.get(md_id, "sha256")
        evp_md_ctxs[ctx_p] = hashlib.new(algo)
        uc.reg_write(A.UC_ARM64_REG_X0, 1)

    def s_evp_digest_update() -> None:
        ctx_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
        data_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
        ln = int(uc.reg_read(A.UC_ARM64_REG_X2))
        h = evp_md_ctxs.get(ctx_p)
        if h is None:
            h = hashlib.sha256()
            evp_md_ctxs[ctx_p] = h
        if data_p >= 0x10000 and 0 < ln <= 16 * 1024 * 1024:
            h.update(bytes(uc.mem_read(data_p, ln)))
        uc.reg_write(A.UC_ARM64_REG_X0, 1)

    def s_evp_digest_final() -> None:
        ctx_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
        md_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
        sz_p = int(uc.reg_read(A.UC_ARM64_REG_X2))
        h = evp_md_ctxs.get(ctx_p) or hashlib.sha256()
        digest = h.digest()
        if md_p >= 0x10000:
            uc.mem_write(md_p, digest)
        if sz_p >= 0x10000:
            uc.mem_write(sz_p, struct.pack("<I", len(digest)))
        uc.reg_write(A.UC_ARM64_REG_X0, 1)

    # ------------------------------------------------------------------
    # 3. Streaming OpenSSL EVP_CIPHER_CTX_*
    # ------------------------------------------------------------------
    def s_evp_cipher_ctx_new() -> None:
        p = wb.malloc(128)
        evp_cipher_ctxs[p] = {"key": b"", "iv": b"\x00" * 16, "ecb": False, "decrypt": False, "pkcs7": True, "buf": bytearray()}
        uc.reg_write(A.UC_ARM64_REG_X0, p)

    def s_evp_cipher_ctx_free() -> None:
        p = int(uc.reg_read(A.UC_ARM64_REG_X0))
        evp_cipher_ctxs.pop(p, None)
        wb.free(p)
        uc.reg_write(A.UC_ARM64_REG_X0, 0)

    def _evp_cipher_init(force_enc: int | None) -> Callable[[], None]:
        def _fn() -> None:
            ctx_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            cipher_id = int(uc.reg_read(A.UC_ARM64_REG_X1))
            key_p = int(uc.reg_read(A.UC_ARM64_REG_X3))
            iv_p = int(uc.reg_read(A.UC_ARM64_REG_X4))
            enc_flag = force_enc if force_enc is not None else _s32(uc.reg_read(A.UC_ARM64_REG_X5))
            klen, is_ecb = _EVP_CIPHER_MAP.get(cipher_id, (16, False))
            st = evp_cipher_ctxs.setdefault(ctx_p, {"key": b"", "iv": b"\x00" * 16, "ecb": is_ecb, "decrypt": False, "pkcs7": True, "buf": bytearray()})
            st["ecb"] = is_ecb
            if enc_flag in (0, 1):
                st["decrypt"] = (enc_flag == 0)
            if key_p >= 0x10000:
                kbytes = bytes(uc.mem_read(key_p, klen))
                st["key"] = kbytes
                if kbytes.hex() not in wb._seen_keys:
                    wb._seen_keys.add(kbytes.hex())
                    wb.aes_schedules_captured.append({
                        "algo": "AES",
                        "keyBits": klen * 8,
                        "keyHex": kbytes.hex(),
                        "addr": hex(key_p),
                        "region": wb._classify_addr_region(key_p),
                        "source": "EVP_CipherInit_ex",
                    })
            if iv_p >= 0x10000:
                st["iv"] = bytes(uc.mem_read(iv_p, 16))
            st["buf"] = bytearray()
            uc.reg_write(A.UC_ARM64_REG_X0, 1)
        return _fn

    def s_evp_cipher_set_padding() -> None:
        ctx_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
        pad = _s32(uc.reg_read(A.UC_ARM64_REG_X1))
        if ctx_p in evp_cipher_ctxs:
            evp_cipher_ctxs[ctx_p]["pkcs7"] = bool(pad != 0)
        uc.reg_write(A.UC_ARM64_REG_X0, 1)

    def s_evp_cipher_update() -> None:
        ctx_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
        out_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
        outl_p = int(uc.reg_read(A.UC_ARM64_REG_X2))
        in_p = int(uc.reg_read(A.UC_ARM64_REG_X3))
        inl = _s32(uc.reg_read(A.UC_ARM64_REG_X4))
        st = evp_cipher_ctxs.get(ctx_p)
        if st is None:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            return
        if in_p >= 0x10000 and inl > 0:
            st["buf"].extend(bytes(uc.mem_read(in_p, min(inl, 4 * 1024 * 1024))))
        # Buffer until Final for clean PKCS7/CBC handling
        if outl_p >= 0x10000:
            uc.mem_write(outl_p, struct.pack("<i", 0))
        _ = out_p
        uc.reg_write(A.UC_ARM64_REG_X0, 1)

    def s_evp_cipher_final() -> None:
        ctx_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
        out_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
        outl_p = int(uc.reg_read(A.UC_ARM64_REG_X2))
        st = evp_cipher_ctxs.get(ctx_p)
        if st is None or not st["key"]:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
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
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            return
        if out_p >= 0x10000 and res:
            uc.mem_write(out_p, res)
        if outl_p >= 0x10000:
            uc.mem_write(outl_p, struct.pack("<i", len(res)))
        st["buf"].clear()
        uc.reg_write(A.UC_ARM64_REG_X0, 1)

    # ------------------------------------------------------------------
    # 4. Streaming zlib (`deflateInit2_` / `inflateInit2_` / `deflate` / `inflate`)
    # ------------------------------------------------------------------
    def s_deflate_init2() -> None:
        strm = int(uc.reg_read(A.UC_ARM64_REG_X0))
        level = _s32(uc.reg_read(A.UC_ARM64_REG_X1))
        wbits = _s32(uc.reg_read(A.UC_ARM64_REG_X3))
        if level < -1 or level > 9:
            level = 6
        if wbits == 0:
            wbits = 15
        zlib_streams[strm] = {"kind": "deflate", "obj": zlib.compressobj(level, zlib.DEFLATED, wbits)}
        uc.reg_write(A.UC_ARM64_REG_X0, 0)

    def s_deflate_init() -> None:
        strm = int(uc.reg_read(A.UC_ARM64_REG_X0))
        level = _s32(uc.reg_read(A.UC_ARM64_REG_X1))
        if level < -1 or level > 9:
            level = 6
        zlib_streams[strm] = {"kind": "deflate", "obj": zlib.compressobj(level)}
        uc.reg_write(A.UC_ARM64_REG_X0, 0)

    def s_inflate_init2() -> None:
        strm = int(uc.reg_read(A.UC_ARM64_REG_X0))
        wbits = _s32(uc.reg_read(A.UC_ARM64_REG_X1))
        if wbits == 0:
            wbits = 15
        zlib_streams[strm] = {"kind": "inflate", "obj": zlib.decompressobj(wbits)}
        uc.reg_write(A.UC_ARM64_REG_X0, 0)

    def s_inflate_init() -> None:
        strm = int(uc.reg_read(A.UC_ARM64_REG_X0))
        zlib_streams[strm] = {"kind": "inflate", "obj": zlib.decompressobj()}
        uc.reg_write(A.UC_ARM64_REG_X0, 0)

    def _run_zstream(kind: str) -> Callable[[], None]:
        def _fn() -> None:
            strm = int(uc.reg_read(A.UC_ARM64_REG_X0))
            flush = _s32(uc.reg_read(A.UC_ARM64_REG_X1))
            ent = zlib_streams.get(strm)
            if ent is None or strm < 0x10000:
                uc.reg_write(A.UC_ARM64_REG_X0, (-2) & 0xFFFFFFFF)  # Z_STREAM_ERROR
                return
            # ARM64 z_stream: next_in(Q@0), avail_in(I@8), pad(4), total_in(Q@16), next_out(Q@24), avail_out(I@32), pad(4), total_out(Q@40)
            next_in, avail_in, total_in, next_out, avail_out, total_out = struct.unpack(
                "<QI4xQQI4xQ", bytes(uc.mem_read(strm, 48))
            )
            in_data = bytes(uc.mem_read(next_in, avail_in)) if (next_in >= 0x10000 and avail_in > 0) else b""
            obj = ent["obj"]
            try:
                if kind == "deflate":
                    out_b = obj.compress(in_data)
                    if flush == 4:  # Z_FINISH
                        out_b += obj.flush(zlib.Z_FINISH)
                        ret_code = 1  # Z_STREAM_END
                    elif flush == 2:  # Z_SYNC_FLUSH
                        out_b += obj.flush(zlib.Z_SYNC_FLUSH)
                        ret_code = 0
                    else:
                        ret_code = 0
                else:
                    out_b = obj.decompress(in_data)
                    if flush == 4:
                        out_b += obj.flush()
                    ret_code = 1 if obj.eof else 0
            except Exception:
                uc.reg_write(A.UC_ARM64_REG_X0, (-3) & 0xFFFFFFFF)  # Z_DATA_ERROR
                return
            write_n = min(len(out_b), avail_out)
            if write_n > 0 and next_out >= 0x10000:
                uc.mem_write(next_out, out_b[:write_n])
            uc.mem_write(
                strm,
                struct.pack(
                    "<QI4xQQI4xQ",
                    next_in + avail_in,
                    0,
                    total_in + avail_in,
                    next_out + write_n,
                    avail_out - write_n,
                    total_out + write_n,
                ),
            )
            uc.reg_write(A.UC_ARM64_REG_X0, ret_code & 0xFFFFFFFF)
        return _fn

    def s_z_end() -> None:
        strm = int(uc.reg_read(A.UC_ARM64_REG_X0))
        zlib_streams.pop(strm, None)
        uc.reg_write(A.UC_ARM64_REG_X0, 0)

    # ------------------------------------------------------------------
    # 5. VirtualFS-backed FILE* & POSIX wrappers
    # ------------------------------------------------------------------
    def s_fopen() -> None:
        path = wb.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0))).decode("utf-8", "replace")
        mode = wb.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X1))).decode("ascii", "replace")
        flags = 0x42 if ("w" in mode or "+" in mode or "a" in mode) else 0
        fd = wb.vfs.open(path, flags=flags)
        if fd < 0:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            return
        fp = wb.malloc(32)
        file_streams[fp] = {"fd": fd, "eof": False, "mode": mode}
        uc.reg_write(A.UC_ARM64_REG_X0, fp)

    def s_fread() -> None:
        ptr = int(uc.reg_read(A.UC_ARM64_REG_X0))
        size = int(uc.reg_read(A.UC_ARM64_REG_X1))
        nmemb = int(uc.reg_read(A.UC_ARM64_REG_X2))
        fp = int(uc.reg_read(A.UC_ARM64_REG_X3))
        st = file_streams.get(fp)
        if st is None or size <= 0 or nmemb <= 0:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            return
        res = wb.vfs.read(st["fd"], size * nmemb)
        if isinstance(res, int) or not res:
            st["eof"] = True
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            return
        if ptr >= 0x10000:
            uc.mem_write(ptr, res)
        items = len(res) // size
        if items < nmemb:
            st["eof"] = True
        uc.reg_write(A.UC_ARM64_REG_X0, items)

    def s_fwrite() -> None:
        ptr = int(uc.reg_read(A.UC_ARM64_REG_X0))
        size = int(uc.reg_read(A.UC_ARM64_REG_X1))
        nmemb = int(uc.reg_read(A.UC_ARM64_REG_X2))
        fp = int(uc.reg_read(A.UC_ARM64_REG_X3))
        st = file_streams.get(fp)
        if st is None or size <= 0 or nmemb <= 0:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            return
        nbytes = min(size * nmemb, 1048576)
        data = bytes(uc.mem_read(ptr, nbytes)) if ptr >= 0x10000 else b""
        wr = wb.vfs.write(st["fd"], data)
        uc.reg_write(A.UC_ARM64_REG_X0, (wr // size) if wr > 0 else 0)

    def s_fgets() -> None:
        buf = int(uc.reg_read(A.UC_ARM64_REG_X0))
        n = _s32(uc.reg_read(A.UC_ARM64_REG_X1))
        fp = int(uc.reg_read(A.UC_ARM64_REG_X2))
        st = file_streams.get(fp)
        if st is None or n <= 1 or buf < 0x10000:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            return
        line = bytearray()
        while len(line) < n - 1:
            ch = wb.vfs.read(st["fd"], 1)
            if isinstance(ch, int) or not ch:
                st["eof"] = True
                break
            line.extend(ch)
            if ch == b"\n":
                break
        if not line:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
            return
        uc.mem_write(buf, bytes(line) + b"\x00")
        uc.reg_write(A.UC_ARM64_REG_X0, buf)

    def s_fseek() -> None:
        fp = int(uc.reg_read(A.UC_ARM64_REG_X0))
        off = int(uc.reg_read(A.UC_ARM64_REG_X1))
        if off >= (1 << 63):
            off -= (1 << 64)
        whence = _s32(uc.reg_read(A.UC_ARM64_REG_X2))
        st = file_streams.get(fp)
        if st is None:
            uc.reg_write(A.UC_ARM64_REG_X0, (-1) & 0xFFFFFFFFFFFFFFFF)
            return
        rv = wb.vfs.lseek(st["fd"], off, whence)
        st["eof"] = False
        uc.reg_write(A.UC_ARM64_REG_X0, 0 if rv >= 0 else ((-1) & 0xFFFFFFFFFFFFFFFF))

    def s_ftell() -> None:
        fp = int(uc.reg_read(A.UC_ARM64_REG_X0))
        st = file_streams.get(fp)
        if st is None:
            uc.reg_write(A.UC_ARM64_REG_X0, (-1) & 0xFFFFFFFFFFFFFFFF)
            return
        vfd = wb.vfs.get_fd(st["fd"])
        uc.reg_write(A.UC_ARM64_REG_X0, vfd.pos if vfd is not None else ((-1) & 0xFFFFFFFFFFFFFFFF))

    def s_feof() -> None:
        fp = int(uc.reg_read(A.UC_ARM64_REG_X0))
        st = file_streams.get(fp)
        uc.reg_write(A.UC_ARM64_REG_X0, 1 if (st is None or st["eof"]) else 0)

    def s_fclose() -> None:
        fp = int(uc.reg_read(A.UC_ARM64_REG_X0))
        st = file_streams.pop(fp, None)
        if st is not None:
            wb.vfs.close(st["fd"])
            wb.free(fp)
        uc.reg_write(A.UC_ARM64_REG_X0, 0)

    def s_posix_open() -> None:
        path = wb.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0))).decode("utf-8", "replace")
        flags = int(uc.reg_read(A.UC_ARM64_REG_X1))
        fd = wb.vfs.open(path, flags=flags)
        uc.reg_write(A.UC_ARM64_REG_X0, fd if fd >= 0 else ((-1) & 0xFFFFFFFFFFFFFFFF))

    def s_posix_openat() -> None:
        dirfd = _s32(uc.reg_read(A.UC_ARM64_REG_X0))
        path = wb.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X1))).decode("utf-8", "replace")
        flags = int(uc.reg_read(A.UC_ARM64_REG_X2))
        fd = wb.vfs.open(path, flags=flags, dirfd=dirfd)
        uc.reg_write(A.UC_ARM64_REG_X0, fd if fd >= 0 else ((-1) & 0xFFFFFFFFFFFFFFFF))

    def s_posix_read() -> None:
        fd = _s32(uc.reg_read(A.UC_ARM64_REG_X0))
        buf = int(uc.reg_read(A.UC_ARM64_REG_X1))
        cnt = int(uc.reg_read(A.UC_ARM64_REG_X2))
        res = wb.vfs.read(fd, cnt)
        if isinstance(res, int):
            uc.reg_write(A.UC_ARM64_REG_X0, (-1) & 0xFFFFFFFFFFFFFFFF)
            return
        if res and buf >= 0x10000:
            uc.mem_write(buf, res)
        uc.reg_write(A.UC_ARM64_REG_X0, len(res))

    def s_posix_write() -> None:
        fd = _s32(uc.reg_read(A.UC_ARM64_REG_X0))
        buf = int(uc.reg_read(A.UC_ARM64_REG_X1))
        cnt = min(int(uc.reg_read(A.UC_ARM64_REG_X2)), 1048576)
        data = bytes(uc.mem_read(buf, cnt)) if (buf >= 0x10000 and cnt > 0) else b""
        rv = wb.vfs.write(fd, data)
        uc.reg_write(A.UC_ARM64_REG_X0, rv if rv >= 0 else ((-1) & 0xFFFFFFFFFFFFFFFF))

    def s_posix_close() -> None:
        rv = wb.vfs.close(_s32(uc.reg_read(A.UC_ARM64_REG_X0)))
        uc.reg_write(A.UC_ARM64_REG_X0, 0 if rv == 0 else ((-1) & 0xFFFFFFFFFFFFFFFF))

    def s_posix_lseek() -> None:
        off = int(uc.reg_read(A.UC_ARM64_REG_X1))
        if off >= (1 << 63):
            off -= (1 << 64)
        rv = wb.vfs.lseek(_s32(uc.reg_read(A.UC_ARM64_REG_X0)), off, _s32(uc.reg_read(A.UC_ARM64_REG_X2)))
        uc.reg_write(A.UC_ARM64_REG_X0, rv if rv >= 0 else ((-1) & 0xFFFFFFFFFFFFFFFF))

    def s_posix_stat() -> None:
        path = wb.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0))).decode("utf-8", "replace")
        buf = int(uc.reg_read(A.UC_ARM64_REG_X1))
        st = wb.vfs.stat(path)
        if st is None:
            uc.reg_write(A.UC_ARM64_REG_X0, (-1) & 0xFFFFFFFFFFFFFFFF)
            return
        if buf >= 0x10000:
            uc.mem_write(buf, pack_linux_arm64_stat(**st, mtime_sec=wb.fixed_time_sec))
        uc.reg_write(A.UC_ARM64_REG_X0, 0)

    def s_posix_fstat() -> None:
        fd = _s32(uc.reg_read(A.UC_ARM64_REG_X0))
        buf = int(uc.reg_read(A.UC_ARM64_REG_X1))
        st = wb.vfs.fstat(fd)
        if st is None:
            uc.reg_write(A.UC_ARM64_REG_X0, (-1) & 0xFFFFFFFFFFFFFFFF)
            return
        if buf >= 0x10000:
            uc.mem_write(buf, pack_linux_arm64_stat(**st, mtime_sec=wb.fixed_time_sec))
        uc.reg_write(A.UC_ARM64_REG_X0, 0)

    def s_posix_access() -> None:
        path = wb.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0))).decode("utf-8", "replace")
        rv = wb.vfs.access(path, int(uc.reg_read(A.UC_ARM64_REG_X1)))
        uc.reg_write(A.UC_ARM64_REG_X0, 0 if rv == 0 else ((-1) & 0xFFFFFFFFFFFFFFFF))

    def s_posix_readlink() -> None:
        path = wb.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0))).decode("utf-8", "replace")
        buf = int(uc.reg_read(A.UC_ARM64_REG_X1))
        sz = int(uc.reg_read(A.UC_ARM64_REG_X2))
        res = wb.vfs.readlink(path, dirfd=AT_FDCWD)
        if isinstance(res, int):
            uc.reg_write(A.UC_ARM64_REG_X0, (-1) & 0xFFFFFFFFFFFFFFFF)
            return
        raw = res.encode("utf-8")[:max(0, sz)]
        if buf >= 0x10000 and raw:
            uc.mem_write(buf, raw)
        uc.reg_write(A.UC_ARM64_REG_X0, len(raw))

    # ------------------------------------------------------------------
    # 6. Common libc String / Conversion / Allocator Utilities
    # ------------------------------------------------------------------
    def s_strdup() -> None:
        s = wb.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
        uc.reg_write(A.UC_ARM64_REG_X0, wb.alloc_bytes(s + b"\x00"))

    def s_strndup() -> None:
        n = int(uc.reg_read(A.UC_ARM64_REG_X1))
        s = wb.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0)), max_len=n)[:n]
        uc.reg_write(A.UC_ARM64_REG_X0, wb.alloc_bytes(s + b"\x00"))

    def _parse_int_cstr(*, signed: bool) -> Callable[[], None]:
        def _fn() -> None:
            src_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            end_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            base = _s32(uc.reg_read(A.UC_ARM64_REG_X2))
            raw = wb.read_cstr(src_p, 256).decode("ascii", "ignore")
            i = 0
            while i < len(raw) and raw[i].isspace():
                i += 1
            sign = 1
            if i < len(raw) and raw[i] in "+-":
                sign = -1 if raw[i] == "-" else 1
                i += 1
            if base == 0:
                if raw[i:i + 2].lower() == "0x":
                    base = 16
                    i += 2
                elif raw[i:i + 1] == "0":
                    base = 8
                else:
                    base = 10
            elif base == 16 and raw[i:i + 2].lower() == "0x":
                i += 2
            valid = "0123456789abcdefghijklmnopqrstuvwxyz"[:max(2, min(base, 36))]
            start_d = i
            while i < len(raw) and raw[i].lower() in valid:
                i += 1
            digits = raw[start_d:i]
            val = (sign * int(digits, base)) if digits else 0
            if end_p >= 0x10000:
                uc.mem_write(end_p, struct.pack("<Q", src_p + (i if digits else 0)))
            if not signed and val < 0:
                val &= 0xFFFFFFFFFFFFFFFF
            uc.reg_write(A.UC_ARM64_REG_X0, val & 0xFFFFFFFFFFFFFFFF)
        return _fn

    def s_strrchr() -> None:
        p = int(uc.reg_read(A.UC_ARM64_REG_X0))
        ch = int(uc.reg_read(A.UC_ARM64_REG_X1)) & 0xFF
        s = wb.read_cstr(p)
        if ch == 0:
            uc.reg_write(A.UC_ARM64_REG_X0, p + len(s))
            return
        idx = s.rfind(bytes([ch]))
        uc.reg_write(A.UC_ARM64_REG_X0, (p + idx) if idx >= 0 else 0)

    def s_strcat() -> None:
        dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
        src = int(uc.reg_read(A.UC_ARM64_REG_X1))
        d = wb.read_cstr(dst)
        s = wb.read_cstr(src)
        uc.mem_write(dst + len(d), s + b"\x00")
        uc.reg_write(A.UC_ARM64_REG_X0, dst)

    def s_strncat() -> None:
        dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
        src = int(uc.reg_read(A.UC_ARM64_REG_X1))
        n = int(uc.reg_read(A.UC_ARM64_REG_X2))
        d = wb.read_cstr(dst)
        s = wb.read_cstr(src, max_len=n)[:n]
        uc.mem_write(dst + len(d), s + b"\x00")
        uc.reg_write(A.UC_ARM64_REG_X0, dst)

    def s_posix_memalign() -> None:
        memptr = int(uc.reg_read(A.UC_ARM64_REG_X0))
        align = max(16, int(uc.reg_read(A.UC_ARM64_REG_X1)))
        sz = max(16, int(uc.reg_read(A.UC_ARM64_REG_X2)))
        raw_p = wb.malloc(sz + align)
        aligned_p = (raw_p + align - 1) & ~(align - 1)
        if memptr >= 0x10000:
            uc.mem_write(memptr, struct.pack("<Q", aligned_p))
        uc.reg_write(A.UC_ARM64_REG_X0, 0)

    def s_aligned_alloc() -> None:
        align = max(16, int(uc.reg_read(A.UC_ARM64_REG_X0)))
        sz = max(16, int(uc.reg_read(A.UC_ARM64_REG_X1)))
        raw_p = wb.malloc(sz + align)
        uc.reg_write(A.UC_ARM64_REG_X0, (raw_p + align - 1) & ~(align - 1))

    def s_errno() -> None:
        ep = getattr(wb, "_errno_ptr", 0)
        if not ep:
            ep = wb.malloc(8)
            wb._errno_ptr = ep
        uc.reg_write(A.UC_ARM64_REG_X0, ep)

    def s_sysconf() -> None:
        name = _s32(uc.reg_read(A.UC_ARM64_REG_X0))
        # _SC_PAGESIZE=30 (Linux/Android) / 29 (Darwin), _SC_NPROCESSORS_ONLN=84/97
        val = {30: 4096, 29: 4096, 39: 4096, 84: 8, 97: 8}.get(name, 1)
        uc.reg_write(A.UC_ARM64_REG_X0, val)

    def s_getenv() -> None:
        key = wb.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0)), 128).decode("utf-8", "replace")
        env_map = getattr(wb, "_guest_env", {"ANDROID_DATA": "/data", "ANDROID_ROOT": "/system", "PATH": "/system/bin"})
        val = env_map.get(key)
        uc.reg_write(A.UC_ARM64_REG_X0, wb.alloc_cstr(val) if val is not None else 0)

    def s_tlsdesc_return() -> None:
        # ARM64 TLSDESC resolver: x0 points to descriptor {fn, arg}; return arg in x0
        desc_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
        if desc_p >= 0x10000:
            arg = struct.unpack("<Q", bytes(uc.mem_read(desc_p + 8, 8)))[0]
            uc.reg_write(A.UC_ARM64_REG_X0, arg)
        else:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

    # Register trampoline & regular stubs
    wb._register_trampoline_stub("dl_iterate_phdr", s_dl_iterate_phdr)
    loader_globals_ptr = [0]

    def s_loader_shared_globals() -> None:
        # Bionic `libc.so` calls `__loader_shared_globals()` (from `ld-android.so`) to inspect
        # linker-owned callback tables (e.g. `at_exit` / `dl_handlers` at +0x418). Provide a safe
        # zeroed 4 KiB struct with a valid null-terminated pointer sentinel at +0x418.
        if loader_globals_ptr[0] == 0:
            base = wb.malloc(0x1000)
            sentinel_arr = wb.malloc(64)
            uc.mem_write(base, b"\x00" * 0x1000)
            uc.mem_write(sentinel_arr, b"\x00" * 64)
            uc.mem_write(base + 0x418, struct.pack("<Q", sentinel_arr))
            loader_globals_ptr[0] = base
        uc.reg_write(A.UC_ARM64_REG_X0, loader_globals_ptr[0])

    for nm, fn in [
        ("dladdr", s_dladdr),
        ("syscall", s_libc_syscall),
        ("__tlsdesc_return", s_tlsdesc_return),
        # Streaming hashes
        ("SHA256_Init", sha256_i),
        ("SHA256_Update", sha256_u),
        ("SHA256_Final", sha256_f),
        ("CC_SHA256_Init", sha256_i),
        ("CC_SHA256_Update", sha256_u),
        ("CC_SHA256_Final", sha256_f),
        ("SHA1_Init", sha1_i),
        ("SHA1_Update", sha1_u),
        ("SHA1_Final", sha1_f),
        ("CC_SHA1_Init", sha1_i),
        ("CC_SHA1_Update", sha1_u),
        ("CC_SHA1_Final", sha1_f),
        ("SHA512_Init", sha512_i),
        ("SHA512_Update", sha512_u),
        ("SHA512_Final", sha512_f),
        ("MD5_Init", md5_i),
        ("MD5_Update", md5_u),
        ("MD5_Final", md5_f),
        ("CC_MD5_Init", md5_i),
        ("CC_MD5_Update", md5_u),
        ("CC_MD5_Final", md5_f),
        # EVP_MD_CTX
        ("EVP_MD_CTX_new", s_evp_md_ctx_new),
        ("EVP_MD_CTX_create", s_evp_md_ctx_new),
        ("EVP_MD_CTX_free", s_evp_md_ctx_free),
        ("EVP_MD_CTX_destroy", s_evp_md_ctx_free),
        ("EVP_DigestInit_ex", s_evp_digest_init),
        ("EVP_DigestInit", s_evp_digest_init),
        ("EVP_DigestUpdate", s_evp_digest_update),
        ("EVP_DigestFinal_ex", s_evp_digest_final),
        ("EVP_DigestFinal", s_evp_digest_final),
        # EVP_CIPHER_CTX
        ("EVP_CIPHER_CTX_new", s_evp_cipher_ctx_new),
        ("EVP_CIPHER_CTX_free", s_evp_cipher_ctx_free),
        ("EVP_aes_128_cbc", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0x601)),
        ("EVP_aes_128_ecb", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0x602)),
        ("EVP_aes_256_cbc", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0x603)),
        ("EVP_aes_256_ecb", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0x604)),
        ("EVP_aes_192_cbc", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0x605)),
        ("EVP_aes_192_ecb", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0x606)),
        ("EVP_EncryptInit_ex", _evp_cipher_init(1)),
        ("EVP_EncryptInit", _evp_cipher_init(1)),
        ("EVP_DecryptInit_ex", _evp_cipher_init(0)),
        ("EVP_DecryptInit", _evp_cipher_init(0)),
        ("EVP_CipherInit_ex", _evp_cipher_init(None)),
        ("EVP_CIPHER_CTX_set_padding", s_evp_cipher_set_padding),
        ("EVP_EncryptUpdate", s_evp_cipher_update),
        ("EVP_DecryptUpdate", s_evp_cipher_update),
        ("EVP_CipherUpdate", s_evp_cipher_update),
        ("EVP_EncryptFinal_ex", s_evp_cipher_final),
        ("EVP_DecryptFinal_ex", s_evp_cipher_final),
        ("EVP_CipherFinal_ex", s_evp_cipher_final),
        # Streaming zlib
        ("deflateInit_", s_deflate_init),
        ("deflateInit2_", s_deflate_init2),
        ("deflate", _run_zstream("deflate")),
        ("deflateEnd", s_z_end),
        ("inflateInit_", s_inflate_init),
        ("inflateInit2_", s_inflate_init2),
        ("inflate", _run_zstream("inflate")),
        ("inflateEnd", s_z_end),
        # FILE* & POSIX wrappers
        ("fopen", s_fopen),
        ("fread", s_fread),
        ("fwrite", s_fwrite),
        ("fgets", s_fgets),
        ("fseek", s_fseek),
        ("ftell", s_ftell),
        ("feof", s_feof),
        ("fclose", s_fclose),
        ("open", s_posix_open),
        ("openat", s_posix_openat),
        ("read", s_posix_read),
        ("write", s_posix_write),
        ("close", s_posix_close),
        ("lseek", s_posix_lseek),
        ("stat", s_posix_stat),
        ("lstat", s_posix_stat),
        ("fstat", s_posix_fstat),
        ("access", s_posix_access),
        ("readlink", s_posix_readlink),
        # libc string / numeric / memory utilities
        ("strdup", s_strdup),
        ("strndup", s_strndup),
        ("strtol", _parse_int_cstr(signed=True)),
        ("strtoll", _parse_int_cstr(signed=True)),
        ("strtoul", _parse_int_cstr(signed=False)),
        ("strtoull", _parse_int_cstr(signed=False)),
        ("strrchr", s_strrchr),
        ("strcat", s_strcat),
        ("strncat", s_strncat),
        ("posix_memalign", s_posix_memalign),
        ("aligned_alloc", s_aligned_alloc),
        ("memalign", s_aligned_alloc),
        ("__errno", s_errno),
        ("__error", s_errno),
        ("__loader_shared_globals", s_loader_shared_globals),
        ("sysconf", s_sysconf),
        ("getenv", s_getenv),
    ]:
        wb._register_stub(nm, fn)


__all__ = ["register_android_hooks"]
