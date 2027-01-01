"""Table-driven Linux ARM64 (`svc #0`) syscall dispatcher wired to `VirtualFS` & `PatchOverlay`.

Covers 60+ high-frequency Android/Linux ARM64 syscalls with a clean decorator/registry API
so user patches (`~/.decrypthub/vmp-patches/syscalls/`) can override any syscall in 5 lines.
"""
from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any, Callable

try:
    from unicorn import UC_PROT_ALL, arm64_const as A
except ImportError:  # pragma: no cover
    UC_PROT_ALL = 0
    A = None  # type: ignore[assignment]

from ..vfs import AT_FDCWD, EBADF, EINVAL, ENOENT, pack_linux_arm64_stat

if TYPE_CHECKING:
    from ...emu_workbench import Arm64EmuWorkbench

SyscallHandler = Callable[["Arm64EmuWorkbench", list[int], dict[str, Any], list[dict[str, Any]]], int]

_ENOSYS = -38
_ENOMEM = -12
_ENOTTY = -25


def _s64(v: int) -> int:
    u = int(v) & 0xFFFFFFFFFFFFFFFF
    return u - (1 << 64) if (u & (1 << 63)) else u


def _s32(v: int) -> int:
    u = int(v) & 0xFFFFFFFF
    return u - (1 << 32) if (u & (1 << 31)) else u


class LinuxSyscallDispatcher:
    """Extensible Linux ARM64 syscall table."""

    def __init__(self) -> None:
        self._handlers: dict[int, SyscallHandler] = {}
        self._register_defaults()

    def register(self, nr: int, fn: SyscallHandler | None = None) -> Callable[[SyscallHandler], SyscallHandler] | SyscallHandler:
        def _deco(handler: SyscallHandler) -> SyscallHandler:
            self._handlers[int(nr)] = handler
            return handler
        if fn is not None:
            return _deco(fn)
        return _deco

    def has(self, nr: int) -> bool:
        return int(nr) in self._handlers

    def dispatch(
        self,
        wb: "Arm64EmuWorkbench",
        nr: int,
        args: list[int],
        detail: dict[str, Any],
        out_writes: list[dict[str, Any]],
    ) -> int:
        # 1. User hot-patch overlay takes top precedence (crash-isolated)
        overlay = getattr(wb, "patch_overlay", None)
        if overlay is not None:
            handled, rv = overlay.invoke_syscall("linux", nr, wb, args)
            if handled:
                detail["patchedByOverlay"] = True
                if isinstance(rv, tuple) and len(rv) == 2:
                    if isinstance(rv[1], list):
                        out_writes.extend(rv[1])
                    return int(rv[0])
                return int(rv or 0)

        # 2. Built-in table handler
        fn = self._handlers.get(int(nr))
        if fn is not None:
            return int(fn(wb, args, detail, out_writes))

        detail["unhandled"] = True
        return _ENOSYS

    def _register_defaults(self) -> None:
        reg = self.register

        # --- Filesystem / VirtualFS ---
        @reg(17)  # getcwd(buf, size)
        def sc_getcwd(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], ow: list[dict[str, Any]]) -> int:
            buf, sz = a[0], a[1]
            raw = wb.vfs.cwd.encode("utf-8") + b"\x00"
            if buf >= 0x10000 and sz >= len(raw):
                wb.uc.mem_write(buf, raw)
                if wb._record_boundaries:
                    ow.append({"argIndex": 0, "offset": 0, "hex": raw.hex()})
                return buf
            return -EINVAL

        @reg(23)  # dup(oldfd)
        def sc_dup(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            return wb.vfs.dup(_s32(a[0]))

        @reg(24)  # dup3(oldfd, newfd, flags)
        def sc_dup3(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            return wb.vfs.dup(_s32(a[0]), _s32(a[1]))

        @reg(25)  # fcntl(fd, cmd, arg)
        def sc_fcntl(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            fd, cmd = _s32(a[0]), _s32(a[1])
            vfd = wb.vfs.get_fd(fd)
            if vfd is None:
                return -EBADF
            if cmd == 0:  # F_DUPFD
                return wb.vfs.dup(fd)
            if cmd == 1:  # F_GETFD
                return 0
            if cmd == 2:  # F_SETFD
                return 0
            if cmd == 3:  # F_GETFL
                return vfd.flags
            if cmd == 4:  # F_SETFL
                vfd.flags = int(a[2])
                return 0
            return 0

        @reg(29)  # ioctl(fd, req, arg)
        def sc_ioctl(_wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            return _ENOTTY

        @reg(34)  # mkdirat
        @reg(35)  # unlinkat
        def sc_noop_ok(_wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            return 0

        @reg(43)  # statfs(path, buf)
        @reg(44)  # fstatfs(fd, buf)
        def sc_statfs(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            buf = a[1]
            if buf >= 0x10000:
                # 120-byte struct statfs64: f_type(ext4=0xEF53), f_bsize(4096), blocks...
                stfs = struct.pack("<QQQQQQQ2iQQQ4Q", 0xEF53, 4096, 16_000_000, 8_000_000, 8_000_000, 4_000_000, 3_500_000, 1, 2, 255, 4096, 0, 0, 0, 0, 0)
                wb.uc.mem_write(buf, stfs[:120])
            return 0

        @reg(48)  # faccessat(dirfd, path, mode, flags)
        @reg(439)  # faccessat2
        def sc_faccessat(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            dirfd = _s32(a[0])
            path = wb.read_cstr(a[1]).decode("utf-8", "replace")
            d["path"] = path
            return wb.vfs.access(path, int(a[2]), dirfd=dirfd)

        @reg(49)  # chdir(path)
        def sc_chdir(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            path = wb.read_cstr(a[0]).decode("utf-8", "replace")
            d["path"] = path
            wb.vfs.cwd = wb.vfs.resolve_path(path)
            return 0

        @reg(56)  # openat(dirfd, pathname, flags, mode)
        def sc_openat(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            dirfd = _s32(a[0])
            path = wb.read_cstr(a[1]).decode("utf-8", "replace")
            flags = int(a[2])
            d["path"] = path
            return wb.vfs.open(path, flags=flags, dirfd=dirfd)

        @reg(57)  # close(fd)
        def sc_close(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            fd = _s32(a[0])
            wb._fds.pop(fd, None)
            return wb.vfs.close(fd)

        @reg(59)  # pipe2(fds, flags)
        def sc_pipe2(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            fds_ptr = a[0]
            rfd = wb.vfs.open("/dev/null", flags=0)
            wfd = wb.vfs.open("/dev/null", flags=1)
            if fds_ptr >= 0x10000:
                wb.uc.mem_write(fds_ptr, struct.pack("<ii", rfd, wfd))
            return 0

        @reg(61)  # getdents64(fd, dirp, count)
        def sc_getdents64(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], ow: list[dict[str, Any]]) -> int:
            res = wb.vfs.getdents64(_s32(a[0]), int(a[2]))
            if isinstance(res, int):
                return res
            if res and a[1] >= 0x10000:
                wb.uc.mem_write(a[1], res)
                if wb._record_boundaries and len(res) <= 4096:
                    ow.append({"argIndex": 1, "offset": 0, "hex": res.hex()})
            return len(res)

        @reg(62)  # lseek(fd, offset, whence)
        def sc_lseek(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            return wb.vfs.lseek(_s32(a[0]), _s64(a[1]), _s32(a[2]))

        @reg(63)  # read(fd, buf, count)
        def sc_read(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], ow: list[dict[str, Any]]) -> int:
            fd, buf, cnt = _s32(a[0]), a[1], int(a[2])
            if fd in wb._fds:
                data, pos = wb._fds[fd]
                chunk = data[pos:pos + cnt]
                if chunk and buf >= 0x10000:
                    wb.uc.mem_write(buf, chunk)
                    if wb._record_boundaries and len(chunk) <= 4096:
                        ow.append({"argIndex": 1, "offset": 0, "hex": chunk.hex()})
                wb._fds[fd] = (data, pos + len(chunk))
                return len(chunk)
            res = wb.vfs.read(fd, cnt)
            if isinstance(res, int):
                return res
            if res and buf >= 0x10000:
                wb.uc.mem_write(buf, res)
                if wb._record_boundaries and len(res) <= 4096:
                    ow.append({"argIndex": 1, "offset": 0, "hex": res.hex()})
            return len(res)

        @reg(64)  # write(fd, buf, count)
        def sc_write(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            fd, buf, cnt = _s32(a[0]), a[1], min(int(a[2]), 1048576)
            data = bytes(wb.uc.mem_read(buf, cnt)) if (buf >= 0x10000 and cnt > 0) else b""
            return wb.vfs.write(fd, data)

        @reg(65)  # readv(fd, iov, iovcnt)
        def sc_readv(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            fd, iov, iovcnt = _s32(a[0]), a[1], min(max(0, _s32(a[2])), 64)
            total = 0
            for i in range(iovcnt):
                base, length = struct.unpack("<QQ", bytes(wb.uc.mem_read(iov + i * 16, 16)))
                res = wb.vfs.read(fd, length)
                if isinstance(res, int):
                    return res if total == 0 else total
                if res and base >= 0x10000:
                    wb.uc.mem_write(base, res)
                total += len(res)
                if len(res) < length:
                    break
            return total

        @reg(66)  # writev(fd, iov, iovcnt)
        def sc_writev(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            fd, iov, iovcnt = _s32(a[0]), a[1], min(max(0, _s32(a[2])), 64)
            total = 0
            for i in range(iovcnt):
                base, length = struct.unpack("<QQ", bytes(wb.uc.mem_read(iov + i * 16, 16)))
                length = min(length, 262144)
                chunk = bytes(wb.uc.mem_read(base, length)) if (base >= 0x10000 and length > 0) else b""
                wr = wb.vfs.write(fd, chunk)
                if wr < 0:
                    return wr if total == 0 else total
                total += wr
            return total

        @reg(67)  # pread64(fd, buf, count, offset)
        def sc_pread64(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], ow: list[dict[str, Any]]) -> int:
            res = wb.vfs.pread(_s32(a[0]), int(a[2]), _s64(a[3]))
            if isinstance(res, int):
                return res
            if res and a[1] >= 0x10000:
                wb.uc.mem_write(a[1], res)
                if wb._record_boundaries and len(res) <= 4096:
                    ow.append({"argIndex": 1, "offset": 0, "hex": res.hex()})
            return len(res)

        @reg(68)  # pwrite64(fd, buf, count, offset)
        def sc_pwrite64(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            fd, buf, cnt, off = _s32(a[0]), a[1], min(int(a[2]), 1048576), _s64(a[3])
            vfd = wb.vfs.get_fd(fd)
            if vfd is None:
                return -EBADF
            saved_pos = vfd.pos
            vfd.pos = max(0, off)
            data = bytes(wb.uc.mem_read(buf, cnt)) if (buf >= 0x10000 and cnt > 0) else b""
            rv = wb.vfs.write(fd, data)
            vfd.pos = saved_pos
            return rv

        @reg(78)  # readlinkat(dirfd, pathname, buf, bufsiz)
        def sc_readlinkat(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], ow: list[dict[str, Any]]) -> int:
            dirfd = _s32(a[0])
            path = wb.read_cstr(a[1]).decode("utf-8", "replace")
            d["path"] = path
            res = wb.vfs.readlink(path, dirfd=dirfd)
            if isinstance(res, int):
                return res
            raw = res.encode("utf-8")[:max(0, int(a[3]))]
            if a[2] >= 0x10000 and raw:
                wb.uc.mem_write(a[2], raw)
                if wb._record_boundaries:
                    ow.append({"argIndex": 2, "offset": 0, "hex": raw.hex()})
            return len(raw)

        @reg(79)  # newfstatat(dirfd, pathname, statbuf, flags)
        def sc_newfstatat(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            dirfd = _s32(a[0])
            path = wb.read_cstr(a[1]).decode("utf-8", "replace")
            d["path"] = path
            st = wb.vfs.stat(path, dirfd=dirfd)
            if st is None:
                return -ENOENT
            if a[2] >= 0x10000:
                blob = pack_linux_arm64_stat(**st, mtime_sec=wb.fixed_time_sec)
                wb.uc.mem_write(a[2], blob)
            return 0

        @reg(80)  # fstat(fd, statbuf)
        def sc_fstat(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            st = wb.vfs.fstat(_s32(a[0]))
            if st is None:
                return -EBADF
            if a[1] >= 0x10000:
                blob = pack_linux_arm64_stat(**st, mtime_sec=wb.fixed_time_sec)
                wb.uc.mem_write(a[1], blob)
            return 0

        @reg(291)  # statx(dirfd, path, flags, mask, statxbuf)
        def sc_statx(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            dirfd = _s32(a[0])
            path = wb.read_cstr(a[1]).decode("utf-8", "replace")
            d["path"] = path
            st = wb.vfs.stat(path, dirfd=dirfd) if path else wb.vfs.fstat(dirfd)
            if st is None:
                return -ENOENT
            buf = a[4]
            if buf >= 0x10000:
                raw = bytearray(256)
                struct.pack_into("<I", raw, 0, 0x07FF)  # stx_mask
                struct.pack_into("<I", raw, 4, 4096)    # stx_blksize
                struct.pack_into("<I", raw, 16, 1)      # stx_nlink
                struct.pack_into("<II", raw, 20, st["uid"], st["gid"])
                struct.pack_into("<H", raw, 28, st["mode"] & 0xFFFF)
                struct.pack_into("<QQQ", raw, 32, st["ino"], st["size"], (st["size"] + 511) // 512)
                wb.uc.mem_write(buf, bytes(raw))
            return 0

        # --- Memory Management ---
        @reg(214)  # brk(addr)
        def sc_brk(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            req = a[0]
            if req == 0:
                return wb._heap_cursor
            if req > wb._heap_cursor:
                try:
                    wb.malloc(req - wb._heap_cursor)
                except MemoryError:
                    return wb._heap_cursor
            return wb._heap_cursor

        @reg(222)  # mmap(addr, len, prot, flags, fd, off)
        def sc_mmap(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            hint, length, prot, _flags, fd, offset = a[0], int(a[1]), int(a[2]), int(a[3]), _s32(a[4]), int(a[5])
            try:
                ptr = wb.mmap_alloc(max(4096, length), prot=prot, hint=hint)
            except MemoryError:
                return _ENOMEM
            if fd >= 0:
                data = wb.vfs.pread(fd, length, offset)
                if isinstance(data, bytes) and data:
                    wb.uc.mem_write(ptr, data)
            return ptr

        @reg(215)  # munmap(addr, len)
        def sc_munmap(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            wb.mmap_free(a[0], int(a[1]), reason="svc_munmap")
            return 0

        @reg(216)  # mremap(old_addr, old_sz, new_sz, flags)
        def sc_mremap(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            old_addr, old_sz, new_sz = a[0], int(a[1]), int(a[2])
            if new_sz <= old_sz:
                return old_addr
            try:
                new_p = wb.mmap_alloc(new_sz, prot=7)
            except MemoryError:
                return _ENOMEM
            if old_addr >= 0x10000 and old_sz > 0:
                try:
                    wb.uc.mem_write(new_p, bytes(wb.uc.mem_read(old_addr, old_sz)))
                except Exception:
                    pass
                wb.mmap_free(old_addr, old_sz, reason="svc_mremap")
            return new_p

        @reg(226)  # mprotect(addr, len, prot)
        def sc_mprotect(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            addr, sz, prot = a[0], int(a[1]), int(a[2])
            if addr >= 0x10000 and sz > 0:
                lo = addr & ~0xFFF
                hi = (addr + sz + 0xFFF) & ~0xFFF
                try:
                    wb.uc.mem_protect(lo, hi - lo, UC_PROT_ALL if (prot & 4) else (prot & 7 or UC_PROT_ALL))
                    if prot & 4:
                        wb.uc.ctl_remove_cache(lo, hi)
                except Exception:
                    pass
            return 0

        @reg(233)  # madvise
        def sc_madvise(_wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            return 0

        @reg(279)  # memfd_create(name, flags)
        def sc_memfd_create(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            nm = wb.read_cstr(a[0], 128).decode("utf-8", "replace") if a[0] >= 0x10000 else "memfd"
            d["name"] = nm
            return wb.vfs.open(f"/tmp/.memfd_{nm}", flags=0x42)

        # --- Time & Random ---
        @reg(101)  # nanosleep
        @reg(115)  # clock_nanosleep
        def sc_sleep(_wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            return 0

        @reg(113)  # clock_gettime(clk_id, tp)
        def sc_clock_gettime(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], ow: list[dict[str, Any]]) -> int:
            if a[1] >= 0x10000:
                ts_bytes = struct.pack("<QQ", wb.fixed_time_sec, 123456000)
                wb.uc.mem_write(a[1], ts_bytes)
                if wb._record_boundaries:
                    ow.append({"argIndex": 1, "offset": 0, "hex": ts_bytes.hex()})
            return 0

        @reg(114)  # clock_getres(clk_id, res)
        def sc_clock_getres(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            if a[1] >= 0x10000:
                wb.uc.mem_write(a[1], struct.pack("<QQ", 0, 1))
            return 0

        @reg(169)  # gettimeofday(tv, tz)
        def sc_gettimeofday(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], ow: list[dict[str, Any]]) -> int:
            if a[0] >= 0x10000:
                tv_bytes = struct.pack("<QQ", wb.fixed_time_sec, 123456)
                wb.uc.mem_write(a[0], tv_bytes)
                if wb._record_boundaries:
                    ow.append({"argIndex": 0, "offset": 0, "hex": tv_bytes.hex()})
            return 0

        @reg(278)  # getrandom(buf, buflen, flags)
        def sc_getrandom(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], ow: list[dict[str, Any]]) -> int:
            buf, buflen = a[0], min(int(a[1]), 65536)
            if buf >= 0x10000 and buflen > 0:
                rnd = wb.vfs.prng.read_bytes(buflen)
                wb.uc.mem_write(buf, rnd)
                if wb._record_boundaries and buflen <= 4096:
                    ow.append({"argIndex": 0, "offset": 0, "hex": rnd.hex()})
                return len(rnd)
            return 0

        # --- Process / Thread / Signals / System Info ---
        @reg(93)  # exit (thread exit in multi-threaded mode)
        def sc_exit_thread(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            d["exitCode"] = _s32(a[0])
            pm = getattr(wb, "pthreads", None)
            if pm is not None and pm._py_active:
                pm._sched_exit(a[0])
            wb.uc.emu_stop()
            return 0

        @reg(94)  # exit_group
        def sc_exit(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            d["exitCode"] = _s32(a[0])
            wb.uc.emu_stop()
            return 0

        @reg(96)  # set_tid_address
        def sc_set_tid_address(wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            pm = getattr(wb, "pthreads", None)
            if pm is not None and pm.is_multithreaded_active():
                return pm.current_tid()
            return wb.vfs.pid

        @reg(98)  # futex
        def sc_futex(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            pm = getattr(wb, "pthreads", None)
            if pm is not None and pm._py_active:
                pc_now = int(wb.uc.reg_read(A.UC_ARM64_REG_PC))
                return pm.python_futex(a[0], int(a[1]), int(a[2]), pc_now)
            return 0

        @reg(124)  # sched_yield
        def sc_sched_yield(wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            pm = getattr(wb, "pthreads", None)
            if pm is not None and pm._py_active:
                pc_now = int(wb.uc.reg_read(A.UC_ARM64_REG_PC))
                pm._sched_yield(pc_now)
                wb.uc.emu_stop()
            return 0

        @reg(99)  # set_robust_list
        @reg(117)  # ptrace
        @reg(122)  # sched_setaffinity
        @reg(129)  # kill
        @reg(130)  # tkill
        @reg(131)  # tgkill
        @reg(132)  # sigaltstack
        @reg(134)  # rt_sigaction
        @reg(135)  # rt_sigprocmask
        @reg(167)  # prctl
        def sc_zero(_wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            return 0

        @reg(123)  # sched_getaffinity(pid, cpusetsize, mask)
        def sc_sched_getaffinity(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            sz, mask_p = int(a[1]), a[2]
            if mask_p >= 0x10000 and sz >= 8:
                wb.uc.mem_write(mask_p, struct.pack("<Q", 0xFF))
                return 8
            return 0

        @reg(160)  # uname(buf)
        def sc_uname(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            if a[0] >= 0x10000:
                ub = (
                    b"Linux".ljust(65, b"\x00")
                    + b"localhost".ljust(65, b"\x00")
                    + b"6.1.75-android14-11".ljust(65, b"\x00")
                    + b"#1 SMP PREEMPT".ljust(65, b"\x00")
                    + b"aarch64".ljust(65, b"\x00")
                    + b"(none)".ljust(65, b"\x00")
                )
                wb.uc.mem_write(a[0], ub)
            return 0

        @reg(163)  # getrlimit
        @reg(261)  # prlimit64
        def sc_prlimit64(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            old_lim = a[3] if len(a) > 3 else 0
            if old_lim >= 0x10000:
                wb.uc.mem_write(old_lim, struct.pack("<QQ", 8 * 1024 * 1024, 64 * 1024 * 1024))
            return 0

        @reg(166)  # umask
        def sc_umask(_wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            return 0o022

        @reg(172)  # getpid
        def sc_getpid(wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            return wb.vfs.pid

        @reg(178)  # gettid
        def sc_gettid(wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            pm = getattr(wb, "pthreads", None)
            if pm is not None and pm.is_multithreaded_active():
                return pm.current_tid()
            return wb.vfs.pid

        @reg(173)  # getppid
        def sc_getppid(wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            return wb.vfs.ppid

        @reg(174)  # getuid
        @reg(175)  # geteuid
        def sc_getuid(wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            return wb.vfs.uid

        @reg(176)  # getgid
        @reg(177)  # getegid
        def sc_getgid(wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            return wb.vfs.gid

        @reg(179)  # sysinfo(info)
        def sc_sysinfo(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            if a[0] >= 0x10000:
                raw = bytearray(112)
                struct.pack_into("<q3Q6QHH", raw, 0, 86400, 1000, 1000, 1000, 8 * 1024**3, 4 * 1024**3, 0, 0, 0, 0, 128, 0)
                struct.pack_into("<I", raw, 104, 1)  # mem_unit
                wb.uc.mem_write(a[0], bytes(raw))
            return 0

        @reg(198)  # socket
        def sc_socket(wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            return wb.vfs.open("/dev/null", flags=2)

        @reg(200)  # bind
        @reg(203)  # connect
        @reg(208)  # setsockopt
        @reg(209)  # getsockopt
        @reg(210)  # shutdown
        def sc_net_noop(_wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> int:
            return 0


__all__ = ["LinuxSyscallDispatcher", "SyscallHandler"]
