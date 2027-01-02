"""Modular Darwin ARM64 (`svc #0x80`) BSD syscall & Mach trap dispatcher wired to `VirtualFS`."""
from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any, Callable

try:
    from unicorn import UC_PROT_ALL
except ImportError:  # pragma: no cover
    UC_PROT_ALL = 0

from ..vfs import AT_FDCWD, pack_darwin_stat64

if TYPE_CHECKING:
    from ...emu_workbench import Arm64EmuWorkbench

DarwinHandler = Callable[["Arm64EmuWorkbench", list[int], dict[str, Any], list[dict[str, Any]]], tuple[int, bool]]

_ENOENT = 2
_EBADF = 9
_EINVAL = 22
_ENOSYS = 78


def _s32(v: int) -> int:
    u = int(v) & 0xFFFFFFFF
    return u - (1 << 32) if (u & (1 << 31)) else u


def _s64(v: int) -> int:
    u = int(v) & 0xFFFFFFFFFFFFFFFF
    return u - (1 << 64) if (u & (1 << 63)) else u


class DarwinSyscallDispatcher:
    """Extensible Darwin ARM64 BSD syscall (`x16 > 0`) & Mach trap (`x16 < 0`) dispatcher."""

    def __init__(self) -> None:
        self._handlers: dict[int, DarwinHandler] = {}
        self._register_defaults()

    def register(self, nr: int, fn: DarwinHandler | None = None) -> Callable[[DarwinHandler], DarwinHandler] | DarwinHandler:
        def _deco(handler: DarwinHandler) -> DarwinHandler:
            self._handlers[int(nr)] = handler
            return handler
        if fn is not None:
            return _deco(fn)
        return _deco

    def dispatch(
        self,
        wb: "Arm64EmuWorkbench",
        nr: int,
        args: list[int],
        detail: dict[str, Any],
        out_writes: list[dict[str, Any]],
    ) -> tuple[int, bool]:
        """Return `(ret_val, is_error)` where `is_error` sets ARM64 Carry flag on Darwin."""
        # 1. User hot-patch overlay takes top precedence
        overlay = getattr(wb, "patch_overlay", None)
        if overlay is not None:
            handled, rv = overlay.invoke_syscall("darwin", nr, wb, args)
            if handled:
                detail["patchedByOverlay"] = True
                if isinstance(rv, tuple) and len(rv) == 2:
                    return int(rv[0]), bool(rv[1])
                return int(rv or 0), False

        fn = self._handlers.get(int(nr))
        if fn is not None:
            return fn(wb, args, detail, out_writes)

        detail["unhandled"] = True
        return _ENOSYS, True

    def _register_defaults(self) -> None:
        reg = self.register

        # --- Mach Traps (negative x16) ---
        @reg(-10)  # _kernelrpc_mach_vm_allocate_trap(task, addr_ptr, size, flags)
        @reg(-15)  # _kernelrpc_mach_vm_map_trap(task, addr_ptr, size, mask, flags, cur_prot)
        @reg(-36)  # legacy mach_vm_allocate_trap alias
        def mach_vm_alloc(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            d["name"] = "mach_vm_allocate_trap"
            addr_p, sz = a[1], max(4096, int(a[2]))
            ptr = wb.mmap_alloc(sz, prot=7)
            if addr_p >= 0x10000:
                wb.uc.mem_write(addr_p, struct.pack("<Q", ptr))
            return 0, False

        @reg(-12)  # _kernelrpc_mach_vm_deallocate_trap(task, addr, size)
        @reg(-38)  # legacy mach_vm_deallocate_trap alias
        def mach_vm_dealloc(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            d["name"] = "mach_vm_deallocate_trap"
            wb.mmap_free(a[1], int(a[2]), reason="mach_vm_deallocate")
            return 0, False

        @reg(-14)  # _kernelrpc_mach_vm_protect_trap(task, addr, size, set_max, new_prot)
        def mach_vm_protect(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            d["name"] = "mach_vm_protect_trap"
            addr, sz, prot = a[1], int(a[2]), int(a[4])
            if addr >= 0x10000 and sz > 0:
                lo = addr & ~0xFFF
                hi = (addr + sz + 0xFFF) & ~0xFFF
                try:
                    wb.uc.mem_protect(lo, hi - lo, UC_PROT_ALL if (prot & 4) else (prot & 7 or UC_PROT_ALL))
                    if prot & 4:
                        wb.uc.ctl_remove_cache(lo, hi)
                except Exception:
                    pass
            return 0, False

        @reg(-16)  # _kernelrpc_mach_port_allocate_trap(task, right, name_out_ptr)
        def mach_port_alloc(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            d["name"] = "mach_port_allocate_trap"
            if a[2] >= 0x10000:
                wb.uc.mem_write(a[2], struct.pack("<I", 0x2001))
            elif a[1] >= 0x10000:
                wb.uc.mem_write(a[1], struct.pack("<I", 0x2001))
            return 0, False

        @reg(-18)  # _kernelrpc_mach_port_deallocate_trap
        @reg(-19)  # _kernelrpc_mach_port_mod_refs_trap
        @reg(-25)  # _kernelrpc_mach_port_destruct_trap
        def mach_port_noop(_wb: "Arm64EmuWorkbench", _a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            d["name"] = "mach_port_trap"
            return 0, False

        @reg(-24)  # _kernelrpc_mach_port_construct_trap(task, options_ptr, context, name_out_ptr)
        def mach_port_construct(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            d["name"] = "mach_port_construct_trap"
            out_p = a[3] if a[3] >= 0x10000 else a[2]
            if out_p >= 0x10000:
                wb.uc.mem_write(out_p, struct.pack("<I", 0x2002))
            return 0, False

        @reg(-26)  # mach_reply_port
        def mach_reply_port(_wb: "Arm64EmuWorkbench", _a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            d["name"] = "mach_reply_port"
            return 0x1003, False

        @reg(-27)  # thread_self_trap
        def mach_thread_self(_wb: "Arm64EmuWorkbench", _a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            d["name"] = "thread_self_trap"
            return 0x1002, False

        @reg(-28)  # task_self_trap
        def mach_task_self(_wb: "Arm64EmuWorkbench", _a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            d["name"] = "task_self_trap"
            return 0x1001, False

        @reg(-29)  # host_self_trap
        def mach_host_self(_wb: "Arm64EmuWorkbench", _a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            d["name"] = "host_self_trap"
            return 0x1004, False

        @reg(-31)  # mach_msg_trap
        def mach_msg_trap(_wb: "Arm64EmuWorkbench", _a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            d["name"] = "mach_msg_trap"
            return 0, False

        @reg(-89)  # mach_timebase_info_trap(info_ptr)
        def mach_timebase(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            d["name"] = "mach_timebase_info_trap"
            if a[0] >= 0x10000:
                wb.uc.mem_write(a[0], struct.pack("<II", 125, 3))  # Apple Silicon 24MHz timebase
            return 0, False

        # --- BSD Syscalls (positive x16) ---
        @reg(1)  # exit
        def bsd_exit(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            d["exitCode"] = _s32(a[0])
            wb.uc.emu_stop()
            return 0, False

        @reg(3)    # read
        @reg(396)  # read_nocancel
        def bsd_read(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], ow: list[dict[str, Any]]) -> tuple[int, bool]:
            fd, buf, cnt = _s32(a[0]), a[1], int(a[2])
            if fd in wb._fds:
                data, pos = wb._fds[fd]
                chunk = data[pos:pos + cnt]
                if chunk and buf >= 0x10000:
                    wb.uc.mem_write(buf, chunk)
                    if wb._record_boundaries and len(chunk) <= 4096:
                        ow.append({"argIndex": 1, "offset": 0, "hex": chunk.hex()})
                wb._fds[fd] = (data, pos + len(chunk))
                return len(chunk), False
            res = wb.vfs.read(fd, cnt)
            if isinstance(res, int):
                return abs(res), True
            if res and buf >= 0x10000:
                wb.uc.mem_write(buf, res)
                if wb._record_boundaries and len(res) <= 4096:
                    ow.append({"argIndex": 1, "offset": 0, "hex": res.hex()})
            return len(res), False

        @reg(4)    # write
        @reg(397)  # write_nocancel
        def bsd_write(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            fd, buf, cnt = _s32(a[0]), a[1], min(int(a[2]), 1048576)
            data = bytes(wb.uc.mem_read(buf, cnt)) if (buf >= 0x10000 and cnt > 0) else b""
            rv = wb.vfs.write(fd, data)
            return (abs(rv), True) if rv < 0 else (rv, False)

        @reg(5)    # open
        @reg(398)  # open_nocancel
        def bsd_open(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            path = wb.read_cstr(a[0]).decode("utf-8", "replace")
            d["path"] = path
            fd = wb.vfs.open(path, flags=int(a[1]))
            return (abs(fd), True) if fd < 0 else (fd, False)

        @reg(6)    # close
        @reg(399)  # close_nocancel
        def bsd_close(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            fd = _s32(a[0])
            wb._fds.pop(fd, None)
            wb.vfs.close(fd)
            return 0, False

        @reg(20)  # getpid
        def bsd_getpid(wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            return wb.vfs.pid, False

        @reg(24)  # getuid
        @reg(25)  # geteuid
        def bsd_getuid(_wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            return 501, False

        @reg(26)  # ptrace (PT_DENY_ATTACH)
        def bsd_ptrace(_wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            d["request"] = a[0]
            return 0, False

        @reg(33)  # access
        def bsd_access(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            path = wb.read_cstr(a[0]).decode("utf-8", "replace")
            d["path"] = path
            rv = wb.vfs.access(path, int(a[1]))
            return (0, False) if rv == 0 else (_ENOENT, True)

        @reg(37)   # kill
        @reg(46)   # sigaction
        @reg(92)   # fcntl
        @reg(366)  # bsdthread_register
        def bsd_zero(_wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            return 0, False

        @reg(73)  # munmap
        def bsd_munmap(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            wb.mmap_free(a[0], int(a[1]), reason="svc_munmap")
            return 0, False

        @reg(74)  # mprotect
        def bsd_mprotect(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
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
            return 0, False

        @reg(116)  # gettimeofday
        def bsd_gettimeofday(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], ow: list[dict[str, Any]]) -> tuple[int, bool]:
            if a[0] >= 0x10000:
                tv_bytes = struct.pack("<QI", wb.fixed_time_sec, 123456)
                wb.uc.mem_write(a[0], tv_bytes)
                if wb._record_boundaries:
                    ow.append({"argIndex": 0, "offset": 0, "hex": tv_bytes.hex()})
            return 0, False

        @reg(197)  # mmap
        def bsd_mmap(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            ptr = wb.mmap_alloc(max(4096, int(a[1])), prot=int(a[2]), hint=a[0])
            fd = _s32(a[4])
            if fd >= 0:
                data = wb.vfs.pread(fd, int(a[1]), int(a[5]))
                if isinstance(data, bytes) and data:
                    wb.uc.mem_write(ptr, data)
            return ptr, False

        @reg(199)  # lseek
        def bsd_lseek(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            rv = wb.vfs.lseek(_s32(a[0]), _s64(a[1]), _s32(a[2]))
            return (abs(rv), True) if rv < 0 else (rv, False)

        @reg(202)  # sysctl
        def bsd_sysctl(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], ow: list[dict[str, Any]]) -> tuple[int, bool]:
            x0, x1, x2, x3 = a[0], a[1], a[2], a[3]
            if x0 >= 0x10000 and x1 >= 3 and x2 >= 0x10000:
                try:
                    mib = struct.unpack("<3I", bytes(wb.uc.mem_read(x0, 12)))
                    d["mib"] = list(mib)
                    if mib == (1, 14, 1):
                        req_len = struct.unpack("<Q", bytes(wb.uc.mem_read(x3, 8)))[0] if x3 >= 0x10000 else 648
                        buf_len = min(max(64, int(req_len)), 648)
                        kp = bytearray(buf_len)
                        if wb.tracer_pid and buf_len >= 36:
                            struct.pack_into("<I", kp, 32, 0x800)
                        wb.uc.mem_write(x2, bytes(kp))
                        if x3 >= 0x10000:
                            wb.uc.mem_write(x3, struct.pack("<Q", buf_len))
                        if wb._record_boundaries:
                            ow.append({"argIndex": 2, "offset": 0, "hex": bytes(kp).hex()})
                except Exception:
                    return _EINVAL, True
            return 0, False

        @reg(286)  # gettid
        @reg(372)  # thread_selfid
        def bsd_tid(wb: "Arm64EmuWorkbench", _a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            return wb.vfs.pid, False

        @reg(338)  # stat64
        @reg(340)  # lstat64
        def bsd_stat64(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            path = wb.read_cstr(a[0]).decode("utf-8", "replace")
            d["path"] = path
            st = wb.vfs.stat(path)
            if st is None:
                return _ENOENT, True
            if a[1] >= 0x10000:
                wb.uc.mem_write(a[1], pack_darwin_stat64(**st, mtime_sec=wb.fixed_time_sec))
            return 0, False

        @reg(339)  # fstat64
        def bsd_fstat64(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            st = wb.vfs.fstat(_s32(a[0]))
            if st is None:
                return _EBADF, True
            if a[1] >= 0x10000:
                wb.uc.mem_write(a[1], pack_darwin_stat64(**st, mtime_sec=wb.fixed_time_sec))
            return 0, False

        @reg(463)  # openat
        def bsd_openat(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            dirfd = _s32(a[0])
            path = wb.read_cstr(a[1]).decode("utf-8", "replace")
            d["path"] = path
            fd = wb.vfs.open(path, flags=int(a[2]), dirfd=dirfd)
            return (abs(fd), True) if fd < 0 else (fd, False)

        @reg(466)  # faccessat
        def bsd_faccessat(wb: "Arm64EmuWorkbench", a: list[int], d: dict[str, Any], _ow: list[dict[str, Any]]) -> tuple[int, bool]:
            dirfd = _s32(a[0])
            path = wb.read_cstr(a[1]).decode("utf-8", "replace")
            d["path"] = path
            rv = wb.vfs.access(path, int(a[2]), dirfd=dirfd)
            return (0, False) if rv == 0 else (_ENOENT, True)

        @reg(500)  # getentropy(buf, buflen)
        def bsd_getentropy(wb: "Arm64EmuWorkbench", a: list[int], _d: dict[str, Any], ow: list[dict[str, Any]]) -> tuple[int, bool]:
            buf, ln = a[0], min(int(a[1]), 256)
            if buf >= 0x10000 and ln > 0:
                rnd = wb.vfs.prng.read_bytes(ln)
                wb.uc.mem_write(buf, rnd)
                if wb._record_boundaries:
                    ow.append({"argIndex": 0, "offset": 0, "hex": rnd.hex()})
            return 0, False


__all__ = ["DarwinHandler", "DarwinSyscallDispatcher"]
