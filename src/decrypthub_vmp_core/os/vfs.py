"""Programmable Virtual File System (`VirtualFS`) for offline & hybrid ARM64 emulation.

Features:
- Mount host directories (`mount_dir`), static files (`mount_file`), dynamic byte generators
  (`mount_dynamic`), and streaming pseudo-devices (`mount_stream`).
- Built-in dynamic `/proc/self/maps` (generated from actual emulator mappings with zero
  Frida/Zygisk/memfd artifacts), `/proc/self/status` (configurable `TracerPid`),
  `/proc/self/cmdline`, `/proc/cpuinfo`, `/system/build.prop`, and deterministic seeded
  `/dev/urandom` & `/dev/random`.
- Full virtual FD table supporting `open`/`openat`, `read`, `pread64`, `write`, `lseek`,
  `stat`/`fstat`/`newfstatat`, `close`, `readlinkat`, `faccessat`, and `getdents64`.
"""
from __future__ import annotations

import hashlib
import os
import posixpath
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    from ..emu_workbench import Arm64EmuWorkbench

ENOENT = 2
EBADF = 9
EACCES = 13
ENOTDIR = 20
EISDIR = 21
EINVAL = 22

S_IFDIR = 0o040000
S_IFCHR = 0o020000
S_IFREG = 0o100000
S_IFLNK = 0o120000

DT_UNKNOWN = 0
DT_CHR = 2
DT_DIR = 4
DT_REG = 8
DT_LNK = 10

AT_FDCWD = -100


class DeterministicPrng:
    """Reproducible SHA-256 CTR byte stream for `/dev/urandom`, `/dev/random`, and `getrandom`."""

    def __init__(self, seed: int = 20261231) -> None:
        self.seed = int(seed)
        self.counter = 0
        self._buf = b""

    def read_bytes(self, n: int) -> bytes:
        n = max(0, min(int(n), 1048576))
        if n == 0:
            return b""
        out = bytearray()
        if self._buf:
            take = min(n, len(self._buf))
            out.extend(self._buf[:take])
            self._buf = self._buf[take:]
        while len(out) < n:
            blk = hashlib.sha256(struct.pack("<QQ", self.seed & 0xFFFFFFFFFFFFFFFF, self.counter)).digest()
            self.counter += 1
            need = n - len(out)
            if need >= len(blk):
                out.extend(blk)
            else:
                out.extend(blk[:need])
                self._buf = blk[need:]
        return bytes(out)

    def snapshot(self) -> tuple[int, int, bytes]:
        return (self.seed, self.counter, self._buf)

    def restore(self, state: tuple[int, int, bytes]) -> None:
        self.seed, self.counter, self._buf = state


@dataclass
class VirtualFD:
    fd: int
    path: str
    flags: int = 0
    pos: int = 0
    data: bytes = b""
    stream_fn: Callable[[int], bytes] | None = None
    is_dir: bool = False
    is_chr: bool = False
    dir_entries: list[tuple[str, int]] = field(default_factory=list)
    dir_cursor: int = 0
    writable: bool = False
    write_buf: bytearray | None = None
    closed: bool = False


def pack_linux_arm64_stat(
    *,
    size: int,
    mode: int = S_IFREG | 0o644,
    ino: int = 1001,
    uid: int = 10123,
    gid: int = 10123,
    mtime_sec: int = 1798300000,
) -> bytes:
    """Pack a Linux AArch64 `struct stat` (128 bytes, asm-generic/stat.h layout)."""
    # st_dev(Q), st_ino(Q), st_mode(I), st_nlink(I), st_uid(I), st_gid(I),
    # st_rdev(Q), __pad1(Q), st_size(q), st_blksize(i), __pad2(i), st_blocks(q),
    # st_atime(q), st_atime_nsec(q), st_mtime(q), st_mtime_nsec(q),
    # st_ctime(q), st_ctime_nsec(q), __unused4(I), __unused5(I)
    blocks = (max(0, size) + 511) // 512
    return struct.pack(
        "<QQIIIIQQqiiqqqqqqqII",
        1,              # st_dev
        ino & 0xFFFFFFFFFFFFFFFF,
        mode & 0xFFFFFFFF,
        2 if (mode & S_IFDIR) == S_IFDIR else 1,  # st_nlink
        uid & 0xFFFFFFFF,
        gid & 0xFFFFFFFF,
        0,              # st_rdev
        0,              # __pad1
        max(0, size),   # st_size
        4096,           # st_blksize
        0,              # __pad2
        blocks,         # st_blocks
        mtime_sec, 0,   # atime
        mtime_sec, 0,   # mtime
        mtime_sec, 0,   # ctime
        0, 0,           # unused
    )


def pack_darwin_stat64(
    *,
    size: int,
    mode: int = S_IFREG | 0o644,
    ino: int = 1001,
    uid: int = 501,
    gid: int = 501,
    mtime_sec: int = 1798300000,
) -> bytes:
    """Pack a Darwin ARM64 `struct stat64` (144 bytes, sys/stat.h layout)."""
    # st_dev(i), st_mode(H), st_nlink(H), st_ino(Q), st_uid(I), st_gid(I), st_rdev(i), pad(4x),
    # atimespec(qq), mtimespec(qq), ctimespec(qq), birthtimespec(qq),
    # st_size(q), st_blocks(q), st_blksize(i), st_flags(I), st_gen(I), st_lspare(i), st_qspare(qq)
    blocks = (max(0, size) + 511) // 512
    return struct.pack(
        "<iHHQIIi4xqqqqqqqqqqiIIiqq",
        1,
        mode & 0xFFFF,
        2 if (mode & S_IFDIR) == S_IFDIR else 1,
        ino & 0xFFFFFFFFFFFFFFFF,
        uid & 0xFFFFFFFF,
        gid & 0xFFFFFFFF,
        0,
        mtime_sec, 0,
        mtime_sec, 0,
        mtime_sec, 0,
        mtime_sec, 0,
        max(0, size),
        blocks,
        4096,
        0, 0, 0, 0, 0,
    )


def _normalize_guest_path(path: str, cwd: str = "/") -> str:
    raw = (path or "").replace("\\", "/").strip()
    if not raw:
        return "/"
    if not raw.startswith("/"):
        raw = posixpath.join(cwd or "/", raw)
    norm = posixpath.normpath(raw)
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm


class VirtualFS:
    """Programmable, snapshot-able Virtual File System attached to `Arm64EmuWorkbench`."""

    def __init__(
        self,
        workbench: "Arm64EmuWorkbench | None" = None,
        *,
        pid: int = 12345,
        ppid: int = 1,
        uid: int = 10123,
        gid: int = 10123,
        proc_name: str = "vmp_emu",
        cmdline: str = "com.example.app",
        random_seed: int = 20261231,
    ) -> None:
        self._wb = workbench
        self.pid = int(pid)
        self.ppid = int(ppid)
        self.uid = int(uid)
        self.gid = int(gid)
        self.proc_name = proc_name
        self.cmdline = cmdline
        self.cwd = "/"
        self.prng = DeterministicPrng(random_seed)

        self._static_files: dict[str, bytes] = {}
        self._dynamic_files: dict[str, Callable[[], bytes]] = {}
        self._stream_files: dict[str, Callable[[int], bytes]] = {}
        self._dir_mounts: dict[str, Path] = {}
        self._symlinks: dict[str, str | Callable[[], str]] = {}

        self._fds: dict[int, VirtualFD] = {}
        self._next_fd: int = 32
        self.stdout_log = bytearray()
        self.stderr_log = bytearray()
        self._init_std_fds()
        self._register_builtin_proc_and_dev()

    def _init_std_fds(self) -> None:
        self._fds[0] = VirtualFD(fd=0, path="/dev/stdin", is_chr=True, data=b"")
        self._fds[1] = VirtualFD(fd=1, path="/dev/stdout", is_chr=True, writable=True, write_buf=self.stdout_log)
        self._fds[2] = VirtualFD(fd=2, path="/dev/stderr", is_chr=True, writable=True, write_buf=self.stderr_log)

    def _register_builtin_proc_and_dev(self) -> None:
        self.mount_dynamic("/proc/self/maps", self._gen_proc_maps)
        self.mount_dynamic("/proc/self/status", self._gen_proc_status)
        self.mount_dynamic("/proc/self/cmdline", self._gen_proc_cmdline)
        self.mount_dynamic("/proc/self/stat", self._gen_proc_stat)
        self.mount_dynamic("/proc/cpuinfo", self._gen_cpuinfo)
        self.mount_dynamic("/system/build.prop", self._gen_build_prop)

        self.mount_stream("/dev/urandom", self.prng.read_bytes)
        self.mount_stream("/dev/random", self.prng.read_bytes)
        self.mount_stream("/dev/zero", lambda n: b"\x00" * max(0, min(n, 1048576)))
        self.mount_stream("/dev/null", lambda _n: b"")

        self.mount_symlink("/proc/self/exe", self._gen_proc_exe)

    # ------------------------------------------------------------------
    # Built-in dynamic file generators
    # ------------------------------------------------------------------
    def _gen_proc_maps(self) -> bytes:
        """Dynamically synthesize clean `/proc/self/maps` directly from emulator mappings."""
        lines: list[str] = []
        wb = self._wb
        if wb is not None:
            imgs: list[tuple[Any, int]] = []
            if wb.img is not None:
                imgs.append((wb.img, wb.image_slide))
            imgs.extend(getattr(wb, "extra_images", ()))
            for img_obj, slide in imgs:
                pname = Path(img_obj.path).name if getattr(img_obj, "path", None) else "target.so"
                guest_so = f"/data/app/lib/arm64/{pname}"
                for seg in img_obj.segments:
                    if seg.memsz <= 0 or seg.name == "__PAGEZERO":
                        continue
                    lo = (seg.vaddr + slide) & ~0xFFF
                    hi = (seg.vaddr + seg.memsz + slide + 0xFFF) & ~0xFFF
                    perms = (
                        ("r" if seg.readable else "-")
                        + ("w" if seg.writable else "-")
                        + ("x" if seg.executable else "-")
                        + "p"
                    )
                    lines.append(f"{lo:012x}-{hi:012x} {perms} {seg.fileoff:08x} fd:00 1001  {guest_so}")
            mmap_regions = getattr(wb, "_mmap_regions", {})
            for va, sz in sorted(mmap_regions.items()):
                lines.append(f"{va:012x}-{va + sz:012x} rw-p 00000000 00:00 0          [anon:libc_malloc]")
            heap_info = wb.memory_map_summary()
            h_base = int(heap_info["heapBase"], 16)
            h_end = h_base + int(heap_info["heapSize"])
            s_base = int(heap_info["stackBase"], 16)
            s_top = int(heap_info["stackTop"], 16)
            lines.append(f"{h_base:012x}-{h_end:012x} rw-p 00000000 00:00 0          [heap]")
            lines.append(f"{s_base:012x}-{s_top:012x} rw-p 00000000 00:00 0          [stack]")
        else:
            lines.append("000100000000-000100010000 r-xp 00000000 fd:00 1001  /data/app/lib/arm64/target.so")
            lines.append("000400000000-000410000000 rw-p 00000000 00:00 0     [heap]")
            lines.append("000700000000-000700200000 rw-p 00000000 00:00 0     [stack]")
        return ("\n".join(lines) + "\n").encode("utf-8")

    def _gen_proc_status(self) -> bytes:
        tpid = int(getattr(self._wb, "tracer_pid", 0)) if self._wb is not None else 0
        return (
            f"Name:\t{self.proc_name}\n"
            f"State:\tR (running)\n"
            f"Tgid:\t{self.pid}\n"
            f"Pid:\t{self.pid}\n"
            f"PPid:\t{self.ppid}\n"
            f"TracerPid:\t{tpid}\n"
            f"Uid:\t{self.uid}\t{self.uid}\t{self.uid}\t{self.uid}\n"
            f"Gid:\t{self.gid}\t{self.gid}\t{self.gid}\t{self.gid}\n"
            f"Threads:\t1\n"
        ).encode("utf-8")

    def _gen_proc_cmdline(self) -> bytes:
        return self.cmdline.encode("utf-8") + b"\x00"

    def _gen_proc_stat(self) -> bytes:
        return f"{self.pid} ({self.proc_name}) R {self.ppid} {self.pid} {self.pid} 0 -1 4194304 0 0 0 0 1 1 0 0 20 0 1 0 100 0 0\n".encode("utf-8")

    def _gen_cpuinfo(self) -> bytes:
        return (
            "processor\t: 0\n"
            "BogoMIPS\t: 49.15\n"
            "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid asimdrdm lrcpc dcpop asimddp\n"
            "CPU implementer\t: 0x41\n"
            "CPU architecture: 8\n"
            "CPU variant\t: 0x1\n"
            "CPU part\t: 0xd46\n"
            "CPU revision\t: 0\n"
            "Hardware\t: Google Tensor G3\n"
        ).encode("utf-8")

    def _gen_build_prop(self) -> bytes:
        props = getattr(self._wb, "android_properties", None) if self._wb is not None else None
        if props is not None and hasattr(props, "as_build_prop"):
            return props.as_build_prop()
        return (
            "ro.build.version.sdk=34\n"
            "ro.build.version.release=14\n"
            "ro.product.model=Pixel 8\n"
            "ro.product.brand=google\n"
            "ro.product.cpu.abi=arm64-v8a\n"
            "ro.debuggable=0\n"
            "ro.secure=1\n"
            "ro.build.tags=release-keys\n"
        ).encode("utf-8")

    def _gen_proc_exe(self) -> str:
        if self._wb is not None and self._wb.img is not None:
            return f"/data/app/lib/arm64/{Path(self._wb.img.path).name}"
        return "/system/bin/app_process64"

    # ------------------------------------------------------------------
    # Mounting API
    # ------------------------------------------------------------------
    def mount_file(self, guest_path: str, data: bytes | str) -> None:
        gp = _normalize_guest_path(guest_path)
        self._static_files[gp] = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        self._dynamic_files.pop(gp, None)
        self._stream_files.pop(gp, None)

    def mount_dynamic(self, guest_path: str, fn: Callable[[], bytes]) -> None:
        gp = _normalize_guest_path(guest_path)
        self._dynamic_files[gp] = fn
        self._static_files.pop(gp, None)
        self._stream_files.pop(gp, None)

    def mount_stream(self, guest_path: str, fn: Callable[[int], bytes]) -> None:
        gp = _normalize_guest_path(guest_path)
        self._stream_files[gp] = fn
        self._static_files.pop(gp, None)
        self._dynamic_files.pop(gp, None)

    def mount_dir(self, guest_prefix: str, host_dir: str | Path) -> None:
        gp = _normalize_guest_path(guest_prefix)
        self._dir_mounts[gp] = Path(host_dir).expanduser().resolve()

    def mount_symlink(self, guest_path: str, target: str | Callable[[], str]) -> None:
        gp = _normalize_guest_path(guest_path)
        self._symlinks[gp] = target

    def list_static_files(self) -> dict[str, bytes]:
        return dict(self._static_files)

    # ------------------------------------------------------------------
    # Path Resolution
    # ------------------------------------------------------------------
    def _alias_proc_pid(self, norm: str) -> str:
        prefix = f"/proc/{self.pid}/"
        if norm.startswith(prefix):
            return "/proc/self/" + norm[len(prefix):]
        return norm

    def resolve_path(self, path: str, dirfd: int = AT_FDCWD) -> str:
        raw = (path or "").replace("\\", "/")
        if raw.startswith("/"):
            return self._alias_proc_pid(_normalize_guest_path(raw))
        base = self.cwd
        if dirfd != AT_FDCWD and dirfd in self._fds:
            base = self._fds[dirfd].path
        return self._alias_proc_pid(_normalize_guest_path(raw, base))

    def _resolve_host_mount(self, norm: str) -> Path | None:
        # Longest-prefix match among mounted host directories
        best_prefix: str | None = None
        best_root: Path | None = None
        for prefix, root in self._dir_mounts.items():
            if norm == prefix or (prefix == "/" and norm.startswith("/")) or norm.startswith(prefix.rstrip("/") + "/"):
                if best_prefix is None or len(prefix) > len(best_prefix):
                    best_prefix = prefix
                    best_root = root
        if best_prefix is None or best_root is None:
            return None
        rel = norm[len(best_prefix):].lstrip("/")
        cand = (best_root / rel).resolve()
        if not cand.is_relative_to(best_root):
            return None
        return cand

    def _virtual_dir_children(self, norm: str) -> list[tuple[str, int]]:
        entries: dict[str, int] = {}
        pref = norm.rstrip("/") + "/"
        if norm == "/proc/self/fd":
            for fd_num in sorted(self._fds):
                if not self._fds[fd_num].closed:
                    entries[str(fd_num)] = DT_LNK
        for src_map, dtype in (
            (self._static_files, DT_REG),
            (self._dynamic_files, DT_REG),
            (self._stream_files, DT_CHR),
            (self._symlinks, DT_LNK),
        ):
            for gp in src_map:
                if gp.startswith(pref):
                    rest = gp[len(pref):]
                    if "/" in rest:
                        entries.setdefault(rest.split("/", 1)[0], DT_DIR)
                    elif rest:
                        entries[rest] = dtype
        host_p = self._resolve_host_mount(norm)
        if host_p is not None and host_p.is_dir():
            try:
                for child in sorted(host_p.iterdir(), key=lambda p: p.name):
                    entries[child.name] = DT_DIR if child.is_dir() else DT_REG
            except OSError:
                pass
        if not entries and norm not in {"/", "/proc", "/proc/self", "/proc/self/fd", "/dev", "/system"}:
            return []
        out = [(".", DT_DIR), ("..", DT_DIR)]
        out.extend(sorted(entries.items()))
        return out

    def _read_virtual_content(self, norm: str) -> tuple[str, Any] | None:
        if norm in self._stream_files:
            return ("stream", self._stream_files[norm])
        if norm in self._dynamic_files:
            out = self._dynamic_files[norm]()
            return ("file", out.encode("utf-8") if isinstance(out, str) else bytes(out))
        if norm in self._static_files:
            return ("file", self._static_files[norm])
        host_p = self._resolve_host_mount(norm)
        if host_p is not None:
            if host_p.is_file():
                return ("file", host_p.read_bytes())
            if host_p.is_dir():
                return ("dir", self._virtual_dir_children(norm))
        dir_entries = self._virtual_dir_children(norm)
        if dir_entries:
            return ("dir", dir_entries)
        return None

    # ------------------------------------------------------------------
    # POSIX File Operations
    # ------------------------------------------------------------------
    def open(self, path: str, flags: int = 0, dirfd: int = AT_FDCWD) -> int:
        norm = self.resolve_path(path, dirfd=dirfd)
        resolved = self._read_virtual_content(norm)
        # Handle O_CREAT (0x40 on Linux / 0x200 on Darwin) for in-memory writable files
        is_create = bool(flags & (0x40 | 0x200))
        is_write = bool((flags & 0x3) in (1, 2))
        if resolved is None:
            if is_create or is_write:
                self._static_files[norm] = b""
                resolved = ("file", b"")
            else:
                return -ENOENT
        kind, payload = resolved
        fd = self._next_fd
        self._next_fd += 1
        if kind == "stream":
            vfd = VirtualFD(fd=fd, path=norm, flags=flags, stream_fn=payload, is_chr=True, writable=(norm == "/dev/null"))
        elif kind == "dir":
            vfd = VirtualFD(fd=fd, path=norm, flags=flags, is_dir=True, dir_entries=list(payload))
        else:
            vfd = VirtualFD(
                fd=fd,
                path=norm,
                flags=flags,
                data=bytes(payload),
                writable=is_write or is_create,
                write_buf=bytearray(payload) if (is_write or is_create) else None,
            )
        self._fds[fd] = vfd
        return fd

    def get_fd(self, fd: int) -> VirtualFD | None:
        vfd = self._fds.get(int(fd))
        if vfd is None or vfd.closed:
            return None
        return vfd

    def read(self, fd: int, count: int) -> bytes | int:
        vfd = self.get_fd(fd)
        if vfd is None:
            return -EBADF
        if vfd.is_dir:
            return -EISDIR
        n = max(0, min(int(count), 1048576))
        if vfd.stream_fn is not None:
            return vfd.stream_fn(n)
        buf = bytes(vfd.write_buf) if vfd.write_buf is not None else vfd.data
        chunk = buf[vfd.pos:vfd.pos + n]
        vfd.pos += len(chunk)
        return chunk

    def pread(self, fd: int, count: int, offset: int) -> bytes | int:
        vfd = self.get_fd(fd)
        if vfd is None:
            return -EBADF
        if vfd.is_dir:
            return -EISDIR
        if offset < 0:
            return -EINVAL
        n = max(0, min(int(count), 1048576))
        if vfd.stream_fn is not None:
            return vfd.stream_fn(n)
        buf = bytes(vfd.write_buf) if vfd.write_buf is not None else vfd.data
        return buf[offset:offset + n]

    def write(self, fd: int, data: bytes) -> int:
        vfd = self.get_fd(fd)
        if vfd is None:
            return -EBADF
        if vfd.path == "/dev/null":
            return len(data)
        if not vfd.writable:
            return -EACCES
        if vfd.write_buf is None:
            vfd.write_buf = bytearray(vfd.data)
        if vfd.fd in (1, 2):
            vfd.write_buf.extend(data)
            return len(data)
        end = vfd.pos + len(data)
        if end > len(vfd.write_buf):
            vfd.write_buf.extend(b"\x00" * (end - len(vfd.write_buf)))
        vfd.write_buf[vfd.pos:end] = data
        vfd.pos = end
        self._static_files[vfd.path] = bytes(vfd.write_buf)
        return len(data)

    def lseek(self, fd: int, offset: int, whence: int) -> int:
        vfd = self.get_fd(fd)
        if vfd is None:
            return -EBADF
        size = len(vfd.write_buf) if vfd.write_buf is not None else len(vfd.data)
        if whence == 0:  # SEEK_SET
            new_pos = offset
        elif whence == 1:  # SEEK_CUR
            new_pos = vfd.pos + offset
        elif whence == 2:  # SEEK_END
            new_pos = size + offset
        else:
            return -EINVAL
        if new_pos < 0:
            return -EINVAL
        vfd.pos = new_pos
        return new_pos

    def close(self, fd: int) -> int:
        if fd in (0, 1, 2):
            return 0
        vfd = self._fds.pop(int(fd), None)
        if vfd is None:
            return -EBADF
        vfd.closed = True
        return 0

    def dup(self, oldfd: int, newfd: int | None = None) -> int:
        vfd = self.get_fd(oldfd)
        if vfd is None:
            return -EBADF
        if newfd is None:
            fd = self._next_fd
            self._next_fd += 1
        else:
            fd = int(newfd)
            if fd >= self._next_fd:
                self._next_fd = fd + 1
        self._fds[fd] = VirtualFD(
            fd=fd,
            path=vfd.path,
            flags=vfd.flags,
            pos=vfd.pos,
            data=vfd.data,
            stream_fn=vfd.stream_fn,
            is_dir=vfd.is_dir,
            is_chr=vfd.is_chr,
            dir_entries=list(vfd.dir_entries),
            dir_cursor=vfd.dir_cursor,
            writable=vfd.writable,
            write_buf=vfd.write_buf,
        )
        return fd

    def stat(self, path: str, dirfd: int = AT_FDCWD) -> dict[str, int] | None:
        norm = self.resolve_path(path, dirfd=dirfd)
        resolved = self._read_virtual_content(norm)
        if resolved is None:
            return None
        kind, payload = resolved
        ino = (hash(norm) & 0x7FFFFFFF) + 1000
        if kind == "dir":
            return {"mode": S_IFDIR | 0o755, "size": 4096, "ino": ino, "uid": self.uid, "gid": self.gid}
        if kind == "stream":
            return {"mode": S_IFCHR | 0o666, "size": 0, "ino": ino, "uid": 0, "gid": 0}
        return {"mode": S_IFREG | 0o644, "size": len(payload), "ino": ino, "uid": self.uid, "gid": self.gid}

    def fstat(self, fd: int) -> dict[str, int] | None:
        vfd = self.get_fd(fd)
        if vfd is None:
            return None
        ino = (hash(vfd.path) & 0x7FFFFFFF) + 1000
        if vfd.is_dir:
            return {"mode": S_IFDIR | 0o755, "size": 4096, "ino": ino, "uid": self.uid, "gid": self.gid}
        if vfd.is_chr:
            return {"mode": S_IFCHR | 0o666, "size": 0, "ino": ino, "uid": 0, "gid": 0}
        sz = len(vfd.write_buf) if vfd.write_buf is not None else len(vfd.data)
        return {"mode": S_IFREG | 0o644, "size": sz, "ino": ino, "uid": self.uid, "gid": self.gid}

    def access(self, path: str, mode: int = 0, dirfd: int = AT_FDCWD) -> int:
        _ = mode
        return 0 if self.stat(path, dirfd=dirfd) is not None else -ENOENT

    def readlink(self, path: str, dirfd: int = AT_FDCWD) -> str | int:
        norm = self.resolve_path(path, dirfd=dirfd)
        if norm in self._symlinks:
            t = self._symlinks[norm]
            return t() if callable(t) else t
        if norm.startswith("/proc/self/fd/"):
            tail = norm[len("/proc/self/fd/"):]
            if tail.isdigit():
                vfd = self.get_fd(int(tail))
                if vfd is not None:
                    return vfd.path
        return -ENOENT

    def getdents64(self, fd: int, max_bytes: int) -> bytes | int:
        """Pack Linux `struct linux_dirent64` records for a directory FD."""
        vfd = self.get_fd(fd)
        if vfd is None:
            return -EBADF
        if not vfd.is_dir:
            return -ENOTDIR
        out = bytearray()
        idx = vfd.dir_cursor
        while idx < len(vfd.dir_entries):
            name, dtype = vfd.dir_entries[idx]
            name_b = name.encode("utf-8") + b"\x00"
            # struct linux_dirent64: d_ino(8) + d_off(8) + d_reclen(2) + d_type(1) + d_name(...)
            raw_len = 19 + len(name_b)
            rec_len = (raw_len + 7) & ~7
            if len(out) + rec_len > max_bytes:
                if not out:
                    return -EINVAL
                break
            ino = ((hash(f"{vfd.path}/{name}") & 0x7FFFFFFF) + 2000)
            hdr = struct.pack("<qqHB", ino, idx + 1, rec_len, dtype & 0xFF)
            out.extend(hdr + name_b + b"\x00" * (rec_len - raw_len))
            idx += 1
        vfd.dir_cursor = idx
        return bytes(out)

    # ------------------------------------------------------------------
    # Snapshot / Restore for Checkpoints
    # ------------------------------------------------------------------
    def snapshot(self) -> dict[str, Any]:
        fd_snaps: dict[int, dict[str, Any]] = {}
        for k, v in self._fds.items():
            if k in (0, 1, 2):
                continue
            fd_snaps[k] = {
                "path": v.path,
                "flags": v.flags,
                "pos": v.pos,
                "data": v.data,
                "stream_fn": v.stream_fn,
                "is_dir": v.is_dir,
                "is_chr": v.is_chr,
                "dir_entries": list(v.dir_entries),
                "dir_cursor": v.dir_cursor,
                "writable": v.writable,
                "write_buf": bytes(v.write_buf) if v.write_buf is not None else None,
            }
        return {
            "cwd": self.cwd,
            "prng": self.prng.snapshot(),
            "static_files": dict(self._static_files),
            "next_fd": self._next_fd,
            "fds": fd_snaps,
        }

    def restore(self, snap: dict[str, Any]) -> None:
        self.cwd = str(snap.get("cwd") or "/")
        if "prng" in snap:
            self.prng.restore(snap["prng"])
        self._static_files = dict(snap.get("static_files") or {})
        self._next_fd = int(snap.get("next_fd", 32))
        self._fds = {}
        self._init_std_fds()
        for k, info in (snap.get("fds") or {}).items():
            wb_b = info["write_buf"]
            self._fds[int(k)] = VirtualFD(
                fd=int(k),
                path=info["path"],
                flags=info["flags"],
                pos=info["pos"],
                data=info["data"],
                stream_fn=info["stream_fn"],
                is_dir=info["is_dir"],
                is_chr=info["is_chr"],
                dir_entries=list(info["dir_entries"]),
                dir_cursor=info["dir_cursor"],
                writable=info["writable"],
                write_buf=bytearray(wb_b) if wb_b is not None else None,
            )


__all__ = [
    "AT_FDCWD",
    "DeterministicPrng",
    "VirtualFD",
    "VirtualFS",
    "pack_darwin_stat64",
    "pack_linux_arm64_stat",
]
