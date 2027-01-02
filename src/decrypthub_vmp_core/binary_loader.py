"""Unified ELF64 / Mach-O 64-bit ARM64 offline binary loader, PAC stripper & CFString indexer."""
from __future__ import annotations

import bisect
import struct
import threading
import zlib
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
except ImportError:  # pragma: no cover - optional in bare component runtime
    CS_ARCH_ARM64 = CS_MODE_ARM = Cs = None  # type: ignore[assignment]


def _make_arm64_cs():
    if Cs is None:
        raise RuntimeError(
            "ARM64 VMP binary analysis/disassembly requires 'capstone' "
            "(install with: pip install capstone unicorn pyelftools)"
        )
    return Cs(CS_ARCH_ARM64, CS_MODE_ARM)


def strip_arm64_pac(addr: int, *, va_bits: int = 48) -> int:
    """Strip ARM64e PAC / TBI upper tag bits from a 64-bit user-space pointer."""
    val = int(addr) & 0xFFFFFFFFFFFFFFFF
    bits = max(32, min(int(va_bits), 56))
    upper_ones = (1 << (64 - bits)) - 1
    if (val >> bits) == upper_ones:
        return val
    return val & ((1 << bits) - 1)


def decode_arm64_stub_got_va(raw: bytes, stub_va: int) -> int | None:
    """Decode an ARM64/ARM64e PLT / `__stubs` / `__auth_stubs` sequence to its GOT slot VA.

    Supports:
    - ELF `.plt`:            `ADRP x16, #page; LDR x17, [x16, #off]`
    - Mach-O `__stubs`:      `ADRP x16, #page; LDR x16, [x16, #off]`
    - ARM64e `__auth_stubs`: `ADRP x17, #page; ADD x17, x17, #off1; LDR x16, [x17, #off2]; BRAA x16, x17`
    """
    if not raw or len(raw) < 8:
        return None
    w0 = struct.unpack_from("<I", raw, 0)[0]
    # Skip optional ARM64 BTI landing pad (e.g. `bti c` = 0xD503245F in Android NDK .plt)
    if (w0 & 0xFFFFFF3F) == 0xD503241F:
        if len(raw) < 12:
            return None
        raw = raw[4:]
        stub_va += 4
        w0 = struct.unpack_from("<I", raw, 0)[0]
    w1 = struct.unpack_from("<I", raw, 4)[0]
    if (w0 & 0x9F000000) != 0x90000000:
        return None
    base_reg = w0 & 0x1F
    if base_reg not in (16, 17):
        return None
    immlo = (w0 >> 29) & 3
    immhi = (w0 >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= (1 << 21)
    page = (stub_va & ~0xFFF) + (imm << 12)

    # 2-instruction form: ADRP Xb, #page ; LDR Xt, [Xb, #imm12*8]
    if (w1 & 0xFFC00000) == 0xF9400000:
        rn = (w1 >> 5) & 0x1F
        rt = w1 & 0x1F
        if rn == base_reg and rt in (16, 17):
            return page + (((w1 >> 10) & 0xFFF) * 8)

    # 3/4-instruction form (arm64e __auth_stubs): ADRP Xb, #page ; ADD Xb, Xb, #imm12 ; LDR Xt, [Xb, #off]
    if len(raw) >= 12 and (w1 & 0xFF800000) == 0x91000000:
        rn_add = (w1 >> 5) & 0x1F
        rd_add = w1 & 0x1F
        if rn_add == base_reg and rd_add == base_reg:
            sh = (w1 >> 22) & 1
            add_off = ((w1 >> 10) & 0xFFF) << (12 if sh else 0)
            w2 = struct.unpack_from("<I", raw, 8)[0]
            if (w2 & 0xFFC00000) == 0xF9400000:
                rn_ldr = (w2 >> 5) & 0x1F
                rt_ldr = w2 & 0x1F
                if rn_ldr == base_reg and rt_ldr in (16, 17):
                    return page + add_off + (((w2 >> 10) & 0xFFF) * 8)
    return None



_LINUX_ARM64_SYSCALLS: dict[int, str] = {
    17: "getcwd", 23: "dup", 24: "dup3", 25: "fcntl", 29: "ioctl",
    35: "unlinkat", 48: "faccessat", 49: "chdir", 56: "openat", 57: "close",
    59: "pipe2", 61: "getdents64", 62: "lseek", 63: "read", 64: "write",
    65: "readv", 66: "writev", 67: "pread64", 68: "pwrite64",
    78: "readlinkat", 79: "newfstatat", 80: "fstat", 93: "exit", 94: "exit_group",
    96: "set_tid_address", 98: "futex", 101: "nanosleep", 113: "clock_gettime",
    115: "clock_nanosleep", 117: "ptrace", 124: "sched_yield", 129: "kill",
    130: "tkill", 131: "tgkill", 134: "rt_sigaction", 135: "rt_sigprocmask",
    139: "rt_sigreturn", 160: "uname", 167: "prctl", 169: "gettimeofday",
    172: "getpid", 173: "getppid", 174: "getuid", 175: "geteuid", 176: "getgid",
    177: "getegid", 178: "gettid", 179: "sysinfo", 198: "socket", 203: "connect",
    206: "sendto", 207: "recvfrom", 214: "brk", 215: "munmap", 216: "mremap",
    220: "clone", 221: "execve", 222: "mmap", 226: "mprotect", 233: "madvise",
    240: "rt_tgsigqueueinfo", 260: "wait4", 261: "prlimit64", 270: "process_vm_readv",
    271: "process_vm_writev", 278: "getrandom", 279: "memfd_create", 291: "statx",
}

_DARWIN_ARM64_SYSCALLS: dict[int, str] = {
    1: "exit", 3: "read", 4: "write", 5: "open", 6: "close", 20: "getpid",
    24: "getuid", 25: "geteuid", 26: "ptrace", 33: "access", 37: "kill", 46: "sigaction",
    73: "munmap", 74: "mprotect", 92: "fcntl", 116: "gettimeofday", 197: "mmap",
    199: "lseek", 202: "sysctl", 286: "gettid", 338: "stat64", 339: "fstat64", 340: "lstat64",
    366: "bsdthread_register", 372: "thread_selfid", 396: "read_nocancel",
    397: "write_nocancel", 398: "open_nocancel", 399: "close_nocancel",
    463: "openat", 466: "faccessat", 500: "getentropy",
}

_DARWIN_ARM64_MACH_TRAPS: dict[int, str] = {
    -10: "_kernelrpc_mach_vm_allocate_trap",
    -12: "_kernelrpc_mach_vm_deallocate_trap",
    -14: "_kernelrpc_mach_vm_protect_trap",
    -15: "_kernelrpc_mach_vm_map_trap",
    -16: "_kernelrpc_mach_port_allocate_trap",
    -18: "_kernelrpc_mach_port_deallocate_trap",
    -19: "_kernelrpc_mach_port_mod_refs_trap",
    -24: "_kernelrpc_mach_port_construct_trap",
    -25: "_kernelrpc_mach_port_destruct_trap",
    -26: "mach_reply_port",
    -27: "thread_self_trap",
    -28: "task_self_trap",
    -29: "host_self_trap",
    -31: "mach_msg_trap",
    -32: "mach_msg_overwrite_trap",
    -33: "semaphore_signal_trap",
    -34: "semaphore_signal_all_trap",
    -35: "semaphore_signal_thread_trap",
    -36: "semaphore_wait_trap",
    -37: "semaphore_wait_signal_trap",
    -38: "semaphore_timedwait_trap",
    -39: "semaphore_timedwait_signal_trap",
    -43: "mach_generate_activity_id",
    -44: "task_name_for_pid",
    -45: "task_for_pid",
    -46: "pid_for_task",
    -47: "mach_msg2_trap",
    -59: "swtch_pri",
    -60: "swtch",
    -61: "thread_switch",
    -89: "mach_timebase_info_trap",
    -90: "mach_wait_until_trap",
    -91: "mk_timer_create_trap",
    -92: "mk_timer_destroy_trap",
    -93: "mk_timer_arm_trap",
    -94: "mk_timer_cancel_trap",
}


def lookup_arm64_syscall_name(nr: int | None, *, darwin: bool = False) -> str | None:
    """Resolve an ARM64 Linux (`svc #0`) or Darwin (`svc #0x80`) syscall/Mach-trap number to its symbolic name."""
    if nr is None:
        return None
    n = int(nr)
    if darwin:
        if n < 0:
            return _DARWIN_ARM64_MACH_TRAPS.get(n)
        return _DARWIN_ARM64_SYSCALLS.get(n)
    return _LINUX_ARM64_SYSCALLS.get(n)


@dataclass
class Segment:
    name: str
    vaddr: int
    memsz: int
    fileoff: int
    filesz: int
    readable: bool
    writable: bool
    executable: bool


@dataclass
class Section:
    name: str
    segment: str
    vaddr: int
    size: int
    fileoff: int
    executable: bool
    writable: bool


@dataclass
class LoadedImage:
    path: str
    fmt: str  # "elf" or "macho"
    data: bytes
    segments: list[Segment] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    symbols: dict[str, int] = field(default_factory=dict)
    addr_to_sym: dict[int, str] = field(default_factory=dict)
    imports: dict[int, str] = field(default_factory=dict)  # got/slot vaddr -> symbol
    stub_symbols: dict[int, str] = field(default_factory=dict)  # __stubs/__auth_stubs/.plt vaddr -> symbol
    import_addends: dict[int, int] = field(default_factory=dict)  # optional non-zero addend on bind slot
    relatives: dict[int, int] = field(default_factory=dict)  # R_AARCH64_RELATIVE / Mach-O rebase slot vaddr -> target VA
    irelatives: dict[int, int] = field(default_factory=dict)  # R_AARCH64_IRELATIVE slot vaddr -> resolver VA
    ifunc_symbols: set[str] = field(default_factory=set)  # ELF STT_GNU_IFUNC exported symbol names
    elf_func_sizes: dict[int, int] = field(default_factory=dict)  # ELF STT_FUNC vaddr -> st_size
    init_array: list[int] = field(default_factory=list)  # .init_array / __mod_init_func constructor VAs
    tls_relocs: dict[int, dict[str, Any]] = field(default_factory=dict)  # ARM64 TLS relocations (TPREL64 / TLSDESC / DTPMOD64 / DTPREL64)
    needed_libs: list[str] = field(default_factory=list)  # ELF DT_NEEDED / Mach-O LC_LOAD_DYLIB names
    text_base: int = 0  # Mach-O __TEXT segment vmaddr (base for LC_FUNCTION_STARTS)
    func_starts_off: int = 0  # Mach-O LC_FUNCTION_STARTS file offset (slice-relative)
    func_starts_size: int = 0  # Mach-O LC_FUNCTION_STARTS byte size
    encrypted: bool = False  # Mach-O LC_ENCRYPTION_INFO(_64) cryptid != 0
    crypt_id: int = 0
    crypt_off: int = 0
    crypt_size: int = 0
    truncated_tables: list[str] = field(default_factory=list)
    _sec_idx_len: int = field(default=-1, init=False, repr=False, compare=False)
    _sec_sorted: list[Section] = field(default_factory=list, init=False, repr=False, compare=False)
    _sec_starts: list[int] = field(default_factory=list, init=False, repr=False, compare=False)
    _sec_prefix_end: list[int] = field(default_factory=list, init=False, repr=False, compare=False)
    _seg_idx_len: int = field(default=-1, init=False, repr=False, compare=False)
    _seg_sorted: list[Segment] = field(default_factory=list, init=False, repr=False, compare=False)
    _seg_starts: list[int] = field(default_factory=list, init=False, repr=False, compare=False)
    _seg_prefix_end: list[int] = field(default_factory=list, init=False, repr=False, compare=False)
    _live_dump_slide: int | None = field(default=None, init=False, repr=False, compare=False)

    def _ensure_sec_index(self) -> None:
        n = len(self.sections)
        if self._sec_idx_len == n:
            return
        valid = sorted((s for s in self.sections if s.size > 0), key=lambda s: (s.vaddr, -s.size))
        self._sec_sorted = valid
        self._sec_starts = [s.vaddr for s in valid]
        pmax: list[int] = []
        cur_max = -1
        for s in valid:
            end = s.vaddr + s.size
            if end > cur_max:
                cur_max = end
            pmax.append(cur_max)
        self._sec_prefix_end = pmax
        self._sec_idx_len = n

    def _ensure_seg_index(self) -> None:
        n = len(self.segments)
        if self._seg_idx_len == n:
            return
        valid = sorted((seg for seg in self.segments if seg.filesz > 0), key=lambda seg: (seg.vaddr, -seg.filesz))
        self._seg_sorted = valid
        self._seg_starts = [seg.vaddr for seg in valid]
        pmax: list[int] = []
        cur_max = -1
        for seg in valid:
            end = seg.vaddr + seg.filesz
            if end > cur_max:
                cur_max = end
            pmax.append(cur_max)
        self._seg_prefix_end = pmax
        self._seg_idx_len = n

    def va_to_off(self, va: int) -> int | None:
        sec = self.section_of(va)
        if sec is not None:
            off = sec.fileoff + (va - sec.vaddr)
            if 0 <= off < len(self.data):
                return off
        self._ensure_seg_index()
        if self._seg_starts:
            idx = bisect.bisect_right(self._seg_starts, va) - 1
            while idx >= 0 and self._seg_prefix_end[idx] > va:
                seg = self._seg_sorted[idx]
                if seg.vaddr <= va < seg.vaddr + seg.filesz:
                    off = seg.fileoff + (va - seg.vaddr)
                    if 0 <= off < len(self.data):
                        return off
                idx -= 1
        return None

    def read_va(self, va: int, size: int) -> bytes | None:
        off = self.va_to_off(va)
        if off is None or off + size > len(self.data):
            return None
        return self.data[off:off + size]

    def section_of(self, va: int) -> Section | None:
        self._ensure_sec_index()
        if not self._sec_starts:
            return None
        idx = bisect.bisect_right(self._sec_starts, va) - 1
        while idx >= 0 and self._sec_prefix_end[idx] > va:
            s = self._sec_sorted[idx]
            if s.vaddr <= va < s.vaddr + s.size:
                return s
            idx -= 1
        return None

    def is_exec(self, va: int) -> bool:
        sec = self.section_of(va)
        if sec is not None:
            return sec.executable
        for seg in self.segments:
            if seg.vaddr <= va < seg.vaddr + seg.memsz:
                return seg.executable
        return False

    def exec_sections(self) -> list[Section]:
        res = [s for s in self.sections if s.executable and s.size > 0 and s.name not in {".plt", ".plt.sec", "__stubs", "__auth_stubs", "__objc_stubs"}]
        if res:
            return res
        return [
            Section(seg.name, seg.name, seg.vaddr, seg.filesz, seg.fileoff, True, seg.writable)
            for seg in self.segments
            if seg.executable and seg.filesz > 0
        ]

    def ro_sections(self) -> list[Section]:
        res = [
            s for s in self.sections
            if not s.executable
            and s.size > 0
            and (
                not s.writable
                or s.segment == "__DATA_CONST"
                or s.name == ".data.rel.ro"
                or s.name.startswith(".data.rel.ro.")
            )
        ]
        if res:
            return res
        return [
            Section(seg.name, seg.name, seg.vaddr, seg.filesz, seg.fileoff, False, False)
            for seg in self.segments
            if not seg.executable and not seg.writable and seg.filesz > 0
        ]


_SHT_RELR_TYPES = {"SHT_RELR", 19, 0x6FFFFF00}
_SHT_ANDROID_RELA_TYPES = {"SHT_ANDROID_RELA", 0x60000002}
_DT_RELR_TAGS = {"DT_RELR", 36, 0x6FFFE000}
_DT_RELRSZ_TAGS = {"DT_RELRSZ", 35, 0x6FFFE001}
_DT_ANDROID_RELA_TAGS = {"DT_ANDROID_RELA", 0x6000000F}
_DT_ANDROID_RELASZ_TAGS = {"DT_ANDROID_RELASZ", 0x60000010}


def _decode_uleb128(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    size = len(buf)
    while pos < size:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            return result, pos
        if shift > 70:
            break
    raise ValueError("Truncated ULEB128 stream")


def _decode_sleb128(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    size = len(buf)
    while pos < size:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            if b & 0x40:
                result |= -(1 << shift)
            return result, pos
        if shift > 70:
            break
    raise ValueError("Truncated SLEB128 in packed Android relocations")


def decode_elf64_relr(raw: bytes) -> list[int]:
    """Decode ELF64 `SHT_RELR` / `DT_RELR` relative relocation addresses."""
    addrs: list[int] = []
    where = 0
    n = len(raw) // 8
    for i in range(n):
        entry = struct.unpack_from("<Q", raw, i * 8)[0]
        if (entry & 1) == 0:
            where = entry
            addrs.append(where)
            where += 8
        else:
            bitmap = entry >> 1
            bit = 0
            while bitmap:
                if bitmap & 1:
                    addrs.append(where + bit * 8)
                bitmap >>= 1
                bit += 1
            where += 63 * 8
    return addrs


def decode_android_rela_aps2(raw: bytes) -> list[tuple[int, int, int]]:
    """Decode AOSP bionic APS2 (`SHT_ANDROID_RELA` / `DT_ANDROID_RELA`) SLEB128 packed RELA entries.

    Returns a list of `(r_offset, r_info, r_addend)` tuples.
    """
    if len(raw) < 4 or raw[:4] != b"APS2":
        return []
    pos = 4
    num_relocs, pos = _decode_sleb128(raw, pos)
    r_offset, pos = _decode_sleb128(raw, pos)
    r_addend = 0
    out: list[tuple[int, int, int]] = []
    while len(out) < num_relocs and pos < len(raw):
        group_size, pos = _decode_sleb128(raw, pos)
        if group_size <= 0:
            break
        group_flags, pos = _decode_sleb128(raw, pos)
        grouped_by_info = bool(group_flags & 1)
        grouped_by_offset_delta = bool(group_flags & 2)
        grouped_by_addend = bool(group_flags & 4)
        group_has_addend = bool(group_flags & 8)

        group_offset_delta = 0
        if grouped_by_offset_delta:
            group_offset_delta, pos = _decode_sleb128(raw, pos)
        r_info = 0
        if grouped_by_info:
            r_info, pos = _decode_sleb128(raw, pos)
        if group_has_addend and grouped_by_addend:
            delta_addend, pos = _decode_sleb128(raw, pos)
            r_addend += delta_addend
        elif not group_has_addend:
            r_addend = 0

        for _ in range(group_size):
            if grouped_by_offset_delta:
                r_offset += group_offset_delta
            else:
                delta_off, pos = _decode_sleb128(raw, pos)
                r_offset += delta_off
            if not grouped_by_info:
                r_info, pos = _decode_sleb128(raw, pos)
            if group_has_addend and not grouped_by_addend:
                delta_addend, pos = _decode_sleb128(raw, pos)
                r_addend += delta_addend
            out.append((r_offset, r_info, r_addend))
            if len(out) >= num_relocs:
                break
    return out


_AARCH64_TLS_RELOC_NAMES: dict[int, str] = {
    1028: "R_AARCH64_TLS_DTPMOD64",
    1029: "R_AARCH64_TLS_DTPREL64",
    1030: "R_AARCH64_TLS_TPREL64",
    1031: "R_AARCH64_TLSDESC",
}


def _apply_aps2_raw_helper(
    img: LoadedImage,
    raw: bytes,
    sym_lookup: Any,
) -> None:
    try:
        entries = decode_android_rela_aps2(raw)
    except ValueError:
        img.truncated_tables.append("SHT_ANDROID_RELA")
        return
    for r_off, r_info, r_add in entries:
        r_type = r_info & 0xFFFFFFFF
        if r_type == 1027:  # R_AARCH64_RELATIVE (signed addend; commercial SOs may use negative addends)
            img.relatives[r_off] = r_add
            continue
        if r_type == 1032:  # R_AARCH64_IRELATIVE
            if r_add > 0:
                img.irelatives[r_off] = r_add
            continue
        if r_type in _AARCH64_TLS_RELOC_NAMES:
            si = (r_info >> 32) & 0xFFFFFFFF
            sname = sym_lookup(si) if (si and sym_lookup is not None) else ""
            img.tls_relocs[r_off] = {
                "type": _AARCH64_TLS_RELOC_NAMES[r_type],
                "r_type": r_type,
                "symbol": sname,
                "addend": int(r_add),
            }
            continue
        si = (r_info >> 32) & 0xFFFFFFFF
        if si and sym_lookup is not None:
            sname = sym_lookup(si)
            if sname:
                img.imports[r_off] = sname
                if r_add:
                    img.import_addends[r_off] = r_add


def _load_elf(path: Path, data: bytes) -> LoadedImage:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    from elftools.elf.sections import SymbolTableSection
    import io

    img = LoadedImage(path=str(path), fmt="elf", data=data)
    elf = ELFFile(io.BytesIO(data))
    try:
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            p_vaddr = int(seg["p_vaddr"])
            p_memsz = int(seg["p_memsz"])
            p_off = int(seg["p_offset"])
            p_filesz = int(seg["p_filesz"])
            if p_filesz > 0 and p_off + p_filesz > len(data):
                img.truncated_tables.append(f"segment:PT_LOAD_{p_vaddr:#x}")
            flags = int(seg["p_flags"])
            img.segments.append(Segment(
                name=f"PT_LOAD_{p_vaddr:#x}",
                vaddr=p_vaddr,
                memsz=p_memsz,
                fileoff=p_off,
                filesz=p_filesz,
                readable=bool(flags & 4),
                writable=bool(flags & 2),
                executable=bool(flags & 1),
            ))
    except Exception:
        img.truncated_tables.append("PT_LOAD")

    def _apply_relr_raw(raw: bytes) -> None:
        for slot_va in decode_elf64_relr(raw):
            slot_bytes = img.read_va(slot_va, 8)
            if slot_bytes is not None and len(slot_bytes) == 8:
                val = struct.unpack("<Q", slot_bytes)[0]
                img.relatives[slot_va] = val

    def _segment_name_for(va: int) -> str:
        for seg in img.segments:
            if seg.vaddr <= va < seg.vaddr + max(seg.memsz, seg.filesz):
                return seg.name
        return ""

    def _read_cstr_at(base_va: int, str_off: int, str_sz: int) -> str:
        if str_off < 0 or (str_sz and str_off >= str_sz):
            return ""
        raw_s = img.read_va(base_va + str_off, min(256, (str_sz - str_off) if str_sz else 256))
        if not raw_s:
            return ""
        nul = raw_s.find(b"\x00")
        return (raw_s[:nul] if nul >= 0 else raw_s).decode("utf-8", "replace")

    def _apply_aps2_raw(raw: bytes, sym_lookup: Any) -> None:
        _apply_aps2_raw_helper(img, raw, sym_lookup)

    def _symtab_name_fn(symtab: Any):
        if not isinstance(symtab, SymbolTableSection):
            return None
        def _lookup(idx: int) -> str:
            try:
                sym = symtab.get_symbol(idx)
                return str(sym.name) if sym and sym.name else ""
            except Exception:
                return ""
        return _lookup

    def _safe_sec_data(sec_obj: Any, sec_label: str) -> bytes | None:
        try:
            s_off_chk = int(sec_obj["sh_offset"])
            s_sz_chk = int(sec_obj["sh_size"])
            if s_sz_chk > 0 and s_off_chk + s_sz_chk > len(data):
                img.truncated_tables.append(f"section:{sec_label}")
            return sec_obj.data()
        except Exception:
            img.truncated_tables.append(f"section:{sec_label}")
            return None

    saw_relr_sec = False
    saw_aps2_sec = False
    saw_rela_dyn_sec = False
    saw_rela_plt_sec = False
    rela_sec_addrs: set[int] = set()
    dynsym: Any = None
    try:
        for sec in elf.iter_sections():
            sh_type = sec["sh_type"]
            sh_flags = int(sec["sh_flags"])
            sh_addr = int(sec["sh_addr"])
            sh_size = int(sec["sh_size"])
            sh_off = int(sec["sh_offset"])
            sec_name = sec.name
            if sh_type != "SHT_NOBITS" and sh_size > 0 and sh_addr > 0:
                if sh_off + sh_size > len(data):
                    img.truncated_tables.append(f"section:{sec_name or hex(sh_addr)}")
                img.sections.append(Section(
                    name=sec_name,
                    segment=_segment_name_for(sh_addr),
                    vaddr=sh_addr,
                    size=sh_size,
                    fileoff=sh_off,
                    executable=bool(sh_flags & 0x4),
                    writable=bool(sh_flags & 0x1),
                ))
            if sec_name == ".init_array" and sh_size >= 8:
                raw_ia = _safe_sec_data(sec, ".init_array")
                if raw_ia:
                    for off_i in range(0, len(raw_ia) - 7, 8):
                        fn_va = struct.unpack_from("<Q", raw_ia, off_i)[0]
                        if fn_va and fn_va != 0xFFFFFFFFFFFFFFFF:
                            img.init_array.append(fn_va)
            if isinstance(sec, SymbolTableSection):
                if sec_name == ".dynsym" or sh_type == "SHT_DYNSYM":
                    dynsym = sec
                try:
                    for sym in sec.iter_symbols():
                        val = int(sym["st_value"])
                        if sym.name and val > 0:
                            img.symbols[sym.name] = val
                            img.addr_to_sym.setdefault(val, sym.name)
                            try:
                                st_t = sym["st_info"]["type"]
                                if st_t in ("STT_GNU_IFUNC", "STT_LOOS", 10):
                                    img.ifunc_symbols.add(sym.name)
                                if st_t in ("STT_FUNC", "STT_GNU_IFUNC", "STT_LOOS", 2, 10):
                                    st_sz = int(sym["st_size"])
                                    prev_sz = img.elf_func_sizes.get(val, -1)
                                    if st_sz > prev_sz:
                                        img.elf_func_sizes[val] = st_sz
                            except Exception:
                                pass
                        elif val > 0:
                            try:
                                st_t = sym["st_info"]["type"]
                                if st_t in ("STT_FUNC", "STT_GNU_IFUNC", "STT_LOOS", 2, 10):
                                    st_sz = int(sym["st_size"])
                                    prev_sz = img.elf_func_sizes.get(val, -1)
                                    if st_sz > prev_sz:
                                        img.elf_func_sizes[val] = st_sz
                            except Exception:
                                pass
                except Exception:
                    img.truncated_tables.append(f"section:{sec_name or 'symtab'}")
            if isinstance(sec, RelocationSection):
                if sh_addr:
                    rela_sec_addrs.add(sh_addr)
                if sec_name in (".rela.plt", ".rel.plt"):
                    saw_rela_plt_sec = True
                elif sec_name in (".rela.dyn", ".rel.dyn"):
                    saw_rela_dyn_sec = True
                try:
                    symtab = elf.get_section(sec["sh_link"])
                except Exception:
                    symtab = None
                try:
                    for rel in sec.iter_relocations():
                        r_type = rel["r_info_type"]
                        r_off = int(rel["r_offset"])
                        if r_type == 1027 and rel.is_RELA():  # R_AARCH64_RELATIVE (allow negative signed addends)
                            img.relatives[r_off] = int(rel["r_addend"])
                            continue
                        if r_type == 1032 and rel.is_RELA():  # R_AARCH64_IRELATIVE
                            r_add = int(rel["r_addend"])
                            if r_add > 0:
                                img.irelatives[r_off] = r_add
                            continue
                        if r_type in _AARCH64_TLS_RELOC_NAMES:
                            sname = ""
                            if isinstance(symtab, SymbolTableSection):
                                si = rel["r_info_sym"]
                                if si:
                                    try:
                                        sym = symtab.get_symbol(si)
                                        if sym and sym.name:
                                            sname = str(sym.name)
                                    except Exception:
                                        pass
                            img.tls_relocs[r_off] = {
                                "type": _AARCH64_TLS_RELOC_NAMES[r_type],
                                "r_type": int(r_type),
                                "symbol": sname,
                                "addend": int(rel["r_addend"]) if rel.is_RELA() else 0,
                            }
                            continue
                        if isinstance(symtab, SymbolTableSection):
                            si = rel["r_info_sym"]
                            if si:
                                try:
                                    sym = symtab.get_symbol(si)
                                except Exception:
                                    sym = None
                                if sym and sym.name:
                                    img.imports[r_off] = sym.name
                                    if rel.is_RELA() and int(rel["r_addend"]):
                                        img.import_addends[r_off] = int(rel["r_addend"])
                except Exception:
                    img.truncated_tables.append(f"section:{sec_name or 'rela'}")
            elif sh_type in _SHT_RELR_TYPES or sec_name == ".relr.dyn":
                saw_relr_sec = True
                raw_relr = _safe_sec_data(sec, sec_name or ".relr.dyn")
                if raw_relr:
                    _apply_relr_raw(raw_relr)
            elif sh_type in _SHT_ANDROID_RELA_TYPES:
                saw_aps2_sec = True
                try:
                    link_sec = elf.get_section(sec["sh_link"]) if sec["sh_link"] else dynsym
                except Exception:
                    link_sec = dynsym
                raw_aps2 = _safe_sec_data(sec, sec_name or "SHT_ANDROID_RELA")
                if raw_aps2:
                    _apply_aps2_raw(raw_aps2, _symtab_name_fn(link_sec))
    except Exception:
        img.truncated_tables.append("ELF_SECTIONS")

    # Parse PT_DYNAMIC unconditionally for DT_NEEDED and for any relocation / init / sym tables missing from sections
    dyn_vals: dict[str, int] = {}
    needed_str_offs: list[int] = []
    try:
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_DYNAMIC":
                continue
            for tag in seg.iter_tags():
                dt = tag.entry.d_tag
                dv = int(tag.entry.d_val)
                if dt in ("DT_NEEDED", 1):
                    needed_name = getattr(tag, "needed", None)
                    if isinstance(needed_name, str) and needed_name:
                        if needed_name not in img.needed_libs:
                            img.needed_libs.append(needed_name)
                    else:
                        needed_str_offs.append(dv)
                elif dt in _DT_RELR_TAGS:
                    dyn_vals["relr_va"] = dv
                elif dt in _DT_RELRSZ_TAGS:
                    dyn_vals["relr_sz"] = dv
                elif dt in _DT_ANDROID_RELA_TAGS:
                    dyn_vals["aps2_va"] = dv
                elif dt in _DT_ANDROID_RELASZ_TAGS:
                    dyn_vals["aps2_sz"] = dv
                elif dt in ("DT_SYMTAB", 6):
                    dyn_vals["symtab"] = dv
                elif dt in ("DT_STRTAB", 5):
                    dyn_vals["strtab"] = dv
                elif dt in ("DT_STRSZ", 10):
                    dyn_vals["strsz"] = dv
                elif dt in ("DT_SYMENT", 11):
                    dyn_vals["syment"] = dv
                elif dt in ("DT_HASH", 4):
                    dyn_vals["hash"] = dv
                elif dt in ("DT_GNU_HASH", 0x6FFFFEF5):
                    dyn_vals["gnu_hash"] = dv
                elif dt in ("DT_RELA", 7):
                    dyn_vals["rela"] = dv
                elif dt in ("DT_RELASZ", 8):
                    dyn_vals["relasz"] = dv
                elif dt in ("DT_RELAENT", 9):
                    dyn_vals["relaent"] = dv
                elif dt in ("DT_JMPREL", 23):
                    dyn_vals["jmprel"] = dv
                elif dt in ("DT_PLTRELSZ", 2):
                    dyn_vals["pltrelsz"] = dv
                elif dt in ("DT_INIT_ARRAY", 25):
                    dyn_vals["init_array"] = dv
                elif dt in ("DT_INIT_ARRAYSZ", 27):
                    dyn_vals["init_arraysz"] = dv
    except Exception:
        img.truncated_tables.append("PT_DYNAMIC")

    strtab_va = dyn_vals.get("strtab", 0)
    strsz = dyn_vals.get("strsz", 0)
    if needed_str_offs and strtab_va:
        for off_n in needed_str_offs:
            nm = _read_cstr_at(strtab_va, off_n, strsz)
            if nm and nm not in img.needed_libs:
                img.needed_libs.append(nm)

    need_dyn_rela = bool(dyn_vals.get("rela")) and (not saw_rela_dyn_sec and dyn_vals.get("rela") not in rela_sec_addrs)
    need_dyn_jmprel = bool(dyn_vals.get("jmprel")) and (not saw_rela_plt_sec and dyn_vals.get("jmprel") not in rela_sec_addrs)
    if (
        dynsym is None
        or need_dyn_rela
        or need_dyn_jmprel
        or (not saw_relr_sec and dyn_vals.get("relr_va"))
        or (not saw_aps2_sec and dyn_vals.get("aps2_va"))
        or (not img.init_array and dyn_vals.get("init_array"))
    ):
        dyn_sym_names: dict[int, str] = {}
        symtab_va = dyn_vals.get("symtab", 0)
        syment = dyn_vals.get("syment", 24) or 24

        def _dyn_sym_lookup(idx: int) -> str:
            if idx in dyn_sym_names:
                return dyn_sym_names[idx]
            if not symtab_va or not strtab_va or idx <= 0:
                return ""
            raw_sym = img.read_va(symtab_va + idx * syment, 24)
            if not raw_sym or len(raw_sym) < 24:
                return ""
            st_name, st_info, _st_other, _st_shndx, st_value, st_size = struct.unpack("<IBBHQQ", raw_sym)
            sname = _read_cstr_at(strtab_va, st_name, strsz)
            dyn_sym_names[idx] = sname
            if sname and st_value > 0:
                img.symbols.setdefault(sname, st_value)
                img.addr_to_sym.setdefault(st_value, sname)
                st_type = st_info & 0x0F
                if st_type == 10:  # STT_GNU_IFUNC
                    img.ifunc_symbols.add(sname)
                if st_type in (2, 10):  # STT_FUNC / STT_GNU_IFUNC
                    if st_size > img.elf_func_sizes.get(st_value, -1):
                        img.elf_func_sizes[st_value] = int(st_size)
            return sname

        if dynsym is None and symtab_va and strtab_va:
            n_syms = 0
            if dyn_vals.get("hash"):
                h_hdr = img.read_va(dyn_vals["hash"], 8)
                if h_hdr and len(h_hdr) == 8:
                    _nb, nchain = struct.unpack("<II", h_hdr)
                    n_syms = min(nchain, 200000)
            if n_syms == 0 and dyn_vals.get("gnu_hash"):
                gh_va = dyn_vals["gnu_hash"]
                gh_hdr = img.read_va(gh_va, 16)
                if gh_hdr and len(gh_hdr) == 16:
                    nbuckets, symoffset, bloom_sz, _bloom_shift = struct.unpack("<IIII", gh_hdr)
                    buckets_va = gh_va + 16 + bloom_sz * 8
                    buckets_raw = img.read_va(buckets_va, min(nbuckets, 65536) * 4)
                    if buckets_raw:
                        max_sym = max((struct.unpack_from("<I", buckets_raw, bi * 4)[0] for bi in range(len(buckets_raw) // 4)), default=0)
                        if max_sym >= symoffset:
                            chains_va = buckets_va + nbuckets * 4
                            cur = max_sym
                            for _ in range(65536):
                                cw = img.read_va(chains_va + (cur - symoffset) * 4, 4)
                                if not cw or len(cw) < 4:
                                    break
                                val_w = struct.unpack("<I", cw)[0]
                                cur += 1
                                if val_w & 1:
                                    break
                            n_syms = min(cur, 200000)
                        else:
                            n_syms = symoffset
            if n_syms == 0 and strtab_va > symtab_va:
                n_syms = min((strtab_va - symtab_va) // syment, 200000)
            for si in range(1, n_syms):
                _dyn_sym_lookup(si)

        active_lookup = _symtab_name_fn(dynsym) if dynsym is not None else _dyn_sym_lookup

        def _parse_dyn_rela_table(tbl_va: int, tbl_sz: int, ent_sz: int) -> None:
            if not tbl_va or tbl_sz < ent_sz or ent_sz < 24:
                return
            raw_r = img.read_va(tbl_va, min(tbl_sz, 32 * 1024 * 1024))
            if not raw_r:
                return
            for pos_r in range(0, len(raw_r) - 23, ent_sz):
                r_off, r_info, r_add = struct.unpack_from("<QQq", raw_r, pos_r)
                r_type = r_info & 0xFFFFFFFF
                if r_type == 1027:  # R_AARCH64_RELATIVE (allow negative signed addends)
                    img.relatives[r_off] = r_add
                elif r_type == 1032:  # R_AARCH64_IRELATIVE
                    if r_add > 0:
                        img.irelatives[r_off] = r_add
                elif r_type in _AARCH64_TLS_RELOC_NAMES:
                    si = (r_info >> 32) & 0xFFFFFFFF
                    sname = active_lookup(si) if (si and active_lookup is not None) else ""
                    img.tls_relocs[r_off] = {
                        "type": _AARCH64_TLS_RELOC_NAMES[r_type],
                        "r_type": r_type,
                        "symbol": sname,
                        "addend": int(r_add),
                    }
                elif r_type in (257, 1025, 1026):  # ABS64 / GLOB_DAT / JUMP_SLOT
                    si = (r_info >> 32) & 0xFFFFFFFF
                    if si and active_lookup is not None:
                        sname = active_lookup(si)
                        if sname:
                            img.imports[r_off] = sname
                            if r_add:
                                img.import_addends[r_off] = r_add

        relaent = dyn_vals.get("relaent", 24) or 24
        if need_dyn_rela:
            _parse_dyn_rela_table(dyn_vals.get("rela", 0), dyn_vals.get("relasz", 0), relaent)
        if need_dyn_jmprel:
            _parse_dyn_rela_table(dyn_vals.get("jmprel", 0), dyn_vals.get("pltrelsz", 0), relaent)
        if not saw_relr_sec and dyn_vals.get("relr_va") and dyn_vals.get("relr_sz"):
            raw = img.read_va(dyn_vals["relr_va"], dyn_vals["relr_sz"])
            if raw:
                _apply_relr_raw(raw)
        if not saw_aps2_sec and dyn_vals.get("aps2_va") and dyn_vals.get("aps2_sz"):
            raw = img.read_va(dyn_vals["aps2_va"], dyn_vals["aps2_sz"])
            if raw:
                _apply_aps2_raw(raw, active_lookup)
        if not img.init_array and dyn_vals.get("init_array") and dyn_vals.get("init_arraysz"):
            raw_ia = img.read_va(dyn_vals["init_array"], min(dyn_vals["init_arraysz"], 65536))
            if raw_ia:
                ia_base = dyn_vals["init_array"]
                for off_i in range(0, len(raw_ia) - 7, 8):
                    slot_va = ia_base + off_i
                    fn_va = img.relatives.get(slot_va) or struct.unpack_from("<Q", raw_ia, off_i)[0]
                    if fn_va and fn_va != 0xFFFFFFFFFFFFFFFF:
                        img.init_array.append(fn_va)
    # Reconcile ELF .init_array slots whose on-disk qword is 0 and target lives in RELA/APS2/RELR or ABS64 local sym
    ia_sec = next((s for s in img.sections if s.name == ".init_array" and s.size >= 8), None)
    if ia_sec is not None and (img.relatives or img.imports):
        reconciled: list[int] = []
        raw_ia = img.data[ia_sec.fileoff:ia_sec.fileoff + min(ia_sec.size, 65536)]
        for off_i in range(0, len(raw_ia) - 7, 8):
            slot_va = ia_sec.vaddr + off_i
            fn_va = img.relatives.get(slot_va)
            if not fn_va:
                imp_sym = img.imports.get(slot_va)
                if imp_sym and imp_sym in img.symbols:
                    fn_va = img.symbols[imp_sym] + img.import_addends.get(slot_va, 0)
            if not fn_va:
                fn_va = struct.unpack_from("<Q", raw_ia, off_i)[0]
            if fn_va and fn_va != 0xFFFFFFFFFFFFFFFF:
                reconciled.append(fn_va)
        if reconciled:
            img.init_array = reconciled

    # Populate cached ELF `.plt` / `.plt.sec` stub_va -> imported symbol map
    if img.imports:
        for sec in img.sections:
            if sec.name not in (".plt", ".plt.sec") or sec.size < 8 or sec.fileoff >= len(data):
                continue
            raw_plt = data[sec.fileoff:min(len(data), sec.fileoff + sec.size)]
            end_off = len(raw_plt) - 7
            for off_p in range(0, end_off, 4):
                w = struct.unpack_from("<I", raw_plt, off_p)[0]
                if (w & 0x9F000000) != 0x90000000 or (w & 0x1F) not in (16, 17):
                    continue
                stub_va = sec.vaddr + off_p
                got_va = decode_arm64_stub_got_va(raw_plt[off_p:off_p + 16], stub_va)
                if got_va is None:
                    continue
                sname = img.imports.get(got_va)
                if not sname:
                    continue
                if off_p >= 4:
                    prev_w = struct.unpack_from("<I", raw_plt, off_p - 4)[0]
                    if (prev_w & 0xFFFFFF3F) == 0xD503241F:  # BTI landing pad
                        img.stub_symbols.setdefault(stub_va - 4, sname)
                img.stub_symbols.setdefault(stub_va, sname)
    return img


_MACHO_ZEROFILL_TYPES = {0x1, 0xC, 0x12}  # S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL


def _load_macho(path: Path, data: bytes) -> LoadedImage:
    # Handle fat/universal binary by selecting arm64 slice (CPU_TYPE_ARM64 = 0x0100000c)
    if len(data) < 4:
        raise ValueError(f"Truncated Mach-O binary ({len(data)} bytes < 4): {path}")
    magic = struct.unpack_from(">I", data, 0)[0]
    slice_off = 0
    slice_data = data
    fat_slice_truncated = False
    if magic in (0xCAFEBABE, 0xCAFEBABF):
        if len(data) < 8:
            raise ValueError(f"Truncated fat Mach-O header ({len(data)} bytes < 8): {path}")
        nfat = struct.unpack_from(">I", data, 4)[0]
        ent_sz = 20 if magic == 0xCAFEBABE else 32
        max_entries = min(nfat, 64, max(0, (len(data) - 8) // ent_sz))
        found_arm64 = False
        seen_cpus: list[int] = []
        for i in range(max_entries):
            if magic == 0xCAFEBABE:
                cputype, _sub, off, sz, _align = struct.unpack_from(">IIIII", data, 8 + i * 20)
            else:
                cputype, _sub, off, sz, _align, _res = struct.unpack_from(">IIQQII", data, 8 + i * 32)
            seen_cpus.append(cputype)
            if cputype == 0x0100000C:
                if off >= len(data):
                    raise ValueError(f"Truncated fat Mach-O arm64 slice (offset {off:#x} >= file size {len(data):#x}): {path}")
                if off + sz > len(data):
                    fat_slice_truncated = True
                slice_off = off
                slice_data = data[off:min(len(data), off + sz)]
                found_arm64 = True
                break
        if not found_arm64:
            raise ValueError(
                f"Fat/universal Mach-O binary contains no arm64 slice "
                f"(found cputypes={[hex(c) for c in seen_cpus]}): {path}"
            )

    if len(slice_data) < 32:
        raise ValueError(f"Truncated Mach-O 64-bit header ({len(slice_data)} bytes < 32): {path}")
    mh_magic = struct.unpack_from("<I", slice_data, 0)[0]
    if mh_magic != 0xFEEDFACF:
        raise ValueError(f"Unsupported Mach-O magic: {mh_magic:#x}")

    _cputype, _cpusub, _filetype, ncmds, _sizeofcmds, _flags, _res = struct.unpack_from("<7I", slice_data, 4)
    img = LoadedImage(path=str(path), fmt="macho", data=slice_data)
    if fat_slice_truncated:
        img.truncated_tables.append("fat_slice:arm64")

    pos = 32
    symtab_cmd = None
    dysymtab_cmd = None
    chained_fixups_cmd = None
    exports_trie_cmd = None
    dyld_info_cmd = None
    raw_segments: list[tuple[str, int, int, int]] = []
    indirect_sections: list[tuple[int, str, int, int, int, int, int]] = []
    text_base = 0
    for _ in range(ncmds):
        if pos + 8 > len(slice_data):
            break
        cmd, cmdsize = struct.unpack_from("<II", slice_data, pos)
        if cmdsize < 8 or pos + cmdsize > len(slice_data):
            break
        if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            segname = slice_data[pos + 8:pos + 24].split(b"\x00", 1)[0].decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize, _maxprot, initprot, nsects, _sflags = struct.unpack_from(
                "<QQQQIIII", slice_data, pos + 24
            )
            raw_segments.append((segname, vmaddr, fileoff, filesize))
            if segname == "__TEXT":
                text_base = vmaddr
                img.text_base = vmaddr
            if segname == "__PAGEZERO" or (initprot == 0 and filesize == 0 and nsects == 0):
                pos += cmdsize
                continue
            if filesize > 0 and fileoff + filesize > len(slice_data):
                img.truncated_tables.append(f"segment:{segname}")
            img.segments.append(Segment(
                name=segname,
                vaddr=vmaddr,
                memsz=vmsize,
                fileoff=fileoff,
                filesz=filesize,
                readable=bool(initprot & 1),
                writable=bool(initprot & 2),
                executable=bool(initprot & 4),
            ))
            spos = pos + 72
            for _si in range(nsects):
                if spos + 80 > pos + cmdsize or spos + 80 > len(slice_data):
                    break
                sectname = slice_data[spos:spos + 16].split(b"\x00", 1)[0].decode("ascii", "replace")
                s_segname = slice_data[spos + 16:spos + 32].split(b"\x00", 1)[0].decode("ascii", "replace")
                s_addr, s_size, s_off, _align, _reloff, _nreloc, s_flags, s_res1, s_res2 = struct.unpack_from(
                    "<QQIIIIIII", slice_data, spos + 32
                )
                sec_type = s_flags & 0xFF
                is_exec = bool(s_flags & 0x80000400) or sectname in {
                    "__text", "__stubs", "__auth_stubs", "__objc_stubs", "__stub_helper"
                }
                is_wr = bool(initprot & 2) and s_segname != "__DATA_CONST"
                if sec_type not in _MACHO_ZEROFILL_TYPES and s_size > 0:
                    img.sections.append(Section(
                        name=sectname,
                        segment=s_segname,
                        vaddr=s_addr,
                        size=s_size,
                        fileoff=s_off,
                        executable=is_exec,
                        writable=is_wr,
                    ))
                if sec_type in (0x6, 0x7, 0x8) and s_size > 0:
                    # S_NON_LAZY_SYMBOL_POINTERS (0x6), S_LAZY_SYMBOL_POINTERS (0x7), S_SYMBOL_STUBS (0x8)
                    indirect_sections.append((sec_type, sectname, s_addr, s_size, s_off, s_res1, s_res2))
                if sec_type == 9 or sectname == "__mod_init_func":
                    if s_off + s_size <= len(slice_data):
                        for ioff in range(0, s_size - 7, 8):
                            fn_va = struct.unpack_from("<Q", slice_data, s_off + ioff)[0]
                            if fn_va:
                                img.init_array.append(fn_va)
                elif sec_type == 0x16 or sectname == "__init_offsets":
                    # Modern iOS 16+ S_INIT_FUNC_OFFSETS: 32-bit offsets relative to __TEXT base
                    if s_off + s_size <= len(slice_data):
                        for ioff in range(0, s_size - 3, 4):
                            rel_off = struct.unpack_from("<I", slice_data, s_off + ioff)[0]
                            if rel_off:
                                img.init_array.append(text_base + rel_off)
                spos += 80
        elif cmd == 0x2 and cmdsize >= 24:  # LC_SYMTAB
            symtab_cmd = struct.unpack_from("<IIII", slice_data, pos + 8)
        elif cmd == 0xB and cmdsize >= 64:  # LC_DYSYMTAB
            dysymtab_cmd = struct.unpack_from("<II", slice_data, pos + 56)
        elif cmd in (0x22, 0x80000022) and cmdsize >= 48:  # LC_DYLD_INFO / LC_DYLD_INFO_ONLY
            dyld_info_cmd = struct.unpack_from("<10I", slice_data, pos + 8)
        elif cmd == 0x80000033 and cmdsize >= 16:  # LC_DYLD_EXPORTS_TRIE
            exports_trie_cmd = struct.unpack_from("<II", slice_data, pos + 8)
        elif cmd == 0x80000034 and cmdsize >= 16:  # LC_DYLD_CHAINED_FIXUPS
            chained_fixups_cmd = struct.unpack_from("<II", slice_data, pos + 8)
        elif cmd == 0x26 and cmdsize >= 16:  # LC_FUNCTION_STARTS
            fs_off, fs_sz = struct.unpack_from("<II", slice_data, pos + 8)
            img.func_starts_off = int(fs_off)
            img.func_starts_size = int(fs_sz)
        elif cmd in (0x21, 0x2C) and cmdsize >= 20:  # LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64
            c_off, c_sz, c_id = struct.unpack_from("<III", slice_data, pos + 8)
            img.crypt_off = int(c_off)
            img.crypt_size = int(c_sz)
            img.crypt_id = int(c_id)
            img.encrypted = bool(c_id != 0)
        elif cmd in (0xC, 0x80000018, 0x8000001F, 0x20) and cmdsize >= 24:  # LC_LOAD*_DYLIB / LC_REEXPORT_DYLIB
            name_off = struct.unpack_from("<I", slice_data, pos + 8)[0]
            if 12 <= name_off < cmdsize:
                raw_nm = slice_data[pos + name_off:pos + cmdsize].split(b"\x00", 1)[0].decode("utf-8", "replace")
                if raw_nm and raw_nm not in img.needed_libs:
                    img.needed_libs.append(raw_nm)
        pos += cmdsize

    symtab_names: list[str] = []
    if symtab_cmd:
        symoff, nsyms, stroff, strsize = symtab_cmd
        if nsyms > 0 and (
            symoff >= len(slice_data)
            or symoff + min(nsyms, 500000) * 16 > len(slice_data)
            or stroff >= len(slice_data)
            or stroff + strsize > len(slice_data)
        ):
            img.truncated_tables.append("LC_SYMTAB")
        if symoff < len(slice_data) and stroff < len(slice_data):
            strtab = slice_data[stroff:min(len(slice_data), stroff + strsize)]
            max_avail = min(nsyms, 500000, max(0, (len(slice_data) - symoff) // 16))
            for i in range(max_avail):
                n_strx, n_type, _n_sect, _n_desc, n_value = struct.unpack_from("<IBBHQ", slice_data, symoff + i * 16)
                name = ""
                if (n_type & 0xE0) == 0 and n_strx < len(strtab):
                    end = strtab.find(b"\x00", n_strx)
                    if end > n_strx:
                        name = strtab[n_strx:end].decode("utf-8", "replace")
                symtab_names.append(name)
                if name and n_value > 0 and (n_type & 0x0E) == 0x0E:
                    img.symbols[name] = n_value
                    img.addr_to_sym.setdefault(n_value, name)
    if dyld_info_cmd:
        if any(off and sz and off + sz > len(slice_data) for off, sz in zip(dyld_info_cmd[0::2], dyld_info_cmd[1::2])):
            img.truncated_tables.append("LC_DYLD_INFO")
        _parse_macho_dyld_info(slice_data, dyld_info_cmd, raw_segments, img, text_base=text_base)
    if exports_trie_cmd:
        if exports_trie_cmd[0] and exports_trie_cmd[1] and exports_trie_cmd[0] + exports_trie_cmd[1] > len(slice_data):
            img.truncated_tables.append("LC_DYLD_EXPORTS_TRIE")
        _parse_macho_exports_trie(slice_data, exports_trie_cmd[0], exports_trie_cmd[1], text_base, img)
    if chained_fixups_cmd:
        if chained_fixups_cmd[0] and chained_fixups_cmd[1] and chained_fixups_cmd[0] + chained_fixups_cmd[1] > len(slice_data):
            img.truncated_tables.append("LC_DYLD_CHAINED_FIXUPS")
        _parse_macho_chained_fixups(
            slice_data,
            chained_fixups_cmd[0],
            chained_fixups_cmd[1],
            raw_segments,
            text_base,
            img,
        )
    # Recover GOT & stub imports from read-only __TEXT + __LINKEDIT via LC_DYSYMTAB indirect symbol table
    # (essential for live-memory iOS 16+ dumps where dyld overwrote chained fixup slots in __DATA_CONST/__DATA).
    if dysymtab_cmd and symtab_names and indirect_sections:
        ind_off, n_ind = dysymtab_cmd
        if n_ind > 0 and (ind_off >= len(slice_data) or ind_off + min(n_ind, 500000) * 4 > len(slice_data)):
            img.truncated_tables.append("LC_DYSYMTAB")
        if ind_off < len(slice_data) and n_ind > 0:
            max_ind = min(n_ind, 500000, max(0, (len(slice_data) - ind_off) // 4))
            for sec_type, _sectname, s_addr, s_size, s_off, res1, res2 in indirect_sections:
                if res1 >= max_ind:
                    continue
                if sec_type in (0x6, 0x7):  # S_NON_LAZY_SYMBOL_POINTERS / S_LAZY_SYMBOL_POINTERS
                    cnt = min(s_size // 8, max_ind - res1)
                    for i in range(cnt):
                        sym_idx = struct.unpack_from("<I", slice_data, ind_off + (res1 + i) * 4)[0]
                        if (sym_idx & 0xC0000000) != 0 or sym_idx >= len(symtab_names):
                            continue
                        sname = symtab_names[sym_idx]
                        if sname:
                            img.imports.setdefault(s_addr + i * 8, sname)
                elif sec_type == 0x8:  # S_SYMBOL_STUBS (__stubs / __auth_stubs)
                    stub_sz = res2 if res2 >= 8 else 12
                    cnt = min(s_size // stub_sz, max_ind - res1)
                    for i in range(cnt):
                        sym_idx = struct.unpack_from("<I", slice_data, ind_off + (res1 + i) * 4)[0]
                        if (sym_idx & 0xC0000000) != 0 or sym_idx >= len(symtab_names):
                            continue
                        sname = symtab_names[sym_idx]
                        if not sname:
                            continue
                        stub_va = s_addr + i * stub_sz
                        img.stub_symbols.setdefault(stub_va, sname)
                        stub_off = s_off + i * stub_sz
                        if 0 <= stub_off and stub_off + 8 <= len(slice_data):
                            stub_raw = slice_data[stub_off:min(len(slice_data), stub_off + stub_sz)]
                            got_va = decode_arm64_stub_got_va(stub_raw, stub_va)
                            if got_va is not None:
                                img.imports.setdefault(got_va, sname)
    # Fallback: populate stub_symbols for __stubs / __auth_stubs from img.imports when LC_DYSYMTAB was absent/incomplete
    if img.imports and indirect_sections:
        for sec_type, _sectname, s_addr, s_size, s_off, _res1, res2 in indirect_sections:
            if sec_type != 0x8:
                continue
            stub_sz = res2 if res2 >= 8 else 12
            cnt = s_size // stub_sz
            for i in range(cnt):
                stub_va = s_addr + i * stub_sz
                if stub_va in img.stub_symbols:
                    continue
                stub_off = s_off + i * stub_sz
                if 0 <= stub_off and stub_off + 8 <= len(slice_data):
                    stub_raw = slice_data[stub_off:min(len(slice_data), stub_off + stub_sz)]
                    got_va = decode_arm64_stub_got_va(stub_raw, stub_va)
                    if got_va is not None and got_va in img.imports:
                        img.stub_symbols[stub_va] = img.imports[got_va]
    # Reconcile __mod_init_func entries whose raw on-disk value was a chained rebase slot
    if img.init_array and img.relatives:
        mod_sec = next((s for s in img.sections if s.name == "__mod_init_func"), None)
        if mod_sec is not None:
            fixed_inits: list[int] = []
            for idx_i in range(mod_sec.size // 8):
                slot_va = mod_sec.vaddr + idx_i * 8
                if slot_va in img.relatives:
                    fixed_inits.append(img.relatives[slot_va] & 0x00FFFFFFFFFFFFFF)
                elif idx_i < len(img.init_array):
                    fixed_inits.append(img.init_array[idx_i])
            if fixed_inits:
                img.init_array = fixed_inits
    _ = slice_off
    return img


def _parse_macho_exports_trie(
    slice_data: bytes,
    exp_off: int,
    exp_sz: int,
    text_base: int,
    img: LoadedImage,
) -> None:
    """Decode Mach-O `LC_DYLD_EXPORTS_TRIE` / `LC_DYLD_INFO` export prefix trie into `img.symbols`."""
    if not exp_off or not exp_sz or exp_off + exp_sz > len(slice_data):
        return
    trie = slice_data[exp_off:exp_off + exp_sz]
    stack: list[tuple[int, str, int]] = [(0, "", 0)]
    visited: set[tuple[int, str]] = set()
    parsed = 0
    max_symbols = 200000

    while stack and parsed < max_symbols:
        node_off, prefix, depth = stack.pop()
        if depth > 128 or node_off < 0 or node_off >= len(trie):
            continue
        vkey = (node_off, prefix)
        if vkey in visited:
            continue
        visited.add(vkey)
        try:
            term_sz, pos = _decode_uleb128(trie, node_off)
        except ValueError:
            continue
        if term_sz > 0 and pos + term_sz <= len(trie):
            t_end = pos + term_sz
            try:
                flags, tpos = _decode_uleb128(trie, pos)
                kind = flags & 0x03
                is_reexport = bool(flags & 0x08)
                is_stub_resolver = bool(flags & 0x10)
                if not is_reexport and prefix:
                    sym_off, tpos = _decode_uleb128(trie, tpos)
                    if is_stub_resolver and tpos < t_end:
                        _resolver_off, _ = _decode_uleb128(trie, tpos)
                    sym_va = sym_off if kind == 2 else (text_base + sym_off)
                    if sym_va > 0:
                        img.symbols.setdefault(prefix, sym_va)
                        img.addr_to_sym.setdefault(sym_va, prefix)
                        parsed += 1
            except ValueError:
                pass
            pos = t_end
        if pos >= len(trie):
            continue
        child_cnt = trie[pos]
        pos += 1
        children: list[tuple[int, str, int]] = []
        for _ in range(child_cnt):
            nul = trie.find(b"\x00", pos)
            if nul < 0 or nul + 1 >= len(trie):
                break
            edge = trie[pos:nul].decode("utf-8", "replace")
            pos = nul + 1
            try:
                child_off, pos = _decode_uleb128(trie, pos)
            except ValueError:
                break
            if 0 < child_off < len(trie):
                children.append((child_off, prefix + edge, depth + 1))
        for item in reversed(children):
            stack.append(item)


def _parse_macho_dyld_info(
    slice_data: bytes,
    dyld_info: tuple[int, ...],
    raw_segments: list[tuple[str, int, int, int]],
    img: LoadedImage,
    *,
    text_base: int = 0,
) -> None:
    """Decode LC_DYLD_INFO / LC_DYLD_INFO_ONLY rebase, bind, weak_bind, lazy_bind, and export trie."""
    rebase_off, rebase_sz, bind_off, bind_sz, weak_off, weak_sz, lazy_off, lazy_sz, exp_off, exp_sz = dyld_info

    def _seg_va(seg_idx: int, seg_off: int) -> int | None:
        if 0 <= seg_idx < len(raw_segments):
            return raw_segments[seg_idx][1] + seg_off
        return None

    # 1. Rebase stream
    if rebase_off and rebase_sz and rebase_off + rebase_sz <= len(slice_data):
        stream = slice_data[rebase_off:rebase_off + rebase_sz]
        pos = 0
        seg_idx = 0
        seg_off = 0
        try:
            while pos < len(stream):
                b = stream[pos]
                pos += 1
                op = b & 0xF0
                imm = b & 0x0F
                if op == 0x00:  # REBASE_OPCODE_DONE
                    break
                elif op == 0x10:  # SET_TYPE_IMM
                    pass
                elif op == 0x20:  # SET_SEGMENT_AND_OFFSET_ULEB
                    seg_idx = imm
                    seg_off, pos = _decode_uleb128(stream, pos)
                elif op == 0x30:  # ADD_ADDR_ULEB
                    delta, pos = _decode_uleb128(stream, pos)
                    seg_off = (seg_off + delta) & 0xFFFFFFFFFFFFFFFF
                elif op == 0x40:  # ADD_ADDR_IMM_SCALED
                    seg_off += imm * 8
                elif op == 0x50:  # DO_REBASE_IMM_TIMES
                    for _ in range(imm):
                        va = _seg_va(seg_idx, seg_off)
                        if va is not None:
                            raw_v = img.read_va(va, 8)
                            if raw_v and len(raw_v) == 8:
                                img.relatives[va] = struct.unpack("<Q", raw_v)[0]
                        seg_off += 8
                elif op == 0x60:  # DO_REBASE_ULEB_TIMES
                    cnt, pos = _decode_uleb128(stream, pos)
                    for _ in range(min(cnt, 200000)):
                        va = _seg_va(seg_idx, seg_off)
                        if va is not None:
                            raw_v = img.read_va(va, 8)
                            if raw_v and len(raw_v) == 8:
                                img.relatives[va] = struct.unpack("<Q", raw_v)[0]
                        seg_off += 8
                elif op == 0x70:  # DO_REBASE_ADD_ADDR_ULEB
                    va = _seg_va(seg_idx, seg_off)
                    if va is not None:
                        raw_v = img.read_va(va, 8)
                        if raw_v and len(raw_v) == 8:
                            img.relatives[va] = struct.unpack("<Q", raw_v)[0]
                    delta, pos = _decode_uleb128(stream, pos)
                    seg_off = (seg_off + 8 + delta) & 0xFFFFFFFFFFFFFFFF
                elif op == 0x80:  # DO_REBASE_ULEB_TIMES_SKIPPING_ULEB
                    cnt, pos = _decode_uleb128(stream, pos)
                    skip, pos = _decode_uleb128(stream, pos)
                    for _ in range(min(cnt, 200000)):
                        va = _seg_va(seg_idx, seg_off)
                        if va is not None:
                            raw_v = img.read_va(va, 8)
                            if raw_v and len(raw_v) == 8:
                                img.relatives[va] = struct.unpack("<Q", raw_v)[0]
                        seg_off = (seg_off + 8 + skip) & 0xFFFFFFFFFFFFFFFF
        except ValueError:
            img.truncated_tables.append("LC_DYLD_INFO:rebase")

    # 2. Bind / Weak-Bind / Lazy-Bind streams
    def _decode_bind_stream(b_off: int, b_sz: int, *, lazy: bool = False, label: str = "bind") -> None:
        if not b_off or not b_sz or b_off + b_sz > len(slice_data):
            return
        stream = slice_data[b_off:b_off + b_sz]
        pos = 0
        seg_idx = 0
        seg_off = 0
        sym_name = ""
        addend = 0
        try:
            while pos < len(stream):
                b = stream[pos]
                pos += 1
                op = b & 0xF0
                imm = b & 0x0F
                if op == 0x00:  # BIND_OPCODE_DONE
                    if not lazy:
                        break
                elif op == 0x10:  # SET_DYLIB_ORDINAL_IMM
                    pass
                elif op == 0x20:  # SET_DYLIB_ORDINAL_ULEB
                    _, pos = _decode_uleb128(stream, pos)
                elif op == 0x30:  # SET_DYLIB_SPECIAL_IMM
                    pass
                elif op == 0x40:  # SET_SYMBOL_TRAILING_FLAGS_IMM
                    end = stream.find(b"\x00", pos)
                    if end < 0:
                        break
                    sym_name = stream[pos:end].decode("utf-8", "replace")
                    pos = end + 1
                elif op == 0x50:  # SET_TYPE_IMM
                    pass
                elif op == 0x60:  # SET_ADDEND_SLEB
                    addend, pos = _decode_sleb128(stream, pos)
                elif op == 0x70:  # SET_SEGMENT_AND_OFFSET_ULEB
                    seg_idx = imm
                    seg_off, pos = _decode_uleb128(stream, pos)
                elif op == 0x80:  # ADD_ADDR_ULEB
                    delta, pos = _decode_uleb128(stream, pos)
                    seg_off = (seg_off + delta) & 0xFFFFFFFFFFFFFFFF
                elif op == 0x90:  # DO_BIND
                    va = _seg_va(seg_idx, seg_off)
                    if va is not None and sym_name:
                        img.imports[va] = sym_name
                        if addend:
                            img.import_addends[va] = addend
                    seg_off += 8
                elif op == 0xA0:  # DO_BIND_ADD_ADDR_ULEB
                    va = _seg_va(seg_idx, seg_off)
                    if va is not None and sym_name:
                        img.imports[va] = sym_name
                        if addend:
                            img.import_addends[va] = addend
                    delta, pos = _decode_uleb128(stream, pos)
                    seg_off = (seg_off + 8 + delta) & 0xFFFFFFFFFFFFFFFF
                elif op == 0xB0:  # DO_BIND_ADD_ADDR_IMM_SCALED
                    va = _seg_va(seg_idx, seg_off)
                    if va is not None and sym_name:
                        img.imports[va] = sym_name
                        if addend:
                            img.import_addends[va] = addend
                    seg_off += 8 + imm * 8
                elif op == 0xC0:  # DO_BIND_ULEB_TIMES_SKIPPING_ULEB
                    cnt, pos = _decode_uleb128(stream, pos)
                    skip, pos = _decode_uleb128(stream, pos)
                    for _ in range(min(cnt, 200000)):
                        va = _seg_va(seg_idx, seg_off)
                        if va is not None and sym_name:
                            img.imports[va] = sym_name
                            if addend:
                                img.import_addends[va] = addend
                        seg_off = (seg_off + 8 + skip) & 0xFFFFFFFFFFFFFFFF
                elif op == 0xD0:  # THREADED
                    subop = imm
                    if subop == 0:  # APPLY_TABLE_SIZE
                        _, pos = _decode_uleb128(stream, pos)
        except ValueError:
            img.truncated_tables.append(f"LC_DYLD_INFO:{label}")

    _decode_bind_stream(bind_off, bind_sz, lazy=False, label="bind")
    _decode_bind_stream(weak_off, weak_sz, lazy=False, label="weak_bind")
    _decode_bind_stream(lazy_off, lazy_sz, lazy=True, label="lazy_bind")
    if exp_off and exp_sz:
        _parse_macho_exports_trie(slice_data, exp_off, exp_sz, text_base, img)


def _parse_macho_chained_fixups(
    slice_data: bytes,
    dataoff: int,
    datasize: int,
    raw_segments: list[tuple[str, int, int, int]],
    text_base: int,
    img: LoadedImage,
) -> None:
    """Decode LC_DYLD_CHAINED_FIXUPS binds and rebases into `img.imports` and `img.relatives`.

    Stages all entries first and validates chain consistency before committing, so live-memory
    dumped iOS 16+ Mach-O binaries (where dyld already overwrote chained fixup slots with slid
    and/or PAC-signed pointers) do not pollute `img.relatives` or `img.imports`.
    """
    if datasize < 28 or dataoff + datasize > len(slice_data):
        return
    fixups_ver, starts_off, imports_off, symbols_off, imports_cnt, imports_fmt, symbols_fmt = struct.unpack_from(
        "<7I", slice_data, dataoff
    )
    if fixups_ver != 0:
        return
    sym_start = dataoff + symbols_off
    sym_end = dataoff + datasize
    if sym_start > sym_end:
        return
    sym_raw = slice_data[sym_start:sym_end]
    if symbols_fmt == 1:
        try:
            sym_blob = zlib.decompress(sym_raw)
        except Exception:
            return
    elif symbols_fmt == 0:
        sym_blob = sym_raw
    else:
        return

    def _read_sym(off: int) -> str:
        if off < 0 or off >= len(sym_blob):
            return ""
        end = sym_blob.find(b"\x00", off)
        if end < 0:
            end = len(sym_blob)
        return sym_blob[off:end].decode("utf-8", "replace")

    imp_pos = dataoff + imports_off
    imports_list: list[tuple[str, int]] = []
    cnt = min(imports_cnt, 200000)
    if imports_fmt == 1:  # DYLD_CHAINED_IMPORT
        if imp_pos + cnt * 4 > len(slice_data):
            return
        for i in range(cnt):
            w = struct.unpack_from("<I", slice_data, imp_pos + i * 4)[0]
            imports_list.append((_read_sym((w >> 9) & 0x7FFFFF), 0))
    elif imports_fmt == 2:  # DYLD_CHAINED_IMPORT_ADDEND
        if imp_pos + cnt * 8 > len(slice_data):
            return
        for i in range(cnt):
            w, addend = struct.unpack_from("<Ii", slice_data, imp_pos + i * 8)
            imports_list.append((_read_sym((w >> 9) & 0x7FFFFF), int(addend)))
    elif imports_fmt == 3:  # DYLD_CHAINED_IMPORT_ADDEND64
        if imp_pos + cnt * 16 > len(slice_data):
            return
        for i in range(cnt):
            w, addend = struct.unpack_from("<Qq", slice_data, imp_pos + i * 16)
            imports_list.append((_read_sym((w >> 32) & 0xFFFFFFFF), int(addend)))
    else:
        return

    starts_base = dataoff + starts_off
    if starts_base + 4 > len(slice_data):
        return
    seg_count = struct.unpack_from("<I", slice_data, starts_base)[0]

    seg_lo = min((s.vaddr for s in img.segments if s.memsz > 0), default=text_base)
    seg_hi = max(
        (s.vaddr + max(s.memsz, s.filesz) for s in img.segments if s.memsz > 0),
        default=text_base + len(slice_data),
    )

    staged_imports: dict[int, str] = {}
    staged_addends: dict[int, int] = {}
    staged_relatives: dict[int, int] = {}
    total_slots = 0
    valid_binds = 0
    invalid_bind_ordinals = 0
    out_of_page_steps = 0
    out_of_image_rebases = 0

    for si in range(min(seg_count, 256)):
        if starts_base + 4 + (si + 1) * 4 > len(slice_data):
            break
        seg_info_rel = struct.unpack_from("<I", slice_data, starts_base + 4 + si * 4)[0]
        if seg_info_rel == 0:
            continue
        seg_info_pos = starts_base + seg_info_rel
        if seg_info_pos + 22 > len(slice_data):
            continue
        _info_sz, page_size, ptr_fmt, seg_offset, _max_valid, page_count = struct.unpack_from(
            "<IHHQIH", slice_data, seg_info_pos
        )
        if page_size == 0 or page_count == 0:
            continue
        if si < len(raw_segments):
            _sname, seg_vmaddr, seg_fileoff, _seg_filesz = raw_segments[si]
        else:
            seg_vmaddr = text_base + seg_offset
            seg_fileoff = seg_offset
        starts_arr_pos = seg_info_pos + 22
        if starts_arr_pos + page_count * 2 > len(slice_data):
            continue
        for pi in range(page_count):
            ps = struct.unpack_from("<H", slice_data, starts_arr_pos + pi * 2)[0]
            if ps == 0xFFFF:  # DYLD_CHAINED_PTR_START_NONE
                continue
            chain_starts: list[int] = []
            if ps & 0x8000:  # DYLD_CHAINED_PTR_START_MULTI
                ov_idx = ps & 0x7FFF
                for _ in range(1024):
                    ov_pos = starts_arr_pos + ov_idx * 2
                    if ov_pos + 2 > len(slice_data):
                        break
                    sub = struct.unpack_from("<H", slice_data, ov_pos)[0]
                    chain_starts.append(sub & 0x7FFF)
                    if sub & 0x8000:  # DYLD_CHAINED_PTR_START_LAST
                        break
                    ov_idx += 1
            else:
                chain_starts.append(ps)
            page_file_base = seg_fileoff + pi * page_size
            page_vm_base = seg_vmaddr + pi * page_size
            max_steps = (page_size // 4) + 1
            for start_off in chain_starts:
                cur_off = start_off
                for _ in range(max_steps):
                    file_pos = page_file_base + cur_off
                    slot_va = page_vm_base + cur_off
                    if file_pos + 8 > len(slice_data):
                        break
                    raw = struct.unpack_from("<Q", slice_data, file_pos)[0]
                    total_slots += 1
                    if ptr_fmt in (2, 6):  # DYLD_CHAINED_PTR_64 / DYLD_CHAINED_PTR_64_OFFSET
                        is_bind = (raw >> 63) & 1
                        step = ((raw >> 51) & 0xFFF) * 4
                        if is_bind:
                            ordinal = raw & 0xFFFFFF
                            inline_addend = (raw >> 24) & 0xFF
                            if ordinal < len(imports_list):
                                sym_name, sym_addend = imports_list[ordinal]
                                if sym_name:
                                    staged_imports[slot_va] = sym_name
                                    valid_binds += 1
                                    tot_add = sym_addend + inline_addend
                                    if tot_add:
                                        staged_addends[slot_va] = tot_add
                                else:
                                    invalid_bind_ordinals += 1
                            else:
                                invalid_bind_ordinals += 1
                        else:
                            target = raw & 0xFFFFFFFFF
                            high8 = (raw >> 36) & 0xFF
                            base_va = (text_base + target) if ptr_fmt == 6 else target
                            staged_relatives[slot_va] = base_va | (high8 << 56)
                            if not (seg_lo <= base_va <= seg_hi):
                                out_of_image_rebases += 1
                    elif ptr_fmt in (1, 7, 9, 10, 12):
                        # Apple mach-o/fixup-chains.h:
                        # 1=ARM64E (stride 8, target=vmaddr), 9=ARM64E_USERLAND (stride 8, target=vm_offset),
                        # 12=ARM64E_USERLAND24 (stride 8, 24-bit ordinal), 7=ARM64E_KERNEL (stride 4),
                        # 10=ARM64E_FIRMWARE (stride 4).
                        is_auth = (raw >> 63) & 1
                        is_bind = (raw >> 62) & 1
                        stride = 4 if ptr_fmt in (7, 10) else 8
                        step = ((raw >> 51) & 0x7FF) * stride
                        if is_bind:
                            ordinal = (raw & 0xFFFFFF) if ptr_fmt == 12 else (raw & 0xFFFF)
                            inline_addend = 0
                            if not is_auth:
                                a19 = (raw >> 32) & 0x7FFFF
                                inline_addend = a19 - (1 << 19) if (a19 & (1 << 18)) else a19
                            if ordinal < len(imports_list):
                                sym_name, sym_addend = imports_list[ordinal]
                                if sym_name:
                                    staged_imports[slot_va] = sym_name
                                    valid_binds += 1
                                    tot_add = sym_addend + inline_addend
                                    if tot_add:
                                        staged_addends[slot_va] = tot_add
                                else:
                                    invalid_bind_ordinals += 1
                            else:
                                invalid_bind_ordinals += 1
                        else:
                            if is_auth:
                                base_va = text_base + (raw & 0xFFFFFFFF)
                                staged_relatives[slot_va] = base_va
                            else:
                                target = raw & 0x7FFFFFFFFFF
                                high8 = (raw >> 43) & 0xFF
                                base_va = (text_base + target) if ptr_fmt in (7, 9, 10, 12) else target
                                staged_relatives[slot_va] = base_va | (high8 << 56)
                            if not (seg_lo <= base_va <= seg_hi):
                                out_of_image_rebases += 1
                    else:
                        break
                    if step == 0:
                        break
                    if cur_off + step >= page_size:
                        out_of_page_steps += 1
                        break
                    cur_off += step

    # Detect dyld-applied / live-overwritten pointer chains before committing
    corrupted = False
    if total_slots > 0:
        if len(imports_list) > 0 and valid_binds == 0:
            corrupted = True
        elif invalid_bind_ordinals > 0 and (
            valid_binds == 0 or invalid_bind_ordinals * 4 >= (valid_binds + invalid_bind_ordinals)
        ):
            corrupted = True
        elif out_of_page_steps > 0 and (
            out_of_page_steps >= 2 or out_of_page_steps * 4 >= total_slots
        ):
            corrupted = True
        elif out_of_image_rebases > 0 and (
            out_of_image_rebases * 4 >= max(1, len(staged_relatives))
        ):
            corrupted = True

    if corrupted:
        return

    img.imports.update(staged_imports)
    img.import_addends.update(staged_addends)
    img.relatives.update(staged_relatives)


_BINARY_CACHE_LOCK = threading.Lock()
_BINARY_CACHE: "OrderedDict[tuple[str, int, int, int], LoadedImage]" = OrderedDict()
_BINARY_CACHE_MAX = 16


def clear_binary_cache() -> None:
    """Clear the bounded LRU cache used by `load_binary(..., use_cache=True)`."""
    with _BINARY_CACHE_LOCK:
        _BINARY_CACHE.clear()


def load_binary(path: str | Path, *, use_cache: bool = True) -> LoadedImage:
    p = Path(path).expanduser()
    cache_key: tuple[str, int, int, int] | None = None
    if use_cache:
        try:
            st = p.stat()
            cache_key = (str(p.resolve()), st.st_mtime_ns, st.st_ctime_ns, st.st_size)
            with _BINARY_CACHE_LOCK:
                cached = _BINARY_CACHE.get(cache_key)
                if cached is not None:
                    _BINARY_CACHE.move_to_end(cache_key)
                    return cached
        except OSError:
            cache_key = None
    data = p.read_bytes()
    img = _load_elf(p, data) if data[:4] == b"\x7fELF" else _load_macho(p, data)
    if use_cache and cache_key is not None:
        with _BINARY_CACHE_LOCK:
            _BINARY_CACHE[cache_key] = img
            _BINARY_CACHE.move_to_end(cache_key)
            while len(_BINARY_CACHE) > _BINARY_CACHE_MAX:
                _BINARY_CACHE.popitem(last=False)
    return img


# ---------------------------------------------------------------------------
# Mach-O ObjC / CFString Offline Indexer (automates Meituan method_index + cfstr_map)
# ---------------------------------------------------------------------------
def decode_chained_ptr(raw_u64: int, image_base: int = 0x100000000) -> int:
    """Decode arm64e/arm64 chained fixup rebase pointer when bit63 == 0."""
    if raw_u64 == 0:
        return 0
    if raw_u64 & (1 << 63):
        return 0  # bind, not rebase
    if raw_u64 >= image_base and raw_u64 < (image_base + 0x100000000):
        return raw_u64
    return image_base + (raw_u64 & 0xFFFFFFFFF)


def index_macho_cfstrings(img: LoadedImage, *, limit: int = 50000) -> list[dict[str, Any]]:
    """Fast offline index of Mach-O __cfstring entries (va -> text), with ARM64e PAC stripping & live ASLR slide inference."""
    if img.fmt != "macho":
        return []
    sec = next((s for s in img.sections if s.name == "__cfstring"), None)
    if sec is None:
        return []
    text_seg = next((s for s in img.segments if s.name == "__TEXT"), None)
    text_base = text_seg.vaddr if text_seg is not None else 0x100000000
    img_lo = min((s.vaddr for s in img.segments if s.memsz > 0), default=text_base)
    img_hi = max((s.vaddr + max(s.memsz, s.filesz) for s in img.segments if s.memsz > 0), default=text_base + len(img.data))
    utf8_secs = [s for s in img.sections if s.name == "__cstring" and s.size > 0]
    utf16_secs = [s for s in img.sections if s.name == "__ustring" and s.size > 0]
    str_secs = utf8_secs + utf16_secs

    def _in_sections(va: int, secs: list[Section]) -> bool:
        return any(s.vaddr <= va < s.vaddr + s.size for s in secs)

    def _is_valid_cfstr_at(str_va: int, length: int, is_utf16: bool) -> bool:
        if str_va <= 0 or length < 0 or length > 4096:
            return False
        unit = 2 if is_utf16 else 1
        byte_len = length * unit
        raw_s = img.read_va(str_va, byte_len)
        if raw_s is None:
            return False
        # Require NUL terminator when readable within image
        term = img.read_va(str_va + byte_len, unit)
        if term is not None and term != (b"\x00\x00" if is_utf16 else b"\x00"):
            return False
        if length == 0:
            return term == (b"\x00\x00" if is_utf16 else b"\x00")
        try:
            text = raw_s.decode("utf-16-le" if is_utf16 else "utf-8", errors="strict")
        except UnicodeDecodeError:
            return False
        if "\x00" in text:
            return False
        printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
        return printable * 100 >= len(text) * 85

    count = min(sec.size // 32, limit)
    # Sample entries to detect whether live-memory runtime ASLR slide inference is needed
    sample_cap = min(count, 128)
    samples: list[tuple[int, bool, int, int]] = []  # (clean_ptr, is_utf16, length, raw_ptr)
    direct_valid = 0
    out_of_bounds = 0
    for i in range(sample_cap):
        va = sec.vaddr + i * 32
        off = sec.fileoff + i * 32
        if off + 32 > len(img.data):
            break
        _isa, flags, raw_ptr, length = struct.unpack_from("<QQQQ", img.data, off)
        if length > 4096 or raw_ptr == 0:
            continue
        is_utf16 = bool(flags & 0x10)
        rel_ptr = img.relatives.get(va + 16)
        if rel_ptr is not None:
            cand_rel = strip_arm64_pac(rel_ptr, va_bits=40)
            if _is_valid_cfstr_at(cand_rel, int(length), is_utf16):
                direct_valid += 1
                continue
        clean_ptr = strip_arm64_pac(raw_ptr, va_bits=40)
        samples.append((clean_ptr, is_utf16, int(length), raw_ptr))
        target_secs = (utf16_secs if is_utf16 else utf8_secs) or str_secs
        in_str_sec = _in_sections(clean_ptr, target_secs) if target_secs else (img_lo <= clean_ptr < img_hi)
        if in_str_sec and _is_valid_cfstr_at(clean_ptr, int(length), is_utf16):
            direct_valid += 1
        else:
            chained = decode_chained_ptr(raw_ptr, image_base=text_base)
            if chained and chained != clean_ptr and _is_valid_cfstr_at(chained, int(length), is_utf16):
                direct_valid += 1
            elif not in_str_sec:
                out_of_bounds += 1

    inferred_slide = 0
    if out_of_bounds > 0 and out_of_bounds > direct_valid and samples:
        candidate_slides: dict[int, int] = {}
        probe_samples = [s for s in samples if s[2] >= 1][:16] or samples[:16]
        for clean_ptr, is_utf16, ln, _raw_ptr in probe_samples:
            target_secs = (utf16_secs if is_utf16 else utf8_secs) or str_secs
            if not target_secs:
                target_secs = [s for s in img.sections if not s.executable and s.size > 0]
            page_off = clean_ptr & 0xFFF
            unit = 2 if is_utf16 else 1
            byte_len = ln * unit
            for cs in target_secs:
                if cs.size < byte_len or cs.fileoff >= len(img.data):
                    continue
                first_va = (cs.vaddr & ~0xFFF) + page_off
                if first_va < cs.vaddr:
                    first_va += 0x1000
                sec_end = cs.vaddr + cs.size
                pages_checked = 0
                cur_va = first_va
                while cur_va + byte_len <= sec_end and pages_checked < 16384:
                    pages_checked += 1
                    slide_cand = clean_ptr - cur_va
                    if slide_cand > 0 and (slide_cand & 0xFFF) == 0:
                        if _is_valid_cfstr_at(cur_va, ln, is_utf16):
                            candidate_slides[slide_cand] = candidate_slides.get(slide_cand, 0) + 1
                    cur_va += 0x1000

        best_slide = 0
        best_score = direct_valid
        # Score top distinct candidate slides across all sampled entries
        ranked_cands = sorted(candidate_slides.items(), key=lambda kv: -kv[1])[:32]
        for slide_cand, _votes in ranked_cands:
            score = 0
            for clean_ptr, is_utf16, ln, _raw_ptr in samples:
                if clean_ptr < slide_cand:
                    continue
                unslid_va = clean_ptr - slide_cand
                target_secs = (utf16_secs if is_utf16 else utf8_secs) or str_secs
                if target_secs and not _in_sections(unslid_va, target_secs):
                    continue
                if _is_valid_cfstr_at(unslid_va, ln, is_utf16):
                    score += 1
            if score > best_score:
                best_score = score
                best_slide = slide_cand
        if best_slide > 0 and best_score >= max(1, min(len(samples), 2) if len(samples) >= 2 else 1):
            inferred_slide = best_slide

    out: list[dict[str, Any]] = []
    # Each CFConstantString is 32 bytes: [isa, flags, data_ptr, length]
    for i in range(count):
        va = sec.vaddr + i * 32
        off = sec.fileoff + i * 32
        if off + 32 > len(img.data):
            break
        _isa, flags, raw_ptr, length = struct.unpack_from("<QQQQ", img.data, off)
        if length > 4096:
            continue
        rel_ptr = img.relatives.get(va + 16)
        clean_ptr = strip_arm64_pac(rel_ptr if rel_ptr is not None else raw_ptr, va_bits=40)
        if inferred_slide > 0 and clean_ptr >= inferred_slide and not (img_lo <= clean_ptr < img_hi):
            str_va = clean_ptr - inferred_slide
        elif img_lo <= clean_ptr < img_hi:
            str_va = clean_ptr
        elif rel_ptr is not None:
            str_va = clean_ptr
        else:
            str_va = decode_chained_ptr(raw_ptr, image_base=text_base)
        is_utf16 = bool(flags & 0x10)
        byte_len = int(length) * (2 if is_utf16 else 1)
        raw_s = img.read_va(str_va, byte_len) if str_va else None
        if raw_s is None:
            continue
        try:
            text = raw_s.decode("utf-16-le" if is_utf16 else "utf-8", errors="replace")
        except Exception:
            continue
        out.append({"cfstrVa": hex(va), "strVa": hex(str_va), "len": int(length), "text": text})
    return out
