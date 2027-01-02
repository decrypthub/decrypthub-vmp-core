"""Zero-full-trace differential dataflow stage locator & modified crypto constant/table differ.

Capabilities:
1. `probe_pipeline_stages()`: Uses lightweight differential `UC_HOOK_MEM_WRITE` aggregation
   (zero instruction disassembly overhead) across base vs. perturbed inputs to automatically
   segment an obfuscated signing/crypto function into ordered intermediate dataflow stages
   (e.g., plaintext assembly -> hash/cipher core -> custom encoding) with exact writer PCs,
   input sensitivity tags, entropy, and intermediate plaintext/hex previews.
2. `detect_modified_crypto_tables()`: Scans static binary sections and live emulator memory
   for custom/modified Base64 alphabets, standard/modified AES S-Boxes & custom 256-byte
   permutations, and standard/partially-modified MD5/SHA-1/SHA-256/SM3 IVs.
"""
from __future__ import annotations

import math
import struct
from pathlib import Path
from typing import Any, Callable

try:
    from unicorn import UC_HOOK_MEM_WRITE, arm64_const as A
except ImportError:  # pragma: no cover
    UC_HOOK_MEM_WRITE = 0
    A = None  # type: ignore[assignment]

from .aes_scanner import _AES_SBOX
from .binary_loader import LoadedImage, load_binary
from .emu_stubs import _HEAP_BASE, _IMG_BASE, _STUB_BASE, _STUB_SIZE, _TLS_BASE, _PAGE
from .emu_workbench import Arm64EmuWorkbench

_STD_B64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_URL_B64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_STD_B64_SET = frozenset(_STD_B64)
_AES_INV_SBOX = bytes(next(i for i in range(256) if _AES_SBOX[i] == v) for v in range(256))

_HASH_IVS: tuple[tuple[str, tuple[int, ...], int], ...] = (
    ("MD5", (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476), 2),
    ("SHA1", (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0), 3),
    (
        "SHA256",
        (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19),
        4,
    ),
    (
        "SM3",
        (0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600, 0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E),
        4,
    ),
)


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts: dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    p = sum(1 for b in data if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    return p / len(data)


def _classify_stage_buffer(data: bytes, ent: float) -> str:
    if not data:
        return "empty"
    pr = _printable_ratio(data)
    if pr >= 0.90:
        b64_like = sum(1 for b in data if (0x30 <= b <= 0x39) or (0x41 <= b <= 0x5A) or (0x61 <= b <= 0x7A) or b in b"+/=-_")
        if len(data) >= 12 and (b64_like / len(data)) >= 0.95 and ent >= 3.2 and b" " not in data and b"&" not in data and b"=" not in data[:-2]:
            return "base64-or-hex-encoded"
        return "ascii-plaintext"
    if ent >= 4.2 and len(data) in (16, 20, 28, 32, 48, 64):
        return "high-entropy-crypto-or-hash"
    if ent >= 6.0:
        return "high-entropy-crypto-or-hash"
    return "binary-buffer"


def _is_trivial_256_perm(chunk: bytes) -> bool:
    """Exclude identity (0..255), reverse (255..0), and simple affine byte tables (a*i + b mod 256)."""
    d0 = (chunk[1] - chunk[0]) & 0xFF
    if all(((chunk[i] - chunk[i - 1]) & 0xFF) == d0 for i in range(1, 256)):
        return True
    x0 = chunk[0]
    if all((chunk[i] ^ i) == x0 for i in range(256)):
        return True
    return False


def _scan_buffer_tables(buf: bytes, base_va: int, region: str) -> dict[str, list[dict[str, Any]]]:
    b64_hits: list[dict[str, Any]] = []
    sbox_hits: list[dict[str, Any]] = []
    iv_hits: list[dict[str, Any]] = []
    n = len(buf)

    # 1. Custom / Modified Base64 alphabet scanner (64 distinct printable ASCII bytes)
    if n >= 64:
        seen_b64_alphas: set[str] = set()
        i = 0
        while i <= n - 64:
            b0 = buf[i]
            if not (0x21 <= b0 <= 0x7E):
                i += 1
                continue
            chunk = buf[i:i + 64]
            if all(0x21 <= c <= 0x7E for c in chunk) and len(set(chunk)) == 64:
                overlap = sum(1 for c in chunk if c in _STD_B64_SET)
                if overlap >= 56:
                    alpha = chunk.decode("ascii")
                    if alpha not in seen_b64_alphas:
                        seen_b64_alphas.add(alpha)
                        if chunk == _STD_B64:
                            kind = "standard-base64"
                            diff_pos = 0
                        elif chunk == _URL_B64:
                            kind = "urlsafe-base64"
                            diff_pos = 2
                        else:
                            kind = "modified-base64-alphabet"
                            diff_pos = sum(1 for a, b in zip(chunk, _STD_B64) if a != b)
                        b64_hits.append({
                            "kind": kind,
                            "va": hex(base_va + i),
                            "region": region,
                            "alphabet": alpha,
                            "overlapWithStandard": overlap,
                            "diffPositionsFromStandard": diff_pos,
                        })
                    i += 64
                    continue
            i += 1

    # 2. Standard / Modified AES S-Box & custom 256-byte permutation table scanner (O(n) sliding window)
    if n >= 256:
        counts = [0] * 256
        distinct = 0
        for idx in range(256):
            v = buf[idx]
            if counts[v] == 0:
                distinct += 1
            counts[v] += 1
        pos = 0
        skip_until = -1
        while pos <= n - 256:
            if distinct == 256 and pos >= skip_until:
                chunk = buf[pos:pos + 256]
                if not _is_trivial_256_perm(chunk):
                    fwd_match = sum(1 for a, b in zip(chunk, _AES_SBOX) if a == b)
                    inv_match = sum(1 for a, b in zip(chunk, _AES_INV_SBOX) if a == b)
                    if fwd_match == 256:
                        kind = "standard-aes-sbox"
                        diff_cnt = 0
                    elif inv_match == 256:
                        kind = "standard-aes-inv-sbox"
                        diff_cnt = 0
                    elif fwd_match >= 16:
                        kind = "modified-aes-sbox"
                        diff_cnt = 256 - fwd_match
                    elif inv_match >= 16:
                        kind = "modified-aes-inv-sbox"
                        diff_cnt = 256 - inv_match
                    else:
                        kind = "custom-256-sbox-or-perm"
                        diff_cnt = 256 - max(fwd_match, inv_match)
                    sbox_hits.append({
                        "kind": kind,
                        "va": hex(base_va + pos),
                        "region": region,
                        "aesSboxMatchCount": fwd_match,
                        "aesInvSboxMatchCount": inv_match,
                        "diffCount": diff_cnt,
                        "previewHex": chunk[:32].hex(),
                    })
                    skip_until = pos + 256
            if pos + 256 >= n:
                break
            out_b = buf[pos]
            in_b = buf[pos + 256]
            counts[out_b] -= 1
            if counts[out_b] == 0:
                distinct -= 1
            if counts[in_b] == 0:
                distinct += 1
            counts[in_b] += 1
            pos += 1

    # 3. Standard & Partially-Modified Hash IV scanner (MD5 / SHA1 / SHA256 / SM3 in LE & BE)
    # Two-pass per endianness: find all 4-byte-aligned exact standard IVs first, then suppress
    # false-positive modified-* hits whose VA falls within +/- 16 bytes of any exact standard IV.
    align_pad = (-base_va) & 3
    if n - align_pad >= 16:
        word_count = (n - align_pad) // 4
        aligned_base = base_va + align_pad
        for endian, fmt_ch in (("le", "<"), ("be", ">")):
            words = struct.unpack_from(f"{fmt_ch}{word_count}I", buf, align_pad)
            std_iv_vas: list[int] = []
            # Pass 1: exact standard IV matches
            for algo, std_iv, _min_hits in _HASH_IVS:
                iv_len = len(std_iv)
                if word_count < iv_len:
                    continue
                first_w = std_iv[0]
                idx = 0
                while idx <= word_count - iv_len:
                    if words[idx] == first_w and words[idx:idx + iv_len] == std_iv:
                        hit_va = aligned_base + idx * 4
                        std_iv_vas.append(hit_va)
                        iv_hits.append({
                            "algo": algo,
                            "kind": f"standard-{algo.lower()}-iv",
                            "endian": endian,
                            "va": hex(hit_va),
                            "region": region,
                            "matchedWords": iv_len,
                            "totalWords": iv_len,
                            "actualIvHex": [hex(w) for w in std_iv],
                        })
                        idx += iv_len
                        continue
                    idx += 1
            # Pass 2: modified IV matches (skipping any misaligned window within +/- 16B of a standard IV)
            for algo, std_iv, min_hits in _HASH_IVS:
                iv_len = len(std_iv)
                if word_count < iv_len:
                    continue
                std_set = set(std_iv)
                idx = 0
                while idx <= word_count - iv_len:
                    if words[idx] not in std_set:
                        idx += 1
                        continue
                    win = words[idx:idx + iv_len]
                    exact_pos = sum(1 for a, b in zip(win, std_iv) if a == b)
                    if exact_pos == iv_len:
                        idx += iv_len
                        continue
                    set_hits = sum(1 for w in set(win) if w in std_set)
                    if exact_pos >= min_hits or set_hits >= max(min_hits + 1, iv_len - 1):
                        hit_va = aligned_base + idx * 4
                        if any(abs(hit_va - s_va) <= 16 for s_va in std_iv_vas):
                            idx += 1
                            continue
                        mod_words = [
                            {"index": j, "standard": hex(std_iv[j]), "actual": hex(win[j])}
                            for j in range(iv_len)
                            if win[j] != std_iv[j]
                        ]
                        iv_hits.append({
                            "algo": algo,
                            "kind": f"modified-{algo.lower()}-iv",
                            "endian": endian,
                            "va": hex(hit_va),
                            "region": region,
                            "matchedWords": exact_pos,
                            "totalWords": iv_len,
                            "actualIvHex": [hex(w) for w in win],
                            "modifiedWords": mod_words,
                        })
                        idx += iv_len
                        continue
                    idx += 1

    return {
        "base64Alphabets": b64_hits,
        "sboxTables": sbox_hits,
        "hashIvs": iv_hits,
    }


def detect_modified_crypto_tables(
    target: Arm64EmuWorkbench | LoadedImage | str | Path,
    *,
    extra_buffers: list[tuple[int, bytes, str]] | None = None,
) -> dict[str, Any]:
    """Scan a binary image and/or live Unicorn workbench for custom/modified Base64 alphabets,
    standard/modified AES S-Boxes & custom 256-byte permutations, and standard/modified Hash IVs."""
    regions: list[tuple[int, bytes, str]] = []
    if isinstance(target, Arm64EmuWorkbench):
        wb = target
        if wb.img is not None:
            for seg in wb.img.segments:
                if seg.memsz > 0 and seg.name != "__PAGEZERO" and seg.memsz <= 16 * 1024 * 1024:
                    va = seg.vaddr + wb.image_slide
                    try:
                        blob = bytes(wb.uc.mem_read(va, seg.memsz))
                        regions.append((va, blob, f"image:{seg.name}"))
                    except Exception:
                        pass
        heap_used = wb._heap_cursor - _HEAP_BASE
        if 16 <= heap_used <= 4 * 1024 * 1024:
            try:
                regions.append((_HEAP_BASE, bytes(wb.uc.mem_read(_HEAP_BASE, heap_used)), "live-heap"))
            except Exception:
                pass
    else:
        img = target if isinstance(target, LoadedImage) else load_binary(target)
        for sec in img.sections:
            if not sec.executable and sec.size >= 16 and sec.size <= 16 * 1024 * 1024:
                blob = img.read_va(sec.vaddr, sec.size)
                if blob:
                    regions.append((sec.vaddr, blob, f"section:{sec.name}"))
        if not regions:
            for seg in img.segments:
                if not seg.executable and seg.filesz >= 16 and seg.filesz <= 16 * 1024 * 1024:
                    blob = img.data[seg.fileoff:seg.fileoff + seg.filesz]
                    if blob:
                        regions.append((seg.vaddr, blob, f"segment:{seg.name}"))

    if extra_buffers:
        regions.extend(extra_buffers)

    b64_all: list[dict[str, Any]] = []
    sbox_all: list[dict[str, Any]] = []
    iv_all: list[dict[str, Any]] = []
    seen_b64: set[tuple[str, str]] = set()
    seen_sbox: set[tuple[str, str]] = set()
    seen_iv: set[tuple[str, str, str]] = set()

    for base_va, blob, label in regions:
        hit = _scan_buffer_tables(blob, base_va, label)
        for item in hit["base64Alphabets"]:
            k = (item["kind"], item["alphabet"])
            if k not in seen_b64:
                seen_b64.add(k)
                b64_all.append(item)
        for item in hit["sboxTables"]:
            k = (item["kind"], item["previewHex"])
            if k not in seen_sbox:
                seen_sbox.add(k)
                sbox_all.append(item)
        for item in hit["hashIvs"]:
            k = (item["algo"], item["kind"], ",".join(item["actualIvHex"]))
            if k not in seen_iv:
                seen_iv.add(k)
                iv_all.append(item)

    modified_count = (
        sum(1 for x in b64_all if x["kind"] == "modified-base64-alphabet")
        + sum(1 for x in sbox_all if x["kind"].startswith(("modified-", "custom-")))
        + sum(1 for x in iv_all if x["kind"].startswith("modified-"))
    )
    return {
        "modifiedCount": modified_count,
        "base64Alphabets": b64_all[:32],
        "sboxTables": sbox_all[:32],
        "hashIvs": iv_all[:32],
    }


def probe_pipeline_stages(
    workbench_or_binary: Arm64EmuWorkbench | str | Path,
    target: str | int,
    make_base_call: Callable[[Arm64EmuWorkbench], tuple[list[int], Callable[[Arm64EmuWorkbench], bytes]]],
    perturbations: dict[str, Callable[[Arm64EmuWorkbench], tuple[list[int], Callable[[Arm64EmuWorkbench], bytes]]]],
    *,
    max_insns: int = 5_000_000,
    start_after_seq: int = 0,
    max_tracked_bytes: int = 131072,
    image_base: int = _IMG_BASE,
    include_modified_tables: bool = True,
) -> dict[str, Any]:
    """Segment an ARM64 function into ordered dataflow stages via zero-disasm differential memory writes.

    Compares memory writes of the baseline run against named input perturbations (e.g. payload flip,
    timestamp+1, nonce^1, device_id flip). Boilerplate stack saves that never vary across inputs are
    automatically discarded; surviving buffers are clustered into chronological stages with exact
    writer PCs, affected inputs, entropy, and intermediate plaintext/hex dumps.
    """
    wb = (
        workbench_or_binary
        if isinstance(workbench_or_binary, Arm64EmuWorkbench)
        else Arm64EmuWorkbench(workbench_or_binary, image_base=image_base)
    )
    clean_snap = wb.capture_clean_state()

    def _run_capture_writes(
        make_fn: Callable[[Arm64EmuWorkbench], tuple[list[int], Callable[[Arm64EmuWorkbench], bytes]]],
        *,
        record_meta: bool,
    ) -> tuple[dict[int, int], dict[int, tuple[int, int, set[int]]], dict[str, Any], bytes]:
        # addr -> final written byte; meta: addr -> (first_ord, last_ord, writer_pcs)
        byte_vals: dict[int, int] = {}
        byte_meta: dict[int, tuple[int, int, set[int]]] = {}
        write_ord = [0]

        def _on_w(uc: Any, _access: int, maddr: int, msize: int, value: int, _u: Any) -> None:
            if _STUB_BASE <= maddr < _STUB_BASE + _STUB_SIZE or _TLS_BASE - _PAGE <= maddr < _TLS_BASE + _PAGE * 7:
                return
            if len(byte_vals) >= max_tracked_bytes and maddr not in byte_vals:
                return
            w_ord = write_ord[0]
            write_ord[0] = w_ord + 1
            pc_now = int(uc.reg_read(A.UC_ARM64_REG_PC)) if record_meta else 0
            sz = min(max(1, int(msize)), 16)
            if sz <= 8:
                raw_v = (value & ((1 << (sz * 8)) - 1)).to_bytes(sz, "little")
            else:
                # 128-bit store: fall back to low 64-bit value if mem_read not yet updated
                raw_v = (value & ((1 << 64) - 1)).to_bytes(8, "little")
                sz = 8
            for off_b in range(sz):
                a_b = maddr + off_b
                byte_vals[a_b] = raw_v[off_b]
                if record_meta:
                    prev = byte_meta.get(a_b)
                    if prev is None:
                        byte_meta[a_b] = (w_ord, w_ord, {pc_now})
                    else:
                        if len(prev[2]) < 8:
                            prev[2].add(pc_now)
                        byte_meta[a_b] = (prev[0], w_ord, prev[2])

        ff_seq = max(0, int(start_after_seq))
        call_args, out_reader = make_fn(wb)
        if ff_seq > 0:
            ckpt = wb.capture_checkpoint(target, call_args, target_seq=ff_seq, base_snapshot=clean_snap)
            if ckpt.get("completed"):
                return byte_vals, byte_meta, {"target": ckpt["target"], "completed": True}, out_reader(wb)
            h_w = wb.uc.hook_add(UC_HOOK_MEM_WRITE, _on_w)
            try:
                run_res = wb.resume_from_checkpoint(
                    ckpt,
                    max_insns=max_insns,
                    record_trace=False,
                    scan_aes_schedules=False,
                    count_insns=False,
                )
                out_bytes = out_reader(wb)
            finally:
                wb.uc.hook_del(h_w)
            return byte_vals, byte_meta, run_res, out_bytes

        h_w = wb.uc.hook_add(UC_HOOK_MEM_WRITE, _on_w)
        try:
            run_res = wb.run_call(target, call_args, max_insns=max_insns, scan_aes_schedules=False)
            out_bytes = out_reader(wb)
        finally:
            wb.uc.hook_del(h_w)
        return byte_vals, byte_meta, run_res, out_bytes

    # 1. Baseline capture
    base_bytes, base_meta, base_res, base_out = _run_capture_writes(make_base_call, record_meta=True)
    tables_report = detect_modified_crypto_tables(wb) if include_modified_tables else None

    # 2. Differential perturbation runs
    diff_addrs_by_label: dict[str, set[int]] = {}
    diff_addr_labels: dict[int, set[str]] = {}
    for label, p_make in perturbations.items():
        wb.restore_clean_state(clean_snap)
        p_bytes, _pm, _pr, _po = _run_capture_writes(p_make, record_meta=False)
        changed: set[int] = set()
        for addr, bval in base_bytes.items():
            if addr in p_bytes and p_bytes[addr] != bval:
                changed.add(addr)
                diff_addr_labels.setdefault(addr, set()).add(label)
        diff_addrs_by_label[label] = changed

    # Restore clean state so caller's workbench stays pristine
    wb.restore_clean_state(clean_snap)

    # 3. Cluster contiguous written bytes that contain at least 1 differentially affected byte
    all_sorted = sorted(base_bytes.keys())
    clusters: list[tuple[int, int]] = []
    if all_sorted:
        c_lo = c_hi = all_sorted[0]
        for a in all_sorted[1:]:
            # Keep contiguous/near-contiguous buffer writes together (<= 8B gap for struct alignment)
            if a <= c_hi + 8 and (a - c_lo) < 65536:
                c_hi = a
            else:
                clusters.append((c_lo, c_hi + 1))
                c_lo = c_hi = a
        clusters.append((c_lo, c_hi + 1))

    stages_raw: list[dict[str, Any]] = []
    for lo, hi in clusters:
        size = hi - lo
        if size < 4:
            continue
        affected_labels: set[str] = set()
        changed_cnt = 0
        first_diff_off: int | None = None
        first_ord = 1 << 60
        last_ord = -1
        writer_pcs: set[int] = set()
        buf = bytearray(size)
        for off in range(size):
            a = lo + off
            buf[off] = base_bytes.get(a, 0)
            lbls = diff_addr_labels.get(a)
            if lbls:
                affected_labels.update(lbls)
                changed_cnt += 1
                if first_diff_off is None:
                    first_diff_off = off
            meta_a = base_meta.get(a)
            if meta_a is not None:
                if meta_a[0] < first_ord:
                    first_ord = meta_a[0]
                if meta_a[1] > last_ord:
                    last_ord = meta_a[1]
                for pc_w in meta_a[2]:
                    if len(writer_pcs) < 12:
                        writer_pcs.add(pc_w)
        if not affected_labels:
            continue
        raw_b = bytes(buf)
        # Strip trailing NUL padding only for readability metrics, keep exact length in size
        trimmed = raw_b.rstrip(b"\x00") or raw_b
        ent = round(_shannon_entropy(trimmed), 3)
        kind_hint = _classify_stage_buffer(trimmed, ent)
        fvas = sorted(
            hex(pc - wb.image_slide if (wb.image_slide and pc >= wb.image_slide) else pc)
            for pc in writer_pcs
        )
        entry: dict[str, Any] = {
            "firstWriteOrder": first_ord,
            "lastWriteOrder": last_ord,
            "region": wb._classify_addr_region(lo),
            "baseVa": hex(lo),
            "size": size,
            "changedBytes": changed_cnt,
            "firstDiffOffset": first_diff_off,
            "affectedBy": sorted(affected_labels),
            "writerFileVas": fvas,
            "entropy": ent,
            "kindHint": kind_hint,
            "basePreviewHex": raw_b[:128].hex(),
        }
        if _printable_ratio(trimmed) >= 0.75:
            entry["basePreviewAscii"] = trimmed[:256].decode("ascii", "replace")
        stages_raw.append(entry)

    stages_raw.sort(key=lambda s: (s["firstWriteOrder"], -s["changedBytes"]))
    stages: list[dict[str, Any]] = []
    for idx, st in enumerate(stages_raw[:24]):
        stages.append({"stageIndex": idx, **st})

    out: dict[str, Any] = {
        "target": base_res["target"],
        "completed": base_res["completed"],
        "baseOutputHex": base_out.hex(),
        "totalTrackedWriteBytes": len(base_bytes),
        "stageCount": len(stages),
        "stages": stages,
    }
    if tables_report is not None:
        out["cryptoTables"] = tables_report
    return out
