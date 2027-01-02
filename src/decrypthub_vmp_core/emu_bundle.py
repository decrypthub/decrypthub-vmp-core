"""Standardized cross-platform Live-to-Offline Emulation Snapshot Bundle (`emu_bundle/`).

Format:
  <bundle_dir>/
    manifest.json         # schemaVersion, platform, arch, imagePath, imageBase, segments[], meta
    regs.json             # x0..x30, sp, pc, nzcv, tpidr_el0
    segments/
      seg_000_<hex>.bin   # raw mapped memory slices (stack, heap objects, module images, bytecode)
    lazy_pages/
      page_<hex>.bin      # 4KB pages fetched on-the-fly via Lazy Live-Fetch and cached locally
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .binary_loader import strip_arm64_pac


SCHEMA_VERSION = 1


def _parse_va(raw: Any) -> int:
    if isinstance(raw, int):
        return raw
    return int(str(raw).strip(), 0)


def _strip_pac_va(va: int) -> int:
    return strip_arm64_pac(int(va), va_bits=48)


def _is_plausible_user_pointer(raw_val: int) -> int | None:
    """Return PAC/TBI-stripped VA if `raw_val` looks like a canonical user-space pointer, else None.

    Filters out small integers (< 0x10000000), 32-bit sign-extended negatives, repeated-byte
    fill patterns, and printable ASCII strings packed into 64-bit registers (e.g. `0x6d6f632e6e617574`).
    """
    v = int(raw_val) & 0xFFFFFFFFFFFFFFFF
    if v == 0 or v == 0xFFFFFFFFFFFFFFFF:
        return None
    if (v >> 32) == 0xFFFFFFFF:
        return None
    b8 = v.to_bytes(8, "little")
    if len(set(b8)) == 1:
        return None
    printable_cnt = sum(1 for b in b8 if 0x20 <= b <= 0x7E)
    if printable_cnt >= 6:
        return None
    if b8[5] != 0 and all(b == 0 or (0x20 <= b <= 0x7E) for b in b8):
        return None
    clean = v & 0x0000FFFFFFFFFFFF
    if not (0x10000000 <= clean < 0x0000800000000000):
        return None
    return clean


def _normalize_hit_buffers(
    hit_buffers: list[dict[str, Any]] | None = None,
    *,
    stack_hex: str | None = None,
    stack_addr: int | str | None = None,
    regs: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(hit_buffers or ()):
        if not isinstance(item, dict):
            continue
        raw_va = item.get("va") if item.get("va") is not None else item.get("address")
        if raw_va is None:
            continue
        blob: bytes | None = None
        raw_b64 = item.get("base64") or item.get("data_base64")
        raw_hex = (
            item.get("hex")
            if item.get("hex") is not None
            else (
                item.get("bytes_hex")
                if item.get("bytes_hex") is not None
                else (item.get("bytesHex") if item.get("bytesHex") is not None else item.get("data"))
            )
        )
        if isinstance(raw_hex, (bytes, bytearray)):
            blob = bytes(raw_hex)
        elif isinstance(raw_b64, str) and raw_b64.strip():
            blob = base64.b64decode(raw_b64.strip())
        elif isinstance(raw_hex, str) and raw_hex.strip():
            cleaned = raw_hex.strip().replace(" ", "").replace("\n", "")
            if cleaned.lower().startswith("0x"):
                cleaned = cleaned[2:]
            if cleaned:
                blob = bytes.fromhex(cleaned)
        if not blob:
            continue
        clean_va = _strip_pac_va(_parse_va(raw_va))
        if clean_va < 0x10000:
            continue
        out.append({
            "va": clean_va,
            "bytes": blob,
            "label": str(item.get("label") or f"hit_buf_{idx}"),
        })

    if isinstance(stack_hex, str) and stack_hex.strip():
        cleaned_st = stack_hex.strip().replace(" ", "").replace("\n", "")
        if cleaned_st.lower().startswith("0x"):
            cleaned_st = cleaned_st[2:]
        if cleaned_st:
            st_blob = bytes.fromhex(cleaned_st)
            raw_st_va = stack_addr if stack_addr is not None else ((regs or {}).get("sp"))
            if raw_st_va is not None and st_blob:
                clean_st_va = _strip_pac_va(_parse_va(raw_st_va))
                if clean_st_va >= 0x10000:
                    out.append({"va": clean_st_va, "bytes": st_blob, "label": "hit_stack"})
    return out


def _normalize_restore_patches(restore_patches: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in restore_patches or ():
        if not isinstance(item, dict):
            continue
        raw_va = item.get("va") if item.get("va") is not None else item.get("address")
        if raw_va is None:
            continue
        raw_hex = (
            item.get("bytes_hex")
            if item.get("bytes_hex") is not None
            else (
                item.get("bytesHex")
                if item.get("bytesHex") is not None
                else (
                    item.get("origBytesHex")
                    if item.get("origBytesHex") is not None
                    else (
                        item.get("orig_bytes_hex")
                        if item.get("orig_bytes_hex") is not None
                        else item.get("hex")
                    )
                )
            )
        )
        if raw_hex is None:
            continue
        if isinstance(raw_hex, (bytes, bytearray)):
            blob = bytes(raw_hex)
        else:
            cleaned = str(raw_hex).strip().replace(" ", "").replace("\n", "")
            if cleaned.lower().startswith("0x"):
                cleaned = cleaned[2:]
            if not cleaned:
                continue
            blob = bytes.fromhex(cleaned)
        if not blob:
            continue
        clean_va = _strip_pac_va(_parse_va(raw_va))
        if clean_va < 0x10000:
            continue
        rec: dict[str, Any] = {"va": clean_va, "bytes": blob}
        for opt_k in ("label", "hookId", "symbol"):
            if item.get(opt_k) is not None:
                rec[opt_k] = str(item[opt_k])
        out.append(rec)
    return out


def _normalize_live_symbols(live_symbols: dict[str, int | str] | None) -> dict[str, int]:
    out: dict[str, int] = {}
    if not isinstance(live_symbols, dict):
        return out
    for raw_name, raw_va in live_symbols.items():
        name = str(raw_name).strip()
        if not name or raw_va is None:
            continue
        try:
            clean_va = _strip_pac_va(_parse_va(raw_va))
        except (TypeError, ValueError):
            continue
        if clean_va >= 0x10000:
            out[name] = clean_va
    return out


def _apply_restore_patches_to_segment(
    seg_va: int,
    blob: bytes,
    norm_patches: list[dict[str, Any]],
) -> tuple[bytes, set[int]]:
    if not norm_patches or not blob:
        return blob, set()
    seg_end = seg_va + len(blob)
    patched: bytearray | None = None
    hit_indices: set[int] = set()
    for idx, p in enumerate(norm_patches):
        pva: int = p["va"]
        pbytes: bytes = p["bytes"]
        pend = pva + len(pbytes)
        ov_lo = max(seg_va, pva)
        ov_hi = min(seg_end, pend)
        if ov_lo < ov_hi:
            if patched is None:
                patched = bytearray(blob)
            patched[ov_lo - seg_va : ov_hi - seg_va] = pbytes[ov_lo - pva : ov_hi - pva]
            hit_indices.add(idx)
    return (bytes(patched) if patched is not None else blob), hit_indices


def _is_arm64_br_reg(word: int, reg: int) -> bool:
    if word == (0xD61F0000 | (reg << 5)):  # br Xn
        return True
    if word == (0xD61F081F | (reg << 5)):  # braaz Xn
        return True
    if word == (0xD61F0C1F | (reg << 5)):  # brabz Xn
        return True
    if (word & 0xFFFFFC00) == 0xD71F0800 and ((word >> 5) & 0x1F) == reg:  # braa Xn, Xm
        return True
    if (word & 0xFFFFFC00) == 0xD71F0C00 and ((word >> 5) & 0x1F) == reg:  # brab Xn, Xm
        return True
    return False


def detect_arm64_inline_hook_trampoline(code: bytes, pc: int) -> dict[str, Any] | None:
    """Detect common ARM64 inline-hook trampolines (Dobby/Frida/Substrate/ElleKit/ShadowHook) at `pc`."""
    if not code or len(code) < 8:
        return None
    w0, w1 = struct.unpack_from("<II", code, 0)

    # 1. `ldr x16/x17, #8; br x16/x17` (or general `ldr Xd, #imm; br/braa/brab Xd`)
    if (w0 & 0xFF000000) == 0x58000000:
        rd = w0 & 0x1F
        imm19 = (w0 >> 5) & 0x7FFFF
        if imm19 & (1 << 18):
            imm19 -= 1 << 19
        byte_off = imm19 * 4
        if _is_arm64_br_reg(w1, rd) and (rd in (16, 17) or byte_off == 8):
            res: dict[str, Any] = {
                "kind": "ldr_br",
                "pattern": f"ldr x{rd}, #{byte_off}; br x{rd}",
                "reg": f"x{rd}",
                "pc": hex(pc),
                "bytesHex": code[:16].hex(),
            }
            if byte_off == 8 and len(code) >= 16:
                tgt = struct.unpack_from("<Q", code, 8)[0]
                res["target"] = hex(tgt)
            return res

    # 2. `adrp x16/x17, #page; add x16/x17, x16/x17, #off; br x16/x17`
    # 3. `adrp x16/x17, #page; ldr x16/x17, [x16/x17, #off]; br x16/x17`
    if len(code) >= 12 and (w0 & 0x9F000000) == 0x90000000:
        rd = w0 & 0x1F
        if rd in (16, 17):
            w2 = struct.unpack_from("<I", code, 8)[0]
            if _is_arm64_br_reg(w2, rd):
                immlo = (w0 >> 29) & 3
                immhi = (w0 >> 5) & 0x7FFFF
                imm21 = (immhi << 2) | immlo
                if imm21 & (1 << 20):
                    imm21 -= 1 << 21
                page = (pc & ~0xFFF) + (imm21 << 12)
                if (w1 & 0xFF800000) == 0x91000000 and (w1 & 0x1F) == rd and ((w1 >> 5) & 0x1F) == rd:
                    sh = (w1 >> 22) & 1
                    add_off = ((w1 >> 10) & 0xFFF) << (12 if sh else 0)
                    return {
                        "kind": "adrp_add_br",
                        "pattern": f"adrp x{rd}; add x{rd}; br x{rd}",
                        "reg": f"x{rd}",
                        "pc": hex(pc),
                        "bytesHex": code[:12].hex(),
                        "target": hex(page + add_off),
                    }
                if (w1 & 0xFFC00000) == 0xF9400000 and (w1 & 0x1F) == rd and ((w1 >> 5) & 0x1F) == rd:
                    ldr_off = ((w1 >> 10) & 0xFFF) * 8
                    return {
                        "kind": "adrp_ldr_br",
                        "pattern": f"adrp x{rd}; ldr x{rd}; br x{rd}",
                        "reg": f"x{rd}",
                        "pc": hex(pc),
                        "bytesHex": code[:12].hex(),
                        "slotVa": hex(page + ldr_off),
                    }
    return None


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _atomic_write_json(path: Path, obj: Any) -> None:
    _atomic_write_bytes(path, (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


@dataclass
class BundleSegment:
    va: int
    size: int
    file: str
    perms: str = "rw-"
    label: str = ""
    sha256: str = ""


@dataclass
class EmuBundle:
    root: Path
    platform: str = "android"
    arch: str = "arm64"
    image_path: str | None = None
    image_base: int = 0x1_0000_0000
    regs: dict[str, int] = field(default_factory=dict)
    segments: list[BundleSegment] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    restored_hooks: list[dict[str, Any]] = field(default_factory=list)
    live_symbols: dict[str, int] = field(default_factory=dict)
    hit_buffers: list[dict[str, Any]] = field(default_factory=list)
    segment_overlap_warnings: list[str] = field(default_factory=list)

    @classmethod
    def create(
        cls,
        out_dir: str | Path,
        *,
        platform: str = "android",
        arch: str = "arm64",
        image_path: str | Path | None = None,
        image_base: int = 0x1_0000_0000,
        regs: dict[str, int] | None = None,
        raw_segments: list[dict[str, Any]] | None = None,
        meta: dict[str, Any] | None = None,
        restore_patches: list[dict[str, Any]] | None = None,
        live_symbols: dict[str, int | str] | None = None,
        hit_buffers: list[dict[str, Any]] | None = None,
        stack_hex: str | None = None,
        stack_addr: int | str | None = None,
    ) -> "EmuBundle":
        root = Path(out_dir).resolve()
        seg_dir = root / "segments"
        lazy_dir = root / "lazy_pages"
        seg_dir.mkdir(parents=True, exist_ok=True)
        lazy_dir.mkdir(parents=True, exist_ok=True)

        norm_regs: dict[str, int] = {}
        for k, v in (regs or {}).items():
            norm_regs[str(k).lower()] = int(v, 0) if isinstance(v, str) else int(v)

        norm_hit_bufs = _normalize_hit_buffers(
            hit_buffers, stack_hex=stack_hex, stack_addr=stack_addr, regs=norm_regs
        )
        norm_patches = _normalize_restore_patches(restore_patches)
        norm_live_syms = _normalize_live_symbols(live_symbols)

        # Materialize raw segments first so hit_buffers can overlay existing ranges or create page-aligned segments
        working_segs: list[dict[str, Any]] = []
        for idx, item in enumerate(raw_segments or []):
            va = int(item["va"], 0) if isinstance(item["va"], str) else int(item["va"])
            data = item["data"]
            if isinstance(data, str):
                data = bytes.fromhex(data)
            if not isinstance(data, (bytes, bytearray)):
                raise ValueError(f"segment {idx} data must be bytes or hex string")
            working_segs.append({
                "va": va,
                "data": bytes(data),
                "perms": str(item.get("perms") or "rw-"),
                "label": str(item.get("label") or ""),
            })

        # Deduplicate overlapping page-aligned non-hit segments (earlier segment wins so stack isn't
        # silently clobbered by a later reg_x* read of the same page) and warn when bytes differ.
        overlap_warnings: list[str] = []
        for i in range(len(working_segs)):
            s1 = working_segs[i]
            lo1, hi1 = s1["va"], s1["va"] + len(s1["data"])
            for j in range(i + 1, len(working_segs)):
                s2 = working_segs[j]
                lo2, hi2 = s2["va"], s2["va"] + len(s2["data"])
                ov_lo = max(lo1, lo2)
                ov_hi = min(hi1, hi2)
                if ov_lo < ov_hi:
                    b1 = s1["data"][ov_lo - lo1 : ov_hi - lo1]
                    b2 = s2["data"][ov_lo - lo2 : ov_hi - lo2]
                    if b1 != b2:
                        lbl1 = s1["label"] or f"seg_{i}"
                        lbl2 = s2["label"] or f"seg_{j}"
                        overlap_warnings.append(
                            f"Overlapping segments '{lbl1}' and '{lbl2}' differ on "
                            f"{hex(ov_lo)}..{hex(ov_hi)} ({ov_hi - ov_lo} bytes); keeping earlier segment bytes."
                        )

        deduped_segs: list[dict[str, Any]] = []
        seen_pages: dict[int, bytes] = {}
        page_entries: dict[int, tuple[bytes, str, str]] = {}
        non_page_segs: list[dict[str, Any]] = []
        for seg in working_segs:
            va_s = seg["va"]
            data_s = seg["data"]
            if (va_s & 0xFFF) == 0 and len(data_s) > 0 and (len(data_s) & 0xFFF) == 0:
                for off in range(0, len(data_s), 0x1000):
                    pva = va_s + off
                    if pva not in seen_pages:
                        pblob = data_s[off : off + 0x1000]
                        seen_pages[pva] = pblob
                        page_entries[pva] = (pblob, seg["perms"], seg["label"])
            else:
                non_page_segs.append(seg)

        # Re-coalesce contiguous deduplicated pages sharing perms & label into compact disjoint segments
        for pva in sorted(page_entries):
            pblob, pperms, plabel = page_entries[pva]
            if (
                deduped_segs
                and deduped_segs[-1]["va"] + len(deduped_segs[-1]["data"]) == pva
                and deduped_segs[-1]["perms"] == pperms
                and deduped_segs[-1]["label"] == plabel
            ):
                deduped_segs[-1]["data"] += pblob
            else:
                deduped_segs.append({
                    "va": pva,
                    "data": pblob,
                    "perms": pperms,
                    "label": plabel,
                })
        working_segs = deduped_segs + non_page_segs

        # Hit-time buffers (stack_hex / hit_buffers) ALWAYS apply LAST so they win over any stale live read!
        hit_buf_counts = [0] * len(norm_hit_bufs)
        if norm_hit_bufs:
            for hb_idx, hb in enumerate(norm_hit_bufs):
                hva: int = hb["va"]
                hbytes: bytes = hb["bytes"]
                hend = hva + len(hbytes)
                p_lo = hva & ~0xFFF
                p_hi = (hend + 0xFFF) & ~0xFFF
                # Ensure every 4 KiB page touched by this hit buffer exists in working_segs (without duplicating!)
                for pva in range(p_lo, p_hi, 0x1000):
                    covered = any(
                        seg["va"] <= pva and (pva + 0x1000) <= seg["va"] + len(seg["data"])
                        for seg in working_segs
                    )
                    if not covered:
                        page_buf = bytearray(0x1000)
                        for seg in working_segs:
                            s_lo = seg["va"]
                            s_hi = s_lo + len(seg["data"])
                            ov_lo = max(pva, s_lo)
                            ov_hi = min(pva + 0x1000, s_hi)
                            if ov_lo < ov_hi:
                                page_buf[ov_lo - pva : ov_hi - pva] = seg["data"][ov_lo - s_lo : ov_hi - s_lo]
                        working_segs.append({
                            "va": pva,
                            "data": bytes(page_buf),
                            "perms": "rw-",
                            "label": hb["label"],
                        })
            for seg in working_segs:
                blob, hit_idxs = _apply_restore_patches_to_segment(seg["va"], seg["data"], norm_hit_bufs)
                seg["data"] = blob
                for hi in hit_idxs:
                    hit_buf_counts[hi] += 1

        patch_hit_counts = [0] * len(norm_patches)
        seg_entries: list[BundleSegment] = []
        for idx, item in enumerate(working_segs):
            va = item["va"]
            blob = item["data"]
            if norm_patches:
                blob, hit_idxs = _apply_restore_patches_to_segment(va, blob, norm_patches)
                for hi in hit_idxs:
                    patch_hit_counts[hi] += 1
            rel = f"segments/seg_{idx:03d}_{va:016x}.bin"
            _atomic_write_bytes(root / rel, blob)
            seg_entries.append(
                BundleSegment(
                    va=va,
                    size=len(blob),
                    file=rel,
                    perms=item["perms"],
                    label=item["label"],
                    sha256=_sha256_bytes(blob),
                )
            )

        restored_hooks: list[dict[str, Any]] = []
        for idx, p in enumerate(norm_patches):
            rec: dict[str, Any] = {
                "va": hex(p["va"]),
                "size": len(p["bytes"]),
                "bytesHex": p["bytes"].hex(),
                "applied": patch_hit_counts[idx] > 0,
                "appliedSegments": patch_hit_counts[idx],
            }
            for opt_k in ("label", "hookId", "symbol"):
                if opt_k in p:
                    rec[opt_k] = p[opt_k]
            restored_hooks.append(rec)

        hit_buffers_meta: list[dict[str, Any]] = [
            {
                "va": hex(hb["va"]),
                "size": len(hb["bytes"]),
                "label": hb["label"],
                "appliedSegments": hit_buf_counts[idx],
            }
            for idx, hb in enumerate(norm_hit_bufs)
        ]

        manifest: dict[str, Any] = {
            "schemaVersion": SCHEMA_VERSION,
            "createdAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "platform": platform,
            "arch": arch,
            "imagePath": str(Path(image_path).resolve()) if image_path else None,
            "imageBase": hex(image_base),
            "segments": [
                {
                    "va": hex(s.va),
                    "size": s.size,
                    "file": s.file,
                    "perms": s.perms,
                    "label": s.label,
                    "sha256": s.sha256,
                }
                for s in seg_entries
            ],
            "meta": dict(meta or {}),
        }
        if restored_hooks:
            manifest["restoredHooks"] = restored_hooks
        if norm_live_syms:
            manifest["liveSymbols"] = {k: hex(v) for k, v in norm_live_syms.items()}
        if hit_buffers_meta:
            manifest["hitBuffers"] = hit_buffers_meta
        if overlap_warnings:
            manifest["segmentOverlapWarnings"] = overlap_warnings
        _atomic_write_json(root / "manifest.json", manifest)
        _atomic_write_json(root / "regs.json", {k: hex(v) for k, v in norm_regs.items()})
        return cls(
            root=root,
            platform=platform,
            arch=arch,
            image_path=manifest["imagePath"],
            image_base=image_base,
            regs=norm_regs,
            segments=seg_entries,
            meta=dict(meta or {}),
            restored_hooks=restored_hooks,
            live_symbols=norm_live_syms,
            hit_buffers=hit_buffers_meta,
            segment_overlap_warnings=overlap_warnings,
        )

    @classmethod
    def load(cls, bundle_dir: str | Path) -> "EmuBundle":
        root = Path(bundle_dir).resolve()
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        regs_raw = json.loads((root / "regs.json").read_text(encoding="utf-8")) if (root / "regs.json").is_file() else {}
        regs = {str(k).lower(): (int(v, 0) if isinstance(v, str) else int(v)) for k, v in regs_raw.items()}
        segs: list[BundleSegment] = []
        for s in manifest.get("segments", []):
            va = int(s["va"], 0) if isinstance(s["va"], str) else int(s["va"])
            segs.append(
                BundleSegment(
                    va=va,
                    size=int(s.get("size", 0)),
                    file=str(s["file"]),
                    perms=str(s.get("perms") or "rw-"),
                    label=str(s.get("label") or ""),
                    sha256=str(s.get("sha256") or ""),
                )
            )
        img_base_raw = manifest.get("imageBase", 0x1_0000_0000)
        img_base = int(img_base_raw, 0) if isinstance(img_base_raw, str) else int(img_base_raw)
        restored_hooks = list(manifest.get("restoredHooks") or [])
        live_symbols = _normalize_live_symbols(manifest.get("liveSymbols"))
        hit_buffers_meta = list(manifest.get("hitBuffers") or [])
        overlap_warnings = [str(w) for w in (manifest.get("segmentOverlapWarnings") or [])]
        return cls(
            root=root,
            platform=str(manifest.get("platform") or "android"),
            arch=str(manifest.get("arch") or "arm64"),
            image_path=manifest.get("imagePath"),
            image_base=img_base,
            regs=regs,
            segments=segs,
            meta=dict(manifest.get("meta") or {}),
            restored_hooks=restored_hooks,
            live_symbols=live_symbols,
            hit_buffers=hit_buffers_meta,
            segment_overlap_warnings=overlap_warnings,
        )

    def read_segment_bytes(self, seg: BundleSegment) -> bytes:
        root_resolved = self.root.resolve()
        p = (root_resolved / seg.file).resolve()
        if not p.is_relative_to(root_resolved):
            raise ValueError(f"emu_bundle segment escapes bundle root: {seg.file}")
        blob = p.read_bytes()
        if seg.sha256 and _sha256_bytes(blob) != seg.sha256:
            raise ValueError(f"emu_bundle segment corrupted: {seg.file}")
        return blob

    def get_lazy_page(self, page_va: int) -> bytes | None:
        p = self.root / "lazy_pages" / f"page_{page_va & ~0xFFF:016x}.bin"
        if p.is_file():
            return p.read_bytes()
        return None

    def cache_lazy_page(self, page_va: int, data: bytes) -> Path:
        p = self.root / "lazy_pages" / f"page_{page_va & ~0xFFF:016x}.bin"
        _atomic_write_bytes(p, data)
        return p

    def list_lazy_pages(self) -> list[tuple[int, bytes]]:
        lazy_dir = self.root / "lazy_pages"
        if not lazy_dir.is_dir():
            return []
        out: list[tuple[int, bytes]] = []
        for p in sorted(lazy_dir.glob("page_*.bin")):
            try:
                va = int(p.stem.split("_", 1)[1], 16)
                out.append((va, p.read_bytes()))
            except ValueError:
                continue
        return out

    def save_boundaries(self, boundaries: list[dict[str, Any]]) -> Path:
        """Persist recorded external call/syscall boundaries (`xdec`-style ExternalBoundary log)."""
        p = self.root / "boundaries.json"
        _atomic_write_json(p, {"schemaVersion": SCHEMA_VERSION, "count": len(boundaries), "boundaries": boundaries})
        return p

    def load_boundaries(self) -> list[dict[str, Any]]:
        p = self.root / "boundaries.json"
        if not p.is_file():
            return []
        try:
            obj = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(obj, dict) and isinstance(obj.get("boundaries"), list):
                return obj["boundaries"]
            if isinstance(obj, list):
                return obj
        except Exception:
            return []
        return []

    def summary(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "bundleDir": str(self.root),
            "platform": self.platform,
            "arch": self.arch,
            "imagePath": self.image_path,
            "imageBase": hex(self.image_base),
            "registerCount": len(self.regs),
            "segmentCount": len(self.segments),
            "totalSegmentBytes": sum(s.size for s in self.segments),
            "cachedLazyPages": len(self.list_lazy_pages()),
            "recordedBoundaries": len(self.load_boundaries()),
            "meta": self.meta,
        }
        if self.restored_hooks:
            out["restoredHooks"] = list(self.restored_hooks)
        if self.live_symbols:
            out["liveSymbolCount"] = len(self.live_symbols)
            out["liveSymbols"] = {k: hex(v) for k, v in self.live_symbols.items()}
        if self.hit_buffers:
            out["hitBuffers"] = list(self.hit_buffers)
        if self.segment_overlap_warnings:
            out["segmentOverlapWarnings"] = list(self.segment_overlap_warnings)
        return out


def snapshot_bundle_via_reader(
    out_dir: str | Path,
    *,
    platform: str,
    regs: dict[str, int],
    read_mem: Callable[[int, int], bytes | None],
    image_path: str | Path | None = None,
    image_base: int = 0x1_0000_0000,
    stack_bytes: int = 32768,
    pointer_window_bytes: int = 4096,
    extra_ranges: list[tuple[int, int, str]] | None = None,
    meta: dict[str, Any] | None = None,
    restore_patches: list[dict[str, Any]] | None = None,
    live_symbols: dict[str, int | str] | None = None,
    hit_buffers: list[dict[str, Any]] | None = None,
    stack_hex: str | None = None,
    stack_addr: int | str | None = None,
) -> dict[str, Any]:
    """Build an EmuBundle by reading stack, register-pointed memory pages, and explicit ranges
    from a live target via a platform-agnostic `read_mem(va, size) -> bytes | None` callback.
    """
    raw_segments: list[dict[str, Any]] = []
    captured_pages: set[int] = set()
    errors: list[str] = []

    def _capture(va: int, sz: int, label: str, perms: str = "rw-", *, silent: bool = False) -> None:
        if va < 0x10000 or sz <= 0:
            return
        aligned_va = va & ~0xFFF
        aligned_end = (va + sz + 0xFFF) & ~0xFFF
        # Split into maximal contiguous runs of uncaptured 4 KiB pages so overlapping windows
        # (e.g. stack and reg_x0/reg_x7 sharing pages) never duplicate pages or overwrite each other.
        p = aligned_va
        while p < aligned_end:
            while p < aligned_end and p in captured_pages:
                p += 0x1000
            if p >= aligned_end:
                break
            run_lo = p
            while p < aligned_end and p not in captured_pages:
                p += 0x1000
            span = p - run_lo
            blob = read_mem(run_lo, span)
            if not blob:
                if not silent:
                    errors.append(f"unreadable:{label}@{hex(run_lo)}+{span}")
                continue
            raw_segments.append({"va": run_lo, "data": blob, "label": label, "perms": perms})
            for pg in range(run_lo, run_lo + len(blob), 0x1000):
                captured_pages.add(pg)

    # 1. Capture stack around SP (fall back to sp page-aligned if sp-4096 hits stack guard page)
    sp = regs.get("sp")
    if sp and sp >= 0x10000:
        clean_sp = _strip_pac_va(int(sp))
        before = len(raw_segments)
        lo = max(0x10000, (clean_sp - 4096) & ~0xFFF)
        _capture(lo, stack_bytes, "stack", "rw-")
        if len(raw_segments) == before:
            _capture(clean_sp & ~0xFFF, stack_bytes, "stack", "rw-")

    # 2. Capture memory windows around plausible user pointers in x0..x28 (skipping ASCII/non-pointers)
    for i in range(29):
        val = regs.get(f"x{i}")
        if val is None:
            continue
        clean = _is_plausible_user_pointer(val)
        if clean is not None:
            _capture(clean, pointer_window_bytes, f"reg_x{i}", "rw-")

    # 3. Capture explicit caller-requested memory ranges (e.g., anonymous heap bytecode / white-box tables)
    for va, sz, label in (extra_ranges or []):
        _capture(va, sz, label, "rw-")

    # 3b. Best-effort live page background for hit_buffers/stack_hex (never errors if page was already unmapped)
    norm_hit_bufs = _normalize_hit_buffers(
        hit_buffers, stack_hex=stack_hex, stack_addr=stack_addr, regs=regs
    )
    for hb in norm_hit_bufs:
        _capture(hb["va"], len(hb["bytes"]), hb["label"], "rw-", silent=True)

    # 4. Ensure any restore_patches target page is captured so original bytes overwrite live trampolines
    norm_patches = _normalize_restore_patches(restore_patches)
    for idx_p, p in enumerate(norm_patches):
        _capture(p["va"], len(p["bytes"]), f"restored_hook_{idx_p}", "r-x")

    # 5. Inspect bytes at regs["pc"] for un-restored ARM64 inline-hook trampolines (e.g., Dobby ldr x17,#8; br x17)
    tramp_info: dict[str, Any] | None = None
    tramp_warning: str | None = None
    raw_pc = regs.get("pc")
    if raw_pc is not None:
        clean_pc = _strip_pac_va(int(raw_pc))
        pc_covered = any(p["va"] <= clean_pc < p["va"] + len(p["bytes"]) for p in norm_patches)
        if clean_pc >= 0x10000 and not pc_covered:
            pc_bytes: bytes | None = None
            for seg in raw_segments:
                s_va = int(seg["va"])
                s_blob = seg["data"]
                if s_va <= clean_pc and clean_pc + 8 <= s_va + len(s_blob):
                    pc_bytes = bytes(s_blob[clean_pc - s_va : clean_pc - s_va + 16])
                    break
            if pc_bytes is None:
                try:
                    probed = read_mem(clean_pc, 16)
                    if probed:
                        pc_bytes = bytes(probed[:16])
                except Exception:
                    pc_bytes = None
            if pc_bytes:
                tramp_info = detect_arm64_inline_hook_trampoline(pc_bytes, clean_pc)
                if tramp_info is not None:
                    tgt_part = f" -> {tramp_info['target']}" if tramp_info.get("target") else ""
                    tramp_warning = (
                        f"WARNING: Captured instructions at pc={hex(clean_pc)} match an ARM64 inline-hook trampoline "
                        f"({tramp_info['pattern']}{tgt_part}) and no `restore_patches` entry covered pc. "
                        f"Emulating this snapshot as-is will execute the hook engine instead of the target function! "
                        f"Pass `restore_patches=[{{\"va\": \"{hex(clean_pc)}\", \"bytes_hex\": \"<origBytesHex from list_hooks>\"}}]` "
                        f"(or remove the inline hook before snapshotting)."
                    )

    meta_out: dict[str, Any] = {**(meta or {}), "captureErrors": errors[:32]}
    if tramp_warning is not None:
        meta_out["inlineHookTrampolineWarning"] = tramp_warning
        meta_out["inlineHookTrampoline"] = tramp_info

    bundle = EmuBundle.create(
        out_dir,
        platform=platform,
        image_path=image_path,
        image_base=image_base,
        regs=regs,
        raw_segments=raw_segments,
        meta=meta_out,
        restore_patches=restore_patches,
        live_symbols=live_symbols,
        hit_buffers=hit_buffers,
        stack_hex=stack_hex,
        stack_addr=stack_addr,
    )
    out = bundle.summary()
    out["captureErrors"] = errors[:32]
    if tramp_warning is not None:
        out["inlineHookTrampolineWarning"] = tramp_warning
        out["inlineHookTrampoline"] = tramp_info
    return out
