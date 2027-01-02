"""`.dhbox` v2 Self-Contained Offline Blackbox Bundle (100% backward compatible with `EmuBundle` v1).

Extends `EmuBundle` v1 with:
- `env.json`: Android system properties, JNI mocks, iOS ObjC mocks, random seed, fixed timestamp,
  `tracerPid`, sysroot references, target symbol, and default argument templates.
- `vfs/`: Snapshotted VirtualFS static files (`vfs_manifest.json` + per-file blobs).
- `sysroot/`: Optional copied companion/sysroot `.so`/`.dylib` files referenced offline.
- `export_blackbox_harness(out_py)`: Generates a clean standalone Python script (with optional
  local HTTP server demo mode) that runs the target function completely offline with custom inputs.
"""
from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .emu_bundle import BundleSegment, EmuBundle, _atomic_write_bytes, _atomic_write_json

SCHEMA_VERSION_V2 = 2


@dataclass
class DhBox(EmuBundle):
    """Self-contained v2 offline blackbox emulation bundle."""

    schema_version: int = SCHEMA_VERSION_V2
    env: dict[str, Any] = field(default_factory=dict)
    vfs_files: dict[str, bytes] = field(default_factory=dict)
    sysroot_files: list[str] = field(default_factory=list)

    @classmethod
    def create_v2(
        cls,
        out_dir: str | Path,
        *,
        platform: str = "android",
        arch: str = "arm64",
        image_path: str | Path | None = None,
        copy_image: bool = True,
        image_base: int = 0x1_0000_0000,
        regs: dict[str, int] | None = None,
        raw_segments: list[dict[str, Any]] | None = None,
        meta: dict[str, Any] | None = None,
        env: dict[str, Any] | None = None,
        vfs_files: dict[str, bytes | str] | None = None,
        sysroot_paths: list[str | Path] | None = None,
        boundaries: list[dict[str, Any]] | None = None,
    ) -> "DhBox":
        root = Path(out_dir).expanduser().resolve()
        root.mkdir(parents=True, exist_ok=True)

        stored_image_path: str | Path | None = image_path
        copied_image_rel: str | None = None
        if image_path and copy_image and Path(image_path).is_file():
            src_img = Path(image_path).expanduser().resolve()
            dest_img = root / "image" / src_img.name
            dest_img.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_img, dest_img)
            stored_image_path = dest_img
            copied_image_rel = f"image/{src_img.name}"

        base_bundle = EmuBundle.create(
            root,
            platform=platform,
            arch=arch,
            image_path=stored_image_path,
            image_base=image_base,
            regs=regs,
            raw_segments=raw_segments,
            meta=meta,
        )

        # Upgrade manifest.json to schemaVersion=2 (fully readable by EmuBundle.load!)
        manifest_path = root / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["schemaVersion"] = SCHEMA_VERSION_V2
        if copied_image_rel:
            manifest["imageRelativePath"] = copied_image_rel

        # Save VFS static snapshot
        vfs_dir = root / "vfs"
        vfs_dir.mkdir(parents=True, exist_ok=True)
        norm_vfs: dict[str, bytes] = {}
        vfs_entries: list[dict[str, Any]] = []
        for idx, (gpath, content) in enumerate(sorted((vfs_files or {}).items())):
            blob = content.encode("utf-8") if isinstance(content, str) else bytes(content)
            rel_f = f"vfs/file_{idx:03d}.bin"
            _atomic_write_bytes(root / rel_f, blob)
            norm_vfs[gpath] = blob
            vfs_entries.append({
                "guestPath": gpath,
                "file": rel_f,
                "size": len(blob),
                "sha256": hashlib.sha256(blob).hexdigest(),
            })
        _atomic_write_json(vfs_dir / "vfs_manifest.json", {"schemaVersion": SCHEMA_VERSION_V2, "files": vfs_entries})

        # Copy optional sysroot libraries
        sysroot_rels: list[str] = []
        if sysroot_paths:
            sr_dir = root / "sysroot"
            sr_dir.mkdir(parents=True, exist_ok=True)
            for sp in sysroot_paths:
                src_p = Path(sp).expanduser().resolve()
                if src_p.is_file():
                    dst_p = sr_dir / src_p.name
                    shutil.copy2(src_p, dst_p)
                    sysroot_rels.append(f"sysroot/{src_p.name}")

        env_payload: dict[str, Any] = {
            "schemaVersion": SCHEMA_VERSION_V2,
            "platform": platform,
            "tracerPid": int((env or {}).get("tracerPid", 0)),
            "fixedTimeSec": int((env or {}).get("fixedTimeSec", 1798300000)),
            "randomSeed": int((env or {}).get("randomSeed", 20261231)),
            "properties": dict((env or {}).get("properties") or {}),
            "jniMocks": dict((env or {}).get("jniMocks") or {}),
            "objcMocks": dict((env or {}).get("objcMocks") or {}),
            "sysrootFiles": sysroot_rels,
            "targetSymbol": (env or {}).get("targetSymbol"),
            "defaultArgs": (env or {}).get("defaultArgs"),
            "registeredNatives": list((env or {}).get("registeredNatives") or []),
        }
        _atomic_write_json(root / "env.json", env_payload)

        manifest["envFile"] = "env.json"
        manifest["vfsManifest"] = "vfs/vfs_manifest.json"
        manifest["sysrootFiles"] = sysroot_rels
        _atomic_write_json(manifest_path, manifest)

        box = cls(
            root=base_bundle.root,
            platform=base_bundle.platform,
            arch=base_bundle.arch,
            image_path=base_bundle.image_path,
            image_base=base_bundle.image_base,
            regs=base_bundle.regs,
            segments=base_bundle.segments,
            meta=base_bundle.meta,
            schema_version=SCHEMA_VERSION_V2,
            env=env_payload,
            vfs_files=norm_vfs,
            sysroot_files=sysroot_rels,
        )
        if boundaries:
            box.save_boundaries(boundaries)
        return box

    @classmethod
    def from_workbench(
        cls,
        wb: Any,
        out_dir: str | Path,
        *,
        platform: str | None = None,
        target_symbol: str | int | None = None,
        default_args: list[Any] | None = None,
        copy_image: bool = True,
        extra_vfs_files: dict[str, bytes | str] | None = None,
        meta: dict[str, Any] | None = None,
    ) -> "DhBox":
        """Export an active `Arm64EmuWorkbench` (image, VFS, properties, mocks, sysroot, boundaries) to `.dhbox` v2."""
        from unicorn import arm64_const as A

        plat = platform or ("ios" if (wb.img is not None and wb.img.fmt == "macho") else "android")
        regs: dict[str, int] = {}
        try:
            for i in range(31):
                regs[f"x{i}"] = int(wb.uc.reg_read(getattr(A, f"UC_ARM64_REG_X{i}")))
            regs["sp"] = int(wb.uc.reg_read(A.UC_ARM64_REG_SP))
            regs["pc"] = int(wb.uc.reg_read(A.UC_ARM64_REG_PC))
            regs["tpidr_el0"] = int(wb.uc.reg_read(A.UC_ARM64_REG_TPIDR_EL0))
        except Exception:
            pass

        vfs_map: dict[str, bytes | str] = {}
        if hasattr(wb, "vfs"):
            vfs_map.update(wb.vfs.list_static_files())
        if extra_vfs_files:
            vfs_map.update(extra_vfs_files)

        props = dict(wb.android_properties.props) if hasattr(wb, "android_properties") else {}
        jni_mocks: dict[str, Any] = {}
        for k, v in getattr(wb, "_jni_callbacks", {}).items():
            if not callable(v):
                jni_mocks[k] = v
            else:
                # Unwrap constant value lambdas created by `setup_jni_env`: `(lambda *_a, _v=v: _v)`
                defaults = getattr(v, "__defaults__", None) or ()
                kwdefaults = getattr(v, "__kwdefaults__", None) or {}
                if "_v" in kwdefaults and isinstance(kwdefaults["_v"], (str, int, float, bool)):
                    jni_mocks[k] = kwdefaults["_v"]
                elif len(defaults) == 1 and isinstance(defaults[0], (str, int, float, bool)):
                    jni_mocks[k] = defaults[0]
        for (cls_k, meth_k, sig_k), v in getattr(wb, "_jni_typed_mocks", {}).items():
            if not callable(v) and isinstance(v, (str, int, float, bool)):
                jni_mocks[f"{cls_k}.{meth_k}{sig_k or ''}"] = v
        # Merge Live RPC auto-recorded JNI responses so offline replay works without a phone!
        for k, v in getattr(wb, "_recorded_rpc_jni_mocks", {}).items():
            if k not in jni_mocks and (isinstance(v, (str, int, float, bool, dict)) or v is None):
                jni_mocks[k] = v
        objc_mocks = {
            f"{c}.{s}": v
            for (c, s), v in (getattr(wb.objc, "_custom_mocks", {}) if hasattr(wb, "objc") else {}).items()
            if not callable(v)
        }
        for k, v in getattr(wb, "_recorded_rpc_objc_mocks", {}).items():
            if k not in objc_mocks and (isinstance(v, (str, int, float, bool)) or v is None):
                objc_mocks[k] = v
        sysroot_paths = [ex_img.path for ex_img, _ in getattr(wb, "extra_images", ()) if getattr(ex_img, "path", None)]

        # Preserve initialized writable `.data`/`.bss` segments (e.g. post-`.init_array` decrypted tables!)
        raw_segments: list[dict[str, Any]] = []
        if wb.img is not None:
            for idx_s, seg in enumerate(wb.img.segments):
                if seg.writable and 0 < seg.memsz <= 16 * 1024 * 1024 and seg.name != "__PAGEZERO":
                    seg_va = seg.vaddr + wb.image_slide
                    try:
                        seg_bytes = bytes(wb.uc.mem_read(seg_va, seg.memsz))
                        raw_segments.append({
                            "va": seg_va,
                            "data": seg_bytes,
                            "label": f"writable_seg_{idx_s}",
                            "perms": "rw-",
                        })
                    except Exception:
                        pass

        return cls.create_v2(
            out_dir,
            platform=plat,
            image_path=wb.img.path if wb.img is not None else None,
            copy_image=copy_image,
            image_base=wb.image_base,
            regs=regs,
            raw_segments=raw_segments or None,
            meta=meta,
            env={
                "tracerPid": wb.tracer_pid,
                "fixedTimeSec": wb.fixed_time_sec,
                "randomSeed": wb.vfs.prng.seed if hasattr(wb, "vfs") else 20261231,
                "properties": props,
                "jniMocks": jni_mocks,
                "objcMocks": objc_mocks,
                "targetSymbol": target_symbol,
                "defaultArgs": default_args,
                "registeredNatives": list(getattr(wb, "registered_natives", ())),
            },
            vfs_files=vfs_map,
            sysroot_paths=sysroot_paths,
            boundaries=list(getattr(wb, "_boundary_events", ())) or None,
        )

    @classmethod
    def load(cls, bundle_dir: str | Path) -> "DhBox":
        """Load either a v1 `EmuBundle` or a v2 `.dhbox` directory seamlessly."""
        base = EmuBundle.load(bundle_dir)
        root = base.root
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        sv = int(manifest.get("schemaVersion", 1))

        # Prefer bundle-relative copied image when portable across machines
        img_path = base.image_path
        rel_img = manifest.get("imageRelativePath")
        if rel_img:
            cand = (root / str(rel_img)).resolve()
            if cand.is_relative_to(root) and cand.is_file():
                img_path = str(cand)

        env_data: dict[str, Any] = {}
        env_p = root / str(manifest.get("envFile") or "env.json")
        if env_p.is_file():
            env_data = json.loads(env_p.read_text(encoding="utf-8"))

        vfs_files: dict[str, bytes] = {}
        vfs_m = root / str(manifest.get("vfsManifest") or "vfs/vfs_manifest.json")
        if vfs_m.is_file():
            vm_obj = json.loads(vfs_m.read_text(encoding="utf-8"))
            for item in vm_obj.get("files") or ():
                fp = (root / str(item["file"])).resolve()
                if fp.is_relative_to(root) and fp.is_file():
                    vfs_files[str(item["guestPath"])] = fp.read_bytes()

        sysroot_files = [str(x) for x in (manifest.get("sysrootFiles") or env_data.get("sysrootFiles") or ())]
        return cls(
            root=root,
            platform=base.platform,
            arch=base.arch,
            image_path=img_path,
            image_base=base.image_base,
            regs=base.regs,
            segments=base.segments,
            meta=base.meta,
            restored_hooks=list(base.restored_hooks),
            live_symbols=dict(base.live_symbols),
            hit_buffers=list(base.hit_buffers),
            segment_overlap_warnings=list(base.segment_overlap_warnings),
            schema_version=sv,
            env=env_data,
            vfs_files=vfs_files,
            sysroot_files=sysroot_files,
        )

    def apply_to_workbench(self, wb: Any, *, binary_override: str | Path | None = None) -> dict[str, Any]:
        """Load image, segments, VFS snapshot, properties, mocks & sysroot libraries into `wb`."""
        img_src = binary_override or self.image_path
        wb.tracer_pid = int(self.env.get("tracerPid", wb.tracer_pid))
        wb.fixed_time_sec = int(self.env.get("fixedTimeSec", wb.fixed_time_sec))
        if hasattr(wb, "vfs") and "randomSeed" in self.env:
            wb.vfs.prng.seed = int(self.env["randomSeed"])
            wb.vfs.prng.counter = 0
            wb.vfs.prng._buf = b""

        manifest = wb.load_snapshot_bundle(self.root, binary_override=img_src)

        if hasattr(wb, "android_properties") and isinstance(self.env.get("properties"), dict):
            wb.android_properties.update(self.env["properties"])
        if hasattr(wb, "vfs"):
            for gpath, blob in self.vfs_files.items():
                wb.vfs.mount_file(gpath, blob)
        if isinstance(self.env.get("jniMocks"), dict) and self.env["jniMocks"]:
            wb.setup_jni_env(self.env["jniMocks"])
        if isinstance(self.env.get("registeredNatives"), list) and self.env["registeredNatives"]:
            wb.registered_natives = list(self.env["registeredNatives"])
        if hasattr(wb, "objc") and isinstance(self.env.get("objcMocks"), dict):
            for k, v in self.env["objcMocks"].items():
                cls_n, _, sel_n = str(k).partition(".")
                if sel_n:
                    wb.objc.mock_selector(cls_n, sel_n, v)
        for rel_sr in self.sysroot_files:
            sr_p = (self.root / rel_sr).resolve()
            if sr_p.is_relative_to(self.root) and sr_p.is_file():
                wb.load_extra_image(sr_p)
        return manifest

    def export_blackbox_harness(
        self,
        out_py: str | Path,
        *,
        target_symbol: str | int | None = None,
        default_args: list[Any] | None = None,
        with_http_server: bool = False,
    ) -> Path:
        """Generate a clean standalone Python offline blackbox runner script for this `.dhbox`."""
        out_path = Path(out_py).expanduser().resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        sym = target_symbol if target_symbol is not None else self.env.get("targetSymbol")
        if sym is None:
            sym = "0x100000000"
        arg_specs = default_args if default_args is not None else (self.env.get("defaultArgs") or [])
        try:
            rel_bundle = str(self.root.relative_to(out_path.parent))
        except ValueError:
            rel_bundle = str(self.root)

        script = f'''#!/usr/bin/env python3
"""Standalone offline DecryptHub .dhbox blackbox harness (generated automatically)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from decrypthub_vmp_core.dhbox import DhBox
from decrypthub_vmp_core.emu_workbench import Arm64EmuWorkbench
from decrypthub_vmp_core.mcp_tools import _materialize_args

BUNDLE_PATH = {rel_bundle!r}
TARGET_SYMBOL: Any = {sym!r}
DEFAULT_ARGS: list[Any] = {json.dumps(arg_specs, ensure_ascii=False)}


def invoke_blackbox(
    *,
    input_bytes: bytes | None = None,
    out_size: int | None = None,
    max_insns: int = 25_000_000,
    patch_dir: str | None = None,
    use_native: bool = True,
) -> dict[str, Any]:
    bundle_dir = Path(BUNDLE_PATH)
    if not bundle_dir.is_absolute():
        bundle_dir = (Path(__file__).resolve().parent / bundle_dir).resolve()
    box = DhBox.load(bundle_dir)
    wb = Arm64EmuWorkbench(patch_dir=patch_dir, enable_patch_overlay=True)
    box.apply_to_workbench(wb)

    specs = json.loads(json.dumps(DEFAULT_ARGS))
    if input_bytes is not None:
        replaced = False
        for i_arg, item in enumerate(specs):
            if isinstance(item, dict) and item.get("type") == "bytes":
                old_len = len(bytes.fromhex(str(item.get("hex") or "")))
                item["hex"] = input_bytes.hex()
                if i_arg + 1 < len(specs) and isinstance(specs[i_arg + 1], int) and specs[i_arg + 1] == old_len:
                    specs[i_arg + 1] = len(input_bytes)
                replaced = True
                break
        if not replaced and specs:
            specs[0] = {{"type": "bytes", "hex": input_bytes.hex()}}
        elif not replaced:
            specs = [{{"type": "bytes", "hex": input_bytes.hex()}}, len(input_bytes)]
    if out_size is not None:
        for item in specs:
            if isinstance(item, dict) and item.get("type") == "outbuf":
                item["size"] = int(out_size)

    call_vals, outbufs = _materialize_args(wb, specs)
    boundaries = box.load_boundaries() or None
    res = wb.run_call(
        TARGET_SYMBOL,
        call_vals,
        max_insns=max_insns,
        replay_boundaries=boundaries,
        scan_aes_schedules=False,
        use_native=use_native,
    )
    out: dict[str, Any] = {{
        "completed": bool(res.get("completed")),
        "returnX0": res.get("returnX0"),
        "stopReason": res.get("stopReason"),
        "nativeAccelerated": bool(res.get("nativeAccelerated", False)),
        "unhandledStubs": res.get("unhandledStubs", []),
    }}
    if outbufs:
        out["outbufs"] = [
            {{"argIndex": idx, "size": sz, "hex": bytes(wb.uc.mem_read(ptr, sz)).hex()}}
            for idx, ptr, sz in outbufs
        ]
    return out


def _serve_http(host: str, port: int) -> None:
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            ln = int(self.headers.get("Content-Length", "0") or "0")
            body = json.loads(self.rfile.read(ln).decode("utf-8")) if ln else {{}}
            in_b = bytes.fromhex(body["hex"]) if "hex" in body else (body.get("text", "").encode("utf-8") if "text" in body else None)
            resp = invoke_blackbox(input_bytes=in_b, out_size=body.get("outSize"))
            raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    HTTPServer((host, port), _Handler).serve_forever()


def main() -> int:
    ap = argparse.ArgumentParser(description="Run exported .dhbox blackbox offline")
    ap.add_argument("--hex", dest="hex_input", help="Override primary bytes input as hex")
    ap.add_argument("--text", dest="text_input", help="Override primary bytes input as UTF-8 text")
    ap.add_argument("--out-size", type=int, default=None, help="Override outbuf size")
    ap.add_argument("--patch-dir", default=None, help="Optional user patch overlay directory")
    ap.add_argument("--serve", type=int, default=0, help="Run local HTTP demo server on 127.0.0.1:PORT")
    ns = ap.parse_args()
    if ns.serve:
        _serve_http("127.0.0.1", ns.serve)
        return 0
    in_b = bytes.fromhex(ns.hex_input) if ns.hex_input else (ns.text_input.encode("utf-8") if ns.text_input is not None else None)
    print(json.dumps(invoke_blackbox(input_bytes=in_b, out_size=ns.out_size, patch_dir=ns.patch_dir), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''
        out_path.write_text(script, encoding="utf-8")
        return out_path


__all__ = ["DhBox", "SCHEMA_VERSION_V2"]
