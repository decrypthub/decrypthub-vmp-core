"""Unit tests for binary_vmp.py white-box LUT confidence calibration, imports, .eh_frame_hdr, and JNI tables."""
from __future__ import annotations

import hashlib
import struct

from decrypthub_vmp_core.binary_loader import LoadedImage, Section
from decrypthub_vmp_core.binary_vmp import (
    _parse_eh_frame_hdr_count,
    _scan_jni_native_tables,
    scan_crypto_and_whitebox,
)


def _pseudo_random_bytes(seed: bytes, length: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < length:
        out.extend(hashlib.sha256(seed + struct.pack("<I", ctr)).digest())
        ctr += 1
    return bytes(out[:length])


def test_whitebox_lut_confidence_distinguishes_isolated_lut_from_encrypted_rodata_background() -> None:
    # Case 1: mostly low-entropy .rodata (64 KB) + one isolated 16 KB uniform high-entropy LUT -> high confidence
    ro_low = (b"normal_rodata_string\x00\x00\x00\x00" * 3000)[:65536]
    lut = _pseudo_random_bytes(b"aes-wb-lut", 16384)
    blob1 = ro_low + lut
    img1 = LoadedImage(
        path="isolated.so",
        fmt="elf",
        data=blob1,
        segments=[],
        sections=[Section(name=".rodata", segment="", vaddr=0x10000, size=len(blob1), fileoff=0, executable=False, writable=False)],
        symbols={},
        addr_to_sym={},
        imports={},
        relatives={},
    )
    res1 = scan_crypto_and_whitebox(img1)
    assert len(res1["whiteboxLutCandidates"]) == 1
    cand1 = res1["whiteboxLutCandidates"][0]
    assert cand1["confidence"] == "high"
    assert cand1["rodataBackgroundEntropy"] < 5.0
    assert "white-box AES" in cand1["hint"]

    # Case 2: entire .rodata is already encrypted/compressed (high background entropy) -> low confidence
    blob2 = _pseudo_random_bytes(b"packed-rodata", 65536)
    img2 = LoadedImage(
        path="packed.so",
        fmt="elf",
        data=blob2,
        segments=[],
        sections=[Section(name=".rodata", segment="", vaddr=0x20000, size=len(blob2), fileoff=0, executable=False, writable=False)],
        symbols={},
        addr_to_sym={},
        imports={},
        relatives={},
    )
    res2 = scan_crypto_and_whitebox(img2)
    assert len(res2["whiteboxLutCandidates"]) == 1
    cand2 = res2["whiteboxLutCandidates"][0]
    assert cand2["confidence"] == "low"
    assert cand2["rodataBackgroundEntropy"] > 7.8
    assert "generic high-entropy blob" in cand2["hint"]


def test_eh_frame_hdr_and_jni_native_table_detection() -> None:
    # Build synthetic image with .text, .rodata (name/sig C strings), and .eh_frame_hdr (version=1, udata4, fde_count=317)
    text_bytes = b"\xc0\x03\x5f\xd6" * 64  # ARM64 ret
    ro_bytes = b"vuwuuwvw\x00(Ljava/lang/String;[B)Ljava/util/Map;\x00"
    eh_hdr = struct.pack("<BBBBiI", 1, 0x1B, 0x03, 0x3B, 0x100, 317)
    raw = text_bytes + ro_bytes + eh_hdr
    ro_off = len(text_bytes)
    eh_off = ro_off + len(ro_bytes)
    img = LoadedImage(
        path="jni.so",
        fmt="elf",
        data=raw,
        segments=[],
        sections=[
            Section(name=".text", segment="", vaddr=0x1000, size=len(text_bytes), fileoff=0, executable=True, writable=False),
            Section(name=".rodata", segment="", vaddr=0x2000, size=len(ro_bytes), fileoff=ro_off, executable=False, writable=False),
            Section(name=".eh_frame_hdr", segment="", vaddr=0x3000, size=len(eh_hdr), fileoff=eh_off, executable=False, writable=False),
        ],
        symbols={"native_impl": 0x1040},
        addr_to_sym={0x1040: "native_impl"},
        imports={0x4000: "malloc"},
        relatives={
            0x5000: 0x2000,      # name -> "vuwuuwvw"
            0x5008: 0x2009,      # sig  -> "(Ljava/lang/String;[B)Ljava/util/Map;"
            0x5010: 0x1040,      # fnPtr -> .text 0x1040
        },
    )
    eh = _parse_eh_frame_hdr_count(img)
    assert eh is not None and eh["fdeCount"] == 317

    jni = _scan_jni_native_tables(img)
    assert len(jni) == 1
    assert jni[0]["name"] == "vuwuuwvw"
    assert jni[0]["signature"] == "(Ljava/lang/String;[B)Ljava/util/Map;"
    assert jni[0]["fnPtrVa"] == "0x1040"
    assert jni[0]["symbol"] == "native_impl"
