"""High-level wrapper for the native Rust `xdec`-inspired ARM64 SSA Decompiler."""
from __future__ import annotations

import ctypes
import json
from typing import Any

from ._ffi import get_lib, take_json
from .session import NativeEmuSession


class NativeDecompiler:
    """Native Rust dynamic+static ARM64 SSA decompiler with SiMBA, Loop Widening & 20-vector Bit-Exact Verifier."""

    def __init__(self, unicorn_path: str | None = None) -> None:
        self._lib = get_lib(unicorn_path)

    def decompile_bytes(
        self,
        code: bytes,
        base_va: int = 0x10_0000,
        *,
        entry_pc: int | None = None,
        name: str = "decompiled_fn",
        param_count: int = 4,
        concrete_init_regs: dict[str | int, int] | None = None,
        buffer_params: list[dict[str, Any]] | None = None,
        known_symbols: dict[int | str, str] | None = None,
        trace_edges: list[tuple[int, int]] | None = None,
        max_steps: int = 20_000,
        max_nodes: int = 500_000,
        widening_threshold: int = 2,
        verify_vectors: int = 20,
    ) -> dict[str, Any]:
        buf = ctypes.create_string_buffer(code, len(code))
        payload: dict[str, Any] = {
            "name": name,
            "entryPc": entry_pc if entry_pc is not None else base_va,
            "baseVa": base_va,
            "paramCount": param_count,
            "maxSteps": max_steps,
            "maxNodes": max_nodes,
            "wideningThreshold": widening_threshold,
            "verifyVectors": verify_vectors,
        }
        if concrete_init_regs:
            payload["concreteInitRegs"] = {str(k): v for k, v in concrete_init_regs.items()}
        if buffer_params:
            payload["bufferParams"] = list(buffer_params)
        if known_symbols:
            payload["knownSymbols"] = {
                (hex(k) if isinstance(k, int) else str(k)): str(v)
                for k, v in known_symbols.items()
            }
        if trace_edges:
            payload["traceEdges"] = [{"fromPc": f, "toPc": t} for f, t in trace_edges]
        return take_json(
            self._lib,
            self._lib.dh_decompile_bytes(
                buf, len(code), base_va, json.dumps(payload).encode("utf-8")
            ),
        )

    def decompile_session(
        self,
        session: NativeEmuSession,
        entry_pc: int,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return session.decompile_trace(entry_pc, **kwargs)

    def decompile_live_function(
        self,
        session: NativeEmuSession,
        entry_pc: int,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return session.decompile_live_function(entry_pc, **kwargs)


def decompile_trace(
    source: NativeEmuSession | bytes | bytearray,
    entry_pc: int | None = None,
    *,
    base_va: int = 0x10_0000,
    name: str = "decompiled_fn",
    param_count: int = 4,
    concrete_init_regs: dict[str | int, int] | None = None,
    buffer_params: list[dict[str, Any]] | None = None,
    known_symbols: dict[int | str, str] | None = None,
    trace_edges: list[tuple[int, int]] | None = None,
    max_steps: int = 250_000,
    max_nodes: int = 500_000,
    widening_threshold: int = 2,
    verify_vectors: int = 20,
    unicorn_path: str | None = None,
) -> dict[str, Any]:
    """High-level trace-guided native Rust SSA decompiler entrypoint.

    Accepts either a live `NativeEmuSession` (with mapped segments) or raw ARM64 machine code bytes.
    """
    dec = NativeDecompiler(unicorn_path=unicorn_path)
    if isinstance(source, NativeEmuSession):
        if entry_pc is None:
            raise ValueError("entry_pc is required when decompiling a NativeEmuSession")
        return dec.decompile_session(
            source,
            entry_pc=entry_pc,
            name=name,
            param_count=param_count,
            concrete_init_regs=concrete_init_regs,
            buffer_params=buffer_params,
            known_symbols=known_symbols,
            trace_edges=trace_edges,
            max_steps=max_steps,
            max_nodes=max_nodes,
            widening_threshold=widening_threshold,
            verify_vectors=verify_vectors,
        )
    return dec.decompile_bytes(
        bytes(source),
        base_va=base_va,
        entry_pc=entry_pc,
        name=name,
        param_count=param_count,
        concrete_init_regs=concrete_init_regs,
        buffer_params=buffer_params,
        known_symbols=known_symbols,
        trace_edges=trace_edges,
        max_steps=max_steps,
        max_nodes=max_nodes,
        widening_threshold=widening_threshold,
        verify_vectors=verify_vectors,
    )
