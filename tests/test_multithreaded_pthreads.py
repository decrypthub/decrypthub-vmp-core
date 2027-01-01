"""End-to-end multi-threaded POSIX (`pthread_*` <-> Rust `CooperativeScheduler` & Python `PthreadManager`) tests.

Covers:
1. Platform-independent raw ARM64 machine code test (runs on ALL CI runners, both pure-Python and Rust native):
   - `pthread_create`, `pthread_join` (with `void **retval` writeback), `pthread_exit`,
   - `pthread_mutex_lock`/`unlock` contention & wakeup, `pthread_cond_wait`/`signal`,
   - Per-thread `pthread_self()` / `TPIDR_EL0` / `pthread_setspecific` / `pthread_getspecific` isolation,
   - Lock-free atomic spinlock broken cleanly by quantum preemption,
   - Clean deadlock detection (`stopReason == "pthread_deadlock"`).
2. Real Android NDK Clang `-O2` compiled multi-threaded ARM64 `.so` test (when NDK clang is available):
   - 4 concurrent threads with mutex contention, condvar producer/consumer, per-thread TLS keys,
     lock-free atomic spinlock, `pthread_exit`, `pthread_join`, and automatic `vmp_emu_run` detection.
"""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from decrypthub_vmp_core.emu_workbench import Arm64EmuWorkbench
from decrypthub_vmp_core.mcp_tools import dispatch_vmp_tool
from decrypthub_vmp_core.native_bridge import get_native_status

_HAS_NATIVE = bool(get_native_status().get("available", False))


def _find_ndk_clang() -> str | None:
    env_cc = os.environ.get("DH_NDK_CLANG")
    if env_cc and Path(env_cc).is_file():
        return env_cc
    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        ndk_root = Path(local_app) / "Android" / "Sdk" / "ndk"
        if ndk_root.is_dir():
            for cand in sorted(ndk_root.glob("*/toolchains/llvm/prebuilt/*/bin/aarch64-linux-android29-clang.cmd"), reverse=True):
                return str(cand)
            for cand in sorted(ndk_root.glob("*/toolchains/llvm/prebuilt/*/bin/aarch64-linux-android29-clang"), reverse=True):
                return str(cand)
    return shutil.which("aarch64-linux-android29-clang")


def _mov_imm64(reg: int, val: int) -> list[int]:
    """Emit minimal ARM64 MOVZ/MOVK sequence loading a 64-bit immediate into `X<reg>`."""
    out: list[int] = []
    v = val & 0xFFFFFFFFFFFFFFFF
    out.append(0xD2800000 | (((v >> 0) & 0xFFFF) << 5) | reg)
    for shift_i in (1, 2, 3):
        part = (v >> (shift_i * 16)) & 0xFFFF
        if part:
            out.append(0xF2800000 | (shift_i << 21) | (part << 5) | reg)
    return out


def _call_abs(addr: int) -> list[int]:
    """Load `addr` into X16 and emit `BLR X16`."""
    return _mov_imm64(16, addr) + [0xD63F0200]


@pytest.mark.parametrize("use_native", [False, True])
def test_raw_arm64_pthread_create_join_mutex_tls_and_spinlock(use_native: bool) -> None:
    """Zero-NDK raw ARM64 multi-threaded test exercising both Python & Rust schedulers."""
    if use_native and not _HAS_NATIVE:
        pytest.skip("dh_vmp_native shared library not built")

    from unicorn import UC_PROT_ALL

    wb = Arm64EmuWorkbench()
    code_va = 0x2000_0000
    data_va = 0x2001_0000
    wb.uc.mem_map(code_va, 0x4000, UC_PROT_ALL)
    wb.uc.mem_map(data_va, 0x4000, UC_PROT_ALL)
    wb.uc.mem_write(data_va, b"\x00" * 0x4000)

    # Shared memory layout at data_va:
    # +0x00: pthread_t tid1 (8B)
    # +0x08: void *retval1 (8B)
    # +0x10: mutex_t lock (64B)
    # +0x50: uint64_t shared_acc (8B)
    # +0x58: uint32_t spin_flag (4B)
    # +0x60: uint32_t tls_key (4B)
    # +0x68: uint64_t worker_tls_readback (8B)
    # +0x70: uint64_t worker_tid_readback (8B)
    p_tid1 = data_va + 0x00
    p_ret1 = data_va + 0x08
    p_mutex = data_va + 0x10
    p_acc = data_va + 0x50
    p_flag = data_va + 0x58
    p_key = data_va + 0x60
    p_wtls = data_va + 0x68
    p_wtid = data_va + 0x70

    s_create = wb._stub_by_name["pthread_create"]
    s_join = wb._stub_by_name["pthread_join"]
    s_exit = wb._stub_by_name["pthread_exit"]
    s_self = wb._stub_by_name["pthread_self"]
    s_mlock = wb._stub_by_name["pthread_mutex_lock"]
    s_munlock = wb._stub_by_name["pthread_mutex_unlock"]
    s_kcreate = wb._stub_by_name["pthread_key_create"]
    s_kset = wb._stub_by_name["pthread_setspecific"]
    s_kget = wb._stub_by_name["pthread_getspecific"]

    # Worker thread at code_va + 0x1000:
    #   arg0 (x0) = 0x1000 -> stores per-thread TLS value 0xBEEF, reads it back into *p_wtls,
    #   records pthread_self() into *p_wtid, acquires mutex, adds arg0 to *p_acc, releases mutex,
    #   sets *p_flag = 1 (releasing main thread's lock-free spinlock!), calls pthread_exit(0x55AA1122).
    worker_va = code_va + 0x1000
    w: list[int] = [
        0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
        0xA9BF53F3,  # stp x19, x20, [sp, #-16]!
        0xAA0003F3,  # mov x19, x0 (arg0)
    ]
    # pthread_setspecific(*p_key, 0xBEEF)
    w += _mov_imm64(9, p_key)
    w += [0xB9400120]  # ldr w0, [x9]
    w += _mov_imm64(1, 0xBEEF)
    w += _call_abs(s_kset)
    # *p_wtls = pthread_getspecific(*p_key)
    w += _mov_imm64(9, p_key)
    w += [0xB9400120]  # ldr w0, [x9]
    w += _call_abs(s_kget)
    w += _mov_imm64(9, p_wtls)
    w += [0xF9000120]  # str x0, [x9]
    # *p_wtid = pthread_self()
    w += _call_abs(s_self)
    w += _mov_imm64(9, p_wtid)
    w += [0xF9000120]  # str x0, [x9]
    # pthread_mutex_lock(p_mutex)
    w += _mov_imm64(0, p_mutex)
    w += _call_abs(s_mlock)
    # *p_acc += x19
    w += _mov_imm64(9, p_acc)
    w += [
        0xF940012A,  # ldr x10, [x9]
        0x8B13014A,  # add x10, x10, x19
        0xF900012A,  # str x10, [x9]
    ]
    # pthread_mutex_unlock(p_mutex)
    w += _mov_imm64(0, p_mutex)
    w += _call_abs(s_munlock)
    # *p_flag = 1
    w += _mov_imm64(9, p_flag)
    w += [
        0x5280002A,  # mov w10, #1
        0xB900012A,  # str w10, [x9]
    ]
    # pthread_exit(0x55AA1122)
    w += _mov_imm64(0, 0x55AA1122)
    w += _call_abs(s_exit)
    w += [
        0xA8C153F3,  # ldp x19, x20, [sp], #16
        0xA8C17BFD,  # ldp x29, x30, [sp], #16
        0xD65F03C0,  # ret
    ]
    wb.uc.mem_write(worker_va, struct.pack(f"<{len(w)}I", *w))

    # Main thread at code_va:
    #   1. pthread_key_create(p_key, 0); pthread_setspecific(*p_key, 0xCAFE)
    #   2. pthread_mutex_lock(p_mutex)  (hold mutex BEFORE spawning worker to force contention!)
    #   3. pthread_create(p_tid1, 0, worker_va, 0x77)
    #   4. *p_acc += 0x100; pthread_mutex_unlock(p_mutex)
    #   5. Pure lock-free spinlock: while (*p_flag == 0) {}  (tests quantum preemption!)
    #   6. pthread_join(*p_tid1, p_ret1)
    #   7. Verify main thread's own TLS key is still 0xCAFE (not clobbered by worker's 0xBEEF!),
    #      return (*p_acc + main_tls) in X0!
    m: list[int] = [
        0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
    ]
    # pthread_key_create(p_key, 0)
    m += _mov_imm64(0, p_key)
    m += _mov_imm64(1, 0)
    m += _call_abs(s_kcreate)
    # pthread_setspecific(*p_key, 0xCAFE)
    m += _mov_imm64(9, p_key)
    m += [0xB9400120]
    m += _mov_imm64(1, 0xCAFE)
    m += _call_abs(s_kset)
    # pthread_mutex_lock(p_mutex)
    m += _mov_imm64(0, p_mutex)
    m += _call_abs(s_mlock)
    # pthread_create(p_tid1, 0, worker_va, 0x77)
    m += _mov_imm64(0, p_tid1)
    m += _mov_imm64(1, 0)
    m += _mov_imm64(2, worker_va)
    m += _mov_imm64(3, 0x77)
    m += _call_abs(s_create)
    # *p_acc += 0x100
    m += _mov_imm64(9, p_acc)
    m += [
        0xF940012A,  # ldr x10, [x9]
        0x9104014A,  # add x10, x10, #0x100
        0xF900012A,  # str x10, [x9]
    ]
    # pthread_mutex_unlock(p_mutex)
    m += _mov_imm64(0, p_mutex)
    m += _call_abs(s_munlock)
    # Pure lock-free spinlock: ldr w10, [x9]; cbz w10, -4
    m += _mov_imm64(9, p_flag)
    m += [
        0xB940012A,  # ldr w10, [x9]
        0x34FFFFEA,  # cbz w10, -4 (back to ldr)
    ]
    # pthread_join(*p_tid1, p_ret1)
    m += _mov_imm64(9, p_tid1)
    m += [0xF9400120]  # ldr x0, [x9]
    m += _mov_imm64(1, p_ret1)
    m += _call_abs(s_join)
    # main_tls = pthread_getspecific(*p_key)
    m += _mov_imm64(9, p_key)
    m += [0xB9400120]
    m += _call_abs(s_kget)
    # x0 = main_tls + *p_acc
    m += _mov_imm64(9, p_acc)
    m += [
        0xF940012A,  # ldr x10, [x9]
        0x8B0A0000,  # add x0, x0, x10
        0xA8C17BFD,  # ldp x29, x30, [sp], #16
        0xD65F03C0,  # ret
    ]
    wb.uc.mem_write(code_va, struct.pack(f"<{len(m)}I", *m))

    res = wb.run_call(
        code_va,
        [],
        max_insns=2_000_000,
        scan_aes_schedules=False,
        use_native=use_native,
        enable_threading=True,
        thread_quantum_insns=500,
    )
    assert res["completed"] is True, res
    assert res["returnX0"] == 0xCAFE + 0x100 + 0x77, res
    assert "threading" in res
    assert res["threading"]["deadlocked"] is False
    assert len(res["threading"]["threads"]) == 2
    if use_native:
        assert res["threading"]["engine"] == "rust-cooperative-scheduler"
    else:
        assert res["threading"]["engine"] == "python-cooperative-scheduler"

    # Verify retval writeback from `pthread_exit(0x55AA1122)` & isolated worker TLS + unique TID
    joined_ret = struct.unpack("<Q", bytes(wb.uc.mem_read(p_ret1, 8)))[0]
    worker_tls = struct.unpack("<Q", bytes(wb.uc.mem_read(p_wtls, 8)))[0]
    worker_tid = struct.unpack("<Q", bytes(wb.uc.mem_read(p_wtid, 8)))[0]
    assert joined_ret == 0x55AA1122
    assert worker_tls == 0xBEEF
    assert worker_tid != wb.pthreads.main_tid and worker_tid >= 12346


@pytest.mark.parametrize("use_native", [False, True])
def test_pthread_deadlock_detection_is_clean_and_bounded(use_native: bool) -> None:
    """Verify waiting forever on an unsignaled condvar terminates cleanly with `pthread_deadlock`."""
    if use_native and not _HAS_NATIVE:
        pytest.skip("dh_vmp_native shared library not built")

    from unicorn import UC_PROT_ALL

    wb = Arm64EmuWorkbench()
    code_va = 0x2100_0000
    data_va = 0x2101_0000
    wb.uc.mem_map(code_va, 0x4000, UC_PROT_ALL)
    wb.uc.mem_map(data_va, 0x4000, UC_PROT_ALL)
    wb.uc.mem_write(data_va, b"\x00" * 0x4000)

    s_create = wb._stub_by_name["pthread_create"]
    s_join = wb._stub_by_name["pthread_join"]
    s_cwait = wb._stub_by_name["pthread_cond_wait"]

    # Worker blocks forever on pthread_cond_wait(cond, mutex) with nobody signaling
    worker_va = code_va + 0x1000
    w = [0xA9BF7BFD] + _mov_imm64(0, data_va + 0x40) + _mov_imm64(1, data_va + 0x80) + _call_abs(s_cwait) + [0xA8C17BFD, 0xD65F03C0]
    wb.uc.mem_write(worker_va, struct.pack(f"<{len(w)}I", *w))

    m = (
        [0xA9BF7BFD]
        + _mov_imm64(0, data_va)
        + _mov_imm64(1, 0)
        + _mov_imm64(2, worker_va)
        + _mov_imm64(3, 0)
        + _call_abs(s_create)
        + _mov_imm64(9, data_va)
        + [0xF9400120]
        + _mov_imm64(1, 0)
        + _call_abs(s_join)
        + [0xA8C17BFD, 0xD65F03C0]
    )
    wb.uc.mem_write(code_va, struct.pack(f"<{len(m)}I", *m))

    res = wb.run_call(
        code_va,
        [],
        max_insns=500_000,
        scan_aes_schedules=False,
        use_native=use_native,
        enable_threading=True,
        thread_quantum_insns=500,
    )
    assert res["completed"] is False
    assert res["stopReason"] == "pthread_deadlock"
    assert res["threading"]["deadlocked"] is True


_NDK_PTHREAD_C_SRC = r"""
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stddef.h>

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    pthread_key_t tls_key;
    uint64_t counter;
    int ready_for_consumer;
    uint64_t consumer_result;
    volatile uint32_t spin_done;
    uint64_t tls_sum;
} SharedCtx;

static void *adder_worker(void *arg) {
    SharedCtx *ctx = (SharedCtx *)arg;
    pthread_t self = pthread_self();
    uint64_t tag = ((uint64_t)self) ^ 0xA5A5u;
    pthread_setspecific(ctx->tls_key, (void *)(uintptr_t)tag);

    for (int i = 0; i < 60; i++) {
        pthread_mutex_lock(&ctx->mu);
        ctx->counter += 1;
        pthread_mutex_unlock(&ctx->mu);
        if ((i & 7) == 0) sched_yield();
    }

    uint64_t check = (uint64_t)(uintptr_t)pthread_getspecific(ctx->tls_key);
    pthread_mutex_lock(&ctx->mu);
    ctx->tls_sum += (check == tag) ? 1u : 0u;
    pthread_mutex_unlock(&ctx->mu);
    return (void *)(uintptr_t)0x1001u;
}

static void *cond_consumer(void *arg) {
    SharedCtx *ctx = (SharedCtx *)arg;
    pthread_mutex_lock(&ctx->mu);
    while (!ctx->ready_for_consumer) {
        pthread_cond_wait(&ctx->cv, &ctx->mu);
    }
    ctx->consumer_result = ctx->counter * 7u + 13u;
    pthread_mutex_unlock(&ctx->mu);
    pthread_exit((void *)(uintptr_t)0xCAFE1234u);
    return NULL;
}

static void *spin_setter(void *arg) {
    SharedCtx *ctx = (SharedCtx *)arg;
    uint32_t acc = 0;
    for (uint32_t i = 0; i < 200; i++) acc += i;
    __atomic_store_n(&ctx->spin_done, acc ? 1u : 2u, __ATOMIC_RELEASE);
    return (void *)(uintptr_t)0x2002u;
}

__attribute__((visibility("default")))
uint64_t run_mt_pipeline(uint64_t seed) {
    SharedCtx ctx;
    pthread_mutex_init(&ctx.mu, NULL);
    pthread_cond_init(&ctx.cv, NULL);
    pthread_key_create(&ctx.tls_key, NULL);
    ctx.counter = seed;
    ctx.ready_for_consumer = 0;
    ctx.consumer_result = 0;
    ctx.spin_done = 0;
    ctx.tls_sum = 0;

    pthread_setspecific(ctx.tls_key, (void *)(uintptr_t)0xDEADBEEFu);

    pthread_t t1, t2, t3, t4;
    pthread_create(&t1, NULL, adder_worker, &ctx);
    pthread_create(&t2, NULL, adder_worker, &ctx);
    pthread_create(&t3, NULL, cond_consumer, &ctx);
    pthread_create(&t4, NULL, spin_setter, &ctx);

    // Wait for pure lock-free atomic spinlock set by t4 (tests quantum preemption!)
    while (__atomic_load_n(&ctx.spin_done, __ATOMIC_ACQUIRE) == 0) {}

    void *r1 = NULL, *r2 = NULL, *r3 = NULL, *r4 = NULL;
    pthread_join(t1, &r1);
    pthread_join(t2, &r2);

    // Signal cond_consumer after both adders finished!
    pthread_mutex_lock(&ctx.mu);
    ctx.ready_for_consumer = 1;
    pthread_cond_signal(&ctx.cv);
    pthread_mutex_unlock(&ctx.mu);

    pthread_join(t3, &r3);
    pthread_join(t4, &r4);

    uint64_t main_tls = (uint64_t)(uintptr_t)pthread_getspecific(ctx.tls_key);
    if (main_tls != 0xDEADBEEFu) return 0xBAD01u;
    if (ctx.tls_sum != 2u) return 0xBAD02u;
    if ((uint64_t)(uintptr_t)r1 != 0x1001u || (uint64_t)(uintptr_t)r2 != 0x1001u) return 0xBAD03u;
    if ((uint64_t)(uintptr_t)r3 != 0xCAFE1234u || (uint64_t)(uintptr_t)r4 != 0x2002u) return 0xBAD04u;

    pthread_key_delete(ctx.tls_key);
    pthread_cond_destroy(&ctx.cv);
    pthread_mutex_destroy(&ctx.mu);
    return ctx.consumer_result;
}
"""


@pytest.mark.parametrize("use_native", [False, True])
def test_ndk_compiled_multithreaded_so_end_to_end(tmp_path: Path, use_native: bool) -> None:
    """Real Android NDK Clang -O2 multi-threaded ARM64 .so via `vmp_emu_run` (auto-detected!)."""
    if use_native and not _HAS_NATIVE:
        pytest.skip("dh_vmp_native shared library not built")
    cc = _find_ndk_clang()
    if not cc:
        pytest.skip("Android NDK clang not found")

    c_file = tmp_path / "mt_pipeline.c"
    so_file = tmp_path / "libmt_pipeline.so"
    c_file.write_text(_NDK_PTHREAD_C_SRC, encoding="utf-8")
    proc = subprocess.run(
        [cc, "-shared", "-fPIC", "-O2", "-fno-stack-protector", str(c_file), "-o", str(so_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    # Note: omit `enable_threading` to verify automatic `pthread_create` import detection!
    rep = dispatch_vmp_tool(
        "vmp_emu_run",
        {
            "binary": str(so_file),
            "symbol": "run_mt_pipeline",
            "args": [10],
            "use_native": use_native,
            "thread_quantum_insns": 2000,
            "scan_aes_schedules": False,
        },
    )
    assert rep["ok"] is True, rep
    assert rep["completed"] is True, rep
    # Expected: counter = 10 + 60 + 60 = 130 -> consumer_result = 130 * 7 + 13 = 923
    assert rep["returnX0"] == 130 * 7 + 13, rep
    assert "threading" in rep
    assert len(rep["threading"]["threads"]) == 5  # main + 4 workers
    assert rep["threading"]["deadlocked"] is False
    if use_native:
        assert rep["threading"]["engine"] == "rust-cooperative-scheduler"
    else:
        assert rep["threading"]["engine"] == "python-cooperative-scheduler"
