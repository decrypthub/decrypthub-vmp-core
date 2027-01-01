# `decrypthub-vmp-native` (`dh_vmp_native`)

Zero-dependency Rust native ARM64 emulation, zero-fallback hybrid boundary callbacks, high-speed 100M+ instruction observation/diffing/DFA (AES-128 & SM4-128), and `xdec`-inspired dynamic+static SSA decompilation engine with universal Python 3.10–3.14 `ctypes` C-ABI bindings.

## Architecture

- **`src/unicorn_ffi.rs`**: Runtime dynamic loader for installed `unicorn.dll` / `libunicorn.so` / `libunicorn.dylib` (zero build-time C/C++ deps, verified Unicorn 2.1.4 constants).
- **`src/backend.rs`**: Pluggable `CpuBackend` trait, `Unicorn2Backend` (single-call 35-register batch GPR I/O, `UC_CPU_ARM64_MAX`, FP/NEON/Crypto enabled), and `DynarmicBackendStub` swap-in slot.
- **`src/memory.rs`**: Three-tier sparse 4 KiB COW `LayeredMemory`:
  - Layer 0 zero-copy `Arc` static segments;
  - Layer 1 uncapped demand-paged store with `READ|WRITE|FETCH_UNMAPPED` callback;
  - Layer 2 sparse dirty-page tracker, uncapped `< 5 ms` checkpoints, live relocated-image snapshotting, and independent virtual `MmapAllocator` with automatic `TB_FLUSH`.
- **`src/scheduler.rs`**: `CooperativeScheduler` (virtual threads, `uc_context`, `TPIDR_EL0`, `SYS_FUTEX` wait/wake, `SYS_SCHED_YIELD`, round-robin time slicing) and `SignalDispatcher` (Linux AArch64 `siginfo_t` + `ucontext_t` frame push, `rt_sigreturn` trampoline, handler-mutated PC/GPR restore for `SIGSEGV`/`SIGILL`/`SIGTRAP`).
- **`src/observer.rs`**:
  - **Runtime Low-Frequency Boundary Callbacks** (`BoundaryManager`):
    - `dh_session_set_syscall_callback` (`UC_HOOK_INTR` for ARM64 `SVC #0` / `SVC #0x80` with `svc_imm` extraction, batch 35-reg I/O, re-entrant `mem_read`/`mem_write`/`mmap`, `CONTINUE`/`STOP_OK`/`UNHANDLED` actions);
    - `dh_session_set_stub_callback` (strictly address-filtered `UC_HOOK_CODE[stub_lo, stub_hi]` — **zero overhead** outside the stub page, fast hardware-`RET` return path + deterministic `uc_emu_stop` trampoline jump for `pc != lr`);
    - Works identically across **L0**, **L1**, **L2**, and COW checkpoints.
  - **L0 Bare Metal** (zero hooks on non-stub code, > 100–1000+ MIPS);
  - **L1 Native Heatmap** (5.2 MB flat open-addressed bounded edge table, Jaccard phase segmentation, C-layer range-filtered R/W watchpoints, ~30–40x faster than Python Unicorn hooks);
  - **L2 Breakpoints & TraceDB** (conditional breakpoints, compact Delta+ZigZag+Varint `DHDB`, direct `adh-tracedb/v6-compat` export, single-call batch dispatcher snapshots + O(N) generalized loop folding up to period 4096);
  - **L1+ Parallel Diff Stages** (`diff_stages_parallel` via `std::thread::scope` sharing Layer 0 zero-copy);
  - **L1+ Automated White-Box AES-128 DFA** (noise-tolerant consensus Piret-Quisquater solver + dual memory-write & `-O2` register-state parallel COW Unicorn fault injection);
  - **L1+ Automated White-Box SM4-128 DFA** (GB/T 32907-2016 exact `L^-1`, 4-round sequential peel-back `rk[31]->rk[30]->rk[29]->rk[28]->MK`, ciphertext-only & known-plaintext verification, parallel COW memory-write & `-O2` register-state fault injection).
- **`src/decompiler/`**:
  - `arm64_decode.rs`: Bit-exact native A64 decoder covering GPR ALU/logic/bitfield/multiply/divide/mulh/adc/ccmp/csel/loads/stores/pairs/branches/hints/NEON-crypto/popcount;
  - `ssa_ir.rs`: Arena-allocated, hash-consed DAG SSA IR with hard node budget circuit-breaker + structured C emitter with automatic CSE hoisting;
  - `passes.rs`: Constant folding, 64/32-bit VRF width narrowing, OLLVM BCF opaque predicate elimination, 2-operand canonical Linear MBA peepholes, Boolean-lattice Möbius Linear SiMBA, arbitrary-degree Ring-DAG polynomial & 6-step Hensel bijection cancellation, backward `DemandedBits`, DCE;
  - `specializer.rs`: Context-sensitive partial evaluator with unified byte-addressed `ShadowMem`, eager O(1) Tier-3 VRF cancellation, path-sensitive fork-and-merge (penetrating VMP `BR_COND` & `if/else` diamonds), inline `BL` call-stack following (evaporating nested Stack-VMs & `x30` trampolines), symbolic-only Loop Widening, `specialize_live_function`, built-in SSA IL interpreter, and 20-vector Bit-Exact Unicorn self-verifier.
- **`src/c_api.rs` & `python/dh_vmp_native/`**: Leak-free, panic-safe, re-entrant C-ABI and pure-Python `ctypes` package (`NativeEmuSession`, `RegFrame`, `NativeDecompiler`, `run_dfa(..., alg="aes128"|"sm4")`, `run_heatmap`, `diff_runs`, `decompile_trace`).

## Key Python APIs

```python
from dh_vmp_native import (
    CALLBACK_CONTINUE,
    NativeDecompiler,
    NativeEmuSession,
    dfa_attack_aes128,
    dfa_attack_sm4,
    run_dfa,
)

with NativeEmuSession() as sess:
    # Zero-fallback hybrid syscalls & stubs (zero overhead on 100M+ VMP insns!)
    sess.set_syscall_handler(lambda intno, svc_imm, regs: (setattr(regs, "x0", 0) or CALLBACK_CONTINUE))
    sess.set_stub_handler(0x6_0000_0000, 0x6_0000_FFFF, lambda pc, regs: (setattr(regs, "pc", regs.lr) or CALLBACK_CONTINUE))

    # Automated White-Box AES-128 & SM4-128 DFA
    res_aes = run_dfa(sess, entry, until, ct_addr, known_pt=pt, alg="aes128")
    res_sm4 = run_dfa(sess, entry, until, ct_addr, known_pt=pt, alg="sm4")

    # Concrete-guided live VMP devirtualization + 20/20 Bit-Exact Unicorn verification
    dec = sess.decompile_live_function(entry_pc, name="recovered_fn", param_count=3, verify_vectors=20)
    print(dec["cCode"])
```

## Build & Verify

```powershell
cargo build --release
cargo test --release
python -m pytest tests -p no:faulthandler -v -s
```
