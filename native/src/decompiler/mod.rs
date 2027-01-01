//! `xdec`-Inspired Native Dynamic+Static ARM64 SSA Decompiler (Phase 4 Core Foundation).
//!
//! Pipeline: `ARM64 Machine Code (+ TraceDB Edges)` -> `arm64_decode` (bit-exact native decoder)
//! -> `specializer` (context-sensitive partial evaluation + loop widening)
//! -> `ssa_ir` (arena-allocated hash-consed DAG) -> `passes` (ConstFold / DemandedBits / Linear+Affine+Poly SiMBA / DCE / CSE)
//! -> `Bit-Exact SSA Interpreter Verifier` -> `Structured C`.

pub mod arm64_decode;
pub mod passes;
pub mod specializer;
pub mod ssa_ir;
pub mod summaries;

pub use arm64_decode::{decode_arm64, Arm64Cond, Arm64Insn, Arm64Op, ExtendType, ShiftType};
pub use passes::{run_all_passes, PassStats};
pub use specializer::{
    decompile_bytes, decompile_with_unicorn_verify, eval_ssa_function, specialize_live_function,
    verify_bit_exact, DecompileConfig, DecompileReport, Specializer, VerifyReport,
};
pub use ssa_ir::{
    BufferParamSpec, IrArena, IrNode, IrOp, NodeId, SsaBlock, SsaFunction, StructuredStmt,
    SummaryCallStmt,
};
pub use summaries::SummaryKind;
