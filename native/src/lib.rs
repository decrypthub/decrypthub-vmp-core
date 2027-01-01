//! DecryptHub Native ARM64 Emulation, High-Speed Observation/Diff/DFA,
//! and `xdec`-Inspired Dynamic+Static SSA Decompilation Engine.

pub mod backend;
pub mod c_api;
pub mod decompiler;
pub mod json;
pub mod memory;
pub mod observer;
pub mod scheduler;
pub mod unicorn_ffi;

#[cfg(test)]
mod tests;
