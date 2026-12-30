//! Per-architecture types and constants. Each arch file mirrors the musl
//! headers for that target; nothing here is "designed", everything is contract.
#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "x86_64")]
pub mod x86_64;
