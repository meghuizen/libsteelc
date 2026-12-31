//! Trait implementations per tier.
//! Tier A: sse2.rs / avx2.rs / neon.rs (core::arch).  Tier B: rvv.rs / vsx.rs / zvector.rs.
//! Tier C: swar.rs -- scalar word-at-a-time, the baseline on ALL arches.
#[cfg(target_arch = "x86_64")]
pub mod avx2;
#[cfg(target_arch = "x86_64")]
pub mod sse2;
pub mod swar;
