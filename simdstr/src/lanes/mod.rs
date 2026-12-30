//! Trait implementations per tier.
//! Tier A: avx2.rs / neon.rs (core::arch).  Tier B: rvv.rs / vsx.rs / zvector.rs.
//! Tier C: swar.rs -- scalar word-at-a-time, the baseline on ALL arches.
pub mod swar;
