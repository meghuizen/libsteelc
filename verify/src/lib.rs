//! Host-side verification (runs on the dev machine/CI, with std):
//! - abi diff: symbols + layouts byte-identical to the pinned musl reference
//! - symbol coverage: how much of musl's dynsym surface is covered (progress,
//!   and the 100%-minimum release gate from docs/requirements.md)
//! - hardening inspection of artifacts (wraps scripts/check-hardening.sh)
/// Fraction of musl's dynsym surface currently exported by cabi.
/// Release gate: must be 1.0 (docs/requirements.md).
pub fn symbol_coverage() -> f64 {
    0.0 // TODO phase 1: compare cabi exports with the abi/gen symbol list.
}
