//! mem*/str*: ONE kernel source per routine, generic over the `Lanes` trait.
//! Tiers: core::arch intrinsics (A), portable vector intrinsics (B), SWAR (C).
//! Dispatch: runtime (hwcaps -> table before the RELRO seal) or compile-time
//! (`--tune`, devirtualized) -- see docs/inner-loop.md and the design doc.
#![no_std]
// Never let LLVM lower a loop in these kernels back into a mem* libcall:
// here we ARE the libcall, and the lowering becomes infinite recursion
// (observed: memset's byte tail became a jmp to memset).
#![no_builtins]

pub mod kernels;
pub mod lanes;

/// Abstraction every kernel is written against. A new architecture is ONE
/// implementation of this trait, never new kernel code.
pub trait Lanes: Copy {
    /// Width in bytes of a vector register.
    const WIDTH: usize;

    /// # Safety
    /// `p` must point to `WIDTH` readable bytes.
    unsafe fn load(p: *const u8) -> Self;

    /// Aligned load: an aligned read never crosses a page boundary, which is
    /// what makes strlen/memchr-style scanning past the logical end safe.
    ///
    /// # Safety
    /// `p` must be `WIDTH`-aligned and point into a mapped page.
    unsafe fn load_aligned(p: *const u8) -> Self;

    /// # Safety
    /// `p` must point to `WIDTH` writable bytes.
    unsafe fn store(self, p: *mut u8);

    /// Broadcast one byte to all lanes.
    fn splat(b: u8) -> Self;

    /// Exact whole-vector equality (memcmp fast path).
    fn eq_all(self, other: Self) -> bool;

    /// Byte-equality mask in little-endian lane order. Contract: zero iff no
    /// lane matches; otherwise the LOWEST set bit belongs to the first
    /// matching lane. Bits above the first match may be spurious (the SWAR
    /// zero-byte trick borrows upward), so only `first_match` may be derived
    /// from it -- exactly what strlen/memchr need.
    fn eq_mask(self, other: Self) -> u64;

    /// Index of the first matching lane for a mask from `eq_mask`.
    fn first_match(mask: u64) -> usize {
        (mask.trailing_zeros() / 8) as usize
    }
}
