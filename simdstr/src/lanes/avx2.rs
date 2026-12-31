//! Tier A: AVX2 on x86_64 (32-byte YMM lanes). Selected only through the
//! runtime dispatch table (rt hwcaps: CPUID AVX2 + OS ymm state via
//! xgetbv); never instantiated on a path that can run without AVX2.
//!
//! Compilation model: these methods are `#[inline(always)]` and carry no
//! `#[target_feature]` themselves (Rust forbids it on trait impl methods).
//! The dispatch entry points in `dispatch.rs` ARE `#[target_feature
//! (enable = "avx2")]` and are the only callers of `<Avx2 as Lanes>`
//! instantiations; after the forced inlining every intrinsic ends up
//! inside an AVX2-enabled function (the memchr-crate pattern). If LLVM
//! ever declines to inline, the intrinsic stays an outlined call into a
//! function that executes AVX2 instructions — correct (the dispatcher
//! proved support), merely slower.
use crate::Lanes;
use core::arch::x86_64::{
    __m256i, _mm256_cmpeq_epi8, _mm256_load_si256, _mm256_loadu_si256, _mm256_movemask_epi8,
    _mm256_or_si256, _mm256_set1_epi8, _mm256_storeu_si256,
};

/// One 32-byte YMM register as a vector of byte lanes.
///
/// # Safety-relevant invariant
/// Constructed/used only on CPUs where the dispatcher verified AVX2 and
/// OS ymm-state support.
#[derive(Clone, Copy)]
pub struct Avx2(pub __m256i);

impl Lanes for Avx2 {
    const WIDTH: usize = 32;

    #[inline(always)]
    unsafe fn load(p: *const u8) -> Self {
        // SAFETY: trait contract (32 readable bytes); loadu allows any
        // alignment. AVX2 availability per the dispatch invariant above.
        Avx2(unsafe { _mm256_loadu_si256(p.cast()) })
    }

    #[inline(always)]
    unsafe fn load_aligned(p: *const u8) -> Self {
        debug_assert!((p as usize).is_multiple_of(32));
        // SAFETY: trait contract (32-aligned, mapped page); an aligned
        // 32-byte load never crosses a page boundary.
        Avx2(unsafe { _mm256_load_si256(p.cast()) })
    }

    #[inline(always)]
    unsafe fn store(self, p: *mut u8) {
        // SAFETY: trait contract (32 writable bytes).
        unsafe { _mm256_storeu_si256(p.cast(), self.0) }
    }

    #[inline(always)]
    fn splat(b: u8) -> Self {
        // SAFETY: AVX2 availability per the dispatch invariant above.
        Avx2(unsafe { _mm256_set1_epi8(b as i8) })
    }

    #[inline(always)]
    fn eq_all(self, other: Self) -> bool {
        // SAFETY: AVX2 availability per the dispatch invariant above.
        unsafe { _mm256_movemask_epi8(_mm256_cmpeq_epi8(self.0, other.0)) == -1 }
    }

    #[inline(always)]
    fn eq_mask(self, other: Self) -> u64 {
        // movemask gives one EXACT bit per byte lane (bit i = lane i);
        // zero-extend (not sign-extend) into the u64 mask.
        // SAFETY: AVX2 availability per the dispatch invariant above.
        unsafe { _mm256_movemask_epi8(_mm256_cmpeq_epi8(self.0, other.0)) as u32 as u64 }
    }

    #[inline(always)]
    fn first_match(mask: u64) -> usize {
        // One bit per lane (unlike SWAR's one bit per 0x80 position).
        mask.trailing_zeros() as usize
    }

    #[inline(always)]
    fn eq_any4(vs: [Self; 4], needle: Self) -> bool {
        // Combine the four compares in-register: one movemask per block.
        // SAFETY: AVX2 availability per the dispatch invariant above.
        unsafe {
            let c01 = _mm256_or_si256(
                _mm256_cmpeq_epi8(vs[0].0, needle.0),
                _mm256_cmpeq_epi8(vs[1].0, needle.0),
            );
            let c23 = _mm256_or_si256(
                _mm256_cmpeq_epi8(vs[2].0, needle.0),
                _mm256_cmpeq_epi8(vs[3].0, needle.0),
            );
            _mm256_movemask_epi8(_mm256_or_si256(c01, c23)) != 0
        }
    }
}
