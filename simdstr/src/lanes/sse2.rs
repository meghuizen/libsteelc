//! Tier A: SSE2 on x86_64. SSE2 is part of the x86_64 baseline, so no
//! `#[target_feature]` is needed anywhere: these intrinsics compile and
//! inline under the default target. This lane is the compile-time default
//! for every x86_64 build; AVX2 upgrades it through the dispatch table.
use crate::Lanes;
use core::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_load_si128, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128,
    _mm_set1_epi8, _mm_storeu_si128,
};

/// One 16-byte XMM register as a vector of byte lanes.
#[derive(Clone, Copy)]
pub struct Sse2(pub __m128i);

impl Lanes for Sse2 {
    const WIDTH: usize = 16;

    #[inline(always)]
    unsafe fn load(p: *const u8) -> Self {
        // SAFETY: trait contract (16 readable bytes); loadu allows any
        // alignment.
        Sse2(unsafe { _mm_loadu_si128(p.cast()) })
    }

    #[inline(always)]
    unsafe fn load_aligned(p: *const u8) -> Self {
        debug_assert!((p as usize).is_multiple_of(16));
        // SAFETY: trait contract (16-aligned, mapped page); an aligned
        // 16-byte load never crosses a page boundary.
        Sse2(unsafe { _mm_load_si128(p.cast()) })
    }

    #[inline(always)]
    unsafe fn store(self, p: *mut u8) {
        // SAFETY: trait contract (16 writable bytes).
        unsafe { _mm_storeu_si128(p.cast(), self.0) }
    }

    #[inline(always)]
    fn splat(b: u8) -> Self {
        // SAFETY: SSE2 is part of the x86_64 baseline target.
        Sse2(unsafe { _mm_set1_epi8(b as i8) })
    }

    #[inline(always)]
    fn eq_all(self, other: Self) -> bool {
        // SAFETY: SSE2 is part of the x86_64 baseline target.
        unsafe { _mm_movemask_epi8(_mm_cmpeq_epi8(self.0, other.0)) == 0xFFFF }
    }

    #[inline(always)]
    fn eq_mask(self, other: Self) -> u64 {
        // movemask gives one EXACT bit per byte lane (bit i = lane i), so
        // the trait contract (lowest set bit = first match) holds with no
        // spurious bits at all.
        // SAFETY: SSE2 is part of the x86_64 baseline target.
        unsafe { _mm_movemask_epi8(_mm_cmpeq_epi8(self.0, other.0)) as u32 as u64 }
    }

    #[inline(always)]
    fn first_match(mask: u64) -> usize {
        // One bit per lane (unlike SWAR's one bit per 0x80 position).
        mask.trailing_zeros() as usize
    }

    #[inline(always)]
    fn eq_any4(vs: [Self; 4], needle: Self) -> bool {
        // Combine the four compares in-register: one movemask per block.
        // SAFETY: SSE2 is part of the x86_64 baseline target.
        unsafe {
            let c01 = _mm_or_si128(
                _mm_cmpeq_epi8(vs[0].0, needle.0),
                _mm_cmpeq_epi8(vs[1].0, needle.0),
            );
            let c23 = _mm_or_si128(
                _mm_cmpeq_epi8(vs[2].0, needle.0),
                _mm_cmpeq_epi8(vs[3].0, needle.0),
            );
            _mm_movemask_epi8(_mm_or_si128(c01, c23)) != 0
        }
    }
}
