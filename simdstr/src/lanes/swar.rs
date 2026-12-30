//! Tier C: SWAR on a machine word. Never worse than musl's own approach; this
//! is also the reference implementation that property tests verify every SIMD
//! tier against (lengths 0-512, all alignments, page boundaries).
use crate::Lanes;

const WORD: usize = core::mem::size_of::<usize>();
const ONES: usize = usize::from_ne_bytes([0x01; WORD]);
const HIGHS: usize = usize::from_ne_bytes([0x80; WORD]);

/// A machine word as a "vector".
#[derive(Clone, Copy)]
pub struct Swar(pub usize);

impl Lanes for Swar {
    const WIDTH: usize = WORD;

    unsafe fn load(p: *const u8) -> Self {
        // SAFETY: trait contract; read_unaligned is valid everywhere.
        Swar(unsafe { p.cast::<usize>().read_unaligned() })
    }

    unsafe fn load_aligned(p: *const u8) -> Self {
        debug_assert!((p as usize).is_multiple_of(WORD));
        // SAFETY: trait contract (aligned, mapped page).
        Swar(unsafe { p.cast::<usize>().read() })
    }

    unsafe fn store(self, p: *mut u8) {
        // SAFETY: trait contract.
        unsafe { p.cast::<usize>().write_unaligned(self.0) }
    }

    fn splat(b: u8) -> Self {
        Swar(usize::from_ne_bytes([b; WORD]))
    }

    fn eq_all(self, other: Self) -> bool {
        self.0 == other.0
    }

    fn eq_mask(self, other: Self) -> u64 {
        // Mycroft trick: the high bit of the FIRST zero byte of `x` is always
        // set and nothing below it; bits above the first match may be
        // spurious (borrow propagation), which the trait contract allows.
        let x = self.0 ^ other.0;
        let z = x.wrapping_sub(ONES) & !x & HIGHS;
        // Normalize to little-endian lane order so first_match() works the
        // same on big-endian targets (s390x, some mips).
        z.to_le() as u64
    }
}
