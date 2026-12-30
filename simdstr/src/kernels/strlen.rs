//! strlen kernel. Scans with ALIGNED loads only: an aligned vector read never
//! crosses a page boundary, so reading past the NUL within the final vector
//! is safe even at the end of a mapping.
use crate::Lanes;

/// # Safety
/// `s` points to a NUL-terminated string.
pub unsafe fn strlen<L: Lanes>(s: *const u8) -> usize {
    let zero = L::splat(0);
    let mut i = 0;
    // Byte prologue up to the first alignment boundary.
    while !(s as usize + i).is_multiple_of(L::WIDTH) {
        // SAFETY: still inside the string until a NUL is seen.
        if unsafe { *s.add(i) } == 0 {
            return i;
        }
        i += 1;
    }
    loop {
        // SAFETY: s+i is WIDTH-aligned; the string is mapped at least up to
        // and including its NUL, and an aligned read stays on its page.
        let v = unsafe { L::load_aligned(s.add(i)) };
        let m = v.eq_mask(zero);
        if m != 0 {
            return i + L::first_match(m);
        }
        i += L::WIDTH;
    }
}
