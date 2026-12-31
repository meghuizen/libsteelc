//! strlen kernel. Scans with ALIGNED loads only: an aligned vector read
//! never crosses a page boundary, so reading past the NUL within the final
//! vector is safe even at the end of a mapping. The main loop walks
//! 4*WIDTH blocks aligned to their own size: a self-aligned block whose
//! size divides the page size lies entirely on one page, so the page that
//! holds the next unread string byte holds the whole block.
use crate::Lanes;

/// # Safety
/// `s` points to a NUL-terminated string.
#[inline(always)]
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
    // Single vectors up to the 4*WIDTH block boundary (at most 3).
    while !(s as usize + i).is_multiple_of(4 * L::WIDTH) {
        // SAFETY: s+i is WIDTH-aligned; the string is mapped at least up
        // to and including its NUL, and an aligned read stays on its page.
        let v = unsafe { L::load_aligned(s.add(i)) };
        let m = v.eq_mask(zero);
        if m != 0 {
            return i + L::first_match(m);
        }
        i += L::WIDTH;
    }
    loop {
        // SAFETY: s+i is 4*WIDTH-aligned and byte i is inside the string
        // (no NUL seen yet), so the whole self-aligned block shares byte
        // i's page (4*WIDTH divides the page size) and is readable.
        let vs = unsafe {
            [
                L::load_aligned(s.add(i)),
                L::load_aligned(s.add(i + L::WIDTH)),
                L::load_aligned(s.add(i + 2 * L::WIDTH)),
                L::load_aligned(s.add(i + 3 * L::WIDTH)),
            ]
        };
        if L::eq_any4(vs, zero) {
            for (k, v) in vs.into_iter().enumerate() {
                let m = v.eq_mask(zero);
                if m != 0 {
                    return i + k * L::WIDTH + L::first_match(m);
                }
            }
        }
        i += 4 * L::WIDTH;
    }
}
