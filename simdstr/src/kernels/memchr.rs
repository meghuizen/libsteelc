//! memchr kernel. Same aligned-scan idea as strlen, bounded by `n`;
//! matches found past `n` inside the final vector are discarded. The main
//! loop walks self-aligned 4*WIDTH blocks (one page each, see strlen.rs).
use crate::Lanes;

/// # Safety
/// `s` is valid for `n` readable bytes.
#[inline(always)]
pub unsafe fn memchr<L: Lanes>(s: *const u8, c: u8, n: usize) -> Option<usize> {
    let needle = L::splat(c);
    let mut i = 0;
    while i < n && !(s as usize + i).is_multiple_of(L::WIDTH) {
        // SAFETY: i < n.
        if unsafe { *s.add(i) } == c {
            return Some(i);
        }
        i += 1;
    }
    // Single vectors up to the 4*WIDTH block boundary (at most 3).
    while i < n && !(s as usize + i).is_multiple_of(4 * L::WIDTH) {
        // SAFETY: s+i is WIDTH-aligned and at least byte i is in bounds; an
        // aligned read stays on the page that contains byte i.
        let v = unsafe { L::load_aligned(s.add(i)) };
        let m = v.eq_mask(needle);
        if m != 0 {
            let idx = i + L::first_match(m);
            return if idx < n { Some(idx) } else { None };
        }
        i += L::WIDTH;
    }
    while i < n {
        // SAFETY: s+i is 4*WIDTH-aligned and byte i is in bounds, so the
        // whole self-aligned block shares byte i's page (4*WIDTH divides
        // the page size) and is readable.
        let vs = unsafe {
            [
                L::load_aligned(s.add(i)),
                L::load_aligned(s.add(i + L::WIDTH)),
                L::load_aligned(s.add(i + 2 * L::WIDTH)),
                L::load_aligned(s.add(i + 3 * L::WIDTH)),
            ]
        };
        if L::eq_any4(vs, needle) {
            for (k, v) in vs.into_iter().enumerate() {
                let m = v.eq_mask(needle);
                if m != 0 {
                    let idx = i + k * L::WIDTH + L::first_match(m);
                    return if idx < n { Some(idx) } else { None };
                }
            }
        }
        i += 4 * L::WIDTH;
    }
    None
}
