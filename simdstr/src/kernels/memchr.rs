//! memchr kernel. Same aligned-scan idea as strlen, bounded by `n`;
//! matches found past `n` inside the final vector are discarded.
use crate::Lanes;

/// # Safety
/// `s` is valid for `n` readable bytes.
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
    while i < n {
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
    None
}
