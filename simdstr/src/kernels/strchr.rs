//! strchrnul/strchr/strrchr/memrchr kernels. Load-safety case: aligned
//! loads only past the proven length (a NUL-terminated string is proven
//! only up to its NUL; an aligned vector never crosses a page).
use crate::Lanes;

/// strchrnul(3): pointer offset of the first `c` or of the NUL.
///
/// # Safety
/// `s` points to a NUL-terminated string.
#[inline(always)]
pub unsafe fn strchrnul<L: Lanes>(s: *const u8, c: u8) -> usize {
    let zero = L::splat(0);
    let needle = L::splat(c);
    let mut i = 0;
    // Byte prologue to the alignment boundary.
    while !(s as usize + i).is_multiple_of(L::WIDTH) {
        // SAFETY: inside the string until its NUL.
        let b = unsafe { *s.add(i) };
        if b == c || b == 0 {
            return i;
        }
        i += 1;
    }
    // Single vectors up to the 4*WIDTH block boundary (at most 3).
    while !(s as usize + i).is_multiple_of(4 * L::WIDTH) {
        // SAFETY: aligned load; the string is mapped up to and including
        // its NUL and an aligned read stays on its page.
        let v = unsafe { L::load_aligned(s.add(i)) };
        let m = v.eq_mask(needle) | v.eq_mask(zero);
        if m != 0 {
            return i + L::first_match(m);
        }
        i += L::WIDTH;
    }
    loop {
        // SAFETY: s+i is 4*WIDTH-aligned and byte i is inside the string,
        // so the whole self-aligned block shares byte i's page (4*WIDTH
        // divides the page size) and is readable (see strlen.rs).
        let vs = unsafe {
            [
                L::load_aligned(s.add(i)),
                L::load_aligned(s.add(i + L::WIDTH)),
                L::load_aligned(s.add(i + 2 * L::WIDTH)),
                L::load_aligned(s.add(i + 3 * L::WIDTH)),
            ]
        };
        if L::eq_any4(vs, needle) || L::eq_any4(vs, zero) {
            for (k, v) in vs.into_iter().enumerate() {
                let m = v.eq_mask(needle) | v.eq_mask(zero);
                if m != 0 {
                    return i + k * L::WIDTH + L::first_match(m);
                }
            }
        }
        i += 4 * L::WIDTH;
    }
}

/// strrchr(3): offset of the LAST `c` (or of the NUL when c == 0),
/// `None` when absent. Single forward pass.
///
/// # Safety
/// `s` points to a NUL-terminated string.
#[inline(always)]
pub unsafe fn strrchr<L: Lanes>(s: *const u8, c: u8) -> Option<usize> {
    let mut last = None;
    let mut i = 0;
    loop {
        // SAFETY: still inside the string (previous round ended pre-NUL).
        let off = unsafe { strchrnul::<L>(s.add(i), c) };
        i += off;
        // SAFETY: strchrnul stops inside the string.
        let b = unsafe { *s.add(i) };
        if b == c {
            last = Some(i);
        }
        if b == 0 {
            // c == 0 finds the terminator itself.
            return if c == 0 { Some(i) } else { last };
        }
        i += 1;
    }
}

/// memrchr (GNU): offset of the last `c` in `s[..n]`, `None` when absent.
/// Byte epilogue down to alignment, then aligned vectors downward.
///
/// # Safety
/// `s` is valid for `n` readable bytes.
#[inline(always)]
pub unsafe fn memrchr<L: Lanes>(s: *const u8, c: u8, n: usize) -> Option<usize> {
    let needle = L::splat(c);
    let mut i = n;
    // Bytes above the last alignment boundary inside the buffer.
    let floor = (s as usize + n) / L::WIDTH * L::WIDTH;
    let aligned_len = floor.saturating_sub(s as usize);
    while i > aligned_len {
        i -= 1;
        // SAFETY: i < n.
        if unsafe { *s.add(i) } == c {
            return Some(i);
        }
    }
    while i >= L::WIDTH {
        i -= L::WIDTH;
        // SAFETY: s+i is WIDTH-aligned and i+WIDTH <= proven n.
        let v = unsafe { L::load_aligned(s.add(i)) };
        // eq_mask only guarantees its lowest bit (SWAR borrows upward),
        // but zero iff no match holds — so byte-scan the hit chunk.
        if v.eq_mask(needle) != 0 {
            for k in (0..L::WIDTH).rev() {
                // SAFETY: i + k < n.
                if unsafe { *s.add(i + k) } == c {
                    return Some(i + k);
                }
            }
            unreachable!("eq_mask contract: non-zero means a match exists");
        }
    }
    while i > 0 {
        i -= 1;
        // SAFETY: i < n.
        if unsafe { *s.add(i) } == c {
            return Some(i);
        }
    }
    None
}
