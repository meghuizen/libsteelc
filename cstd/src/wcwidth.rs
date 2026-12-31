//! wcwidth/wcswidth: musl's algorithm over its generated nonspacing and
//! double-width bitmaps (ported verbatim; see `crate::wctables`).

use crate::wctables::{NONSPACING, WIDE};

/// Two-level bitmap probe (same layout as the wctype tables).
#[inline]
fn bitmap(table: &[u8], wc: u32) -> bool {
    let block = table[(wc >> 8) as usize] as usize;
    (table[block * 32 + ((wc & 255) >> 3) as usize] >> (wc & 7)) & 1 != 0
}

/// wcwidth(3): terminal cell width of a character — 0 for NUL and
/// zero-width marks, -1 for non-printables, 2 for wide (East Asian,
/// plane 2/3), 1 otherwise. musl's decision tree, bit for bit.
pub fn wcwidth(wc: u32) -> i32 {
    if wc < 0xff {
        if (wc.wrapping_add(1) & 0x7f) >= 0x21 {
            return 1;
        }
        return if wc != 0 { -1 } else { 0 };
    }
    if (wc & 0xfffeffff) < 0xfffe {
        if bitmap(&NONSPACING, wc) {
            return 0;
        }
        if bitmap(&WIDE, wc) {
            return 2;
        }
        return 1;
    }
    if (wc & 0xfffe) == 0xfffe {
        return -1;
    }
    if wc.wrapping_sub(0x20000) < 0x20000 {
        return 2;
    }
    if wc == 0xe0001 || wc.wrapping_sub(0xe0020) < 0x5f || wc.wrapping_sub(0xe0100) < 0xef {
        return 0;
    }
    1
}

/// wcswidth(3): total width of (at most `n` elements of) a wide string;
/// -1 if any character is non-printable (musl).
///
/// # Safety
/// `s` is a 0-terminated u32 string, or has at least `n` elements.
pub unsafe fn wcswidth(s: *const u32, n: usize) -> i32 {
    let mut total = 0i32;
    let mut k = 0i32;
    let mut i = 0;
    // SAFETY: bounded by n and the terminator (musl's loop).
    while i < n && unsafe { *s.add(i) } != 0 {
        // SAFETY: as above.
        k = wcwidth(unsafe { *s.add(i) });
        if k < 0 {
            break;
        }
        total += k;
        i += 1;
    }
    if k < 0 {
        k
    } else {
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widths() {
        assert_eq!(wcwidth(0), 0);
        assert_eq!(wcwidth('a' as u32), 1);
        assert_eq!(wcwidth(0x07), -1); // BEL
        assert_eq!(wcwidth(0x9f), -1); // C1
        assert_eq!(wcwidth(0x0300), 0); // combining grave
        assert_eq!(wcwidth(0x200b), 0); // zero-width space
        assert_eq!(wcwidth(0x1100), 2); // Hangul Jamo lead
        assert_eq!(wcwidth(0x3042), 2); // hiragana A
        assert_eq!(wcwidth(0x4e00), 2); // CJK
        assert_eq!(wcwidth(0xff21), 2); // fullwidth A
        assert_eq!(wcwidth(0x00e9), 1); // é
        assert_eq!(wcwidth(0xfffe), -1); // non-character
        assert_eq!(wcwidth(0x20000), 2); // plane 2
        assert_eq!(wcwidth(0xe0020), 0); // tag space
        assert_eq!(wcwidth(0x10ffff), -1); // *FFFF non-character
        assert_eq!(wcwidth(0x10fffd), 1); // musl: plain 1 past the tags
        assert_eq!(wcwidth(0x1f600), 2); // emoji (wide table)
    }

    #[test]
    fn string_width() {
        let s: Vec<u32> = "ab".chars().map(|c| c as u32).chain([0]).collect();
        // SAFETY: 0-terminated.
        unsafe {
            assert_eq!(wcswidth(s.as_ptr(), usize::MAX), 2);
            assert_eq!(wcswidth(s.as_ptr(), 1), 1);
            assert_eq!(wcswidth(s.as_ptr(), 0), 0);
        }
        let cjk: Vec<u32> = [0x4e00, 0x0301, 'x' as u32, 0].to_vec();
        // SAFETY: 0-terminated.
        unsafe { assert_eq!(wcswidth(cjk.as_ptr(), usize::MAX), 3) };
        let ctl: Vec<u32> = ['a' as u32, 7, 'b' as u32, 0].to_vec();
        // SAFETY: 0-terminated.
        unsafe { assert_eq!(wcswidth(ctl.as_ptr(), usize::MAX), -1) };
    }
}
