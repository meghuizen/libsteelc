//! memcmp kernel.
use crate::Lanes;

/// # Safety
/// `a` and `b` are valid for `n` readable bytes.
pub unsafe fn memcmp<L: Lanes>(a: *const u8, b: *const u8, n: usize) -> i32 {
    let mut i = 0;
    while i + L::WIDTH <= n {
        // SAFETY: in bounds by the loop condition.
        let (va, vb) = unsafe { (L::load(a.add(i)), L::load(b.add(i))) };
        if !va.eq_all(vb) {
            break; // the byte loop below finds the first difference
        }
        i += L::WIDTH;
    }
    while i < n {
        // SAFETY: i < n.
        let (x, y) = unsafe { (*a.add(i), *b.add(i)) };
        if x != y {
            return i32::from(x) - i32::from(y);
        }
        i += 1;
    }
    0
}
