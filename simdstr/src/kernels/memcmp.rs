//! memcmp kernel.
use crate::Lanes;

/// # Safety
/// `a` and `b` are valid for `n` readable bytes.
#[inline(always)]
pub unsafe fn memcmp<L: Lanes>(a: *const u8, b: *const u8, n: usize) -> i32 {
    let mut i = 0;
    // 4-wide main loop; a mismatching block falls through to the
    // single-vector loop below, which re-finds the mismatching vector.
    while i + 4 * L::WIDTH <= n {
        // SAFETY: in bounds by the loop condition.
        let eq = unsafe {
            L::load(a.add(i)).eq_all(L::load(b.add(i)))
                && L::load(a.add(i + L::WIDTH)).eq_all(L::load(b.add(i + L::WIDTH)))
                && L::load(a.add(i + 2 * L::WIDTH)).eq_all(L::load(b.add(i + 2 * L::WIDTH)))
                && L::load(a.add(i + 3 * L::WIDTH)).eq_all(L::load(b.add(i + 3 * L::WIDTH)))
        };
        if !eq {
            break;
        }
        i += 4 * L::WIDTH;
    }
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
