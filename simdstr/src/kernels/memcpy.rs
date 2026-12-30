//! memcpy kernel: ONE definition of behavior; tiers differ only in Lanes.
use crate::Lanes;

/// # Safety
/// `dst` and `src` do not overlap and are valid for `n` bytes.
pub unsafe fn memcpy<L: Lanes>(dst: *mut u8, src: *const u8, n: usize) {
    let mut i = 0;
    while i + L::WIDTH <= n {
        // SAFETY: in bounds, guaranteed by the loop condition.
        unsafe { L::load(src.add(i)).store(dst.add(i)) };
        i += L::WIDTH;
    }
    if i < n && n >= L::WIDTH {
        // Overlapping tail: one unaligned vector ending exactly at n.
        // SAFETY: n >= WIDTH, so n - WIDTH is in bounds.
        unsafe { L::load(src.add(n - L::WIDTH)).store(dst.add(n - L::WIDTH)) };
        return;
    }
    while i < n {
        // SAFETY: i < n.
        unsafe { *dst.add(i) = *src.add(i) };
        i += 1;
    }
    // TODO phase 2: alignment strategy and non-temporal path for large n.
}
