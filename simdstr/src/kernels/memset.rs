//! memset kernel.
use crate::Lanes;

/// # Safety
/// `dst` is valid for `n` writable bytes.
pub unsafe fn memset<L: Lanes>(dst: *mut u8, c: u8, n: usize) {
    let v = L::splat(c);
    let mut i = 0;
    while i + L::WIDTH <= n {
        // SAFETY: in bounds by the loop condition.
        unsafe { v.store(dst.add(i)) };
        i += L::WIDTH;
    }
    if i < n && n >= L::WIDTH {
        // SAFETY: n >= WIDTH, so n - WIDTH is in bounds; overlap is fine for set.
        unsafe { v.store(dst.add(n - L::WIDTH)) };
        return;
    }
    while i < n {
        // SAFETY: i < n.
        unsafe { *dst.add(i) = c };
        i += 1;
    }
}
