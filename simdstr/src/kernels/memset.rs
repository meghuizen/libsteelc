//! memset kernel.
use crate::Lanes;

/// # Safety
/// `dst` is valid for `n` writable bytes.
#[inline(always)]
pub unsafe fn memset<L: Lanes>(dst: *mut u8, c: u8, n: usize) {
    let v = L::splat(c);
    let mut i = 0;
    // 4-wide main loop (same rationale as memcpy).
    while i + 4 * L::WIDTH <= n {
        // SAFETY: in bounds by the loop condition.
        unsafe {
            v.store(dst.add(i));
            v.store(dst.add(i + L::WIDTH));
            v.store(dst.add(i + 2 * L::WIDTH));
            v.store(dst.add(i + 3 * L::WIDTH));
        }
        i += 4 * L::WIDTH;
    }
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

/// explicit_bzero(3): erasure that survives dead-store elimination. The
/// volatile byte stores cannot be elided or reordered away, and the
/// compiler fence keeps later code from assuming the old contents.
///
/// # Safety
/// `dst` is valid for `n` writable bytes.
pub unsafe fn explicit_bzero(dst: *mut u8, n: usize) {
    for i in 0..n {
        // SAFETY: i < n; volatile prevents elision.
        unsafe { core::ptr::write_volatile(dst.add(i), 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
