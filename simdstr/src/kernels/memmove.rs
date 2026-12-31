//! memmove: overlap-safe copy. Load-safety case: unaligned loads only
//! within the proven `n` bytes. Vector chunks are safe for overlap when
//! the regions are at least one chunk apart; closer than that falls to
//! byte copies in the safe direction.
use crate::Lanes;

/// # Safety
/// `dst` and `src` are each valid for `n` bytes (they may overlap).
#[inline(always)]
pub unsafe fn memmove<L: Lanes>(dst: *mut u8, src: *const u8, n: usize) {
    if n == 0 || core::ptr::eq(dst, src as *mut u8) {
        return;
    }
    let d = dst as usize;
    let s = src as usize;
    if d >= s + n || s >= d + n {
        // Disjoint.
        // SAFETY: caller contract; no overlap.
        unsafe { super::memcpy::memcpy::<L>(dst, src, n) };
    } else if d < s {
        // Forward overlap: chunks read before they write when the
        // distance is at least one chunk.
        if s - d >= L::WIDTH {
            // SAFETY: distance >= WIDTH keeps each chunk's source intact.
            unsafe { super::memcpy::memcpy::<L>(dst, src, n) };
        } else {
            for i in 0..n {
                // SAFETY: within n; forward order is safe for d < s.
                unsafe { *dst.add(i) = *src.add(i) };
            }
        }
    } else if d - s >= L::WIDTH {
        // Backward, chunked: each chunk's source lies entirely above any
        // chunk already written.
        let mut i = n;
        while i >= L::WIDTH {
            i -= L::WIDTH;
            // SAFETY: i+WIDTH <= n; distance >= WIDTH keeps the source
            // chunk unclobbered.
            unsafe {
                let v = L::load(src.add(i));
                v.store(dst.add(i));
            }
        }
        for k in (0..i).rev() {
            // SAFETY: k < n; backward order is safe for d > s.
            unsafe { *dst.add(k) = *src.add(k) };
        }
    } else {
        for k in (0..n).rev() {
            // SAFETY: k < n; backward order is safe for d > s.
            unsafe { *dst.add(k) = *src.add(k) };
        }
    }
}
