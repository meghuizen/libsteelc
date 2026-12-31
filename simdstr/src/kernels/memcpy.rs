//! memcpy kernel: ONE definition of behavior; tiers differ only in Lanes.
//! Load-safety case: unaligned loads/stores only within the proven `n`.
use crate::Lanes;

/// # Safety
/// `dst` and `src` do not overlap and are valid for `n` bytes.
#[inline(always)]
pub unsafe fn memcpy<L: Lanes>(dst: *mut u8, src: *const u8, n: usize) {
    let mut i = 0;
    // 4-wide main loop: keeps the load/store ports busy on the SIMD tiers
    // and amortizes the loop overhead on SWAR.
    while i + 4 * L::WIDTH <= n {
        // SAFETY: in bounds, guaranteed by the loop condition.
        unsafe {
            let (v0, v1, v2, v3) = (
                L::load(src.add(i)),
                L::load(src.add(i + L::WIDTH)),
                L::load(src.add(i + 2 * L::WIDTH)),
                L::load(src.add(i + 3 * L::WIDTH)),
            );
            v0.store(dst.add(i));
            v1.store(dst.add(i + L::WIDTH));
            v2.store(dst.add(i + 2 * L::WIDTH));
            v3.store(dst.add(i + 3 * L::WIDTH));
        }
        i += 4 * L::WIDTH;
    }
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
    // TODO phase 2: non-temporal path for very large n.
}
