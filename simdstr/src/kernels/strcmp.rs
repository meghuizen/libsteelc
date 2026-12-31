//! strcmp/strcpy kernels. strcmp runs vectorized only when both pointers
//! share the same alignment offset (then aligned loads never cross a page
//! past either string's NUL); otherwise byte-at-a-time, which is still
//! correct and never over-reads.
use crate::Lanes;

/// C strcmp: <0, 0, >0 comparing as unsigned chars (POSIX).
///
/// # Safety
/// `a` and `b` point to NUL-terminated strings.
pub unsafe fn strcmp<L: Lanes>(a: *const u8, b: *const u8) -> i32 {
    let mut i = 0;
    if (a as usize) % L::WIDTH == (b as usize) % L::WIDTH {
        // Byte prologue to the shared alignment boundary.
        while !(a as usize + i).is_multiple_of(L::WIDTH) {
            // SAFETY: inside both strings until a NUL or difference.
            let (ca, cb) = unsafe { (*a.add(i), *b.add(i)) };
            if ca != cb || ca == 0 {
                return ca as i32 - cb as i32;
            }
            i += 1;
        }
        let zero = L::splat(0);
        let full = if L::WIDTH == 64 {
            u64::MAX
        } else {
            (1u64 << L::WIDTH) - 1
        };
        loop {
            // SAFETY: both loads are WIDTH-aligned, so each stays on the
            // page holding the bytes up to and including its string's NUL.
            let (va, vb) = unsafe { (L::load_aligned(a.add(i)), L::load_aligned(b.add(i))) };
            let diff = va.eq_mask(vb) ^ full;
            let nul = va.eq_mask(zero);
            if diff | nul != 0 {
                // First difference or NUL decides; scan that lane window.
                break;
            }
            i += L::WIDTH;
        }
    }
    loop {
        // SAFETY: inside both strings until a NUL or difference.
        let (ca, cb) = unsafe { (*a.add(i), *b.add(i)) };
        if ca != cb || ca == 0 {
            return ca as i32 - cb as i32;
        }
        i += 1;
    }
}

/// C strcpy: copy including the NUL, return `dst`.
///
/// # Safety
/// `src` is NUL-terminated; `dst` has room for strlen(src)+1 bytes and the
/// ranges do not overlap.
pub unsafe fn strcpy<L: Lanes>(dst: *mut u8, src: *const u8) -> *mut u8 {
    // SAFETY: caller contract; strlen gives the exact copy length.
    unsafe {
        let n = super::strlen::strlen::<L>(src);
        super::memcpy::memcpy::<L>(dst, src, n + 1);
    }
    dst
}

/// C strncmp: strcmp over at most `n` bytes.
///
/// # Safety
/// Both strings are NUL-terminated, or at least `n` bytes readable.
pub unsafe fn strncmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    let mut i = 0;
    while i < n {
        // SAFETY: inside both strings, bounded by n.
        let (ca, cb) = unsafe { (*a.add(i), *b.add(i)) };
        if ca != cb || ca == 0 {
            return ca as i32 - cb as i32;
        }
        i += 1;
    }
    0
}

#[inline]
fn fold(b: u8) -> u8 {
    b.to_ascii_lowercase()
}

/// strcasecmp(3): ASCII-only case fold (C locale; musl matches).
///
/// # Safety
/// Both strings are NUL-terminated.
pub unsafe fn strcasecmp(a: *const u8, b: *const u8) -> i32 {
    let mut i = 0;
    loop {
        // SAFETY: inside both strings.
        let (ca, cb) = unsafe { (fold(*a.add(i)), fold(*b.add(i))) };
        if ca != cb || ca == 0 {
            return ca as i32 - cb as i32;
        }
        i += 1;
    }
}

/// strncasecmp(3).
///
/// # Safety
/// Both strings NUL-terminated, or at least `n` bytes readable.
pub unsafe fn strncasecmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    let mut i = 0;
    while i < n {
        // SAFETY: inside both strings, bounded by n.
        let (ca, cb) = unsafe { (fold(*a.add(i)), fold(*b.add(i))) };
        if ca != cb || ca == 0 {
            return ca as i32 - cb as i32;
        }
        i += 1;
    }
    0
}
