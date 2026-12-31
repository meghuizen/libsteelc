//! strcmp/strcpy kernels. strcmp runs vectorized only when both pointers
//! share the same alignment offset (then aligned loads never cross a page
//! past either string's NUL); otherwise byte-at-a-time, which is still
//! correct and never over-reads.
use crate::Lanes;

/// C strcmp: <0, 0, >0 comparing as unsigned chars (POSIX).
///
/// # Safety
/// `a` and `b` point to NUL-terminated strings.
#[inline(always)]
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
        loop {
            // SAFETY: both loads are WIDTH-aligned, so each stays on the
            // page holding the bytes up to and including its string's NUL.
            let (va, vb) = unsafe { (L::load_aligned(a.add(i)), L::load_aligned(b.add(i))) };
            // eq_all is exact on every tier; eq_mask only needs its
            // "zero iff no match" guarantee here. The byte epilogue below
            // finds the deciding position inside the vector that broke.
            if !va.eq_all(vb) || va.eq_mask(zero) != 0 {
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
#[inline(always)]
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
#[inline(always)]
pub unsafe fn strncmp<L: Lanes>(a: *const u8, b: *const u8, n: usize) -> i32 {
    let mut i = 0;
    if (a as usize) % L::WIDTH == (b as usize) % L::WIDTH {
        // Byte prologue to the shared alignment boundary, bounded by n.
        while i < n && !(a as usize + i).is_multiple_of(L::WIDTH) {
            // SAFETY: inside both strings until a NUL/difference, i < n.
            let (ca, cb) = unsafe { (*a.add(i), *b.add(i)) };
            if ca != cb || ca == 0 {
                return ca as i32 - cb as i32;
            }
            i += 1;
        }
        let zero = L::splat(0);
        // The vector may read past n but never past a page: byte i is
        // inside both strings (equal, no NUL yet, i < n) and both loads
        // are WIDTH-aligned, so each stays on byte i's page. A deciding
        // position past n is never acted on: the epilogue is n-bounded.
        while i < n {
            // SAFETY: see above.
            let (va, vb) = unsafe { (L::load_aligned(a.add(i)), L::load_aligned(b.add(i))) };
            if !va.eq_all(vb) || va.eq_mask(zero) != 0 {
                break;
            }
            i += L::WIDTH;
        }
    }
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
