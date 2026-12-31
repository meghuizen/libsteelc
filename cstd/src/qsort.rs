//! qsort/bsearch. Heapsort: O(n log n) WORST case, O(1) extra memory,
//! no recursion — an adversarial comparator or input ordering cannot
//! blow it up (CLAUDE.md bound rule). musl ships smoothsort for the
//! same bounds plus adaptivity on presorted input; TODO phase 2:
//! smoothsort port, benched against this.

use core::ffi::c_void;

/// C comparator: cmp(a, b) -> <0 | 0 | >0.
pub type CmpFn = unsafe extern "C" fn(*const c_void, *const c_void) -> i32;
/// GNU qsort_r comparator with a context argument.
pub type CmpRFn = unsafe extern "C" fn(*const c_void, *const c_void, *mut c_void) -> i32;

/// Swap two `es`-byte elements, byte-wise (elements may be any size).
///
/// # Safety
/// `a` and `b` are valid, non-overlapping `es`-byte elements.
unsafe fn swap(a: *mut u8, b: *mut u8, es: usize) {
    for i in 0..es {
        // SAFETY: i < es, both in bounds per contract.
        unsafe {
            let t = *a.add(i);
            *a.add(i) = *b.add(i);
            *b.add(i) = t;
        }
    }
}

/// Core heapsort over `n` elements of `es` bytes at `base`.
///
/// # Safety
/// `base` is valid for `n * es` bytes; `cmp` must be safe to call on any
/// two elements of the array.
unsafe fn heapsort(
    base: *mut u8,
    n: usize,
    es: usize,
    cmp: &mut impl FnMut(*const u8, *const u8) -> i32,
) {
    if n < 2 || es == 0 {
        return;
    }
    let elem = |i: usize| -> *mut u8 {
        // SAFETY: every caller below passes i < n (heap indices).
        unsafe { base.add(i * es) }
    };
    // Sift-down for the max-heap in [0, len).
    let sift = |mut root: usize, len: usize, cmp: &mut dyn FnMut(*const u8, *const u8) -> i32| {
        loop {
            let mut big = root;
            let l = 2 * root + 1;
            let r = l + 1;
            // SAFETY: indices < len <= n.
            unsafe {
                if l < len && cmp(elem(l), elem(big)) > 0 {
                    big = l;
                }
                if r < len && cmp(elem(r), elem(big)) > 0 {
                    big = r;
                }
                if big == root {
                    return;
                }
                swap(elem(root), elem(big), es);
            }
            root = big;
        }
    };
    for root in (0..n / 2).rev() {
        sift(root, n, cmp);
    }
    for end in (1..n).rev() {
        // SAFETY: 0 and end < n.
        unsafe { swap(elem(0), elem(end), es) };
        sift(0, end, cmp);
    }
}

/// qsort(3).
///
/// # Safety
/// C contract: `base` valid for `n * es` bytes, comparator total enough
/// to call on any pair.
pub unsafe fn qsort(base: *mut c_void, n: usize, es: usize, cmp: CmpFn) {
    // SAFETY: caller contract.
    unsafe {
        heapsort(base.cast(), n, es, &mut |a, b| cmp(a.cast(), b.cast()));
    }
}

/// qsort_r(3) (GNU argument order).
///
/// # Safety
/// As [`qsort`]; `arg` is passed through untouched.
pub unsafe fn qsort_r(base: *mut c_void, n: usize, es: usize, cmp: CmpRFn, arg: *mut c_void) {
    // SAFETY: caller contract.
    unsafe {
        heapsort(base.cast(), n, es, &mut |a, b| cmp(a.cast(), b.cast(), arg));
    }
}

/// bsearch(3): first found match (any among equals, as C allows).
///
/// # Safety
/// C contract: sorted array of `n` elements of `es` bytes.
pub unsafe fn bsearch(
    key: *const c_void,
    base: *const c_void,
    n: usize,
    es: usize,
    cmp: CmpFn,
) -> *mut c_void {
    let mut lo = 0usize;
    let mut hi = n;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        // SAFETY: mid < n.
        let p = unsafe { base.cast::<u8>().add(mid * es) };
        // SAFETY: caller contract.
        let c = unsafe { cmp(key, p.cast()) };
        match c {
            0 => return p.cast_mut().cast(),
            x if x < 0 => hi = mid,
            _ => lo = mid + 1,
        }
    }
    core::ptr::null_mut()
}

#[cfg(test)]
#[allow(clippy::undocumented_unsafe_blocks)]
mod tests {
    use super::*;

    unsafe extern "C" fn cmp_u32(a: *const c_void, b: *const c_void) -> i32 {
        let (a, b) = unsafe { (*a.cast::<u32>(), *b.cast::<u32>()) };
        match a.cmp(&b) {
            core::cmp::Ordering::Less => -1,
            core::cmp::Ordering::Equal => 0,
            core::cmp::Ordering::Greater => 1,
        }
    }

    /// Adversarial anti-comparator: claims everything is greater — must
    /// terminate, not recurse, and leave a permutation.
    unsafe extern "C" fn cmp_hostile(_: *const c_void, _: *const c_void) -> i32 {
        1
    }

    #[test]
    fn sorts_and_survives_adversary() {
        let mut rng = 0x12345u64;
        for _ in 0..200 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let n = (rng % 300) as usize;
            let mut v: Vec<u32> = (0..n)
                .map(|i| {
                    rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                    (rng >> 33) as u32 % 50 + i as u32 % 2
                })
                .collect();
            let mut want = v.clone();
            want.sort_unstable();
            unsafe { qsort(v.as_mut_ptr().cast(), n, 4, cmp_u32) };
            assert_eq!(v, want);
            // bsearch finds every element.
            for k in &want {
                let p =
                    unsafe { bsearch((k as *const u32).cast(), v.as_ptr().cast(), n, 4, cmp_u32) };
                assert!(!p.is_null());
                assert_eq!(unsafe { *p.cast::<u32>() }, *k);
            }
            let absent = u32::MAX;
            let p = unsafe {
                bsearch(
                    (&absent as *const u32).cast(),
                    v.as_ptr().cast(),
                    n,
                    4,
                    cmp_u32,
                )
            };
            assert!(p.is_null());
        }
        // Odd element sizes (7 bytes) keep records intact.
        let mut recs: Vec<[u8; 7]> = (0..40u8).rev().map(|i| [i; 7]).collect();
        unsafe extern "C" fn cmp7(a: *const c_void, b: *const c_void) -> i32 {
            unsafe { (*a.cast::<u8>()) as i32 - (*b.cast::<u8>()) as i32 }
        }
        unsafe { qsort(recs.as_mut_ptr().cast(), 40, 7, cmp7) };
        for (i, r) in recs.iter().enumerate() {
            assert_eq!(r, &[i as u8; 7]);
        }
        // Hostile comparator: terminates, output is a permutation.
        let mut v: Vec<u32> = (0..1000).collect();
        unsafe { qsort(v.as_mut_ptr().cast(), 1000, 4, cmp_hostile) };
        let mut back = v.clone();
        back.sort_unstable();
        assert_eq!(back, (0..1000).collect::<Vec<_>>());
    }
}
