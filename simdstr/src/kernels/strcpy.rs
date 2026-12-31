//! Copy/concatenate family. All build on strlen + memcpy (both already
//! page-safe); the n-bounded ones never read past min(len, n).
use crate::Lanes;

/// stpcpy(3): copy including NUL, return the offset OF the NUL in dst.
///
/// # Safety
/// `src` NUL-terminated; `dst` has strlen(src)+1 bytes; no overlap.
#[inline(always)]
pub unsafe fn stpcpy<L: Lanes>(dst: *mut u8, src: *const u8) -> usize {
    // SAFETY: caller contract.
    unsafe {
        let n = super::strlen::strlen::<L>(src);
        super::memcpy::memcpy::<L>(dst, src, n + 1);
        n
    }
}

/// stpncpy(3): copy at most `n` bytes, zero-fill the remainder of the
/// n-byte destination, return the offset of the first zero written
/// (== min(srclen, n)).
///
/// # Safety
/// `src` NUL-terminated OR at least `n` readable bytes before its NUL;
/// `dst` has `n` writable bytes; no overlap.
pub unsafe fn stpncpy<L: Lanes>(dst: *mut u8, src: *const u8, n: usize) -> usize {
    // Length of src, capped at n, without reading past NUL or n.
    let mut len = 0;
    // SAFETY: byte loads inside src until NUL, at most n.
    while len < n && unsafe { *src.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: len <= n proven; caller contract.
    unsafe {
        super::memcpy::memcpy::<L>(dst, src, len);
        super::memset::memset::<L>(dst.add(len), 0, n - len);
    }
    len
}

/// strncat(3): append at most `n` bytes of src, ALWAYS NUL-terminate.
///
/// # Safety
/// C contract of strncat: dst NUL-terminated with room for
/// strlen(dst)+min(n,strlen(src))+1; src readable likewise; no overlap.
pub unsafe fn strncat<L: Lanes>(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe {
        let dl = super::strlen::strlen::<L>(dst);
        let mut sl = 0;
        while sl < n && *src.add(sl) != 0 {
            sl += 1;
        }
        super::memcpy::memcpy::<L>(dst.add(dl), src, sl);
        *dst.add(dl + sl) = 0;
    }
    dst
}

/// swab(3): copy swapping adjacent byte pairs; odd trailing byte is NOT
/// copied (POSIX leaves it unspecified; musl skips it).
///
/// # Safety
/// `src`/`dst` valid for `n` bytes, non-overlapping.
pub unsafe fn swab(src: *const u8, dst: *mut u8, n: isize) {
    if n < 0 {
        return;
    }
    let n = n as usize & !1;
    let mut i = 0;
    while i < n {
        // SAFETY: i+1 < n.
        unsafe {
            *dst.add(i) = *src.add(i + 1);
            *dst.add(i + 1) = *src.add(i);
        }
        i += 2;
    }
}

/// strlcpy (BSD, musl exports it): copy with truncation, always
/// NUL-terminate when n > 0, return strlen(src).
///
/// # Safety
/// `src` NUL-terminated; `dst` valid for `n` writable bytes.
pub unsafe fn strlcpy<L: Lanes>(dst: *mut u8, src: *const u8, n: usize) -> usize {
    // SAFETY: caller contract.
    unsafe {
        let sl = super::strlen::strlen::<L>(src);
        if n > 0 {
            let c = sl.min(n - 1);
            super::memcpy::memcpy::<L>(dst, src, c);
            *dst.add(c) = 0;
        }
        sl
    }
}

/// strlcat (BSD): append with truncation; returns the length it TRIED
/// to create (dstlen + srclen), where dstlen is capped at n.
///
/// # Safety
/// `src` NUL-terminated; `dst` valid for `n` bytes and NUL-terminated
/// within them (or not: then n is returned plus srclen, per BSD).
pub unsafe fn strlcat<L: Lanes>(dst: *mut u8, src: *const u8, n: usize) -> usize {
    // SAFETY: caller contract: scan dst at most n bytes.
    unsafe {
        let mut dl = 0;
        while dl < n && *dst.add(dl) != 0 {
            dl += 1;
        }
        if dl == n {
            return n + super::strlen::strlen::<L>(src);
        }
        dl + strlcpy::<L>(dst.add(dl), src, n - dl)
    }
}
