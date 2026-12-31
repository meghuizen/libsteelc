//! Wide (wchar_t = u32) kernels. Scalar: wide strings are off the hot
//! path (UTF-8 is where cycles go); correct and simple first, SWAR over
//! u32 lanes is a phase 2 note. Load-safety case: element loads only,
//! never past the NUL element or the proven n.

/// # Safety
/// `s` points to a 0-terminated u32 string.
pub unsafe fn wcslen(s: *const u32) -> usize {
    let mut i = 0;
    // SAFETY: inside the string until its terminator.
    while unsafe { *s.add(i) } != 0 {
        i += 1;
    }
    i
}

/// wcscmp as <0/0/>0, comparing wchar_t values (musl compares as wchar_t,
/// i.e. signed on these targets — kept bit-exact via i32 subtraction
/// semantics below).
///
/// # Safety
/// Both are 0-terminated u32 strings.
pub unsafe fn wcscmp(a: *const u32, b: *const u32) -> i32 {
    let mut i = 0;
    loop {
        // SAFETY: inside both strings.
        let (x, y) = unsafe { (*a.add(i), *b.add(i)) };
        if x != y {
            return if (x as i32) < (y as i32) { -1 } else { 1 };
        }
        if x == 0 {
            return 0;
        }
        i += 1;
    }
}

/// # Safety
/// Both 0-terminated, or at least `n` elements each.
pub unsafe fn wcsncmp(a: *const u32, b: *const u32, n: usize) -> i32 {
    let mut i = 0;
    while i < n {
        // SAFETY: inside both strings, bounded by n.
        let (x, y) = unsafe { (*a.add(i), *b.add(i)) };
        if x != y {
            return if (x as i32) < (y as i32) { -1 } else { 1 };
        }
        if x == 0 {
            return 0;
        }
        i += 1;
    }
    0
}

/// Offset of the first `c`, or of the terminator (wcschrnul shape).
///
/// # Safety
/// `s` is a 0-terminated u32 string.
pub unsafe fn wcschrnul(s: *const u32, c: u32) -> usize {
    let mut i = 0;
    loop {
        // SAFETY: inside the string.
        let x = unsafe { *s.add(i) };
        if x == c || x == 0 {
            return i;
        }
        i += 1;
    }
}

/// Last occurrence of `c` (c == 0 finds the terminator).
///
/// # Safety
/// `s` is a 0-terminated u32 string.
pub unsafe fn wcsrchr(s: *const u32, c: u32) -> Option<usize> {
    let mut last = None;
    let mut i = 0;
    loop {
        // SAFETY: inside the string.
        let x = unsafe { *s.add(i) };
        if x == c {
            last = Some(i);
        }
        if x == 0 {
            return if c == 0 { Some(i) } else { last };
        }
        i += 1;
    }
}

/// # Safety
/// `s` valid for `n` elements.
pub unsafe fn wmemchr(s: *const u32, c: u32, n: usize) -> Option<usize> {
    // SAFETY: i < n.
    (0..n).find(|&i| unsafe { *s.add(i) } == c)
}

/// # Safety
/// Both valid for `n` elements.
pub unsafe fn wmemcmp(a: *const u32, b: *const u32, n: usize) -> i32 {
    for i in 0..n {
        // SAFETY: i < n.
        let (x, y) = unsafe { (*a.add(i), *b.add(i)) };
        if x != y {
            return if (x as i32) < (y as i32) { -1 } else { 1 };
        }
    }
    0
}

/// # Safety
/// `dst` valid for `n` writable elements.
pub unsafe fn wmemset(dst: *mut u32, c: u32, n: usize) {
    for i in 0..n {
        // SAFETY: i < n.
        unsafe { *dst.add(i) = c };
    }
}

/// wcsnlen: length capped at `n`.
///
/// # Safety
/// `s` valid for `n` elements, or 0-terminated within them.
pub unsafe fn wcsnlen(s: *const u32, n: usize) -> usize {
    // SAFETY: caller contract; wmemchr never reads past index n-1 and
    // stops its scan at the terminator if one comes first.
    let mut i = 0;
    while i < n {
        // SAFETY: i < n and no terminator seen before i.
        if unsafe { *s.add(i) } == 0 {
            return i;
        }
        i += 1;
    }
    n
}

/// wcscat: append `src` (incl. terminator) after `dst`'s terminator.
///
/// # Safety
/// C contract of wcscat: both 0-terminated, dst large enough, disjoint.
pub unsafe fn wcscat(dst: *mut u32, src: *const u32) {
    // SAFETY: caller contract.
    unsafe {
        let d = wcslen(dst);
        let n = wcslen(src);
        core::ptr::copy_nonoverlapping(src, dst.add(d), n + 1);
    }
}

/// wcsncat: append at most `n` elements of `src`, always terminate.
///
/// # Safety
/// C contract of wcsncat.
pub unsafe fn wcsncat(dst: *mut u32, src: *const u32, n: usize) {
    // SAFETY: caller contract (musl's loop shape).
    unsafe {
        let mut d = wcslen(dst);
        let mut i = 0;
        while i < n && *src.add(i) != 0 {
            *dst.add(d) = *src.add(i);
            d += 1;
            i += 1;
        }
        *dst.add(d) = 0;
    }
}

/// wcsncpy: copy at most `n` elements, zero-fill the rest (exact musl
/// semantics: no terminator if src does not fit).
///
/// # Safety
/// C contract of wcsncpy: dst writable for `n` elements.
pub unsafe fn wcsncpy(dst: *mut u32, src: *const u32, n: usize) {
    // SAFETY: caller contract.
    unsafe {
        let l = wcsnlen(src, n);
        core::ptr::copy_nonoverlapping(src, dst, l);
        wmemset(dst.add(l), 0, n - l);
    }
}

/// wcpcpy: wcscpy returning a pointer to dst's new terminator.
///
/// # Safety
/// C contract of wcpcpy.
pub unsafe fn wcpcpy(dst: *mut u32, src: *const u32) -> *mut u32 {
    // SAFETY: caller contract.
    unsafe {
        let n = wcslen(src);
        core::ptr::copy_nonoverlapping(src, dst, n + 1);
        dst.add(n)
    }
}

/// wcpncpy: wcsncpy returning dst + min(wcslen(src), n) (musl).
///
/// # Safety
/// C contract of wcpncpy.
pub unsafe fn wcpncpy(dst: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    // SAFETY: caller contract.
    unsafe {
        wcsncpy(dst, src, n);
        dst.add(wcsnlen(src, n))
    }
}

/// Is `c` in the 0-terminated set? (helper for span scans).
///
/// # Safety
/// `set` is a 0-terminated u32 string.
#[inline]
unsafe fn in_set(set: *const u32, c: u32) -> bool {
    let mut i = 0;
    loop {
        // SAFETY: inside the set string.
        let x = unsafe { *set.add(i) };
        if x == c {
            return true;
        }
        if x == 0 {
            return false;
        }
        i += 1;
    }
}

/// wcsspn: prefix length of elements all in `set`. Worst case
/// O(|s|*|set|) like musl (a 2^21-point alphabet cannot use strspn's
/// 256-bit stack bitmap); both factors are input lengths, so the bound
/// is the product of the inputs, never adversarially super-linear
/// beyond that. TODO phase 2: sorted-set binary search for large sets.
///
/// # Safety
/// Both are 0-terminated u32 strings.
pub unsafe fn wcsspn(s: *const u32, set: *const u32) -> usize {
    let mut i = 0;
    loop {
        // SAFETY: inside s.
        let c = unsafe { *s.add(i) };
        // SAFETY: set is 0-terminated.
        if c == 0 || !unsafe { in_set(set, c) } {
            return i;
        }
        i += 1;
    }
}

/// wcscspn: prefix length of elements all NOT in `set` (same bound note
/// as wcsspn).
///
/// # Safety
/// Both are 0-terminated u32 strings.
pub unsafe fn wcscspn(s: *const u32, set: *const u32) -> usize {
    // SAFETY: caller contract (musl fast paths: empty set = wcslen,
    // 1-element set = wcschrnul).
    unsafe {
        if *set == 0 {
            return wcslen(s);
        }
        if *set.add(1) == 0 {
            return wcschrnul(s, *set);
        }
        let mut i = 0;
        loop {
            let c = *s.add(i);
            if c == 0 || in_set(set, c) {
                return i;
            }
            i += 1;
        }
    }
}

/// wcspbrk as an offset: first element of `s` that is in `set`.
///
/// # Safety
/// Both are 0-terminated u32 strings.
pub unsafe fn wcspbrk(s: *const u32, set: *const u32) -> Option<usize> {
    // SAFETY: caller contract.
    unsafe {
        let i = wcscspn(s, set);
        if *s.add(i) != 0 {
            Some(i)
        } else {
            None
        }
    }
}

/// wcstok with musl's exact semantics over a caller state pointer.
/// Returns the token start; `*state` is advanced past the token (or
/// set to NULL at the end of the string).
///
/// # Safety
/// C contract of wcstok: `s` NULL to continue from `*state`; the string
/// is writable (separators are overwritten with 0); `state` valid.
pub unsafe fn wcstok(s: *mut u32, sep: *const u32, state: *mut *mut u32) -> *mut u32 {
    // SAFETY: caller contract (musl's wcstok, line for line).
    unsafe {
        let mut s = s;
        if s.is_null() {
            s = *state;
            if s.is_null() {
                return core::ptr::null_mut();
            }
        }
        s = s.add(wcsspn(s, sep));
        if *s == 0 {
            *state = core::ptr::null_mut();
            return core::ptr::null_mut();
        }
        let end = s.add(wcscspn(s, sep));
        if *end != 0 {
            *end = 0;
            *state = end.add(1);
        } else {
            *state = core::ptr::null_mut();
        }
        s
    }
}

/// Two-way wcsstr core (port of musl's twoway_wcsstr): O(|h|+|n|) worst
/// case, O(1) space — the both-inputs-untrusted bound CLAUDE.md requires
/// (naive scan is rejected). `h` is already positioned at the first
/// occurrence of n[0] and n has length >= 2.
///
/// # Safety
/// Both are 0-terminated u32 strings.
unsafe fn twoway_wcsstr(h: *const u32, n: *const u32) -> Option<usize> {
    // Index arithmetic uses size_t wrapping exactly like musl (ip starts
    // at -1); every dereference of h/n below stays inside the strings:
    // n-indices are < l (or at the terminator), h-indices are < z (the
    // proven end-of-haystack watermark advanced by wmemchr).
    // SAFETY: caller contract for every raw access in this body.
    unsafe {
        let at = |p: *const u32, i: usize| *p.add(i);
        // Needle length, bounded by the haystack: hitting h's end first
        // means no match is possible.
        let mut l = 0usize;
        while at(n, l) != 0 && at(h, l) != 0 {
            l += 1;
        }
        if at(n, l) != 0 {
            return None;
        }

        // Maximal suffix (both orders), musl's computation verbatim.
        let mut ip = usize::MAX;
        let mut jp = 0usize;
        let mut k = 1usize;
        let mut p = 1usize;
        while jp.wrapping_add(k) < l {
            let a = at(n, ip.wrapping_add(k));
            let b = at(n, jp.wrapping_add(k));
            if a == b {
                if k == p {
                    jp = jp.wrapping_add(p);
                    k = 1;
                } else {
                    k += 1;
                }
            } else if a > b {
                jp = jp.wrapping_add(k);
                k = 1;
                p = jp.wrapping_sub(ip);
            } else {
                ip = jp;
                jp = jp.wrapping_add(1);
                k = 1;
                p = 1;
            }
        }
        let mut ms = ip;
        let p0 = p;

        ip = usize::MAX;
        jp = 0;
        k = 1;
        p = 1;
        while jp.wrapping_add(k) < l {
            let a = at(n, ip.wrapping_add(k));
            let b = at(n, jp.wrapping_add(k));
            if a == b {
                if k == p {
                    jp = jp.wrapping_add(p);
                    k = 1;
                } else {
                    k += 1;
                }
            } else if a < b {
                jp = jp.wrapping_add(k);
                k = 1;
                p = jp.wrapping_sub(ip);
            } else {
                ip = jp;
                jp = jp.wrapping_add(1);
                k = 1;
                p = 1;
            }
        }
        if ip.wrapping_add(1) > ms.wrapping_add(1) {
            ms = ip;
        } else {
            p = p0;
        }

        // Periodic needle?
        let mem0;
        if wmemcmp(n, n.add(p), ms.wrapping_add(1)) != 0 {
            mem0 = 0;
            p = core::cmp::max(ms.wrapping_add(1), l.wrapping_sub(ms).wrapping_sub(1));
        } else {
            mem0 = l - p;
        }
        let mut mem = 0usize;

        // Incremental end-of-haystack watermark.
        let mut z = 0usize; // offset of the proven-readable frontier
        let mut hoff = 0usize; // current window start, offset from h
        loop {
            // Grow the watermark so h[hoff..hoff+l] is proven readable.
            if z.wrapping_sub(hoff) < l {
                let grow = l | 63;
                // SAFETY: elements z..z+grow are readable: everything
                // before z is non-NUL, and wmemchr stops at the first
                // NUL it meets, never reading past it.
                match wmemchr_until_nul(h.add(z), grow) {
                    Some(nul) => {
                        z += nul;
                        if z.wrapping_sub(hoff) < l {
                            return None;
                        }
                    }
                    None => z += grow,
                }
            }

            // Compare right half.
            let mut k = core::cmp::max(ms.wrapping_add(1), mem);
            while at(n, k) != 0 && at(n, k) == at(h, hoff + k) {
                k += 1;
            }
            if at(n, k) != 0 {
                hoff += k.wrapping_sub(ms);
                mem = 0;
                continue;
            }
            // Compare left half.
            let mut k = ms.wrapping_add(1);
            while k > mem && at(n, k - 1) == at(h, hoff + k - 1) {
                k -= 1;
            }
            if k <= mem {
                return Some(hoff);
            }
            hoff += p;
            mem = mem0;
        }
    }
}

/// Scan at most `n` elements for the terminator, stopping AT it: returns
/// its offset, or None if `n` non-NUL elements were seen.
///
/// # Safety
/// `s` points into a 0-terminated string (reads stop at the NUL).
unsafe fn wmemchr_until_nul(s: *const u32, n: usize) -> Option<usize> {
    let mut i = 0;
    while i < n {
        // SAFETY: no NUL before i, so i is inside the string.
        if unsafe { *s.add(i) } == 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// wcsstr as an offset into `h` (None = no match). Empty needle matches
/// at 0; 1-element needles take the wcschr path; longer needles run the
/// two-way algorithm (proven O(n+m) bound, CLAUDE.md).
///
/// # Safety
/// Both are 0-terminated u32 strings.
pub unsafe fn wcsstr(h: *const u32, n: *const u32) -> Option<usize> {
    // SAFETY: caller contract (musl's wcsstr entry conditions).
    unsafe {
        if *n == 0 {
            return Some(0);
        }
        if *h == 0 {
            return None;
        }
        let i = wcschrnul(h, *n);
        if *h.add(i) != *n {
            return None;
        }
        if *n.add(1) == 0 {
            return Some(i);
        }
        if *h.add(i + 1) == 0 {
            return None;
        }
        twoway_wcsstr(h.add(i), n).map(|o| i + o)
    }
}
