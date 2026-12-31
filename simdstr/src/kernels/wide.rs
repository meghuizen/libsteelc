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
