//! wchar.h / uchar.h / locale.h surface: wide kernels (steelc-simdstr)
//! and the strict-UTF-8 multibyte engine (steelc-cstd::mb), musl's
//! locale model (steelc-cstd::locale). wchar_t is u32/UTF-32 on every
//! supported target (musl).

use crate::errno::err;
use steelc_cstd::mb;
use steelc_simdstr::kernels::wide;

/// C size_t -1/-2/-3 style returns pass through from cstd's constants.
const C_EOF: usize = usize::MAX;

#[inline]
fn state_cell(ps: *mut u32, fallback: &'static core::sync::atomic::AtomicU32) -> *mut u32 {
    if ps.is_null() {
        // musl: a NULL mbstate uses an internal static state.
        fallback.as_ptr()
    } else {
        ps
    }
}

macro_rules! internal_state {
    () => {{
        static S: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
        &S
    }};
}

/// # Safety
/// C contract of wcslen.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcslen(s: *const u32) -> usize {
    // SAFETY: caller contract.
    unsafe { wide::wcslen(s) }
}

/// # Safety
/// C contract of wcscmp.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcscmp(a: *const u32, b: *const u32) -> i32 {
    // SAFETY: caller contract.
    unsafe { wide::wcscmp(a, b) }
}

/// # Safety
/// C contract of wcsncmp.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcsncmp(a: *const u32, b: *const u32, n: usize) -> i32 {
    // SAFETY: caller contract.
    unsafe { wide::wcsncmp(a, b, n) }
}

/// # Safety
/// C contract of wcschr.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcschr(s: *const u32, c: u32) -> *mut u32 {
    // SAFETY: caller contract.
    unsafe {
        let i = wide::wcschrnul(s, c);
        if *s.add(i) == c {
            s.add(i).cast_mut()
        } else {
            core::ptr::null_mut()
        }
    }
}

/// # Safety
/// C contract of wcsrchr.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcsrchr(s: *const u32, c: u32) -> *mut u32 {
    // SAFETY: caller contract.
    match unsafe { wide::wcsrchr(s, c) } {
        // SAFETY: offset inside the string.
        Some(i) => unsafe { s.add(i).cast_mut() },
        None => core::ptr::null_mut(),
    }
}

/// # Safety
/// C contract of wcscpy.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcscpy(dst: *mut u32, src: *const u32) -> *mut u32 {
    // SAFETY: caller contract.
    unsafe {
        let n = wide::wcslen(src);
        core::ptr::copy_nonoverlapping(src, dst, n + 1);
    }
    dst
}

/// # Safety
/// C contract of wmemchr.
#[no_mangle]
pub unsafe extern "C" fn steelc_wmemchr(s: *const u32, c: u32, n: usize) -> *mut u32 {
    // SAFETY: caller contract.
    match unsafe { wide::wmemchr(s, c, n) } {
        // SAFETY: offset < n.
        Some(i) => unsafe { s.add(i).cast_mut() },
        None => core::ptr::null_mut(),
    }
}

/// # Safety
/// C contract of wmemcmp.
#[no_mangle]
pub unsafe extern "C" fn steelc_wmemcmp(a: *const u32, b: *const u32, n: usize) -> i32 {
    // SAFETY: caller contract.
    unsafe { wide::wmemcmp(a, b, n) }
}

/// # Safety
/// C contract of wmemcpy.
#[no_mangle]
pub unsafe extern "C" fn steelc_wmemcpy(dst: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    // SAFETY: caller contract.
    unsafe { core::ptr::copy_nonoverlapping(src, dst, n) };
    dst
}

/// # Safety
/// C contract of wmemmove.
#[no_mangle]
pub unsafe extern "C" fn steelc_wmemmove(dst: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    // SAFETY: caller contract.
    unsafe { core::ptr::copy(src, dst, n) };
    dst
}

/// # Safety
/// C contract of wmemset.
#[no_mangle]
pub unsafe extern "C" fn steelc_wmemset(dst: *mut u32, c: u32, n: usize) -> *mut u32 {
    // SAFETY: caller contract.
    unsafe { wide::wmemset(dst, c, n) };
    dst
}

/// # Safety
/// C contract of wcsnlen.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcsnlen(s: *const u32, n: usize) -> usize {
    // SAFETY: caller contract.
    unsafe { wide::wcsnlen(s, n) }
}

/// # Safety
/// C contract of wcscat.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcscat(dst: *mut u32, src: *const u32) -> *mut u32 {
    // SAFETY: caller contract.
    unsafe { wide::wcscat(dst, src) };
    dst
}

/// # Safety
/// C contract of wcsncat.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcsncat(dst: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    // SAFETY: caller contract.
    unsafe { wide::wcsncat(dst, src, n) };
    dst
}

/// # Safety
/// C contract of wcsncpy.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcsncpy(dst: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    // SAFETY: caller contract.
    unsafe { wide::wcsncpy(dst, src, n) };
    dst
}

/// # Safety
/// C contract of wcpcpy.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcpcpy(dst: *mut u32, src: *const u32) -> *mut u32 {
    // SAFETY: caller contract.
    unsafe { wide::wcpcpy(dst, src) }
}

/// # Safety
/// C contract of wcpncpy.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcpncpy(dst: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    // SAFETY: caller contract.
    unsafe { wide::wcpncpy(dst, src, n) }
}

/// # Safety
/// C contract of wcsspn.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcsspn(s: *const u32, set: *const u32) -> usize {
    // SAFETY: caller contract.
    unsafe { wide::wcsspn(s, set) }
}

/// # Safety
/// C contract of wcscspn.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcscspn(s: *const u32, set: *const u32) -> usize {
    // SAFETY: caller contract.
    unsafe { wide::wcscspn(s, set) }
}

/// # Safety
/// C contract of wcspbrk.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcspbrk(s: *const u32, set: *const u32) -> *mut u32 {
    // SAFETY: caller contract.
    match unsafe { wide::wcspbrk(s, set) } {
        // SAFETY: offset inside the string.
        Some(i) => unsafe { s.add(i).cast_mut() },
        None => core::ptr::null_mut(),
    }
}

/// # Safety
/// C contract of wcsstr (two-way kernel: O(|h|+|n|) worst case).
#[no_mangle]
pub unsafe extern "C" fn steelc_wcsstr(h: *const u32, n: *const u32) -> *mut u32 {
    // SAFETY: caller contract.
    match unsafe { wide::wcsstr(h, n) } {
        // SAFETY: offset inside the haystack.
        Some(i) => unsafe { h.add(i).cast_mut() },
        None => core::ptr::null_mut(),
    }
}

/// # Safety
/// C contract of wcstok (musl semantics, caller state pointer).
#[no_mangle]
pub unsafe extern "C" fn steelc_wcstok(
    s: *mut u32,
    sep: *const u32,
    state: *mut *mut u32,
) -> *mut u32 {
    // SAFETY: caller contract.
    unsafe { wide::wcstok(s, sep, state) }
}

/// # Safety
/// C contract of wcsdup (allocates; ENOMEM on failure).
#[no_mangle]
pub unsafe extern "C" fn steelc_wcsdup(s: *const u32) -> *mut u32 {
    // SAFETY: caller contract.
    unsafe {
        let n = wide::wcslen(s);
        let bytes = (n + 1) * core::mem::size_of::<u32>();
        let p = steelc_alloc::malloc(bytes).cast::<u32>();
        if p.is_null() {
            steelc_rt::errno::set(err::ENOMEM);
            return core::ptr::null_mut();
        }
        core::ptr::copy_nonoverlapping(s, p, n + 1);
        p
    }
}

/// # Safety
/// C contract of wcscasecmp (towlower fold over musl's tables).
#[no_mangle]
pub unsafe extern "C" fn steelc_wcscasecmp(l: *const u32, r: *const u32) -> i32 {
    // SAFETY: caller contract.
    unsafe { steelc_cstd::wctype::wcscasecmp(l, r) }
}

/// # Safety
/// C contract of wcsncasecmp.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcsncasecmp(l: *const u32, r: *const u32, n: usize) -> i32 {
    // SAFETY: caller contract.
    unsafe { steelc_cstd::wctype::wcsncasecmp(l, r, n) }
}

// --- wide number parsing (musl wcstox model: the shared byte-level
// parser core scans the wide string through strto::WideSrc; wide
// whitespace is skipped up front with iswspace like musl) ---

/// Skip wide whitespace, parse from there, and compute musl's endptr:
/// `t + consumed` after a conversion, the original `s` otherwise.
///
/// # Safety
/// `s` is a 0-terminated wide string; endptr NULL or writable.
unsafe fn with_wcs<R>(
    s: *const u32,
    endptr: *mut *mut u32,
    f: impl FnOnce(&steelc_stdio::strto::WideSrc) -> (R, usize),
) -> (R, usize) {
    // SAFETY: caller contract.
    unsafe {
        let ws = steelc_cstd::wctype::wcs_skip_ws(s);
        let src = steelc_stdio::strto::WideSrc::new(s.add(ws));
        let (r, used) = f(&src);
        let consumed = if used == 0 { 0 } else { ws + used };
        if !endptr.is_null() {
            *endptr = s.cast_mut().add(consumed);
        }
        (r, used)
    }
}

/// # Safety
/// C contract of wcstod.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcstod(s: *const u32, endptr: *mut *mut u32) -> f64 {
    // SAFETY: caller contract.
    let ((v, er), used) = unsafe {
        with_wcs(s, endptr, |src| {
            let r = steelc_stdio::strto::strtod(src);
            ((r.value, r.erange), r.len)
        })
    };
    if used == 0 {
        return 0.0;
    }
    if er {
        steelc_rt::errno::set(err::ERANGE);
    }
    v
}

/// # Safety
/// C contract of wcstof.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcstof(s: *const u32, endptr: *mut *mut u32) -> f32 {
    // SAFETY: caller contract.
    let ((v, er), used) = unsafe {
        with_wcs(s, endptr, |src| {
            let r = steelc_stdio::strto::strtof(src);
            ((r.value, r.erange), r.len)
        })
    };
    if used == 0 {
        return 0.0;
    }
    if er {
        steelc_rt::errno::set(err::ERANGE);
    }
    v as f32
}

/// # Safety
/// C contract of wcstol (long == i64 on all steelc targets).
#[no_mangle]
pub unsafe extern "C" fn steelc_wcstol(s: *const u32, endptr: *mut *mut u32, base: i32) -> i64 {
    if !crate::stdlib::base_ok(base) {
        if !endptr.is_null() {
            // SAFETY: caller contract.
            unsafe { *endptr = s.cast_mut() };
        }
        return 0;
    }
    // SAFETY: caller contract.
    let ((v, neg, ovf), _) = unsafe {
        with_wcs(s, endptr, |src| {
            let (v, neg, used, ovf) = steelc_stdio::strto::strtoint(src, base as u32);
            ((v, neg, ovf), used)
        })
    };
    crate::stdlib::clamp_signed(v, neg, ovf)
}

/// # Safety
/// C contract of wcstoll.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcstoll(s: *const u32, endptr: *mut *mut u32, base: i32) -> i64 {
    // SAFETY: caller contract.
    unsafe { steelc_wcstol(s, endptr, base) }
}

/// # Safety
/// C contract of wcstoul.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcstoul(s: *const u32, endptr: *mut *mut u32, base: i32) -> u64 {
    if !crate::stdlib::base_ok(base) {
        if !endptr.is_null() {
            // SAFETY: caller contract.
            unsafe { *endptr = s.cast_mut() };
        }
        return 0;
    }
    // SAFETY: caller contract.
    let ((v, neg, ovf), _) = unsafe {
        with_wcs(s, endptr, |src| {
            let (v, neg, used, ovf) = steelc_stdio::strto::strtoint(src, base as u32);
            ((v, neg, ovf), used)
        })
    };
    crate::stdlib::clamp_unsigned(v, neg, ovf)
}

/// # Safety
/// C contract of wcstoull.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcstoull(s: *const u32, endptr: *mut *mut u32, base: i32) -> u64 {
    // SAFETY: caller contract.
    unsafe { steelc_wcstoul(s, endptr, base) }
}

// wcstold: long double needs the f80/f128 ABI story first ("%Lf",
// strtold); TODO phase F together with those.

// --- multibyte ---

/// # Safety
/// C contract of mbrtowc.
#[no_mangle]
pub unsafe extern "C" fn steelc_mbrtowc(
    wc: *mut u32,
    s: *const u8,
    n: usize,
    ps: *mut u32,
) -> usize {
    let st = state_cell(ps, internal_state!());
    if s.is_null() {
        // musl: mbrtowc(NULL, NULL, ...) == mbrtowc with "", 1: reset.
        // SAFETY: st is a valid cell.
        if unsafe { *st } != 0 {
            // SAFETY: st is a valid cell.
            unsafe { *st = 0 };
            steelc_rt::errno::set(err::EILSEQ);
            return C_EOF;
        }
        return 0;
    }
    // SAFETY: caller contract.
    let (r, w) = unsafe { mb::mbrtowc(st, s, n, crate::locale::cur_utf8()) };
    if r == mb::ILSEQ {
        steelc_rt::errno::set(err::EILSEQ);
    } else if r <= 4 && !wc.is_null() {
        // SAFETY: caller contract.
        unsafe { *wc = w };
    }
    r
}

/// # Safety
/// C contract of wcrtomb.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcrtomb(s: *mut u8, wc: u32, _ps: *mut u32) -> usize {
    if s.is_null() {
        return 1; // state is always initial for our encodings
    }
    let mut buf = [0u8; 4];
    let n = mb::wcrtomb(&mut buf, wc, crate::locale::cur_utf8());
    if n == mb::ILSEQ {
        steelc_rt::errno::set(err::EILSEQ);
        return C_EOF;
    }
    // SAFETY: caller provides MB_CUR_MAX bytes (C contract).
    unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), s, n) };
    n
}

/// # Safety
/// C contract of mbrlen.
#[no_mangle]
pub unsafe extern "C" fn steelc_mbrlen(s: *const u8, n: usize, ps: *mut u32) -> usize {
    // SAFETY: caller contract.
    unsafe {
        steelc_mbrtowc(
            core::ptr::null_mut(),
            s,
            n,
            state_cell(ps, internal_state!()),
        )
    }
}

/// # Safety
/// C contract of mbsinit.
#[no_mangle]
pub unsafe extern "C" fn steelc_mbsinit(ps: *const u32) -> i32 {
    // SAFETY: caller contract (NULL means initial).
    (ps.is_null() || unsafe { *ps } == 0) as i32
}

/// # Safety
/// C contract of mbtowc.
#[no_mangle]
pub unsafe extern "C" fn steelc_mbtowc(wc: *mut u32, s: *const u8, n: usize) -> i32 {
    if s.is_null() {
        return 0; // stateless encoding
    }
    static ST: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    ST.store(0, core::sync::atomic::Ordering::Relaxed);
    // SAFETY: caller contract.
    let r = unsafe { steelc_mbrtowc(wc, s, n, ST.as_ptr()) };
    if r > 4 {
        // Incomplete counts as EILSEQ for mbtowc (musl).
        steelc_rt::errno::set(err::EILSEQ);
        return -1;
    }
    r as i32
}

/// # Safety
/// C contract of wctomb.
#[no_mangle]
pub unsafe extern "C" fn steelc_wctomb(s: *mut u8, wc: u32) -> i32 {
    if s.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let r = unsafe { steelc_wcrtomb(s, wc, core::ptr::null_mut()) };
    if r == C_EOF {
        return -1;
    }
    r as i32
}

/// # Safety
/// C contract of mblen.
#[no_mangle]
pub unsafe extern "C" fn steelc_mblen(s: *const u8, n: usize) -> i32 {
    // SAFETY: caller contract.
    unsafe { steelc_mbtowc(core::ptr::null_mut(), s, n) }
}

/// Shared bulk conversion: mbs -> wcs. musl semantics: NULL dst counts.
///
/// # Safety
/// C contract of mbsrtowcs/mbstowcs.
unsafe fn mbs_to_wcs(dst: *mut u32, src: *mut *const u8, n: usize, st: *mut u32) -> usize {
    // SAFETY: caller contract.
    unsafe {
        let mut s = *src;
        let utf8 = crate::locale::cur_utf8();
        let mut written = 0usize;
        loop {
            if !dst.is_null() && written == n {
                *src = s;
                return written;
            }
            // Per-char upper bound 4 bytes: scan ahead is bounded by the
            // string itself (mbrtowc never reads past NUL).
            let (r, wc) = mb::mbrtowc(st, s, 4, utf8);
            match r {
                mb::ILSEQ => {
                    steelc_rt::errno::set(err::EILSEQ);
                    if !dst.is_null() {
                        *src = s;
                    }
                    return C_EOF;
                }
                mb::INCOMPLETE => {
                    // NUL inside a sequence: invalid.
                    steelc_rt::errno::set(err::EILSEQ);
                    if !dst.is_null() {
                        *src = s;
                    }
                    return C_EOF;
                }
                0 => {
                    if !dst.is_null() {
                        *dst.add(written) = 0;
                        *src = core::ptr::null();
                    }
                    return written;
                }
                k => {
                    if !dst.is_null() {
                        *dst.add(written) = wc;
                    }
                    s = s.add(k);
                    written += 1;
                }
            }
        }
    }
}

/// # Safety
/// C contract of mbsrtowcs.
#[no_mangle]
pub unsafe extern "C" fn steelc_mbsrtowcs(
    dst: *mut u32,
    src: *mut *const u8,
    n: usize,
    ps: *mut u32,
) -> usize {
    // SAFETY: caller contract.
    unsafe { mbs_to_wcs(dst, src, n, state_cell(ps, internal_state!())) }
}

/// # Safety
/// C contract of mbstowcs.
#[no_mangle]
pub unsafe extern "C" fn steelc_mbstowcs(dst: *mut u32, src: *const u8, n: usize) -> usize {
    let mut s = src;
    static ST: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    ST.store(0, core::sync::atomic::Ordering::Relaxed);
    // SAFETY: caller contract.
    unsafe { mbs_to_wcs(dst, &mut s, n, ST.as_ptr()) }
}

/// Shared bulk conversion: wcs -> mbs.
///
/// # Safety
/// C contract of wcsrtombs/wcstombs.
unsafe fn wcs_to_mbs(dst: *mut u8, src: *mut *const u32, n: usize) -> usize {
    // SAFETY: caller contract.
    unsafe {
        let mut s = *src;
        let utf8 = crate::locale::cur_utf8();
        let mut written = 0usize;
        let mut buf = [0u8; 4];
        loop {
            let wc = *s;
            if wc == 0 {
                if !dst.is_null() {
                    if written < n {
                        *dst.add(written) = 0;
                        *src = core::ptr::null();
                    } else {
                        *src = s;
                    }
                }
                return written;
            }
            let k = mb::wcrtomb(&mut buf, wc, utf8);
            if k == mb::ILSEQ {
                steelc_rt::errno::set(err::EILSEQ);
                if !dst.is_null() {
                    *src = s;
                }
                return C_EOF;
            }
            if !dst.is_null() {
                if written + k > n {
                    *src = s;
                    return written;
                }
                core::ptr::copy_nonoverlapping(buf.as_ptr(), dst.add(written), k);
            }
            written += k;
            s = s.add(1);
        }
    }
}

/// # Safety
/// C contract of wcsrtombs.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcsrtombs(
    dst: *mut u8,
    src: *mut *const u32,
    n: usize,
    _ps: *mut u32,
) -> usize {
    // SAFETY: caller contract.
    unsafe { wcs_to_mbs(dst, src, n) }
}

/// # Safety
/// C contract of wcstombs.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcstombs(dst: *mut u8, src: *const u32, n: usize) -> usize {
    let mut s = src;
    // SAFETY: caller contract.
    unsafe { wcs_to_mbs(dst, &mut s, n) }
}

// --- uchar.h ---

/// # Safety
/// C contract of mbrtoc16.
#[no_mangle]
pub unsafe extern "C" fn steelc_mbrtoc16(
    pc16: *mut u16,
    s: *const u8,
    n: usize,
    ps: *mut u32,
) -> usize {
    let st = state_cell(ps, internal_state!());
    let (s, n) = if s.is_null() {
        (c"".as_ptr().cast::<u8>(), 1)
    } else {
        (s, n)
    };
    // SAFETY: caller contract.
    let (r, c) = unsafe { mb::mbrtoc16(st, s, n, crate::locale::cur_utf8()) };
    if r == mb::ILSEQ {
        steelc_rt::errno::set(err::EILSEQ);
    } else if (r <= 4 || r == mb::CONTINUED) && !pc16.is_null() {
        // SAFETY: caller contract.
        unsafe { *pc16 = c };
    }
    r
}

/// # Safety
/// C contract of c16rtomb.
#[no_mangle]
pub unsafe extern "C" fn steelc_c16rtomb(s: *mut u8, c16: u16, ps: *mut u32) -> usize {
    let st = state_cell(ps, internal_state!());
    if s.is_null() {
        return 1;
    }
    let mut buf = [0u8; 4];
    // SAFETY: caller contract.
    let r = unsafe { mb::c16rtomb(st, &mut buf, c16, crate::locale::cur_utf8()) };
    if r == mb::ILSEQ {
        steelc_rt::errno::set(err::EILSEQ);
        return C_EOF;
    }
    // SAFETY: caller provides MB_CUR_MAX bytes.
    unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), s, r) };
    r
}

/// # Safety
/// C contract of mbrtoc32.
#[no_mangle]
pub unsafe extern "C" fn steelc_mbrtoc32(
    pc32: *mut u32,
    s: *const u8,
    n: usize,
    ps: *mut u32,
) -> usize {
    let (s, n) = if s.is_null() {
        (c"".as_ptr().cast::<u8>(), 1)
    } else {
        (s, n)
    };
    // SAFETY: caller contract (char32_t is our wchar_t).
    unsafe { steelc_mbrtowc(pc32, s, n, ps) }
}

/// # Safety
/// C contract of c32rtomb.
#[no_mangle]
pub unsafe extern "C" fn steelc_c32rtomb(s: *mut u8, c32: u32, ps: *mut u32) -> usize {
    // SAFETY: caller contract.
    unsafe { steelc_wcrtomb(s, c32, ps) }
}

// --- collation (C rules: code-point order, transform = identity) ---

/// # Safety
/// C contract of wcscoll (C locale: wcscmp).
#[no_mangle]
pub unsafe extern "C" fn steelc_wcscoll(a: *const u32, b: *const u32) -> i32 {
    // SAFETY: caller contract.
    unsafe { wide::wcscmp(a, b) }
}

/// # Safety
/// C contract of wcsxfrm (C locale: copy when it fits; return length).
#[no_mangle]
pub unsafe extern "C" fn steelc_wcsxfrm(dst: *mut u32, src: *const u32, n: usize) -> usize {
    // SAFETY: caller contract.
    let l = unsafe { wide::wcslen(src) };
    if l < n {
        // SAFETY: caller contract — dst has room for n wide chars.
        unsafe { core::ptr::copy_nonoverlapping(src, dst, l + 1) };
    }
    l
}

// --- btowc / wctob (musl src/multibyte) ---

/// btowc(3): byte to wide char; WEOF for EOF and non-ASCII in UTF-8 mode.
#[no_mangle]
pub extern "C" fn steelc_btowc(c: i32) -> u32 {
    const WEOF: u32 = u32::MAX;
    let b = c as u8 as u32;
    if b < 128 {
        return b; // EOF's low byte is 0xFF, never taken here (musl)
    }
    if !crate::locale::cur_utf8() && c != -1 {
        mb::codeunit(c as u8)
    } else {
        WEOF
    }
}

/// wctob(3): wide char to single byte; EOF when not representable.
#[no_mangle]
pub extern "C" fn steelc_wctob(c: u32) -> i32 {
    if c < 128 {
        return c as i32;
    }
    if !crate::locale::cur_utf8() && mb::is_codeunit(c) {
        return c as u8 as i32;
    }
    -1
}
