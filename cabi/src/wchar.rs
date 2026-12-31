//! wchar.h / uchar.h / locale.h surface: wide kernels (steelc-simdstr)
//! and the strict-UTF-8 multibyte engine (steelc-cstd::mb), musl's
//! locale model (steelc-cstd::locale). wchar_t is u32/UTF-32 on every
//! supported target (musl).

use crate::errno::err;
use steelc_cstd::locale;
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
    let (r, w) = unsafe { mb::mbrtowc(st, s, n, locale::ctype_utf8()) };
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
    let n = mb::wcrtomb(&mut buf, wc, locale::ctype_utf8());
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
        let utf8 = locale::ctype_utf8();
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
        let utf8 = locale::ctype_utf8();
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
    let (r, c) = unsafe { mb::mbrtoc16(st, s, n, locale::ctype_utf8()) };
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
    let r = unsafe { mb::c16rtomb(st, &mut buf, c16, locale::ctype_utf8()) };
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

// --- locale.h ---

/// setlocale(3): musl's model; returns a static name or NULL.
///
/// # Safety
/// `name` NULL (query) or NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_setlocale(category: i32, name: *const u8) -> *mut u8 {
    let arg = if name.is_null() {
        None
    } else {
        // SAFETY: caller contract.
        let n = unsafe {
            steelc_simdstr::kernels::strlen::strlen::<steelc_simdstr::lanes::swar::Swar>(name)
        };
        // SAFETY: n bytes proven by strlen.
        Some(unsafe { core::slice::from_raw_parts(name, n) })
    };
    match locale::setlocale(category, arg) {
        Some(s) => s.as_ptr().cast_mut(),
        None => core::ptr::null_mut(),
    }
}

/// __ctype_get_mb_cur_max (MB_CUR_MAX's implementation; musl ABI name).
#[no_mangle]
pub extern "C" fn steelc___ctype_get_mb_cur_max() -> usize {
    locale::mb_cur_max()
}
