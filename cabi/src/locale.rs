//! locale.h / langinfo.h surface: musl's locale model with exactly two
//! immutable locales (steelc-cstd::locale). locale_t is a pointer to
//! one of two statics — newlocale/duplocale never allocate, freelocale
//! never frees, nothing ever dangles (SECURITY.md). The *_l variants
//! delegate to the non-l kernels: in this model only LC_CTYPE can
//! differ, and none of the delegated functions read LC_CTYPE.

use core::ffi::c_char;
use steelc_cstd::locale::{self, Locale, LC_GLOBAL_LOCALE};

/// The calling thread's active locale (uselocale, else the global one),
/// as its LC_CTYPE bit — musl's CURRENT_UTF8.
pub(crate) fn cur_utf8() -> bool {
    // SAFETY: locale_cell always returns a valid thread-owned (or
    // global fallback) cell.
    let tl = unsafe { *steelc_rt::errno::locale_cell() };
    loc_utf8(tl as *mut Locale)
}

/// A locale_t argument's LC_CTYPE bit. NULL and LC_GLOBAL_LOCALE (and a
/// thread cell holding 0) resolve to the global locale.
pub(crate) fn loc_utf8(loc: *mut Locale) -> bool {
    if loc.is_null() || loc as usize == LC_GLOBAL_LOCALE {
        locale::ctype_utf8()
    } else {
        // SAFETY: C contract — a non-sentinel locale_t came from
        // newlocale/duplocale and points at one of our statics.
        unsafe { (*loc).utf8 }
    }
}

/// Resolve a locale name argument: "" goes through the environment
/// (musl's LC_ALL / LC_<cat> / LANG order).
///
/// # Safety
/// `name` is NUL-terminated.
unsafe fn resolve_name<'a>(category: i32, name: *const u8) -> &'a [u8] {
    // SAFETY: caller contract.
    let n = unsafe { crate::string::steelc_strlen(name) };
    if n != 0 {
        // SAFETY: n bytes proven by strlen.
        return unsafe { core::slice::from_raw_parts(name, n) };
    }
    locale::resolve_default(category, |var| {
        let mut buf = [0u8; 16];
        buf[..var.len()].copy_from_slice(var);
        // SAFETY: buf is NUL-terminated by construction.
        let v = unsafe { crate::stdlib::steelc_getenv(buf.as_ptr().cast()) };
        if v.is_null() {
            None
        } else {
            // SAFETY: getenv returns a NUL-terminated string.
            let l = unsafe { crate::string::steelc_strlen(v.cast()) };
            // SAFETY: l bytes proven by strlen; environment strings
            // live for the process (our env never frees in place).
            Some(unsafe { core::slice::from_raw_parts(v.cast(), l) })
        }
    })
}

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
        Some(unsafe { resolve_name(category, name) })
    };
    match locale::setlocale(category, arg) {
        Some(s) => s.as_ptr().cast_mut(),
        None => core::ptr::null_mut(),
    }
}

/// __ctype_get_mb_cur_max (MB_CUR_MAX's implementation; musl ABI name).
#[no_mangle]
pub extern "C" fn steelc___ctype_get_mb_cur_max() -> usize {
    locale::mb_cur_max(cur_utf8())
}

/// newlocale(3): composes one of the two statics; never fails for valid
/// input, EINVAL for an out-of-range mask (POSIX).
///
/// # Safety
/// `name` NUL-terminated; `base` NULL, LC_GLOBAL_LOCALE or a locale_t.
#[no_mangle]
pub unsafe extern "C" fn steelc_newlocale(
    mask: i32,
    name: *const u8,
    base: *mut Locale,
) -> *mut Locale {
    if mask & !((1 << locale::LC_ALL) - 1) != 0 || name.is_null() {
        steelc_rt::errno::set(crate::errno::err::EINVAL);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let name = unsafe { resolve_name(locale::LC_CTYPE, name) };
    let base_ref = if base.is_null() {
        None
    } else if base as usize == LC_GLOBAL_LOCALE {
        Some(locale::by_utf8(locale::ctype_utf8()))
    } else {
        // SAFETY: C contract — a locale_t from newlocale/duplocale.
        Some(unsafe { &*(base as *const Locale) })
    };
    // The default locale's CTYPE comes from the environment (musl's
    // __get_locale(LC_CTYPE, "")).
    // SAFETY: literal is NUL-terminated.
    let default_utf8 = !matches!(
        unsafe { resolve_name(locale::LC_CTYPE, c"".as_ptr().cast()) },
        b"C" | b"POSIX"
    );
    let loc = locale::newlocale(mask, name, base_ref, default_utf8);
    (loc as *const Locale).cast_mut()
}

/// duplocale(3): the locales are immutable statics, so "duplicating"
/// returns the same static (LC_GLOBAL_LOCALE snapshots the global
/// locale, as musl). Never allocates, never fails.
///
/// # Safety
/// `loc` is LC_GLOBAL_LOCALE or a valid locale_t.
#[no_mangle]
pub unsafe extern "C" fn steelc_duplocale(loc: *mut Locale) -> *mut Locale {
    if loc as usize == LC_GLOBAL_LOCALE {
        return (locale::by_utf8(locale::ctype_utf8()) as *const Locale).cast_mut();
    }
    loc
}

/// freelocale(3): the statics are never freed (musl frees only
/// heap-allocated locales; we have none).
#[no_mangle]
pub extern "C" fn steelc_freelocale(_loc: *mut Locale) {}

/// uselocale(3): swap the calling thread's locale; returns the previous
/// one (LC_GLOBAL_LOCALE when it was the global locale, as musl).
///
/// # Safety
/// `new` is NULL (query), LC_GLOBAL_LOCALE, or a valid locale_t.
#[no_mangle]
pub unsafe extern "C" fn steelc_uselocale(new: *mut Locale) -> *mut Locale {
    let cell = steelc_rt::errno::locale_cell();
    // SAFETY: the cell is valid (thread-owned or the global fallback).
    let old = unsafe { *cell };
    if !new.is_null() {
        let store = if new as usize == LC_GLOBAL_LOCALE {
            0
        } else {
            new as usize
        };
        // SAFETY: as above.
        unsafe { *cell = store };
    }
    if old == 0 {
        LC_GLOBAL_LOCALE as *mut Locale
    } else {
        old as *mut Locale
    }
}

// --- localeconv ---

/// struct lconv (musl locale.h layout).
#[repr(C)]
pub struct Lconv {
    decimal_point: *const c_char,
    thousands_sep: *const c_char,
    grouping: *const c_char,
    int_curr_symbol: *const c_char,
    currency_symbol: *const c_char,
    mon_decimal_point: *const c_char,
    mon_thousands_sep: *const c_char,
    mon_grouping: *const c_char,
    positive_sign: *const c_char,
    negative_sign: *const c_char,
    int_frac_digits: c_char,
    frac_digits: c_char,
    p_cs_precedes: c_char,
    p_sep_by_space: c_char,
    n_cs_precedes: c_char,
    n_sep_by_space: c_char,
    p_sign_posn: c_char,
    n_sign_posn: c_char,
    int_p_cs_precedes: c_char,
    int_p_sep_by_space: c_char,
    int_n_cs_precedes: c_char,
    int_n_sep_by_space: c_char,
    int_p_sign_posn: c_char,
    int_n_sign_posn: c_char,
}

// SAFETY: immutable static holding pointers to immutable statics.
unsafe impl Sync for Lconv {}

const CHAR_MAX: c_char = 127;
const EMPTY: *const c_char = c"".as_ptr();

/// musl's posix_lconv, field for field.
static POSIX_LCONV: Lconv = Lconv {
    decimal_point: c".".as_ptr(),
    thousands_sep: EMPTY,
    grouping: EMPTY,
    int_curr_symbol: EMPTY,
    currency_symbol: EMPTY,
    mon_decimal_point: EMPTY,
    mon_thousands_sep: EMPTY,
    mon_grouping: EMPTY,
    positive_sign: EMPTY,
    negative_sign: EMPTY,
    int_frac_digits: CHAR_MAX,
    frac_digits: CHAR_MAX,
    p_cs_precedes: CHAR_MAX,
    p_sep_by_space: CHAR_MAX,
    n_cs_precedes: CHAR_MAX,
    n_sep_by_space: CHAR_MAX,
    p_sign_posn: CHAR_MAX,
    n_sign_posn: CHAR_MAX,
    int_p_cs_precedes: CHAR_MAX,
    int_p_sep_by_space: CHAR_MAX,
    int_n_cs_precedes: CHAR_MAX,
    int_n_sep_by_space: CHAR_MAX,
    int_p_sign_posn: CHAR_MAX,
    int_n_sign_posn: CHAR_MAX,
};

/// localeconv(3): the C-locale lconv (musl returns the same static for
/// every locale).
#[no_mangle]
pub extern "C" fn steelc_localeconv() -> *const Lconv {
    &POSIX_LCONV
}

// --- nl_langinfo ---

/// nl_langinfo(3).
#[no_mangle]
pub extern "C" fn steelc_nl_langinfo(item: i32) -> *mut c_char {
    locale::nl_langinfo(item, cur_utf8())
        .as_ptr()
        .cast_mut()
        .cast()
}

/// nl_langinfo_l(3).
///
/// # Safety
/// `loc` is a valid locale_t or LC_GLOBAL_LOCALE.
#[no_mangle]
pub unsafe extern "C" fn steelc_nl_langinfo_l(item: i32, loc: *mut Locale) -> *mut c_char {
    locale::nl_langinfo(item, loc_utf8(loc))
        .as_ptr()
        .cast_mut()
        .cast()
}

// --- *_l delegations ---
//
// Only LC_CTYPE can differ between locales here, and musl's ctype,
// wctype, collation (C rules), strtod and strftime kernels are all
// locale-independent in the C/C.UTF-8 model, so every _l variant is the
// base function with the locale argument ignored.

macro_rules! delegate_l {
    ($(fn $l:ident => $base:path, ($($a:ident: $t:ty),*) -> $r:ty;)*) => {$(
        /// locale_t-taking variant: delegates to the base kernel (the
        /// C/C.UTF-8 model makes them locale-independent).
        ///
        /// # Safety
        /// Same contract as the base function; `_loc` is ignored.
        #[no_mangle]
        pub unsafe extern "C" fn $l($($a: $t,)* _loc: *mut Locale) -> $r {
            // SAFETY: caller contract (same as the base function).
            unsafe { $base($($a),*) }
        }
    )*};
}

#[allow(unused_unsafe)]
mod delegations {
    use super::Locale;
    use core::ffi::c_char;

    delegate_l! {
        fn steelc_isalnum_l => crate::ctype::steelc_isalnum, (c: i32) -> i32;
        fn steelc_isalpha_l => crate::ctype::steelc_isalpha, (c: i32) -> i32;
        fn steelc_isblank_l => crate::ctype::steelc_isblank, (c: i32) -> i32;
        fn steelc_iscntrl_l => crate::ctype::steelc_iscntrl, (c: i32) -> i32;
        fn steelc_isdigit_l => crate::ctype::steelc_isdigit, (c: i32) -> i32;
        fn steelc_isgraph_l => crate::ctype::steelc_isgraph, (c: i32) -> i32;
        fn steelc_islower_l => crate::ctype::steelc_islower, (c: i32) -> i32;
        fn steelc_isprint_l => crate::ctype::steelc_isprint, (c: i32) -> i32;
        fn steelc_ispunct_l => crate::ctype::steelc_ispunct, (c: i32) -> i32;
        fn steelc_isspace_l => crate::ctype::steelc_isspace, (c: i32) -> i32;
        fn steelc_isupper_l => crate::ctype::steelc_isupper, (c: i32) -> i32;
        fn steelc_isxdigit_l => crate::ctype::steelc_isxdigit, (c: i32) -> i32;
        fn steelc_tolower_l => crate::ctype::steelc_tolower, (c: i32) -> i32;
        fn steelc_toupper_l => crate::ctype::steelc_toupper, (c: i32) -> i32;
        fn steelc_iswalnum_l => crate::wctype::steelc_iswalnum, (wc: u32) -> i32;
        fn steelc_iswalpha_l => crate::wctype::steelc_iswalpha, (wc: u32) -> i32;
        fn steelc_iswblank_l => crate::wctype::steelc_iswblank, (wc: u32) -> i32;
        fn steelc_iswcntrl_l => crate::wctype::steelc_iswcntrl, (wc: u32) -> i32;
        fn steelc_iswdigit_l => crate::wctype::steelc_iswdigit, (wc: u32) -> i32;
        fn steelc_iswgraph_l => crate::wctype::steelc_iswgraph, (wc: u32) -> i32;
        fn steelc_iswlower_l => crate::wctype::steelc_iswlower, (wc: u32) -> i32;
        fn steelc_iswprint_l => crate::wctype::steelc_iswprint, (wc: u32) -> i32;
        fn steelc_iswpunct_l => crate::wctype::steelc_iswpunct, (wc: u32) -> i32;
        fn steelc_iswspace_l => crate::wctype::steelc_iswspace, (wc: u32) -> i32;
        fn steelc_iswupper_l => crate::wctype::steelc_iswupper, (wc: u32) -> i32;
        fn steelc_iswxdigit_l => crate::wctype::steelc_iswxdigit, (wc: u32) -> i32;
        fn steelc_iswctype_l => crate::wctype::steelc_iswctype, (wc: u32, t: usize) -> i32;
        fn steelc_wctype_l => crate::wctype::steelc_wctype, (name: *const u8) -> usize;
        fn steelc_wctrans_l => crate::wctype::steelc_wctrans, (name: *const u8) -> usize;
        fn steelc_towlower_l => crate::wctype::steelc_towlower, (wc: u32) -> u32;
        fn steelc_towupper_l => crate::wctype::steelc_towupper, (wc: u32) -> u32;
        fn steelc_towctrans_l => crate::wctype::steelc_towctrans, (wc: u32, t: usize) -> u32;
        fn steelc_strcasecmp_l => crate::string::steelc_strcasecmp, (a: *const u8, b: *const u8) -> i32;
        fn steelc_strncasecmp_l => crate::string::steelc_strncasecmp, (a: *const u8, b: *const u8, n: usize) -> i32;
        fn steelc_wcscasecmp_l => crate::wchar::steelc_wcscasecmp, (a: *const u32, b: *const u32) -> i32;
        fn steelc_wcsncasecmp_l => crate::wchar::steelc_wcsncasecmp, (a: *const u32, b: *const u32, n: usize) -> i32;
        fn steelc_strcoll_l => crate::string::steelc_strcoll, (a: *const u8, b: *const u8) -> i32;
        fn steelc_strxfrm_l => crate::string::steelc_strxfrm, (dst: *mut u8, src: *const u8, n: usize) -> usize;
        fn steelc_wcscoll_l => crate::wchar::steelc_wcscoll, (a: *const u32, b: *const u32) -> i32;
        fn steelc_wcsxfrm_l => crate::wchar::steelc_wcsxfrm, (dst: *mut u32, src: *const u32, n: usize) -> usize;
        fn steelc_strtod_l => crate::stdlib::steelc_strtod, (s: *const u8, endptr: *mut *mut u8) -> f64;
        fn steelc_strtof_l => crate::stdlib::steelc_strtof, (s: *const u8, endptr: *mut *mut u8) -> f32;
        fn steelc_strerror_l => crate::string::steelc_strerror, (e: i32) -> *const u8;
        fn steelc_strftime_l => crate::time::steelc_strftime, (buf: *mut c_char, n: usize, fmt: *const c_char, tm: *const steelc_cstd::time::Tm) -> usize;
    }
}
