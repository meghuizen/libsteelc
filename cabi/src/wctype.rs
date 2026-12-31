//! wctype.h surface: delegation to steelc-cstd::wctype (musl's generated
//! Unicode tables, ported verbatim). wint_t is u32, wctype_t is
//! unsigned long (usize here), wctrans_t is an opaque pointer-sized
//! value (musl encodes toupper/tolower as 1/2).

use steelc_cstd::wctype;

/// iswalnum(3).
#[no_mangle]
pub extern "C" fn steelc_iswalnum(wc: u32) -> i32 {
    wctype::iswalnum(wc) as i32
}

/// iswalpha(3).
#[no_mangle]
pub extern "C" fn steelc_iswalpha(wc: u32) -> i32 {
    wctype::iswalpha(wc) as i32
}

/// iswblank(3).
#[no_mangle]
pub extern "C" fn steelc_iswblank(wc: u32) -> i32 {
    wctype::iswblank(wc) as i32
}

/// iswcntrl(3).
#[no_mangle]
pub extern "C" fn steelc_iswcntrl(wc: u32) -> i32 {
    wctype::iswcntrl(wc) as i32
}

/// iswdigit(3).
#[no_mangle]
pub extern "C" fn steelc_iswdigit(wc: u32) -> i32 {
    wctype::iswdigit(wc) as i32
}

/// iswgraph(3).
#[no_mangle]
pub extern "C" fn steelc_iswgraph(wc: u32) -> i32 {
    wctype::iswgraph(wc) as i32
}

/// iswlower(3).
#[no_mangle]
pub extern "C" fn steelc_iswlower(wc: u32) -> i32 {
    wctype::iswlower(wc) as i32
}

/// iswprint(3).
#[no_mangle]
pub extern "C" fn steelc_iswprint(wc: u32) -> i32 {
    wctype::iswprint(wc) as i32
}

/// iswpunct(3).
#[no_mangle]
pub extern "C" fn steelc_iswpunct(wc: u32) -> i32 {
    wctype::iswpunct(wc) as i32
}

/// iswspace(3).
#[no_mangle]
pub extern "C" fn steelc_iswspace(wc: u32) -> i32 {
    wctype::iswspace(wc) as i32
}

/// iswupper(3).
#[no_mangle]
pub extern "C" fn steelc_iswupper(wc: u32) -> i32 {
    wctype::iswupper(wc) as i32
}

/// iswxdigit(3).
#[no_mangle]
pub extern "C" fn steelc_iswxdigit(wc: u32) -> i32 {
    wctype::iswxdigit(wc) as i32
}

/// towlower(3).
#[no_mangle]
pub extern "C" fn steelc_towlower(wc: u32) -> u32 {
    wctype::towlower(wc)
}

/// towupper(3).
#[no_mangle]
pub extern "C" fn steelc_towupper(wc: u32) -> u32 {
    wctype::towupper(wc)
}

/// Borrow a NUL-terminated C string as bytes.
///
/// # Safety
/// `s` is NUL-terminated.
unsafe fn cstr<'a>(s: *const u8) -> &'a [u8] {
    // SAFETY: caller contract.
    let n =
        unsafe { steelc_simdstr::kernels::strlen::strlen::<steelc_simdstr::lanes::swar::Swar>(s) };
    // SAFETY: n bytes proven by strlen.
    unsafe { core::slice::from_raw_parts(s, n) }
}

/// wctype(3): property name -> descriptor (musl: 1..=12, 0 unknown).
///
/// # Safety
/// `name` is NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_wctype(name: *const u8) -> usize {
    // SAFETY: caller contract.
    wctype::wctype(unsafe { cstr(name) })
}

/// iswctype(3).
#[no_mangle]
pub extern "C" fn steelc_iswctype(wc: u32, t: usize) -> i32 {
    wctype::iswctype(wc, t) as i32
}

/// wctrans(3): "toupper"/"tolower" -> opaque descriptor (musl: 1/2).
///
/// # Safety
/// `name` is NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_wctrans(name: *const u8) -> usize {
    // SAFETY: caller contract.
    wctype::wctrans(unsafe { cstr(name) })
}

/// towctrans(3).
#[no_mangle]
pub extern "C" fn steelc_towctrans(wc: u32, t: usize) -> u32 {
    wctype::towctrans(wc, t)
}

/// wcwidth(3).
#[no_mangle]
pub extern "C" fn steelc_wcwidth(wc: u32) -> i32 {
    steelc_cstd::wcwidth::wcwidth(wc)
}

/// wcswidth(3).
///
/// # Safety
/// C contract of wcswidth.
#[no_mangle]
pub unsafe extern "C" fn steelc_wcswidth(s: *const u32, n: usize) -> i32 {
    // SAFETY: caller contract.
    unsafe { steelc_cstd::wcwidth::wcswidth(s, n) }
}
