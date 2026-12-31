//! glob/globfree/fnmatch ABI over cstd's implementations.

use core::ffi::{c_char, c_int, c_void};
use steelc_cstd::glob::GlobT;

/// glob(3). `errfunc` is accepted but not called (GLOB_ERR handling is
/// a TODO phase 2; unreadable directories yield no matches, as musl
/// without GLOB_ERR).
///
/// # Safety
/// `pattern` NUL-terminated; `g` a valid glob_t.
#[no_mangle]
pub unsafe extern "C" fn steelc_glob(
    pattern: *const c_char,
    flags: c_int,
    _errfunc: *const c_void,
    g: *mut GlobT,
) -> c_int {
    if pattern.is_null() || g.is_null() {
        return steelc_cstd::glob::GLOB_NOMATCH;
    }
    // SAFETY: caller contract.
    let len = unsafe { crate::string::steelc_strlen(pattern.cast()) };
    // SAFETY: len bytes exist.
    let pat = unsafe { core::slice::from_raw_parts(pattern.cast::<u8>(), len) };
    const GLOB_APPEND: c_int = 0x20;
    if flags & GLOB_APPEND == 0 {
        // SAFETY: caller contract — fresh glob_t (gl_offs is input).
        unsafe {
            (*g).gl_pathc = 0;
            (*g).gl_pathv = core::ptr::null_mut();
        }
    }
    // SAFETY: g valid per contract.
    steelc_cstd::glob::glob(pat, flags, unsafe { &mut *g })
}

/// globfree(3).
///
/// # Safety
/// `g` was filled by glob.
#[no_mangle]
pub unsafe extern "C" fn steelc_globfree(g: *mut GlobT) {
    if !g.is_null() {
        // SAFETY: caller contract.
        unsafe { steelc_cstd::glob::globfree(&mut *g) };
    }
}

/// fnmatch(3).
///
/// # Safety
/// Both strings NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_fnmatch(
    pattern: *const c_char,
    string: *const c_char,
    flags: c_int,
) -> c_int {
    // SAFETY: caller contract.
    unsafe {
        let pl = crate::string::steelc_strlen(pattern.cast());
        let sl = crate::string::steelc_strlen(string.cast());
        steelc_cstd::fnmatch::fnmatch(
            core::slice::from_raw_parts(pattern.cast::<u8>(), pl),
            core::slice::from_raw_parts(string.cast::<u8>(), sl),
            flags,
        )
    }
}
