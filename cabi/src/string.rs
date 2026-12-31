use core::ffi::c_void;
use steelc_simdstr::{kernels, lanes::swar::Swar};

// Pattern for every export: #[no_mangle] extern "C", delegate, done.
// Phase 2: dispatch table (hwcaps) instead of the fixed Swar instantiation.
// TODO phase 1: drop the steelc_ prefix once we build take-charge; prefixed for
// now so the scaffolding compiles and tests next to a host libc.

/// # Safety
/// C contract of memcpy: no overlap, `n` bytes valid on both sides.
#[no_mangle]
pub unsafe extern "C" fn steelc_memcpy(
    dst: *mut c_void,
    src: *const c_void,
    n: usize,
) -> *mut c_void {
    unsafe { kernels::memcpy::memcpy::<Swar>(dst.cast(), src.cast(), n) };
    dst
}

/// # Safety
/// C contract of memset: `n` writable bytes at `dst`.
#[no_mangle]
pub unsafe extern "C" fn steelc_memset(dst: *mut c_void, c: i32, n: usize) -> *mut c_void {
    unsafe { kernels::memset::memset::<Swar>(dst.cast(), c as u8, n) };
    dst
}

/// # Safety
/// C contract of memcmp: `n` readable bytes at both pointers.
#[no_mangle]
pub unsafe extern "C" fn steelc_memcmp(a: *const c_void, b: *const c_void, n: usize) -> i32 {
    unsafe { kernels::memcmp::memcmp::<Swar>(a.cast(), b.cast(), n) }
}

/// # Safety
/// C contract of strlen: `s` is NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_strlen(s: *const u8) -> usize {
    unsafe { kernels::strlen::strlen::<Swar>(s) }
}

/// # Safety
/// C contract of memchr: `n` readable bytes at `s`.
#[no_mangle]
pub unsafe extern "C" fn steelc_memchr(s: *const c_void, c: i32, n: usize) -> *mut c_void {
    match unsafe { kernels::memchr::memchr::<Swar>(s.cast(), c as u8, n) } {
        Some(i) => unsafe { s.cast::<u8>().add(i).cast_mut().cast() },
        None => core::ptr::null_mut(),
    }
}

/// # Safety
/// C contract of strcmp (both NUL-terminated).
#[no_mangle]
pub unsafe extern "C" fn steelc_strcmp(a: *const u8, b: *const u8) -> i32 {
    // SAFETY: caller contract.
    unsafe { kernels::strcmp::strcmp::<Swar>(a, b) }
}

/// # Safety
/// C contract of strcpy (dst large enough, no overlap).
#[no_mangle]
pub unsafe extern "C" fn steelc_strcpy(dst: *mut u8, src: *const u8) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe { kernels::strcmp::strcpy::<Swar>(dst, src) }
}

/// strerror(3): musl's message table (static storage, never freed).
#[no_mangle]
pub extern "C" fn steelc_strerror(e: i32) -> *const u8 {
    steelc_stdio::errstr::strerror(e).as_ptr()
}
