//! malloc family: delegation to steelc-alloc, no logic (architecture.md).

use core::ffi::c_void;

/// # Safety
/// C contract of malloc; the result is released with `free`.
#[no_mangle]
pub unsafe extern "C" fn steelc_malloc(size: usize) -> *mut c_void {
    steelc_alloc::malloc(size).cast()
}

/// # Safety
/// C contract of free: null or a pointer from this malloc family.
#[no_mangle]
pub unsafe extern "C" fn steelc_free(p: *mut c_void) {
    steelc_alloc::free(p.cast());
}

/// # Safety
/// C contract of calloc; the result is released with `free`.
#[no_mangle]
pub unsafe extern "C" fn steelc_calloc(n: usize, size: usize) -> *mut c_void {
    steelc_alloc::calloc(n, size).cast()
}

/// # Safety
/// C contract of realloc: `p` is null or from this malloc family.
#[no_mangle]
pub unsafe extern "C" fn steelc_realloc(p: *mut c_void, size: usize) -> *mut c_void {
    steelc_alloc::realloc(p.cast(), size).cast()
}

/// # Safety
/// C contract of malloc_usable_size: `p` is null or a live allocation.
#[no_mangle]
pub unsafe extern "C" fn steelc_malloc_usable_size(p: *mut c_void) -> usize {
    steelc_alloc::malloc_usable_size(p.cast_const().cast())
}
