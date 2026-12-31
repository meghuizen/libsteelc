//! malloc family: delegation to steelc-alloc, no logic (architecture.md).

use core::ffi::c_void;

/// # Safety
/// C contract of malloc; the result is released with `free`.
#[no_mangle]
pub unsafe extern "C" fn steelc_malloc(size: usize) -> *mut c_void {
    let p = steelc_alloc::malloc(size);
    if p.is_null() && size != 0 {
        steelc_rt::errno::set(crate::errno::err::ENOMEM);
    }
    p.cast()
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
/// C contract of reallocarray: `p` is null or from this malloc family.
#[no_mangle]
pub unsafe extern "C" fn steelc_reallocarray(p: *mut c_void, n: usize, size: usize) -> *mut c_void {
    steelc_alloc::reallocarray(p.cast(), n, size).cast()
}

/// # Safety
/// C contract of aligned_alloc; the result is released with `free`.
#[no_mangle]
pub unsafe extern "C" fn steelc_aligned_alloc(align: usize, size: usize) -> *mut c_void {
    steelc_alloc::aligned_alloc(align, size).cast()
}

/// # Safety
/// C contract of memalign (legacy alias of aligned_alloc).
#[no_mangle]
pub unsafe extern "C" fn steelc_memalign(align: usize, size: usize) -> *mut c_void {
    steelc_alloc::aligned_alloc(align, size).cast()
}

/// # Safety
/// C contract of posix_memalign: `out` must be a valid pointer slot.
#[no_mangle]
pub unsafe extern "C" fn steelc_posix_memalign(
    out: *mut *mut c_void,
    align: usize,
    size: usize,
) -> i32 {
    let (code, p) = steelc_alloc::posix_memalign(align, size);
    if code == 0 {
        // SAFETY: caller guarantees `out` is valid (POSIX contract).
        unsafe { out.write(p.cast()) };
    }
    code
}

/// # Safety
/// C contract of valloc; the result is released with `free`.
#[no_mangle]
pub unsafe extern "C" fn steelc_valloc(size: usize) -> *mut c_void {
    steelc_alloc::valloc(size).cast()
}

/// # Safety
/// C contract of malloc_usable_size: `p` is null or a live allocation.
#[no_mangle]
pub unsafe extern "C" fn steelc_malloc_usable_size(p: *mut c_void) -> usize {
    steelc_alloc::malloc_usable_size(p.cast_const().cast())
}
